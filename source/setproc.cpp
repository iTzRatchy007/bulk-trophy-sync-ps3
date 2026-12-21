#include "setproc.h"
#include "pfd.h"
#include "account.h"
#include "sfotool.h"
#include <stdio.h>
#include <cstdio>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <dirent.h>
#include <unistd.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <time.h>
#ifdef _WIN32
#include <direct.h>
#endif
#ifdef __PPU__
#include "log.h"
#define SP_LOG(...) boot_logf(__VA_ARGS__)
#else
#define SP_LOG(...) ((void)0)
#endif

static int make_dir(const std::string& path)
{
#ifdef _WIN32
    if (_mkdir(path.c_str()) == 0 || errno == EEXIST) return 0;
#else
    if (mkdir(path.c_str(), 0755) == 0 || errno == EEXIST) return 0;
#endif
    return -1;
}

static std::string join_path(const std::string& a, const std::string& b)
{
    if (a.empty()) return b;
    if (a[a.size() - 1] == '/') return a + b;
    return a + "/" + b;
}

int sp_read_file(const std::string& path, std::vector<uint8_t>* out, size_t max_len)
{
    if (!out) return SETPROC_ERR_IO;
    out->clear();
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return SETPROC_ERR_IO;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return SETPROC_ERR_IO; }
    long sz = ftell(f);
    if (sz < 0 || (size_t)sz > max_len) { fclose(f); return SETPROC_ERR_IO; }
    rewind(f);
    out->resize((size_t)sz);
    if (sz > 0 && fread(&(*out)[0], 1, (size_t)sz, f) != (size_t)sz) {
        fclose(f);
        out->clear();
        return SETPROC_ERR_IO;
    }
    fclose(f);
    return SETPROC_OK;
}

static int write_file_direct(const std::string& path, const uint8_t* data, size_t len)
{
    FILE* f = fopen(path.c_str(), "wb");
    if (!f) return SETPROC_ERR_IO;
    if (len > 0 && fwrite(data, 1, len, f) != len) { fclose(f); return SETPROC_ERR_IO; }
    if (fclose(f) != 0) return SETPROC_ERR_IO;
    return SETPROC_OK;
}

int sp_write_file_atomic(const std::string& path, const uint8_t* data, size_t len)
{
    std::string tmp = path + ".tmp";
    int rc = write_file_direct(tmp, data, len);
    if (rc != SETPROC_OK) {
        remove(tmp.c_str());
        return rc;
    }
    if (rename(tmp.c_str(), path.c_str()) != 0) {
        // Windows rename fails if destination exists; replace explicitly.
        remove(path.c_str());
        if (rename(tmp.c_str(), path.c_str()) != 0) {
            remove(tmp.c_str());
            return SETPROC_ERR_IO;
        }
    }
    return SETPROC_OK;
}

static int backup_file(const std::string& src, const std::string& dst_dir, const char* name)
{
    std::vector<uint8_t> data;
    if (sp_read_file(src, &data, TROPHY_MAX_FILE) != SETPROC_OK)
        return SETPROC_ERR_BACKUP;
    return write_file_direct(join_path(dst_dir, name), data.empty() ? NULL : &data[0], data.size());
}

// Update an optional PFD entry only when the set's PFD actually lists it.
static int pfd_update_optional_file(std::vector<uint8_t>& pfd, const char* name,
                                    const std::vector<uint8_t>& data)
{
    int rc = pfd_update_file(&pfd[0], pfd.size(), name,
                             data.empty() ? NULL : &data[0], data.size());
    if (rc == PFD_OK || rc == PFD_ERR_NO_ENTRY)
        return SETPROC_OK;
    return SETPROC_ERR_CRYPTO;
}

// Verify a file's hash when the PFD lists it; absent entry is not an error.
static int pfd_verify_optional_file_hash(const std::vector<uint8_t>& pfd, const char* name,
                                         const std::vector<uint8_t>& data)
{
    int ok = 0;
    int rc = pfd_verify_file(&pfd[0], pfd.size(), name,
                             data.empty() ? NULL : &data[0], data.size(), &ok);
    if (rc == PFD_ERR_NO_ENTRY)
        return SETPROC_OK;
    if (rc != PFD_OK || !ok)
        return SETPROC_ERR_VERIFY;
    return SETPROC_OK;
}

// Decrypt TROPTRNS.DAT if it is protected; returns plaintext and a flag.
static int load_plain_trns(const std::vector<uint8_t>& pfd, const std::vector<uint8_t>& disk,
                           std::vector<uint8_t>* plain, bool* was_encrypted)
{
    if (trophy_is_plain_container(disk.empty() ? NULL : &disk[0], disk.size())) {
        *plain = disk;
        *was_encrypted = false;
        return SETPROC_OK;
    }
    long long logical = pfd_file_size(&pfd[0], pfd.size(), "TROPTRNS.DAT");
    if (logical <= 0 || (uint64_t)logical > TROPHY_MAX_FILE)
        return SETPROC_ERR_PFD;
    plain->resize((size_t)logical);
    size_t out_len = 0;
    int rc = pfd_decrypt_file(&pfd[0], pfd.size(), "TROPTRNS.DAT",
                              disk.empty() ? NULL : &disk[0], disk.size(),
                              &(*plain)[0], plain->size(), &out_len);
    if (rc != PFD_OK || out_len != (size_t)logical)
        return SETPROC_ERR_CRYPTO;
    *was_encrypted = true;
    return SETPROC_OK;
}

static uint64_t rec_offset_by_id(const std::vector<uint8_t>& data, uint32_t want_id)
{
    if (data.size() < 48) return 0;
    uint32_t count = ((uint32_t)data[8] << 24) | ((uint32_t)data[9] << 16) |
                     ((uint32_t)data[10] << 8) | data[11];
    if (count > 64 || 48u + (size_t)count * 32u > data.size()) return 0;
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t* p = &data[48 + i * 32];
        uint32_t id = ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3];
        if (id == want_id) {
            uint64_t off = 0;
            for (int k = 0; k < 8; k++) off = (off << 8) | p[16 + k];
            return off;
        }
    }
    return 0;
}

static uint32_t trns_slot_trophy_id(const std::vector<uint8_t>& data, uint64_t r4off, uint32_t slot_index)
{
    uint64_t p = r4off + 176ULL * (uint64_t)(slot_index + 1) + 16;
    if (p + 36 > data.size()) return 0xFFFFFFFFu;
    return ((uint32_t)data[p + 32] << 24) | ((uint32_t)data[p + 33] << 16) |
           ((uint32_t)data[p + 34] << 8) | data[p + 35];
}

int sp_inspect_set(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, TrophySetInfo* out)
{
    (void)now_us;
    if (!out) return SETPROC_ERR_IO;
    out->dir = dir;
    out->name = set_name;
    out->title.clear();
    out->npcommid.clear();
    out->total = 0;
    out->unlocked = 0;
    out->synced = 0;
    out->pending_new = 0;
    out->pfd_ok = false;
    out->pfd_verified = false;
    out->valid = false;
    out->error.clear();

    SP_LOG("[inspect] %s: read pfd", set_name.c_str());
    std::vector<uint8_t> pfd, conf, usr, trns;
    int rc = sp_read_file(join_path(dir, "PARAM.PFD"), &pfd, PFD_MAX_PFD_FILE * 16);
    SP_LOG("[inspect] %s: pfd rc=%d len=%u", set_name.c_str(), rc, (unsigned)pfd.size());
    if (rc != SETPROC_OK || pfd.size() > PFD_MAX_PFD_FILE) { out->error = "PARAM.PFD missing"; return SETPROC_ERR_PFD; }
    if (!pfd_valid(&pfd[0], pfd.size())) { out->error = "PARAM.PFD invalid"; return SETPROC_ERR_PFD; }
    out->pfd_ok = true;
    int top = 0, bottom = 0, entries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries) == PFD_OK &&
        top && bottom && entries)
        out->pfd_verified = true;

    SP_LOG("[inspect] %s: read conf/usr/trns", set_name.c_str());
    if (sp_read_file(join_path(dir, "TROPCONF.SFM"), &conf, TROPHY_MAX_FILE) != SETPROC_OK) {
        out->error = "TROPCONF.SFM missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPUSR.DAT"), &usr, TROPHY_MAX_FILE) != SETPROC_OK) {
        out->error = "TROPUSR.DAT missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPTRNS.DAT"), &trns, TROPHY_MAX_FILE) != SETPROC_OK) {
        out->error = "TROPTRNS.DAT missing";
        return SETPROC_ERR_IO;
    }
    SP_LOG("[inspect] %s: files conf=%u usr=%u trns=%u", set_name.c_str(),
           (unsigned)conf.size(), (unsigned)usr.size(), (unsigned)trns.size());

    TrophyConf c;
    rc = trophy_parse_conf(&conf[0], conf.size(), &c);
    if (rc != TROPHE_OK) { out->error = trophy_strerror(rc); return SETPROC_ERR_TROPHY; }
    out->title = c.title_name;
    out->npcommid = c.npcommid;
    out->total = (uint32_t)c.trophies.size();

    TrophyUsr u;
    rc = trophy_usr_read(&usr[0], usr.size(), out->total, &u);
    if (rc != TROPHE_OK) { out->error = trophy_strerror(rc); return SETPROC_ERR_TROPHY; }

    std::vector<uint8_t> plain_trns;
    bool enc = false;
    SP_LOG("[inspect] %s: decrypt trns", set_name.c_str());
    rc = load_plain_trns(pfd, trns, &plain_trns, &enc);
    SP_LOG("[inspect] %s: decrypt rc=%d enc=%d plain=%u", set_name.c_str(), rc, enc ? 1 : 0, (unsigned)plain_trns.size());
    if (rc != SETPROC_OK) { out->error = "TROPTRNS.DAT decrypt failed"; return rc; }
    TrophyTrns ti;
    rc = trophy_trns_parse(&plain_trns[0], plain_trns.size(), &ti);
    SP_LOG("[inspect] %s: trns parse rc=%d", set_name.c_str(), rc);
    if (rc != TROPHE_OK) { out->error = trophy_strerror(rc); return SETPROC_ERR_TROPHY; }

    std::vector<uint8_t> done(out->total, 0);
    for (uint32_t i = 0; i < out->total; i++) {
        if (u.entries[i].unlocked) {
            done[i] = 1;
            out->unlocked++;
            if (u.entries[i].synced) out->synced++;
        }
    }
    uint64_t r4off = rec_offset_by_id(plain_trns, 4);
    if (r4off == 0) { out->error = "TROPTRNS.DAT: no type4 record"; return SETPROC_ERR_TROPHY; }
    for (uint32_t j = 0; j < ti.used; j++) {
        uint32_t tid = trns_slot_trophy_id(plain_trns, r4off, j);
        if (tid < out->total) done[tid] = 1;
    }
    uint32_t pend = 0;
    for (uint32_t i = 0; i < out->total; i++)
        if (!done[i]) pend++;
    out->pending_new = pend;
    out->valid = true;
    return SETPROC_OK;
}

int sp_process_set_account(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, uint32_t backfill_days,
                   const std::string& account,
                   const std::string& backup_root,
                   TrophyUnlockReport* report, std::string* errdetail)
{
    if (errdetail) errdetail->clear();

    char acct[ACCT_ID_LEN + 1];
    acct[0] = '\0';
    const bool rebind = !account.empty();
    if (rebind && !acct_normalize(account.c_str(), acct)) {
        if (errdetail) *errdetail = "account invalid";
        return SETPROC_ERR_ARG;
    }

    std::vector<uint8_t> pfd, conf_data, usr, trns_disk;
    int rc = sp_read_file(join_path(dir, "PARAM.PFD"), &pfd, PFD_MAX_PFD_FILE * 16);
    if (rc != SETPROC_OK || pfd.size() > PFD_MAX_PFD_FILE) { if (errdetail) *errdetail = "PARAM.PFD missing"; return SETPROC_ERR_PFD; }
    if (!pfd_valid(&pfd[0], pfd.size())) { if (errdetail) *errdetail = "PARAM.PFD invalid"; return SETPROC_ERR_PFD; }
    if (sp_read_file(join_path(dir, "TROPCONF.SFM"), &conf_data, TROPHY_MAX_FILE) != SETPROC_OK) { if (errdetail) *errdetail = "TROPCONF.SFM missing"; return SETPROC_ERR_IO; }
    if (sp_read_file(join_path(dir, "TROPUSR.DAT"), &usr, TROPHY_MAX_FILE) != SETPROC_OK) { if (errdetail) *errdetail = "TROPUSR.DAT missing"; return SETPROC_ERR_IO; }
    if (sp_read_file(join_path(dir, "TROPTRNS.DAT"), &trns_disk, TROPHY_MAX_FILE) != SETPROC_OK) { if (errdetail) *errdetail = "TROPTRNS.DAT missing"; return SETPROC_ERR_IO; }

    TrophyConf c;
    rc = trophy_parse_conf(&conf_data[0], conf_data.size(), &c);
    if (rc != TROPHE_OK) { if (errdetail) *errdetail = trophy_strerror(rc); return SETPROC_ERR_TROPHY; }

    std::vector<uint8_t> trns_plain;
    bool enc = false;
    rc = load_plain_trns(pfd, trns_disk, &trns_plain, &enc);
    if (rc != SETPROC_OK) { if (errdetail) *errdetail = "TROPTRNS.DAT decrypt failed"; return rc; }

    TrophyUnlockReport local_rep;
    if (!report) report = &local_rep;

    std::vector<uint8_t> new_usr, new_trns;
    rc = trophy_unlock_set(&usr[0], usr.size(), &trns_plain[0], trns_plain.size(),
                           c, now_us, backfill_days, &new_usr, &new_trns, report);
    if (rc != TROPHE_OK) { if (errdetail) *errdetail = trophy_strerror(rc); return SETPROC_ERR_TROPHY; }

    std::vector<uint8_t> sfo_data;
    bool has_sfo = (sp_read_file(join_path(dir, "PARAM.SFO"), &sfo_data, TROPHY_MAX_FILE) == SETPROC_OK);
    report->resigned = 0;

    // Account rebind: patch TROPUSR.DAT and PARAM.SFO ACCOUNTID to the
    // xRegistry-resolved account so the console accepts the set as this user's.
    bool acct_changed_usr = false, acct_changed_sfo = false, acct_changed_trns = false;
    if (rebind) {
        if (!has_sfo) { if (errdetail) *errdetail = "PARAM.SFO missing"; return SETPROC_ERR_IO; }
        TrophyUsr u0;
        int urc = trophy_usr_read(&usr[0], usr.size(), (uint32_t)c.trophies.size(), &u0);
        if (urc != TROPHE_OK) { if (errdetail) *errdetail = trophy_strerror(urc); return SETPROC_ERR_TROPHY; }
        acct_changed_usr = !u0.has_account || memcmp(u0.account, acct, 16) != 0;
        char cur_trns[ACCT_ID_LEN + 1];
        int trc = trophy_trns_get_account(&trns_plain[0], trns_plain.size(), cur_trns);
        acct_changed_trns = (trc != TROPHE_OK) || memcmp(cur_trns, acct, 16) != 0;
        int prc = trophy_trns_set_account(&new_trns[0], new_trns.size(), acct);
        if (prc != TROPHE_OK) { if (errdetail) *errdetail = trophy_strerror(prc); return SETPROC_ERR_TROPHY; }
        prc = trophy_usr_set_account(&new_usr[0], new_usr.size(), acct);
        if (prc != TROPHE_OK) { if (errdetail) *errdetail = trophy_strerror(prc); return SETPROC_ERR_TROPHY; }
        char cur[ACCT_ID_LEN + 1];
        int grc = sfo_get_trophy_account(&sfo_data[0], sfo_data.size(), cur);
        acct_changed_sfo = (grc != SFO_OK) || memcmp(cur, acct, 16) != 0;
        prc = sfo_patch_trophy_account(&sfo_data[0], sfo_data.size(), acct);
        if (prc != SFO_OK) {
            if (errdetail) *errdetail = (prc == SFO_ERR_FIELD) ? "PARAM.SFO ACCOUNTID missing" : "PARAM.SFO invalid";
            return SETPROC_ERR_TROPHY;
        }
    }

    // Backup before touching anything.
    if (!backup_root.empty()) {
        if (make_dir(backup_root) != 0) { if (errdetail) *errdetail = "backup dir create failed"; return SETPROC_ERR_BACKUP; }
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%llu", (unsigned long long)now_us);
        std::string bdir = join_path(backup_root, set_name + "_" + stamp);
        if (make_dir(bdir) != 0) { if (errdetail) *errdetail = "backup set dir create failed"; return SETPROC_ERR_BACKUP; }
        bool bak_ok =
            backup_file(join_path(dir, "PARAM.PFD"), bdir, "PARAM.PFD") == SETPROC_OK &&
            backup_file(join_path(dir, "TROPCONF.SFM"), bdir, "TROPCONF.SFM") == SETPROC_OK &&
            backup_file(join_path(dir, "TROPUSR.DAT"), bdir, "TROPUSR.DAT") == SETPROC_OK &&
            backup_file(join_path(dir, "TROPTRNS.DAT"), bdir, "TROPTRNS.DAT") == SETPROC_OK;
        if (bak_ok && has_sfo)
            bak_ok = backup_file(join_path(dir, "PARAM.SFO"), bdir, "PARAM.SFO") == SETPROC_OK;
        if (!bak_ok) {
            if (errdetail) *errdetail = "backup file copy failed";
            return SETPROC_ERR_BACKUP;
        }
    }

    const bool unlock_changed = report->changed != 0;
    const bool usr_changed = unlock_changed || acct_changed_usr;
    // A TROPTRNS.DAT stored as plaintext cannot be uploaded: always re-encrypt.
    const bool trns_changed = unlock_changed || acct_changed_trns || !enc;
    const bool changed = unlock_changed || acct_changed_usr || acct_changed_sfo || acct_changed_trns || !enc;

    if (changed) {
        // Build new TROPTRNS on-disk bytes when unlock data or account changed.
        // Always encrypt, even when the incoming file was plaintext.
        std::vector<uint8_t> trns_out;
        if (trns_changed) {
            size_t aligned = pfd_align16(new_trns.size());
            trns_out.resize(aligned);
            size_t out_len = 0;
            rc = pfd_encrypt_file(&pfd[0], pfd.size(), "TROPTRNS.DAT",
                                  &new_trns[0], new_trns.size(),
                                  &trns_out[0], trns_out.size(), &out_len);
            if (rc != PFD_OK || out_len != aligned) {
                if (errdetail) *errdetail = pfd_strerror(rc);
                return SETPROC_ERR_CRYPTO;
            }
        } else {
            trns_out = trns_disk;
        }

        if (usr_changed) {
            rc = pfd_update_file(&pfd[0], pfd.size(), "TROPUSR.DAT", &new_usr[0], new_usr.size());
            if (rc != PFD_OK) {
                if (errdetail) *errdetail = pfd_strerror(rc);
                return SETPROC_ERR_CRYPTO;
            }
        }

        // Refresh optional entries (TROPCONF.SFM / PARAM.SFO) so console IDPS
        // and uid hash bindings stay consistent with the rewritten PFD.
        rc = pfd_update_optional_file(pfd, "TROPCONF.SFM", conf_data);
        if (rc != SETPROC_OK) {
            if (errdetail) *errdetail = "TROPCONF.SFM hash update failed";
            return SETPROC_ERR_CRYPTO;
        }
        if (has_sfo) {
            rc = pfd_update_optional_file(pfd, "PARAM.SFO", sfo_data);
            if (rc != SETPROC_OK) {
                if (errdetail) *errdetail = "PARAM.SFO hash update failed";
                return SETPROC_ERR_CRYPTO;
            }
        }

        // Verify intended writes before replacing the originals.
        int ptop = 0, pbottom = 0, pentries = 0;
        if (pfd_verify_structure(&pfd[0], pfd.size(), &ptop, &pbottom, &pentries) != PFD_OK ||
            !ptop || !pbottom || !pentries) {
            if (errdetail) *errdetail = "PARAM.PFD resign verify failed";
            return SETPROC_ERR_VERIFY;
        }
        int ok_usr = 0, ok_trns = 0;
        if (pfd_verify_file(&pfd[0], pfd.size(), "TROPUSR.DAT", &new_usr[0], new_usr.size(), &ok_usr) != PFD_OK || !ok_usr ||
            pfd_verify_file(&pfd[0], pfd.size(), "TROPTRNS.DAT", &trns_out[0], trns_out.size(), &ok_trns) != PFD_OK || !ok_trns) {
            if (errdetail) *errdetail = "file hash verify failed";
            return SETPROC_ERR_VERIFY;
        }
        if (pfd_verify_optional_file_hash(pfd, "TROPCONF.SFM", conf_data) != SETPROC_OK ||
            (has_sfo && pfd_verify_optional_file_hash(pfd, "PARAM.SFO", sfo_data) != SETPROC_OK)) {
            if (errdetail) *errdetail = "optional file hash verify failed";
            return SETPROC_ERR_VERIFY;
        }

        // Write order: data files first, PARAM.PFD last so a failure before
        // the PFD lands leaves mismatch visible rather than a falsely-signed set.
        if (trns_changed &&
            sp_write_file_atomic(join_path(dir, "TROPTRNS.DAT"), &trns_out[0], trns_out.size()) != SETPROC_OK) {
            if (errdetail) *errdetail = "write failed";
            return SETPROC_ERR_IO;
        }
        if (usr_changed &&
            sp_write_file_atomic(join_path(dir, "TROPUSR.DAT"), &new_usr[0], new_usr.size()) != SETPROC_OK) {
            if (errdetail) *errdetail = "write failed";
            return SETPROC_ERR_IO;
        }
        if (acct_changed_sfo &&
            sp_write_file_atomic(join_path(dir, "PARAM.SFO"), &sfo_data[0], sfo_data.size()) != SETPROC_OK) {
            if (errdetail) *errdetail = "write failed";
            return SETPROC_ERR_IO;
        }
        if (sp_write_file_atomic(join_path(dir, "PARAM.PFD"), &pfd[0], pfd.size()) != SETPROC_OK) {
            if (errdetail) *errdetail = "write failed";
            return SETPROC_ERR_IO;
        }
        report->resigned = 1;
        return SETPROC_OK;
    }

    // Resign-only path: all trophies are already unlocked and account already
    // matches. Do not rewrite TROPUSR.DAT or TROPTRNS.DAT; refresh TROPCONF.SFM
    // / PARAM.SFO hashes when the PFD lists them, then re-sign PARAM.PFD.
    rc = pfd_update_optional_file(pfd, "TROPCONF.SFM", conf_data);
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPCONF.SFM hash update failed";
        return SETPROC_ERR_CRYPTO;
    }
    if (has_sfo) {
        rc = pfd_update_optional_file(pfd, "PARAM.SFO", sfo_data);
        if (rc != SETPROC_OK) {
            if (errdetail) *errdetail = "PARAM.SFO hash update failed";
            return SETPROC_ERR_CRYPTO;
        }
    }

    int ptop = 0, pbottom = 0, pentries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &ptop, &pbottom, &pentries) != PFD_OK ||
        !ptop || !pbottom || !pentries) {
        if (errdetail) *errdetail = "PARAM.PFD resign verify failed";
        return SETPROC_ERR_VERIFY;
    }
    int ok_usr = 0, ok_trns = 0;
    if (pfd_verify_file(&pfd[0], pfd.size(), "TROPUSR.DAT", &usr[0], usr.size(), &ok_usr) != PFD_OK || !ok_usr ||
        pfd_verify_file(&pfd[0], pfd.size(), "TROPTRNS.DAT", &trns_disk[0], trns_disk.size(), &ok_trns) != PFD_OK || !ok_trns) {
        if (errdetail) *errdetail = "file hash verify failed";
        return SETPROC_ERR_VERIFY;
    }

    if (sp_write_file_atomic(join_path(dir, "PARAM.PFD"), &pfd[0], pfd.size()) != SETPROC_OK) {
        if (errdetail) *errdetail = "write failed";
        return SETPROC_ERR_IO;
    }
    report->resigned = 1;
    return SETPROC_OK;
}

int sp_process_set(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, uint32_t backfill_days,
                   const std::string& backup_root,
                   TrophyUnlockReport* report, std::string* errdetail)
{
    return sp_process_set_account(dir, set_name, now_us, backfill_days,
                                  std::string(), backup_root, report, errdetail);
}

// ---------------------------------------------------------------------------
// Set verification and bounded deletion
// ---------------------------------------------------------------------------

static bool sp_valid_npwr_name(const std::string& n)
{
    if (n.size() < 9 || n.size() > 40) return false;
    if (n.compare(0, 4, "NPWR") != 0) return false;
    for (size_t i = 0; i < n.size(); i++) {
        char c = n[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '_'))
            return false;
    }
    return true;
}

static bool sp_valid_set_path(const std::string& dir, const std::string& set_name)
{
    if (!sp_valid_npwr_name(set_name)) return false;
    if (dir.empty() || dir.find("..") != std::string::npos) return false;
    size_t n = set_name.size();
    if (dir.size() <= n + 1) return false;
    if (dir.compare(dir.size() - n, n, set_name) != 0) return false;
    if (dir[dir.size() - n - 1] != '/') return false;
    return true;
}

static int sp_lstat_path(const std::string& p, struct stat* st)
{
#ifdef _WIN32
    return stat(p.c_str(), st);
#elif defined(__PPU__)
    // PSL1GHT newlib exposes stat() only; symlink checks are host-side.
    return stat(p.c_str(), st);
#else
    return lstat(p.c_str(), st);
#endif
}

int sp_verify_set(const std::string& dir, const std::string& set_name,
                  const std::string& expected_account, std::string* errdetail)
{
    if (errdetail) errdetail->clear();
    if (!sp_valid_set_path(dir, set_name)) {
        if (errdetail) *errdetail = "unsafe set path/name";
        return SETPROC_ERR_ARG;
    }
    if (expected_account.size() != 16) {
        if (errdetail) *errdetail = "expected account invalid";
        return SETPROC_ERR_ARG;
    }
    char exp_acct[17];
    for (size_t i = 0; i < 16; i++) {
        char c = expected_account[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            if (errdetail) *errdetail = "expected account invalid";
            return SETPROC_ERR_ARG;
        }
        exp_acct[i] = c;
    }
    exp_acct[16] = '\0';

    std::vector<uint8_t> pfd, sfo, conf, usr, trns;
    int rc = sp_read_file(join_path(dir, "PARAM.PFD"), &pfd, PFD_MAX_PFD_FILE * 16);
    if (rc != SETPROC_OK || pfd.size() > PFD_MAX_PFD_FILE) {
        if (errdetail) *errdetail = "PARAM.PFD missing";
        return SETPROC_ERR_PFD;
    }
    if (!pfd_valid(&pfd[0], pfd.size())) {
        if (errdetail) *errdetail = "PARAM.PFD invalid";
        return SETPROC_ERR_PFD;
    }
    int top = 0, bottom = 0, entries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries) != PFD_OK ||
        !top || !bottom || !entries) {
        if (errdetail) *errdetail = "PARAM.PFD signature mismatch";
        return SETPROC_ERR_VERIFY;
    }
    if (sp_read_file(join_path(dir, "PARAM.SFO"), &sfo, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "PARAM.SFO missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPCONF.SFM"), &conf, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPCONF.SFM missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPUSR.DAT"), &usr, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPUSR.DAT missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPTRNS.DAT"), &trns, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPTRNS.DAT missing";
        return SETPROC_ERR_IO;
    }

    // PFD recorded sizes must match on-disk files (TROPTRNS is aligned when
    // protected). Missing entry fails closed here: all four must be listed.
    {
        struct { const char* name; const std::vector<uint8_t>* data; bool aligned; } files[4] = {
            { "PARAM.SFO", &sfo, false },
            { "TROPCONF.SFM", &conf, false },
            { "TROPUSR.DAT", &usr, false },
            { "TROPTRNS.DAT", &trns, true },
        };
        for (int i = 0; i < 4; i++) {
            long long logical = pfd_file_size(&pfd[0], pfd.size(), files[i].name);
            if (logical < 0 || (uint64_t)logical > TROPHY_MAX_FILE) {
                if (errdetail) *errdetail = std::string(files[i].name) + " not in PARAM.PFD";
                return SETPROC_ERR_VERIFY;
            }
            size_t want = (size_t)logical;
            if (files[i].aligned && !trophy_is_plain_container(
                    files[i].data->empty() ? NULL : &(*files[i].data)[0],
                    files[i].data->size()))
                want = pfd_align16(want);
            if (files[i].data->size() != want) {
                if (errdetail) *errdetail = std::string(files[i].name) + " size mismatch";
                return SETPROC_ERR_VERIFY;
            }
        }
    }

    // TROPTRNS.DAT must be encrypted on disk; a plaintext container is a
    // half-edited leftover that the console sync rejects (80030C25).
    if (trophy_is_plain_container(&trns[0], trns.size())) {
        if (errdetail) *errdetail = "TROPTRNS.DAT not encrypted";
        return SETPROC_ERR_VERIFY;
    }

    // Hash checks (PARAM.SFO includes console IDPS/uid bindings when set).
    {
        struct { const char* name; const std::vector<uint8_t>* data; } files[4] = {
            { "PARAM.SFO", &sfo },
            { "TROPCONF.SFM", &conf },
            { "TROPUSR.DAT", &usr },
            { "TROPTRNS.DAT", &trns },
        };
        for (int i = 0; i < 4; i++) {
            int ok = 0;
            rc = pfd_verify_file(&pfd[0], pfd.size(), files[i].name,
                                 files[i].data->empty() ? NULL : &(*files[i].data)[0],
                                 files[i].data->size(), &ok);
            if (rc != PFD_OK || !ok) {
                if (errdetail) *errdetail = std::string(files[i].name) + " hash mismatch";
                return SETPROC_ERR_VERIFY;
            }
        }
    }

    if (sfo_valid(&sfo[0], sfo.size()) != SFO_OK) {
        if (errdetail) *errdetail = "PARAM.SFO invalid";
        return SETPROC_ERR_TROPHY;
    }

    TrophyConf c;
    rc = trophy_parse_conf(&conf[0], conf.size(), &c);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }
    uint32_t n = (uint32_t)c.trophies.size();
    if (n == 0 || n > TROPHY_MAX_COUNT) {
        if (errdetail) *errdetail = "TROPCONF trophy count invalid";
        return SETPROC_ERR_TROPHY;
    }

    TrophyUsr st;
    rc = trophy_usr_read(&usr[0], usr.size(), n, &st);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }
    if (!st.has_account || memcmp(st.account, exp_acct, 16) != 0) {
        if (errdetail) *errdetail = "TROPUSR account mismatch";
        return SETPROC_ERR_VERIFY;
    }

    std::vector<uint8_t> plain;
    bool enc = false;
    rc = load_plain_trns(pfd, trns, &plain, &enc);
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPTRNS.DAT decrypt failed";
        return rc;
    }
    {
        char trns_acct[ACCT_ID_LEN + 1];
        if (trophy_trns_get_account(&plain[0], plain.size(), trns_acct) != TROPHE_OK ||
            memcmp(trns_acct, exp_acct, 16) != 0) {
            if (errdetail) *errdetail = "TROPTRNS account mismatch";
            return SETPROC_ERR_VERIFY;
        }
    }
    TrophyTrns ti;
    rc = trophy_trns_parse(&plain[0], plain.size(), &ti);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }
    return SETPROC_OK;
}

int sp_rebind_set(const std::string& dir, const std::string& set_name,
                  const std::string& account, const std::string& backup_root,
                  std::string* errdetail)
{
    if (errdetail) errdetail->clear();
    if (!sp_valid_set_path(dir, set_name)) {
        if (errdetail) *errdetail = "unsafe set path/name";
        return SETPROC_ERR_ARG;
    }
    char acct[ACCT_ID_LEN + 1];
    if (!acct_normalize(account.c_str(), acct)) {
        if (errdetail) *errdetail = "account invalid";
        return SETPROC_ERR_ARG;
    }

    std::vector<uint8_t> pfd, sfo, conf, usr, trns;
    int rc = sp_read_file(join_path(dir, "PARAM.PFD"), &pfd, PFD_MAX_PFD_FILE * 16);
    if (rc != SETPROC_OK || pfd.size() > PFD_MAX_PFD_FILE) {
        if (errdetail) *errdetail = "PARAM.PFD missing";
        return SETPROC_ERR_PFD;
    }
    if (!pfd_valid(&pfd[0], pfd.size())) {
        if (errdetail) *errdetail = "PARAM.PFD invalid";
        return SETPROC_ERR_PFD;
    }
    int top = 0, bottom = 0, entries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries) != PFD_OK ||
        !top || !bottom || !entries) {
        if (errdetail) *errdetail = "PARAM.PFD signature mismatch";
        return SETPROC_ERR_VERIFY;
    }
    if (sp_read_file(join_path(dir, "PARAM.SFO"), &sfo, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "PARAM.SFO missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPCONF.SFM"), &conf, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPCONF.SFM missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPUSR.DAT"), &usr, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPUSR.DAT missing";
        return SETPROC_ERR_IO;
    }
    if (sp_read_file(join_path(dir, "TROPTRNS.DAT"), &trns, TROPHY_MAX_FILE) != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPTRNS.DAT missing";
        return SETPROC_ERR_IO;
    }
    if (sfo_valid(&sfo[0], sfo.size()) != SFO_OK) {
        if (errdetail) *errdetail = "PARAM.SFO invalid";
        return SETPROC_ERR_TROPHY;
    }
    TrophyConf c;
    rc = trophy_parse_conf(&conf[0], conf.size(), &c);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }
    uint32_t n = (uint32_t)c.trophies.size();
    if (n == 0 || n > TROPHY_MAX_COUNT) {
        if (errdetail) *errdetail = "TROPCONF trophy count invalid";
        return SETPROC_ERR_TROPHY;
    }
    TrophyUsr u0;
    rc = trophy_usr_read(&usr[0], usr.size(), n, &u0);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }

    bool usr_match = u0.has_account && memcmp(u0.account, acct, 16) == 0;
    char cur_sfo[ACCT_ID_LEN + 1];
    int grc = sfo_get_trophy_account(&sfo[0], sfo.size(), cur_sfo);
    bool sfo_match = (grc == SFO_OK) && memcmp(cur_sfo, acct, 16) == 0;
    std::vector<uint8_t> trns_plain;
    bool trns_enc = false;
    rc = load_plain_trns(pfd, trns, &trns_plain, &trns_enc);
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPTRNS.DAT decrypt failed";
        return rc;
    }
    char cur_trns[ACCT_ID_LEN + 1];
    int trc = trophy_trns_get_account(&trns_plain[0], trns_plain.size(), cur_trns);
    bool trns_match = (trc == TROPHE_OK) && memcmp(cur_trns, acct, 16) == 0;

    const bool trns_was_plain = !trns_enc;
    // Already bound and encrypted: just verify, touch nothing.
    if (usr_match && sfo_match && trns_match && !trns_was_plain)
        return sp_verify_set(dir, set_name, acct, errdetail);

    // Backup all five files before modifying any of them.
    if (!backup_root.empty()) {
        if (make_dir(backup_root) != 0) {
            if (errdetail) *errdetail = "backup dir create failed";
            return SETPROC_ERR_BACKUP;
        }
        uint64_t now_us = trophy_now_us();
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%llu", (unsigned long long)now_us);
        std::string bdir = join_path(backup_root, set_name + "_" + stamp);
        if (make_dir(bdir) != 0) {
            if (errdetail) *errdetail = "backup set dir create failed";
            return SETPROC_ERR_BACKUP;
        }
        if (backup_file(join_path(dir, "PARAM.PFD"), bdir, "PARAM.PFD") != SETPROC_OK ||
            backup_file(join_path(dir, "PARAM.SFO"), bdir, "PARAM.SFO") != SETPROC_OK ||
            backup_file(join_path(dir, "TROPCONF.SFM"), bdir, "TROPCONF.SFM") != SETPROC_OK ||
            backup_file(join_path(dir, "TROPUSR.DAT"), bdir, "TROPUSR.DAT") != SETPROC_OK ||
            backup_file(join_path(dir, "TROPTRNS.DAT"), bdir, "TROPTRNS.DAT") != SETPROC_OK) {
            if (errdetail) *errdetail = "backup file copy failed";
            return SETPROC_ERR_BACKUP;
        }
    }

    // Patch account IDs.
    rc = trophy_usr_set_account(&usr[0], usr.size(), acct);
    if (rc != TROPHE_OK) {
        if (errdetail) *errdetail = trophy_strerror(rc);
        return SETPROC_ERR_TROPHY;
    }
    rc = sfo_patch_trophy_account(&sfo[0], sfo.size(), acct);
    if (rc != SFO_OK) {
        if (errdetail) *errdetail = (rc == SFO_ERR_FIELD) ? "PARAM.SFO ACCOUNTID missing" : "PARAM.SFO invalid";
        return SETPROC_ERR_TROPHY;
    }
    if (!trns_match) {
        rc = trophy_trns_set_account(&trns_plain[0], trns_plain.size(), acct);
        if (rc != TROPHE_OK) {
            if (errdetail) *errdetail = trophy_strerror(rc);
            return SETPROC_ERR_TROPHY;
        }
    }
    const bool trns_rewrite = !trns_match || trns_was_plain;

    // Refresh hashes and re-sign PARAM.PFD for TROPUSR + PARAM.SFO (+ TROPTRNS).
    rc = pfd_update_file(&pfd[0], pfd.size(), "TROPUSR.DAT", &usr[0], usr.size());
    if (rc != PFD_OK) {
        if (errdetail) *errdetail = pfd_strerror(rc);
        return SETPROC_ERR_CRYPTO;
    }
    rc = pfd_update_optional_file(pfd, "PARAM.SFO", sfo);
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "PARAM.SFO hash update failed";
        return SETPROC_ERR_CRYPTO;
    }
    std::vector<uint8_t> trns_out;
    if (trns_rewrite) {
        size_t aligned = pfd_align16(trns_plain.size());
        trns_out.resize(aligned);
        size_t out_len = 0;
        rc = pfd_encrypt_file(&pfd[0], pfd.size(), "TROPTRNS.DAT",
                              &trns_plain[0], trns_plain.size(),
                              &trns_out[0], trns_out.size(), &out_len);
        if (rc != PFD_OK || out_len != aligned) {
            if (errdetail) *errdetail = pfd_strerror(rc);
            return SETPROC_ERR_CRYPTO;
        }
    } else {
        trns_out = trns;
    }

    // Verify the signed PFD and all four file hashes before writing.
    int ptop = 0, pbottom = 0, pentries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &ptop, &pbottom, &pentries) != PFD_OK ||
        !ptop || !pbottom || !pentries) {
        if (errdetail) *errdetail = "PARAM.PFD resign verify failed";
        return SETPROC_ERR_VERIFY;
    }
    {
        struct { const char* name; const std::vector<uint8_t>* data; } files[4] = {
            { "PARAM.SFO", &sfo },
            { "TROPCONF.SFM", &conf },
            { "TROPUSR.DAT", &usr },
            { "TROPTRNS.DAT", &trns_out },
        };
        for (int i = 0; i < 4; i++) {
            int ok = 0;
            rc = pfd_verify_file(&pfd[0], pfd.size(), files[i].name,
                                 files[i].data->empty() ? NULL : &(*files[i].data)[0],
                                 files[i].data->size(), &ok);
            if (rc != PFD_OK || !ok) {
                if (errdetail) *errdetail = std::string(files[i].name) + " hash mismatch";
                return SETPROC_ERR_VERIFY;
            }
        }
    }

    // Write data files first, PARAM.PFD last.
    if ((trns_rewrite && sp_write_file_atomic(join_path(dir, "TROPTRNS.DAT"), &trns_out[0], trns_out.size()) != SETPROC_OK) ||
        sp_write_file_atomic(join_path(dir, "TROPUSR.DAT"), &usr[0], usr.size()) != SETPROC_OK ||
        sp_write_file_atomic(join_path(dir, "PARAM.SFO"), &sfo[0], sfo.size()) != SETPROC_OK ||
        sp_write_file_atomic(join_path(dir, "PARAM.PFD"), &pfd[0], pfd.size()) != SETPROC_OK) {
        if (errdetail) *errdetail = "write failed";
        return SETPROC_ERR_IO;
    }

    return sp_verify_set(dir, set_name, acct, errdetail);
}

// ---------------------------------------------------------------------------
// _TROPSYS_ index rebuild
// ---------------------------------------------------------------------------

static uint32_t be32_at(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t be64_at(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v = (v << 8) | p[i];
    return v;
}

static void put_be32_at(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

struct TropsySet {
    std::string name;
    uint8_t sig[16];
};

static bool name_greater(const std::string& a, const std::string& b) { return a > b; }

int sp_rebuild_tropsy(const std::string& trophy_root, const std::string& backup_root,
                      bool* changed, uint32_t* set_count, std::string* errdetail)
{
    if (changed) *changed = false;
    if (set_count) *set_count = 0;
    if (errdetail) errdetail->clear();
    if (trophy_root.empty() || trophy_root.find("..") != std::string::npos) {
        if (errdetail) *errdetail = "invalid trophy root";
        return SETPROC_ERR_ARG;
    }

    const std::string sysdir = join_path(trophy_root, "_TROPSYS_");
    const std::string pfd_path = join_path(sysdir, "PARAM.PFD");
    const std::string sys_path = join_path(sysdir, "TROPSYS.DAT");

    std::vector<uint8_t> pfd, old_disk;
    int rc = sp_read_file(pfd_path, &pfd, PFD_MAX_PFD_FILE * 16);
    if (rc != SETPROC_OK || pfd.size() > PFD_MAX_PFD_FILE) {
        if (errdetail) *errdetail = "TROPSYS PARAM.PFD missing";
        return SETPROC_ERR_PFD;
    }
    if (!pfd_valid(&pfd[0], pfd.size())) {
        if (errdetail) *errdetail = "TROPSYS PARAM.PFD invalid";
        return SETPROC_ERR_PFD;
    }
    int top = 0, bottom = 0, entries_ok = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries_ok) != PFD_OK ||
        !top || !bottom || !entries_ok) {
        if (errdetail) *errdetail = "TROPSYS PARAM.PFD signature mismatch";
        return SETPROC_ERR_VERIFY;
    }
    rc = sp_read_file(sys_path, &old_disk, TROPHY_MAX_FILE);
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "TROPSYS.DAT missing";
        return SETPROC_ERR_IO;
    }
    {
        int ok = 0;
        if (pfd_verify_file(&pfd[0], pfd.size(), "TROPSYS.DAT",
                            &old_disk[0], old_disk.size(), &ok) != PFD_OK || !ok) {
            if (errdetail) *errdetail = "TROPSYS.DAT hash mismatch";
            return SETPROC_ERR_VERIFY;
        }
    }
    long long logical = pfd_file_size(&pfd[0], pfd.size(), "TROPSYS.DAT");
    if (logical <= 0 || (uint64_t)logical > TROPHY_MAX_FILE) {
        if (errdetail) *errdetail = "TROPSYS.DAT size invalid";
        return SETPROC_ERR_PFD;
    }
    std::vector<uint8_t> old_plain((size_t)logical);
    size_t dec_len = 0;
    rc = pfd_decrypt_file(&pfd[0], pfd.size(), "TROPSYS.DAT",
                          &old_disk[0], old_disk.size(),
                          &old_plain[0], old_plain.size(), &dec_len);
    if (rc != PFD_OK || dec_len != old_plain.size()) {
        if (errdetail) *errdetail = "TROPSYS.DAT decrypt failed";
        return SETPROC_ERR_CRYPTO;
    }

    // Validate the container and locate the entry table (record id 256).
    if (old_plain.size() < 0xB0 ||
        be32_at(&old_plain[0]) != 0x818F54ADu ||
        be32_at(&old_plain[4]) != 0x00010000u ||
        be32_at(&old_plain[8]) != 4u) {
        if (errdetail) *errdetail = "TROPSYS.DAT layout invalid";
        return SETPROC_ERR_TROPHY;
    }
    size_t rec256_off = 0;
    uint32_t old_used = 0;
    uint64_t entry_off = 0;
    bool have1 = false, have2 = false, have3 = false;
    for (int i = 0; i < 4; i++) {
        const uint8_t* e = &old_plain[0x30 + (size_t)i * 32];
        uint32_t id = be32_at(e);
        if (id == 256) {
            rec256_off = 0x30 + (size_t)i * 32;
            old_used = be32_at(e + 12);
            entry_off = be64_at(e + 16);
        } else if (id == 1) have1 = true;
        else if (id == 2) have2 = true;
        else if (id == 3) have3 = true;
    }
    if (rec256_off == 0 || !have1 || !have2 || !have3) {
        if (errdetail) *errdetail = "TROPSYS.DAT record table invalid";
        return SETPROC_ERR_TROPHY;
    }
    if (old_used > 1024 || entry_off < 0xB0 || entry_off > old_plain.size() ||
        (uint64_t)old_used * 96ULL != (uint64_t)old_plain.size() - entry_off) {
        if (errdetail) *errdetail = "TROPSYS.DAT entry table invalid";
        return SETPROC_ERR_TROPHY;
    }
    for (uint32_t i = 0; i < old_used; i++) {
        const uint8_t* e = &old_plain[(size_t)entry_off + (size_t)i * 96];
        if (be32_at(e) != 0x100u || be32_at(e + 4) != 0x50u) {
            if (errdetail) *errdetail = "TROPSYS.DAT entry chunk invalid";
            return SETPROC_ERR_TROPHY;
        }
    }

    // Collect the NPWR* set folders currently present.
    std::vector<TropsySet> sets;
    DIR* d = opendir(trophy_root.c_str());
    if (!d) {
        if (errdetail) *errdetail = "trophy root open failed";
        return SETPROC_ERR_IO;
    }
    struct dirent* de;
    size_t budget = 0;
    while ((de = readdir(d)) != NULL) {
        if (++budget > 8192) break;
        std::string nm(de->d_name);
        if (!sp_valid_npwr_name(nm)) continue;
        std::string dir = join_path(trophy_root, nm);
        struct stat st;
        if (sp_lstat_path(dir, &st) != 0 || !S_ISDIR(st.st_mode)) continue;
#if !defined(_WIN32) && !defined(__PPU__)
        if (S_ISLNK(st.st_mode)) continue;
#endif
        std::vector<uint8_t> usr;
        if (sp_read_file(join_path(dir, "TROPUSR.DAT"), &usr, TROPHY_MAX_FILE) != SETPROC_OK) {
            SP_LOG("[tropsy] skip %s: TROPUSR unreadable", nm.c_str());
            continue;
        }
        TropsySet ts;
        ts.name = nm;
        if (trophy_usr_get_sig(&usr[0], usr.size(), ts.sig) != TROPHE_OK) {
            SP_LOG("[tropsy] skip %s: TROPUSR signature unreadable", nm.c_str());
            continue;
        }
        sets.push_back(ts);
        if (sets.size() > 1024) {
            closedir(d);
            if (errdetail) *errdetail = "too many trophy sets";
            return SETPROC_ERR_VERIFY;
        }
    }
    closedir(d);
    if (sets.empty()) {
        if (errdetail) *errdetail = "no valid trophy sets to index";
        return SETPROC_ERR_TROPHY;
    }
    // Deterministic order by set folder name.
    for (size_t i = 1; i < sets.size(); i++) {
        TropsySet key = sets[i];
        size_t j = i;
        while (j > 0 && name_greater(sets[j - 1].name, key.name)) {
            sets[j] = sets[j - 1];
            j--;
        }
        sets[j] = key;
    }

    uint8_t mid[16];
    memset(mid, 0, sizeof(mid));
    mid[0] = 1;
    if (old_used > 0)
        memcpy(mid, &old_plain[(size_t)entry_off + 32], 16);

    std::vector<uint8_t> new_plain(old_plain.begin(), old_plain.begin() + (size_t)entry_off);
    put_be32_at(&new_plain[rec256_off + 12], (uint32_t)sets.size());
    new_plain.reserve((size_t)entry_off + sets.size() * 96);
    for (size_t i = 0; i < sets.size(); i++) {
        size_t base = new_plain.size();
        new_plain.resize(base + 96, 0);
        uint8_t* e = &new_plain[base];
        put_be32_at(e, 0x100u);
        put_be32_at(e + 4, 0x50u);
        put_be32_at(e + 8, (uint32_t)i);
        memcpy(e + 16, sets[i].name.c_str(),
               sets[i].name.size() > 16 ? 16 : sets[i].name.size());
        memcpy(e + 32, mid, 16);
        memcpy(e + 48, sets[i].sig, 16);
    }

    if (set_count) *set_count = (uint32_t)sets.size();
    if (new_plain == old_plain) {
        SP_LOG("[tropsy] index already current: %u sets", (unsigned)sets.size());
        return SETPROC_OK;
    }

    std::vector<uint8_t> new_disk(pfd_align16(new_plain.size()));
    size_t enc_len = 0;
    rc = pfd_encrypt_file(&pfd[0], pfd.size(), "TROPSYS.DAT",
                          &new_plain[0], new_plain.size(),
                          &new_disk[0], new_disk.size(), &enc_len);
    if (rc != PFD_OK) {
        if (errdetail) *errdetail = pfd_strerror(rc);
        return SETPROC_ERR_CRYPTO;
    }
    new_disk.resize(enc_len);

    top = bottom = entries_ok = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries_ok) != PFD_OK ||
        !top || !bottom || !entries_ok) {
        if (errdetail) *errdetail = "rebuilt PARAM.PFD signature check failed";
        return SETPROC_ERR_VERIFY;
    }
    {
        int ok = 0;
        if (pfd_verify_file(&pfd[0], pfd.size(), "TROPSYS.DAT",
                            &new_disk[0], new_disk.size(), &ok) != PFD_OK || !ok) {
            if (errdetail) *errdetail = "rebuilt TROPSYS.DAT hash check failed";
            return SETPROC_ERR_VERIFY;
        }
    }

    if (!backup_root.empty()) {
        if (make_dir(backup_root) != 0) {
            if (errdetail) *errdetail = "backup dir create failed";
            return SETPROC_ERR_BACKUP;
        }
        char stamp[32];
        snprintf(stamp, sizeof(stamp), "%llu", (unsigned long long)trophy_now_us());
        std::string bdir = join_path(backup_root, std::string("_TROPSYS_") + stamp);
        if (make_dir(bdir) != 0) {
            if (errdetail) *errdetail = "backup set dir create failed";
            return SETPROC_ERR_BACKUP;
        }
        if (backup_file(pfd_path, bdir, "PARAM.PFD") != SETPROC_OK ||
            backup_file(sys_path, bdir, "TROPSYS.DAT") != SETPROC_OK) {
            if (errdetail) *errdetail = "backup file copy failed";
            return SETPROC_ERR_BACKUP;
        }
        SP_LOG("[backup] _TROPSYS_ -> %s", bdir.c_str());
    }

    if (sp_write_file_atomic(sys_path, &new_disk[0], new_disk.size()) != SETPROC_OK ||
        sp_write_file_atomic(pfd_path, &pfd[0], pfd.size()) != SETPROC_OK) {
        if (errdetail) *errdetail = "write failed";
        return SETPROC_ERR_IO;
    }

    // Read back and verify the on-disk pair.
    std::vector<uint8_t> chk_pfd, chk_disk;
    if (sp_read_file(pfd_path, &chk_pfd, PFD_MAX_PFD_FILE * 16) != SETPROC_OK ||
        sp_read_file(sys_path, &chk_disk, TROPHY_MAX_FILE) != SETPROC_OK ||
        !pfd_valid(&chk_pfd[0], chk_pfd.size())) {
        if (errdetail) *errdetail = "readback failed";
        return SETPROC_ERR_IO;
    }
    top = bottom = entries_ok = 0;
    int ok = 0;
    if (pfd_verify_structure(&chk_pfd[0], chk_pfd.size(), &top, &bottom, &entries_ok) != PFD_OK ||
        !top || !bottom || !entries_ok ||
        pfd_verify_file(&chk_pfd[0], chk_pfd.size(), "TROPSYS.DAT",
                        &chk_disk[0], chk_disk.size(), &ok) != PFD_OK || !ok) {
        if (errdetail) *errdetail = "readback verification failed";
        return SETPROC_ERR_VERIFY;
    }
    if (changed) *changed = true;
    SP_LOG("[tropsy] rebuilt index: %u sets (was %u)", (unsigned)sets.size(), (unsigned)old_used);
    return SETPROC_OK;
}

struct SpDeleteBudget {
    size_t entries;
};

static int sp_delete_tree(const std::string& path, int depth, SpDeleteBudget* budget,
                          std::string* errdetail)
{
    if (depth > 16) {
        if (errdetail) *errdetail = "delete depth cap exceeded";
        return SETPROC_ERR_VERIFY;
    }
    DIR* d = opendir(path.c_str());
    if (!d) {
        if (errdetail) *errdetail = "opendir failed during delete";
        return SETPROC_ERR_IO;
    }
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        if (++budget->entries > 8192) {
            closedir(d);
            if (errdetail) *errdetail = "delete entry cap exceeded";
            return SETPROC_ERR_VERIFY;
        }
        std::string child = join_path(path, e->d_name);
        struct stat st;
        if (sp_lstat_path(child, &st) != 0) {
            closedir(d);
            if (errdetail) *errdetail = "lstat failed during delete";
            return SETPROC_ERR_IO;
        }
#if !defined(_WIN32) && !defined(__PPU__)
        if (S_ISLNK(st.st_mode)) {
            if (unlink(child.c_str()) != 0) {
                closedir(d);
                if (errdetail) *errdetail = "unlink symlink failed";
                return SETPROC_ERR_IO;
            }
            continue;
        }
#endif
        if (S_ISDIR(st.st_mode)) {
            int rc = sp_delete_tree(child, depth + 1, budget, errdetail);
            if (rc != SETPROC_OK) {
                closedir(d);
                return rc;
            }
            if (rmdir(child.c_str()) != 0) {
                closedir(d);
                if (errdetail) *errdetail = "rmdir failed during delete";
                return SETPROC_ERR_IO;
            }
        } else {
            if (unlink(child.c_str()) != 0) {
                closedir(d);
                if (errdetail) *errdetail = "unlink failed during delete";
                return SETPROC_ERR_IO;
            }
        }
    }
    closedir(d);
    return SETPROC_OK;
}

int sp_delete_set(const std::string& dir, const std::string& set_name,
                  std::string* errdetail)
{
    if (errdetail) errdetail->clear();
    if (!sp_valid_set_path(dir, set_name)) {
        if (errdetail) *errdetail = "refused unsafe set path/name";
        return SETPROC_ERR_ARG;
    }
    struct stat st;
    if (sp_lstat_path(dir, &st) != 0) {
        if (errdetail) *errdetail = "set directory missing";
        return SETPROC_ERR_IO;
    }
#if !defined(_WIN32) && !defined(__PPU__)
    if (S_ISLNK(st.st_mode)) {
        if (errdetail) *errdetail = "refused symlink set directory";
        return SETPROC_ERR_ARG;
    }
#endif
    if (!S_ISDIR(st.st_mode)) {
        if (errdetail) *errdetail = "set path is not a directory";
        return SETPROC_ERR_ARG;
    }
    SpDeleteBudget budget;
    budget.entries = 0;
    int rc = sp_delete_tree(dir, 0, &budget, errdetail);
    if (rc != SETPROC_OK) return rc;
    if (rmdir(dir.c_str()) != 0) {
        if (errdetail) *errdetail = "rmdir set failed";
        return SETPROC_ERR_IO;
    }
    return SETPROC_OK;
}

const char* sp_strerror(int err)
{
    switch (err) {
    case SETPROC_OK:         return "OK";
    case SETPROC_ERR_IO:     return "file I/O error";
    case SETPROC_ERR_PFD:    return "PARAM.PFD error";
    case SETPROC_ERR_CRYPTO: return "crypto error";
    case SETPROC_ERR_TROPHY: return "trophy data error";
    case SETPROC_ERR_BACKUP: return "backup failed";
    case SETPROC_ERR_VERIFY: return "verification failed";
    case SETPROC_ERR_ARG:    return "invalid argument";
    default:                 return "unknown error";
    }
}
