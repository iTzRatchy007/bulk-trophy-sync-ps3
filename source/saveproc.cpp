#include "saveproc.h"
#include "setproc.h"
#include "pfd.h"
#include "trophy.h"

#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <time.h>
#include <algorithm>
#include <vector>

#ifdef _WIN32
#include <direct.h>
#endif

static int sv_mkdir(const std::string& path)
{
#ifdef _WIN32
    if (_mkdir(path.c_str()) == 0 || errno == EEXIST) return 0;
#else
    if (mkdir(path.c_str(), 0755) == 0 || errno == EEXIST) return 0;
#endif
    return -1;
}

static std::string sv_join(const std::string& a, const std::string& b)
{
    if (a.empty()) return b;
    if (a[a.size() - 1] == '/') return a + b;
    return a + "/" + b;
}

int sv_inspect_save(const std::string& dir, const std::string& name, SaveInfo* out)
{
    if (!out) return SAVE_ERR_ARG;
    *out = SaveInfo();
    out->name = name;
    out->dir = dir;

    std::vector<uint8_t> sfo, pfd;
    if (sp_read_file(sv_join(dir, "PARAM.SFO"), &sfo, SAVE_MAX_SFO) != SETPROC_OK) {
        out->error = "PARAM.SFO missing";
        return SAVE_ERR_IO;
    }
    if (sp_read_file(sv_join(dir, "PARAM.PFD"), &pfd, SAVE_MAX_PFD) != SETPROC_OK) {
        out->error = "PARAM.PFD missing";
        return SAVE_ERR_IO;
    }
    if (sfo_valid(&sfo[0], sfo.size()) != SFO_OK) {
        out->error = "PARAM.SFO invalid";
        return SAVE_ERR_FORMAT;
    }
    if (!pfd_valid(&pfd[0], pfd.size())) {
        out->error = "PARAM.PFD invalid";
        return SAVE_ERR_PFD;
    }
    int top = 0, bottom = 0, entries = 0;
    if (pfd_verify_structure(&pfd[0], pfd.size(), &top, &bottom, &entries) != PFD_OK ||
        !top || !bottom || !entries) {
        out->error = "PARAM.PFD signature mismatch";
        return SAVE_ERR_PFD;
    }

    char title[128];
    if (sfo_get_string(&sfo[0], sfo.size(), "TITLE", title, sizeof(title)) == SFO_OK)
        out->title = title;
    char acct[ACCT_ID_LEN + 1];
    if (sfo_get_account_id(&sfo[0], sfo.size(), acct) == SFO_OK)
        out->account = acct;

    int ok = 0;
    if (pfd_verify_file(&pfd[0], pfd.size(), "PARAM.SFO",
                        &sfo[0], sfo.size(), &ok) == PFD_OK && ok)
        out->pfd_ok = true;

    out->valid = true;
    return SAVE_OK;
}

int sv_find_account_from_saves(const std::string& savedata_root,
                               char out[ACCT_ID_LEN + 1])
{
    if (!out) return SAVE_ERR_ARG;
    out[0] = '\0';
    DIR* d = opendir(savedata_root.c_str());
    if (!d) return SAVE_ERR_IO;
    std::vector<std::string> names;
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0) continue;
        names.push_back(e->d_name);
        if (names.size() > 4096) break;
    }
    closedir(d);
    std::sort(names.begin(), names.end());

    for (size_t i = 0; i < names.size(); i++) {
        std::vector<uint8_t> sfo;
        std::string p = sv_join(sv_join(savedata_root, names[i]), "PARAM.SFO");
        if (sp_read_file(p, &sfo, SAVE_MAX_SFO) != SETPROC_OK) continue;
        if (sfo_valid(&sfo[0], sfo.size()) != SFO_OK) continue;
        char acct[ACCT_ID_LEN + 1];
        if (sfo_get_account_id(&sfo[0], sfo.size(), acct) == SFO_OK) {
            memcpy(out, acct, ACCT_ID_LEN + 1);
            return SAVE_OK;
        }
    }
    return SAVE_ERR_ACCOUNT;
}

int sv_resign_save(const std::string& dir, const std::string& name,
                   const uint8_t idps[16], int idps_ok,
                   const char uid8[9], const char account[ACCT_ID_LEN + 1],
                   const std::string& backup_root, std::string* errdetail)
{
    if (errdetail) errdetail->clear();
    if (!idps || !idps_ok || !uid8 || strlen(uid8) != 8 || !account)
        return SAVE_ERR_ARG;
    char acct[ACCT_ID_LEN + 1];
    if (!acct_normalize(account, acct)) return SAVE_ERR_ACCOUNT;

    std::vector<uint8_t> sfo, pfd;
    if (sp_read_file(sv_join(dir, "PARAM.SFO"), &sfo, SAVE_MAX_SFO) != SETPROC_OK)
        return SAVE_ERR_IO;
    if (sp_read_file(sv_join(dir, "PARAM.PFD"), &pfd, SAVE_MAX_PFD) != SETPROC_OK)
        return SAVE_ERR_IO;
    if (sfo_valid(&sfo[0], sfo.size()) != SFO_OK)
        return SAVE_ERR_FORMAT;
    if (!pfd_valid(&pfd[0], pfd.size()))
        return SAVE_ERR_PFD;

    pfd_set_console(idps, uid8);

    std::vector<uint8_t> new_sfo = sfo;
    int rc = sfo_patch_account(&new_sfo[0], new_sfo.size(), acct);
    if (rc != SFO_OK) {
        if (errdetail) *errdetail = "account patch failed (no ACCOUNT_ID/PARAMS field)";
        return SAVE_ERR_ACCOUNT;
    }
    std::vector<uint8_t> new_pfd = pfd;
    rc = pfd_update_file(&new_pfd[0], new_pfd.size(), "PARAM.SFO",
                         &new_sfo[0], new_sfo.size());
    if (rc != PFD_OK) {
        if (errdetail) *errdetail = pfd_strerror(rc);
        return SAVE_ERR_PFD;
    }

    int top = 0, bottom = 0, entries = 0, ok = 0;
    if (pfd_verify_structure(&new_pfd[0], new_pfd.size(), &top, &bottom, &entries) != PFD_OK ||
        !top || !bottom || !entries) {
        if (errdetail) *errdetail = "re-signed PFD structure check failed";
        return SAVE_ERR_VERIFY;
    }
    if (pfd_verify_file(&new_pfd[0], new_pfd.size(), "PARAM.SFO",
                        &new_sfo[0], new_sfo.size(), &ok) != PFD_OK || !ok) {
        if (errdetail) *errdetail = "PARAM.SFO hash check failed after update";
        return SAVE_ERR_VERIFY;
    }

    // Backup originals before any write.
    std::string bdir;
    if (!backup_root.empty()) {
        unsigned long long ts = (unsigned long long)(trophy_now_us() / 1000000ULL);
        bdir = sv_join(backup_root, "save_" + name + "_" + std::to_string(ts));
        if (sv_mkdir(backup_root) != 0 || sv_mkdir(bdir) != 0) {
            if (errdetail) *errdetail = "backup dir create failed";
            return SAVE_ERR_BACKUP;
        }
        if (sp_write_file_atomic(sv_join(bdir, "PARAM.SFO"), &sfo[0], sfo.size()) != SETPROC_OK ||
            sp_write_file_atomic(sv_join(bdir, "PARAM.PFD"), &pfd[0], pfd.size()) != SETPROC_OK) {
            if (errdetail) *errdetail = "backup write failed";
            return SAVE_ERR_BACKUP;
        }
    }

    // Atomic writes: SFO first, PFD last (PFD commits the new hashes).
    rc = sp_write_file_atomic(sv_join(dir, "PARAM.SFO"), &new_sfo[0], new_sfo.size());
    if (rc != SETPROC_OK) {
        if (errdetail) *errdetail = "PARAM.SFO write failed";
        return SAVE_ERR_IO;
    }
    rc = sp_write_file_atomic(sv_join(dir, "PARAM.PFD"), &new_pfd[0], new_pfd.size());
    if (rc != SETPROC_OK) {
        // Roll back SFO so the folder does not keep a half-applied patch.
        sp_write_file_atomic(sv_join(dir, "PARAM.SFO"), &sfo[0], sfo.size());
        if (errdetail) *errdetail = "PARAM.PFD write failed (PARAM.SFO rolled back)";
        return SAVE_ERR_IO;
    }

    // Verify what actually landed on disk.
    std::vector<uint8_t> check_sfo, check_pfd;
    if (sp_read_file(sv_join(dir, "PARAM.SFO"), &check_sfo, SAVE_MAX_SFO) != SETPROC_OK ||
        sp_read_file(sv_join(dir, "PARAM.PFD"), &check_pfd, SAVE_MAX_PFD) != SETPROC_OK) {
        if (errdetail) *errdetail = "re-read failed";
        return SAVE_ERR_VERIFY;
    }
    if (!pfd_valid(&check_pfd[0], check_pfd.size()) ||
        pfd_verify_structure(&check_pfd[0], check_pfd.size(), &top, &bottom, &entries) != PFD_OK ||
        !top || !bottom || !entries ||
        pfd_verify_file(&check_pfd[0], check_pfd.size(), "PARAM.SFO",
                        &check_sfo[0], check_sfo.size(), &ok) != PFD_OK || !ok) {
        if (errdetail) *errdetail = "post-write verification failed";
        return SAVE_ERR_VERIFY;
    }
    char landed[ACCT_ID_LEN + 1];
    if (sfo_get_account_id(&check_sfo[0], check_sfo.size(), landed) != SFO_OK ||
        memcmp(landed, acct, ACCT_ID_LEN) != 0) {
        if (errdetail) *errdetail = "post-write account mismatch";
        return SAVE_ERR_VERIFY;
    }
    return SAVE_OK;
}

const char* sv_strerror(int err)
{
    switch (err) {
    case SAVE_OK:           return "OK";
    case SAVE_ERR_ARG:      return "bad argument or console IDPS unavailable";
    case SAVE_ERR_IO:       return "I/O error";
    case SAVE_ERR_FORMAT:   return "PARAM.SFO invalid";
    case SAVE_ERR_PFD:      return "PARAM.PFD error";
    case SAVE_ERR_ACCOUNT:  return "account ID error";
    case SAVE_ERR_BACKUP:   return "backup failed";
    case SAVE_ERR_VERIFY:   return "verification failed";
    default:                return "unknown error";
    }
}
