// PS3 Trophy Unlocker + Save Resigner — on-console CFW homebrew (PSL1GHT, C++11).
// Active user only: resolves the XMB current username to /dev_hdd0/home/<uid8>.
// Trophies: decrypts/edits/re-encrypts TROPTRNS.DAT, updates TROPUSR.DAT,
// re-signs PARAM.PFD for the running user's trophy folder.
// Saves: rebinds savedata PARAM.SFO ACCOUNT_ID (+PARAMS) to the user's PSN
// account ID and re-signs PARAM.PFD with the console IDPS.
#include <stdio.h>
#include <cstdio>
#include <string.h>
#include <stdlib.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

#include "ui.h"
#include "pfd.h"
#include "trophy.h"
#include "setproc.h"
#include "sfotool.h"
#include "currentuser.h"
#include "account.h"
#include "saveproc.h"
#include "log.h"

#ifdef __PPU__
#include <ppu-lv2.h>
#include <sys/process.h>
#include <sysutil/sysutil.h>
#endif

#define APP_DIR          "/dev_hdd0/game/TROPUNLK1/USRDIR"
#define BACKUP_DIR       "/dev_hdd0/game/TROPUNLK1/USRDIR/backup"
#define HOME_ROOT        "/dev_hdd0/home"
#define XREGISTRY_PATH   "/dev_flash2/etc/xRegistry.sys"
#define DB_ERR_PATH      "/dev_hdd0/mms/db.err"
#define MAX_SETS         256
#define MAX_SAVES        256

enum AppMode { MODE_TROPHIES = 0, MODE_SAVES = 1 };

struct SetItem {
    std::string home;     // /dev_hdd0/home/<uid8>
    std::string uid8;
    std::string name;     // NPWR00710_00
    std::string dir;
    TrophySetInfo info;
    bool selected;
    bool exists;
};

struct SaveItem {
    SaveInfo info;
    bool selected;
};

static std::vector<SetItem> g_sets;
static int g_cursor = 0;
static int g_top = 0;
static std::vector<SaveItem> g_saves;
static int g_save_cursor = 0;
static int g_save_top = 0;
static bool g_saves_loaded = false;
static AppMode g_mode = MODE_TROPHIES;

static std::string g_uid8;
static std::string g_username;
static bool g_user_ok = false;
static char g_account[ACCT_ID_LEN + 1];
static bool g_account_ok = false;
static std::string g_account_source;

static std::string g_status = "Select sets, Start to apply, Select to switch tab.";
static uint8_t g_idps[16];
static bool g_idps_ok = false;
static volatile int g_running = 1;

#ifdef __PPU__
SYS_PROCESS_PARAM(1001, 0x100000);

extern "C" {
static void program_exit_callback()
{
    sysUtilUnregisterCallback(SYSUTIL_EVENT_SLOT0);
}

static void sysutil_exit_callback(u64 status, u64 param, void* usrdata)
{
    (void)param; (void)usrdata;
    switch (status) {
    case SYSUTIL_EXIT_GAME:
        g_running = 0;
        break;
    case SYSUTIL_DRAW_BEGIN:
    case SYSUTIL_DRAW_END:
        break;
    default:
        break;
    }
}
}
#endif

static bool is_set_dir_name(const char* s)
{
    // Trophy set folder names are NPWRxxxxx_00 style.
    if (strncmp(s, "NPWR", 4) != 0) return false;
    size_t n = strlen(s);
    if (n < 9 || n > 40) return false;
    for (size_t i = 0; i < n; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || c == '_'))
            return false;
    }
    return true;
}

#ifdef __PPU__
static int get_idps(uint8_t out[16])
{
    memset(out, 0, 16);
    lv2syscall2(867, 0x19003, (uint64_t)out);
    return_to_user_prog(int);
}
#else
static int get_idps(uint8_t out[16])
{
    memset(out, 0, 16);
    return -1;
}
#endif

static bool read_dir(const std::string& path, std::vector<std::string>* names)
{
    DIR* d = opendir(path.c_str());
    if (!d) return false;
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        if (strcmp(e->d_name, ".") == 0 || strcmp(e->d_name, "..") == 0)
            continue;
        names->push_back(e->d_name);
        if (names->size() > 4096) break;
    }
    closedir(d);
    return true;
}

static void sort_strings(std::vector<std::string>* v)
{
    for (size_t i = 1; i < v->size(); i++) {
        std::string k = (*v)[i];
        size_t j = i;
        while (j > 0 && (*v)[j - 1] > k) { (*v)[j] = (*v)[j - 1]; j--; }
        (*v)[j] = k;
    }
}

struct ScanItem {
    std::string home;
    std::string uid8;
    std::string name;
    std::string dir;
};

static std::vector<ScanItem> g_scan_queue;
static size_t g_scan_next = 0;

// Only the active user's trophy folder is queued. If detection failed the
// queue stays empty (never scans other users' homes).
static void build_scan_queue()
{
    g_scan_queue.clear();
    g_scan_next = 0;
    if (!g_user_ok || g_uid8.size() != 8)
        return;
    std::string troot = std::string(HOME_ROOT) + "/" + g_uid8 + "/trophy";
    std::vector<std::string> sets;
    if (!read_dir(troot.c_str(), &sets))
        return;
    sort_strings(&sets);
    for (size_t s = 0; s < sets.size() && g_scan_queue.size() < MAX_SETS; s++) {
        if (!is_set_dir_name(sets[s].c_str())) continue;
        ScanItem it;
        it.home = std::string(HOME_ROOT) + "/" + g_uid8;
        it.uid8 = g_uid8;
        it.name = sets[s];
        it.dir = troot + "/" + sets[s];
        g_scan_queue.push_back(it);
    }
}

// Inspects up to `max_items` queued sets within a `budget_us` time slice.
static bool scan_step(uint64_t now_us, uint64_t budget_us, int max_items)
{
    uint64_t start = now_us;
    int done = 0;
    while (g_scan_next < g_scan_queue.size() && g_sets.size() < MAX_SETS && done < max_items) {
        const ScanItem& it = g_scan_queue[g_scan_next++];
        SetItem item;
        item.home = it.home;
        item.uid8 = it.uid8;
        item.name = it.name;
        item.dir = it.dir;
        item.selected = false;
        item.exists = true;
        item.info = TrophySetInfo();
        boot_logf("[scan] inspect %s", item.name.c_str());
        sp_inspect_set(item.dir, item.name, now_us, &item.info);
        boot_logf("[scan] done %s valid=%d err=%s", item.name.c_str(),
                  item.info.valid ? 1 : 0, item.info.error.c_str());
        g_sets.push_back(item);
        done++;
        if (trophy_now_us() - start >= budget_us)
            break;
    }
    return g_scan_next < g_scan_queue.size();
}

static bool resolve_account()
{
    g_account[0] = '\0';
    g_account_ok = false;
    g_account_source.clear();
    if (!g_user_ok || g_uid8.size() != 8)
        return false;

    char out[ACCT_ID_LEN + 1];
    int rc = acct_from_xregistry_file(XREGISTRY_PATH, g_uid8.c_str(), out);
    boot_logf("[acct] xRegistry rc=%d", rc);
    if (rc == ACCT_OK) {
        memcpy(g_account, out, ACCT_ID_LEN + 1);
        g_account_ok = true;
        g_account_source = "xRegistry";
        boot_logf("[acct] account=%s source=xRegistry", g_account);
        return true;
    }

    std::string sd = std::string(HOME_ROOT) + "/" + g_uid8 + "/savedata";
    rc = sv_find_account_from_saves(sd, out);
    boot_logf("[acct] savedata fallback rc=%d", rc);
    if (rc == SAVE_OK) {
        memcpy(g_account, out, ACCT_ID_LEN + 1);
        g_account_ok = true;
        g_account_source = "savedata";
        boot_logf("[acct] account=%s source=savedata", g_account);
        return true;
    }
    boot_logf("[acct] account unresolved for user %s", g_uid8.c_str());
    return false;
}

static void load_saves()
{
    g_saves.clear();
    g_save_cursor = 0;
    g_save_top = 0;
    g_saves_loaded = true;
    if (!g_user_ok || g_uid8.size() != 8)
        return;
    resolve_account();
    if (g_idps_ok)
        pfd_set_console(g_idps, g_uid8.c_str());

    std::string root = std::string(HOME_ROOT) + "/" + g_uid8 + "/savedata";
    std::vector<std::string> names;
    if (!read_dir(root.c_str(), &names)) {
        boot_logf("[saves] read_dir failed %s", root.c_str());
        return;
    }
    sort_strings(&names);
    for (size_t i = 0; i < names.size() && g_saves.size() < MAX_SAVES; i++) {
        if (names[i].empty() || names[i][0] == '.') continue;
        SaveItem it;
        it.selected = false;
        std::string dir = root + "/" + names[i];
        int rc = sv_inspect_save(dir, names[i], &it.info);
        boot_logf("[saves] inspect %s rc=%d valid=%d pfd=%d acct=%s err=%s",
                  names[i].c_str(), rc, it.info.valid ? 1 : 0, it.info.pfd_ok ? 1 : 0,
                  it.info.account.c_str(), it.info.error.c_str());
        g_saves.push_back(it);
    }
    boot_logf("[saves] loaded=%u", (unsigned)g_saves.size());
}

static void draw_screen(Ui& ui, bool force_full)
{
    (void)force_full;
    const uint32_t bg = ui_rgb(12, 16, 24);
    const uint32_t bar = ui_rgb(24, 40, 64);
    const uint32_t fg = ui_rgb(230, 235, 240);
    const uint32_t dim = ui_rgb(140, 150, 165);
    const uint32_t selbg = ui_rgb(34, 72, 110);
    const uint32_t green = ui_rgb(90, 220, 120);
    const uint32_t yellow = ui_rgb(240, 200, 80);
    const uint32_t red = ui_rgb(240, 90, 90);
    const int W = ui.width();
    const int H = ui.height();
    const int scale = W >= 1280 ? 2 : (W >= 960 ? 2 : 1);
    const int line_h = 9 * scale;
    const int x0 = 8 * scale;

    ui.clear(bg);
    ui.fillRect(0, 0, W, 11 * scale, bar);

    char head[128];
    snprintf(head, sizeof(head), "PS3 TROPHY UNLOCKER  [%s]",
             g_mode == MODE_TROPHIES ? "TROPHIES" : "SAVES");
    ui.drawText(x0, 2 * scale, head, fg, scale);

    char idpstxt[160];
    if (g_user_ok) {
        if (g_username.empty())
            snprintf(idpstxt, sizeof(idpstxt), "User %s  IDPS %s", g_uid8.c_str(),
                     g_idps_ok ? "OK" : "MISSING");
        else
            snprintf(idpstxt, sizeof(idpstxt), "User %s (%s)  IDPS %s", g_uid8.c_str(),
                     g_username.c_str(), g_idps_ok ? "OK" : "MISSING");
    } else {
        snprintf(idpstxt, sizeof(idpstxt), "NO ACTIVE USER  IDPS %s",
                 g_idps_ok ? "OK" : "MISSING");
    }
    ui.drawText(W - (int)strlen(idpstxt) * 8 * scale - x0, 2 * scale, idpstxt,
                (g_user_ok && g_idps_ok) ? green : red, scale);

    int y = 14 * scale;
    int header_lines = 2;
    int footer_lines = 4;
    int rows = (H / line_h) - header_lines - footer_lines - 2;
    if (rows < 3) rows = 3;

    if (g_mode == MODE_TROPHIES) {
        if (g_cursor < g_top) g_top = g_cursor;
        if (g_cursor >= g_top + rows) g_top = g_cursor - rows + 1;
        if (g_top < 0) g_top = 0;

        ui.drawText(x0, y, "UP/DOWN move  CROSS toggle  SQUARE all  TRIANGLE none  START apply  SELECT saves  CIRCLE quit", dim, scale);
        y += line_h + (2 * scale);

        if (g_sets.empty()) {
            if (!g_user_ok) {
                ui.drawText(x0, y + line_h, "Active user not detected; trophy scan disabled.", red, scale);
                ui.drawText(x0, y + 2 * line_h, "Reboot into the XMB user profile and relaunch.", dim, scale);
            } else {
                ui.drawText(x0, y + line_h, "No trophy sets found for this user.", yellow, scale);
                ui.drawText(x0, y + 2 * line_h, "Run a game once so its trophy folder is created.", dim, scale);
            }
        }

        for (int r = 0; r < rows; r++) {
            int idx = g_top + r;
            if (idx >= (int)g_sets.size()) break;
            SetItem& s = g_sets[idx];
            int ry = y + r * line_h;
            if (idx == g_cursor) {
                ui.fillRect(x0 - 4, ry - 2, W - 2 * (x0 - 4), line_h, selbg);
                ui.drawText(4, ry, ">", fg, scale);
            }
            ui.drawText(x0 + 8 * scale, ry, s.selected ? "[x]" : "[ ]", s.selected ? green : dim, scale);

            char line[256];
            if (s.info.valid) {
                snprintf(line, sizeof(line), "%s  %s  %u/%u  sync %u",
                         s.uid8.c_str(), s.name.c_str(),
                         (unsigned)s.info.unlocked, (unsigned)s.info.total, (unsigned)s.info.synced);
            } else {
                snprintf(line, sizeof(line), "%s  %s  INVALID: %s",
                         s.uid8.c_str(), s.name.c_str(),
                         s.info.error.empty() ? "?" : s.info.error.c_str());
            }
            ui.drawText(x0 + 8 * scale + 4 * 8 * scale, ry, line,
                        s.info.valid ? (s.info.pending_new ? fg : green) : red, scale);
            if (s.info.valid && !s.info.title.empty() && W >= 1280) {
                int title_x = x0 + 8 * scale + 4 * 8 * scale + (int)strlen(line) * 8 * scale + 8 * scale;
                ui.drawTextClipped(title_x, ry, 32, s.info.title.c_str(), dim, scale);
            }
        }
    } else {
        if (g_save_cursor < g_save_top) g_save_top = g_save_cursor;
        if (g_save_cursor >= g_save_top + rows) g_save_top = g_save_cursor - rows + 1;
        if (g_save_top < 0) g_save_top = 0;

        ui.drawText(x0, y, "UP/DOWN move  CROSS toggle  SQUARE all  TRIANGLE none  START resign  SELECT trophies  CIRCLE quit", dim, scale);
        y += line_h + (2 * scale);

        if (g_saves.empty()) {
            if (!g_user_ok) {
                ui.drawText(x0, y + line_h, "Active user not detected; save list disabled.", red, scale);
            } else {
                ui.drawText(x0, y + line_h, "No savedata found for this user.", yellow, scale);
                ui.drawText(x0, y + 2 * line_h, "Saves live under /dev_hdd0/home/<uid>/savedata/.", dim, scale);
            }
        }

        int max_chars = (W - (x0 + 8 * scale + 4 * 8 * scale) - x0) / (8 * scale);
        for (int r = 0; r < rows; r++) {
            int idx = g_save_top + r;
            if (idx >= (int)g_saves.size()) break;
            SaveItem& s = g_saves[idx];
            int ry = y + r * line_h;
            if (idx == g_save_cursor) {
                ui.fillRect(x0 - 4, ry - 2, W - 2 * (x0 - 4), line_h, selbg);
                ui.drawText(4, ry, ">", fg, scale);
            }
            ui.drawText(x0 + 8 * scale, ry, s.selected ? "[x]" : "[ ]", s.selected ? green : dim, scale);

            char line[512];
            uint32_t color = fg;
            if (!s.info.valid) {
                snprintf(line, sizeof(line), "%s  INVALID: %s", s.info.name.c_str(),
                         s.info.error.empty() ? "?" : s.info.error.c_str());
                color = red;
            } else {
                const char* state = "RESIGN NEEDED";
                if (!g_account_ok) state = "NO ACCOUNT ID";
                else if (s.info.account == g_account && s.info.pfd_ok) state = "BOUND";
                else if (s.info.account == g_account) state = "PFD CHECK FAILED";
                color = (g_account_ok && s.info.account == g_account && s.info.pfd_ok) ? green
                        : (g_account_ok ? yellow : red);
                snprintf(line, sizeof(line), "%s  %s  acct %s  %s",
                         s.info.name.c_str(),
                         s.info.title.empty() ? "-" : s.info.title.c_str(),
                         s.info.account.empty() ? "????????????????" : s.info.account.c_str(),
                         state);
            }
            ui.drawTextClipped(x0 + 8 * scale + 4 * 8 * scale, ry, max_chars, line, color, scale);
        }
    }

    int fy = H - footer_lines * line_h - 2 * scale;
    ui.fillRect(0, fy - 2 * scale, W, H - fy + 2 * scale, bar);
    char stat[512];
    if (g_status.size() > 70) {
        snprintf(stat, sizeof(stat), "%.70s", g_status.c_str());
        ui.drawText(x0, fy, stat, yellow, scale);
        snprintf(stat, sizeof(stat), "%.70s", g_status.size() > 70 ? g_status.c_str() + 70 : "");
        ui.drawText(x0, fy + line_h, stat, yellow, scale);
    } else {
        ui.drawText(x0, fy, g_status.c_str(), yellow, scale);
        ui.drawText(x0, fy + line_h, "", dim, scale);
    }

    char sum[256];
    if (g_mode == MODE_TROPHIES) {
        int total_sel = 0, sets_sel = 0;
        for (size_t i = 0; i < g_sets.size(); i++)
            if (g_sets[i].selected) { sets_sel++; total_sel += (int)g_sets[i].info.pending_new; }
        snprintf(sum, sizeof(sum), "Selected sets: %d  trophies to unlock: %d", sets_sel, total_sel);
    } else {
        int saves_sel = 0;
        for (size_t i = 0; i < g_saves.size(); i++)
            if (g_saves[i].selected) saves_sel++;
        if (g_account_ok)
            snprintf(sum, sizeof(sum), "Selected saves: %d  target account: %s (%s)",
                     saves_sel, g_account, g_account_source.c_str());
        else
            snprintf(sum, sizeof(sum), "Selected saves: %d  target account: unavailable%s",
                     saves_sel, g_user_ok ? "" : " (no active user)");
    }
    ui.drawTextClipped(x0, fy + 2 * line_h, (W - 2 * x0) / (8 * scale), sum, fg, scale);
    ui.present();
}

static bool write_marker(const char* path)
{
    // MMS only rebuilds the trophy database when db.err holds 0x000003E9.
    static const unsigned char kRebuildFlag[4] = { 0x00, 0x00, 0x03, 0xE9 };
    FILE* f = fopen(path, "wb");
    if (!f) return false;
    size_t n = fwrite(kRebuildFlag, 1, sizeof(kRebuildFlag), f);
    fclose(f);
    return n == sizeof(kRebuildFlag);
}

static void apply_selected(Ui& ui)
{
    std::string current_uid;
    uint64_t now_us = trophy_now_us();
    int done_sets = 0, resigned_sets = 0, repaired_sets = 0, total_new = 0, failed = 0;
    int tropsy_rebuilt = 0;
    bool purge_skipped = false;

    if (!g_user_ok) {
        g_status = "No active user detected; nothing applied.";
        draw_screen(ui, true);
        return;
    }

    for (size_t i = 0; i < g_sets.size(); i++) {
        SetItem& s = g_sets[i];
        if (!s.selected) continue;
        if (!s.info.valid) {
            failed++;
            g_status = s.name + ": skipped (" + (s.info.error.empty() ? "invalid" : s.info.error) + ")";
            draw_screen(ui, true);
            continue;
        }
        if (s.uid8 != current_uid) {
            pfd_set_console(g_idps_ok ? g_idps : NULL, s.uid8.c_str());
            if (!g_idps_ok)
                pfd_set_console(NULL, NULL);
            current_uid = s.uid8;
        }
        g_status = "Applying " + s.name + " ...";
        draw_screen(ui, true);

        TrophyUnlockReport rep;
        std::string err;
        now_us = trophy_now_us();
        int rc = sp_process_set_account(s.dir, s.name, now_us, 30,
                                        std::string(g_account), BACKUP_DIR, &rep, &err);
        if (rc == SETPROC_OK && rep.changed > 0) {
            done_sets++;
            total_new += (int)rep.changed;
            g_status = s.name + ": unlocked " + std::to_string(rep.changed) + " trophies" +
                       (rep.resigned ? " (+ re-signed)" : "");
        } else if (rc == SETPROC_OK && rep.resigned) {
            resigned_sets++;
            g_status = s.name + ": re-signed (already unlocked)";
        } else if (rc == SETPROC_OK) {
            g_status = s.name + ": already unlocked and signed";
        } else {
            failed++;
            g_status = s.name + ": FAILED " + sp_strerror(rc) + (err.empty() ? "" : " (" + err + ")");
        }
        draw_screen(ui, true);
    }

    // Final non-destructive check: verify every active-user trophy set and
    // rebind mismatched accounts (TROPUSR + PARAM.SFO ACCOUNTID + re-sign PFD)
    // instead of deleting. Never removes sets.
    if (!g_account_ok)
        resolve_account();
    if (!g_account_ok || !g_idps_ok) {
        purge_skipped = true;
        boot_logf("[verify] skipped: account_ok=%d idps_ok=%d",
                  g_account_ok ? 1 : 0, g_idps_ok ? 1 : 0);
    } else {
        std::string verify_uid;
        for (size_t i = 0; i < g_sets.size(); i++) {
            SetItem& s = g_sets[i];
            if (s.uid8 != verify_uid) {
                pfd_set_console(g_idps, s.uid8.c_str());
                verify_uid = s.uid8;
            }
            std::string verr;
            int vrc = sp_verify_set(s.dir, s.name, g_account, &verr);
            if (vrc == SETPROC_OK) {
                boot_logf("[verify] %s ok", s.name.c_str());
                continue;
            }
            std::string rerr;
            int rrc = sp_rebind_set(s.dir, s.name, std::string(g_account),
                                    BACKUP_DIR, &rerr);
            if (rrc == SETPROC_OK) {
                repaired_sets++;
                boot_logf("[repair] %s rebound (%s) -> verify ok", s.name.c_str(), verr.c_str());
            } else {
                boot_logf("[repair] %s FAILED (%s) rebind rc=%d (%s) kept",
                          s.name.c_str(), verr.c_str(), rrc, rerr.c_str());
            }
        }
        if (g_cursor >= (int)g_sets.size()) g_cursor = (int)g_sets.size() - 1;
        if (g_cursor < 0) g_cursor = 0;
        if (g_top > g_cursor) g_top = g_cursor;
        if (g_top < 0) g_top = 0;

        // Rebuild _TROPSYS_/TROPSYS.DAT so the console trophy index lists the
        // sets actually present (stale entries for deleted sets break sync).
        std::string troot = std::string(HOME_ROOT) + "/" + g_uid8 + "/trophy";
        bool tropsy_changed = false;
        uint32_t tropsy_sets = 0;
        std::string tropsy_err;
        int trc = sp_rebuild_tropsy(troot, BACKUP_DIR, &tropsy_changed,
                                    &tropsy_sets, &tropsy_err);
        if (trc == SETPROC_OK) {
            boot_logf("[tropsy] sets=%u changed=%d", (unsigned)tropsy_sets,
                      tropsy_changed ? 1 : 0);
            if (tropsy_changed) tropsy_rebuilt = 1;
        } else {
            boot_logf("[tropsy] FAILED rc=%d (%s)", trc, tropsy_err.c_str());
        }
    }

    if (done_sets > 0 || resigned_sets > 0 || repaired_sets > 0 || tropsy_rebuilt) {
        struct stat st;
        if (stat("/dev_hdd0/mms", &st) != 0)
            mkdir("/dev_hdd0/mms", 0755);
        write_marker(DB_ERR_PATH);
    }
    char summary[260];
    if (purge_skipped)
        snprintf(summary, sizeof(summary),
                 "Done: %d set(s), %d unlocked, %d re-signed, %d failed, %d repaired%s. Set check skipped (account/IDPS missing).",
                 done_sets, total_new, resigned_sets, failed, repaired_sets,
                 tropsy_rebuilt ? ", trophy index rebuilt" : "");
    else
        snprintf(summary, sizeof(summary),
                 "Done: %d set(s), %d unlocked, %d re-signed, %d failed, %d repaired%s. Reboot and sync trophies.",
                 done_sets, total_new, resigned_sets, failed, repaired_sets,
                 tropsy_rebuilt ? ", trophy index rebuilt" : "");
    g_status = summary;

    // Refresh cached state for surviving sets touched this run.
    for (size_t i = 0; i < g_sets.size(); i++) {
        SetItem& s = g_sets[i];
        if (!s.selected) continue;
        s.selected = false;
        sp_inspect_set(s.dir, s.name, trophy_now_us(), &s.info);
    }
}

static void apply_saves(Ui& ui)
{
    if (!g_user_ok) {
        g_status = "No active user detected; nothing resigned.";
        draw_screen(ui, true);
        return;
    }
    if (!g_idps_ok) {
        g_status = "Console IDPS unavailable; cannot re-sign saves.";
        draw_screen(ui, true);
        return;
    }
    if (!g_account_ok) {
        g_status = "PSN account ID unavailable; cannot patch saves.";
        draw_screen(ui, true);
        return;
    }

    int done = 0, failed = 0;
    for (size_t i = 0; i < g_saves.size(); i++) {
        SaveItem& s = g_saves[i];
        if (!s.selected) continue;
        if (!s.info.valid) {
            failed++;
            g_status = s.info.name + ": skipped (" + (s.info.error.empty() ? "invalid" : s.info.error) + ")";
            draw_screen(ui, true);
            s.selected = false;
            continue;
        }
        g_status = "Resigning " + s.info.name + " ...";
        draw_screen(ui, true);

        std::string err;
        int rc = sv_resign_save(s.info.dir, s.info.name, g_idps, g_idps_ok ? 1 : 0,
                                g_uid8.c_str(), g_account, BACKUP_DIR, &err);
        if (rc == SAVE_OK) {
            done++;
            g_status = s.info.name + ": resigned to " + g_account;
        } else {
            failed++;
            g_status = s.info.name + ": FAILED " + sv_strerror(rc) + (err.empty() ? "" : " (" + err + ")");
        }
        s.selected = false;
        sv_inspect_save(s.info.dir, s.info.name, &s.info);
        draw_screen(ui, true);
    }
    char summary[220];
    snprintf(summary, sizeof(summary), "Done: %d re-signed, %d failed. Reboot and load the save.",
             done, failed);
    g_status = summary;
}

int main(int argc, char** argv)
{
    (void)argc; (void)argv;

    boot_log_reset();
    boot_logf("[main] start");

    memset(g_idps, 0, sizeof(g_idps));
    if (get_idps(g_idps) == 0) {
        int nz = 0;
        for (int i = 0; i < 16; i++) if (g_idps[i]) nz = 1;
        g_idps_ok = nz != 0;
    }
    boot_logf("[main] idps ok=%d", g_idps_ok ? 1 : 0);

    char uidbuf[9];
    char uname[128];
    memset(uidbuf, 0, sizeof(uidbuf));
    memset(uname, 0, sizeof(uname));
    if (cu_detect_current_uid(uidbuf, uname, sizeof(uname)) == 1) {
        g_uid8 = uidbuf;
        g_username = uname;
        g_user_ok = true;
    }
    boot_logf("[main] current user %s (%s) ok=%d", g_uid8.c_str(), g_username.c_str(),
              g_user_ok ? 1 : 0);

    // Resolve the PSN account ID at startup so the trophy-tab verify sweep has
    // it even when the Saves tab was never opened this session.
    if (g_user_ok)
        resolve_account();

    Ui ui;
    if (!ui.init()) {
        boot_logf("[main] ui init FAILED");
        printf("UI init failed\n");
        return 1;
    }
#ifdef __PPU__
    atexit(program_exit_callback);
    sysUtilRegisterCallback(SYSUTIL_EVENT_SLOT0, sysutil_exit_callback, NULL);
#endif
    boot_logf("[main] ui ready %dx%d", ui.width(), ui.height());
    build_scan_queue();
    if (g_user_ok)
        g_status = "Scanning trophy sets...";
    else
        g_status = "Active user not detected; trophy scan disabled.";
    boot_logf("[main] drawing scan frame");
    draw_screen(ui, true);
    boot_logf("[main] scan frame presented");
    pad_init();
    boot_logf("[main] pad init ok");

    g_running = 1;
    bool scanning = !g_scan_queue.empty();
    uint64_t last_scan_draw = 0;
    int loop_count = 0;

    boot_logf("[main] loop enter scanning=%d sets=%u", scanning ? 1 : 0, (unsigned)g_sets.size());
    while (g_running) {
        loop_count++;
        if (loop_count <= 3)
            boot_logf("[main] loop %d top", loop_count);
#ifdef __PPU__
        sysUtilCheckCallback();
#endif
        bool dirty = false;
        if (scanning) {
            uint64_t t = trophy_now_us();
            scanning = scan_step(t, 35000, 4);
            char ps[96];
            snprintf(ps, sizeof(ps), "Scanning %u/%u sets...", (unsigned)g_sets.size(),
                     (unsigned)g_scan_queue.size());
            g_status = ps;
            if (!scanning) {
                boot_logf("[main] scanned sets=%u", (unsigned)g_sets.size());
                g_status = g_idps_ok
                    ? "Select sets, Start to apply, Select to switch tab."
                    : "WARNING: IDPS read failed; PARAM.PFD console hashes need console identity.";
                dirty = true;
                boot_logf("[main] first frame presented");
            } else if (t - last_scan_draw >= 120000) {
                dirty = true;
                last_scan_draw = t;
            }
        }
        int key = pad_poll();
        if (loop_count <= 3)
            boot_logf("[main] loop %d key=%d", loop_count, key);
        if (key == UI_KEY_SELECT && !scanning) {
            if (g_mode == MODE_TROPHIES) {
                g_mode = MODE_SAVES;
                if (!g_saves_loaded)
                    load_saves();
                if (!g_user_ok)
                    g_status = "Active user not detected; save list disabled.";
                else if (!g_account_ok)
                    g_status = "PSN account ID unavailable; saves cannot be resigned.";
                else if (g_saves.empty())
                    g_status = "No savedata found for this user.";
                else
                    g_status = "Select saves, Start to resign to " + std::string(g_account) + ".";
            } else {
                g_mode = MODE_TROPHIES;
                g_status = "Select sets, Start to apply, Select to switch tab.";
            }
            dirty = true;
        } else if (g_mode == MODE_TROPHIES) {
            if (key == UI_KEY_UP) {
                if (g_cursor > 0) g_cursor--;
                dirty = true;
            } else if (key == UI_KEY_DOWN) {
                if (g_cursor + 1 < (int)g_sets.size()) g_cursor++;
                dirty = true;
            } else if (key == UI_KEY_CROSS) {
                if (!g_sets.empty()) {
                    g_sets[g_cursor].selected = !g_sets[g_cursor].selected;
                    dirty = true;
                }
            } else if (key == UI_KEY_SQUARE) {
                for (size_t i = 0; i < g_sets.size(); i++) g_sets[i].selected = true;
                dirty = true;
            } else if (key == UI_KEY_TRIANGLE) {
                for (size_t i = 0; i < g_sets.size(); i++) g_sets[i].selected = false;
                dirty = true;
            } else if (key == UI_KEY_START) {
                if (!scanning) {
                    apply_selected(ui);
                    dirty = true;
                }
            } else if (key == UI_KEY_CIRCLE) {
                g_running = 0;
            }
        } else {
            if (key == UI_KEY_UP) {
                if (g_save_cursor > 0) g_save_cursor--;
                dirty = true;
            } else if (key == UI_KEY_DOWN) {
                if (g_save_cursor + 1 < (int)g_saves.size()) g_save_cursor++;
                dirty = true;
            } else if (key == UI_KEY_CROSS) {
                if (!g_saves.empty()) {
                    g_saves[g_save_cursor].selected = !g_saves[g_save_cursor].selected;
                    dirty = true;
                }
            } else if (key == UI_KEY_SQUARE) {
                for (size_t i = 0; i < g_saves.size(); i++) g_saves[i].selected = true;
                dirty = true;
            } else if (key == UI_KEY_TRIANGLE) {
                for (size_t i = 0; i < g_saves.size(); i++) g_saves[i].selected = false;
                dirty = true;
            } else if (key == UI_KEY_START) {
                if (!scanning) {
                    apply_saves(ui);
                    dirty = true;
                }
            } else if (key == UI_KEY_CIRCLE) {
                g_running = 0;
            }
        }
        if (dirty) {
            draw_screen(ui, true);
        } else if ((loop_count % 60) == 0) {
            // Keep flipping the same shadow frame so the display never goes stale.
            ui.present();
        }
        usleep(16000);
    }

    pad_shutdown();
    ui.shutdown();
    boot_logf("[main] exit");
    return 0;
}
