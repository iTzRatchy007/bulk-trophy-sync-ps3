#include "currentuser.h"

#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <ctype.h>
#include <dirent.h>
#include <vector>
#include <string>
#include <algorithm>

#ifdef __PPU__
#include <sysutil/sysutil.h>
#include "log.h"
#endif

#define CU_MAX_USERNAME 128

static bool is_digits8(const char* s)
{
    if (!s || strlen(s) != 8) return false;
    for (int i = 0; i < 8; i++)
        if (s[i] < '0' || s[i] > '9') return false;
    return true;
}

static void ascii_lower(char* s)
{
    for (; *s; s++) {
        unsigned char c = (unsigned char)*s;
        if (c >= 'A' && c <= 'Z') *s = (char)(c - 'A' + 'a');
    }
}

static size_t trim_plain(const uint8_t* data, size_t len, char* out, size_t out_cap)
{
    // Plain single-byte encoding (ASCII/UTF-8): cut at first NUL, trim spaces.
    size_t n = 0;
    while (n < len && data[n] != 0 && n + 1 < out_cap) {
        out[n] = (char)data[n];
        n++;
    }
    while (n > 0 && (out[n - 1] == ' ' || out[n - 1] == '\r' || out[n - 1] == '\n'))
        n--;
    out[n] = '\0';
    return n;
}

static size_t decode_localusername(const uint8_t* data, size_t len, char* out, size_t out_cap)
{
    if (out_cap == 0) return 0;
    out[0] = '\0';
    if (len == 0) return 0;

    // UTF-16 detection: every second byte is NUL in the used prefix.
    size_t probe = len < 64 ? len : 64;
    size_t zero_odd = 0, zero_even = 0, pairs = 0;
    for (size_t i = 0; i + 1 < probe; i += 2) {
        if (data[i] == 0 && data[i + 1] == 0) break;
        if (data[i + 1] == 0) zero_odd++;
        if (data[i] == 0) zero_even++;
        pairs++;
    }
    if (pairs >= 1 && zero_odd == pairs && data[1] == 0) {
        size_t n = 0;
        for (size_t i = 0; i + 1 < len && n + 1 < out_cap; i += 2) {
            uint16_t ch = (uint16_t)((data[i + 1] << 8) | data[i]);
            if (ch == 0) break;
            out[n++] = ch < 128 ? (char)ch : '?';
        }
        while (n > 0 && out[n - 1] == ' ') n--;
        out[n] = '\0';
        return n;
    }
    if (pairs >= 1 && zero_even == pairs && data[0] == 0) {
        size_t n = 0;
        for (size_t i = 0; i + 1 < len && n + 1 < out_cap; i += 2) {
            uint16_t ch = (uint16_t)((data[i] << 8) | data[i + 1]);
            if (ch == 0) break;
            out[n++] = ch < 128 ? (char)ch : '?';
        }
        while (n > 0 && out[n - 1] == ' ') n--;
        out[n] = '\0';
        return n;
    }
    return trim_plain(data, len, out, out_cap);
}

int cu_read_localusername(const char* path, char* out, size_t out_cap)
{
    if (!path || !out || out_cap == 0) return 0;
    out[0] = '\0';
    FILE* f = fopen(path, "rb");
    if (!f) return 0;
    uint8_t buf[256];
    size_t n = fread(buf, 1, sizeof(buf), f);
    fclose(f);
    if (n == 0) return 0;
    return decode_localusername(buf, n, out, out_cap) > 0 ? 1 : 0;
}

static bool read_localusername_path(const std::string& path, char* out, size_t out_cap)
{
    return cu_read_localusername(path.c_str(), out, out_cap) != 0;
}

static void list_uid_homes(const char* home_root, std::vector<std::string>* homes)
{
    homes->clear();
    DIR* d = opendir(home_root);
    if (!d) return;
    struct dirent* e;
    while ((e = readdir(d)) != NULL) {
        if (is_digits8(e->d_name))
            homes->push_back(e->d_name);
    }
    closedir(d);
    std::sort(homes->begin(), homes->end());
}

int cu_match_home(const char* home_root, const char* username,
                  char out_uid8[9], char out_name[128], size_t name_cap)
{
    if (!home_root || !username || !out_uid8 || !out_name || name_cap == 0)
        return -1;
    out_uid8[0] = '\0';
    out_name[0] = '\0';

    char want[CU_MAX_USERNAME];
    snprintf(want, sizeof(want), "%s", username);
    size_t wl = strlen(want);
    while (wl > 0 && (want[wl - 1] == ' ' || want[wl - 1] == '\r' || want[wl - 1] == '\n'))
        want[--wl] = '\0';
    if (wl == 0) return 0;
    char want_lc[CU_MAX_USERNAME];
    snprintf(want_lc, sizeof(want_lc), "%s", want);
    ascii_lower(want_lc);

    std::vector<std::string> homes;
    list_uid_homes(home_root, &homes);
    int matches = 0;
    std::string match_uid, match_name;
    for (size_t i = 0; i < homes.size(); i++) {
        std::string p = std::string(home_root) + "/" + homes[i] + "/localusername";
        char name[CU_MAX_USERNAME];
        if (!read_localusername_path(p, name, sizeof(name))) continue;
        char lc[CU_MAX_USERNAME];
        snprintf(lc, sizeof(lc), "%s", name);
        ascii_lower(lc);
        if (strcmp(lc, want_lc) == 0) {
            matches++;
            if (match_uid.empty()) {
                match_uid = homes[i];
                match_name = name;
            }
        }
    }
    if (matches != 1) return 0;
    snprintf(out_uid8, 9, "%s", match_uid.c_str());
    snprintf(out_name, name_cap, "%s", match_name.c_str());
    return 1;
}

#ifdef __PPU__
static bool get_system_username(char* out, size_t out_cap)
{
    char buf[SYSUTIL_SYSTEMPARAM_CURRENT_USERNAME_SIZE];
    memset(buf, 0, sizeof(buf));
    s32 rc = sysUtilGetSystemParamString(SYSUTIL_SYSTEMPARAM_ID_CURRENT_USERNAME,
                                         buf, sizeof(buf));
    boot_logf("[cu] sysparam rc=%d bytes=%02x %02x %02x %02x %02x %02x %02x %02x",
              (int)rc,
              (unsigned char)buf[0], (unsigned char)buf[1], (unsigned char)buf[2],
              (unsigned char)buf[3], (unsigned char)buf[4], (unsigned char)buf[5],
              (unsigned char)buf[6], (unsigned char)buf[7]);
    if (rc != 0) return false;
    buf[sizeof(buf) - 1] = '\0';
    // The buffer may arrive as UTF-16BE or plain ASCII; decode via helper.
    char dec[128];
    decode_localusername((const uint8_t*)buf, sizeof(buf), dec, sizeof(dec));
    boot_logf("[cu] decoded username='%s'", dec);
    if (dec[0] == '\0') return false;
    snprintf(out, out_cap, "%s", dec);
    return true;
}
#endif

int cu_detect_current_uid(char out_uid8[9], char out_name[128], size_t name_cap)
{
    if (!out_uid8 || !out_name || name_cap == 0) return 0;
    out_uid8[0] = '\0';
    out_name[0] = '\0';
    const char* root = "/dev_hdd0/home";

#ifdef __PPU__
    char uname[CU_MAX_USERNAME];
    if (get_system_username(uname, sizeof(uname))) {
        int mr = cu_match_home(root, uname, out_uid8, out_name, name_cap);
        boot_logf("[cu] match_home '%s' rc=%d uid=%s", uname, mr, out_uid8);
        if (mr == 1)
            return 1;
    }
#endif

    // Fallback: only a console with exactly one home directory is unambiguous.
    std::vector<std::string> homes;
    list_uid_homes(root, &homes);
#ifdef __PPU__
    boot_logf("[cu] fallback homes=%u", (unsigned)homes.size());
#endif
    if (homes.size() != 1) return 0;
    snprintf(out_uid8, 9, "%s", homes[0].c_str());
    std::string p = std::string(root) + "/" + homes[0] + "/localusername";
    read_localusername_path(p, out_name, name_cap);
    return 1;
}
