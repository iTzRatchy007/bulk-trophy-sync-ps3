// Tiny append-only boot log so launch failures leave a trail on HDD.
// Uses raw lv2 syscalls so logging works even if newlib stdio is not ready yet.
#include "log.h"
#include <stdarg.h>
#include <stdio.h>
#include <string.h>

#ifdef __PPU__
#include <ppu-types.h>
#include <sys/file.h>

#define BOOT_LOG_PATH  "/dev_hdd0/game/TROPUNLK1/USRDIR/boot.log"
#define EARLY_LOG_PATH "/dev_hdd0/game/TROPUNLK1/USRDIR/early.log"

static void raw_write(const char* path, const char* buf, unsigned len, int truncate, int sync)
{
    s32 fd = -1;
    s32 flags = SYS_O_WRONLY | SYS_O_CREAT | (truncate ? SYS_O_TRUNC : SYS_O_APPEND);
    if (sysLv2FsOpen(path, flags, &fd, 0, 0, 0) != 0 || fd < 0)
        return;
    u64 done = 0;
    while (done < (u64)len) {
        u64 wrote = 0;
        if (sysLv2FsWrite(fd, buf + done, (u64)(len - done), &wrote) != 0 || wrote == 0)
            break;
        done += wrote;
    }
    if (sync)
        sysLv2FsFsync(fd);
    sysLv2FsClose(fd);
}

__attribute__((constructor)) static void boot_early_ctor(void)
{
    raw_write(EARLY_LOG_PATH, "ctor\n", 5, 0, 1);
}

static char g_logbuf[8192];
static unsigned g_loglen = 0;

static void log_flush(int sync)
{
    if (g_loglen == 0)
        return;
    raw_write(BOOT_LOG_PATH, g_logbuf, g_loglen, 0, sync);
    g_loglen = 0;
}

void boot_log_reset(void)
{
    g_loglen = 0;
    raw_write(BOOT_LOG_PATH, "", 0, 1, 1);
}

void boot_logf(const char* fmt, ...)
{
    char buf[512];
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sizeof(buf) - 1, fmt, ap);
    va_end(ap);
    if (n < 0)
        return;
    unsigned len = (unsigned)n;
    if (len > sizeof(buf) - 2)
        len = sizeof(buf) - 2;
    buf[len++] = '\n';
    // Buffer high-volume scan lines in RAM; only [ui]/[main] lines hit disk
    // immediately so launch/scan is not gated on thousands of fs opens.
    int sync = (strncmp(buf, "[ui]", 4) == 0 || strncmp(buf, "[main]", 6) == 0 ||
                strncmp(buf, "[acct]", 6) == 0 || strncmp(buf, "[verify]", 8) == 0 ||
                strncmp(buf, "[repair]", 8) == 0 || strncmp(buf, "[apply]", 7) == 0);
    if (sync) {
        log_flush(0);
        raw_write(BOOT_LOG_PATH, buf, len, 0, 1);
        return;
    }
    if (g_loglen + len > sizeof(g_logbuf))
        log_flush(0);
    memcpy(g_logbuf + g_loglen, buf, len);
    g_loglen += len;
}

#else

void boot_log_reset(void) {}
void boot_logf(const char* fmt, ...) { (void)fmt; }

#endif
