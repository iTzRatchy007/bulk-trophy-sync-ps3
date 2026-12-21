#include "ui.h"
#include "font8x8.h"
#include <string.h>
#include <stdlib.h>

#ifdef __PPU__
#include <ppu-lv2.h>
#include <sysutil/video.h>
#include <rsx/gcm_sys.h>
#include <rsx/rsx.h>
#include <io/pad.h>
#include <unistd.h>
#include <malloc.h>
#endif

#include "log.h"

uint32_t ui_rgb(uint8_t r, uint8_t g, uint8_t b)
{
    return ((uint32_t)r << 16) | ((uint32_t)g << 8) | b;
}

Ui::Ui()
    : ctx_(0), shadow_(0), map_size_(0), shadow_off_(0), cur_(0), width_(0), height_(0),
      depth_(0), depth_off_(0)
{
    fb_[0] = fb_[1] = 0;
    off_[0] = off_[1] = 0;
}

Ui::~Ui()
{
    shutdown();
}

#ifdef __PPU__

#define UI_CMD_SIZE (1024 * 1024)
#define UI_IO_SIZE  (32 * 1024 * 1024)

static int g_first_flip = 1;

static void ui_wait_flip(void)
{
    while (gcmGetFlipStatus() != 0)
        usleep(200);
    gcmResetFlipStatus();
}

bool Ui::init()
{
    videoState state;
    videoResolution res;
    videoConfiguration vconfig;
    gcmContextData* ctx = 0;
    void* io = memalign(1024 * 1024, UI_IO_SIZE);
    s32 r;
    s32 vc;
    size_t fb_bytes;

    boot_logf("[ui] init start");
    if (!io) {
        boot_logf("[ui] io alloc failed");
        return false;
    }
    memset(io, 0, UI_IO_SIZE);

    r = rsxInit(&ctx, UI_CMD_SIZE, UI_IO_SIZE, io);
    boot_logf("[ui] rsxInit ret=%d ctx=%p", (int)r, (void*)ctx);
    if (r != 0 || !ctx) {
        free(io);
        return false;
    }
    ctx_ = ctx;

    if (videoGetState(0, 0, &state) != 0) { boot_logf("[ui] videoGetState failed"); goto fail; }
    if (videoGetResolution(state.displayMode.resolution, &res) != 0) { boot_logf("[ui] videoGetResolution failed"); goto fail; }
    width_ = res.width;
    height_ = res.height;
    boot_logf("[ui] mode res=%dx%d", width_, height_);

    memset(&vconfig, 0, sizeof(vconfig));
    vconfig.resolution = state.displayMode.resolution;
    vconfig.format = VIDEO_BUFFER_FORMAT_XRGB;
    vconfig.pitch = res.width * sizeof(uint32_t);
    vconfig.aspect = state.displayMode.aspect;
    boot_logf("[ui] video state=%d aspect=%d", (int)state.state, (int)state.displayMode.aspect);
    vc = videoConfigure(0, &vconfig, NULL, 0);
    boot_logf("[ui] videoConfigure ret=%d", (int)vc);
    if (vc != 0) goto fail;
    if (videoGetState(0, 0, &state) == 0)
        boot_logf("[ui] post-config res=%dx%d", res.width, res.height);

    gcmSetFlipMode(GCM_FLIP_VSYNC);
    gcmResetFlipStatus();
    g_first_flip = 1;

    for (int i = 0; i < 2; i++) {
        fb_[i] = (uint32_t*)rsxMemalign(64, (size_t)width_ * (size_t)height_ * 4);
        if (!fb_[i]) { boot_logf("[ui] fb%d alloc failed", i); goto fail; }
        if (rsxAddressToOffset(fb_[i], &off_[i]) != 0) { boot_logf("[ui] fb%d offset failed", i); goto fail; }
        if (gcmSetDisplayBuffer((u32)i, off_[i], res.width * 4, width_, height_) != 0) { boot_logf("[ui] display buf %d failed", i); goto fail; }
    }
    depth_ = (uint32_t*)rsxMemalign(64, (size_t)width_ * (size_t)height_ * 4);
    if (!depth_)
        boot_logf("[ui] depth alloc skipped");
    else if (rsxAddressToOffset(depth_, &depth_off_) != 0)
        boot_logf("[ui] depth offset failed");

    // CPU renders into cached main memory, then DMA-copies to the RSX display buffer.
    // Writing pixels straight into RSX-local memory from the PPU is slow enough to look frozen.
    fb_bytes = (size_t)width_ * (size_t)height_ * 4;
    map_size_ = (uint32_t)((fb_bytes + 0xFFFFF) & ~(size_t)0xFFFFF);
    shadow_ = (uint32_t*)memalign(1024 * 1024, map_size_);
    if (!shadow_) { boot_logf("[ui] shadow alloc failed"); goto fail; }
    memset(shadow_, 0, map_size_);
    if (gcmMapMainMemory(shadow_, map_size_, &shadow_off_) != 0) {
        boot_logf("[ui] gcmMapMainMemory failed");
        goto fail;
    }
    boot_logf("[ui] shadow mapped off=0x%x size=%u", (unsigned)shadow_off_, (unsigned)map_size_);
    cur_ = 0;
    boot_logf("[ui] init ok");
    return true;

fail:
    shutdown();
    return false;
}

void Ui::shutdown()
{
    if (shadow_) { free(shadow_); shadow_ = 0; }
    if (depth_) { rsxFree(depth_); depth_ = 0; }
    for (int i = 0; i < 2; i++) {
        if (fb_[i]) { rsxFree(fb_[i]); fb_[i] = 0; }
    }
    if (ctx_) {
        rsxFinish((gcmContextData*)ctx_, 1);
        ctx_ = 0;
    }
}

void Ui::clear(uint32_t color)
{
    if (!shadow_) return;
    int w = width_;
    int h = height_;
    if (w <= 0 || h <= 0) return;
    uint32_t* row = shadow_;
    for (int x = 0; x < w; x++)
        row[x] = color;
    for (int y = 1; y < h; y++)
        memcpy(shadow_ + (size_t)y * w, row, (size_t)w * sizeof(uint32_t));
}

void Ui::fillRect(int x, int y, int w, int h, uint32_t color)
{
    if (!shadow_) return;
    int x0 = x < 0 ? 0 : x;
    int y0 = y < 0 ? 0 : y;
    int x1 = x + w > width_ ? width_ : x + w;
    int y1 = y + h > height_ ? height_ : y + h;
    for (int yy = y0; yy < y1; yy++) {
        uint32_t* row = shadow_ + (size_t)yy * width_;
        for (int xx = x0; xx < x1; xx++)
            row[xx] = color;
    }
}

void Ui::drawText(int x, int y, const char* text, uint32_t color, int scale)
{
    if (!shadow_ || !text) return;
    if (scale < 1) scale = 1;
    if (scale > 4) scale = 4;
    int cx = x;
    for (const unsigned char* p = (const unsigned char*)text; *p; p++) {
        unsigned char ch = *p;
        if (ch >= 128) ch = '?';
        if (ch == '\n') { y += 8 * scale; cx = x; continue; }
        const unsigned char* glyph = font8x8_basic[ch];
        for (int gy = 0; gy < 8; gy++) {
            unsigned char bits = glyph[gy];
            if (!bits) continue;
            for (int gx = 0; gx < 8; gx++) {
                if (!(bits & (1u << gx))) continue;
                int px = cx + gx * scale;
                int py = y + gy * scale;
                if (px < 0 || py < 0 || px + scale > width_ || py + scale > height_)
                    continue;
                for (int sy = 0; sy < scale; sy++) {
                    uint32_t* row = shadow_ + (size_t)(py + sy) * width_;
                    for (int sx = 0; sx < scale; sx++)
                        row[px + sx] = color;
                }
            }
        }
        cx += 8 * scale;
    }
}

void Ui::drawTextClipped(int x, int y, int max_chars, const char* text, uint32_t color, int scale)
{
    if (!text) return;
    char buf[256];
    int n = 0;
    while (text[n] && n < max_chars && n < (int)sizeof(buf) - 1) {
        buf[n] = text[n];
        n++;
    }
    buf[n] = '\0';
    drawText(x, y, buf, color, scale);
}

void Ui::present()
{
    if (!ctx_ || !shadow_ || !fb_[cur_]) return;
    gcmContextData* ctx = (gcmContextData*)ctx_;
    static int s_present_logged = 0;
    if (!s_present_logged) boot_logf("[ui] present copy");
    size_t pixels = (size_t)width_ * (size_t)height_;
    uint32_t* dst = fb_[cur_];
    const uint32_t* src = shadow_;
    size_t qwords = pixels / 2;
    unsigned long long* d64 = (unsigned long long*)dst;
    const unsigned long long* s64 = (const unsigned long long*)src;
    for (size_t i = 0; i < qwords; i++)
        d64[i] = s64[i];
    if (pixels & 1u)
        dst[pixels - 1] = src[pixels - 1];
    __asm__ __volatile__("sync" : : : "memory");
    if (g_first_flip) {
        gcmResetFlipStatus();
        g_first_flip = 0;
    } else {
        ui_wait_flip();
    }
    if (gcmSetFlip(ctx, (u32)cur_) != 0) {
        boot_logf("[ui] gcmSetFlip failed");
        return;
    }
    rsxFlushBuffer(ctx);
    gcmSetWaitFlip(ctx);
    cur_ ^= 1;
    if (!s_present_logged) { boot_logf("[ui] present done"); s_present_logged = 1; }
}

static padData g_pad_prev;
static int g_pad_ready = 0;

void pad_init()
{
    memset(&g_pad_prev, 0, sizeof(g_pad_prev));
    g_pad_ready = 0;
    ioPadInit(7);
}

void pad_shutdown()
{
    ioPadEnd();
}

static bool pad_bit(const padData& d, int which)
{
    switch (which) {
    case 0: return d.BTN_UP != 0;
    case 1: return d.BTN_DOWN != 0;
    case 2: return d.BTN_CROSS != 0;
    case 3: return d.BTN_SQUARE != 0;
    case 4: return d.BTN_TRIANGLE != 0;
    case 5: return d.BTN_START != 0;
    case 6: return d.BTN_CIRCLE != 0;
    case 7: return d.BTN_SELECT != 0;
    default: return false;
    }
}

int pad_poll()
{
    padInfo info;
    padData d;
    memset(&info, 0, sizeof(info));
    if (ioPadGetInfo(&info) != 0 || !info.status[0])
        return UI_KEY_NONE;
    memset(&d, 0, sizeof(d));
    if (ioPadGetData(0, &d) != 0)
        return UI_KEY_NONE;
    if (!g_pad_ready) {
        g_pad_prev = d;
        g_pad_ready = 1;
    }
    int key = UI_KEY_NONE;
    if (!pad_bit(g_pad_prev, 0) && pad_bit(d, 0)) key = UI_KEY_UP;
    else if (!pad_bit(g_pad_prev, 1) && pad_bit(d, 1)) key = UI_KEY_DOWN;
    else if (!pad_bit(g_pad_prev, 2) && pad_bit(d, 2)) key = UI_KEY_CROSS;
    else if (!pad_bit(g_pad_prev, 3) && pad_bit(d, 3)) key = UI_KEY_SQUARE;
    else if (!pad_bit(g_pad_prev, 4) && pad_bit(d, 4)) key = UI_KEY_TRIANGLE;
    else if (!pad_bit(g_pad_prev, 5) && pad_bit(d, 5)) key = UI_KEY_START;
    else if (!pad_bit(g_pad_prev, 6) && pad_bit(d, 6)) key = UI_KEY_CIRCLE;
    else if (!pad_bit(g_pad_prev, 7) && pad_bit(d, 7)) key = UI_KEY_SELECT;
    g_pad_prev = d;
    return key;
}

#else  // host stubs

bool Ui::init() { return false; }
void Ui::shutdown() {}
void Ui::clear(uint32_t) {}
void Ui::fillRect(int, int, int, int, uint32_t) {}
void Ui::drawText(int, int, const char*, uint32_t, int) {}
void Ui::drawTextClipped(int, int, int, const char*, uint32_t, int) {}
void Ui::present() {}
void pad_init() {}
void pad_shutdown() {}
int pad_poll() { return UI_KEY_NONE; }

#endif
