// Minimal software framebuffer UI over RSX for the trophy unlocker.
// Draws directly into an RSX-local 32-bit XRGB buffer and flips it.
#ifndef TROPHY_UI_H
#define TROPHY_UI_H

#include <stdint.h>

enum UiKey {
    UI_KEY_NONE = 0,
    UI_KEY_UP,
    UI_KEY_DOWN,
    UI_KEY_CROSS,
    UI_KEY_SQUARE,
    UI_KEY_TRIANGLE,
    UI_KEY_START,
    UI_KEY_CIRCLE,
    UI_KEY_SELECT,
};

class Ui {
public:
    Ui();
    ~Ui();
    bool init();
    void shutdown();
    bool active() const { return ctx_ != 0; }
    int width() const { return width_; }
    int height() const { return height_; }

    void clear(uint32_t color);
    void fillRect(int x, int y, int w, int h, uint32_t color);
    void drawText(int x, int y, const char* text, uint32_t color, int scale);
    void drawTextClipped(int x, int y, int max_chars, const char* text, uint32_t color, int scale);
    void present();

private:
    void* ctx_;
    uint32_t* shadow_;
    uint32_t map_size_;
    uint32_t shadow_off_;
    uint32_t* fb_[2];
    uint32_t off_[2];
    int cur_;
    int width_;
    int height_;
    uint32_t* depth_;
    uint32_t depth_off_;
};

uint32_t ui_rgb(uint8_t r, uint8_t g, uint8_t b);

// Poll pad 0, returns edge-triggered key or UI_KEY_NONE.
void pad_init();
void pad_shutdown();
int pad_poll();

#endif
