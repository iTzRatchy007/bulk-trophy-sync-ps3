#include "account.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <string>

static uint16_t rd16be(const uint8_t* p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static bool hex16(const uint8_t* p)
{
    for (int i = 0; i < (int)ACCT_ID_LEN; i++) {
        char c = (char)p[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')))
            return false;
    }
    return true;
}

int acct_normalize(const char* in, char out[ACCT_ID_LEN + 1])
{
    if (!in || !out) return 0;
    for (int i = 0; i < (int)ACCT_ID_LEN; i++) {
        char c = in[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'))) {
            out[0] = '\0';
            return 0;
        }
        out[i] = c;
    }
    out[ACCT_ID_LEN] = '\0';
    return 1;
}

static bool key_is_target(const uint8_t* data, size_t len, size_t key_pos,
                          size_t str_len, const std::string& target)
{
    if (key_pos + 5 + str_len >= len) return false;
    if (str_len != target.size()) return false;
    return memcmp(data + key_pos + 5, target.data(), str_len) == 0;
}

int acct_from_xregistry(const uint8_t* data, size_t len, const char* uid8,
                        char out[ACCT_ID_LEN + 1])
{
    if (!data || !uid8 || !out) return ACCT_ERR_ARG;
    out[0] = '\0';
    if (len < XREG_VALUE_TABLE_OFF + 16 || len > XREG_MAX_FILE)
        return ACCT_ERR_FORMAT;
    if (strlen(uid8) != 8) return ACCT_ERR_ARG;

    static const uint8_t magic[16] = {
        0xBC,0xAD,0xAD,0xBC, 0x00,0x00,0x00,0x90,
        0x00,0x00,0x00,0x02, 0xBC,0xAD,0xAD,0xBC };
    if (memcmp(data, magic, 16) != 0)
        return ACCT_ERR_FORMAT;

    std::string target = std::string("/setting/user/") + uid8 + "/npaccount/accountid";

    // Key table: [unk0 u16][str_len u16][type u8][str[str_len+1]]
    // Terminator: AA BB CC DD EE. Record the byte offset of the target key.
    long target_pos = -1;
    size_t off = XREG_KEY_TABLE_OFF;
    int key_count = 0;
    while (off + 5 <= len && key_count < 65536) {
        uint16_t unk0 = rd16be(data + off);
        uint16_t slen = rd16be(data + off + 2);
        uint8_t type = data[off + 4];
        if (unk0 == 0xAABB && slen == 0xCCDD && type == 0xEE)
            break;
        size_t rec = 5u + (size_t)slen + 1u;
        if (off + rec > len) return ACCT_ERR_FORMAT;
        if (key_is_target(data, len, off, slen, target))
            target_pos = (long)off;
        off += rec;
        key_count++;
    }
    if (target_pos < 0)
        return ACCT_ERR_NOT_FOUND;

    // Value table at 0x10000:
    // [unk1 u16][entry_off u16][unk2 u16][dlen u16][dtype u8][data[dlen+1]]
    // entry_off + 0x10 is the key table offset of the owning key.
    // Terminator: AA BB CC DD EE 00.
    off = XREG_VALUE_TABLE_OFF;
    int val_count = 0;
    while (off + 9 <= len && val_count < 131072) {
        uint16_t unk1 = rd16be(data + off);
        uint16_t eoff = rd16be(data + off + 2);
        uint16_t unk2 = rd16be(data + off + 4);
        uint16_t dlen = rd16be(data + off + 6);
        if (unk1 == 0xAABB && eoff == 0xCCDD && (unk2 >> 8) == 0xEE)
            break;
        size_t rec = 9u + (size_t)dlen + 1u;
        if (off + rec > len) return ACCT_ERR_FORMAT;
        if ((long)((size_t)eoff + XREG_KEY_TABLE_OFF) == target_pos) {
            // Value is a NUL padded ASCII hex string; dtype 2 = string.
            if (dlen + 1u < ACCT_ID_LEN) return ACCT_ERR_FORMAT;
            if (!hex16(data + off + 9)) return ACCT_ERR_FORMAT;
            return acct_normalize((const char*)(data + off + 9), out)
                       ? ACCT_OK : ACCT_ERR_FORMAT;
        }
        off += rec;
        val_count++;
    }
    return ACCT_ERR_NOT_FOUND;
}

int acct_from_xregistry_file(const char* path, const char* uid8,
                             char out[ACCT_ID_LEN + 1])
{
    if (!path || !uid8 || !out) return ACCT_ERR_ARG;
    out[0] = '\0';
    FILE* f = fopen(path, "rb");
    if (!f) return ACCT_ERR_IO;
    if (fseek(f, 0, SEEK_END) != 0) { fclose(f); return ACCT_ERR_IO; }
    long sz = ftell(f);
    if (sz < (long)(XREG_VALUE_TABLE_OFF + 16) || (unsigned long)sz > XREG_MAX_FILE) {
        fclose(f);
        return ACCT_ERR_FORMAT;
    }
    rewind(f);
    uint8_t* buf = (uint8_t*)malloc((size_t)sz);
    if (!buf) { fclose(f); return ACCT_ERR_IO; }
    size_t got = fread(buf, 1, (size_t)sz, f);
    fclose(f);
    if (got != (size_t)sz) {
        free(buf);
        return ACCT_ERR_IO;
    }
    int rc = acct_from_xregistry(buf, (size_t)sz, uid8, out);
    free(buf);
    return rc;
}
