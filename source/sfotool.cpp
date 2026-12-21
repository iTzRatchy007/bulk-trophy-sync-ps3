#include "sfotool.h"
#include <string.h>
#include <stdio.h>

static uint16_t rd16(const uint8_t* p)
{
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t rd32(const uint8_t* p)
{
    return (uint32_t)p[0] | ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) | ((uint32_t)p[3] << 24);
}

bool sfo_is_hex16(const char* s)
{
    if (!s) return false;
    for (int i = 0; i < (int)SFO_ACCT_ID_LEN; i++) {
        char c = s[i];
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') ||
              (c >= 'A' && c <= 'F')))
            return false;
    }
    return s[0] != '\0' && s[SFO_ACCT_ID_LEN] == '\0';
}

static bool sfo_header(const uint8_t* data, size_t len, uint32_t* key_start,
                       uint32_t* data_start, uint32_t* count)
{
    if (!data || len < 20)
        return false;
    if (data[0] != 0x00 || data[1] != 'P' || data[2] != 'S' || data[3] != 'F')
        return false;
    uint32_t ks = rd32(data + 8);
    uint32_t ds = rd32(data + 12);
    uint32_t n = rd32(data + 16);
    if (n == 0 || n > SFO_MAX_ENTRIES)
        return false;
    if ((uint64_t)20 + (uint64_t)n * 16u > len)
        return false;
    if ((uint64_t)ks > len || (uint64_t)ds > len)
        return false;
    if (ks < 20u + n * 16u || ds < ks)
        return false;
    *key_start = ks;
    *data_start = ds;
    *count = n;
    return true;
}

int sfo_valid(const uint8_t* data, size_t len)
{
    uint32_t ks = 0, ds = 0, n = 0;
    if (!sfo_header(data, len, &ks, &ds, &n))
        return SFO_ERR_FORMAT;
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t* e = data + 20 + (size_t)i * 16;
        uint16_t key_off = rd16(e);
        uint32_t dlen = rd32(e + 4);
        uint32_t doff = rd32(e + 12);
        uint64_t kp = (uint64_t)ks + key_off;
        if (kp >= (uint64_t)ds || kp >= len)
            return SFO_ERR_FORMAT;
        // Key must be NUL-terminated before the data table.
        size_t limit = ds <= len ? ds : len;
        bool term = false;
        for (size_t p = (size_t)kp; p < limit; p++) {
            if (data[p] == 0) { term = true; break; }
        }
        if (!term)
            return SFO_ERR_FORMAT;
        if ((uint64_t)doff > len || (uint64_t)dlen > (uint64_t)len - (uint64_t)ds - doff)
            return SFO_ERR_FORMAT;
    }
    return SFO_OK;
}

int sfo_find_field(const uint8_t* data, size_t len, const char* key,
                   size_t* value_pos, uint32_t* value_len, uint32_t* max_len)
{
    uint32_t ks = 0, ds = 0, n = 0;
    if (!key)
        return SFO_ERR_ARG;
    if (!sfo_header(data, len, &ks, &ds, &n))
        return SFO_ERR_FORMAT;
    size_t klen = strlen(key);
    for (uint32_t i = 0; i < n; i++) {
        const uint8_t* e = data + 20 + (size_t)i * 16;
        uint16_t key_off = rd16(e);
        uint32_t dlen = rd32(e + 4);
        uint32_t dmax = rd32(e + 8);
        uint32_t doff = rd32(e + 12);
        uint64_t kp = (uint64_t)ks + key_off;
        if (kp >= (uint64_t)ds || kp >= len)
            return SFO_ERR_FORMAT;
        size_t limit = ds <= len ? (size_t)ds : len;
        if ((size_t)kp + klen >= limit)
            continue;
        if (memcmp(data + (size_t)kp, key, klen) != 0 || data[(size_t)kp + klen] != 0)
            continue;
        uint64_t vp = (uint64_t)ds + doff;
        if (vp > len || (uint64_t)dlen > (uint64_t)len - vp)
            return SFO_ERR_FORMAT;
        if (value_pos) *value_pos = (size_t)vp;
        if (value_len) *value_len = dlen;
        if (max_len)   *max_len = dmax;
        return SFO_OK;
    }
    return SFO_ERR_FIELD;
}

int sfo_get_string(const uint8_t* data, size_t len, const char* key,
                   char* out, size_t out_cap)
{
    if (!out || out_cap == 0)
        return SFO_ERR_ARG;
    out[0] = '\0';
    size_t pos = 0;
    uint32_t dlen = 0;
    int rc = sfo_find_field(data, len, key, &pos, &dlen, NULL);
    if (rc != SFO_OK)
        return rc;
    size_t n = 0;
    while (n < dlen && n + 1 < out_cap && data[pos + n] != 0) {
        out[n] = (char)data[pos + n];
        n++;
    }
    out[n] = '\0';
    return SFO_OK;
}

int sfo_get_account_id(const uint8_t* data, size_t len,
                       char out[SFO_ACCT_ID_LEN + 1])
{
    if (!out)
        return SFO_ERR_ARG;
    out[0] = '\0';
    size_t pos = 0;
    uint32_t dlen = 0;
    if (sfo_find_field(data, len, "ACCOUNT_ID", &pos, &dlen, NULL) == SFO_OK &&
        dlen >= SFO_ACCT_ID_LEN) {
        char tmp[SFO_ACCT_ID_LEN + 1];
        memcpy(tmp, data + pos, SFO_ACCT_ID_LEN);
        tmp[SFO_ACCT_ID_LEN] = '\0';
        if (sfo_is_hex16(tmp)) {
            memcpy(out, tmp, SFO_ACCT_ID_LEN + 1);
            return SFO_OK;
        }
    }
    if (sfo_find_field(data, len, "PARAMS", &pos, &dlen, NULL) == SFO_OK &&
        dlen >= SFO_PARAMS_ACCT_OFF + SFO_ACCT_ID_LEN) {
        char tmp[SFO_ACCT_ID_LEN + 1];
        memcpy(tmp, data + pos + SFO_PARAMS_ACCT_OFF, SFO_ACCT_ID_LEN);
        tmp[SFO_ACCT_ID_LEN] = '\0';
        if (sfo_is_hex16(tmp)) {
            memcpy(out, tmp, SFO_ACCT_ID_LEN + 1);
            return SFO_OK;
        }
    }
    return SFO_ERR_FIELD;
}

int sfo_patch_account(uint8_t* data, size_t len,
                      const char account[SFO_ACCT_ID_LEN + 1])
{
    if (!data || !sfo_is_hex16(account))
        return SFO_ERR_ARG;
    if (sfo_valid(data, len) != SFO_OK)
        return SFO_ERR_FORMAT;

    size_t pos = 0;
    uint32_t dlen = 0;
    int written = 0;
    if (sfo_find_field(data, len, "ACCOUNT_ID", &pos, &dlen, NULL) == SFO_OK &&
        dlen >= SFO_ACCT_ID_LEN) {
        memcpy(data + pos, account, SFO_ACCT_ID_LEN);
        written++;
    }
    if (sfo_find_field(data, len, "PARAMS", &pos, &dlen, NULL) == SFO_OK &&
        dlen >= SFO_PARAMS_ACCT_OFF + SFO_ACCT_ID_LEN) {
        memcpy(data + pos + SFO_PARAMS_ACCT_OFF, account, SFO_ACCT_ID_LEN);
        written++;
    }
    if (written == 0)
        return SFO_ERR_FIELD;
    return SFO_OK;
}

int sfo_get_trophy_account(const uint8_t* data, size_t len,
                           char out[SFO_ACCT_ID_LEN + 1])
{
    if (!out)
        return SFO_ERR_ARG;
    out[0] = '\0';
    size_t pos = 0;
    uint32_t dlen = 0;
    if (sfo_find_field(data, len, "ACCOUNTID", &pos, &dlen, NULL) != SFO_OK ||
        dlen < SFO_ACCT_ID_LEN)
        return SFO_ERR_FIELD;
    char tmp[SFO_ACCT_ID_LEN + 1];
    memcpy(tmp, data + pos, SFO_ACCT_ID_LEN);
    tmp[SFO_ACCT_ID_LEN] = '\0';
    if (!sfo_is_hex16(tmp))
        return SFO_ERR_FIELD;
    for (int i = 0; i < (int)SFO_ACCT_ID_LEN; i++) {
        if (tmp[i] >= 'A' && tmp[i] <= 'F') tmp[i] = (char)(tmp[i] - 'A' + 'a');
    }
    memcpy(out, tmp, SFO_ACCT_ID_LEN + 1);
    return SFO_OK;
}

int sfo_patch_trophy_account(uint8_t* data, size_t len,
                             const char account[SFO_ACCT_ID_LEN + 1])
{
    if (!data || !sfo_is_hex16(account))
        return SFO_ERR_ARG;
    if (sfo_valid(data, len) != SFO_OK)
        return SFO_ERR_FORMAT;
    size_t pos = 0;
    uint32_t dlen = 0, dmax = 0;
    if (sfo_find_field(data, len, "ACCOUNTID", &pos, &dlen, &dmax) != SFO_OK ||
        dlen < SFO_ACCT_ID_LEN || dmax < SFO_ACCT_ID_LEN)
        return SFO_ERR_FIELD;
    char norm[SFO_ACCT_ID_LEN + 1];
    memcpy(norm, account, SFO_ACCT_ID_LEN);
    norm[SFO_ACCT_ID_LEN] = '\0';
    for (int i = 0; i < (int)SFO_ACCT_ID_LEN; i++) {
        if (norm[i] >= 'A' && norm[i] <= 'F') norm[i] = (char)(norm[i] - 'A' + 'a');
    }
    memcpy(data + pos, norm, SFO_ACCT_ID_LEN);
    return SFO_OK;
}
