// PARAM.SFO container reader / account-ID patcher (little-endian scalar fields).
// File layout: 20-byte header, entry table (16 bytes each), key table, data table.
#ifndef TROPHY_SFOTOOL_H
#define TROPHY_SFOTOOL_H

#include <stdint.h>
#include <stddef.h>

enum {
    SFO_OK = 0,
    SFO_ERR_FORMAT = -1,
    SFO_ERR_FIELD = -2,
    SFO_ERR_ARG = -3,
    SFO_ERR_SIZE = -4,
};

#define SFO_MAX_FILE       (1024u * 1024u)
#define SFO_MAX_ENTRIES    8192u
#define SFO_ACCT_ID_LEN    16u
#define SFO_PARAMS_ACCT_OFF 0x30u

struct SfoEntry {
    uint16_t fmt;
    uint32_t len;
    uint32_t max_len;
    uint32_t data_off;
    size_t value_pos;
};

// Parse and bounds-check the SFO header/tables. Returns SFO_OK or error.
int sfo_valid(const uint8_t* data, size_t len);

// Locate a key's value slice. Returns SFO_OK or SFO_ERR_FIELD.
int sfo_find_field(const uint8_t* data, size_t len, const char* key,
                   size_t* value_pos, uint32_t* value_len, uint32_t* max_len);

// Read a UTF-8 string key (NUL terminated, bounded by out_cap).
int sfo_get_string(const uint8_t* data, size_t len, const char* key,
                   char* out, size_t out_cap);

// Read the 16-char ASCII account ID from ACCOUNT_ID or PARAMS+0x30.
// out must hold at least 17 bytes.
int sfo_get_account_id(const uint8_t* data, size_t len, char out[SFO_ACCT_ID_LEN + 1]);

// Write the 16-char lowercase hex account ID to ACCOUNT_ID and PARAMS+0x30.
// Returns SFO_ERR_FIELD if neither field exists, SFO_ERR_ARG on bad account.
int sfo_patch_account(uint8_t* data, size_t len, const char account[SFO_ACCT_ID_LEN + 1]);

// Trophy PARAM.SFO: write the 16-char lowercase hex account ID to the
// ACCOUNTID field (len must be at least 16). Returns SFO_OK, SFO_ERR_FIELD
// when the field is missing, SFO_ERR_ARG on bad account/fmt.
int sfo_patch_trophy_account(uint8_t* data, size_t len, const char account[SFO_ACCT_ID_LEN + 1]);

// Read the 16-char account ID from the trophy PARAM.SFO ACCOUNTID field.
int sfo_get_trophy_account(const uint8_t* data, size_t len, char out[SFO_ACCT_ID_LEN + 1]);

bool sfo_is_hex16(const char* s);

#endif
