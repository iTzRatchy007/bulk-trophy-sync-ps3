// PSN account ID lookup for the active user.
// Primary source: /dev_flash2/etc/xRegistry.sys
//   /setting/user/<uid8>/npaccount/accountid (16 lowercase hex chars).
// Fallback: ACCOUNT_ID field in any of the user's savedata PARAM.SFO files.
#ifndef TROPHY_ACCOUNT_H
#define TROPHY_ACCOUNT_H

#include <stdint.h>
#include <stddef.h>

enum {
    ACCT_OK = 0,
    ACCT_ERR_ARG = -1,
    ACCT_ERR_FORMAT = -2,
    ACCT_ERR_NOT_FOUND = -3,
    ACCT_ERR_IO = -4,
};

#define ACCT_ID_LEN 16u
#define XREG_MAX_FILE (4u * 1024u * 1024u)
#define XREG_KEY_TABLE_OFF 0x10u
#define XREG_VALUE_TABLE_OFF 0x10000u

// Parse an xRegistry.sys image and extract the account ID for uid8.
// out receives 17 bytes (16 lowercase hex + NUL).
int acct_from_xregistry(const uint8_t* data, size_t len, const char* uid8,
                        char out[ACCT_ID_LEN + 1]);

// Read an xRegistry.sys file from disk (bounded) and extract the account ID.
int acct_from_xregistry_file(const char* path, const char* uid8,
                             char out[ACCT_ID_LEN + 1]);

// Normalize a 16-char hex account ID to lowercase. Returns 1 if valid.
int acct_normalize(const char* in, char out[ACCT_ID_LEN + 1]);

#endif
