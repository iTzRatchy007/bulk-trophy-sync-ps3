// Savedata inspection and resigning (PARAM.SFO + PARAM.PFD).
// Rebinds a save folder to the active console identity / PSN account ID:
// decrypt-free flow -- patch PARAM.SFO (ACCOUNT_ID + PARAMS account field),
// recompute PARAM.PFD hashes (index 0..3), regenerate the PFD signature,
// back up originals and write atomically.
#ifndef TROPHY_SAVEPROC_H
#define TROPHY_SAVEPROC_H

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>
#include "sfotool.h"
#include "account.h"

enum {
    SAVE_OK = 0,
    SAVE_ERR_ARG = -1,
    SAVE_ERR_IO = -2,
    SAVE_ERR_FORMAT = -3,
    SAVE_ERR_PFD = -4,
    SAVE_ERR_ACCOUNT = -5,
    SAVE_ERR_BACKUP = -6,
    SAVE_ERR_VERIFY = -7,
};

#define SAVE_MAX_SFO (1024u * 1024u)
#define SAVE_MAX_PFD (2u * 1024u * 1024u)

struct SaveInfo {
    std::string name;      // savedata directory name
    std::string dir;       // full directory path
    std::string title;     // PARAM.SFO TITLE
    std::string account;   // current ACCOUNT_ID (16 lowercase hex)
    std::string error;
    bool valid;            // SFO + PFD parse and PFD structure verify
    bool pfd_ok;           // PARAM.SFO hash valid (index 0 + 2 + 3)
};

// Inspect one savedata directory. Read-only.
int sv_inspect_save(const std::string& dir, const std::string& name, SaveInfo* out);

// Find an account ID from PARAM.SFO files in <savedata_root>/*/. Read-only.
// Returns SAVE_OK and fills out[17] lowercase hex, or SAVE_ERR_ACCOUNT.
int sv_find_account_from_saves(const std::string& savedata_root,
                               char out[ACCT_ID_LEN + 1]);

// Resign one save for `account` on the console identified by idps/uid8:
// patch PARAM.SFO, rehash + re-sign PARAM.PFD, verify, back up originals to
// backup_root/save_<name>_<unixtime>/, write atomically. Returns SAVE_OK.
// Caller must ensure pfd_set_console(idps, uid8) context (done internally).
int sv_resign_save(const std::string& dir, const std::string& name,
                   const uint8_t idps[16], int idps_ok,
                   const char uid8[9], const char account[ACCT_ID_LEN + 1],
                   const std::string& backup_root, std::string* errdetail);

const char* sv_strerror(int err);

#endif
