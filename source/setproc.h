// Directory-level trophy set inspection and processing.
// Handles PARAM.PFD verification, TROPTRNS decryption/encryption, TROPUSR
// hash update, backups and atomic writes. Host-testable (plain file paths).
#ifndef TROPHY_SETPROC_H
#define TROPHY_SETPROC_H

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>
#include "trophy.h"

enum {
    SETPROC_OK = 0,
    SETPROC_ERR_IO = -1,
    SETPROC_ERR_PFD = -2,
    SETPROC_ERR_CRYPTO = -3,
    SETPROC_ERR_TROPHY = -4,
    SETPROC_ERR_BACKUP = -5,
    SETPROC_ERR_VERIFY = -6,
    SETPROC_ERR_ARG = -7,
};

struct TrophySetInfo {
    std::string dir;          // full set directory path
    std::string name;         // NPWRxxxxx_00 (directory name)
    std::string title;        // TROPCONF title-name
    std::string npcommid;
    uint32_t total;
    uint32_t unlocked;
    uint32_t synced;
    uint32_t pending_new;     // number of locked trophies
    bool pfd_ok;
    bool pfd_verified;
    bool valid;
    std::string error;
};

// Read a file into a bounded buffer. Returns SETPROC_OK or error.
int sp_read_file(const std::string& path, std::vector<uint8_t>* out, size_t max_len);
int sp_write_file_atomic(const std::string& path, const uint8_t* data, size_t len);

// Inspect one trophy set directory. Never modifies anything.
int sp_inspect_set(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, TrophySetInfo* out);

// Apply the unlock to one set directory. Backs up the three files into
// backup_root/<set>_<unixtime>/ (if backup_root non-empty), decrypts TROPTRNS
// if protected, edits TROPUSR+TROPTRNS, encrypts and resigns PARAM.PFD, writes
// all three back atomically, then re-verifies structure and file hashes.
// Caller sets console identity with pfd_set_console() before calling.
int sp_process_set(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, uint32_t backfill_days,
                   const std::string& backup_root,
                   TrophyUnlockReport* report, std::string* errdetail);

// Unlock a set, optionally rebinding its TROPUSR/PARAM.SFO account ID to
// `account` (16 hex, empty = leave as-is). Caller sets console identity.
int sp_process_set_account(const std::string& dir, const std::string& set_name,
                   uint64_t now_us, uint32_t backfill_days,
                   const std::string& account,
                   const std::string& backup_root,
                   TrophyUnlockReport* report, std::string* errdetail);

// Rebind a set's account ID without touching unlock state: patch TROPUSR.DAT
// and PARAM.SFO ACCOUNTID, refresh hashes and re-sign PARAM.PFD. Backs up the
// original files. No-op (just verifies) when already bound. Never deletes.
int sp_rebind_set(const std::string& dir, const std::string& set_name,
                  const std::string& account, const std::string& backup_root,
                  std::string* errdetail);

// Rebuild _TROPSYS_/TROPSYS.DAT so it indexes exactly the NPWR* set folders
// currently present in trophy_root, using each set's TROPUSR type-5
// signature. Re-encrypts with the built-in TROPSYS key, updates the file hash
// and size in _TROPSYS_/PARAM.PFD, re-signs the PFD, backs up the two old
// TROPSYS files and writes atomically. No-op when the index already matches.
// Never deletes sets. Caller sets console identity when available.
int sp_rebuild_tropsy(const std::string& trophy_root, const std::string& backup_root,
                      bool* changed, uint32_t* set_count, std::string* errdetail);

// Verify a trophy set on disk: NPWR-named directory, PARAM.PFD structure and
// signatures, required files + sizes, TROPTRNS decryption/parse, TROPUSR
// parse and account binding to expected_account (16 lowercase hex), and PFD
// file hashes including console IDPS/uid bindings on PARAM.SFO. Caller must
// call pfd_set_console() for the active user before calling. Read-only.
int sp_verify_set(const std::string& dir, const std::string& set_name,
                  const std::string& expected_account, std::string* errdetail);

// Recursively delete a trophy set directory. Only NPWR* basenames are
// accepted; _TROPSYS_, _BU_* and path traversal are refused. Symlinks are
// unlinked, never followed. Bounded by depth/entry caps.
int sp_delete_set(const std::string& dir, const std::string& set_name,
                  std::string* errdetail);

const char* sp_strerror(int err);

#endif
