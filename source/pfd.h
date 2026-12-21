// PARAM.PFD reader / writer / signer for trophy folders.
// Layout and crypto ported from flatz's pfdtool via bucanero's big-endian
// PS3 port (apollo-ps3) and the buffer-only teardown in apollo-patcher
// (pfd_savedata.c). All scalars are big-endian regardless of host endianness.
#ifndef TROPHY_PFD_H
#define TROPHY_PFD_H

#include <stdint.h>
#include <stddef.h>

enum {
    PFD_OK = 0,
    PFD_ERR_PFD = -1,
    PFD_ERR_VERSION = -2,
    PFD_ERR_NO_ENTRY = -3,
    PFD_ERR_SIZE = -4,
    PFD_ERR_NO_KEY = -5,
    PFD_ERR_PLAIN = -6,
    PFD_ERR_ARG = -7,
    PFD_ERR_MEM = -8,
    PFD_ERR_HASH = -9,
};

#define PFD_MAX_PFD_FILE 65536

// Console identity used by the trophy PARAM.SFO hash keys (indices 2 and 3).
void pfd_set_console(const uint8_t idps[16], const char uid8[9]);
const char* pfd_strerror(int err);

// Returns 1 if pfd is a structurally valid PARAM.PFD (v3 or v4).
int pfd_valid(const uint8_t* pfd, size_t len);

// Decrypt a protected file listed in pfd. `in` is the bytes as stored on disk
// (aligned length). On success writes the logical plaintext to `out`.
int pfd_decrypt_file(const uint8_t* pfd, size_t pfd_len, const char* name,
                     const uint8_t* in, size_t in_len,
                     uint8_t* out, size_t out_cap, size_t* out_len);

// Encrypt `plain` as a protected file, update its size + file hash in pfd and
// re-sign pfd. `out` receives the aligned ciphertext.
int pfd_encrypt_file(uint8_t* pfd, size_t pfd_len, const char* name,
                     const uint8_t* plain, size_t plain_len,
                     uint8_t* out, size_t out_cap, size_t* out_len);

// Record a plaintext (unencrypted) file's size + hash (TROPUSR.DAT) and re-sign.
int pfd_update_file(uint8_t* pfd, size_t pfd_len, const char* name,
                    const uint8_t* plain, size_t plain_len);

// Rebuild the entry signature table, bottom hash and top hash.
int pfd_resign(uint8_t* pfd, size_t pfd_len);

// Check the signature block against the hash table and entry signatures.
// Each out pointer is optional; values are 1 (ok) or 0 (mismatch).
int pfd_verify_structure(const uint8_t* pfd, size_t len,
                         int* top_ok, int* bottom_ok, int* entries_ok);

// Check the stored file hash for `name` against raw on-disk bytes. Files with
// a built-in key (TROPSYS/TROPUSR/TROPTRNS/TROPCONF) or PARAM.SFO hash index 0
// are checkable; unknown files return PFD_ERR_NO_KEY.
int pfd_verify_file(const uint8_t* pfd, size_t len, const char* name,
                    const uint8_t* disk, size_t disk_len, int* ok);

// Logical size recorded in pfd for `name`, or negative error.
long long pfd_file_size(const uint8_t* pfd, size_t len, const char* name);

size_t pfd_align16(size_t n);

#endif
