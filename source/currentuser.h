// Active console user resolution: maps the XMB current username to
// /dev_hdd0/home/<uid8>. Never widens to all users when detection fails.
#ifndef TROPHY_CURRENTUSER_H
#define TROPHY_CURRENTUSER_H

#include <stddef.h>

// Match a username against /dev_hdd0/home/<uid8>/localusername.
// Returns 1 on unique match (out_uid8 filled with 8 digits + NUL, out_name
// with the matched localusername), 0 on no match, -1 on argument/IO error.
int cu_match_home(const char* home_root, const char* username,
                  char out_uid8[9], char out_name[128], size_t name_cap);

// Detect the active user. On PPU reads the current username from sysUtil;
// falls back to a single-home console only, otherwise fails closed (0).
// Returns 1 on success, 0 if no unique active home could be determined.
int cu_detect_current_uid(char out_uid8[9], char out_name[128], size_t name_cap);

// Read and decode a localusername file (ASCII or UTF-16BE/LE).
// Returns 1 on success, 0 if missing/empty/oversized.
int cu_read_localusername(const char* path, char* out, size_t out_cap);

#endif
