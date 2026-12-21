// TROPCONF.SFM parser and TROPUSR.DAT / TROPTRNS.DAT editor.
// Port of the validated Python path in ps3_trophy_bulk/trophy_bulk.py; all
// scalars big-endian, sizes bounded, fail closed on malformed input.
#ifndef TROPHY_TROPHY_H
#define TROPHY_TROPHY_H

#include <stdint.h>
#include <stddef.h>
#include <string>
#include <vector>

enum {
    TROPHE_OK = 0,
    TROPHE_ERR_MAGIC = -1,
    TROPHE_ERR_SHORT = -2,
    TROPHE_ERR_RECORDS = -3,
    TROPHE_ERR_LAYOUT = -4,
    TROPHE_ERR_XML = -5,
    TROPHE_ERR_CONF = -6,
    TROPHE_ERR_SYNCED = -7,
    TROPHE_ERR_CLOCK = -8,
    TROPHE_ERR_CAPACITY = -9,
    TROPHE_ERR_RANGE = -10,
    TROPHE_ERR_ARG = -11,
};

#define TROPHY_MAGIC       0x818F54AD00010000ULL
#define TROPHY_EPOCH_US    62135596800000000ULL
#define TROPHY_SYNCED_MASK 0x00010000u
#define TROPHY_UNSYNCED    0x00001000u
#define TROPHY_TRNS_UNK2   0x00001000u
#define TROPHY_MAX_COUNT   4096
#define TROPHY_MAX_FILE    (4u * 1024u * 1024u)

struct TrophyInfo {
    uint32_t id;
    char ttype;          // 'P','G','S','B'
    uint32_t gid;
    uint32_t pid;
    bool hidden;
    std::string name;
    std::string detail;
};

struct TrophyConf {
    std::string npcommid;
    std::string title_name;
    std::string title_detail;
    std::vector<TrophyInfo> trophies;
};

struct TrophyRecord {
    uint32_t id, size, unk3, used;
    uint64_t offset, unk6;
};

struct TrophyUsrEntry {
    uint32_t id;
    bool unlocked;
    bool synced;
    uint32_t sync_state;
    uint64_t time_us;
    uint32_t grade;
};

struct TrophyUsr {
    TrophyRecord recs[8];
    bool has_rec[8];
    std::vector<TrophyUsrEntry> entries;
    uint32_t get_trophy_number;
    uint32_t achievement_rate[4];
    uint64_t last_update_us;
    uint64_t last_get_us;
    uint32_t type7_count;
    uint32_t type7_sync_count;
    uint64_t last_sync_us;
    uint8_t account[16];
    bool has_account;
};

struct TrophyTrns {
    uint64_t all_get_raw;
    uint64_t all_sync_raw;
    uint32_t used;
    uint32_t capacity;
    uint32_t trophy_id;
};

struct TrophyNewEntry {
    uint32_t id;
    char ttype;
    uint32_t grade;
    uint64_t time_us;
    std::string name;
};

struct TrophyUnlockReport {
    uint32_t total;
    uint32_t unlocked_before;
    uint32_t unlocked_after;
    uint32_t skipped_synced;
    uint32_t changed;
    uint32_t resigned;        // 1 if PARAM.PFD was rewritten/re-signed
    uint64_t start_us;
    uint64_t end_us;
    std::vector<TrophyNewEntry> added;
};

int trophy_parse_conf(const uint8_t* data, size_t len, TrophyConf* out);
int trophy_usr_read(const uint8_t* data, size_t len, uint32_t n, TrophyUsr* out);
// Replace the 16-byte ASCII PSN account ID in TROPUSR.DAT (record 2 +32).
// account must be 16 hex chars (lowercased into the record).
int trophy_usr_set_account(uint8_t* data, size_t len, const char* account);
// Copy the 16-byte set signature stored in TROPUSR record 5 payload +160
// (the value TROPSYS.DAT repeats for this set).
int trophy_usr_get_sig(const uint8_t* data, size_t len, uint8_t sig[16]);
// Read the 16-byte ASCII PSN account ID in TROPTRNS.DAT (record 2 +32).
int trophy_trns_get_account(const uint8_t* data, size_t len, char out[17]);
// Replace the 16-byte ASCII PSN account ID in TROPTRNS.DAT (record 2 +32).
int trophy_trns_set_account(uint8_t* data, size_t len, const char* account);
int trophy_trns_parse(const uint8_t* data, size_t len, TrophyTrns* out);
int trophy_unlock_set(const uint8_t* usr, size_t usr_len,
                      const uint8_t* trns, size_t trns_len,
                      const TrophyConf& conf, uint64_t now_us,
                      uint32_t backfill_days,
                      std::vector<uint8_t>* out_usr,
                      std::vector<uint8_t>* out_trns,
                      TrophyUnlockReport* report);

bool trophy_is_plain_container(const uint8_t* data, size_t len);
uint64_t trophy_now_us();
uint32_t trophy_grade_from_ttype(char ttype);
const char* trophy_strerror(int err);

#endif
