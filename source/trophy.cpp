#include "trophy.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#endif

// ---------------------------------------------------------------------------
// Big-endian helpers
// ---------------------------------------------------------------------------

static uint32_t rd32(const uint8_t* p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

static uint64_t rd64(const uint8_t* p)
{
    return ((uint64_t)rd32(p) << 32) | (uint64_t)rd32(p + 4);
}

static void wr32(uint8_t* p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static void wr64(uint8_t* p, uint64_t v)
{
    wr32(p, (uint32_t)(v >> 32));
    wr32(p + 4, (uint32_t)v);
}

static uint64_t us_from_stored(uint64_t s)
{
    return s ? s - TROPHY_EPOCH_US : 0;
}

static uint64_t stored_from_us(uint64_t us)
{
    return us + TROPHY_EPOCH_US;
}

// ---------------------------------------------------------------------------
// Minimal XML pull helpers for TROPCONF.SFM
// ---------------------------------------------------------------------------

static std::string to_lower(const std::string& s)
{
    std::string out;
    out.reserve(s.size());
    for (size_t i = 0; i < s.size(); i++)
        out.push_back((char)tolower((unsigned char)s[i]));
    return out;
}

static std::string trim(const std::string& s)
{
    size_t a = 0, b = s.size();
    while (a < b && isspace((unsigned char)s[a])) a++;
    while (b > a && isspace((unsigned char)s[b - 1])) b--;
    return s.substr(a, b - a);
}

static void decode_entities(const std::string& in, std::string* out)
{
    out->clear();
    for (size_t i = 0; i < in.size(); i++) {
        if (in[i] == '&') {
            if (in.compare(i, 5, "&amp;") == 0) { out->push_back('&'); i += 4; continue; }
            if (in.compare(i, 4, "&lt;") == 0)  { out->push_back('<'); i += 3; continue; }
            if (in.compare(i, 4, "&gt;") == 0)  { out->push_back('>'); i += 3; continue; }
            if (in.compare(i, 6, "&quot;") == 0){ out->push_back('"'); i += 5; continue; }
            if (in.compare(i, 6, "&apos;") == 0){ out->push_back('\''); i += 5; continue; }
            if (in.compare(i, 4, "&#x") == 0 || in.compare(i, 3, "&#") == 0) {
                bool hex = in.compare(i, 3, "&#x") == 0;
                size_t j = i + (hex ? 4 : 3);
                unsigned long v = 0;
                while (j < in.size() && (hex ? isxdigit((unsigned char)in[j]) : isdigit((unsigned char)in[j]))) {
                    char c = in[j];
                    if (hex) {
                        if (c >= '0' && c <= '9') v = v * 16 + (unsigned)(c - '0');
                        else if (c >= 'a' && c <= 'f') v = v * 16 + (unsigned)(c - 'a' + 10);
                        else v = v * 16 + (unsigned)(c - 'A' + 10);
                    } else {
                        v = v * 10 + (unsigned)(c - '0');
                    }
                    if (v > 0x10FFFF) break;
                    j++;
                }
                if (j < in.size() && in[j] == ';' && v != 0) {
                    if (v < 0x80) out->push_back((char)v);
                    else if (v < 0x800) {
                        out->push_back((char)(0xC0 | (v >> 6)));
                        out->push_back((char)(0x80 | (v & 0x3F)));
                    } else if (v < 0x10000) {
                        out->push_back((char)(0xE0 | (v >> 12)));
                        out->push_back((char)(0x80 | ((v >> 6) & 0x3F)));
                        out->push_back((char)(0x80 | (v & 0x3F)));
                    } else {
                        out->push_back((char)(0xF0 | (v >> 18)));
                        out->push_back((char)(0x80 | ((v >> 12) & 0x3F)));
                        out->push_back((char)(0x80 | ((v >> 6) & 0x3F)));
                        out->push_back((char)(0x80 | (v & 0x3F)));
                    }
                    i = j;
                    continue;
                }
            }
        }
        out->push_back(in[i]);
    }
}

// Parse attributes from a start tag body, e.g. id="3" hidden="no" ttype="B".
static bool get_attr(const std::string& tag, const char* name, std::string* out, bool* present = 0)
{
    size_t nlen = strlen(name);
    // tag starts right after tag name; scan for " name=" at token boundaries.
    for (size_t i = 0; i + nlen < tag.size(); i++) {
        if (tag[i] != ' ' && tag[i] != '\t' && tag[i] != '\n' && tag[i] != '\r')
            continue;
        size_t j = i + 1;
        while (j < tag.size() && isspace((unsigned char)tag[j])) j++;
        if (tag.compare(j, nlen, name) != 0)
            continue;
        size_t k = j + nlen;
        while (k < tag.size() && isspace((unsigned char)tag[k])) k++;
        if (k >= tag.size() || tag[k] != '=')
            continue;
        k++;
        while (k < tag.size() && isspace((unsigned char)tag[k])) k++;
        if (k >= tag.size() || (tag[k] != '"' && tag[k] != '\''))
            continue;
        char q = tag[k++];
        size_t e = tag.find(q, k);
        if (e == std::string::npos) e = tag.size();
        std::string raw = tag.substr(k, e - k), dec;
        decode_entities(raw, &dec);
        if (out) *out = dec;
        if (present) *present = true;
        return true;
    }
    return false;
}

static bool parse_u32(const std::string& s, uint32_t* out)
{
    if (s.empty()) return false;
    uint64_t v = 0;
    for (size_t i = 0; i < s.size(); i++) {
        if (!isdigit((unsigned char)s[i])) return false;
        v = v * 10 + (uint64_t)(s[i] - '0');
        if (v > 0xFFFFFFFFULL) return false;
    }
    *out = (uint32_t)v;
    return true;
}

// Extract text content of first <tag>...</tag> inside block (case-sensitive).
static std::string tag_text(const std::string& block, const char* tag)
{
    std::string open = std::string("<") + tag + ">";
    size_t a = block.find(open);
    if (a == std::string::npos) {
        // allow attributes-less variant like <tag/> or <tag ...>
        std::string prefix = std::string("<") + tag;
        a = block.find(prefix);
        if (a == std::string::npos) return "";
        size_t gt = block.find('>', a);
        if (gt == std::string::npos) return "";
        if (gt > a && block[gt - 1] == '/') return "";
        size_t e = block.find(std::string("</") + tag + ">", gt);
        if (e == std::string::npos) return "";
        std::string dec;
        decode_entities(trim(block.substr(gt + 1, e - gt - 1)), &dec);
        return dec;
    }
    size_t start = a + open.size();
    size_t e = block.find(std::string("</") + tag + ">", start);
    if (e == std::string::npos) return "";
    std::string dec;
    decode_entities(trim(block.substr(start, e - start)), &dec);
    return dec;
}

int trophy_parse_conf(const uint8_t* data, size_t len, TrophyConf* out)
{
    if (!data || !out) return TROPHE_ERR_ARG;
    out->npcommid.clear();
    out->title_name.clear();
    out->title_detail.clear();
    out->trophies.clear();

    std::string text((const char*)data, len);
    size_t start = text.find("<trophyconf");
    if (start == std::string::npos) return TROPHE_ERR_XML;
    size_t end = text.find("</trophyconf>", start);
    if (end == std::string::npos) return TROPHE_ERR_XML;
    std::string doc = text.substr(start, end - start + 13);

    out->npcommid = tag_text(doc, "npcommid");
    out->title_name = tag_text(doc, "title-name");
    out->title_detail = tag_text(doc, "title-detail");

    size_t pos = 0;
    while ((pos = doc.find("<trophy", pos)) != std::string::npos) {
        size_t gt = doc.find('>', pos);
        if (gt == std::string::npos) return TROPHE_ERR_XML;
        char after = (pos + 7 < doc.size()) ? doc[pos + 7] : '\0';
        if (after != ' ' && after != '\t' && after != '\n' && after != '\r' && after != '>') {
            pos += 7;
            continue;
        }
        std::string tag = doc.substr(pos, gt - pos + 1);
        if (gt + 1 < doc.size() && doc[gt - 1] == '/') {
            pos = gt + 1;
            continue;
        }
        size_t close = doc.find("</trophy>", gt);
        if (close == std::string::npos) return TROPHE_ERR_XML;
        std::string body = doc.substr(gt + 1, close - gt - 1);

        TrophyInfo t = TrophyInfo();
        std::string v;
        if (!get_attr(tag, "id", &v) || !parse_u32(v, &t.id))
            return TROPHE_ERR_XML;
        if (t.id >= TROPHY_MAX_COUNT)
            return TROPHE_ERR_RANGE;
        if (get_attr(tag, "hidden", &v))
            t.hidden = (to_lower(v) == "yes" || v == "1");
        t.ttype = 'B';
        if (get_attr(tag, "ttype", &v) && !v.empty())
            t.ttype = (char)toupper((unsigned char)v[0]);
        if (t.ttype != 'P' && t.ttype != 'G' && t.ttype != 'S' && t.ttype != 'B')
            t.ttype = 'B';
        if (get_attr(tag, "pid", &v))
            parse_u32(v, &t.pid);
        if (get_attr(tag, "gid", &v))
            parse_u32(v, &t.gid);
        t.name = tag_text(body, "name");
        t.detail = tag_text(body, "detail");
        out->trophies.push_back(t);
        pos = close + 9;
        if (out->trophies.size() > TROPHY_MAX_COUNT)
            return TROPHE_ERR_RANGE;
    }

    if (out->trophies.empty())
        return TROPHE_ERR_CONF;
    // IDs must be contiguous 0..n-1. Insertion sort by id (n <= 4096).
    for (size_t i = 1; i < out->trophies.size(); i++) {
        TrophyInfo key = out->trophies[i];
        size_t j = i;
        while (j > 0 && out->trophies[j - 1].id > key.id) {
            out->trophies[j] = out->trophies[j - 1];
            j--;
        }
        out->trophies[j] = key;
    }
    for (size_t i = 0; i < out->trophies.size(); i++)
        if (out->trophies[i].id != (uint32_t)i)
            return TROPHE_ERR_CONF;
    return TROPHE_OK;
}

// ---------------------------------------------------------------------------
// Container records
// ---------------------------------------------------------------------------

bool trophy_is_plain_container(const uint8_t* data, size_t len)
{
    return data && len >= 8 && rd64(data) == TROPHY_MAGIC;
}

static int parse_records(const uint8_t* data, size_t len, uint32_t* count_out,
                         TrophyRecord recs[8], bool has_rec[8])
{
    if (!data || len < 48) return TROPHE_ERR_SHORT;
    if (rd64(data) != TROPHY_MAGIC) return TROPHE_ERR_MAGIC;
    uint32_t count = rd32(data + 8);
    if (count > 64 || (size_t)48 + (size_t)count * 32 > len)
        return TROPHE_ERR_RECORDS;
    for (int i = 0; i < 8; i++) {
        memset(&recs[i], 0, sizeof(recs[i]));
        has_rec[i] = false;
    }
    for (uint32_t i = 0; i < count; i++) {
        const uint8_t* p = data + 48 + i * 32;
        TrophyRecord r;
        r.id = rd32(p);
        r.size = rd32(p + 4);
        r.unk3 = rd32(p + 8);
        r.used = rd32(p + 12);
        r.offset = rd64(p + 16);
        r.unk6 = rd64(p + 24);
        // Empty trailing records (e.g. type 10 padding) point at EOF.
        if (r.offset > len || (r.offset == len && r.used != 0))
            return TROPHE_ERR_RECORDS;
        if (r.id < 8) {
            if (has_rec[r.id])
                return TROPHE_ERR_RECORDS;
            recs[r.id] = r;
            has_rec[r.id] = true;
        }
    }
    if (count_out) *count_out = count;
    return TROPHE_OK;
}

int trophy_usr_read(const uint8_t* data, size_t len, uint32_t n, TrophyUsr* out)
{
    if (!data || !out) return TROPHE_ERR_ARG;
    *out = TrophyUsr();
    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    for (uint32_t need = 4; need <= 7; need++)
        if (!has[need]) return TROPHE_ERR_LAYOUT;
    memcpy(out->recs, recs, sizeof(recs));
    memcpy(out->has_rec, has, sizeof(has));

    if (n == 0xFFFFFFFFu) n = recs[6].used;
    if (n > TROPHY_MAX_COUNT) return TROPHE_ERR_RANGE;

    const TrophyRecord& r4 = recs[4];
    const TrophyRecord& r5 = recs[5];
    const TrophyRecord& r6 = recs[6];
    const TrophyRecord& r7 = recs[7];

    uint64_t need4 = r4.offset + (uint64_t)n * 96;
    uint64_t need6 = r6.offset + (uint64_t)n * 112;
    if (need4 > len || need6 > len) return TROPHE_ERR_LAYOUT;
    for (uint32_t i = 0; i < n; i++) {
        uint64_t s4 = r4.offset + (uint64_t)i * 96;
        if (rd32(data + s4) != 4 || rd32(data + s4 + 4) != 80)
            return TROPHE_ERR_LAYOUT;
        uint64_t s6 = r6.offset + (uint64_t)i * 112;
        if (rd32(data + s6) != 6 || rd32(data + s6 + 4) != 96)
            return TROPHE_ERR_LAYOUT;
    }
    if (r5.offset + 16 + 208 > len || rd32(data + r5.offset) != 5 ||
        rd32(data + r5.offset + 4) != 208)
        return TROPHE_ERR_LAYOUT;
    if (r7.offset + 16 + 80 > len || rd32(data + r7.offset) != 7 ||
        rd32(data + r7.offset + 4) != 80)
        return TROPHE_ERR_LAYOUT;

    out->entries.reserve(n);
    for (uint32_t i = 0; i < n; i++) {
        uint64_t p = r6.offset + (uint64_t)i * 112 + 16;
        TrophyUsrEntry e;
        e.id = i;
        e.unlocked = rd32(data + p + 4) != 0;
        e.sync_state = rd32(data + p + 8);
        e.synced = (e.sync_state & TROPHY_SYNCED_MASK) != 0;
        e.time_us = us_from_stored(rd64(data + p + 16));
        e.grade = rd32(data + r4.offset + (uint64_t)i * 96 + 16 + 4);
        out->entries.push_back(e);
    }
    uint64_t q5 = r5.offset + 16;
    out->get_trophy_number = rd32(data + q5 + 112);
    for (int w = 0; w < 4; w++)
        out->achievement_rate[w] = rd32(data + q5 + 128 + 4 * w);
    out->last_update_us = us_from_stored(rd64(data + q5 + 32));
    out->last_get_us = us_from_stored(rd64(data + q5 + 64));
    uint64_t q7 = r7.offset + 16;
    out->type7_count = rd32(data + q7 + 0);
    out->type7_sync_count = rd32(data + q7 + 4);
    out->last_sync_us = us_from_stored(rd64(data + q7 + 16));
    if (has[2] && recs[2].offset + 48 <= len) {
        memcpy(out->account, data + recs[2].offset + 32, 16);
        out->has_account = true;
    }
    return TROPHE_OK;
}

int trophy_usr_set_account(uint8_t* data, size_t len, const char* account)
{
    if (!data || !account) return TROPHE_ERR_ARG;
    char norm[16];
    for (int i = 0; i < 16; i++) {
        char c = account[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return TROPHE_ERR_ARG;
        norm[i] = c;
    }
    if (account[16] != '\0') return TROPHE_ERR_ARG;

    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    if (!has[2]) return TROPHE_ERR_LAYOUT;
    if (recs[2].offset + 48 > (uint64_t)len) return TROPHE_ERR_LAYOUT;
    memcpy(data + recs[2].offset + 32, norm, 16);
    return TROPHE_OK;
}

int trophy_usr_get_sig(const uint8_t* data, size_t len, uint8_t sig[16])
{
    if (!data || !sig) return TROPHE_ERR_ARG;
    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    if (!has[5]) return TROPHE_ERR_LAYOUT;
    if (recs[5].offset + 16 + 208 > (uint64_t)len ||
        rd32(data + recs[5].offset) != 5 || rd32(data + recs[5].offset + 4) != 208)
        return TROPHE_ERR_LAYOUT;
    memcpy(sig, data + recs[5].offset + 16 + 160, 16);
    return TROPHE_OK;
}

int trophy_trns_get_account(const uint8_t* data, size_t len, char out[17])
{
    if (!data || !out) return TROPHE_ERR_ARG;
    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    if (!has[2] || recs[2].offset + 48 > (uint64_t)len) return TROPHE_ERR_LAYOUT;
    memcpy(out, data + recs[2].offset + 32, 16);
    out[16] = '\0';
    return TROPHE_OK;
}

int trophy_trns_set_account(uint8_t* data, size_t len, const char* account)
{
    if (!data || !account) return TROPHE_ERR_ARG;
    char norm[16];
    for (int i = 0; i < 16; i++) {
        char c = account[i];
        if (c >= 'A' && c <= 'F') c = (char)(c - 'A' + 'a');
        if (!((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')))
            return TROPHE_ERR_ARG;
        norm[i] = c;
    }
    if (account[16] != '\0') return TROPHE_ERR_ARG;
    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    if (!has[2] || recs[2].offset + 48 > (uint64_t)len) return TROPHE_ERR_LAYOUT;
    memcpy(data + recs[2].offset + 32, norm, 16);
    return TROPHE_OK;
}

int trophy_trns_parse(const uint8_t* data, size_t len, TrophyTrns* out)
{
    if (!data || !out) return TROPHE_ERR_ARG;
    memset(out, 0, sizeof(*out));
    TrophyRecord recs[8];
    bool has[8];
    int rc = parse_records(data, len, NULL, recs, has);
    if (rc != TROPHE_OK) return rc;
    for (uint32_t need = 2; need <= 4; need++)
        if (!has[need]) return TROPHE_ERR_LAYOUT;

    const TrophyRecord& r3 = recs[3];
    const TrophyRecord& r4 = recs[4];
    uint64_t t3 = r3.offset + 16;
    if (t3 + 32 > len) return TROPHE_ERR_LAYOUT;
    uint64_t all_get = rd32(data + t3 + 20);
    uint64_t all_sync = rd32(data + t3 + 24);
    // A freshly initialized set stores 0 here until the first unlock; the
    // populated convention is count = used + 1 (init slot included).
    uint64_t used = all_get == 0 ? 0 : all_get - 1;
    if (used > 65536) return TROPHE_ERR_RANGE;

    uint64_t region_end = len;
    for (int i = 0; i < 8; i++) {
        if (has[i] && recs[i].offset > r4.offset && recs[i].offset < region_end)
            region_end = recs[i].offset;
    }
    if (r4.offset + 176 > len) return TROPHE_ERR_LAYOUT;
    if (rd32(data + r4.offset) != 4 || rd32(data + r4.offset + 4) != 160)
        return TROPHE_ERR_LAYOUT;
    uint64_t capacity = (region_end - r4.offset) / 176 - 1;
    if (capacity > 65536) return TROPHE_ERR_RANGE;
    if (capacity < used) return TROPHE_ERR_LAYOUT;

    for (uint64_t j = 0; j < used; j++) {
        uint64_t slot = r4.offset + 176 * (j + 1);
        if (slot + 176 > len) return TROPHE_ERR_LAYOUT;
        if (rd32(data + slot) != 4 || rd32(data + slot + 4) != 160)
            return TROPHE_ERR_LAYOUT;
        uint64_t p = slot + 16;
        if (rd32(data + p + 4) != 2)
            return TROPHE_ERR_LAYOUT;
    }
    out->all_get_raw = all_get;
    out->all_sync_raw = all_sync;
    out->used = (uint32_t)used;
    out->capacity = (uint32_t)capacity;
    out->trophy_id = 0;
    return TROPHE_OK;
}

static uint32_t grade_from_ttype(char ttype)
{
    switch (ttype) {
    case 'P': return 1;
    case 'G': return 2;
    case 'S': return 3;
    default:  return 4;
    }
}

uint32_t trophy_grade_from_ttype(char ttype)
{
    return grade_from_ttype(ttype);
}

uint64_t trophy_now_us()
{
#ifdef _WIN32
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    uint64_t t = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
    // FILETIME is 100ns ticks since 1601-01-01, same epoch as PS3 stored times.
    return (t - 116444736000000000ULL) / 10ULL;
#elif defined(__PPU__)
    // PSL1GHT newlib: wall clock in seconds is sufficient for the unlock window.
    return (uint64_t)time(NULL) * 1000000ULL;
#else
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)ts.tv_nsec / 1000ULL;
#endif
}

// ---------------------------------------------------------------------------
// Unlock
// ---------------------------------------------------------------------------

struct Target {
    uint32_t id;
    char ttype;
    uint32_t gid;
};

static int target_rank(const Target& t)
{
    if (t.ttype == 'P') return 1;
    if (t.gid != 0) return 2;
    return 0;
}

int trophy_unlock_set(const uint8_t* usr_in, size_t usr_len,
                      const uint8_t* trns_in, size_t trns_len,
                      const TrophyConf& conf, uint64_t now_us,
                      uint32_t backfill_days,
                      std::vector<uint8_t>* out_usr,
                      std::vector<uint8_t>* out_trns,
                      TrophyUnlockReport* report)
{
    if (!usr_in || !trns_in || !out_usr || !out_trns)
        return TROPHE_ERR_ARG;
    if (usr_len > TROPHY_MAX_FILE || trns_len > TROPHY_MAX_FILE)
        return TROPHE_ERR_RANGE;
    uint32_t n = (uint32_t)conf.trophies.size();
    if (n == 0 || n > TROPHY_MAX_COUNT) return TROPHE_ERR_CONF;

    TrophyUsr state;
    int rc = trophy_usr_read(usr_in, usr_len, n, &state);
    if (rc != TROPHE_OK) return rc;
    TrophyTrns tinfo;
    rc = trophy_trns_parse(trns_in, trns_len, &tinfo);
    if (rc != TROPHE_OK) return rc;

    std::vector<uint8_t> usr(usr_in, usr_in + usr_len);
    std::vector<uint8_t> trns(trns_in, trns_in + trns_len);

    // Forced re-unlock: every trophy in the selected set is rewritten to
    // unlocked + unsynced with a fresh timestamp above the newest known
    // trophy/sync time, and TROPTRNS gets one pending record per trophy.
    std::vector<Target> targets;
    uint32_t unlocked_before = 0;
    uint32_t skipped_synced = 0;
    for (uint32_t i = 0; i < n; i++) {
        if (state.entries[i].unlocked) unlocked_before++;
        if (state.entries[i].unlocked && state.entries[i].synced)
            skipped_synced++;
        Target t;
        t.id = i;
        t.ttype = conf.trophies[i].ttype;
        t.gid = conf.trophies[i].gid;
        targets.push_back(t);
    }

    if (report) {
        *report = TrophyUnlockReport();
        report->total = n;
        report->unlocked_before = unlocked_before;
        report->skipped_synced = skipped_synced;
    }

    if (targets.empty()) {
        *out_usr = usr;
        *out_trns = trns;
        if (report) {
            report->unlocked_after = unlocked_before;
            report->changed = 0;
        }
        return TROPHE_OK;
    }

    uint64_t last_any = 0, last_sync = 0;
    for (uint32_t i = 0; i < n; i++) {
        const TrophyUsrEntry& e = state.entries[i];
        if (e.time_us > 0 && e.time_us > last_any) last_any = e.time_us;
        if (e.synced && e.time_us > 0 && e.time_us > last_sync) last_sync = e.time_us;
    }
    if (state.last_get_us > 0 && state.last_get_us > last_any)
        last_any = state.last_get_us;
    {
        TrophyRecord trecs[8];
        bool thas[8];
        parse_records(trns_in, trns_len, NULL, trecs, thas);
        uint64_t r4off = trecs[4].offset;
        for (uint32_t j = 0; j < tinfo.used; j++) {
            uint64_t p = r4off + 176 * (uint64_t)(j + 1) + 16;
            uint32_t sync_raw = rd32(trns_in + p + 8);
            uint64_t dt1 = us_from_stored(rd64(trns_in + p + 48));
            if (dt1 > 0 && dt1 > last_any) last_any = dt1;
            if (sync_raw != 0 && dt1 > 0 && dt1 > last_sync) last_sync = dt1;
        }
    }
    if (state.last_sync_us > 0 && state.last_sync_us > last_sync)
        last_sync = state.last_sync_us;

    uint64_t start_us;
    if (last_any > 0 || last_sync > 0) {
        uint64_t newest = last_any > last_sync ? last_any : last_sync;
        start_us = newest + 1000000ULL;
        if (start_us > now_us)
            return TROPHE_ERR_CLOCK;
    } else {
        uint64_t backfill = (uint64_t)backfill_days * 86400ULL * 1000000ULL;
        start_us = now_us > backfill ? now_us - backfill : 0;
    }

    // sort: rank (base 0, platinum 1, DLC 2), then id
    for (size_t i = 1; i < targets.size(); i++) {
        Target key = targets[i];
        int kr = target_rank(key);
        size_t j = i;
        while (j > 0) {
            int pr = target_rank(targets[j - 1]);
            if (pr < kr || (pr == kr && targets[j - 1].id < key.id)) break;
            targets[j] = targets[j - 1];
            j--;
        }
        targets[j] = key;
    }

    size_t count = targets.size();
    uint64_t window = now_us - start_us;
    if (window < (uint64_t)count + 1)
        return TROPHE_ERR_CLOCK;

    std::vector<uint64_t> times_us(count);
    for (size_t k = 0; k < count; k++)
        times_us[k] = start_us + (window * (uint64_t)(k + 1)) / ((uint64_t)count + 1);

    TrophyRecord trecs[8];
    bool thas[8];
    parse_records(trns_in, trns_len, NULL, trecs, thas);
    uint64_t tr4off = trecs[4].offset;
    if ((uint64_t)count > (uint64_t)tinfo.capacity)
        return TROPHE_ERR_CAPACITY;
    std::vector<uint64_t> slots;
    slots.reserve(count);
    for (size_t k = 0; k < count; k++) {
        uint64_t slot = tr4off + 176 * ((uint64_t)k + 1);
        if (slot + 176 > trns.size())
            return TROPHE_ERR_CAPACITY;
        if (rd32(&trns[slot]) != 4 || rd32(&trns[slot + 4]) != 160)
            return TROPHE_ERR_LAYOUT;
        slots.push_back(slot);
    }

    uint64_t r5p = state.recs[5].offset + 16;
    uint64_t r6_off = state.recs[6].offset;
    uint64_t r7p = state.recs[7].offset + 16;
    uint64_t r4_usr = state.recs[4].offset;
    uint64_t r3_trns = trecs[3].offset + 16;

    uint64_t now_stored = stored_from_us(now_us);
    uint64_t last_get_stored = state.last_get_us > 0 ? stored_from_us(state.last_get_us) : 0;

    if (report) report->added.reserve(count);

    for (size_t k = 0; k < count; k++) {
        const Target& t = targets[k];
        uint32_t tid = t.id;
        uint64_t ts_us = times_us[k];
        uint64_t stored = stored_from_us(ts_us);
        uint64_t p6 = r6_off + (uint64_t)tid * 112 + 16;

        wr32(&usr[p6 + 4], 1);
        wr32(&usr[p6 + 8], TROPHY_UNSYNCED);
        wr64(&usr[p6 + 16], stored);
        wr64(&usr[p6 + 24], stored);

        uint32_t grade = rd32(&usr[r4_usr + (uint64_t)tid * 96 + 16 + 4]);
        if (grade < 1 || grade > 4)
            grade = grade_from_ttype(t.ttype);

        uint32_t w = tid / 32;
        uint64_t off_rate = r5p + 128 + 4 * (uint64_t)w;
        if (w < 4)
            wr32(&usr[off_rate], rd32(&usr[off_rate]) | (1u << (tid % 32)));
        if (stored > last_get_stored)
            last_get_stored = stored;

        uint64_t slot = slots[k];
        uint64_t p = slot + 16;
        memset(&trns[p], 0, 160);
        wr32(&trns[p + 0], (uint32_t)k + 1);
        wr32(&trns[p + 4], 2);
        wr32(&trns[p + 8], 0);
        wr32(&trns[p + 32], tid);
        wr32(&trns[p + 36], grade);
        wr32(&trns[p + 40], TROPHY_TRNS_UNK2);
        wr64(&trns[p + 48], stored);
        wr64(&trns[p + 56], stored);

        if (report) {
            TrophyNewEntry ne;
            ne.id = tid;
            ne.ttype = t.ttype;
            ne.grade = grade;
            ne.time_us = ts_us;
            ne.name = conf.trophies[tid].name;
            report->added.push_back(ne);
        }
    }

    wr32(&usr[r5p + 112], (uint32_t)count);
    wr64(&usr[r5p + 64], last_get_stored);
    wr64(&usr[r5p + 64 + 8], last_get_stored);
    wr64(&usr[r5p + 32], now_stored);
    wr64(&usr[r5p + 32 + 8], now_stored);
    wr32(&usr[r7p + 0], (uint32_t)count + 1);

    wr32(&trns[r3_trns + 20], (uint32_t)count + 1);
    wr32(&trns[r3_trns + 24], 1);

    *out_usr = usr;
    *out_trns = trns;
    if (report) {
        report->unlocked_after = (uint32_t)count;
        report->changed = (uint32_t)count;
        report->start_us = start_us;
        report->end_us = times_us[count - 1];
    }
    return TROPHE_OK;
}

const char* trophy_strerror(int err)
{
    switch (err) {
    case TROPHE_OK:           return "OK";
    case TROPHE_ERR_MAGIC:    return "bad container magic";
    case TROPHE_ERR_SHORT:    return "file too short";
    case TROPHE_ERR_RECORDS:  return "bad record table";
    case TROPHE_ERR_LAYOUT:   return "unexpected record layout";
    case TROPHE_ERR_XML:      return "TROPCONF.SFM XML parse error";
    case TROPHE_ERR_CONF:     return "TROPCONF.SFM trophy list invalid";
    case TROPHE_ERR_SYNCED:   return "trophy synced state inconsistent";
    case TROPHE_ERR_CLOCK:    return "console clock behind last sync time";
    case TROPHE_ERR_CAPACITY: return "TROPTRNS.DAT has no free trophy slots";
    case TROPHE_ERR_RANGE:    return "value out of range";
    case TROPHE_ERR_ARG:      return "bad argument";
    default:                  return "unknown trophy error";
    }
}
