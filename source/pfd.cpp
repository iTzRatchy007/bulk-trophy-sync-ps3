#include "pfd.h"
#include "crypto.h"
#include <string.h>
#include <stdlib.h>

#define PFD_MAGIC              0x50464442ull   // "PFDB"
#define PFD_VERSION_V3         3
#define PFD_VERSION_V4         4
#define PFD_HEADER_OFF         0
#define PFD_HEADER_KEY_OFF     16
#define PFD_SIGNATURE_OFF      32
#define PFD_SIGNATURE_SIZE     64
#define PFD_SIG_BOTTOM         0
#define PFD_SIG_TOP            20
#define PFD_SIG_HASH_KEY       40
#define PFD_HASH_TABLE_OFF     96
#define PFD_HASH_TABLE_HDR     24
#define PFD_ENTRY_INDEX_SIZE   8
#define PFD_ENTRY_SIZE         272
#define PFD_E_ADDITIONAL       0
#define PFD_E_NAME             8
#define PFD_E_KEY              80
#define PFD_E_HASHES           144
#define PFD_E_SIZE             264
#define PFD_ENTRY_DATA_SIZE    192
#define PFD_HASH_SIZE          20
#define PFD_HASH_KEY_SIZE      20
#define PFD_KEY_SIZE           16
#define PFD_ENTRY_KEY_SIZE     64
#define PFD_MAX_CAPACITY       4096
#define PFD_MAX_RESERVED       8192
#define PFD_NAME_LEN           65

// Console keys, stored scrambled exactly as apollo-ps3 stores them; unscrambled
// once on first use with k_xor.
static const uint8_t k_xor[8] = { 0xD4,0xD1,0x6B,0x0C,0x5D,0xB0,0x87,0x91 };

static uint8_t k_syscon_manager[16] = {
    0x00,0xC2,0xD3,0x9A,0x3E,0x51,0x79,0x0E,0xA1,0xC5,0x56,0x37,0xE9,0xE6,0xD5,0xE5 };
static uint8_t k_fallback_dhk[16] = {
    0x05,0x10,0x8A,0x07,0xC1,0xE4,0xF9,0xF9,0x4F,0x51,0x36,0xC1,0xCA,0xA0,0x49,0x1C };
static uint8_t k_authentication_id[8] = {
    0xC4,0xC1,0x6B,0x0C,0x5C,0xB0,0x87,0x92 };
static uint8_t k_keygen[20] = {
    0xBF,0xCB,0xA5,0xAE,0x1B,0x07,0xC2,0x6C,0x5B,0x42,0x1D,0x37,0xCF,0xB5,0x13,0x5C,
    0x87,0x99,0x50,0x8E };
static uint8_t k_savegame_param_sfo[20] = {
    0xD8,0xD9,0x6B,0x02,0x54,0xB5,0x83,0x95,0xD9,0xD0,0x64,0x0C,0x59,0xB6,0x85,0x93,
    0xDD,0xD7,0x66,0x0F };
static uint8_t k_trophy_param_sfo[20] = {
    0x89,0x8A,0x0F,0x75,0x4A,0xB2,0xC9,0x0A,0x6C,0x02,0x5B,0x44,0x36,0x29,0xE9,0xE8,
    0x89,0xAE,0x28,0x9E };
static uint8_t k_tropsys_dat[20] = {
    0x64,0x51,0xAF,0x03,0xAE,0xE8,0xE3,0xA7,0x5D,0xF9,0x7C,0x3A,0xFB,0x0F,0x92,0x18,
    0xF8,0x2F,0xCF,0x3A };
static uint8_t k_tropusr_dat[20] = {
    0x53,0xC0,0x84,0xF8,0x5B,0x21,0xB8,0x98,0xE3,0x20,0x7E,0xF6,0xEF,0x8D,0x66,0x38,
    0x5D,0xAB,0x13,0x96 };
static uint8_t k_troptrns_dat[20] = {
    0x45,0x3F,0xEA,0x59,0x07,0x7C,0x9B,0xDE,0x61,0x7B,0x8E,0x4A,0x71,0x4E,0x9B,0xF3,
    0x70,0x7E,0x5D,0xA9 };
static uint8_t k_tropconf_sfm[20] = {
    0x36,0x3C,0x58,0xCB,0x41,0xF4,0xC9,0x7A,0x15,0x33,0x56,0x6F,0x07,0x68,0x6F,0xBE,
    0x9A,0x1B,0x25,0x98 };

static uint8_t g_console_id[16];
static char g_uid8[9];
static int g_console_set = 0;
static int g_keys_ready = 0;

static void unscramble(uint8_t* key, int len)
{
    for (int i = 0; i < len; i++)
        key[i] ^= k_xor[i % 8];
}

static void setup_keys(void)
{
    if (g_keys_ready)
        return;
    unscramble(k_syscon_manager, sizeof(k_syscon_manager));
    unscramble(k_fallback_dhk, sizeof(k_fallback_dhk));
    unscramble(k_authentication_id, sizeof(k_authentication_id));
    unscramble(k_keygen, sizeof(k_keygen));
    unscramble(k_savegame_param_sfo, sizeof(k_savegame_param_sfo));
    unscramble(k_trophy_param_sfo, sizeof(k_trophy_param_sfo));
    unscramble(k_tropsys_dat, sizeof(k_tropsys_dat));
    unscramble(k_tropusr_dat, sizeof(k_tropusr_dat));
    unscramble(k_troptrns_dat, sizeof(k_troptrns_dat));
    unscramble(k_tropconf_sfm, sizeof(k_tropconf_sfm));
    g_keys_ready = 1;
}

void pfd_set_console(const uint8_t idps[16], const char uid8[9])
{
    setup_keys();
    if (!idps || !uid8) {
        g_console_set = 0;
        memset(g_console_id, 0, sizeof(g_console_id));
        memset(g_uid8, 0, sizeof(g_uid8));
        return;
    }
    int nonzero = 0;
    for (int i = 0; i < 16; i++)
        if (idps[i]) nonzero = 1;
    if (!nonzero) {
        g_console_set = 0;
        return;
    }
    memcpy(g_console_id, idps, 16);
    memcpy(g_uid8, uid8, 8);
    g_uid8[8] = '\0';
    g_console_set = 1;
}

const char* pfd_strerror(int err)
{
    switch (err) {
    case PFD_OK:           return "OK";
    case PFD_ERR_PFD:      return "PARAM.PFD is missing, truncated or malformed";
    case PFD_ERR_VERSION:  return "PARAM.PFD version not supported";
    case PFD_ERR_NO_ENTRY: return "file has no PARAM.PFD entry";
    case PFD_ERR_SIZE:     return "file length does not match PARAM.PFD entry";
    case PFD_ERR_NO_KEY:   return "no hash key for this entry";
    case PFD_ERR_PLAIN:    return "entry is not encrypted";
    case PFD_ERR_ARG:      return "bad argument";
    case PFD_ERR_MEM:      return "out of memory";
    case PFD_ERR_HASH:     return "PARAM.PFD hash mismatch";
    default:               return "unknown error";
    }
}

static uint64_t rd64(const uint8_t* p)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++)
        v = (v << 8) | p[i];
    return v;
}

static void wr64(uint8_t* p, uint64_t v)
{
    for (int i = 7; i >= 0; i--) {
        p[i] = (uint8_t)(v & 0xFF);
        v >>= 8;
    }
}

size_t pfd_align16(size_t n)
{
    return (n + 15u) & ~(size_t)15u;
}

static int ci_eq_n(const char* a, const char* b, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        unsigned char ca = (unsigned char)a[i];
        unsigned char cb = (unsigned char)b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (unsigned char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (unsigned char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
        if (ca == 0) return 1;
    }
    return 1;
}

static int name_is(const char* name, const char* lit)
{
    return ci_eq_n(name, lit, PFD_NAME_LEN - 1);
}

struct PfdView {
    uint8_t* data;
    const uint8_t* cdata;
    size_t len;
    uint64_t version;
    uint64_t capacity, reserved, used;
    size_t ht_size;
    size_t et_off;
    size_t est_off;
    size_t est_size;
    uint8_t real_hash_key[PFD_HASH_KEY_SIZE];
};

static void signature_decrypt(const uint8_t* pfd, uint8_t out[PFD_SIGNATURE_SIZE])
{
    uint8_t iv[PFD_KEY_SIZE];
    memcpy(iv, pfd + PFD_HEADER_KEY_OFF, PFD_KEY_SIZE);
    memcpy(out, pfd + PFD_SIGNATURE_OFF, PFD_SIGNATURE_SIZE);
    aes_cbc_decrypt(k_syscon_manager, iv, out, PFD_SIGNATURE_SIZE);
}

static void signature_encrypt(uint8_t* pfd, const uint8_t sig[PFD_SIGNATURE_SIZE])
{
    uint8_t iv[PFD_KEY_SIZE];
    memcpy(iv, pfd + PFD_HEADER_KEY_OFF, PFD_KEY_SIZE);
    memcpy(pfd + PFD_SIGNATURE_OFF, sig, PFD_SIGNATURE_SIZE);
    aes_cbc_encrypt(k_syscon_manager, iv, pfd + PFD_SIGNATURE_OFF, PFD_SIGNATURE_SIZE);
}

static int view_open(const uint8_t* pfd, size_t len, PfdView* v)
{
    uint8_t sig[PFD_SIGNATURE_SIZE];
    size_t need;

    if (!pfd || !v)
        return PFD_ERR_ARG;
    setup_keys();
    memset(v, 0, sizeof(*v));
    if (len < PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HDR)
        return PFD_ERR_PFD;
    if (rd64(pfd + PFD_HEADER_OFF) != PFD_MAGIC)
        return PFD_ERR_PFD;
    v->version = rd64(pfd + PFD_HEADER_OFF + 8);
    if (v->version != PFD_VERSION_V3 && v->version != PFD_VERSION_V4)
        return PFD_ERR_VERSION;

    v->capacity = rd64(pfd + PFD_HASH_TABLE_OFF);
    v->reserved = rd64(pfd + PFD_HASH_TABLE_OFF + 8);
    v->used     = rd64(pfd + PFD_HASH_TABLE_OFF + 16);
    if (v->capacity == 0 || v->capacity > PFD_MAX_CAPACITY ||
        v->reserved > PFD_MAX_RESERVED || v->used > v->reserved)
        return PFD_ERR_PFD;

    v->ht_size  = PFD_HASH_TABLE_HDR + (size_t)v->capacity * PFD_ENTRY_INDEX_SIZE;
    v->et_off   = PFD_HASH_TABLE_OFF + v->ht_size;
    v->est_off  = v->et_off + (size_t)v->reserved * PFD_ENTRY_SIZE;
    v->est_size = (size_t)v->capacity * PFD_HASH_SIZE;

    need = v->est_off + v->est_size;
    if (need > len)
        return PFD_ERR_PFD;

    signature_decrypt(pfd, sig);
    if (v->version == PFD_VERSION_V4)
        hmac_sha1(k_keygen, sizeof(k_keygen), sig + PFD_SIG_HASH_KEY,
                  PFD_HASH_KEY_SIZE, v->real_hash_key);
    else
        memcpy(v->real_hash_key, sig + PFD_SIG_HASH_KEY, PFD_HASH_KEY_SIZE);

    v->cdata = pfd;
    v->len = len;
    return PFD_OK;
}

static int view_open_rw(uint8_t* pfd, size_t len, PfdView* v)
{
    int rc = view_open(pfd, len, v);
    if (rc == PFD_OK)
        v->data = pfd;
    return rc;
}

static const uint8_t* entry_at(const PfdView* v, uint64_t index)
{
    if (index >= v->reserved)
        return NULL;
    return v->cdata + v->et_off + (size_t)index * PFD_ENTRY_SIZE;
}

static uint8_t* entry_at_rw(const PfdView* v, uint64_t index)
{
    if (!v->data || index >= v->reserved)
        return NULL;
    return v->data + v->et_off + (size_t)index * PFD_ENTRY_SIZE;
}

static void entry_name_copy(const uint8_t* entry, char out[PFD_NAME_LEN])
{
    memcpy(out, entry + PFD_E_NAME, PFD_NAME_LEN - 1);
    out[PFD_NAME_LEN - 1] = '\0';
}

static uint64_t hash_table_index(const PfdView* v, const char* file_name)
{
    uint64_t hash = 0;
    for (const char* p = file_name; *p; ++p)
        hash = (hash << 5) - hash + (uint8_t)*p;
    return hash % v->capacity;
}

static uint64_t bucket_head(const PfdView* v, uint64_t bucket)
{
    return rd64(v->cdata + PFD_HASH_TABLE_OFF + PFD_HASH_TABLE_HDR +
                bucket * PFD_ENTRY_INDEX_SIZE);
}

static int entry_find(const PfdView* v, const char* file_name, uint64_t* out)
{
    uint64_t cur = bucket_head(v, hash_table_index(v, file_name));
    for (uint64_t steps = 0; cur < v->reserved && steps <= v->reserved; ++steps) {
        const uint8_t* entry = entry_at(v, cur);
        char name[PFD_NAME_LEN];
        if (!entry)
            break;
        entry_name_copy(entry, name);
        if (ci_eq_n(name, file_name, PFD_NAME_LEN - 1)) {
            if (out) *out = cur;
            return PFD_OK;
        }
        cur = rd64(entry + PFD_E_ADDITIONAL);
    }
    for (uint64_t i = 0; i < v->used; ++i) {
        char name[PFD_NAME_LEN];
        entry_name_copy(entry_at(v, i), name);
        if (ci_eq_n(name, file_name, PFD_NAME_LEN - 1)) {
            if (out) *out = i;
            return PFD_OK;
        }
    }
    return PFD_ERR_NO_ENTRY;
}

static int entry_has_builtin_key(const char* name)
{
    static const char* builtin[] = {
        "PARAM.SFO", "TROPSYS.DAT", "TROPUSR.DAT", "TROPTRNS.DAT", "TROPCONF.SFM",
    };
    if (!name)
        return 0;
    for (size_t i = 0; i < sizeof(builtin) / sizeof(builtin[0]); i++)
        if (name_is(name, builtin[i]))
            return 1;
    return 0;
}

static int is_trophy_pfd(const PfdView* v)
{
    static const char* trophy[] = {
        "TROPSYS.DAT", "TROPUSR.DAT", "TROPTRNS.DAT", "TROPCONF.SFM",
    };
    for (size_t i = 0; i < sizeof(trophy) / sizeof(trophy[0]); i++) {
        uint64_t index;
        if (entry_find(v, trophy[i], &index) == PFD_OK && index < v->used)
            return 1;
    }
    return 0;
}

// PARAM.SFO hash key for index `which` (0..3). Returns key length or negative.
static int param_sfo_hash_key(int which, uint8_t key[PFD_HASH_KEY_SIZE], int is_trophy)
{
    const uint8_t* dhk = k_fallback_dhk;
    memset(key, 0, PFD_HASH_KEY_SIZE);

    if (!is_trophy) {
        switch (which) {
        case 0: memcpy(key, k_savegame_param_sfo, 20); return 20;
        case 1:
            if (!g_console_set) return PFD_ERR_ARG;
            memcpy(key, g_console_id, 16);
            return 16;
        case 2: memcpy(key, dhk, 16); return 16;
        case 3: memcpy(key, k_authentication_id, 8); return 8;
        }
        return PFD_ERR_ARG;
    }

    switch (which) {
    case 0:
        memcpy(key, k_trophy_param_sfo, 20);
        return 20;
    case 2: {
        if (!g_console_set) return PFD_ERR_ARG;
        for (int i = 0, j = 0; i < PFD_HASH_KEY_SIZE; ++i) {
            switch (i) {
            case 4:  key[i] = 11; break;
            case 8:  key[i] = 10; break;
            case 9:  key[i] = 14; break;
            case 10: key[i] = 15; break;
            default: key[i] = g_console_id[j++]; break;
            }
        }
        return PFD_HASH_KEY_SIZE;
    }
    case 3: {
        const char* uid = g_console_set ? g_uid8 : "00000001";
        for (int i = 0, j = 0; i < PFD_HASH_KEY_SIZE; ++i) {
            switch (i) {
            case 3: key[i] = 11; break;
            case 7: key[i] = 14; break;
            default: key[i] = (uint8_t)uid[j++ % 8]; break;
            }
        }
        return PFD_HASH_KEY_SIZE;
    }
    }
    return PFD_ERR_ARG;
}

static int entry_hash_key(const char* name, uint8_t key[PFD_HASH_KEY_SIZE], int is_trophy)
{
    memset(key, 0, PFD_HASH_KEY_SIZE);
    if (name_is(name, "PARAM.SFO"))
        memcpy(key, is_trophy ? k_trophy_param_sfo : k_savegame_param_sfo, PFD_HASH_KEY_SIZE);
    else if (name_is(name, "TROPSYS.DAT"))
        memcpy(key, k_tropsys_dat, PFD_HASH_KEY_SIZE);
    else if (name_is(name, "TROPUSR.DAT"))
        memcpy(key, k_tropusr_dat, PFD_HASH_KEY_SIZE);
    else if (name_is(name, "TROPTRNS.DAT"))
        memcpy(key, k_troptrns_dat, PFD_HASH_KEY_SIZE);
    else if (name_is(name, "TROPCONF.SFM"))
        memcpy(key, k_tropconf_sfm, PFD_HASH_KEY_SIZE);
    else
        return PFD_ERR_NO_KEY;
    return PFD_OK;
}

static void entry_key_unwrap(const uint8_t* entry, const uint8_t hash_key[PFD_HASH_KEY_SIZE],
                             uint8_t out[PFD_ENTRY_KEY_SIZE])
{
    uint8_t iv[PFD_KEY_SIZE];
    memcpy(iv, hash_key, PFD_KEY_SIZE);
    memcpy(out, entry + PFD_E_KEY, PFD_ENTRY_KEY_SIZE);
    aes_cbc_decrypt(k_syscon_manager, iv, out, PFD_ENTRY_KEY_SIZE);
}

// Per-block cipher: encrypt c = AES_ENC(k, p XOR AES_ENC(k, i)),
// decrypt p = AES_DEC(k, c) XOR AES_ENC(k, i), i = big-endian block index.
static void file_crypt(uint8_t* data, size_t aligned_len, const uint8_t key[PFD_KEY_SIZE], int encrypting)
{
    Aes128 aes;
    aes.set_enc_key(key);
    for (size_t i = 0; i < aligned_len / PFD_KEY_SIZE; ++i) {
        uint8_t counter[PFD_KEY_SIZE];
        uint8_t* block = data + i * PFD_KEY_SIZE;
        memset(counter, 0, sizeof(counter));
        wr64(counter, (uint64_t)i);
        aes.encrypt_block(counter, counter);
        if (encrypting) {
            for (int j = 0; j < PFD_KEY_SIZE; ++j)
                block[j] ^= counter[j];
            aes.encrypt_block(block, block);
        } else {
            aes.decrypt_block(block, block);
            for (int j = 0; j < PFD_KEY_SIZE; ++j)
                block[j] ^= counter[j];
        }
    }
}

static int calculate_entry_hash(const PfdView* v, const char* file_name, uint8_t hash[PFD_HASH_SIZE])
{
    uint64_t cur = bucket_head(v, hash_table_index(v, file_name));
    uint64_t steps = 0;
    if (cur >= v->reserved)
        return PFD_ERR_NO_ENTRY;

    uint8_t k_ipad[64], k_opad[64], ih[20];
    memset(k_ipad, 0x36, 64);
    memset(k_opad, 0x5C, 64);
    for (int i = 0; i < 20; i++) { k_ipad[i] ^= v->real_hash_key[i]; k_opad[i] ^= v->real_hash_key[i]; }
    Sha1Ctx inner, outer;
    sha1_init(&inner);
    sha1_update(&inner, k_ipad, 64);

    int rc = PFD_ERR_NO_ENTRY;
    while (cur < v->reserved && steps++ <= v->reserved) {
        const uint8_t* entry = entry_at(v, cur);
        if (!entry) break;
        // Name field is 65 bytes, entry data is KEY..end (192 bytes); pad the
        // 65th name byte logically the same as the fixed-size field on disk.
        sha1_update(&inner, entry + PFD_E_NAME, PFD_NAME_LEN);
        sha1_update(&inner, entry + PFD_E_KEY, PFD_ENTRY_DATA_SIZE);
        cur = rd64(entry + PFD_E_ADDITIONAL);
        rc = PFD_OK;
    }
    sha1_final(&inner, ih);
    sha1_init(&outer);
    sha1_update(&outer, k_opad, 64);
    sha1_update(&outer, ih, 20);
    sha1_final(&outer, hash);
    return rc;
}

int pfd_resign(uint8_t* pfd, size_t pfd_len)
{
    PfdView v;
    uint8_t sig[PFD_SIGNATURE_SIZE];
    uint8_t hash[PFD_HASH_SIZE];
    int rc = view_open_rw(pfd, pfd_len, &v);
    if (rc != PFD_OK)
        return rc;

    hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, NULL, 0, hash);
    for (uint64_t i = 0; i < v.capacity; ++i)
        if (bucket_head(&v, i) >= v.capacity)
            memcpy(pfd + v.est_off + i * PFD_HASH_SIZE, hash, PFD_HASH_SIZE);

    for (uint64_t i = 0; i < v.used; ++i) {
        char name[PFD_NAME_LEN];
        entry_name_copy(entry_at(&v, i), name);
        if (calculate_entry_hash(&v, name, hash) != PFD_OK)
            return PFD_ERR_PFD;
        memcpy(pfd + v.est_off + hash_table_index(&v, name) * PFD_HASH_SIZE, hash, PFD_HASH_SIZE);
    }

    signature_decrypt(pfd, sig);
    hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, pfd + v.est_off, v.est_size, sig + PFD_SIG_BOTTOM);
    hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, pfd + PFD_HASH_TABLE_OFF, v.ht_size, sig + PFD_SIG_TOP);
    signature_encrypt(pfd, sig);
    return PFD_OK;
}

int pfd_valid(const uint8_t* pfd, size_t len)
{
    PfdView v;
    return view_open(pfd, len, &v) == PFD_OK;
}

long long pfd_file_size(const uint8_t* pfd, size_t len, const char* name)
{
    PfdView v;
    uint64_t index;
    if (!name) return PFD_ERR_ARG;
    int rc = view_open(pfd, len, &v);
    if (rc != PFD_OK) return rc;
    rc = entry_find(&v, name, &index);
    if (rc != PFD_OK || index >= v.used) return PFD_ERR_NO_ENTRY;
    return (long long)rd64(entry_at(&v, index) + PFD_E_SIZE);
}

int pfd_decrypt_file(const uint8_t* pfd, size_t pfd_len, const char* name,
                     const uint8_t* in, size_t in_len,
                     uint8_t* out, size_t out_cap, size_t* out_len)
{
    PfdView v;
    uint64_t index;
    uint8_t hash_key[PFD_HASH_KEY_SIZE], entry_key[PFD_ENTRY_KEY_SIZE];
    uint8_t* work;
    size_t file_size, aligned;

    if (!name || !in || !out)
        return PFD_ERR_ARG;
    int rc = view_open(pfd, pfd_len, &v);
    if (rc != PFD_OK) return rc;
    if (name_is(name, "PARAM.SFO"))
        return PFD_ERR_PLAIN;
    rc = entry_find(&v, name, &index);
    if (rc != PFD_OK || index >= v.used)
        return PFD_ERR_NO_ENTRY;

    const uint8_t* entry = entry_at(&v, index);
    file_size = (size_t)rd64(entry + PFD_E_SIZE);
    aligned = pfd_align16(file_size);
    if (out_cap < file_size)
        return PFD_ERR_SIZE;
    rc = entry_hash_key(name, hash_key, is_trophy_pfd(&v));
    if (rc != PFD_OK)
        return rc;
    if (in_len < aligned)
        return PFD_ERR_SIZE;

    work = (uint8_t*)malloc(aligned ? aligned : 16);
    if (!work)
        return PFD_ERR_MEM;
    memcpy(work, in, aligned);
    entry_key_unwrap(entry, hash_key, entry_key);
    file_crypt(work, aligned, entry_key, 0);
    memcpy(out, work, file_size);
    if (out_len)
        *out_len = file_size;
    free(work);
    return PFD_OK;
}

int pfd_encrypt_file(uint8_t* pfd, size_t pfd_len, const char* name,
                     const uint8_t* plain, size_t plain_len,
                     uint8_t* out, size_t out_cap, size_t* out_len)
{
    PfdView v;
    uint64_t index;
    uint8_t hash_key[PFD_HASH_KEY_SIZE], entry_key[PFD_ENTRY_KEY_SIZE];
    size_t aligned;

    if (!name || !plain || !out)
        return PFD_ERR_ARG;
    int rc = view_open_rw(pfd, pfd_len, &v);
    if (rc != PFD_OK) return rc;
    if (name_is(name, "PARAM.SFO"))
        return PFD_ERR_PLAIN;
    rc = entry_find(&v, name, &index);
    if (rc != PFD_OK || index >= v.used)
        return PFD_ERR_NO_ENTRY;

    aligned = pfd_align16(plain_len);
    if (out_cap < aligned)
        return PFD_ERR_SIZE;
    rc = entry_hash_key(name, hash_key, is_trophy_pfd(&v));
    if (rc != PFD_OK)
        return rc;

    uint8_t* entry = entry_at_rw(&v, index);
    entry_key_unwrap(entry, hash_key, entry_key);
    memset(out, 0, aligned);
    memcpy(out, plain, plain_len);
    file_crypt(out, aligned, entry_key, 1);
    if (out_len)
        *out_len = aligned;

    wr64(entry + PFD_E_SIZE, (uint64_t)plain_len);
    hmac_sha1(hash_key, PFD_HASH_KEY_SIZE, out, aligned, entry + PFD_E_HASHES);
    return pfd_resign(pfd, pfd_len);
}

int pfd_update_file(uint8_t* pfd, size_t pfd_len, const char* name,
                    const uint8_t* plain, size_t plain_len)
{
    PfdView v;
    uint64_t index;
    uint8_t hash_key[PFD_HASH_KEY_SIZE];

    if (!name || (!plain && plain_len))
        return PFD_ERR_ARG;
    int rc = view_open_rw(pfd, pfd_len, &v);
    if (rc != PFD_OK) return rc;
    rc = entry_find(&v, name, &index);
    if (rc != PFD_OK || index >= v.used)
        return PFD_ERR_NO_ENTRY;
    int trophy = is_trophy_pfd(&v);
    rc = entry_hash_key(name, hash_key, trophy);
    if (rc != PFD_OK)
        return rc;

    uint8_t* entry = entry_at_rw(&v, index);
    wr64(entry + PFD_E_SIZE, (uint64_t)plain_len);
    hmac_sha1(hash_key, PFD_HASH_KEY_SIZE, plain, plain_len, entry + PFD_E_HASHES);

    if (g_console_set && name_is(name, "PARAM.SFO")) {
        for (int which = 1; which <= 3; which++) {
            int key_len = param_sfo_hash_key(which, hash_key, trophy);
            if (key_len < 0)
                continue;
            hmac_sha1(hash_key, (size_t)key_len, plain, plain_len,
                      entry + PFD_E_HASHES + which * PFD_HASH_SIZE);
        }
    }
    return pfd_resign(pfd, pfd_len);
}

int pfd_verify_structure(const uint8_t* pfd, size_t len,
                         int* top_ok, int* bottom_ok, int* entries_ok)
{
    PfdView v;
    uint8_t sig[PFD_SIGNATURE_SIZE], hash[PFD_HASH_SIZE];
    int rc = view_open(pfd, len, &v);
    if (rc != PFD_OK) return rc;
    signature_decrypt(pfd, sig);

    if (top_ok) {
        hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, pfd + PFD_HASH_TABLE_OFF, v.ht_size, hash);
        *top_ok = memcmp(sig + PFD_SIG_TOP, hash, PFD_HASH_SIZE) == 0;
    }
    if (bottom_ok) {
        hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, pfd + v.est_off, v.est_size, hash);
        *bottom_ok = memcmp(sig + PFD_SIG_BOTTOM, hash, PFD_HASH_SIZE) == 0;
    }
    if (entries_ok) {
        int ok = 1;
        uint8_t def[PFD_HASH_SIZE];
        hmac_sha1(v.real_hash_key, PFD_HASH_KEY_SIZE, NULL, 0, def);
        for (uint64_t i = 0; i < v.capacity; ++i) {
            if (bucket_head(&v, i) < v.capacity)
                continue;
            if (memcmp(pfd + v.est_off + i * PFD_HASH_SIZE, def, PFD_HASH_SIZE) != 0)
                ok = 0;
        }
        for (uint64_t i = 0; i < v.used && ok; ++i) {
            char name[PFD_NAME_LEN];
            entry_name_copy(entry_at(&v, i), name);
            if (calculate_entry_hash(&v, name, hash) != PFD_OK) {
                ok = 0;
                break;
            }
            if (memcmp(pfd + v.est_off + hash_table_index(&v, name) * PFD_HASH_SIZE, hash, PFD_HASH_SIZE) != 0)
                ok = 0;
        }
        *entries_ok = ok;
    }
    return PFD_OK;
}

int pfd_verify_file(const uint8_t* pfd, size_t len, const char* name,
                    const uint8_t* disk, size_t disk_len, int* ok)
{
    PfdView v;
    uint64_t index;
    uint8_t hash_key[PFD_HASH_KEY_SIZE], hash[PFD_HASH_SIZE];

    if (!name || !disk || !ok)
        return PFD_ERR_ARG;
    int rc = view_open(pfd, len, &v);
    if (rc != PFD_OK) return rc;
    rc = entry_find(&v, name, &index);
    if (rc != PFD_OK || index >= v.used)
        return PFD_ERR_NO_ENTRY;
    const uint8_t* entry = entry_at(&v, index);
    int trophy = is_trophy_pfd(&v);

    if (name_is(name, "PARAM.SFO"))
        rc = entry_hash_key(name, hash_key, trophy);
    else if (entry_has_builtin_key(name))
        rc = entry_hash_key(name, hash_key, trophy);
    else
        return PFD_ERR_NO_KEY;
    if (rc != PFD_OK)
        return rc;

    hmac_sha1(hash_key, PFD_HASH_KEY_SIZE, disk, disk_len, hash);
    *ok = memcmp(entry + PFD_E_HASHES, hash, PFD_HASH_SIZE) == 0;

    if (name_is(name, "PARAM.SFO") && g_console_set) {
        // Trophy index 2/3 come from console IDPS + uid8. Savedata index 1, 2
        // and 3 come from console IDPS, the fixed DHK and the auth ID.
        for (int which = trophy ? 2 : 1; which <= 3; which++) {
            int kl = param_sfo_hash_key(which, hash_key, trophy);
            if (kl < 0) continue;
            hmac_sha1(hash_key, (size_t)kl, disk, disk_len, hash);
            if (memcmp(entry + PFD_E_HASHES + which * PFD_HASH_SIZE, hash, PFD_HASH_SIZE) != 0)
                *ok = 0;
        }
    }
    return PFD_OK;
}
