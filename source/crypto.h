// Self-contained AES-128, SHA-1 and HMAC-SHA1 for the PS3 trophy homebrew.
// No external crypto library; endian-neutral, validated against FIPS-197 and
// RFC 2202 test vectors in tests/host_test.cpp.
#ifndef TROPHY_CRYPTO_H
#define TROPHY_CRYPTO_H

#include <stdint.h>
#include <stddef.h>

struct Sha1Ctx {
    uint32_t h[5];
    uint64_t total;
    uint8_t buf[64];
    size_t buf_len;
};

void sha1_init(Sha1Ctx* c);
void sha1_update(Sha1Ctx* c, const uint8_t* data, size_t len);
void sha1_final(Sha1Ctx* c, uint8_t out[20]);

void sha1(const uint8_t* data, size_t len, uint8_t out[20]);
void hmac_sha1(const uint8_t* key, size_t key_len,
               const uint8_t* data, size_t data_len, uint8_t out[20]);

struct Aes128 {
    uint8_t rk[176];

    void set_enc_key(const uint8_t key[16]);
    void set_dec_key(const uint8_t key[16]);
    void encrypt_block(const uint8_t in[16], uint8_t out[16]) const;
    void decrypt_block(const uint8_t in[16], uint8_t out[16]) const;
};

void aes_cbc_encrypt(const uint8_t key[16], const uint8_t iv[16], uint8_t* data, size_t len);
void aes_cbc_decrypt(const uint8_t key[16], const uint8_t iv[16], uint8_t* data, size_t len);

#endif
