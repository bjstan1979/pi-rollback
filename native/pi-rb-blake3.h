/*
 * Self-contained standard BLAKE3-256 implementation for pi-rollback (C11, zero external deps).
 */
#ifndef PI_RB_BLAKE3_H
#define PI_RB_BLAKE3_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#define PI_B3_KEY_LEN 32
#define PI_B3_OUT_LEN 32
#define PI_B3_BLOCK_LEN 64
#define PI_B3_CHUNK_LEN 1024
#define PI_B3_MAX_DEPTH 54

#define PI_B3_CHUNK_START (1U << 0)
#define PI_B3_CHUNK_END   (1U << 1)
#define PI_B3_PARENT      (1U << 2)
#define PI_B3_ROOT        (1U << 3)

static const uint32_t PI_B3_IV[8] = {
    0x6A09E667U, 0xBB67AE85U, 0x3C6EF372U, 0xA54FF53AU,
    0x510E527FU, 0x9B05688CU, 0x1F83D9ABU, 0x5BE0CD19U
};

static const uint8_t PI_B3_MSG_PERM[16] = {
    2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8
};

static inline uint32_t pi_b3_rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static inline uint32_t pi_b3_load32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static inline void pi_b3_store32(uint8_t *p, uint32_t v) {
    memcpy(p, &v, 4);
}

static inline void pi_b3_g(uint32_t *s, size_t a, size_t b, size_t c, size_t d, uint32_t x, uint32_t y) {
    s[a] = s[a] + s[b] + x;
    s[d] = pi_b3_rotr32(s[d] ^ s[a], 16);
    s[c] = s[c] + s[d];
    s[b] = pi_b3_rotr32(s[b] ^ s[c], 12);
    s[a] = s[a] + s[b] + y;
    s[d] = pi_b3_rotr32(s[d] ^ s[a], 8);
    s[c] = s[c] + s[d];
    s[b] = pi_b3_rotr32(s[b] ^ s[c], 7);
}

static inline void pi_b3_round(uint32_t *s, const uint32_t *m) {
    pi_b3_g(s, 0, 4,  8, 12, m[0],  m[1]);
    pi_b3_g(s, 1, 5,  9, 13, m[2],  m[3]);
    pi_b3_g(s, 2, 6, 10, 14, m[4],  m[5]);
    pi_b3_g(s, 3, 7, 11, 15, m[6],  m[7]);
    pi_b3_g(s, 0, 5, 10, 15, m[8],  m[9]);
    pi_b3_g(s, 1, 6, 11, 12, m[10], m[11]);
    pi_b3_g(s, 2, 7,  8, 13, m[12], m[13]);
    pi_b3_g(s, 3, 4,  9, 14, m[14], m[15]);
}

static void pi_b3_compress(
    const uint32_t cv[8],
    const uint8_t block[PI_B3_BLOCK_LEN],
    uint8_t block_len,
    uint64_t counter,
    uint8_t flags,
    uint32_t out[16]
) {
    uint32_t m[16];
    for (size_t i = 0; i < 16; ++i) m[i] = pi_b3_load32(block + i * 4);

    uint32_t s[16] = {
        cv[0], cv[1], cv[2], cv[3],
        cv[4], cv[5], cv[6], cv[7],
        PI_B3_IV[0], PI_B3_IV[1], PI_B3_IV[2], PI_B3_IV[3],
        (uint32_t)counter, (uint32_t)(counter >> 32), (uint32_t)block_len, (uint32_t)flags
    };

    for (int r = 0; r < 7; ++r) {
        pi_b3_round(s, m);
        if (r < 6) {
            uint32_t tmp[16];
            for (size_t i = 0; i < 16; ++i) tmp[i] = m[PI_B3_MSG_PERM[i]];
            memcpy(m, tmp, sizeof(m));
        }
    }

    for (size_t i = 0; i < 8; ++i) {
        s[i] ^= s[i + 8];
        s[i + 8] ^= cv[i];
    }
    memcpy(out, s, 64);
}

static void pi_b3_compress_cv(
    const uint32_t cv[8],
    const uint8_t block[PI_B3_BLOCK_LEN],
    uint8_t block_len,
    uint64_t counter,
    uint8_t flags,
    uint8_t out[32]
) {
    uint32_t state[16];
    pi_b3_compress(cv, block, block_len, counter, flags, state);
    for (size_t i = 0; i < 8; ++i) pi_b3_store32(out + i * 4, state[i]);
}

typedef struct {
    uint32_t cv[8];
    uint64_t chunk_counter;
    uint8_t buf[PI_B3_BLOCK_LEN];
    uint8_t buf_len;
    uint8_t blocks_compressed;
    uint8_t flags;
} pi_b3_chunk_state;

static void pi_b3_chunk_state_init(pi_b3_chunk_state *cs, const uint32_t key[8], uint64_t chunk_counter, uint8_t flags) {
    memcpy(cs->cv, key, 32);
    cs->chunk_counter = chunk_counter;
    memset(cs->buf, 0, PI_B3_BLOCK_LEN);
    cs->buf_len = 0;
    cs->blocks_compressed = 0;
    cs->flags = flags;
}

static size_t pi_b3_chunk_state_len(const pi_b3_chunk_state *cs) {
    return (size_t)cs->blocks_compressed * PI_B3_BLOCK_LEN + (size_t)cs->buf_len;
}

static void pi_b3_chunk_state_update(pi_b3_chunk_state *cs, const uint8_t *input, size_t len) {
    while (len > 0) {
        if (cs->buf_len == PI_B3_BLOCK_LEN) {
            uint8_t fl = cs->flags | (cs->blocks_compressed == 0 ? PI_B3_CHUNK_START : 0);
            uint32_t out[16];
            pi_b3_compress(cs->cv, cs->buf, PI_B3_BLOCK_LEN, cs->chunk_counter, fl, out);
            memcpy(cs->cv, out, 32);
            cs->blocks_compressed += 1;
            memset(cs->buf, 0, PI_B3_BLOCK_LEN);
            cs->buf_len = 0;
        }
        size_t take = PI_B3_BLOCK_LEN - cs->buf_len;
        if (take > len) take = len;
        memcpy(cs->buf + cs->buf_len, input, take);
        cs->buf_len += (uint8_t)take;
        input += take;
        len -= take;
    }
}

typedef struct {
    uint32_t input_cv[8];
    uint8_t block[PI_B3_BLOCK_LEN];
    uint8_t block_len;
    uint64_t counter;
    uint8_t flags;
} pi_b3_output;

static pi_b3_output pi_b3_chunk_state_output(const pi_b3_chunk_state *cs) {
    pi_b3_output out;
    memcpy(out.input_cv, cs->cv, 32);
    memset(out.block, 0, PI_B3_BLOCK_LEN);
    memcpy(out.block, cs->buf, cs->buf_len);
    out.block_len = cs->buf_len;
    out.counter = cs->chunk_counter;
    out.flags = cs->flags | (cs->blocks_compressed == 0 ? PI_B3_CHUNK_START : 0) | PI_B3_CHUNK_END;
    return out;
}

static pi_b3_output pi_b3_parent_output(const uint8_t left[32], const uint8_t right[32], const uint32_t key[8], uint8_t flags) {
    pi_b3_output out;
    memcpy(out.input_cv, key, 32);
    memcpy(out.block, left, 32);
    memcpy(out.block + 32, right, 32);
    out.block_len = PI_B3_BLOCK_LEN;
    out.counter = 0;
    out.flags = flags | PI_B3_PARENT;
    return out;
}

static void pi_b3_parent_cv(const uint8_t left[32], const uint8_t right[32], const uint32_t key[8], uint8_t flags, uint8_t out_cv[32]) {
    pi_b3_output o = pi_b3_parent_output(left, right, key, flags);
    pi_b3_compress_cv(o.input_cv, o.block, o.block_len, o.counter, o.flags, out_cv);
}

typedef struct {
    uint32_t key[8];
    pi_b3_chunk_state chunk;
    uint8_t cv_stack_len;
    uint8_t cv_stack[PI_B3_MAX_DEPTH * 32];
} pi_b3_hasher;

static void pi_b3_init(pi_b3_hasher *h) {
    memcpy(h->key, PI_B3_IV, 32);
    pi_b3_chunk_state_init(&h->chunk, h->key, 0, 0);
    h->cv_stack_len = 0;
}

static void pi_b3_add_chunk_cv(pi_b3_hasher *h, uint8_t new_cv[32], uint64_t total_chunks) {
    while ((total_chunks & 1ULL) == 0) {
        h->cv_stack_len -= 1;
        pi_b3_parent_cv(&h->cv_stack[h->cv_stack_len * 32], new_cv, h->key, 0, new_cv);
        total_chunks >>= 1;
    }
    memcpy(&h->cv_stack[h->cv_stack_len * 32], new_cv, 32);
    h->cv_stack_len += 1;
}

static void pi_b3_update(pi_b3_hasher *h, const void *data, size_t len) {
    const uint8_t *p = (const uint8_t *)data;
    while (len > 0) {
        if (pi_b3_chunk_state_len(&h->chunk) == PI_B3_CHUNK_LEN) {
            pi_b3_output out = pi_b3_chunk_state_output(&h->chunk);
            uint8_t chunk_cv[32];
            pi_b3_compress_cv(out.input_cv, out.block, out.block_len, out.counter, out.flags, chunk_cv);
            uint64_t total_chunks = h->chunk.chunk_counter + 1;
            pi_b3_add_chunk_cv(h, chunk_cv, total_chunks);
            pi_b3_chunk_state_init(&h->chunk, h->key, total_chunks, 0);
        }
        size_t take = PI_B3_CHUNK_LEN - pi_b3_chunk_state_len(&h->chunk);
        if (take > len) take = len;
        pi_b3_chunk_state_update(&h->chunk, p, take);
        p += take;
        len -= take;
    }
}

static void pi_b3_finalize(const pi_b3_hasher *h, uint8_t out_digest[32]) {
    pi_b3_output out = pi_b3_chunk_state_output(&h->chunk);
    uint8_t parent_nodes_remaining = h->cv_stack_len;
    while (parent_nodes_remaining > 0) {
        parent_nodes_remaining -= 1;
        uint8_t right_cv[32];
        pi_b3_compress_cv(out.input_cv, out.block, out.block_len, out.counter, out.flags, right_cv);
        out = pi_b3_parent_output(&h->cv_stack[parent_nodes_remaining * 32], right_cv, h->key, 0);
    }
    pi_b3_compress_cv(out.input_cv, out.block, out.block_len, out.counter, out.flags | PI_B3_ROOT, out_digest);
}

static void pi_b3_hash_buffer(const void *data, size_t len, uint8_t out_digest[32]) {
    pi_b3_hasher h;
    pi_b3_init(&h);
    pi_b3_update(&h, data, len);
    pi_b3_finalize(&h, out_digest);
}

static void pi_digest_to_hex(const uint8_t digest[32], char out_hex[65]) {
    static const char hex[] = "0123456789abcdef";
    for (int i = 0; i < 32; ++i) {
        out_hex[i * 2]     = hex[digest[i] >> 4];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
    }
    out_hex[64] = '\0';
}

static bool pi_hex_to_digest(const char *hex, uint8_t out_digest[32]) {
    if (!hex || strlen(hex) != 64) return false;
    for (int i = 0; i < 32; ++i) {
        unsigned int hi = 0, lo = 0;
        char c1 = hex[i * 2], c2 = hex[i * 2 + 1];
        if (c1 >= '0' && c1 <= '9') hi = (unsigned)(c1 - '0');
        else if (c1 >= 'a' && c1 <= 'f') hi = (unsigned)(c1 - 'a' + 10);
        else if (c1 >= 'A' && c1 <= 'F') hi = (unsigned)(c1 - 'A' + 10);
        else return false;
        if (c2 >= '0' && c2 <= '9') lo = (unsigned)(c2 - '0');
        else if (c2 >= 'a' && c2 <= 'f') lo = (unsigned)(c2 - 'a' + 10);
        else if (c2 >= 'A' && c2 <= 'F') lo = (unsigned)(c2 - 'A' + 10);
        else return false;
        out_digest[i] = (uint8_t)((hi << 4) | lo);
    }
    return true;
}

#endif /* PI_RB_BLAKE3_H */
