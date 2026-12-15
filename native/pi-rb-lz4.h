/*
 * Self-contained bounds-checked LZ4 block compressor / decompressor for pi-rollback.
 * Supports arbitrary input up to ~128 MiB per block; decompressor validates every read/write bound.
 */
#ifndef PI_RB_LZ4_H
#define PI_RB_LZ4_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

static inline size_t pi_lz4_compress_bound(size_t isize) {
    return isize + (isize / 255) + 16;
}

static inline uint32_t pi_lz4_read32(const uint8_t *p) {
    uint32_t v;
    memcpy(&v, p, 4);
    return v;
}

static inline void pi_lz4_write16(uint8_t *p, uint16_t v) {
    memcpy(p, &v, 2);
}

static inline uint16_t pi_lz4_read16(const uint8_t *p) {
    uint16_t v;
    memcpy(&v, p, 2);
    return v;
}

/* Returns compressed byte count, or 0 if output would exceed dst_cap or input too small. */
static size_t pi_lz4_compress(const uint8_t *src, size_t src_len, uint8_t *dst, size_t dst_cap) {
    if (src_len == 0) return 0;
    if (src_len < 16) {
        if (dst_cap < src_len + 1) return 0;
        dst[0] = (uint8_t)(src_len << 4);
        memcpy(dst + 1, src, src_len);
        return src_len + 1;
    }

    enum { HASH_BITS = 14, HASH_SIZE = 1 << HASH_BITS };
    uint32_t table[HASH_SIZE];
    memset(table, 0, sizeof(table));

    const uint8_t *ip = src;
    const uint8_t *anchor = src;
    const uint8_t *const iend = src + src_len;
    const uint8_t *const mflimit = iend - 12;
    const uint8_t *const matchlimit = iend - 5;

    uint8_t *op = dst;
    uint8_t *const oend = dst + dst_cap;

    ip++;
    while (ip <= mflimit) {
        uint32_t v = pi_lz4_read32(ip);
        uint32_t h = (v * 2654435761U) >> (32 - HASH_BITS);
        uint32_t ref_off = table[h];
        const uint8_t *match = src + ref_off;
        table[h] = (uint32_t)(ip - src);

        size_t dist = (size_t)(ip - match);
        if (dist == 0 || dist > 65535 || pi_lz4_read32(match) != v) {
            ip++;
            continue;
        }

        /* Emit literal + match */
        size_t lit_len = (size_t)(ip - anchor);
        if (op + 1 + lit_len / 255 + lit_len + 2 + 1 + 4 > oend) return 0;
        uint8_t *token = op++;
        if (lit_len >= 15) {
            *token = (uint8_t)(15U << 4);
            size_t rem = lit_len - 15;
            while (rem >= 255) { *op++ = 255; rem -= 255; }
            *op++ = (uint8_t)rem;
        } else {
            *token = (uint8_t)(lit_len << 4);
        }
        if (lit_len > 0) {
            memcpy(op, anchor, lit_len);
            op += lit_len;
        }

        /* Write 16-bit LE offset */
        pi_lz4_write16(op, (uint16_t)dist);
        op += 2;

        /* Count match length >= 4 */
        const uint8_t *m_ip = ip + 4;
        const uint8_t *m_ref = match + 4;
        while (m_ip < matchlimit && *m_ip == *m_ref) {
            m_ip++;
            m_ref++;
        }
        size_t match_len = (size_t)(m_ip - ip) - 4;
        if (op + 1 + match_len / 255 > oend) return 0;
        if (match_len >= 15) {
            *token |= 15;
            size_t rem = match_len - 15;
            while (rem >= 255) { *op++ = 255; rem -= 255; }
            *op++ = (uint8_t)rem;
        } else {
            *token |= (uint8_t)match_len;
        }

        ip = m_ip;
        anchor = ip;
    }

    /* Emit trailing literals */
    size_t last_lit = (size_t)(iend - anchor);
    size_t last_lit_extra = last_lit >= 15 ? 1 + (last_lit - 15) / 255 : 0;
    if ((size_t)(oend - op) < 1 + last_lit_extra + last_lit) return 0;
    if (last_lit >= 15) {
        *op++ = (uint8_t)(15U << 4);
        size_t rem = last_lit - 15;
        while (rem >= 255) { *op++ = 255; rem -= 255; }
        *op++ = (uint8_t)rem;
    } else {
        *op++ = (uint8_t)(last_lit << 4);
    }
    memcpy(op, anchor, last_lit);
    op += last_lit;
    return (size_t)(op - dst);
}

/* Returns true if decompressed exact expected_len bytes safely, false on corrupt input. */
static bool pi_lz4_decompress_exact(const uint8_t *src, size_t src_len, uint8_t *dst, size_t expected_len) {
    if (expected_len == 0) return src_len == 0;
    const uint8_t *ip = src;
    const uint8_t *const iend = src + src_len;
    uint8_t *op = dst;
    uint8_t *const oend = dst + expected_len;

    while (ip < iend) {
        uint8_t token = *ip++;
        size_t lit_len = (size_t)(token >> 4);
        if (lit_len == 15) {
            uint8_t s;
            do {
                if (ip >= iend) return false;
                s = *ip++;
                lit_len += s;
            } while (s == 255);
        }
        if ((size_t)(iend - ip) < lit_len || (size_t)(oend - op) < lit_len) return false;
        if (lit_len > 0) {
            memcpy(op, ip, lit_len);
            ip += lit_len;
            op += lit_len;
        }
        if (ip == iend) break;

        if ((size_t)(iend - ip) < 2) return false;
        uint16_t offset = pi_lz4_read16(ip);
        ip += 2;
        if (offset == 0 || (size_t)(op - dst) < offset) return false;

        size_t match_len = (size_t)(token & 0x0F);
        if (match_len == 15) {
            uint8_t s;
            do {
                if (ip >= iend) return false;
                s = *ip++;
                match_len += s;
            } while (s == 255);
        }
        match_len += 4;
        if ((size_t)(oend - op) < match_len) return false;

        const uint8_t *match = op - offset;
        if (offset >= 8) {
            while (match_len >= 8) {
                memcpy(op, match, 8);
                op += 8;
                match += 8;
                match_len -= 8;
            }
            while (match_len--) *op++ = *match++;
        } else {
            while (match_len--) *op++ = *match++;
        }
    }

    return op == oend && ip == iend;
}

#endif /* PI_RB_LZ4_H */
