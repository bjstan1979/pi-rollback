/*
 * Packfile v2 + FastCDC + BLAKE3 + LZ4 content-addressed store for pi-rollback.
 *
 * Layout under <blobRoot>/packs/:
 *   pack-NNNNNN.dat  Append-only 64 MiB pack segments (mode 0600)
 *   index.log        Append-only fixed 64-byte index records
 *   pack.lock        Cross-process flock coordination file
 *
 * Thread-safe (pthread_rwlock) & multi-process-safe (flock + incremental index tail sync).
 */
#ifndef PI_RB_PACK_H
#define PI_RB_PACK_H

#include "pi-rb-blake3.h"
#include "pi-rb-lz4.h"

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define PI_PACK_SEGMENT_MAX      (64ULL * 1024ULL * 1024ULL)
#define PI_PACK_CHUNK_THRESHOLD  (4ULL * 1024ULL * 1024ULL)
#define PI_CDC_MIN_SIZE          (32U * 1024U)
#define PI_CDC_AVG_SIZE          (128U * 1024U)
#define PI_CDC_MAX_SIZE          (1024U * 1024U)
#define PI_PACK_STREAM_BUF_SZ    (4U * 1024U * 1024U)

#define PI_PACK_KIND_WHOLE       1
#define PI_PACK_KIND_CHUNK       2
#define PI_PACK_KIND_MANIFEST    3

#define PI_PACK_CODEC_RAW        0
#define PI_PACK_CODEC_LZ4        1

#define PI_PACK_FRAME_HDR_SIZE   56
#define PI_PACK_FRAME_FTR_SIZE   4
#define PI_PACK_INDEX_REC_SIZE   64

/* -------------------- CRC32C (Castagnoli) -------------------- */

static uint32_t pi_crc32c_table[256];
static pthread_once_t pi_crc32c_once = PTHREAD_ONCE_INIT;

static void pi_crc32c_init_table(void) {
    for (uint32_t i = 0; i < 256; ++i) {
        uint32_t crc = i;
        for (int j = 0; j < 8; ++j) {
            crc = (crc & 1U) ? ((crc >> 1) ^ 0x82F63B78U) : (crc >> 1);
        }
        pi_crc32c_table[i] = crc;
    }
}

static uint32_t pi_crc32c_update(uint32_t crc, const void *data, size_t len) {
    pthread_once(&pi_crc32c_once, pi_crc32c_init_table);
    crc = ~crc;
    const uint8_t *p = (const uint8_t *)data;
    for (size_t i = 0; i < len; ++i) {
        crc = (crc >> 8) ^ pi_crc32c_table[(crc ^ p[i]) & 0xFFU];
    }
    return ~crc;
}

/* -------------------- FastCDC Gear Table -------------------- */

static uint64_t pi_cdc_gear[256];
static pthread_once_t pi_cdc_once = PTHREAD_ONCE_INIT;

static void pi_cdc_init_gear(void) {
    /* Deterministic splitmix64 PRNG so chunk boundaries are identical across processes/restarts */
    uint64_t x = 0x9E3779B97F4A7C15ULL;
    for (int i = 0; i < 256; ++i) {
        x += 0x9E3779B97F4A7C15ULL;
        uint64_t z = x;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        pi_cdc_gear[i] = z ^ (z >> 31);
    }
}

/* Returns cut length in [min(len, PI_CDC_MIN_SIZE), min(len, PI_CDC_MAX_SIZE)] */
static size_t pi_fastcdc_cut(const uint8_t *buf, size_t len) {
    pthread_once(&pi_cdc_once, pi_cdc_init_gear);
    if (len <= PI_CDC_MIN_SIZE) return len;
    size_t max_pos = len < PI_CDC_MAX_SIZE ? len : PI_CDC_MAX_SIZE;
    size_t normal_pos = len < PI_CDC_AVG_SIZE ? len : PI_CDC_AVG_SIZE;

    /* ~17-bit mask -> average 128 KiB with normalized gear distribution */
    const uint64_t mask_s = 0x0000D90303530000ULL; /* stronger before avg */
    const uint64_t mask_l = 0x0000D90003530000ULL; /* relaxed after avg (17 bits set) */
    uint64_t fp = 0;
    size_t i = PI_CDC_MIN_SIZE;

    for (; i < normal_pos; ++i) {
        fp = (fp << 1) + pi_cdc_gear[buf[i]];
        if ((fp & mask_s) == 0) return i + 1;
    }
    for (; i < max_pos; ++i) {
        fp = (fp << 1) + pi_cdc_gear[buf[i]];
        if ((fp & mask_l) == 0) return i + 1;
    }
    return max_pos;
}

/* -------------------- Index Record & Hash Table -------------------- */

typedef struct {
    uint8_t  digest[32];
    uint32_t pack_id;
    uint8_t  kind;
    uint8_t  codec;
    uint16_t flags;
    uint64_t offset;
    uint64_t raw_len;
    uint64_t stored_len;
} PiPackIndexRec;

_Static_assert(sizeof(PiPackIndexRec) == PI_PACK_INDEX_REC_SIZE, "PiPackIndexRec must be 64 bytes");

typedef struct {
    PiPackIndexRec *slots;
    uint8_t *occupied;
    size_t cap;
    size_t len;
} PiPackMap;

typedef struct {
    char blob_root[PATH_MAX];
    char packs_dir[PATH_MAX];
    char index_path[PATH_MAX];
    char lock_path[PATH_MAX];

    bool has_drop_id;
    uid_t drop_uid;
    gid_t drop_gid;

    pthread_rwlock_t rwlock;
    int lock_fd;
    int index_fd;
    ino_t index_ino;
    uint64_t index_synced_bytes;

    uint32_t active_pack_id;
    uint32_t active_pack_fd_id;
    int active_pack_fd;
    uint64_t active_pack_size;

    PiPackMap map;
    bool initialized;
} PiPackStore;

static inline uint64_t pi_pack_hash_digest(const uint8_t d[32]) {
    uint64_t h;
    memcpy(&h, d, sizeof(h));
    return h ^ (h >> 33);
}

static bool pi_pack_map_init(PiPackMap *m, size_t cap) {
    size_t p2 = 1024;
    while (p2 < cap) p2 *= 2;
    cap = p2;
    m->slots = calloc(cap, sizeof(PiPackIndexRec));
    m->occupied = calloc(cap, 1);
    if (!m->slots || !m->occupied) {
        free(m->slots);
        free(m->occupied);
        m->slots = NULL;
        m->occupied = NULL;
        return false;
    }
    m->cap = cap;
    m->len = 0;
    return true;
}

static void pi_pack_map_free(PiPackMap *m) {
    free(m->slots);
    free(m->occupied);
    m->slots = NULL;
    m->occupied = NULL;
    m->cap = 0;
    m->len = 0;
}

static void pi_pack_map_clear(PiPackMap *m) {
    if (m->occupied) memset(m->occupied, 0, m->cap);
    m->len = 0;
}

static bool pi_pack_map_grow(PiPackMap *m) {
    size_t ncap = m->cap * 2;
    PiPackMap next;
    if (!pi_pack_map_init(&next, ncap)) return false;
    for (size_t i = 0; i < m->cap; ++i) {
        if (!m->occupied[i]) continue;
        size_t idx = (size_t)(pi_pack_hash_digest(m->slots[i].digest) & (next.cap - 1));
        while (next.occupied[idx]) idx = (idx + 1) & (next.cap - 1);
        next.slots[idx] = m->slots[i];
        next.occupied[idx] = 1;
        next.len += 1;
    }
    pi_pack_map_free(m);
    *m = next;
    return true;
}

static const PiPackIndexRec *pi_pack_map_get(const PiPackMap *m, const uint8_t d[32]) {
    if (!m->slots || m->cap == 0) return NULL;
    size_t idx = (size_t)(pi_pack_hash_digest(d) & (m->cap - 1));
    while (m->occupied[idx]) {
        if (memcmp(m->slots[idx].digest, d, 32) == 0) return &m->slots[idx];
        idx = (idx + 1) & (m->cap - 1);
    }
    return NULL;
}

typedef enum {
    PI_MAP_EXISTS = 0,
    PI_MAP_INSERTED = 1,
    PI_MAP_OOM = -1
} PiMapPutRes;

static PiMapPutRes pi_pack_map_put(PiPackMap *m, const PiPackIndexRec *rec) {
    if ((m->len + 1) * 10 >= m->cap * 7) {
        if (!pi_pack_map_grow(m)) return PI_MAP_OOM;
    }
    size_t idx = (size_t)(pi_pack_hash_digest(rec->digest) & (m->cap - 1));
    while (m->occupied[idx]) {
        if (memcmp(m->slots[idx].digest, rec->digest, 32) == 0) return PI_MAP_EXISTS;
        idx = (idx + 1) & (m->cap - 1);
    }
    m->slots[idx] = *rec;
    m->occupied[idx] = 1;
    m->len += 1;
    return PI_MAP_INSERTED;
}

/* -------------------- Low-Level File Helpers -------------------- */

static void pi_pack_chown_path(const PiPackStore *s, const char *p) {
    if (s->has_drop_id && geteuid() == 0) {
        if (lchown(p, s->drop_uid, s->drop_gid) != 0) {}
    }
}

static void pi_pack_chown_fd(const PiPackStore *s, int fd) {
    if (s->has_drop_id && geteuid() == 0 && fd >= 0) {
        if (fchown(fd, s->drop_uid, s->drop_gid) != 0) {}
    }
}

static int pi_pack_mkdir_p(const PiPackStore *s, const char *dir, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(dir);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, dir, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) == 0) pi_pack_chown_path(s, tmp);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) == 0) {
        pi_pack_chown_path(s, tmp);
        return 0;
    }
    return errno == EEXIST ? 0 : -1;
}

static bool pi_pack_write_all(int fd, const void *buf, size_t len) {
    const uint8_t *p = (const uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t w = write(fd, p + off, len - off);
        if (w < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)w;
    }
    return true;
}

static bool pi_pack_pread_all(int fd, void *buf, size_t len, uint64_t offset) {
    uint8_t *p = (uint8_t *)buf;
    size_t off = 0;
    while (off < len) {
        ssize_t r = pread(fd, p + off, len - off, (off_t)(offset + off));
        if (r == 0) return false;
        if (r < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        off += (size_t)r;
    }
    return true;
}

static bool pi_pack_join2(const char *dir, const char *file, char *out, size_t out_sz) {
    size_t dlen = strlen(dir);
    size_t flen = strlen(file);
    if (dlen + 1 + flen + 1 > out_sz) return false;
    memcpy(out, dir, dlen);
    out[dlen] = '/';
    memcpy(out + dlen + 1, file, flen + 1);
    return true;
}

static void pi_pack_segment_path(const PiPackStore *s, uint32_t pack_id, char *out, size_t out_sz) {
    char name[32];
    snprintf(name, sizeof(name), "pack-%06u.dat", pack_id);
    if (!pi_pack_join2(s->packs_dir, name, out, out_sz)) {
        out[0] = '\0';
    }
}

static bool pi_pack_parse_segment_name(const char *name, uint32_t *out_pid) {
    if (strncmp(name, "pack-", 5) != 0) return false;
    const char *p = name + 5;
    if (*p < '0' || *p > '9') return false;
    uint64_t val = 0;
    while (*p >= '0' && *p <= '9') {
        val = val * 10 + (uint64_t)(*p - '0');
        if (val > 10000000ULL) return false;
        p++;
    }
    if (strcmp(p, ".dat") != 0 || val == 0) return false;
    *out_pid = (uint32_t)val;
    return true;
}

static void pi_pack_fsync_dir(const char *dir) {
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_CLOEXEC);
    if (dfd >= 0) {
        if (fsync(dfd) != 0) {}
        close(dfd);
    }
}

/* Caller must hold rwlock wrlock (or single-thread init). */
static bool pi_pack_sync_index_locked(PiPackStore *s) {
    struct stat st;
    if (stat(s->index_path, &st) != 0) {
        if (errno != ENOENT) return false;
        int fd = open(s->index_path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        pi_pack_chown_fd(s, fd);
        if (s->index_fd >= 0) close(s->index_fd);
        s->index_fd = fd;
        if (s->active_pack_fd >= 0) {
            close(s->active_pack_fd);
            s->active_pack_fd = -1;
            s->active_pack_fd_id = 0;
        }
        s->active_pack_id = 1;
        if (fstat(fd, &st) != 0) return false;
        s->index_ino = st.st_ino;
        s->index_synced_bytes = 0;
        pi_pack_map_clear(&s->map);
        return true;
    }

    if (s->index_fd < 0 || st.st_ino != s->index_ino || (uint64_t)st.st_size < s->index_synced_bytes) {
        int fd = open(s->index_path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        struct stat fd_st;
        if (fstat(fd, &fd_st) != 0) { close(fd); return false; }
        if (s->index_fd >= 0) close(s->index_fd);
        s->index_fd = fd;
        s->index_ino = fd_st.st_ino;
        s->index_synced_bytes = 0;
        s->active_pack_id = 1;
        if (s->active_pack_fd >= 0) {
            close(s->active_pack_fd);
            s->active_pack_fd = -1;
            s->active_pack_fd_id = 0;
        }
        pi_pack_map_clear(&s->map);
        st = fd_st;
    }

    uint64_t avail = (uint64_t)st.st_size;
    uint64_t aligned_avail = avail - (avail % PI_PACK_INDEX_REC_SIZE);
    if (aligned_avail <= s->index_synced_bytes) return true;

    uint64_t to_read = aligned_avail - s->index_synced_bytes;
    size_t chunk_recs = 4096;
    size_t chunk_bytes = chunk_recs * PI_PACK_INDEX_REC_SIZE;
    PiPackIndexRec *buf = malloc(chunk_bytes);
    if (!buf) return false;

    uint64_t pos = s->index_synced_bytes;
    while (to_read > 0) {
        size_t want = to_read > chunk_bytes ? chunk_bytes : (size_t)to_read;
        if (!pi_pack_pread_all(s->index_fd, buf, want, pos)) {
            free(buf);
            return false;
        }
        size_t nrec = want / PI_PACK_INDEX_REC_SIZE;
        for (size_t i = 0; i < nrec; ++i) {
            if (pi_pack_map_put(&s->map, &buf[i]) == PI_MAP_OOM) {
                free(buf);
                return false;
            }
            if (buf[i].pack_id > s->active_pack_id) {
                s->active_pack_id = buf[i].pack_id;
            }
        }
        pos += want;
        to_read -= want;
    }
    free(buf);
    s->index_synced_bytes = aligned_avail;
    if (s->active_pack_fd >= 0 && s->active_pack_fd_id != s->active_pack_id) {
        close(s->active_pack_fd);
        s->active_pack_fd = -1;
        s->active_pack_fd_id = 0;
    }
    return true;
}

static bool pi_pack_lock_file(PiPackStore *s) {
    if (s->lock_fd < 0) {
        s->lock_fd = open(s->lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
        if (s->lock_fd < 0) return false;
        pi_pack_chown_fd(s, s->lock_fd);
    }
    while (flock(s->lock_fd, LOCK_EX) != 0) {
        if (errno == EINTR) continue;
        return false;
    }
    return true;
}

static void pi_pack_unlock_file(PiPackStore *s) {
    if (s->lock_fd >= 0) {
        while (flock(s->lock_fd, LOCK_UN) != 0 && errno == EINTR) {}
    }
}

static bool pi_pack_store_init(PiPackStore *s, const char *blob_root, bool has_drop, uid_t uid, gid_t gid) {
    memset(s, 0, sizeof(*s));
    if (!blob_root || strlen(blob_root) >= PATH_MAX - 64) return false;
    snprintf(s->blob_root, sizeof(s->blob_root), "%s", blob_root);
    if (!pi_pack_join2(s->blob_root, "packs", s->packs_dir, sizeof(s->packs_dir))) return false;
    if (!pi_pack_join2(s->packs_dir, "index.log", s->index_path, sizeof(s->index_path))) return false;
    if (!pi_pack_join2(s->packs_dir, "pack.lock", s->lock_path, sizeof(s->lock_path))) return false;
    s->has_drop_id = has_drop;
    s->drop_uid = uid;
    s->drop_gid = gid;
    s->lock_fd = -1;
    s->index_fd = -1;
    s->active_pack_fd = -1;
    s->active_pack_id = 1;
    s->active_pack_fd_id = 0;

    if (pthread_rwlock_init(&s->rwlock, NULL) != 0) return false;
    if (!pi_pack_map_init(&s->map, 4096)) {
        pthread_rwlock_destroy(&s->rwlock);
        return false;
    }
    if (pi_pack_mkdir_p(s, s->packs_dir, 0700) != 0) {
        pi_pack_map_free(&s->map);
        pthread_rwlock_destroy(&s->rwlock);
        return false;
    }

    if (!pi_pack_lock_file(s)) {
        pi_pack_map_free(&s->map);
        pthread_rwlock_destroy(&s->rwlock);
        return false;
    }
    struct stat ist;
    if (stat(s->index_path, &ist) == 0 && S_ISREG(ist.st_mode) && ist.st_size > 0) {
        uint64_t rem_bytes = (uint64_t)ist.st_size % PI_PACK_INDEX_REC_SIZE;
        if (rem_bytes != 0) {
            uint64_t aligned_sz = (uint64_t)ist.st_size - rem_bytes;
            if (truncate(s->index_path, (off_t)aligned_sz) != 0) {}
        }
    }
    bool ok = pi_pack_sync_index_locked(s);
    pi_pack_unlock_file(s);
    if (!ok) {
        if (s->index_fd >= 0) { close(s->index_fd); s->index_fd = -1; }
        if (s->lock_fd >= 0) { close(s->lock_fd); s->lock_fd = -1; }
        pi_pack_map_free(&s->map);
        pthread_rwlock_destroy(&s->rwlock);
        return false;
    }
    s->initialized = true;
    return true;
}

static void pi_pack_store_close(PiPackStore *s) {
    if (!s->initialized) return;
    if (s->active_pack_fd >= 0) close(s->active_pack_fd);
    if (s->index_fd >= 0) close(s->index_fd);
    if (s->lock_fd >= 0) close(s->lock_fd);
    pi_pack_map_free(&s->map);
    pthread_rwlock_destroy(&s->rwlock);
    s->initialized = false;
}

/* -------------------- Frame Append (Under Lock) -------------------- */

static bool pi_pack_ensure_active_segment_locked(PiPackStore *s, uint64_t next_frame_bytes) {
    if (s->active_pack_id == 0) s->active_pack_id = 1;
    char seg_path[PATH_MAX];
    if (s->active_pack_fd >= 0 && s->active_pack_fd_id != s->active_pack_id) {
        close(s->active_pack_fd);
        s->active_pack_fd = -1;
        s->active_pack_fd_id = 0;
    }
    if (s->active_pack_fd >= 0) {
        struct stat st;
        if (fstat(s->active_pack_fd, &st) == 0) {
            s->active_pack_size = (uint64_t)st.st_size;
            if (s->active_pack_size > 0 && s->active_pack_size + next_frame_bytes > PI_PACK_SEGMENT_MAX) {
                close(s->active_pack_fd);
                s->active_pack_fd = -1;
                s->active_pack_fd_id = 0;
                s->active_pack_id += 1;
            }
        }
    }
    while (s->active_pack_fd < 0) {
        pi_pack_segment_path(s, s->active_pack_id, seg_path, sizeof(seg_path));
        int fd = open(seg_path, O_RDWR | O_CREAT | O_APPEND | O_CLOEXEC, 0600);
        if (fd < 0) return false;
        pi_pack_chown_fd(s, fd);
        struct stat st;
        if (fstat(fd, &st) != 0) { close(fd); return false; }
        if ((uint64_t)st.st_size > 0 && (uint64_t)st.st_size + next_frame_bytes > PI_PACK_SEGMENT_MAX) {
            close(fd);
            s->active_pack_id += 1;
            continue;
        }
        s->active_pack_fd = fd;
        s->active_pack_fd_id = s->active_pack_id;
        s->active_pack_size = (uint64_t)st.st_size;
    }
    return true;
}

/* Writes a pre-prepared frame (already compressed + hashed outside lock) if digest not already present. */
static bool pi_pack_commit_prepared_locked(
    PiPackStore *s,
    const uint8_t digest[32],
    uint8_t kind,
    uint8_t codec,
    uint64_t raw_len,
    const uint8_t *stored_payload,
    uint64_t stored_len
) {
    if (pi_pack_map_get(&s->map, digest) != NULL) return true;

    uint64_t total_frame = PI_PACK_FRAME_HDR_SIZE + stored_len + PI_PACK_FRAME_FTR_SIZE;
    if (!pi_pack_ensure_active_segment_locked(s, total_frame)) return false;

    uint64_t offset = s->active_pack_size;
    uint8_t hdr[PI_PACK_FRAME_HDR_SIZE];
    memcpy(hdr, "PIRB", 4);
    hdr[4] = 2; /* version */
    hdr[5] = kind;
    hdr[6] = codec;
    hdr[7] = 0;
    memcpy(hdr + 8, digest, 32);
    memcpy(hdr + 40, &raw_len, 8);
    memcpy(hdr + 48, &stored_len, 8);

    uint32_t crc = pi_crc32c_update(0, hdr, PI_PACK_FRAME_HDR_SIZE);
    if (stored_len > 0) crc = pi_crc32c_update(crc, stored_payload, (size_t)stored_len);

    if (!pi_pack_write_all(s->active_pack_fd, hdr, PI_PACK_FRAME_HDR_SIZE)) return false;
    if (stored_len > 0 && !pi_pack_write_all(s->active_pack_fd, stored_payload, (size_t)stored_len)) return false;
    if (!pi_pack_write_all(s->active_pack_fd, &crc, 4)) return false;

    s->active_pack_size += total_frame;

    PiPackIndexRec rec;
    memset(&rec, 0, sizeof(rec));
    memcpy(rec.digest, digest, 32);
    rec.pack_id = s->active_pack_id;
    rec.kind = kind;
    rec.codec = codec;
    rec.flags = 0;
    rec.offset = offset;
    rec.raw_len = raw_len;
    rec.stored_len = stored_len;

    if (!pi_pack_write_all(s->index_fd, &rec, PI_PACK_INDEX_REC_SIZE)) {
        if (ftruncate(s->index_fd, (off_t)s->index_synced_bytes) != 0) {}
        return false;
    }
    s->index_synced_bytes += PI_PACK_INDEX_REC_SIZE;
    if (pi_pack_map_put(&s->map, &rec) == PI_MAP_OOM) return false;
    return true;
}

typedef struct {
    uint8_t digest[32];
    uint8_t kind;
    uint8_t codec;
    uint64_t raw_len;
    uint64_t stored_len;
    uint8_t *payload;
    bool owns_payload;
} PiPreparedObj;

/* Prepare compressed object in caller memory (NO store locks held). */
static bool pi_pack_prepare_obj(
    const uint8_t *raw,
    size_t raw_len,
    uint8_t kind,
    const uint8_t precomputed_digest[32],
    PiPreparedObj *out
) {
    memset(out, 0, sizeof(*out));
    if (precomputed_digest) {
        memcpy(out->digest, precomputed_digest, 32);
    } else {
        pi_b3_hash_buffer(raw, raw_len, out->digest);
    }
    out->kind = kind;
    out->raw_len = (uint64_t)raw_len;

    if (raw_len >= 64) {
        size_t bound = pi_lz4_compress_bound(raw_len);
        uint8_t *comp = malloc(bound);
        if (comp) {
            size_t clen = pi_lz4_compress(raw, raw_len, comp, bound);
            if (clen > 0 && clen < raw_len - (raw_len / 10)) {
                out->codec = PI_PACK_CODEC_LZ4;
                out->stored_len = (uint64_t)clen;
                out->payload = comp;
                out->owns_payload = true;
                return true;
            }
            free(comp);
        }
    }

    out->codec = PI_PACK_CODEC_RAW;
    out->stored_len = (uint64_t)raw_len;
    if (raw_len > 0) {
        out->payload = malloc(raw_len);
        if (!out->payload) return false;
        memcpy(out->payload, raw, raw_len);
        out->owns_payload = true;
    } else {
        out->payload = NULL;
        out->owns_payload = false;
    }
    return true;
}

static void pi_pack_free_prepared(PiPreparedObj *o) {
    if (o->owns_payload && o->payload) free(o->payload);
    o->payload = NULL;
    o->owns_payload = false;
}

static bool pi_pack_has_digest(PiPackStore *s, const uint8_t digest[32]) {
    pthread_rwlock_rdlock(&s->rwlock);
    bool found = pi_pack_map_get(&s->map, digest) != NULL;
    pthread_rwlock_unlock(&s->rwlock);
    return found;
}

/* -------------------- Put Buffer / Put FD (Whole or FastCDC) -------------------- */

#define PI_MANIFEST_HDR_SIZE 16
#define PI_MANIFEST_ENT_SIZE 36

static bool pi_pack_commit_batch(PiPackStore *s, PiPreparedObj *objs, size_t n) {
    if (n == 0) return true;
    pthread_rwlock_wrlock(&s->rwlock);
    if (!pi_pack_lock_file(s)) {
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }
    bool ok = pi_pack_sync_index_locked(s);
    if (ok) {
        for (size_t i = 0; i < n; ++i) {
            if (!pi_pack_commit_prepared_locked(
                    s, objs[i].digest, objs[i].kind, objs[i].codec,
                    objs[i].raw_len, objs[i].payload, objs[i].stored_len)) {
                ok = false;
                break;
            }
        }
    }
    pi_pack_unlock_file(s);
    pthread_rwlock_unlock(&s->rwlock);
    return ok;
}

static bool pi_pack_put_buffer(PiPackStore *s, const uint8_t *data, size_t len, char out_hex[65]) {
    if (len < PI_PACK_CHUNK_THRESHOLD) {
        uint8_t digest[32];
        pi_b3_hash_buffer(data, len, digest);
        if (pi_pack_has_digest(s, digest)) {
            pi_digest_to_hex(digest, out_hex);
            return true;
        }
        PiPreparedObj obj;
        if (!pi_pack_prepare_obj(data, len, PI_PACK_KIND_WHOLE, digest, &obj)) return false;
        bool ok = pi_pack_commit_batch(s, &obj, 1);
        pi_pack_free_prepared(&obj);
        if (ok) pi_digest_to_hex(digest, out_hex);
        return ok;
    }

    /* FastCDC split in memory */
    size_t cap = (len / PI_CDC_MIN_SIZE) + 2;
    PiPreparedObj *objs = calloc(cap + 1, sizeof(PiPreparedObj));
    uint8_t *manifest = malloc(PI_MANIFEST_HDR_SIZE + cap * PI_MANIFEST_ENT_SIZE);
    if (!objs || !manifest) { free(objs); free(manifest); return false; }

    size_t nobj = 0;
    size_t nchunks = 0;
    size_t pos = 0;
    while (pos < len) {
        size_t clen = pi_fastcdc_cut(data + pos, len - pos);
        uint8_t cdigest[32];
        pi_b3_hash_buffer(data + pos, clen, cdigest);

        uint8_t *ent = manifest + PI_MANIFEST_HDR_SIZE + nchunks * PI_MANIFEST_ENT_SIZE;
        memcpy(ent, cdigest, 32);
        uint32_t uclen = (uint32_t)clen;
        memcpy(ent + 32, &uclen, 4);
        nchunks += 1;

        if (!pi_pack_has_digest(s, cdigest)) {
            if (!pi_pack_prepare_obj(data + pos, clen, PI_PACK_KIND_CHUNK, cdigest, &objs[nobj])) {
                for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                free(objs); free(manifest);
                return false;
            }
            nobj += 1;
        }
        pos += clen;
    }

    memcpy(manifest, "PRCM", 4);
    uint64_t total_u64 = (uint64_t)len;
    uint32_t count_u32 = (uint32_t)nchunks;
    memcpy(manifest + 4, &total_u64, 8);
    memcpy(manifest + 12, &count_u32, 4);
    size_t mlen = PI_MANIFEST_HDR_SIZE + nchunks * PI_MANIFEST_ENT_SIZE;

    uint8_t mdigest[32];
    pi_b3_hash_buffer(manifest, mlen, mdigest);
    if (!pi_pack_has_digest(s, mdigest)) {
        if (!pi_pack_prepare_obj(manifest, mlen, PI_PACK_KIND_MANIFEST, mdigest, &objs[nobj])) {
            for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
            free(objs); free(manifest);
            return false;
        }
        nobj += 1;
    }

    bool ok = pi_pack_commit_batch(s, objs, nobj);
    for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
    free(objs);
    free(manifest);
    if (ok) pi_digest_to_hex(mdigest, out_hex);
    return ok;
}

/* Stream arbitrary-size file from fd using <= 4 MiB sliding window (supports multi-GiB files). */
static bool pi_pack_put_fd(PiPackStore *s, int fd, uint64_t max_bytes, uint64_t *out_bytes, char out_hex[65]) {
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) return false;
    uint64_t fsz = (uint64_t)st.st_size;
    if (max_bytes > 0 && fsz > max_bytes) return false;
    if (lseek(fd, 0, SEEK_SET) != 0) return false;

    if (fsz < PI_PACK_CHUNK_THRESHOLD) {
        size_t sz = (size_t)fsz;
        uint8_t *buf = sz > 0 ? malloc(sz) : NULL;
        if (sz > 0 && !buf) return false;
        size_t got = 0;
        while (got < sz) {
            ssize_t r = read(fd, buf + got, sz - got);
            if (r == 0) break;
            if (r < 0) {
                if (errno == EINTR) continue;
                free(buf);
                return false;
            }
            got += (size_t)r;
            if (max_bytes > 0 && got > max_bytes) { free(buf); return false; }
        }
        if (out_bytes) *out_bytes = (uint64_t)got;
        bool ok = pi_pack_put_buffer(s, buf ? buf : (const uint8_t *)"", got, out_hex);
        free(buf);
        return ok;
    }

    /* Streaming FastCDC for >= 4 MiB files */
    uint8_t *win = malloc(PI_PACK_STREAM_BUF_SZ);
    if (!win) return false;
    size_t win_len = 0;
    bool eof = false;

    size_t ent_cap = (size_t)(fsz / PI_CDC_MIN_SIZE) + 16;
    uint8_t *manifest = malloc(PI_MANIFEST_HDR_SIZE + ent_cap * PI_MANIFEST_ENT_SIZE);
    size_t obj_cap = 32;
    PiPreparedObj *objs = calloc(obj_cap, sizeof(PiPreparedObj));
    if (!manifest || !objs) { free(win); free(manifest); free(objs); return false; }

    size_t nchunks = 0;
    size_t nobj = 0;
    uint64_t total_read = 0;

    while (!eof || win_len > 0) {
        while (!eof && win_len < PI_PACK_STREAM_BUF_SZ) {
            ssize_t r = read(fd, win + win_len, PI_PACK_STREAM_BUF_SZ - win_len);
            if (r == 0) { eof = true; break; }
            if (r < 0) {
                if (errno == EINTR) continue;
                for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                free(objs); free(manifest); free(win);
                return false;
            }
            win_len += (size_t)r;
            total_read += (uint64_t)r;
            if (max_bytes > 0 && total_read > max_bytes) {
                for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                free(objs); free(manifest); free(win);
                return false;
            }
        }
        if (win_len == 0) break;

        size_t pos = 0;
        while (pos < win_len) {
            size_t avail = win_len - pos;
            if (!eof && avail < PI_CDC_MAX_SIZE) break;
            size_t clen = pi_fastcdc_cut(win + pos, avail);

            if (nchunks >= ent_cap) {
                ent_cap *= 2;
                uint8_t *grown = realloc(manifest, PI_MANIFEST_HDR_SIZE + ent_cap * PI_MANIFEST_ENT_SIZE);
                if (!grown) {
                    for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                    free(objs); free(manifest); free(win);
                    return false;
                }
                manifest = grown;
            }

            uint8_t cdigest[32];
            pi_b3_hash_buffer(win + pos, clen, cdigest);
            uint8_t *ent = manifest + PI_MANIFEST_HDR_SIZE + nchunks * PI_MANIFEST_ENT_SIZE;
            memcpy(ent, cdigest, 32);
            uint32_t uclen = (uint32_t)clen;
            memcpy(ent + 32, &uclen, 4);
            nchunks += 1;

            if (!pi_pack_has_digest(s, cdigest)) {
                if (nobj >= obj_cap) {
                    if (!pi_pack_commit_batch(s, objs, nobj)) {
                        for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                        free(objs); free(manifest); free(win);
                        return false;
                    }
                    for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                    nobj = 0;
                }
                if (!pi_pack_prepare_obj(win + pos, clen, PI_PACK_KIND_CHUNK, cdigest, &objs[nobj])) {
                    for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                    free(objs); free(manifest); free(win);
                    return false;
                }
                nobj += 1;
            }
            pos += clen;
        }
        if (pos > 0 && pos < win_len) {
            memmove(win, win + pos, win_len - pos);
        }
        win_len -= pos;
    }

    free(win);
    if (out_bytes) *out_bytes = total_read;

    memcpy(manifest, "PRCM", 4);
    uint32_t count_u32 = (uint32_t)nchunks;
    memcpy(manifest + 4, &total_read, 8);
    memcpy(manifest + 12, &count_u32, 4);
    size_t mlen = PI_MANIFEST_HDR_SIZE + nchunks * PI_MANIFEST_ENT_SIZE;

    uint8_t mdigest[32];
    pi_b3_hash_buffer(manifest, mlen, mdigest);
    if (!pi_pack_has_digest(s, mdigest)) {
        if (nobj >= obj_cap) {
            if (!pi_pack_commit_batch(s, objs, nobj)) {
                for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
                free(objs); free(manifest);
                return false;
            }
            for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
            nobj = 0;
        }
        if (!pi_pack_prepare_obj(manifest, mlen, PI_PACK_KIND_MANIFEST, mdigest, &objs[nobj])) {
            for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
            free(objs); free(manifest);
            return false;
        }
        nobj += 1;
    }

    bool ok = pi_pack_commit_batch(s, objs, nobj);
    for (size_t k = 0; k < nobj; ++k) pi_pack_free_prepared(&objs[k]);
    free(objs);
    free(manifest);
    if (ok) pi_digest_to_hex(mdigest, out_hex);
    return ok;
}

/* -------------------- Object Read & Verification -------------------- */

static bool pi_pack_lookup(PiPackStore *s, const uint8_t digest[32], PiPackIndexRec *out_rec) {
    pthread_rwlock_rdlock(&s->rwlock);
    const PiPackIndexRec *r = pi_pack_map_get(&s->map, digest);
    if (r) {
        *out_rec = *r;
        pthread_rwlock_unlock(&s->rwlock);
        return true;
    }
    pthread_rwlock_unlock(&s->rwlock);

    /* Missed in memory: sync tail in case another process appended recently */
    pthread_rwlock_wrlock(&s->rwlock);
    pi_pack_sync_index_locked(s);
    r = pi_pack_map_get(&s->map, digest);
    if (r) *out_rec = *r;
    pthread_rwlock_unlock(&s->rwlock);
    return r != NULL;
}

static bool pi_pack_read_raw_object_ex(
    PiPackStore *s,
    const PiPackIndexRec *rec,
    uint8_t **out_data,
    size_t *out_len,
    bool *out_enoent
) {
    if (out_enoent) *out_enoent = false;
    if (rec->stored_len > PI_PACK_SEGMENT_MAX || rec->raw_len > PI_PACK_SEGMENT_MAX) {
        return false;
    }
    char seg_path[PATH_MAX];
    pi_pack_segment_path(s, rec->pack_id, seg_path, sizeof(seg_path));
    int fd = open(seg_path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        if (out_enoent && errno == ENOENT) *out_enoent = true;
        return false;
    }

    uint64_t total_frame = PI_PACK_FRAME_HDR_SIZE + rec->stored_len + PI_PACK_FRAME_FTR_SIZE;
    struct stat st;
    if (fstat(fd, &st) != 0 || st.st_size < 0 ||
        rec->offset > (uint64_t)st.st_size ||
        total_frame > (uint64_t)st.st_size - rec->offset) {
        close(fd);
        return false;
    }

    uint8_t *frame = malloc((size_t)total_frame);
    if (!frame) { close(fd); return false; }
    bool r_ok = pi_pack_pread_all(fd, frame, (size_t)total_frame, rec->offset);
    close(fd);
    if (!r_ok) { free(frame); return false; }

    if (memcmp(frame, "PIRB", 4) != 0 || frame[4] != 2 || frame[5] != rec->kind || frame[6] != rec->codec) {
        free(frame);
        return false;
    }
    if (memcmp(frame + 8, rec->digest, 32) != 0) {
        free(frame);
        return false;
    }
    uint64_t hdr_raw_len = 0;
    uint64_t hdr_stored_len = 0;
    memcpy(&hdr_raw_len, frame + 40, 8);
    memcpy(&hdr_stored_len, frame + 48, 8);
    if (hdr_raw_len != rec->raw_len || hdr_stored_len != rec->stored_len) {
        free(frame);
        return false;
    }
    uint32_t expected_crc = 0;
    memcpy(&expected_crc, frame + PI_PACK_FRAME_HDR_SIZE + rec->stored_len, 4);
    uint32_t actual_crc = pi_crc32c_update(0, frame, (size_t)(PI_PACK_FRAME_HDR_SIZE + rec->stored_len));
    if (actual_crc != expected_crc) {
        free(frame);
        return false;
    }

    uint8_t *raw = rec->raw_len > 0 ? malloc((size_t)rec->raw_len) : malloc(1);
    if (!raw) { free(frame); return false; }

    if (rec->codec == PI_PACK_CODEC_RAW) {
        if (rec->stored_len != rec->raw_len) { free(raw); free(frame); return false; }
        if (rec->raw_len > 0) memcpy(raw, frame + PI_PACK_FRAME_HDR_SIZE, (size_t)rec->raw_len);
    } else if (rec->codec == PI_PACK_CODEC_LZ4) {
        if (!pi_lz4_decompress_exact(frame + PI_PACK_FRAME_HDR_SIZE, (size_t)rec->stored_len, raw, (size_t)rec->raw_len)) {
            free(raw);
            free(frame);
            return false;
        }
    } else {
        free(raw);
        free(frame);
        return false;
    }
    free(frame);

    uint8_t check[32];
    pi_b3_hash_buffer(raw, (size_t)rec->raw_len, check);
    if (memcmp(check, rec->digest, 32) != 0) {
        free(raw);
        return false;
    }
    *out_data = raw;
    *out_len = (size_t)rec->raw_len;
    return true;
}

static bool pi_pack_read_raw_object(PiPackStore *s, const PiPackIndexRec *rec, uint8_t **out_data, size_t *out_len) {
    return pi_pack_read_raw_object_ex(s, rec, out_data, out_len, NULL);
}

static bool pi_pack_read_digest_raw(
    PiPackStore *s,
    const uint8_t digest[32],
    PiPackIndexRec *out_rec,
    uint8_t **out_data,
    size_t *out_len
) {
    if (!pi_pack_lookup(s, digest, out_rec)) return false;
    bool missing = false;
    if (pi_pack_read_raw_object_ex(s, out_rec, out_data, out_len, &missing)) return true;
    if (!missing) return false;

    /* Segment may have been compacted & unlinked by another process; resync index once and retry. */
    pthread_rwlock_wrlock(&s->rwlock);
    bool synced = pi_pack_sync_index_locked(s);
    const PiPackIndexRec *r = synced ? pi_pack_map_get(&s->map, digest) : NULL;
    if (r) *out_rec = *r;
    pthread_rwlock_unlock(&s->rwlock);
    if (!r) return false;
    return pi_pack_read_raw_object_ex(s, out_rec, out_data, out_len, NULL);
}

static bool pi_pack_verify_digest(PiPackStore *s, const uint8_t digest[32], uint64_t *out_total_bytes) {
    PiPackIndexRec rec;
    uint8_t *data = NULL;
    size_t dlen = 0;
    if (!pi_pack_read_digest_raw(s, digest, &rec, &data, &dlen)) return false;

    if (rec.kind == PI_PACK_KIND_WHOLE) {
        if (out_total_bytes) *out_total_bytes = dlen;
        free(data);
        return true;
    }
    if (rec.kind != PI_PACK_KIND_MANIFEST || dlen < PI_MANIFEST_HDR_SIZE || memcmp(data, "PRCM", 4) != 0) {
        free(data);
        return false;
    }

    uint64_t total_sz = 0;
    uint32_t count = 0;
    memcpy(&total_sz, data + 4, 8);
    memcpy(&count, data + 12, 4);
    if ((uint64_t)dlen != PI_MANIFEST_HDR_SIZE + (uint64_t)count * PI_MANIFEST_ENT_SIZE) {
        free(data);
        return false;
    }

    uint64_t sum = 0;
    bool ok = true;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *ent = data + PI_MANIFEST_HDR_SIZE + (size_t)i * PI_MANIFEST_ENT_SIZE;
        uint32_t clen = 0;
        memcpy(&clen, ent + 32, 4);
        PiPackIndexRec crec;
        uint8_t *cdata = NULL;
        size_t cdlen = 0;
        if (!pi_pack_read_digest_raw(s, ent, &crec, &cdata, &cdlen) ||
            crec.kind != PI_PACK_KIND_CHUNK || crec.raw_len != clen || cdlen != clen) {
            free(cdata);
            ok = false;
            break;
        }
        free(cdata);
        sum += clen;
    }
    free(data);
    if (ok && sum != total_sz) ok = false;
    if (ok && out_total_bytes) *out_total_bytes = total_sz;
    return ok;
}

static bool pi_pack_write_digest_to_fd(PiPackStore *s, const uint8_t digest[32], int out_fd, uint64_t *out_written) {
    PiPackIndexRec rec;
    uint8_t *data = NULL;
    size_t dlen = 0;
    if (!pi_pack_read_digest_raw(s, digest, &rec, &data, &dlen)) return false;

    if (rec.kind == PI_PACK_KIND_WHOLE) {
        bool ok = dlen == 0 || pi_pack_write_all(out_fd, data, dlen);
        free(data);
        if (ok && out_written) *out_written = dlen;
        return ok;
    }
    if (rec.kind != PI_PACK_KIND_MANIFEST || dlen < PI_MANIFEST_HDR_SIZE || memcmp(data, "PRCM", 4) != 0) {
        free(data);
        return false;
    }

    uint64_t total_sz = 0;
    uint32_t count = 0;
    memcpy(&total_sz, data + 4, 8);
    memcpy(&count, data + 12, 4);
    if ((uint64_t)dlen != PI_MANIFEST_HDR_SIZE + (uint64_t)count * PI_MANIFEST_ENT_SIZE) {
        free(data);
        return false;
    }

    uint64_t written = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *ent = data + PI_MANIFEST_HDR_SIZE + (size_t)i * PI_MANIFEST_ENT_SIZE;
        uint32_t clen = 0;
        memcpy(&clen, ent + 32, 4);
        PiPackIndexRec crec;
        uint8_t *cdata = NULL;
        size_t cdlen = 0;
        if (!pi_pack_read_digest_raw(s, ent, &crec, &cdata, &cdlen) ||
            crec.kind != PI_PACK_KIND_CHUNK || crec.raw_len != clen || cdlen != clen) {
            free(cdata);
            free(data);
            return false;
        }
        bool w_ok = cdlen == 0 || pi_pack_write_all(out_fd, cdata, cdlen);
        free(cdata);
        if (!w_ok) {
            free(data);
            return false;
        }
        written += cdlen;
    }
    free(data);
    if (written != total_sz) return false;
    if (out_written) *out_written = written;
    return true;
}

static bool pi_pack_read_whole_bytes(PiPackStore *s, const uint8_t digest[32], uint8_t **out_data, size_t *out_len) {
    PiPackIndexRec rec;
    uint8_t *data = NULL;
    size_t dlen = 0;
    if (!pi_pack_read_digest_raw(s, digest, &rec, &data, &dlen)) return false;
    if (rec.kind == PI_PACK_KIND_WHOLE) {
        *out_data = data;
        *out_len = dlen;
        return true;
    }
    if (rec.kind != PI_PACK_KIND_MANIFEST || dlen < PI_MANIFEST_HDR_SIZE || memcmp(data, "PRCM", 4) != 0) {
        free(data);
        return false;
    }
    uint64_t total_sz = 0;
    uint32_t count = 0;
    memcpy(&total_sz, data + 4, 8);
    memcpy(&count, data + 12, 4);
    if ((uint64_t)dlen != PI_MANIFEST_HDR_SIZE + (uint64_t)count * PI_MANIFEST_ENT_SIZE || total_sz > 256ULL * 1024ULL * 1024ULL) {
        free(data);
        return false;
    }
    uint8_t *assembled = total_sz > 0 ? malloc((size_t)total_sz) : malloc(1);
    if (!assembled) { free(data); return false; }
    uint64_t pos = 0;
    for (uint32_t i = 0; i < count; ++i) {
        const uint8_t *ent = data + PI_MANIFEST_HDR_SIZE + (size_t)i * PI_MANIFEST_ENT_SIZE;
        uint32_t clen = 0;
        memcpy(&clen, ent + 32, 4);
        PiPackIndexRec crec;
        uint8_t *cdata = NULL;
        size_t cdlen = 0;
        if (!pi_pack_read_digest_raw(s, ent, &crec, &cdata, &cdlen) ||
            crec.kind != PI_PACK_KIND_CHUNK || crec.raw_len != clen || cdlen != clen || pos + clen > total_sz) {
            free(cdata); free(assembled); free(data); return false;
        }
        if (cdlen > 0) memcpy(assembled + pos, cdata, cdlen);
        free(cdata);
        pos += cdlen;
    }
    free(data);
    if (pos != total_sz) { free(assembled); return false; }
    *out_data = assembled;
    *out_len = (size_t)total_sz;
    return true;
}

/* -------------------- Mark-and-Sweep Compaction GC -------------------- */

typedef struct {
    uint32_t pack_id;
    uint64_t total_bytes;
    uint64_t live_bytes;
    bool exists;
} PiPackStat;

static bool pi_pack_gc_compact(
    PiPackStore *s,
    const uint8_t *live_digests,
    size_t live_count,
    double min_waste_ratio,
    uint64_t *out_removed_objs,
    uint64_t *out_removed_bytes,
    uint64_t *out_remaining_bytes
) {
    *out_removed_objs = 0;
    *out_removed_bytes = 0;
    *out_remaining_bytes = 0;

    pthread_rwlock_wrlock(&s->rwlock);
    if (!pi_pack_lock_file(s)) {
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }
    if (!pi_pack_sync_index_locked(s)) {
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    /* Close active pack fd so compaction can seal/reclaim cleanly */
    if (s->active_pack_fd >= 0) {
        close(s->active_pack_fd);
        s->active_pack_fd = -1;
        s->active_pack_fd_id = 0;
    }

    /* Build live set and expand chunk manifests */
    PiPackMap live_map;
    if (!pi_pack_map_init(&live_map, (live_count * 2) + 1024)) {
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    bool live_ok = true;
    for (size_t i = 0; live_ok && i < live_count; ++i) {
        const uint8_t *d = live_digests + i * 32;
        const PiPackIndexRec *r = pi_pack_map_get(&s->map, d);
        if (!r) continue;
        if (pi_pack_map_put(&live_map, r) == PI_MAP_OOM) {
            live_ok = false;
            break;
        }
        if (r->kind == PI_PACK_KIND_MANIFEST) {
            uint8_t *mdata = NULL;
            size_t mlen = 0;
            if (pi_pack_read_raw_object(s, r, &mdata, &mlen)) {
                if (mlen >= PI_MANIFEST_HDR_SIZE && memcmp(mdata, "PRCM", 4) == 0) {
                    uint32_t cnt = 0;
                    memcpy(&cnt, mdata + 12, 4);
                    if ((uint64_t)mlen == PI_MANIFEST_HDR_SIZE + (uint64_t)cnt * PI_MANIFEST_ENT_SIZE) {
                        for (uint32_t j = 0; j < cnt; ++j) {
                            const uint8_t *ent = mdata + PI_MANIFEST_HDR_SIZE + (size_t)j * PI_MANIFEST_ENT_SIZE;
                            const PiPackIndexRec *cr = pi_pack_map_get(&s->map, ent);
                            if (cr && pi_pack_map_put(&live_map, cr) == PI_MAP_OOM) {
                                live_ok = false;
                                break;
                            }
                        }
                    }
                }
                free(mdata);
            }
        }
    }
    if (!live_ok) {
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    /* Scan pack files on disk */
    uint32_t max_pid = s->active_pack_id;
    DIR *dp = opendir(s->packs_dir);
    if (dp) {
        struct dirent *de;
        while ((de = readdir(dp)) != NULL) {
            uint32_t pid = 0;
            if (pi_pack_parse_segment_name(de->d_name, &pid) && pid > max_pid) {
                max_pid = pid;
            }
        }
        closedir(dp);
    }
    if (max_pid > 10000000U) {
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    PiPackStat *pstats = calloc((size_t)max_pid + 2, sizeof(PiPackStat));
    if (!pstats) {
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    for (uint32_t pid = 1; pid <= max_pid; ++pid) {
        char sp[PATH_MAX];
        pi_pack_segment_path(s, pid, sp, sizeof(sp));
        struct stat st;
        if (stat(sp, &st) == 0 && S_ISREG(st.st_mode)) {
            pstats[pid].pack_id = pid;
            pstats[pid].total_bytes = (uint64_t)st.st_size;
            pstats[pid].exists = true;
        }
    }

    for (size_t i = 0; i < live_map.cap; ++i) {
        if (!live_map.occupied[i]) continue;
        const PiPackIndexRec *r = &live_map.slots[i];
        if (r->pack_id <= max_pid) {
            if (r->stored_len <= PI_PACK_SEGMENT_MAX) {
                pstats[r->pack_id].live_bytes += PI_PACK_FRAME_HDR_SIZE + r->stored_len + PI_PACK_FRAME_FTR_SIZE;
            }
        }
    }

    bool any_compact = false;
    bool *drop_pack = calloc((size_t)max_pid + 2, sizeof(bool));
    bool *compact_pack = calloc((size_t)max_pid + 2, sizeof(bool));
    if (!drop_pack || !compact_pack) {
        free(drop_pack); free(compact_pack); free(pstats);
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }

    for (uint32_t pid = 1; pid <= max_pid; ++pid) {
        if (!pstats[pid].exists) continue;
        if (pstats[pid].live_bytes == 0) {
            drop_pack[pid] = true;
            any_compact = true;
        } else if (pstats[pid].total_bytes > 0) {
            double dead_ratio = 1.0 - ((double)pstats[pid].live_bytes / (double)pstats[pid].total_bytes);
            if (dead_ratio >= min_waste_ratio) {
                compact_pack[pid] = true;
                any_compact = true;
            }
        }
    }

    *out_removed_objs = (uint64_t)(s->map.len > live_map.len ? s->map.len - live_map.len : 0);

    if (!any_compact) {
        uint64_t rem = 0;
        for (uint32_t pid = 1; pid <= max_pid; ++pid) {
            if (pstats[pid].exists) rem += pstats[pid].total_bytes;
        }
        *out_remaining_bytes = rem;
        free(drop_pack); free(compact_pack); free(pstats);
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return true;
    }

    /* Compact live objects from compacted packs into fresh packs starting at max_pid + 1 */
    uint32_t out_pid = max_pid + 1;
    int out_fd = -1;
    uint64_t out_sz = 0;
    uint64_t total_out_bytes = 0;
    char tmp_idx[PATH_MAX];
    char tmp_name[64];
    snprintf(tmp_name, sizeof(tmp_name), "index.log.tmp.%d", (int)getpid());
    if (!pi_pack_join2(s->packs_dir, tmp_name, tmp_idx, sizeof(tmp_idx))) {
        free(drop_pack); free(compact_pack); free(pstats);
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }
    int tmp_idx_fd = open(tmp_idx, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (tmp_idx_fd < 0) {
        free(drop_pack); free(compact_pack); free(pstats);
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }
    pi_pack_chown_fd(s, tmp_idx_fd);

    PiPackMap new_map;
    memset(&new_map, 0, sizeof(new_map));
    bool new_map_ok = pi_pack_map_init(&new_map, (live_map.len * 2) + 1024);
    bool ok = new_map_ok;

    for (size_t i = 0; ok && i < live_map.cap; ++i) {
        if (!live_map.occupied[i]) continue;
        PiPackIndexRec rec = live_map.slots[i];
        if (rec.pack_id <= max_pid && compact_pack[rec.pack_id]) {
            if (rec.stored_len > PI_PACK_SEGMENT_MAX) { ok = false; break; }
            /* Copy raw frame bytes directly without recompressing */
            char src_path[PATH_MAX];
            pi_pack_segment_path(s, rec.pack_id, src_path, sizeof(src_path));
            int sfd = open(src_path, O_RDONLY | O_CLOEXEC);
            if (sfd < 0) { ok = false; break; }
            uint64_t fbytes = PI_PACK_FRAME_HDR_SIZE + rec.stored_len + PI_PACK_FRAME_FTR_SIZE;
            struct stat sst;
            if (fstat(sfd, &sst) != 0 || sst.st_size < 0 ||
                rec.offset > (uint64_t)sst.st_size ||
                fbytes > (uint64_t)sst.st_size - rec.offset) {
                close(sfd);
                ok = false;
                break;
            }
            uint8_t *fbuf = malloc((size_t)fbytes);
            if (!fbuf || !pi_pack_pread_all(sfd, fbuf, (size_t)fbytes, rec.offset)) {
                free(fbuf); close(sfd); ok = false; break;
            }
            close(sfd);

            if (out_fd >= 0 && out_sz > 0 && out_sz + fbytes > PI_PACK_SEGMENT_MAX) {
                if (fsync(out_fd) != 0) {}
                close(out_fd);
                out_fd = -1;
                out_pid += 1;
            }
            if (out_fd < 0) {
                char dst_path[PATH_MAX];
                pi_pack_segment_path(s, out_pid, dst_path, sizeof(dst_path));
                out_fd = open(dst_path, O_RDWR | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
                if (out_fd < 0) { free(fbuf); ok = false; break; }
                pi_pack_chown_fd(s, out_fd);
                out_sz = 0;
            }
            if (!pi_pack_write_all(out_fd, fbuf, (size_t)fbytes)) {
                free(fbuf); ok = false; break;
            }
            free(fbuf);
            rec.pack_id = out_pid;
            rec.offset = out_sz;
            out_sz += fbytes;
            total_out_bytes += fbytes;
        }
        if (!pi_pack_write_all(tmp_idx_fd, &rec, PI_PACK_INDEX_REC_SIZE)) {
            ok = false;
            break;
        }
        if (pi_pack_map_put(&new_map, &rec) == PI_MAP_OOM) {
            ok = false;
            break;
        }
    }

    if (out_fd >= 0) {
        if (ok) { if (fsync(out_fd) != 0) {} }
        close(out_fd);
    }
    if (ok) { if (fsync(tmp_idx_fd) != 0) {} }
    close(tmp_idx_fd);

    if (!ok || rename(tmp_idx, s->index_path) != 0) {
        unlink(tmp_idx);
        if (new_map_ok) pi_pack_map_free(&new_map);
        free(drop_pack); free(compact_pack); free(pstats);
        pi_pack_map_free(&live_map);
        pi_pack_unlock_file(s);
        pthread_rwlock_unlock(&s->rwlock);
        return false;
    }
    pi_pack_fsync_dir(s->packs_dir);

    /* Switch active in-memory index and remove dead/compacted packs */
    if (s->index_fd >= 0) { close(s->index_fd); s->index_fd = -1; }
    pi_pack_map_free(&s->map);
    s->map = new_map;
    s->index_synced_bytes = 0;
    s->active_pack_id = out_pid;
    pi_pack_sync_index_locked(s);

    uint64_t reclaimed = 0;
    for (uint32_t pid = 1; pid <= max_pid; ++pid) {
        if (drop_pack[pid] || compact_pack[pid]) {
            char sp[PATH_MAX];
            pi_pack_segment_path(s, pid, sp, sizeof(sp));
            if (unlink(sp) == 0) reclaimed += pstats[pid].total_bytes;
        }
    }
    if (reclaimed > total_out_bytes) reclaimed -= total_out_bytes;
    else reclaimed = 0;
    *out_removed_bytes = reclaimed;

    uint64_t rem = 0;
    DIR *dp2 = opendir(s->packs_dir);
    if (dp2) {
        struct dirent *de;
        while ((de = readdir(dp2)) != NULL) {
            uint32_t pid = 0;
            if (pi_pack_parse_segment_name(de->d_name, &pid)) {
                char sp[PATH_MAX];
                pi_pack_segment_path(s, pid, sp, sizeof(sp));
                struct stat st;
                if (stat(sp, &st) == 0 && S_ISREG(st.st_mode)) rem += (uint64_t)st.st_size;
            }
        }
        closedir(dp2);
    }
    *out_remaining_bytes = rem;

    free(drop_pack); free(compact_pack); free(pstats);
    pi_pack_map_free(&live_map);
    pi_pack_unlock_file(s);
    pthread_rwlock_unlock(&s->rwlock);
    return true;
}

#endif /* PI_RB_PACK_H */
