/*
 * pi-rb-cow: Kernel-level Pre-Write Copy-on-Write supervisor for pi-rollback.
 *
 * Uses Linux seccomp-unotify (SECCOMP_RET_USER_NOTIF) to intercept ONLY mutating
 * filesystem syscalls across an entire bash process tree (inherited through
 * fork/clone/execve, including static binaries and sudo children when launched
 * with CAP_SYS_ADMIN). Read-only syscalls execute at 100% native speed with zero
 * supervisor wakeups.
 *
 * Before the kernel executes a mutating syscall on any path anywhere on the host,
 * pi-rb-cow snapshots the pre-mutation state (missing / regular file SHA-256 blob
 * / symlink) once per path, enforces network-mount skip (statfs), single-file size
 * cap, per-command bulk cap, and ignored prefixes, then returns CONTINUE.
 *
 * Zero external library dependencies (built-in SHA-256). Compiles with plain gcc.
 */

#define _GNU_SOURCE
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <linux/audit.h>
#include <linux/filter.h>
#include <linux/openat2.h>
#include <linux/seccomp.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/prctl.h>
#include <sys/ptrace.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/user.h>
#include <sys/wait.h>
#include <dirent.h>
#include <time.h>
#include <unistd.h>
#include <dlfcn.h>
#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

#if defined(__x86_64__)
#define PI_AUDIT_ARCH AUDIT_ARCH_X86_64
#elif defined(__aarch64__)
#define PI_AUDIT_ARCH AUDIT_ARCH_AARCH64
#else
#error "Unsupported CPU architecture for pi-rb-cow"
#endif

#ifndef SECCOMP_FILTER_FLAG_NEW_LISTENER
#define SECCOMP_FILTER_FLAG_NEW_LISTENER (1UL << 3)
#endif
#ifndef SECCOMP_RET_USER_NOTIF
#define SECCOMP_RET_USER_NOTIF 0x7fc00000U
#endif
#ifndef SECCOMP_USER_NOTIF_FLAG_CONTINUE
#define SECCOMP_USER_NOTIF_FLAG_CONTINUE (1UL << 0)
#endif
#ifndef PR_SET_CHILD_SUBREAPER
#define PR_SET_CHILD_SUBREAPER 36
#endif
#ifndef __NR_fchmodat2
#if defined(__x86_64__)
#define __NR_fchmodat2 452
#elif defined(__aarch64__)
#define __NR_fchmodat2 452
#endif
#endif

/* Network / remote filesystem statfs f_type magics */
#define MAGIC_NFS   0x6969UL
#define MAGIC_SMB   0x517BUL
#define MAGIC_SMB2  0xFE534D42UL
#define MAGIC_CIFS  0xFF534D42UL
#define MAGIC_FUSE  0x65735546UL
#define MAGIC_CEPH  0x00C36400UL
#define MAGIC_AFS   0x5346414FUL
#define MAGIC_NCP   0x564CUL

/* -------------------- Built-in SHA-256 -------------------- */

typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t data[64];
    size_t datalen;
} sha256_ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

static void sha256_transform(sha256_ctx *ctx, const uint8_t data[64]) {
    uint32_t m[64];
    for (int i = 0; i < 16; ++i) {
        m[i] = ((uint32_t)data[i * 4] << 24) | ((uint32_t)data[i * 4 + 1] << 16) |
               ((uint32_t)data[i * 4 + 2] << 8) | ((uint32_t)data[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(m[i - 15], 7) ^ rotr32(m[i - 15], 18) ^ (m[i - 15] >> 3);
        uint32_t s1 = rotr32(m[i - 2], 17) ^ rotr32(m[i - 2], 19) ^ (m[i - 2] >> 10);
        m[i] = m[i - 16] + s0 + m[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + m[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(sha256_ctx *ctx) {
    ctx->datalen = 0;
    ctx->bitlen = 0;
    ctx->state[0] = 0x6a09e667; ctx->state[1] = 0xbb67ae85;
    ctx->state[2] = 0x3c6ef372; ctx->state[3] = 0xa54ff53a;
    ctx->state[4] = 0x510e527f; ctx->state[5] = 0x9b05688c;
    ctx->state[6] = 0x1f83d9ab; ctx->state[7] = 0x5be0cd19;
}

static void sha256_update(sha256_ctx *ctx, const uint8_t *data, size_t len) {
    for (size_t i = 0; i < len; ++i) {
        ctx->data[ctx->datalen++] = data[i];
        if (ctx->datalen == 64) {
            sha256_transform(ctx, ctx->data);
            ctx->bitlen += 512;
            ctx->datalen = 0;
        }
    }
}

static void sha256_final_hex(sha256_ctx *ctx, char out_hex[65]) {
    size_t i = ctx->datalen;
    if (ctx->datalen < 56) {
        ctx->data[i++] = 0x80;
        while (i < 56) ctx->data[i++] = 0x00;
    } else {
        ctx->data[i++] = 0x80;
        while (i < 64) ctx->data[i++] = 0x00;
        sha256_transform(ctx, ctx->data);
        memset(ctx->data, 0, 56);
    }
    ctx->bitlen += (uint64_t)ctx->datalen * 8;
    for (int j = 0; j < 8; ++j) {
        ctx->data[63 - j] = (uint8_t)(ctx->bitlen >> (j * 8));
    }
    sha256_transform(ctx, ctx->data);
    static const char hex[] = "0123456789abcdef";
    for (int j = 0; j < 8; ++j) {
        uint32_t v = ctx->state[j];
        out_hex[j * 8 + 0] = hex[(v >> 28) & 0xf];
        out_hex[j * 8 + 1] = hex[(v >> 24) & 0xf];
        out_hex[j * 8 + 2] = hex[(v >> 20) & 0xf];
        out_hex[j * 8 + 3] = hex[(v >> 16) & 0xf];
        out_hex[j * 8 + 4] = hex[(v >> 12) & 0xf];
        out_hex[j * 8 + 5] = hex[(v >> 8) & 0xf];
        out_hex[j * 8 + 6] = hex[(v >> 4) & 0xf];
        out_hex[j * 8 + 7] = hex[v & 0xf];
    }
    out_hex[64] = '\0';
}

/* Optional hardware-accelerated SHA-256 via libcrypto (SHA-NI / AVX2) with zero-dep fallback */
typedef void *(*evp_ctx_new_fn)(void);
typedef void (*evp_ctx_free_fn)(void *);
typedef const void *(*evp_sha256_fn)(void);
typedef int (*evp_init_fn)(void *, const void *, void *);
typedef int (*evp_update_fn)(void *, const void *, size_t);
typedef int (*evp_final_fn)(void *, unsigned char *, unsigned int *);

static struct {
    bool initialized;
    bool available;
    evp_ctx_new_fn ctx_new;
    evp_ctx_free_fn ctx_free;
    evp_sha256_fn sha256_md;
    evp_init_fn init_ex;
    evp_update_fn update;
    evp_final_fn final_ex;
    const void *md;
    void *reusable_ctx;
    bool ficlone_unsupported;
} G_EVP;

static void init_fast_sha256(void) {
    if (G_EVP.initialized) return;
    G_EVP.initialized = true;
    void *h = dlopen("libcrypto.so.3", RTLD_LAZY | RTLD_LOCAL);
    if (!h) h = dlopen("libcrypto.so.1.1", RTLD_LAZY | RTLD_LOCAL);
    if (!h) return;
    G_EVP.ctx_new = (evp_ctx_new_fn)dlsym(h, "EVP_MD_CTX_new");
    G_EVP.ctx_free = (evp_ctx_free_fn)dlsym(h, "EVP_MD_CTX_free");
    G_EVP.sha256_md = (evp_sha256_fn)dlsym(h, "EVP_sha256");
    G_EVP.init_ex = (evp_init_fn)dlsym(h, "EVP_DigestInit_ex");
    G_EVP.update = (evp_update_fn)dlsym(h, "EVP_DigestUpdate");
    G_EVP.final_ex = (evp_final_fn)dlsym(h, "EVP_DigestFinal_ex");
    if (G_EVP.ctx_new && G_EVP.ctx_free && G_EVP.sha256_md && G_EVP.init_ex && G_EVP.update && G_EVP.final_ex) {
        G_EVP.md = G_EVP.sha256_md();
        if (G_EVP.md) {
            G_EVP.reusable_ctx = G_EVP.ctx_new();
            if (G_EVP.reusable_ctx) {
                G_EVP.available = true;
                return;
            }
        }
    }
    dlclose(h);
}

typedef struct {
    void *evp;
    sha256_ctx fallback;
} fast_sha256_ctx;

static void fast_sha256_init(fast_sha256_ctx *ctx) {
    ctx->evp = NULL;
    if (!G_EVP.initialized) init_fast_sha256();
    if (G_EVP.available && G_EVP.reusable_ctx && G_EVP.init_ex(G_EVP.reusable_ctx, G_EVP.md, NULL) == 1) {
        ctx->evp = G_EVP.reusable_ctx;
        return;
    }
    sha256_init(&ctx->fallback);
}

static bool fast_sha256_update(fast_sha256_ctx *ctx, const uint8_t *data, size_t len) {
    if (ctx->evp) {
        return G_EVP.update(ctx->evp, data, len) == 1;
    }
    sha256_update(&ctx->fallback, data, len);
    return true;
}

static bool fast_sha256_final_hex(fast_sha256_ctx *ctx, char out_hex[65]) {
    if (ctx->evp) {
        unsigned char digest[32];
        unsigned int dlen = 0;
        int ok = G_EVP.final_ex(ctx->evp, digest, &dlen);
        ctx->evp = NULL;
        if (ok != 1 || dlen != 32) return false;
        static const char hex[] = "0123456789abcdef";
        for (int i = 0; i < 32; ++i) {
            out_hex[i * 2] = hex[digest[i] >> 4];
            out_hex[i * 2 + 1] = hex[digest[i] & 0x0f];
        }
        out_hex[64] = '\0';
        return true;
    }
    sha256_final_hex(&ctx->fallback, out_hex);
    return true;
}

/* -------------------- Data Structures -------------------- */

typedef enum {
    STATE_MISSING = 0,
    STATE_FILE = 1,
    STATE_SYMLINK = 2
} FileStateKind;

typedef struct {
    char *path;
    FileStateKind kind;
    char blob[65];
    unsigned int mode;
    char *symlink_target;
} SnapshotRecord;

typedef struct {
    char *reason;
    char *detail;
} GapRecord;

typedef struct {
    char **keys;
    size_t cap;
    size_t len;
} StrSet;

static uint64_t fnv1a(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h ^= *p;
        h *= 1099511628211ULL;
    }
    return h;
}

static void strset_init(StrSet *set, size_t cap) {
    set->cap = cap < 16 ? 16 : cap;
    set->len = 0;
    set->keys = calloc(set->cap, sizeof(char *));
}

static void strset_grow(StrSet *set) {
    size_t ncap = set->cap * 2;
    char **nkeys = calloc(ncap, sizeof(char *));
    if (!nkeys) return;
    for (size_t i = 0; i < set->cap; ++i) {
        if (!set->keys[i]) continue;
        size_t idx = (size_t)(fnv1a(set->keys[i]) & (ncap - 1));
        while (nkeys[idx]) idx = (idx + 1) & (ncap - 1);
        nkeys[idx] = set->keys[i];
    }
    free(set->keys);
    set->keys = nkeys;
    set->cap = ncap;
}

static bool strset_has(const StrSet *set, const char *s) {
    if (!set->keys) return false;
    size_t idx = (size_t)(fnv1a(s) & (set->cap - 1));
    while (set->keys[idx]) {
        if (strcmp(set->keys[idx], s) == 0) return true;
        idx = (idx + 1) & (set->cap - 1);
    }
    return false;
}

static void strset_clear(StrSet *set) {
    if (!set->keys) return;
    for (size_t i = 0; i < set->cap; ++i) {
        if (set->keys[i]) {
            free(set->keys[i]);
            set->keys[i] = NULL;
        }
    }
    set->len = 0;
}

static bool strset_add(StrSet *set, const char *s) {
    if ((set->len + 1) * 10 >= set->cap * 7) strset_grow(set);
    size_t idx = (size_t)(fnv1a(s) & (set->cap - 1));
    while (set->keys[idx]) {
        if (strcmp(set->keys[idx], s) == 0) return false;
        idx = (idx + 1) & (set->cap - 1);
    }
    set->keys[idx] = strdup(s);
    set->len += 1;
    return true;
}

/* -------------------- Global Supervisor State -------------------- */

static struct {
    const char *blob_root;
    const char *report_path;
    const char *journal_path;
    FILE *journal;
    const char *env_file;
    const char *work_cwd;
    int background_drain_ms;
    bool background_cleanup;
    uint64_t max_file_bytes;
    uint64_t max_files;
    uint64_t max_bytes;
    bool has_drop_id;
    uid_t drop_uid;
    gid_t drop_gid;

    char **ignores;
    size_t ignore_count;
    size_t ignore_cap;

    StrSet seen_paths;
    StrSet seen_abs_raw;
    StrSet created_dir_set;
    StrSet gap_dedup;

    SnapshotRecord *records;
    size_t record_count;
    size_t record_cap;

    char **created_dirs;
    size_t created_dir_count;
    size_t created_dir_cap;

    GapRecord *gaps;
    size_t gap_count;
    size_t gap_cap;

    uint64_t snapshotted_files;
    uint64_t snapshotted_bytes;
    bool bulk_bypass;
    char bulk_reason[32];
    uint64_t bulk_limit;
    uint64_t temp_seq;
} G;

static volatile sig_atomic_t g_child_pid = -1;
static volatile sig_atomic_t g_got_signal = 0;

static void forward_signal_handler(int sig) {
    g_got_signal = sig;
    pid_t p = (pid_t)g_child_pid;
    if (p > 0) {
        kill(-p, sig);
        kill(p, sig);
    }
}

static void add_ignore(const char *prefix) {
    if (!prefix || !*prefix) return;
    if (G.ignore_count == G.ignore_cap) {
        G.ignore_cap = G.ignore_cap ? G.ignore_cap * 2 : 32;
        G.ignores = realloc(G.ignores, G.ignore_cap * sizeof(char *));
    }
    char *copy = strdup(prefix);
    size_t len = strlen(copy);
    while (len > 1 && copy[len - 1] == '/') copy[--len] = '\0';
    G.ignores[G.ignore_count++] = copy;
}

static bool is_within_prefix(const char *prefix, const char *path) {
    size_t plen = strlen(prefix);
    if (plen == 1 && prefix[0] == '/') return path[0] == '/';
    if (strncmp(path, prefix, plen) != 0) return false;
    return path[plen] == '\0' || path[plen] == '/';
}

static bool is_ignored_path(const char *path) {
    if (!path || path[0] != '/') return true;
    for (size_t i = 0; i < G.ignore_count; ++i) {
        if (is_within_prefix(G.ignores[i], path)) return true;
    }
    /* Never track rollback snapshot stores anywhere */
    if (strstr(path, "/.pi/.rollback-snapshots") != NULL) return true;
    if (strstr(path, "/.pi/agent/rollback-snapshots") != NULL) return true;
    return false;
}

static void write_json_str(FILE *fp, const char *s);
static void write_before(FILE *fp, const SnapshotRecord *r);

/* One private append-only log per background invocation. Flush each first
 * touch while the tracee is still stopped. A broken journal must not let
 * further writes through or produce a successful final report. */
static void journal_event(const char *kind, const char *value, const SnapshotRecord *rec) {
    FILE *fp = G.journal;
    if (!fp) return;
    struct timespec now;
    clock_gettime(CLOCK_REALTIME, &now);
    fprintf(fp, "{\"us\":%lld,", (long long)now.tv_sec * 1000000 + now.tv_nsec / 1000);
    if (rec) {
        write_before(fp, rec);
    } else {
        fprintf(fp, "\"%s\":", kind);
        write_json_str(fp, value);
    }
    fputs("}\n", fp);
    if (fflush(fp) || ferror(fp)) _exit(125);
}

static void record_gap(const char *reason, const char *detail) {
    char key[PATH_MAX + 64];
    snprintf(key, sizeof(key), "%s:%s", reason, detail);
    if (!strset_add(&G.gap_dedup, key)) return;
    if (G.gap_count == G.gap_cap) {
        G.gap_cap = G.gap_cap ? G.gap_cap * 2 : 16;
        G.gaps = realloc(G.gaps, G.gap_cap * sizeof(GapRecord));
    }
    G.gaps[G.gap_count].reason = strdup(reason);
    G.gaps[G.gap_count].detail = strdup(detail);
    G.gap_count += 1;
    journal_event("gap", detail, NULL);
}

static void record_created_dir(const char *path) {
    if (!strset_add(&G.created_dir_set, path)) return;
    if (G.created_dir_count == G.created_dir_cap) {
        G.created_dir_cap = G.created_dir_cap ? G.created_dir_cap * 2 : 32;
        G.created_dirs = realloc(G.created_dirs, G.created_dir_cap * sizeof(char *));
    }
    G.created_dirs[G.created_dir_count++] = strdup(path);
    journal_event("dir", path, NULL);
}

static void push_snapshot(const char *path, FileStateKind kind, const char *blob, unsigned int mode, const char *symlink_target) {
    if (G.record_count == G.record_cap) {
        G.record_cap = G.record_cap ? G.record_cap * 2 : 64;
        G.records = realloc(G.records, G.record_cap * sizeof(SnapshotRecord));
    }
    SnapshotRecord *rec = &G.records[G.record_count++];
    rec->path = strdup(path);
    rec->kind = kind;
    if (blob) {
        memcpy(rec->blob, blob, 65);
    } else {
        rec->blob[0] = '\0';
    }
    rec->mode = mode;
    rec->symlink_target = symlink_target ? strdup(symlink_target) : NULL;
    journal_event(NULL, NULL, rec);
}

/* -------------------- Filesystem & Blob Helpers -------------------- */

static void maybe_chown(const char *path) {
    if (G.has_drop_id && geteuid() == 0) {
        if (lchown(path, G.drop_uid, G.drop_gid) != 0) { /* best effort */ }
    }
}

static int mkdir_p(const char *dir, mode_t mode) {
    char tmp[PATH_MAX];
    size_t len = strlen(dir);
    if (len == 0 || len >= sizeof(tmp)) return -1;
    memcpy(tmp, dir, len + 1);
    for (char *p = tmp + 1; *p; ++p) {
        if (*p == '/') {
            *p = '\0';
            if (mkdir(tmp, mode) == 0) maybe_chown(tmp);
            *p = '/';
        }
    }
    if (mkdir(tmp, mode) == 0) {
        maybe_chown(tmp);
        return 0;
    }
    return errno == EEXIST ? 0 : -1;
}

static bool is_network_fs_type(unsigned long ftype) {
    switch (ftype) {
        case MAGIC_NFS:
        case MAGIC_SMB:
        case MAGIC_SMB2:
        case MAGIC_CIFS:
        case MAGIC_FUSE:
        case MAGIC_CEPH:
        case MAGIC_AFS:
        case MAGIC_NCP:
            return true;
        default:
            return false;
    }
}

/* Check if path (or its nearest existing ancestor) resides on a network mount. */
static bool check_network_mount(const char *path, char *mount_hint, size_t hint_sz) {
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "%s", path);
    struct statfs sfs;
    while (statfs(cur, &sfs) != 0) {
        char *slash = strrchr(cur, '/');
        if (!slash) return false;
        if (slash == cur) {
            cur[1] = '\0';
            if (statfs(cur, &sfs) != 0) return false;
            break;
        }
        *slash = '\0';
    }
    if (!is_network_fs_type((unsigned long)sfs.f_type)) return false;

    /* Find shallowest directory still on the same network filesystem for readable gap label */
    char top[PATH_MAX];
    snprintf(top, sizeof(top), "%s", cur);
    struct statfs parent_sfs;
    for (;;) {
        char parent[PATH_MAX];
        snprintf(parent, sizeof(parent), "%s", top);
        char *slash = strrchr(parent, '/');
        if (!slash || slash == parent) break;
        *slash = '\0';
        if (statfs(parent, &parent_sfs) != 0 || parent_sfs.f_type != sfs.f_type) break;
        snprintf(top, sizeof(top), "%s", parent);
    }
    snprintf(mount_hint, hint_sz, "%s", top);
    return true;
}

static bool store_file_blob(const char *src_path, uint64_t expected_size, char out_hex[65]) {
    int in_fd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (in_fd < 0) return false;

    char tmp_path[PATH_MAX];
    G.temp_seq += 1;
    snprintf(tmp_path, sizeof(tmp_path), "%s/.cow-tmp-%d-%llu",
             G.blob_root, (int)getpid(), (unsigned long long)G.temp_seq);

    int out_fd = open(tmp_path, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (out_fd < 0) {
        close(in_fd);
        return false;
    }

    static uint8_t buf[262144];
    bool cloned = false;
    if (!G_EVP.ficlone_unsupported && expected_size >= 65536) {
        struct stat in_st, out_st;
        if (fstat(in_fd, &in_st) == 0 && fstat(out_fd, &out_st) == 0 && in_st.st_dev == out_st.st_dev) {
            if (ioctl(out_fd, FICLONE, in_fd) == 0) {
                cloned = true;
            } else if (errno == EOPNOTSUPP || errno == EINVAL || errno == ENOTTY) {
                G_EVP.ficlone_unsupported = true;
            }
        }
    }
    int hash_fd = cloned ? out_fd : in_fd;
    if (cloned && lseek(out_fd, 0, SEEK_SET) != 0) {
        close(in_fd);
        close(out_fd);
        unlink(tmp_path);
        return false;
    }

    fast_sha256_ctx ctx;
    fast_sha256_init(&ctx);
    uint64_t total = 0;
    bool ok = true;
    for (;;) {
        ssize_t n = read(hash_fd, buf, sizeof(buf));
        if (n == 0) break;
        if (n < 0) {
            if (errno == EINTR) continue;
            ok = false;
            break;
        }
        total += (uint64_t)n;
        if (G.max_file_bytes > 0 && total > G.max_file_bytes) {
            ok = false;
            break;
        }
        if (!fast_sha256_update(&ctx, buf, (size_t)n)) {
            ok = false;
            break;
        }
        if (!cloned) {
            size_t written = 0;
            while (written < (size_t)n) {
                ssize_t w = write(out_fd, buf + written, (size_t)n - written);
                if (w < 0) {
                    if (errno == EINTR) continue;
                    ok = false;
                    break;
                }
                written += (size_t)w;
            }
            if (!ok) break;
        }
    }
    close(in_fd);
    if (G.has_drop_id && geteuid() == 0) {
        if (fchown(out_fd, G.drop_uid, G.drop_gid) != 0) { /* best effort */ }
    }
    close(out_fd);

    if (!ok || !fast_sha256_final_hex(&ctx, out_hex)) {
        unlink(tmp_path);
        return false;
    }
    (void)expected_size;

    char shard_dir[PATH_MAX];
    char dest_path[PATH_MAX];
    snprintf(shard_dir, sizeof(shard_dir), "%s/%.2s", G.blob_root, out_hex);
    mkdir_p(shard_dir, 0700);
    snprintf(dest_path, sizeof(dest_path), "%s/%.2s/%s", G.blob_root, out_hex, out_hex + 2);

    struct stat dst_st;
    if (lstat(dest_path, &dst_st) == 0 && S_ISREG(dst_st.st_mode) && (uint64_t)dst_st.st_size == total) {
        unlink(tmp_path);
        /* Refresh mtime if older than 1 hour so blob GC knows it's active */
        struct timespec now;
        clock_gettime(CLOCK_REALTIME, &now);
        if (now.tv_sec - dst_st.st_mtim.tv_sec > 3600) {
            utimensat(AT_FDCWD, dest_path, NULL, AT_SYMLINK_NOFOLLOW);
        }
        return true;
    }
    if (rename(tmp_path, dest_path) != 0) {
        unlink(tmp_path);
        return false;
    }
    maybe_chown(dest_path);
    return true;
}

static void format_size_limit(uint64_t bytes, char *out, size_t out_sz) {
    if (bytes >= 1024ULL * 1024ULL) {
        snprintf(out, out_sz, "%llu MiB", (unsigned long long)(bytes / (1024ULL * 1024ULL)));
    } else if (bytes >= 1024ULL) {
        snprintf(out, out_sz, "%llu KiB", (unsigned long long)(bytes / 1024ULL));
    } else {
        snprintf(out, out_sz, "%llu B", (unsigned long long)bytes);
    }
}

static bool check_bulk_cap(uint64_t add_bytes) {
    if (G.bulk_bypass) return true;
    G.snapshotted_files += 1;
    G.snapshotted_bytes += add_bytes;
    if (G.max_files > 0 && G.snapshotted_files > G.max_files) {
        G.bulk_bypass = true;
        snprintf(G.bulk_reason, sizeof(G.bulk_reason), "files");
        G.bulk_limit = G.max_files;
        char detail[128];
        snprintf(detail, sizeof(detail), "bulk bash (>%llu files)", (unsigned long long)G.max_files);
        record_gap("bulk-cap", detail);
        return true;
    }
    if (G.max_bytes > 0 && G.snapshotted_bytes > G.max_bytes) {
        G.bulk_bypass = true;
        snprintf(G.bulk_reason, sizeof(G.bulk_reason), "bytes");
        G.bulk_limit = G.max_bytes;
        char szbuf[64];
        format_size_limit(G.max_bytes, szbuf, sizeof(szbuf));
        char detail[128];
        snprintf(detail, sizeof(detail), "bulk bash (>%s)", szbuf);
        record_gap("bulk-cap", detail);
        return true;
    }
    return false;
}

/* Snapshot a single file/symlink/missing path before mutation. */
static void snapshot_path_before(const char *path) {
    if (G.bulk_bypass) return;
    if (!path || path[0] != '/') return;
    if (is_ignored_path(path)) return;
    if (strset_has(&G.seen_paths, path)) return;

    char mount_hint[PATH_MAX];
    if (check_network_mount(path, mount_hint, sizeof(mount_hint))) {
        strset_add(&G.seen_paths, path);
        char detail[PATH_MAX + 32];
        snprintf(detail, sizeof(detail), "network mount (%s)", mount_hint);
        record_gap("network-mount", detail);
        return;
    }

    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            strset_add(&G.seen_paths, path);
            if (check_bulk_cap(0)) return;
            push_snapshot(path, STATE_MISSING, NULL, 0, NULL);
        } else if (G.journal) record_gap("stat-failed", path);
        return;
    }

    if (S_ISLNK(st.st_mode)) {
        char target[PATH_MAX];
        ssize_t n = readlink(path, target, sizeof(target) - 1);
        if (n < 0) { if (G.journal) record_gap("readlink-failed", path); return; }
        target[n] = '\0';
        strset_add(&G.seen_paths, path);
        if (check_bulk_cap(0)) return;
        push_snapshot(path, STATE_SYMLINK, NULL, 0, target);
        return;
    }

    if (S_ISREG(st.st_mode)) {
        uint64_t fsz = (uint64_t)st.st_size;
        if (G.max_file_bytes > 0 && fsz > G.max_file_bytes) {
            strset_add(&G.seen_paths, path);
            const char *base = strrchr(path, '/');
            base = base ? base + 1 : path;
            char szbuf[64];
            format_size_limit(G.max_file_bytes, szbuf, sizeof(szbuf));
            char detail[PATH_MAX + 64];
            snprintf(detail, sizeof(detail), "large file >%s (%s)", szbuf, base);
            record_gap("large-file", detail);
            return;
        }
        strset_add(&G.seen_paths, path);
        if (check_bulk_cap(fsz)) return;
        char digest[65];
        if (store_file_blob(path, fsz, digest)) {
            push_snapshot(path, STATE_FILE, digest, (unsigned int)(st.st_mode & 0777), NULL);
        } else if (G.journal) record_gap("blob-failed", path);
        return;
    }

    /* Regular directories / pipes / sockets: not file states */
}

/* Recursively snapshot all regular files & symlinks inside a directory (used before directory rename). */
static void snapshot_dir_tree_before(const char *dir_path, int depth) {
    if (G.bulk_bypass || depth > 64) return;
    if (is_ignored_path(dir_path)) return;
    char mount_hint[PATH_MAX];
    if (check_network_mount(dir_path, mount_hint, sizeof(mount_hint))) {
        char detail[PATH_MAX + 32];
        snprintf(detail, sizeof(detail), "network mount (%s)", mount_hint);
        record_gap("network-mount", detail);
        return;
    }
    DIR *dp = opendir(dir_path);
    if (!dp) return;
    struct dirent *de;
    while (!G.bulk_bypass && (de = readdir(dp)) != NULL) {
        if (strcmp(de->d_name, ".") == 0 || strcmp(de->d_name, "..") == 0) continue;
        char child[PATH_MAX];
        int n = snprintf(child, sizeof(child), "%s/%s",
                         strcmp(dir_path, "/") == 0 ? "" : dir_path, de->d_name);
        if (n <= 0 || (size_t)n >= sizeof(child)) continue;
        struct stat st;
        if (lstat(child, &st) != 0) continue;
        if (S_ISDIR(st.st_mode)) {
            snapshot_dir_tree_before(child, depth + 1);
        } else if (S_ISREG(st.st_mode) || S_ISLNK(st.st_mode)) {
            snapshot_path_before(child);
        }
    }
    closedir(dp);
}

/* -------------------- Tracee Memory & Path Resolution -------------------- */

static bool notif_still_valid(int notif_fd, uint64_t id) {
    if (notif_fd < 0) return true; /* ptrace-stopped tracee cannot exit or reuse TID */
    return ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_ID_VALID, &id) == 0;
}

static bool read_tracee_bytes(int notif_fd, uint64_t id, pid_t pid, uint64_t addr, void *dst, size_t len) {
    if (!addr || len == 0) return false;
    if (!notif_still_valid(notif_fd, id)) return false;
    struct iovec local = { .iov_base = dst, .iov_len = len };
    struct iovec remote = { .iov_base = (void *)(uintptr_t)addr, .iov_len = len };
    ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
    if (n != (ssize_t)len) {
        if (n < 0 && (errno == EPERM || errno == EACCES)) {
            record_gap("tracee-read-denied", "seccomp tracee memory read denied (EPERM/YAMA)");
        }
        return false;
    }
    return notif_still_valid(notif_fd, id);
}

/* Page-safe NUL-terminated string read from tracee memory. */
static bool read_tracee_string(int notif_fd, uint64_t id, pid_t pid, uint64_t addr, char *out, size_t out_sz) {
    if (!addr || out_sz < 2) return false;
    if (!notif_still_valid(notif_fd, id)) return false;
    size_t pos = 0;
    const size_t page_sz = 4096;
    while (pos < out_sz - 1) {
        uint64_t cur_addr = addr + pos;
        size_t to_page_end = page_sz - (size_t)(cur_addr & (page_sz - 1));
        size_t chunk = out_sz - 1 - pos;
        if (chunk > to_page_end) chunk = to_page_end;
        struct iovec local = { .iov_base = out + pos, .iov_len = chunk };
        struct iovec remote = { .iov_base = (void *)(uintptr_t)cur_addr, .iov_len = chunk };
        ssize_t n = process_vm_readv(pid, &local, 1, &remote, 1, 0);
        if (n <= 0) {
            if (n < 0 && (errno == EPERM || errno == EACCES)) {
                record_gap("tracee-read-denied", "seccomp tracee memory read denied (EPERM/YAMA)");
            }
            return false;
        }
        void *nul = memchr(out + pos, '\0', (size_t)n);
        if (nul) {
            return notif_still_valid(notif_fd, id);
        }
        pos += (size_t)n;
    }
    out[out_sz - 1] = '\0';
    return notif_still_valid(notif_fd, id);
}

/* Lexically normalize an absolute path (resolving . and ..) without following symlinks. */
static bool normalize_abs_path(const char *in, char *out, size_t out_sz) {
    if (!in || in[0] != '/') return false;
    const char *comps[512];
    size_t comp_lens[512];
    int ncomp = 0;
    const char *p = in;
    while (*p) {
        while (*p == '/') ++p;
        if (!*p) break;
        const char *start = p;
        while (*p && *p != '/') ++p;
        size_t len = (size_t)(p - start);
        if (len == 1 && start[0] == '.') continue;
        if (len == 2 && start[0] == '.' && start[1] == '.') {
            if (ncomp > 0) ncomp--;
            continue;
        }
        if (ncomp >= 512) return false;
        comps[ncomp] = start;
        comp_lens[ncomp] = len;
        ncomp++;
    }
    if (ncomp == 0) {
        if (out_sz < 2) return false;
        out[0] = '/'; out[1] = '\0';
        return true;
    }
    size_t pos = 0;
    for (int i = 0; i < ncomp; ++i) {
        if (pos + 1 + comp_lens[i] >= out_sz) return false;
        out[pos++] = '/';
        memcpy(out + pos, comps[i], comp_lens[i]);
        pos += comp_lens[i];
    }
    out[pos] = '\0';
    return true;
}

/* Canonicalize existing ancestors of an absolute path, optionally following the final symlink. */
static bool canonicalize_path(const char *abs_in, bool follow_final, char *out, size_t out_sz) {
    char norm[PATH_MAX];
    if (!normalize_abs_path(abs_in, norm, sizeof(norm))) return false;

    if (follow_final) {
        char rp[PATH_MAX];
        if (realpath(norm, rp) != NULL) {
            if (strlen(rp) >= out_sz) return false;
            strcpy(out, rp);
            return true;
        }
    }

    /* Walk up until an existing parent is found, realpath it, then re-append suffix */
    char cur[PATH_MAX];
    snprintf(cur, sizeof(cur), "%s", norm);
    char suffix[PATH_MAX];
    suffix[0] = '\0';

    /* Always peel at least the final component when !follow_final */
    bool first = true;
    for (;;) {
        if (!first) {
            char rp[PATH_MAX];
            if (realpath(cur, rp) != NULL) {
                int n;
                if (suffix[0] == '\0') {
                    n = snprintf(out, out_sz, "%s", rp);
                } else if (strcmp(rp, "/") == 0) {
                    n = snprintf(out, out_sz, "/%s", suffix);
                } else {
                    n = snprintf(out, out_sz, "%s/%s", rp, suffix);
                }
                return n > 0 && (size_t)n < out_sz;
            }
        }
        first = false;
        char *slash = strrchr(cur, '/');
        if (!slash) break;
        const char *tail = slash + 1;
        if (*tail) {
            char next_suffix[PATH_MAX];
            if (suffix[0] == '\0') {
                snprintf(next_suffix, sizeof(next_suffix), "%s", tail);
            } else {
                snprintf(next_suffix, sizeof(next_suffix), "%s/%s", tail, suffix);
            }
            snprintf(suffix, sizeof(suffix), "%s", next_suffix);
        }
        if (slash == cur) {
            cur[1] = '\0';
            int n = suffix[0] ? snprintf(out, out_sz, "/%s", suffix) : snprintf(out, out_sz, "/");
            return n > 0 && (size_t)n < out_sz;
        }
        *slash = '\0';
    }
    return false;
}

static bool resolve_fd_path(pid_t pid, int fd, char *out, size_t out_sz) {
    char proc_link[128];
    if (fd == AT_FDCWD) {
        snprintf(proc_link, sizeof(proc_link), "/proc/%d/cwd", (int)pid);
    } else {
        snprintf(proc_link, sizeof(proc_link), "/proc/%d/fd/%d", (int)pid, fd);
    }
    ssize_t n = readlink(proc_link, out, out_sz - 1);
    if (n <= 0) {
        if (n < 0 && (errno == EPERM || errno == EACCES)) {
            record_gap("tracee-read-denied", "seccomp tracee /proc fd read denied (EPERM/YAMA)");
        }
        return false;
    }
    out[n] = '\0';
    if (out[0] != '/') return false;
    return true;
}

static bool resolve_tracee_path(
    int notif_fd, uint64_t id, pid_t pid,
    int dirfd, uint64_t path_ptr, bool follow_final,
    char *out, size_t out_sz
) {
    char raw[PATH_MAX];
    if (!read_tracee_string(notif_fd, id, pid, path_ptr, raw, sizeof(raw))) return false;
    if (raw[0] == '\0') return false;

    if (raw[0] == '/' && follow_final && strset_has(&G.seen_abs_raw, raw)) {
        return false;
    }

    char combined[PATH_MAX];
    if (raw[0] == '/') {
        snprintf(combined, sizeof(combined), "%s", raw);
    } else {
        char base[PATH_MAX];
        if (!resolve_fd_path(pid, dirfd, base, sizeof(base))) return false;
        int n = snprintf(combined, sizeof(combined), "%s/%s",
                         strcmp(base, "/") == 0 ? "" : base, raw);
        if (n <= 0 || (size_t)n >= sizeof(combined)) return false;
    }
    if (!canonicalize_path(combined, follow_final, out, out_sz)) return false;
    if (raw[0] == '/' && follow_final && strcmp(raw, out) == 0 && strset_has(&G.seen_paths, out)) {
        if (G.seen_abs_raw.len < 4096) strset_add(&G.seen_abs_raw, raw);
        return false;
    }
    return true;
}

/* -------------------- Syscall Notification Dispatcher -------------------- */

static void handle_syscall(int notif_fd, uint64_t id, pid_t pid, int nr, const uint64_t a[6]) {
    if (G.bulk_bypass) return;

    char path[PATH_MAX];
    char path2[PATH_MAX];

    switch (nr) {
#ifdef __NR_open
        case __NR_open: {
            uint64_t flags = a[1];
            if ((flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) == 0) return;
            bool follow = (flags & O_NOFOLLOW) == 0;
            if (resolve_tracee_path(notif_fd, id, pid, AT_FDCWD, a[0], follow, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
#endif
        case __NR_openat: {
            uint64_t flags = a[2];
            if ((flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) == 0) return;
            bool follow = (flags & O_NOFOLLOW) == 0;
            if (resolve_tracee_path(notif_fd, id, pid, (int)a[0], a[1], follow, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
#ifdef __NR_openat2
        case __NR_openat2: {
            struct open_how how;
            memset(&how, 0, sizeof(how));
            size_t sz = a[3] < sizeof(how) ? (size_t)a[3] : sizeof(how);
            if (sz < 8 || !read_tracee_bytes(notif_fd, id, pid, a[2], &how, sz)) return;
            if ((how.flags & (O_WRONLY | O_RDWR | O_CREAT | O_TRUNC)) == 0) return;
            bool follow = (how.flags & O_NOFOLLOW) == 0;
            if (resolve_tracee_path(notif_fd, id, pid, (int)a[0], a[1], follow, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
#endif
#ifdef __NR_creat
        case __NR_creat: {
            if (resolve_tracee_path(notif_fd, id, pid, AT_FDCWD, a[0], true, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
#endif
#ifdef __NR_unlink
        case __NR_unlink: {
            if (resolve_tracee_path(notif_fd, id, pid, AT_FDCWD, a[0], false, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
            return;
        }
#endif
        case __NR_unlinkat: {
            if ((a[2] & AT_REMOVEDIR) != 0) {
                if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
                return; /* rmdir on empty dir */
            }
            if (resolve_tracee_path(notif_fd, id, pid, (int)a[0], a[1], false, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
            return;
        }
#ifdef __NR_rename
        case __NR_rename:
#endif
        case __NR_renameat:
#ifdef __NR_renameat2
        case __NR_renameat2:
#endif
        {
            int old_dirfd = AT_FDCWD, new_dirfd = AT_FDCWD;
            uint64_t old_ptr = 0, new_ptr = 0;
#ifdef __NR_rename
            if (nr == __NR_rename) {
                old_ptr = a[0]; new_ptr = a[1];
            } else
#endif
            {
                old_dirfd = (int)a[0]; old_ptr = a[1];
                new_dirfd = (int)a[2]; new_ptr = a[3];
            }
            bool got_old = resolve_tracee_path(notif_fd, id, pid, old_dirfd, old_ptr, false, path, sizeof(path));
            bool got_new = resolve_tracee_path(notif_fd, id, pid, new_dirfd, new_ptr, false, path2, sizeof(path2));
            if (got_old) {
                struct stat st;
                if (lstat(path, &st) == 0 && S_ISDIR(st.st_mode)) {
                    snapshot_dir_tree_before(path, 0);
                    /* Also record destination tree paths as missing/pre-existing so rollback removes moved files */
                    if (got_new && !is_ignored_path(path2)) {
                        struct stat dst_st;
                        if (lstat(path2, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
                            snapshot_dir_tree_before(path2, 0);
                        } else if (lstat(path2, &dst_st) != 0 && errno == ENOENT) {
                            record_created_dir(path2);
                        }
                        /* Record each relative file under path as expected under path2 (before: missing) */
                        size_t old_len = strlen(path);
                        size_t base_count = G.record_count;
                        for (size_t i = 0; i < base_count && !G.bulk_bypass; ++i) {
                            const char *rp = G.records[i].path;
                            if (strncmp(rp, path, old_len) == 0 && rp[old_len] == '/') {
                                char mapped[PATH_MAX];
                                int mn = snprintf(mapped, sizeof(mapped), "%s%s", path2, rp + old_len);
                                if (mn > 0 && (size_t)mn < sizeof(mapped)) {
                                    snapshot_path_before(mapped);
                                    /* Record intermediate destination directories for clean empty-dir rollback */
                                    char dcur[PATH_MAX];
                                    snprintf(dcur, sizeof(dcur), "%s", mapped);
                                    for (;;) {
                                        char *sl = strrchr(dcur, '/');
                                        if (!sl || sl == dcur) break;
                                        *sl = '\0';
                                        if (strlen(dcur) < strlen(path2)) break;
                                        struct stat mid_st;
                                        if (lstat(dcur, &mid_st) != 0 && errno == ENOENT) {
                                            record_created_dir(dcur);
                                        }
                                        if (strcmp(dcur, path2) == 0) break;
                                    }
                                }
                            }
                        }
                    }
                } else {
                    snapshot_path_before(path);
                    if (got_new) snapshot_path_before(path2);
                }
            } else if (got_new) {
                snapshot_path_before(path2);
            }
            if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
            return;
        }
#ifdef __NR_mkdir
        case __NR_mkdir:
#endif
        case __NR_mkdirat: {
            int dirfd = AT_FDCWD;
            uint64_t ptr = a[0];
            if (nr == __NR_mkdirat) { dirfd = (int)a[0]; ptr = a[1]; }
            if (resolve_tracee_path(notif_fd, id, pid, dirfd, ptr, false, path, sizeof(path))) {
                if (!is_ignored_path(path)) {
                    char mount_hint[PATH_MAX];
                    if (check_network_mount(path, mount_hint, sizeof(mount_hint))) {
                        char detail[PATH_MAX + 32];
                        snprintf(detail, sizeof(detail), "network mount (%s)", mount_hint);
                        record_gap("network-mount", detail);
                        return;
                    }
                    struct stat st;
                    if (lstat(path, &st) != 0 && errno == ENOENT) {
                        record_created_dir(path);
                    }
                }
            }
            return;
        }
#ifdef __NR_symlink
        case __NR_symlink:
#endif
        case __NR_symlinkat: {
            int dirfd = AT_FDCWD;
            uint64_t ptr = a[1];
            if (nr == __NR_symlinkat) { dirfd = (int)a[1]; ptr = a[2]; }
            if (resolve_tracee_path(notif_fd, id, pid, dirfd, ptr, false, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
            return;
        }
#ifdef __NR_link
        case __NR_link:
#endif
        case __NR_linkat: {
            int dirfd = AT_FDCWD;
            uint64_t ptr = a[1];
            if (nr == __NR_linkat) { dirfd = (int)a[2]; ptr = a[3]; }
            if (resolve_tracee_path(notif_fd, id, pid, dirfd, ptr, false, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            if (G.seen_abs_raw.len > 0) strset_clear(&G.seen_abs_raw);
            return;
        }
        case __NR_truncate: {
            if (resolve_tracee_path(notif_fd, id, pid, AT_FDCWD, a[0], true, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
        case __NR_ftruncate:
        case __NR_fchmod: {
            if (resolve_fd_path(pid, (int)a[0], path, sizeof(path))) {
                char canon[PATH_MAX];
                if (canonicalize_path(path, true, canon, sizeof(canon))) {
                    snapshot_path_before(canon);
                }
            }
            return;
        }
#ifdef __NR_chmod
        case __NR_chmod:
#endif
        case __NR_fchmodat:
#ifdef __NR_fchmodat2
        case __NR_fchmodat2:
#endif
        {
            int dirfd = AT_FDCWD;
            uint64_t ptr = a[0];
            bool follow = true;
            if (nr == __NR_fchmodat) { dirfd = (int)a[0]; ptr = a[1]; }
#ifdef __NR_fchmodat2
            else if (nr == __NR_fchmodat2) { dirfd = (int)a[0]; ptr = a[1]; follow = (a[3] & AT_SYMLINK_NOFOLLOW) == 0; }
#endif
            if (resolve_tracee_path(notif_fd, id, pid, dirfd, ptr, follow, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
#ifdef __NR_mknod
        case __NR_mknod:
#endif
        case __NR_mknodat: {
            int dirfd = AT_FDCWD;
            uint64_t ptr = a[0];
            if (nr == __NR_mknodat) { dirfd = (int)a[0]; ptr = a[1]; }
            if (resolve_tracee_path(notif_fd, id, pid, dirfd, ptr, false, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
        default:
            return;
    }
}

/* -------------------- Seccomp BPF Filter Construction -------------------- */

static void handle_notif(int notif_fd, const struct seccomp_notif *req) {
    uint64_t args[6];
    for (int i = 0; i < 6; ++i) args[i] = (uint64_t)req->data.args[i];
    handle_syscall(notif_fd, req->id, (pid_t)req->pid, req->data.nr, args);
}

static int install_seccomp_filter(uint32_t trap_action, unsigned int flags) {
    struct sock_filter filter[128];
    size_t n = 0;

#define EMIT(stmt) do { filter[n++] = (struct sock_filter)stmt; } while (0)

    /* Load arch, allow non-native arch (e.g. compat) */
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, arch)));
    /* Jump to ALLOW if arch != PI_AUDIT_ARCH (patched below) */
    size_t j_arch = n;
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, PI_AUDIT_ARCH, 0, 0));

    /* Load syscall nr */
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, nr)));

#ifdef __NR_io_uring_setup
    /* Block io_uring_setup with ENOSYS so apps fall back to standard openat/unlinkat */
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_io_uring_setup, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | (ENOSYS & SECCOMP_RET_DATA)));
#endif

    /* openat: only trap when write/create/trunc flags are set (zero overhead for O_RDONLY!) */
    const uint32_t WRITE_MASK = (uint32_t)(O_WRONLY | O_RDWR | O_CREAT | O_TRUNC);
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_openat, 0, 4));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[2])));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, WRITE_MASK, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, trap_action));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));

#ifdef __NR_open
    EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, __NR_open, 0, 4));
    EMIT(BPF_STMT(BPF_LD | BPF_W | BPF_ABS, (uint32_t)offsetof(struct seccomp_data, args[1])));
    EMIT(BPF_JUMP(BPF_JMP | BPF_JSET | BPF_K, WRITE_MASK, 0, 1));
    EMIT(BPF_STMT(BPF_RET | BPF_K, trap_action));
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
#endif

    /* Always-trap mutating syscalls */
    const uint32_t trap_nrs[] = {
#ifdef __NR_openat2
        __NR_openat2,
#endif
#ifdef __NR_creat
        __NR_creat,
#endif
#ifdef __NR_unlink
        __NR_unlink,
#endif
        __NR_unlinkat,
#ifdef __NR_rename
        __NR_rename,
#endif
        __NR_renameat,
#ifdef __NR_renameat2
        __NR_renameat2,
#endif
#ifdef __NR_mkdir
        __NR_mkdir,
#endif
        __NR_mkdirat,
#ifdef __NR_symlink
        __NR_symlink,
#endif
        __NR_symlinkat,
#ifdef __NR_link
        __NR_link,
#endif
        __NR_linkat,
        __NR_truncate,
        __NR_ftruncate,
#ifdef __NR_chmod
        __NR_chmod,
#endif
        __NR_fchmod,
        __NR_fchmodat,
#ifdef __NR_fchmodat2
        __NR_fchmodat2,
#endif
#ifdef __NR_mknod
        __NR_mknod,
#endif
        __NR_mknodat,
    };

    size_t ntraps = sizeof(trap_nrs) / sizeof(trap_nrs[0]);
    size_t notify_idx = n + ntraps + 1;
    for (size_t i = 0; i < ntraps; ++i) {
        uint8_t jt = (uint8_t)(notify_idx - (n + 1));
        EMIT(BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, trap_nrs[i], jt, 0));
    }

    size_t allow_idx = n;
    EMIT(BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW));
    EMIT(BPF_STMT(BPF_RET | BPF_K, trap_action));

    /* Patch arch jump to allow_idx */
    filter[j_arch].jf = (uint8_t)(allow_idx - (j_arch + 1));

#undef EMIT

    struct sock_fprog prog = {
        .len = (unsigned short)n,
        .filter = filter,
    };
    return (int)syscall(SYS_seccomp, SECCOMP_SET_MODE_FILTER, flags, &prog);
}

static int install_seccomp_listener(void) {
    return install_seccomp_filter(SECCOMP_RET_USER_NOTIF, SECCOMP_FILTER_FLAG_NEW_LISTENER);
}

static int install_seccomp_trace(void) {
    return install_seccomp_filter(SECCOMP_RET_TRACE | 0x42, 0);
}

/* -------------------- FD Passing over Unix Socket -------------------- */

static bool send_fd(int sock, int fd) {
    char dummy = 'F';
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cmsg_buf.buf,
        .msg_controllen = sizeof(cmsg_buf.buf),
    };
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    cmsg->cmsg_level = SOL_SOCKET;
    cmsg->cmsg_type = SCM_RIGHTS;
    cmsg->cmsg_len = CMSG_LEN(sizeof(int));
    memcpy(CMSG_DATA(cmsg), &fd, sizeof(int));
    return sendmsg(sock, &msg, 0) == 1;
}

static int recv_fd(int sock) {
    char dummy = 0;
    struct iovec iov = { .iov_base = &dummy, .iov_len = 1 };
    union {
        char buf[CMSG_SPACE(sizeof(int))];
        struct cmsghdr align;
    } cmsg_buf;
    memset(&cmsg_buf, 0, sizeof(cmsg_buf));
    struct msghdr msg = {
        .msg_iov = &iov,
        .msg_iovlen = 1,
        .msg_control = cmsg_buf.buf,
        .msg_controllen = sizeof(cmsg_buf.buf),
    };
    if (recvmsg(sock, &msg, 0) <= 0) return -1;
    struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
    if (!cmsg || cmsg->cmsg_level != SOL_SOCKET || cmsg->cmsg_type != SCM_RIGHTS) return -1;
    int fd = -1;
    memcpy(&fd, CMSG_DATA(cmsg), sizeof(int));
    return fd;
}

/* -------------------- JSON Report Output -------------------- */

static void write_json_str(FILE *fp, const char *s) {
    fputc('"', fp);
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        switch (*p) {
            case '"':  fputs("\\\"", fp); break;
            case '\\': fputs("\\\\", fp); break;
            case '\b': fputs("\\b", fp); break;
            case '\f': fputs("\\f", fp); break;
            case '\n': fputs("\\n", fp); break;
            case '\r': fputs("\\r", fp); break;
            case '\t': fputs("\\t", fp); break;
            default:
                if (*p < 0x20) fprintf(fp, "\\u%04x", *p);
                else fputc(*p, fp);
        }
    }
    fputc('"', fp);
}

static void write_before(FILE *fp, const SnapshotRecord *r) {
    fputs("\"path\":", fp);
    write_json_str(fp, r->path);
    if (r->kind == STATE_MISSING) {
        fputs(",\"before\":{\"kind\":\"missing\"}", fp);
    } else if (r->kind == STATE_SYMLINK) {
        fputs(",\"before\":{\"kind\":\"symlink\",\"target\":", fp);
        write_json_str(fp, r->symlink_target ? r->symlink_target : "");
        fputs("}", fp);
    } else {
        fprintf(fp, ",\"before\":{\"kind\":\"file\",\"blob\":\"%s\",\"mode\":%u}", r->blob, r->mode);
    }
}

static bool write_report(void) {
    if (!G.report_path) return true;
    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", G.report_path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) return false;
    FILE *fp = fdopen(fd, "w");
    if (!fp) { close(fd); unlink(tmp); return false; }

    fputs("{\"version\":1,\"entries\":[", fp);
    for (size_t i = 0; i < G.record_count; ++i) {
        if (i > 0) fputc(',', fp);
        const SnapshotRecord *r = &G.records[i];
        fputc('{', fp);
        write_before(fp, r);
        if (!g_got_signal || G.journal) {
            struct stat ast;
            if (lstat(r->path, &ast) != 0) {
                if (errno == ENOENT || errno == ENOTDIR) {
                    fputs(",\"after\":{\"kind\":\"missing\"}", fp);
                } else {
                    fputs(",\"afterSkipped\":true", fp);
                }
            } else if (S_ISLNK(ast.st_mode)) {
                char atgt[PATH_MAX];
                ssize_t an = readlink(r->path, atgt, sizeof(atgt) - 1);
                if (an >= 0) {
                    atgt[an] = '\0';
                    fputs(",\"after\":{\"kind\":\"symlink\",\"target\":", fp);
                    write_json_str(fp, atgt);
                    fputs("}", fp);
                } else {
                    fputs(",\"afterSkipped\":true", fp);
                }
            } else if (S_ISREG(ast.st_mode)) {
                uint64_t afsz = (uint64_t)ast.st_size;
                if (G.max_file_bytes > 0 && afsz > G.max_file_bytes) {
                    const char *abase = strrchr(r->path, '/');
                    abase = abase ? abase + 1 : r->path;
                    char aszbuf[64];
                    format_size_limit(G.max_file_bytes, aszbuf, sizeof(aszbuf));
                    char adetail[PATH_MAX + 64];
                    snprintf(adetail, sizeof(adetail), "large file >%s (%s)", aszbuf, abase);
                    record_gap("large-file", adetail);
                    fputs(",\"afterSkipped\":true", fp);
                } else {
                    char adigest[65];
                    if (store_file_blob(r->path, afsz, adigest)) {
                        fprintf(fp, ",\"after\":{\"kind\":\"file\",\"blob\":\"%s\",\"mode\":%u}", adigest, (unsigned int)(ast.st_mode & 0777));
                    } else {
                        fputs(",\"afterSkipped\":true", fp);
                    }
                }
            } else {
                fputs(",\"afterSkipped\":true", fp);
            }
        }
        fputc('}', fp);
    }
    fputs("],\"createdDirs\":[", fp);
    for (size_t i = 0; i < G.created_dir_count; ++i) {
        if (i > 0) fputc(',', fp);
        write_json_str(fp, G.created_dirs[i]);
    }
    fputs("],\"gaps\":[", fp);
    for (size_t i = 0; i < G.gap_count; ++i) {
        if (i > 0) fputc(',', fp);
        fputs("{\"reason\":", fp);
        write_json_str(fp, G.gaps[i].reason);
        fputs(",\"detail\":", fp);
        write_json_str(fp, G.gaps[i].detail);
        fputc('}', fp);
    }
    fputs("]", fp);
    if (G.journal) fprintf(fp, ",\"journalBytes\":%lld", (long long)ftello(G.journal));
    if (G.background_cleanup) fputs(",\"backgroundCleanup\":true", fp);
    if (G.bulk_bypass) {
        fprintf(fp, ",\"skippedBulk\":{\"reason\":\"%s\",\"files\":%llu,\"bytes\":%llu,\"limit\":%llu}",
                G.bulk_reason,
                (unsigned long long)G.snapshotted_files,
                (unsigned long long)G.snapshotted_bytes,
                (unsigned long long)G.bulk_limit);
    }
    fputs("}\n", fp);
    if (fflush(fp) || ferror(fp)) { fclose(fp); unlink(tmp); return false; }
    if (G.has_drop_id && geteuid() == 0) {
        if (fchown(fileno(fp), G.drop_uid, G.drop_gid) != 0) { /* best effort */ }
    }
    if (fclose(fp)) { unlink(tmp); return false; }
    if (rename(tmp, G.report_path) != 0) {
        unlink(tmp);
        return false;
    }
    return true;
}

/* -------------------- Probes & Trace Backend (SECCOMP_RET_TRACE) -------------------- */

static bool probe_unotify(void) {
    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) return false;
    pid_t pid = fork();
    if (pid < 0) { close(sv[0]); close(sv[1]); return false; }
    if (pid == 0) {
        close(sv[0]);
        if (geteuid() != 0) {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(10);
        }
        int fd = install_seccomp_listener();
        if (fd < 0) _exit(11);
        bool sent = send_fd(sv[1], fd);
        close(fd);
        if (!sent) _exit(12);
        char ack = 0;
        if (read(sv[1], &ack, 1) != 1) _exit(13);
        close(sv[1]);
        _exit(0);
    }
    close(sv[1]);
    int nfd = recv_fd(sv[0]);
    char ack = 'K';
    if (nfd >= 0) {
        if (write(sv[0], &ack, 1) != 1) { /* ignore */ }
    }
    close(sv[0]);
    int status = 0;
    waitpid(pid, &status, 0);
    if (nfd >= 0) close(nfd);
    return nfd >= 0 && WIFEXITED(status) && WEXITSTATUS(status) == 0;
}

static bool probe_trace(void) {
    pid_t pid = fork();
    if (pid < 0) return false;
    if (pid == 0) {
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(10);
        raise(SIGSTOP);
        if (geteuid() != 0 && prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(11);
        if (install_seccomp_trace() != 0) _exit(12);
        int fd = openat(AT_FDCWD, "/dev/null", O_WRONLY);
        if (fd >= 0) close(fd);
        _exit(0);
    }
    int status = 0;
    if (waitpid(pid, &status, 0) != pid || !WIFSTOPPED(status)) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return false;
    }
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, PTRACE_O_TRACESECCOMP | PTRACE_O_EXITKILL) != 0) {
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return false;
    }
    ptrace(PTRACE_CONT, pid, 0, 0);
    int stops = 0;
    while (waitpid(pid, &status, 0) > 0) {
        if (WIFEXITED(status)) return WEXITSTATUS(status) == 0 && stops > 0;
        if (WIFSIGNALED(status)) return false;
        if (WIFSTOPPED(status)) {
            int sig = WSTOPSIG(status);
            if (sig == SIGTRAP && (((unsigned int)status >> 16) == PTRACE_EVENT_SECCOMP)) {
                stops += 1;
                ptrace(PTRACE_CONT, pid, 0, 0);
            } else {
                ptrace(PTRACE_CONT, pid, 0, sig == SIGTRAP ? 0 : sig);
            }
        }
    }
    return false;
}

static int run_probe(const char *backend_pref) {
    if (strcmp(backend_pref, "trace") != 0 && probe_unotify()) {
        puts("PI_RB_COW_OK unotify");
        return 0;
    }
    if (strcmp(backend_pref, "unotify") != 0 && probe_trace()) {
        puts("PI_RB_COW_OK trace");
        return 0;
    }
    return 4;
}

static bool extract_ptrace_syscall(pid_t tid, int *out_nr, uint64_t out_args[6]) {
#if defined(__x86_64__)
    struct user_regs_struct regs;
    struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &iov) != 0) return false;
    *out_nr = (int)regs.orig_rax;
    out_args[0] = (uint64_t)regs.rdi;
    out_args[1] = (uint64_t)regs.rsi;
    out_args[2] = (uint64_t)regs.rdx;
    out_args[3] = (uint64_t)regs.r10;
    out_args[4] = (uint64_t)regs.r8;
    out_args[5] = (uint64_t)regs.r9;
    return true;
#elif defined(__aarch64__)
    struct user_pt_regs regs;
    struct iovec iov = { .iov_base = &regs, .iov_len = sizeof(regs) };
    if (ptrace(PTRACE_GETREGSET, tid, (void *)NT_PRSTATUS, &iov) != 0) return false;
    *out_nr = (int)regs.regs[8];
    for (int i = 0; i < 6; ++i) out_args[i] = (uint64_t)regs.regs[i];
    return true;
#else
    (void)tid; (void)out_nr; (void)out_args;
    return false;
#endif
}

static void drop_child_privileges(void) {
    if (G.has_drop_id && geteuid() == 0) {
        struct passwd *pw = getpwuid(G.drop_uid);
        if (pw) {
            if (initgroups(pw->pw_name, G.drop_gid) != 0) _exit(125);
        } else {
            if (setgroups(0, NULL) != 0) _exit(125);
        }
        if (setgid(G.drop_gid) != 0) _exit(125);
        if (setuid(G.drop_uid) != 0) _exit(125);
        if (getuid() != G.drop_uid || geteuid() != G.drop_uid) _exit(125);
    }
}

static bool apply_env_file(const char *env_path);

static int64_t monotonic_ms(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

/* Reap any remaining adopted children/grandchildren with a short bounded wait.
 * In Linux do_exit(), seccomp filter release (notif_fd POLLHUP) happens slightly
 * before exit_notify() marks the task EXIT_ZOMBIE, so a single WNOHANG pass can
 * miss the transition and leak a zombie to container PID 1. */
static void reap_adopted_children_bounded(int64_t max_ms) {
    int64_t deadline = monotonic_ms() + max_ms;
    for (;;) {
        pid_t w = waitpid(-1, NULL, __WALL | WNOHANG);
        if (w > 0) continue;
        if (w < 0) {
            if (errno == EINTR) continue;
            break; /* ECHILD: all children and adopted grandchildren reaped */
        }
        if (monotonic_ms() >= deadline) break;
        struct timespec ts = { .tv_sec = 0, .tv_nsec = 2000000L }; /* 2ms */
        nanosleep(&ts, NULL);
    }
}

typedef struct {
    pid_t *items;
    size_t count;
    size_t cap;
} PidList;

static void pidlist_add(PidList *list, pid_t tid) {
    if (tid <= 0) return;
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i] == tid) return;
    }
    if (list->count == list->cap) {
        size_t next = list->cap ? list->cap * 2 : 16;
        pid_t *grown = realloc(list->items, next * sizeof(pid_t));
        if (!grown) return;
        list->items = grown;
        list->cap = next;
    }
    list->items[list->count++] = tid;
}

static void pidlist_remove(PidList *list, pid_t tid) {
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i] == tid) {
            list->items[i] = list->items[list->count - 1];
            list->count -= 1;
            return;
        }
    }
}

static void pidlist_signal_all(const PidList *list, int sig) {
    for (size_t i = 0; i < list->count; ++i) {
        if (list->items[i] > 0) kill(list->items[i], sig);
    }
}

typedef struct {
    int64_t deadline_ms;
    bool sent_term;
    bool sent_kill;
} BackgroundDrain;

static void begin_background_drain(BackgroundDrain *drain) {
    g_child_pid = -1; /* The shell PID may be reused while descendants finish. */
    drain->deadline_ms = monotonic_ms() + G.background_drain_ms;
}

/* Both backends keep servicing writes until the last descendant exits or
 * cleanup starts. Cancellation skips the normal drain, even partway through.
 * Return the next poll timeout, or zero when the final reap window expires. */
static int advance_background_drain(BackgroundDrain *drain, pid_t pid, const PidList *tids) {
    int64_t now = monotonic_ms();
    if (!drain->sent_term && (g_got_signal || now >= drain->deadline_ms)) {
        drain->sent_term = true;
        G.background_cleanup = !g_got_signal;
        kill(-pid, SIGTERM);
        if (tids) pidlist_signal_all(tids, SIGTERM);
        drain->deadline_ms = now + (g_got_signal ? 200 : 500);
    } else if (drain->sent_term && !drain->sent_kill && now >= drain->deadline_ms) {
        drain->sent_kill = true;
        kill(-pid, SIGKILL);
        if (tids) pidlist_signal_all(tids, SIGKILL);
        drain->deadline_ms = now + 250;
    }
    int64_t remaining = drain->deadline_ms - now;
    /* Bound a missed wakeup if a cancellation signal arrives just before poll. */
    return remaining <= 0 ? 0 : remaining > 250 ? 250 : (int)remaining;
}

static int run_trace_backend(int cmd_idx, char **argv) {
    sigset_t chld_mask;
    sigemptyset(&chld_mask);
    sigaddset(&chld_mask, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld_mask, NULL);

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 125;
    }
    if (pid == 0) {
        sigprocmask(SIG_UNBLOCK, &chld_mask, NULL);
        setpgid(0, 0);
        if (G.env_file) {
            if (!apply_env_file(G.env_file)) _exit(125);
        } else {
            unsetenv("BASH_ENV");
        }
        if (G.work_cwd) {
            if (chdir(G.work_cwd) != 0) _exit(125);
        }
        if (ptrace(PTRACE_TRACEME, 0, 0, 0) != 0) _exit(125);
        raise(SIGSTOP);
        if (geteuid() != 0) {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(125);
        }
        if (install_seccomp_trace() != 0) {
            perror("seccomp(RET_TRACE)");
            _exit(125);
        }
        drop_child_privileges();
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        perror("execvp");
        _exit(errno == ENOENT ? 127 : 126);
    }

    g_child_pid = pid;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (!WIFSTOPPED(status)) {
        if (!G.journal) write_report();
        return 125;
    }

    unsigned long opts = PTRACE_O_TRACESECCOMP | PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC | PTRACE_O_EXITKILL;
    if (ptrace(PTRACE_SETOPTIONS, pid, 0, opts) != 0) {
        perror("PTRACE_SETOPTIONS");
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 125;
    }

    StrSet seen_tids;
    strset_init(&seen_tids, 64);
    char tid_key[32];
    snprintf(tid_key, sizeof(tid_key), "%d", (int)pid);
    strset_add(&seen_tids, tid_key);

    PidList live_tids = {0};
    pidlist_add(&live_tids, pid);

    ptrace(PTRACE_CONT, pid, 0, 0);

    int child_status = 0;
    bool main_exited = false;
    BackgroundDrain drain = {0};
    int sig_fd = -1;

    int64_t cancel_at = 0;
    for (;;) {
        /* A background command can trap TERM. Finish its report before
         * the runner escalates to a hard kill of the supervisor group. */
        if (G.journal && g_got_signal && !main_exited) {
            if (!cancel_at) cancel_at = monotonic_ms() + 200;
            if (monotonic_ms() >= cancel_at) pidlist_signal_all(&live_tids, SIGKILL);
        }
        int wflags = __WALL | ((main_exited || cancel_at) ? WNOHANG : 0);
        pid_t tid = waitpid(-1, &status, wflags);
        if (tid < 0) {
            if (errno == EINTR) continue;
            break; /* ECHILD: all tracees have exited */
        }
        if (!tid && cancel_at && !main_exited) {
            usleep(5000);
            continue;
        }
        /* Busy tracees may continuously generate stops without an idle wait. */
        int wait_ms = 0;
        if (main_exited && (tid == 0 || WIFSTOPPED(status))) {
            wait_ms = advance_background_drain(&drain, pid, &live_tids);
            if (!wait_ms) break;
        }
        if (tid == 0) {
            if (sig_fd >= 0) {
                struct pollfd spfd = { .fd = sig_fd, .events = POLLIN, .revents = 0 };
                int pr = poll(&spfd, 1, wait_ms);
                if (pr > 0 && (spfd.revents & POLLIN)) {
                    struct signalfd_siginfo si;
                    while (read(sig_fd, &si, sizeof(si)) > 0) {}
                }
            } else {
                struct timespec ts = { .tv_sec = 0, .tv_nsec = (wait_ms > 20 ? 20 : wait_ms) * 1000000L };
                nanosleep(&ts, NULL);
            }
            continue;
        }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            pidlist_remove(&live_tids, tid);
            if (tid == pid) {
                child_status = status;
                main_exited = true;
                begin_background_drain(&drain);
                if (sig_fd < 0) {
                    sig_fd = signalfd(-1, &chld_mask, SFD_NONBLOCK | SFD_CLOEXEC);
                    if (sig_fd >= 0) {
                        struct signalfd_siginfo si;
                        while (read(sig_fd, &si, sizeof(si)) > 0) {}
                    }
                }
            }
            continue;
        }
        if (!WIFSTOPPED(status)) continue;

        pidlist_add(&live_tids, tid);
        int sig = WSTOPSIG(status);
        unsigned int event = (unsigned int)status >> 16;

        if (sig == SIGTRAP && event == PTRACE_EVENT_SECCOMP) {
            int nr = -1;
            uint64_t args[6] = {0, 0, 0, 0, 0, 0};
            if (extract_ptrace_syscall(tid, &nr, args)) {
                handle_syscall(-1, 0, tid, nr, args);
            }
            ptrace(PTRACE_CONT, tid, 0, 0);
        } else if (sig == SIGTRAP && (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE || event == PTRACE_EVENT_EXEC)) {
            if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK || event == PTRACE_EVENT_CLONE) {
                unsigned long new_pid = 0;
                if (ptrace(PTRACE_GETEVENTMSG, tid, 0, &new_pid) == 0 && new_pid > 0) {
                    pidlist_add(&live_tids, (pid_t)new_pid);
                }
            }
            ptrace(PTRACE_CONT, tid, 0, 0);
        } else if (sig == SIGSTOP) {
            snprintf(tid_key, sizeof(tid_key), "%d", (int)tid);
            if (strset_add(&seen_tids, tid_key)) {
                /* Initial kernel-generated SIGSTOP for a newly forked/cloned tracee */
                ptrace(PTRACE_CONT, tid, 0, 0);
            } else {
                ptrace(PTRACE_CONT, tid, 0, SIGSTOP);
            }
        } else {
            ptrace(PTRACE_CONT, tid, 0, sig);
        }
    }

    if (sig_fd >= 0) close(sig_fd);
    free(live_tids.items);
    if (!main_exited) {
        while (waitpid(pid, &child_status, 0) < 0 && errno == EINTR) {}
    }
    reap_adopted_children_bounded(100);
    if (!write_report() && G.journal) return 125;
    if (WIFEXITED(child_status)) return WEXITSTATUS(child_status);
    if (WIFSIGNALED(child_status)) return 128 + WTERMSIG(child_status);
    return 1;
}

/* Load NUL-delimited KEY=VALUE pairs from env_file into process environment. */
static bool apply_env_file(const char *env_path) {
    int fd = open(env_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_size < 0 || st.st_size > 2 * 1024 * 1024) {
        close(fd);
        return false;
    }
    size_t sz = (size_t)st.st_size;
    char *buf = malloc(sz + 1);
    if (!buf) { close(fd); return false; }
    size_t got = 0;
    while (got < sz) {
        ssize_t n = read(fd, buf + got, sz - got);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            break;
        }
        got += (size_t)n;
    }
    close(fd);
    buf[got] = '\0';

    clearenv();
    size_t pos = 0;
    while (pos < got) {
        char *entry = buf + pos;
        size_t elen = strlen(entry);
        char *eq = strchr(entry, '=');
        if (eq && eq != entry) {
            *eq = '\0';
            if (strcmp(entry, "BASH_ENV") != 0) {
                setenv(entry, eq + 1, 1);
            }
        }
        pos += elen + 1;
    }
    free(buf);
    return true;
}

int main(int argc, char **argv) {
    G.background_drain_ms = 3000;
    G.max_file_bytes = 32ULL * 1024ULL * 1024ULL;
    G.max_files = 5000ULL;
    G.max_bytes = 256ULL * 1024ULL * 1024ULL;

    /* Default system ignores */
    add_ignore("/proc");
    add_ignore("/sys");
    add_ignore("/dev");
    add_ignore("/run");

    int cmd_idx = -1;
    bool probe_only = false;
    bool has_drop_gid = false;
    const char *backend_pref = "auto";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            cmd_idx = i + 1;
            break;
        } else if (strcmp(argv[i], "--probe") == 0) {
            probe_only = true;
        } else if (strcmp(argv[i], "--backend") == 0 && i + 1 < argc) {
            backend_pref = argv[++i];
        } else if (strcmp(argv[i], "--blob-root") == 0 && i + 1 < argc) {
            G.blob_root = argv[++i];
        } else if (strcmp(argv[i], "--report") == 0 && i + 1 < argc) {
            G.report_path = argv[++i];
        } else if (strcmp(argv[i], "--journal") == 0 && i + 1 < argc) {
            G.journal_path = argv[++i];
        } else if (strcmp(argv[i], "--env-file") == 0 && i + 1 < argc) {
            G.env_file = argv[++i];
        } else if (strcmp(argv[i], "--cwd") == 0 && i + 1 < argc) {
            G.work_cwd = argv[++i];
        } else if (strcmp(argv[i], "--background-drain-ms") == 0 && i + 1 < argc) {
            char *end = NULL;
            long ms = strtol(argv[++i], &end, 10);
            if (end == argv[i] || *end || ms < 0 || ms > 60000) return 2;
            G.background_drain_ms = (int)ms;
        } else if (strcmp(argv[i], "--max-file-bytes") == 0 && i + 1 < argc) {
            G.max_file_bytes = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-files") == 0 && i + 1 < argc) {
            G.max_files = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--max-bytes") == 0 && i + 1 < argc) {
            G.max_bytes = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--ignore") == 0 && i + 1 < argc) {
            add_ignore(argv[++i]);
        } else if (strcmp(argv[i], "--drop-uid") == 0 && i + 1 < argc) {
            G.drop_uid = (uid_t)strtoul(argv[++i], NULL, 10);
            G.has_drop_id = true;
        } else if (strcmp(argv[i], "--drop-gid") == 0 && i + 1 < argc) {
            G.drop_gid = (gid_t)strtoul(argv[++i], NULL, 10);
            has_drop_gid = true;
        }
    }
    if (G.has_drop_id && !has_drop_gid) {
        struct passwd *pw = getpwuid(G.drop_uid);
        if (pw) G.drop_gid = pw->pw_gid;
    }

    if (probe_only) return run_probe(backend_pref);

    if (!G.blob_root || !G.report_path || cmd_idx < 0 || cmd_idx >= argc) {
        fprintf(stderr, "Usage: pi-rb-cow --blob-root <dir> --report <file> [options] -- <cmd> [args...]\n");
        return 2;
    }

    if (G.journal_path) {
        /* EXITKILL makes even a forced supervisor stop terminate its writers. */
        if (strcmp(backend_pref, "trace") != 0 || G.has_drop_id) return 2;
        int fd = open(G.journal_path, O_WRONLY | O_APPEND | O_CLOEXEC | O_NOFOLLOW);
        if (fd < 0 || !(G.journal = fdopen(fd, "a"))) return 125;
        journal_event("ready", "trace", NULL);
    }
    mkdir_p(G.blob_root, 0700);
    add_ignore(G.blob_root);
    add_ignore(G.report_path);
    if (G.env_file) add_ignore(G.env_file);

    strset_init(&G.seen_paths, 256);
    strset_init(&G.seen_abs_raw, 256);
    strset_init(&G.created_dir_set, 64);
    strset_init(&G.gap_dedup, 32);

    /* Retain orphaned background grandchildren inside our descendant tree so YAMA
     * ptrace_scope=1 continues permitting process_vm_readv() and /proc/<pid> reads
     * after the main bash child exits. */
    prctl(PR_SET_CHILD_SUBREAPER, 1, 0, 0, 0);

    bool use_trace = false;
    if (strcmp(backend_pref, "trace") == 0) {
        use_trace = true;
    } else if (strcmp(backend_pref, "auto") == 0) {
        use_trace = !probe_unotify();
    }
    if (use_trace) {
        return run_trace_backend(cmd_idx, argv);
    }

    /* Block SIGCHLD before fork so signalfd wakes poll() immediately when child exits */
    sigset_t chld_mask;
    sigemptyset(&chld_mask);
    sigaddset(&chld_mask, SIGCHLD);
    sigprocmask(SIG_BLOCK, &chld_mask, NULL);

    int sv[2];
    if (socketpair(AF_UNIX, SOCK_SEQPACKET | SOCK_CLOEXEC, 0, sv) != 0) {
        perror("socketpair");
        return 125;
    }

    pid_t pid = fork();
    if (pid < 0) {
        perror("fork");
        return 125;
    }

    if (pid == 0) {
        sigprocmask(SIG_UNBLOCK, &chld_mask, NULL);
        close(sv[0]);
        setpgid(0, 0);

        if (G.env_file) {
            if (!apply_env_file(G.env_file)) _exit(125);
        } else {
            unsetenv("BASH_ENV");
        }
        if (G.work_cwd) {
            if (chdir(G.work_cwd) != 0) _exit(125);
        }

        if (geteuid() != 0) {
            if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0) _exit(125);
        }
        int nfd = install_seccomp_listener();
        if (nfd < 0) {
            perror("seccomp(NEW_LISTENER)");
            _exit(125);
        }
        bool sent = send_fd(sv[1], nfd);
        close(nfd);
        if (!sent) _exit(125);

        char ack = 0;
        if (read(sv[1], &ack, 1) != 1 || ack != 'K') _exit(125);
        close(sv[1]);

        drop_child_privileges();
        execvp(argv[cmd_idx], &argv[cmd_idx]);
        perror("execvp");
        _exit(errno == ENOENT ? 127 : 126);
    }

    /* Parent supervisor */
    close(sv[1]);
    g_child_pid = pid;

    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = forward_signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGHUP, &sa, NULL);

    int notif_fd = recv_fd(sv[0]);
    if (notif_fd < 0) {
        close(sv[0]);
        int st = 0;
        waitpid(pid, &st, 0);
        return 125;
    }
    char ack = 'K';
    if (write(sv[0], &ack, 1) != 1) {
        close(sv[0]);
        close(notif_fd);
        kill(pid, SIGKILL);
        waitpid(pid, NULL, 0);
        return 125;
    }
    close(sv[0]);

    int sig_fd = signalfd(-1, &chld_mask, SFD_NONBLOCK | SFD_CLOEXEC);

    struct seccomp_notif_sizes sizes;
    memset(&sizes, 0, sizeof(sizes));
    if (syscall(SYS_seccomp, SECCOMP_GET_NOTIF_SIZES, 0, &sizes) != 0) {
        sizes.seccomp_notif = sizeof(struct seccomp_notif);
        sizes.seccomp_notif_resp = sizeof(struct seccomp_notif_resp);
    }
    size_t req_sz = sizes.seccomp_notif > sizeof(struct seccomp_notif) ? sizes.seccomp_notif : sizeof(struct seccomp_notif);
    size_t resp_sz = sizes.seccomp_notif_resp > sizeof(struct seccomp_notif_resp) ? sizes.seccomp_notif_resp : sizeof(struct seccomp_notif_resp);
    struct seccomp_notif *req = calloc(1, req_sz);
    struct seccomp_notif_resp *resp = calloc(1, resp_sz);

    int child_status = 0;
    bool child_exited = false;
    BackgroundDrain drain = {0};
    struct pollfd pfds[2] = {
        { .fd = notif_fd, .events = POLLIN, .revents = 0 },
        { .fd = sig_fd, .events = POLLIN, .revents = 0 },
    };

    for (;;) {
        for (;;) {
            int st = 0;
            pid_t w = waitpid(-1, &st, WNOHANG);
            if (w <= 0) break;
            if (w == pid && !child_exited) {
                child_status = st;
                child_exited = true;
                begin_background_drain(&drain);
            }
        }
        int nfds = (!child_exited && sig_fd >= 0) ? 2 : 1;
        int poll_timeout = (!child_exited && sig_fd >= 0) ? -1 : 25;
        if (child_exited) {
            /* With a zero drain, check for an already closed listener before
             * reporting cleanup on an ordinary foreground-only command. */
            if (!drain.sent_term && monotonic_ms() >= drain.deadline_ms &&
                poll(pfds, 1, 0) > 0 && (pfds[0].revents & POLLHUP)) break;
            poll_timeout = advance_background_drain(&drain, pid, NULL);
            if (!poll_timeout) break;
        }
        pfds[0].revents = 0;
        pfds[1].revents = 0;
        int pr = poll(pfds, (nfds_t)nfds, poll_timeout);
        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pfds[0].revents & POLLIN) {
            memset(req, 0, req_sz);
            if (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, req) == 0) {
                handle_notif(notif_fd, req);
                memset(resp, 0, resp_sz);
                resp->id = req->id;
                resp->flags = SECCOMP_USER_NOTIF_FLAG_CONTINUE;
                ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp);
                if (child_exited && drain.sent_term && req->pid > 0) {
                    kill((pid_t)req->pid, drain.sent_kill ? SIGKILL : SIGTERM);
                }
            } else if (errno != EINTR && errno != ENOENT) {
                break;
            }
        }
        if (!child_exited && sig_fd >= 0 && (pfds[1].revents & POLLIN)) {
            struct signalfd_siginfo si;
            while (read(sig_fd, &si, sizeof(si)) > 0) {}
            for (;;) {
                int st = 0;
                pid_t w = waitpid(-1, &st, WNOHANG);
                if (w <= 0) break;
                if (w == pid && !child_exited) {
                    child_status = st;
                    child_exited = true;
                    begin_background_drain(&drain);
                }
            }
        }
        if (pfds[0].revents & (POLLHUP | POLLERR | POLLNVAL)) {
            break;
        }
    }

    if (sig_fd >= 0) close(sig_fd);
    if (!child_exited) {
        while (waitpid(pid, &child_status, 0) < 0 && errno == EINTR) {}
    }
    reap_adopted_children_bounded(100);
    close(notif_fd);
    free(req);
    free(resp);

    write_report();

    if (WIFEXITED(child_status)) return WEXITSTATUS(child_status);
    if (WIFSIGNALED(child_status)) return 128 + WTERMSIG(child_status);
    return 1;
}
