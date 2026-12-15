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
#include <pthread.h>
#ifndef FICLONE
#define FICLONE _IOW(0x94, 9, int)
#endif

#include "pi-rb-pack.h"
#include "pi-rb-daemon.h"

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
    bool has_stat;
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    struct timespec mtim;
    struct timespec ctim;
    bool archive_pending;
    bool archive_failed;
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

static bool strset_grow(StrSet *set) {
    size_t ncap = set->cap * 2;
    char **nkeys = calloc(ncap, sizeof(char *));
    if (!nkeys) return false;
    for (size_t i = 0; i < set->cap; ++i) {
        if (!set->keys[i]) continue;
        size_t idx = (size_t)(fnv1a(set->keys[i]) & (ncap - 1));
        while (nkeys[idx]) idx = (idx + 1) & (ncap - 1);
        nkeys[idx] = set->keys[i];
    }
    free(set->keys);
    set->keys = nkeys;
    set->cap = ncap;
    return true;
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

static void strset_del(StrSet *set, const char *s) {
    if (!set->keys || !s) return;
    size_t idx = (size_t)(fnv1a(s) & (set->cap - 1));
    while (set->keys[idx]) {
        if (strcmp(set->keys[idx], s) == 0) {
            free(set->keys[idx]);
            set->keys[idx] = NULL;
            set->len -= 1;
            /* Backward-shift deletion to preserve probe chains */
            size_t hole = idx;
            size_t cur = (idx + 1) & (set->cap - 1);
            while (set->keys[cur]) {
                size_t ideal = (size_t)(fnv1a(set->keys[cur]) & (set->cap - 1));
                if ((cur > hole && (ideal <= hole || ideal > cur)) ||
                    (cur < hole && (ideal <= hole && ideal > cur))) {
                    set->keys[hole] = set->keys[cur];
                    set->keys[cur] = NULL;
                    hole = cur;
                }
                cur = (cur + 1) & (set->cap - 1);
            }
            return;
        }
        idx = (idx + 1) & (set->cap - 1);
    }
}

static void strset_clear_prefix(StrSet *set, const char *prefix) {
    if (!set->keys || !prefix || set->len == 0) return;
    size_t plen = strlen(prefix);
    bool removed_any = false;
    for (size_t i = 0; i < set->cap; ++i) {
        if (!set->keys[i]) continue;
        const char *k = set->keys[i];
        if (strncmp(k, prefix, plen) == 0 && (k[plen] == '\0' || k[plen] == '/')) {
            free(set->keys[i]);
            set->keys[i] = NULL;
            set->len -= 1;
            removed_any = true;
        }
    }
    if (removed_any) {
        /* Rehash cleanly when prefix entries were pruned */
        size_t cap = set->cap;
        char **old = set->keys;
        char **fresh = calloc(cap, sizeof(char *));
        if (!fresh) return;
        set->keys = fresh;
        set->len = 0;
        for (size_t i = 0; i < cap; ++i) {
            if (!old[i]) continue;
            size_t idx = (size_t)(fnv1a(old[i]) & (cap - 1));
            while (set->keys[idx]) idx = (idx + 1) & (cap - 1);
            set->keys[idx] = old[i];
            set->len += 1;
        }
        free(old);
    }
}

static bool strset_add(StrSet *set, const char *s) {
    if (!set->keys) return false;
    if ((set->len + 1) * 10 >= set->cap * 7) {
        if (!strset_grow(set)) return false;
    }
    size_t idx = (size_t)(fnv1a(s) & (set->cap - 1));
    while (set->keys[idx]) {
        if (strcmp(set->keys[idx], s) == 0) return false;
        idx = (idx + 1) & (set->cap - 1);
    }
    char *copy = strdup(s);
    if (!copy) return false;
    set->keys[idx] = copy;
    set->len += 1;
    return true;
}

/* -------------------- Dev->NetFS Cache & Async Archive Pool -------------------- */

typedef struct {
    bool used;
    uint64_t dev;
    bool is_netfs;
    char mount_hint[PATH_MAX];
} NetFsSlot;

typedef struct ArchiveTask {
    size_t rec_idx;
    uint8_t *mem_buf;
    size_t mem_len;
    int staging_fd;
    struct ArchiveTask *next;
} ArchiveTask;

#define ARCHIVE_MAX_QUEUED_BYTES (256ULL * 1024ULL * 1024ULL)
#define ARCHIVE_MAX_QUEUED_FDS   256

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
    uint64_t soft_file_threshold;
    bool has_drop_id;
    uid_t drop_uid;
    gid_t drop_gid;
    bool ficlone_unsupported;

    char **ignores;
    size_t ignore_count;
    size_t ignore_cap;

    char **soft_ignores;
    size_t soft_ignore_count;
    size_t soft_ignore_cap;

    StrSet seen_paths;
    StrSet seen_abs_raw;
    StrSet created_dir_set;
    StrSet gap_dedup;

    SnapshotRecord *records;
    size_t record_count;
    size_t record_cap;
    pthread_mutex_t records_mu;
    pthread_mutex_t gap_mu;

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

    PiPackStore pack;
    char staging_dir[PATH_MAX];
    NetFsSlot netfs_cache[256];

    pthread_t *archive_threads;
    size_t archive_thread_count;
    pthread_mutex_t queue_mu;
    pthread_cond_t queue_not_empty;
    pthread_cond_t queue_not_full;
    ArchiveTask *q_head;
    ArchiveTask *q_tail;
    uint64_t queued_bytes;
    size_t queued_fds;
    bool queue_stop;
    bool pool_started;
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

static void add_soft_ignore(const char *comp) {
    if (!comp || !*comp) return;
    if (G.soft_ignore_count == G.soft_ignore_cap) {
        G.soft_ignore_cap = G.soft_ignore_cap ? G.soft_ignore_cap * 2 : 16;
        G.soft_ignores = realloc(G.soft_ignores, G.soft_ignore_cap * sizeof(char *));
    }
    G.soft_ignores[G.soft_ignore_count++] = strdup(comp);
}

static bool is_soft_ignored_path(const char *path) {
    if (!path || G.soft_ignore_count == 0) return false;
    const char *p = path;
    while (*p) {
        while (*p == '/') ++p;
        if (!*p) break;
        const char *end = strchr(p, '/');
        size_t len = end ? (size_t)(end - p) : strlen(p);
        for (size_t i = 0; i < G.soft_ignore_count; ++i) {
            if (strlen(G.soft_ignores[i]) == len && memcmp(p, G.soft_ignores[i], len) == 0) {
                return true;
            }
        }
        if (!end) break;
        p = end;
    }
    return false;
}

static void record_gap(const char *reason, const char *detail) {
    char key[PATH_MAX + 64];
    snprintf(key, sizeof(key), "%s:%s", reason, detail);
    pthread_mutex_lock(&G.gap_mu);
    if (!strset_add(&G.gap_dedup, key)) {
        pthread_mutex_unlock(&G.gap_mu);
        return;
    }
    if (G.gap_count == G.gap_cap) {
        size_t ncap = G.gap_cap ? G.gap_cap * 2 : 16;
        GapRecord *ng = realloc(G.gaps, ncap * sizeof(GapRecord));
        if (!ng) { pthread_mutex_unlock(&G.gap_mu); return; }
        G.gaps = ng;
        G.gap_cap = ncap;
    }
    char *r_copy = strdup(reason);
    char *d_copy = strdup(detail);
    if (!r_copy || !d_copy) {
        free(r_copy);
        free(d_copy);
        pthread_mutex_unlock(&G.gap_mu);
        return;
    }
    G.gaps[G.gap_count].reason = r_copy;
    G.gaps[G.gap_count].detail = d_copy;
    G.gap_count += 1;
    journal_event("gap", detail, NULL);
    pthread_mutex_unlock(&G.gap_mu);
}

static void record_created_dir(const char *path) {
    if (!strset_add(&G.created_dir_set, path)) return;
    if (G.created_dir_count == G.created_dir_cap) {
        size_t ncap = G.created_dir_cap ? G.created_dir_cap * 2 : 32;
        char **nd = realloc(G.created_dirs, ncap * sizeof(char *));
        if (!nd) return;
        G.created_dirs = nd;
        G.created_dir_cap = ncap;
    }
    char *copy = strdup(path);
    if (!copy) return;
    G.created_dirs[G.created_dir_count++] = copy;
    journal_event("dir", path, NULL);
}

static size_t push_snapshot(
    const char *path,
    FileStateKind kind,
    const char *blob,
    unsigned int mode,
    const char *symlink_target,
    const struct stat *st,
    bool archive_pending
) {
    pthread_mutex_lock(&G.records_mu);
    if (G.record_count == G.record_cap) {
        size_t ncap = G.record_cap ? G.record_cap * 2 : 64;
        SnapshotRecord *nr = realloc(G.records, ncap * sizeof(SnapshotRecord));
        if (!nr) {
            pthread_mutex_unlock(&G.records_mu);
            return SIZE_MAX;
        }
        G.records = nr;
        G.record_cap = ncap;
    }
    char *path_copy = strdup(path);
    char *sym_copy = symlink_target ? strdup(symlink_target) : NULL;
    if (!path_copy || (symlink_target && !sym_copy)) {
        free(path_copy);
        free(sym_copy);
        pthread_mutex_unlock(&G.records_mu);
        return SIZE_MAX;
    }
    size_t idx = G.record_count++;
    SnapshotRecord *rec = &G.records[idx];
    memset(rec, 0, sizeof(*rec));
    rec->path = path_copy;
    rec->kind = kind;
    if (blob) memcpy(rec->blob, blob, 65);
    rec->mode = mode;
    rec->symlink_target = sym_copy;
    if (st && kind == STATE_FILE) {
        rec->has_stat = true;
        rec->dev = (uint64_t)st->st_dev;
        rec->ino = (uint64_t)st->st_ino;
        rec->size = (uint64_t)st->st_size;
        rec->mtim = st->st_mtim;
        rec->ctim = st->st_ctim;
    }
    rec->archive_pending = archive_pending;
    if (!archive_pending) journal_event(NULL, NULL, rec);
    pthread_mutex_unlock(&G.records_mu);
    return idx;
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

/* Check if path (or its nearest existing ancestor) resides on a network mount (cached by st_dev). */
static bool check_network_mount(const char *path, char *mount_hint, size_t hint_sz) {
    struct stat st;
    if (lstat(path, &st) == 0) {
        uint64_t dev = (uint64_t)st.st_dev;
        size_t slot = (size_t)(dev * 2654435761ULL) & 255U;
        if (G.netfs_cache[slot].used && G.netfs_cache[slot].dev == dev) {
            if (!G.netfs_cache[slot].is_netfs) return false;
            snprintf(mount_hint, hint_sz, "%s", G.netfs_cache[slot].mount_hint);
            return true;
        }
    }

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
    bool is_net = is_network_fs_type((unsigned long)sfs.f_type);
    struct stat cst;
    if (!is_net && lstat(cur, &cst) == 0) {
        uint64_t dev = (uint64_t)cst.st_dev;
        size_t slot = (size_t)(dev * 2654435761ULL) & 255U;
        G.netfs_cache[slot].used = true;
        G.netfs_cache[slot].dev = dev;
        G.netfs_cache[slot].is_netfs = false;
        G.netfs_cache[slot].mount_hint[0] = '\0';
        return false;
    }
    if (!is_net) return false;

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
    if (lstat(cur, &cst) == 0) {
        uint64_t dev = (uint64_t)cst.st_dev;
        size_t slot = (size_t)(dev * 2654435761ULL) & 255U;
        G.netfs_cache[slot].used = true;
        G.netfs_cache[slot].dev = dev;
        G.netfs_cache[slot].is_netfs = true;
        snprintf(G.netfs_cache[slot].mount_hint, sizeof(G.netfs_cache[slot].mount_hint), "%s", top);
    }
    snprintf(mount_hint, hint_sz, "%s", top);
    return true;
}

static bool store_file_to_pack_sync(const char *src_path, char out_hex[65]) {
    int fd = open(src_path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return false;
    uint64_t got = 0;
    bool ok = pi_pack_put_fd(&G.pack, fd, G.max_file_bytes, &got, out_hex);
    close(fd);
    return ok;
}

/* -------------------- Async Archive Worker Pool -------------------- */

static void *archive_worker_main(void *arg) {
    (void)arg;
    for (;;) {
        pthread_mutex_lock(&G.queue_mu);
        while (!G.q_head && !G.queue_stop) {
            pthread_cond_wait(&G.queue_not_empty, &G.queue_mu);
        }
        if (!G.q_head && G.queue_stop) {
            pthread_mutex_unlock(&G.queue_mu);
            break;
        }
        ArchiveTask *task = G.q_head;
        G.q_head = task->next;
        if (!G.q_head) G.q_tail = NULL;
        if (task->mem_buf) {
            G.queued_bytes = (G.queued_bytes >= task->mem_len) ? (G.queued_bytes - task->mem_len) : 0;
        }
        if (task->staging_fd >= 0) {
            if (G.queued_fds > 0) G.queued_fds -= 1;
        }
        pthread_cond_signal(&G.queue_not_full);
        pthread_mutex_unlock(&G.queue_mu);

        char digest[65];
        bool ok = false;
        if (task->mem_buf != NULL || task->staging_fd < 0) {
            ok = pi_pack_put_buffer(&G.pack, task->mem_buf ? task->mem_buf : (const uint8_t *)"", task->mem_len, digest);
            free(task->mem_buf);
        } else {
            uint64_t got = 0;
            ok = pi_pack_put_fd(&G.pack, task->staging_fd, G.max_file_bytes, &got, digest);
            close(task->staging_fd);
        }

        pthread_mutex_lock(&G.records_mu);
        SnapshotRecord *rec = &G.records[task->rec_idx];
        if (ok) {
            memcpy(rec->blob, digest, 65);
        } else {
            rec->archive_failed = true;
        }
        rec->archive_pending = false;
        pthread_mutex_unlock(&G.records_mu);
        free(task);
    }
    return NULL;
}

static void ensure_archive_pool_started(void) {
    if (G.pool_started) return;
    G.pool_started = true;
    pthread_mutex_init(&G.queue_mu, NULL);
    pthread_cond_init(&G.queue_not_empty, NULL);
    pthread_cond_init(&G.queue_not_full, NULL);
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    size_t nt = (ncpu > 0 && ncpu < 8) ? (size_t)ncpu : 8;
    if (nt < 2) nt = 2;
    G.archive_thread_count = nt;
    G.archive_threads = calloc(nt, sizeof(pthread_t));
    for (size_t i = 0; i < nt; ++i) {
        pthread_create(&G.archive_threads[i], NULL, archive_worker_main, NULL);
    }
}

static void enqueue_archive_task(size_t rec_idx, uint8_t *mem_buf, size_t mem_len, int staging_fd) {
    ensure_archive_pool_started();
    ArchiveTask *task = malloc(sizeof(ArchiveTask));
    if (!task) {
        free(mem_buf);
        if (staging_fd >= 0) close(staging_fd);
        pthread_mutex_lock(&G.records_mu);
        G.records[rec_idx].archive_failed = true;
        G.records[rec_idx].archive_pending = false;
        pthread_mutex_unlock(&G.records_mu);
        return;
    }
    task->rec_idx = rec_idx;
    task->mem_buf = mem_buf;
    task->mem_len = mem_len;
    task->staging_fd = staging_fd;
    task->next = NULL;

    pthread_mutex_lock(&G.queue_mu);
    while ((mem_buf && G.queued_bytes + mem_len > ARCHIVE_MAX_QUEUED_BYTES && G.q_head != NULL) ||
           (staging_fd >= 0 && G.queued_fds >= ARCHIVE_MAX_QUEUED_FDS)) {
        pthread_cond_wait(&G.queue_not_full, &G.queue_mu);
    }
    if (G.q_tail) G.q_tail->next = task;
    else G.q_head = task;
    G.q_tail = task;
    if (mem_buf) G.queued_bytes += mem_len;
    if (staging_fd >= 0) G.queued_fds += 1;
    pthread_cond_signal(&G.queue_not_empty);
    pthread_mutex_unlock(&G.queue_mu);
}

static void drain_archive_pool(void) {
    if (!G.pool_started) return;
    pthread_mutex_lock(&G.queue_mu);
    G.queue_stop = true;
    pthread_cond_broadcast(&G.queue_not_empty);
    pthread_mutex_unlock(&G.queue_mu);
    for (size_t i = 0; i < G.archive_thread_count; ++i) {
        pthread_join(G.archive_threads[i], NULL);
    }
    free(G.archive_threads);
    G.archive_threads = NULL;
    G.archive_thread_count = 0;
    G.pool_started = false;
    G.queue_stop = false;
    pthread_cond_destroy(&G.queue_not_empty);
    pthread_cond_destroy(&G.queue_not_full);
    pthread_mutex_destroy(&G.queue_mu);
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

    /* Tiered degradation: once soft threshold is reached, skip rebuildable artifact paths
     * instead of tripping global bulk_bypass across user source files. */
    if (!G.journal && G.soft_file_threshold > 0 && G.snapshotted_files >= G.soft_file_threshold && is_soft_ignored_path(path)) {
        strset_add(&G.seen_paths, path);
        record_gap("bulk-cap", "skipped rebuildable artifacts after soft file threshold");
        return;
    }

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
            push_snapshot(path, STATE_MISSING, NULL, 0, NULL, NULL, false);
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
        push_snapshot(path, STATE_SYMLINK, NULL, 0, target, NULL, false);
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

        if (G.journal) {
            char digest[65];
            if (store_file_to_pack_sync(path, digest)) {
                push_snapshot(path, STATE_FILE, digest, (unsigned int)(st.st_mode & 0777), NULL, &st, false);
            } else {
                record_gap("blob-failed", path);
            }
            return;
        }

        int in_fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (in_fd < 0) {
            record_gap("blob-failed", path);
            return;
        }

        if (fsz < PI_PACK_CHUNK_THRESHOLD) {
            size_t sz = (size_t)fsz;
            uint8_t *buf = sz > 0 ? malloc(sz) : NULL;
            if (sz > 0 && !buf) {
                close(in_fd);
                record_gap("blob-failed", path);
                return;
            }
            size_t got = 0;
            bool r_ok = true;
            while (got < sz) {
                ssize_t r = read(in_fd, buf + got, sz - got);
                if (r == 0) break;
                if (r < 0) {
                    if (errno == EINTR) continue;
                    r_ok = false;
                    break;
                }
                got += (size_t)r;
            }
            close(in_fd);
            if (!r_ok) {
                free(buf);
                record_gap("blob-failed", path);
                return;
            }
            size_t idx = push_snapshot(path, STATE_FILE, NULL, (unsigned int)(st.st_mode & 0777), NULL, &st, true);
            if (idx == SIZE_MAX) {
                free(buf);
                record_gap("blob-failed", path);
                return;
            }
            enqueue_archive_task(idx, buf, got, -1);
            return;
        }

        /* Large file (>= 4 MiB): copy_file_range / FICLONE into unlinked staging fd then release tracee immediately */
        G.temp_seq += 1;
        char stg[PATH_MAX];
        char sname[64];
        snprintf(sname, sizeof(sname), ".stg-%d-%llu", (int)getpid(), (unsigned long long)G.temp_seq);
        if (!pi_pack_join2(G.staging_dir, sname, stg, sizeof(stg))) {
            close(in_fd);
            record_gap("blob-failed", path);
            return;
        }
        int out_fd = open(stg, O_RDWR | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
        unlink(stg);
        if (out_fd < 0) {
            close(in_fd);
            record_gap("blob-failed", path);
            return;
        }

        bool cloned = false;
        if (!G.ficlone_unsupported) {
            struct stat out_st;
            if (fstat(out_fd, &out_st) == 0 && st.st_dev == out_st.st_dev) {
                if (ioctl(out_fd, FICLONE, in_fd) == 0) {
                    cloned = true;
                } else if (errno == EOPNOTSUPP || errno == EINVAL || errno == ENOTTY) {
                    G.ficlone_unsupported = true;
                }
            }
        }
        bool copy_ok = cloned;
        if (!cloned) {
            off_t off_in = 0, off_out = 0;
            uint64_t rem = fsz;
            copy_ok = true;
            while (rem > 0) {
                size_t step = rem > (64ULL * 1024ULL * 1024ULL) ? (64U * 1024U * 1024U) : (size_t)rem;
                ssize_t n = copy_file_range(in_fd, &off_in, out_fd, &off_out, step, 0);
                if (n < 0) {
                    if (errno == EINTR) continue;
                    if (errno == EXDEV || errno == ENOSYS || errno == EOPNOTSUPP) {
                        /* Fallback regular read/write copy */
                        uint8_t cbuf[262144];
                        if (lseek(in_fd, off_in, SEEK_SET) != off_in || lseek(out_fd, off_out, SEEK_SET) != off_out) {
                            copy_ok = false;
                            break;
                        }
                        for (;;) {
                            ssize_t r = read(in_fd, cbuf, sizeof(cbuf));
                            if (r == 0) { rem = 0; break; }
                            if (r < 0) { if (errno == EINTR) continue; copy_ok = false; break; }
                            if (!pi_pack_write_all(out_fd, cbuf, (size_t)r)) { copy_ok = false; break; }
                        }
                    } else {
                        copy_ok = false;
                    }
                    break;
                }
                if (n == 0) break;
                rem -= (uint64_t)n;
            }
        }
        close(in_fd);
        if (!copy_ok) {
            close(out_fd);
            record_gap("blob-failed", path);
            return;
        }
        size_t idx = push_snapshot(path, STATE_FILE, NULL, (unsigned int)(st.st_mode & 0777), NULL, &st, true);
        if (idx == SIZE_MAX) {
            close(out_fd);
            record_gap("blob-failed", path);
            return;
        }
        enqueue_archive_task(idx, NULL, (size_t)fsz, out_fd);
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
    return false; /* Path truncated or unterminated (>= out_sz) */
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

static bool resolve_fd_path(int notif_fd, uint64_t id, pid_t pid, int fd, char *out, size_t out_sz) {
    if (out_sz < 2) return false;
    if (!notif_still_valid(notif_fd, id)) return false;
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
    if ((size_t)n >= out_sz - 1) return false;
    out[n] = '\0';
    if (out[0] != '/') return false;
    return notif_still_valid(notif_fd, id);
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
        if (!resolve_fd_path(notif_fd, id, pid, dirfd, base, sizeof(base))) return false;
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
                strset_del(&G.seen_abs_raw, path);
            }
            return;
        }
#endif
        case __NR_unlinkat: {
            if ((a[2] & AT_REMOVEDIR) != 0) {
                if (resolve_tracee_path(notif_fd, id, pid, (int)a[0], a[1], false, path, sizeof(path))) {
                    strset_clear_prefix(&G.seen_abs_raw, path);
                }
                return; /* rmdir on empty dir */
            }
            if (resolve_tracee_path(notif_fd, id, pid, (int)a[0], a[1], false, path, sizeof(path))) {
                snapshot_path_before(path);
                strset_del(&G.seen_abs_raw, path);
            }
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
                    if (got_new) {
                        struct stat dst_st;
                        if (lstat(path2, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
                            snapshot_dir_tree_before(path2, 0);
                        } else {
                            snapshot_path_before(path2);
                        }
                    }
                }
            } else if (got_new) {
                struct stat dst_st;
                if (lstat(path2, &dst_st) == 0 && S_ISDIR(dst_st.st_mode)) {
                    snapshot_dir_tree_before(path2, 0);
                } else {
                    snapshot_path_before(path2);
                }
            }
            if (got_old) strset_clear_prefix(&G.seen_abs_raw, path);
            if (got_new) strset_clear_prefix(&G.seen_abs_raw, path2);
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
                strset_del(&G.seen_abs_raw, path);
            }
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
                strset_del(&G.seen_abs_raw, path);
            }
            return;
        }
        case __NR_truncate: {
            if (resolve_tracee_path(notif_fd, id, pid, AT_FDCWD, a[0], true, path, sizeof(path))) {
                snapshot_path_before(path);
            }
            return;
        }
        case __NR_ftruncate:
        case __NR_fchmod:
#ifdef __NR_fallocate
        case __NR_fallocate:
#endif
        {
            if (resolve_fd_path(notif_fd, id, pid, (int)a[0], path, sizeof(path))) {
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
#ifdef __NR_fallocate
        __NR_fallocate,
#endif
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

typedef struct {
    bool has_after;
    bool skipped;
    FileStateKind kind;
    char blob[65];
    unsigned int mode;
    char *symlink_target;
} AfterResult;

typedef struct {
    AfterResult *results;
    size_t count;
    size_t next_idx;
    struct timespec now;
    pthread_mutex_t mu;
} AfterWork;

static void *after_worker_main(void *arg) {
    AfterWork *w = (AfterWork *)arg;
    for (;;) {
        pthread_mutex_lock(&w->mu);
        size_t i = w->next_idx++;
        pthread_mutex_unlock(&w->mu);
        if (i >= w->count) break;

        const SnapshotRecord *r = &G.records[i];
        AfterResult *ar = &w->results[i];
        ar->has_after = true;

        struct stat ast;
        if (lstat(r->path, &ast) != 0) {
            if (errno == ENOENT || errno == ENOTDIR) {
                ar->kind = STATE_MISSING;
            } else {
                ar->skipped = true;
            }
            continue;
        }
        if (S_ISLNK(ast.st_mode)) {
            char atgt[PATH_MAX];
            ssize_t an = readlink(r->path, atgt, sizeof(atgt) - 1);
            if (an >= 0) {
                atgt[an] = '\0';
                ar->kind = STATE_SYMLINK;
                ar->symlink_target = strdup(atgt);
            } else {
                ar->skipped = true;
            }
            continue;
        }
        if (S_ISREG(ast.st_mode)) {
            uint64_t afsz = (uint64_t)ast.st_size;
            if (G.max_file_bytes > 0 && afsz > G.max_file_bytes) {
                const char *abase = strrchr(r->path, '/');
                abase = abase ? abase + 1 : r->path;
                char aszbuf[64];
                format_size_limit(G.max_file_bytes, aszbuf, sizeof(aszbuf));
                char adetail[PATH_MAX + 64];
                snprintf(adetail, sizeof(adetail), "large file >%s (%s)", aszbuf, abase);
                record_gap("large-file", adetail);
                ar->skipped = true;
                continue;
            }
            /* Fast stat match: skip re-reading files untouched since before-snapshot (outside 2s racy window). */
            if (r->kind == STATE_FILE && r->has_stat && !r->archive_failed && r->blob[0] != '\0' &&
                r->dev == (uint64_t)ast.st_dev && r->ino == (uint64_t)ast.st_ino && r->size == afsz &&
                r->mtim.tv_sec == ast.st_mtim.tv_sec && r->mtim.tv_nsec == ast.st_mtim.tv_nsec &&
                r->ctim.tv_sec == ast.st_ctim.tv_sec && r->ctim.tv_nsec == ast.st_ctim.tv_nsec &&
                (w->now.tv_sec - ast.st_mtim.tv_sec) >= 2) {
                ar->kind = STATE_FILE;
                memcpy(ar->blob, r->blob, 65);
                ar->mode = (unsigned int)(ast.st_mode & 0777);
                continue;
            }
            if (store_file_to_pack_sync(r->path, ar->blob)) {
                ar->kind = STATE_FILE;
                ar->mode = (unsigned int)(ast.st_mode & 0777);
            } else {
                ar->skipped = true;
            }
            continue;
        }
        ar->skipped = true;
    }
    return NULL;
}

static bool write_report(void) {
    drain_archive_pool();
    if (!G.report_path) return true;

    AfterResult *afters = NULL;
    if ((!g_got_signal || G.journal) && G.record_count > 0) {
        afters = calloc(G.record_count, sizeof(AfterResult));
        if (afters) {
            AfterWork w = { .results = afters, .count = G.record_count, .next_idx = 0 };
            clock_gettime(CLOCK_REALTIME, &w.now);
            pthread_mutex_init(&w.mu, NULL);
            long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
            size_t nt = (ncpu > 0 && ncpu < 8) ? (size_t)ncpu : 8;
            if (G.record_count < nt) nt = G.record_count;
            if (nt <= 1) {
                after_worker_main(&w);
            } else {
                pthread_t *th = calloc(nt, sizeof(pthread_t));
                for (size_t t = 0; t < nt; ++t) pthread_create(&th[t], NULL, after_worker_main, &w);
                for (size_t t = 0; t < nt; ++t) pthread_join(th[t], NULL);
                free(th);
            }
            pthread_mutex_destroy(&w.mu);
        }
    }

    char tmp[PATH_MAX];
    snprintf(tmp, sizeof(tmp), "%s.tmp.%d", G.report_path, (int)getpid());
    int fd = open(tmp, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0600);
    if (fd < 0) { free(afters); return false; }
    FILE *fp = fdopen(fd, "w");
    if (!fp) { close(fd); unlink(tmp); free(afters); return false; }

    fputs("{\"version\":1,\"entries\":[", fp);
    bool first_emitted = true;
    for (size_t i = 0; i < G.record_count; ++i) {
        const SnapshotRecord *r = &G.records[i];
        if (r->kind == STATE_FILE && (r->archive_failed || r->blob[0] == '\0')) {
            record_gap("blob-failed", r->path);
            if (afters) free(afters[i].symlink_target);
            continue;
        }
        if (!first_emitted) fputc(',', fp);
        first_emitted = false;
        fputc('{', fp);
        write_before(fp, r);
        if (afters && afters[i].has_after) {
            AfterResult *ar = &afters[i];
            if (ar->skipped) {
                fputs(",\"afterSkipped\":true", fp);
            } else if (ar->kind == STATE_MISSING) {
                fputs(",\"after\":{\"kind\":\"missing\"}", fp);
            } else if (ar->kind == STATE_SYMLINK) {
                fputs(",\"after\":{\"kind\":\"symlink\",\"target\":", fp);
                write_json_str(fp, ar->symlink_target ? ar->symlink_target : "");
                fputs("}", fp);
            } else {
                fprintf(fp, ",\"after\":{\"kind\":\"file\",\"blob\":\"%s\",\"mode\":%u}", ar->blob, ar->mode);
            }
            free(ar->symlink_target);
        }
        fputc('}', fp);
    }
    free(afters);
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
    pid_t *slots;
    size_t cap;
    size_t count;
} PidList;

static bool pidlist_grow(PidList *list) {
    size_t ncap = list->cap ? list->cap * 2 : 64;
    pid_t *ns = calloc(ncap, sizeof(pid_t));
    if (!ns) return false;
    for (size_t i = 0; i < list->cap; ++i) {
        pid_t v = list->slots[i];
        if (v <= 0) continue;
        size_t idx = ((uint64_t)(uint32_t)v * 2654435761ULL) & (ncap - 1);
        while (ns[idx] > 0) idx = (idx + 1) & (ncap - 1);
        ns[idx] = v;
    }
    free(list->slots);
    list->slots = ns;
    list->cap = ncap;
    return true;
}

static bool pidlist_add(PidList *list, pid_t tid) {
    if (tid <= 0) return false;
    if (!list->slots || (list->count + 1) * 10 >= list->cap * 7) {
        if (!pidlist_grow(list)) return false;
    }
    size_t idx = ((uint64_t)(uint32_t)tid * 2654435761ULL) & (list->cap - 1);
    while (list->slots[idx] > 0) {
        if (list->slots[idx] == tid) return false;
        idx = (idx + 1) & (list->cap - 1);
    }
    list->slots[idx] = tid;
    list->count += 1;
    return true;
}

static void pidlist_remove(PidList *list, pid_t tid) {
    if (tid <= 0 || !list->slots || list->cap == 0) return;
    size_t idx = ((uint64_t)(uint32_t)tid * 2654435761ULL) & (list->cap - 1);
    while (list->slots[idx] > 0) {
        if (list->slots[idx] == tid) {
            list->slots[idx] = 0;
            list->count -= 1;
            size_t hole = idx;
            size_t cur = (idx + 1) & (list->cap - 1);
            while (list->slots[cur] > 0) {
                size_t ideal = ((uint64_t)(uint32_t)list->slots[cur] * 2654435761ULL) & (list->cap - 1);
                if ((cur > hole && (ideal <= hole || ideal > cur)) ||
                    (cur < hole && (ideal <= hole && ideal > cur))) {
                    list->slots[hole] = list->slots[cur];
                    list->slots[cur] = 0;
                    hole = cur;
                }
                cur = (cur + 1) & (list->cap - 1);
            }
            return;
        }
        idx = (idx + 1) & (list->cap - 1);
    }
}

static void pidlist_signal_all(const PidList *list, int sig) {
    if (!list->slots) return;
    for (size_t i = 0; i < list->cap; ++i) {
        if (list->slots[i] > 0) kill(list->slots[i], sig);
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

    PidList seen_tids = {0};
    pidlist_add(&seen_tids, pid);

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
            pidlist_remove(&seen_tids, tid);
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
            if (pidlist_add(&seen_tids, tid)) {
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
    free(live_tids.slots);
    free(seen_tids.slots);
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
    G.max_file_bytes = 256ULL * 1024ULL * 1024ULL;
    G.max_files = 50000ULL;
    G.max_bytes = 2ULL * 1024ULL * 1024ULL * 1024ULL;
    G.soft_file_threshold = 5000ULL;
    pthread_mutex_init(&G.records_mu, NULL);
    pthread_mutex_init(&G.gap_mu, NULL);

    /* Default system ignores */
    add_ignore("/proc");
    add_ignore("/sys");
    add_ignore("/dev");
    add_ignore("/run");

    bool use_default_soft_ignore = true;
    bool daemon_mode = false;
    bool pack_op_mode = false;
    const char *sock_path = NULL;
    int idle_sec = 600;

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
        } else if (strcmp(argv[i], "--daemon") == 0) {
            daemon_mode = true;
        } else if (strcmp(argv[i], "--pack-op") == 0) {
            pack_op_mode = true;
        } else if (strcmp(argv[i], "--sock") == 0 && i + 1 < argc) {
            sock_path = argv[++i];
        } else if (strcmp(argv[i], "--idle-sec") == 0 && i + 1 < argc) {
            idle_sec = atoi(argv[++i]);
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
        } else if (strcmp(argv[i], "--soft-file-threshold") == 0 && i + 1 < argc) {
            G.soft_file_threshold = strtoull(argv[++i], NULL, 10);
        } else if (strcmp(argv[i], "--soft-ignore-dir") == 0 && i + 1 < argc) {
            add_soft_ignore(argv[++i]);
        } else if (strcmp(argv[i], "--no-default-soft-ignore") == 0) {
            use_default_soft_ignore = false;
        } else if (strcmp(argv[i], "--ignore") == 0 && i + 1 < argc) {
            add_ignore(argv[++i]);
        } else if (strcmp(argv[i], "--drop-uid") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            if (!val[0] || val[0] < '0' || val[0] > '9') { fprintf(stderr, "Invalid --drop-uid\n"); return 2; }
            errno = 0;
            char *end = NULL;
            unsigned long u = strtoul(val, &end, 10);
            if (errno != 0 || !end || *end != '\0' || u > (unsigned long)UINT32_MAX) {
                fprintf(stderr, "Invalid --drop-uid\n");
                return 2;
            }
            G.drop_uid = (uid_t)u;
            G.has_drop_id = true;
        } else if (strcmp(argv[i], "--drop-gid") == 0 && i + 1 < argc) {
            const char *val = argv[++i];
            if (!val[0] || val[0] < '0' || val[0] > '9') { fprintf(stderr, "Invalid --drop-gid\n"); return 2; }
            errno = 0;
            char *end = NULL;
            unsigned long g = strtoul(val, &end, 10);
            if (errno != 0 || !end || *end != '\0' || g > (unsigned long)UINT32_MAX) {
                fprintf(stderr, "Invalid --drop-gid\n");
                return 2;
            }
            G.drop_gid = (gid_t)g;
            has_drop_gid = true;
        }
    }
    if (G.has_drop_id && !has_drop_gid) {
        struct passwd *pw = getpwuid(G.drop_uid);
        if (!pw) {
            fprintf(stderr, "Cannot resolve gid for --drop-uid %u without --drop-gid\n", (unsigned)G.drop_uid);
            return 2;
        }
        G.drop_gid = pw->pw_gid;
    }

    if (probe_only) return run_probe(backend_pref);
    if (daemon_mode) return pi_run_daemon_server(G.blob_root, sock_path, idle_sec);
    if (pack_op_mode) {
        if (!G.blob_root) return 2;
        return pi_run_pack_op_cli(G.blob_root);
    }

    if (use_default_soft_ignore) {
        add_soft_ignore("node_modules");
        add_soft_ignore("target");
        add_soft_ignore(".venv");
        add_soft_ignore("__pycache__");
        add_soft_ignore(".next");
        add_soft_ignore(".nuxt");
    }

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
    if (!pi_pack_store_init(&G.pack, G.blob_root, G.has_drop_id, G.drop_uid, G.drop_gid)) {
        fprintf(stderr, "Failed to initialize PackStore at %s\n", G.blob_root);
        return 125;
    }
    if (!pi_pack_join2(G.pack.packs_dir, ".staging", G.staging_dir, sizeof(G.staging_dir))) return 125;
    mkdir_p(G.staging_dir, 0700);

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
    int exit_rc;
    if (use_trace) {
        exit_rc = run_trace_backend(cmd_idx, argv);
        pi_pack_store_close(&G.pack);
        return exit_rc;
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
    if (!req || !resp) {
        free(req);
        free(resp);
        kill(pid, SIGKILL);
        close(notif_fd);
        if (sig_fd >= 0) close(sig_fd);
        waitpid(pid, NULL, 0);
        return 125;
    }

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
                while (ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp) < 0) {
                    if (errno == EINTR) continue;
                    break;
                }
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
    pi_pack_store_close(&G.pack);

    if (WIFEXITED(child_status)) return WEXITSTATUS(child_status);
    if (WIFSIGNALED(child_status)) return 128 + WTERMSIG(child_status);
    return 1;
}
