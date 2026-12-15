/*
 * Persistent UDS Helper Daemon & --pack-op CLI engine for pi-rollback.
 * Implements 8-thread parallel capture_batch, preflight_and_restore, store_blob,
 * read_blob, verify_blob, gc_compact, and Linux inotify watch_register/watch_drain.
 */
#ifndef PI_RB_DAEMON_H
#define PI_RB_DAEMON_H

#include "pi-rb-pack.h"

#include <ctype.h>
#include <poll.h>
#include <signal.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/un.h>

/* -------------------- Dynamic String Buffer -------------------- */

typedef struct {
    char *data;
    size_t len;
    size_t cap;
} PiSBuf;

static void pi_sbuf_init(PiSBuf *b, size_t cap) {
    b->cap = cap < 256 ? 256 : cap;
    b->len = 0;
    b->data = malloc(b->cap);
    if (b->data) b->data[0] = '\0';
}

static void pi_sbuf_free(PiSBuf *b) {
    free(b->data);
    b->data = NULL;
    b->len = 0;
    b->cap = 0;
}

static bool pi_sbuf_ensure(PiSBuf *b, size_t add) {
    if (!b->data) return false;
    if (b->len + add + 1 <= b->cap) return true;
    size_t ncap = b->cap * 2;
    while (ncap < b->len + add + 1) ncap *= 2;
    char *p = realloc(b->data, ncap);
    if (!p) return false;
    b->data = p;
    b->cap = ncap;
    return true;
}

static void pi_sbuf_append(PiSBuf *b, const char *s, size_t n) {
    if (!pi_sbuf_ensure(b, n)) return;
    memcpy(b->data + b->len, s, n);
    b->len += n;
    b->data[b->len] = '\0';
}

static void pi_sbuf_adds(PiSBuf *b, const char *s) {
    pi_sbuf_append(b, s, strlen(s));
}

static void pi_sbuf_addc(PiSBuf *b, char c) {
    pi_sbuf_append(b, &c, 1);
}

static void pi_sbuf_json_str(PiSBuf *b, const char *s) {
    pi_sbuf_addc(b, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        switch (*p) {
            case '"':  pi_sbuf_adds(b, "\\\""); break;
            case '\\': pi_sbuf_adds(b, "\\\\"); break;
            case '\b': pi_sbuf_adds(b, "\\b"); break;
            case '\f': pi_sbuf_adds(b, "\\f"); break;
            case '\n': pi_sbuf_adds(b, "\\n"); break;
            case '\r': pi_sbuf_adds(b, "\\r"); break;
            case '\t': pi_sbuf_adds(b, "\\t"); break;
            default:
                if (*p < 0x20) {
                    char esc[8];
                    snprintf(esc, sizeof(esc), "\\u%04x", *p);
                    pi_sbuf_adds(b, esc);
                } else {
                    pi_sbuf_addc(b, (char)*p);
                }
        }
    }
    pi_sbuf_addc(b, '"');
}

/* -------------------- Base64 Encode / Decode -------------------- */

static const char PI_B64_ENC[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

static void pi_sbuf_b64(PiSBuf *b, const uint8_t *src, size_t len) {
    size_t out_len = ((len + 2) / 3) * 4;
    if (!pi_sbuf_ensure(b, out_len + 2)) return;
    pi_sbuf_addc(b, '"');
    size_t i = 0;
    while (i < len) {
        uint32_t a = src[i++];
        uint32_t b1 = i < len ? src[i++] : 0;
        uint32_t c = i < len ? src[i++] : 0;
        uint32_t triple = (a << 16) | (b1 << 8) | c;
        pi_sbuf_addc(b, PI_B64_ENC[(triple >> 18) & 0x3F]);
        pi_sbuf_addc(b, PI_B64_ENC[(triple >> 12) & 0x3F]);
        pi_sbuf_addc(b, (i - 1 > len && (len % 3) == 1) ? '=' : PI_B64_ENC[(triple >> 6) & 0x3F]);
        pi_sbuf_addc(b, (i > len && (len % 3) != 0) ? '=' : PI_B64_ENC[triple & 0x3F]);
    }
    /* Fix exact padding */
    size_t rem = len % 3;
    if (rem == 1) {
        b->data[b->len - 2] = '=';
        b->data[b->len - 1] = '=';
    } else if (rem == 2) {
        b->data[b->len - 1] = '=';
    }
    pi_sbuf_addc(b, '"');
}

static int pi_b64_val(unsigned char c) {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+') return 62;
    if (c == '/') return 63;
    return -1;
}

static bool pi_b64_decode(const char *s, size_t slen, uint8_t **out, size_t *out_len) {
    if (slen == 0) {
        *out = malloc(1);
        *out_len = 0;
        return *out != NULL;
    }
    if (slen % 4 != 0) return false;
    size_t cap = (slen / 4) * 3;
    if (s[slen - 1] == '=') cap--;
    if (slen >= 2 && s[slen - 2] == '=') cap--;
    uint8_t *buf = malloc(cap + 1);
    if (!buf) return false;
    size_t j = 0;
    for (size_t i = 0; i < slen; i += 4) {
        int a = pi_b64_val((unsigned char)s[i]);
        int b = pi_b64_val((unsigned char)s[i + 1]);
        int c = (s[i + 2] == '=') ? 0 : pi_b64_val((unsigned char)s[i + 2]);
        int d = (s[i + 3] == '=') ? 0 : pi_b64_val((unsigned char)s[i + 3]);
        if (a < 0 || b < 0 || c < 0 || d < 0) { free(buf); return false; }
        uint32_t triple = ((uint32_t)a << 18) | ((uint32_t)b << 12) | ((uint32_t)c << 6) | (uint32_t)d;
        if (j < cap) buf[j++] = (uint8_t)((triple >> 16) & 0xFF);
        if (s[i + 2] != '=' && j < cap) buf[j++] = (uint8_t)((triple >> 8) & 0xFF);
        if (s[i + 3] != '=' && j < cap) buf[j++] = (uint8_t)(triple & 0xFF);
    }
    *out = buf;
    *out_len = j;
    return true;
}

/* -------------------- Minimal Recursive-Descent JSON Parser -------------------- */

typedef enum {
    PJ_NULL = 0,
    PJ_BOOL,
    PJ_NUM,
    PJ_STR,
    PJ_ARR,
    PJ_OBJ
} PiJsonType;

typedef struct PiJsonVal PiJsonVal;

struct PiJsonVal {
    PiJsonType type;
    bool bval;
    int64_t ival;
    double dval;
    char *sval;
    size_t slen;
    PiJsonVal *items;
    char **keys;
    size_t count;
};

static void pi_json_free(PiJsonVal *v) {
    if (!v) return;
    if (v->type == PJ_STR) {
        free(v->sval);
    } else if (v->type == PJ_ARR) {
        for (size_t i = 0; i < v->count; ++i) pi_json_free(&v->items[i]);
        free(v->items);
    } else if (v->type == PJ_OBJ) {
        for (size_t i = 0; i < v->count; ++i) {
            free(v->keys[i]);
            pi_json_free(&v->items[i]);
        }
        free(v->keys);
        free(v->items);
    }
    memset(v, 0, sizeof(*v));
}

static void pi_json_skip_ws(const char **p) {
    while (**p && (**p == ' ' || **p == '\t' || **p == '\n' || **p == '\r')) (*p)++;
}

static bool pi_json_parse_str(const char **p, char **out, size_t *out_len) {
    if (**p != '"') return false;
    (*p)++;
    PiSBuf sb;
    pi_sbuf_init(&sb, 64);
    while (**p && **p != '"') {
        unsigned char c = (unsigned char)**p;
        if (c == '\\') {
            (*p)++;
            char e = **p;
            if (!e) { pi_sbuf_free(&sb); return false; }
            (*p)++;
            switch (e) {
                case '"': pi_sbuf_addc(&sb, '"'); break;
                case '\\': pi_sbuf_addc(&sb, '\\'); break;
                case '/': pi_sbuf_addc(&sb, '/'); break;
                case 'b': pi_sbuf_addc(&sb, '\b'); break;
                case 'f': pi_sbuf_addc(&sb, '\f'); break;
                case 'n': pi_sbuf_addc(&sb, '\n'); break;
                case 'r': pi_sbuf_addc(&sb, '\r'); break;
                case 't': pi_sbuf_addc(&sb, '\t'); break;
                case 'u': {
                    unsigned int cp = 0;
                    for (int k = 0; k < 4; ++k) {
                        char hc = **p;
                        if (!isxdigit((unsigned char)hc)) { pi_sbuf_free(&sb); return false; }
                        cp <<= 4;
                        if (hc >= '0' && hc <= '9') cp |= (unsigned)(hc - '0');
                        else if (hc >= 'a' && hc <= 'f') cp |= (unsigned)(hc - 'a' + 10);
                        else cp |= (unsigned)(hc - 'A' + 10);
                        (*p)++;
                    }
                    if (cp < 0x80) {
                        pi_sbuf_addc(&sb, (char)cp);
                    } else if (cp < 0x800) {
                        pi_sbuf_addc(&sb, (char)(0xC0 | (cp >> 6)));
                        pi_sbuf_addc(&sb, (char)(0x80 | (cp & 0x3F)));
                    } else {
                        pi_sbuf_addc(&sb, (char)(0xE0 | (cp >> 12)));
                        pi_sbuf_addc(&sb, (char)(0x80 | ((cp >> 6) & 0x3F)));
                        pi_sbuf_addc(&sb, (char)(0x80 | (cp & 0x3F)));
                    }
                    break;
                }
                default: pi_sbuf_free(&sb); return false;
            }
        } else {
            pi_sbuf_addc(&sb, (char)c);
            (*p)++;
        }
    }
    if (**p != '"') { pi_sbuf_free(&sb); return false; }
    (*p)++;
    *out = sb.data;
    if (out_len) *out_len = sb.len;
    return true;
}

static bool pi_json_parse_val(const char **p, PiJsonVal *out, int depth) {
    if (depth > 32) return false;
    memset(out, 0, sizeof(*out));
    pi_json_skip_ws(p);
    char c = **p;
    if (!c) return false;

    if (c == 'n' && strncmp(*p, "null", 4) == 0) {
        out->type = PJ_NULL;
        *p += 4;
        return true;
    }
    if (c == 't' && strncmp(*p, "true", 4) == 0) {
        out->type = PJ_BOOL;
        out->bval = true;
        *p += 4;
        return true;
    }
    if (c == 'f' && strncmp(*p, "false", 5) == 0) {
        out->type = PJ_BOOL;
        out->bval = false;
        *p += 5;
        return true;
    }
    if (c == '"') {
        out->type = PJ_STR;
        return pi_json_parse_str(p, &out->sval, &out->slen);
    }
    if (c == '-' || (c >= '0' && c <= '9')) {
        out->type = PJ_NUM;
        char *end1 = NULL;
        out->dval = strtod(*p, &end1);
        out->ival = (int64_t)strtoll(*p, NULL, 10);
        if (end1 == *p) return false;
        *p = end1;
        return true;
    }
    if (c == '[') {
        (*p)++;
        out->type = PJ_ARR;
        size_t cap = 0;
        pi_json_skip_ws(p);
        if (**p == ']') { (*p)++; return true; }
        for (;;) {
            if (out->count == cap) {
                cap = cap ? cap * 2 : 16;
                PiJsonVal *ni = realloc(out->items, cap * sizeof(PiJsonVal));
                if (!ni) { pi_json_free(out); return false; }
                out->items = ni;
            }
            if (!pi_json_parse_val(p, &out->items[out->count], depth + 1)) {
                pi_json_free(out);
                return false;
            }
            out->count += 1;
            pi_json_skip_ws(p);
            if (**p == ',') { (*p)++; continue; }
            if (**p == ']') { (*p)++; return true; }
            pi_json_free(out);
            return false;
        }
    }
    if (c == '{') {
        (*p)++;
        out->type = PJ_OBJ;
        size_t cap = 0;
        pi_json_skip_ws(p);
        if (**p == '}') { (*p)++; return true; }
        for (;;) {
            pi_json_skip_ws(p);
            char *k = NULL;
            if (!pi_json_parse_str(p, &k, NULL)) { pi_json_free(out); return false; }
            pi_json_skip_ws(p);
            if (**p != ':') { free(k); pi_json_free(out); return false; }
            (*p)++;
            if (out->count == cap) {
                cap = cap ? cap * 2 : 8;
                char **nk = realloc(out->keys, cap * sizeof(char *));
                PiJsonVal *ni = realloc(out->items, cap * sizeof(PiJsonVal));
                if (!nk || !ni) {
                    if (nk) out->keys = nk;
                    if (ni) out->items = ni;
                    free(k);
                    pi_json_free(out);
                    return false;
                }
                out->keys = nk;
                out->items = ni;
            }
            if (!pi_json_parse_val(p, &out->items[out->count], depth + 1)) {
                free(k);
                pi_json_free(out);
                return false;
            }
            out->keys[out->count] = k;
            out->count += 1;
            pi_json_skip_ws(p);
            if (**p == ',') { (*p)++; continue; }
            if (**p == '}') { (*p)++; return true; }
            pi_json_free(out);
            return false;
        }
    }
    return false;
}

static const PiJsonVal *pi_json_get(const PiJsonVal *obj, const char *key) {
    if (!obj || obj->type != PJ_OBJ) return NULL;
    for (size_t i = 0; i < obj->count; ++i) {
        if (strcmp(obj->keys[i], key) == 0) return &obj->items[i];
    }
    return NULL;
}

static const char *pi_json_get_str(const PiJsonVal *obj, const char *key) {
    const PiJsonVal *v = pi_json_get(obj, key);
    return (v && v->type == PJ_STR) ? v->sval : NULL;
}

/* -------------------- Daemon State & Inotify Watch Tracker -------------------- */

typedef struct {
    char **keys;
    size_t cap;
    size_t len;
} PiDaemonStrSet;

static uint64_t pi_dset_hash(const char *s) {
    uint64_t h = 14695981039346656037ULL;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        h ^= *p;
        h *= 1099511628211ULL;
    }
    return h;
}

static bool pi_dset_init(PiDaemonStrSet *set, size_t cap) {
    size_t p2 = 64;
    while (p2 < cap) p2 *= 2;
    set->keys = calloc(p2, sizeof(char *));
    if (!set->keys) { set->cap = 0; set->len = 0; return false; }
    set->cap = p2;
    set->len = 0;
    return true;
}

static void pi_dset_free(PiDaemonStrSet *set) {
    if (set->keys) {
        for (size_t i = 0; i < set->cap; ++i) free(set->keys[i]);
        free(set->keys);
    }
    set->keys = NULL;
    set->cap = 0;
    set->len = 0;
}

static void pi_dset_clear(PiDaemonStrSet *set) {
    if (set->keys) {
        for (size_t i = 0; i < set->cap; ++i) {
            if (set->keys[i]) {
                free(set->keys[i]);
                set->keys[i] = NULL;
            }
        }
    }
    set->len = 0;
}

static bool pi_dset_grow(PiDaemonStrSet *set) {
    size_t ncap = set->cap ? set->cap * 2 : 64;
    char **nkeys = calloc(ncap, sizeof(char *));
    if (!nkeys) return false;
    for (size_t i = 0; i < set->cap; ++i) {
        if (!set->keys[i]) continue;
        size_t idx = (size_t)(pi_dset_hash(set->keys[i]) & (ncap - 1));
        while (nkeys[idx]) idx = (idx + 1) & (ncap - 1);
        nkeys[idx] = set->keys[i];
    }
    free(set->keys);
    set->keys = nkeys;
    set->cap = ncap;
    return true;
}

static bool pi_dset_has(const PiDaemonStrSet *set, const char *s) {
    if (!set->keys || set->cap == 0) return false;
    size_t idx = (size_t)(pi_dset_hash(s) & (set->cap - 1));
    while (set->keys[idx]) {
        if (strcmp(set->keys[idx], s) == 0) return true;
        idx = (idx + 1) & (set->cap - 1);
    }
    return false;
}

static bool pi_dset_add(PiDaemonStrSet *set, const char *s) {
    if (!set->keys && !pi_dset_init(set, 64)) return false;
    if ((set->len + 1) * 10 >= set->cap * 7) {
        if (!pi_dset_grow(set)) return false;
    }
    size_t idx = (size_t)(pi_dset_hash(s) & (set->cap - 1));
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

typedef struct {
    char *session;
    PiDaemonStrSet watched;
    PiDaemonStrSet dirty;
    bool overflow;
} PiWatchSession;

typedef struct {
    int wd;
    char *dir;
} PiWatchDir;

typedef struct {
    PiPackStore pack;
    int inotify_fd;
    pthread_mutex_t watch_mu;
    PiWatchDir *dirs;
    size_t dir_count;
    size_t dir_cap;
    PiWatchSession *sessions;
    size_t session_count;
    size_t session_cap;
    uint64_t tmp_seq;
    bool shutdown_requested;
} PiDaemonCtx;

static PiWatchSession *pi_watch_find_session(PiDaemonCtx *ctx, const char *session_id) {
    for (size_t i = 0; i < ctx->session_count; ++i) {
        if (strcmp(ctx->sessions[i].session, session_id) == 0) return &ctx->sessions[i];
    }
    return NULL;
}

static PiWatchSession *pi_watch_find_or_add_session(PiDaemonCtx *ctx, const char *session_id) {
    PiWatchSession *existing = pi_watch_find_session(ctx, session_id);
    if (existing) return existing;
    if (ctx->session_count == ctx->session_cap) {
        size_t ncap = ctx->session_cap ? ctx->session_cap * 2 : 8;
        PiWatchSession *ns = realloc(ctx->sessions, ncap * sizeof(PiWatchSession));
        if (!ns) return NULL;
        ctx->sessions = ns;
        ctx->session_cap = ncap;
    }
    char *copy = strdup(session_id);
    if (!copy) return NULL;
    PiWatchSession *s = &ctx->sessions[ctx->session_count++];
    memset(s, 0, sizeof(*s));
    s->session = copy;
    pi_dset_init(&s->watched, 64);
    pi_dset_init(&s->dirty, 32);
    return s;
}

static void pi_watch_add_dir(PiDaemonCtx *ctx, const char *dir) {
    if (ctx->inotify_fd < 0) return;
    for (size_t i = 0; i < ctx->dir_count; ++i) {
        if (strcmp(ctx->dirs[i].dir, dir) == 0) return;
    }
    uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ATTRIB | IN_ONLYDIR;
    int wd = inotify_add_watch(ctx->inotify_fd, dir, mask);
    if (wd < 0) return;
    /* Check if kernel returned an existing wd (e.g. symlink alias) */
    for (size_t i = 0; i < ctx->dir_count; ++i) {
        if (ctx->dirs[i].wd == wd) return;
    }
    if (ctx->dir_count == ctx->dir_cap) {
        size_t ncap = ctx->dir_cap ? ctx->dir_cap * 2 : 64;
        PiWatchDir *nd = realloc(ctx->dirs, ncap * sizeof(PiWatchDir));
        if (!nd) return;
        ctx->dirs = nd;
        ctx->dir_cap = ncap;
    }
    char *copy = strdup(dir);
    if (!copy) return;
    ctx->dirs[ctx->dir_count].wd = wd;
    ctx->dirs[ctx->dir_count].dir = copy;
    ctx->dir_count += 1;
}

static void pi_watch_remove_wd(PiDaemonCtx *ctx, int wd) {
    for (size_t i = 0; i < ctx->dir_count; ++i) {
        if (ctx->dirs[i].wd == wd) {
            free(ctx->dirs[i].dir);
            if (i + 1 < ctx->dir_count) {
                ctx->dirs[i] = ctx->dirs[ctx->dir_count - 1];
            }
            ctx->dir_count -= 1;
            return;
        }
    }
}

static const char *pi_watch_dir_by_wd(const PiDaemonCtx *ctx, int wd) {
    for (size_t i = 0; i < ctx->dir_count; ++i) {
        if (ctx->dirs[i].wd == wd) return ctx->dirs[i].dir;
    }
    return NULL;
}

static void pi_daemon_process_inotify(PiDaemonCtx *ctx) {
    if (ctx->inotify_fd < 0) return;
    uint8_t buf[32768] __attribute__((aligned(__alignof__(struct inotify_event))));
    pthread_mutex_lock(&ctx->watch_mu);
    for (;;) {
        ssize_t n = read(ctx->inotify_fd, buf, sizeof(buf));
        if (n <= 0) break;
        ssize_t off = 0;
        while (off < n) {
            const struct inotify_event *ev = (const struct inotify_event *)(buf + off);
            if (ev->mask & (IN_Q_OVERFLOW | IN_IGNORED)) {
                if (ev->mask & IN_IGNORED) {
                    pi_watch_remove_wd(ctx, ev->wd);
                }
                for (size_t si = 0; si < ctx->session_count; ++si) {
                    ctx->sessions[si].overflow = true;
                }
            } else {
                const char *dir = pi_watch_dir_by_wd(ctx, ev->wd);
                if (dir) {
                    if (ev->len > 0 && ev->name[0]) {
                        char full[PATH_MAX];
                        if (pi_pack_join2(strcmp(dir, "/") == 0 ? "" : dir, ev->name, full, sizeof(full))) {
                            for (size_t si = 0; si < ctx->session_count; ++si) {
                                PiWatchSession *s = &ctx->sessions[si];
                                if (pi_dset_has(&s->watched, full)) {
                                    pi_dset_add(&s->dirty, full);
                                }
                            }
                        }
                    } else if (ev->mask & (IN_DELETE_SELF | IN_MOVE_SELF)) {
                        size_t dlen = strlen(dir);
                        for (size_t si = 0; si < ctx->session_count; ++si) {
                            PiWatchSession *s = &ctx->sessions[si];
                            if (!s->watched.keys) continue;
                            for (size_t wi = 0; wi < s->watched.cap; ++wi) {
                                const char *wp = s->watched.keys[wi];
                                if (!wp) continue;
                                if (strncmp(wp, dir, dlen) == 0 && (wp[dlen] == '/' || wp[dlen] == '\0')) {
                                    pi_dset_add(&s->dirty, wp);
                                }
                            }
                        }
                    }
                }
            }
            off += (ssize_t)(sizeof(struct inotify_event) + ev->len);
        }
    }
    pthread_mutex_unlock(&ctx->watch_mu);
}

/* -------------------- Parallel Capture & Restore Workers -------------------- */

typedef enum {
    P_ST_MISSING = 0,
    P_ST_FILE = 1,
    P_ST_SYMLINK = 2
} PiFileKind;

typedef struct {
    const char *path;
    PiFileKind kind;
    char blob[65];
    unsigned int mode;
    char *symlink_target;
    uint64_t dev;
    uint64_t ino;
    uint64_t size;
    double mtime_ms;
    double ctime_ms;
    bool ok;
    char error[256];
} PiCapResult;

typedef struct {
    PiDaemonCtx *ctx;
    const char **paths;
    PiCapResult *results;
    size_t count;
    size_t next_idx;
    uint64_t max_file_bytes;
    pthread_mutex_t mu;
} PiCapBatchWork;

static void pi_capture_single_to_pack(PiPackStore *pack, const char *path, uint64_t max_file_bytes, PiCapResult *res) {
    memset(res, 0, sizeof(*res));
    res->path = path;
    struct stat st;
    if (lstat(path, &st) != 0) {
        if (errno == ENOENT || errno == ENOTDIR) {
            res->kind = P_ST_MISSING;
            res->ok = true;
            return;
        }
        snprintf(res->error, sizeof(res->error), "lstat failed: %s", strerror(errno));
        return;
    }
    if (S_ISLNK(st.st_mode)) {
        char tgt[PATH_MAX];
        ssize_t n = readlink(path, tgt, sizeof(tgt) - 1);
        if (n < 0) {
            snprintf(res->error, sizeof(res->error), "readlink failed: %s", strerror(errno));
            return;
        }
        tgt[n] = '\0';
        res->kind = P_ST_SYMLINK;
        res->symlink_target = strdup(tgt);
        res->ok = true;
        return;
    }
    if (!S_ISREG(st.st_mode)) {
        snprintf(res->error, sizeof(res->error), "Rollback supports regular files and symlinks only: %s", path);
        return;
    }
    uint64_t fsz = (uint64_t)st.st_size;
    if (max_file_bytes > 0 && fsz > max_file_bytes) {
        snprintf(res->error, sizeof(res->error), "File exceeds maxFileBytes (%llu)", (unsigned long long)max_file_bytes);
        return;
    }
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) {
        snprintf(res->error, sizeof(res->error), "open failed: %s", strerror(errno));
        return;
    }
    uint64_t got = 0;
    bool ok = pi_pack_put_fd(pack, fd, max_file_bytes, &got, res->blob);
    close(fd);
    if (!ok) {
        snprintf(res->error, sizeof(res->error), "pack write failed for %s", path);
        return;
    }
    res->kind = P_ST_FILE;
    res->mode = (unsigned int)(st.st_mode & 0777);
    res->dev = (uint64_t)st.st_dev;
    res->ino = (uint64_t)st.st_ino;
    res->size = got;
    res->mtime_ms = (double)st.st_mtim.tv_sec * 1000.0 + (double)st.st_mtim.tv_nsec / 1e6;
    res->ctime_ms = (double)st.st_ctim.tv_sec * 1000.0 + (double)st.st_ctim.tv_nsec / 1e6;
    res->ok = true;
}

static void *pi_cap_worker(void *arg) {
    PiCapBatchWork *w = (PiCapBatchWork *)arg;
    for (;;) {
        pthread_mutex_lock(&w->mu);
        size_t i = w->next_idx++;
        pthread_mutex_unlock(&w->mu);
        if (i >= w->count) break;
        pi_capture_single_to_pack(&w->ctx->pack, w->paths[i], w->max_file_bytes, &w->results[i]);
    }
    return NULL;
}

static void pi_append_filestate_json(PiSBuf *sb, PiFileKind kind, const char *blob, unsigned int mode, const char *sym) {
    if (kind == P_ST_MISSING) {
        pi_sbuf_adds(sb, "{\"kind\":\"missing\"}");
    } else if (kind == P_ST_SYMLINK) {
        pi_sbuf_adds(sb, "{\"kind\":\"symlink\",\"target\":");
        pi_sbuf_json_str(sb, sym ? sym : "");
        pi_sbuf_addc(sb, '}');
    } else {
        char buf[160];
        snprintf(buf, sizeof(buf), "{\"kind\":\"file\",\"blob\":\"%s\",\"mode\":%u}", blob, mode);
        pi_sbuf_adds(sb, buf);
    }
}

/* -------------------- Parallel Preflight & Restore -------------------- */

typedef struct {
    const char *path;
    PiFileKind kind;
    uint8_t digest[32];
    char blob_hex[65];
    unsigned int mode;
    const char *symlink_target;
    PiCapResult undo;
    bool applied;
    uint64_t out_dev;
    uint64_t out_ino;
    uint64_t out_size;
    double out_mtime_ms;
    double out_ctime_ms;
    bool ok;
    char error[256];
} PiRestoreOp;

typedef struct {
    PiDaemonCtx *ctx;
    PiRestoreOp *ops;
    size_t count;
    size_t next_idx;
    bool capture_undo;
    bool phase_apply;
    pthread_mutex_t mu;
    pthread_mutex_t dir_mu;
} PiRestoreWork;

static bool pi_ensure_parent_dir(PiRestoreWork *w, const char *file_path) {
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", file_path);
    char *slash = strrchr(dir, '/');
    if (!slash || slash == dir) return true;
    *slash = '\0';
    pthread_mutex_lock(&w->dir_mu);
    int r = pi_pack_mkdir_p(&w->ctx->pack, dir, 0755);
    pthread_mutex_unlock(&w->dir_mu);
    return r == 0;
}

static bool pi_apply_single_restore(PiDaemonCtx *ctx, PiRestoreWork *w, PiRestoreOp *op, uint64_t seq) {
    if (w && w->capture_undo) {
        pi_capture_single_to_pack(&ctx->pack, op->path, 0, &op->undo);
        if (!op->undo.ok) {
            snprintf(op->error, sizeof(op->error), "%s", op->undo.error);
            return false;
        }
    }

    struct stat existing;
    bool has_ex = (lstat(op->path, &existing) == 0);
    if (has_ex && S_ISDIR(existing.st_mode)) {
        snprintf(op->error, sizeof(op->error), "Refusing to replace directory: %s", op->path);
        return false;
    }

    if (op->kind == P_ST_MISSING) {
        if (has_ex && unlink(op->path) != 0 && errno != ENOENT) {
            snprintf(op->error, sizeof(op->error), "unlink failed: %s", strerror(errno));
            return false;
        }
        op->applied = true;
        op->ok = true;
        return true;
    }

    if (w) {
        if (!pi_ensure_parent_dir(w, op->path)) {
            snprintf(op->error, sizeof(op->error), "mkdir parent failed for %s", op->path);
            return false;
        }
    } else {
        char dir[PATH_MAX];
        snprintf(dir, sizeof(dir), "%s", op->path);
        char *sl = strrchr(dir, '/');
        if (sl && sl != dir) { *sl = '\0'; pi_pack_mkdir_p(&ctx->pack, dir, 0755); }
    }

    char tmp[PATH_MAX];
    char dir[PATH_MAX];
    snprintf(dir, sizeof(dir), "%s", op->path);
    char *slash = strrchr(dir, '/');
    const char *base = slash ? slash + 1 : op->path;
    if (slash) {
        if (slash == dir) dir[1] = '\0';
        else *slash = '\0';
    } else {
        strcpy(dir, ".");
    }
    int tn = snprintf(tmp, sizeof(tmp), "%s/.%s.pi-rb-%d-%llu", dir, base, (int)getpid(), (unsigned long long)seq);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp)) {
        snprintf(op->error, sizeof(op->error), "path too long: %s", op->path);
        return false;
    }

    if (op->kind == P_ST_SYMLINK) {
        if (symlink(op->symlink_target ? op->symlink_target : "", tmp) != 0) {
            snprintf(op->error, sizeof(op->error), "symlink failed: %s", strerror(errno));
            return false;
        }
        if (rename(tmp, op->path) != 0) {
            int e = errno;
            unlink(tmp);
            snprintf(op->error, sizeof(op->error), "rename symlink failed: %s", strerror(e));
            return false;
        }
        op->applied = true;
        op->ok = true;
        return true;
    }

    int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, (mode_t)(op->mode & 0777));
    if (fd < 0) {
        snprintf(op->error, sizeof(op->error), "open temp failed: %s", strerror(errno));
        return false;
    }
    uint64_t written = 0;
    bool w_ok = pi_pack_write_digest_to_fd(&ctx->pack, op->digest, fd, &written);
    if (w_ok) {
        if (fchmod(fd, (mode_t)(op->mode & 0777)) != 0) {}
    }
    struct stat ost;
    bool got_ost = w_ok && (fstat(fd, &ost) == 0);
    close(fd);
    if (!w_ok) {
        unlink(tmp);
        snprintf(op->error, sizeof(op->error), "Corrupt or missing rollback blob: %s", op->blob_hex);
        return false;
    }
    if (rename(tmp, op->path) != 0) {
        int e = errno;
        unlink(tmp);
        snprintf(op->error, sizeof(op->error), "rename failed: %s", strerror(e));
        return false;
    }
    if (got_ost) {
        op->out_dev = (uint64_t)ost.st_dev;
        op->out_ino = (uint64_t)ost.st_ino;
        op->out_size = (uint64_t)ost.st_size;
        op->out_mtime_ms = (double)ost.st_mtim.tv_sec * 1000.0 + (double)ost.st_mtim.tv_nsec / 1e6;
        op->out_ctime_ms = (double)ost.st_ctim.tv_sec * 1000.0 + (double)ost.st_ctim.tv_nsec / 1e6;
    }
    op->applied = true;
    op->ok = true;
    return true;
}

static void *pi_restore_worker(void *arg) {
    PiRestoreWork *w = (PiRestoreWork *)arg;
    for (;;) {
        pthread_mutex_lock(&w->mu);
        size_t i = w->next_idx++;
        pthread_mutex_unlock(&w->mu);
        if (i >= w->count) break;
        PiRestoreOp *op = &w->ops[i];
        if (!w->phase_apply) {
            struct stat st;
            bool has = (lstat(op->path, &st) == 0);
            if (has && S_ISDIR(st.st_mode)) {
                snprintf(op->error, sizeof(op->error),
                         op->kind == P_ST_MISSING
                             ? "Refusing to remove directory for missing file state: %s"
                             : op->kind == P_ST_SYMLINK
                                 ? "Refusing to replace directory with a restored symlink: %s"
                                 : "Refusing to replace directory with a restored file: %s",
                         op->path);
                op->ok = false;
                continue;
            }
            if (op->kind == P_ST_FILE) {
                uint64_t total_b = 0;
                if (!pi_pack_verify_digest(&w->ctx->pack, op->digest, &total_b)) {
                    snprintf(op->error, sizeof(op->error), "Corrupt or missing rollback blob: %s", op->blob_hex);
                    op->ok = false;
                    continue;
                }
            }
            op->ok = true;
        } else {
            uint64_t seq = __atomic_add_fetch(&w->ctx->tmp_seq, 1, __ATOMIC_RELAXED);
            pi_apply_single_restore(w->ctx, w, op, seq);
        }
    }
    return NULL;
}

/* -------------------- Request Dispatcher -------------------- */

static size_t pi_worker_threads_for(size_t count) {
    long ncpu = sysconf(_SC_NPROCESSORS_ONLN);
    size_t max_t = (ncpu > 0 && ncpu < 8) ? (size_t)ncpu : 8;
    if (count < max_t) return count ? count : 1;
    return max_t;
}

static void pi_handle_rpc(PiDaemonCtx *ctx, const char *req_json, PiSBuf *resp) {
    PiJsonVal root;
    const char *p = req_json;
    if (!pi_json_parse_val(&p, &root, 0) || root.type != PJ_OBJ) {
        pi_json_free(&root);
        pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"invalid JSON request\"}");
        return;
    }

    const char *op = pi_json_get_str(&root, "op");
    if (!op) {
        pi_json_free(&root);
        pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing op\"}");
        return;
    }

    if (strcmp(op, "ping") == 0) {
        pi_sbuf_adds(resp, "{\"ok\":true,\"version\":2,\"capabilities\":[\"pack_v2\",\"blake3\",\"lz4\",\"fastcdc\",\"inotify\"]}");
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "shutdown") == 0) {
        ctx->shutdown_requested = true;
        pi_sbuf_adds(resp, "{\"ok\":true}");
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "store_blob") == 0) {
        const PiJsonVal *b64 = pi_json_get(&root, "data_b64");
        if (!b64 || b64->type != PJ_STR) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing data_b64\"}");
            pi_json_free(&root);
            return;
        }
        uint8_t *raw = NULL;
        size_t rlen = 0;
        if (!pi_b64_decode(b64->sval, b64->slen, &raw, &rlen)) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"invalid base64\"}");
            pi_json_free(&root);
            return;
        }
        char hex[65];
        bool ok = pi_pack_put_buffer(&ctx->pack, raw, rlen, hex);
        free(raw);
        if (ok) {
            pi_sbuf_adds(resp, "{\"ok\":true,\"digest\":\"");
            pi_sbuf_adds(resp, hex);
            pi_sbuf_adds(resp, "\"}");
        } else {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"store_blob failed\"}");
        }
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "read_blob") == 0) {
        const char *hex = pi_json_get_str(&root, "digest");
        uint8_t digest[32];
        if (!hex || !pi_hex_to_digest(hex, digest)) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"invalid digest\"}");
            pi_json_free(&root);
            return;
        }
        uint8_t *data = NULL;
        size_t dlen = 0;
        if (!pi_pack_read_whole_bytes(&ctx->pack, digest, &data, &dlen)) {
            PiPackIndexRec rec;
            if (!pi_pack_lookup(&ctx->pack, digest, &rec)) {
                pi_sbuf_adds(resp, "{\"ok\":false,\"not_found\":true,\"error\":\"Corrupt or missing rollback blob\"}");
            } else {
                pi_sbuf_adds(resp, "{\"ok\":false,\"corrupt\":true,\"error\":\"Corrupt or missing rollback blob\"}");
            }
            pi_json_free(&root);
            return;
        }
        pi_sbuf_adds(resp, "{\"ok\":true,\"data_b64\":");
        pi_sbuf_b64(resp, data, dlen);
        pi_sbuf_addc(resp, '}');
        free(data);
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "verify_blob") == 0) {
        const char *hex = pi_json_get_str(&root, "digest");
        uint8_t digest[32];
        if (!hex || !pi_hex_to_digest(hex, digest)) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"invalid digest\"}");
            pi_json_free(&root);
            return;
        }
        uint64_t bytes = 0;
        if (!pi_pack_verify_digest(&ctx->pack, digest, &bytes)) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Corrupt or missing rollback blob\"}");
            pi_json_free(&root);
            return;
        }
        char buf[96];
        snprintf(buf, sizeof(buf), "{\"ok\":true,\"bytes\":%llu}", (unsigned long long)bytes);
        pi_sbuf_adds(resp, buf);
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "capture_batch") == 0) {
        const PiJsonVal *arr = pi_json_get(&root, "paths");
        const PiJsonVal *mfb = pi_json_get(&root, "max_file_bytes");
        uint64_t max_file_bytes = (mfb && mfb->type == PJ_NUM && mfb->ival >= 0) ? (uint64_t)mfb->ival : 0;
        if (!arr || arr->type != PJ_ARR) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing paths array\"}");
            pi_json_free(&root);
            return;
        }
        size_t n = arr->count;
        const char **paths = calloc(n ? n : 1, sizeof(char *));
        PiCapResult *results = calloc(n ? n : 1, sizeof(PiCapResult));
        for (size_t i = 0; i < n; ++i) {
            paths[i] = (arr->items[i].type == PJ_STR) ? arr->items[i].sval : "";
        }
        if (n > 0) {
            PiCapBatchWork work = {
                .ctx = ctx, .paths = paths, .results = results, .count = n, .next_idx = 0,
                .max_file_bytes = max_file_bytes
            };
            pthread_mutex_init(&work.mu, NULL);
            size_t nt = pi_worker_threads_for(n);
            if (nt <= 1) {
                pi_cap_worker(&work);
            } else {
                pthread_t *th = calloc(nt, sizeof(pthread_t));
                for (size_t t = 0; t < nt; ++t) pthread_create(&th[t], NULL, pi_cap_worker, &work);
                for (size_t t = 0; t < nt; ++t) pthread_join(th[t], NULL);
                free(th);
            }
            pthread_mutex_destroy(&work.mu);
        }

        pi_sbuf_adds(resp, "{\"ok\":true,\"states\":[");
        for (size_t i = 0; i < n; ++i) {
            if (i > 0) pi_sbuf_addc(resp, ',');
            PiCapResult *r = &results[i];
            pi_sbuf_adds(resp, "{\"path\":");
            pi_sbuf_json_str(resp, paths[i]);
            if (!r->ok) {
                pi_sbuf_adds(resp, ",\"ok\":false,\"error\":");
                pi_sbuf_json_str(resp, r->error);
            } else {
                pi_sbuf_adds(resp, ",\"ok\":true,\"state\":");
                pi_append_filestate_json(resp, r->kind, r->blob, r->mode, r->symlink_target);
                if (r->kind == P_ST_FILE) {
                    char sbuf[160];
                    snprintf(sbuf, sizeof(sbuf),
                             ",\"dev\":%llu,\"ino\":%llu,\"size\":%llu,\"mtime_ms\":%.3f,\"ctime_ms\":%.3f",
                             (unsigned long long)r->dev, (unsigned long long)r->ino,
                             (unsigned long long)r->size, r->mtime_ms, r->ctime_ms);
                    pi_sbuf_adds(resp, sbuf);
                }
            }
            pi_sbuf_addc(resp, '}');
            free(r->symlink_target);
        }
        pi_sbuf_adds(resp, "]}");
        free(paths);
        free(results);
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "preflight_and_restore") == 0) {
        const PiJsonVal *arr = pi_json_get(&root, "ops");
        const PiJsonVal *cu = pi_json_get(&root, "capture_undo");
        bool capture_undo = (!cu || cu->type != PJ_BOOL) ? true : cu->bval;
        if (!arr || arr->type != PJ_ARR) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing ops array\"}");
            pi_json_free(&root);
            return;
        }
        size_t n = arr->count;
        PiRestoreOp *ops = calloc(n ? n : 1, sizeof(PiRestoreOp));
        if (!ops) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Out of memory allocating restore ops\"}");
            pi_json_free(&root);
            return;
        }
        for (size_t i = 0; i < n; ++i) {
            const PiJsonVal *item = &arr->items[i];
            const char *pstr = pi_json_get_str(item, "path");
            const char *kstr = pi_json_get_str(item, "kind");
            if (!pstr || !pstr[0]) {
                pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Invalid path in restore op\"}");
                free(ops);
                pi_json_free(&root);
                return;
            }
            ops[i].path = pstr;
            if (kstr && strcmp(kstr, "missing") == 0) {
                ops[i].kind = P_ST_MISSING;
            } else if (kstr && strcmp(kstr, "symlink") == 0) {
                const char *sym_tgt = pi_json_get_str(item, "target");
                if (!sym_tgt) {
                    pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Missing target for symlink restore op\"}");
                    free(ops);
                    pi_json_free(&root);
                    return;
                }
                ops[i].kind = P_ST_SYMLINK;
                ops[i].symlink_target = sym_tgt;
            } else if (kstr && strcmp(kstr, "file") == 0) {
                ops[i].kind = P_ST_FILE;
                const char *bhex = pi_json_get_str(item, "blob");
                const PiJsonVal *mv = pi_json_get(item, "mode");
                ops[i].mode = (mv && mv->type == PJ_NUM) ? (unsigned int)mv->ival : 0644U;
                if (!bhex || strlen(bhex) != 64 || !pi_hex_to_digest(bhex, ops[i].digest)) {
                    pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Invalid blob digest in restore op\"}");
                    free(ops);
                    pi_json_free(&root);
                    return;
                }
                memcpy(ops[i].blob_hex, bhex, 65);
            } else {
                pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"Invalid kind in restore op\"}");
                free(ops);
                pi_json_free(&root);
                return;
            }
        }

        if (n > 0) {
            PiRestoreWork work = {
                .ctx = ctx, .ops = ops, .count = n, .next_idx = 0,
                .capture_undo = capture_undo, .phase_apply = false
            };
            pthread_mutex_init(&work.mu, NULL);
            pthread_mutex_init(&work.dir_mu, NULL);
            size_t nt = pi_worker_threads_for(n);

            /* Phase 1: Parallel preflight (directory collisions + CRC32C/BLAKE3 verification) */
            if (nt <= 1) {
                pi_restore_worker(&work);
            } else {
                pthread_t *th = calloc(nt, sizeof(pthread_t));
                if (!th) {
                    pi_restore_worker(&work);
                } else {
                    for (size_t t = 0; t < nt; ++t) pthread_create(&th[t], NULL, pi_restore_worker, &work);
                    for (size_t t = 0; t < nt; ++t) pthread_join(th[t], NULL);
                    free(th);
                }
            }

            const char *first_err = NULL;
            for (size_t i = 0; i < n; ++i) {
                if (!ops[i].ok) { first_err = ops[i].error; break; }
            }
            if (first_err) {
                pi_sbuf_adds(resp, "{\"ok\":false,\"error\":");
                pi_sbuf_json_str(resp, first_err);
                pi_sbuf_addc(resp, '}');
                pthread_mutex_destroy(&work.mu);
                pthread_mutex_destroy(&work.dir_mu);
                free(ops);
                pi_json_free(&root);
                return;
            }

            /* Phase 2: Parallel undo capture + atomic restore */
            work.next_idx = 0;
            work.phase_apply = true;
            for (size_t i = 0; i < n; ++i) ops[i].ok = false;
            if (nt <= 1) {
                pi_restore_worker(&work);
            } else {
                pthread_t *th = calloc(nt, sizeof(pthread_t));
                if (!th) {
                    pi_restore_worker(&work);
                } else {
                    for (size_t t = 0; t < nt; ++t) pthread_create(&th[t], NULL, pi_restore_worker, &work);
                    for (size_t t = 0; t < nt; ++t) pthread_join(th[t], NULL);
                    free(th);
                }
            }
            pthread_mutex_destroy(&work.mu);
            pthread_mutex_destroy(&work.dir_mu);

            const char *apply_err = NULL;
            for (size_t i = 0; i < n; ++i) {
                if (!ops[i].ok) { apply_err = ops[i].error; break; }
            }
            if (apply_err) {
                /* Roll back any applied ops using captured undos */
                for (size_t i = n; i > 0; --i) {
                    PiRestoreOp *op_i = &ops[i - 1];
                    if (op_i->applied && capture_undo && op_i->undo.ok) {
                        PiRestoreOp rev;
                        memset(&rev, 0, sizeof(rev));
                        rev.path = op_i->path;
                        rev.kind = op_i->undo.kind;
                        rev.mode = op_i->undo.mode;
                        rev.symlink_target = op_i->undo.symlink_target;
                        if (rev.kind == P_ST_FILE) {
                            memcpy(rev.blob_hex, op_i->undo.blob, 65);
                            pi_hex_to_digest(rev.blob_hex, rev.digest);
                        }
                        pi_apply_single_restore(ctx, NULL, &rev, __atomic_add_fetch(&ctx->tmp_seq, 1, __ATOMIC_RELAXED));
                    }
                    free(op_i->undo.symlink_target);
                }
                pi_sbuf_adds(resp, "{\"ok\":false,\"error\":");
                pi_sbuf_json_str(resp, apply_err);
                pi_sbuf_addc(resp, '}');
                free(ops);
                pi_json_free(&root);
                return;
            }
        }

        pi_sbuf_adds(resp, "{\"ok\":true,\"restored\":");
        char cnt_buf[32];
        snprintf(cnt_buf, sizeof(cnt_buf), "%zu", n);
        pi_sbuf_adds(resp, cnt_buf);
        pi_sbuf_adds(resp, ",\"results\":[");
        for (size_t i = 0; i < n; ++i) {
            if (i > 0) pi_sbuf_addc(resp, ',');
            PiRestoreOp *op_i = &ops[i];
            pi_sbuf_adds(resp, "{\"path\":");
            pi_sbuf_json_str(resp, op_i->path);
            if (capture_undo && op_i->undo.ok) {
                pi_sbuf_adds(resp, ",\"undo\":");
                pi_append_filestate_json(resp, op_i->undo.kind, op_i->undo.blob, op_i->undo.mode, op_i->undo.symlink_target);
            }
            if (op_i->kind == P_ST_FILE) {
                char sbuf[160];
                snprintf(sbuf, sizeof(sbuf),
                         ",\"dev\":%llu,\"ino\":%llu,\"size\":%llu,\"mtime_ms\":%.3f,\"ctime_ms\":%.3f",
                         (unsigned long long)op_i->out_dev, (unsigned long long)op_i->out_ino,
                         (unsigned long long)op_i->out_size, op_i->out_mtime_ms, op_i->out_ctime_ms);
                pi_sbuf_adds(resp, sbuf);
            }
            pi_sbuf_addc(resp, '}');
            free(op_i->undo.symlink_target);
        }
        pi_sbuf_adds(resp, "]}");
        free(ops);
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "watch_register") == 0) {
        const char *session = pi_json_get_str(&root, "session");
        const PiJsonVal *arr = pi_json_get(&root, "paths");
        if (!session || !arr || arr->type != PJ_ARR) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"invalid watch_register args\"}");
            pi_json_free(&root);
            return;
        }
        pthread_mutex_lock(&ctx->watch_mu);
        PiWatchSession *s = pi_watch_find_or_add_session(ctx, session);
        if (!s) {
            pthread_mutex_unlock(&ctx->watch_mu);
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"out of memory\"}");
            pi_json_free(&root);
            return;
        }
        for (size_t i = 0; i < arr->count; ++i) {
            if (arr->items[i].type != PJ_STR || !arr->items[i].sval[0]) continue;
            const char *fp = arr->items[i].sval;
            if (pi_dset_add(&s->watched, fp)) {
                char dir[PATH_MAX];
                snprintf(dir, sizeof(dir), "%s", fp);
                char *sl = strrchr(dir, '/');
                if (sl) {
                    if (sl == dir) dir[1] = '\0';
                    else *sl = '\0';
                    pi_watch_add_dir(ctx, dir);
                }
            }
        }
        pthread_mutex_unlock(&ctx->watch_mu);
        pi_sbuf_adds(resp, "{\"ok\":true}");
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "watch_drain") == 0) {
        const char *session = pi_json_get_str(&root, "session");
        if (!session) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing session\"}");
            pi_json_free(&root);
            return;
        }
        pi_daemon_process_inotify(ctx);
        pthread_mutex_lock(&ctx->watch_mu);
        PiWatchSession *s = pi_watch_find_session(ctx, session);
        if (!s) {
            pthread_mutex_unlock(&ctx->watch_mu);
            pi_sbuf_adds(resp, "{\"ok\":true,\"overflow\":true,\"unknown_session\":true,\"dirty\":[]}");
            pi_json_free(&root);
            return;
        }
        pi_sbuf_adds(resp, "{\"ok\":true,\"overflow\":");
        pi_sbuf_adds(resp, s->overflow ? "true" : "false");
        pi_sbuf_adds(resp, ",\"dirty\":[");
        bool first_dirty = true;
        if (s->dirty.keys) {
            for (size_t i = 0; i < s->dirty.cap; ++i) {
                if (!s->dirty.keys[i]) continue;
                if (!first_dirty) pi_sbuf_addc(resp, ',');
                first_dirty = false;
                pi_sbuf_json_str(resp, s->dirty.keys[i]);
            }
        }
        pi_sbuf_adds(resp, "]}");
        pi_dset_clear(&s->dirty);
        s->overflow = false;
        pthread_mutex_unlock(&ctx->watch_mu);
        pi_json_free(&root);
        return;
    }

    if (strcmp(op, "gc_compact") == 0) {
        const PiJsonVal *arr = pi_json_get(&root, "live_digests");
        const PiJsonVal *wr = pi_json_get(&root, "min_waste_ratio");
        double ratio = (wr && wr->type == PJ_NUM) ? wr->dval : 0.30;
        if (!arr || arr->type != PJ_ARR) {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"missing live_digests\"}");
            pi_json_free(&root);
            return;
        }
        uint8_t *digests = calloc(arr->count ? arr->count : 1, 32);
        size_t valid = 0;
        for (size_t i = 0; i < arr->count; ++i) {
            if (arr->items[i].type == PJ_STR && pi_hex_to_digest(arr->items[i].sval, digests + valid * 32)) {
                valid += 1;
            }
        }
        uint64_t rem_objs = 0, rem_bytes = 0, left_bytes = 0;
        bool ok = pi_pack_gc_compact(&ctx->pack, digests, valid, ratio, &rem_objs, &rem_bytes, &left_bytes);
        free(digests);
        if (ok) {
            char out[192];
            snprintf(out, sizeof(out),
                     "{\"ok\":true,\"removed_objs\":%llu,\"removed_bytes\":%llu,\"remaining_bytes\":%llu}",
                     (unsigned long long)rem_objs, (unsigned long long)rem_bytes, (unsigned long long)left_bytes);
            pi_sbuf_adds(resp, out);
        } else {
            pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"gc_compact failed\"}");
        }
        pi_json_free(&root);
        return;
    }

    pi_sbuf_adds(resp, "{\"ok\":false,\"error\":\"unknown op\"}");
    pi_json_free(&root);
}

/* -------------------- --pack-op Single-Shot CLI Mode -------------------- */

static int pi_run_pack_op_cli(const char *blob_root) {
    PiDaemonCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.inotify_fd = -1;
    pthread_mutex_init(&ctx.watch_mu, NULL);
    if (!pi_pack_store_init(&ctx.pack, blob_root, false, 0, 0)) {
        fprintf(stderr, "Failed to init PackStore at %s\n", blob_root);
        return 1;
    }
    PiSBuf in;
    pi_sbuf_init(&in, 4096);
    char chunk[8192];
    for (;;) {
        ssize_t n = read(STDIN_FILENO, chunk, sizeof(chunk));
        if (n > 0) {
            pi_sbuf_append(&in, chunk, (size_t)n);
        } else if (n == 0) {
            break;
        } else if (errno != EINTR) {
            break;
        }
    }
    PiSBuf out;
    pi_sbuf_init(&out, 4096);
    pi_handle_rpc(&ctx, in.data ? in.data : "{}", &out);
    if (out.data && out.len > 0) {
        pi_pack_write_all(STDOUT_FILENO, out.data, out.len);
        pi_pack_write_all(STDOUT_FILENO, "\n", 1);
    }
    pi_sbuf_free(&in);
    pi_sbuf_free(&out);
    pi_pack_store_close(&ctx.pack);
    pthread_mutex_destroy(&ctx.watch_mu);
    return 0;
}

/* -------------------- --daemon Persistent UDS Server -------------------- */

#define PI_DAEMON_MAX_CLIENTS 64

typedef struct {
    int fd;
    uint8_t *rbuf;
    size_t rlen;
    size_t rcap;
} PiDaemonClient;

static void pi_daemon_close_client(PiDaemonClient *c) {
    if (c->fd >= 0) close(c->fd);
    c->fd = -1;
    free(c->rbuf);
    c->rbuf = NULL;
    c->rlen = 0;
    c->rcap = 0;
}

static volatile sig_atomic_t pi_daemon_sig_stop = 0;

static void pi_daemon_signal_handler(int sig) {
    (void)sig;
    pi_daemon_sig_stop = 1;
}

static int pi_run_daemon_server(const char *blob_root, const char *sock_path, int idle_sec) {
    if (!blob_root || !sock_path || strlen(sock_path) >= sizeof(((struct sockaddr_un *)0)->sun_path)) {
        fprintf(stderr, "Invalid daemon args\n");
        return 2;
    }

    pi_daemon_sig_stop = 0;
    PiDaemonCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    pthread_mutex_init(&ctx.watch_mu, NULL);
    if (!pi_pack_store_init(&ctx.pack, blob_root, false, 0, 0)) {
        fprintf(stderr, "Failed to init PackStore at %s\n", blob_root);
        return 1;
    }
    ctx.inotify_fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);

    /* Ensure parent dir of socket exists */
    char sdir[PATH_MAX];
    snprintf(sdir, sizeof(sdir), "%s", sock_path);
    char *sl = strrchr(sdir, '/');
    if (sl && sl != sdir) { *sl = '\0'; pi_pack_mkdir_p(&ctx.pack, sdir, 0700); }

    /* Single-instance lock on <sock>.lock (never unlinked so flock identity stays stable) */
    char lock_path[PATH_MAX + 8];
    snprintf(lock_path, sizeof(lock_path), "%s.lock", sock_path);
    int lfd = open(lock_path, O_RDWR | O_CREAT | O_CLOEXEC, 0600);
    if (lfd < 0 || flock(lfd, LOCK_EX | LOCK_NB) != 0) {
        if (lfd >= 0) close(lfd);
        pi_pack_store_close(&ctx.pack);
        return 0; /* Another daemon already holds the socket */
    }

    unlink(sock_path);
    int srv = socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (srv < 0) { close(lfd); pi_pack_store_close(&ctx.pack); return 1; }

    struct sockaddr_un addr;
    memset(&addr, 0, sizeof(addr));
    addr.sun_family = AF_UNIX;
    snprintf(addr.sun_path, sizeof(addr.sun_path), "%s", sock_path);
    mode_t prev_umask = umask(0077);
    int bind_rc = bind(srv, (struct sockaddr *)&addr, sizeof(addr));
    umask(prev_umask);
    if (bind_rc != 0 || chmod(sock_path, 0600) != 0 || listen(srv, 32) != 0) {
        close(srv);
        unlink(sock_path);
        close(lfd);
        pi_pack_store_close(&ctx.pack);
        return 1;
    }

    signal(SIGPIPE, SIG_IGN);
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_handler = pi_daemon_signal_handler;
    sigemptyset(&sa.sa_mask);
    sigaction(SIGTERM, &sa, NULL);
    sigaction(SIGINT, &sa, NULL);

    PiDaemonClient clients[PI_DAEMON_MAX_CLIENTS];
    for (int i = 0; i < PI_DAEMON_MAX_CLIENTS; ++i) {
        memset(&clients[i], 0, sizeof(clients[i]));
        clients[i].fd = -1;
    }

    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    int64_t last_active_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

    while (!ctx.shutdown_requested && !pi_daemon_sig_stop) {
        struct pollfd pfds[2 + PI_DAEMON_MAX_CLIENTS];
        int map_idx[2 + PI_DAEMON_MAX_CLIENTS];
        int nfds = 0;

        pfds[nfds] = (struct pollfd){ .fd = srv, .events = POLLIN, .revents = 0 };
        map_idx[nfds++] = -1;
        if (ctx.inotify_fd >= 0) {
            pfds[nfds] = (struct pollfd){ .fd = ctx.inotify_fd, .events = POLLIN, .revents = 0 };
            map_idx[nfds++] = -2;
        }
        for (int i = 0; i < PI_DAEMON_MAX_CLIENTS; ++i) {
            if (clients[i].fd >= 0) {
                pfds[nfds] = (struct pollfd){ .fd = clients[i].fd, .events = POLLIN, .revents = 0 };
                map_idx[nfds++] = i;
            }
        }

        int pr = poll(pfds, (nfds_t)nfds, 5000);
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t now_ms = (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;

        if (pr < 0) {
            if (errno == EINTR) continue;
            break;
        }
        if (pr == 0) {
            if (idle_sec > 0 && (now_ms - last_active_ms) > (int64_t)idle_sec * 1000LL) {
                break;
            }
            continue;
        }

        for (int p = 0; p < nfds; ++p) {
            if (!pfds[p].revents) continue;
            if (map_idx[p] == -1) {
                for (;;) {
                    int cfd = accept4(srv, NULL, NULL, SOCK_CLOEXEC);
                    if (cfd < 0) break;
                    struct ucred cred;
                    socklen_t clen = sizeof(cred);
                    if (getsockopt(cfd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 || cred.uid != geteuid()) {
                        close(cfd);
                        continue;
                    }
                    struct timeval io_tv = { .tv_sec = 5, .tv_usec = 0 };
                    if (setsockopt(cfd, SOL_SOCKET, SO_SNDTIMEO, &io_tv, sizeof(io_tv)) != 0) {}
                    if (setsockopt(cfd, SOL_SOCKET, SO_RCVTIMEO, &io_tv, sizeof(io_tv)) != 0) {}
                    int slot = -1;
                    for (int k = 0; k < PI_DAEMON_MAX_CLIENTS; ++k) {
                        if (clients[k].fd < 0) { slot = k; break; }
                    }
                    if (slot < 0) { close(cfd); continue; }
                    uint8_t *rbuf = malloc(16384);
                    if (!rbuf) { close(cfd); continue; }
                    clients[slot].fd = cfd;
                    clients[slot].rcap = 16384;
                    clients[slot].rbuf = rbuf;
                    clients[slot].rlen = 0;
                    last_active_ms = now_ms;
                }
            } else if (map_idx[p] == -2) {
                pi_daemon_process_inotify(&ctx);
            } else {
                PiDaemonClient *c = &clients[map_idx[p]];
                if (c->fd < 0) continue;
                uint8_t tmp[16384];
                ssize_t nr;
                do {
                    nr = read(c->fd, tmp, sizeof(tmp));
                } while (nr < 0 && errno == EINTR);
                if (nr <= 0) {
                    pi_daemon_close_client(c);
                    continue;
                }
                last_active_ms = now_ms;
                if (c->rlen + (size_t)nr > c->rcap) {
                    size_t ncap = c->rcap * 2;
                    while (ncap < c->rlen + (size_t)nr) ncap *= 2;
                    uint8_t *nb = realloc(c->rbuf, ncap);
                    if (!nb) { pi_daemon_close_client(c); continue; }
                    c->rbuf = nb;
                    c->rcap = ncap;
                }
                memcpy(c->rbuf + c->rlen, tmp, (size_t)nr);
                c->rlen += (size_t)nr;

                /* Process all complete length-prefixed frames */
                while (c->rlen >= 4) {
                    uint32_t flen = 0;
                    memcpy(&flen, c->rbuf, 4);
                    if (flen > 128U * 1024U * 1024U) {
                        pi_daemon_close_client(c);
                        break;
                    }
                    if (c->rlen < 4 + (size_t)flen) break;
                    char *req = malloc((size_t)flen + 1);
                    if (!req) { pi_daemon_close_client(c); break; }
                    memcpy(req, c->rbuf + 4, flen);
                    req[flen] = '\0';

                    size_t rem = c->rlen - (4 + (size_t)flen);
                    if (rem > 0) memmove(c->rbuf, c->rbuf + 4 + flen, rem);
                    c->rlen = rem;

                    PiSBuf resp;
                    pi_sbuf_init(&resp, 1024);
                    pi_handle_rpc(&ctx, req, &resp);
                    free(req);

                    uint32_t rlen = (uint32_t)resp.len;
                    bool wok = pi_pack_write_all(c->fd, &rlen, 4) &&
                               (rlen == 0 || pi_pack_write_all(c->fd, resp.data, rlen));
                    pi_sbuf_free(&resp);
                    if (!wok) {
                        pi_daemon_close_client(c);
                        break;
                    }
                }
            }
        }
    }

    for (int i = 0; i < PI_DAEMON_MAX_CLIENTS; ++i) pi_daemon_close_client(&clients[i]);
    if (ctx.inotify_fd >= 0) close(ctx.inotify_fd);
    for (size_t i = 0; i < ctx.dir_count; ++i) free(ctx.dirs[i].dir);
    free(ctx.dirs);
    for (size_t i = 0; i < ctx.session_count; ++i) {
        pi_dset_free(&ctx.sessions[i].watched);
        pi_dset_free(&ctx.sessions[i].dirty);
        free(ctx.sessions[i].session);
    }
    free(ctx.sessions);
    close(srv);
    unlink(sock_path);
    close(lfd);
    pi_pack_store_close(&ctx.pack);
    pthread_mutex_destroy(&ctx.watch_mu);
    return 0;
}

#endif /* PI_RB_DAEMON_H */
