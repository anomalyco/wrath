#ifndef _DEFAULT_SOURCE
#define _DEFAULT_SOURCE
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#ifdef __APPLE__
#ifndef _DARWIN_C_SOURCE
#define _DARWIN_C_SOURCE
#endif
#endif

#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <pthread.h>
#include <sqlite3.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

#define WRATH_SQL_MAX_SLOTS 16
#define WRATH_SQL_MAX_PATH 4096u
#define WRATH_SQL_MAX_SQL_BYTES (4ULL * 1024ULL * 1024ULL)
#define WRATH_SQL_MAX_PARAMS_BYTES (16ULL * 1024ULL * 1024ULL)
#define WRATH_SQL_MAX_OUT_BYTES (16ULL * 1024ULL * 1024ULL)
#define WRATH_SQL_STACK_SQL_BYTES 4096u
#define WRATH_SQL_MAX_NUM_BYTES 255u

#define WRATH_SQL_ERR_SQL (-1)
#define WRATH_SQL_ERR_BAD_ARG (-2)
#define WRATH_SQL_ERR_BUF_TOO_SMALL (-3)
#define WRATH_SQL_ERR_TABLE_FULL (-4)
#define WRATH_SQL_ERR_NO_RETRY (-4)
#define WRATH_SQL_ERR_BUSY (-5)
#define WRATH_SQL_ERR_OOM (-6)

#define WRATH_SQL_LIMIT_LENGTH_VAL (16 * 1024 * 1024)
#define WRATH_SQL_LIMIT_SQL_LEN_VAL (1024 * 1024)
#define WRATH_SQL_LIMIT_EXPR_DEPTH_VAL 256
#define WRATH_SQL_LIMIT_COMPOUND_VAL 64
#define WRATH_SQL_DEADLINE_NS (5ULL * 1000000000ULL)
#define WRATH_SQL_PROGRESS_OPS 1000

#ifdef O_NOFOLLOW
// O_NOFOLLOW available for no-follow POSIX open() calls.
#elif defined(__linux__) || defined(__APPLE__)
#error "O_NOFOLLOW is required on Linux and macOS"
#endif

#ifdef SQLITE_OPEN_NOFOLLOW
#define WRATH_SQL_OPEN_NOFOLLOW SQLITE_OPEN_NOFOLLOW
#elif defined(__linux__) || defined(__APPLE__)
#error "SQLITE_OPEN_NOFOLLOW is required on Linux and macOS (SQLite >= 3.31.0)"
#else
#define WRATH_SQL_OPEN_NOFOLLOW 0
#endif

static const char k_sql_hex_digits[] = "0123456789abcdef";

typedef struct {
    int in_use;
    int busy;
    int closing;
    sqlite3 *db;
    uint64_t deadline_ns;
} WrathSqlSlot;

static pthread_mutex_t g_sql_mu = PTHREAD_MUTEX_INITIALIZER;
static WrathSqlSlot g_sql_slots[WRATH_SQL_MAX_SLOTS];

static size_t sql_utf8_trim_tail(const uint8_t *buf, size_t len) {
    if (len == 0u) {
        return 0u;
    }
    size_t i = len;
    while (i > 0u && (buf[i - 1u] & 0xC0u) == 0x80u) {
        i -= 1u;
    }
    if (i == 0u) {
        return 0u;
    }
    uint8_t lead = buf[i - 1u];
    size_t seq_len = 0u;
    if (lead < 0x80u) {
        seq_len = 1u;
    } else if ((lead & 0xE0u) == 0xC0u) {
        seq_len = 2u;
    } else if ((lead & 0xF0u) == 0xE0u) {
        seq_len = 3u;
    } else if ((lead & 0xF8u) == 0xF0u) {
        seq_len = 4u;
    } else {
        return i - 1u;
    }
    if (len - (i - 1u) < seq_len) {
        return i - 1u;
    }
    return len;
}

static void sql_write_err(uint8_t *err, uint64_t err_cap, const char *msg) {
    if (err == NULL || err_cap == 0u) {
        return;
    }
    err[0] = 0u;
    if (msg == NULL || msg[0] == '\0' || err_cap == 1u) {
        return;
    }
    size_t max_len = (err_cap - 1u > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)(err_cap - 1u);
    size_t src_len = strlen(msg);
    size_t copy_n = (src_len < max_len) ? src_len : max_len;
    for (size_t i = 0u; i < copy_n; ++i) {
        uint8_t b = (uint8_t)msg[i];
        err[i] = (b == 0u) ? (uint8_t)' ' : b;
    }
    if (copy_n < src_len) {
        copy_n = sql_utf8_trim_tail(err, copy_n);
    }
    err[copy_n] = 0u;
}

static int sql_is_ws(uint8_t b) {
    return b == (uint8_t)' ' || b == (uint8_t)'\t' || b == (uint8_t)'\r' || b == (uint8_t)'\n';
}

static int sql_hex_val(uint8_t b) {
    if (b >= (uint8_t)'0' && b <= (uint8_t)'9') {
        return (int)(b - (uint8_t)'0');
    }
    if (b >= (uint8_t)'a' && b <= (uint8_t)'f') {
        return 10 + (int)(b - (uint8_t)'a');
    }
    if (b >= (uint8_t)'A' && b <= (uint8_t)'F') {
        return 10 + (int)(b - (uint8_t)'A');
    }
    return -1;
}

static int32_t sql_acquire(int32_t handle, sqlite3 **out_db, uint8_t *err, uint64_t err_cap) {
    pthread_mutex_lock(&g_sql_mu);
    if (handle < 0 || handle >= WRATH_SQL_MAX_SLOTS) {
        pthread_mutex_unlock(&g_sql_mu);
        sql_write_err(err, err_cap, "invalid SQLite handle");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    WrathSqlSlot *s = &g_sql_slots[handle];
    if (!s->in_use || s->closing || s->db == NULL) {
        pthread_mutex_unlock(&g_sql_mu);
        sql_write_err(err, err_cap, "SQLite handle is closed");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (s->busy != 0) {
        pthread_mutex_unlock(&g_sql_mu);
        sql_write_err(err, err_cap, "SQLite handle is busy");
        return WRATH_SQL_ERR_BUSY;
    }
    s->busy = 1;
    *out_db = s->db;
    pthread_mutex_unlock(&g_sql_mu);
    return 0;
}

static void sql_release(int32_t handle) {
    sqlite3 *db = NULL;
    pthread_mutex_lock(&g_sql_mu);
    if (handle >= 0 && handle < WRATH_SQL_MAX_SLOTS) {
        WrathSqlSlot *s = &g_sql_slots[handle];
        s->deadline_ns = 0u;
        s->busy = 0;
        if (s->closing) {
            db = s->db;
            s->in_use = 0;
            s->closing = 0;
            s->db = NULL;
        }
    }
    pthread_mutex_unlock(&g_sql_mu);
    if (db != NULL) {
        sqlite3_progress_handler(db, 0, NULL, NULL);
        (void)sqlite3_close_v2(db);
    }
}

static uint64_t sql_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static int sql_deadline_progress(void *ctx) {
    const WrathSqlSlot *s = (const WrathSqlSlot *)ctx;
    if (s == NULL || s->deadline_ns == 0u) {
        return 0;
    }
    uint64_t now = sql_now_ns();
    if (now != 0u && now >= s->deadline_ns) {
        return 1;
    }
    return 0;
}

static void sql_arm_deadline(int32_t handle) {
    if (handle < 0 || handle >= WRATH_SQL_MAX_SLOTS) {
        return;
    }
    uint64_t now = sql_now_ns();
    g_sql_slots[handle].deadline_ns = (now != 0u) ? (now + WRATH_SQL_DEADLINE_NS) : 0u;
}

static void sql_apply_limits(sqlite3 *db) {
    (void)sqlite3_limit(db, SQLITE_LIMIT_LENGTH, WRATH_SQL_LIMIT_LENGTH_VAL);
    (void)sqlite3_limit(db, SQLITE_LIMIT_SQL_LENGTH, WRATH_SQL_LIMIT_SQL_LEN_VAL);
    (void)sqlite3_limit(db, SQLITE_LIMIT_EXPR_DEPTH, WRATH_SQL_LIMIT_EXPR_DEPTH_VAL);
    (void)sqlite3_limit(db, SQLITE_LIMIT_COMPOUND_SELECT, WRATH_SQL_LIMIT_COMPOUND_VAL);
}

static int32_t sql_reject_sidecar_symlinks(const char *cpath, uint8_t *err, uint64_t err_cap) {
    static const char *const k_suffixes[] = { "-wal", "-shm" };
    size_t base_len = strlen(cpath);
    for (size_t i = 0u; i < 2u; ++i) {
        size_t suf_len = strlen(k_suffixes[i]);
        if (base_len + suf_len >= (size_t)WRATH_SQL_MAX_PATH) {
            continue;
        }
        char side[WRATH_SQL_MAX_PATH];
        memcpy(side, cpath, base_len);
        memcpy(side + base_len, k_suffixes[i], suf_len + 1u);
        struct stat st;
        if (lstat(side, &st) == 0 && S_ISLNK(st.st_mode)) {
            sql_write_err(err, err_cap, "refusing symlink SQLite sidecar file");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    return 0;
}

static int sql_is_symlink_path(const char *cpath) {
    struct stat st;
    if (lstat(cpath, &st) == 0) {
        return S_ISLNK(st.st_mode) ? 1 : 0;
    }
    return (errno == ELOOP) ? 1 : 0;
}

// Tightens group/other permissions on a regular writable DB file to 0600 without opening/closing
// a separate FD (closing any FD on an inode releases same-process POSIX record locks).
static int32_t sql_tighten_db_mode(const char *cpath, uint8_t *err, uint64_t err_cap) {
    struct stat st;
    if (lstat(cpath, &st) != 0) {
        if (errno == ELOOP) {
            sql_write_err(err, err_cap, "refusing symlink SQLite database path");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        sql_write_err(err, err_cap, strerror(errno));
        return WRATH_SQL_ERR_SQL;
    }
    if (S_ISLNK(st.st_mode)) {
        sql_write_err(err, err_cap, "refusing symlink SQLite database path");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (!S_ISREG(st.st_mode)) {
        sql_write_err(err, err_cap, "SQLite database path is not a regular file");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if ((st.st_mode & 077) != 0) {
        int rc =
#if defined(__APPLE__) && defined(AT_SYMLINK_NOFOLLOW)
            fchmodat(AT_FDCWD, cpath, 0600, AT_SYMLINK_NOFOLLOW);
#else
            chmod(cpath, 0600);
#endif
        if (rc != 0) {
            sql_write_err(err, err_cap, strerror(errno));
            return WRATH_SQL_ERR_SQL;
        }
    }
    return 0;
}

// Validates existing DB and sidecar paths via lstat only (no preflight open/close, which would drop
// same-process POSIX record locks); sqlite3_open_v2 uses SQLITE_OPEN_NOFOLLOW to close the race.
static int32_t sql_prepare_db_path(
    const char *cpath,
    struct stat *out_st,
    int *out_have_st,
    uint8_t *err,
    uint64_t err_cap
) {
    if (out_have_st != NULL) {
        *out_have_st = 0;
    }
    if (strcmp(cpath, ":memory:") == 0) {
        return 0;
    }
    struct stat st;
    int lrc = lstat(cpath, &st);
    if (lrc == 0) {
        if (S_ISLNK(st.st_mode)) {
            sql_write_err(err, err_cap, "refusing symlink SQLite database path");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        if (!S_ISREG(st.st_mode)) {
            sql_write_err(err, err_cap, "SQLite database path is not a regular file");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        if (out_st != NULL) {
            *out_st = st;
        }
        if (out_have_st != NULL) {
            *out_have_st = 1;
        }
    } else if (errno != ENOENT) {
        if (errno == ELOOP) {
            sql_write_err(err, err_cap, "refusing symlink SQLite database path");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        sql_write_err(err, err_cap, strerror(errno));
        return WRATH_SQL_ERR_SQL;
    }

    return sql_reject_sidecar_symlinks(cpath, err, err_cap);
}

static int sql_run_pragma(sqlite3 *db, const char *sql) {
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, sql, NULL, NULL, &errmsg);
    if (errmsg != NULL) {
        sqlite3_free(errmsg);
    }
    return rc;
}

static int32_t sql_copy_query(
    const uint8_t *sql,
    uint64_t sql_len,
    char stack_buf[WRATH_SQL_STACK_SQL_BYTES],
    const char **out_cstr,
    char **out_heap,
    uint8_t *err,
    uint64_t err_cap
) {
    *out_cstr = NULL;
    *out_heap = NULL;
    if (sql_len > WRATH_SQL_MAX_SQL_BYTES) {
        sql_write_err(err, err_cap, "SQL statement exceeds 4 MiB limit");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (sql_len > 0u) {
        if (sql == NULL) {
            sql_write_err(err, err_cap, "SQL pointer is null");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        if (memchr(sql, 0, (size_t)sql_len) != NULL) {
            sql_write_err(err, err_cap, "SQL statement must not contain NUL byte");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    if (sql_len < (uint64_t)WRATH_SQL_STACK_SQL_BYTES) {
        if (sql_len > 0u) {
            memcpy(stack_buf, sql, (size_t)sql_len);
        }
        stack_buf[sql_len] = '\0';
        *out_cstr = stack_buf;
        return 0;
    }
    char *heap = (char *)malloc((size_t)sql_len + 1u);
    if (heap == NULL) {
        sql_write_err(err, err_cap, "out of memory copying SQL statement");
        return WRATH_SQL_ERR_OOM;
    }
    memcpy(heap, sql, (size_t)sql_len);
    heap[sql_len] = '\0';
    *out_cstr = heap;
    *out_heap = heap;
    return 0;
}

static int32_t sql_prepare_single(
    sqlite3 *db,
    const uint8_t *sql,
    uint64_t sql_len,
    sqlite3_stmt **out_stmt,
    uint8_t *err,
    uint64_t err_cap
) {
    *out_stmt = NULL;
    char stack_buf[WRATH_SQL_STACK_SQL_BYTES];
    const char *csql = NULL;
    char *heap = NULL;
    int32_t crc = sql_copy_query(sql, sql_len, stack_buf, &csql, &heap, err, err_cap);
    if (crc < 0) {
        return crc;
    }
    const char *tail = NULL;
    sqlite3_stmt *stmt = NULL;
    int prc = sqlite3_prepare_v2(db, csql, (int)sql_len, &stmt, &tail);
    if (prc != SQLITE_OK) {
        if (stmt != NULL) {
            (void)sqlite3_finalize(stmt);
        }
        sql_write_err(err, err_cap, sqlite3_errmsg(db));
        free(heap);
        return (prc == SQLITE_NOMEM) ? WRATH_SQL_ERR_OOM : WRATH_SQL_ERR_SQL;
    }
    if (tail != NULL) {
        const char *end = csql + sql_len;
        while (tail < end && sql_is_ws((uint8_t)*tail)) {
            tail += 1;
        }
        if (tail < end) {
            if (stmt != NULL) {
                (void)sqlite3_finalize(stmt);
            }
            free(heap);
            sql_write_err(err, err_cap, "multiple SQL statements are not allowed");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    free(heap);
    if (stmt == NULL) {
        sql_write_err(err, err_cap, "empty SQL statement");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    *out_stmt = stmt;
    return 0;
}

/* ---------- Minimal RFC 8259 JSON parameter array parser ---------- */

typedef struct {
    const uint8_t *buf;
    size_t len;
    size_t pos;
} SqlJson;

static void sql_json_skip_ws(SqlJson *p) {
    while (p->pos < p->len && sql_is_ws(p->buf[p->pos])) {
        p->pos += 1u;
    }
}

static int sql_parse_hex4(SqlJson *p, uint32_t *out_cp) {
    if (p->len - p->pos < 4u) {
        return 0;
    }
    uint32_t v = 0u;
    for (size_t i = 0u; i < 4u; ++i) {
        int d = sql_hex_val(p->buf[p->pos + i]);
        if (d < 0) {
            return 0;
        }
        v = (v << 4) | (uint32_t)d;
    }
    p->pos += 4u;
    *out_cp = v;
    return 1;
}

static void sql_encode_utf8(uint32_t cp, uint8_t *dst, size_t *out_len) {
    size_t n = *out_len;
    if (cp <= 0x7Fu) {
        dst[n++] = (uint8_t)cp;
    } else if (cp <= 0x7FFu) {
        dst[n++] = (uint8_t)(0xC0u | (cp >> 6));
        dst[n++] = (uint8_t)(0x80u | (cp & 0x3Fu));
    } else if (cp <= 0xFFFFu) {
        dst[n++] = (uint8_t)(0xE0u | (cp >> 12));
        dst[n++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[n++] = (uint8_t)(0x80u | (cp & 0x3Fu));
    } else {
        dst[n++] = (uint8_t)(0xF0u | (cp >> 18));
        dst[n++] = (uint8_t)(0x80u | ((cp >> 12) & 0x3Fu));
        dst[n++] = (uint8_t)(0x80u | ((cp >> 6) & 0x3Fu));
        dst[n++] = (uint8_t)(0x80u | (cp & 0x3Fu));
    }
    *out_len = n;
}

static int32_t sql_parse_json_str(
    SqlJson *p,
    uint8_t **out_data,
    size_t *out_len,
    uint8_t *err,
    uint64_t err_cap
) {
    *out_data = NULL;
    *out_len = 0u;
    if (p->pos >= p->len || p->buf[p->pos] != (uint8_t)'"') {
        sql_write_err(err, err_cap, "expected JSON string");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    p->pos += 1u;
    size_t start = p->pos;
    size_t scan = start;
    while (scan < p->len) {
        uint8_t b = p->buf[scan];
        if (b == (uint8_t)'"') {
            break;
        }
        if (b == (uint8_t)'\\') {
            if (scan + 1u >= p->len) {
                sql_write_err(err, err_cap, "unterminated JSON string escape");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            scan += 2u;
            continue;
        }
        if (b < 0x20u) {
            sql_write_err(err, err_cap, "unescaped control character in JSON string");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        scan += 1u;
    }
    if (scan >= p->len || p->buf[scan] != (uint8_t)'"') {
        sql_write_err(err, err_cap, "unterminated JSON string");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    size_t raw_len = scan - start;
    if (raw_len == 0u) {
        p->pos = scan + 1u;
        return 0;
    }
    uint8_t *dst = (uint8_t *)malloc(raw_len + 1u);
    if (dst == NULL) {
        sql_write_err(err, err_cap, "out of memory decoding JSON string");
        return WRATH_SQL_ERR_OOM;
    }
    size_t n = 0u;
    while (p->pos < scan) {
        uint8_t b = p->buf[p->pos++];
        if (b != (uint8_t)'\\') {
            dst[n++] = b;
            continue;
        }
        uint8_t esc = p->buf[p->pos++];
        switch (esc) {
            case '"': dst[n++] = (uint8_t)'"'; break;
            case '\\': dst[n++] = (uint8_t)'\\'; break;
            case '/': dst[n++] = (uint8_t)'/'; break;
            case 'b': dst[n++] = (uint8_t)'\b'; break;
            case 'f': dst[n++] = (uint8_t)'\f'; break;
            case 'n': dst[n++] = (uint8_t)'\n'; break;
            case 'r': dst[n++] = (uint8_t)'\r'; break;
            case 't': dst[n++] = (uint8_t)'\t'; break;
            case 'u': {
                uint32_t cp = 0u;
                if (!sql_parse_hex4(p, &cp)) {
                    free(dst);
                    sql_write_err(err, err_cap, "invalid \\uXXXX escape in JSON string");
                    return WRATH_SQL_ERR_BAD_ARG;
                }
                if (cp >= 0xD800u && cp <= 0xDBFFu) {
                    if (p->pos + 2u > scan || p->buf[p->pos] != (uint8_t)'\\' || p->buf[p->pos + 1u] != (uint8_t)'u') {
                        free(dst);
                        sql_write_err(err, err_cap, "unpaired high UTF-16 surrogate in JSON string");
                        return WRATH_SQL_ERR_BAD_ARG;
                    }
                    p->pos += 2u;
                    uint32_t lo = 0u;
                    if (!sql_parse_hex4(p, &lo) || lo < 0xDC00u || lo > 0xDFFFu) {
                        free(dst);
                        sql_write_err(err, err_cap, "invalid low UTF-16 surrogate in JSON string");
                        return WRATH_SQL_ERR_BAD_ARG;
                    }
                    cp = 0x10000u + ((cp - 0xD800u) << 10) + (lo - 0xDC00u);
                } else if (cp >= 0xDC00u && cp <= 0xDFFFu) {
                    free(dst);
                    sql_write_err(err, err_cap, "unpaired low UTF-16 surrogate in JSON string");
                    return WRATH_SQL_ERR_BAD_ARG;
                }
                sql_encode_utf8(cp, dst, &n);
                break;
            }
            default:
                free(dst);
                sql_write_err(err, err_cap, "invalid escape sequence in JSON string");
                return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    p->pos = scan + 1u;
    dst[n] = 0u;
    *out_data = dst;
    *out_len = n;
    return 0;
}

static int32_t sql_bind_rc(sqlite3 *db, int brc, uint8_t *err, uint64_t err_cap) {
    if (brc == SQLITE_OK) {
        return 0;
    }
    sql_write_err(err, err_cap, sqlite3_errmsg(db));
    return (brc == SQLITE_NOMEM) ? WRATH_SQL_ERR_OOM : WRATH_SQL_ERR_SQL;
}

static int32_t sql_bind_hex_blob(
    sqlite3 *db,
    sqlite3_stmt *stmt,
    int idx,
    SqlJson *p,
    uint8_t *err,
    uint64_t err_cap
) {
    p->pos += 1u; /* skip '{' */
    sql_json_skip_ws(p);
    uint8_t *key = NULL;
    size_t klen = 0u;
    int32_t krc = sql_parse_json_str(p, &key, &klen, err, err_cap);
    if (krc < 0) {
        return krc;
    }
    int is_hex = (klen == 3u && key != NULL && memcmp(key, "hex", 3u) == 0);
    free(key);
    if (!is_hex) {
        sql_write_err(err, err_cap, "JSON object parameter must be {\"hex\":\"...\"}");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    sql_json_skip_ws(p);
    if (p->pos >= p->len || p->buf[p->pos] != (uint8_t)':') {
        sql_write_err(err, err_cap, "expected ':' after \"hex\" key");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    p->pos += 1u;
    sql_json_skip_ws(p);
    uint8_t *hex_str = NULL;
    size_t hlen = 0u;
    int32_t vrc = sql_parse_json_str(p, &hex_str, &hlen, err, err_cap);
    if (vrc < 0) {
        return vrc;
    }
    sql_json_skip_ws(p);
    if (p->pos >= p->len || p->buf[p->pos] != (uint8_t)'}') {
        free(hex_str);
        sql_write_err(err, err_cap, "expected '}' after hex blob parameter");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    p->pos += 1u;
    if ((hlen & 1u) != 0u) {
        free(hex_str);
        sql_write_err(err, err_cap, "hex blob parameter must have even length");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    size_t blen = hlen / 2u;
    if (blen == 0u) {
        free(hex_str);
        return sql_bind_rc(db, sqlite3_bind_blob(stmt, idx, "", 0, SQLITE_STATIC), err, err_cap);
    }
    if (blen > (size_t)INT_MAX) {
        free(hex_str);
        sql_write_err(err, err_cap, "hex blob parameter too large");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    uint8_t *blob = (uint8_t *)malloc(blen);
    if (blob == NULL) {
        free(hex_str);
        sql_write_err(err, err_cap, "out of memory decoding hex blob parameter");
        return WRATH_SQL_ERR_OOM;
    }
    for (size_t i = 0u; i < blen; ++i) {
        int hi = sql_hex_val(hex_str[i * 2u]);
        int lo = sql_hex_val(hex_str[i * 2u + 1u]);
        if (hi < 0 || lo < 0) {
            free(blob);
            free(hex_str);
            sql_write_err(err, err_cap, "invalid hex digit in blob parameter");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        blob[i] = (uint8_t)((hi << 4) | lo);
    }
    free(hex_str);
    int brc = sqlite3_bind_blob(stmt, idx, blob, (int)blen, SQLITE_TRANSIENT);
    free(blob);
    return sql_bind_rc(db, brc, err, err_cap);
}

static int32_t sql_bind_number(
    sqlite3 *db,
    sqlite3_stmt *stmt,
    int idx,
    SqlJson *p,
    uint8_t *err,
    uint64_t err_cap
) {
    size_t start = p->pos;
    int is_float = 0;
    if (p->pos < p->len && p->buf[p->pos] == (uint8_t)'-') {
        p->pos += 1u;
    }
    if (p->pos >= p->len) {
        sql_write_err(err, err_cap, "invalid JSON number parameter");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (p->buf[p->pos] == (uint8_t)'0') {
        p->pos += 1u;
        if (p->pos < p->len && p->buf[p->pos] >= (uint8_t)'0' && p->buf[p->pos] <= (uint8_t)'9') {
            sql_write_err(err, err_cap, "leading zero in JSON number parameter");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    } else if (p->buf[p->pos] >= (uint8_t)'1' && p->buf[p->pos] <= (uint8_t)'9') {
        while (p->pos < p->len && p->buf[p->pos] >= (uint8_t)'0' && p->buf[p->pos] <= (uint8_t)'9') {
            p->pos += 1u;
        }
    } else {
        sql_write_err(err, err_cap, "invalid JSON number parameter");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (p->pos < p->len && p->buf[p->pos] == (uint8_t)'.') {
        is_float = 1;
        p->pos += 1u;
        size_t frac_start = p->pos;
        while (p->pos < p->len && p->buf[p->pos] >= (uint8_t)'0' && p->buf[p->pos] <= (uint8_t)'9') {
            p->pos += 1u;
        }
        if (p->pos == frac_start) {
            sql_write_err(err, err_cap, "missing fractional digits in JSON number parameter");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    if (p->pos < p->len && (p->buf[p->pos] == (uint8_t)'e' || p->buf[p->pos] == (uint8_t)'E')) {
        is_float = 1;
        p->pos += 1u;
        if (p->pos < p->len && (p->buf[p->pos] == (uint8_t)'+' || p->buf[p->pos] == (uint8_t)'-')) {
            p->pos += 1u;
        }
        size_t exp_start = p->pos;
        while (p->pos < p->len && p->buf[p->pos] >= (uint8_t)'0' && p->buf[p->pos] <= (uint8_t)'9') {
            p->pos += 1u;
        }
        if (p->pos == exp_start) {
            sql_write_err(err, err_cap, "missing exponent digits in JSON number parameter");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }
    size_t nlen = p->pos - start;
    if (nlen == 0u || nlen > WRATH_SQL_MAX_NUM_BYTES) {
        sql_write_err(err, err_cap, "JSON number parameter exceeds 255 bytes");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    char nbuf[WRATH_SQL_MAX_NUM_BYTES + 1u];
    memcpy(nbuf, p->buf + start, nlen);
    nbuf[nlen] = '\0';
    if (!is_float) {
        errno = 0;
        char *endp = NULL;
        long long v = strtoll(nbuf, &endp, 10);
        if (errno != 0 || endp != nbuf + nlen || v < (long long)INT64_MIN || v > (long long)INT64_MAX) {
            sql_write_err(err, err_cap, "integer parameter out of int64 range");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        return sql_bind_rc(db, sqlite3_bind_int64(stmt, idx, (sqlite3_int64)v), err, err_cap);
    }
    errno = 0;
    char *endp = NULL;
    double d = strtod(nbuf, &endp);
    if (endp != nbuf + nlen || !isfinite(d)) {
        sql_write_err(err, err_cap, "float parameter out of finite range");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    return sql_bind_rc(db, sqlite3_bind_double(stmt, idx, d), err, err_cap);
}

static int32_t sql_bind_params(
    sqlite3 *db,
    sqlite3_stmt *stmt,
    const uint8_t *params_json,
    uint64_t params_len,
    uint8_t *err,
    uint64_t err_cap
) {
    int expected = sqlite3_bind_parameter_count(stmt);
    if (params_len > WRATH_SQL_MAX_PARAMS_BYTES) {
        sql_write_err(err, err_cap, "params JSON exceeds 16 MiB limit");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (params_len == 0u) {
        if (expected != 0) {
            sql_write_err(err, err_cap, "SQL parameter count mismatch");
            return WRATH_SQL_ERR_BAD_ARG;
        }
        return 0;
    }
    if (params_json == NULL) {
        sql_write_err(err, err_cap, "params JSON pointer is null");
        return WRATH_SQL_ERR_BAD_ARG;
    }

    SqlJson p;
    p.buf = params_json;
    p.len = (size_t)params_len;
    p.pos = 0u;

    sql_json_skip_ws(&p);
    if (p.pos >= p.len || p.buf[p.pos] != (uint8_t)'[') {
        sql_write_err(err, err_cap, "params JSON must be an array");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    p.pos += 1u;
    sql_json_skip_ws(&p);

    int bound = 0;
    if (p.pos < p.len && p.buf[p.pos] == (uint8_t)']') {
        p.pos += 1u;
    } else {
        for (;;) {
            if (p.pos >= p.len) {
                sql_write_err(err, err_cap, "unterminated params JSON array");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            if (bound >= expected) {
                sql_write_err(err, err_cap, "too many SQL parameters");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            int idx = bound + 1;
            uint8_t c = p.buf[p.pos];
            int32_t rc = 0;
            if (c == (uint8_t)'n') {
                if (p.len - p.pos < 4u || memcmp(p.buf + p.pos, "null", 4u) != 0) {
                    sql_write_err(err, err_cap, "invalid literal in params JSON");
                    return WRATH_SQL_ERR_BAD_ARG;
                }
                p.pos += 4u;
                rc = sql_bind_rc(db, sqlite3_bind_null(stmt, idx), err, err_cap);
            } else if (c == (uint8_t)'t') {
                if (p.len - p.pos < 4u || memcmp(p.buf + p.pos, "true", 4u) != 0) {
                    sql_write_err(err, err_cap, "invalid literal in params JSON");
                    return WRATH_SQL_ERR_BAD_ARG;
                }
                p.pos += 4u;
                rc = sql_bind_rc(db, sqlite3_bind_int(stmt, idx, 1), err, err_cap);
            } else if (c == (uint8_t)'f') {
                if (p.len - p.pos < 5u || memcmp(p.buf + p.pos, "false", 5u) != 0) {
                    sql_write_err(err, err_cap, "invalid literal in params JSON");
                    return WRATH_SQL_ERR_BAD_ARG;
                }
                p.pos += 5u;
                rc = sql_bind_rc(db, sqlite3_bind_int(stmt, idx, 0), err, err_cap);
            } else if (c == (uint8_t)'"') {
                uint8_t *s = NULL;
                size_t slen = 0u;
                rc = sql_parse_json_str(&p, &s, &slen, err, err_cap);
                if (rc == 0) {
                    if (slen > (size_t)INT_MAX) {
                        free(s);
                        sql_write_err(err, err_cap, "string parameter too large");
                        return WRATH_SQL_ERR_BAD_ARG;
                    }
                    const char *ptr = (slen > 0u && s != NULL) ? (const char *)s : "";
                    rc = sql_bind_rc(db, sqlite3_bind_text(stmt, idx, ptr, (int)slen, SQLITE_TRANSIENT), err, err_cap);
                    free(s);
                }
            } else if (c == (uint8_t)'{') {
                rc = sql_bind_hex_blob(db, stmt, idx, &p, err, err_cap);
            } else if (c == (uint8_t)'-' || (c >= (uint8_t)'0' && c <= (uint8_t)'9')) {
                rc = sql_bind_number(db, stmt, idx, &p, err, err_cap);
            } else {
                sql_write_err(err, err_cap, "unsupported value in params JSON");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            if (rc < 0) {
                return rc;
            }
            bound += 1;
            sql_json_skip_ws(&p);
            if (p.pos >= p.len) {
                sql_write_err(err, err_cap, "unterminated params JSON array");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            if (p.buf[p.pos] == (uint8_t)',') {
                p.pos += 1u;
                sql_json_skip_ws(&p);
                continue;
            }
            if (p.buf[p.pos] == (uint8_t)']') {
                p.pos += 1u;
                break;
            }
            sql_write_err(err, err_cap, "expected ',' or ']' in params JSON");
            return WRATH_SQL_ERR_BAD_ARG;
        }
    }

    sql_json_skip_ws(&p);
    if (p.pos != p.len) {
        sql_write_err(err, err_cap, "trailing bytes after params JSON array");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (bound != expected) {
        sql_write_err(err, err_cap, "too few SQL parameters");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    return 0;
}

/* ---------- Bounded JSON row writer ---------- */

typedef struct {
    uint8_t *out;
    uint64_t cap;
    uint64_t needed;
    int hard_overflow;
} SqlOut;

static void sql_out_bytes(SqlOut *o, const uint8_t *src, size_t n) {
    if (o->hard_overflow || n == 0u) {
        return;
    }
    uint64_t add = (uint64_t)n;
    if (add > WRATH_SQL_MAX_OUT_BYTES || o->needed > WRATH_SQL_MAX_OUT_BYTES - add) {
        o->hard_overflow = 1;
        return;
    }
    if (o->out != NULL && o->needed < o->cap) {
        uint64_t avail = o->cap - o->needed;
        uint64_t copy_n = (add <= avail) ? add : avail;
        memcpy(o->out + o->needed, src, (size_t)copy_n);
    }
    o->needed += add;
}

static void sql_out_byte(SqlOut *o, uint8_t b) {
    sql_out_bytes(o, &b, 1u);
}

static void sql_out_cstr(SqlOut *o, const char *s) {
    if (s != NULL) {
        sql_out_bytes(o, (const uint8_t *)s, strlen(s));
    }
}

static void sql_out_json_string(SqlOut *o, const uint8_t *src, size_t len) {
    sql_out_byte(o, (uint8_t)'"');
    size_t chunk_start = 0u;
    for (size_t i = 0u; i < len && !o->hard_overflow; ++i) {
        uint8_t b = src[i];
        const char *esc = NULL;
        uint8_t ubuf[6];
        size_t esc_len = 0u;
        if (b == (uint8_t)'"') {
            esc = "\\\"";
            esc_len = 2u;
        } else if (b == (uint8_t)'\\') {
            esc = "\\\\";
            esc_len = 2u;
        } else if (b == (uint8_t)'\b') {
            esc = "\\b";
            esc_len = 2u;
        } else if (b == (uint8_t)'\f') {
            esc = "\\f";
            esc_len = 2u;
        } else if (b == (uint8_t)'\n') {
            esc = "\\n";
            esc_len = 2u;
        } else if (b == (uint8_t)'\r') {
            esc = "\\r";
            esc_len = 2u;
        } else if (b == (uint8_t)'\t') {
            esc = "\\t";
            esc_len = 2u;
        } else if (b < 0x20u) {
            ubuf[0] = (uint8_t)'\\';
            ubuf[1] = (uint8_t)'u';
            ubuf[2] = (uint8_t)'0';
            ubuf[3] = (uint8_t)'0';
            ubuf[4] = (uint8_t)k_sql_hex_digits[(b >> 4) & 0x0Fu];
            ubuf[5] = (uint8_t)k_sql_hex_digits[b & 0x0Fu];
            esc = (const char *)ubuf;
            esc_len = 6u;
        }
        if (esc != NULL) {
            if (i > chunk_start) {
                sql_out_bytes(o, src + chunk_start, i - chunk_start);
            }
            sql_out_bytes(o, (const uint8_t *)esc, esc_len);
            chunk_start = i + 1u;
        }
    }
    if (!o->hard_overflow && len > chunk_start) {
        sql_out_bytes(o, src + chunk_start, len - chunk_start);
    }
    sql_out_byte(o, (uint8_t)'"');
}

static void sql_out_hex_string(SqlOut *o, const uint8_t *src, size_t len) {
    sql_out_byte(o, (uint8_t)'"');
    uint8_t tmp[512];
    size_t pos = 0u;
    while (pos < len && !o->hard_overflow) {
        size_t take = len - pos;
        if (take > sizeof(tmp) / 2u) {
            take = sizeof(tmp) / 2u;
        }
        for (size_t i = 0u; i < take; ++i) {
            uint8_t b = src[pos + i];
            tmp[i * 2u] = (uint8_t)k_sql_hex_digits[(b >> 4) & 0x0Fu];
            tmp[i * 2u + 1u] = (uint8_t)k_sql_hex_digits[b & 0x0Fu];
        }
        sql_out_bytes(o, tmp, take * 2u);
        pos += take;
    }
    sql_out_byte(o, (uint8_t)'"');
}

/* ---------- Exported C ABI ---------- */

int32_t wrath_hw_sql_available(void) {
    return 1;
}

int32_t wrath_hw_sql_open(const uint8_t *path, uint64_t path_len, uint8_t readonly) {
    char cpath[WRATH_SQL_MAX_PATH];
    if (path == NULL || path_len == 0u || path_len >= (uint64_t)WRATH_SQL_MAX_PATH) {
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (memchr(path, 0, (size_t)path_len) != NULL) {
        return WRATH_SQL_ERR_BAD_ARG;
    }
    memcpy(cpath, path, (size_t)path_len);
    cpath[path_len] = '\0';

    int is_memory = (strcmp(cpath, ":memory:") == 0);
    int existed_before = 0;
    int32_t prep_rc = sql_prepare_db_path(cpath, NULL, &existed_before, NULL, 0u);
    if (prep_rc < 0) {
        return prep_rc;
    }

    int32_t slot = -1;
    pthread_mutex_lock(&g_sql_mu);
    for (int32_t i = 0; i < WRATH_SQL_MAX_SLOTS; ++i) {
        if (!g_sql_slots[i].in_use) {
            g_sql_slots[i].in_use = 1;
            g_sql_slots[i].busy = 1;
            g_sql_slots[i].closing = 0;
            g_sql_slots[i].db = NULL;
            g_sql_slots[i].deadline_ns = 0u;
            slot = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_sql_mu);
    if (slot < 0) {
        return WRATH_SQL_ERR_TABLE_FULL;
    }

    int flags = (readonly != 0u)
        ? SQLITE_OPEN_READONLY
        : (SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE);
    if (!is_memory) {
        flags |= WRATH_SQL_OPEN_NOFOLLOW;
    }
    sqlite3 *db = NULL;
    int rc = sqlite3_open_v2(cpath, &db, flags, NULL);
    if (rc != SQLITE_OK || db == NULL) {
        if (db != NULL) {
            (void)sqlite3_close_v2(db);
        }
        pthread_mutex_lock(&g_sql_mu);
        g_sql_slots[slot].in_use = 0;
        g_sql_slots[slot].busy = 0;
        g_sql_slots[slot].closing = 0;
        g_sql_slots[slot].db = NULL;
        g_sql_slots[slot].deadline_ns = 0u;
        pthread_mutex_unlock(&g_sql_mu);
        if (rc == SQLITE_NOMEM) {
            return WRATH_SQL_ERR_OOM;
        }
        return (!is_memory && sql_is_symlink_path(cpath)) ? WRATH_SQL_ERR_BAD_ARG : WRATH_SQL_ERR_SQL;
    }

    int created_file = 0;
    if (!is_memory) {
        int32_t post_rc = 0;
        if (readonly == 0u) {
            post_rc = sql_tighten_db_mode(cpath, NULL, 0u);
        } else {
            struct stat post_st;
            if (lstat(cpath, &post_st) != 0 || S_ISLNK(post_st.st_mode) || !S_ISREG(post_st.st_mode)) {
                post_rc = WRATH_SQL_ERR_BAD_ARG;
            }
        }
        if (post_rc < 0) {
            (void)sqlite3_close_v2(db);
            if (!existed_before && readonly == 0u && post_rc != WRATH_SQL_ERR_BAD_ARG) {
                struct stat ust;
                if (lstat(cpath, &ust) == 0 && S_ISREG(ust.st_mode)) {
                    (void)unlink(cpath);
                }
            }
            pthread_mutex_lock(&g_sql_mu);
            g_sql_slots[slot].in_use = 0;
            g_sql_slots[slot].busy = 0;
            g_sql_slots[slot].closing = 0;
            g_sql_slots[slot].db = NULL;
            g_sql_slots[slot].deadline_ns = 0u;
            pthread_mutex_unlock(&g_sql_mu);
            return post_rc;
        }
        if (readonly == 0u && !existed_before) {
            created_file = 1;
        }
    }

    sql_apply_limits(db);
    sqlite3_progress_handler(db, WRATH_SQL_PROGRESS_OPS, sql_deadline_progress, &g_sql_slots[slot]);
    sql_arm_deadline(slot);

    int ok = 1;
    if (sql_run_pragma(db, "PRAGMA busy_timeout = 5000;") != SQLITE_OK ||
        sql_run_pragma(db, "PRAGMA foreign_keys = ON;") != SQLITE_OK) {
        ok = 0;
    }
    if (ok && readonly == 0u) {
        if (sql_run_pragma(db, "PRAGMA journal_mode = WAL;") != SQLITE_OK ||
            sql_run_pragma(db, "PRAGMA synchronous = NORMAL;") != SQLITE_OK ||
            sql_run_pragma(db, "PRAGMA secure_delete = ON;") != SQLITE_OK) {
            ok = 0;
        }
    }
    g_sql_slots[slot].deadline_ns = 0u;
    if (!ok) {
        sqlite3_progress_handler(db, 0, NULL, NULL);
        (void)sqlite3_close_v2(db);
        if (created_file) {
            struct stat ust;
            if (lstat(cpath, &ust) == 0 && S_ISREG(ust.st_mode)) {
                (void)unlink(cpath);
            }
        }
        pthread_mutex_lock(&g_sql_mu);
        g_sql_slots[slot].in_use = 0;
        g_sql_slots[slot].busy = 0;
        g_sql_slots[slot].closing = 0;
        g_sql_slots[slot].db = NULL;
        g_sql_slots[slot].deadline_ns = 0u;
        pthread_mutex_unlock(&g_sql_mu);
        return WRATH_SQL_ERR_SQL;
    }

    pthread_mutex_lock(&g_sql_mu);
    g_sql_slots[slot].db = db;
    g_sql_slots[slot].busy = 0;
    pthread_mutex_unlock(&g_sql_mu);
    return slot;
}

int32_t wrath_hw_sql_exec(
    int32_t handle,
    const uint8_t *sql,
    uint64_t sql_len,
    uint8_t *err,
    uint64_t err_cap
) {
    sql_write_err(err, err_cap, NULL);
    if (sql_len == 0u) {
        sqlite3 *db = NULL;
        int32_t acq = sql_acquire(handle, &db, err, err_cap);
        if (acq < 0) {
            return acq;
        }
        sql_release(handle);
        return 0;
    }

    char stack_buf[WRATH_SQL_STACK_SQL_BYTES];
    const char *csql = NULL;
    char *heap = NULL;
    int32_t crc = sql_copy_query(sql, sql_len, stack_buf, &csql, &heap, err, err_cap);
    if (crc < 0) {
        return crc;
    }

    sqlite3 *db = NULL;
    int32_t acq = sql_acquire(handle, &db, err, err_cap);
    if (acq < 0) {
        free(heap);
        return acq;
    }

    sql_arm_deadline(handle);
    char *errmsg = NULL;
    int rc = sqlite3_exec(db, csql, NULL, NULL, &errmsg);
    int32_t out_rc = 0;
    if (rc != SQLITE_OK) {
        const char *msg = (errmsg != NULL) ? errmsg : sqlite3_errmsg(db);
        sql_write_err(err, err_cap, msg);
        out_rc = WRATH_SQL_ERR_SQL;
    }
    if (errmsg != NULL) {
        sqlite3_free(errmsg);
    }
    free(heap);
    sql_release(handle);
    return out_rc;
}

int32_t wrath_hw_sql_exec_params(
    int32_t handle,
    const uint8_t *sql,
    uint64_t sql_len,
    const uint8_t *params_json,
    uint64_t params_len,
    uint8_t *err,
    uint64_t err_cap
) {
    sql_write_err(err, err_cap, NULL);
    sqlite3 *db = NULL;
    int32_t acq = sql_acquire(handle, &db, err, err_cap);
    if (acq < 0) {
        return acq;
    }

    sql_arm_deadline(handle);
    sqlite3_stmt *stmt = NULL;
    int32_t rc = sql_prepare_single(db, sql, sql_len, &stmt, err, err_cap);
    if (rc < 0) {
        sql_release(handle);
        return rc;
    }

    rc = sql_bind_params(db, stmt, params_json, params_len, err, err_cap);
    if (rc < 0) {
        (void)sqlite3_finalize(stmt);
        sql_release(handle);
        return rc;
    }

    int sr = SQLITE_OK;
    for (;;) {
        sr = sqlite3_step(stmt);
        if (sr == SQLITE_ROW) {
            continue;
        }
        break;
    }

    int32_t result = 0;
    if (sr != SQLITE_DONE) {
        sql_write_err(err, err_cap, sqlite3_errmsg(db));
        result = (sr == SQLITE_NOMEM) ? WRATH_SQL_ERR_OOM : WRATH_SQL_ERR_SQL;
    } else {
        int changes = sqlite3_changes(db);
        result = (changes < 0) ? 0 : (int32_t)changes;
    }

    (void)sqlite3_finalize(stmt);
    sql_release(handle);
    return result;
}

int32_t wrath_hw_sql_query_json(
    int32_t handle,
    const uint8_t *sql,
    uint64_t sql_len,
    const uint8_t *params_json,
    uint64_t params_len,
    uint8_t *out,
    uint64_t out_cap,
    uint8_t *err,
    uint64_t err_cap
) {
    sql_write_err(err, err_cap, NULL);
    if (out_cap > 0u && out == NULL) {
        sql_write_err(err, err_cap, "output buffer pointer is null");
        return WRATH_SQL_ERR_BAD_ARG;
    }

    sqlite3 *db = NULL;
    int32_t acq = sql_acquire(handle, &db, err, err_cap);
    if (acq < 0) {
        return acq;
    }

    sql_arm_deadline(handle);
    sqlite3_stmt *stmt = NULL;
    int32_t rc = sql_prepare_single(db, sql, sql_len, &stmt, err, err_cap);
    if (rc < 0) {
        sql_release(handle);
        return rc;
    }
    int stmt_readonly = sqlite3_stmt_readonly(stmt);

    rc = sql_bind_params(db, stmt, params_json, params_len, err, err_cap);
    if (rc < 0) {
        (void)sqlite3_finalize(stmt);
        sql_release(handle);
        return rc;
    }

    SqlOut jb;
    jb.out = out;
    jb.cap = out_cap;
    jb.needed = 0u;
    jb.hard_overflow = 0;

    sql_out_byte(&jb, (uint8_t)'[');
    int ncols = sqlite3_column_count(stmt);
    uint64_t row_idx = 0u;
    int sr = SQLITE_DONE;

    for (;;) {
        sr = sqlite3_step(stmt);
        if (sr != SQLITE_ROW) {
            break;
        }
        if (row_idx > 0u) {
            sql_out_byte(&jb, (uint8_t)',');
        }
        sql_out_byte(&jb, (uint8_t)'{');
        for (int c = 0; c < ncols && !jb.hard_overflow; ++c) {
            if (c > 0) {
                sql_out_byte(&jb, (uint8_t)',');
            }
            const char *cname = sqlite3_column_name(stmt, c);
            if (cname == NULL) {
                cname = "";
            }
            sql_out_json_string(&jb, (const uint8_t *)cname, strlen(cname));
            sql_out_byte(&jb, (uint8_t)':');

            int ctype = sqlite3_column_type(stmt, c);
            switch (ctype) {
                case SQLITE_NULL:
                    sql_out_cstr(&jb, "null");
                    break;
                case SQLITE_INTEGER: {
                    sqlite3_int64 v = sqlite3_column_int64(stmt, c);
                    char nbuf[32];
                    int nw = snprintf(nbuf, sizeof(nbuf), "%lld", (long long)v);
                    if (nw > 0 && (size_t)nw < sizeof(nbuf)) {
                        sql_out_bytes(&jb, (const uint8_t *)nbuf, (size_t)nw);
                    } else {
                        sql_out_cstr(&jb, "null");
                    }
                    break;
                }
                case SQLITE_FLOAT: {
                    double d = sqlite3_column_double(stmt, c);
                    if (!isfinite(d)) {
                        sql_out_cstr(&jb, "null");
                    } else {
                        if (d == 0.0) {
                            d = 0.0;
                        }
                        char nbuf[64];
                        int nw = snprintf(nbuf, sizeof(nbuf), "%.17g", d);
                        if (nw > 0 && (size_t)nw < sizeof(nbuf)) {
                            sql_out_bytes(&jb, (const uint8_t *)nbuf, (size_t)nw);
                        } else {
                            sql_out_cstr(&jb, "null");
                        }
                    }
                    break;
                }
                case SQLITE_TEXT: {
                    const unsigned char *t = sqlite3_column_text(stmt, c);
                    int tlen = sqlite3_column_bytes(stmt, c);
                    sql_out_json_string(
                        &jb,
                        (const uint8_t *)t,
                        (t != NULL && tlen > 0) ? (size_t)tlen : 0u
                    );
                    break;
                }
                case SQLITE_BLOB: {
                    const unsigned char *bl = (const unsigned char *)sqlite3_column_blob(stmt, c);
                    int blen = sqlite3_column_bytes(stmt, c);
                    sql_out_hex_string(
                        &jb,
                        (const uint8_t *)bl,
                        (bl != NULL && blen > 0) ? (size_t)blen : 0u
                    );
                    break;
                }
                default:
                    sql_out_cstr(&jb, "null");
                    break;
            }
        }
        sql_out_byte(&jb, (uint8_t)'}');
        row_idx += 1u;
        if (jb.hard_overflow) {
            break;
        }
    }

    int32_t result = 0;
    if (!jb.hard_overflow && sr != SQLITE_DONE) {
        sql_write_err(err, err_cap, sqlite3_errmsg(db));
        result = (sr == SQLITE_NOMEM) ? WRATH_SQL_ERR_OOM : WRATH_SQL_ERR_SQL;
    } else {
        sql_out_byte(&jb, (uint8_t)']');
        if (jb.hard_overflow) {
            char msg[160];
            if (!stmt_readonly) {
                (void)snprintf(
                    msg,
                    sizeof(msg),
                    "mutating query output exceeds %llu bytes (cap %llu); retry refused",
                    (unsigned long long)WRATH_SQL_MAX_OUT_BYTES,
                    (unsigned long long)out_cap
                );
                sql_write_err(err, err_cap, msg);
                result = WRATH_SQL_ERR_NO_RETRY;
            } else {
                (void)snprintf(
                    msg,
                    sizeof(msg),
                    "output buffer too small: exceeds %llu bytes (cap %llu)",
                    (unsigned long long)WRATH_SQL_MAX_OUT_BYTES,
                    (unsigned long long)out_cap
                );
                sql_write_err(err, err_cap, msg);
                result = WRATH_SQL_ERR_BUF_TOO_SMALL;
            }
        } else if (jb.needed > out_cap) {
            char msg[160];
            if (!stmt_readonly) {
                (void)snprintf(
                    msg,
                    sizeof(msg),
                    "mutating query output too large: need %llu bytes (cap %llu); retry refused",
                    (unsigned long long)jb.needed,
                    (unsigned long long)out_cap
                );
                sql_write_err(err, err_cap, msg);
                result = WRATH_SQL_ERR_NO_RETRY;
            } else {
                (void)snprintf(
                    msg,
                    sizeof(msg),
                    "output buffer too small: need %llu bytes (cap %llu)",
                    (unsigned long long)jb.needed,
                    (unsigned long long)out_cap
                );
                sql_write_err(err, err_cap, msg);
                result = WRATH_SQL_ERR_BUF_TOO_SMALL;
            }
        } else {
            result = (int32_t)jb.needed;
        }
    }

    (void)sqlite3_finalize(stmt);
    sql_release(handle);
    return result;
}

int32_t wrath_hw_sql_close(int32_t handle) {
    sqlite3 *db = NULL;
    pthread_mutex_lock(&g_sql_mu);
    if (handle < 0 || handle >= WRATH_SQL_MAX_SLOTS) {
        pthread_mutex_unlock(&g_sql_mu);
        return WRATH_SQL_ERR_BAD_ARG;
    }
    WrathSqlSlot *s = &g_sql_slots[handle];
    if (!s->in_use || s->closing || s->db == NULL) {
        pthread_mutex_unlock(&g_sql_mu);
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (s->busy != 0) {
        s->closing = 1;
        sqlite3_interrupt(s->db);
    } else {
        db = s->db;
        s->in_use = 0;
        s->closing = 0;
        s->db = NULL;
        s->deadline_ns = 0u;
    }
    pthread_mutex_unlock(&g_sql_mu);
    if (db != NULL) {
        sqlite3_progress_handler(db, 0, NULL, NULL);
        (void)sqlite3_close_v2(db);
    }
    return 0;
}

int32_t wrath_hw_sql_backup_to(
    const uint8_t *src,
    uint64_t src_len,
    const uint8_t *dst,
    uint64_t dst_len,
    uint8_t *err,
    uint64_t err_cap
) {
    sql_write_err(err, err_cap, NULL);
    if (src == NULL || src_len == 0u || src_len >= (uint64_t)WRATH_SQL_MAX_PATH ||
        memchr(src, 0, (size_t)src_len) != NULL) {
        sql_write_err(err, err_cap, "invalid SQLite backup source path");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (dst == NULL || dst_len == 0u || dst_len >= (uint64_t)WRATH_SQL_MAX_PATH ||
        memchr(dst, 0, (size_t)dst_len) != NULL) {
        sql_write_err(err, err_cap, "invalid SQLite backup destination path");
        return WRATH_SQL_ERR_BAD_ARG;
    }

    char csrc[WRATH_SQL_MAX_PATH];
    char cdst[WRATH_SQL_MAX_PATH];
    memcpy(csrc, src, (size_t)src_len);
    csrc[src_len] = '\0';
    memcpy(cdst, dst, (size_t)dst_len);
    cdst[dst_len] = '\0';

    if (strcmp(csrc, ":memory:") == 0 || strcmp(cdst, ":memory:") == 0) {
        sql_write_err(err, err_cap, "SQLite backup requires filesystem paths");
        return WRATH_SQL_ERR_BAD_ARG;
    }
    if (strcmp(csrc, cdst) == 0) {
        sql_write_err(err, err_cap, "SQLite backup source and destination must differ");
        return WRATH_SQL_ERR_BAD_ARG;
    }

    struct stat src_st;
    struct stat dst_st;
    struct stat dst_open_st;
    int have_src_st = 0;
    int have_dst_st = 0;
    int have_dst_open_st = 0;
    int dst_created = 0;
    int32_t prep_src = sql_prepare_db_path(csrc, &src_st, &have_src_st, err, err_cap);
    if (prep_src < 0) {
        return prep_src;
    }
    if (!have_src_st) {
        sql_write_err(err, err_cap, "SQLite backup source does not exist");
        return WRATH_SQL_ERR_SQL;
    }

    int32_t prep_dst = sql_prepare_db_path(cdst, &dst_st, &have_dst_st, err, err_cap);
    if (prep_dst < 0) {
        return prep_dst;
    }
    if (have_dst_st && src_st.st_dev == dst_st.st_dev && src_st.st_ino == dst_st.st_ino) {
        sql_write_err(err, err_cap, "SQLite backup source and destination refer to the same file");
        return WRATH_SQL_ERR_BAD_ARG;
    }

    // Create a brand-new backup destination atomically at mode 0600 before SQLite writes data.
    // O_CREAT|O_EXCL fails with EEXIST without opening an FD when the file already exists, so it
    // never drops POSIX record locks held on any existing database inode.
    if (!have_dst_st) {
        int cfd = open(cdst, O_CREAT | O_EXCL | O_NOFOLLOW | O_RDWR | O_CLOEXEC, 0600);
        if (cfd >= 0) {
            if (fstat(cfd, &dst_st) != 0 || !S_ISREG(dst_st.st_mode)) {
                (void)close(cfd);
                sql_write_err(err, err_cap, "SQLite backup destination is not a regular file");
                return WRATH_SQL_ERR_BAD_ARG;
            }
            if ((dst_st.st_mode & 0777) != 0600) {
                (void)fchmod(cfd, 0600);
            }
            (void)close(cfd);
            dst_created = 1;
            have_dst_st = 1;
        } else if (errno == EEXIST) {
            prep_dst = sql_prepare_db_path(cdst, &dst_st, &have_dst_st, err, err_cap);
            if (prep_dst < 0) {
                return prep_dst;
            }
            if (have_dst_st && src_st.st_dev == dst_st.st_dev && src_st.st_ino == dst_st.st_ino) {
                sql_write_err(err, err_cap, "SQLite backup source and destination refer to the same file");
                return WRATH_SQL_ERR_BAD_ARG;
            }
        } else if (errno == ELOOP) {
            sql_write_err(err, err_cap, "refusing symlink SQLite backup destination");
            return WRATH_SQL_ERR_BAD_ARG;
        } else {
            sql_write_err(err, err_cap, strerror(errno));
            return WRATH_SQL_ERR_SQL;
        }
    }

    sqlite3 *src_db = NULL;
    sqlite3 *dst_db = NULL;
    int32_t out_rc = 0;
    int rc = sqlite3_open_v2(csrc, &src_db, SQLITE_OPEN_READONLY | WRATH_SQL_OPEN_NOFOLLOW, NULL);
    if (rc != SQLITE_OK || src_db == NULL) {
        sql_write_err(err, err_cap, (src_db != NULL) ? sqlite3_errmsg(src_db) : "failed to open source SQLite database");
        if (rc == SQLITE_NOMEM) {
            out_rc = WRATH_SQL_ERR_OOM;
        } else {
            out_rc = sql_is_symlink_path(csrc) ? WRATH_SQL_ERR_BAD_ARG : WRATH_SQL_ERR_SQL;
        }
        goto cleanup;
    }
    sql_apply_limits(src_db);
    (void)sql_run_pragma(src_db, "PRAGMA busy_timeout = 5000;");

    int dst_flags = SQLITE_OPEN_READWRITE | WRATH_SQL_OPEN_NOFOLLOW;
    if (!dst_created) {
        dst_flags |= SQLITE_OPEN_CREATE;
    }
    rc = sqlite3_open_v2(cdst, &dst_db, dst_flags, NULL);
    if (rc != SQLITE_OK || dst_db == NULL) {
        sql_write_err(err, err_cap, (dst_db != NULL) ? sqlite3_errmsg(dst_db) : "failed to open destination SQLite database");
        if (rc == SQLITE_NOMEM) {
            out_rc = WRATH_SQL_ERR_OOM;
        } else {
            out_rc = sql_is_symlink_path(cdst) ? WRATH_SQL_ERR_BAD_ARG : WRATH_SQL_ERR_SQL;
        }
        goto cleanup;
    }
    if (lstat(cdst, &dst_open_st) != 0 || S_ISLNK(dst_open_st.st_mode) || !S_ISREG(dst_open_st.st_mode)) {
        sql_write_err(err, err_cap, "SQLite backup destination is not a regular file");
        out_rc = WRATH_SQL_ERR_BAD_ARG;
        goto cleanup;
    }
    if (src_st.st_dev == dst_open_st.st_dev && src_st.st_ino == dst_open_st.st_ino) {
        sql_write_err(err, err_cap, "SQLite backup source and destination refer to the same file");
        out_rc = WRATH_SQL_ERR_BAD_ARG;
        goto cleanup;
    }
    if (dst_created && (dst_open_st.st_dev != dst_st.st_dev || dst_open_st.st_ino != dst_st.st_ino)) {
        sql_write_err(err, err_cap, "SQLite backup destination changed before open");
        out_rc = WRATH_SQL_ERR_BAD_ARG;
        goto cleanup;
    }
    have_dst_open_st = 1;
    sql_apply_limits(dst_db);
    (void)sql_run_pragma(dst_db, "PRAGMA busy_timeout = 5000;");

    sqlite3_backup *bk = sqlite3_backup_init(dst_db, "main", src_db, "main");
    if (bk == NULL) {
        sql_write_err(err, err_cap, sqlite3_errmsg(dst_db));
        out_rc = WRATH_SQL_ERR_SQL;
        goto cleanup;
    }

    int brc = SQLITE_OK;
    uint64_t start_ns = sql_now_ns();
    for (;;) {
        brc = sqlite3_backup_step(bk, -1);
        if (brc == SQLITE_DONE) {
            break;
        }
        if (brc == SQLITE_BUSY || brc == SQLITE_LOCKED || brc == SQLITE_OK) {
            uint64_t now_ns = sql_now_ns();
            if (start_ns != 0u && now_ns != 0u && (now_ns - start_ns) >= WRATH_SQL_DEADLINE_NS) {
                break;
            }
            struct timespec req;
            req.tv_sec = 0;
            req.tv_nsec = 10000000L;
            (void)nanosleep(&req, NULL);
            continue;
        }
        break;
    }
    int frc = sqlite3_backup_finish(bk);
    if (brc != SQLITE_DONE || frc != SQLITE_OK) {
        sql_write_err(err, err_cap, sqlite3_errmsg(dst_db));
        if (brc == SQLITE_BUSY || brc == SQLITE_LOCKED) {
            out_rc = WRATH_SQL_ERR_BUSY;
        } else if (brc == SQLITE_NOMEM || frc == SQLITE_NOMEM) {
            out_rc = WRATH_SQL_ERR_OOM;
        } else {
            out_rc = WRATH_SQL_ERR_SQL;
        }
    } else if (sql_reject_sidecar_symlinks(cdst, err, err_cap) < 0) {
        out_rc = WRATH_SQL_ERR_BAD_ARG;
    } else if (sql_run_pragma(dst_db, "PRAGMA locking_mode = EXCLUSIVE;") != SQLITE_OK ||
               sql_run_pragma(dst_db, "PRAGMA journal_mode = DELETE;") != SQLITE_OK ||
               sql_run_pragma(dst_db, "PRAGMA locking_mode = NORMAL;") != SQLITE_OK) {
        // Normalize copied WAL-mode snapshots to rollback-journal (DELETE) mode so standalone
        // restored files without -wal/-shm sidecars can be opened read-only (e.g. macOS SQLite).
        sql_write_err(err, err_cap, sqlite3_errmsg(dst_db));
        out_rc = WRATH_SQL_ERR_SQL;
    }

cleanup:
    if (dst_db != NULL) {
        (void)sqlite3_close_v2(dst_db);
    }
    if (src_db != NULL) {
        (void)sqlite3_close_v2(src_db);
    }
    if (out_rc == 0) {
        // dst_db is now closed; verify the destination via O_NOFOLLOW + fstat and enforce mode 0600 with fchmod.
        int dfd = open(cdst, O_RDONLY | O_NOFOLLOW | O_CLOEXEC);
        if (dfd < 0) {
            if (errno == ELOOP) {
                sql_write_err(err, err_cap, "refusing symlink SQLite backup destination");
                out_rc = WRATH_SQL_ERR_BAD_ARG;
            } else {
                sql_write_err(err, err_cap, strerror(errno));
                out_rc = WRATH_SQL_ERR_SQL;
            }
        } else {
            struct stat fst;
            if (fstat(dfd, &fst) != 0 || !S_ISREG(fst.st_mode)) {
                sql_write_err(err, err_cap, "SQLite backup destination is not a regular file");
                out_rc = WRATH_SQL_ERR_BAD_ARG;
            } else if (src_st.st_dev == fst.st_dev && src_st.st_ino == fst.st_ino) {
                sql_write_err(err, err_cap, "SQLite backup source and destination refer to the same file");
                out_rc = WRATH_SQL_ERR_BAD_ARG;
            } else if (have_dst_open_st && (fst.st_dev != dst_open_st.st_dev || fst.st_ino != dst_open_st.st_ino)) {
                sql_write_err(err, err_cap, "SQLite backup destination changed during backup");
                out_rc = WRATH_SQL_ERR_BAD_ARG;
            } else if ((fst.st_mode & 0777) != 0600 && fchmod(dfd, 0600) != 0) {
                sql_write_err(err, err_cap, strerror(errno));
                out_rc = WRATH_SQL_ERR_SQL;
            }
            (void)close(dfd);
        }
    }
    if (out_rc != 0 && dst_created) {
        struct stat ust;
        if (lstat(cdst, &ust) == 0 && S_ISREG(ust.st_mode) &&
            (!have_dst_st || (ust.st_dev == dst_st.st_dev && ust.st_ino == dst_st.st_ino))) {
            (void)unlink(cdst);
        }
    }
    return out_rc;
}
