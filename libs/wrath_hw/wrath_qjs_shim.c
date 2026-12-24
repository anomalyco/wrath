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

#include <limits.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(__linux__)
#include <errno.h>
#include <sys/random.h>
#endif

#include "quickjs.h"

#define WRATH_JS_MAX_SLOTS 32

#define WRATH_JS_MEM_MIN_BYTES (1ULL * 1024ULL * 1024ULL)
#define WRATH_JS_MEM_DEFAULT_BYTES (8ULL * 1024ULL * 1024ULL)
#define WRATH_JS_MEM_MAX_BYTES (16ULL * 1024ULL * 1024ULL)

#define WRATH_JS_STACK_MIN_BYTES (64ULL * 1024ULL)
#define WRATH_JS_STACK_DEFAULT_BYTES (512ULL * 1024ULL)
#define WRATH_JS_STACK_MAX_BYTES (1024ULL * 1024ULL)

#define WRATH_JS_OUTBOX_MAX_BYTES (2ULL * 1024ULL * 1024ULL)
#define WRATH_QJS_MAX_OUTBOX_OPS 128u
#define WRATH_JS_OUTBOX_SHRINK_THRESHOLD (64ULL * 1024ULL)
#define WRATH_JS_MAX_SRC_BYTES (4ULL * 1024ULL * 1024ULL)
#define WRATH_JS_MAX_INBOX_BYTES (4ULL * 1024ULL * 1024ULL)
#define WRATH_JS_MAX_NAME_BYTES 255u
#define WRATH_JS_MAX_JOBS 4096
#define WRATH_JS_MAX_RANDOM_BYTES 1024

#define WRATH_JS_ERR_BAD_ARG (-1)
#define WRATH_JS_ERR_TABLE_FULL (-2)
#define WRATH_JS_ERR_INIT (-3)
#define WRATH_JS_ERR_BUSY (-4)
#define WRATH_JS_ERR_EXCEPTION (-5)
#define WRATH_JS_ERR_OOM (-6)
#define WRATH_JS_ERR_TIMEOUT (-7)
#define WRATH_JS_ERR_BUF_TOO_SMALL (-8)
#define WRATH_JS_ERR_JOB_LIMIT (-9)
#define WRATH_JS_ERR_OUTBOX_FULL (-10)

typedef struct {
    int in_use;
    int initializing;
    int busy;
    int closing;
    int timed_out;
    int outbox_overflow;
    _Atomic int cancelled;
    _Atomic int has_deadline;
    _Atomic uint64_t deadline_ns;
    JSRuntime *rt;
    JSContext *ctx;
    uint8_t *outbox;
    size_t outbox_len;
    size_t outbox_cap;
    size_t outbox_count;
} WrathJsSlot;

static pthread_mutex_t g_js_mu = PTHREAD_MUTEX_INITIALIZER;
static WrathJsSlot g_js_slots[WRATH_JS_MAX_SLOTS];

static uint64_t qjs_now_ns(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0 || ts.tv_sec < 0) {
        return 0u;
    }
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static size_t qjs_clamp_mem(uint64_t mem_limit_bytes) {
    uint64_t v = (mem_limit_bytes == 0u) ? WRATH_JS_MEM_DEFAULT_BYTES : mem_limit_bytes;
    if (v < WRATH_JS_MEM_MIN_BYTES) {
        v = WRATH_JS_MEM_MIN_BYTES;
    } else if (v > WRATH_JS_MEM_MAX_BYTES) {
        v = WRATH_JS_MEM_MAX_BYTES;
    }
    return (size_t)v;
}

static size_t qjs_clamp_stack(uint64_t max_stack_bytes) {
    uint64_t v = (max_stack_bytes == 0u) ? WRATH_JS_STACK_DEFAULT_BYTES : max_stack_bytes;
    if (v < WRATH_JS_STACK_MIN_BYTES) {
        v = WRATH_JS_STACK_MIN_BYTES;
    } else if (v > WRATH_JS_STACK_MAX_BYTES) {
        v = WRATH_JS_STACK_MAX_BYTES;
    }
    return (size_t)v;
}

static void qjs_arm_deadline(WrathJsSlot *slot, uint32_t timeout_ms) {
    uint64_t now = qjs_now_ns();
    uint64_t add = (uint64_t)timeout_ms * 1000000ULL;
    uint64_t deadline = (UINT64_MAX - now < add) ? UINT64_MAX : (now + add);
    slot->timed_out = 0;
    slot->outbox_overflow = 0;
    if (atomic_load_explicit(&slot->cancelled, memory_order_acquire) != 0) {
        slot->timed_out = 1;
        deadline = 0u;
    }
    atomic_store_explicit(&slot->deadline_ns, deadline, memory_order_relaxed);
    atomic_store_explicit(&slot->has_deadline, 1, memory_order_release);
}

static void qjs_disarm_deadline(WrathJsSlot *slot) {
    atomic_store_explicit(&slot->has_deadline, 0, memory_order_release);
    atomic_store_explicit(&slot->deadline_ns, UINT64_MAX, memory_order_relaxed);
}

static int qjs_deadline_expired(WrathJsSlot *slot) {
    if (slot->timed_out != 0) {
        return 1;
    }
    if (atomic_load_explicit(&slot->cancelled, memory_order_acquire) != 0) {
        slot->timed_out = 1;
        return 1;
    }
    if (atomic_load_explicit(&slot->has_deadline, memory_order_acquire) == 0) {
        return 0;
    }
    uint64_t deadline = atomic_load_explicit(&slot->deadline_ns, memory_order_relaxed);
    if (qjs_now_ns() >= deadline) {
        slot->timed_out = 1;
        return 1;
    }
    return 0;
}

static int qjs_interrupt_handler(JSContext *ctx, void *opaque) {
    (void)ctx;
    WrathJsSlot *slot = (WrathJsSlot *)opaque;
    if (slot == NULL) {
        return 0;
    }
    return qjs_deadline_expired(slot);
}

static size_t qjs_utf8_trim_tail(const uint8_t *buf, size_t len) {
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

static size_t qjs_append_err_bytes(
    uint8_t *err,
    uint64_t err_cap,
    size_t pos,
    const char *src,
    size_t src_len
) {
    if (err == NULL || err_cap == 0u || src == NULL || src_len == 0u) {
        return pos;
    }
    size_t max_len = (err_cap - 1u > (uint64_t)SIZE_MAX) ? SIZE_MAX : (size_t)(err_cap - 1u);
    if (pos >= max_len) {
        err[max_len] = 0u;
        return max_len;
    }
    size_t avail = max_len - pos;
    size_t copy_n = (src_len < avail) ? src_len : avail;
    for (size_t i = 0u; i < copy_n; ++i) {
        uint8_t b = (uint8_t)src[i];
        err[pos + i] = (b == 0u) ? (uint8_t)' ' : b;
    }
    size_t next_pos = pos + copy_n;
    if (copy_n < src_len) {
        next_pos = qjs_utf8_trim_tail(err, next_pos);
    }
    err[next_pos] = 0u;
    return next_pos;
}

static void qjs_write_err_cstr(uint8_t *err, uint64_t err_cap, const char *msg) {
    if (err == NULL || err_cap == 0u) {
        return;
    }
    err[0] = 0u;
    if (msg != NULL) {
        (void)qjs_append_err_bytes(err, err_cap, 0u, msg, strlen(msg));
    }
}

static int32_t qjs_write_null_out(uint8_t *out, uint64_t out_cap, uint8_t *err, uint64_t err_cap) {
    if (out_cap < 4u) {
        qjs_write_err_cstr(err, err_cap, "output buffer too small");
        return WRATH_JS_ERR_BUF_TOO_SMALL;
    }
    memcpy(out, "null", 4u);
    return 4;
}

static void qjs_clear_outbox(WrathJsSlot *slot) {
    slot->outbox_len = 0u;
    slot->outbox_count = 0u;
    slot->outbox_overflow = 0;
    if (slot->outbox != NULL && slot->outbox_cap > (size_t)WRATH_JS_OUTBOX_SHRINK_THRESHOLD) {
        free(slot->outbox);
        slot->outbox = NULL;
        slot->outbox_cap = 0u;
    }
}

static void qjs_destroy_resources(JSRuntime *rt, JSContext *ctx, uint8_t *outbox) {
    if (ctx != NULL) {
        JS_FreeContext(ctx);
    }
    if (rt != NULL) {
        JS_FreeRuntime(rt);
    }
    free(outbox);
}

static void qjs_delete_global(JSContext *ctx, JSValueConst global, const char *name) {
    JSAtom atom = JS_NewAtom(ctx, name);
    if (atom != JS_ATOM_NULL) {
        (void)JS_DeleteProperty(ctx, global, atom, 0);
        JS_FreeAtom(ctx, atom);
    }
}

static JSModuleDef *qjs_mod_loader_deny(JSContext *ctx, const char *module_name, void *opaque) {
    (void)opaque;
    JS_ThrowReferenceError(
        ctx,
        "module imports are disabled in sandbox: %s",
        (module_name != NULL) ? module_name : ""
    );
    return NULL;
}

static JSValue qjs_host_post(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    WrathJsSlot *slot = (WrathJsSlot *)JS_GetContextOpaque(ctx);
    if (slot == NULL) {
        return JS_ThrowInternalError(ctx, "invalid VM context");
    }
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "__wrath_host_post requires 1 argument");
    }
    if (!JS_IsString(argv[0])) {
        return JS_ThrowTypeError(ctx, "__wrath_host_post argument must be a JSON string");
    }

    size_t len = 0u;
    const char *s = JS_ToCStringLen(ctx, &len, argv[0]);
    if (s == NULL) {
        if (!JS_HasException(ctx)) {
            return JS_ThrowOutOfMemory(ctx);
        }
        return JS_EXCEPTION;
    }
    if (len == 0u) {
        JS_FreeCString(ctx, s);
        return JS_ThrowTypeError(ctx, "__wrath_host_post argument must be non-empty JSON");
    }
    if (memchr(s, 0, len) != NULL) {
        JS_FreeCString(ctx, s);
        return JS_ThrowTypeError(ctx, "__wrath_host_post argument must not contain NUL");
    }

    if (slot->outbox_count >= (size_t)WRATH_QJS_MAX_OUTBOX_OPS) {
        slot->outbox_overflow = 1;
        JS_FreeCString(ctx, s);
        return JS_ThrowRangeError(ctx, "outbox capacity exceeded (max 128 entries)");
    }

    size_t max_body = (size_t)(WRATH_JS_OUTBOX_MAX_BYTES - 2u);
    size_t sep = (slot->outbox_count > 0u) ? 1u : 0u;
    if (len > max_body || sep > max_body - len || slot->outbox_len > max_body - len - sep) {
        slot->outbox_overflow = 1;
        JS_FreeCString(ctx, s);
        return JS_ThrowRangeError(ctx, "outbox capacity exceeded (max 2097152 bytes)");
    }

    /* Validate that each entry is a single well-formed RFC 8259 JSON value so outbox framing cannot be broken. */
    JSValue parsed = JS_ParseJSON(ctx, s, len, "<outbox>");
    if (JS_IsException(parsed)) {
        JS_FreeCString(ctx, s);
        return JS_EXCEPTION;
    }
    JS_FreeValue(ctx, parsed);

    size_t needed = slot->outbox_len + sep + len;
    if (needed > slot->outbox_cap) {
        size_t new_cap = (slot->outbox_cap == 0u) ? 4096u : slot->outbox_cap;
        while (new_cap < needed) {
            if (new_cap >= max_body / 2u) {
                new_cap = max_body;
                break;
            }
            new_cap *= 2u;
        }
        if (new_cap > max_body) {
            new_cap = max_body;
        }
        uint8_t *nb = (uint8_t *)realloc(slot->outbox, new_cap);
        if (nb == NULL) {
            JS_FreeCString(ctx, s);
            return JS_ThrowOutOfMemory(ctx);
        }
        slot->outbox = nb;
        slot->outbox_cap = new_cap;
    }

    if (sep != 0u) {
        slot->outbox[slot->outbox_len] = (uint8_t)',';
    }
    memcpy(slot->outbox + slot->outbox_len + sep, s, len);
    slot->outbox_len = needed;
    slot->outbox_count += 1u;

    JS_FreeCString(ctx, s);
    return JS_UNDEFINED;
}

static int qjs_fill_random(uint8_t *buf, size_t len) {
#if defined(__APPLE__)
    arc4random_buf(buf, len);
    return 0;
#elif defined(__linux__)
    size_t off = 0u;
    while (off < len) {
        ssize_t got = getrandom(buf + off, len - off, 0u);
        if (got < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        if (got == 0) {
            return -1;
        }
        off += (size_t)got;
    }
    return 0;
#else
    (void)buf;
    (void)len;
    return -1;
#endif
}

static JSValue qjs_random_hex(JSContext *ctx, JSValueConst this_val, int argc, JSValueConst *argv) {
    (void)this_val;
    if (argc < 1) {
        return JS_ThrowTypeError(ctx, "__wrath_random_hex requires 1 argument");
    }
    if (!JS_IsNumber(argv[0])) {
        return JS_ThrowRangeError(ctx, "__wrath_random_hex length must be an integer in 1..1024");
    }
    double dv = 0.0;
    if (JS_ToFloat64(ctx, &dv, argv[0]) < 0) {
        return JS_EXCEPTION;
    }
    if (!(dv >= 1.0 && dv <= (double)WRATH_JS_MAX_RANDOM_BYTES)) {
        return JS_ThrowRangeError(ctx, "__wrath_random_hex length must be an integer in 1..1024");
    }
    int32_t n = (int32_t)dv;
    if ((double)n != dv) {
        return JS_ThrowRangeError(ctx, "__wrath_random_hex length must be an integer in 1..1024");
    }

    uint8_t raw[WRATH_JS_MAX_RANDOM_BYTES];
    if (qjs_fill_random(raw, (size_t)n) != 0) {
        volatile uint8_t *vr = raw;
        for (int32_t i = 0; i < n; ++i) {
            vr[i] = 0u;
        }
        return JS_ThrowInternalError(ctx, "OS CSPRNG unavailable");
    }

    static const char k_hex[] = "0123456789abcdef";
    char hex[WRATH_JS_MAX_RANDOM_BYTES * 2];
    for (int32_t i = 0; i < n; ++i) {
        uint8_t b = raw[i];
        hex[i * 2] = k_hex[(b >> 4) & 0x0fu];
        hex[i * 2 + 1] = k_hex[b & 0x0fu];
    }
    JSValue out = JS_NewStringLen(ctx, hex, (size_t)n * 2u);
    volatile uint8_t *vr = raw;
    for (int32_t i = 0; i < n; ++i) {
        vr[i] = 0u;
    }
    volatile char *vh = hex;
    for (int32_t i = 0; i < n * 2; ++i) {
        vh[i] = '\0';
    }
    return out;
}

static int32_t qjs_acquire(int32_t handle, WrathJsSlot **out_slot) {
    pthread_mutex_lock(&g_js_mu);
    if (handle < 0 || handle >= WRATH_JS_MAX_SLOTS) {
        pthread_mutex_unlock(&g_js_mu);
        return WRATH_JS_ERR_BAD_ARG;
    }
    WrathJsSlot *s = &g_js_slots[handle];
    if (!s->in_use || s->initializing || s->closing || s->rt == NULL || s->ctx == NULL) {
        pthread_mutex_unlock(&g_js_mu);
        return WRATH_JS_ERR_BAD_ARG;
    }
    if (s->busy != 0) {
        pthread_mutex_unlock(&g_js_mu);
        return WRATH_JS_ERR_BUSY;
    }
    s->busy = 1;
    *out_slot = s;
    pthread_mutex_unlock(&g_js_mu);
    return 0;
}

static void qjs_release(int32_t handle) {
    JSRuntime *rt = NULL;
    JSContext *ctx = NULL;
    uint8_t *outbox = NULL;

    pthread_mutex_lock(&g_js_mu);
    if (handle >= 0 && handle < WRATH_JS_MAX_SLOTS) {
        WrathJsSlot *s = &g_js_slots[handle];
        s->busy = 0;
        if (s->closing) {
            rt = s->rt;
            ctx = s->ctx;
            outbox = s->outbox;
            s->in_use = 0;
            s->initializing = 0;
            s->closing = 0;
            s->timed_out = 0;
            s->outbox_overflow = 0;
            atomic_store_explicit(&s->cancelled, 0, memory_order_relaxed);
            atomic_store_explicit(&s->has_deadline, 0, memory_order_relaxed);
            atomic_store_explicit(&s->deadline_ns, UINT64_MAX, memory_order_relaxed);
            s->rt = NULL;
            s->ctx = NULL;
            s->outbox = NULL;
            s->outbox_len = 0u;
            s->outbox_cap = 0u;
            s->outbox_count = 0u;
        }
    }
    pthread_mutex_unlock(&g_js_mu);

    if (rt != NULL || ctx != NULL || outbox != NULL) {
        qjs_destroy_resources(rt, ctx, outbox);
    }
}

static int32_t qjs_format_exception_val(
    WrathJsSlot *slot,
    JSContext *ctx,
    JSValueConst exc,
    uint8_t *err,
    uint64_t err_cap
) {
    if (slot->timed_out != 0) {
        qjs_write_err_cstr(err, err_cap, "JS execution timed out");
        return WRATH_JS_ERR_TIMEOUT;
    }
    if (JS_IsNull(exc) || JS_IsUndefined(exc)) {
        qjs_write_err_cstr(err, err_cap, "InternalError: out of memory");
        return WRATH_JS_ERR_OOM;
    }

    size_t msg_len = 0u;
    const char *msg = JS_ToCStringLen(ctx, &msg_len, exc);
    if (msg == NULL) {
        if (JS_HasException(ctx)) {
            JSValue inner = JS_GetException(ctx);
            JS_FreeValue(ctx, inner);
        }
        if (slot->timed_out != 0) {
            qjs_write_err_cstr(err, err_cap, "JS execution timed out");
            return WRATH_JS_ERR_TIMEOUT;
        }
        qjs_write_err_cstr(err, err_cap, "InternalError: out of memory");
        return WRATH_JS_ERR_OOM;
    }

    int is_oom = (msg_len >= 28u && strncmp(msg, "InternalError: out of memory", 28u) == 0);
    int is_outbox = (slot->outbox_overflow != 0 && strstr(msg, "outbox capacity exceeded") != NULL);

    if (err != NULL && err_cap > 0u) {
        err[0] = 0u;
        size_t pos = qjs_append_err_bytes(err, err_cap, 0u, msg, msg_len);
        if (JS_IsError(exc) && slot->timed_out == 0 && pos == msg_len && err_cap > 2u && (uint64_t)pos < err_cap - 2u) {
            JSValue stack = JS_GetPropertyStr(ctx, exc, "stack");
            if (JS_IsException(stack)) {
                JSValue inner = JS_GetException(ctx);
                JS_FreeValue(ctx, inner);
            } else if (!JS_IsUndefined(stack) && !JS_IsNull(stack)) {
                size_t st_len = 0u;
                const char *st = JS_ToCStringLen(ctx, &st_len, stack);
                if (st != NULL) {
                    if (st_len > 0u) {
                        pos = qjs_append_err_bytes(err, err_cap, pos, "\n", 1u);
                        (void)qjs_append_err_bytes(err, err_cap, pos, st, st_len);
                    }
                    JS_FreeCString(ctx, st);
                } else if (JS_HasException(ctx)) {
                    JSValue inner = JS_GetException(ctx);
                    JS_FreeValue(ctx, inner);
                }
            }
            JS_FreeValue(ctx, stack);
        }
    }

    JS_FreeCString(ctx, msg);

    if (slot->timed_out != 0) {
        qjs_write_err_cstr(err, err_cap, "JS execution timed out");
        return WRATH_JS_ERR_TIMEOUT;
    }
    if (is_oom) {
        return WRATH_JS_ERR_OOM;
    }
    if (is_outbox) {
        return WRATH_JS_ERR_OUTBOX_FULL;
    }
    return WRATH_JS_ERR_EXCEPTION;
}

static int32_t qjs_handle_exception(
    WrathJsSlot *slot,
    JSContext *ctx,
    uint8_t *err,
    uint64_t err_cap
) {
    JSValue exc = JS_GetException(ctx);
    int32_t rc = qjs_format_exception_val(slot, ctx, exc, err, err_cap);
    JS_FreeValue(ctx, exc);
    return rc;
}

static int32_t qjs_pump_jobs(WrathJsSlot *slot, JSRuntime *rt, uint8_t *err, uint64_t err_cap) {
    for (int i = 0; i < WRATH_JS_MAX_JOBS; ++i) {
        if (!JS_IsJobPending(rt)) {
            return 0;
        }
        if (qjs_deadline_expired(slot)) {
            qjs_write_err_cstr(err, err_cap, "JS execution timed out");
            return WRATH_JS_ERR_TIMEOUT;
        }
        JSContext *job_ctx = NULL;
        int jr = JS_ExecutePendingJob(rt, &job_ctx);
        if (jr == 0) {
            return 0;
        }
        if (jr < 0) {
            return qjs_handle_exception(slot, (job_ctx != NULL) ? job_ctx : slot->ctx, err, err_cap);
        }
    }
    if (JS_IsJobPending(rt)) {
        qjs_write_err_cstr(err, err_cap, "pending promise job limit exceeded (4096)");
        return WRATH_JS_ERR_JOB_LIMIT;
    }
    return 0;
}

int32_t wrath_hw_js_available(void) {
    return 1;
}

int32_t wrath_hw_js_new(uint64_t mem_limit_bytes, uint64_t max_stack_bytes) {
    size_t mem_limit = qjs_clamp_mem(mem_limit_bytes);
    size_t stack_limit = qjs_clamp_stack(max_stack_bytes);

    int32_t handle = -1;
    pthread_mutex_lock(&g_js_mu);
    for (int32_t i = 0; i < WRATH_JS_MAX_SLOTS; ++i) {
        if (!g_js_slots[i].in_use) {
            WrathJsSlot *s = &g_js_slots[i];
            memset(s, 0, sizeof(*s));
            s->in_use = 1;
            s->initializing = 1;
            s->busy = 1;
            atomic_store_explicit(&s->cancelled, 0, memory_order_relaxed);
            atomic_store_explicit(&s->has_deadline, 0, memory_order_relaxed);
            atomic_store_explicit(&s->deadline_ns, UINT64_MAX, memory_order_relaxed);
            handle = i;
            break;
        }
    }
    pthread_mutex_unlock(&g_js_mu);

    if (handle < 0) {
        return WRATH_JS_ERR_TABLE_FULL;
    }

    WrathJsSlot *slot = &g_js_slots[handle];
    JSRuntime *rt = JS_NewRuntime();
    JSContext *ctx = NULL;
    if (rt == NULL) {
        goto fail;
    }

    JS_SetMemoryLimit(rt, mem_limit);
    JS_SetMaxStackSize(rt, stack_limit);
    JS_SetCanBlock(rt, false);
    JS_SetInterruptHandler(rt, qjs_interrupt_handler, slot);
    JS_SetModuleLoaderFunc(rt, NULL, qjs_mod_loader_deny, NULL);

    ctx = JS_NewContext(rt);
    if (ctx == NULL) {
        goto fail;
    }
    JS_SetContextOpaque(ctx, slot);

    JSValue global = JS_GetGlobalObject(ctx);
    qjs_delete_global(ctx, global, "SharedArrayBuffer");
    qjs_delete_global(ctx, global, "Atomics");

    JSValue post_fn = JS_NewCFunction(ctx, qjs_host_post, "__wrath_host_post", 1);
    if (JS_IsException(post_fn)) {
        JS_FreeValue(ctx, global);
        goto fail;
    }
    if (JS_SetPropertyStr(ctx, global, "__wrath_host_post", post_fn) < 0) {
        JS_FreeValue(ctx, global);
        goto fail;
    }
    JSValue rand_fn = JS_NewCFunction(ctx, qjs_random_hex, "__wrath_random_hex", 1);
    if (JS_IsException(rand_fn)) {
        JS_FreeValue(ctx, global);
        goto fail;
    }
    if (JS_SetPropertyStr(ctx, global, "__wrath_random_hex", rand_fn) < 0) {
        JS_FreeValue(ctx, global);
        goto fail;
    }
    JS_FreeValue(ctx, global);

    pthread_mutex_lock(&g_js_mu);
    slot->rt = rt;
    slot->ctx = ctx;
    slot->initializing = 0;
    slot->busy = 0;
    pthread_mutex_unlock(&g_js_mu);
    return handle;

fail:
    qjs_destroy_resources(rt, ctx, NULL);
    pthread_mutex_lock(&g_js_mu);
    slot->in_use = 0;
    slot->initializing = 0;
    slot->busy = 0;
    slot->closing = 0;
    atomic_store_explicit(&slot->cancelled, 0, memory_order_relaxed);
    slot->rt = NULL;
    slot->ctx = NULL;
    pthread_mutex_unlock(&g_js_mu);
    return WRATH_JS_ERR_INIT;
}

int32_t wrath_hw_js_eval(
    int32_t handle,
    const uint8_t *src,
    uint64_t src_len,
    const uint8_t *name,
    uint64_t name_len,
    uint8_t is_module,
    uint32_t timeout_ms,
    uint8_t *out,
    uint64_t out_cap,
    uint8_t *err,
    uint64_t err_cap
) {
    if (err != NULL && err_cap > 0u) {
        err[0] = 0u;
    }
    if ((src_len > 0u && src == NULL)
        || src_len > WRATH_JS_MAX_SRC_BYTES
        || (name_len > 0u && name == NULL)
        || name_len > (uint64_t)WRATH_JS_MAX_NAME_BYTES
        || is_module > 1u
        || (out_cap > 0u && out == NULL)
        || (err_cap > 0u && err == NULL)) {
        qjs_write_err_cstr(err, err_cap, "invalid argument to JS eval");
        return WRATH_JS_ERR_BAD_ARG;
    }

    char cname[WRATH_JS_MAX_NAME_BYTES + 1u];
    if (name_len == 0u) {
        memcpy(cname, "<eval>", 7u);
    } else {
        if (memchr(name, 0, (size_t)name_len) != NULL) {
            qjs_write_err_cstr(err, err_cap, "script name must not contain NUL");
            return WRATH_JS_ERR_BAD_ARG;
        }
        memcpy(cname, name, (size_t)name_len);
        cname[name_len] = '\0';
    }

    char *src_buf = (char *)malloc((size_t)src_len + 1u);
    if (src_buf == NULL) {
        qjs_write_err_cstr(err, err_cap, "host out of memory copying JS source");
        return WRATH_JS_ERR_OOM;
    }
    if (src_len > 0u) {
        memcpy(src_buf, src, (size_t)src_len);
    }
    src_buf[src_len] = '\0';

    WrathJsSlot *slot = NULL;
    int32_t acq = qjs_acquire(handle, &slot);
    if (acq < 0) {
        free(src_buf);
        qjs_write_err_cstr(
            err,
            err_cap,
            (acq == WRATH_JS_ERR_BUSY) ? "JS VM handle is busy" : "invalid or closed JS VM handle"
        );
        return acq;
    }

    JSRuntime *rt = slot->rt;
    JSContext *ctx = slot->ctx;
    int32_t rc = 0;

    JS_UpdateStackTop(rt);
    qjs_arm_deadline(slot, timeout_ms);
    if (slot->timed_out != 0) {
        free(src_buf);
        src_buf = NULL;
        qjs_write_err_cstr(err, err_cap, "JS execution timed out");
        rc = WRATH_JS_ERR_TIMEOUT;
        goto done;
    }

    int eval_flags = (is_module != 0u) ? JS_EVAL_TYPE_MODULE : JS_EVAL_TYPE_GLOBAL;
    JSValue val = JS_Eval(ctx, src_buf, (size_t)src_len, cname, eval_flags);
    free(src_buf);
    src_buf = NULL;

    if (JS_IsException(val)) {
        rc = qjs_handle_exception(slot, ctx, err, err_cap);
        goto done;
    }

    int32_t pump_rc = qjs_pump_jobs(slot, rt, err, err_cap);
    if (pump_rc < 0) {
        JS_FreeValue(ctx, val);
        rc = pump_rc;
        goto done;
    }

    if (is_module != 0u) {
        JSPromiseStateEnum ps = JS_PromiseState(ctx, val);
        if (ps == JS_PROMISE_REJECTED) {
            JSValue reason = JS_PromiseResult(ctx, val);
            JS_FreeValue(ctx, val);
            rc = qjs_format_exception_val(slot, ctx, reason, err, err_cap);
            JS_FreeValue(ctx, reason);
            goto done;
        }
        JS_FreeValue(ctx, val);
        rc = qjs_write_null_out(out, out_cap, err, err_cap);
        goto done;
    }

    if (JS_IsUndefined(val) || JS_IsNull(val)) {
        JS_FreeValue(ctx, val);
        rc = qjs_write_null_out(out, out_cap, err, err_cap);
        goto done;
    }

    JSValue json_val = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
    JS_FreeValue(ctx, val);
    if (JS_IsException(json_val)) {
        rc = qjs_handle_exception(slot, ctx, err, err_cap);
        goto done;
    }
    if (JS_IsUndefined(json_val) || JS_IsNull(json_val)) {
        JS_FreeValue(ctx, json_val);
        rc = qjs_write_null_out(out, out_cap, err, err_cap);
        goto done;
    }

    size_t jlen = 0u;
    const char *jstr = JS_ToCStringLen(ctx, &jlen, json_val);
    if (jstr == NULL) {
        JS_FreeValue(ctx, json_val);
        rc = qjs_handle_exception(slot, ctx, err, err_cap);
        goto done;
    }
    if (jlen > (size_t)INT32_MAX || (uint64_t)jlen > out_cap) {
        JS_FreeCString(ctx, jstr);
        JS_FreeValue(ctx, json_val);
        qjs_write_err_cstr(err, err_cap, "output buffer too small");
        rc = WRATH_JS_ERR_BUF_TOO_SMALL;
        goto done;
    }
    if (jlen > 0u) {
        memcpy(out, jstr, jlen);
    }
    JS_FreeCString(ctx, jstr);
    JS_FreeValue(ctx, json_val);
    rc = (int32_t)jlen;

done:
    if (rc < 0 && rc != WRATH_JS_ERR_BUF_TOO_SMALL) {
        qjs_clear_outbox(slot);
    }
    qjs_disarm_deadline(slot);
    qjs_release(handle);
    return rc;
}

int32_t wrath_hw_js_step(
    int32_t handle,
    const uint8_t *inbox,
    uint64_t inbox_len,
    uint32_t timeout_ms,
    uint8_t *outbox,
    uint64_t outbox_cap,
    uint8_t *err,
    uint64_t err_cap
) {
    if (err != NULL && err_cap > 0u) {
        err[0] = 0u;
    }
    if ((inbox_len > 0u && inbox == NULL)
        || inbox_len > WRATH_JS_MAX_INBOX_BYTES
        || (outbox_cap > 0u && outbox == NULL)
        || (err_cap > 0u && err == NULL)) {
        qjs_write_err_cstr(err, err_cap, "invalid argument to JS step");
        return WRATH_JS_ERR_BAD_ARG;
    }

    WrathJsSlot *slot = NULL;
    int32_t acq = qjs_acquire(handle, &slot);
    if (acq < 0) {
        qjs_write_err_cstr(
            err,
            err_cap,
            (acq == WRATH_JS_ERR_BUSY) ? "JS VM handle is busy" : "invalid or closed JS VM handle"
        );
        return acq;
    }

    JSRuntime *rt = slot->rt;
    JSContext *ctx = slot->ctx;
    int32_t rc = 0;
    JSValue deliver_res = JS_UNDEFINED;

    JS_UpdateStackTop(rt);
    qjs_arm_deadline(slot, timeout_ms);
    if (slot->timed_out != 0) {
        qjs_write_err_cstr(err, err_cap, "JS execution timed out");
        rc = WRATH_JS_ERR_TIMEOUT;
        goto done;
    }

    JSValue global = JS_GetGlobalObject(ctx);
    JSValue deliver = JS_GetPropertyStr(ctx, global, "__wrath_deliver");
    if (JS_IsException(deliver)) {
        JS_FreeValue(ctx, global);
        rc = qjs_handle_exception(slot, ctx, err, err_cap);
        goto done;
    }
    if (JS_IsFunction(ctx, deliver)) {
        const char *in_ptr = (inbox_len > 0u) ? (const char *)inbox : "";
        JSValue arg = JS_NewStringLen(ctx, in_ptr, (size_t)inbox_len);
        if (JS_IsException(arg)) {
            JS_FreeValue(ctx, deliver);
            JS_FreeValue(ctx, global);
            rc = qjs_handle_exception(slot, ctx, err, err_cap);
            goto done;
        }
        JSValueConst argv[1] = { arg };
        deliver_res = JS_Call(ctx, deliver, JS_UNDEFINED, 1, argv);
        JS_FreeValue(ctx, arg);
        JS_FreeValue(ctx, deliver);
        JS_FreeValue(ctx, global);
        if (JS_IsException(deliver_res)) {
            deliver_res = JS_UNDEFINED;
            rc = qjs_handle_exception(slot, ctx, err, err_cap);
            goto done;
        }
    } else {
        JS_FreeValue(ctx, deliver);
        JS_FreeValue(ctx, global);
    }

    int32_t pump_rc = qjs_pump_jobs(slot, rt, err, err_cap);
    if (pump_rc < 0) {
        JS_FreeValue(ctx, deliver_res);
        rc = pump_rc;
        goto done;
    }

    if (JS_PromiseState(ctx, deliver_res) == JS_PROMISE_REJECTED) {
        JSValue reason = JS_PromiseResult(ctx, deliver_res);
        JS_FreeValue(ctx, deliver_res);
        rc = qjs_format_exception_val(slot, ctx, reason, err, err_cap);
        JS_FreeValue(ctx, reason);
        goto done;
    }
    JS_FreeValue(ctx, deliver_res);

    size_t total = slot->outbox_len + 2u;
    if (total > (size_t)INT32_MAX || (uint64_t)total > outbox_cap) {
        qjs_write_err_cstr(err, err_cap, "outbox buffer too small");
        rc = WRATH_JS_ERR_BUF_TOO_SMALL;
        goto done;
    }

    outbox[0] = (uint8_t)'[';
    if (slot->outbox_len > 0u) {
        memcpy(outbox + 1u, slot->outbox, slot->outbox_len);
    }
    outbox[1u + slot->outbox_len] = (uint8_t)']';
    qjs_clear_outbox(slot);
    rc = (int32_t)total;

done:
    if (rc < 0 && rc != WRATH_JS_ERR_BUF_TOO_SMALL) {
        qjs_clear_outbox(slot);
    }
    qjs_disarm_deadline(slot);
    qjs_release(handle);
    return rc;
}

int32_t wrath_hw_js_free(int32_t handle) {
    JSRuntime *rt = NULL;
    JSContext *ctx = NULL;
    uint8_t *outbox = NULL;

    pthread_mutex_lock(&g_js_mu);
    if (handle < 0 || handle >= WRATH_JS_MAX_SLOTS
        || !g_js_slots[handle].in_use || g_js_slots[handle].initializing) {
        pthread_mutex_unlock(&g_js_mu);
        return WRATH_JS_ERR_BAD_ARG;
    }
    WrathJsSlot *s = &g_js_slots[handle];
    s->closing = 1;
    if (s->busy != 0) {
        atomic_store_explicit(&s->cancelled, 1, memory_order_release);
        atomic_store_explicit(&s->deadline_ns, 0u, memory_order_relaxed);
        atomic_store_explicit(&s->has_deadline, 1, memory_order_release);
    } else {
        rt = s->rt;
        ctx = s->ctx;
        outbox = s->outbox;
        s->in_use = 0;
        s->initializing = 0;
        s->closing = 0;
        s->timed_out = 0;
        s->outbox_overflow = 0;
        atomic_store_explicit(&s->cancelled, 0, memory_order_relaxed);
        atomic_store_explicit(&s->has_deadline, 0, memory_order_relaxed);
        atomic_store_explicit(&s->deadline_ns, UINT64_MAX, memory_order_relaxed);
        s->rt = NULL;
        s->ctx = NULL;
        s->outbox = NULL;
        s->outbox_len = 0u;
        s->outbox_cap = 0u;
        s->outbox_count = 0u;
    }
    pthread_mutex_unlock(&g_js_mu);

    if (rt != NULL || ctx != NULL || outbox != NULL) {
        qjs_destroy_resources(rt, ctx, outbox);
    }
    return 0;
}
