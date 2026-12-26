#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#if PHP_VERSION_ID < 80200
#error "inspector requires PHP 8.2 or newer (Zend Observer internal-function API)"
#endif
#include "SAPI.h"
#include "ext/standard/info.h"
#include "Zend/zend_exceptions.h"
#include "Zend/zend_observer.h"
#include "Zend/zend_weakrefs.h"
#include "php_inspector.h"
#include "inspector_arginfo.h"
#include "inspector_bridge.h"

#include <limits.h>
#include <string.h>

ZEND_DECLARE_MODULE_GLOBALS(inspector)

static bool g_observer_registered = false;
static bool g_in_internal_probe = false;
static bool g_req_active = false;
static bool g_req_memory_enabled = false;
static uint32_t g_curl_exec_depth = 0;
static const zend_function *g_curl_exec_fn = NULL;
static uint32_t g_curl_multi_exec_depth = 0;
static const zend_function *g_curl_multi_exec_fn = NULL;
static bool g_curl_multi_cb_err_marked = false;
typedef struct inspector_curl_cb_frame_t {
    const zend_execute_data *ex;
    uint64_t multi_req_id;
    bool has_str_arg2;
    size_t orig_arg2_len;
} inspector_curl_cb_frame_t;
#define INSPECTOR_MAX_CURL_CB_STACK 16
static inspector_curl_cb_frame_t g_curl_cb_stack[INSPECTOR_MAX_CURL_CB_STACK];
static size_t g_curl_cb_depth = 0;
static HashTable g_seen_curl_handles;
static bool g_seen_curl_handles_init = false;
static HashTable g_multi_pending;
static bool g_multi_pending_init = false;
static HashTable g_multi_handles;
static bool g_multi_handles_init = false;
static HashTable g_vendor_curl_cbs;
static bool g_vendor_curl_cbs_init = false;
static HashTable g_mysqli_stmts;
static bool g_mysqli_stmts_init = false;
static HashTable g_mysqli_multi_batches;
static bool g_mysqli_multi_batches_init = false;
static uint32_t g_next_mysqli_batch_id = 1;
static HashTable g_redis_conns;
static bool g_redis_conns_init = false;
typedef struct inspector_redis_queued_select_t {
    uint32_t cmd_pos;
    uint16_t db_index;
} inspector_redis_queued_select_t;
typedef struct inspector_redis_selects_t {
    inspector_redis_queued_select_t *items;
    size_t count;
    size_t capacity;
} inspector_redis_selects_t;
typedef struct inspector_redis_conn_t {
    char host[128];
    size_t host_len;
    uint16_t db_index;
    bool has_db_override;
    bool in_pipeline;
    bool is_multi;
    uint32_t pipeline_cmd_count;
    uint16_t pipeline_key_count;
    inspector_redis_selects_t selects;
    zend_string *shadow_last_err;
} inspector_redis_conn_t;
typedef struct inspector_redis_frame_t {
    const zend_execute_data *ex;
    zend_fiber *fiber;
    uint8_t client;
    uint8_t lookup_mode; /* 0=none, 1=value (GET/HGET), 2=exists (EXISTS/SISMEMBER), 3=multi (MGET/HMGET) */
    bool is_exec;
    bool is_predis_batch;
    bool is_predis_raw;
    bool is_select;
    uint16_t select_db;
    inspector_redis_selects_t selects;
    zend_object *conn_obj;
} inspector_redis_frame_t;
static inspector_redis_frame_t *g_redis_frames = NULL;
static size_t g_redis_frame_depth = 0;
static size_t g_redis_frame_cap = 0;
static HashTable g_seen_exceptions;
static bool g_seen_exceptions_init = false;
static void (*g_orig_throw_exception_hook)(zend_object *ex) = NULL;
static bool g_exception_hook_installed = false;
/* A candidate only. Userland string casts are not evidence of a fatal error. */
static int64_t g_formatted_exception_idx = -1;
static size_t g_formatted_exception_len = 0;
static uint64_t g_formatted_exception_hash = 0;
static void (*g_orig_error_cb)(int type,
                               zend_string *error_filename,
                               const uint32_t error_lineno,
                               zend_string *message) = NULL;
static bool g_error_cb_installed = false;
typedef struct inspector_fatal_cand_t {
    int64_t error_idx; /* -1 when dropped at cap */
    int base_type;
    uint32_t line;
    uint64_t file_hash;
} inspector_fatal_cand_t;
static inspector_fatal_cand_t g_fatal_cands[16];
static size_t g_fatal_cand_count = 0;

static uint64_t inspector_fnv1a(const char *s, size_t len)
{
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= (uint64_t)(unsigned char)s[i];
        h *= 1099511628211ULL;
    }
    return h;
}
typedef struct inspector_mysqli_direct_frame_t {
    const zend_execute_data *ex;
    zend_object *db_obj;
    uint8_t op;
    uint32_t sql_arg_num;
    bool deferred_sql;
} inspector_mysqli_direct_frame_t;
static inspector_mysqli_direct_frame_t *g_mysqli_direct_frames = NULL;
static size_t g_mysqli_direct_depth = 0;
static size_t g_mysqli_direct_cap = 0;
typedef struct inspector_mysqli_prep_frame_t {
    const zend_execute_data *ex;
    zend_string *sql;
    zend_object *db_obj;
    zend_object *stmt_obj;
    uint32_t sql_arg_num;
    bool deferred_sql;
} inspector_mysqli_prep_frame_t;
static inspector_mysqli_prep_frame_t *g_mysqli_prep_frames = NULL;
static size_t g_mysqli_prep_depth = 0;
static size_t g_mysqli_prep_cap = 0;
typedef struct inspector_mysqli_next_res_frame_t {
    const zend_execute_data *ex;
    zend_object *db_obj;
    uint32_t batch_id;
    uint32_t query_idx;
    bool had_more_results;
} inspector_mysqli_next_res_frame_t;
static inspector_mysqli_next_res_frame_t *g_mysqli_next_res_frames = NULL;
static size_t g_mysqli_next_res_depth = 0;
static size_t g_mysqli_next_res_cap = 0;
static uint64_t g_next_mh_id = 1;
static zend_long g_opt_writefunction = -1;
static zend_long g_opt_headerfunction = -1;
static zend_long g_opt_readfunction = -1;
static zend_long g_opt_progressfunction = -1;
static zend_long g_opt_xferinfofunction = -1;
static zend_long g_opt_httpheader = -1;
static zend_long g_opt_url = -1;
static bool g_curl_opt_consts_loaded = false;
static zend_long g_mysqli_async_flag = -1;
static bool g_mysqli_consts_loaded = false;

typedef struct inspector_curl_hdr_state_t {
    zend_string **headers;
    size_t header_count;
    zend_string *url;
    bool injected;
    bool headers_unknown;
    bool url_unknown;
} inspector_curl_hdr_state_t;

typedef struct inspector_setopt_arr_snap_t {
    uintptr_t frame_ptr;
    bool hdr_other_has_object;
    bool url_other_has_object;
    bool has_hdr_ref;
    bool hdr_snap_unknown;
    zend_string **hdr_snap;
    size_t hdr_snap_count;
    bool has_url_ref;
    bool url_snap_unknown;
    zend_string *url_snap;
} inspector_setopt_arr_snap_t;

static HashTable g_curl_hdr_state;
static bool g_curl_hdr_state_init = false;
static inspector_setopt_arr_snap_t *g_setopt_arr_snaps = NULL;
static size_t g_setopt_arr_snaps_count = 0;
static size_t g_setopt_arr_snaps_cap = 0;
static zif_handler g_orig_curl_setopt_array = NULL;
static zend_function *g_curl_setopt_array_fn = NULL;
static uintptr_t *g_wrapped_setopt_arr_ex = NULL;
static size_t g_wrapped_setopt_arr_count = 0;
static size_t g_wrapped_setopt_arr_cap = 0;

static void inspector_clear_wrapped_setopt_arr_ex(void)
{
    if (g_wrapped_setopt_arr_ex != NULL) {
        efree(g_wrapped_setopt_arr_ex);
        g_wrapped_setopt_arr_ex = NULL;
    }
    g_wrapped_setopt_arr_count = 0;
    g_wrapped_setopt_arr_cap = 0;
}

static void inspector_setopt_arr_snap_free(inspector_setopt_arr_snap_t *s)
{
    if (s->hdr_snap != NULL) {
        for (size_t i = 0; i < s->hdr_snap_count; ++i) {
            if (s->hdr_snap[i] != NULL) {
                zend_string_release(s->hdr_snap[i]);
            }
        }
        efree(s->hdr_snap);
        s->hdr_snap = NULL;
    }
    s->hdr_snap_count = 0;
    if (s->url_snap != NULL) {
        zend_string_release(s->url_snap);
        s->url_snap = NULL;
    }
}

static void inspector_clear_setopt_arr_snaps(void)
{
    if (g_setopt_arr_snaps != NULL) {
        for (size_t i = 0; i < g_setopt_arr_snaps_count; ++i) {
            inspector_setopt_arr_snap_free(&g_setopt_arr_snaps[i]);
        }
        efree(g_setopt_arr_snaps);
        g_setopt_arr_snaps = NULL;
    }
    g_setopt_arr_snaps_count = 0;
    g_setopt_arr_snaps_cap = 0;
}

static void inspector_curl_hdr_free_strings(inspector_curl_hdr_state_t *st)
{
    if (st->headers != NULL) {
        for (size_t i = 0; i < st->header_count; ++i) {
            if (st->headers[i] != NULL) {
                zend_string_release(st->headers[i]);
            }
        }
        efree(st->headers);
        st->headers = NULL;
    }
    st->header_count = 0;
}

static void inspector_curl_hdr_state_dtor(zval *zv)
{
    if (Z_TYPE_P(zv) == IS_PTR && Z_PTR_P(zv) != NULL) {
        inspector_curl_hdr_state_t *st = (inspector_curl_hdr_state_t *)Z_PTR_P(zv);
        inspector_curl_hdr_free_strings(st);
        if (st->url != NULL) {
            zend_string_release(st->url);
            st->url = NULL;
        }
        efree(st);
    }
}

static void inspector_clear_curl_hdr_state(void)
{
    if (!g_curl_hdr_state_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_curl_hdr_state, obj_key) {
        zend_weakrefs_hash_del(&g_curl_hdr_state, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_curl_hdr_state);
    g_curl_hdr_state_init = false;
}

static void inspector_multi_pending_dtor(zval *zv)
{
    if (Z_TYPE_P(zv) == IS_LONG && Z_LVAL_P(zv) > 0) {
        inspector_bridge_curl_multi_cancel((uint64_t)Z_LVAL_P(zv));
    }
}

static void inspector_multi_handle_dtor(zval *zv)
{
    if (Z_TYPE_P(zv) == IS_LONG && Z_LVAL_P(zv) > 0) {
        inspector_bridge_curl_multi_cancel_mh((uint64_t)Z_LVAL_P(zv));
    }
}

static void inspector_clear_seen_curl_handles(void)
{
    if (!g_seen_curl_handles_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_seen_curl_handles, obj_key) {
        zend_weakrefs_hash_del(&g_seen_curl_handles, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_seen_curl_handles);
    g_seen_curl_handles_init = false;
}

static void inspector_clear_multi_pending(void)
{
    if (!g_multi_pending_init) {
        return;
    }
    zend_ulong obj_key;
    zval *val;
    ZEND_HASH_FOREACH_NUM_KEY_VAL(&g_multi_pending, obj_key, val) {
        ZVAL_LONG(val, 0);
        zend_weakrefs_hash_del(&g_multi_pending, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_multi_pending);
    g_multi_pending_init = false;
}

static void inspector_clear_multi_handles(void)
{
    if (!g_multi_handles_init) {
        return;
    }
    zend_ulong obj_key;
    zval *val;
    ZEND_HASH_FOREACH_NUM_KEY_VAL(&g_multi_handles, obj_key, val) {
        ZVAL_LONG(val, 0);
        zend_weakrefs_hash_del(&g_multi_handles, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_multi_handles);
    g_multi_handles_init = false;
}

static void inspector_clear_vendor_curl_cbs(void)
{
    if (!g_vendor_curl_cbs_init) {
        return;
    }
    zend_hash_destroy(&g_vendor_curl_cbs);
    g_vendor_curl_cbs_init = false;
}

static void inspector_clear_mysqli_direct_stack(void)
{
    g_mysqli_direct_depth = 0;
}

static void inspector_clear_mysqli_prep_stack(void)
{
    for (size_t i = 0; i < g_mysqli_prep_depth; ++i) {
        if (g_mysqli_prep_frames[i].sql != NULL) {
            zend_string_release(g_mysqli_prep_frames[i].sql);
            g_mysqli_prep_frames[i].sql = NULL;
        }
        g_mysqli_prep_frames[i].ex = NULL;
        g_mysqli_prep_frames[i].db_obj = NULL;
        g_mysqli_prep_frames[i].stmt_obj = NULL;
        g_mysqli_prep_frames[i].sql_arg_num = 0;
        g_mysqli_prep_frames[i].deferred_sql = false;
    }
    g_mysqli_prep_depth = 0;
}

static void inspector_clear_mysqli_next_res_stack(void)
{
    g_mysqli_next_res_depth = 0;
}

static void inspector_free_mysqli_frame_buffers(void)
{
    inspector_clear_mysqli_direct_stack();
    inspector_clear_mysqli_prep_stack();
    inspector_clear_mysqli_next_res_stack();
    free(g_mysqli_direct_frames);
    g_mysqli_direct_frames = NULL;
    g_mysqli_direct_cap = 0;
    free(g_mysqli_prep_frames);
    g_mysqli_prep_frames = NULL;
    g_mysqli_prep_cap = 0;
    free(g_mysqli_next_res_frames);
    g_mysqli_next_res_frames = NULL;
    g_mysqli_next_res_cap = 0;
}

static void inspector_clear_mysqli_stmts(void)
{
    if (!g_mysqli_stmts_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_mysqli_stmts, obj_key) {
        zend_weakrefs_hash_del(&g_mysqli_stmts, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_mysqli_stmts);
    g_mysqli_stmts_init = false;
}

static void inspector_clear_mysqli_multi_batches(void)
{
    if (!g_mysqli_multi_batches_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_mysqli_multi_batches, obj_key) {
        zend_weakrefs_hash_del(&g_mysqli_multi_batches, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_mysqli_multi_batches);
    g_mysqli_multi_batches_init = false;
}

static void inspector_clear_seen_exceptions(void)
{
    if (!g_seen_exceptions_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_seen_exceptions, obj_key) {
        zend_weakrefs_hash_del(&g_seen_exceptions, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_seen_exceptions);
    g_seen_exceptions_init = false;
}

static void inspector_redis_conn_clear_shadow_err(inspector_redis_conn_t *conn)
{
    if (conn == NULL) {
        return;
    }
    if (conn->shadow_last_err != NULL) {
        zend_string_release(conn->shadow_last_err);
        conn->shadow_last_err = NULL;
    }
}

static void inspector_redis_queue_select(
    inspector_redis_selects_t *list, uint32_t pos, uint16_t db)
{
    if (list->count == list->capacity) {
        size_t n = list->capacity ? list->capacity * 2 : 4;
        if (n <= list->capacity || n > SIZE_MAX / sizeof(*list->items)) {
            inspector_bridge_record_dropped_redis();
            return;
        }
        inspector_redis_queued_select_t *items = realloc(list->items, n * sizeof(*items));
        if (items == NULL) {
            inspector_bridge_record_dropped_redis();
            return;
        }
        list->items = items;
        list->capacity = n;
    }
    list->items[list->count++] = (inspector_redis_queued_select_t){pos, db};
}

static void inspector_redis_conn_dtor(zval *zv)
{
    if (Z_TYPE_P(zv) == IS_PTR && Z_PTR_P(zv) != NULL) {
        inspector_redis_conn_t *conn = (inspector_redis_conn_t *)Z_PTR_P(zv);
        inspector_redis_conn_clear_shadow_err(conn);
        free(conn->selects.items);
        efree(conn);
        Z_PTR_P(zv) = NULL;
    }
}

static void inspector_clear_redis_conns(void)
{
    if (!g_redis_conns_init) {
        return;
    }
    zend_ulong obj_key;
    ZEND_HASH_FOREACH_NUM_KEY(&g_redis_conns, obj_key) {
        zend_weakrefs_hash_del(&g_redis_conns, zend_weakref_key_to_object(obj_key));
    } ZEND_HASH_FOREACH_END();
    zend_hash_destroy(&g_redis_conns);
    g_redis_conns_init = false;
}

static void inspector_clear_redis_frames(void)
{
    for (size_t i = 0; i < g_redis_frame_depth; ++i) {
        free(g_redis_frames[i].selects.items);
    }
    g_redis_frame_depth = 0;
}

static void inspector_free_redis_frame_buffer(void)
{
    inspector_clear_redis_frames();
    free(g_redis_frames);
    g_redis_frames = NULL;
    g_redis_frame_depth = 0;
    g_redis_frame_cap = 0;
}

static bool inspector_has_active_predis_batch_on_fiber(void)
{
    zend_fiber *cur = EG(active_fiber);
    for (size_t i = g_redis_frame_depth; i > 0; --i) {
        if (g_redis_frames[i - 1].is_predis_batch && g_redis_frames[i - 1].fiber == cur) {
            return true;
        }
    }
    return false;
}

static bool inspector_redis_frame_push(const inspector_redis_frame_t *frame)
{
    if (g_redis_frame_depth >= g_redis_frame_cap) {
        const size_t new_cap = g_redis_frame_cap > 0 ? g_redis_frame_cap * 2 : 32;
        inspector_redis_frame_t *grown = (inspector_redis_frame_t *)realloc(
            g_redis_frames, new_cap * sizeof(inspector_redis_frame_t));
        if (grown == NULL) {
            return false;
        }
        g_redis_frames = grown;
        g_redis_frame_cap = new_cap;
    }
    g_redis_frames[g_redis_frame_depth] = *frame;
    ++g_redis_frame_depth;
    return true;
}

static bool inspector_redis_frame_pop(const zend_execute_data *ex,
                                      inspector_redis_frame_t *out)
{
    for (size_t i = g_redis_frame_depth; i > 0; --i) {
        if (g_redis_frames[i - 1].ex == ex) {
            *out = g_redis_frames[i - 1];
            if (i < g_redis_frame_depth) {
                memmove(&g_redis_frames[i - 1],
                        &g_redis_frames[i],
                        (g_redis_frame_depth - i) * sizeof(inspector_redis_frame_t));
            }
            --g_redis_frame_depth;
            return true;
        }
    }
    return false;
}

static inspector_redis_conn_t *inspector_redis_get_conn(zend_object *obj, bool create)
{
    if (obj == NULL || !g_redis_conns_init) {
        return NULL;
    }
    const zend_ulong wkey = zend_object_to_weakref_key(obj);
    zval *existing = zend_hash_index_find(&g_redis_conns, wkey);
    if (existing != NULL && Z_TYPE_P(existing) == IS_PTR) {
        return (inspector_redis_conn_t *)Z_PTR_P(existing);
    }
    if (!create) {
        return NULL;
    }
    inspector_redis_conn_t *conn = (inspector_redis_conn_t *)ecalloc(1, sizeof(inspector_redis_conn_t));
    zval ptr_zv;
    ZVAL_PTR(&ptr_zv, conn);
    zend_weakrefs_hash_add(&g_redis_conns, obj, &ptr_zv);
    return conn;
}

static zend_long inspector_pack_mysqli_batch(uint32_t batch_id, uint32_t query_idx)
{
    return (zend_long)((((uint64_t)(batch_id & 0x7FFFFFFFU)) << 32) | (uint64_t)query_idx);
}

static void inspector_unpack_mysqli_batch(zend_long packed,
                                          uint32_t *out_batch_id,
                                          uint32_t *out_query_idx)
{
    const uint64_t u = (uint64_t)packed;
    *out_batch_id = (uint32_t)((u >> 32) & 0x7FFFFFFFU);
    *out_query_idx = (uint32_t)(u & 0xFFFFFFFFU);
}

static uint32_t inspector_mysqli_multi_set(zend_object *db_obj, uint32_t query_idx)
{
    if (!g_mysqli_multi_batches_init || db_obj == NULL) {
        return 0;
    }
    uint32_t batch_id = g_next_mysqli_batch_id++;
    if (batch_id == 0 || batch_id > 0x7FFFFFFFU) {
        batch_id = 1;
        g_next_mysqli_batch_id = 2;
    }
    const zend_long packed = inspector_pack_mysqli_batch(batch_id, query_idx);
    zval *existing =
        zend_hash_index_find(&g_mysqli_multi_batches, zend_object_to_weakref_key(db_obj));
    if (existing != NULL) {
        ZVAL_LONG(existing, packed);
        return batch_id;
    }
    zval zv;
    ZVAL_LONG(&zv, packed);
    if (zend_weakrefs_hash_add(&g_mysqli_multi_batches, db_obj, &zv) == NULL) {
        return 0;
    }
    return batch_id;
}

static void inspector_mysqli_multi_del(zend_object *db_obj)
{
    if (!g_mysqli_multi_batches_init || db_obj == NULL) {
        return;
    }
    zend_weakrefs_hash_del(&g_mysqli_multi_batches, db_obj);
}

static bool inspector_mysqli_multi_get(zend_object *db_obj,
                                       uint32_t *out_batch_id,
                                       uint32_t *out_query_idx)
{
    if (!g_mysqli_multi_batches_init || db_obj == NULL) {
        return false;
    }
    zval *existing =
        zend_hash_index_find(&g_mysqli_multi_batches, zend_object_to_weakref_key(db_obj));
    if (existing != NULL && Z_TYPE_P(existing) == IS_LONG && Z_LVAL_P(existing) > 0) {
        inspector_unpack_mysqli_batch(Z_LVAL_P(existing), out_batch_id, out_query_idx);
        return *out_batch_id != 0;
    }
    return false;
}

static void inspector_mysqli_multi_del_if_batch(zend_object *db_obj, uint32_t expected_batch_id)
{
    uint32_t cur_batch_id = 0;
    uint32_t cur_q_idx = 0;
    if (inspector_mysqli_multi_get(db_obj, &cur_batch_id, &cur_q_idx) &&
        cur_batch_id == expected_batch_id) {
        inspector_mysqli_multi_del(db_obj);
    }
}

/* Pure in-memory probe of mysqlnd SERVER_MORE_RESULTS_EXISTS via mysqli_more_results().
 * Performs zero network I/O and never reads/consumes results. */
static bool inspector_mysqli_probe_more_results(zend_object *db_obj, bool *out_available)
{
    if (out_available != NULL) {
        *out_available = false;
    }
    if (db_obj == NULL) {
        return false;
    }
    zend_function *fn = zend_hash_str_find_ptr(
        CG(function_table), "mysqli_more_results", sizeof("mysqli_more_results") - 1);
    if (fn == NULL) {
        return false;
    }
    zval arg;
    GC_ADDREF(db_obj);
    ZVAL_OBJ(&arg, db_obj);
    zval res;
    ZVAL_UNDEF(&res);

    zend_object *saved_ex = EG(exception);
    EG(exception) = NULL;
    const bool prev_probe = g_in_internal_probe;
    g_in_internal_probe = true;

    zend_call_known_function(fn, NULL, NULL, &res, 1, &arg, NULL);

    g_in_internal_probe = prev_probe;
    bool ok = false;
    bool has_more = false;
    if (EG(exception) != NULL) {
        zend_clear_exception();
    } else if (Z_TYPE(res) == IS_TRUE) {
        ok = true;
        has_more = true;
    } else if (Z_TYPE(res) == IS_FALSE) {
        ok = true;
        has_more = false;
    }
    EG(exception) = saved_ex;

    if (Z_TYPE(res) != IS_UNDEF) {
        zval_ptr_dtor(&res);
    }
    zval_ptr_dtor(&arg);
    if (out_available != NULL) {
        *out_available = ok;
    }
    return has_more;
}

static void inspector_mysqli_multi_clear_if_drained(zend_object *db_obj)
{
    uint32_t batch_id = 0;
    uint32_t q_idx = 0;
    if (!inspector_mysqli_multi_get(db_obj, &batch_id, &q_idx)) {
        return;
    }
    bool avail = false;
    const bool has_more = inspector_mysqli_probe_more_results(db_obj, &avail);
    if (avail && !has_more) {
        inspector_mysqli_multi_del_if_batch(db_obj, batch_id);
    }
}

static void inspector_mysqli_stmt_set_sql(zend_object *stmt_obj, zend_string *sql)
{
    if (!g_mysqli_stmts_init || stmt_obj == NULL || sql == NULL || ZSTR_LEN(sql) == 0) {
        return;
    }
    const size_t max_len = 8192;
    zend_string *stored = (ZSTR_LEN(sql) <= max_len)
        ? zend_string_copy(sql)
        : zend_string_init(ZSTR_VAL(sql), max_len, 0);

    zval *existing = zend_hash_index_find(&g_mysqli_stmts, zend_object_to_weakref_key(stmt_obj));
    if (existing != NULL) {
        zval_ptr_dtor(existing);
        ZVAL_STR(existing, stored);
        return;
    }

    zval zv;
    ZVAL_STR(&zv, stored);
    if (zend_weakrefs_hash_add(&g_mysqli_stmts, stmt_obj, &zv) == NULL) {
        zval_ptr_dtor(&zv);
    }
}

static void inspector_mysqli_stmt_del_sql(zend_object *stmt_obj)
{
    if (!g_mysqli_stmts_init || stmt_obj == NULL) {
        return;
    }
    zend_weakrefs_hash_del(&g_mysqli_stmts, stmt_obj);
}

static zend_string *inspector_mysqli_stmt_get_sql(zend_object *stmt_obj)
{
    if (!g_mysqli_stmts_init || stmt_obj == NULL) {
        return NULL;
    }
    zval *existing = zend_hash_index_find(&g_mysqli_stmts, zend_object_to_weakref_key(stmt_obj));
    if (existing != NULL && Z_TYPE_P(existing) == IS_STRING && Z_STRLEN_P(existing) > 0) {
        return Z_STR_P(existing);
    }
    return NULL;
}

static bool inspector_cstr_ieq(const char *a, size_t a_len, const char *lit)
{
    const size_t lit_len = strlen(lit);
    if (a == NULL || a_len != lit_len) {
        return false;
    }
    for (size_t i = 0; i < lit_len; ++i) {
        char ca = a[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca + ('a' - 'A'));
        if (ca != lit[i]) return false;
    }
    return true;
}

static bool inspector_is_http_curl_transfer(const char *scheme, size_t scheme_len,
                                            const char *url, size_t url_len)
{
    if (scheme != NULL && scheme_len > 0) {
        return inspector_cstr_ieq(scheme, scheme_len, "http") ||
               inspector_cstr_ieq(scheme, scheme_len, "https");
    }
    if (url != NULL && url_len > 0) {
        while (url_len > 0 && (*url == ' ' || *url == '\t' || *url == '\r' || *url == '\n')) {
            ++url;
            --url_len;
        }
        const char *sep = strstr(url, "://");
        if (sep != NULL && (size_t)(sep - url) < url_len) {
            const size_t slen = (size_t)(sep - url);
            return inspector_cstr_ieq(url, slen, "http") ||
                   inspector_cstr_ieq(url, slen, "https");
        }
        if (url_len >= 5 && inspector_cstr_ieq(url, 5, "file:")) {
            return false;
        }
    }
    return true;
}

static bool inspector_is_own_function(const zend_function *func)
{
    if (func->type != ZEND_INTERNAL_FUNCTION || func->common.function_name == NULL) {
        return false;
    }
    const zend_string *name = func->common.function_name;
    return ZSTR_LEN(name) >= 10 && memcmp(ZSTR_VAL(name), "inspector_", 10) == 0;
}

static bool inspector_is_vendor_file(const zend_string *filename)
{
    if (filename == NULL || ZSTR_LEN(filename) == 0) {
        return false;
    }
    const char *path = ZSTR_VAL(filename);
    return strstr(path, "/vendor/") != NULL || strstr(path, "\\vendor\\") != NULL;
}

static zval *inspector_get_call_arg(const zend_execute_data *call, uint32_t arg_num);
static void inspector_check_curl_multi_callback_begin(const zend_execute_data *ex);

static void inspector_on_fcall_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(g_curl_multi_exec_depth > 0 && g_multi_pending_init)) {
        inspector_check_curl_multi_callback_begin(ex);
    }
    const zend_function *func = ex->func;
    if (UNEXPECTED(func == NULL || func->common.function_name == NULL)) {
        return;
    }

    const bool is_internal = (func->type == ZEND_INTERNAL_FUNCTION);
    const uint8_t flags = is_internal ? INSPECTOR_FLAG_INTERNAL : INSPECTOR_FLAG_NONE;

    /* For userland functions and closures, op_array.opcodes is unique per
     * declaration and remains stable for the request/OPcache lifetime, avoiding
     * address reuse collisions when zend_closure instances are freed. */
    const uintptr_t key = ZEND_USER_CODE(func->type)
        ? (uintptr_t)func->op_array.opcodes
        : (uintptr_t)func;

    if (EXPECTED(inspector_bridge_try_func_begin((uintptr_t)ex, key, flags))) {
        return;
    }

    const char *class_name = NULL;
    size_t class_len = 0;
    if (func->common.scope != NULL && func->common.scope->name != NULL) {
        class_name = ZSTR_VAL(func->common.scope->name);
        class_len = ZSTR_LEN(func->common.scope->name);
    }

    const char *func_name = ZSTR_VAL(func->common.function_name);
    const size_t func_len = ZSTR_LEN(func->common.function_name);

    const char *filename = NULL;
    size_t filename_len = 0;
    uint32_t line = 0;
    if (ZEND_USER_CODE(func->type)) {
        if (func->op_array.filename != NULL) {
            filename = ZSTR_VAL(func->op_array.filename);
            filename_len = ZSTR_LEN(func->op_array.filename);
        }
        line = func->op_array.line_start;
    }

    const uint32_t symbol_id = inspector_bridge_intern_symbol(
        key,
        class_name, class_len,
        func_name, func_len,
        filename, filename_len,
        line,
        flags);
    if (UNEXPECTED(symbol_id == 0)) {
        inspector_bridge_mark_incomplete();
        return;
    }

    inspector_bridge_func_begin((uintptr_t)ex, symbol_id, flags);
}

static zval *inspector_get_call_arg(const zend_execute_data *call, uint32_t arg_num)
{
    if (call == NULL || arg_num == 0 || arg_num > ZEND_CALL_NUM_ARGS(call)) {
        return NULL;
    }
    if (call->func != NULL && ZEND_USER_CODE(call->func->type)) {
        const uint32_t declared = call->func->op_array.num_args;
        if (arg_num > declared) {
            const uint32_t extra_idx = arg_num - declared - 1;
            if (ZEND_CALL_INFO(call) & ZEND_CALL_FREE_EXTRA_ARGS) {
                return ZEND_CALL_VAR_NUM(
                    (zend_execute_data *)call,
                    call->func->op_array.last_var + call->func->op_array.T + extra_idx);
            }
            if ((call->func->op_array.fn_flags & ZEND_ACC_VARIADIC) != 0) {
                zval *var_arr = ZEND_CALL_VAR_NUM((zend_execute_data *)call, declared);
                if (var_arr != NULL) {
                    ZVAL_DEREF(var_arr);
                    if (Z_TYPE_P(var_arr) == IS_ARRAY) {
                        return zend_hash_index_find(Z_ARRVAL_P(var_arr), extra_idx);
                    }
                }
            }
            return NULL;
        }
    }
    return ZEND_CALL_ARG((zend_execute_data *)call, arg_num);
}

static void inspector_check_curl_multi_callback_begin(const zend_execute_data *ex)
{
    if (ex == NULL || ex->prev_execute_data == NULL ||
        ex->prev_execute_data->func != g_curl_multi_exec_fn ||
        g_curl_cb_depth >= INSPECTOR_MAX_CURL_CB_STACK) {
        return;
    }
    zval *arg1 = inspector_get_call_arg(ex, 1);
    if (arg1 == NULL) {
        return;
    }
    ZVAL_DEREF(arg1);
    if (Z_TYPE_P(arg1) != IS_OBJECT || Z_OBJCE_P(arg1) == NULL ||
        Z_OBJCE_P(arg1)->name == NULL ||
        !zend_string_equals_literal_ci(Z_OBJCE_P(arg1)->name, "CurlHandle")) {
        return;
    }
    const zend_ulong wkey = zend_object_to_weakref_key(Z_OBJ_P(arg1));
    zval *entry = zend_hash_index_find(&g_multi_pending, wkey);
    if (entry == NULL || Z_TYPE_P(entry) != IS_LONG || Z_LVAL_P(entry) <= 0) {
        return;
    }

    bool has_str_arg2 = false;
    size_t orig_arg2_len = 0;
    if (ZEND_CALL_NUM_ARGS(ex) == 2) {
        zval *arg2 = inspector_get_call_arg(ex, 2);
        if (arg2 != NULL) {
            ZVAL_DEREF(arg2);
            if (Z_TYPE_P(arg2) == IS_STRING) {
                has_str_arg2 = true;
                orig_arg2_len = Z_STRLEN_P(arg2);
            }
        }
    }

    g_curl_cb_stack[g_curl_cb_depth].ex = ex;
    g_curl_cb_stack[g_curl_cb_depth].multi_req_id = (uint64_t)Z_LVAL_P(entry);
    g_curl_cb_stack[g_curl_cb_depth].has_str_arg2 = has_str_arg2;
    g_curl_cb_stack[g_curl_cb_depth].orig_arg2_len = orig_arg2_len;
    ++g_curl_cb_depth;
}

static zend_long inspector_curl_cb_retval_to_long(zval *retval)
{
    if (retval == NULL) {
        return 0;
    }
    zval *rv = retval;
    ZVAL_DEREF(rv);
    switch (Z_TYPE_P(rv)) {
        case IS_LONG:
            return Z_LVAL_P(rv);
        case IS_TRUE:
            return 1;
        case IS_FALSE:
        case IS_NULL:
            return 0;
        case IS_DOUBLE:
            return (zend_long)Z_DVAL_P(rv);
        case IS_STRING:
            return zval_get_long(rv);
        default:
            return 0;
    }
}

static void inspector_check_curl_multi_callback_end(zend_execute_data *ex, zval *retval)
{
    if (g_curl_cb_depth == 0) {
        return;
    }
    size_t idx = g_curl_cb_depth;
    while (idx > 0) {
        --idx;
        if (g_curl_cb_stack[idx].ex == ex) {
            const inspector_curl_cb_frame_t frame = g_curl_cb_stack[idx];
            for (size_t j = idx + 1; j < g_curl_cb_depth; ++j) {
                g_curl_cb_stack[j - 1] = g_curl_cb_stack[j];
            }
            --g_curl_cb_depth;

            if (UNEXPECTED(EG(exception) != NULL)) {
                /* Exception is escaping the direct libcurl callback itself into curl_multi_exec. */
                inspector_bridge_curl_multi_mark_error(frame.multi_req_id);
                g_curl_multi_cb_err_marked = true;
                return;
            }

            if (frame.has_str_arg2) {
                /* Compare against original entry chunk length (immune to callback mutating $chunk)
                 * and match ext/curl's write/header return coercion (false/null -> 0). */
                const zend_long ret = inspector_curl_cb_retval_to_long(retval);
                if (ret != (zend_long)frame.orig_arg2_len && ret != 0x10000001L) {
                    inspector_bridge_curl_multi_mark_error(frame.multi_req_id);
                }
            }
            return;
        }
    }
}

static void inspector_on_vendor_curl_cb_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(g_curl_multi_exec_depth > 0 && g_multi_pending_init)) {
        inspector_check_curl_multi_callback_begin(ex);
    }
}

static void inspector_on_vendor_curl_cb_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(g_curl_cb_depth > 0)) {
        inspector_check_curl_multi_callback_end(ex, retval);
    }
}

static void inspector_on_fcall_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(g_curl_cb_depth > 0)) {
        inspector_check_curl_multi_callback_end(ex, retval);
    }
    const uint8_t extra_flags = (EG(exception) != NULL)
        ? INSPECTOR_FLAG_UNWOUND
        : INSPECTOR_FLAG_NONE;

    inspector_bridge_func_end((uintptr_t)ex, extra_flags);
}

static void inspector_on_fcall_begin_mem(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(!g_req_memory_enabled)) {
        inspector_on_fcall_begin(ex);
        return;
    }
    if (UNEXPECTED(g_curl_multi_exec_depth > 0 && g_multi_pending_init)) {
        inspector_check_curl_multi_callback_begin(ex);
    }
    const zend_function *func = ex->func;
    if (UNEXPECTED(func == NULL || func->common.function_name == NULL)) {
        return;
    }

    const int64_t mem_bytes = (int64_t)zend_memory_usage(0);
    const bool is_internal = (func->type == ZEND_INTERNAL_FUNCTION);
    const uint8_t flags = is_internal ? INSPECTOR_FLAG_INTERNAL : INSPECTOR_FLAG_NONE;

    const uintptr_t key = ZEND_USER_CODE(func->type)
        ? (uintptr_t)func->op_array.opcodes
        : (uintptr_t)func;

    if (EXPECTED(inspector_bridge_try_func_begin_mem((uintptr_t)ex, key, flags, mem_bytes))) {
        return;
    }

    const char *class_name = NULL;
    size_t class_len = 0;
    if (func->common.scope != NULL && func->common.scope->name != NULL) {
        class_name = ZSTR_VAL(func->common.scope->name);
        class_len = ZSTR_LEN(func->common.scope->name);
    }

    const char *func_name = ZSTR_VAL(func->common.function_name);
    const size_t func_len = ZSTR_LEN(func->common.function_name);

    const char *filename = NULL;
    size_t filename_len = 0;
    uint32_t line = 0;
    if (ZEND_USER_CODE(func->type)) {
        if (func->op_array.filename != NULL) {
            filename = ZSTR_VAL(func->op_array.filename);
            filename_len = ZSTR_LEN(func->op_array.filename);
        }
        line = func->op_array.line_start;
    }

    const uint32_t symbol_id = inspector_bridge_intern_symbol(
        key,
        class_name, class_len,
        func_name, func_len,
        filename, filename_len,
        line,
        flags);
    if (UNEXPECTED(symbol_id == 0)) {
        inspector_bridge_mark_incomplete();
        return;
    }

    inspector_bridge_func_begin_mem((uintptr_t)ex, symbol_id, flags, mem_bytes);
}

static void inspector_on_fcall_end_mem(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (UNEXPECTED(!g_req_memory_enabled)) {
        inspector_on_fcall_end(ex, retval);
        return;
    }
    if (UNEXPECTED(g_curl_cb_depth > 0)) {
        inspector_check_curl_multi_callback_end(ex, retval);
    }
    const int64_t mem_bytes = (int64_t)zend_memory_usage(0);
    const uint8_t extra_flags = (EG(exception) != NULL)
        ? INSPECTOR_FLAG_UNWOUND
        : INSPECTOR_FLAG_NONE;

    inspector_bridge_func_end_mem((uintptr_t)ex, extra_flags, mem_bytes);
}

static inline void inspector_deep_fcall_begin(zend_execute_data *ex)
{
    if (g_req_memory_enabled) {
        inspector_on_fcall_begin_mem(ex);
    } else {
        inspector_on_fcall_begin(ex);
    }
}

static inline void inspector_deep_fcall_end(zend_execute_data *ex, zval *retval)
{
    if (g_req_memory_enabled) {
        inspector_on_fcall_end_mem(ex, retval);
    } else {
        inspector_on_fcall_end(ex, retval);
    }
}

static void inspector_noop_begin(zend_execute_data *ex)
{
    (void)ex;
}

static void inspector_noop_end(zend_execute_data *ex, zval *retval)
{
    (void)ex;
    (void)retval;
}

static void inspector_on_fiber_switch(zend_fiber_context *from, zend_fiber_context *to)
{
    if (UNEXPECTED(!inspector_bridge_is_func_tracing_active())) {
        return;
    }
    if (UNEXPECTED(g_req_memory_enabled)) {
        inspector_bridge_fiber_switch_mem((uintptr_t)from, (uintptr_t)to, (int64_t)zend_memory_usage(0));
    } else {
        inspector_bridge_fiber_switch((uintptr_t)from, (uintptr_t)to);
    }
}

static void inspector_on_fiber_destroy(zend_fiber_context *destroying)
{
    inspector_bridge_fiber_destroy((uintptr_t)destroying);
}

static void inspector_resolve_error_origin(const zend_execute_data *ex,
                                           const char **out_file,
                                           size_t *out_file_len,
                                           uint32_t *out_line,
                                           char *func_buf,
                                           size_t func_buf_size,
                                           size_t *out_func_len)
{
    *out_file = "";
    *out_file_len = 0;
    *out_line = 0;
    *out_func_len = 0;
    func_buf[0] = '\0';

    const zend_execute_data *chosen = NULL;
    const zend_execute_data *fallback = NULL;

    for (const zend_execute_data *cur = ex; cur != NULL; cur = cur->prev_execute_data) {
        if (cur->func == NULL || !ZEND_USER_CODE(cur->func->type)) {
            continue;
        }
        if (fallback == NULL) {
            fallback = cur;
        }
        if (cur->func->op_array.filename != NULL &&
            !inspector_is_vendor_file(cur->func->op_array.filename)) {
            chosen = cur;
            break;
        }
    }

    if (chosen == NULL) {
        chosen = fallback;
    }
    if (chosen == NULL) {
        return;
    }

    const zend_op_array *op = &chosen->func->op_array;
    if (op->filename != NULL) {
        *out_file = ZSTR_VAL(op->filename);
        *out_file_len = ZSTR_LEN(op->filename);
    }
    if (chosen->opline != NULL) {
        *out_line = chosen->opline->lineno;
    } else {
        *out_line = op->line_start;
    }

    if (op->function_name != NULL) {
        if (op->scope != NULL && op->scope->name != NULL) {
            int n = snprintf(func_buf,
                             func_buf_size,
                             "%.*s::%.*s",
                             (int)ZSTR_LEN(op->scope->name),
                             ZSTR_VAL(op->scope->name),
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name));
            if (n > 0) {
                *out_func_len = ((size_t)n < func_buf_size) ? (size_t)n : (func_buf_size - 1);
            }
        } else {
            int n = snprintf(func_buf,
                             func_buf_size,
                             "%.*s",
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name));
            if (n > 0) {
                *out_func_len = ((size_t)n < func_buf_size) ? (size_t)n : (func_buf_size - 1);
            }
        }
    }
}

static size_t inspector_build_error_stack(const zend_execute_data *ex,
                                          char *buf,
                                          size_t buf_size)
{
    if (buf_size == 0) {
        return 0;
    }
    buf[0] = '\0';
    size_t pos = 0;
    int depth = 0;
    for (const zend_execute_data *cur = ex; cur != NULL && depth < 8; cur = cur->prev_execute_data) {
        if (cur->func == NULL) {
            continue;
        }
        if (pos + 2 >= buf_size) {
            break;
        }
        int n = 0;
        if (ZEND_USER_CODE(cur->func->type)) {
            const zend_op_array *op = &cur->func->op_array;
            const char *fname = (op->filename != NULL) ? ZSTR_VAL(op->filename) : "<unknown>";
            const uint32_t lineno = (cur->opline != NULL) ? cur->opline->lineno : op->line_start;
            if (op->function_name != NULL && op->scope != NULL && op->scope->name != NULL) {
                n = snprintf(buf + pos,
                             buf_size - pos,
                             "#%d %.*s::%.*s @ %s:%u\n",
                             depth,
                             (int)ZSTR_LEN(op->scope->name),
                             ZSTR_VAL(op->scope->name),
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name),
                             fname,
                             lineno);
            } else if (op->function_name != NULL) {
                n = snprintf(buf + pos,
                             buf_size - pos,
                             "#%d %.*s @ %s:%u\n",
                             depth,
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name),
                             fname,
                             lineno);
            } else {
                n = snprintf(buf + pos, buf_size - pos, "#%d {main} @ %s:%u\n", depth, fname, lineno);
            }
        } else if (cur->func->common.function_name != NULL) {
            if (cur->func->common.scope != NULL && cur->func->common.scope->name != NULL) {
                n = snprintf(buf + pos,
                             buf_size - pos,
                             "#%d [internal] %.*s::%.*s\n",
                             depth,
                             (int)ZSTR_LEN(cur->func->common.scope->name),
                             ZSTR_VAL(cur->func->common.scope->name),
                             (int)ZSTR_LEN(cur->func->common.function_name),
                             ZSTR_VAL(cur->func->common.function_name));
            } else {
                n = snprintf(buf + pos,
                             buf_size - pos,
                             "#%d [internal] %.*s\n",
                             depth,
                             (int)ZSTR_LEN(cur->func->common.function_name),
                             ZSTR_VAL(cur->func->common.function_name));
            }
        } else {
            continue;
        }
        if (n <= 0) {
            break;
        }
        if ((size_t)n >= buf_size - pos) {
            pos = buf_size - 1;
            break;
        }
        pos += (size_t)n;
        ++depth;
    }
    return pos;
}

static bool inspector_cstr_contains_vendor(const char *path, size_t len)
{
    if (path == NULL || len < 8) {
        return false;
    }
    return memmem(path, len, "/vendor/", 8) != NULL;
}

static inline bool inspector_is_exit_exception(zend_object *ex)
{
    if (ex == NULL) {
        return false;
    }
    if (zend_is_unwind_exit(ex)) {
        return true;
    }
#if PHP_VERSION_ID >= 80400
    if (zend_is_graceful_exit(ex)) {
        return true;
    }
#endif
    return false;
}

static void inspector_on_throw_exception(zend_object *ex)
{
    g_formatted_exception_idx = -1;
    if (ex != NULL && !UNEXPECTED(g_in_internal_probe) && INSPECTOR_G(enabled) &&
        inspector_bridge_is_request_active() &&
        !inspector_is_exit_exception(ex)) {
        bool already_seen = false;
        if (g_seen_exceptions_init) {
            const zend_ulong wkey = zend_object_to_weakref_key(ex);
            zval *existing = zend_hash_index_find(&g_seen_exceptions, wkey);
            if (existing != NULL && Z_TYPE_P(existing) == IS_LONG && Z_LVAL_P(existing) >= 0) {
                inspector_bridge_error_rethrow((uint32_t)Z_LVAL_P(existing));
                already_seen = true;
            }
        }

        if (!already_seen) {
            zend_class_entry *base_ce = zend_get_exception_base(ex);
            const char *cls_name =
                (ex->ce != NULL && ex->ce->name != NULL) ? ZSTR_VAL(ex->ce->name) : "Throwable";
            const size_t cls_len =
                (ex->ce != NULL && ex->ce->name != NULL) ? ZSTR_LEN(ex->ce->name) : 9;

            const char *msg_str = "";
            size_t msg_len = 0;
            int64_t code_val = 0;
            const char *file_str = "";
            size_t file_len = 0;
            uint32_t line_val = 0;

            zval rv_msg, rv_code, rv_file, rv_line;
            ZVAL_UNDEF(&rv_msg);
            ZVAL_UNDEF(&rv_code);
            ZVAL_UNDEF(&rv_file);
            ZVAL_UNDEF(&rv_line);

            if (base_ce != NULL) {
                zval *p_msg = zend_read_property(
                    base_ce, ex, "message", sizeof("message") - 1, 1, &rv_msg);
                if (p_msg != NULL) {
                    ZVAL_DEREF(p_msg);
                    if (Z_TYPE_P(p_msg) == IS_STRING) {
                        msg_str = Z_STRVAL_P(p_msg);
                        msg_len = Z_STRLEN_P(p_msg);
                    }
                }
                zval *p_code = zend_read_property(
                    base_ce, ex, "code", sizeof("code") - 1, 1, &rv_code);
                if (p_code != NULL) {
                    ZVAL_DEREF(p_code);
                    if (Z_TYPE_P(p_code) == IS_LONG) {
                        code_val = (int64_t)Z_LVAL_P(p_code);
                    } else if (Z_TYPE_P(p_code) == IS_STRING && Z_STRLEN_P(p_code) > 0) {
                        code_val = strtoll(Z_STRVAL_P(p_code), NULL, 10);
                    }
                }
                zval *p_file = zend_read_property(
                    base_ce, ex, "file", sizeof("file") - 1, 1, &rv_file);
                if (p_file != NULL) {
                    ZVAL_DEREF(p_file);
                    if (Z_TYPE_P(p_file) == IS_STRING) {
                        file_str = Z_STRVAL_P(p_file);
                        file_len = Z_STRLEN_P(p_file);
                    }
                }
                zval *p_line = zend_read_property(
                    base_ce, ex, "line", sizeof("line") - 1, 1, &rv_line);
                if (p_line != NULL) {
                    ZVAL_DEREF(p_line);
                    if (Z_TYPE_P(p_line) == IS_LONG && Z_LVAL_P(p_line) > 0) {
                        line_val = (uint32_t)Z_LVAL_P(p_line);
                    }
                }
            }

            const char *origin_file = "";
            size_t origin_file_len = 0;
            uint32_t origin_line = 0;
            char func_buf[256];
            size_t func_len = 0;
            inspector_resolve_error_origin(EG(current_execute_data),
                                           &origin_file,
                                           &origin_file_len,
                                           &origin_line,
                                           func_buf,
                                           sizeof(func_buf),
                                           &func_len);

            char stack_buf[2048];
            const size_t stack_len =
                inspector_build_error_stack(EG(current_execute_data), stack_buf, sizeof(stack_buf));

            uint8_t flags = INSPECTOR_ERROR_FLAG_NONE;
            if (inspector_cstr_contains_vendor(file_str, file_len)) {
                flags |= INSPECTOR_ERROR_FLAG_IN_VENDOR;
            }

            const bool has_custom_to_string =
                (base_ce != NULL && ex->ce != NULL && ex->ce->__tostring != base_ce->__tostring);

            const int64_t idx = inspector_bridge_record_error(INSPECTOR_ERROR_KIND_EXCEPTION,
                                                              INSPECTOR_ERROR_SEV_ERROR,
                                                              flags,
                                                              code_val,
                                                              cls_name,
                                                              cls_len,
                                                              msg_str,
                                                              msg_len,
                                                              file_str,
                                                              file_len,
                                                              line_val,
                                                              origin_file,
                                                              origin_file_len,
                                                              origin_line,
                                                              func_buf,
                                                              func_len,
                                                              stack_buf,
                                                              stack_len,
                                                              has_custom_to_string);
            if (idx >= 0 && g_seen_exceptions_init &&
                zend_hash_num_elements(&g_seen_exceptions) < 1024) {
                zval idx_zv;
                ZVAL_LONG(&idx_zv, (zend_long)idx);
                zend_weakrefs_hash_add(&g_seen_exceptions, ex, &idx_zv);
            }

            if (Z_TYPE(rv_msg) != IS_UNDEF) zval_ptr_dtor(&rv_msg);
            if (Z_TYPE(rv_code) != IS_UNDEF) zval_ptr_dtor(&rv_code);
            if (Z_TYPE(rv_file) != IS_UNDEF) zval_ptr_dtor(&rv_file);
            if (Z_TYPE(rv_line) != IS_UNDEF) zval_ptr_dtor(&rv_line);
        }
    }

    if (g_orig_throw_exception_hook != NULL) {
        g_orig_throw_exception_hook(ex);
    }
}

/* Zend formats the actual Throwable before reporting its uncaught wrapper.
 * Observe this existing call only. Never invoke user code or retain a zval. */
static void inspector_on_exception_string_end(zend_execute_data *ex, zval *retval)
{
    g_formatted_exception_idx = -1;
    if (!g_seen_exceptions_init || g_in_internal_probe || !retval ||
        Z_TYPE_P(retval) != IS_STRING || Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }
    zval *idx = zend_hash_index_find(&g_seen_exceptions,
        zend_object_to_weakref_key(Z_OBJ(ex->This)));
    if (idx == NULL || Z_TYPE_P(idx) != IS_LONG || Z_LVAL_P(idx) < 0) {
        return;
    }
    const char *str = Z_STRVAL_P(retval);
    const char *nul = memchr(str, 0, Z_STRLEN_P(retval));
    g_formatted_exception_len = nul ? (size_t)(nul - str) : Z_STRLEN_P(retval);
    g_formatted_exception_hash = inspector_fnv1a(str, g_formatted_exception_len);
    g_formatted_exception_idx = Z_LVAL_P(idx);
}

static void inspector_on_traced_exception_string_end(zend_execute_data *ex, zval *retval)
{
    inspector_on_exception_string_end(ex, retval);
    inspector_deep_fcall_end(ex, retval);
}

static void inspector_on_php_error(int type,
                                   zend_string *error_filename,
                                   uint32_t error_lineno,
                                   zend_string *message)
{
    if (UNEXPECTED(g_in_internal_probe) || !INSPECTOR_G(enabled) ||
        !inspector_bridge_is_request_active()) {
        return;
    }

    /* Strip Zend's internal E_DONT_BAIL flag (used e.g. by zend_exception_error
     * when reporting uncaught exceptions as E_ERROR | E_DONT_BAIL). */
    const int base_type = type & ~E_DONT_BAIL;

    const char *file_str = (error_filename != NULL) ? ZSTR_VAL(error_filename) : "";
    const size_t file_len = (error_filename != NULL) ? ZSTR_LEN(error_filename) : 0;
    const char *msg_str = (message != NULL) ? ZSTR_VAL(message) : "";
    const size_t msg_len = (message != NULL) ? ZSTR_LEN(message) : 0;

    /* Deduplicate PHP's "Uncaught ..." E_ERROR | E_DONT_BAIL wrapper by matching
     * exception metadata on (file, line) and formatted chain header (handles chained
     * exceptions, finally inner throws, same-site rethrows, custom __toString(),
     * anonymous classes, and cap drops without ever guessing by class name). */
    if (base_type == E_ERROR && (type & E_DONT_BAIL) != 0 &&
        msg_len > 9 && memcmp(msg_str, "Uncaught ", 9) == 0) {
        const int64_t idx = g_formatted_exception_idx;
        g_formatted_exception_idx = -1;
        const size_t n = g_formatted_exception_len;
        const size_t rest = msg_len - 9;
        if (idx >= 0 && n <= rest &&
            (rest == n || (rest - n == sizeof("\n  thrown") - 1 &&
                           memcmp(msg_str + 9 + n, "\n  thrown", rest - n) == 0)) &&
            inspector_fnv1a(msg_str + 9, n) == g_formatted_exception_hash) {
            inspector_bridge_mark_error_uncaught((uint32_t)idx);
            return;
        }
        if (inspector_bridge_try_mark_uncaught_exception(
                file_str, file_len, error_lineno, msg_str, msg_len)) {
            return;
        }
    }

    const bool is_fatal_like =
        (base_type & (E_ERROR | E_PARSE | E_CORE_ERROR | E_COMPILE_ERROR | E_USER_ERROR |
                      E_RECOVERABLE_ERROR)) != 0;
    const bool suppressed = !is_fatal_like && ((EG(error_reporting) & base_type) == 0);

    uint8_t flags = INSPECTOR_ERROR_FLAG_NONE;
    if (suppressed) {
        flags |= INSPECTOR_ERROR_FLAG_SUPPRESSED;
    }
    if (inspector_cstr_contains_vendor(file_str, file_len)) {
        flags |= INSPECTOR_ERROR_FLAG_IN_VENDOR;
    }

    const char *origin_file = "";
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_error_origin(EG(current_execute_data),
                                   &origin_file,
                                   &origin_file_len,
                                   &origin_line,
                                   func_buf,
                                   sizeof(func_buf),
                                   &func_len);

    char stack_buf[2048];
    const size_t stack_len =
        inspector_build_error_stack(EG(current_execute_data), stack_buf, sizeof(stack_buf));

    const char *type_name = inspector_php_error_type_name(base_type);
    const uint8_t severity = inspector_php_error_type_severity(base_type);

    const int64_t err_idx = inspector_bridge_record_error(INSPECTOR_ERROR_KIND_PHP_ERROR,
                                                          severity,
                                                          flags,
                                                          (int64_t)base_type,
                                                          type_name,
                                                          strlen(type_name),
                                                          msg_str,
                                                          msg_len,
                                                          file_str,
                                                          file_len,
                                                          error_lineno,
                                                          origin_file,
                                                          origin_file_len,
                                                          origin_line,
                                                          func_buf,
                                                          func_len,
                                                          stack_buf,
                                                          stack_len,
                                                          false);
    /* Always track E_USER_ERROR / E_RECOVERABLE_ERROR candidates (even err_idx == -1
     * when dropped at cap) so a later unhandled fatal never promotes an earlier handled
     * error at the same call site. */
    if (base_type == E_USER_ERROR || base_type == E_RECOVERABLE_ERROR) {
        if (g_fatal_cand_count >= 16) {
            memmove(&g_fatal_cands[0], &g_fatal_cands[1], 15 * sizeof(g_fatal_cands[0]));
            g_fatal_cand_count = 15;
        }
        g_fatal_cands[g_fatal_cand_count].error_idx = err_idx;
        g_fatal_cands[g_fatal_cand_count].base_type = base_type;
        g_fatal_cands[g_fatal_cand_count].line = error_lineno;
        g_fatal_cands[g_fatal_cand_count].file_hash = inspector_fnv1a(file_str, file_len);
        ++g_fatal_cand_count;
    }
}

static void inspector_error_cb(int type,
                               zend_string *error_filename,
                               const uint32_t error_lineno,
                               zend_string *message)
{
    const int base_type = type & ~E_DONT_BAIL;
    if (INSPECTOR_G(enabled) && inspector_bridge_is_request_active() &&
        (base_type == E_USER_ERROR || base_type == E_RECOVERABLE_ERROR)) {
        const char *fstr = (error_filename != NULL) ? ZSTR_VAL(error_filename) : "";
        const size_t flen = (error_filename != NULL) ? ZSTR_LEN(error_filename) : 0;
        const uint64_t fhash = inspector_fnv1a(fstr, flen);
        for (size_t i = g_fatal_cand_count; i > 0; --i) {
            if (g_fatal_cands[i - 1].base_type == base_type &&
                g_fatal_cands[i - 1].line == error_lineno &&
                g_fatal_cands[i - 1].file_hash == fhash) {
                if (g_fatal_cands[i - 1].error_idx >= 0) {
                    inspector_bridge_mark_error_fatal((uint32_t)g_fatal_cands[i - 1].error_idx);
                }
                if (i < g_fatal_cand_count) {
                    memmove(&g_fatal_cands[i - 1],
                            &g_fatal_cands[i],
                            (g_fatal_cand_count - i) * sizeof(g_fatal_cands[0]));
                }
                --g_fatal_cand_count;
                break;
            }
        }
    }
    if (g_orig_error_cb != NULL) {
        g_orig_error_cb(type, error_filename, error_lineno, message);
    }
}

static void inspector_resolve_origin(const zend_execute_data *ex,
                                     const char **out_file,
                                     size_t *out_file_len,
                                     uint32_t *out_line,
                                     char *func_buf,
                                     size_t func_buf_size,
                                     size_t *out_func_len)
{
    *out_file = "";
    *out_file_len = 0;
    *out_line = 0;
    *out_func_len = 0;
    func_buf[0] = '\0';

    const zend_execute_data *chosen = NULL;
    const zend_execute_data *fallback = NULL;

    for (const zend_execute_data *cur = ex->prev_execute_data; cur != NULL; cur = cur->prev_execute_data) {
        if (cur->func == NULL || !ZEND_USER_CODE(cur->func->type)) {
            continue;
        }
        if (fallback == NULL) {
            fallback = cur;
        }
        if (cur->func->op_array.filename != NULL &&
            !inspector_is_vendor_file(cur->func->op_array.filename)) {
            chosen = cur;
            break;
        }
    }

    if (chosen == NULL) {
        chosen = fallback;
    }
    if (chosen == NULL) {
        return;
    }

    const zend_op_array *op = &chosen->func->op_array;
    if (op->filename != NULL) {
        *out_file = ZSTR_VAL(op->filename);
        *out_file_len = ZSTR_LEN(op->filename);
    }
    if (chosen->opline != NULL) {
        *out_line = chosen->opline->lineno;
    } else {
        *out_line = op->line_start;
    }

    if (op->function_name != NULL) {
        if (op->scope != NULL && op->scope->name != NULL) {
            int n = snprintf(func_buf,
                             func_buf_size,
                             "%.*s::%.*s",
                             (int)ZSTR_LEN(op->scope->name),
                             ZSTR_VAL(op->scope->name),
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name));
            if (n > 0) {
                *out_func_len = ((size_t)n < func_buf_size) ? (size_t)n : (func_buf_size - 1);
            }
        } else {
            int n = snprintf(func_buf,
                             func_buf_size,
                             "%.*s",
                             (int)ZSTR_LEN(op->function_name),
                             ZSTR_VAL(op->function_name));
            if (n > 0) {
                *out_func_len = ((size_t)n < func_buf_size) ? (size_t)n : (func_buf_size - 1);
            }
        }
    } else {
        int n = snprintf(func_buf, func_buf_size, "{main}");
        if (n > 0) {
            *out_func_len = (size_t)n;
        }
    }
}

static bool inspector_extract_string_arg_at(zend_execute_data *ex,
                                            uint32_t arg_num,
                                            const char **out_str,
                                            size_t *out_len,
                                            zend_string **out_zstr)
{
    if (ZEND_CALL_NUM_ARGS(ex) < arg_num) {
        return false;
    }
    zval *arg = ZEND_CALL_ARG(ex, arg_num);
    ZVAL_DEREF(arg);
    if (Z_TYPE_P(arg) != IS_STRING) {
        return false;
    }
    if (out_str != NULL) {
        *out_str = Z_STRVAL_P(arg);
    }
    if (out_len != NULL) {
        *out_len = Z_STRLEN_P(arg);
    }
    if (out_zstr != NULL) {
        *out_zstr = Z_STR_P(arg);
    }
    return true;
}

static bool inspector_is_class_or_subclass(const zend_class_entry *ce, const char *lit)
{
    for (const zend_class_entry *c = ce; c != NULL; c = c->parent) {
        if (c->name != NULL && inspector_cstr_ieq(ZSTR_VAL(c->name), ZSTR_LEN(c->name), lit)) {
            return true;
        }
    }
    return false;
}

static zend_object *inspector_extract_obj_arg_at(zend_execute_data *ex,
                                                 uint32_t arg_num,
                                                 const char *class_lit)
{
    if (ZEND_CALL_NUM_ARGS(ex) < arg_num) {
        return NULL;
    }
    zval *arg = ZEND_CALL_ARG(ex, arg_num);
    ZVAL_DEREF(arg);
    if (Z_TYPE_P(arg) != IS_OBJECT) {
        return NULL;
    }
    zend_object *obj = Z_OBJ_P(arg);
    if (class_lit != NULL && !inspector_is_class_or_subclass(obj->ce, class_lit)) {
        return NULL;
    }
    return obj;
}

static bool inspector_extract_first_string_arg(zend_execute_data *ex,
                                             const char **out_str,
                                             size_t *out_len)
{
    return inspector_extract_string_arg_at(ex, 1, out_str, out_len, NULL);
}

static void inspector_on_pdo_prepare_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    const char *sql = NULL;
    size_t sql_len = 0;
    if (inspector_extract_first_string_arg(ex, &sql, &sql_len)) {
        inspector_bridge_pdo_prepare_begin((uintptr_t)ex, sql, sql_len, INSPECTOR_QUERY_FLAG_NONE, false);
    }
}

static void inspector_on_pdo_prepare_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    bool is_error = (EG(exception) != NULL);
    uint32_t handle = 0;
    if (retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_OBJECT) {
            handle = Z_OBJ_HANDLE_P(rv);
        } else if (Z_TYPE_P(rv) == IS_FALSE) {
            is_error = true;
        }
    }

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    if (UNEXPECTED(is_error)) {
        inspector_resolve_origin(
            ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);
    }

    inspector_bridge_pdo_prepare_end((uintptr_t)ex,
                                     handle,
                                     is_error,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     NULL,
                                     0);
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_pdo_direct_begin(zend_execute_data *ex, uint8_t op)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    const char *sql = NULL;
    size_t sql_len = 0;
    if (!inspector_extract_first_string_arg(ex, &sql, &sql_len)) {
        return;
    }

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_bridge_pdo_query_begin((uintptr_t)ex,
                                     op,
                                     sql,
                                     sql_len,
                                     0,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_QUERY_FLAG_NONE,
                                     false);
}

static void inspector_pdo_query_end_common(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    bool is_error = (EG(exception) != NULL);
    if (!is_error && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_FALSE) {
            is_error = true;
        }
    }
    (void)inspector_bridge_pdo_query_end((uintptr_t)ex, is_error, NULL, 0, false);
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_pdo_query_begin(zend_execute_data *ex)
{
    inspector_pdo_direct_begin(ex, INSPECTOR_QUERY_OP_QUERY);
}

static void inspector_on_pdo_exec_begin(zend_execute_data *ex)
{
    inspector_pdo_direct_begin(ex, INSPECTOR_QUERY_OP_EXEC);
}

static void inspector_on_pdo_stmt_execute_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }
    zend_object *obj = Z_OBJ(ex->This);
    const uint32_t handle = obj->handle;

    // Prefer PDOStatement::$queryString maintained by ext/pdo for both prepare()
    // and query() statements so handle reuse and >4096 statements never misattribute SQL.
    zval rv;
    ZVAL_UNDEF(&rv);
    const char *sql = NULL;
    size_t sql_len = 0;
    zval *qs = zend_read_property(obj->ce, obj, "queryString", sizeof("queryString") - 1, 1, &rv);
    if (qs != NULL) {
        zval *deref = qs;
        ZVAL_DEREF(deref);
        if (Z_TYPE_P(deref) == IS_STRING && Z_STRLEN_P(deref) > 0) {
            sql = Z_STRVAL_P(deref);
            sql_len = Z_STRLEN_P(deref);
        }
    }

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_bridge_pdo_query_begin((uintptr_t)ex,
                                     INSPECTOR_QUERY_OP_EXECUTE,
                                     sql,
                                     sql_len,
                                     handle,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_QUERY_FLAG_NONE,
                                     false);

    if (Z_TYPE(rv) != IS_UNDEF) {
        zval_ptr_dtor(&rv);
    }
}

/* ---- MySQLi (OOP & Procedural) Instrumentation ---- */

static bool inspector_is_direct_child_of_execute_query(const zend_execute_data *ex)
{
    const zend_execute_data *prev = (ex != NULL) ? ex->prev_execute_data : NULL;
    if (prev == NULL || prev->func == NULL || prev->func->type != ZEND_INTERNAL_FUNCTION ||
        prev->func->common.function_name == NULL) {
        return false;
    }
    if (prev->func->common.scope != NULL && prev->func->common.scope->name != NULL) {
        return zend_string_equals_literal_ci(prev->func->common.scope->name, "mysqli") &&
               zend_string_equals_literal_ci(prev->func->common.function_name, "execute_query");
    }
    return prev->func->common.scope == NULL &&
           zend_string_equals_literal_ci(prev->func->common.function_name, "mysqli_execute_query");
}

static bool inspector_has_deferred_sql_arg(zend_execute_data *ex, uint32_t arg_num)
{
    if (ZEND_CALL_NUM_ARGS(ex) < arg_num) {
        return false;
    }
    zval *arg = ZEND_CALL_ARG(ex, arg_num);
    if (arg == NULL) {
        return false;
    }
    ZVAL_DEREF(arg);
    const zend_uchar t = Z_TYPE_P(arg);
    /* Non-string, non-null args (e.g., Stringable objects or weak-typed scalars)
     * will be coerced in place by PHP's Z_PARAM_STRING during the call. */
    return t != IS_STRING && t != IS_NULL && t != IS_UNDEF;
}

static bool inspector_is_mysqli_async_mode(zend_execute_data *ex, uint32_t mode_arg_num)
{
    if (ZEND_CALL_NUM_ARGS(ex) < mode_arg_num) {
        return false;
    }
    zval *mode_zv = ZEND_CALL_ARG(ex, mode_arg_num);
    if (mode_zv == NULL) {
        return false;
    }
    ZVAL_DEREF(mode_zv);
    zend_long mode_val = 0;
    bool have_mode = false;
    if (Z_TYPE_P(mode_zv) == IS_LONG) {
        mode_val = Z_LVAL_P(mode_zv);
        have_mode = true;
    } else if (Z_TYPE_P(mode_zv) == IS_DOUBLE) {
        mode_val = zend_dval_to_lval(Z_DVAL_P(mode_zv));
        have_mode = true;
    } else if (Z_TYPE_P(mode_zv) == IS_STRING) {
        zend_long lval = 0;
        double dval = 0.0;
        const zend_uchar nt =
            is_numeric_string(Z_STRVAL_P(mode_zv), Z_STRLEN_P(mode_zv), &lval, &dval, true);
        if (nt == IS_LONG) {
            mode_val = lval;
            have_mode = true;
        } else if (nt == IS_DOUBLE) {
            mode_val = zend_dval_to_lval(dval);
            have_mode = true;
        }
    }
    if (!have_mode) {
        return false;
    }
    if (UNEXPECTED(!g_mysqli_consts_loaded)) {
        zval *c = zend_get_constant_str("MYSQLI_ASYNC", sizeof("MYSQLI_ASYNC") - 1);
        if (c != NULL && Z_TYPE_P(c) == IS_LONG) {
            g_mysqli_async_flag = Z_LVAL_P(c);
        }
        g_mysqli_consts_loaded = true;
    }
    return g_mysqli_async_flag > 0 && (mode_val & g_mysqli_async_flag) != 0;
}

static bool inspector_mysqli_direct_push(zend_execute_data *ex,
                                         zend_object *db_obj,
                                         uint8_t op,
                                         uint32_t sql_arg_num,
                                         bool deferred_sql)
{
    if (g_mysqli_direct_depth == g_mysqli_direct_cap) {
        const size_t new_cap = (g_mysqli_direct_cap == 0) ? 32 : g_mysqli_direct_cap * 2;
        inspector_mysqli_direct_frame_t *next = (inspector_mysqli_direct_frame_t *)realloc(
            g_mysqli_direct_frames, new_cap * sizeof(inspector_mysqli_direct_frame_t));
        if (next == NULL) {
            return false;
        }
        g_mysqli_direct_frames = next;
        g_mysqli_direct_cap = new_cap;
    }
    g_mysqli_direct_frames[g_mysqli_direct_depth].ex = ex;
    g_mysqli_direct_frames[g_mysqli_direct_depth].db_obj = db_obj;
    g_mysqli_direct_frames[g_mysqli_direct_depth].op = op;
    g_mysqli_direct_frames[g_mysqli_direct_depth].sql_arg_num = sql_arg_num;
    g_mysqli_direct_frames[g_mysqli_direct_depth].deferred_sql = deferred_sql;
    ++g_mysqli_direct_depth;
    return true;
}

static bool inspector_mysqli_direct_pop(const zend_execute_data *ex,
                                        inspector_mysqli_direct_frame_t *out)
{
    for (size_t i = g_mysqli_direct_depth; i > 0; --i) {
        const size_t idx = i - 1;
        if (g_mysqli_direct_frames[idx].ex == ex) {
            *out = g_mysqli_direct_frames[idx];
            g_mysqli_direct_frames[idx] = g_mysqli_direct_frames[g_mysqli_direct_depth - 1];
            --g_mysqli_direct_depth;
            return true;
        }
    }
    return false;
}

static void inspector_mysqli_direct_begin(zend_execute_data *ex,
                                          uint8_t op,
                                          uint32_t sql_arg_num,
                                          bool require_mysqli_arg1)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (op != INSPECTOR_QUERY_OP_EXECUTE_QUERY &&
        UNEXPECTED(inspector_is_direct_child_of_execute_query(ex))) {
        return;
    }
    zend_object *db_obj = NULL;
    if (require_mysqli_arg1) {
        db_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli");
        if (db_obj == NULL) {
            return;
        }
    } else if (Z_TYPE(ex->This) == IS_OBJECT) {
        db_obj = Z_OBJ(ex->This);
    } else {
        return;
    }
    /* Clear only an already-drained previous batch; preserve an active batch with unread
     * results so an intervening 2014/TypeError call cannot erase its late-error tracking. */
    inspector_mysqli_multi_clear_if_drained(db_obj);

    /* MYSQLI_ASYNC + reap_async_query are deferred to a later checkpoint. */
    if (op == INSPECTOR_QUERY_OP_QUERY && inspector_is_mysqli_async_mode(ex, sql_arg_num + 1)) {
        return;
    }

    const char *sql = NULL;
    size_t sql_len = 0;
    bool deferred_sql = false;
    if (!inspector_extract_string_arg_at(ex, sql_arg_num, &sql, &sql_len, NULL)) {
        if (!inspector_has_deferred_sql_arg(ex, sql_arg_num)) {
            return;
        }
        sql = NULL;
        sql_len = 0;
        deferred_sql = true;
    } else if (sql_len == 0) {
        return;
    }

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    if (!inspector_mysqli_direct_push(ex, db_obj, op, sql_arg_num, deferred_sql)) {
        inspector_bridge_record_dropped_query();
        return;
    }
    inspector_bridge_pdo_query_begin((uintptr_t)ex,
                                     op,
                                     sql,
                                     sql_len,
                                     0,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_QUERY_FLAG_MYSQLI,
                                     deferred_sql);
}

static void inspector_on_mysqli_direct_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    inspector_mysqli_direct_frame_t frame = {0};
    const bool have_frame = inspector_mysqli_direct_pop(ex, &frame);

    bool is_error = (EG(exception) != NULL);
    if (!is_error && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_FALSE) {
            is_error = true;
        }
    }

    bool cancel = false;
    const char *resolved_sql = NULL;
    size_t resolved_sql_len = 0;
    if (have_frame) {
        if (frame.op == INSPECTOR_QUERY_OP_QUERY &&
            inspector_is_mysqli_async_mode(ex, frame.sql_arg_num + 1)) {
            cancel = true;
        } else if (frame.deferred_sql) {
            inspector_extract_string_arg_at(
                ex, frame.sql_arg_num, &resolved_sql, &resolved_sql_len, NULL);
        }
    }

    const int64_t q_idx = inspector_bridge_pdo_query_end(
        (uintptr_t)ex, is_error, resolved_sql, resolved_sql_len, cancel);

    if (have_frame && frame.db_obj != NULL && !cancel && !is_error) {
        if (frame.op == INSPECTOR_QUERY_OP_MULTI_QUERY) {
            /* Keep tracking next_result() even if the SQL record hit its cap. */
            const uint32_t idx = q_idx >= 0 ? (uint32_t)q_idx : UINT32_MAX;
            (void)inspector_mysqli_multi_set(frame.db_obj, idx);
        } else {
            inspector_mysqli_multi_del(frame.db_obj);
        }
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_oop_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_QUERY, 1, false);
}

static void inspector_on_mysqli_proc_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_QUERY, 2, true);
}

static void inspector_on_mysqli_oop_real_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_REAL_QUERY, 1, false);
}

static void inspector_on_mysqli_proc_real_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_REAL_QUERY, 2, true);
}

static void inspector_on_mysqli_oop_execute_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_EXECUTE_QUERY, 1, false);
}

static void inspector_on_mysqli_proc_execute_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_EXECUTE_QUERY, 2, true);
}

static void inspector_on_mysqli_oop_multi_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_MULTI_QUERY, 1, false);
}

static void inspector_on_mysqli_proc_multi_query_begin(zend_execute_data *ex)
{
    inspector_mysqli_direct_begin(ex, INSPECTOR_QUERY_OP_MULTI_QUERY, 2, true);
}

static bool inspector_mysqli_prepare_push(zend_execute_data *ex,
                                          zend_string *sql,
                                          zend_object *db_obj,
                                          zend_object *stmt_obj,
                                          uint32_t sql_arg_num,
                                          bool deferred_sql)
{
    if (g_mysqli_prep_depth == g_mysqli_prep_cap) {
        const size_t new_cap = (g_mysqli_prep_cap == 0) ? 32 : g_mysqli_prep_cap * 2;
        inspector_mysqli_prep_frame_t *next = (inspector_mysqli_prep_frame_t *)realloc(
            g_mysqli_prep_frames, new_cap * sizeof(inspector_mysqli_prep_frame_t));
        if (next == NULL) {
            if (stmt_obj != NULL) {
                inspector_mysqli_stmt_del_sql(stmt_obj);
            }
            inspector_bridge_record_dropped_query();
            return false;
        }
        g_mysqli_prep_frames = next;
        g_mysqli_prep_cap = new_cap;
    }
    g_mysqli_prep_frames[g_mysqli_prep_depth].ex = ex;
    g_mysqli_prep_frames[g_mysqli_prep_depth].sql = (sql != NULL) ? zend_string_copy(sql) : NULL;
    g_mysqli_prep_frames[g_mysqli_prep_depth].db_obj = db_obj;
    g_mysqli_prep_frames[g_mysqli_prep_depth].stmt_obj = stmt_obj;
    g_mysqli_prep_frames[g_mysqli_prep_depth].sql_arg_num = sql_arg_num;
    g_mysqli_prep_frames[g_mysqli_prep_depth].deferred_sql = deferred_sql;
    ++g_mysqli_prep_depth;
    inspector_bridge_pdo_prepare_begin((uintptr_t)ex,
                                       sql ? ZSTR_VAL(sql) : NULL,
                                       sql ? ZSTR_LEN(sql) : 0,
                                       INSPECTOR_QUERY_FLAG_MYSQLI,
                                       deferred_sql);
    return true;
}

static bool inspector_mysqli_prepare_pop(const zend_execute_data *ex,
                                         inspector_mysqli_prep_frame_t *out)
{
    for (size_t i = g_mysqli_prep_depth; i > 0; --i) {
        const size_t idx = i - 1;
        if (g_mysqli_prep_frames[idx].ex == ex) {
            *out = g_mysqli_prep_frames[idx];
            g_mysqli_prep_frames[idx] = g_mysqli_prep_frames[g_mysqli_prep_depth - 1];
            --g_mysqli_prep_depth;
            return true;
        }
    }
    return false;
}

static void inspector_mysqli_prepare_begin_common(zend_execute_data *ex,
                                                  zend_object *db_obj,
                                                  zend_object *stmt_obj,
                                                  uint32_t sql_arg_num)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    zend_string *sql = NULL;
    if (inspector_extract_string_arg_at(ex, sql_arg_num, NULL, NULL, &sql)) {
        if (ZSTR_LEN(sql) > 0) {
            (void)inspector_mysqli_prepare_push(ex, sql, db_obj, stmt_obj, sql_arg_num, false);
        }
    } else if (inspector_has_deferred_sql_arg(ex, sql_arg_num)) {
        (void)inspector_mysqli_prepare_push(ex, NULL, db_obj, stmt_obj, sql_arg_num, true);
    }
}

static void inspector_on_mysqli_oop_prepare_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex)) || Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }
    zend_object *db_obj = Z_OBJ(ex->This);
    inspector_mysqli_multi_clear_if_drained(db_obj);
    inspector_mysqli_prepare_begin_common(ex, db_obj, NULL, 1);
}

static void inspector_on_mysqli_proc_prepare_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex))) {
        return;
    }
    zend_object *db_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli");
    if (db_obj == NULL) {
        return;
    }
    inspector_mysqli_multi_clear_if_drained(db_obj);
    inspector_mysqli_prepare_begin_common(ex, db_obj, NULL, 2);
}

static void inspector_on_mysqli_oop_stmt_prepare_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex)) || Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }
    inspector_mysqli_prepare_begin_common(ex, NULL, Z_OBJ(ex->This), 1);
}

static void inspector_on_mysqli_proc_stmt_prepare_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex))) {
        return;
    }
    zend_object *stmt_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli_stmt");
    if (stmt_obj == NULL) {
        return;
    }
    inspector_mysqli_prepare_begin_common(ex, NULL, stmt_obj, 2);
}

static void inspector_on_mysqli_stmt_construct_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex)) || Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }
    zend_object *db_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli");
    if (db_obj != NULL) {
        inspector_mysqli_multi_clear_if_drained(db_obj);
    }
    inspector_mysqli_prepare_begin_common(ex, db_obj, Z_OBJ(ex->This), 2);
}

static void inspector_mysqli_prepare_end_common(zend_execute_data *ex,
                                                zval *retval,
                                                bool check_stmt_errno)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    inspector_mysqli_prep_frame_t frame = {0};
    const bool had_prep = inspector_mysqli_prepare_pop(ex, &frame);

    if (had_prep) {
        zend_string *sql = frame.sql;
        zend_object *stmt_obj = frame.stmt_obj;

        if (frame.deferred_sql && sql == NULL) {
            zend_string *coerced = NULL;
            if (inspector_extract_string_arg_at(ex, frame.sql_arg_num, NULL, NULL, &coerced) &&
                ZSTR_LEN(coerced) > 0) {
                sql = zend_string_copy(coerced);
            }
        }

        bool is_error = (EG(exception) != NULL);
        zend_object *target_stmt = stmt_obj;

        if (!is_error && retval != NULL) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            if (Z_TYPE_P(rv) == IS_FALSE) {
                is_error = true;
            } else if (target_stmt == NULL && Z_TYPE_P(rv) == IS_OBJECT &&
                       inspector_is_class_or_subclass(Z_OBJCE_P(rv), "mysqli_stmt")) {
                target_stmt = Z_OBJ_P(rv);
            }
        }

        if (!is_error && check_stmt_errno && target_stmt != NULL) {
            zval err_rv;
            ZVAL_UNDEF(&err_rv);
            zend_object *saved_ex = EG(exception);
            EG(exception) = NULL;
            const bool prev_probe = g_in_internal_probe;
            g_in_internal_probe = true;
            zval *errno_val =
                zend_read_property(target_stmt->ce, target_stmt, "errno", sizeof("errno") - 1, 1, &err_rv);
            g_in_internal_probe = prev_probe;
            if (EG(exception) != NULL) {
                zend_clear_exception();
                is_error = true;
            } else if (errno_val != NULL) {
                zval *deref = errno_val;
                ZVAL_DEREF(deref);
                if (Z_TYPE_P(deref) == IS_LONG && Z_LVAL_P(deref) != 0) {
                    is_error = true;
                }
            }
            EG(exception) = saved_ex;
            if (Z_TYPE(err_rv) != IS_UNDEF) {
                zval_ptr_dtor(&err_rv);
            }
        }

        if (!is_error) {
            if (frame.db_obj != NULL) {
                inspector_mysqli_multi_del(frame.db_obj);
            }
            if (target_stmt != NULL) {
                if (sql != NULL) {
                    inspector_mysqli_stmt_set_sql(target_stmt, sql);
                } else {
                    /* Prepare succeeded without recoverable coerced SQL: invalidate any stale
                     * mapping so subsequent execute() never logs the previous SQL template. */
                    inspector_mysqli_stmt_del_sql(target_stmt);
                    inspector_bridge_record_dropped_query();
                }
            }
        } else if (stmt_obj != NULL && (!frame.deferred_sql || sql != NULL)) {
            inspector_mysqli_stmt_del_sql(stmt_obj);
        }

        const char *origin_file = NULL;
        size_t origin_file_len = 0;
        uint32_t origin_line = 0;
        char func_buf[256];
        size_t func_len = 0;
        if (UNEXPECTED(is_error)) {
            inspector_resolve_origin(
                ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);
        }

        inspector_bridge_pdo_prepare_end((uintptr_t)ex,
                                         0,
                                         is_error,
                                         origin_file,
                                         origin_file_len,
                                         origin_line,
                                         func_buf,
                                         func_len,
                                         sql ? ZSTR_VAL(sql) : NULL,
                                         sql ? ZSTR_LEN(sql) : 0);
        if (sql != NULL) {
            zend_string_release(sql);
        }
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_prepare_end(zend_execute_data *ex, zval *retval)
{
    inspector_mysqli_prepare_end_common(ex, retval, false);
}

static void inspector_on_mysqli_stmt_construct_end(zend_execute_data *ex, zval *retval)
{
    inspector_mysqli_prepare_end_common(ex, retval, true);
}

static void inspector_mysqli_stmt_execute_begin_common(zend_execute_data *ex,
                                                       zend_object *stmt_obj)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (UNEXPECTED(inspector_is_direct_child_of_execute_query(ex)) || stmt_obj == NULL) {
        return;
    }

    zend_string *sql = inspector_mysqli_stmt_get_sql(stmt_obj);
    if (sql == NULL) {
        return;
    }

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_bridge_pdo_query_begin((uintptr_t)ex,
                                     INSPECTOR_QUERY_OP_EXECUTE,
                                     ZSTR_VAL(sql),
                                     ZSTR_LEN(sql),
                                     0,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_QUERY_FLAG_MYSQLI,
                                     false);
}

static void inspector_on_mysqli_oop_stmt_execute_begin(zend_execute_data *ex)
{
    zend_object *stmt_obj = (Z_TYPE(ex->This) == IS_OBJECT) ? Z_OBJ(ex->This) : NULL;
    inspector_mysqli_stmt_execute_begin_common(ex, stmt_obj);
}

static void inspector_on_mysqli_proc_stmt_execute_begin(zend_execute_data *ex)
{
    zend_object *stmt_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli_stmt");
    inspector_mysqli_stmt_execute_begin_common(ex, stmt_obj);
}

static void inspector_mysqli_next_res_push(zend_execute_data *ex,
                                           zend_object *db_obj,
                                           uint32_t batch_id,
                                           uint32_t query_idx,
                                           bool had_more_results)
{
    if (g_mysqli_next_res_depth == g_mysqli_next_res_cap) {
        const size_t new_cap = (g_mysqli_next_res_cap == 0) ? 16 : g_mysqli_next_res_cap * 2;
        inspector_mysqli_next_res_frame_t *next = (inspector_mysqli_next_res_frame_t *)realloc(
            g_mysqli_next_res_frames, new_cap * sizeof(inspector_mysqli_next_res_frame_t));
        if (next == NULL) {
            return;
        }
        g_mysqli_next_res_frames = next;
        g_mysqli_next_res_cap = new_cap;
    }
    g_mysqli_next_res_frames[g_mysqli_next_res_depth].ex = ex;
    g_mysqli_next_res_frames[g_mysqli_next_res_depth].db_obj = db_obj;
    g_mysqli_next_res_frames[g_mysqli_next_res_depth].batch_id = batch_id;
    g_mysqli_next_res_frames[g_mysqli_next_res_depth].query_idx = query_idx;
    g_mysqli_next_res_frames[g_mysqli_next_res_depth].had_more_results = had_more_results;
    ++g_mysqli_next_res_depth;
}

static bool inspector_mysqli_next_res_pop(const zend_execute_data *ex,
                                          inspector_mysqli_next_res_frame_t *out)
{
    for (size_t i = g_mysqli_next_res_depth; i > 0; --i) {
        const size_t idx = i - 1;
        if (g_mysqli_next_res_frames[idx].ex == ex) {
            *out = g_mysqli_next_res_frames[idx];
            g_mysqli_next_res_frames[idx] =
                g_mysqli_next_res_frames[g_mysqli_next_res_depth - 1];
            --g_mysqli_next_res_depth;
            return true;
        }
    }
    return false;
}

static void inspector_mysqli_next_result_begin_common(zend_execute_data *ex, zend_object *db_obj)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    uint32_t batch_id = 0;
    uint32_t query_idx = 0;
    if (db_obj != NULL && inspector_mysqli_multi_get(db_obj, &batch_id, &query_idx)) {
        const bool had_more = inspector_mysqli_probe_more_results(db_obj, NULL);
        inspector_mysqli_next_res_push(ex, db_obj, batch_id, query_idx, had_more);
    }
}

static void inspector_on_mysqli_oop_next_result_begin(zend_execute_data *ex)
{
    zend_object *db_obj = (Z_TYPE(ex->This) == IS_OBJECT) ? Z_OBJ(ex->This) : NULL;
    inspector_mysqli_next_result_begin_common(ex, db_obj);
}

static void inspector_on_mysqli_proc_next_result_begin(zend_execute_data *ex)
{
    zend_object *db_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli");
    inspector_mysqli_next_result_begin_common(ex, db_obj);
}

static void inspector_mysqli_next_result_end_common(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    inspector_mysqli_next_res_frame_t frame = {0};
    if (inspector_mysqli_next_res_pop(ex, &frame)) {
        bool returned_false = false;
        if (retval != NULL) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            returned_false = (Z_TYPE_P(rv) == IS_FALSE);
        }
        const bool threw = (EG(exception) != NULL);

        if (threw || returned_false) {
            bool is_late_error = false;
            if (frame.had_more_results) {
                /* SERVER_MORE_RESULTS_EXISTS was true at begin: returning false or throwing
                 * means advancing to the next statement failed (even if an error handler
                 * subsequently ran another query on $db and reset $db->errno to 0). */
                is_late_error = true;
            } else if (frame.db_obj != NULL) {
                zval err_rv;
                ZVAL_UNDEF(&err_rv);
                zend_object *saved_ex = EG(exception);
                EG(exception) = NULL;
                const bool prev_probe = g_in_internal_probe;
                g_in_internal_probe = true;
                zval *errno_val = zend_read_property(
                    frame.db_obj->ce, frame.db_obj, "errno", sizeof("errno") - 1, 1, &err_rv);
                g_in_internal_probe = prev_probe;
                if (EG(exception) != NULL) {
                    zend_clear_exception();
                } else if (errno_val != NULL) {
                    zval *deref = errno_val;
                    ZVAL_DEREF(deref);
                    if (Z_TYPE_P(deref) == IS_LONG && Z_LVAL_P(deref) != 0) {
                        is_late_error = true;
                    }
                }
                EG(exception) = saved_ex;
                if (Z_TYPE(err_rv) != IS_UNDEF) {
                    zval_ptr_dtor(&err_rv);
                }
            }

            if (is_late_error) {
                inspector_bridge_mark_query_error(frame.query_idx);
            }
            /* Only remove the connection's batch link if it still belongs to this batch;
             * an error handler may have already opened a new batch B on the same $db. */
            inspector_mysqli_multi_del_if_batch(frame.db_obj, frame.batch_id);
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_oop_next_result_end(zend_execute_data *ex, zval *retval)
{
    inspector_mysqli_next_result_end_common(ex, retval);
}

static void inspector_on_mysqli_proc_next_result_end(zend_execute_data *ex, zval *retval)
{
    inspector_mysqli_next_result_end_common(ex, retval);
}

static void inspector_on_mysqli_oop_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (EG(exception) == NULL && Z_TYPE(ex->This) == IS_OBJECT && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_TRUE) {
            inspector_mysqli_multi_del(Z_OBJ(ex->This));
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_proc_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (EG(exception) == NULL && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_TRUE) {
            zend_object *db_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli");
            if (db_obj != NULL) {
                inspector_mysqli_multi_del(db_obj);
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_stmt_close_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_mysqli_oop_stmt_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (EG(exception) == NULL && Z_TYPE(ex->This) == IS_OBJECT && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_TRUE) {
            inspector_mysqli_stmt_del_sql(Z_OBJ(ex->This));
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_mysqli_proc_stmt_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active)) {
        return;
    }
    if (EG(exception) == NULL && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_TRUE) {
            zend_object *stmt_obj = inspector_extract_obj_arg_at(ex, 1, "mysqli_stmt");
            if (stmt_obj != NULL) {
                inspector_mysqli_stmt_del_sql(stmt_obj);
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static uint64_t inspector_hash_get_u64(HashTable *ht, const char *key, size_t key_len)
{
    zval *v = zend_hash_str_find(ht, key, key_len);
    if (v == NULL) {
        return 0;
    }
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) == IS_LONG) {
        return Z_LVAL_P(v) > 0 ? (uint64_t)Z_LVAL_P(v) : 0;
    }
    if (Z_TYPE_P(v) == IS_DOUBLE) {
        return Z_DVAL_P(v) > 0.0 ? (uint64_t)Z_DVAL_P(v) : 0;
    }
    return 0;
}

static bool inspector_extract_curl_handle_at(zend_execute_data *ex,
                                             uint32_t arg_num,
                                             zval **out_arg,
                                             uint32_t *out_handle)
{
    if (ZEND_CALL_NUM_ARGS(ex) < arg_num) {
        return false;
    }
    zval *arg = ZEND_CALL_ARG(ex, arg_num);
    if (arg == NULL) {
        return false;
    }
    ZVAL_DEREF(arg);
    if (Z_TYPE_P(arg) != IS_OBJECT || Z_OBJCE_P(arg) == NULL || Z_OBJCE_P(arg)->name == NULL) {
        return false;
    }
    if (!zend_string_equals_literal_ci(Z_OBJCE_P(arg)->name, "CurlHandle")) {
        return false;
    }
    *out_arg = arg;
    if (out_handle != NULL) {
        *out_handle = Z_OBJ_HANDLE_P(arg);
    }
    return true;
}

static bool inspector_extract_curl_handle(zend_execute_data *ex, zval **out_arg, uint32_t *out_handle)
{
    return inspector_extract_curl_handle_at(ex, 1, out_arg, out_handle);
}

static int64_t inspector_hash_get_i64(HashTable *ht, const char *key, size_t key_len)
{
    zval *v = zend_hash_str_find(ht, key, key_len);
    if (v == NULL) {
        return -1;
    }
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) == IS_LONG) {
        return (int64_t)Z_LVAL_P(v);
    }
    if (Z_TYPE_P(v) == IS_DOUBLE) {
        return (int64_t)Z_DVAL_P(v);
    }
    return -1;
}

static bool inspector_extract_curl_multi_handle(zend_execute_data *ex,
                                                bool create_if_missing,
                                                uint64_t *out_mh_id)
{
    if (!g_multi_handles_init || ZEND_CALL_NUM_ARGS(ex) < 1) {
        return false;
    }
    zval *arg = ZEND_CALL_ARG(ex, 1);
    if (arg == NULL) {
        return false;
    }
    ZVAL_DEREF(arg);
    if (Z_TYPE_P(arg) != IS_OBJECT || Z_OBJCE_P(arg) == NULL || Z_OBJCE_P(arg)->name == NULL) {
        return false;
    }
    if (!zend_string_equals_literal_ci(Z_OBJCE_P(arg)->name, "CurlMultiHandle")) {
        return false;
    }
    zend_object *mh_obj = Z_OBJ_P(arg);
    const zend_ulong wkey = zend_object_to_weakref_key(mh_obj);
    zval *existing = zend_hash_index_find(&g_multi_handles, wkey);
    if (existing != NULL && Z_TYPE_P(existing) == IS_LONG && Z_LVAL_P(existing) > 0) {
        *out_mh_id = (uint64_t)Z_LVAL_P(existing);
        return true;
    }
    if (!create_if_missing) {
        return false;
    }
    const uint64_t mh_id = g_next_mh_id++;
    zval id_zv;
    ZVAL_LONG(&id_zv, (zend_long)mh_id);
    zend_weakrefs_hash_add(&g_multi_handles, mh_obj, &id_zv);
    *out_mh_id = mh_id;
    return true;
}

static void inspector_probe_curl_handle(zval *ch_arg,
                                        uint16_t override_errno,
                                        bool initial_is_error,
                                        bool is_async,
                                        bool check_incomplete_body,
                                        inspector_http_exec_result_t *res,
                                        zval *out_info_zv,
                                        zval *out_errno_zv)
{
    memset(res, 0, sizeof(*res));
    res->is_error = initial_is_error;
    res->is_async = is_async;
    ZVAL_UNDEF(out_info_zv);
    ZVAL_UNDEF(out_errno_zv);

    zend_object *saved_ex = EG(exception);

    zend_function *fn_getinfo =
        zend_hash_str_find_ptr(CG(function_table), "curl_getinfo", sizeof("curl_getinfo") - 1);
    zend_function *fn_errno =
        zend_hash_str_find_ptr(CG(function_table), "curl_errno", sizeof("curl_errno") - 1);

    EG(exception) = NULL;
    g_in_internal_probe = true;

    if (fn_getinfo != NULL) {
        zend_call_known_function(fn_getinfo, NULL, NULL, out_info_zv, 1, ch_arg, NULL);
        if (EG(exception) != NULL) {
            zend_clear_exception();
        }
    }
    if (fn_errno != NULL) {
        zend_call_known_function(fn_errno, NULL, NULL, out_errno_zv, 1, ch_arg, NULL);
        if (EG(exception) != NULL) {
            zend_clear_exception();
        }
    }

    g_in_internal_probe = false;
    EG(exception) = saved_ex;

    if (override_errno > 0) {
        res->curl_errno = override_errno;
    } else if (Z_TYPE_P(out_errno_zv) == IS_LONG && Z_LVAL_P(out_errno_zv) > 0) {
        res->curl_errno =
            (uint16_t)(Z_LVAL_P(out_errno_zv) > UINT16_MAX ? UINT16_MAX : Z_LVAL_P(out_errno_zv));
    }

    if (Z_TYPE_P(out_info_zv) == IS_ARRAY) {
        HashTable *ht = Z_ARRVAL_P(out_info_zv);
        zval *url_zv = zend_hash_str_find(ht, "url", sizeof("url") - 1);
        if (url_zv != NULL) {
            ZVAL_DEREF(url_zv);
            if (Z_TYPE_P(url_zv) == IS_STRING) {
                res->raw_url = Z_STRVAL_P(url_zv);
                res->raw_url_len = Z_STRLEN_P(url_zv);
            }
        }
        zval *method_zv =
            zend_hash_str_find(ht, "effective_method", sizeof("effective_method") - 1);
        if (method_zv != NULL) {
            ZVAL_DEREF(method_zv);
            if (Z_TYPE_P(method_zv) == IS_STRING) {
                res->method = Z_STRVAL_P(method_zv);
                res->method_len = Z_STRLEN_P(method_zv);
            }
        }
        zval *scheme_zv = zend_hash_str_find(ht, "scheme", sizeof("scheme") - 1);
        if (scheme_zv != NULL) {
            ZVAL_DEREF(scheme_zv);
            if (Z_TYPE_P(scheme_zv) == IS_STRING) {
                res->scheme = Z_STRVAL_P(scheme_zv);
                res->scheme_len = Z_STRLEN_P(scheme_zv);
            }
        }

        const uint64_t code = inspector_hash_get_u64(ht, "http_code", sizeof("http_code") - 1);
        const uint64_t redirs =
            inspector_hash_get_u64(ht, "redirect_count", sizeof("redirect_count") - 1);
        res->status_code = (uint16_t)(code > UINT16_MAX ? UINT16_MAX : code);
        res->redirect_count = (uint16_t)(redirs > UINT16_MAX ? UINT16_MAX : redirs);

        const uint64_t dns_us =
            inspector_hash_get_u64(ht, "namelookup_time_us", sizeof("namelookup_time_us") - 1);
        const uint64_t conn_us =
            inspector_hash_get_u64(ht, "connect_time_us", sizeof("connect_time_us") - 1);
        const uint64_t appconn_us =
            inspector_hash_get_u64(ht, "appconnect_time_us", sizeof("appconnect_time_us") - 1);
        const uint64_t pre_us = inspector_hash_get_u64(
            ht, "pretransfer_time_us", sizeof("pretransfer_time_us") - 1);
        const uint64_t start_us = inspector_hash_get_u64(
            ht, "starttransfer_time_us", sizeof("starttransfer_time_us") - 1);
        const uint64_t total_us =
            inspector_hash_get_u64(ht, "total_time_us", sizeof("total_time_us") - 1);

        res->dns_ns = dns_us * 1000ULL;
        res->connect_ns = (conn_us > dns_us) ? (conn_us - dns_us) * 1000ULL : 0ULL;
        res->tls_ns = (appconn_us > conn_us) ? (appconn_us - conn_us) * 1000ULL : 0ULL;

        uint64_t ttfb_base_us = dns_us;
        if (conn_us > ttfb_base_us) ttfb_base_us = conn_us;
        if (appconn_us > ttfb_base_us) ttfb_base_us = appconn_us;
        if (pre_us > ttfb_base_us) ttfb_base_us = pre_us;
        res->ttfb_ns = (start_us > ttfb_base_us) ? (start_us - ttfb_base_us) * 1000ULL : 0ULL;
        res->download_ns =
            (start_us > 0 && total_us > start_us) ? (total_us - start_us) * 1000ULL : 0ULL;
        res->libcurl_total_ns = total_us * 1000ULL;

        res->upload_bytes =
            inspector_hash_get_u64(ht, "size_upload", sizeof("size_upload") - 1);
        res->download_bytes =
            inspector_hash_get_u64(ht, "size_download", sizeof("size_download") - 1);

        if (check_incomplete_body && !res->is_error) {
            const int64_t expected_dl = inspector_hash_get_i64(
                ht, "download_content_length", sizeof("download_content_length") - 1);
            const bool no_body_response =
                inspector_cstr_ieq(res->method, res->method_len, "head") ||
                res->status_code == 204 || res->status_code == 304 ||
                (res->status_code >= 100 && res->status_code < 200);
            if (!no_body_response && expected_dl > 0 && res->download_bytes < (uint64_t)expected_dl) {
                res->is_error = true;
            }
        }

        res->connection_reused =
            (res->status_code > 0 && res->redirect_count == 0 && total_us > 0 &&
             conn_us <= dns_us);
    }

    /* Track live CurlHandle lifetime via Zend weakrefs so recycled spl_object_ids
     * after unset($ch) never report false handle_reused, while keeping same object
     * reused across curl_reset($ch) or curl_multi handle pools accurate. */
    if (g_seen_curl_handles_init &&
        inspector_is_http_curl_transfer(res->scheme, res->scheme_len, res->raw_url, res->raw_url_len)) {
        zend_object *ch_obj = Z_OBJ_P(ch_arg);
        const zend_ulong wkey = zend_object_to_weakref_key(ch_obj);
        if (zend_hash_index_exists(&g_seen_curl_handles, wkey)) {
            res->handle_reused = true;
        } else if (zend_hash_num_elements(&g_seen_curl_handles) < 4096) {
            zval marker;
            ZVAL_TRUE(&marker);
            zend_weakrefs_hash_add(&g_seen_curl_handles, ch_obj, &marker);
        }
    }
}

static void inspector_mark_multi_error_from_exception(zend_object *ex_obj)
{
    if (ex_obj == NULL || !g_multi_pending_init) {
        return;
    }
    zend_class_entry *base_ce = ex_obj->ce;
    if (instanceof_function(ex_obj->ce, zend_ce_exception)) {
        base_ce = zend_ce_exception;
    } else if (instanceof_function(ex_obj->ce, zend_ce_error)) {
        base_ce = zend_ce_error;
    }
    zval rv;
    ZVAL_UNDEF(&rv);
    zval *trace = zend_read_property(base_ce, ex_obj, "trace", sizeof("trace") - 1, 1, &rv);
    if (trace != NULL) {
        ZVAL_DEREF(trace);
        if (Z_TYPE_P(trace) == IS_ARRAY) {
            zval *frame;
            ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(trace), frame) {
                ZVAL_DEREF(frame);
                if (Z_TYPE_P(frame) != IS_ARRAY) {
                    continue;
                }
                zval *args = zend_hash_str_find(Z_ARRVAL_P(frame), "args", sizeof("args") - 1);
                if (args == NULL) {
                    continue;
                }
                ZVAL_DEREF(args);
                if (Z_TYPE_P(args) != IS_ARRAY) {
                    continue;
                }
                zval *arg0 = zend_hash_index_find(Z_ARRVAL_P(args), 0);
                if (arg0 == NULL) {
                    continue;
                }
                ZVAL_DEREF(arg0);
                if (Z_TYPE_P(arg0) == IS_OBJECT && Z_OBJCE_P(arg0) != NULL &&
                    Z_OBJCE_P(arg0)->name != NULL &&
                    zend_string_equals_literal_ci(Z_OBJCE_P(arg0)->name, "CurlHandle")) {
                    const zend_ulong wkey = zend_object_to_weakref_key(Z_OBJ_P(arg0));
                    zval *entry = zend_hash_index_find(&g_multi_pending, wkey);
                    if (entry != NULL && Z_TYPE_P(entry) == IS_LONG && Z_LVAL_P(entry) > 0) {
                        inspector_bridge_curl_multi_mark_error((uint64_t)Z_LVAL_P(entry));
                        break;
                    }
                }
            } ZEND_HASH_FOREACH_END();
        }
    }
    if (Z_TYPE(rv) != IS_UNDEF) {
        zval_ptr_dtor(&rv);
    }
}

static void inspector_load_curl_opt_consts(void);

static inspector_curl_hdr_state_t *inspector_curl_hdr_state_get(zend_object *ch_obj, bool create)
{
    if (!g_curl_hdr_state_init || ch_obj == NULL) {
        return NULL;
    }
    const zend_ulong wkey = zend_object_to_weakref_key(ch_obj);
    zval *existing = zend_hash_index_find(&g_curl_hdr_state, wkey);
    if (existing != NULL && Z_TYPE_P(existing) == IS_PTR) {
        return (inspector_curl_hdr_state_t *)Z_PTR_P(existing);
    }
    if (!create) {
        return NULL;
    }
    inspector_curl_hdr_state_t *st =
        (inspector_curl_hdr_state_t *)ecalloc(1, sizeof(inspector_curl_hdr_state_t));
    zval ptr_zv;
    ZVAL_PTR(&ptr_zv, st);
    zend_weakrefs_hash_add(&g_curl_hdr_state, ch_obj, &ptr_zv);
    return st;
}

static void inspector_curl_hdr_snapshot_headers(inspector_curl_hdr_state_t *st, zval *val)
{
    inspector_curl_hdr_free_strings(st);
    st->headers_unknown = false;
    st->injected = false;

    if (val == NULL) {
        return;
    }
    zval *v = val;
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) == IS_NULL) {
        return;
    }
    if (Z_TYPE_P(v) != IS_ARRAY) {
        st->headers_unknown = true;
        return;
    }

    const uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(v));
    if (n == 0) {
        return;
    }
    zend_string **buf = (zend_string **)ecalloc(n, sizeof(zend_string *));
    size_t count = 0;
    bool unknown = false;

    zval *item;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(v), item) {
        zval *iv = item;
        ZVAL_DEREF(iv);
        if (Z_TYPE_P(iv) == IS_STRING) {
            buf[count++] = zend_string_init(Z_STRVAL_P(iv), Z_STRLEN_P(iv), 0);
        } else if (Z_TYPE_P(iv) == IS_LONG || Z_TYPE_P(iv) == IS_DOUBLE ||
                   Z_TYPE_P(iv) == IS_TRUE || Z_TYPE_P(iv) == IS_FALSE ||
                   Z_TYPE_P(iv) == IS_NULL) {
            /* Plain scalars convert without invoking any PHP user code. */
            buf[count++] = zval_get_string(iv);
        } else {
            /* Object (e.g. Stringable) or non-scalar: never invoke __toString() again or
             * retain user objects; mark headers unknown so auto-injection skips safely. */
            unknown = true;
            break;
        }
    } ZEND_HASH_FOREACH_END();

    if (unknown) {
        for (size_t i = 0; i < count; ++i) {
            zend_string_release(buf[i]);
        }
        efree(buf);
        st->headers_unknown = true;
        return;
    }

    st->headers = buf;
    st->header_count = count;
}

static void inspector_curl_hdr_record_opt(zend_object *ch_obj, zend_long opt, zval *val)
{
    if (!g_curl_hdr_state_init || ch_obj == NULL || val == NULL) {
        return;
    }
    inspector_load_curl_opt_consts();
    if (g_opt_httpheader >= 0 && opt == g_opt_httpheader) {
        inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, true);
        if (st != NULL) {
            inspector_curl_hdr_snapshot_headers(st, val);
        }
    } else if (g_opt_url >= 0 && opt == g_opt_url) {
        inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, true);
        if (st != NULL) {
            if (st->url != NULL) {
                zend_string_release(st->url);
                st->url = NULL;
            }
            zval *v = val;
            ZVAL_DEREF(v);
            if (Z_TYPE_P(v) == IS_STRING) {
                st->url = zend_string_init(Z_STRVAL_P(v), Z_STRLEN_P(v), 0);
                st->url_unknown = false;
            } else if (Z_TYPE_P(v) == IS_NULL) {
                st->url_unknown = false;
            } else {
                st->url_unknown = true;
            }
        }
    }
}

static void inspector_curl_hdr_mark_opt_unknown(zend_object *ch_obj, zend_long opt)
{
    if (!g_curl_hdr_state_init || ch_obj == NULL) {
        return;
    }
    inspector_load_curl_opt_consts();
    if (g_opt_httpheader >= 0 && opt == g_opt_httpheader) {
        inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, true);
        if (st != NULL) {
            inspector_curl_hdr_free_strings(st);
            st->headers_unknown = true;
            st->injected = false;
        }
    } else if (g_opt_url >= 0 && opt == g_opt_url) {
        inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, true);
        if (st != NULL) {
            if (st->url != NULL) {
                zend_string_release(st->url);
                st->url = NULL;
            }
            st->url_unknown = true;
        }
    }
}

static bool inspector_curl_headers_have_traceparent(const inspector_curl_hdr_state_t *st)
{
    if (st == NULL || st->headers == NULL) {
        return false;
    }
    for (size_t i = 0; i < st->header_count; ++i) {
        const zend_string *zs = st->headers[i];
        if (zs == NULL) {
            continue;
        }
        const char *s = ZSTR_VAL(zs);
        size_t len = ZSTR_LEN(zs);
        while (len > 0 && (*s == ' ' || *s == '\t')) {
            ++s;
            --len;
        }
        if (len >= 12 && strncasecmp(s, "traceparent:", 12) == 0) {
            return true;
        }
    }
    return false;
}

static bool inspector_curl_call_setopt_headers(zval *ch_zv, zval *headers_arr)
{
    inspector_load_curl_opt_consts();
    if (ch_zv == NULL || headers_arr == NULL || g_opt_httpheader < 0) {
        return false;
    }
    zend_function *fn = (zend_function *)zend_hash_str_find_ptr(
        CG(function_table), "curl_setopt", sizeof("curl_setopt") - 1);
    if (fn == NULL) {
        return false;
    }

    zval args[3];
    ZVAL_COPY_VALUE(&args[0], ch_zv);
    ZVAL_LONG(&args[1], g_opt_httpheader);
    ZVAL_COPY_VALUE(&args[2], headers_arr);
    zval rv;
    ZVAL_UNDEF(&rv);

    zend_object *saved_ex = EG(exception);
    EG(exception) = NULL;
    const bool prev_probe = g_in_internal_probe;
    g_in_internal_probe = true;
    zend_call_known_function(fn, NULL, NULL, &rv, 3, args, NULL);
    g_in_internal_probe = prev_probe;
    if (EG(exception) != NULL) {
        zend_clear_exception();
    }
    EG(exception) = saved_ex;

    const bool ok = (Z_TYPE(rv) == IS_TRUE);
    zval_ptr_dtor(&rv);
    return ok;
}

static void inspector_curl_restore_headers_now(zval *ch_zv, inspector_curl_hdr_state_t *st)
{
    if (ch_zv == NULL || st == NULL || !st->injected) {
        return;
    }
    st->injected = false;
    if (st->headers_unknown) {
        return;
    }
    zval orig_arr;
    array_init_size(&orig_arr, (uint32_t)st->header_count);
    for (size_t i = 0; i < st->header_count; ++i) {
        if (st->headers[i] != NULL) {
            add_next_index_str(&orig_arr, zend_string_copy(st->headers[i]));
        }
    }
    (void)inspector_curl_call_setopt_headers(ch_zv, &orig_arr);
    zval_ptr_dtor(&orig_arr);
}

/* Called right BEFORE a transfer starts (curl_exec_begin or first curl_multi_exec_begin).
 * Replaces or lazily restores injected headers on reused handles (especially after
 * errored transfers where post-transfer restore was skipped to keep curl_errno/curl_error
 * 100% intact for the application). */
static uint64_t inspector_curl_prepare_for_transfer(zval *ch_zv)
{
    if (!g_req_active || !g_curl_hdr_state_init || ch_zv == NULL || Z_TYPE_P(ch_zv) != IS_OBJECT) {
        return 0;
    }
    zend_object *ch_obj = Z_OBJ_P(ch_zv);
    inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, true);
    if (st == NULL) {
        return 0;
    }

    const bool can_propagate =
        INSPECTOR_G(distributed_tracing) && INSPECTOR_G(propagate_traceparent) &&
        !st->headers_unknown && !st->url_unknown &&
        !inspector_curl_headers_have_traceparent(st);

    bool allow_url = false;
    if (can_propagate) {
        const char *url_ptr = NULL;
        size_t url_len = 0;
        zval info_url;
        ZVAL_UNDEF(&info_url);
        if (st->url != NULL && ZSTR_LEN(st->url) > 0) {
            url_ptr = ZSTR_VAL(st->url);
            url_len = ZSTR_LEN(st->url);
        } else {
            zend_function *info_fn = (zend_function *)zend_hash_str_find_ptr(
                CG(function_table), "curl_getinfo", sizeof("curl_getinfo") - 1);
            zval *eff_const = zend_get_constant_str("CURLINFO_EFFECTIVE_URL",
                                                    sizeof("CURLINFO_EFFECTIVE_URL") - 1);
            if (info_fn != NULL && eff_const != NULL && Z_TYPE_P(eff_const) == IS_LONG) {
                zval args[2];
                ZVAL_COPY_VALUE(&args[0], ch_zv);
                ZVAL_LONG(&args[1], Z_LVAL_P(eff_const));
                zend_object *saved_ex = EG(exception);
                EG(exception) = NULL;
                const bool prev_probe = g_in_internal_probe;
                g_in_internal_probe = true;
                zend_call_known_function(info_fn, NULL, NULL, &info_url, 2, args, NULL);
                g_in_internal_probe = prev_probe;
                if (EG(exception) != NULL) {
                    zend_clear_exception();
                }
                EG(exception) = saved_ex;
                if (Z_TYPE(info_url) == IS_STRING && Z_STRLEN(info_url) > 0) {
                    url_ptr = Z_STRVAL(info_url);
                    url_len = Z_STRLEN(info_url);
                }
            }
        }
        allow_url = (url_ptr != NULL && url_len > 0) &&
                    inspector_bridge_should_propagate_url(
                        url_ptr, url_len, INSPECTOR_G(propagate_hosts));
        if (Z_TYPE(info_url) != IS_UNDEF) {
            zval_ptr_dtor(&info_url);
        }
    }

    if (!can_propagate || !allow_url) {
        if (st->injected) {
            inspector_curl_restore_headers_now(ch_zv, st);
        }
        return 0;
    }

    const uint64_t child_id = inspector_bridge_allocate_child_span_id();
    if (child_id == 0) {
        if (st->injected) {
            inspector_curl_restore_headers_now(ch_zv, st);
        }
        return 0;
    }
    char tp_buf[80];
    const size_t tp_len =
        inspector_bridge_format_child_traceparent(child_id, tp_buf, sizeof(tp_buf));
    if (tp_len == 0) {
        if (st->injected) {
            inspector_curl_restore_headers_now(ch_zv, st);
        }
        return 0;
    }

    zval new_hdrs;
    array_init_size(&new_hdrs, (uint32_t)(st->header_count + 1));
    for (size_t i = 0; i < st->header_count; ++i) {
        if (st->headers[i] != NULL) {
            add_next_index_str(&new_hdrs, zend_string_copy(st->headers[i]));
        }
    }
    char hdr_line[96];
    const int hdr_n = snprintf(hdr_line, sizeof(hdr_line), "traceparent: %.*s", (int)tp_len, tp_buf);
    if (hdr_n > 0 && (size_t)hdr_n < sizeof(hdr_line)) {
        add_next_index_stringl(&new_hdrs, hdr_line, (size_t)hdr_n);
    }

    const bool ok = inspector_curl_call_setopt_headers(ch_zv, &new_hdrs);
    zval_ptr_dtor(&new_hdrs);
    if (!ok) {
        return 0;
    }

    st->injected = true;
    return child_id;
}

static void inspector_on_curl_exec_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (g_curl_exec_depth == 0) {
        g_curl_exec_fn = ex->func;
    }
    ++g_curl_exec_depth;

    zval *ch_arg = NULL;
    uint32_t handle_id = 0;
    if (!inspector_extract_curl_handle(ex, &ch_arg, &handle_id)) {
        return;
    }

    const uint64_t child_id = inspector_curl_prepare_for_transfer(ch_arg);

    const char *origin_file = NULL;
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_bridge_curl_exec_begin((uintptr_t)ex,
                                     0,
                                     child_id,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len);
}

static void inspector_on_curl_exec_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (g_curl_exec_depth > 0) {
        --g_curl_exec_depth;
    }

    zval *ch_arg = NULL;
    uint32_t handle_id = 0;
    if (inspector_extract_curl_handle(ex, &ch_arg, &handle_id)) {
        bool initial_is_error = (EG(exception) != NULL);
        if (retval != NULL) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            if (Z_TYPE_P(rv) == IS_FALSE) {
                initial_is_error = true;
            }
        }

        inspector_http_exec_result_t res;
        zval info_zv;
        zval errno_zv;
        inspector_probe_curl_handle(
            ch_arg, 0, initial_is_error, false, false, &res, &info_zv, &errno_zv);
        /* Restore immediately ONLY on error-free transfers (curl_errno == 0 and no failure);
         * on cURL errors, leave curl_setopt untouched so curl_errno/curl_error stay 100% intact
         * and fall back to lazy restore on next transfer or curl_copy_handle. */
        if (res.curl_errno == 0 && !initial_is_error && EG(exception) == NULL &&
            g_curl_hdr_state_init) {
            inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(Z_OBJ_P(ch_arg), false);
            if (st != NULL && st->injected) {
                inspector_curl_restore_headers_now(ch_arg, st);
            }
        }
        inspector_bridge_curl_exec_end((uintptr_t)ex, &res);

        zval_ptr_dtor(&info_zv);
        zval_ptr_dtor(&errno_zv);
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_multi_add_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_multi_add_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }

    bool ok = (EG(exception) == NULL && retval != NULL);
    if (ok) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        ok = (Z_TYPE_P(rv) == IS_LONG && Z_LVAL_P(rv) == 0);
    }

    if (ok && g_multi_pending_init) {
        uint64_t mh_id = 0;
        zval *ch_arg = NULL;
        if (inspector_extract_curl_multi_handle(ex, true, &mh_id) &&
            inspector_extract_curl_handle_at(ex, 2, &ch_arg, NULL)) {
            zend_object *ch_obj = Z_OBJ_P(ch_arg);
            const zend_ulong wkey = zend_object_to_weakref_key(ch_obj);
            if (zend_hash_index_exists(&g_multi_pending, wkey)) {
                /* Weakref dtor cancels the stale pending entry in C++. */
                zend_weakrefs_hash_del(&g_multi_pending, ch_obj);
            }

            const char *origin_file = NULL;
            size_t origin_file_len = 0;
            uint32_t origin_line = 0;
            char func_buf[256];
            size_t func_len = 0;
            inspector_resolve_origin(
                ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

            /* Core Runtime is the single source of truth for the pending cap so
             * dropped_http, incomplete, and TraceFlags::HttpTruncated stay consistent. */
            const uint64_t id = inspector_bridge_curl_multi_add(mh_id,
                                                                origin_file,
                                                                origin_file_len,
                                                                origin_line,
                                                                func_buf,
                                                                func_len);
            if (id != 0) {
                zval id_zv;
                ZVAL_LONG(&id_zv, (zend_long)id);
                zend_weakrefs_hash_add(&g_multi_pending, ch_obj, &id_zv);
            }
        }
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_multi_exec_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (g_curl_multi_exec_depth == 0) {
        g_curl_multi_exec_fn = ex->func;
        g_curl_multi_cb_err_marked = false;
    }
    ++g_curl_multi_exec_depth;

    uint64_t mh_id = 0;
    if (inspector_extract_curl_multi_handle(ex, false, &mh_id)) {
        /* Prepare traceparent propagation once per unstarted handle right before its
         * first curl_multi_exec, so late CURLOPT_URL / CURLOPT_HTTPHEADER changes set
         * after curl_multi_add_handle are observed accurately without re-allocating IDs
         * on subsequent poll iterations. */
        if (g_curl_hdr_state_init && g_multi_pending_init &&
            zend_hash_num_elements(&g_multi_pending) > 0) {
            typedef struct {
                zend_ulong obj_key;
                uint64_t multi_req_id;
            } start_pair_t;
            start_pair_t stack_pairs[32];
            start_pair_t *pairs = stack_pairs;
            size_t cap = 32;
            size_t count = 0;

            zend_ulong obj_key;
            zval *val;
            ZEND_HASH_FOREACH_NUM_KEY_VAL(&g_multi_pending, obj_key, val) {
                if (Z_TYPE_P(val) != IS_LONG || Z_LVAL_P(val) <= 0) {
                    continue;
                }
                const uint64_t id = (uint64_t)Z_LVAL_P(val);
                if (inspector_bridge_curl_multi_pending_mh(id) != mh_id ||
                    inspector_bridge_curl_multi_pending_started(id)) {
                    continue;
                }
                if (count == cap) {
                    const size_t new_cap = cap * 2;
                    start_pair_t *next = (start_pair_t *)emalloc(new_cap * sizeof(start_pair_t));
                    memcpy(next, pairs, count * sizeof(start_pair_t));
                    if (pairs != stack_pairs) {
                        efree(pairs);
                    }
                    pairs = next;
                    cap = new_cap;
                }
                pairs[count].obj_key = obj_key;
                pairs[count].multi_req_id = id;
                ++count;
            } ZEND_HASH_FOREACH_END();

            for (size_t i = 0; i < count; ++i) {
                zend_object *ch_obj = zend_weakref_key_to_object(pairs[i].obj_key);
                GC_ADDREF(ch_obj);
                zval ch_zv;
                ZVAL_OBJ(&ch_zv, ch_obj);
                const uint64_t child_id = inspector_curl_prepare_for_transfer(&ch_zv);
                inspector_bridge_curl_multi_set_child_span_id(pairs[i].multi_req_id, child_id);
                OBJ_RELEASE(ch_obj);
            }
            if (pairs != stack_pairs) {
                efree(pairs);
            }
        }
        inspector_bridge_curl_multi_exec_begin(mh_id);
    }
}

static void inspector_on_curl_multi_exec_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (g_curl_multi_exec_depth > 0) {
        --g_curl_multi_exec_depth;
    }

    if (UNEXPECTED(EG(exception) != NULL && !g_curl_multi_cb_err_marked)) {
        inspector_mark_multi_error_from_exception(EG(exception));
    }

    uint64_t mh_id = 0;
    if (inspector_extract_curl_multi_handle(ex, false, &mh_id)) {
        inspector_bridge_curl_multi_exec_end(mh_id);
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_multi_info_read_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_multi_info_read_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }

    if (g_multi_pending_init && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_ARRAY) {
            HashTable *ht = Z_ARRVAL_P(rv);
            zval *msg_zv = zend_hash_str_find(ht, "msg", sizeof("msg") - 1);
            zval *handle_zv = zend_hash_str_find(ht, "handle", sizeof("handle") - 1);
            zval *result_zv = zend_hash_str_find(ht, "result", sizeof("result") - 1);

            bool is_done = false;
            if (msg_zv != NULL) {
                ZVAL_DEREF(msg_zv);
                is_done = (Z_TYPE_P(msg_zv) == IS_LONG && Z_LVAL_P(msg_zv) == 1);
            }

            if (is_done && handle_zv != NULL) {
                ZVAL_DEREF(handle_zv);
                if (Z_TYPE_P(handle_zv) == IS_OBJECT && Z_OBJCE_P(handle_zv) != NULL &&
                    Z_OBJCE_P(handle_zv)->name != NULL &&
                    zend_string_equals_literal_ci(Z_OBJCE_P(handle_zv)->name, "CurlHandle")) {
                    zend_object *ch_obj = Z_OBJ_P(handle_zv);
                    const zend_ulong wkey = zend_object_to_weakref_key(ch_obj);
                    zval *entry = zend_hash_index_find(&g_multi_pending, wkey);
                    if (entry != NULL && Z_TYPE_P(entry) == IS_LONG && Z_LVAL_P(entry) > 0) {
                        const uint64_t id = (uint64_t)Z_LVAL_P(entry);
                        /* Claim before deleting so the weakref dtor does not cancel. */
                        ZVAL_LONG(entry, 0);
                        zend_weakrefs_hash_del(&g_multi_pending, ch_obj);

                        zend_long curl_result = 0;
                        if (result_zv != NULL) {
                            ZVAL_DEREF(result_zv);
                            if (Z_TYPE_P(result_zv) == IS_LONG) {
                                curl_result = Z_LVAL_P(result_zv);
                            }
                        }
                        const uint16_t override_errno = (curl_result > 0)
                            ? (uint16_t)(curl_result > UINT16_MAX ? UINT16_MAX : curl_result)
                            : 0;
                        const bool initial_error = (curl_result != 0) || (EG(exception) != NULL);

                        inspector_http_exec_result_t res;
                        zval info_zv;
                        zval errno_zv;
                        inspector_probe_curl_handle(handle_zv,
                                                    override_errno,
                                                    initial_error,
                                                    true,
                                                    false,
                                                    &res,
                                                    &info_zv,
                                                    &errno_zv);
                        if (curl_result == 0 && res.curl_errno == 0 && !initial_error &&
                            EG(exception) == NULL && g_curl_hdr_state_init) {
                            inspector_curl_hdr_state_t *st =
                                inspector_curl_hdr_state_get(ch_obj, false);
                            if (st != NULL && st->injected) {
                                inspector_curl_restore_headers_now(handle_zv, st);
                            }
                        }
                        inspector_bridge_curl_multi_finish(id, &res);

                        zval_ptr_dtor(&info_zv);
                        zval_ptr_dtor(&errno_zv);
                    }
                }
            }
        }
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_multi_remove_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_multi_remove_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }

    bool ok = (EG(exception) == NULL && retval != NULL);
    if (ok) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        ok = (Z_TYPE_P(rv) == IS_LONG && Z_LVAL_P(rv) == 0);
    }

    if (ok && g_multi_pending_init) {
        uint64_t mh_id = 0;
        zval *ch_arg = NULL;
        if (inspector_extract_curl_multi_handle(ex, false, &mh_id) &&
            inspector_extract_curl_handle_at(ex, 2, &ch_arg, NULL)) {
            zend_object *ch_obj = Z_OBJ_P(ch_arg);
            const zend_ulong wkey = zend_object_to_weakref_key(ch_obj);
            zval *entry = zend_hash_index_find(&g_multi_pending, wkey);
            if (entry != NULL && Z_TYPE_P(entry) == IS_LONG && Z_LVAL_P(entry) > 0) {
                const uint64_t id = (uint64_t)Z_LVAL_P(entry);
                if (inspector_bridge_curl_multi_pending_mh(id) == mh_id) {
                    ZVAL_LONG(entry, 0);
                    zend_weakrefs_hash_del(&g_multi_pending, ch_obj);
                    if (inspector_bridge_curl_multi_pending_started(id)) {
                        inspector_http_exec_result_t res;
                        zval info_zv;
                        zval errno_zv;
                        inspector_probe_curl_handle(
                            ch_arg, 0, false, true, true, &res, &info_zv, &errno_zv);
                        if (res.curl_errno == 0 && !res.is_error && EG(exception) == NULL &&
                            g_curl_hdr_state_init) {
                            inspector_curl_hdr_state_t *st =
                                inspector_curl_hdr_state_get(ch_obj, false);
                            if (st != NULL && st->injected) {
                                inspector_curl_restore_headers_now(ch_arg, st);
                            }
                        }
                        inspector_bridge_curl_multi_finish(id, &res);
                        zval_ptr_dtor(&info_zv);
                        zval_ptr_dtor(&errno_zv);
                    } else {
                        inspector_bridge_curl_multi_cancel(id);
                    }
                }
            }
        }
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

typedef struct inspector_pending_pair_t {
    zend_ulong obj_key;
    uint64_t multi_req_id;
} inspector_pending_pair_t;

static void inspector_on_curl_multi_close_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }

    uint64_t mh_id = 0;
    if (!g_multi_pending_init || zend_hash_num_elements(&g_multi_pending) == 0 ||
        !inspector_extract_curl_multi_handle(ex, false, &mh_id)) {
        return;
    }

    inspector_pending_pair_t stack_pairs[64];
    inspector_pending_pair_t *pairs = stack_pairs;
    size_t cap = 64;
    size_t count = 0;

    zend_ulong obj_key;
    zval *val;
    ZEND_HASH_FOREACH_NUM_KEY_VAL(&g_multi_pending, obj_key, val) {
        if (Z_TYPE_P(val) != IS_LONG || Z_LVAL_P(val) <= 0) {
            continue;
        }
        const uint64_t id = (uint64_t)Z_LVAL_P(val);
        if (inspector_bridge_curl_multi_pending_mh(id) != mh_id) {
            continue;
        }
        if (count == cap) {
            const size_t new_cap = cap * 2;
            inspector_pending_pair_t *next =
                (inspector_pending_pair_t *)emalloc(new_cap * sizeof(inspector_pending_pair_t));
            memcpy(next, pairs, count * sizeof(inspector_pending_pair_t));
            if (pairs != stack_pairs) {
                efree(pairs);
            }
            pairs = next;
            cap = new_cap;
        }
        pairs[count].obj_key = obj_key;
        pairs[count].multi_req_id = id;
        ++count;
    } ZEND_HASH_FOREACH_END();

    for (size_t i = 0; i < count; ++i) {
        zval *entry = zend_hash_index_find(&g_multi_pending, pairs[i].obj_key);
        if (entry == NULL) {
            continue;
        }
        zend_object *ch_obj = zend_weakref_key_to_object(pairs[i].obj_key);
        GC_ADDREF(ch_obj);
        ZVAL_LONG(entry, 0);
        zend_weakrefs_hash_del(&g_multi_pending, ch_obj);

        if (inspector_bridge_curl_multi_pending_started(pairs[i].multi_req_id)) {
            zval ch_zv;
            ZVAL_OBJ(&ch_zv, ch_obj);

            inspector_http_exec_result_t res;
            zval info_zv;
            zval errno_zv;
            inspector_probe_curl_handle(
                &ch_zv, 0, false, true, true, &res, &info_zv, &errno_zv);
            if (res.curl_errno == 0 && !res.is_error && EG(exception) == NULL &&
                g_curl_hdr_state_init) {
                inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, false);
                if (st != NULL && st->injected) {
                    inspector_curl_restore_headers_now(&ch_zv, st);
                }
            }
            inspector_bridge_curl_multi_finish(pairs[i].multi_req_id, &res);

            zval_ptr_dtor(&info_zv);
            zval_ptr_dtor(&errno_zv);
        } else {
            inspector_bridge_curl_multi_cancel(pairs[i].multi_req_id);
        }

        OBJ_RELEASE(ch_obj);
    }

    if (pairs != stack_pairs) {
        efree(pairs);
    }
}

static void inspector_load_curl_opt_consts(void)
{
    if (EXPECTED(g_curl_opt_consts_loaded)) {
        return;
    }
    zval *c;
    if ((c = zend_get_constant_str("CURLOPT_WRITEFUNCTION", sizeof("CURLOPT_WRITEFUNCTION") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_writefunction = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_HEADERFUNCTION", sizeof("CURLOPT_HEADERFUNCTION") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_headerfunction = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_READFUNCTION", sizeof("CURLOPT_READFUNCTION") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_readfunction = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_PROGRESSFUNCTION", sizeof("CURLOPT_PROGRESSFUNCTION") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_progressfunction = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_XFERINFOFUNCTION", sizeof("CURLOPT_XFERINFOFUNCTION") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_xferinfofunction = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_HTTPHEADER", sizeof("CURLOPT_HTTPHEADER") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_httpheader = Z_LVAL_P(c);
    }
    if ((c = zend_get_constant_str("CURLOPT_URL", sizeof("CURLOPT_URL") - 1)) != NULL &&
        Z_TYPE_P(c) == IS_LONG) {
        g_opt_url = Z_LVAL_P(c);
    }
    g_curl_opt_consts_loaded = true;
}

static bool inspector_is_curl_callback_opt(zend_long opt)
{
    inspector_load_curl_opt_consts();
    return (g_opt_writefunction >= 0 && opt == g_opt_writefunction) ||
           (g_opt_headerfunction >= 0 && opt == g_opt_headerfunction) ||
           (g_opt_readfunction >= 0 && opt == g_opt_readfunction) ||
           (g_opt_progressfunction >= 0 && opt == g_opt_progressfunction) ||
           (g_opt_xferinfofunction >= 0 && opt == g_opt_xferinfofunction);
}

static void inspector_register_vendor_curl_cb_from_zval(zval *cb_val)
{
    if (cb_val == NULL || inspector_mode_from_str(INSPECTOR_G(mode)) != INSPECTOR_MODE_ALWAYS_ON) {
        return;
    }
    ZVAL_DEREF(cb_val);
    if (Z_TYPE_P(cb_val) == IS_NULL || Z_TYPE_P(cb_val) == IS_FALSE) {
        return;
    }

    zend_fcall_info_cache fcc;
    if (!zend_is_callable_ex(cb_val, NULL, 0, NULL, &fcc, NULL) || fcc.function_handler == NULL) {
        return;
    }
    zend_function *fn = fcc.function_handler;
    if ((fn->common.fn_flags & ZEND_ACC_CALL_VIA_TRAMPOLINE) != 0) {
        zend_free_trampoline(fn);
        return;
    }
    if (!ZEND_USER_CODE(fn->type) ||
        (fn->common.fn_flags & ZEND_ACC_GENERATOR) != 0 ||
        !inspector_is_vendor_file(fn->op_array.filename)) {
        return;
    }

    if (g_vendor_curl_cbs_init && fn->op_array.opcodes != NULL) {
        zval marker;
        ZVAL_TRUE(&marker);
        zend_hash_index_update(
            &g_vendor_curl_cbs, (zend_ulong)(uintptr_t)fn->op_array.opcodes, &marker);
    }

    /* If Zend already cached observer handlers on fn (e.g. ZEND_OBSERVER_NONE_OBSERVED
     * from an earlier non-curl or wrapped call), install our zero-span vendor callback
     * observer dynamically so callback tracking is 100% order-independent with zero
     * overhead on non-cURL /vendor/ functions. */
    if (ZEND_MAP_PTR(fn->common.run_time_cache) != NULL &&
        ZEND_MAP_PTR_GET(fn->common.run_time_cache) != NULL) {
        /* Only user functions reach this point. Their observer slot uses the
         * op-array extension index on all supported PHP releases. */
        zend_observer_fcall_begin_handler *slot =
            (zend_observer_fcall_begin_handler *)ZEND_MAP_PTR_GET(fn->common.run_time_cache) +
            zend_observer_fcall_op_array_extension;
        if (*slot != NULL) {
#if PHP_VERSION_ID >= 80400
            if (*slot != ZEND_OBSERVER_NONE_OBSERVED) {
                zend_observer_fcall_begin_handler next_begin = NULL;
                zend_observer_fcall_end_handler next_end = NULL;
                zend_observer_remove_begin_handler(
                    fn, inspector_on_vendor_curl_cb_begin, &next_begin);
                zend_observer_remove_end_handler(
                    fn, inspector_on_vendor_curl_cb_end, &next_end);
            }
#else
            zend_observer_remove_begin_handler(fn, inspector_on_vendor_curl_cb_begin);
            zend_observer_remove_end_handler(fn, inspector_on_vendor_curl_cb_end);
#endif
            zend_observer_add_begin_handler(fn, inspector_on_vendor_curl_cb_begin);
            zend_observer_add_end_handler(fn, inspector_on_vendor_curl_cb_end);
        }
    }
}

static void inspector_on_curl_setopt_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_setopt_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (ZEND_CALL_NUM_ARGS(ex) >= 3) {
        bool ok = (EG(exception) == NULL && retval != NULL);
        if (ok) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            ok = (Z_TYPE_P(rv) == IS_TRUE);
        }
        zval *opt_zv = ZEND_CALL_ARG(ex, 2);
        zval *val_zv = ZEND_CALL_ARG(ex, 3);
        if (opt_zv != NULL) {
            ZVAL_DEREF(opt_zv);
            if (Z_TYPE_P(opt_zv) == IS_LONG) {
                zval *ch_arg = NULL;
                zend_object *ch_obj =
                    inspector_extract_curl_handle(ex, &ch_arg, NULL) ? Z_OBJ_P(ch_arg) : NULL;
                if (ok && val_zv != NULL) {
                    if (inspector_is_curl_callback_opt(Z_LVAL_P(opt_zv))) {
                        inspector_register_vendor_curl_cb_from_zval(val_zv);
                    }
                    if (ch_obj != NULL) {
                        inspector_curl_hdr_record_opt(ch_obj, Z_LVAL_P(opt_zv), val_zv);
                    }
                }
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static bool inspector_zval_has_reference(zval *zv)
{
    if (zv == NULL) {
        return false;
    }
    if (Z_TYPE_P(zv) == IS_REFERENCE) {
        return true;
    }
    if (Z_TYPE_P(zv) == IS_ARRAY) {
        zval *el;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(zv), el) {
            if (Z_TYPE_P(el) == IS_REFERENCE) {
                return true;
            }
        } ZEND_HASH_FOREACH_END();
    }
    return false;
}

static bool inspector_zval_has_object(zval *zv)
{
    if (zv == NULL) {
        return false;
    }
    zval *v = zv;
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) == IS_OBJECT) {
        return true;
    }
    if (Z_TYPE_P(v) == IS_ARRAY) {
        zval *el;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(v), el) {
            zval *ev = el;
            ZVAL_DEREF(ev);
            if (Z_TYPE_P(ev) == IS_OBJECT) {
                return true;
            }
        } ZEND_HASH_FOREACH_END();
    }
    return false;
}

static bool inspector_hdr_val_matches_snap(zval *val,
                                           zend_string *const *snap,
                                           size_t snap_count)
{
    if (val == NULL) {
        return snap_count == 0;
    }
    zval *v = val;
    ZVAL_DEREF(v);
    if (Z_TYPE_P(v) == IS_NULL) {
        return snap_count == 0;
    }
    if (Z_TYPE_P(v) != IS_ARRAY) {
        return false;
    }
    if (zend_hash_num_elements(Z_ARRVAL_P(v)) != snap_count) {
        return false;
    }
    size_t idx = 0;
    zval *item;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(v), item) {
        zval *iv = item;
        ZVAL_DEREF(iv);
        zend_string *cur = NULL;
        bool need_release = false;
        if (Z_TYPE_P(iv) == IS_STRING) {
            cur = Z_STR_P(iv);
        } else if (Z_TYPE_P(iv) == IS_LONG || Z_TYPE_P(iv) == IS_DOUBLE ||
                   Z_TYPE_P(iv) == IS_TRUE || Z_TYPE_P(iv) == IS_FALSE ||
                   Z_TYPE_P(iv) == IS_NULL) {
            cur = zval_get_string(iv);
            need_release = true;
        } else {
            return false;
        }
        const bool same =
            (snap[idx] != NULL && cur != NULL && zend_string_equals(snap[idx], cur));
        if (need_release && cur != NULL) {
            zend_string_release(cur);
        }
        if (!same) {
            return false;
        }
        ++idx;
    } ZEND_HASH_FOREACH_END();
    return true;
}

static void inspector_on_curl_setopt_array_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!g_curl_hdr_state_init || ZEND_CALL_NUM_ARGS(ex) < 2) {
        return;
    }
    zval *opts_zv = ZEND_CALL_ARG(ex, 2);
    if (opts_zv == NULL) {
        return;
    }
    ZVAL_DEREF(opts_zv);
    if (Z_TYPE_P(opts_zv) != IS_ARRAY) {
        return;
    }
    HashTable *ht = Z_ARRVAL_P(opts_zv);
    if (zend_hash_num_elements(ht) <= 1) {
        return;
    }
    inspector_load_curl_opt_consts();
    zval *hdr_val = (g_opt_httpheader >= 0) ? zend_hash_index_find(ht, (zend_ulong)g_opt_httpheader) : NULL;
    zval *url_val = (g_opt_url >= 0) ? zend_hash_index_find(ht, (zend_ulong)g_opt_url) : NULL;
    const bool has_hdr_ref = inspector_zval_has_reference(hdr_val);
    const bool has_url_ref = inspector_zval_has_reference(url_val);
    if (!has_hdr_ref && !has_url_ref) {
        return;
    }

    if (g_setopt_arr_snaps_count == g_setopt_arr_snaps_cap) {
        const size_t new_cap = (g_setopt_arr_snaps_cap == 0) ? 4 : g_setopt_arr_snaps_cap * 2;
        g_setopt_arr_snaps = (inspector_setopt_arr_snap_t *)erealloc(
            g_setopt_arr_snaps, new_cap * sizeof(inspector_setopt_arr_snap_t));
        g_setopt_arr_snaps_cap = new_cap;
    }
    inspector_setopt_arr_snap_t *snap = &g_setopt_arr_snaps[g_setopt_arr_snaps_count++];
    memset(snap, 0, sizeof(*snap));
    snap->frame_ptr = (uintptr_t)ex;
    snap->has_hdr_ref = has_hdr_ref;
    snap->has_url_ref = has_url_ref;

    zend_ulong opt_key;
    zend_string *str_key;
    zval *val;
    ZEND_HASH_FOREACH_KEY_VAL(ht, opt_key, str_key, val) {
        if (str_key == NULL && inspector_zval_has_object(val)) {
            if ((zend_long)opt_key != g_opt_httpheader) {
                snap->hdr_other_has_object = true;
            }
            if ((zend_long)opt_key != g_opt_url) {
                snap->url_other_has_object = true;
            }
        }
    } ZEND_HASH_FOREACH_END();

    if (has_hdr_ref && !snap->hdr_other_has_object) {
        zval *hv = hdr_val;
        ZVAL_DEREF(hv);
        if (Z_TYPE_P(hv) == IS_ARRAY) {
            const uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(hv));
            if (n > 0) {
                zend_string **buf = (zend_string **)ecalloc(n, sizeof(zend_string *));
                size_t cnt = 0;
                zval *item;
                ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(hv), item) {
                    zval *iv = item;
                    ZVAL_DEREF(iv);
                    if (Z_TYPE_P(iv) == IS_STRING) {
                        buf[cnt++] = zend_string_init(Z_STRVAL_P(iv), Z_STRLEN_P(iv), 0);
                    } else if (Z_TYPE_P(iv) == IS_LONG || Z_TYPE_P(iv) == IS_DOUBLE ||
                               Z_TYPE_P(iv) == IS_TRUE || Z_TYPE_P(iv) == IS_FALSE ||
                               Z_TYPE_P(iv) == IS_NULL) {
                        buf[cnt++] = zval_get_string(iv);
                    } else {
                        snap->hdr_snap_unknown = true;
                        break;
                    }
                } ZEND_HASH_FOREACH_END();
                if (snap->hdr_snap_unknown) {
                    for (size_t i = 0; i < cnt; ++i) {
                        zend_string_release(buf[i]);
                    }
                    efree(buf);
                } else {
                    snap->hdr_snap = buf;
                    snap->hdr_snap_count = cnt;
                }
            }
        } else if (Z_TYPE_P(hv) != IS_NULL) {
            snap->hdr_snap_unknown = true;
        }
    }

    if (has_url_ref && !snap->url_other_has_object) {
        zval *uv = url_val;
        ZVAL_DEREF(uv);
        if (Z_TYPE_P(uv) == IS_STRING) {
            snap->url_snap = zend_string_init(Z_STRVAL_P(uv), Z_STRLEN_P(uv), 0);
        } else if (Z_TYPE_P(uv) != IS_NULL) {
            snap->url_snap_unknown = true;
        }
    }
}

static void inspector_curl_setopt_array_wrapper(INTERNAL_FUNCTION_PARAMETERS)
{
    if (UNEXPECTED(g_orig_curl_setopt_array == NULL)) {
        RETURN_FALSE;
    }
    if (!g_req_active || g_in_internal_probe || !g_curl_hdr_state_init || ZEND_NUM_ARGS() != 2) {
        g_orig_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    zval *ch_zv = ZEND_CALL_ARG(execute_data, 1);
    zval *opts_zv = ZEND_CALL_ARG(execute_data, 2);
    if (ch_zv == NULL || opts_zv == NULL) {
        g_orig_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }
    zval *ch_d = ch_zv;
    ZVAL_DEREF(ch_d);
    zval *opts_d = opts_zv;
    ZVAL_DEREF(opts_d);
    if (Z_TYPE_P(ch_d) != IS_OBJECT || Z_OBJCE_P(ch_d) == NULL ||
        Z_OBJCE_P(ch_d)->name == NULL ||
        !zend_string_equals_literal_ci(Z_OBJCE_P(ch_d)->name, "CurlHandle") ||
        Z_TYPE_P(opts_d) != IS_ARRAY ||
        zend_hash_num_elements(Z_ARRVAL_P(opts_d)) <= 1) {
        g_orig_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    zend_object *ch_obj = Z_OBJ_P(ch_d);
    inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(ch_obj, false);
    if (st == NULL || !st->injected) {
        g_orig_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    inspector_load_curl_opt_consts();
    HashTable *ht = Z_ARRVAL_P(opts_d);
    const bool touches_tracked =
        (g_opt_httpheader >= 0 && zend_hash_index_exists(ht, (zend_ulong)g_opt_httpheader)) ||
        (g_opt_url >= 0 && zend_hash_index_exists(ht, (zend_ulong)g_opt_url));
    if (!touches_tracked) {
        g_orig_curl_setopt_array(INTERNAL_FUNCTION_PARAM_PASSTHRU);
        return;
    }

    /* Handle has a pending lazily-restored traceparent from a prior failed transfer and
     * $options touches CURLOPT_HTTPHEADER/CURLOPT_URL alongside other options. Execute
     * entry-by-entry via the original handler so we observe the exact point of any error
     * without disturbing curl_errno/curl_error, exception semantics, or user headers. */
    if (g_wrapped_setopt_arr_count == g_wrapped_setopt_arr_cap) {
        const size_t new_cap = (g_wrapped_setopt_arr_cap == 0) ? 4 : g_wrapped_setopt_arr_cap * 2;
        g_wrapped_setopt_arr_ex = (uintptr_t *)erealloc(
            g_wrapped_setopt_arr_ex, new_cap * sizeof(uintptr_t));
        g_wrapped_setopt_arr_cap = new_cap;
    }
    g_wrapped_setopt_arr_ex[g_wrapped_setopt_arr_count++] = (uintptr_t)execute_data;

    zval opts_hold;
    ZVAL_COPY(&opts_hold, opts_d);
    zval saved_arg2 = *ZEND_CALL_ARG(execute_data, 2);

    RETVAL_TRUE;
    zend_ulong opt_key;
    zend_string *str_key;
    zval *val;
    ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL(opts_hold), opt_key, str_key, val) {
        if (Z_TYPE_P(val) == IS_INDIRECT) {
            val = Z_INDIRECT_P(val);
        }
        zval single_arr;
        array_init_size(&single_arr, 1);
        zval elem;
        ZVAL_COPY(&elem, val);
        if (str_key != NULL) {
            zend_hash_update(Z_ARRVAL(single_arr), str_key, &elem);
        } else {
            zend_hash_index_update(Z_ARRVAL(single_arr), opt_key, &elem);
        }

        zval_ptr_dtor(return_value);
        ZVAL_UNDEF(return_value);

        *ZEND_CALL_ARG(execute_data, 2) = single_arr;
        g_orig_curl_setopt_array(execute_data, return_value);
        *ZEND_CALL_ARG(execute_data, 2) = saved_arg2;
        zval_ptr_dtor(&single_arr);

        const bool step_ok = (EG(exception) == NULL && Z_TYPE_P(return_value) == IS_TRUE);
        if (!step_ok) {
            break;
        }
        if (str_key == NULL) {
            const zend_long opt = (zend_long)opt_key;
            if (inspector_is_curl_callback_opt(opt)) {
                inspector_register_vendor_curl_cb_from_zval(val);
            }
            inspector_curl_hdr_record_opt(ch_obj, opt, val);
        }
    } ZEND_HASH_FOREACH_END();

    zval_ptr_dtor(&opts_hold);
}

static void inspector_install_curl_setopt_array_wrapper(void)
{
    if (g_orig_curl_setopt_array != NULL || CG(function_table) == NULL) {
        return;
    }
    zend_function *fn = (zend_function *)zend_hash_str_find_ptr(
        CG(function_table), "curl_setopt_array", sizeof("curl_setopt_array") - 1);
    if (fn != NULL && fn->type == ZEND_INTERNAL_FUNCTION &&
        fn->internal_function.handler != NULL &&
        fn->internal_function.handler != inspector_curl_setopt_array_wrapper) {
        g_orig_curl_setopt_array = fn->internal_function.handler;
        g_curl_setopt_array_fn = fn;
        fn->internal_function.handler = inspector_curl_setopt_array_wrapper;
    }
}

static void inspector_uninstall_curl_setopt_array_wrapper(void)
{
    if (g_curl_setopt_array_fn != NULL && g_orig_curl_setopt_array != NULL) {
        if (g_curl_setopt_array_fn->internal_function.handler ==
            inspector_curl_setopt_array_wrapper) {
            g_curl_setopt_array_fn->internal_function.handler = g_orig_curl_setopt_array;
        }
    }
    g_curl_setopt_array_fn = NULL;
    g_orig_curl_setopt_array = NULL;
}

static void inspector_on_curl_setopt_array_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }

    bool was_wrapped = false;
    for (size_t i = g_wrapped_setopt_arr_count; i > 0; --i) {
        if (g_wrapped_setopt_arr_ex[i - 1] == (uintptr_t)ex) {
            if (i < g_wrapped_setopt_arr_count) {
                memmove(&g_wrapped_setopt_arr_ex[i - 1],
                        &g_wrapped_setopt_arr_ex[i],
                        (g_wrapped_setopt_arr_count - i) * sizeof(uintptr_t));
            }
            --g_wrapped_setopt_arr_count;
            was_wrapped = true;
            break;
        }
    }

    bool have_snap = false;
    inspector_setopt_arr_snap_t snap;
    memset(&snap, 0, sizeof(snap));
    for (size_t i = g_setopt_arr_snaps_count; i > 0; --i) {
        if (g_setopt_arr_snaps[i - 1].frame_ptr == (uintptr_t)ex) {
            snap = g_setopt_arr_snaps[i - 1];
            if (i < g_setopt_arr_snaps_count) {
                memmove(&g_setopt_arr_snaps[i - 1],
                        &g_setopt_arr_snaps[i],
                        (g_setopt_arr_snaps_count - i) * sizeof(inspector_setopt_arr_snap_t));
            }
            --g_setopt_arr_snaps_count;
            have_snap = true;
            break;
        }
    }

    if (!was_wrapped && ZEND_CALL_NUM_ARGS(ex) >= 2) {
        bool ok = (EG(exception) == NULL && retval != NULL);
        if (ok) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            ok = (Z_TYPE_P(rv) == IS_TRUE);
        }
        zval *opts_zv = ZEND_CALL_ARG(ex, 2);
        zval *ch_arg = NULL;
        zend_object *ch_obj =
            inspector_extract_curl_handle(ex, &ch_arg, NULL) ? Z_OBJ_P(ch_arg) : NULL;
        if (opts_zv != NULL) {
            ZVAL_DEREF(opts_zv);
            if (Z_TYPE_P(opts_zv) == IS_ARRAY) {
                inspector_load_curl_opt_consts();
                HashTable *ht = Z_ARRVAL_P(opts_zv);
                const uint32_t total_entries = zend_hash_num_elements(ht);
                uint32_t entry_idx = 0;
                zend_ulong opt_key;
                zend_string *str_key;
                zval *val;
                ZEND_HASH_FOREACH_KEY_VAL(ht, opt_key, str_key, val) {
                    if (str_key == NULL) {
                        const zend_long opt = (zend_long)opt_key;
                        if (ok) {
                            if (inspector_is_curl_callback_opt(opt)) {
                                inspector_register_vendor_curl_cb_from_zval(val);
                            }
                            if (ch_obj != NULL) {
                                bool force_unknown = false;
                                if (have_snap && g_opt_httpheader >= 0 &&
                                    opt == g_opt_httpheader && snap.has_hdr_ref) {
                                    if (snap.hdr_other_has_object || snap.hdr_snap_unknown ||
                                        !inspector_hdr_val_matches_snap(
                                            val, snap.hdr_snap, snap.hdr_snap_count)) {
                                        force_unknown = true;
                                    }
                                } else if (have_snap && g_opt_url >= 0 &&
                                           opt == g_opt_url && snap.has_url_ref) {
                                    if (snap.url_other_has_object || snap.url_snap_unknown) {
                                        force_unknown = true;
                                    } else {
                                        zval *uv = val;
                                        ZVAL_DEREF(uv);
                                        if (snap.url_snap == NULL) {
                                            force_unknown = (Z_TYPE_P(uv) != IS_NULL);
                                        } else {
                                            force_unknown =
                                                (Z_TYPE_P(uv) != IS_STRING ||
                                                 !zend_string_equals(snap.url_snap, Z_STR_P(uv)));
                                        }
                                    }
                                }
                                if (force_unknown) {
                                    inspector_curl_hdr_mark_opt_unknown(ch_obj, opt);
                                } else {
                                    inspector_curl_hdr_record_opt(ch_obj, opt, val);
                                }
                            }
                        } else if (ch_obj != NULL) {
                            /* On failed curl_setopt_array:
                             * - If an entry is the LAST element in $opts, PHP could not have
                             *   applied it (otherwise curl_setopt_array would have succeeded).
                             * - For CURLOPT_HTTPHEADER, a non-array value can never be applied.
                             * Keep existing tracked state intact in both cases so any previously
                             * injected traceparent is never orphaned. */
                            const bool has_later = (entry_idx + 1 < total_entries);
                            if (has_later) {
                                if (g_opt_httpheader >= 0 && opt == g_opt_httpheader) {
                                    zval *hv = val;
                                    ZVAL_DEREF(hv);
                                    if (Z_TYPE_P(hv) == IS_ARRAY) {
                                        inspector_curl_hdr_mark_opt_unknown(ch_obj, opt);
                                    }
                                } else if (g_opt_url >= 0 && opt == g_opt_url) {
                                    inspector_curl_hdr_mark_opt_unknown(ch_obj, opt);
                                }
                            }
                        }
                    }
                    ++entry_idx;
                } ZEND_HASH_FOREACH_END();
            }
        }
    }

    if (have_snap) {
        inspector_setopt_arr_snap_free(&snap);
    }

    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_init_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_init_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (EG(exception) == NULL && retval != NULL && ZEND_CALL_NUM_ARGS(ex) >= 1 && g_curl_hdr_state_init) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_OBJECT && Z_OBJCE_P(rv) != NULL &&
            Z_OBJCE_P(rv)->name != NULL &&
            zend_string_equals_literal_ci(Z_OBJCE_P(rv)->name, "CurlHandle")) {
            zval *url_zv = ZEND_CALL_ARG(ex, 1);
            if (url_zv != NULL) {
                ZVAL_DEREF(url_zv);
                inspector_curl_hdr_state_t *st = inspector_curl_hdr_state_get(Z_OBJ_P(rv), true);
                if (st != NULL) {
                    if (st->url != NULL) {
                        zend_string_release(st->url);
                        st->url = NULL;
                    }
                    if (Z_TYPE_P(url_zv) == IS_STRING && Z_STRLEN_P(url_zv) > 0) {
                        st->url = zend_string_init(Z_STRVAL_P(url_zv), Z_STRLEN_P(url_zv), 0);
                        st->url_unknown = false;
                    } else if (Z_TYPE_P(url_zv) != IS_NULL && Z_TYPE_P(url_zv) != IS_STRING) {
                        st->url_unknown = true;
                    }
                }
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_reset_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_reset_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (EG(exception) == NULL && g_curl_hdr_state_init) {
        zval *ch_arg = NULL;
        if (inspector_extract_curl_handle(ex, &ch_arg, NULL)) {
            zend_weakrefs_hash_del(&g_curl_hdr_state, Z_OBJ_P(ch_arg));
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_copy_handle_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_curl_copy_handle_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (EG(exception) == NULL && retval != NULL && g_curl_hdr_state_init) {
        zval *src_arg = NULL;
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (inspector_extract_curl_handle(ex, &src_arg, NULL) &&
            Z_TYPE_P(rv) == IS_OBJECT && Z_OBJCE_P(rv) != NULL &&
            Z_OBJCE_P(rv)->name != NULL &&
            zend_string_equals_literal_ci(Z_OBJCE_P(rv)->name, "CurlHandle")) {
            inspector_curl_hdr_state_t *src = inspector_curl_hdr_state_get(Z_OBJ_P(src_arg), false);
            if (src != NULL) {
                inspector_curl_hdr_state_t *dst = inspector_curl_hdr_state_get(Z_OBJ_P(rv), true);
                if (dst != NULL) {
                    inspector_curl_hdr_free_strings(dst);
                    if (src->header_count > 0 && src->headers != NULL) {
                        dst->headers = (zend_string **)ecalloc(src->header_count, sizeof(zend_string *));
                        for (size_t i = 0; i < src->header_count; ++i) {
                            if (src->headers[i] != NULL) {
                                dst->headers[i] = zend_string_copy(src->headers[i]);
                            }
                        }
                        dst->header_count = src->header_count;
                    }
                    if (src->url != NULL) {
                        dst->url = zend_string_copy(src->url);
                    }
                    dst->headers_unknown = src->headers_unknown;
                    dst->url_unknown = src->url_unknown;
                    dst->injected = src->injected;
                    /* Restore the NEW copy immediately (never src!) so src's curl_errno stays
                     * intact while the copy never inherits our injected traceparent header. */
                    if (dst->injected) {
                        inspector_curl_restore_headers_now(rv, dst);
                    }
                }
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_curl_multi_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) {
        return;
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

/* ---- Redis Instrumentation (CK21: phpredis + Predis) ---- */

static const char *inspector_redis_client_to_str(uint8_t client)
{
    switch (client) {
        case INSPECTOR_REDIS_CLIENT_PHPREDIS:
            return "phpredis";
        case INSPECTOR_REDIS_CLIENT_PREDIS:
            return "predis";
        default:
            return "unknown";
    }
}

static bool inspector_redis_is_ignored_phpredis_method(const zend_string *name)
{
    return zend_string_equals_literal_ci(name, "__construct") ||
           zend_string_equals_literal_ci(name, "__destruct") ||
           zend_string_equals_literal_ci(name, "setOption") ||
           zend_string_equals_literal_ci(name, "getOption") ||
           zend_string_equals_literal_ci(name, "getMode") ||
           zend_string_equals_literal_ci(name, "isConnected") ||
           zend_string_equals_literal_ci(name, "getHost") ||
           zend_string_equals_literal_ci(name, "getPort") ||
           zend_string_equals_literal_ci(name, "getDbNum") ||
           zend_string_equals_literal_ci(name, "getTimeout") ||
           zend_string_equals_literal_ci(name, "getReadTimeout") ||
           zend_string_equals_literal_ci(name, "getPersistentID") ||
           zend_string_equals_literal_ci(name, "getAuth") ||
           zend_string_equals_literal_ci(name, "_prefix") ||
           zend_string_equals_literal_ci(name, "_serialize") ||
           zend_string_equals_literal_ci(name, "_unserialize") ||
           zend_string_equals_literal_ci(name, "_pack") ||
           zend_string_equals_literal_ci(name, "_unpack");
}

static bool inspector_redis_upper_cmd(const char *cmd, size_t len, char out[24])
{
    if (len == 0 || len >= 24) {
        out[0] = '\0';
        return false;
    }
    for (size_t i = 0; i < len; ++i) {
        unsigned char c = (unsigned char)cmd[i];
        out[i] = (c >= 'a' && c <= 'z') ? (char)(c - 'a' + 'A') : (char)c;
    }
    out[len] = '\0';
    return true;
}

static uint8_t inspector_redis_lookup_mode_for_cmd(const char *cmd, size_t len)
{
    char upper[24];
    if (!inspector_redis_upper_cmd(cmd, len, upper)) {
        return 0;
    }
    if (strcmp(upper, "GET") == 0 || strcmp(upper, "HGET") == 0 ||
        strcmp(upper, "GETDEL") == 0 || strcmp(upper, "GETEX") == 0 ||
        strcmp(upper, "GETSET") == 0 || strcmp(upper, "LINDEX") == 0 ||
        strcmp(upper, "ZSCORE") == 0 || strcmp(upper, "ZRANK") == 0 ||
        strcmp(upper, "ZREVRANK") == 0) {
        return 1;
    }
    if (strcmp(upper, "EXISTS") == 0 || strcmp(upper, "HEXISTS") == 0 ||
        strcmp(upper, "SISMEMBER") == 0) {
        return 2;
    }
    if (strcmp(upper, "MGET") == 0 || strcmp(upper, "GETMULTIPLE") == 0 ||
        strcmp(upper, "HMGET") == 0) {
        return 3;
    }
    return 0;
}

/* Command-aware key position policy (strict allowlist so payloads, messages, and
 * Lua scripts are NEVER mistaken for keys):
 *   0 = no key (ECHO, PING, AUTH, SELECT, INFO, unknown commands, ...)
 *   1 = single key at first argument (GET, SET, HGET, INCR, EXPIRE, KEYS, ...)
 *   2 = EVAL family (EVAL, EVAL_RO, EVALSHA, EVALSHA_RO) -> only extract if numkeys > 0
 *   3 = MSET family (MSET, MSETNX) -> map keys ONLY (never values), or key/value pairs
 *   4 = multi-key variadic (MGET, GETMULTIPLE, DEL, DELETE, UNLINK, EXISTS, TOUCH, WATCH)
 */
static uint8_t inspector_redis_cmd_key_policy(const char *cmd, size_t len)
{
    char upper[24];
    if (!inspector_redis_upper_cmd(cmd, len, upper)) {
        return 0;
    }
    if (strcmp(upper, "EVAL") == 0 || strcmp(upper, "EVAL_RO") == 0 ||
        strcmp(upper, "EVALSHA") == 0 || strcmp(upper, "EVALSHA_RO") == 0) {
        return 2;
    }
    if (strcmp(upper, "MSET") == 0 || strcmp(upper, "MSETNX") == 0) {
        return 3;
    }
    if (strcmp(upper, "MGET") == 0 || strcmp(upper, "GETMULTIPLE") == 0 ||
        strcmp(upper, "DEL") == 0 || strcmp(upper, "DELETE") == 0 ||
        strcmp(upper, "UNLINK") == 0 || strcmp(upper, "EXISTS") == 0 ||
        strcmp(upper, "TOUCH") == 0 || strcmp(upper, "WATCH") == 0) {
        return 4;
    }
    /* Allowlisted first-argument key commands */
    static const char *const kKeyFirstCmds[] = {
        "GET", "SET", "SETEX", "PSETEX", "SETNX", "GETSET", "GETDEL", "GETEX",
        "GETRANGE", "SETRANGE", "STRLEN", "APPEND", "INCR", "INCRBY", "INCRBYFLOAT",
        "DECR", "DECRBY", "EXPIRE", "PEXPIRE", "EXPIREAT", "PEXPIREAT", "EXPIRETIME",
        "PEXPIRETIME", "PERSIST", "TTL", "PTTL", "TYPE", "DUMP", "RESTORE",
        "RENAME", "RENAMENX", "COPY", "MOVE", "KEYS", "SORT",
        "HGET", "HSET", "HSETNX", "HMGET", "HMSET", "HGETALL", "HDEL", "HEXISTS",
        "HLEN", "HKEYS", "HVALS", "HINCRBY", "HINCRBYFLOAT", "HSCAN", "HRANDFIELD",
        "HGETDEL", "HGETEX", "HSTRLEN",
        "LPUSH", "RPUSH", "LPUSHX", "RPUSHX", "LPOP", "RPOP", "LLEN", "LRANGE",
        "LINDEX", "LSET", "LREM", "LTRIM", "LINSERT", "LPOS", "BLPOP", "BRPOP",
        "LMOVE", "RPOPLPUSH",
        "SADD", "SREM", "SMEMBERS", "SISMEMBER", "SMISMEMBER", "SCARD", "SPOP",
        "SRANDMEMBER", "SMOVE", "SINTER", "SUNION", "SDIFF", "SSCAN",
        "ZADD", "ZREM", "ZSCORE", "ZRANK", "ZREVRANK", "ZRANGE", "ZREVRANGE",
        "ZRANGEBYSCORE", "ZREVRANGEBYSCORE", "ZCARD", "ZCOUNT", "ZINCRBY",
        "ZPOPMIN", "ZPOPMAX", "ZREMRANGEBYSCORE", "ZREMRANGEBYRANK", "ZSCAN",
        "PFADD", "PFCOUNT", "PFMERGE",
        "GEOADD", "GEOPOS", "GEODIST", "GEORADIUS", "GEOSEARCH",
        "XADD", "XLEN", "XRANGE", "XREVRANGE", "XDEL", "XTRIM", "XGROUP", "XACK",
        "BITCOUNT", "BITPOS", "GETBIT", "SETBIT", "BITFIELD",
    };
    for (size_t i = 0; i < sizeof(kKeyFirstCmds) / sizeof(kKeyFirstCmds[0]); ++i) {
        if (strcmp(upper, kKeyFirstCmds[i]) == 0) {
            return 1;
        }
    }
    return 0;
}

static bool inspector_zval_to_long_strict(zval *zv, zend_long *out)
{
    if (zv == NULL) {
        return false;
    }
    ZVAL_DEREF(zv);
    if (Z_TYPE_P(zv) == IS_LONG) {
        *out = Z_LVAL_P(zv);
        return true;
    }
    if (Z_TYPE_P(zv) == IS_STRING && Z_STRLEN_P(zv) > 0) {
        char *end = NULL;
        long v = strtol(Z_STRVAL_P(zv), &end, 10);
        if (end != NULL && *end == '\0') {
            *out = (zend_long)v;
            return true;
        }
    }
    return false;
}

static uint8_t inspector_redis_eval_hit_miss(uint8_t lookup_mode, zval *retval)
{
    if (lookup_mode == 0 || retval == NULL) {
        return INSPECTOR_REDIS_FLAG_NONE;
    }
    zval *rv = retval;
    ZVAL_DEREF(rv);
    if (lookup_mode == 1) {
        if (Z_TYPE_P(rv) == IS_FALSE || Z_TYPE_P(rv) == IS_NULL) {
            return INSPECTOR_REDIS_FLAG_MISS;
        }
        return INSPECTOR_REDIS_FLAG_HIT;
    }
    if (lookup_mode == 2) {
        if (Z_TYPE_P(rv) == IS_FALSE || Z_TYPE_P(rv) == IS_NULL ||
            (Z_TYPE_P(rv) == IS_LONG && Z_LVAL_P(rv) == 0)) {
            return INSPECTOR_REDIS_FLAG_MISS;
        }
        return INSPECTOR_REDIS_FLAG_HIT;
    }
    if (lookup_mode == 3) {
        if (Z_TYPE_P(rv) == IS_ARRAY) {
            const uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(rv));
            if (n == 0) {
                return INSPECTOR_REDIS_FLAG_NONE;
            }
            zval *elem;
            ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(rv), elem) {
                ZVAL_DEREF(elem);
                if (Z_TYPE_P(elem) != IS_FALSE && Z_TYPE_P(elem) != IS_NULL) {
                    return INSPECTOR_REDIS_FLAG_HIT;
                }
            } ZEND_HASH_FOREACH_END();
            return INSPECTOR_REDIS_FLAG_MISS;
        }
        if (Z_TYPE_P(rv) == IS_FALSE || Z_TYPE_P(rv) == IS_NULL) {
            return INSPECTOR_REDIS_FLAG_MISS;
        }
    }
    return INSPECTOR_REDIS_FLAG_NONE;
}

static void inspector_redis_extract_key_from_zval(zval *zv,
                                                  bool is_assoc_map,
                                                  char num_buf[32],
                                                  const char **out_key,
                                                  size_t *out_key_len,
                                                  uint16_t *out_key_count)
{
    *out_key = "";
    *out_key_len = 0;
    *out_key_count = 0;
    if (zv == NULL) {
        return;
    }
    ZVAL_DEREF(zv);
    if (Z_TYPE_P(zv) == IS_STRING) {
        *out_key = Z_STRVAL_P(zv);
        *out_key_len = Z_STRLEN_P(zv);
        *out_key_count = 1;
        return;
    }
    if (Z_TYPE_P(zv) == IS_LONG) {
        int n = snprintf(num_buf, 32, ZEND_LONG_FMT, Z_LVAL_P(zv));
        if (n > 0) {
            *out_key = num_buf;
            *out_key_len = (size_t)n < 32 ? (size_t)n : 31;
            *out_key_count = 1;
        }
        return;
    }
    if (Z_TYPE_P(zv) == IS_ARRAY) {
        const uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(zv));
        *out_key_count = (n > UINT16_MAX) ? UINT16_MAX : (uint16_t)n;
        zend_ulong num_key;
        zend_string *str_key;
        zval *val;
        ZEND_HASH_FOREACH_KEY_VAL(Z_ARRVAL_P(zv), num_key, str_key, val) {
            if (is_assoc_map) {
                /* For MSET/MSETNX maps, ONLY inspect array keys (never values!). */
                if (str_key != NULL) {
                    *out_key = ZSTR_VAL(str_key);
                    *out_key_len = ZSTR_LEN(str_key);
                } else {
                    int kn = snprintf(num_buf, 32, ZEND_ULONG_FMT, num_key);
                    if (kn > 0) {
                        *out_key = num_buf;
                        *out_key_len = (size_t)kn < 32 ? (size_t)kn : 31;
                    }
                }
                return;
            }
            if (val != NULL) {
                ZVAL_DEREF(val);
                if (Z_TYPE_P(val) == IS_STRING) {
                    *out_key = Z_STRVAL_P(val);
                    *out_key_len = Z_STRLEN_P(val);
                    return;
                }
                if (Z_TYPE_P(val) == IS_LONG) {
                    int kn = snprintf(num_buf, 32, ZEND_LONG_FMT, Z_LVAL_P(val));
                    if (kn > 0) {
                        *out_key = num_buf;
                        *out_key_len = (size_t)kn < 32 ? (size_t)kn : 31;
                    }
                    return;
                }
            }
            break;
        } ZEND_HASH_FOREACH_END();
    }
}

/* Read a declared non-static, non-virtual property directly from the object's
 * property table by walking the class hierarchy. Never invokes __get / __isset. */
static zval *inspector_read_declared_prop(zend_object *obj, const char *name, size_t len)
{
    if (obj == NULL || obj->ce == NULL) {
        return NULL;
    }
    for (zend_class_entry *ce = obj->ce; ce != NULL; ce = ce->parent) {
        zend_property_info *pi = zend_hash_str_find_ptr(&ce->properties_info, name, len);
        if (pi != NULL && !(pi->flags & ZEND_ACC_STATIC)
#ifdef ZEND_ACC_VIRTUAL
            && !(pi->flags & ZEND_ACC_VIRTUAL)
#endif
        ) {
            zval *zv = OBJ_PROP(obj, pi->offset);
            if (zv != NULL && Z_TYPE_P(zv) != IS_UNDEF) {
                ZVAL_DEREF(zv);
                return zv;
            }
            return NULL;
        }
    }
    return NULL;
}

static bool inspector_ce_matches_or_implements(const zend_class_entry *ce,
                                               const char *target,
                                               size_t target_len)
{
    for (const zend_class_entry *cur = ce; cur != NULL; cur = cur->parent) {
        if (cur->name != NULL && ZSTR_LEN(cur->name) == target_len &&
            strncasecmp(ZSTR_VAL(cur->name), target, target_len) == 0) {
            return true;
        }
        for (uint32_t i = 0; i < cur->num_interfaces; ++i) {
            const zend_class_entry *iface = cur->interfaces[i];
            if (iface != NULL && iface->name != NULL && ZSTR_LEN(iface->name) == target_len &&
                strncasecmp(ZSTR_VAL(iface->name), target, target_len) == 0) {
                return true;
            }
        }
    }
    return false;
}

static bool inspector_is_predis_error_response(zval *zv)
{
    if (zv == NULL) {
        return false;
    }
    ZVAL_DEREF(zv);
    if (Z_TYPE_P(zv) != IS_OBJECT) {
        return false;
    }
    const zend_class_entry *ce = Z_OBJCE_P(zv);
    return inspector_ce_matches_or_implements(
               ce, "Predis\\Response\\ErrorInterface", sizeof("Predis\\Response\\ErrorInterface") - 1) ||
           inspector_ce_matches_or_implements(
               ce, "Predis\\Response\\Error", sizeof("Predis\\Response\\Error") - 1);
}

static bool inspector_predis_array_has_error_response(zval *zv)
{
    if (zv == NULL) {
        return false;
    }
    ZVAL_DEREF(zv);
    if (Z_TYPE_P(zv) != IS_ARRAY) {
        return false;
    }
    zval *elem;
    ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(zv), elem) {
        if (inspector_is_predis_error_response(elem)) {
            return true;
        }
    } ZEND_HASH_FOREACH_END();
    return false;
}

/* Read-only internal probe for phpredis Redis::getLastError() / RedisCluster::getLastError().
 * Only calls the internal C method (never userland overrides). */
static zend_function *inspector_phpredis_internal_method(
    zend_object *obj, const char *name, size_t len)
{
    /* Look through userland overrides without ever calling them. */
    for (zend_class_entry *ce = obj->ce; ce; ce = ce->parent) {
        if (ce->type != ZEND_INTERNAL_CLASS) continue;
        if (!zend_string_equals_literal_ci(ce->name, "Redis") &&
            !zend_string_equals_literal_ci(ce->name, "RedisCluster")) continue;
        zend_function *fn = zend_hash_str_find_ptr(&ce->function_table, name, len);
        if (fn && fn->type == ZEND_INTERNAL_FUNCTION) return fn;
    }
    return NULL;
}

static zend_string *inspector_phpredis_read_last_error(zend_object *obj)
{
    if (obj == NULL || obj->ce == NULL) {
        return NULL;
    }
    zend_function *fn = inspector_phpredis_internal_method(obj, ZEND_STRL("getlasterror"));
    if (fn == NULL) return NULL;
    zval rv;
    ZVAL_UNDEF(&rv);
    zend_object *saved_ex = EG(exception);
    EG(exception) = NULL;
    g_in_internal_probe = true;
    zend_call_known_function(fn, obj, obj->ce, &rv, 0, NULL, NULL);
    g_in_internal_probe = false;
    if (EG(exception) != NULL) {
        zend_clear_exception();
        if (Z_TYPE(rv) != IS_UNDEF) {
            zval_ptr_dtor(&rv);
            ZVAL_UNDEF(&rv);
        }
    }
    EG(exception) = saved_ex;
    if (Z_TYPE(rv) == IS_STRING && Z_STRLEN(rv) > 0) {
        return Z_STR(rv);
    }
    if (Z_TYPE(rv) != IS_UNDEF) {
        zval_ptr_dtor(&rv);
    }
    return NULL;
}

static void inspector_phpredis_clear_last_error_internal(zend_object *obj)
{
    if (obj == NULL || obj->ce == NULL) {
        return;
    }
    zend_function *fn = inspector_phpredis_internal_method(obj, ZEND_STRL("clearlasterror"));
    if (fn == NULL) return;
    zval rv;
    ZVAL_UNDEF(&rv);
    zend_object *saved_ex = EG(exception);
    EG(exception) = NULL;
    g_in_internal_probe = true;
    zend_call_known_function(fn, obj, obj->ce, &rv, 0, NULL, NULL);
    g_in_internal_probe = false;
    if (EG(exception) != NULL) {
        zend_clear_exception();
    }
    if (Z_TYPE(rv) != IS_UNDEF) {
        zval_ptr_dtor(&rv);
    }
    EG(exception) = saved_ex;
}

/* Snapshot any existing phpredis last error into conn->shadow_last_err and clear
 * phpredis's internal slot so any post-command error is guaranteed to belong to
 * THIS exact command. Userland getLastError() seamlessly sees shadow_last_err. */
static void inspector_phpredis_prepare_error_probe(zend_object *obj)
{
    if (obj == NULL) {
        return;
    }
    inspector_redis_conn_t *conn = inspector_redis_get_conn(obj, true);
    if (conn == NULL) {
        return;
    }
    zend_string *pre = inspector_phpredis_read_last_error(obj);
    if (pre != NULL) {
        if (conn->shadow_last_err != NULL) {
            zend_string_release(conn->shadow_last_err);
        }
        conn->shadow_last_err = pre;
        inspector_phpredis_clear_last_error_internal(obj);
    }
}

static void inspector_on_phpredis_get_last_error_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (retval != NULL && Z_TYPE(ex->This) == IS_OBJECT) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_NULL) {
            inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
            if (conn != NULL && conn->shadow_last_err != NULL) {
                ZVAL_STR_COPY(rv, conn->shadow_last_err);
            }
        }
    }
}

static void inspector_on_phpredis_clear_last_error_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe) || EG(exception) != NULL ||
        (retval != NULL && Z_TYPE_P(retval) == IS_FALSE)) return;
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
        inspector_redis_conn_clear_shadow_err(conn);
    }
}

static void inspector_on_phpredis_connect_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_phpredis_connect_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (EG(exception) == NULL && Z_TYPE(ex->This) == IS_OBJECT && ZEND_CALL_NUM_ARGS(ex) >= 1) {
        bool ok = true;
        if (retval != NULL) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            if (Z_TYPE_P(rv) == IS_FALSE) ok = false;
        }
        if (ok) {
            zval *host_zv = ZEND_CALL_ARG(ex, 1);
            ZVAL_DEREF(host_zv);
            if (Z_TYPE_P(host_zv) == IS_STRING && Z_STRLEN_P(host_zv) > 0) {
                inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), true);
                if (conn != NULL) {
                    zend_long port = 6379;
                    if (ZEND_CALL_NUM_ARGS(ex) >= 2) {
                        zval *port_zv = ZEND_CALL_ARG(ex, 2);
                        ZVAL_DEREF(port_zv);
                        if (Z_TYPE_P(port_zv) == IS_LONG) {
                            port = Z_LVAL_P(port_zv);
                        }
                    }
                    const char *h = Z_STRVAL_P(host_zv);
                    const size_t hlen = Z_STRLEN_P(host_zv);
                    int n = 0;
                    if (h[0] == '/' || strchr(h, ':') != NULL || port <= 0) {
                        n = snprintf(conn->host, sizeof(conn->host), "%.*s", (int)hlen, h);
                    } else {
                        n = snprintf(conn->host, sizeof(conn->host), "%.*s:%ld",
                                     (int)hlen, h, (long)port);
                    }
                    conn->host_len = (n > 0) ? ((size_t)n < sizeof(conn->host) ? (size_t)n : sizeof(conn->host) - 1) : 0;
                    conn->db_index = 0;
                    conn->has_db_override = false;
                    conn->in_pipeline = false;
                    conn->is_multi = false;
                    conn->pipeline_cmd_count = 0;
                    conn->pipeline_key_count = 0;
                    conn->selects.count = 0;
                    inspector_redis_conn_clear_shadow_err(conn);
                }
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_phpredis_close_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_phpredis_close_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
        if (conn != NULL) {
            conn->db_index = 0;
            conn->has_db_override = false;
            conn->in_pipeline = false;
            conn->is_multi = false;
            conn->pipeline_cmd_count = 0;
            conn->pipeline_key_count = 0;
            conn->selects.count = 0;
            /* close() preserves the last error until a successful reconnect. */
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_phpredis_select_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_phpredis_select_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    bool ok = (EG(exception) == NULL);
    if (ok && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_FALSE || Z_TYPE_P(rv) == IS_NULL) {
            ok = false;
        }
    }
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), true);
        if (conn != NULL && conn->in_pipeline) {
            if (ok) {
                zend_long db = 0;
                if (ZEND_CALL_NUM_ARGS(ex) >= 1 &&
                    inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, 1), &db) &&
                    db >= 0 && db <= UINT16_MAX) {
                    inspector_redis_queue_select(&conn->selects, conn->pipeline_cmd_count, (uint16_t)db);
                }
                if (conn->pipeline_cmd_count < UINT32_MAX) {
                    ++conn->pipeline_cmd_count;
                }
            }
        } else if (ok && conn != NULL && ZEND_CALL_NUM_ARGS(ex) >= 1) {
            zend_long db = 0;
            if (inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, 1), &db) &&
                db >= 0 && db <= UINT16_MAX) {
                conn->db_index = (uint16_t)db;
            }
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_phpredis_multi_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_phpredis_multi_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    bool ok = (EG(exception) == NULL);
    if (ok && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_FALSE) {
            ok = false;
        }
    }
    if (ok && Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), true);
        if (conn != NULL) {
            bool is_pipe = zend_string_equals_literal_ci(ex->func->common.function_name, "pipeline");
            if (!is_pipe && ZEND_CALL_NUM_ARGS(ex) >= 1) {
                zval *mode_zv = ZEND_CALL_ARG(ex, 1);
                ZVAL_DEREF(mode_zv);
                /* Redis::PIPELINE == 2 in phpredis */
                if (Z_TYPE_P(mode_zv) == IS_LONG && Z_LVAL_P(mode_zv) == 2) {
                    is_pipe = true;
                }
            }
            conn->in_pipeline = true;
            conn->is_multi = !is_pipe;
            conn->pipeline_cmd_count = 0;
            conn->pipeline_key_count = 0;
            conn->selects.count = 0;
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_phpredis_discard_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_phpredis_discard_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
        if (conn != NULL) {
            conn->in_pipeline = false;
            conn->is_multi = false;
            conn->pipeline_cmd_count = 0;
            conn->pipeline_key_count = 0;
            conn->selects.count = 0;
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static void inspector_on_phpredis_cmd_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!INSPECTOR_G(enabled) || !inspector_bridge_is_request_active() ||
        Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }

    zend_object *conn_obj = Z_OBJ(ex->This);
    inspector_redis_conn_t *conn = inspector_redis_get_conn(conn_obj, false);
    const zend_string *fname = ex->func->common.function_name;
    const bool is_exec = zend_string_equals_literal_ci(fname, "exec");
    const bool is_cluster = (ex->func->common.scope != NULL &&
                             ex->func->common.scope->name != NULL &&
                             zend_string_equals_literal_ci(ex->func->common.scope->name, "RedisCluster"));

    const uint32_t nargs = ZEND_CALL_NUM_ARGS(ex);
    if (conn != NULL && conn->in_pipeline && !is_exec) {
        return;
    }

    const char *cmd_str = ZSTR_VAL(fname);
    size_t cmd_len = ZSTR_LEN(fname);
    char num_key_buf[32];
    const char *key_str = "";
    size_t key_len = 0;
    uint16_t key_count = 0;
    uint16_t batch_size = 0;
    uint8_t extra_flags = INSPECTOR_REDIS_FLAG_NONE;
    bool is_raw_select = false;
    uint16_t raw_select_db = 0;

    if (is_exec) {
        if (conn != NULL && !conn->is_multi) {
            cmd_str = "PIPELINE";
            cmd_len = 8;
        } else {
            cmd_str = "EXEC";
            cmd_len = 4;
        }
        if (conn != NULL) {
            batch_size = conn->pipeline_cmd_count > UINT16_MAX
                ? UINT16_MAX : (uint16_t)conn->pipeline_cmd_count;
        }
        key_count = (conn != NULL) ? conn->pipeline_key_count : 0;
        extra_flags |= INSPECTOR_REDIS_FLAG_PIPELINE | INSPECTOR_REDIS_FLAG_BATCH;
    } else if (zend_string_equals_literal_ci(fname, "rawCommand")) {
        /* Redis::rawCommand($cmd, ...$args) vs RedisCluster::rawCommand($key_or_addr, $cmd, ...$args) */
        const uint32_t cmd_arg = is_cluster ? 2 : 1;
        const uint32_t first_arg = cmd_arg + 1;
        if (nargs >= cmd_arg) {
            zval *c_zv = ZEND_CALL_ARG(ex, cmd_arg);
            ZVAL_DEREF(c_zv);
            if (Z_TYPE_P(c_zv) == IS_STRING && Z_STRLEN_P(c_zv) > 0) {
                cmd_str = Z_STRVAL_P(c_zv);
                cmd_len = Z_STRLEN_P(c_zv);
            }
        }
        if (cmd_len == 6 && strncasecmp(cmd_str, "SELECT", 6) == 0 && nargs >= first_arg) {
            zend_long db = 0;
            if (inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, first_arg), &db) &&
                db >= 0 && db <= UINT16_MAX) {
                is_raw_select = true;
                raw_select_db = (uint16_t)db;
            }
        }
        const uint8_t policy = inspector_redis_cmd_key_policy(cmd_str, cmd_len);
        if (policy == 2) {
            /* rawCommand('EVAL', $script, $numkeys, $key1, ...) */
            if (nargs >= first_arg + 1) {
                zend_long numkeys = 0;
                if (inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, first_arg + 1), &numkeys) &&
                    numkeys > 0 && nargs >= first_arg + 2) {
                    inspector_redis_extract_key_from_zval(
                        ZEND_CALL_ARG(ex, first_arg + 2), false, num_key_buf,
                        &key_str, &key_len, &key_count);
                    const uint32_t avail = nargs - (first_arg + 1);
                    const zend_long eff = (numkeys < (zend_long)avail) ? numkeys : (zend_long)avail;
                    key_count = (eff > UINT16_MAX) ? UINT16_MAX : (uint16_t)eff;
                }
            }
        } else if (policy == 3 && nargs >= first_arg) {
            /* rawCommand('MSET', k1, v1, k2, v2, ...) */
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, first_arg), false, num_key_buf,
                &key_str, &key_len, &key_count);
            const uint32_t rem = nargs - cmd_arg;
            if (rem >= 2) {
                key_count = ((rem / 2) > UINT16_MAX) ? UINT16_MAX : (uint16_t)(rem / 2);
            }
        } else if (policy == 4 && nargs >= first_arg) {
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, first_arg), false, num_key_buf,
                &key_str, &key_len, &key_count);
            const uint32_t rem = nargs - cmd_arg;
            if (rem > 1 && key_count <= 1) {
                key_count = (rem > UINT16_MAX) ? UINT16_MAX : (uint16_t)rem;
            }
        } else if (policy == 1 && nargs >= first_arg) {
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, first_arg), false, num_key_buf,
                &key_str, &key_len, &key_count);
        }
    } else if (nargs >= 1) {
        const uint8_t policy = inspector_redis_cmd_key_policy(cmd_str, cmd_len);
        if (policy == 2) {
            /* PhpRedis: eval($script, $args = [], $numKeys = 0) / evalSha($sha, $args = [], $numKeys = 0) */
            if (nargs >= 3) {
                zend_long numkeys = 0;
                if (inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, 3), &numkeys) && numkeys > 0) {
                    zval *args_zv = ZEND_CALL_ARG(ex, 2);
                    ZVAL_DEREF(args_zv);
                    if (Z_TYPE_P(args_zv) == IS_ARRAY && zend_hash_num_elements(Z_ARRVAL_P(args_zv)) > 0) {
                        inspector_redis_extract_key_from_zval(
                            args_zv, false, num_key_buf, &key_str, &key_len, &key_count);
                        const uint32_t arr_n = zend_hash_num_elements(Z_ARRVAL_P(args_zv));
                        const zend_long eff = (numkeys < (zend_long)arr_n) ? numkeys : (zend_long)arr_n;
                        key_count = (eff > UINT16_MAX) ? UINT16_MAX : (uint16_t)eff;
                    }
                }
            }
        } else if (policy == 3) {
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, 1), true, num_key_buf, &key_str, &key_len, &key_count);
        } else if (policy == 4) {
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, 1), false, num_key_buf, &key_str, &key_len, &key_count);
            if (key_count == 1 && nargs > 1) {
                key_count = (nargs > UINT16_MAX) ? UINT16_MAX : (uint16_t)nargs;
            }
        } else if (policy == 1) {
            inspector_redis_extract_key_from_zval(
                ZEND_CALL_ARG(ex, 1), false, num_key_buf, &key_str, &key_len, &key_count);
        }
    }

    const uint8_t lookup_mode =
        is_exec ? 0 : inspector_redis_lookup_mode_for_cmd(cmd_str, cmd_len);

    const char *origin_file = "";
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_phpredis_prepare_error_probe(conn_obj);

    inspector_redis_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.ex = ex;
    frame.fiber = EG(active_fiber);
    frame.client = INSPECTOR_REDIS_CLIENT_PHPREDIS;
    frame.lookup_mode = lookup_mode;
    frame.is_exec = is_exec;
    frame.is_select = is_raw_select;
    frame.select_db = raw_select_db;
    frame.conn_obj = conn_obj;

    if (!inspector_redis_frame_push(&frame)) {
        inspector_bridge_record_dropped_redis();
        return;
    }

    inspector_bridge_redis_begin((uintptr_t)ex,
                                 INSPECTOR_REDIS_CLIENT_PHPREDIS,
                                 cmd_str,
                                 cmd_len,
                                 key_str,
                                 key_len,
                                 key_count,
                                 batch_size,
                                 conn != NULL ? conn->db_index : 0,
                                 conn != NULL ? conn->host : "",
                                 conn != NULL ? conn->host_len : 0,
                                 origin_file,
                                 origin_file_len,
                                 origin_line,
                                 func_buf,
                                 func_len,
                                 extra_flags);
}

static void inspector_phpredis_queued_end(zend_execute_data *ex, zval *retval)
{
    /* Failed parameter validation does not append a command to the pipeline. */
    if (EG(exception) != NULL || !retval || Z_TYPE_P(retval) != IS_OBJECT ||
        Z_TYPE(ex->This) != IS_OBJECT || Z_OBJ_P(retval) != Z_OBJ(ex->This)) return;
    inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
    if (conn == NULL || !conn->in_pipeline) return;
    const zend_string *fname = ex->func->common.function_name;
    const uint32_t nargs = ZEND_CALL_NUM_ARGS(ex);
    const bool is_cluster = zend_string_equals_literal_ci(ex->func->common.scope->name, "RedisCluster");
    if (zend_string_equals_literal_ci(fname, "rawCommand")) {
        const uint32_t cmd_arg = is_cluster ? 2 : 1;
        const uint32_t first_arg = cmd_arg + 1;
        if (nargs >= first_arg) {
            zval *c_zv = ZEND_CALL_ARG(ex, cmd_arg);
            ZVAL_DEREF(c_zv);
            if (Z_TYPE_P(c_zv) == IS_STRING && Z_STRLEN_P(c_zv) == 6 &&
                strncasecmp(Z_STRVAL_P(c_zv), "SELECT", 6) == 0) {
                zend_long db = 0;
                if (inspector_zval_to_long_strict(ZEND_CALL_ARG(ex, first_arg), &db) &&
                    db >= 0 && db <= UINT16_MAX) {
                    inspector_redis_queue_select(&conn->selects, conn->pipeline_cmd_count, (uint16_t)db);
                }
            }
        }
    }
    if (conn->pipeline_cmd_count < UINT32_MAX) {
        ++conn->pipeline_cmd_count;
    }
    if (nargs >= 1 && conn->pipeline_key_count < UINT16_MAX) {
        ++conn->pipeline_key_count;
    }
}

static void inspector_on_phpredis_cmd_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    inspector_redis_frame_t frame = {0};
    if (inspector_redis_frame_pop(ex, &frame)) {
        uint8_t result_flags = INSPECTOR_REDIS_FLAG_NONE;
        inspector_redis_conn_t *conn =
            frame.conn_obj != NULL ? inspector_redis_get_conn(frame.conn_obj, false) : NULL;
        bool is_err = (EG(exception) != NULL);
        if (!is_err) {
            zend_string *post_err = inspector_phpredis_read_last_error(frame.conn_obj);
            if (post_err != NULL) {
                is_err = true;
                if (conn == NULL && frame.conn_obj != NULL) {
                    conn = inspector_redis_get_conn(frame.conn_obj, true);
                }
                if (conn != NULL) {
                    if (conn->shadow_last_err != NULL) {
                        zend_string_release(conn->shadow_last_err);
                    }
                    conn->shadow_last_err = post_err;
                } else {
                    zend_string_release(post_err);
                }
            }
        }
        if (is_err) {
            result_flags |= INSPECTOR_REDIS_FLAG_ERROR;
        } else {
            result_flags |= inspector_redis_eval_hit_miss(frame.lookup_mode, retval);
            if (frame.is_select && frame.conn_obj != NULL) {
                bool sel_ok = true;
                if (retval != NULL) {
                    zval *rv = retval;
                    ZVAL_DEREF(rv);
                    if (Z_TYPE_P(rv) == IS_FALSE || Z_TYPE_P(rv) == IS_NULL) {
                        sel_ok = false;
                    }
                }
                if (sel_ok) {
                    if (conn == NULL) {
                        conn = inspector_redis_get_conn(frame.conn_obj, true);
                    }
                    if (conn != NULL) {
                        conn->db_index = frame.select_db;
                    }
                }
            }
        }
        if (frame.is_exec && conn != NULL) {
            if (EG(exception) == NULL && retval != NULL && conn->selects.count > 0) {
                zval *rv = retval;
                ZVAL_DEREF(rv);
                if (Z_TYPE_P(rv) == IS_ARRAY) {
                    for (size_t i = 0; i < conn->selects.count; ++i) {
                        zval *res = zend_hash_index_find(Z_ARRVAL_P(rv), conn->selects.items[i].cmd_pos);
                        if (res != NULL) {
                            ZVAL_DEREF(res);
                            if (Z_TYPE_P(res) != IS_FALSE && Z_TYPE_P(res) != IS_NULL) {
                                conn->db_index = conn->selects.items[i].db_index;
                            }
                        }
                    }
                }
            }
            conn->in_pipeline = false;
            conn->is_multi = false;
            conn->pipeline_cmd_count = 0;
            conn->pipeline_key_count = 0;
            conn->selects.count = 0;
        }
        (void)inspector_bridge_redis_end((uintptr_t)ex, result_flags, false, 0);
    } else {
        inspector_phpredis_queued_end(ex, retval);
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

/* Extract Predis host & db_index using ONLY declared property slots (zero magic methods!).
 * Also returns the underlying Predis connection object so SELECT overrides can be tracked. */
static zend_object *inspector_predis_extract_host(zend_object *client_or_conn_obj,
                                                  char *host_buf,
                                                  size_t host_buf_size,
                                                  size_t *out_host_len,
                                                  uint16_t *out_db_index)
{
    *out_host_len = 0;
    *out_db_index = 0;
    if (host_buf_size > 0) host_buf[0] = '\0';
    if (client_or_conn_obj == NULL || client_or_conn_obj->ce == NULL) {
        return NULL;
    }

    zend_object *conn_obj = client_or_conn_obj;

    /* If this is Predis\Client (or a subclass), read declared $connection directly. */
    zval *p_conn = inspector_read_declared_prop(client_or_conn_obj, "connection", 10);
    if (p_conn != NULL && Z_TYPE_P(p_conn) == IS_OBJECT) {
        conn_obj = Z_OBJ_P(p_conn);
    } else {
        /* Fallback for test stubs exposing $conn. */
        zval *p_conn2 = inspector_read_declared_prop(client_or_conn_obj, "conn", 4);
        if (p_conn2 != NULL && Z_TYPE_P(p_conn2) == IS_OBJECT) {
            conn_obj = Z_OBJ_P(p_conn2);
        }
    }

    if (conn_obj != NULL && conn_obj->ce != NULL) {
        zval *p_params = inspector_read_declared_prop(conn_obj, "parameters", 10);
        if (p_params == NULL) {
            p_params = inspector_read_declared_prop(conn_obj, "params", 6);
        }
        if (p_params != NULL && Z_TYPE_P(p_params) == IS_OBJECT) {
            zend_object *par_obj = Z_OBJ_P(p_params);
            zval *p_arr = inspector_read_declared_prop(par_obj, "parameters", 10);
            if (p_arr != NULL && Z_TYPE_P(p_arr) == IS_ARRAY) {
                zval *h = zend_hash_str_find(Z_ARRVAL_P(p_arr), "host", 4);
                zval *port = zend_hash_str_find(Z_ARRVAL_P(p_arr), "port", 4);
                zval *path = zend_hash_str_find(Z_ARRVAL_P(p_arr), "path", 4);
                zval *db = zend_hash_str_find(Z_ARRVAL_P(p_arr), "database", 8);
                zend_long db_val = 0;
                if (db != NULL && inspector_zval_to_long_strict(db, &db_val) &&
                    db_val >= 0 && db_val <= UINT16_MAX) {
                    *out_db_index = (uint16_t)db_val;
                }
                int n = 0;
                if (path != NULL) {
                    ZVAL_DEREF(path);
                }
                if (h != NULL) {
                    ZVAL_DEREF(h);
                }
                if (path != NULL && Z_TYPE_P(path) == IS_STRING && Z_STRLEN_P(path) > 0) {
                    n = snprintf(host_buf, host_buf_size, "%.*s",
                                 (int)Z_STRLEN_P(path), Z_STRVAL_P(path));
                } else if (h != NULL && Z_TYPE_P(h) == IS_STRING && Z_STRLEN_P(h) > 0) {
                    zend_long pnum = 6379;
                    if (port != NULL) {
                        (void)inspector_zval_to_long_strict(port, &pnum);
                    }
                    n = snprintf(host_buf, host_buf_size, "%.*s:%ld",
                                 (int)Z_STRLEN_P(h), Z_STRVAL_P(h), (long)pnum);
                }
                if (n > 0) {
                    *out_host_len = ((size_t)n < host_buf_size) ? (size_t)n : (host_buf_size - 1);
                }
            }
        }
        /* Apply mutable SELECT db_index override tracked per connection object. */
        inspector_redis_conn_t *tracked = inspector_redis_get_conn(conn_obj, false);
        if (tracked != NULL && tracked->has_db_override) {
            *out_db_index = tracked->db_index;
        }
    }

    return conn_obj;
}

/* Extract key & key_count from an indexed arguments HashTable using command-aware policy.
 * base_idx is 0 for Predis Command::$arguments and 1 for Predis::executeRaw($args). */
static void inspector_predis_extract_key_from_args_ht(HashTable *ht,
                                                      uint32_t base_idx,
                                                      const char *cmd_str,
                                                      size_t cmd_len,
                                                      char num_key_buf[32],
                                                      const char **out_key,
                                                      size_t *out_key_len,
                                                      uint16_t *out_key_count)
{
    *out_key = "";
    *out_key_len = 0;
    *out_key_count = 0;
    if (ht == NULL) {
        return;
    }
    const uint32_t total = zend_hash_num_elements(ht);
    if (total <= base_idx) {
        return;
    }
    const uint32_t argc = total - base_idx;
    const uint8_t policy = inspector_redis_cmd_key_policy(cmd_str, cmd_len);
    if (policy == 0) {
        return;
    }
    if (policy == 2) {
        /* EVAL/EVALSHA wire order: [script_or_sha, numkeys, key1, ...] */
        if (argc >= 3) {
            zval *nk_zv = zend_hash_index_find(ht, base_idx + 1);
            zend_long numkeys = 0;
            if (nk_zv != NULL && inspector_zval_to_long_strict(nk_zv, &numkeys) && numkeys > 0) {
                zval *k_zv = zend_hash_index_find(ht, base_idx + 2);
                if (k_zv != NULL) {
                    inspector_redis_extract_key_from_zval(
                        k_zv, false, num_key_buf, out_key, out_key_len, out_key_count);
                    const uint32_t avail = argc - 2;
                    const zend_long eff = (numkeys < (zend_long)avail) ? numkeys : (zend_long)avail;
                    *out_key_count = (eff > UINT16_MAX) ? UINT16_MAX : (uint16_t)eff;
                }
            }
        }
        return;
    }
    zval *first = zend_hash_index_find(ht, base_idx);
    if (first == NULL) {
        return;
    }
    if (policy == 3) {
        /* MSET / MSETNX: either [map] or [k1, v1, k2, v2, ...] */
        ZVAL_DEREF(first);
        if (Z_TYPE_P(first) == IS_ARRAY) {
            inspector_redis_extract_key_from_zval(
                first, true, num_key_buf, out_key, out_key_len, out_key_count);
        } else {
            inspector_redis_extract_key_from_zval(
                first, false, num_key_buf, out_key, out_key_len, out_key_count);
            if (argc >= 2) {
                *out_key_count = ((argc / 2) > UINT16_MAX) ? UINT16_MAX : (uint16_t)(argc / 2);
            }
        }
        return;
    }
    inspector_redis_extract_key_from_zval(
        first, false, num_key_buf, out_key, out_key_len, out_key_count);
    if (policy == 4 && *out_key_count <= 1 && argc > 1) {
        *out_key_count = (argc > UINT16_MAX) ? UINT16_MAX : (uint16_t)argc;
    }
}

static void inspector_on_predis_execute_command_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!INSPECTOR_G(enabled) || !inspector_bridge_is_request_active() ||
        inspector_has_active_predis_batch_on_fiber() || ZEND_CALL_NUM_ARGS(ex) < 1) {
        return;
    }

    zval *cmd_zv = ZEND_CALL_ARG(ex, 1);
    ZVAL_DEREF(cmd_zv);
    if (Z_TYPE_P(cmd_zv) != IS_OBJECT) {
        return;
    }
    zend_object *cmd_obj = Z_OBJ_P(cmd_zv);

    /* Extract command ID purely from declared properties or class name (zero PHP calls!). */
    const char *cmd_str = "";
    size_t cmd_len = 0;
    zval *p_id = inspector_read_declared_prop(cmd_obj, "commandID", 9);
    if (p_id == NULL) {
        p_id = inspector_read_declared_prop(cmd_obj, "id", 2);
    }
    if (p_id != NULL && Z_TYPE_P(p_id) == IS_STRING && Z_STRLEN_P(p_id) > 0) {
        cmd_str = Z_STRVAL_P(p_id);
        cmd_len = Z_STRLEN_P(p_id);
    } else if (inspector_ce_matches_or_implements(
                   cmd_obj->ce, "Predis\\Command\\ScriptCommand",
                   sizeof("Predis\\Command\\ScriptCommand") - 1)) {
        cmd_str = "EVALSHA";
        cmd_len = 7;
    } else if (cmd_obj->ce != NULL && cmd_obj->ce->name != NULL) {
        const char *full = ZSTR_VAL(cmd_obj->ce->name);
        const char *slash = strrchr(full, '\\');
        cmd_str = (slash != NULL) ? (slash + 1) : full;
        cmd_len = strlen(cmd_str);
        /* Predis uses trailing '_' for PHP reserved words like EVAL_, ECHO_. */
        if (cmd_len > 1 && cmd_str[cmd_len - 1] == '_') {
            --cmd_len;
        }
    }

    /* Extract arguments purely from declared property slots (never call getArguments()!). */
    zval *p_args = inspector_read_declared_prop(cmd_obj, "arguments", 9);
    if (p_args == NULL) {
        p_args = inspector_read_declared_prop(cmd_obj, "args", 4);
    }

    char num_key_buf[32];
    const char *key_str = "";
    size_t key_len = 0;
    uint16_t key_count = 0;
    bool is_select = (cmd_len == 6 && strncasecmp(cmd_str, "SELECT", 6) == 0);
    uint16_t select_db = 0;
    bool has_select_db = false;

    if (p_args != NULL && Z_TYPE_P(p_args) == IS_ARRAY) {
        if (is_select) {
            zval *db_zv = zend_hash_index_find(Z_ARRVAL_P(p_args), 0);
            zend_long db_val = 0;
            if (db_zv != NULL && inspector_zval_to_long_strict(db_zv, &db_val) &&
                db_val >= 0 && db_val <= UINT16_MAX) {
                select_db = (uint16_t)db_val;
                has_select_db = true;
            }
        } else if (cmd_len > 0) {
            inspector_predis_extract_key_from_args_ht(
                Z_ARRVAL_P(p_args), 0, cmd_str, cmd_len, num_key_buf,
                &key_str, &key_len, &key_count);
        }
    }

    if (cmd_len > 0) {
        char host_buf[128];
        size_t host_len = 0;
        uint16_t db_index = 0;
        zend_object *conn_obj = NULL;
        if (Z_TYPE(ex->This) == IS_OBJECT) {
            conn_obj = inspector_predis_extract_host(
                Z_OBJ(ex->This), host_buf, sizeof(host_buf), &host_len, &db_index);
        }

        const char *origin_file = "";
        size_t origin_file_len = 0;
        uint32_t origin_line = 0;
        char func_buf[256];
        size_t func_len = 0;
        inspector_resolve_origin(
            ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

        inspector_redis_frame_t frame;
        memset(&frame, 0, sizeof(frame));
        frame.ex = ex;
        frame.fiber = EG(active_fiber);
        frame.client = INSPECTOR_REDIS_CLIENT_PREDIS;
        frame.lookup_mode = inspector_redis_lookup_mode_for_cmd(cmd_str, cmd_len);
        frame.is_select = is_select && has_select_db;
        frame.select_db = select_db;
        frame.conn_obj = conn_obj;

        if (inspector_redis_frame_push(&frame)) {
            inspector_bridge_redis_begin((uintptr_t)ex,
                                         INSPECTOR_REDIS_CLIENT_PREDIS,
                                         cmd_str,
                                         cmd_len,
                                         key_str,
                                         key_len,
                                         key_count,
                                         0,
                                         db_index,
                                         host_buf,
                                         host_len,
                                         origin_file,
                                         origin_file_len,
                                         origin_line,
                                         func_buf,
                                         func_len,
                                         INSPECTOR_REDIS_FLAG_NONE);
        } else {
            inspector_bridge_record_dropped_redis();
        }
    }
}

static void inspector_on_predis_execute_raw_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!INSPECTOR_G(enabled) || !inspector_bridge_is_request_active() ||
        inspector_has_active_predis_batch_on_fiber() || ZEND_CALL_NUM_ARGS(ex) < 1) {
        return;
    }

    zval *args_zv = ZEND_CALL_ARG(ex, 1);
    ZVAL_DEREF(args_zv);
    if (Z_TYPE_P(args_zv) != IS_ARRAY) {
        return;
    }
    zval *cmd_el = zend_hash_index_find(Z_ARRVAL_P(args_zv), 0);
    if (cmd_el == NULL) return;
    ZVAL_DEREF(cmd_el);
    if (Z_TYPE_P(cmd_el) != IS_STRING || Z_STRLEN_P(cmd_el) == 0) {
        return;
    }
    const char *cmd_str = Z_STRVAL_P(cmd_el);
    const size_t cmd_len = Z_STRLEN_P(cmd_el);

    char num_key_buf[32];
    const char *key_str = "";
    size_t key_len = 0;
    uint16_t key_count = 0;
    bool is_select = (cmd_len == 6 && strncasecmp(cmd_str, "SELECT", 6) == 0);
    uint16_t select_db = 0;
    bool has_select_db = false;

    if (is_select) {
        zval *db_zv = zend_hash_index_find(Z_ARRVAL_P(args_zv), 1);
        zend_long db_val = 0;
        if (db_zv != NULL && inspector_zval_to_long_strict(db_zv, &db_val) &&
            db_val >= 0 && db_val <= UINT16_MAX) {
            select_db = (uint16_t)db_val;
            has_select_db = true;
        }
    } else {
        inspector_predis_extract_key_from_args_ht(
            Z_ARRVAL_P(args_zv), 1, cmd_str, cmd_len, num_key_buf,
            &key_str, &key_len, &key_count);
    }

    char host_buf[128];
    size_t host_len = 0;
    uint16_t db_index = 0;
    zend_object *conn_obj = NULL;
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        conn_obj = inspector_predis_extract_host(
            Z_OBJ(ex->This), host_buf, sizeof(host_buf), &host_len, &db_index);
    }

    const char *origin_file = "";
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    inspector_redis_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.ex = ex;
    frame.fiber = EG(active_fiber);
    frame.client = INSPECTOR_REDIS_CLIENT_PREDIS;
    frame.lookup_mode = inspector_redis_lookup_mode_for_cmd(cmd_str, cmd_len);
    frame.is_predis_raw = true;
    frame.is_select = is_select && has_select_db;
    frame.select_db = select_db;
    frame.conn_obj = conn_obj;

    if (inspector_redis_frame_push(&frame)) {
        inspector_bridge_redis_begin((uintptr_t)ex,
                                     INSPECTOR_REDIS_CLIENT_PREDIS,
                                     cmd_str,
                                     cmd_len,
                                     key_str,
                                     key_len,
                                     key_count,
                                     0,
                                     db_index,
                                     host_buf,
                                     host_len,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_REDIS_FLAG_NONE);
    } else {
        inspector_bridge_record_dropped_redis();
    }
}

static void inspector_on_predis_cmd_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    inspector_redis_frame_t frame = {0};
    if (inspector_redis_frame_pop(ex, &frame)) {
        uint8_t result_flags = INSPECTOR_REDIS_FLAG_NONE;
        bool is_err = (EG(exception) != NULL);
        /* Predis assigns its optional &$error even when omitted. At userland
         * observer end, the declared parameter slot still holds that local. */
        if (!is_err && frame.is_predis_raw && ex->func->common.num_args >= 2) {
            zval *err_ref = ZEND_CALL_ARG(ex, 2);
            ZVAL_DEREF(err_ref);
            if (Z_TYPE_P(err_ref) == IS_TRUE) {
                is_err = true;
            }
        }
        if (!is_err && retval != NULL && inspector_is_predis_error_response(retval)) {
            is_err = true;
        }
        if (is_err) {
            result_flags |= INSPECTOR_REDIS_FLAG_ERROR;
        } else {
            if (frame.is_select && frame.conn_obj != NULL) {
                inspector_redis_conn_t *conn = inspector_redis_get_conn(frame.conn_obj, true);
                if (conn != NULL) {
                    conn->db_index = frame.select_db;
                    conn->has_db_override = true;
                }
            }
            result_flags |= inspector_redis_eval_hit_miss(frame.lookup_mode, retval);
        }
        (void)inspector_bridge_redis_end((uintptr_t)ex, result_flags, false, 0);
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static uint16_t inspector_zval_count_elements(zval *zv)
{
    if (zv == NULL) {
        return 0;
    }
    ZVAL_DEREF(zv);
    if (Z_TYPE_P(zv) == IS_ARRAY) {
        uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(zv));
        return (n > UINT16_MAX) ? UINT16_MAX : (uint16_t)n;
    }
    if (Z_TYPE_P(zv) == IS_OBJECT && Z_OBJ_HT_P(zv)->count_elements != NULL) {
        zend_long cnt = 0;
        if (Z_OBJ_HT_P(zv)->count_elements(Z_OBJ_P(zv), &cnt) == SUCCESS && cnt > 0) {
            return (cnt > UINT16_MAX) ? UINT16_MAX : (uint16_t)cnt;
        }
    }
    return 0;
}

/* Inspect a Predis CommandInterface object purely via declared slots / class name
 * to check whether it is a SELECT <db> command (zero PHP calls). */
static bool inspector_predis_cmd_is_select(zval *cmd_zv, uint16_t *out_db)
{
    if (cmd_zv == NULL) {
        return false;
    }
    ZVAL_DEREF(cmd_zv);
    if (Z_TYPE_P(cmd_zv) != IS_OBJECT) {
        return false;
    }
    zend_object *cmd_obj = Z_OBJ_P(cmd_zv);
    const char *cmd_str = "";
    size_t cmd_len = 0;
    zval *p_id = inspector_read_declared_prop(cmd_obj, "commandID", 9);
    if (p_id == NULL) {
        p_id = inspector_read_declared_prop(cmd_obj, "id", 2);
    }
    if (p_id != NULL && Z_TYPE_P(p_id) == IS_STRING && Z_STRLEN_P(p_id) > 0) {
        cmd_str = Z_STRVAL_P(p_id);
        cmd_len = Z_STRLEN_P(p_id);
    } else if (cmd_obj->ce != NULL && cmd_obj->ce->name != NULL) {
        const char *full = ZSTR_VAL(cmd_obj->ce->name);
        const char *slash = strrchr(full, '\\');
        cmd_str = (slash != NULL) ? (slash + 1) : full;
        cmd_len = strlen(cmd_str);
        if (cmd_len > 1 && cmd_str[cmd_len - 1] == '_') {
            --cmd_len;
        }
    }
    if (cmd_len != 6 || strncasecmp(cmd_str, "SELECT", 6) != 0) {
        return false;
    }
    zval *p_args = inspector_read_declared_prop(cmd_obj, "arguments", 9);
    if (p_args == NULL) {
        p_args = inspector_read_declared_prop(cmd_obj, "args", 4);
    }
    if (p_args != NULL && Z_TYPE_P(p_args) == IS_ARRAY) {
        zval *db_zv = zend_hash_index_find(Z_ARRVAL_P(p_args), 0);
        zend_long db_val = 0;
        if (db_zv != NULL && inspector_zval_to_long_strict(db_zv, &db_val) &&
            db_val >= 0 && db_val <= UINT16_MAX) {
            *out_db = (uint16_t)db_val;
            return true;
        }
    }
    return false;
}

/* Non-destructively scan a Predis pipeline/transaction SplQueue or array for SELECT commands.
 * Only iterates internal SplQueue / SplDoublyLinkedList or plain arrays (never userland Iterators). */
static void inspector_predis_scan_queued_selects(zval *cmds_zv,
                                                 inspector_redis_selects_t *out)
{
    if (cmds_zv == NULL) {
        return;
    }
    ZVAL_DEREF(cmds_zv);
    if (Z_TYPE_P(cmds_zv) == IS_ARRAY) {
        uint32_t pos = 0;
        zval *elem;
        ZEND_HASH_FOREACH_VAL(Z_ARRVAL_P(cmds_zv), elem) {
            uint16_t db = 0;
            if (inspector_predis_cmd_is_select(elem, &db)) {
                inspector_redis_queue_select(out, pos, db);
            }
            if (pos == UINT32_MAX) break;
            ++pos;
        } ZEND_HASH_FOREACH_END();
        return;
    }
    if (Z_TYPE_P(cmds_zv) == IS_OBJECT) {
        zend_class_entry *ce = Z_OBJCE_P(cmds_zv);
        if (ce == NULL || ce->get_iterator == NULL ||
            (!zend_string_equals_literal_ci(ce->name, "SplQueue") &&
             !zend_string_equals_literal_ci(ce->name, "SplDoublyLinkedList"))) {
            return;
        }
        zend_object_iterator *iter = ce->get_iterator(ce, cmds_zv, 0);
        if (iter == NULL) {
            return;
        }
        if (iter->funcs->rewind != NULL) {
            iter->funcs->rewind(iter);
        }
        uint32_t pos = 0;
        while (iter->funcs->valid(iter) == SUCCESS) {
            zval *elem = iter->funcs->get_current_data(iter);
            uint16_t db = 0;
            if (elem != NULL && inspector_predis_cmd_is_select(elem, &db)) {
                inspector_redis_queue_select(out, pos, db);
            }
            if (pos == UINT32_MAX) break;
            ++pos;
            iter->funcs->move_forward(iter);
        }
        zend_iterator_dtor(iter);
    }
}

static void inspector_on_predis_pipeline_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!INSPECTOR_G(enabled) || !inspector_bridge_is_request_active() ||
        inspector_has_active_predis_batch_on_fiber()) {
        return;
    }

    inspector_redis_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.ex = ex;
    frame.fiber = EG(active_fiber);
    frame.client = INSPECTOR_REDIS_CLIENT_PREDIS;
    frame.is_predis_batch = true;

    uint16_t batch_size = 0;
    if (ZEND_CALL_NUM_ARGS(ex) >= 2) {
        zval *cmds_zv = ZEND_CALL_ARG(ex, 2);
        batch_size = inspector_zval_count_elements(cmds_zv);
        inspector_predis_scan_queued_selects(
            cmds_zv, &frame.selects);
    }

    char host_buf[128];
    size_t host_len = 0;
    uint16_t db_index = 0;
    if (ZEND_CALL_NUM_ARGS(ex) >= 1) {
        zval *conn_zv = ZEND_CALL_ARG(ex, 1);
        ZVAL_DEREF(conn_zv);
        if (Z_TYPE_P(conn_zv) == IS_OBJECT) {
            frame.conn_obj = inspector_predis_extract_host(
                Z_OBJ_P(conn_zv), host_buf, sizeof(host_buf), &host_len, &db_index);
        }
    }

    const bool is_atomic = (ex->func->common.scope != NULL &&
                            ex->func->common.scope->name != NULL &&
                            zend_string_equals_literal_ci(ex->func->common.scope->name, "Predis\\Pipeline\\Atomic"));
    const char *cmd_str = is_atomic ? "EXEC" : "PIPELINE";
    const size_t cmd_len = is_atomic ? 4 : 8;

    const char *origin_file = "";
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    if (inspector_redis_frame_push(&frame)) {
        inspector_bridge_redis_begin((uintptr_t)ex,
                                     INSPECTOR_REDIS_CLIENT_PREDIS,
                                     cmd_str,
                                     cmd_len,
                                     "",
                                     0,
                                     batch_size,
                                     batch_size,
                                     db_index,
                                     host_buf,
                                     host_len,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_REDIS_FLAG_PIPELINE | INSPECTOR_REDIS_FLAG_BATCH);
    } else {
        free(frame.selects.items);
        inspector_bridge_record_dropped_redis();
    }
}

static void inspector_on_predis_pipeline_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    inspector_redis_frame_t frame = {0};
    if (inspector_redis_frame_pop(ex, &frame)) {
        const bool is_err = (EG(exception) != NULL) ||
                            inspector_predis_array_has_error_response(retval);
        const uint8_t result_flags =
            is_err ? INSPECTOR_REDIS_FLAG_ERROR : INSPECTOR_REDIS_FLAG_NONE;
        uint16_t batch_override = 0;
        if (retval != NULL) {
            zval *rv = retval;
            ZVAL_DEREF(rv);
            if (Z_TYPE_P(rv) == IS_ARRAY) {
                uint32_t n = zend_hash_num_elements(Z_ARRVAL_P(rv));
                if (n > 0) {
                    batch_override = (n > UINT16_MAX) ? UINT16_MAX : (uint16_t)n;
                }
                if (EG(exception) == NULL && frame.conn_obj != NULL && frame.selects.count > 0) {
                    inspector_redis_conn_t *conn = NULL;
                    for (size_t i = 0; i < frame.selects.count; ++i) {
                        zval *res = zend_hash_index_find(Z_ARRVAL_P(rv), frame.selects.items[i].cmd_pos);
                        if (res != NULL) {
                            ZVAL_DEREF(res);
                            if (!inspector_is_predis_error_response(res) &&
                                Z_TYPE_P(res) != IS_FALSE && Z_TYPE_P(res) != IS_NULL) {
                                if (conn == NULL) {
                                    conn = inspector_redis_get_conn(frame.conn_obj, true);
                                }
                                if (conn != NULL) {
                                    conn->db_index = frame.selects.items[i].db_index;
                                    conn->has_db_override = true;
                                }
                            }
                        }
                    }
                }
            }
        }
        free(frame.selects.items);
        (void)inspector_bridge_redis_end((uintptr_t)ex, result_flags, false, batch_override);
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static bool inspector_predis_exec_strategy(const zend_string *scope)
{
    return zend_string_equals_literal_ci(scope, "Predis\\Transaction\\Strategy\\NonClusterConnectionStrategy") ||
           zend_string_equals_literal_ci(scope, "Predis\\Transaction\\Strategy\\ClusterConnectionStrategy");
}

static void inspector_on_predis_tx_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
    if (!INSPECTOR_G(enabled) || !inspector_bridge_is_request_active() ||
        inspector_has_active_predis_batch_on_fiber() || Z_TYPE(ex->This) != IS_OBJECT) {
        return;
    }

    zend_object *tx_obj = Z_OBJ(ex->This);
    /* Predis 3 uses a strategy for the actual EXEC. The enclosing execute()
     * also runs arbitrary application callbacks and may never send EXEC.
     * Keep using MultiExec::execute() for clients without this strategy. */
    if (zend_string_equals_literal_ci(ex->func->common.function_name, "executeTransaction")) {
        zend_execute_data *caller = ex->prev_execute_data;
        if (!caller || Z_TYPE(caller->This) != IS_OBJECT ||
            !inspector_ce_matches_or_implements(Z_OBJCE(caller->This),
                "Predis\\Transaction\\MultiExec", sizeof("Predis\\Transaction\\MultiExec") - 1)) {
            return;
        }
        tx_obj = Z_OBJ(caller->This);
    } else {
        zval *strategy = inspector_read_declared_prop(tx_obj, "connectionStrategy", 18);
        if (strategy != NULL && Z_TYPE_P(strategy) == IS_OBJECT) {
            zend_function *method = zend_hash_str_find_ptr(
                &Z_OBJCE_P(strategy)->function_table, "executetransaction", 18);
            if (method && method->common.scope &&
                inspector_predis_exec_strategy(method->common.scope->name)) {
                return;
            }
        }
    }

    inspector_redis_frame_t frame;
    memset(&frame, 0, sizeof(frame));
    frame.ex = ex;
    frame.fiber = EG(active_fiber);
    frame.client = INSPECTOR_REDIS_CLIENT_PREDIS;
    frame.is_predis_batch = true;

    uint16_t batch_size = 0;
    zval *p_cmds = inspector_read_declared_prop(tx_obj, "commands", 8);
    if (p_cmds != NULL) {
        batch_size = inspector_zval_count_elements(p_cmds);
        inspector_predis_scan_queued_selects(
            p_cmds, &frame.selects);
    }

    char host_buf[128];
    size_t host_len = 0;
    uint16_t db_index = 0;
    zval *p_client = inspector_read_declared_prop(tx_obj, "client", 6);
    if (p_client != NULL && Z_TYPE_P(p_client) == IS_OBJECT) {
        frame.conn_obj = inspector_predis_extract_host(
            Z_OBJ_P(p_client), host_buf, sizeof(host_buf), &host_len, &db_index);
    }

    const char *origin_file = "";
    size_t origin_file_len = 0;
    uint32_t origin_line = 0;
    char func_buf[256];
    size_t func_len = 0;
    inspector_resolve_origin(
        ex, &origin_file, &origin_file_len, &origin_line, func_buf, sizeof(func_buf), &func_len);

    if (inspector_redis_frame_push(&frame)) {
        inspector_bridge_redis_begin((uintptr_t)ex,
                                     INSPECTOR_REDIS_CLIENT_PREDIS,
                                     "EXEC",
                                     4,
                                     "",
                                     0,
                                     batch_size,
                                     batch_size,
                                     db_index,
                                     host_buf,
                                     host_len,
                                     origin_file,
                                     origin_file_len,
                                     origin_line,
                                     func_buf,
                                     func_len,
                                     INSPECTOR_REDIS_FLAG_PIPELINE | INSPECTOR_REDIS_FLAG_BATCH);
    } else {
        free(frame.selects.items);
        inspector_bridge_record_dropped_redis();
    }
}

static void inspector_on_predis_disconnect_begin(zend_execute_data *ex)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_begin(ex);
    }
}

static void inspector_on_predis_disconnect_end(zend_execute_data *ex, zval *retval)
{
    if (UNEXPECTED(!g_req_active || g_in_internal_probe)) return;
    if (Z_TYPE(ex->This) == IS_OBJECT) {
        inspector_redis_conn_t *conn = inspector_redis_get_conn(Z_OBJ(ex->This), false);
        if (conn != NULL) {
            conn->has_db_override = false;
            conn->db_index = 0;
        }
    }
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_deep_fcall_end(ex, retval);
    }
}

static zend_observer_fcall_handlers inspector_observer_init(zend_execute_data *ex)
{
    zend_observer_fcall_handlers handlers = {NULL, NULL};
    const zend_function *func = ex->func;

    if (func == NULL || func->common.function_name == NULL) {
        return handlers;
    }

    if (inspector_is_own_function(func)) {
        return handlers;
    }

    const uint8_t mode = inspector_mode_from_str(INSPECTOR_G(mode));
    if (mode == INSPECTOR_MODE_OBSERVER_ONLY) {
        handlers.begin = inspector_noop_begin;
        handlers.end = inspector_noop_end;
        return handlers;
    }

    if (func->common.scope != NULL &&
        zend_string_equals_literal_ci(func->common.function_name, "__toString") &&
        instanceof_function(func->common.scope, zend_ce_throwable)) {
        if (mode == INSPECTOR_MODE_ALWAYS_ON &&
            (func->type == ZEND_INTERNAL_FUNCTION ||
             (ZEND_USER_CODE(func->type) && inspector_is_vendor_file(func->op_array.filename)))) {
            handlers.end = inspector_on_exception_string_end;
        } else {
            handlers.begin = g_req_memory_enabled ? inspector_on_fcall_begin_mem : inspector_on_fcall_begin;
            handlers.end = inspector_on_traced_exception_string_end;
        }
        return handlers;
    }

    if (func->type == ZEND_INTERNAL_FUNCTION && func->common.scope != NULL &&
        func->common.scope->name != NULL) {
        if (zend_string_equals_literal_ci(func->common.scope->name, "PDO")) {
            if (zend_string_equals_literal_ci(func->common.function_name, "prepare")) {
                handlers.begin = inspector_on_pdo_prepare_begin;
                handlers.end = inspector_on_pdo_prepare_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "query")) {
                handlers.begin = inspector_on_pdo_query_begin;
                handlers.end = inspector_pdo_query_end_common;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "exec")) {
                handlers.begin = inspector_on_pdo_exec_begin;
                handlers.end = inspector_pdo_query_end_common;
                return handlers;
            }
        } else if (zend_string_equals_literal_ci(func->common.scope->name, "PDOStatement")) {
            if (zend_string_equals_literal_ci(func->common.function_name, "execute")) {
                handlers.begin = inspector_on_pdo_stmt_execute_begin;
                handlers.end = inspector_pdo_query_end_common;
                return handlers;
            }
        } else if (zend_string_equals_literal_ci(func->common.scope->name, "mysqli")) {
            if (zend_string_equals_literal_ci(func->common.function_name, "query")) {
                handlers.begin = inspector_on_mysqli_oop_query_begin;
                handlers.end = inspector_on_mysqli_direct_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "real_query")) {
                handlers.begin = inspector_on_mysqli_oop_real_query_begin;
                handlers.end = inspector_on_mysqli_direct_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "execute_query")) {
                handlers.begin = inspector_on_mysqli_oop_execute_query_begin;
                handlers.end = inspector_on_mysqli_direct_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "multi_query")) {
                handlers.begin = inspector_on_mysqli_oop_multi_query_begin;
                handlers.end = inspector_on_mysqli_direct_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "next_result")) {
                handlers.begin = inspector_on_mysqli_oop_next_result_begin;
                handlers.end = inspector_on_mysqli_oop_next_result_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "close")) {
                handlers.begin = inspector_on_mysqli_stmt_close_begin;
                handlers.end = inspector_on_mysqli_oop_close_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "prepare")) {
                handlers.begin = inspector_on_mysqli_oop_prepare_begin;
                handlers.end = inspector_on_mysqli_prepare_end;
                return handlers;
            }
        } else if (zend_string_equals_literal_ci(func->common.scope->name, "mysqli_stmt")) {
            if (zend_string_equals_literal_ci(func->common.function_name, "__construct")) {
                handlers.begin = inspector_on_mysqli_stmt_construct_begin;
                handlers.end = inspector_on_mysqli_stmt_construct_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "prepare")) {
                handlers.begin = inspector_on_mysqli_oop_stmt_prepare_begin;
                handlers.end = inspector_on_mysqli_prepare_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "execute")) {
                handlers.begin = inspector_on_mysqli_oop_stmt_execute_begin;
                handlers.end = inspector_pdo_query_end_common;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "close")) {
                handlers.begin = inspector_on_mysqli_stmt_close_begin;
                handlers.end = inspector_on_mysqli_oop_stmt_close_end;
                return handlers;
            }
        } else if (zend_string_equals_literal_ci(func->common.scope->name, "Redis") ||
                   zend_string_equals_literal_ci(func->common.scope->name, "RedisCluster")) {
            if (inspector_redis_is_ignored_phpredis_method(func->common.function_name)) {
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "getLastError")) {
                handlers.end = inspector_on_phpredis_get_last_error_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "clearLastError") ||
                zend_string_equals_literal_ci(func->common.function_name, "resetLastError")) {
                handlers.end = inspector_on_phpredis_clear_last_error_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "connect") ||
                zend_string_equals_literal_ci(func->common.function_name, "pconnect") ||
                zend_string_equals_literal_ci(func->common.function_name, "open") ||
                zend_string_equals_literal_ci(func->common.function_name, "popen")) {
                handlers.begin = inspector_on_phpredis_connect_begin;
                handlers.end = inspector_on_phpredis_connect_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "close")) {
                handlers.begin = inspector_on_phpredis_close_begin;
                handlers.end = inspector_on_phpredis_close_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "select")) {
                handlers.begin = inspector_on_phpredis_select_begin;
                handlers.end = inspector_on_phpredis_select_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "multi") ||
                zend_string_equals_literal_ci(func->common.function_name, "pipeline")) {
                handlers.begin = inspector_on_phpredis_multi_begin;
                handlers.end = inspector_on_phpredis_multi_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "discard")) {
                handlers.begin = inspector_on_phpredis_discard_begin;
                handlers.end = inspector_on_phpredis_discard_end;
                return handlers;
            }
            handlers.begin = inspector_on_phpredis_cmd_begin;
            handlers.end = inspector_on_phpredis_cmd_end;
            return handlers;
        }
    }

    /* Predis userland Redis client hooks (work in both always_on and deep, even under /vendor/). */
    if (ZEND_USER_CODE(func->type) && func->common.scope != NULL &&
        func->common.scope->name != NULL) {
        if (zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Client")) {
            if (zend_string_equals_literal_ci(func->common.function_name, "executeCommand")) {
                handlers.begin = inspector_on_predis_execute_command_begin;
                handlers.end = inspector_on_predis_cmd_end;
                return handlers;
            }
            if (zend_string_equals_literal_ci(func->common.function_name, "executeRaw")) {
                handlers.begin = inspector_on_predis_execute_raw_begin;
                handlers.end = inspector_on_predis_cmd_end;
                return handlers;
            }
        } else if ((zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Pipeline\\Pipeline") ||
                    zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Pipeline\\Atomic") ||
                    zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Pipeline\\FireAndForget")) &&
                   zend_string_equals_literal_ci(func->common.function_name, "executePipeline")) {
            handlers.begin = inspector_on_predis_pipeline_begin;
            handlers.end = inspector_on_predis_pipeline_end;
            return handlers;
        } else if ((zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Transaction\\MultiExec") &&
                    zend_string_equals_literal_ci(func->common.function_name, "execute")) ||
                   (zend_string_equals_literal_ci(func->common.function_name, "executeTransaction") &&
                    inspector_predis_exec_strategy(func->common.scope->name))) {
            handlers.begin = inspector_on_predis_tx_begin;
            handlers.end = inspector_on_predis_pipeline_end;
            return handlers;
        } else if (zend_string_equals_literal_ci(func->common.scope->name, "Predis\\Connection\\AbstractConnection") &&
                   zend_string_equals_literal_ci(func->common.function_name, "disconnect")) {
            handlers.begin = inspector_on_predis_disconnect_begin;
            handlers.end = inspector_on_predis_disconnect_end;
            return handlers;
        }
    }

    if (func->type == ZEND_INTERNAL_FUNCTION && func->common.scope == NULL) {
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_query")) {
            handlers.begin = inspector_on_mysqli_proc_query_begin;
            handlers.end = inspector_on_mysqli_direct_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_real_query")) {
            handlers.begin = inspector_on_mysqli_proc_real_query_begin;
            handlers.end = inspector_on_mysqli_direct_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_execute_query")) {
            handlers.begin = inspector_on_mysqli_proc_execute_query_begin;
            handlers.end = inspector_on_mysqli_direct_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_multi_query")) {
            handlers.begin = inspector_on_mysqli_proc_multi_query_begin;
            handlers.end = inspector_on_mysqli_direct_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_next_result")) {
            handlers.begin = inspector_on_mysqli_proc_next_result_begin;
            handlers.end = inspector_on_mysqli_proc_next_result_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_close")) {
            handlers.begin = inspector_on_mysqli_stmt_close_begin;
            handlers.end = inspector_on_mysqli_proc_close_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_prepare")) {
            handlers.begin = inspector_on_mysqli_proc_prepare_begin;
            handlers.end = inspector_on_mysqli_prepare_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_stmt_prepare")) {
            handlers.begin = inspector_on_mysqli_proc_stmt_prepare_begin;
            handlers.end = inspector_on_mysqli_prepare_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_stmt_execute") ||
            zend_string_equals_literal_ci(func->common.function_name, "mysqli_execute")) {
            handlers.begin = inspector_on_mysqli_proc_stmt_execute_begin;
            handlers.end = inspector_pdo_query_end_common;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "mysqli_stmt_close")) {
            handlers.begin = inspector_on_mysqli_stmt_close_begin;
            handlers.end = inspector_on_mysqli_proc_stmt_close_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_exec")) {
            handlers.begin = inspector_on_curl_exec_begin;
            handlers.end = inspector_on_curl_exec_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_multi_add_handle")) {
            handlers.begin = inspector_on_curl_multi_add_begin;
            handlers.end = inspector_on_curl_multi_add_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_multi_exec")) {
            handlers.begin = inspector_on_curl_multi_exec_begin;
            handlers.end = inspector_on_curl_multi_exec_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_multi_info_read")) {
            handlers.begin = inspector_on_curl_multi_info_read_begin;
            handlers.end = inspector_on_curl_multi_info_read_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_multi_remove_handle")) {
            handlers.begin = inspector_on_curl_multi_remove_begin;
            handlers.end = inspector_on_curl_multi_remove_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_multi_close")) {
            handlers.begin = inspector_on_curl_multi_close_begin;
            handlers.end = inspector_on_curl_multi_close_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_setopt")) {
            handlers.begin = inspector_on_curl_setopt_begin;
            handlers.end = inspector_on_curl_setopt_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_setopt_array")) {
            handlers.begin = inspector_on_curl_setopt_array_begin;
            handlers.end = inspector_on_curl_setopt_array_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_init")) {
            handlers.begin = inspector_on_curl_init_begin;
            handlers.end = inspector_on_curl_init_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_reset")) {
            handlers.begin = inspector_on_curl_reset_begin;
            handlers.end = inspector_on_curl_reset_end;
            return handlers;
        }
        if (zend_string_equals_literal_ci(func->common.function_name, "curl_copy_handle")) {
            handlers.begin = inspector_on_curl_copy_handle_begin;
            handlers.end = inspector_on_curl_copy_handle_end;
            return handlers;
        }
    }

    if (mode == INSPECTOR_MODE_ALWAYS_ON) {
        if (func->type == ZEND_INTERNAL_FUNCTION) {
            return handlers;
        }
        if (ZEND_USER_CODE(func->type) && inspector_is_vendor_file(func->op_array.filename)) {
            /* Attach the zero-span vendor callback observer only for /vendor/ functions
             * registered via curl_setopt/curl_setopt_array or directly invoked by
             * curl_exec()/curl_multi_exec(), keeping {NULL, NULL} (zero overhead) for
             * all normal /vendor/ calls. */
            const bool registered_cb =
                g_vendor_curl_cbs_init && func->op_array.opcodes != NULL &&
                zend_hash_index_exists(&g_vendor_curl_cbs, (zend_ulong)(uintptr_t)func->op_array.opcodes);
            const bool is_direct_curl_cb =
                ex->prev_execute_data != NULL &&
                ((g_curl_multi_exec_depth > 0 &&
                  ex->prev_execute_data->func == g_curl_multi_exec_fn) ||
                 (g_curl_exec_depth > 0 &&
                  ex->prev_execute_data->func == g_curl_exec_fn));
            if (UNEXPECTED(registered_cb || is_direct_curl_cb)) {
                handlers.begin = inspector_on_vendor_curl_cb_begin;
                handlers.end = inspector_on_vendor_curl_cb_end;
            }
            return handlers;
        }
    }

    if (g_req_memory_enabled) {
        handlers.begin = inspector_on_fcall_begin_mem;
        handlers.end = inspector_on_fcall_end_mem;
    } else {
        handlers.begin = inspector_on_fcall_begin;
        handlers.end = inspector_on_fcall_end;
    }
    return handlers;
}

static PHP_INI_MH(OnUpdateBufferCapacity)
{
    zend_long val = zend_ini_parse_quantity_warn(new_value, entry->name);
    if (val < 0 || val > UINT32_MAX) {
        return FAILURE;
    }
    INSPECTOR_G(buffer_capacity) = val;
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateSocketTimeout)
{
    zend_long val = zend_ini_parse_quantity_warn(new_value, entry->name);
    if (val < 1 || val > 5000) {
        return FAILURE;
    }
    INSPECTOR_G(socket_timeout_ms) = val;
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateTriggerSlowMs)
{
    zend_long val = zend_ini_parse_quantity_warn(new_value, entry->name);
    if (val < 0 || val > 3600000) {
        return FAILURE;
    }
    INSPECTOR_G(trigger_slow_ms) = val;
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateTriggerMemoryMb)
{
    zend_long val = zend_ini_parse_quantity_warn(new_value, entry->name);
    if (val < 0 || val > 1048576) {
        return FAILURE;
    }
    INSPECTOR_G(trigger_memory_mb) = val;
    return SUCCESS;
}

static PHP_INI_MH(OnUpdateSampleRate)
{
    if (new_value == NULL || ZSTR_LEN(new_value) == 0) {
        INSPECTOR_G(sample_rate) = "";
        return SUCCESS;
    }
    const char *s = ZSTR_VAL(new_value);
    char *endp = NULL;
    const double v = strtod(s, &endp);
    if (endp == s || !(v >= 0.0 && v <= 1.0)) {
        return FAILURE;
    }
    while (*endp == ' ' || *endp == '\t') {
        ++endp;
    }
    if (*endp != '\0') {
        return FAILURE;
    }
    return OnUpdateString(entry, new_value, mh_arg1, mh_arg2, mh_arg3, stage);
}

PHP_INI_BEGIN()
    STD_PHP_INI_BOOLEAN("inspector.enabled", "0", PHP_INI_SYSTEM,
        OnUpdateBool, enabled, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.memory_enabled", "0", PHP_INI_SYSTEM,
        OnUpdateBool, memory_enabled, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.mode", "always_on", PHP_INI_SYSTEM,
        OnUpdateString, mode, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.socket", "/tmp/php-inspector.sock", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, socket, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.socket_timeout_ms", "10", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateSocketTimeout, socket_timeout_ms, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trace_dir", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trace_dir, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.buffer_capacity", "65536", PHP_INI_SYSTEM,
        OnUpdateBufferCapacity, buffer_capacity, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_mode", "auto", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trigger_mode, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_header", "X-Inspector-Profile", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trigger_header, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_query", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trigger_query, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_cookie", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trigger_cookie, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_token", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, trigger_token, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_slow_ms", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateTriggerSlowMs, trigger_slow_ms, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.trigger_memory_mb", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateTriggerMemoryMb, trigger_memory_mb, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.trigger_on_error", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, trigger_on_error, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.trigger_on_n_plus_one", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, trigger_on_n_plus_one, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.trigger_on_traceparent", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, trigger_on_traceparent, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.sample_rate", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateSampleRate, sample_rate, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.include_uris", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, include_uris, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.exclude_uris", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, exclude_uris, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.distributed_tracing", "1", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, distributed_tracing, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.service_name", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, service_name, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_BOOLEAN("inspector.propagate_traceparent", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, propagate_traceparent, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.propagate_hosts", "", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, propagate_hosts, zend_inspector_globals, inspector_globals)
PHP_INI_END()

static PHP_GINIT_FUNCTION(inspector)
{
#if defined(COMPILE_DL_INSPECTOR) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    inspector_globals->enabled = false;
    inspector_globals->memory_enabled = false;
    inspector_globals->mode = NULL;
    inspector_globals->socket = NULL;
    inspector_globals->trace_dir = NULL;
    inspector_globals->buffer_capacity = 65536;
    inspector_globals->socket_timeout_ms = 10;
    inspector_globals->trigger_mode = NULL;
    inspector_globals->trigger_header = NULL;
    inspector_globals->trigger_query = NULL;
    inspector_globals->trigger_cookie = NULL;
    inspector_globals->trigger_token = NULL;
    inspector_globals->trigger_slow_ms = 0;
    inspector_globals->trigger_memory_mb = 0;
    inspector_globals->trigger_on_error = false;
    inspector_globals->trigger_on_n_plus_one = false;
    inspector_globals->trigger_on_traceparent = false;
    inspector_globals->sample_rate = NULL;
    inspector_globals->include_uris = NULL;
    inspector_globals->exclude_uris = NULL;
    inspector_globals->distributed_tracing = true;
    inspector_globals->service_name = NULL;
    inspector_globals->propagate_traceparent = false;
    inspector_globals->propagate_hosts = NULL;
}

PHP_FUNCTION(inspector_trigger)
{
    ZEND_PARSE_PARAMETERS_NONE();
    RETURN_BOOL(inspector_bridge_trigger_manual());
}

PHP_FUNCTION(inspector_traceparent)
{
    ZEND_PARSE_PARAMETERS_NONE();
    inspector_trace_context_view_t tc;
    inspector_bridge_get_trace_context(&tc);
    RETURN_STRING(tc.traceparent);
}

PHP_FUNCTION(inspector_trace_context)
{
    ZEND_PARSE_PARAMETERS_NONE();
    inspector_trace_context_view_t tc;
    inspector_bridge_get_trace_context(&tc);

    array_init_size(return_value, 6);
    add_assoc_string(return_value, "trace_id", tc.trace_id);
    add_assoc_string(return_value, "span_id", tc.span_id);
    add_assoc_string(return_value, "parent_span_id", tc.parent_span_id);
    add_assoc_long(return_value, "trace_flags", (zend_long)tc.trace_flags);
    add_assoc_string(return_value, "traceparent", tc.traceparent);
    add_assoc_string(return_value, "service_name", tc.service_name);
}

PHP_FUNCTION(inspector_status)
{
    ZEND_PARSE_PARAMETERS_NONE();

    inspector_stats_t stats;
    inspector_bridge_get_stats(&stats);

    array_init(return_value);
    add_assoc_bool(return_value, "enabled", INSPECTOR_G(enabled));
    add_assoc_bool(return_value, "memory_enabled", stats.memory_enabled);
    add_assoc_bool(return_value, "active", stats.active);
    add_assoc_bool(return_value, "recording", stats.active);
    add_assoc_bool(return_value, "incomplete", stats.incomplete);
    add_assoc_bool(return_value, "observer_registered", g_observer_registered);
    add_assoc_string(return_value, "mode", inspector_mode_to_str(stats.mode));
    add_assoc_string(return_value, "trigger_mode", inspector_trigger_mode_to_str(stats.trigger_mode));
    add_assoc_bool(return_value, "head_triggered", stats.head_triggered);
    add_assoc_bool(return_value, "sampled", stats.sampled);
    add_assoc_bool(return_value, "excluded_by_uri", stats.excluded_by_uri);
    add_assoc_long(return_value, "suppressed_count", (zend_long)stats.suppressed_count);
    add_assoc_long(return_value, "trigger_flags", (zend_long)stats.trigger_reasons);
    {
        zval reasons;
        array_init(&reasons);
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_MANUAL) != 0) {
            add_next_index_string(&reasons, "manual");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_SLOW) != 0) {
            add_next_index_string(&reasons, "slow");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_ERROR) != 0) {
            add_next_index_string(&reasons, "error");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_MEMORY) != 0) {
            add_next_index_string(&reasons, "memory");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_N_PLUS_ONE) != 0) {
            add_next_index_string(&reasons, "n_plus_one");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_SAMPLED) != 0) {
            add_next_index_string(&reasons, "sampled");
        }
        if ((stats.trigger_reasons & INSPECTOR_TRIGGER_REASON_PROPAGATED) != 0) {
            add_next_index_string(&reasons, "propagated");
        }
        add_assoc_zval(return_value, "trigger_reasons", &reasons);
    }
    {
        inspector_trace_context_view_t tc;
        inspector_bridge_get_trace_context(&tc);
        add_assoc_string(return_value, "trace_id", tc.trace_id);
        add_assoc_string(return_value, "span_id", tc.span_id);
        add_assoc_string(return_value, "parent_span_id", tc.parent_span_id);
        add_assoc_string(return_value, "service_name", tc.service_name);
    }
    add_assoc_string(return_value, "socket", INSPECTOR_G(socket) ? INSPECTOR_G(socket) : "");
    add_assoc_string(return_value, "trace_dir", INSPECTOR_G(trace_dir) ? INSPECTOR_G(trace_dir) : "");
    add_assoc_long(return_value, "pid", (zend_long)stats.pid);
    add_assoc_long(return_value, "buffer_capacity", (zend_long)stats.buffer_capacity);
    add_assoc_long(return_value, "event_size", (zend_long)stats.event_size);
    add_assoc_long(return_value, "request_count", (zend_long)stats.request_count);
    add_assoc_long(return_value, "event_count", (zend_long)stats.event_count);
    add_assoc_long(return_value, "memory_sample_count", (zend_long)stats.memory_sample_count);
    add_assoc_long(return_value, "dropped_count", (zend_long)stats.dropped_count);
    add_assoc_long(return_value, "symbol_count", (zend_long)stats.symbol_count);
    add_assoc_long(return_value, "query_count", (zend_long)stats.query_count);
    add_assoc_long(return_value, "dropped_queries", (zend_long)stats.dropped_queries);
    add_assoc_long(return_value, "http_count", (zend_long)stats.http_count);
    add_assoc_long(return_value, "dropped_http", (zend_long)stats.dropped_http);
    add_assoc_long(return_value, "error_count", (zend_long)stats.error_count);
    add_assoc_long(return_value, "dropped_errors", (zend_long)stats.dropped_errors);
    add_assoc_long(return_value, "redis_count", (zend_long)stats.redis_count);
    add_assoc_long(return_value, "dropped_redis", (zend_long)stats.dropped_redis);
}

PHP_FUNCTION(inspector_redis_commands)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_redis_count();
    array_init_size(return_value, (uint32_t)count);

    for (size_t i = 0; i < count; ++i) {
        inspector_redis_view_t r;
        if (!inspector_bridge_get_redis(i, &r)) {
            break;
        }

        zval item;
        array_init_size(&item, 19);
        add_assoc_string(&item, "client", inspector_redis_client_to_str(r.client));
        add_assoc_stringl(&item, "command", r.command ? r.command : "", r.command ? r.command_len : 0);
        add_assoc_stringl(&item, "key_pattern", r.key_pattern ? r.key_pattern : "", r.key_pattern ? r.key_pattern_len : 0);
        add_assoc_stringl(&item, "host", r.host ? r.host : "", r.host ? r.host_len : 0);
        add_assoc_long(&item, "db_index", (zend_long)r.db_index);
        add_assoc_long(&item, "key_count", (zend_long)r.key_count);
        add_assoc_long(&item, "batch_size", (zend_long)r.batch_size);
        add_assoc_long(&item, "start_ns", (zend_long)r.start_ns);
        add_assoc_long(&item, "duration_ns", (zend_long)r.duration_ns);
        add_assoc_long(&item, "fiber_id", (zend_long)r.fiber_id);
        add_assoc_stringl(&item, "origin_file", r.origin_file ? r.origin_file : "", r.origin_file ? r.origin_file_len : 0);
        add_assoc_long(&item, "origin_line", (zend_long)r.origin_line);
        add_assoc_stringl(&item, "origin_func", r.origin_func ? r.origin_func : "", r.origin_func ? r.origin_func_len : 0);
        add_assoc_bool(&item, "error", (r.flags & INSPECTOR_REDIS_FLAG_ERROR) != 0);
        add_assoc_bool(&item, "pipeline", (r.flags & INSPECTOR_REDIS_FLAG_PIPELINE) != 0);
        add_assoc_bool(&item, "hit", (r.flags & INSPECTOR_REDIS_FLAG_HIT) != 0);
        add_assoc_bool(&item, "miss", (r.flags & INSPECTOR_REDIS_FLAG_MISS) != 0);
        add_assoc_bool(&item, "read", (r.flags & INSPECTOR_REDIS_FLAG_READ) != 0);
        add_assoc_bool(&item, "write", (r.flags & INSPECTOR_REDIS_FLAG_WRITE) != 0);
        add_next_index_zval(return_value, &item);
    }
}

PHP_FUNCTION(inspector_errors)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_error_count();
    array_init_size(return_value, (uint32_t)count);

    for (size_t i = 0; i < count; ++i) {
        inspector_error_view_t e;
        if (!inspector_bridge_get_error(i, &e)) {
            break;
        }

        zval item;
        array_init_size(&item, 17);
        add_assoc_string(&item, "kind", inspector_error_kind_to_str(e.kind));
        add_assoc_string(&item, "severity", inspector_error_severity_to_str(e.severity));
        add_assoc_stringl(&item, "type", e.type_name ? e.type_name : "", e.type_name ? e.type_name_len : 0);
        add_assoc_stringl(&item, "message", e.message ? e.message : "", e.message ? e.message_len : 0);
        add_assoc_long(&item, "code", (zend_long)e.code);
        add_assoc_stringl(&item, "file", e.file ? e.file : "", e.file ? e.file_len : 0);
        add_assoc_long(&item, "line", (zend_long)e.line);
        add_assoc_stringl(&item, "origin_file", e.origin_file ? e.origin_file : "", e.origin_file ? e.origin_file_len : 0);
        add_assoc_long(&item, "origin_line", (zend_long)e.origin_line);
        add_assoc_stringl(&item, "origin_func", e.origin_func ? e.origin_func : "", e.origin_func ? e.origin_func_len : 0);
        add_assoc_stringl(&item, "stack_trace", e.stack_trace ? e.stack_trace : "", e.stack_trace ? e.stack_trace_len : 0);
        add_assoc_long(&item, "timestamp_ns", (zend_long)e.timestamp_ns);
        add_assoc_long(&item, "fiber_id", (zend_long)e.fiber_id);
        add_assoc_long(&item, "rethrow_count", (zend_long)e.rethrow_count);
        add_assoc_bool(&item, "uncaught", (e.flags & INSPECTOR_ERROR_FLAG_UNCAUGHT) != 0);
        add_assoc_bool(&item, "suppressed", (e.flags & INSPECTOR_ERROR_FLAG_SUPPRESSED) != 0);
        add_assoc_bool(&item, "in_vendor", (e.flags & INSPECTOR_ERROR_FLAG_IN_VENDOR) != 0);
        add_next_index_zval(return_value, &item);
    }
}

PHP_FUNCTION(inspector_http_requests)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_http_count();
    array_init_size(return_value, (uint32_t)count);

    for (size_t i = 0; i < count; ++i) {
        inspector_http_view_t h;
        if (!inspector_bridge_get_http(i, &h)) {
            break;
        }

        zval item;
        array_init_size(&item, 22);
        add_assoc_string(&item, "method", h.method ? h.method : "");
        add_assoc_string(&item, "host", h.host ? h.host : "");
        add_assoc_string(&item, "path", h.path ? h.path : "");
        add_assoc_long(&item, "status_code", (zend_long)h.status_code);
        add_assoc_long(&item, "curl_errno", (zend_long)h.curl_errno);
        add_assoc_long(&item, "redirect_count", (zend_long)h.redirect_count);
        add_assoc_long(&item, "start_ns", (zend_long)h.start_ns);
        add_assoc_long(&item, "duration_ns", (zend_long)h.duration_ns);
        add_assoc_long(&item, "dns_ns", (zend_long)h.dns_ns);
        add_assoc_long(&item, "connect_ns", (zend_long)h.connect_ns);
        add_assoc_long(&item, "tls_ns", (zend_long)h.tls_ns);
        add_assoc_long(&item, "ttfb_ns", (zend_long)h.ttfb_ns);
        add_assoc_long(&item, "download_ns", (zend_long)h.download_ns);
        add_assoc_long(&item, "upload_bytes", (zend_long)h.upload_bytes);
        add_assoc_long(&item, "download_bytes", (zend_long)h.download_bytes);
        add_assoc_string(&item, "origin_file", h.origin_file ? h.origin_file : "");
        add_assoc_long(&item, "origin_line", (zend_long)h.origin_line);
        add_assoc_string(&item, "origin_func", h.origin_func ? h.origin_func : "");
        add_assoc_bool(&item, "error", (h.flags & 1U) != 0);
        add_assoc_bool(&item, "handle_reused", (h.flags & 2U) != 0);
        add_assoc_bool(&item, "connection_reused", (h.flags & 4U) != 0);
        add_assoc_bool(&item, "async", (h.flags & 8U) != 0);
        {
            char csid_buf[17];
            const size_t csid_len =
                inspector_bridge_format_span_id(h.child_span_id, csid_buf, sizeof(csid_buf));
            add_assoc_stringl(&item, "child_span_id", csid_buf, csid_len);
        }
        add_next_index_zval(return_value, &item);
    }
}

PHP_FUNCTION(inspector_queries)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_query_count();
    array_init_size(return_value, (uint32_t)count);

    for (size_t i = 0; i < count; ++i) {
        inspector_query_view_t q;
        if (!inspector_bridge_get_query(i, &q)) {
            break;
        }

        zval item;
        array_init_size(&item, 9);
        add_assoc_string(&item, "driver", inspector_query_driver_to_str(q.flags));
        add_assoc_string(&item, "op", inspector_query_op_to_str(q.op));
        add_assoc_string(&item, "sql", q.sql ? q.sql : "");
        add_assoc_string(&item, "origin_file", q.origin_file ? q.origin_file : "");
        add_assoc_long(&item, "origin_line", (zend_long)q.origin_line);
        add_assoc_string(&item, "origin_func", q.origin_func ? q.origin_func : "");
        add_assoc_long(&item, "start_ns", (zend_long)q.start_ns);
        add_assoc_long(&item, "duration_ns", (zend_long)q.duration_ns);
        add_assoc_bool(&item, "error", (q.flags & INSPECTOR_QUERY_FLAG_ERROR) != 0);
        add_next_index_zval(return_value, &item);
    }
}

PHP_FUNCTION(inspector_events)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_event_count();
    array_init_size(return_value, (uint32_t)count);
    if (count == 0) {
        return;
    }

    /* Share key and repeated symbol/type zend_strings across all exported event
     * arrays so large deep traces (~131k events) stay compact under PHP memory_limit. */
    zend_string *k_type = zend_string_init("type", sizeof("type") - 1, 0);
    zend_string *k_name = zend_string_init("name", sizeof("name") - 1, 0);
    zend_string *k_filename = zend_string_init("filename", sizeof("filename") - 1, 0);
    zend_string *k_line = zend_string_init("line", sizeof("line") - 1, 0);
    zend_string *k_symbol_id = zend_string_init("symbol_id", sizeof("symbol_id") - 1, 0);
    zend_string *k_depth = zend_string_init("depth", sizeof("depth") - 1, 0);
    zend_string *k_flags = zend_string_init("flags", sizeof("flags") - 1, 0);
    zend_string *k_ts = zend_string_init("timestamp_ns", sizeof("timestamp_ns") - 1, 0);
    zend_string *k_mem = zend_string_init("memory_bytes", sizeof("memory_bytes") - 1, 0);

    zend_string *type_strs[8];
    for (uint8_t t = 0; t < 8; ++t) {
        const char *ts = inspector_event_type_to_str(t);
        type_strs[t] = zend_string_init(ts, strlen(ts), 0);
    }

    inspector_stats_t st;
    inspector_bridge_get_stats(&st);
    const size_t sym_cap = (size_t)st.symbol_count + 1;
    zend_string **sym_names = (zend_string **)ecalloc(sym_cap, sizeof(zend_string *));
    zend_string **sym_files = (zend_string **)ecalloc(sym_cap, sizeof(zend_string *));

    for (size_t i = 0; i < count; ++i) {
        inspector_event_view_t ev;
        if (!inspector_bridge_get_event(i, &ev)) {
            break;
        }

        zval item;
        array_init_size(&item, ev.has_memory ? 9 : 8);
        HashTable *ht = Z_ARRVAL(item);

        zval zv;
        if (ev.type < 8) {
            ZVAL_STR_COPY(&zv, type_strs[ev.type]);
        } else {
            const char *ts = inspector_event_type_to_str(ev.type);
            ZVAL_STRING(&zv, ts);
        }
        zend_hash_add_new(ht, k_type, &zv);

        zend_string *name_zs = NULL;
        zend_string *file_zs = NULL;
        if (ev.symbol_id > 0 && ev.symbol_id < sym_cap && ev.name != NULL && ev.name[0] != '\0') {
            if (sym_names[ev.symbol_id] == NULL) {
                sym_names[ev.symbol_id] = zend_string_init(ev.name, strlen(ev.name), 0);
            }
            name_zs = sym_names[ev.symbol_id];
            if (ev.filename != NULL && ev.filename[0] != '\0') {
                if (sym_files[ev.symbol_id] == NULL) {
                    sym_files[ev.symbol_id] = zend_string_init(ev.filename, strlen(ev.filename), 0);
                }
                file_zs = sym_files[ev.symbol_id];
            }
        }

        if (name_zs != NULL) {
            ZVAL_STR_COPY(&zv, name_zs);
        } else if (ev.name != NULL && ev.name[0] != '\0') {
            ZVAL_STRING(&zv, ev.name);
        } else {
            ZVAL_EMPTY_STRING(&zv);
        }
        zend_hash_add_new(ht, k_name, &zv);

        if (file_zs != NULL) {
            ZVAL_STR_COPY(&zv, file_zs);
        } else if (ev.filename != NULL && ev.filename[0] != '\0') {
            ZVAL_STRING(&zv, ev.filename);
        } else {
            ZVAL_EMPTY_STRING(&zv);
        }
        zend_hash_add_new(ht, k_filename, &zv);

        ZVAL_LONG(&zv, (zend_long)ev.line);
        zend_hash_add_new(ht, k_line, &zv);

        ZVAL_LONG(&zv, (zend_long)ev.symbol_id);
        zend_hash_add_new(ht, k_symbol_id, &zv);

        ZVAL_LONG(&zv, (zend_long)ev.depth);
        zend_hash_add_new(ht, k_depth, &zv);

        ZVAL_LONG(&zv, (zend_long)ev.flags);
        zend_hash_add_new(ht, k_flags, &zv);

        ZVAL_LONG(&zv, (zend_long)ev.timestamp_ns);
        zend_hash_add_new(ht, k_ts, &zv);

        if (ev.has_memory) {
            ZVAL_LONG(&zv, (zend_long)ev.memory_bytes);
            zend_hash_add_new(ht, k_mem, &zv);
        }

        add_next_index_zval(return_value, &item);
    }

    for (size_t s = 0; s < sym_cap; ++s) {
        if (sym_names[s] != NULL) {
            zend_string_release(sym_names[s]);
        }
        if (sym_files[s] != NULL) {
            zend_string_release(sym_files[s]);
        }
    }
    efree(sym_names);
    efree(sym_files);
    for (uint8_t t = 0; t < 8; ++t) {
        zend_string_release(type_strs[t]);
    }
    zend_string_release(k_type);
    zend_string_release(k_name);
    zend_string_release(k_filename);
    zend_string_release(k_line);
    zend_string_release(k_symbol_id);
    zend_string_release(k_depth);
    zend_string_release(k_flags);
    zend_string_release(k_ts);
    zend_string_release(k_mem);
}

PHP_MINIT_FUNCTION(inspector)
{
    REGISTER_INI_ENTRIES();

    uint32_t capacity = (INSPECTOR_G(buffer_capacity) > 0)
        ? (uint32_t)INSPECTOR_G(buffer_capacity)
        : 0;
    const bool mem_enabled = INSPECTOR_G(enabled) && INSPECTOR_G(memory_enabled) && is_zend_mm();

    if (!inspector_bridge_init(capacity, mem_enabled)) {
        zend_error(E_WARNING, "inspector: failed to allocate event buffer (%u events)", capacity);
        return FAILURE;
    }

    g_observer_registered = false;
    g_exception_hook_installed = false;
    g_error_cb_installed = false;
    if (INSPECTOR_G(enabled)) {
        const uint8_t mode = inspector_mode_from_str(INSPECTOR_G(mode));
        zend_observer_fcall_register(inspector_observer_init);
        if (mode != INSPECTOR_MODE_OBSERVER_ONLY) {
            zend_observer_fiber_switch_register(inspector_on_fiber_switch);
            zend_observer_fiber_destroy_register(inspector_on_fiber_destroy);
            zend_observer_error_register(inspector_on_php_error);
            g_orig_throw_exception_hook = zend_throw_exception_hook;
            zend_throw_exception_hook = inspector_on_throw_exception;
            g_exception_hook_installed = true;
            g_orig_error_cb = zend_error_cb;
            zend_error_cb = inspector_error_cb;
            g_error_cb_installed = true;
            inspector_install_curl_setopt_array_wrapper();
        }
        g_observer_registered = true;
    }

    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(inspector)
{
    inspector_uninstall_curl_setopt_array_wrapper();
    if (g_error_cb_installed) {
        if (zend_error_cb == inspector_error_cb) {
            zend_error_cb = g_orig_error_cb;
        }
        g_orig_error_cb = NULL;
        g_error_cb_installed = false;
    }
    if (g_exception_hook_installed) {
        if (zend_throw_exception_hook == inspector_on_throw_exception) {
            zend_throw_exception_hook = g_orig_throw_exception_hook;
        }
        g_orig_throw_exception_hook = NULL;
        g_exception_hook_installed = false;
    }
    inspector_free_mysqli_frame_buffers();
    inspector_free_redis_frame_buffer();
    inspector_bridge_shutdown();
    g_observer_registered = false;
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

static const char *inspector_sapi_or_cli_getenv(const char *name, size_t len, char **owned_out)
{
    *owned_out = NULL;
    char *sapi_val = sapi_getenv(name, len);
    if (sapi_val != NULL && sapi_val[0] != '\0') {
        *owned_out = sapi_val;
        return sapi_val;
    }
    if (sapi_val != NULL) {
        efree(sapi_val);
    }
    /* CLI SAPI has sapi_module.getenv == NULL, so fall back to process getenv()
     * strictly under CLI (never under FPM/Apache/cli-server to avoid cross-request leaks). */
    if (sapi_module.name != NULL && strcmp(sapi_module.name, "cli") == 0) {
        const char *env_val = getenv(name);
        if (env_val != NULL && env_val[0] != '\0') {
            return env_val;
        }
    }
    return NULL;
}

PHP_RINIT_FUNCTION(inspector)
{
#if defined(ZTS) && defined(COMPILE_DL_INSPECTOR)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif

    uint8_t mode = inspector_mode_from_str(INSPECTOR_G(mode));
    g_req_active = false;
    g_req_memory_enabled = false;
    g_curl_exec_depth = 0;
    g_curl_exec_fn = NULL;
    g_curl_multi_exec_depth = 0;
    g_curl_multi_exec_fn = NULL;
    g_curl_multi_cb_err_marked = false;
    g_curl_cb_depth = 0;
    g_next_mh_id = 1;
    g_next_mysqli_batch_id = 1;
    g_fatal_cand_count = 0;
    g_formatted_exception_idx = -1;
    inspector_clear_seen_curl_handles();
    inspector_clear_setopt_arr_snaps();
    inspector_clear_wrapped_setopt_arr_ex();
    inspector_clear_curl_hdr_state();
    inspector_clear_multi_pending();
    inspector_clear_multi_handles();
    inspector_clear_vendor_curl_cbs();
    inspector_clear_mysqli_direct_stack();
    inspector_clear_mysqli_prep_stack();
    inspector_clear_mysqli_next_res_stack();
    inspector_clear_mysqli_stmts();
    inspector_clear_mysqli_multi_batches();
    inspector_clear_seen_exceptions();
    inspector_clear_redis_conns();
    inspector_clear_redis_frames();

    /* Reconcile effective memory buffer per worker so FPM pool php_admin_value
     * overrides and USE_ZEND_ALLOC=0 stay consistent without thrashing allocations. */
    const bool want_mem_buf = INSPECTOR_G(enabled) && INSPECTOR_G(memory_enabled) && is_zend_mm();
    (void)inspector_bridge_set_memory_enabled(want_mem_buf);
    const bool mem_ready = want_mem_buf && inspector_bridge_is_memory_enabled();

    inspector_trigger_config_t tcfg;
    memset(&tcfg, 0, sizeof(tcfg));
    tcfg.mode = INSPECTOR_G(trigger_mode);
    tcfg.header_name = INSPECTOR_G(trigger_header);
    tcfg.query_param = INSPECTOR_G(trigger_query);
    tcfg.cookie_name = INSPECTOR_G(trigger_cookie);
    tcfg.token = INSPECTOR_G(trigger_token);
    tcfg.slow_ms = (INSPECTOR_G(trigger_slow_ms) > 0) ? (uint64_t)INSPECTOR_G(trigger_slow_ms) : 0;
    tcfg.memory_mb =
        (INSPECTOR_G(trigger_memory_mb) > 0) ? (uint64_t)INSPECTOR_G(trigger_memory_mb) : 0;
    tcfg.on_error = INSPECTOR_G(trigger_on_error);
    tcfg.on_n_plus_one = INSPECTOR_G(trigger_on_n_plus_one);
    tcfg.on_traceparent = INSPECTOR_G(trigger_on_traceparent);
    tcfg.sample_rate = INSPECTOR_G(sample_rate);
    tcfg.include_uris = INSPECTOR_G(include_uris);
    tcfg.exclude_uris = INSPECTOR_G(exclude_uris);

    char *env_uri = NULL;
    const char *req_uri = "";
    size_t req_uri_len = 0;

    char *env_hdr = NULL;
    char hdr_buf[512];
    const char *hdr_val = "";
    size_t hdr_val_len = 0;

    char *env_tp = NULL;
    char tp_buf[256];
    const char *tp_val = "";
    size_t tp_val_len = 0;

    char qry_buf[512];
    const char *qry_val = "";
    size_t qry_val_len = 0;

    char *env_cookie = NULL;
    char cki_buf[512];
    const char *cki_val = "";
    size_t cki_val_len = 0;

    if (INSPECTOR_G(enabled)) {
        const char *u = inspector_sapi_or_cli_getenv("REQUEST_URI", sizeof("REQUEST_URI") - 1, &env_uri);
        if (u != NULL) {
            req_uri = u;
            req_uri_len = strlen(u);
        } else if (SG(request_info).request_uri != NULL && SG(request_info).request_uri[0] != '\0') {
            req_uri = SG(request_info).request_uri;
            req_uri_len = strlen(req_uri);
        } else if (SG(request_info).path_translated != NULL && SG(request_info).path_translated[0] != '\0') {
            req_uri = SG(request_info).path_translated;
            req_uri_len = strlen(req_uri);
        }

        const bool is_cli_server =
            (sapi_module.register_server_variables != NULL &&
             sapi_module.name != NULL &&
             strcmp(sapi_module.name, "cli-server") == 0);
        zval tmp_srv;
        bool tmp_srv_loaded = false;
        ZVAL_UNDEF(&tmp_srv);

        if (tcfg.header_name != NULL && tcfg.header_name[0] != '\0') {
            char env_key[128];
            const size_t env_key_len =
                inspector_bridge_header_env_key(tcfg.header_name, env_key, sizeof(env_key));
            if (env_key_len > 0) {
                const char *h = inspector_sapi_or_cli_getenv(env_key, env_key_len, &env_hdr);
                if (h != NULL) {
                    hdr_val = h;
                    hdr_val_len = strlen(h);
                } else if (is_cli_server) {
                    /* php -S exposes request headers via register_server_variables rather than
                     * sapi_getenv. During RINIT, php_hash_environment() has not run input_filter_init()
                     * yet, so temporarily use php_default_input_filter to populate tmp_srv without
                     * touching ext/filter state. */
                    array_init(&tmp_srv);
                    unsigned int (*orig_input_filter)(int, const char *, char **, size_t, size_t *) =
                        sapi_module.input_filter;
                    sapi_module.input_filter = php_default_input_filter;
                    sapi_module.register_server_variables(&tmp_srv);
                    sapi_module.input_filter = orig_input_filter;
                    tmp_srv_loaded = true;
                    zval *hv = zend_hash_str_find(Z_ARRVAL(tmp_srv), env_key, env_key_len);
                    if (hv != NULL) {
                        ZVAL_DEREF(hv);
                        if (Z_TYPE_P(hv) == IS_STRING && Z_STRLEN_P(hv) > 0 &&
                            Z_STRLEN_P(hv) < sizeof(hdr_buf)) {
                            memcpy(hdr_buf, Z_STRVAL_P(hv), Z_STRLEN_P(hv));
                            hdr_buf[Z_STRLEN_P(hv)] = '\0';
                            hdr_val = hdr_buf;
                            hdr_val_len = Z_STRLEN_P(hv);
                        }
                    }
                }
            }
        }

        if (INSPECTOR_G(distributed_tracing)) {
            const char *tp = inspector_sapi_or_cli_getenv(
                "HTTP_TRACEPARENT", sizeof("HTTP_TRACEPARENT") - 1, &env_tp);
            if (tp != NULL) {
                tp_val = tp;
                tp_val_len = strlen(tp);
            } else if (is_cli_server) {
                if (!tmp_srv_loaded) {
                    array_init(&tmp_srv);
                    unsigned int (*orig_input_filter)(int, const char *, char **, size_t, size_t *) =
                        sapi_module.input_filter;
                    sapi_module.input_filter = php_default_input_filter;
                    sapi_module.register_server_variables(&tmp_srv);
                    sapi_module.input_filter = orig_input_filter;
                    tmp_srv_loaded = true;
                }
                zval *tv = zend_hash_str_find(
                    Z_ARRVAL(tmp_srv), "HTTP_TRACEPARENT", sizeof("HTTP_TRACEPARENT") - 1);
                if (tv != NULL) {
                    ZVAL_DEREF(tv);
                    if (Z_TYPE_P(tv) == IS_STRING && Z_STRLEN_P(tv) > 0 &&
                        Z_STRLEN_P(tv) < sizeof(tp_buf)) {
                        memcpy(tp_buf, Z_STRVAL_P(tv), Z_STRLEN_P(tv));
                        tp_buf[Z_STRLEN_P(tv)] = '\0';
                        tp_val = tp_buf;
                        tp_val_len = Z_STRLEN_P(tv);
                    }
                }
            }
        }

        if (tmp_srv_loaded) {
            zval_ptr_dtor(&tmp_srv);
        }

        if (tcfg.query_param != NULL && tcfg.query_param[0] != '\0') {
            if (SG(request_info).query_string != NULL && SG(request_info).query_string[0] != '\0') {
                qry_val_len = inspector_bridge_extract_query_param_raw(
                    SG(request_info).query_string,
                    strlen(SG(request_info).query_string),
                    tcfg.query_param,
                    qry_buf,
                    sizeof(qry_buf));
            } else if (req_uri_len > 0) {
                qry_val_len = inspector_bridge_extract_query_param_uri(
                    req_uri, req_uri_len, tcfg.query_param, qry_buf, sizeof(qry_buf));
            }
            if (qry_val_len > 0) {
                qry_val = qry_buf;
            }
        }

        if (tcfg.cookie_name != NULL && tcfg.cookie_name[0] != '\0') {
            const char *ck_src = NULL;
            size_t ck_len = 0;
            if (SG(request_info).cookie_data != NULL && SG(request_info).cookie_data[0] != '\0') {
                ck_src = SG(request_info).cookie_data;
                ck_len = strlen(ck_src);
            } else {
                const char *ck = inspector_sapi_or_cli_getenv("HTTP_COOKIE", sizeof("HTTP_COOKIE") - 1, &env_cookie);
                if (ck != NULL) {
                    ck_src = ck;
                    ck_len = strlen(ck);
                }
            }
            if (ck_src != NULL && ck_len > 0) {
                cki_val_len = inspector_bridge_extract_cookie_value(
                    ck_src, ck_len, tcfg.cookie_name, cki_buf, sizeof(cki_buf));
                if (cki_val_len > 0) {
                    cki_val = cki_buf;
                }
            }
        }
    }

    const char *svc_name = INSPECTOR_G(service_name) ? INSPECTOR_G(service_name) : "";
    const int64_t start_mem = mem_ready ? (int64_t)zend_memory_usage(0) : 0;
    g_req_active = inspector_bridge_request_begin_triggered(INSPECTOR_G(enabled),
                                                            mode,
                                                            start_mem,
                                                            &tcfg,
                                                            req_uri,
                                                            req_uri_len,
                                                            hdr_val,
                                                            hdr_val_len,
                                                            qry_val,
                                                            qry_val_len,
                                                            cki_val,
                                                            cki_val_len,
                                                            INSPECTOR_G(distributed_tracing),
                                                            tp_val,
                                                            tp_val_len,
                                                            svc_name,
                                                            strlen(svc_name));
    g_req_memory_enabled = g_req_active && mem_ready;

    if (env_uri != NULL) efree(env_uri);
    if (env_hdr != NULL) efree(env_hdr);
    if (env_tp != NULL) efree(env_tp);
    if (env_cookie != NULL) efree(env_cookie);

    if (g_req_active) {
        zend_hash_init(&g_seen_curl_handles, 16, NULL, NULL, 0);
        g_seen_curl_handles_init = true;
        if (INSPECTOR_G(distributed_tracing) && INSPECTOR_G(propagate_traceparent)) {
            inspector_install_curl_setopt_array_wrapper();
            zend_hash_init(&g_curl_hdr_state, 16, NULL, inspector_curl_hdr_state_dtor, 0);
            g_curl_hdr_state_init = true;
        }
        zend_hash_init(&g_multi_pending, 16, NULL, inspector_multi_pending_dtor, 0);
        g_multi_pending_init = true;
        zend_hash_init(&g_multi_handles, 16, NULL, inspector_multi_handle_dtor, 0);
        g_multi_handles_init = true;
        zend_hash_init(&g_vendor_curl_cbs, 8, NULL, NULL, 0);
        g_vendor_curl_cbs_init = true;
        zend_hash_init(&g_mysqli_stmts, 16, NULL, ZVAL_PTR_DTOR, 0);
        g_mysqli_stmts_init = true;
        zend_hash_init(&g_mysqli_multi_batches, 8, NULL, NULL, 0);
        g_mysqli_multi_batches_init = true;
        zend_hash_init(&g_seen_exceptions, 16, NULL, NULL, 0);
        g_seen_exceptions_init = true;
        zend_hash_init(&g_redis_conns, 8, NULL, inspector_redis_conn_dtor, 0);
        g_redis_conns_init = true;
    }

    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(inspector)
{
    if (!g_req_active) {
        g_req_memory_enabled = false;
        return SUCCESS;
    }
    if (EG(exception) != NULL && g_seen_exceptions_init &&
        !inspector_is_exit_exception(EG(exception))) {
        const zend_ulong wkey = zend_object_to_weakref_key(EG(exception));
        zval *existing = zend_hash_index_find(&g_seen_exceptions, wkey);
        if (existing != NULL && Z_TYPE_P(existing) == IS_LONG && Z_LVAL_P(existing) >= 0) {
            inspector_bridge_mark_error_uncaught((uint32_t)Z_LVAL_P(existing));
        }
    }
    inspector_clear_seen_exceptions();
    inspector_clear_redis_conns();
    inspector_clear_redis_frames();
    g_fatal_cand_count = 0;
    g_formatted_exception_idx = -1;
    const bool req_mem = g_req_memory_enabled;
    g_req_active = false;
    g_req_memory_enabled = false;
    g_curl_exec_depth = 0;
    g_curl_exec_fn = NULL;
    g_curl_multi_exec_depth = 0;
    g_curl_multi_exec_fn = NULL;
    g_curl_multi_cb_err_marked = false;
    g_curl_cb_depth = 0;
    inspector_clear_mysqli_direct_stack();
    inspector_clear_mysqli_prep_stack();
    inspector_clear_mysqli_next_res_stack();
    inspector_clear_mysqli_stmts();
    inspector_clear_mysqli_multi_batches();
    inspector_clear_multi_pending();
    inspector_clear_multi_handles();
    inspector_clear_vendor_curl_cbs();
    inspector_clear_setopt_arr_snaps();
    inspector_clear_wrapped_setopt_arr_ex();
    inspector_clear_curl_hdr_state();
    inspector_clear_seen_curl_handles();
    char *env_uri = sapi_getenv("REQUEST_URI", sizeof("REQUEST_URI") - 1);
    char *env_method = NULL;

    inspector_request_meta_t meta;
    if (SG(request_info).request_method != NULL && SG(request_info).request_method[0] != '\0') {
        meta.method = SG(request_info).request_method;
    } else {
        env_method = sapi_getenv("REQUEST_METHOD", sizeof("REQUEST_METHOD") - 1);
        meta.method = (env_method != NULL && env_method[0] != '\0') ? env_method : "CLI";
    }

    if (env_uri != NULL && env_uri[0] != '\0') {
        meta.uri = env_uri;
    } else if (SG(request_info).request_uri != NULL && SG(request_info).request_uri[0] != '\0') {
        meta.uri = SG(request_info).request_uri;
    } else if (SG(request_info).path_translated != NULL) {
        meta.uri = SG(request_info).path_translated;
    } else {
        meta.uri = "";
    }

    meta.trace_dir = INSPECTOR_G(trace_dir);
    meta.socket_path = INSPECTOR_G(socket);
    meta.peak_memory_bytes = (uint64_t)zend_memory_peak_usage(1);
    meta.end_memory_bytes = req_mem ? (int64_t)zend_memory_usage(0) : 0;
    meta.socket_timeout_ms = (int)INSPECTOR_G(socket_timeout_ms);

    inspector_bridge_request_end(&meta);

    if (env_uri != NULL) {
        efree(env_uri);
    }
    if (env_method != NULL) {
        efree(env_method);
    }
    return SUCCESS;
}

PHP_MINFO_FUNCTION(inspector)
{
    inspector_stats_t stats;
    char event_size_buf[32];

    inspector_bridge_get_stats(&stats);
    snprintf(event_size_buf, sizeof(event_size_buf), "%u bytes", stats.event_size);

    php_info_print_table_start();
    php_info_print_table_row(2, "inspector support", "enabled");
    php_info_print_table_row(2, "inspector version", PHP_INSPECTOR_VERSION);
    php_info_print_table_row(2, "event struct size", event_size_buf);
    php_info_print_table_row(2, "observer registered", g_observer_registered ? "yes" : "no");
    php_info_print_table_end();

    DISPLAY_INI_ENTRIES();
}

zend_module_entry inspector_module_entry = {
    STANDARD_MODULE_HEADER,
    "inspector",
    ext_functions,
    PHP_MINIT(inspector),
    PHP_MSHUTDOWN(inspector),
    PHP_RINIT(inspector),
    PHP_RSHUTDOWN(inspector),
    PHP_MINFO(inspector),
    PHP_INSPECTOR_VERSION,
    PHP_MODULE_GLOBALS(inspector),
    PHP_GINIT(inspector),
    NULL,
    NULL,
    STANDARD_MODULE_PROPERTIES_EX
};

#ifdef COMPILE_DL_INSPECTOR
#ifdef ZTS
ZEND_TSRMLS_CACHE_DEFINE()
#endif
ZEND_GET_MODULE(inspector)
#endif
