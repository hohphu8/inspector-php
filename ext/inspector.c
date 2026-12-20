#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "SAPI.h"
#include "ext/standard/info.h"
#include "Zend/zend_observer.h"
#include "php_inspector.h"
#include "inspector_arginfo.h"
#include "inspector_bridge.h"

#include <limits.h>
#include <string.h>

ZEND_DECLARE_MODULE_GLOBALS(inspector)

static bool g_observer_registered = false;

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

static void inspector_on_fcall_begin(zend_execute_data *ex)
{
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

static void inspector_on_fcall_end(zend_execute_data *ex, zval *retval)
{
    const uint8_t extra_flags = (EG(exception) != NULL)
        ? INSPECTOR_FLAG_UNWOUND
        : INSPECTOR_FLAG_NONE;

    inspector_bridge_func_end((uintptr_t)ex, extra_flags);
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
    inspector_bridge_fiber_switch((uintptr_t)from, (uintptr_t)to);
}

static void inspector_on_fiber_destroy(zend_fiber_context *destroying)
{
    inspector_bridge_fiber_destroy((uintptr_t)destroying);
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

static bool inspector_extract_first_string_arg(zend_execute_data *ex,
                                             const char **out_str,
                                             size_t *out_len)
{
    if (ZEND_CALL_NUM_ARGS(ex) < 1) {
        return false;
    }
    zval *arg = ZEND_CALL_ARG(ex, 1);
    ZVAL_DEREF(arg);
    if (Z_TYPE_P(arg) != IS_STRING) {
        return false;
    }
    *out_str = Z_STRVAL_P(arg);
    *out_len = Z_STRLEN_P(arg);
    return true;
}

static void inspector_on_pdo_prepare_begin(zend_execute_data *ex)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_on_fcall_begin(ex);
    }
    const char *sql = NULL;
    size_t sql_len = 0;
    if (inspector_extract_first_string_arg(ex, &sql, &sql_len)) {
        inspector_bridge_pdo_prepare_begin((uintptr_t)ex, sql, sql_len);
    }
}

static void inspector_on_pdo_prepare_end(zend_execute_data *ex, zval *retval)
{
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
                                     func_len);
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_on_fcall_end(ex, retval);
    }
}

static void inspector_pdo_direct_begin(zend_execute_data *ex, uint8_t op)
{
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_on_fcall_begin(ex);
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
                                     func_len);
}

static void inspector_pdo_query_end_common(zend_execute_data *ex, zval *retval)
{
    bool is_error = (EG(exception) != NULL);
    if (!is_error && retval != NULL) {
        zval *rv = retval;
        ZVAL_DEREF(rv);
        if (Z_TYPE_P(rv) == IS_FALSE) {
            is_error = true;
        }
    }
    inspector_bridge_pdo_query_end((uintptr_t)ex, is_error);
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_on_fcall_end(ex, retval);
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
    if (inspector_mode_from_str(INSPECTOR_G(mode)) == INSPECTOR_MODE_DEEP) {
        inspector_on_fcall_begin(ex);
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
                                     func_len);

    if (Z_TYPE(rv) != IS_UNDEF) {
        zval_ptr_dtor(&rv);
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
        }
    }

    if (mode == INSPECTOR_MODE_ALWAYS_ON) {
        if (func->type == ZEND_INTERNAL_FUNCTION) {
            return handlers;
        }
        if (ZEND_USER_CODE(func->type) && inspector_is_vendor_file(func->op_array.filename)) {
            return handlers;
        }
    }

    handlers.begin = inspector_on_fcall_begin;
    handlers.end = inspector_on_fcall_end;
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

PHP_INI_BEGIN()
    STD_PHP_INI_BOOLEAN("inspector.enabled", "0", PHP_INI_SYSTEM,
        OnUpdateBool, enabled, zend_inspector_globals, inspector_globals)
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
PHP_INI_END()

static PHP_GINIT_FUNCTION(inspector)
{
#if defined(COMPILE_DL_INSPECTOR) && defined(ZTS)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif
    inspector_globals->enabled = false;
    inspector_globals->mode = NULL;
    inspector_globals->socket = NULL;
    inspector_globals->trace_dir = NULL;
    inspector_globals->buffer_capacity = 65536;
    inspector_globals->socket_timeout_ms = 10;
}

PHP_FUNCTION(inspector_status)
{
    ZEND_PARSE_PARAMETERS_NONE();

    inspector_stats_t stats;
    inspector_bridge_get_stats(&stats);

    array_init(return_value);
    add_assoc_bool(return_value, "enabled", INSPECTOR_G(enabled));
    add_assoc_bool(return_value, "active", stats.active);
    add_assoc_bool(return_value, "incomplete", stats.incomplete);
    add_assoc_bool(return_value, "observer_registered", g_observer_registered);
    add_assoc_string(return_value, "mode", inspector_mode_to_str(stats.mode));
    add_assoc_string(return_value, "socket", INSPECTOR_G(socket) ? INSPECTOR_G(socket) : "");
    add_assoc_string(return_value, "trace_dir", INSPECTOR_G(trace_dir) ? INSPECTOR_G(trace_dir) : "");
    add_assoc_long(return_value, "pid", (zend_long)stats.pid);
    add_assoc_long(return_value, "buffer_capacity", (zend_long)stats.buffer_capacity);
    add_assoc_long(return_value, "event_size", (zend_long)stats.event_size);
    add_assoc_long(return_value, "request_count", (zend_long)stats.request_count);
    add_assoc_long(return_value, "event_count", (zend_long)stats.event_count);
    add_assoc_long(return_value, "dropped_count", (zend_long)stats.dropped_count);
    add_assoc_long(return_value, "symbol_count", (zend_long)stats.symbol_count);
    add_assoc_long(return_value, "query_count", (zend_long)stats.query_count);
    add_assoc_long(return_value, "dropped_queries", (zend_long)stats.dropped_queries);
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
        array_init_size(&item, 8);
        add_assoc_string(&item, "op", inspector_query_op_to_str(q.op));
        add_assoc_string(&item, "sql", q.sql ? q.sql : "");
        add_assoc_string(&item, "origin_file", q.origin_file ? q.origin_file : "");
        add_assoc_long(&item, "origin_line", (zend_long)q.origin_line);
        add_assoc_string(&item, "origin_func", q.origin_func ? q.origin_func : "");
        add_assoc_long(&item, "start_ns", (zend_long)q.start_ns);
        add_assoc_long(&item, "duration_ns", (zend_long)q.duration_ns);
        add_assoc_bool(&item, "error", (q.flags & 1U) != 0);
        add_next_index_zval(return_value, &item);
    }
}

PHP_FUNCTION(inspector_events)
{
    ZEND_PARSE_PARAMETERS_NONE();

    const size_t count = inspector_bridge_event_count();
    array_init_size(return_value, (uint32_t)count);

    for (size_t i = 0; i < count; ++i) {
        inspector_event_view_t ev;
        if (!inspector_bridge_get_event(i, &ev)) {
            break;
        }

        zval item;
        array_init_size(&item, 8);
        add_assoc_string(&item, "type", inspector_event_type_to_str(ev.type));
        add_assoc_string(&item, "name", ev.name ? ev.name : "");
        add_assoc_string(&item, "filename", ev.filename ? ev.filename : "");
        add_assoc_long(&item, "line", (zend_long)ev.line);
        add_assoc_long(&item, "symbol_id", (zend_long)ev.symbol_id);
        add_assoc_long(&item, "depth", (zend_long)ev.depth);
        add_assoc_long(&item, "flags", (zend_long)ev.flags);
        add_assoc_long(&item, "timestamp_ns", (zend_long)ev.timestamp_ns);
        add_next_index_zval(return_value, &item);
    }
}

PHP_MINIT_FUNCTION(inspector)
{
    REGISTER_INI_ENTRIES();

    uint32_t capacity = (INSPECTOR_G(buffer_capacity) > 0)
        ? (uint32_t)INSPECTOR_G(buffer_capacity)
        : 0;

    if (!inspector_bridge_init(capacity)) {
        zend_error(E_WARNING, "inspector: failed to allocate event buffer (%u events)", capacity);
        return FAILURE;
    }

    g_observer_registered = false;
    if (INSPECTOR_G(enabled)) {
        const uint8_t mode = inspector_mode_from_str(INSPECTOR_G(mode));
        zend_observer_fcall_register(inspector_observer_init);
        if (mode != INSPECTOR_MODE_OBSERVER_ONLY) {
            zend_observer_fiber_switch_register(inspector_on_fiber_switch);
            zend_observer_fiber_destroy_register(inspector_on_fiber_destroy);
        }
        g_observer_registered = true;
    }

    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(inspector)
{
    inspector_bridge_shutdown();
    g_observer_registered = false;
    UNREGISTER_INI_ENTRIES();
    return SUCCESS;
}

PHP_RINIT_FUNCTION(inspector)
{
#if defined(ZTS) && defined(COMPILE_DL_INSPECTOR)
    ZEND_TSRMLS_CACHE_UPDATE();
#endif

    uint8_t mode = inspector_mode_from_str(INSPECTOR_G(mode));
    inspector_bridge_request_begin(INSPECTOR_G(enabled), mode);
    return SUCCESS;
}

PHP_RSHUTDOWN_FUNCTION(inspector)
{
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
