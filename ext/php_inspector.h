#ifndef PHP_INSPECTOR_H
#define PHP_INSPECTOR_H

extern zend_module_entry inspector_module_entry;
#define phpext_inspector_ptr &inspector_module_entry

#define PHP_INSPECTOR_VERSION "0.3.1"

#if defined(ZTS) && defined(COMPILE_DL_INSPECTOR)
ZEND_TSRMLS_CACHE_EXTERN()
#endif

ZEND_BEGIN_MODULE_GLOBALS(inspector)
    bool enabled;
    bool memory_enabled;
    char *mode;
    char *socket;
    char *trace_dir;
    zend_long buffer_capacity;
    zend_long socket_timeout_ms;
    char *trigger_mode;
    char *trigger_header;
    char *trigger_query;
    char *trigger_cookie;
    char *trigger_token;
    zend_long trigger_slow_ms;
    zend_long trigger_memory_mb;
    bool trigger_on_error;
    bool trigger_on_n_plus_one;
    bool trigger_on_traceparent;
    char *sample_rate;
    char *include_uris;
    char *exclude_uris;
    bool distributed_tracing;
    char *service_name;
    bool propagate_traceparent;
    char *propagate_hosts;
ZEND_END_MODULE_GLOBALS(inspector)

ZEND_EXTERN_MODULE_GLOBALS(inspector)

#define INSPECTOR_G(v) ZEND_MODULE_GLOBALS_ACCESSOR(inspector, v)

#endif /* PHP_INSPECTOR_H */
