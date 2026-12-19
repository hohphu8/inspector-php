#ifdef HAVE_CONFIG_H
#include "config.h"
#endif

#include "php.h"
#include "ext/standard/info.h"
#include "php_inspector.h"
#include "inspector_arginfo.h"
#include "inspector_bridge.h"

#include <limits.h>

ZEND_DECLARE_MODULE_GLOBALS(inspector)

static PHP_INI_MH(OnUpdateBufferCapacity)
{
    zend_long val = zend_ini_parse_quantity_warn(new_value, entry->name);
    if (val < 0 || val > UINT32_MAX) {
        return FAILURE;
    }
    INSPECTOR_G(buffer_capacity) = val;
    return SUCCESS;
}

PHP_INI_BEGIN()
    STD_PHP_INI_BOOLEAN("inspector.enabled", "0", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateBool, enabled, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.mode", "always_on", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, mode, zend_inspector_globals, inspector_globals)
    STD_PHP_INI_ENTRY("inspector.socket", "/tmp/php-inspector.sock", PHP_INI_SYSTEM | PHP_INI_PERDIR,
        OnUpdateString, socket, zend_inspector_globals, inspector_globals)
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
    inspector_globals->buffer_capacity = 65536;
}

PHP_FUNCTION(inspector_status)
{
    ZEND_PARSE_PARAMETERS_NONE();

    inspector_stats_t stats;
    inspector_bridge_get_stats(&stats);

    array_init(return_value);
    add_assoc_bool(return_value, "enabled", INSPECTOR_G(enabled));
    add_assoc_bool(return_value, "active", stats.active);
    add_assoc_string(return_value, "mode", inspector_mode_to_str(stats.mode));
    add_assoc_string(return_value, "socket", INSPECTOR_G(socket) ? INSPECTOR_G(socket) : "");
    add_assoc_long(return_value, "buffer_capacity", (zend_long)stats.buffer_capacity);
    add_assoc_long(return_value, "event_size", (zend_long)stats.event_size);
    add_assoc_long(return_value, "request_count", (zend_long)stats.request_count);
    add_assoc_long(return_value, "event_count", (zend_long)stats.event_count);
    add_assoc_long(return_value, "dropped_count", (zend_long)stats.dropped_count);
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

    return SUCCESS;
}

PHP_MSHUTDOWN_FUNCTION(inspector)
{
    inspector_bridge_shutdown();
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
    inspector_bridge_request_end();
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
