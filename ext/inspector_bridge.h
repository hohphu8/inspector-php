#ifndef INSPECTOR_BRIDGE_H
#define INSPECTOR_BRIDGE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

enum {
    INSPECTOR_MODE_ALWAYS_ON = 0,
    INSPECTOR_MODE_DEEP = 1,
    INSPECTOR_MODE_OBSERVER_ONLY = 2,
};

enum {
    INSPECTOR_FLAG_NONE = 0,
    INSPECTOR_FLAG_INTERNAL = 1U << 0,
    INSPECTOR_FLAG_UNWOUND = 1U << 1,
    INSPECTOR_FLAG_TRUNCATED = 1U << 2,
};

enum {
    INSPECTOR_QUERY_OP_QUERY = 0,
    INSPECTOR_QUERY_OP_EXEC = 1,
    INSPECTOR_QUERY_OP_EXECUTE = 2,
    INSPECTOR_QUERY_OP_PREPARE = 3,
    INSPECTOR_QUERY_OP_REAL_QUERY = 4,
    INSPECTOR_QUERY_OP_EXECUTE_QUERY = 5,
    INSPECTOR_QUERY_OP_MULTI_QUERY = 6,
};

enum {
    INSPECTOR_QUERY_FLAG_NONE = 0,
    INSPECTOR_QUERY_FLAG_ERROR = 1U << 0,
    INSPECTOR_QUERY_FLAG_MYSQLI = 1U << 1,
};

enum {
    INSPECTOR_ERROR_KIND_EXCEPTION = 0,
    INSPECTOR_ERROR_KIND_PHP_ERROR = 1,
};

enum {
    INSPECTOR_ERROR_SEV_NOTICE = 0,
    INSPECTOR_ERROR_SEV_DEPRECATION = 1,
    INSPECTOR_ERROR_SEV_WARNING = 2,
    INSPECTOR_ERROR_SEV_ERROR = 3,
    INSPECTOR_ERROR_SEV_FATAL = 4,
};

enum {
    INSPECTOR_ERROR_FLAG_NONE = 0,
    INSPECTOR_ERROR_FLAG_UNCAUGHT = 1U << 0,
    INSPECTOR_ERROR_FLAG_SUPPRESSED = 1U << 1,
    INSPECTOR_ERROR_FLAG_RETHROWN = 1U << 2,
    INSPECTOR_ERROR_FLAG_IN_VENDOR = 1U << 3,
};

enum {
    INSPECTOR_REDIS_CLIENT_PHPREDIS = 0,
    INSPECTOR_REDIS_CLIENT_PREDIS = 1,
    INSPECTOR_REDIS_CLIENT_UNKNOWN = 2,
};

enum {
    INSPECTOR_REDIS_FLAG_NONE = 0,
    INSPECTOR_REDIS_FLAG_ERROR = 1U << 0,
    INSPECTOR_REDIS_FLAG_PIPELINE = 1U << 1,
    INSPECTOR_REDIS_FLAG_MISS = 1U << 2,
    INSPECTOR_REDIS_FLAG_HIT = 1U << 3,
    INSPECTOR_REDIS_FLAG_WRITE = 1U << 4,
    INSPECTOR_REDIS_FLAG_READ = 1U << 5,
    INSPECTOR_REDIS_FLAG_BATCH = 1U << 6,
};

enum {
    INSPECTOR_TRIGGER_MODE_AUTO = 0,
    INSPECTOR_TRIGGER_MODE_ALWAYS = 1,
    INSPECTOR_TRIGGER_MODE_CONDITIONAL = 2,
    INSPECTOR_TRIGGER_MODE_ON_DEMAND = 3,
};

enum {
    INSPECTOR_TRIGGER_REASON_NONE = 0,
    INSPECTOR_TRIGGER_REASON_MANUAL = 1U << 0,
    INSPECTOR_TRIGGER_REASON_SLOW = 1U << 1,
    INSPECTOR_TRIGGER_REASON_ERROR = 1U << 2,
    INSPECTOR_TRIGGER_REASON_MEMORY = 1U << 3,
    INSPECTOR_TRIGGER_REASON_N_PLUS_ONE = 1U << 4,
    INSPECTOR_TRIGGER_REASON_SAMPLED = 1U << 5,
    INSPECTOR_TRIGGER_REASON_PROPAGATED = 1U << 6,
};

typedef struct inspector_trigger_config_t {
    const char *mode;
    const char *header_name;
    const char *query_param;
    const char *cookie_name;
    const char *token;
    uint64_t slow_ms;
    uint64_t memory_mb;
    bool on_error;
    bool on_n_plus_one;
    bool on_traceparent;
    const char *sample_rate;
    const char *include_uris;
    const char *exclude_uris;
} inspector_trigger_config_t;

typedef struct inspector_stats_t {
    uint64_t request_count;
    uint64_t last_request_duration_ns;
    uint64_t event_count;
    uint64_t dropped_count;
    uint64_t symbol_count;
    uint64_t query_count;
    uint64_t dropped_queries;
    uint64_t http_count;
    uint64_t dropped_http;
    uint64_t error_count;
    uint64_t dropped_errors;
    uint64_t redis_count;
    uint64_t dropped_redis;
    uint64_t memory_sample_count;
    uint64_t suppressed_count;
    uint32_t buffer_capacity;
    uint32_t event_size;
    uint32_t pid;
    uint32_t trigger_reasons;
    bool active;
    bool incomplete;
    bool memory_enabled;
    bool head_triggered;
    bool sampled;
    bool excluded_by_uri;
    uint8_t mode;
    uint8_t trigger_mode;
} inspector_stats_t;

typedef struct inspector_http_exec_result_t {
    const char *method;
    size_t method_len;
    const char *raw_url;
    size_t raw_url_len;
    const char *scheme;
    size_t scheme_len;
    uint64_t dns_ns;
    uint64_t connect_ns;
    uint64_t tls_ns;
    uint64_t ttfb_ns;
    uint64_t download_ns;
    uint64_t libcurl_total_ns;
    uint64_t upload_bytes;
    uint64_t download_bytes;
    uint16_t status_code;
    uint16_t curl_errno;
    uint16_t redirect_count;
    uint64_t child_span_id;
    bool handle_reused;
    bool connection_reused;
    bool is_error;
    bool is_async;
} inspector_http_exec_result_t;

typedef struct inspector_http_view_t {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint64_t dns_ns;
    uint64_t connect_ns;
    uint64_t tls_ns;
    uint64_t ttfb_ns;
    uint64_t download_ns;
    uint64_t upload_bytes;
    uint64_t download_bytes;
    uint32_t origin_line;
    uint16_t status_code;
    uint16_t curl_errno;
    uint16_t redirect_count;
    uint8_t flags;
    uint64_t child_span_id;
    const char *method;
    const char *host;
    const char *path;
    const char *origin_file;
    const char *origin_func;
} inspector_http_view_t;

typedef struct inspector_query_view_t {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint32_t origin_line;
    uint8_t op;
    uint8_t flags;
    const char *sql;
    const char *origin_file;
    const char *origin_func;
} inspector_query_view_t;

typedef struct inspector_error_view_t {
    uint64_t timestamp_ns;
    int64_t code;
    uint32_t line;
    uint32_t origin_line;
    uint32_t fiber_id;
    uint16_t rethrow_count;
    uint8_t kind;
    uint8_t severity;
    uint8_t flags;
    const char *type_name;
    size_t type_name_len;
    const char *message;
    size_t message_len;
    const char *file;
    size_t file_len;
    const char *origin_file;
    size_t origin_file_len;
    const char *origin_func;
    size_t origin_func_len;
    const char *stack_trace;
    size_t stack_trace_len;
} inspector_error_view_t;

typedef struct inspector_redis_view_t {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint32_t origin_line;
    uint32_t fiber_id;
    uint16_t key_count;
    uint16_t batch_size;
    uint16_t db_index;
    uint8_t client;
    uint8_t flags;
    const char *command;
    size_t command_len;
    const char *key_pattern;
    size_t key_pattern_len;
    const char *host;
    size_t host_len;
    const char *origin_file;
    size_t origin_file_len;
    const char *origin_func;
    size_t origin_func_len;
} inspector_redis_view_t;

typedef struct inspector_event_view_t {
    uint64_t timestamp_ns;
    int64_t memory_bytes;
    uint32_t symbol_id;
    uint16_t depth;
    uint8_t type;
    uint8_t flags;
    bool has_memory;
    const char *name;
    const char *filename;
    uint32_t line;
} inspector_event_view_t;

typedef struct inspector_request_meta_t {
    const char *method;
    const char *uri;
    const char *trace_dir;
    const char *socket_path;
    uint64_t peak_memory_bytes;
    int64_t end_memory_bytes;
    int socket_timeout_ms;
} inspector_request_meta_t;

uint8_t inspector_mode_from_str(const char *mode);
const char *inspector_mode_to_str(uint8_t mode);
const char *inspector_trigger_mode_to_str(uint8_t mode);
size_t inspector_bridge_header_env_key(const char *header_name, char *out_buf, size_t out_cap);
size_t inspector_bridge_extract_query_param_raw(const char *raw_query,
                                                size_t query_len,
                                                const char *key,
                                                char *out_buf,
                                                size_t out_cap);
size_t inspector_bridge_extract_query_param_uri(const char *uri,
                                                size_t uri_len,
                                                const char *key,
                                                char *out_buf,
                                                size_t out_cap);
size_t inspector_bridge_extract_cookie_value(const char *cookie_hdr,
                                             size_t cookie_len,
                                             const char *key,
                                             char *out_buf,
                                             size_t out_cap);
const char *inspector_event_type_to_str(uint8_t type);
const char *inspector_query_op_to_str(uint8_t op);
const char *inspector_query_driver_to_str(uint8_t flags);
const char *inspector_error_kind_to_str(uint8_t kind);
const char *inspector_error_severity_to_str(uint8_t severity);
const char *inspector_php_error_type_name(int php_errno);
uint8_t inspector_php_error_type_severity(int php_errno);

bool inspector_bridge_init(uint32_t buffer_capacity, bool memory_enabled);
void inspector_bridge_shutdown(void);
bool inspector_bridge_set_memory_enabled(bool memory_enabled);
bool inspector_bridge_is_memory_enabled(void);
void inspector_bridge_request_begin(bool enabled, uint8_t mode, int64_t start_memory_bytes);
bool inspector_bridge_request_begin_triggered(bool enabled,
                                              uint8_t mode,
                                              int64_t start_memory_bytes,
                                              const inspector_trigger_config_t *cfg,
                                              const char *uri,
                                              size_t uri_len,
                                              const char *header_val,
                                              size_t header_val_len,
                                              const char *query_val,
                                              size_t query_val_len,
                                              const char *cookie_val,
                                              size_t cookie_val_len,
                                              bool distributed_tracing,
                                              const char *incoming_traceparent,
                                              size_t incoming_traceparent_len,
                                              const char *service_name,
                                              size_t service_name_len);
bool inspector_bridge_trigger_manual(void);

typedef struct inspector_trace_context_view_t {
    char trace_id[33];
    char span_id[17];
    char parent_span_id[17];
    char traceparent[56];
    char service_name[129];
    uint8_t trace_flags;
    bool has_trace_id;
} inspector_trace_context_view_t;

void inspector_bridge_get_trace_context(inspector_trace_context_view_t *out);
uint64_t inspector_bridge_allocate_child_span_id(void);
size_t inspector_bridge_format_child_traceparent(uint64_t child_span_id,
                                                 char *out_buf,
                                                 size_t out_cap);
size_t inspector_bridge_format_span_id(uint64_t span_id, char *out_buf, size_t out_cap);
bool inspector_bridge_should_propagate_url(const char *url,
                                           size_t url_len,
                                           const char *propagate_hosts);
void inspector_bridge_request_end(const inspector_request_meta_t *meta);
bool inspector_bridge_is_request_active(void);

bool inspector_bridge_is_func_tracing_active(void);
bool inspector_bridge_try_func_begin(uintptr_t frame_ptr, uintptr_t func_key, uint8_t flags);
bool inspector_bridge_try_func_begin_mem(uintptr_t frame_ptr,
                                         uintptr_t func_key,
                                         uint8_t flags,
                                         int64_t memory_bytes);
uint32_t inspector_bridge_lookup_symbol(uintptr_t func_key);
uint32_t inspector_bridge_intern_symbol(uintptr_t func_key,
                                        const char *class_name,
                                        size_t class_len,
                                        const char *func_name,
                                        size_t func_len,
                                        const char *filename,
                                        size_t filename_len,
                                        uint32_t line,
                                        uint8_t flags);
void inspector_bridge_func_begin(uintptr_t frame_ptr, uint32_t symbol_id, uint8_t flags);
void inspector_bridge_func_begin_mem(uintptr_t frame_ptr,
                                     uint32_t symbol_id,
                                     uint8_t flags,
                                     int64_t memory_bytes);
void inspector_bridge_func_end(uintptr_t frame_ptr, uint8_t extra_flags);
void inspector_bridge_func_end_mem(uintptr_t frame_ptr, uint8_t extra_flags, int64_t memory_bytes);
void inspector_bridge_fiber_switch(uintptr_t from_ctx, uintptr_t to_ctx);
void inspector_bridge_fiber_switch_mem(uintptr_t from_ctx, uintptr_t to_ctx, int64_t memory_bytes);
void inspector_bridge_fiber_destroy(uintptr_t ctx);
void inspector_bridge_mark_incomplete(void);

void inspector_bridge_pdo_prepare_begin(uintptr_t frame_ptr,
                                        const char *sql,
                                        size_t sql_len,
                                        uint8_t driver_flags,
                                        bool defer_sql);
void inspector_bridge_pdo_prepare_end(uintptr_t frame_ptr,
                                      uint32_t stmt_obj_handle,
                                      bool is_error,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len,
                                      const char *resolved_sql,
                                      size_t resolved_sql_len);
void inspector_bridge_pdo_query_begin(uintptr_t frame_ptr,
                                      uint8_t op,
                                      const char *sql,
                                      size_t sql_len,
                                      uint32_t stmt_obj_handle,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len,
                                      uint8_t driver_flags,
                                      bool defer_sql);
int64_t inspector_bridge_pdo_query_end(uintptr_t frame_ptr,
                                       bool is_error,
                                       const char *resolved_sql,
                                       size_t resolved_sql_len,
                                       bool cancel);
void inspector_bridge_mark_query_error(uint32_t query_idx);
void inspector_bridge_record_dropped_query(void);

void inspector_bridge_curl_exec_begin(uintptr_t frame_ptr,
                                      uint32_t handle_id,
                                      uint64_t child_span_id,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len);
void inspector_bridge_curl_exec_end(uintptr_t frame_ptr,
                                    const inspector_http_exec_result_t *res);

uint64_t inspector_bridge_curl_multi_add(uint64_t mh_key,
                                         const char *origin_file,
                                         size_t origin_file_len,
                                         uint32_t origin_line,
                                         const char *origin_func,
                                         size_t origin_func_len);
void inspector_bridge_curl_multi_exec_begin(uint64_t mh_key);
void inspector_bridge_curl_multi_exec_end(uint64_t mh_key);
void inspector_bridge_curl_multi_mark_error(uint64_t multi_req_id);
void inspector_bridge_curl_multi_set_child_span_id(uint64_t multi_req_id, uint64_t child_span_id);
bool inspector_bridge_curl_multi_pending_started(uint64_t multi_req_id);
uint64_t inspector_bridge_curl_multi_pending_mh(uint64_t multi_req_id);
void inspector_bridge_curl_multi_cancel(uint64_t multi_req_id);
void inspector_bridge_curl_multi_cancel_mh(uint64_t mh_key);
void inspector_bridge_curl_multi_finish(uint64_t multi_req_id,
                                        const inspector_http_exec_result_t *res);

int64_t inspector_bridge_record_error(uint8_t kind,
                                      uint8_t severity,
                                      uint8_t flags,
                                      int64_t code,
                                      const char *type_name,
                                      size_t type_name_len,
                                      const char *message,
                                      size_t message_len,
                                      const char *file,
                                      size_t file_len,
                                      uint32_t line,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len,
                                      const char *stack_trace,
                                      size_t stack_trace_len,
                                      bool has_custom_to_string);
void inspector_bridge_error_rethrow(uint32_t error_idx);
void inspector_bridge_mark_error_uncaught(uint32_t error_idx);
void inspector_bridge_mark_error_fatal(uint32_t error_idx);
bool inspector_bridge_try_mark_uncaught_exception(const char *file,
                                                  size_t file_len,
                                                  uint32_t line,
                                                  const char *error_message,
                                                  size_t error_message_len);

void inspector_bridge_redis_begin(uintptr_t frame_ptr,
                                  uint8_t client,
                                  const char *command,
                                  size_t command_len,
                                  const char *raw_key,
                                  size_t raw_key_len,
                                  uint16_t key_count,
                                  uint16_t batch_size,
                                  uint16_t db_index,
                                  const char *host,
                                  size_t host_len,
                                  const char *origin_file,
                                  size_t origin_file_len,
                                  uint32_t origin_line,
                                  const char *origin_func,
                                  size_t origin_func_len,
                                  uint8_t extra_flags);
int64_t inspector_bridge_redis_end(uintptr_t frame_ptr,
                                   uint8_t result_flags,
                                   bool cancel,
                                   uint16_t batch_size_override);
void inspector_bridge_record_dropped_redis(void);

void inspector_bridge_get_stats(inspector_stats_t *out);
size_t inspector_bridge_event_count(void);
bool inspector_bridge_get_event(size_t index, inspector_event_view_t *out);
size_t inspector_bridge_query_count(void);
bool inspector_bridge_get_query(size_t index, inspector_query_view_t *out);
size_t inspector_bridge_http_count(void);
bool inspector_bridge_get_http(size_t index, inspector_http_view_t *out);
size_t inspector_bridge_error_count(void);
bool inspector_bridge_get_error(size_t index, inspector_error_view_t *out);
size_t inspector_bridge_redis_count(void);
bool inspector_bridge_get_redis(size_t index, inspector_redis_view_t *out);

#ifdef __cplusplus
}
#endif

#endif /* INSPECTOR_BRIDGE_H */
