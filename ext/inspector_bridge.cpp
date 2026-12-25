#include "inspector_bridge.h"

#include <cmath>
#include <cstdlib>
#include <cstring>
#include <string_view>

#include "inspector/runtime.hpp"
#include "inspector/trace_context.hpp"
#include "inspector/trigger.hpp"

namespace {

#ifdef ZTS
thread_local inspector::Runtime g_runtime;
#else
inspector::Runtime g_runtime;
#endif

inspector::Mode to_cpp_mode(uint8_t mode) noexcept {
    if (mode == INSPECTOR_MODE_DEEP) {
        return inspector::Mode::Deep;
    }
    if (mode == INSPECTOR_MODE_OBSERVER_ONLY) {
        return inspector::Mode::ObserverOnly;
    }
    return inspector::Mode::AlwaysOn;
}

std::string_view make_sv(const char *ptr, size_t len) noexcept {
    return (ptr != nullptr && len > 0) ? std::string_view(ptr, len) : std::string_view{};
}

inspector::HttpExecResult to_cpp_http_result(const inspector_http_exec_result_t *res) noexcept {
    inspector::HttpExecResult cpp_res{};
    if (res != nullptr) {
        cpp_res.method = make_sv(res->method, res->method_len);
        cpp_res.raw_url = make_sv(res->raw_url, res->raw_url_len);
        cpp_res.scheme = make_sv(res->scheme, res->scheme_len);
        cpp_res.dns_ns = res->dns_ns;
        cpp_res.connect_ns = res->connect_ns;
        cpp_res.tls_ns = res->tls_ns;
        cpp_res.ttfb_ns = res->ttfb_ns;
        cpp_res.download_ns = res->download_ns;
        cpp_res.libcurl_total_ns = res->libcurl_total_ns;
        cpp_res.upload_bytes = res->upload_bytes;
        cpp_res.download_bytes = res->download_bytes;
        cpp_res.status_code = res->status_code;
        cpp_res.curl_errno = res->curl_errno;
        cpp_res.redirect_count = res->redirect_count;
        cpp_res.child_span_id = res->child_span_id;
        cpp_res.handle_reused = res->handle_reused;
        cpp_res.connection_reused = res->connection_reused;
        cpp_res.is_error = res->is_error;
        cpp_res.is_async = res->is_async;
    }
    return cpp_res;
}

}  // namespace

extern "C" {

uint8_t inspector_mode_from_str(const char *mode) {
    if (mode == nullptr) {
        return INSPECTOR_MODE_ALWAYS_ON;
    }
    if (std::strcmp(mode, "deep") == 0) {
        return INSPECTOR_MODE_DEEP;
    }
    if (std::strcmp(mode, "observer_only") == 0) {
        return INSPECTOR_MODE_OBSERVER_ONLY;
    }
    return INSPECTOR_MODE_ALWAYS_ON;
}

const char *inspector_mode_to_str(uint8_t mode) {
    if (mode == INSPECTOR_MODE_DEEP) {
        return "deep";
    }
    if (mode == INSPECTOR_MODE_OBSERVER_ONLY) {
        return "observer_only";
    }
    return "always_on";
}

const char *inspector_trigger_mode_to_str(uint8_t mode) {
    return inspector::trigger_mode_str(static_cast<inspector::TriggerMode>(mode));
}

size_t inspector_bridge_header_env_key(const char *header_name, char *out_buf, size_t out_cap) {
    if (header_name == nullptr || out_buf == nullptr || out_cap == 0) {
        return 0;
    }
    try {
        const std::string key = inspector::header_name_to_env_key(header_name);
        if (key.empty() || key.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, key.data(), key.size());
        out_buf[key.size()] = '\0';
        return key.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

size_t inspector_bridge_extract_query_param_raw(const char *raw_query,
                                                size_t query_len,
                                                const char *key,
                                                char *out_buf,
                                                size_t out_cap) {
    if (raw_query == nullptr || key == nullptr || out_buf == nullptr || out_cap == 0) {
        return 0;
    }
    try {
        const std::string val =
            inspector::extract_query_param_from_raw(make_sv(raw_query, query_len), key);
        if (val.empty() || val.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, val.data(), val.size());
        out_buf[val.size()] = '\0';
        return val.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

size_t inspector_bridge_extract_query_param_uri(const char *uri,
                                                size_t uri_len,
                                                const char *key,
                                                char *out_buf,
                                                size_t out_cap) {
    if (uri == nullptr || key == nullptr || out_buf == nullptr || out_cap == 0) {
        return 0;
    }
    try {
        const std::string val =
            inspector::extract_query_param_from_uri(make_sv(uri, uri_len), key);
        if (val.empty() || val.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, val.data(), val.size());
        out_buf[val.size()] = '\0';
        return val.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

size_t inspector_bridge_extract_cookie_value(const char *cookie_hdr,
                                             size_t cookie_len,
                                             const char *key,
                                             char *out_buf,
                                             size_t out_cap) {
    if (cookie_hdr == nullptr || key == nullptr || out_buf == nullptr || out_cap == 0) {
        return 0;
    }
    try {
        const std::string val =
            inspector::extract_cookie_value(make_sv(cookie_hdr, cookie_len), key);
        if (val.empty() || val.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, val.data(), val.size());
        out_buf[val.size()] = '\0';
        return val.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

const char *inspector_event_type_to_str(uint8_t type) {
    switch (static_cast<inspector::EventType>(type)) {
        case inspector::EventType::RequestBegin:
            return "request_begin";
        case inspector::EventType::RequestEnd:
            return "request_end";
        case inspector::EventType::FuncBegin:
            return "func_begin";
        case inspector::EventType::FuncEnd:
            return "func_end";
        case inspector::EventType::Exception:
            return "exception";
        case inspector::EventType::Query:
            return "query";
        case inspector::EventType::HttpRequest:
            return "http_request";
        case inspector::EventType::FiberSwitch:
            return "fiber_switch";
    }
    return "unknown";
}

const char *inspector_query_op_to_str(uint8_t op) {
    return inspector::query_op_str(static_cast<inspector::QueryOp>(op));
}

const char *inspector_query_driver_to_str(uint8_t flags) {
    return inspector::query_driver_str(flags);
}

const char *inspector_error_kind_to_str(uint8_t kind) {
    return inspector::error_kind_str(static_cast<inspector::ErrorKind>(kind));
}

const char *inspector_error_severity_to_str(uint8_t severity) {
    return inspector::error_severity_str(static_cast<inspector::ErrorSeverity>(severity));
}

const char *inspector_php_error_type_name(int php_errno) {
    return inspector::php_error_type_name(php_errno);
}

uint8_t inspector_php_error_type_severity(int php_errno) {
    return static_cast<uint8_t>(inspector::php_error_type_severity(php_errno));
}

bool inspector_bridge_init(uint32_t buffer_capacity, bool memory_enabled) {
    return g_runtime.init(buffer_capacity, memory_enabled);
}

void inspector_bridge_shutdown(void) {
    g_runtime.shutdown();
}

bool inspector_bridge_set_memory_enabled(bool memory_enabled) {
    return g_runtime.set_memory_enabled(memory_enabled);
}

bool inspector_bridge_is_memory_enabled(void) {
    return g_runtime.is_memory_enabled();
}

void inspector_bridge_request_begin(bool enabled, uint8_t mode, int64_t start_memory_bytes) {
    g_runtime.on_request_begin(enabled, to_cpp_mode(mode), start_memory_bytes);
}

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
                                              size_t service_name_len) {
    inspector::TriggerConfig cpp_cfg{};
    if (cfg != nullptr) {
        if (cfg->mode != nullptr && cfg->mode[0] != '\0') {
            cpp_cfg.mode = inspector::trigger_mode_from_str(cfg->mode);
        }
        if (cfg->header_name != nullptr) {
            cpp_cfg.header_name = cfg->header_name;
        }
        if (cfg->query_param != nullptr) {
            cpp_cfg.query_param = cfg->query_param;
        }
        if (cfg->cookie_name != nullptr) {
            cpp_cfg.cookie_name = cfg->cookie_name;
        }
        if (cfg->token != nullptr) {
            cpp_cfg.token = cfg->token;
        }
        cpp_cfg.slow_ms = cfg->slow_ms;
        cpp_cfg.memory_mb = cfg->memory_mb;
        cpp_cfg.on_error = cfg->on_error;
        cpp_cfg.on_n_plus_one = cfg->on_n_plus_one;
        cpp_cfg.on_traceparent = cfg->on_traceparent;
        if (cfg->sample_rate != nullptr && cfg->sample_rate[0] != '\0') {
            char *endp = nullptr;
            const double parsed = std::strtod(cfg->sample_rate, &endp);
            if (endp != cfg->sample_rate && std::isfinite(parsed)) {
                cpp_cfg.sample_rate_set = true;
                cpp_cfg.sample_rate = parsed;
            }
        }
        if (cfg->include_uris != nullptr) {
            cpp_cfg.include_uris = cfg->include_uris;
        }
        if (cfg->exclude_uris != nullptr) {
            cpp_cfg.exclude_uris = cfg->exclude_uris;
        }
    }
    return g_runtime.on_request_begin_triggered(enabled,
                                                to_cpp_mode(mode),
                                                start_memory_bytes,
                                                cpp_cfg,
                                                make_sv(uri, uri_len),
                                                make_sv(header_val, header_val_len),
                                                make_sv(query_val, query_val_len),
                                                make_sv(cookie_val, cookie_val_len),
                                                distributed_tracing,
                                                make_sv(incoming_traceparent, incoming_traceparent_len),
                                                make_sv(service_name, service_name_len));
}

bool inspector_bridge_trigger_manual(void) {
    return g_runtime.trigger_manual();
}

void inspector_bridge_get_trace_context(inspector_trace_context_view_t *out) {
    if (out == nullptr) {
        return;
    }
    std::memset(out, 0, sizeof(*out));
    const inspector::TraceContext &tc = g_runtime.trace_context();
    out->trace_flags = tc.trace_flags;
    out->has_trace_id = tc.has_trace_id();
    if (!tc.has_trace_id()) {
        return;
    }
    try {
        const std::string tid = inspector::format_trace_id(tc.trace_id_hi, tc.trace_id_lo);
        const std::string sid = inspector::format_span_id(tc.span_id);
        const std::string pid = inspector::format_span_id(tc.parent_span_id);
        const std::string tp = g_runtime.current_traceparent();
        if (tid.size() < sizeof(out->trace_id)) {
            std::memcpy(out->trace_id, tid.data(), tid.size());
        }
        if (sid.size() < sizeof(out->span_id)) {
            std::memcpy(out->span_id, sid.data(), sid.size());
        }
        if (pid.size() < sizeof(out->parent_span_id)) {
            std::memcpy(out->parent_span_id, pid.data(), pid.size());
        }
        if (tp.size() < sizeof(out->traceparent)) {
            std::memcpy(out->traceparent, tp.data(), tp.size());
        }
        const size_t slen = std::min(tc.service_name.size(), sizeof(out->service_name) - 1);
        if (slen > 0) {
            std::memcpy(out->service_name, tc.service_name.data(), slen);
        }
    } catch (...) {
    }
}

uint64_t inspector_bridge_allocate_child_span_id(void) {
    return g_runtime.allocate_child_span_id();
}

size_t inspector_bridge_format_child_traceparent(uint64_t child_span_id,
                                                 char *out_buf,
                                                 size_t out_cap) {
    if (out_buf == nullptr || out_cap == 0 || child_span_id == 0) {
        return 0;
    }
    const inspector::TraceContext &tc = g_runtime.trace_context();
    if (!tc.has_trace_id()) {
        out_buf[0] = '\0';
        return 0;
    }
    try {
        const std::string tp =
            inspector::format_traceparent(tc.trace_id_hi, tc.trace_id_lo, child_span_id, 0x01U);
        if (tp.empty() || tp.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, tp.data(), tp.size());
        out_buf[tp.size()] = '\0';
        return tp.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

size_t inspector_bridge_format_span_id(uint64_t span_id, char *out_buf, size_t out_cap) {
    if (out_buf == nullptr || out_cap == 0 || span_id == 0) {
        if (out_buf != nullptr && out_cap > 0) {
            out_buf[0] = '\0';
        }
        return 0;
    }
    try {
        const std::string s = inspector::format_span_id(span_id);
        if (s.empty() || s.size() >= out_cap) {
            out_buf[0] = '\0';
            return 0;
        }
        std::memcpy(out_buf, s.data(), s.size());
        out_buf[s.size()] = '\0';
        return s.size();
    } catch (...) {
        out_buf[0] = '\0';
        return 0;
    }
}

bool inspector_bridge_should_propagate_url(const char *url,
                                           size_t url_len,
                                           const char *propagate_hosts) {
    const std::string_view sv = make_sv(url, url_len);
    if (!inspector::is_http_or_https_url(sv)) {
        return false;
    }
    return inspector::match_propagate_host(
        sv, propagate_hosts != nullptr ? std::string_view(propagate_hosts) : std::string_view{});
}

void inspector_bridge_request_end(const inspector_request_meta_t *meta) {
    inspector::RequestMeta cpp_meta{};
    if (meta != nullptr) {
        if (meta->method != nullptr) {
            cpp_meta.method = meta->method;
        }
        if (meta->uri != nullptr) {
            cpp_meta.uri = meta->uri;
        }
        if (meta->trace_dir != nullptr) {
            cpp_meta.trace_dir = meta->trace_dir;
        }
        if (meta->socket_path != nullptr) {
            cpp_meta.socket_path = meta->socket_path;
        }
        cpp_meta.peak_memory_bytes = meta->peak_memory_bytes;
        cpp_meta.end_memory_bytes = meta->end_memory_bytes;
        cpp_meta.socket_timeout_ms = meta->socket_timeout_ms;
    }
    g_runtime.on_request_end(cpp_meta);
}

bool inspector_bridge_is_request_active(void) {
    return g_runtime.is_request_active();
}

bool inspector_bridge_is_func_tracing_active(void) {
    return g_runtime.is_func_tracing_active();
}

bool inspector_bridge_try_func_begin(uintptr_t frame_ptr, uintptr_t func_key, uint8_t flags) {
    if (!g_runtime.is_func_tracing_active()) {
        return true;
    }
    const uint32_t symbol_id = g_runtime.lookup_symbol(func_key);
    if (symbol_id == 0) {
        return false;
    }
    g_runtime.on_func_begin(frame_ptr, symbol_id, flags);
    return true;
}

bool inspector_bridge_try_func_begin_mem(uintptr_t frame_ptr,
                                         uintptr_t func_key,
                                         uint8_t flags,
                                         int64_t memory_bytes) {
    if (!g_runtime.is_func_tracing_active()) {
        return true;
    }
    const uint32_t symbol_id = g_runtime.lookup_symbol(func_key);
    if (symbol_id == 0) {
        return false;
    }
    g_runtime.on_func_begin(frame_ptr, symbol_id, flags, memory_bytes);
    return true;
}

uint32_t inspector_bridge_lookup_symbol(uintptr_t func_key) {
    return g_runtime.lookup_symbol(func_key);
}

uint32_t inspector_bridge_intern_symbol(uintptr_t func_key,
                                        const char *class_name,
                                        size_t class_len,
                                        const char *func_name,
                                        size_t func_len,
                                        const char *filename,
                                        size_t filename_len,
                                        uint32_t line,
                                        uint8_t flags) {
    return g_runtime.intern_symbol(func_key,
                                   make_sv(class_name, class_len),
                                   make_sv(func_name, func_len),
                                   make_sv(filename, filename_len),
                                   line,
                                   flags);
}

void inspector_bridge_func_begin(uintptr_t frame_ptr, uint32_t symbol_id, uint8_t flags) {
    g_runtime.on_func_begin(frame_ptr, symbol_id, flags);
}

void inspector_bridge_func_begin_mem(uintptr_t frame_ptr,
                                     uint32_t symbol_id,
                                     uint8_t flags,
                                     int64_t memory_bytes) {
    g_runtime.on_func_begin(frame_ptr, symbol_id, flags, memory_bytes);
}

void inspector_bridge_func_end(uintptr_t frame_ptr, uint8_t extra_flags) {
    g_runtime.on_func_end(frame_ptr, extra_flags);
}

void inspector_bridge_func_end_mem(uintptr_t frame_ptr, uint8_t extra_flags, int64_t memory_bytes) {
    g_runtime.on_func_end(frame_ptr, extra_flags, memory_bytes);
}

void inspector_bridge_fiber_switch(uintptr_t from_ctx, uintptr_t to_ctx) {
    g_runtime.on_fiber_switch(from_ctx, to_ctx);
}

void inspector_bridge_fiber_switch_mem(uintptr_t from_ctx, uintptr_t to_ctx, int64_t memory_bytes) {
    g_runtime.on_fiber_switch(from_ctx, to_ctx, memory_bytes);
}

void inspector_bridge_fiber_destroy(uintptr_t ctx) {
    g_runtime.on_fiber_destroy(ctx);
}

void inspector_bridge_mark_incomplete(void) {
    g_runtime.mark_incomplete();
}

void inspector_bridge_pdo_prepare_begin(uintptr_t frame_ptr,
                                        const char *sql,
                                        size_t sql_len,
                                        uint8_t driver_flags,
                                        bool defer_sql) {
    g_runtime.on_pdo_prepare_begin(frame_ptr, make_sv(sql, sql_len), driver_flags, defer_sql);
}

void inspector_bridge_pdo_prepare_end(uintptr_t frame_ptr,
                                      uint32_t stmt_obj_handle,
                                      bool is_error,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len,
                                      const char *resolved_sql,
                                      size_t resolved_sql_len) {
    g_runtime.on_pdo_prepare_end(frame_ptr,
                                 stmt_obj_handle,
                                 is_error,
                                 make_sv(origin_file, origin_file_len),
                                 origin_line,
                                 make_sv(origin_func, origin_func_len),
                                 make_sv(resolved_sql, resolved_sql_len));
}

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
                                      bool defer_sql) {
    g_runtime.on_pdo_query_begin(frame_ptr,
                                 static_cast<inspector::QueryOp>(op),
                                 make_sv(sql, sql_len),
                                 stmt_obj_handle,
                                 make_sv(origin_file, origin_file_len),
                                 origin_line,
                                 make_sv(origin_func, origin_func_len),
                                 driver_flags,
                                 defer_sql);
}

int64_t inspector_bridge_pdo_query_end(uintptr_t frame_ptr,
                                       bool is_error,
                                       const char *resolved_sql,
                                       size_t resolved_sql_len,
                                       bool cancel) {
    return g_runtime.on_pdo_query_end(
        frame_ptr, is_error, make_sv(resolved_sql, resolved_sql_len), cancel);
}

void inspector_bridge_mark_query_error(uint32_t query_idx) {
    g_runtime.mark_query_error(query_idx);
}

void inspector_bridge_record_dropped_query(void) {
    g_runtime.record_dropped_query();
}

void inspector_bridge_curl_exec_begin(uintptr_t frame_ptr,
                                      uint32_t handle_id,
                                      uint64_t child_span_id,
                                      const char *origin_file,
                                      size_t origin_file_len,
                                      uint32_t origin_line,
                                      const char *origin_func,
                                      size_t origin_func_len) {
    g_runtime.on_curl_exec_begin(frame_ptr,
                                 handle_id,
                                 make_sv(origin_file, origin_file_len),
                                 origin_line,
                                 make_sv(origin_func, origin_func_len),
                                 child_span_id);
}

void inspector_bridge_curl_exec_end(uintptr_t frame_ptr,
                                    const inspector_http_exec_result_t *res) {
    g_runtime.on_curl_exec_end(frame_ptr, to_cpp_http_result(res));
}

uint64_t inspector_bridge_curl_multi_add(uint64_t mh_key,
                                         const char *origin_file,
                                         size_t origin_file_len,
                                         uint32_t origin_line,
                                         const char *origin_func,
                                         size_t origin_func_len) {
    return g_runtime.on_curl_multi_add(mh_key,
                                       make_sv(origin_file, origin_file_len),
                                       origin_line,
                                       make_sv(origin_func, origin_func_len));
}

void inspector_bridge_curl_multi_exec_begin(uint64_t mh_key) {
    g_runtime.on_curl_multi_exec_begin(mh_key);
}

void inspector_bridge_curl_multi_exec_end(uint64_t mh_key) {
    g_runtime.on_curl_multi_exec_end(mh_key);
}

void inspector_bridge_curl_multi_mark_error(uint64_t multi_req_id) {
    g_runtime.on_curl_multi_mark_error(multi_req_id);
}

void inspector_bridge_curl_multi_set_child_span_id(uint64_t multi_req_id, uint64_t child_span_id) {
    g_runtime.on_curl_multi_set_child_span_id(multi_req_id, child_span_id);
}

bool inspector_bridge_curl_multi_pending_started(uint64_t multi_req_id) {
    return g_runtime.is_curl_multi_pending_started(multi_req_id);
}

uint64_t inspector_bridge_curl_multi_pending_mh(uint64_t multi_req_id) {
    return g_runtime.curl_multi_pending_mh(multi_req_id);
}

void inspector_bridge_curl_multi_cancel(uint64_t multi_req_id) {
    g_runtime.on_curl_multi_cancel(multi_req_id);
}

void inspector_bridge_curl_multi_cancel_mh(uint64_t mh_key) {
    g_runtime.on_curl_multi_cancel_mh(mh_key);
}

void inspector_bridge_curl_multi_finish(uint64_t multi_req_id,
                                        const inspector_http_exec_result_t *res) {
    g_runtime.on_curl_multi_finish(multi_req_id, to_cpp_http_result(res));
}

void inspector_bridge_get_stats(inspector_stats_t *out) {
    if (out == nullptr) {
        return;
    }

    const inspector::RuntimeStats stats = g_runtime.stats();
    out->request_count = stats.request_count;
    out->last_request_duration_ns = stats.last_request_duration_ns;
    out->event_count = stats.event_count;
    out->dropped_count = stats.dropped_count;
    out->symbol_count = stats.symbol_count;
    out->query_count = stats.query_count;
    out->dropped_queries = stats.dropped_queries;
    out->http_count = stats.http_count;
    out->dropped_http = stats.dropped_http;
    out->error_count = stats.error_count;
    out->dropped_errors = stats.dropped_errors;
    out->redis_count = stats.redis_count;
    out->dropped_redis = stats.dropped_redis;
    out->memory_sample_count = stats.memory_sample_count;
    out->suppressed_count = stats.suppressed_count;
    out->buffer_capacity = stats.buffer_capacity;
    out->event_size = stats.event_size;
    out->pid = stats.pid;
    out->trigger_reasons = stats.trigger_reasons;
    out->active = stats.active;
    out->incomplete = stats.incomplete;
    out->memory_enabled = stats.memory_enabled;
    out->head_triggered = stats.head_triggered;
    out->sampled = stats.sampled;
    out->excluded_by_uri = stats.excluded_by_uri;
    if (stats.mode == inspector::Mode::Deep) {
        out->mode = INSPECTOR_MODE_DEEP;
    } else if (stats.mode == inspector::Mode::ObserverOnly) {
        out->mode = INSPECTOR_MODE_OBSERVER_ONLY;
    } else {
        out->mode = INSPECTOR_MODE_ALWAYS_ON;
    }
    out->trigger_mode = static_cast<uint8_t>(stats.trigger_mode);
}

size_t inspector_bridge_event_count(void) {
    return g_runtime.buffer().size();
}

bool inspector_bridge_get_event(size_t index, inspector_event_view_t *out) {
    if (out == nullptr) {
        return false;
    }

    const auto events = g_runtime.buffer().view();
    if (index >= events.size()) {
        return false;
    }

    const auto mem = g_runtime.buffer().memory_view();
    const inspector::Event &ev = events[index];
    out->timestamp_ns = ev.timestamp_ns;
    out->has_memory = (index < mem.size());
    out->memory_bytes = out->has_memory ? mem[index] : 0;
    out->symbol_id = ev.symbol_id;
    out->depth = ev.depth;
    out->type = static_cast<uint8_t>(ev.type);
    out->flags = ev.flags;

    if (ev.type != inspector::EventType::FiberSwitch) {
        if (const inspector::Symbol *sym = g_runtime.symbols().get(ev.symbol_id);
            sym != nullptr) {
            out->name = sym->name.c_str();
            out->filename = sym->filename.c_str();
            out->line = sym->line;
            return true;
        }
    }

    out->name = "";
    out->filename = "";
    out->line = 0;
    return true;
}

size_t inspector_bridge_query_count(void) {
    return g_runtime.queries().size();
}

bool inspector_bridge_get_query(size_t index, inspector_query_view_t *out) {
    if (out == nullptr) {
        return false;
    }

    const auto &queries = g_runtime.queries();
    if (index >= queries.size()) {
        return false;
    }

    const inspector::QueryRecord &q = queries[index];
    out->start_ns = q.start_ns;
    out->duration_ns = q.duration_ns;
    out->origin_line = q.origin_line;
    out->op = static_cast<uint8_t>(q.op);
    out->flags = q.flags;
    out->sql = q.sql.c_str();
    out->origin_file = q.origin_file.c_str();
    out->origin_func = q.origin_func.c_str();
    return true;
}

size_t inspector_bridge_http_count(void) {
    return g_runtime.http_requests().size();
}

bool inspector_bridge_get_http(size_t index, inspector_http_view_t *out) {
    if (out == nullptr) {
        return false;
    }

    const auto &reqs = g_runtime.http_requests();
    if (index >= reqs.size()) {
        return false;
    }

    const inspector::HttpRecord &h = reqs[index];
    out->start_ns = h.start_ns;
    out->duration_ns = h.duration_ns;
    out->dns_ns = h.dns_ns;
    out->connect_ns = h.connect_ns;
    out->tls_ns = h.tls_ns;
    out->ttfb_ns = h.ttfb_ns;
    out->download_ns = h.download_ns;
    out->upload_bytes = h.upload_bytes;
    out->download_bytes = h.download_bytes;
    out->origin_line = h.origin_line;
    out->status_code = h.status_code;
    out->curl_errno = h.curl_errno;
    out->redirect_count = h.redirect_count;
    out->flags = h.flags;
    out->child_span_id = h.child_span_id;
    out->method = h.method.c_str();
    out->host = h.host.c_str();
    out->path = h.path.c_str();
    out->origin_file = h.origin_file.c_str();
    out->origin_func = h.origin_func.c_str();
    return true;
}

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
                                      bool has_custom_to_string) {
    return g_runtime.on_error(static_cast<inspector::ErrorKind>(kind),
                              static_cast<inspector::ErrorSeverity>(severity),
                              flags,
                              code,
                              make_sv(type_name, type_name_len),
                              make_sv(message, message_len),
                              make_sv(file, file_len),
                              line,
                              make_sv(origin_file, origin_file_len),
                              origin_line,
                              make_sv(origin_func, origin_func_len),
                              make_sv(stack_trace, stack_trace_len),
                              has_custom_to_string);
}

void inspector_bridge_error_rethrow(uint32_t error_idx) {
    g_runtime.on_error_rethrow(error_idx);
}

void inspector_bridge_mark_error_uncaught(uint32_t error_idx) {
    g_runtime.mark_error_uncaught(error_idx);
}

void inspector_bridge_mark_error_fatal(uint32_t error_idx) {
    g_runtime.mark_error_fatal(error_idx);
}

bool inspector_bridge_try_mark_uncaught_exception(const char *file,
                                                  size_t file_len,
                                                  uint32_t line,
                                                  const char *error_message,
                                                  size_t error_message_len) {
    return g_runtime.try_mark_uncaught_exception(
        make_sv(file, file_len), line, make_sv(error_message, error_message_len));
}

size_t inspector_bridge_error_count(void) {
    return g_runtime.errors().size();
}

bool inspector_bridge_get_error(size_t index, inspector_error_view_t *out) {
    if (out == nullptr) {
        return false;
    }
    const auto &errs = g_runtime.errors();
    if (index >= errs.size()) {
        return false;
    }
    const inspector::ErrorRecord &e = errs[index];
    out->timestamp_ns = e.timestamp_ns;
    out->code = e.code;
    out->line = e.line;
    out->origin_line = e.origin_line;
    out->fiber_id = e.fiber_id;
    out->rethrow_count = e.rethrow_count;
    out->kind = static_cast<uint8_t>(e.kind);
    out->severity = static_cast<uint8_t>(e.severity);
    out->flags = e.flags;
    out->type_name = e.type_name.c_str();
    out->type_name_len = e.type_name.size();
    out->message = e.message.c_str();
    out->message_len = e.message.size();
    out->file = e.file.c_str();
    out->file_len = e.file.size();
    out->origin_file = e.origin_file.c_str();
    out->origin_file_len = e.origin_file.size();
    out->origin_func = e.origin_func.c_str();
    out->origin_func_len = e.origin_func.size();
    out->stack_trace = e.stack_trace.c_str();
    out->stack_trace_len = e.stack_trace.size();
    return true;
}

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
                                  uint8_t extra_flags) {
    g_runtime.on_redis_begin(frame_ptr,
                             static_cast<inspector::RedisClient>(client),
                             make_sv(command, command_len),
                             make_sv(raw_key, raw_key_len),
                             key_count,
                             batch_size,
                             db_index,
                             make_sv(host, host_len),
                             make_sv(origin_file, origin_file_len),
                             origin_line,
                             make_sv(origin_func, origin_func_len),
                             extra_flags);
}

int64_t inspector_bridge_redis_end(uintptr_t frame_ptr,
                                   uint8_t result_flags,
                                   bool cancel,
                                   uint16_t batch_size_override) {
    return g_runtime.on_redis_end(frame_ptr, result_flags, cancel, batch_size_override);
}

void inspector_bridge_record_dropped_redis(void) {
    g_runtime.record_dropped_redis();
}

size_t inspector_bridge_redis_count(void) {
    return g_runtime.redis_commands().size();
}

bool inspector_bridge_get_redis(size_t index, inspector_redis_view_t *out) {
    if (out == nullptr) {
        return false;
    }
    const auto &cmds = g_runtime.redis_commands();
    if (index >= cmds.size()) {
        return false;
    }
    const inspector::RedisRecord &r = cmds[index];
    out->start_ns = r.start_ns;
    out->duration_ns = r.duration_ns;
    out->origin_line = r.origin_line;
    out->fiber_id = r.fiber_id;
    out->key_count = r.key_count;
    out->batch_size = r.batch_size;
    out->db_index = r.db_index;
    out->client = static_cast<uint8_t>(r.client);
    out->flags = r.flags;
    out->command = r.command.c_str();
    out->command_len = r.command.size();
    out->key_pattern = r.key_pattern.c_str();
    out->key_pattern_len = r.key_pattern.size();
    out->host = r.host.c_str();
    out->host_len = r.host.size();
    out->origin_file = r.origin_file.c_str();
    out->origin_file_len = r.origin_file.size();
    out->origin_func = r.origin_func.c_str();
    out->origin_func_len = r.origin_func.size();
    return true;
}

}  // extern "C"
