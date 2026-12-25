#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "inspector/error.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/http.hpp"
#include "inspector/query.hpp"
#include "inspector/redis.hpp"
#include "inspector/symbol_table.hpp"
#include "inspector/trace_context.hpp"
#include "inspector/trigger.hpp"

namespace inspector {

enum class Mode : uint8_t {
    AlwaysOn = 0,
    Deep = 1,
    ObserverOnly = 2,
};

struct RequestMeta {
    std::string_view method;
    std::string_view uri;
    std::string_view trace_dir;
    std::string_view socket_path;
    uint64_t peak_memory_bytes = 0;
    int64_t end_memory_bytes = 0;
    int socket_timeout_ms = 10;
};

struct RuntimeStats {
    uint64_t request_count = 0;
    uint64_t last_request_duration_ns = 0;
    uint64_t event_count = 0;
    uint64_t dropped_count = 0;
    uint64_t symbol_count = 0;
    uint64_t query_count = 0;
    uint64_t dropped_queries = 0;
    uint64_t http_count = 0;
    uint64_t dropped_http = 0;
    uint64_t error_count = 0;
    uint64_t dropped_errors = 0;
    uint64_t redis_count = 0;
    uint64_t dropped_redis = 0;
    uint64_t memory_sample_count = 0;
    uint64_t socket_sent_count = 0;
    uint64_t socket_failed_count = 0;
    uint64_t suppressed_count = 0;
    uint32_t buffer_capacity = 0;
    uint32_t event_size = sizeof(Event);
    uint32_t pid = 0;
    uint32_t trigger_reasons = 0;
    bool active = false;
    bool incomplete = false;
    bool memory_enabled = false;
    bool head_triggered = false;
    bool sampled = false;
    bool excluded_by_uri = false;
    Mode mode = Mode::AlwaysOn;
    TriggerMode trigger_mode = TriggerMode::Always;
};

struct HttpExecResult {
    std::string_view method;
    std::string_view raw_url;
    std::string_view scheme;
    uint64_t libcurl_total_ns = 0;
    uint64_t dns_ns = 0;
    uint64_t connect_ns = 0;
    uint64_t tls_ns = 0;
    uint64_t ttfb_ns = 0;
    uint64_t download_ns = 0;
    uint64_t upload_bytes = 0;
    uint64_t download_bytes = 0;
    uint16_t status_code = 0;
    uint16_t curl_errno = 0;
    uint16_t redirect_count = 0;
    uint64_t child_span_id = 0;
    bool handle_reused = false;
    bool connection_reused = false;
    bool is_async = false;
    bool is_error = false;
};

class Runtime {
public:
    static constexpr uint32_t kDefaultBufferCapacity = 65536;
    static constexpr size_t kInitialCallStackReserve = 512;
    static constexpr size_t kMaxQueriesPerRequest = 4096;
    static constexpr size_t kMaxHttpRequestsPerRequest = 4096;
    static constexpr size_t kMaxErrorsPerRequest = 1024;
    static constexpr size_t kMaxRedisCommandsPerRequest = 4096;
    static constexpr size_t kMaxSqlBytes = 8192;
    static constexpr size_t kMaxErrorMsgBytes = 512;
    static constexpr size_t kMaxErrorStackBytes = 2048;
    static constexpr size_t kMaxPendingMultiHttp = 4096;

    Runtime() noexcept = default;

    bool init(uint32_t buffer_capacity, bool memory_enabled = false) noexcept;
    void shutdown() noexcept;

    bool set_memory_enabled(bool enabled) noexcept;
    void on_request_begin(bool enabled, Mode mode, int64_t start_memory_bytes = 0) noexcept;
    bool on_request_begin_triggered(bool enabled,
                                    Mode mode,
                                    int64_t start_memory_bytes,
                                    const TriggerConfig& cfg,
                                    std::string_view uri,
                                    std::string_view header_value,
                                    std::string_view query_value,
                                    std::string_view cookie_value,
                                    bool distributed_tracing = true,
                                    std::string_view incoming_traceparent = {},
                                    std::string_view service_name = {}) noexcept;
    bool trigger_manual() noexcept;
    void on_request_end(const RequestMeta& meta = {}) noexcept;

    [[nodiscard]] const TraceContext& trace_context() const noexcept { return trace_context_; }
    [[nodiscard]] std::string current_traceparent() const;
    [[nodiscard]] uint64_t allocate_child_span_id() noexcept;

    [[nodiscard]] uint32_t lookup_symbol(uintptr_t key) const noexcept {
        return symbols_.lookup(key);
    }

    uint32_t intern_symbol(uintptr_t key,
                           std::string_view class_name,
                           std::string_view func_name,
                           std::string_view filename,
                           uint32_t line,
                           uint8_t flags) noexcept {
        return symbols_.intern(key, class_name, func_name, filename, line, flags);
    }

    void on_func_begin(uintptr_t frame_ptr,
                       uint32_t symbol_id,
                       uint8_t flags,
                       int64_t memory_bytes = 0) noexcept;
    void on_func_end(uintptr_t frame_ptr,
                     uint8_t extra_flags,
                     int64_t memory_bytes = 0) noexcept;
    void on_fiber_switch(uintptr_t from_ctx,
                         uintptr_t to_ctx,
                         int64_t memory_bytes = 0) noexcept;
    void on_fiber_destroy(uintptr_t ctx) noexcept;
    void mark_incomplete() noexcept;

    void on_pdo_prepare_begin(uintptr_t frame_ptr,
                              std::string_view sql,
                              uint8_t driver_flags = 0,
                              bool defer_sql = false) noexcept;
    void on_pdo_prepare_end(uintptr_t frame_ptr,
                            uint32_t stmt_obj_handle,
                            bool is_error = false,
                            std::string_view origin_file = {},
                            uint32_t origin_line = 0,
                            std::string_view origin_func = {},
                            std::string_view resolved_sql = {}) noexcept;
    void on_pdo_query_begin(uintptr_t frame_ptr,
                            QueryOp op,
                            std::string_view sql,
                            uint32_t stmt_obj_handle,
                            std::string_view origin_file,
                            uint32_t origin_line,
                            std::string_view origin_func,
                            uint8_t driver_flags = 0,
                            bool defer_sql = false) noexcept;
    int64_t on_pdo_query_end(uintptr_t frame_ptr,
                             bool is_error,
                             std::string_view resolved_sql = {},
                             bool cancel = false) noexcept;
    void mark_query_error(uint32_t query_idx) noexcept;
    void record_dropped_query() noexcept;

    void on_curl_exec_begin(uintptr_t frame_ptr,
                            uint32_t handle_id,
                            std::string_view origin_file,
                            uint32_t origin_line,
                            std::string_view origin_func,
                            uint64_t child_span_id = 0) noexcept;
    void on_curl_exec_end(uintptr_t frame_ptr, const HttpExecResult& res) noexcept;

    uint64_t on_curl_multi_add(uint64_t mh_key,
                               std::string_view origin_file,
                               uint32_t origin_line,
                               std::string_view origin_func) noexcept;
    void on_curl_multi_exec_begin(uint64_t mh_key) noexcept;
    void on_curl_multi_exec_end(uint64_t mh_key) noexcept;
    void on_curl_multi_mark_error(uint64_t multi_req_id) noexcept;
    void on_curl_multi_set_child_span_id(uint64_t multi_req_id, uint64_t child_span_id) noexcept;
    [[nodiscard]] bool is_curl_multi_pending_started(uint64_t multi_req_id) const noexcept;
    [[nodiscard]] uint64_t curl_multi_pending_mh(uint64_t multi_req_id) const noexcept;
    void on_curl_multi_cancel(uint64_t multi_req_id) noexcept;
    void on_curl_multi_cancel_mh(uint64_t mh_key) noexcept;
    void on_curl_multi_finish(uint64_t multi_req_id, const HttpExecResult& res) noexcept;
    [[nodiscard]] size_t pending_multi_http_count() const noexcept {
        return pending_multi_http_.size();
    }

    int64_t on_error(ErrorKind kind,
                     ErrorSeverity severity,
                     uint8_t flags,
                     int64_t code,
                     std::string_view type_name,
                     std::string_view message,
                     std::string_view file,
                     uint32_t line,
                     std::string_view origin_file,
                     uint32_t origin_line,
                     std::string_view origin_func,
                     std::string_view stack_trace,
                     bool has_custom_to_string = false) noexcept;
    void on_error_rethrow(uint32_t error_idx) noexcept;
    void mark_error_uncaught(uint32_t error_idx) noexcept;
    void mark_error_fatal(uint32_t error_idx) noexcept;
    bool try_mark_uncaught_exception(std::string_view file,
                                     uint32_t line,
                                     std::string_view error_message = {}) noexcept;

    void on_redis_begin(uintptr_t frame_ptr,
                        RedisClient client,
                        std::string_view command,
                        std::string_view raw_key,
                        uint16_t key_count,
                        uint16_t batch_size,
                        uint16_t db_index,
                        std::string_view host,
                        std::string_view origin_file,
                        uint32_t origin_line,
                        std::string_view origin_func,
                        uint8_t extra_flags = 0) noexcept;
    int64_t on_redis_end(uintptr_t frame_ptr,
                         uint8_t result_flags,
                         bool cancel = false,
                         uint16_t batch_size_override = 0) noexcept;
    void record_dropped_redis() noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }
    [[nodiscard]] bool is_memory_enabled() const noexcept { return memory_enabled_; }
    [[nodiscard]] bool is_request_active() const noexcept { return request_active_; }
    [[nodiscard]] bool is_func_tracing_active() const noexcept {
        return request_active_ && !trace_incomplete_;
    }
    [[nodiscard]] bool is_incomplete() const noexcept { return trace_incomplete_; }
    [[nodiscard]] RuntimeStats stats() const noexcept;
    [[nodiscard]] const EventBuffer& buffer() const noexcept { return buffer_; }
    [[nodiscard]] const SymbolTable& symbols() const noexcept { return symbols_; }
    [[nodiscard]] const std::vector<QueryRecord>& queries() const noexcept { return queries_; }
    [[nodiscard]] const std::vector<HttpRecord>& http_requests() const noexcept {
        return http_requests_;
    }
    [[nodiscard]] const std::vector<ErrorRecord>& errors() const noexcept { return errors_; }
    [[nodiscard]] const std::vector<RedisRecord>& redis_commands() const noexcept {
        return redis_commands_;
    }
    [[nodiscard]] const std::string& last_trace_path() const noexcept { return last_trace_path_; }
    [[nodiscard]] size_t fiber_slot_count() const noexcept { return fiber_stacks_.size(); }

private:
    struct Frame {
        uintptr_t frame_ptr;
        uint32_t symbol_id;
        uint8_t flags;
    };

    struct FiberStack {
        uintptr_t ctx = 0;
        uint32_t fiber_id = 0;
        std::vector<Frame> frames;
    };

    struct PendingPrepare {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint8_t driver_flags = 0;
        std::string sql;
    };

    struct PendingQuery {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint32_t origin_line = 0;
        QueryOp op = QueryOp::Query;
        uint8_t driver_flags = 0;
        std::string sql;
        std::string origin_file;
        std::string origin_func;
    };

    struct PendingHttp {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint64_t child_span_id = 0;
        uint32_t handle_id = 0;
        uint32_t origin_line = 0;
        std::string origin_file;
        std::string origin_func;
    };

    struct PendingMultiHttp {
        uint64_t mh_key = 0;
        uint64_t start_ns = 0;
        uint64_t child_span_id = 0;
        uint32_t origin_line = 0;
        bool started = false;
        bool callback_error = false;
        std::string origin_file;
        std::string origin_func;
    };

    struct ExceptionMeta {
        int64_t error_idx = -1;  // >= 0 for recorded exceptions, -1 for dropped-at-cap exceptions
        uint64_t last_throw_seq = 0;
        std::string display_class;
        std::string raw_msg_prefix;
        bool raw_msg_truncated = false;
        bool is_anonymous = false;
        bool has_custom_to_string = false;
        std::string file;
        uint32_t line = 0;
    };

    struct PendingRedis {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint32_t origin_line = 0;
        uint32_t fiber_id = 0;
        uint16_t key_count = 0;
        uint16_t batch_size = 0;
        uint16_t db_index = 0;
        RedisClient client = RedisClient::PhpRedis;
        uint8_t flags = 0;
        std::string command;
        std::string key_pattern;
        std::string host;
        std::string origin_file;
        std::string origin_func;
    };

    FiberStack* find_or_create_fiber(uintptr_t ctx) noexcept;
    void record_exception_meta(int64_t error_idx,
                               std::string_view type_name,
                               std::string_view raw_message,
                               std::string_view file,
                               uint32_t line,
                               bool has_custom_to_string) noexcept;
    void record_http_completion(uint64_t start_ns,
                                uint64_t end_ns,
                                uint32_t handle_id,
                                uint32_t origin_line,
                                std::string origin_file,
                                std::string origin_func,
                                const HttpExecResult& res,
                                bool force_async,
                                bool extra_error) noexcept;

    uint64_t next_random_u64() noexcept;
    void seed_prng() noexcept;

    EventBuffer buffer_;
    SymbolTable symbols_;
    std::vector<FiberStack> fiber_stacks_;
    std::vector<QueryRecord> queries_;
    std::unordered_map<uint32_t, std::string> prepared_sqls_;
    std::vector<PendingPrepare> pending_prepares_;
    std::vector<PendingQuery> pending_queries_;
    std::vector<HttpRecord> http_requests_;
    std::vector<PendingHttp> pending_http_;
    std::unordered_map<uint64_t, PendingMultiHttp> pending_multi_http_;
    uint64_t next_multi_req_id_ = 1;
    std::unordered_set<uint32_t> seen_curl_handles_;
    std::vector<ErrorRecord> errors_;
    std::vector<ExceptionMeta> exc_meta_;
    std::vector<ExceptionMeta> dropped_exc_meta_;
    uint64_t throw_seq_ = 0;
    std::vector<RedisRecord> redis_commands_;
    std::vector<PendingRedis> pending_redis_;
    size_t active_fiber_index_ = 0;
    uint32_t next_fiber_id_ = 1;
    std::string last_trace_path_;
    uint64_t request_count_ = 0;
    uint64_t request_start_ns_ = 0;
    uint64_t wall_start_ns_ = 0;
    uint64_t last_request_duration_ns_ = 0;
    uint64_t dropped_queries_ = 0;
    uint64_t dropped_http_ = 0;
    uint64_t dropped_errors_ = 0;
    uint64_t dropped_redis_ = 0;
    uint64_t socket_sent_count_ = 0;
    uint64_t socket_failed_count_ = 0;
    uint64_t suppressed_count_ = 0;
    uint64_t prng_state_ = 0;
    uint32_t pid_ = 0;
    Mode current_mode_ = Mode::AlwaysOn;
    TriggerConfig trigger_cfg_{};
    HeadTriggerDecision head_decision_{};
    TraceContext trace_context_{};
    uint32_t last_trigger_reasons_ = 0;
    bool distributed_tracing_enabled_ = false;
    bool trigger_policy_active_ = false;
    bool manual_triggered_ = false;
    bool has_active_error_ = false;
    bool initialized_ = false;
    bool memory_enabled_ = false;
    bool request_active_ = false;
    bool trace_incomplete_ = false;
};

}  // namespace inspector
