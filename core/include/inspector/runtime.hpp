#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "inspector/event_buffer.hpp"
#include "inspector/http.hpp"
#include "inspector/query.hpp"
#include "inspector/symbol_table.hpp"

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
    uint64_t socket_sent_count = 0;
    uint64_t socket_failed_count = 0;
    uint32_t buffer_capacity = 0;
    uint32_t event_size = sizeof(Event);
    uint32_t pid = 0;
    bool active = false;
    bool incomplete = false;
    Mode mode = Mode::AlwaysOn;
};

struct HttpExecResult {
    std::string_view method;
    std::string_view raw_url;
    std::string_view scheme;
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
    bool handle_reused = false;
    bool connection_reused = false;
    bool is_error = false;
};

class Runtime {
public:
    static constexpr uint32_t kDefaultBufferCapacity = 65536;
    static constexpr size_t kInitialCallStackReserve = 512;
    static constexpr size_t kMaxQueriesPerRequest = 4096;
    static constexpr size_t kMaxHttpRequestsPerRequest = 4096;
    static constexpr size_t kMaxSqlBytes = 8192;

    Runtime() noexcept = default;

    bool init(uint32_t buffer_capacity) noexcept;
    void shutdown() noexcept;

    void on_request_begin(bool enabled, Mode mode) noexcept;
    void on_request_end(const RequestMeta& meta = {}) noexcept;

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

    void on_func_begin(uintptr_t frame_ptr, uint32_t symbol_id, uint8_t flags) noexcept;
    void on_func_end(uintptr_t frame_ptr, uint8_t extra_flags) noexcept;
    void on_fiber_switch(uintptr_t from_ctx, uintptr_t to_ctx) noexcept;
    void on_fiber_destroy(uintptr_t ctx) noexcept;
    void mark_incomplete() noexcept;

    void on_pdo_prepare_begin(uintptr_t frame_ptr, std::string_view sql) noexcept;
    void on_pdo_prepare_end(uintptr_t frame_ptr,
                            uint32_t stmt_obj_handle,
                            bool is_error = false,
                            std::string_view origin_file = {},
                            uint32_t origin_line = 0,
                            std::string_view origin_func = {}) noexcept;
    void on_pdo_query_begin(uintptr_t frame_ptr,
                            QueryOp op,
                            std::string_view sql,
                            uint32_t stmt_obj_handle,
                            std::string_view origin_file,
                            uint32_t origin_line,
                            std::string_view origin_func) noexcept;
    void on_pdo_query_end(uintptr_t frame_ptr, bool is_error) noexcept;

    void on_curl_exec_begin(uintptr_t frame_ptr,
                            uint32_t handle_id,
                            std::string_view origin_file,
                            uint32_t origin_line,
                            std::string_view origin_func) noexcept;
    void on_curl_exec_end(uintptr_t frame_ptr, const HttpExecResult& res) noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }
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
        std::string sql;
    };

    struct PendingQuery {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint32_t origin_line = 0;
        QueryOp op = QueryOp::Query;
        std::string sql;
        std::string origin_file;
        std::string origin_func;
    };

    struct PendingHttp {
        uintptr_t frame_ptr = 0;
        uint64_t start_ns = 0;
        uint32_t handle_id = 0;
        uint32_t origin_line = 0;
        std::string origin_file;
        std::string origin_func;
    };

    FiberStack* find_or_create_fiber(uintptr_t ctx) noexcept;

    EventBuffer buffer_;
    SymbolTable symbols_;
    std::vector<FiberStack> fiber_stacks_;
    std::vector<QueryRecord> queries_;
    std::unordered_map<uint32_t, std::string> prepared_sqls_;
    std::vector<PendingPrepare> pending_prepares_;
    std::vector<PendingQuery> pending_queries_;
    std::vector<HttpRecord> http_requests_;
    std::vector<PendingHttp> pending_http_;
    std::unordered_set<uint32_t> seen_curl_handles_;
    size_t active_fiber_index_ = 0;
    uint32_t next_fiber_id_ = 1;
    std::string last_trace_path_;
    uint64_t request_count_ = 0;
    uint64_t request_start_ns_ = 0;
    uint64_t wall_start_ns_ = 0;
    uint64_t last_request_duration_ns_ = 0;
    uint64_t dropped_queries_ = 0;
    uint64_t dropped_http_ = 0;
    uint64_t socket_sent_count_ = 0;
    uint64_t socket_failed_count_ = 0;
    uint32_t pid_ = 0;
    Mode current_mode_ = Mode::AlwaysOn;
    bool initialized_ = false;
    bool request_active_ = false;
    bool trace_incomplete_ = false;
};

}  // namespace inspector
