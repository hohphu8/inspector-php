#include "inspector/runtime.hpp"

#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <limits>

#include "inspector/clock.hpp"
#include "inspector/socket_transport.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

bool Runtime::init(uint32_t buffer_capacity, bool memory_enabled) noexcept {
    if (!buffer_.allocate(buffer_capacity, memory_enabled)) {
        initialized_ = false;
        memory_enabled_ = false;
        return false;
    }

    if (!symbols_.reserve()) {
        (void)buffer_.allocate(0, false);
        initialized_ = false;
        memory_enabled_ = false;
        return false;
    }

    try {
        fiber_stacks_.clear();
        fiber_stacks_.reserve(8);
        FiberStack main_stack{};
        main_stack.ctx = 0;
        main_stack.fiber_id = 0;
        main_stack.frames.reserve(kInitialCallStackReserve);
        fiber_stacks_.push_back(std::move(main_stack));
        queries_.clear();
        queries_.reserve(64);
        prepared_sqls_.clear();
        pending_prepares_.clear();
        pending_queries_.clear();
        active_fiber_index_ = 0;
        next_fiber_id_ = 1;
        last_trace_path_.clear();
    } catch (...) {
        (void)buffer_.allocate(0);
        initialized_ = false;
        return false;
    }

    request_count_ = 0;
    request_start_ns_ = 0;
    wall_start_ns_ = 0;
    last_request_duration_ns_ = 0;
    dropped_queries_ = 0;
    dropped_http_ = 0;
    socket_sent_count_ = 0;
    socket_failed_count_ = 0;
    pid_ = static_cast<uint32_t>(::getpid());
    current_mode_ = Mode::AlwaysOn;
    request_active_ = false;
    trace_incomplete_ = false;
    memory_enabled_ = memory_enabled;
    initialized_ = true;
    return true;
}

void Runtime::shutdown() noexcept {
    (void)buffer_.allocate(0, false);
    symbols_.reset();
    fiber_stacks_.clear();
    fiber_stacks_.shrink_to_fit();
    queries_.clear();
    queries_.shrink_to_fit();
    prepared_sqls_.clear();
    pending_prepares_.clear();
    pending_queries_.clear();
    http_requests_.clear();
    http_requests_.shrink_to_fit();
    pending_http_.clear();
    pending_multi_http_.clear();
    next_multi_req_id_ = 1;
    seen_curl_handles_.clear();
    dropped_queries_ = 0;
    dropped_http_ = 0;
    active_fiber_index_ = 0;
    next_fiber_id_ = 1;
    last_trace_path_.clear();
    request_active_ = false;
    trace_incomplete_ = false;
    memory_enabled_ = false;
    initialized_ = false;
}

bool Runtime::set_memory_enabled(bool enabled) noexcept {
    if (!initialized_) {
        memory_enabled_ = false;
        return false;
    }
    if (enabled == memory_enabled_) {
        return true;
    }
    if (!buffer_.set_memory_enabled(enabled)) {
        memory_enabled_ = false;
        return false;
    }
    memory_enabled_ = enabled && (buffer_.capacity() == 0 || buffer_.has_memory());
    return true;
}

void Runtime::on_request_begin(bool enabled, Mode mode, int64_t start_memory_bytes) noexcept {
    if (!initialized_) {
        return;
    }

    // PHP-FPM forks workers after MINIT; refresh PID per request so workers
    // never collide on trace filenames or request counters.
    const auto current_pid = static_cast<uint32_t>(::getpid());
    if (pid_ != current_pid) {
        pid_ = current_pid;
        request_count_ = 0;
        socket_sent_count_ = 0;
        socket_failed_count_ = 0;
    }

    buffer_.reset();
    symbols_.reset();
    queries_.clear();
    prepared_sqls_.clear();
    pending_prepares_.clear();
    pending_queries_.clear();
    http_requests_.clear();
    pending_http_.clear();
    pending_multi_http_.clear();
    next_multi_req_id_ = 1;
    seen_curl_handles_.clear();
    dropped_queries_ = 0;
    dropped_http_ = 0;
    if (!fiber_stacks_.empty()) {
        fiber_stacks_.resize(1);
        fiber_stacks_[0].ctx = 0;
        fiber_stacks_[0].fiber_id = 0;
        fiber_stacks_[0].frames.clear();
    }
    active_fiber_index_ = 0;
    next_fiber_id_ = 1;
    last_trace_path_.clear();
    current_mode_ = mode;
    request_active_ = enabled;
    trace_incomplete_ = false;
    request_start_ns_ = 0;
    wall_start_ns_ = 0;

    if (!enabled) {
        return;
    }

    wall_start_ns_ = wall_now_ns();
    request_start_ns_ = monotonic_now_ns();
    ++request_count_;

    const Event begin_ev{
        .timestamp_ns = 0,
        .symbol_id = 0,
        .depth = 0,
        .type = EventType::RequestBegin,
        .flags = static_cast<uint8_t>(EventFlags::None),
    };
    if (memory_enabled_) {
        buffer_.push_with_memory(begin_ev, start_memory_bytes);
    } else {
        buffer_.push(begin_ev);
    }
}

void Runtime::on_request_end(const RequestMeta& meta) noexcept {
    if (!initialized_ || !request_active_) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    last_request_duration_ns_ = elapsed;

    uint8_t end_flags = static_cast<uint8_t>(EventFlags::None);
    if (buffer_.truncated() || trace_incomplete_) {
        end_flags |= static_cast<uint8_t>(EventFlags::Truncated);
    }

    const Event end_ev{
        .timestamp_ns = elapsed,
        .symbol_id = 0,
        .depth = 0,
        .type = EventType::RequestEnd,
        .flags = end_flags,
    };
    if (memory_enabled_) {
        buffer_.push_with_memory(end_ev, meta.end_memory_bytes);
    } else {
        buffer_.push(end_ev);
    }

    const bool truncated = buffer_.truncated();
    const bool has_file_sink = !meta.trace_dir.empty();
    const bool has_socket_sink = !meta.socket_path.empty();

    if (has_file_sink || has_socket_sink) {
        uint8_t hdr_flags = static_cast<uint8_t>(TraceFlags::None);
        if (truncated) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::Truncated);
        }
        if (trace_incomplete_) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::Incomplete);
        }
        if (dropped_queries_ > 0) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        }
        if (dropped_http_ > 0) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::HttpTruncated);
        }
        const auto mem_view = buffer_.memory_view();
        if (!mem_view.empty()) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::HasMemory);
        }

        TraceHeader header{};
        header.mode = static_cast<uint8_t>(current_mode_);
        header.flags = hdr_flags;
        header.pid = pid_;
        header.wall_start_ns = wall_start_ns_;
        header.duration_ns = elapsed;
        header.peak_memory_bytes = meta.peak_memory_bytes;
        header.dropped_events = buffer_.dropped();

        if (has_file_sink) {
            try {
                std::string path(meta.trace_dir);
                if (!path.empty() && path.back() != '/') {
                    path.push_back('/');
                }
                path.append("trace_");
                path.append(std::to_string(pid_));
                path.push_back('_');
                path.append(std::to_string(request_count_));
                path.append(".itrace");

                if (write_trace_file(path,
                                     header,
                                     meta.method,
                                     meta.uri,
                                     symbols_,
                                     buffer_.view(),
                                     queries_,
                                     http_requests_,
                                     mem_view)) {
                    last_trace_path_ = std::move(path);
                }
            } catch (...) {
                last_trace_path_.clear();
            }
        }

        if (has_socket_sink) {
            if (send_trace_unix_socket(meta.socket_path,
                                       header,
                                       meta.method,
                                       meta.uri,
                                       symbols_,
                                       buffer_.view(),
                                       meta.socket_timeout_ms,
                                       queries_,
                                       http_requests_,
                                       mem_view)) {
                ++socket_sent_count_;
            } else {
                ++socket_failed_count_;
            }
        }
    }

    if (!fiber_stacks_.empty()) {
        fiber_stacks_.resize(1);
        fiber_stacks_[0].frames.clear();
    }
    active_fiber_index_ = 0;
    request_active_ = false;
}

void Runtime::mark_incomplete() noexcept {
    trace_incomplete_ = true;
}

void Runtime::on_pdo_prepare_begin(uintptr_t frame_ptr,
                                   std::string_view sql,
                                   uint8_t driver_flags,
                                   bool defer_sql) noexcept {
    if (!request_active_ || (sql.empty() && !defer_sql)) {
        return;
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t start_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    try {
        const size_t len = std::min(sql.size(), kMaxSqlBytes);
        pending_prepares_.push_back(PendingPrepare{
            .frame_ptr = frame_ptr,
            .start_ns = start_ns,
            .driver_flags = static_cast<uint8_t>(
                driver_flags & static_cast<uint8_t>(QueryFlags::DriverMySQLi)),
            .sql = std::string(sql.data(), len),
        });
    } catch (...) {
        ++dropped_queries_;
    }
}

void Runtime::on_pdo_prepare_end(uintptr_t frame_ptr,
                                 uint32_t stmt_obj_handle,
                                 bool is_error,
                                 std::string_view origin_file,
                                 uint32_t origin_line,
                                 std::string_view origin_func,
                                 std::string_view resolved_sql) noexcept {
    if (!request_active_ || pending_prepares_.empty()) {
        return;
    }
    for (auto it = pending_prepares_.rbegin(); it != pending_prepares_.rend(); ++it) {
        if (it->frame_ptr == frame_ptr) {
            if (it->sql.empty() && !resolved_sql.empty()) {
                try {
                    const size_t len = std::min(resolved_sql.size(), kMaxSqlBytes);
                    it->sql.assign(resolved_sql.data(), len);
                } catch (...) {
                    ++dropped_queries_;
                    pending_prepares_.erase(std::next(it).base());
                    return;
                }
            }
            if (is_error) {
                if (!it->sql.empty()) {
                    if (queries_.size() >= kMaxQueriesPerRequest) {
                        ++dropped_queries_;
                    } else {
                        const uint64_t now = monotonic_now_ns();
                        const uint64_t end_ns =
                            (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
                        try {
                            QueryRecord rec;
                            rec.start_ns = it->start_ns;
                            rec.duration_ns =
                                (end_ns >= it->start_ns) ? (end_ns - it->start_ns) : 0;
                            rec.origin_line = origin_line;
                            rec.op = QueryOp::Prepare;
                            rec.flags = static_cast<uint8_t>(
                                static_cast<uint8_t>(QueryFlags::Error) | it->driver_flags);
                            rec.sql = std::move(it->sql);
                            rec.origin_file = std::string(origin_file);
                            rec.origin_func = std::string(origin_func);
                            queries_.push_back(std::move(rec));
                        } catch (...) {
                            ++dropped_queries_;
                        }
                    }
                }
            } else if (stmt_obj_handle != 0 && !it->sql.empty()) {
                try {
                    auto existing = prepared_sqls_.find(stmt_obj_handle);
                    if (existing != prepared_sqls_.end()) {
                        existing->second = std::move(it->sql);
                    } else if (prepared_sqls_.size() < kMaxQueriesPerRequest) {
                        prepared_sqls_.emplace(stmt_obj_handle, std::move(it->sql));
                    }
                } catch (...) {
                }
            }
            pending_prepares_.erase(std::next(it).base());
            return;
        }
    }
}

void Runtime::on_pdo_query_begin(uintptr_t frame_ptr,
                                 QueryOp op,
                                 std::string_view sql,
                                 uint32_t stmt_obj_handle,
                                 std::string_view origin_file,
                                 uint32_t origin_line,
                                 std::string_view origin_func,
                                 uint8_t driver_flags,
                                 bool defer_sql) noexcept {
    if (!request_active_) {
        return;
    }

    std::string_view resolved_sql = sql;
    if (resolved_sql.empty() && stmt_obj_handle != 0) {
        if (auto it = prepared_sqls_.find(stmt_obj_handle); it != prepared_sqls_.end()) {
            resolved_sql = it->second;
        }
    }
    if (resolved_sql.empty() && !defer_sql) {
        if (op == QueryOp::Execute) {
            ++dropped_queries_;
        }
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t start_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    try {
        const size_t len = std::min(resolved_sql.size(), kMaxSqlBytes);
        pending_queries_.push_back(PendingQuery{
            .frame_ptr = frame_ptr,
            .start_ns = start_ns,
            .origin_line = origin_line,
            .op = op,
            .driver_flags = static_cast<uint8_t>(
                driver_flags & static_cast<uint8_t>(QueryFlags::DriverMySQLi)),
            .sql = std::string(resolved_sql.data(), len),
            .origin_file = std::string(origin_file),
            .origin_func = std::string(origin_func),
        });
    } catch (...) {
        ++dropped_queries_;
    }
}

int64_t Runtime::on_pdo_query_end(uintptr_t frame_ptr,
                                  bool is_error,
                                  std::string_view resolved_sql,
                                  bool cancel) noexcept {
    if (!request_active_ || pending_queries_.empty()) {
        return -1;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t end_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    for (auto it = pending_queries_.rbegin(); it != pending_queries_.rend(); ++it) {
        if (it->frame_ptr == frame_ptr) {
            int64_t recorded_idx = -1;
            if (!cancel) {
                if (it->sql.empty() && !resolved_sql.empty()) {
                    try {
                        const size_t len = std::min(resolved_sql.size(), kMaxSqlBytes);
                        it->sql.assign(resolved_sql.data(), len);
                    } catch (...) {
                        ++dropped_queries_;
                        pending_queries_.erase(std::next(it).base());
                        return -1;
                    }
                }
                if (it->sql.empty()) {
                    if (!is_error) {
                        ++dropped_queries_;
                    }
                } else if (queries_.size() >= kMaxQueriesPerRequest) {
                    ++dropped_queries_;
                } else {
                    try {
                        QueryRecord rec;
                        rec.start_ns = it->start_ns;
                        rec.duration_ns =
                            (end_ns >= it->start_ns) ? (end_ns - it->start_ns) : 0;
                        rec.origin_line = it->origin_line;
                        rec.op = it->op;
                        rec.flags = static_cast<uint8_t>(
                            (is_error ? static_cast<uint8_t>(QueryFlags::Error)
                                      : static_cast<uint8_t>(QueryFlags::None)) |
                            it->driver_flags);
                        rec.sql = std::move(it->sql);
                        rec.origin_file = std::move(it->origin_file);
                        rec.origin_func = std::move(it->origin_func);
                        recorded_idx = static_cast<int64_t>(queries_.size());
                        queries_.push_back(std::move(rec));
                    } catch (...) {
                        recorded_idx = -1;
                        ++dropped_queries_;
                    }
                }
            }
            pending_queries_.erase(std::next(it).base());
            return recorded_idx;
        }
    }
    return -1;
}

void Runtime::mark_query_error(uint32_t query_idx) noexcept {
    if (!request_active_ || query_idx >= queries_.size()) {
        return;
    }
    queries_[query_idx].flags |= static_cast<uint8_t>(QueryFlags::Error);
}

void Runtime::record_dropped_query() noexcept {
    if (request_active_) {
        ++dropped_queries_;
    }
}

void Runtime::on_curl_exec_begin(uintptr_t frame_ptr,
                                 uint32_t handle_id,
                                 std::string_view origin_file,
                                 uint32_t origin_line,
                                 std::string_view origin_func) noexcept {
    if (!request_active_) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t start_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    try {
        pending_http_.push_back(PendingHttp{
            .frame_ptr = frame_ptr,
            .start_ns = start_ns,
            .handle_id = handle_id,
            .origin_line = origin_line,
            .origin_file = std::string(origin_file),
            .origin_func = std::string(origin_func),
        });
    } catch (...) {
        ++dropped_http_;
    }
}

namespace {

bool equals_ascii_ci(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

bool is_http_transfer(std::string_view scheme, std::string_view raw_url) noexcept {
    if (!scheme.empty()) {
        return equals_ascii_ci(scheme, "http") || equals_ascii_ci(scheme, "https");
    }
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.front()))) {
        raw_url.remove_prefix(1);
    }
    const size_t sep = raw_url.find("://");
    if (sep != std::string_view::npos) {
        const std::string_view url_scheme = raw_url.substr(0, sep);
        return equals_ascii_ci(url_scheme, "http") || equals_ascii_ci(url_scheme, "https");
    }
    // Also reject explicit non-HTTP colon schemes like "file:/etc/passwd" or "mailto:...".
    const size_t colon = raw_url.find(':');
    const size_t slash = raw_url.find('/');
    if (colon != std::string_view::npos && (slash == std::string_view::npos || colon < slash)) {
        const std::string_view prefix = raw_url.substr(0, colon);
        if (equals_ascii_ci(prefix, "file") || equals_ascii_ci(prefix, "ftp") ||
            equals_ascii_ci(prefix, "ftps") || equals_ascii_ci(prefix, "sftp") ||
            equals_ascii_ci(prefix, "scp") || equals_ascii_ci(prefix, "gopher") ||
            equals_ascii_ci(prefix, "dict") || equals_ascii_ci(prefix, "ldap") ||
            equals_ascii_ci(prefix, "ldaps") || equals_ascii_ci(prefix, "smtp") ||
            equals_ascii_ci(prefix, "smtps") || equals_ascii_ci(prefix, "imap") ||
            equals_ascii_ci(prefix, "pop3")) {
            return false;
        }
    }
    return true;
}

}  // namespace

void Runtime::record_http_completion(uint64_t start_ns,
                                     uint64_t end_ns,
                                     uint32_t handle_id,
                                     uint32_t origin_line,
                                     std::string origin_file,
                                     std::string origin_func,
                                     const HttpExecResult& res,
                                     bool force_async,
                                     bool extra_error) noexcept {
    // Skip non-HTTP transfers (e.g. file://, ftp://) before consuming HTTP quota
    // or recording handle reuse.
    if (!is_http_transfer(res.scheme, res.raw_url)) {
        return;
    }

    bool handle_reused = res.handle_reused;
    if (!handle_reused && handle_id != 0) {
        if (seen_curl_handles_.find(handle_id) != seen_curl_handles_.end()) {
            handle_reused = true;
        } else if (seen_curl_handles_.size() < kMaxHttpRequestsPerRequest) {
            try {
                seen_curl_handles_.insert(handle_id);
            } catch (...) {
            }
        }
    }

    if (http_requests_.size() >= kMaxHttpRequestsPerRequest) {
        ++dropped_http_;
        return;
    }

    try {
        const SanitizedUrl clean = sanitize_http_url(res.raw_url);
        std::string method_str;
        if (res.method.empty()) {
            method_str = "GET";
        } else {
            method_str.reserve(std::min<size_t>(res.method.size(), 16));
            for (size_t i = 0; i < res.method.size() && i < 16; ++i) {
                method_str.push_back(static_cast<char>(
                    std::toupper(static_cast<unsigned char>(res.method[i]))));
            }
        }

        const bool is_async = force_async || res.is_async;
        uint8_t flags = static_cast<uint8_t>(HttpFlags::None);
        if (res.is_error || extra_error || res.curl_errno != 0 || res.status_code == 0 ||
            res.status_code >= 400) {
            flags |= static_cast<uint8_t>(HttpFlags::Error);
        }
        if (handle_reused) {
            flags |= static_cast<uint8_t>(HttpFlags::HandleReused);
        }
        if (res.connection_reused) {
            flags |= static_cast<uint8_t>(HttpFlags::ConnectionReused);
        }
        if (is_async) {
            flags |= static_cast<uint8_t>(HttpFlags::Async);
        }

        const uint64_t elapsed_ns = (end_ns >= start_ns) ? (end_ns - start_ns) : 0;
        uint64_t duration_ns = elapsed_ns;
        if (is_async && res.libcurl_total_ns > 0 &&
            (elapsed_ns == 0 || res.libcurl_total_ns < elapsed_ns)) {
            // In curl_multi_*, info_read/remove_handle may run after slower sibling transfers;
            // libcurl's total_time_us preserves the true concurrent span duration.
            duration_ns = res.libcurl_total_ns;
        }

        HttpRecord rec;
        rec.start_ns = start_ns;
        rec.duration_ns = duration_ns;
        rec.dns_ns = res.dns_ns;
        rec.connect_ns = res.connect_ns;
        rec.tls_ns = res.tls_ns;
        rec.ttfb_ns = res.ttfb_ns;
        rec.download_ns = res.download_ns;
        rec.upload_bytes = res.upload_bytes;
        rec.download_bytes = res.download_bytes;
        rec.origin_line = origin_line;
        rec.status_code = res.status_code;
        rec.curl_errno = res.curl_errno;
        rec.redirect_count = res.redirect_count;
        rec.flags = flags;
        rec.method = std::move(method_str);
        rec.host = clean.host;
        rec.path = clean.path;
        rec.origin_file = std::move(origin_file);
        rec.origin_func = std::move(origin_func);
        http_requests_.push_back(std::move(rec));
    } catch (...) {
        ++dropped_http_;
    }
}

void Runtime::on_curl_exec_end(uintptr_t frame_ptr, const HttpExecResult& res) noexcept {
    if (!request_active_ || pending_http_.empty()) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t end_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    for (auto it = pending_http_.rbegin(); it != pending_http_.rend(); ++it) {
        if (it->frame_ptr == frame_ptr) {
            PendingHttp pending = std::move(*it);
            pending_http_.erase(std::next(it).base());
            record_http_completion(pending.start_ns,
                                   end_ns,
                                   pending.handle_id,
                                   pending.origin_line,
                                   std::move(pending.origin_file),
                                   std::move(pending.origin_func),
                                   res,
                                   false,
                                   false);
            return;
        }
    }
}

uint64_t Runtime::on_curl_multi_add(uint64_t mh_key,
                                    std::string_view origin_file,
                                    uint32_t origin_line,
                                    std::string_view origin_func) noexcept {
    if (!request_active_) {
        return 0;
    }
    if (pending_multi_http_.size() >= kMaxPendingMultiHttp) {
        ++dropped_http_;
        return 0;
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    try {
        const uint64_t id = next_multi_req_id_++;
        pending_multi_http_.emplace(id,
                                    PendingMultiHttp{
                                        .mh_key = mh_key,
                                        .start_ns = elapsed,
                                        .origin_line = origin_line,
                                        .started = false,
                                        .callback_error = false,
                                        .origin_file = std::string(origin_file),
                                        .origin_func = std::string(origin_func),
                                    });
        return id;
    } catch (...) {
        ++dropped_http_;
        return 0;
    }
}

void Runtime::on_curl_multi_exec_begin(uint64_t mh_key) noexcept {
    if (!request_active_ || pending_multi_http_.empty()) {
        return;
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    for (auto& [id, entry] : pending_multi_http_) {
        (void)id;
        if (entry.mh_key == mh_key && !entry.started) {
            entry.started = true;
            entry.start_ns = elapsed;
        }
    }
}

void Runtime::on_curl_multi_exec_end(uint64_t mh_key) noexcept {
    (void)mh_key;
}

void Runtime::on_curl_multi_mark_error(uint64_t multi_req_id) noexcept {
    auto it = pending_multi_http_.find(multi_req_id);
    if (it != pending_multi_http_.end()) {
        it->second.callback_error = true;
    }
}

bool Runtime::is_curl_multi_pending_started(uint64_t multi_req_id) const noexcept {
    auto it = pending_multi_http_.find(multi_req_id);
    return it != pending_multi_http_.end() && it->second.started;
}

uint64_t Runtime::curl_multi_pending_mh(uint64_t multi_req_id) const noexcept {
    auto it = pending_multi_http_.find(multi_req_id);
    return (it != pending_multi_http_.end()) ? it->second.mh_key : 0;
}

void Runtime::on_curl_multi_cancel(uint64_t multi_req_id) noexcept {
    pending_multi_http_.erase(multi_req_id);
}

void Runtime::on_curl_multi_cancel_mh(uint64_t mh_key) noexcept {
    for (auto it = pending_multi_http_.begin(); it != pending_multi_http_.end();) {
        if (it->second.mh_key == mh_key) {
            it = pending_multi_http_.erase(it);
        } else {
            ++it;
        }
    }
}

void Runtime::on_curl_multi_finish(uint64_t multi_req_id, const HttpExecResult& res) noexcept {
    if (!request_active_) {
        return;
    }
    auto it = pending_multi_http_.find(multi_req_id);
    if (it == pending_multi_http_.end()) {
        return;
    }
    PendingMultiHttp pending = std::move(it->second);
    pending_multi_http_.erase(it);

    const uint64_t now = monotonic_now_ns();
    const uint64_t end_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    record_http_completion(pending.start_ns,
                           end_ns,
                           0,
                           pending.origin_line,
                           std::move(pending.origin_file),
                           std::move(pending.origin_func),
                           res,
                           true,
                           pending.callback_error);
}

Runtime::FiberStack* Runtime::find_or_create_fiber(uintptr_t ctx) noexcept {
    FiberStack* free_slot = nullptr;
    for (size_t i = 0; i < fiber_stacks_.size(); ++i) {
        auto& slot = fiber_stacks_[i];
        if (slot.ctx == ctx) {
            return &slot;
        }
        if (i > 0 && free_slot == nullptr && slot.ctx == 0) {
            free_slot = &slot;
        }
    }

    if (free_slot != nullptr) {
        free_slot->ctx = ctx;
        free_slot->fiber_id = next_fiber_id_++;
        free_slot->frames.clear();
        return free_slot;
    }

    try {
        FiberStack fs{};
        fs.ctx = ctx;
        fs.fiber_id = next_fiber_id_++;
        fs.frames.reserve(64);
        fiber_stacks_.push_back(std::move(fs));
        return &fiber_stacks_.back();
    } catch (...) {
        return nullptr;
    }
}

void Runtime::on_fiber_switch(uintptr_t from_ctx, uintptr_t to_ctx, int64_t memory_bytes) noexcept {
    if (!is_func_tracing_active() || fiber_stacks_.empty()) {
        return;
    }

    // Bind main fiber context on the first switch out of main.
    if (fiber_stacks_[0].ctx == 0 && from_ctx != 0) {
        fiber_stacks_[0].ctx = from_ctx;
    }

    FiberStack* target = find_or_create_fiber(to_ctx);
    if (target == nullptr) {
        mark_incomplete();
        return;
    }

    active_fiber_index_ = static_cast<size_t>(target - fiber_stacks_.data());
    const uint16_t clamped_depth = static_cast<uint16_t>(
        std::min<size_t>(target->frames.size(), std::numeric_limits<uint16_t>::max()));

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    const Event sw_ev{
        .timestamp_ns = elapsed,
        .symbol_id = target->fiber_id,
        .depth = clamped_depth,
        .type = EventType::FiberSwitch,
        .flags = static_cast<uint8_t>(EventFlags::None),
    };
    if (memory_enabled_) {
        buffer_.push_with_memory(sw_ev, memory_bytes);
    } else {
        buffer_.push(sw_ev);
    }
}

void Runtime::on_fiber_destroy(uintptr_t ctx) noexcept {
    if (!request_active_ || ctx == 0 || fiber_stacks_.size() <= 1) {
        return;
    }

    // Keep index 0 (main fiber); only clear destroyed child fiber stacks.
    for (size_t i = 1; i < fiber_stacks_.size(); ++i) {
        if (fiber_stacks_[i].ctx == ctx) {
            fiber_stacks_[i].frames.clear();
            fiber_stacks_[i].ctx = 0;
            return;
        }
    }
}

void Runtime::on_func_begin(uintptr_t frame_ptr,
                            uint32_t symbol_id,
                            uint8_t flags,
                            int64_t memory_bytes) noexcept {
    if (!is_func_tracing_active() || fiber_stacks_.empty()) {
        return;
    }

    auto& frames = fiber_stacks_[active_fiber_index_].frames;
    const size_t depth = frames.size();
    const uint16_t clamped_depth = static_cast<uint16_t>(
        std::min<size_t>(depth, std::numeric_limits<uint16_t>::max()));

    try {
        frames.push_back(Frame{frame_ptr, symbol_id, flags});
    } catch (...) {
        // Stop function tracing for this request to prevent shadow stack desync.
        mark_incomplete();
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    const Event ev{
        .timestamp_ns = elapsed,
        .symbol_id = symbol_id,
        .depth = clamped_depth,
        .type = EventType::FuncBegin,
        .flags = flags,
    };
    if (memory_enabled_) {
        buffer_.push_with_memory(ev, memory_bytes);
    } else {
        buffer_.push(ev);
    }
}

void Runtime::on_func_end(uintptr_t frame_ptr,
                          uint8_t extra_flags,
                          int64_t memory_bytes) noexcept {
    if (!is_func_tracing_active() || fiber_stacks_.empty()) {
        return;
    }

    auto& frames = fiber_stacks_[active_fiber_index_].frames;
    if (frames.empty()) {
        mark_incomplete();
        return;
    }

    const Frame frame = frames.back();
    if (frame_ptr != 0 && frame.frame_ptr != 0 && frame.frame_ptr != frame_ptr) {
        mark_incomplete();
        return;
    }
    frames.pop_back();

    const size_t depth = frames.size();
    const uint16_t clamped_depth = static_cast<uint16_t>(
        std::min<size_t>(depth, std::numeric_limits<uint16_t>::max()));

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    const Event ev{
        .timestamp_ns = elapsed,
        .symbol_id = frame.symbol_id,
        .depth = clamped_depth,
        .type = EventType::FuncEnd,
        .flags = static_cast<uint8_t>(frame.flags | extra_flags),
    };
    if (memory_enabled_) {
        buffer_.push_with_memory(ev, memory_bytes);
    } else {
        buffer_.push(ev);
    }
}

RuntimeStats Runtime::stats() const noexcept {
    return RuntimeStats{
        .request_count = request_count_,
        .last_request_duration_ns = last_request_duration_ns_,
        .event_count = static_cast<uint64_t>(buffer_.size()),
        .dropped_count = buffer_.dropped(),
        .symbol_count = static_cast<uint64_t>(symbols_.size()),
        .query_count = static_cast<uint64_t>(queries_.size()),
        .dropped_queries = dropped_queries_,
        .http_count = static_cast<uint64_t>(http_requests_.size()),
        .dropped_http = dropped_http_,
        .memory_sample_count = static_cast<uint64_t>(buffer_.memory_view().size()),
        .socket_sent_count = socket_sent_count_,
        .socket_failed_count = socket_failed_count_,
        .buffer_capacity = static_cast<uint32_t>(buffer_.capacity()),
        .event_size = static_cast<uint32_t>(sizeof(Event)),
        .pid = pid_,
        .active = request_active_,
        .incomplete = trace_incomplete_ || (buffer_.dropped() > 0) || (dropped_queries_ > 0) ||
                      (dropped_http_ > 0),
        .memory_enabled = memory_enabled_,
        .mode = current_mode_,
    };
}

}  // namespace inspector
