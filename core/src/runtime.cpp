#include "inspector/runtime.hpp"

#include <sys/random.h>
#include <unistd.h>

#include <algorithm>
#include <cctype>
#include <limits>

#include "inspector/clock.hpp"
#include "inspector/query.hpp"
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
    dropped_errors_ = 0;
    errors_.clear();
    socket_sent_count_ = 0;
    socket_failed_count_ = 0;
    suppressed_count_ = 0;
    pid_ = static_cast<uint32_t>(::getpid());
    seed_prng();
    current_mode_ = Mode::AlwaysOn;
    trigger_cfg_ = TriggerConfig{};
    head_decision_ = HeadTriggerDecision{};
    trace_context_ = TraceContext{};
    last_trigger_reasons_ = 0;
    distributed_tracing_enabled_ = false;
    trigger_policy_active_ = false;
    manual_triggered_ = false;
    request_active_ = false;
    trace_incomplete_ = false;
    memory_enabled_ = memory_enabled;
    initialized_ = true;
    return true;
}

void Runtime::seed_prng() noexcept {
    uint64_t ent = 0;
    if (::getrandom(&ent, sizeof(ent), GRND_NONBLOCK) != static_cast<ssize_t>(sizeof(ent))) {
        ent = 0;
    }
    uint64_t s = ent ^ (static_cast<uint64_t>(pid_) << 32) ^ monotonic_now_ns() ^ wall_now_ns();
    // SplitMix64 avalanche to ensure non-zero well-mixed state even on low-entropy clocks.
    s += 0x9e3779b97f4a7c15ULL;
    s = (s ^ (s >> 30)) * 0xbf58476d1ce4e5b9ULL;
    s = (s ^ (s >> 27)) * 0x94d049bb133111ebULL;
    s = s ^ (s >> 31);
    prng_state_ = (s != 0) ? s : 0x2545f4914f6cdd1dULL;
}

uint64_t Runtime::next_random_u64() noexcept {
    if (prng_state_ == 0) {
        seed_prng();
    }
    uint64_t x = prng_state_;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    prng_state_ = x;
    return x * 0x2545f4914f6cdd1dULL;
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
    errors_.clear();
    errors_.shrink_to_fit();
    exc_meta_.clear();
    exc_meta_.shrink_to_fit();
    dropped_exc_meta_.clear();
    dropped_exc_meta_.shrink_to_fit();
    throw_seq_ = 0;
    redis_commands_.clear();
    redis_commands_.shrink_to_fit();
    pending_redis_.clear();
    dropped_queries_ = 0;
    dropped_http_ = 0;
    dropped_errors_ = 0;
    dropped_redis_ = 0;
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
    // never collide on trace filenames, request counters, or PRNG streams.
    const auto current_pid = static_cast<uint32_t>(::getpid());
    if (pid_ != current_pid) {
        pid_ = current_pid;
        request_count_ = 0;
        socket_sent_count_ = 0;
        socket_failed_count_ = 0;
        suppressed_count_ = 0;
        seed_prng();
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
    errors_.clear();
    exc_meta_.clear();
    dropped_exc_meta_.clear();
    throw_seq_ = 0;
    redis_commands_.clear();
    pending_redis_.clear();
    dropped_queries_ = 0;
    dropped_http_ = 0;
    dropped_errors_ = 0;
    dropped_redis_ = 0;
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
    trigger_policy_active_ = false;
    manual_triggered_ = false;
    has_active_error_ = false;
    distributed_tracing_enabled_ = false;
    trace_context_ = TraceContext{};
    head_decision_ = HeadTriggerDecision{};
    head_decision_.should_record = enabled;
    head_decision_.force_emit = enabled;
    last_trigger_reasons_ = 0;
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

bool Runtime::on_request_begin_triggered(bool enabled,
                                         Mode mode,
                                         int64_t start_memory_bytes,
                                         const TriggerConfig& cfg,
                                         std::string_view uri,
                                         std::string_view header_value,
                                         std::string_view query_value,
                                         std::string_view cookie_value,
                                         bool distributed_tracing,
                                         std::string_view incoming_traceparent,
                                         std::string_view service_name) noexcept {
    if (!initialized_) {
        return false;
    }

    // Refresh PID and PRNG before head sampling and trace ID generation so forked
    // PHP-FPM workers always produce independent sampling and trace ID streams.
    const auto current_pid = static_cast<uint32_t>(::getpid());
    if (pid_ != current_pid) {
        pid_ = current_pid;
        request_count_ = 0;
        socket_sent_count_ = 0;
        socket_failed_count_ = 0;
        suppressed_count_ = 0;
        seed_prng();
    }

    if (!enabled) {
        on_request_begin(false, mode, start_memory_bytes);
        trigger_cfg_ = cfg;
        trigger_policy_active_ = true;
        head_decision_ = HeadTriggerDecision{};
        head_decision_.effective_mode = resolve_effective_trigger_mode(cfg);
        head_decision_.should_record = false;
        head_decision_.force_emit = false;
        return false;
    }

    ParsedTraceparent parsed_tp{};
    const bool has_valid_tp =
        distributed_tracing && !incoming_traceparent.empty() &&
        parse_traceparent(incoming_traceparent, parsed_tp);
    const bool tp_sampled = has_valid_tp && ((parsed_tp.trace_flags & 0x01U) != 0);

    const HeadTriggerDecision decision = evaluate_head_trigger(
        cfg, uri, header_value, query_value, cookie_value, next_random_u64(), tp_sampled);
    on_request_begin(decision.should_record, mode, start_memory_bytes);
    trigger_cfg_ = cfg;
    head_decision_ = decision;
    trigger_policy_active_ = true;
    distributed_tracing_enabled_ = distributed_tracing;
    manual_triggered_ = false;
    last_trigger_reasons_ = decision.head_reasons;

    if (distributed_tracing) {
        TraceContext tc{};
        if (has_valid_tp) {
            tc.trace_id_hi = parsed_tp.trace_id_hi;
            tc.trace_id_lo = parsed_tp.trace_id_lo;
            tc.parent_span_id = parsed_tp.parent_span_id;
        } else {
            tc.trace_id_hi = next_random_u64();
            tc.trace_id_lo = next_random_u64();
            if (tc.trace_id_hi == 0 && tc.trace_id_lo == 0) {
                tc.trace_id_lo = 1;
            }
            tc.parent_span_id = 0;
        }
        tc.span_id = next_random_u64();
        if (tc.span_id == 0) {
            tc.span_id = 1;
        }
        tc.trace_flags = decision.should_record ? 0x01U : 0x00U;
        try {
            tc.service_name = sanitize_service_name(service_name);
        } catch (...) {
            tc.service_name.clear();
        }
        trace_context_ = std::move(tc);
    }

    if (!decision.should_record) {
        ++suppressed_count_;
    }
    return decision.should_record;
}

std::string Runtime::current_traceparent() const {
    if (!initialized_ || !distributed_tracing_enabled_ || !trace_context_.has_trace_id() ||
        !trace_context_.has_span_id()) {
        return {};
    }
    return format_traceparent(trace_context_.trace_id_hi,
                              trace_context_.trace_id_lo,
                              trace_context_.span_id,
                              trace_context_.trace_flags);
}

uint64_t Runtime::allocate_child_span_id() noexcept {
    if (!initialized_ || !request_active_ || !distributed_tracing_enabled_ ||
        !trace_context_.has_trace_id()) {
        return 0;
    }
    uint64_t id = next_random_u64();
    if (id == 0) {
        id = 1;
    }
    return id;
}

bool Runtime::trigger_manual() noexcept {
    if (!initialized_ || !request_active_) {
        return false;
    }
    manual_triggered_ = true;
    last_trigger_reasons_ |= static_cast<uint32_t>(TriggerReason::Manual);
    return true;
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

    uint32_t trigger_flags = manual_triggered_ ? static_cast<uint32_t>(TriggerReason::Manual) : 0U;
    if (trigger_policy_active_) {
        bool has_n_plus_one = false;
        if (trigger_cfg_.on_n_plus_one && !queries_.empty()) {
            try {
                const QueryAnalysis qa = analyze_queries(queries_);
                has_n_plus_one = (qa.n_plus_one_groups > 0);
            } catch (...) {
                has_n_plus_one = false;
            }
        }

        const TailTriggerDecision tail = evaluate_tail_trigger(trigger_cfg_,
                                                               head_decision_,
                                                               manual_triggered_,
                                                               elapsed,
                                                               meta.peak_memory_bytes,
                                                               has_active_error_,
                                                               has_n_plus_one);
        trigger_flags = tail.trigger_reasons;
        last_trigger_reasons_ = trigger_flags;
        if (!tail.should_emit) {
            ++suppressed_count_;
            request_active_ = false;
            return;
        }
    } else {
        last_trigger_reasons_ = trigger_flags;
    }

    const bool truncated = buffer_.truncated();
    const bool has_file_sink = !meta.trace_dir.empty();
    const bool has_socket_sink = !meta.socket_path.empty();

    if (has_file_sink || has_socket_sink) {
        std::string sanitized_uri;
        std::string_view emit_uri = meta.uri;
        if (trigger_policy_active_ && !trigger_cfg_.query_param.empty() && !meta.uri.empty()) {
            try {
                sanitized_uri = redact_uri_query_param(meta.uri, trigger_cfg_.query_param);
                emit_uri = sanitized_uri;
            } catch (...) {
                // Retain only the path if rewriting query parameters fails.
                emit_uri = meta.uri.substr(0, meta.uri.find_first_of("?#"));
            }
        }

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
        if (dropped_errors_ > 0) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::ErrorsTruncated);
        }
        if (dropped_redis_ > 0) {
            hdr_flags |= static_cast<uint8_t>(TraceFlags::RedisTruncated);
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

        const TraceContext* emit_tc =
            (distributed_tracing_enabled_ && trace_context_.has_trace_id()) ? &trace_context_
                                                                            : nullptr;
        if (emit_tc != nullptr) {
            trace_context_.trace_flags = 0x01U;
        }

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
                                     emit_uri,
                                     symbols_,
                                     buffer_.view(),
                                     queries_,
                                     http_requests_,
                                     mem_view,
                                     errors_,
                                     redis_commands_,
                                     trigger_flags,
                                     emit_tc)) {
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
                                       emit_uri,
                                       symbols_,
                                       buffer_.view(),
                                       meta.socket_timeout_ms,
                                       queries_,
                                       http_requests_,
                                       mem_view,
                                       errors_,
                                       redis_commands_,
                                       trigger_flags,
                                       emit_tc)) {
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
    exc_meta_.clear();
    dropped_exc_meta_.clear();
    throw_seq_ = 0;
    pending_redis_.clear();
    active_fiber_index_ = 0;
    request_active_ = false;
}

void Runtime::mark_incomplete() noexcept {
    trace_incomplete_ = true;
}

void Runtime::record_exception_meta(int64_t error_idx,
                                    std::string_view type_name,
                                    std::string_view raw_message,
                                    std::string_view file,
                                    uint32_t line,
                                    bool has_custom_to_string) noexcept {
    try {
        ExceptionMeta meta;
        meta.error_idx = error_idx;
        meta.last_throw_seq = ++throw_seq_;
        // PHP formats anonymous classes up to the first NUL byte in ce->name, and
        // zend_exception_error()'s "%s" formatting stops at the first NUL byte in
        // either ce->name or the message.
        const size_t nul = type_name.find('\0');
        meta.is_anonymous = (nul != std::string_view::npos);
        const std::string_view disp_cls = meta.is_anonymous ? type_name.substr(0, nul) : type_name;
        meta.display_class = truncate_utf8(disp_cls, 256);
        constexpr size_t kPrefixCap = 256;
        const size_t msg_nul = raw_message.find('\0');
        const std::string_view c_msg =
            (msg_nul == std::string_view::npos) ? raw_message : raw_message.substr(0, msg_nul);
        meta.raw_msg_truncated = (msg_nul != std::string_view::npos) || (c_msg.size() > kPrefixCap);
        meta.raw_msg_prefix.assign(c_msg.data(), std::min(c_msg.size(), kPrefixCap));
        meta.has_custom_to_string = has_custom_to_string;
        meta.file = truncate_utf8(file, 512);
        meta.line = line;

        if (error_idx >= 0) {
            // Bounded naturally by kMaxErrorsPerRequest (<= 1024), so NO recorded exception
            // is ever evicted before request end (even when finally throws > 512 exceptions).
            exc_meta_.push_back(std::move(meta));
        } else {
            if (dropped_exc_meta_.size() >= 64) {
                dropped_exc_meta_.erase(dropped_exc_meta_.begin());
            }
            dropped_exc_meta_.push_back(std::move(meta));
        }
    } catch (...) {
    }
}

int64_t Runtime::on_error(ErrorKind kind,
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
                          bool has_custom_to_string) noexcept {
    if (!request_active_) {
        return -1;
    }
    const bool suppressed = (flags & static_cast<uint8_t>(ErrorFlags::Suppressed)) != 0;
    const bool uncaught = (flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0;
    if (!suppressed || uncaught) {
        has_active_error_ = true;
    }
    if (errors_.size() >= kMaxErrorsPerRequest) {
        ++dropped_errors_;
        if (kind == ErrorKind::Exception) {
            record_exception_meta(-1, type_name, message, file, line, has_custom_to_string);
        }
        return -1;
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t ts = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    const uint32_t fiber_id =
        (!fiber_stacks_.empty() && active_fiber_index_ < fiber_stacks_.size())
            ? fiber_stacks_[active_fiber_index_].fiber_id
            : 0;
    try {
        ErrorRecord rec;
        rec.timestamp_ns = ts;
        rec.code = code;
        rec.line = line;
        rec.origin_line = origin_line;
        rec.fiber_id = fiber_id;
        rec.rethrow_count = 0;
        rec.kind = kind;
        rec.severity = severity;
        rec.flags = flags;
        rec.type_name = truncate_utf8(type_name, 256);
        rec.message = sanitize_error_message(message, kMaxErrorMsgBytes);
        rec.file = truncate_utf8(file, 512);
        rec.origin_file = truncate_utf8(origin_file, 512);
        rec.origin_func = truncate_utf8(origin_func, 256);
        rec.stack_trace = truncate_utf8(stack_trace, kMaxErrorStackBytes);
        const int64_t idx = static_cast<int64_t>(errors_.size());
        errors_.push_back(std::move(rec));
        if (kind == ErrorKind::Exception) {
            record_exception_meta(idx, type_name, message, file, line, has_custom_to_string);
        }
        return idx;
    } catch (...) {
        ++dropped_errors_;
        return -1;
    }
}

void Runtime::on_error_rethrow(uint32_t error_idx) noexcept {
    if (!request_active_ || error_idx >= errors_.size()) {
        return;
    }
    auto& rec = errors_[error_idx];
    rec.flags = static_cast<uint8_t>(rec.flags | static_cast<uint8_t>(ErrorFlags::Rethrown));
    if (rec.rethrow_count < std::numeric_limits<uint16_t>::max()) {
        ++rec.rethrow_count;
    }
    if (rec.kind == ErrorKind::Exception) {
        const uint64_t seq = ++throw_seq_;
        for (size_t i = exc_meta_.size(); i > 0; --i) {
            if (exc_meta_[i - 1].error_idx == static_cast<int64_t>(error_idx)) {
                exc_meta_[i - 1].last_throw_seq = seq;
                break;
            }
        }
    }
}

void Runtime::mark_error_uncaught(uint32_t error_idx) noexcept {
    if (!request_active_ || error_idx >= errors_.size()) {
        return;
    }
    auto& rec = errors_[error_idx];
    rec.flags = static_cast<uint8_t>(rec.flags | static_cast<uint8_t>(ErrorFlags::Uncaught));
    rec.severity = ErrorSeverity::Fatal;
    has_active_error_ = true;
}

void Runtime::mark_error_fatal(uint32_t error_idx) noexcept {
    if (!request_active_ || error_idx >= errors_.size()) {
        return;
    }
    errors_[error_idx].severity = ErrorSeverity::Fatal;
    has_active_error_ = true;
}

bool Runtime::try_mark_uncaught_exception(std::string_view file,
                                          uint32_t line,
                                          std::string_view error_message) noexcept {
    if (!request_active_ || (exc_meta_.empty() && dropped_exc_meta_.empty())) {
        return false;
    }
    try {
        const std::string norm_file = truncate_utf8(file, 512);
        const std::string line_str = std::to_string(line);

        // Helper: find the latest position where this candidate's standard PHP exception
        // header appears in PHP's "Uncaught ...\n\nNext ..." message. Outermost uncaught
        // exception is ALWAYS the last header in the chain.
        auto match_header_pos = [&](const ExceptionMeta& m) -> size_t {
            if (error_message.empty() || m.display_class.empty()) {
                return std::string_view::npos;
            }
            std::string expected;
            expected.reserve(m.display_class.size() + m.raw_msg_prefix.size() +
                             norm_file.size() + line_str.size() + 10);
            expected.append(m.display_class);
            if (!m.is_anonymous) {
                if (!m.raw_msg_prefix.empty()) {
                    expected.append(": ");
                    expected.append(m.raw_msg_prefix);
                    if (!m.raw_msg_truncated) {
                        expected.append(" in ");
                        expected.append(norm_file);
                        expected.push_back(':');
                        expected.append(line_str);
                    }
                } else if (!m.raw_msg_truncated) {
                    expected.append(" in ");
                    expected.append(norm_file);
                    expected.push_back(':');
                    expected.append(line_str);
                }
            }

            size_t best_pos = std::string_view::npos;
            if (error_message.size() >= 9 + expected.size() &&
                error_message.substr(0, 9) == "Uncaught " &&
                error_message.compare(9, expected.size(), expected) == 0) {
                best_pos = 9;
            }
            size_t search = 0;
            while (search < error_message.size()) {
                const size_t next = error_message.find("\n\nNext ", search);
                if (next == std::string_view::npos) {
                    break;
                }
                const size_t hdr_pos = next + 7;
                if (hdr_pos + expected.size() <= error_message.size() &&
                    error_message.compare(hdr_pos, expected.size(), expected) == 0) {
                    best_pos = hdr_pos;
                }
                search = hdr_pos;
            }
            return best_pos;
        };

        const ExceptionMeta* best_exact = nullptr;
        size_t best_exact_pos = 0;
        const ExceptionMeta* best_custom = nullptr;
        const ExceptionMeta* best_fallback = nullptr;

        auto consider = [&](const ExceptionMeta& m) {
            if (m.file != norm_file || m.line != line) {
                return;
            }
            const size_t pos = match_header_pos(m);
            if (pos != std::string_view::npos) {
                if (best_exact == nullptr || pos > best_exact_pos ||
                    (pos == best_exact_pos && m.last_throw_seq > best_exact->last_throw_seq)) {
                    best_exact = &m;
                    best_exact_pos = pos;
                }
            }
            if (m.has_custom_to_string) {
                if (best_custom == nullptr || m.last_throw_seq > best_custom->last_throw_seq) {
                    best_custom = &m;
                }
            }
            if (best_fallback == nullptr || m.last_throw_seq > best_fallback->last_throw_seq) {
                best_fallback = &m;
            }
        };

        for (const auto& m : exc_meta_) {
            consider(m);
        }
        for (const auto& m : dropped_exc_meta_) {
            consider(m);
        }

        const ExceptionMeta* chosen = best_exact;
        if (chosen == nullptr) {
            if (best_custom != nullptr) {
                chosen = best_custom;
            } else if (error_message.empty()) {
                // Direct unit-test / metadata-only call without formatted message.
                chosen = best_fallback;
            }
        }
        if (chosen == nullptr) {
            return false;
        }
        if (chosen->error_idx >= 0 &&
            static_cast<size_t>(chosen->error_idx) < errors_.size()) {
            mark_error_uncaught(static_cast<uint32_t>(chosen->error_idx));
        } else {
            has_active_error_ = true;
        }
        // Even when chosen->error_idx == -1 (dropped at cap), return true so we do not
        // duplicate the wrapper E_ERROR or falsely promote an earlier caught exception.
        return true;
    } catch (...) {
    }
    return false;
}

void Runtime::on_redis_begin(uintptr_t frame_ptr,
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
                             uint8_t extra_flags) noexcept {
    if (!request_active_) {
        return;
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t start_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    const uint32_t fiber_id =
        (!fiber_stacks_.empty() && active_fiber_index_ < fiber_stacks_.size())
            ? fiber_stacks_[active_fiber_index_].fiber_id
            : 0;
    try {
        std::string upper_cmd = normalize_redis_command(command);
        if (upper_cmd.empty()) {
            return;
        }
        std::string key_pat;
        if (is_redis_auth_command(upper_cmd)) {
            key_pat = "<redacted>";
        } else if (!raw_key.empty()) {
            key_pat = normalize_redis_key(raw_key, 256);
        }
        const uint8_t base_flags =
            static_cast<uint8_t>(classify_redis_command_flags(upper_cmd) | extra_flags);
        pending_redis_.push_back(PendingRedis{
            .frame_ptr = frame_ptr,
            .start_ns = start_ns,
            .origin_line = origin_line,
            .fiber_id = fiber_id,
            .key_count = key_count,
            .batch_size = batch_size,
            .db_index = db_index,
            .client = client,
            .flags = base_flags,
            .command = std::move(upper_cmd),
            .key_pattern = std::move(key_pat),
            .host = sanitize_redis_host(host, 128),
            .origin_file = truncate_utf8(origin_file, 512),
            .origin_func = truncate_utf8(origin_func, 256),
        });
    } catch (...) {
        ++dropped_redis_;
    }
}

int64_t Runtime::on_redis_end(uintptr_t frame_ptr,
                              uint8_t result_flags,
                              bool cancel,
                              uint16_t batch_size_override) noexcept {
    if (!request_active_ || pending_redis_.empty()) {
        return -1;
    }
    size_t idx_pos = pending_redis_.size();
    while (idx_pos > 0) {
        --idx_pos;
        if (pending_redis_[idx_pos].frame_ptr == frame_ptr) {
            break;
        }
        if (idx_pos == 0) {
            return -1;
        }
    }
    PendingRedis pending = std::move(pending_redis_[idx_pos]);
    pending_redis_.erase(pending_redis_.begin() + static_cast<std::ptrdiff_t>(idx_pos));
    if (cancel) {
        return -1;
    }
    uint8_t flags = static_cast<uint8_t>(pending.flags | result_flags);
    if ((flags & static_cast<uint8_t>(RedisFlags::Error)) != 0) {
        has_active_error_ = true;
        flags = static_cast<uint8_t>(flags & ~static_cast<uint8_t>(RedisFlags::Hit) &
                                     ~static_cast<uint8_t>(RedisFlags::Miss));
    }
    if (redis_commands_.size() >= kMaxRedisCommandsPerRequest) {
        ++dropped_redis_;
        return -1;
    }
    if (batch_size_override > 0) {
        pending.batch_size = batch_size_override;
        if (pending.key_count == 0) {
            pending.key_count = batch_size_override;
        }
    }
    const uint64_t now = monotonic_now_ns();
    const uint64_t end_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    const uint64_t dur_ns = (end_ns >= pending.start_ns) ? (end_ns - pending.start_ns) : 0;
    try {
        const int64_t out_idx = static_cast<int64_t>(redis_commands_.size());
        redis_commands_.push_back(RedisRecord{
            .start_ns = pending.start_ns,
            .duration_ns = dur_ns,
            .origin_line = pending.origin_line,
            .fiber_id = pending.fiber_id,
            .key_count = pending.key_count,
            .batch_size = pending.batch_size,
            .db_index = pending.db_index,
            .client = pending.client,
            .flags = flags,
            .command = std::move(pending.command),
            .key_pattern = std::move(pending.key_pattern),
            .host = std::move(pending.host),
            .origin_file = std::move(pending.origin_file),
            .origin_func = std::move(pending.origin_func),
        });
        return out_idx;
    } catch (...) {
        ++dropped_redis_;
        return -1;
    }
}

void Runtime::record_dropped_redis() noexcept {
    if (request_active_) {
        ++dropped_redis_;
    }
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
                    has_active_error_ = true;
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
                } else {
                    if (is_error) {
                        has_active_error_ = true;
                    }
                    if (queries_.size() >= kMaxQueriesPerRequest) {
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
            }
            pending_queries_.erase(std::next(it).base());
            return recorded_idx;
        }
    }
    return -1;
}

void Runtime::mark_query_error(uint32_t query_idx) noexcept {
    if (!request_active_) {
        return;
    }
    // UINT32_MAX denotes a successful multi_query with no stored record.
    if (query_idx != UINT32_MAX) {
        if (query_idx >= queries_.size()) {
            return;
        }
        queries_[query_idx].flags |= static_cast<uint8_t>(QueryFlags::Error);
    }
    has_active_error_ = true;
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
                                 std::string_view origin_func,
                                 uint64_t child_span_id) noexcept {
    if (!request_active_) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t start_ns = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    try {
        pending_http_.push_back(PendingHttp{
            .frame_ptr = frame_ptr,
            .start_ns = start_ns,
            .child_span_id = child_span_id,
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

    const bool is_http_error = res.is_error || extra_error || res.curl_errno != 0 ||
                               res.status_code == 0 || res.status_code >= 400;
    if (is_http_error) {
        has_active_error_ = true;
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
        rec.child_span_id = res.child_span_id;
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
            HttpExecResult effective_res = res;
            if (effective_res.child_span_id == 0 && pending.child_span_id != 0) {
                effective_res.child_span_id = pending.child_span_id;
            }
            record_http_completion(pending.start_ns,
                                   end_ns,
                                   pending.handle_id,
                                   pending.origin_line,
                                   std::move(pending.origin_file),
                                   std::move(pending.origin_func),
                                   effective_res,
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

void Runtime::on_curl_multi_set_child_span_id(uint64_t multi_req_id,
                                              uint64_t child_span_id) noexcept {
    auto it = pending_multi_http_.find(multi_req_id);
    if (it != pending_multi_http_.end()) {
        it->second.child_span_id = child_span_id;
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
    HttpExecResult effective_res = res;
    if (effective_res.child_span_id == 0 && pending.child_span_id != 0) {
        effective_res.child_span_id = pending.child_span_id;
    }
    record_http_completion(pending.start_ns,
                           end_ns,
                           0,
                           pending.origin_line,
                           std::move(pending.origin_file),
                           std::move(pending.origin_func),
                           effective_res,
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
        .error_count = static_cast<uint64_t>(errors_.size()),
        .dropped_errors = dropped_errors_,
        .redis_count = static_cast<uint64_t>(redis_commands_.size()),
        .dropped_redis = dropped_redis_,
        .memory_sample_count = static_cast<uint64_t>(buffer_.memory_view().size()),
        .socket_sent_count = socket_sent_count_,
        .socket_failed_count = socket_failed_count_,
        .suppressed_count = suppressed_count_,
        .buffer_capacity = static_cast<uint32_t>(buffer_.capacity()),
        .event_size = static_cast<uint32_t>(sizeof(Event)),
        .pid = pid_,
        .trigger_reasons = last_trigger_reasons_,
        .active = request_active_,
        .incomplete = trace_incomplete_ || (buffer_.dropped() > 0) || (dropped_queries_ > 0) ||
                      (dropped_http_ > 0) || (dropped_errors_ > 0) || (dropped_redis_ > 0),
        .memory_enabled = memory_enabled_,
        .head_triggered = head_decision_.head_triggered,
        .sampled = head_decision_.sampled,
        .excluded_by_uri = head_decision_.excluded_by_uri,
        .mode = current_mode_,
        .trigger_mode = head_decision_.effective_mode,
    };
}

}  // namespace inspector
