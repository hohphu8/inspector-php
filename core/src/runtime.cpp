#include "inspector/runtime.hpp"

#include <unistd.h>

#include <algorithm>
#include <limits>

#include "inspector/clock.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

bool Runtime::init(uint32_t buffer_capacity) noexcept {
    if (!buffer_.allocate(buffer_capacity)) {
        initialized_ = false;
        return false;
    }

    if (!symbols_.reserve()) {
        (void)buffer_.allocate(0);
        initialized_ = false;
        return false;
    }

    try {
        call_stack_.clear();
        call_stack_.reserve(kInitialCallStackReserve);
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
    pid_ = static_cast<uint32_t>(::getpid());
    current_mode_ = Mode::AlwaysOn;
    request_active_ = false;
    initialized_ = true;
    return true;
}

void Runtime::shutdown() noexcept {
    (void)buffer_.allocate(0);
    symbols_.reset();
    call_stack_.clear();
    call_stack_.shrink_to_fit();
    last_trace_path_.clear();
    request_active_ = false;
    initialized_ = false;
}

void Runtime::on_request_begin(bool enabled, Mode mode) noexcept {
    if (!initialized_) {
        return;
    }

    buffer_.reset();
    symbols_.reset();
    call_stack_.clear();
    last_trace_path_.clear();
    current_mode_ = mode;
    request_active_ = enabled;
    request_start_ns_ = 0;
    wall_start_ns_ = 0;

    if (!enabled) {
        return;
    }

    wall_start_ns_ = wall_now_ns();
    request_start_ns_ = monotonic_now_ns();
    ++request_count_;

    buffer_.push(Event{
        .timestamp_ns = 0,
        .symbol_id = 0,
        .depth = 0,
        .type = EventType::RequestBegin,
        .flags = static_cast<uint8_t>(EventFlags::None),
    });
}

void Runtime::on_request_end(const RequestMeta& meta) noexcept {
    if (!initialized_ || !request_active_) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;
    last_request_duration_ns_ = elapsed;

    buffer_.push(Event{
        .timestamp_ns = elapsed,
        .symbol_id = 0,
        .depth = 0,
        .type = EventType::RequestEnd,
        .flags = buffer_.truncated() ? static_cast<uint8_t>(EventFlags::Truncated)
                                     : static_cast<uint8_t>(EventFlags::None),
    });

    if (!meta.trace_dir.empty()) {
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

            TraceHeader header{};
            header.mode = static_cast<uint8_t>(current_mode_);
            header.flags = buffer_.truncated() ? static_cast<uint8_t>(TraceFlags::Truncated)
                                               : static_cast<uint8_t>(TraceFlags::None);
            header.pid = pid_;
            header.wall_start_ns = wall_start_ns_;
            header.duration_ns = elapsed;
            header.peak_memory_bytes = meta.peak_memory_bytes;
            header.dropped_events = buffer_.dropped();

            if (write_trace_file(path, header, meta.method, meta.uri, symbols_, buffer_.view())) {
                last_trace_path_ = std::move(path);
            }
        } catch (...) {
            last_trace_path_.clear();
        }
    }

    call_stack_.clear();
    request_active_ = false;
}

void Runtime::on_func_begin(uint32_t symbol_id, uint8_t flags) noexcept {
    if (!request_active_) {
        return;
    }

    const size_t depth = call_stack_.size();
    const uint16_t clamped_depth = static_cast<uint16_t>(
        std::min<size_t>(depth, std::numeric_limits<uint16_t>::max()));

    try {
        call_stack_.push_back(Frame{symbol_id, flags});
    } catch (...) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    buffer_.push(Event{
        .timestamp_ns = elapsed,
        .symbol_id = symbol_id,
        .depth = clamped_depth,
        .type = EventType::FuncBegin,
        .flags = flags,
    });
}

void Runtime::on_func_end(uint8_t extra_flags) noexcept {
    if (!request_active_ || call_stack_.empty()) {
        return;
    }

    const Frame frame = call_stack_.back();
    call_stack_.pop_back();

    const size_t depth = call_stack_.size();
    const uint16_t clamped_depth = static_cast<uint16_t>(
        std::min<size_t>(depth, std::numeric_limits<uint16_t>::max()));

    const uint64_t now = monotonic_now_ns();
    const uint64_t elapsed = (now >= request_start_ns_) ? (now - request_start_ns_) : 0;

    buffer_.push(Event{
        .timestamp_ns = elapsed,
        .symbol_id = frame.symbol_id,
        .depth = clamped_depth,
        .type = EventType::FuncEnd,
        .flags = static_cast<uint8_t>(frame.flags | extra_flags),
    });
}

RuntimeStats Runtime::stats() const noexcept {
    return RuntimeStats{
        .request_count = request_count_,
        .last_request_duration_ns = last_request_duration_ns_,
        .event_count = static_cast<uint64_t>(buffer_.size()),
        .dropped_count = buffer_.dropped(),
        .symbol_count = static_cast<uint64_t>(symbols_.size()),
        .buffer_capacity = static_cast<uint32_t>(buffer_.capacity()),
        .event_size = static_cast<uint32_t>(sizeof(Event)),
        .active = request_active_,
        .mode = current_mode_,
    };
}

}  // namespace inspector
