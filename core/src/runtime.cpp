#include "inspector/runtime.hpp"

#include <algorithm>
#include <limits>

#include "inspector/clock.hpp"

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
    } catch (...) {
        (void)buffer_.allocate(0);
        initialized_ = false;
        return false;
    }

    request_count_ = 0;
    request_start_ns_ = 0;
    last_request_duration_ns_ = 0;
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
    current_mode_ = mode;
    request_active_ = enabled;
    request_start_ns_ = 0;

    if (!enabled) {
        return;
    }

    const uint64_t now = monotonic_now_ns();
    request_start_ns_ = now;
    ++request_count_;

    buffer_.push(Event{
        .timestamp_ns = 0,
        .symbol_id = 0,
        .depth = 0,
        .type = EventType::RequestBegin,
        .flags = static_cast<uint8_t>(EventFlags::None),
    });
}

void Runtime::on_request_end() noexcept {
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
