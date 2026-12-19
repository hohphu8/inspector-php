#include "inspector/runtime.hpp"

#include "inspector/clock.hpp"

namespace inspector {

bool Runtime::init(uint32_t buffer_capacity) noexcept {
    if (!buffer_.allocate(buffer_capacity)) {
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
    request_active_ = false;
    initialized_ = false;
}

void Runtime::on_request_begin(bool enabled, Mode mode) noexcept {
    if (!initialized_) {
        return;
    }

    buffer_.reset();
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

    request_active_ = false;
}

RuntimeStats Runtime::stats() const noexcept {
    return RuntimeStats{
        .request_count = request_count_,
        .last_request_duration_ns = last_request_duration_ns_,
        .event_count = static_cast<uint64_t>(buffer_.size()),
        .dropped_count = buffer_.dropped(),
        .buffer_capacity = static_cast<uint32_t>(buffer_.capacity()),
        .event_size = static_cast<uint32_t>(sizeof(Event)),
        .active = request_active_,
        .mode = current_mode_,
    };
}

}  // namespace inspector
