#pragma once

#include <cstddef>
#include <cstdint>

#include "inspector/event_buffer.hpp"

namespace inspector {

enum class Mode : uint8_t {
    AlwaysOn = 0,
    Deep = 1,
};

struct RuntimeStats {
    uint64_t request_count = 0;
    uint64_t last_request_duration_ns = 0;
    uint64_t event_count = 0;
    uint64_t dropped_count = 0;
    uint32_t buffer_capacity = 0;
    uint32_t event_size = sizeof(Event);
    bool active = false;
    Mode mode = Mode::AlwaysOn;
};

class Runtime {
public:
    static constexpr uint32_t kDefaultBufferCapacity = 65536;

    Runtime() noexcept = default;

    bool init(uint32_t buffer_capacity) noexcept;
    void shutdown() noexcept;

    void on_request_begin(bool enabled, Mode mode) noexcept;
    void on_request_end() noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }
    [[nodiscard]] bool is_request_active() const noexcept { return request_active_; }
    [[nodiscard]] RuntimeStats stats() const noexcept;
    [[nodiscard]] const EventBuffer& buffer() const noexcept { return buffer_; }

private:
    EventBuffer buffer_;
    uint64_t request_count_ = 0;
    uint64_t request_start_ns_ = 0;
    uint64_t last_request_duration_ns_ = 0;
    Mode current_mode_ = Mode::AlwaysOn;
    bool initialized_ = false;
    bool request_active_ = false;
};

}  // namespace inspector
