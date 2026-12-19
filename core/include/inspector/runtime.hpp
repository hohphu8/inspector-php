#pragma once

#include <cstddef>
#include <cstdint>
#include <string_view>
#include <vector>

#include "inspector/event_buffer.hpp"
#include "inspector/symbol_table.hpp"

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
    uint64_t symbol_count = 0;
    uint32_t buffer_capacity = 0;
    uint32_t event_size = sizeof(Event);
    bool active = false;
    Mode mode = Mode::AlwaysOn;
};

class Runtime {
public:
    static constexpr uint32_t kDefaultBufferCapacity = 65536;
    static constexpr size_t kInitialCallStackReserve = 512;

    Runtime() noexcept = default;

    bool init(uint32_t buffer_capacity) noexcept;
    void shutdown() noexcept;

    void on_request_begin(bool enabled, Mode mode) noexcept;
    void on_request_end() noexcept;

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

    void on_func_begin(uint32_t symbol_id, uint8_t flags) noexcept;
    void on_func_end(uint8_t extra_flags) noexcept;

    [[nodiscard]] bool is_initialized() const noexcept { return initialized_; }
    [[nodiscard]] bool is_request_active() const noexcept { return request_active_; }
    [[nodiscard]] RuntimeStats stats() const noexcept;
    [[nodiscard]] const EventBuffer& buffer() const noexcept { return buffer_; }
    [[nodiscard]] const SymbolTable& symbols() const noexcept { return symbols_; }

private:
    struct Frame {
        uint32_t symbol_id;
        uint8_t flags;
    };

    EventBuffer buffer_;
    SymbolTable symbols_;
    std::vector<Frame> call_stack_;
    uint64_t request_count_ = 0;
    uint64_t request_start_ns_ = 0;
    uint64_t last_request_duration_ns_ = 0;
    Mode current_mode_ = Mode::AlwaysOn;
    bool initialized_ = false;
    bool request_active_ = false;
};

}  // namespace inspector
