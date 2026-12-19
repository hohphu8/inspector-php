#pragma once

#include <cstddef>
#include <cstdint>
#include <type_traits>

namespace inspector {

enum class EventType : uint8_t {
    RequestBegin = 1,
    RequestEnd = 2,
    FuncBegin = 3,
    FuncEnd = 4,
    Exception = 5,
    Query = 6,
    HttpRequest = 7,
    FiberSwitch = 8,
};

enum class EventFlags : uint8_t {
    None = 0,
    Internal = 1U << 0,
    Unwound = 1U << 1,
    Truncated = 1U << 2,
};

constexpr uint8_t operator|(EventFlags lhs, EventFlags rhs) noexcept {
    return static_cast<uint8_t>(lhs) | static_cast<uint8_t>(rhs);
}

struct Event {
    uint64_t timestamp_ns;
    uint32_t symbol_id;
    uint16_t depth;
    EventType type;
    uint8_t flags;
};

static_assert(sizeof(Event) == 16, "Event must be exactly 16 bytes");
static_assert(alignof(Event) == 8, "Event must be 8-byte aligned");
static_assert(offsetof(Event, timestamp_ns) == 0);
static_assert(offsetof(Event, symbol_id) == 8);
static_assert(offsetof(Event, depth) == 12);
static_assert(offsetof(Event, type) == 14);
static_assert(offsetof(Event, flags) == 15);
static_assert(std::is_trivially_copyable_v<Event>, "Event must be trivially copyable");
static_assert(std::is_standard_layout_v<Event>, "Event must have standard layout");

}  // namespace inspector
