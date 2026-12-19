#pragma once

#include <cstddef>
#include <cstdint>
#include <memory>
#include <new>
#include <span>

#include "inspector/event.hpp"

namespace inspector {

// Fixed-capacity event buffer allocated once and reused across requests.
// push() and reset() are noexcept and perform zero heap allocations.
class EventBuffer {
public:
    EventBuffer() noexcept = default;

    bool allocate(size_t capacity) noexcept {
        if (capacity == 0) {
            storage_.reset();
            capacity_ = 0;
            cursor_ = 0;
            dropped_ = 0;
            return true;
        }

        auto mem = std::unique_ptr<Event[]>(new (std::nothrow) Event[capacity]);
        if (!mem) {
            return false;
        }

        storage_ = std::move(mem);
        capacity_ = capacity;
        cursor_ = 0;
        dropped_ = 0;
        return true;
    }

    bool push(const Event& event) noexcept {
        if (cursor_ >= capacity_) {
            ++dropped_;
            return false;
        }
        storage_[cursor_++] = event;
        return true;
    }

    void reset() noexcept {
        cursor_ = 0;
        dropped_ = 0;
    }

    [[nodiscard]] size_t size() const noexcept { return cursor_; }
    [[nodiscard]] size_t capacity() const noexcept { return capacity_; }
    [[nodiscard]] uint64_t dropped() const noexcept { return dropped_; }
    [[nodiscard]] bool truncated() const noexcept { return dropped_ > 0; }

    [[nodiscard]] std::span<const Event> view() const noexcept {
        if (!storage_) {
            return {};
        }
        return std::span<const Event>(storage_.get(), cursor_);
    }

private:
    std::unique_ptr<Event[]> storage_;
    size_t capacity_ = 0;
    size_t cursor_ = 0;
    uint64_t dropped_ = 0;
};

}  // namespace inspector
