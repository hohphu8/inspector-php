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

    bool allocate(size_t capacity, bool with_memory = false) noexcept {
        if (capacity == 0) {
            storage_.reset();
            memory_storage_.reset();
            capacity_ = 0;
            cursor_ = 0;
            dropped_ = 0;
            return true;
        }

        auto mem = std::unique_ptr<Event[]>(new (std::nothrow) Event[capacity]);
        if (!mem) {
            return false;
        }

        std::unique_ptr<int64_t[]> mem_samples;
        if (with_memory) {
            mem_samples.reset(new (std::nothrow) int64_t[capacity]);
            if (!mem_samples) {
                return false;
            }
        }

        storage_ = std::move(mem);
        memory_storage_ = std::move(mem_samples);
        capacity_ = capacity;
        cursor_ = 0;
        dropped_ = 0;
        return true;
    }

    bool set_memory_enabled(bool enabled) noexcept {
        if (!enabled) {
            memory_storage_.reset();
            return true;
        }
        if (memory_storage_ || capacity_ == 0) {
            return true;
        }
        memory_storage_.reset(new (std::nothrow) int64_t[capacity_]);
        return memory_storage_ != nullptr;
    }

    bool push(const Event& event) noexcept {
        if (cursor_ >= capacity_) {
            ++dropped_;
            return false;
        }
        storage_[cursor_++] = event;
        return true;
    }

    bool push_with_memory(const Event& event, int64_t memory_bytes) noexcept {
        if (cursor_ >= capacity_) {
            ++dropped_;
            return false;
        }
        storage_[cursor_] = event;
        if (memory_storage_) {
            memory_storage_[cursor_] = memory_bytes;
        }
        ++cursor_;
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
    [[nodiscard]] bool has_memory() const noexcept { return memory_storage_ != nullptr; }

    [[nodiscard]] std::span<const Event> view() const noexcept {
        if (!storage_) {
            return {};
        }
        return std::span<const Event>(storage_.get(), cursor_);
    }

    [[nodiscard]] std::span<const int64_t> memory_view() const noexcept {
        if (!memory_storage_) {
            return {};
        }
        return std::span<const int64_t>(memory_storage_.get(), cursor_);
    }

private:
    std::unique_ptr<Event[]> storage_;
    std::unique_ptr<int64_t[]> memory_storage_;
    size_t capacity_ = 0;
    size_t cursor_ = 0;
    uint64_t dropped_ = 0;
};

}  // namespace inspector
