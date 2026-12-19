#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

struct Symbol {
    uint32_t id = 0;
    uint32_t line = 0;
    uint8_t flags = 0;
    std::string name;
    std::string filename;
};

// Per-request symbol dictionary with an open-addressed flat hash table
// mapping runtime function pointers (uintptr_t) to 1-based symbol IDs.
class SymbolTable {
public:
    static constexpr size_t kInitialSlotCapacity = 1024;  // Must be power of 2

    SymbolTable() noexcept = default;

    bool reserve(size_t initial_slots = kInitialSlotCapacity) noexcept;
    void reset() noexcept;

    // Fast path: O(1) flat open-addressed lookup, zero allocations.
    // Inline in header so hot-path callers can eliminate cross-TU call overhead.
    // Returns 0 if key is not present.
    [[nodiscard]] inline uint32_t lookup(uintptr_t key) const noexcept {
        if (key == 0 || slots_.empty()) {
            return 0;
        }

        const size_t mask = slots_.size() - 1;
        size_t idx = hash_key(key) & mask;

        while (true) {
            const Slot& slot = slots_[idx];
            if (slot.key == key) {
                return slot.id;
            }
            if (slot.key == 0) {
                return 0;
            }
            idx = (idx + 1) & mask;
        }
    }

    // Cold path: registers symbol metadata once per unique function per request.
    // Returns 0 on allocation failure.
    uint32_t intern(uintptr_t key,
                    std::string_view class_name,
                    std::string_view func_name,
                    std::string_view filename,
                    uint32_t line,
                    uint8_t flags) noexcept;

    [[nodiscard]] const Symbol* get(uint32_t id) const noexcept;
    [[nodiscard]] size_t size() const noexcept { return symbols_.size(); }
    [[nodiscard]] const std::vector<Symbol>& symbols() const noexcept { return symbols_; }

private:
    struct Slot {
        uintptr_t key = 0;  // 0 = empty slot
        uint32_t id = 0;
    };

    static inline size_t hash_key(uintptr_t key) noexcept {
        // SplitMix64 finalizer for well-distributed pointer hashing.
        uint64_t x = static_cast<uint64_t>(key);
        x ^= x >> 30;
        x *= 0xbf58476d1ce4e5b9ULL;
        x ^= x >> 27;
        x *= 0x94d049bb133111ebULL;
        x ^= x >> 31;
        return static_cast<size_t>(x);
    }
    bool grow() noexcept;
    void insert_slot(uintptr_t key, uint32_t id) noexcept;

    std::vector<Slot> slots_;
    std::vector<Symbol> symbols_;
    size_t count_ = 0;
};

}  // namespace inspector
