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
    // Returns 0 if key is not present.
    [[nodiscard]] uint32_t lookup(uintptr_t key) const noexcept;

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

    static size_t hash_key(uintptr_t key) noexcept;
    bool grow() noexcept;
    void insert_slot(uintptr_t key, uint32_t id) noexcept;

    std::vector<Slot> slots_;
    std::vector<Symbol> symbols_;
    size_t count_ = 0;
};

}  // namespace inspector
