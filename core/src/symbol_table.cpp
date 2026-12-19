#include "inspector/symbol_table.hpp"

#include <algorithm>
#include <new>

namespace inspector {

namespace {

size_t next_power_of_two(size_t n) noexcept {
    size_t p = 16;
    while (p < n && p < (size_t{1} << 30)) {
        p <<= 1;
    }
    return p;
}

}  // namespace

size_t SymbolTable::hash_key(uintptr_t key) noexcept {
    // SplitMix64 finalizer for well-distributed pointer hashing.
    uint64_t x = static_cast<uint64_t>(key);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return static_cast<size_t>(x);
}

bool SymbolTable::reserve(size_t initial_slots) noexcept {
    try {
        const size_t cap = next_power_of_two(initial_slots);
        slots_.assign(cap, Slot{});
        symbols_.clear();
        symbols_.reserve(cap / 2);
        count_ = 0;
        return true;
    } catch (...) {
        slots_.clear();
        symbols_.clear();
        count_ = 0;
        return false;
    }
}

void SymbolTable::reset() noexcept {
    std::fill(slots_.begin(), slots_.end(), Slot{});
    symbols_.clear();
    count_ = 0;
}

uint32_t SymbolTable::lookup(uintptr_t key) const noexcept {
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

bool SymbolTable::grow() noexcept {
    try {
        const size_t new_cap = slots_.empty() ? kInitialSlotCapacity : (slots_.size() * 2);
        std::vector<Slot> new_slots(new_cap, Slot{});
        const size_t mask = new_cap - 1;

        for (const Slot& old_slot : slots_) {
            if (old_slot.key == 0) {
                continue;
            }
            size_t idx = hash_key(old_slot.key) & mask;
            while (new_slots[idx].key != 0) {
                idx = (idx + 1) & mask;
            }
            new_slots[idx] = old_slot;
        }

        slots_.swap(new_slots);
        return true;
    } catch (...) {
        return false;
    }
}

void SymbolTable::insert_slot(uintptr_t key, uint32_t id) noexcept {
    const size_t mask = slots_.size() - 1;
    size_t idx = hash_key(key) & mask;
    while (slots_[idx].key != 0) {
        if (slots_[idx].key == key) {
            slots_[idx].id = id;
            return;
        }
        idx = (idx + 1) & mask;
    }
    slots_[idx] = Slot{key, id};
    ++count_;
}

uint32_t SymbolTable::intern(uintptr_t key,
                             std::string_view class_name,
                             std::string_view func_name,
                             std::string_view filename,
                             uint32_t line,
                             uint8_t flags) noexcept {
    if (key == 0) {
        return 0;
    }

    if (const uint32_t existing = lookup(key); existing != 0) {
        return existing;
    }

    // Maintain <= 50% load factor for short linear probe chains.
    if (slots_.empty() || (count_ + 1) * 2 >= slots_.size()) {
        if (!grow()) {
            return 0;
        }
    }

    try {
        const uint32_t id = static_cast<uint32_t>(symbols_.size() + 1);
        Symbol sym;
        sym.id = id;
        sym.line = line;
        sym.flags = flags;
        if (!class_name.empty()) {
            sym.name.reserve(class_name.size() + 2 + func_name.size());
            sym.name.append(class_name);
            sym.name.append("::");
            sym.name.append(func_name);
        } else {
            sym.name.assign(func_name);
        }
        sym.filename.assign(filename);

        symbols_.push_back(std::move(sym));
        insert_slot(key, id);
        return id;
    } catch (...) {
        return 0;
    }
}

const Symbol* SymbolTable::get(uint32_t id) const noexcept {
    if (id == 0 || id > symbols_.size()) {
        return nullptr;
    }
    return &symbols_[id - 1];
}

}  // namespace inspector
