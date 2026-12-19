#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>

#include "inspector/clock.hpp"
#include "inspector/event.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/runtime.hpp"
#include "inspector/symbol_table.hpp"

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

namespace {

void test_event_layout() {
    static_assert(sizeof(inspector::Event) == 16);
    static_assert(alignof(inspector::Event) == 8);
    static_assert(std::is_trivially_copyable_v<inspector::Event>);
    static_assert(std::is_standard_layout_v<inspector::Event>);
}

void test_event_buffer_capacity_and_drop() {
    inspector::EventBuffer buf;
    CHECK(buf.capacity() == 0);
    CHECK(buf.size() == 0);
    CHECK(buf.dropped() == 0);

    CHECK(buf.allocate(2));
    CHECK(buf.capacity() == 2);

    const inspector::Event e1{10, 1, 0, inspector::EventType::FuncBegin, 0};
    const inspector::Event e2{20, 1, 0, inspector::EventType::FuncEnd, 0};
    const inspector::Event e3{30, 2, 0, inspector::EventType::FuncBegin, 0};

    CHECK(buf.push(e1));
    CHECK(buf.push(e2));
    CHECK(!buf.push(e3));

    CHECK(buf.size() == 2);
    CHECK(buf.dropped() == 1);
    CHECK(buf.truncated());

    auto span = buf.view();
    CHECK(span.size() == 2);
    CHECK(span[0].timestamp_ns == 10);
    CHECK(span[0].symbol_id == 1);
    CHECK(span[1].timestamp_ns == 20);
    CHECK(span[1].type == inspector::EventType::FuncEnd);

    buf.reset();
    CHECK(buf.size() == 0);
    CHECK(buf.dropped() == 0);
    CHECK(!buf.truncated());
}

void test_symbol_table_intern_grow_and_reset() {
    inspector::SymbolTable table;
    CHECK(table.reserve(16));
    CHECK(table.size() == 0);
    CHECK(table.lookup(0x1000) == 0);

    const uint32_t id1 = table.intern(0x1000, "", "checkout", "/app/checkout.php", 12, 0);
    const uint32_t id2 = table.intern(0x2000, "App\\Cart", "total", "/app/Cart.php", 42, 0);
    const uint32_t id1_again = table.intern(0x1000, "", "checkout", "/app/checkout.php", 12, 0);

    CHECK(id1 == 1);
    CHECK(id2 == 2);
    CHECK(id1_again == id1);
    CHECK(table.lookup(0x1000) == id1);
    CHECK(table.lookup(0x2000) == id2);
    CHECK(table.size() == 2);

    const inspector::Symbol* s1 = table.get(id1);
    const inspector::Symbol* s2 = table.get(id2);
    CHECK(s1 != nullptr);
    CHECK(s2 != nullptr);
    CHECK(s1->name == "checkout");
    CHECK(s1->filename == "/app/checkout.php");
    CHECK(s1->line == 12);
    CHECK(s2->name == "App\\Cart::total");
    CHECK(s2->line == 42);
    CHECK(table.get(0) == nullptr);
    CHECK(table.get(99) == nullptr);

    // Insert enough keys to force multiple resizes and verify all lookups survive rehash.
    for (uint32_t i = 0; i < 200; ++i) {
        const uintptr_t ptr = 0x10000 + static_cast<uintptr_t>(i) * 64;
        const std::string name = "fn_" + std::to_string(i);
        const uint32_t id = table.intern(ptr, "", name, "/app/test.php", i + 1, 0);
        CHECK(id == 3 + i);
    }
    CHECK(table.size() == 202);
    for (uint32_t i = 0; i < 200; ++i) {
        const uintptr_t ptr = 0x10000 + static_cast<uintptr_t>(i) * 64;
        CHECK(table.lookup(ptr) == 3 + i);
    }

    table.reset();
    CHECK(table.size() == 0);
    CHECK(table.lookup(0x1000) == 0);
    CHECK(table.lookup(0x10000) == 0);
}

void test_runtime_lifecycle_and_calls() {
    inspector::Runtime rt;
    CHECK(!rt.is_initialized());

    CHECK(rt.init(32));
    CHECK(rt.is_initialized());

    // Disabled request must not record events.
    rt.on_request_begin(false, inspector::Mode::AlwaysOn);
    CHECK(!rt.is_request_active());
    CHECK(rt.stats().request_count == 0);
    CHECK(rt.stats().event_count == 0);
    rt.on_func_begin(1, 0);
    rt.on_func_end(0);
    CHECK(rt.stats().event_count == 0);
    rt.on_request_end();

    // Enabled request with nested calls and unwound child.
    rt.on_request_begin(true, inspector::Mode::Deep);
    CHECK(rt.is_request_active());
    CHECK(rt.stats().request_count == 1);
    CHECK(rt.stats().event_count == 1);
    CHECK(rt.stats().mode == inspector::Mode::Deep);

    const uint32_t outer = rt.intern_symbol(0x100, "", "outer", "/app/a.php", 10, 0);
    const uint32_t inner = rt.intern_symbol(
        0x200, "", "array_sum", "", 0, static_cast<uint8_t>(inspector::EventFlags::Internal));

    rt.on_func_begin(outer, 0);
    rt.on_func_begin(inner, static_cast<uint8_t>(inspector::EventFlags::Internal));
    rt.on_func_end(static_cast<uint8_t>(inspector::EventFlags::Unwound));
    rt.on_func_end(0);
    // Extra unbalanced end must be ignored safely.
    rt.on_func_end(0);

    rt.on_request_end();
    CHECK(!rt.is_request_active());
    CHECK(rt.stats().event_count == 6);
    CHECK(rt.stats().symbol_count == 2);
    CHECK(rt.stats().dropped_count == 0);

    auto events = rt.buffer().view();
    CHECK(events.size() == 6);
    CHECK(events[0].type == inspector::EventType::RequestBegin);
    CHECK(events[1].type == inspector::EventType::FuncBegin);
    CHECK(events[1].symbol_id == outer);
    CHECK(events[1].depth == 0);
    CHECK(events[2].type == inspector::EventType::FuncBegin);
    CHECK(events[2].symbol_id == inner);
    CHECK(events[2].depth == 1);
    CHECK(events[2].flags == static_cast<uint8_t>(inspector::EventFlags::Internal));
    CHECK(events[3].type == inspector::EventType::FuncEnd);
    CHECK(events[3].symbol_id == inner);
    CHECK(events[3].depth == 1);
    CHECK(events[3].flags == (inspector::EventFlags::Internal | inspector::EventFlags::Unwound));
    CHECK(events[4].type == inspector::EventType::FuncEnd);
    CHECK(events[4].symbol_id == outer);
    CHECK(events[4].depth == 0);
    CHECK(events[5].type == inspector::EventType::RequestEnd);
    CHECK(events[5].timestamp_ns == rt.stats().last_request_duration_ns);

    rt.shutdown();
    CHECK(!rt.is_initialized());
}

void test_monotonic_clock() {
    const uint64_t t1 = inspector::monotonic_now_ns();
    const uint64_t t2 = inspector::monotonic_now_ns();
    CHECK(t1 > 0);
    CHECK(t2 >= t1);
}

}  // namespace

int main() {
    test_event_layout();
    test_event_buffer_capacity_and_drop();
    test_symbol_table_intern_grow_and_reset();
    test_runtime_lifecycle_and_calls();
    test_monotonic_clock();
    std::puts("inspector_core_test: all tests passed");
    return 0;
}
