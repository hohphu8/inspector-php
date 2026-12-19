#include <cstdint>
#include <cstdio>
#include <cstdlib>

#include "inspector/clock.hpp"
#include "inspector/event.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/runtime.hpp"

#define CHECK(cond)                                                                      \
    do {                                                                                 \
        if (!(cond)) {                                                                   \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::abort();                                                                \
        }                                                                                \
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

void test_runtime_lifecycle() {
    inspector::Runtime rt;
    CHECK(!rt.is_initialized());

    CHECK(rt.init(16));
    CHECK(rt.is_initialized());

    // Disabled request must not record events.
    rt.on_request_begin(false, inspector::Mode::AlwaysOn);
    CHECK(!rt.is_request_active());
    CHECK(rt.stats().request_count == 0);
    CHECK(rt.stats().event_count == 0);
    rt.on_request_end();

    // Enabled request must record RequestBegin and RequestEnd.
    rt.on_request_begin(true, inspector::Mode::Deep);
    CHECK(rt.is_request_active());
    CHECK(rt.stats().request_count == 1);
    CHECK(rt.stats().event_count == 1);
    CHECK(rt.stats().mode == inspector::Mode::Deep);

    rt.on_request_end();
    CHECK(!rt.is_request_active());
    CHECK(rt.stats().event_count == 2);
    CHECK(rt.stats().dropped_count == 0);

    auto events = rt.buffer().view();
    CHECK(events.size() == 2);
    CHECK(events[0].type == inspector::EventType::RequestBegin);
    CHECK(events[0].timestamp_ns == 0);
    CHECK(events[1].type == inspector::EventType::RequestEnd);
    CHECK(events[1].timestamp_ns == rt.stats().last_request_duration_ns);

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
    test_runtime_lifecycle();
    test_monotonic_clock();
    std::puts("inspector_core_test: all tests passed");
    return 0;
}
