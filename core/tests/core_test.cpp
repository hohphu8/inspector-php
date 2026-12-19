#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <string>
#include <unistd.h>

#include "inspector/clock.hpp"
#include "inspector/event.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/runtime.hpp"
#include "inspector/symbol_table.hpp"
#include "inspector/trace_format.hpp"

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
    CHECK(inspector::wall_now_ns() > 0);
}

void test_trace_codec_roundtrip_and_corruption() {
    inspector::Runtime rt;
    CHECK(rt.init(64));

    rt.on_request_begin(true, inspector::Mode::AlwaysOn);
    const uint32_t s1 = rt.intern_symbol(0x111, "App\\Order", "checkout", "/app/Order.php", 25, 0);
    const uint32_t s2 = rt.intern_symbol(0x222, "", "compute", "/app/math.php", 8, 0);
    rt.on_func_begin(s1, 0);
    rt.on_func_begin(s2, 0);
    rt.on_func_end(0);
    rt.on_func_end(0);
    rt.on_request_end(inspector::RequestMeta{
        .method = "GET",
        .uri = "/practice/123",
        .trace_dir = "",
        .peak_memory_bytes = 24 * 1024 * 1024,
    });

    inspector::TraceHeader header{};
    header.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    header.pid = 4242;
    header.wall_start_ns = 1700000000000000000ULL;
    header.duration_ns = rt.stats().last_request_duration_ns;
    header.peak_memory_bytes = 24 * 1024 * 1024;
    header.dropped_events = 0;

    std::vector<uint8_t> bytes;
    CHECK(inspector::serialize_trace(
        header, "GET", "/practice/123", rt.symbols(), rt.buffer().view(), bytes));

    inspector::TraceData decoded;
    CHECK(inspector::deserialize_trace(bytes, decoded));
    CHECK(decoded.header.version == inspector::kTraceFormatVersion);
    CHECK(decoded.header.pid == 4242);
    CHECK(decoded.header.peak_memory_bytes == 24 * 1024 * 1024);
    CHECK(decoded.header.symbol_count == 2);
    CHECK(decoded.header.event_count == 6);
    CHECK(decoded.method == "GET");
    CHECK(decoded.uri == "/practice/123");
    CHECK(decoded.symbols.size() == 2);
    CHECK(decoded.symbols[0].name == "App\\Order::checkout");
    CHECK(decoded.symbols[0].filename == "/app/Order.php");
    CHECK(decoded.symbols[0].line == 25);
    CHECK(decoded.symbols[1].name == "compute");
    CHECK(decoded.events.size() == 6);
    CHECK(decoded.events[1].type == inspector::EventType::FuncBegin);
    CHECK(decoded.events[1].symbol_id == s1);
    CHECK(decoded.events[2].depth == 1);

    // Reject truncated input.
    inspector::TraceData bad;
    CHECK(!inspector::deserialize_trace(std::span<const uint8_t>(bytes.data(), 10), bad));
    CHECK(!inspector::deserialize_trace(
        std::span<const uint8_t>(bytes.data(), bytes.size() - 1), bad));

    // Reject bad magic.
    std::vector<uint8_t> bad_magic = bytes;
    bad_magic[0] = 'X';
    CHECK(!inspector::deserialize_trace(bad_magic, bad));

    // Reject unsupported version.
    std::vector<uint8_t> bad_ver = bytes;
    bad_ver[8] = 99;
    CHECK(!inspector::deserialize_trace(bad_ver, bad));

    // Verify file write/read round-trip in /tmp.
    const std::string file_path = "/tmp/inspector_codec_test_" + std::to_string(::getpid()) + ".itrace";
    CHECK(inspector::write_trace_file(
        file_path, header, "POST", "/api/submit", rt.symbols(), rt.buffer().view()));

    inspector::TraceData from_file;
    CHECK(inspector::read_trace_file(file_path, from_file));
    CHECK(from_file.method == "POST");
    CHECK(from_file.uri == "/api/submit");
    CHECK(from_file.events.size() == 6);
    ::unlink(file_path.c_str());
    rt.shutdown();
}

}  // namespace

int main() {
    test_event_layout();
    test_event_buffer_capacity_and_drop();
    test_symbol_table_intern_grow_and_reset();
    test_runtime_lifecycle_and_calls();
    test_monotonic_clock();
    test_trace_codec_roundtrip_and_corruption();
    std::puts("inspector_core_test: all tests passed");
    return 0;
}
