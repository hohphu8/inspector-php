#include <sys/stat.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>

#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>

#include "inspector/analyzer.hpp"
#include "inspector/assert_engine.hpp"
#include "inspector/clock.hpp"
#include "inspector/compare.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/event.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/query.hpp"
#include "inspector/runtime.hpp"
#include "inspector/symbol_table.hpp"
#include "inspector/trace_format.hpp"
#include "inspector/trigger.hpp"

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
    rt.on_func_begin(0xA00, 1, 0);
    rt.on_func_end(0xA00, 0);
    CHECK(rt.stats().event_count == 0);
    rt.on_request_end();

    // Enabled request with nested calls and unwound child.
    rt.on_request_begin(true, inspector::Mode::Deep);
    CHECK(rt.is_request_active());
    CHECK(!rt.is_incomplete());
    CHECK(rt.stats().request_count == 1);
    CHECK(rt.stats().event_count == 1);
    CHECK(rt.stats().mode == inspector::Mode::Deep);

    const uint32_t outer = rt.intern_symbol(0x100, "", "outer", "/app/a.php", 10, 0);
    const uint32_t inner = rt.intern_symbol(
        0x200, "", "array_sum", "", 0, static_cast<uint8_t>(inspector::EventFlags::Internal));

    rt.on_func_begin(0xA00, outer, 0);
    rt.on_func_begin(0xB00, inner, static_cast<uint8_t>(inspector::EventFlags::Internal));
    rt.on_func_end(0xB00, static_cast<uint8_t>(inspector::EventFlags::Unwound));
    rt.on_func_end(0xA00, 0);

    rt.on_request_end();
    CHECK(!rt.is_request_active());
    CHECK(!rt.is_incomplete());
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

void test_incomplete_on_frame_mismatch() {
    inspector::Runtime rt;
    CHECK(rt.init(32));

    rt.on_request_begin(true, inspector::Mode::AlwaysOn);
    const uint32_t s1 = rt.intern_symbol(0x100, "", "parent", "/app/a.php", 1, 0);
    const uint32_t s2 = rt.intern_symbol(0x200, "", "child", "/app/a.php", 2, 0);

    rt.on_func_begin(0xF1, s1, 0);
    // Simulate a mismatched end (e.g. skipped begin due to OOM).
    rt.on_func_end(0xF2, 0);
    CHECK(rt.is_incomplete());
    CHECK(!rt.is_func_tracing_active());

    // Subsequent function calls in this request must be ignored cleanly.
    const size_t count_after_mismatch = rt.buffer().size();
    rt.on_func_begin(0xF3, s2, 0);
    rt.on_func_end(0xF3, 0);
    CHECK(rt.buffer().size() == count_after_mismatch);

    rt.on_request_end();
    rt.shutdown();
}

void test_fpm_fork_pid_refresh() {
    inspector::Runtime rt;
    CHECK(rt.init(32));

    const std::string dir = "/tmp/inspector_fork_test_" + std::to_string(::getpid());
    ::mkdir(dir.c_str(), 0755);

    auto run_child = [&rt, &dir]() -> pid_t {
        std::fflush(nullptr);
        const pid_t child = ::fork();
        CHECK(child >= 0);
        if (child == 0) {
            rt.on_request_begin(true, inspector::Mode::AlwaysOn);
            const uint32_t sym = rt.intern_symbol(0x500, "", "worker_fn", "/app/w.php", 1, 0);
            rt.on_func_begin(0x10, sym, 0);
            rt.on_func_end(0x10, 0);
            rt.on_request_end(inspector::RequestMeta{
                .method = "GET",
                .uri = "/worker",
                .trace_dir = dir,
                .socket_path = "",
                .peak_memory_bytes = 4096,
            });
            _exit(0);
        }
        return child;
    };

    const pid_t c1 = run_child();
    const pid_t c2 = run_child();
    CHECK(c1 != c2);

    int st1 = 0;
    int st2 = 0;
    CHECK(::waitpid(c1, &st1, 0) == c1);
    CHECK(::waitpid(c2, &st2, 0) == c2);
    CHECK(WIFEXITED(st1) && WEXITSTATUS(st1) == 0);
    CHECK(WIFEXITED(st2) && WEXITSTATUS(st2) == 0);

    const std::string p1 = dir + "/trace_" + std::to_string(c1) + "_1.itrace";
    const std::string p2 = dir + "/trace_" + std::to_string(c2) + "_1.itrace";

    inspector::TraceData d1;
    inspector::TraceData d2;
    CHECK(inspector::read_trace_file(p1, d1));
    CHECK(inspector::read_trace_file(p2, d2));
    CHECK(d1.header.pid == static_cast<uint32_t>(c1));
    CHECK(d2.header.pid == static_cast<uint32_t>(c2));

    ::unlink(p1.c_str());
    ::unlink(p2.c_str());
    ::rmdir(dir.c_str());
    rt.shutdown();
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
    rt.on_func_begin(0x10, s1, 0);
    rt.on_func_begin(0x20, s2, 0);
    rt.on_func_end(0x20, 0);
    rt.on_func_end(0x10, 0);
    rt.on_request_end(inspector::RequestMeta{
        .method = "GET",
        .uri = "/practice/123",
        .trace_dir = "",
        .socket_path = "",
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

    inspector::TraceData bad;
    CHECK(!inspector::deserialize_trace(std::span<const uint8_t>(bytes.data(), 10), bad));
    CHECK(!inspector::deserialize_trace(
        std::span<const uint8_t>(bytes.data(), bytes.size() - 1), bad));

    std::vector<uint8_t> bad_magic = bytes;
    bad_magic[0] = 'X';
    CHECK(!inspector::deserialize_trace(bad_magic, bad));

    std::vector<uint8_t> bad_ver = bytes;
    bad_ver[8] = 99;
    CHECK(!inspector::deserialize_trace(bad_ver, bad));

    const std::string file_path =
        "/tmp/inspector_codec_test_" + std::to_string(::getpid()) + ".itrace";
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

void test_analyzer_recursion_fibers_and_truncation() {
    // 1. Recursion: fact(3) [10..110] -> fact(2) [30..90] -> fact(1) [50..70]
    // Expected: call_count=3, recursive_calls=2, inclusive_ns=100, observed_self_ns=100.
    {
        inspector::TraceData data;
        data.header.duration_ns = 120;
        data.symbols = {
            inspector::Symbol{1, 10, 0, "fact", "/app/fact.php"},
        };
        data.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {10, 1, 0, inspector::EventType::FuncBegin, 0},
            {30, 1, 1, inspector::EventType::FuncBegin, 0},
            {50, 1, 2, inspector::EventType::FuncBegin, 0},
            {70, 1, 2, inspector::EventType::FuncEnd, 0},
            {90, 1, 1, inspector::EventType::FuncEnd, 0},
            {110, 1, 0, inspector::EventType::FuncEnd, 0},
            {120, 0, 0, inspector::EventType::RequestEnd, 0},
        };

        const auto res = inspector::analyze_trace(data);
        CHECK(res.balanced);
        CHECK(!res.incomplete);
        CHECK(res.total_calls == 3);
        CHECK(res.root_nodes.size() == 1);
        CHECK(res.hotspots.size() == 1);
        CHECK(res.hotspots[0].call_count == 3);
        CHECK(res.hotspots[0].recursive_calls == 2);
        CHECK(res.hotspots[0].wall_ns == 100);
        CHECK(res.hotspots[0].active_ns == 100);
        CHECK(res.hotspots[0].suspended_ns == 0);
        CHECK(res.hotspots[0].observed_self_ns == 100);
        CHECK(res.hotspots[0].max_wall_ns == 100);
    }

    // 2. Interleaved Fibers with exact wall / active / suspended timing:
    // Fiber A: [0..100], suspended [10..90] while Fiber B runs [10..90].
    // Expected: A wall=100 active=20 suspended=80; B wall=80 active=80 suspended=0.
    {
        inspector::TraceData data;
        data.header.duration_ns = 100;
        data.symbols = {
            inspector::Symbol{1, 1, 0, "fiber_a", "/app/f.php"},
            inspector::Symbol{2, 2, 0, "fiber_b", "/app/f.php"},
        };
        data.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {0, 1, 0, inspector::EventType::FuncBegin, 0},
            {10, 1, 0, inspector::EventType::FiberSwitch, 0},
            {10, 2, 0, inspector::EventType::FuncBegin, 0},
            {90, 2, 0, inspector::EventType::FuncEnd, 0},
            {90, 0, 1, inspector::EventType::FiberSwitch, 0},
            {100, 1, 0, inspector::EventType::FuncEnd, 0},
            {100, 0, 0, inspector::EventType::RequestEnd, 0},
        };

        const auto res = inspector::analyze_trace(data);
        CHECK(res.balanced);
        CHECK(!res.incomplete);
        CHECK(res.fiber_switches == 2);
        CHECK(res.nodes.size() == 2);

        const auto& node_a = res.nodes[0];
        const auto& node_b = res.nodes[1];
        CHECK(node_a.symbol_id == 1);
        CHECK(node_a.wall_ns == 100);
        CHECK(node_a.active_ns == 20);
        CHECK(node_a.suspended_ns == 80);
        CHECK(node_a.observed_self_ns == 20);

        CHECK(node_b.symbol_id == 2);
        CHECK(node_b.wall_ns == 80);
        CHECK(node_b.active_ns == 80);
        CHECK(node_b.suspended_ns == 0);
        CHECK(node_b.observed_self_ns == 80);
    }

    // 3. Interleaved Fibers parent-child isolation: fiber 0 runs main_fn, switches to fiber 1 (fiber_fn),
    // switches back to fiber 0 (helper_fn), resumes fiber 1, finishes both cleanly.
    {
        inspector::TraceData data;
        data.header.duration_ns = 200;
        data.symbols = {
            inspector::Symbol{1, 1, 0, "main_fn", "/app/f.php"},
            inspector::Symbol{2, 2, 0, "fiber_fn", "/app/f.php"},
            inspector::Symbol{3, 3, 0, "helper_fn", "/app/f.php"},
        };
        data.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {10, 1, 0, inspector::EventType::FuncBegin, 0},
            {20, 1, 0, inspector::EventType::FiberSwitch, 0},
            {30, 2, 0, inspector::EventType::FuncBegin, 0},
            {50, 0, 1, inspector::EventType::FiberSwitch, 0},
            {60, 3, 1, inspector::EventType::FuncBegin, 0},
            {90, 3, 1, inspector::EventType::FuncEnd, 0},
            {100, 1, 1, inspector::EventType::FiberSwitch, 0},
            {130, 2, 0, inspector::EventType::FuncEnd, 0},
            {140, 0, 1, inspector::EventType::FiberSwitch, 0},
            {180, 1, 0, inspector::EventType::FuncEnd, 0},
            {200, 0, 0, inspector::EventType::RequestEnd, 0},
        };

        const auto res = inspector::analyze_trace(data);
        CHECK(res.balanced);
        CHECK(!res.incomplete);
        CHECK(res.fiber_switches == 4);
        CHECK(res.root_nodes.size() == 2);  // main_fn on fiber 0, fiber_fn on fiber 1
        CHECK(res.nodes[0].symbol_id == 1);
        CHECK(res.nodes[0].fiber_id == 0);
        CHECK(res.nodes[0].children.size() == 1);
        CHECK(res.nodes[res.nodes[0].children[0]].symbol_id == 3);
        CHECK(res.nodes[1].symbol_id == 2);
        CHECK(res.nodes[1].fiber_id == 1);
        CHECK(res.nodes[1].children.empty());
        // main_fn wall=170 (10..180), suspended during [20..50] (30) and [100..140] (40) => active=100
        CHECK(res.nodes[0].wall_ns == 170);
        CHECK(res.nodes[0].active_ns == 100);
        CHECK(res.nodes[0].suspended_ns == 70);
        // helper_fn active=30 (60..90), so main_fn observed_self=100-30=70
        CHECK(res.nodes[0].observed_self_ns == 70);
        // fiber_fn wall=100 (30..130), suspended during [50..100] (50) => active=50
        CHECK(res.nodes[1].wall_ns == 100);
        CHECK(res.nodes[1].active_ns == 50);
        CHECK(res.nodes[1].suspended_ns == 50);
    }

    // 4. Truncated trace: 0ms ReqBegin, 1ms A begin, 2ms B begin, 3ms B end,
    // 3..100ms dropped, 100ms ReqEnd.
    // A must close at last observed event (3ms): wall=2ms, self=1ms, unobserved=97ms, incomplete=true.
    // B must remain complete: wall=1ms, self=1ms, unobserved=0, incomplete=false.
    {
        constexpr uint64_t ms = 1'000'000ULL;
        inspector::TraceData data;
        data.header.duration_ns = 100 * ms;
        data.header.flags = static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        data.header.dropped_events = 500;
        data.symbols = {
            inspector::Symbol{1, 1, 0, "func_a", "/app/t.php"},
            inspector::Symbol{2, 2, 0, "func_b", "/app/t.php"},
        };
        data.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {1 * ms, 1, 0, inspector::EventType::FuncBegin, 0},
            {2 * ms, 2, 1, inspector::EventType::FuncBegin, 0},
            {3 * ms, 2, 1, inspector::EventType::FuncEnd, 0},
            {100 * ms, 0, 0, inspector::EventType::RequestEnd,
             static_cast<uint8_t>(inspector::EventFlags::Truncated)},
        };

        const auto res = inspector::analyze_trace(data);
        CHECK(!res.balanced);
        CHECK(res.incomplete);
        CHECK(res.unclosed_frames == 1);
        CHECK(res.last_observed_ns == 3 * ms);
        CHECK(res.unobserved_tail_ns == 97 * ms);

        // Node 0 = func_a, Node 1 = func_b
        CHECK(res.nodes[0].unclosed);
        CHECK(res.nodes[0].end_ns == 3 * ms);
        CHECK(res.nodes[0].wall_ns == 2 * ms);
        CHECK(res.nodes[0].active_ns == 2 * ms);
        CHECK(res.nodes[0].observed_self_ns == 1 * ms);
        CHECK(res.nodes[0].unobserved_ns == 97 * ms);

        CHECK(!res.nodes[1].unclosed);
        CHECK(res.nodes[1].wall_ns == 1 * ms);
        CHECK(res.nodes[1].active_ns == 1 * ms);
        CHECK(res.nodes[1].observed_self_ns == 1 * ms);
        CHECK(res.nodes[1].unobserved_ns == 0);

        // Verify per-symbol hotspot incomplete flag and separated unobserved_ns.
        CHECK(res.hotspots.size() == 2);
        const inspector::FunctionSummary* hs_a = nullptr;
        const inspector::FunctionSummary* hs_b = nullptr;
        for (const auto& h : res.hotspots) {
            if (h.symbol_id == 1) hs_a = &h;
            if (h.symbol_id == 2) hs_b = &h;
        }
        CHECK(hs_a != nullptr && hs_b != nullptr);
        CHECK(hs_a->observed_self_ns == 1 * ms);
        CHECK(hs_a->unobserved_ns == 97 * ms);
        CHECK(hs_a->unclosed_calls == 1);
        CHECK(hs_a->incomplete);
        CHECK(hs_b->observed_self_ns == 1 * ms);
        CHECK(hs_b->unobserved_ns == 0);
        CHECK(hs_b->unclosed_calls == 0);
        CHECK(!hs_b->incomplete);
    }
}

void test_fiber_slot_reuse() {
    inspector::Runtime rt;
    CHECK(rt.init(16384));
    rt.on_request_begin(true, inspector::Mode::AlwaysOn);

    const uintptr_t main_ctx = 0x1000;
    for (uint32_t i = 0; i < 2000; ++i) {
        const uintptr_t child_ctx = 0x20000 + static_cast<uintptr_t>(i) * 64;
        rt.on_fiber_switch(main_ctx, child_ctx);
        rt.on_fiber_switch(child_ctx, main_ctx);
        rt.on_fiber_destroy(child_ctx);
    }

    // Slot 0 = main fiber, slot 1 = reused child slot (no O(n^2) growth).
    CHECK(rt.fiber_slot_count() == 2);
    CHECK(!rt.is_incomplete());

    // Verify monotonic distinct fiber_ids were emitted in FiberSwitch events.
    const auto events = rt.buffer().view();
    CHECK(events.size() == 4001);  // RequestBegin + 2000 * 2 switches
    CHECK(events[1].type == inspector::EventType::FiberSwitch);
    CHECK(events[1].symbol_id == 1);
    CHECK(events[3].type == inspector::EventType::FiberSwitch);
    CHECK(events[3].symbol_id == 2);
    CHECK(events[3999].type == inspector::EventType::FiberSwitch);
    CHECK(events[3999].symbol_id == 2000);

    rt.on_request_end();
    rt.shutdown();
}

void test_sql_fingerprint_and_analysis() {
    // 1. Fingerprinting normalizes literals, comments, named params, IN-lists, and whitespace,
    // while keeping identifiers containing digits (e.g., col1, users_2) intact.
    CHECK(inspector::fingerprint_sql("SELECT * FROM users WHERE id = 42 AND status = 'active'") ==
          "SELECT * FROM users WHERE id = ? AND status = ?");
    CHECK(inspector::fingerprint_sql(
              "/* trace */ SELECT col1, user_2 FROM items WHERE id IN (1, 2, 3, 4) -- comment\n") ==
          "SELECT col1, user_2 FROM items WHERE id IN (?)");
    CHECK(inspector::fingerprint_sql(
              "SELECT name FROM posts WHERE slug = 'it''s-ok' AND author_id = :author_id") ==
          "SELECT name FROM posts WHERE slug = ? AND author_id = ?");
    CHECK(inspector::fingerprint_sql("SELECT * FROM logs WHERE val = -3.14e10 OR hex = 0x1A") ==
          "SELECT * FROM logs WHERE val = ? OR hex = ?");

    // 2. Analyze queries: N+1 (>=3 SELECT from same origin), duplicate (2x same origin),
    // and non-SELECT (3x INSERT -> duplicate, NOT N+1).
    std::vector<inspector::QueryRecord> qs;
    for (int i = 1; i <= 5; ++i) {
        qs.push_back(inspector::QueryRecord{
            .start_ns = static_cast<uint64_t>(i) * 1'000'000ULL,
            .duration_ns = 200'000ULL,
            .origin_line = 42,
            .op = inspector::QueryOp::Execute,
            .flags = 0,
            .sql = "SELECT * FROM comments WHERE post_id = " + std::to_string(i),
            .origin_file = "/app/PostController.php",
            .origin_func = "PostController::index",
        });
    }
    for (int i = 0; i < 2; ++i) {
        qs.push_back(inspector::QueryRecord{
            .start_ns = 10'000'000ULL + static_cast<uint64_t>(i) * 500'000ULL,
            .duration_ns = 300'000ULL,
            .origin_line = 18,
            .op = inspector::QueryOp::Query,
            .flags = (i == 1) ? static_cast<uint8_t>(inspector::QueryFlags::Error) : uint8_t{0},
            .sql = "SELECT * FROM settings WHERE key = 'site_name'",
            .origin_file = "/app/Config.php",
            .origin_func = "Config::get",
        });
    }
    for (int i = 0; i < 3; ++i) {
        qs.push_back(inspector::QueryRecord{
            .start_ns = 20'000'000ULL + static_cast<uint64_t>(i) * 100'000ULL,
            .duration_ns = 100'000ULL,
            .origin_line = 90,
            .op = inspector::QueryOp::Exec,
            .flags = 0,
            .sql = "INSERT INTO audit_log(id) VALUES (" + std::to_string(i) + ")",
            .origin_file = "/app/Audit.php",
            .origin_func = "Audit::record",
        });
    }

    const auto qa = inspector::analyze_queries(qs);
    CHECK(qa.total_queries == 10);
    CHECK(qa.total_query_ns == 5 * 200'000ULL + 2 * 300'000ULL + 3 * 100'000ULL);
    CHECK(qa.duplicate_queries == (5 - 1) + (2 - 1) + (3 - 1));
    CHECK(qa.n_plus_one_groups == 1);
    CHECK(qa.groups.size() == 3);
    // Groups sorted by total_ns descending: 5x SELECT (1.0ms), 2x SELECT (0.6ms), 3x INSERT (0.3ms).
    CHECK(qa.groups[0].count == 5);
    CHECK(qa.groups[0].is_n_plus_one);
    CHECK(qa.groups[0].is_duplicate);
    CHECK(qa.groups[0].origin_line == 42);
    CHECK(qa.groups[1].count == 2);
    CHECK(!qa.groups[1].is_n_plus_one);
    CHECK(qa.groups[1].is_duplicate);
    CHECK(qa.groups[1].error_count == 1);
    CHECK(qa.groups[2].count == 3);
    CHECK(!qa.groups[2].is_n_plus_one);
    CHECK(qa.groups[2].is_duplicate);
}

void test_trace_v2_queries_and_v1_compat() {
    inspector::Runtime rt;
    CHECK(rt.init(64));

    rt.on_request_begin(true, inspector::Mode::AlwaysOn);
    const uint32_t s1 = rt.intern_symbol(0x111, "App\\Repo", "list", "/app/Repo.php", 10, 0);
    rt.on_func_begin(0x10, s1, 0);

    // Simulate PDO::prepare -> PDOStatement::execute x3 + PDO::exec x1
    rt.on_pdo_prepare_begin(0x100, "SELECT * FROM users WHERE id = ?");
    rt.on_pdo_prepare_end(0x100, 777);

    for (int i = 0; i < 3; ++i) {
        rt.on_pdo_query_begin(0x200 + static_cast<uintptr_t>(i),
                              inspector::QueryOp::Execute,
                              "",
                              777,
                              "/app/Repo.php",
                              22,
                              "App\\Repo::list");
        rt.on_pdo_query_end(0x200 + static_cast<uintptr_t>(i), false);
    }

    rt.on_pdo_query_begin(0x300,
                          inspector::QueryOp::Exec,
                          "UPDATE users SET active = 1",
                          0,
                          "/app/Repo.php",
                          30,
                          "App\\Repo::list");
    rt.on_pdo_query_end(0x300, true);

    rt.on_func_end(0x10, 0);
    rt.on_request_end();

    CHECK(rt.queries().size() == 4);
    CHECK(rt.stats().query_count == 4);
    CHECK(rt.stats().dropped_queries == 0);
    CHECK(rt.queries()[0].sql == "SELECT * FROM users WHERE id = ?");
    CHECK(rt.queries()[0].origin_file == "/app/Repo.php");
    CHECK(rt.queries()[0].origin_line == 22);
    CHECK((rt.queries()[3].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);

    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    hdr.pid = 7001;
    hdr.duration_ns = rt.stats().last_request_duration_ns;

    std::vector<uint8_t> bytes;
    CHECK(inspector::serialize_trace(
        hdr, "GET", "/users", rt.symbols(), rt.buffer().view(), bytes, rt.queries()));

    inspector::TraceData decoded;
    CHECK(inspector::deserialize_trace(bytes, decoded));
    CHECK(decoded.header.version == inspector::kTraceFormatVersion);
    CHECK(decoded.header.query_count == 4);
    CHECK(decoded.queries.size() == 4);
    CHECK(decoded.http_requests.empty());
    CHECK(decoded.queries[0].sql == "SELECT * FROM users WHERE id = ?");
    CHECK(decoded.queries[0].origin_func == "App\\Repo::list");
    CHECK(decoded.queries[3].op == inspector::QueryOp::Exec);
    CHECK((decoded.queries[3].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);

    const auto analysis = inspector::analyze_trace(decoded);
    CHECK(analysis.query_analysis.total_queries == 4);
    CHECK(analysis.query_analysis.n_plus_one_groups == 1);

    // Verify backward compatibility with .itrace v2 payloads (version=2, queries, no http/error/dist sections).
    std::vector<uint8_t> v2_bytes = bytes;
    CHECK(v2_bytes.size() >= 56);
    v2_bytes.resize(v2_bytes.size() - 56);  // drop v3..v8 empty sections (16B + 40B TraceContextRecordHeader)
    v2_bytes[8] = 2;
    v2_bytes[9] = 0;
    inspector::TraceData v2_decoded;
    CHECK(inspector::deserialize_trace(v2_bytes, v2_decoded));
    CHECK(v2_decoded.header.version == 2);
    CHECK(v2_decoded.queries.size() == 4);
    CHECK(v2_decoded.http_requests.empty());

    // Verify backward compatibility with .itrace v1 payloads (version=1, no query/http/error/dist sections).
    std::vector<uint8_t> v1_bytes;
    CHECK(inspector::serialize_trace(
        hdr, "GET", "/legacy", rt.symbols(), rt.buffer().view(), v1_bytes));
    v1_bytes.resize(v1_bytes.size() - 56);  // drop v3..v8 empty sections (16B + 40B TraceContextRecordHeader)
    v1_bytes[8] = 1;                       // version = 1 (little-endian uint16)
    v1_bytes[9] = 0;
    inspector::TraceData v1_decoded;
    CHECK(inspector::deserialize_trace(v1_bytes, v1_decoded));
    CHECK(v1_decoded.header.version == 1);
    CHECK(v1_decoded.queries.empty());
    CHECK(v1_decoded.http_requests.empty());
    CHECK(v1_decoded.uri == "/legacy");

    rt.shutdown();
}

void test_compare_traces() {
    constexpr uint64_t ms = 1'000'000ULL;

    // Base trace: slow N+1 (5x SELECT), 1 removed helper, 1 slower controller.
    inspector::TraceData base;
    base.header.version = 2;
    base.header.duration_ns = 50 * ms;
    base.header.peak_memory_bytes = 20 * 1024 * 1024;
    base.method = "GET";
    base.uri = "/posts";
    base.symbols = {
        inspector::Symbol{1, 10, 0, "PostController::index", "/app/PostController.php"},
        inspector::Symbol{2, 20, 0, "LegacyHelper::format", "/app/LegacyHelper.php"},
    };
    base.events = {
        {0, 0, 0, inspector::EventType::RequestBegin, 0},
        {1 * ms, 1, 0, inspector::EventType::FuncBegin, 0},
        {5 * ms, 2, 1, inspector::EventType::FuncBegin, 0},
        {25 * ms, 2, 1, inspector::EventType::FuncEnd, 0},
        {45 * ms, 1, 0, inspector::EventType::FuncEnd, 0},
        {50 * ms, 0, 0, inspector::EventType::RequestEnd, 0},
    };
    for (int i = 1; i <= 5; ++i) {
        base.queries.push_back(inspector::QueryRecord{
            .start_ns = static_cast<uint64_t>(i) * 2 * ms,
            .duration_ns = 1 * ms,
            .origin_line = 30,
            .op = inspector::QueryOp::Execute,
            .flags = 0,
            .sql = "SELECT * FROM comments WHERE post_id = " + std::to_string(i),
            .origin_file = "/app/PostController.php",
            .origin_func = "PostController::index",
        });
    }

    // Target trace: N+1 fixed (replaced by single IN query), LegacyHelper removed, EagerLoader added,
    // PostController::index shifted from line 10 -> 14 and became faster.
    inspector::TraceData target;
    target.header.version = 2;
    target.header.duration_ns = 12 * ms;
    target.header.peak_memory_bytes = 18 * 1024 * 1024;
    target.method = "GET";
    target.uri = "/posts";
    target.symbols = {
        inspector::Symbol{1, 14, 0, "PostController::index", "/app/PostController.php"},
        inspector::Symbol{2, 40, 0, "EagerLoader::batch", "/app/EagerLoader.php"},
    };
    target.events = {
        {0, 0, 0, inspector::EventType::RequestBegin, 0},
        {1 * ms, 1, 0, inspector::EventType::FuncBegin, 0},
        {3 * ms, 2, 1, inspector::EventType::FuncBegin, 0},
        {6 * ms, 2, 1, inspector::EventType::FuncEnd, 0},
        {11 * ms, 1, 0, inspector::EventType::FuncEnd, 0},
        {12 * ms, 0, 0, inspector::EventType::RequestEnd, 0},
    };
    target.queries.push_back(inspector::QueryRecord{
        .start_ns = 4 * ms,
        .duration_ns = 2 * ms,
        .origin_line = 45,
        .op = inspector::QueryOp::Execute,
        .flags = 0,
        .sql = "SELECT * FROM comments WHERE post_id IN (1, 2, 3, 4, 5)",
        .origin_file = "/app/EagerLoader.php",
        .origin_func = "EagerLoader::batch",
    });

    const auto base_an = inspector::analyze_trace(base);
    const auto target_an = inspector::analyze_trace(target);
    const auto cmp = inspector::compare_traces(base, base_an, target, target_an);

    CHECK(cmp.delta_duration_ns == -38 * static_cast<int64_t>(ms));
    CHECK(cmp.delta_peak_memory_bytes == -2 * 1024 * 1024);
    CHECK(cmp.delta_total_queries == -4);
    CHECK(cmp.delta_total_query_ns == -3 * static_cast<int64_t>(ms));
    CHECK(cmp.delta_n_plus_one_groups == -1);
    CHECK(cmp.fixed_n_plus_one == 1);
    CHECK(cmp.new_n_plus_one == 0);

    CHECK(cmp.improved_functions == 1);
    CHECK(cmp.removed_functions == 1);
    CHECK(cmp.added_functions == 1);
    CHECK(cmp.regressed_functions == 0);
    CHECK(cmp.functions.size() == 3);
    CHECK(cmp.queries.size() == 2);
    // N+1 fixed query should sort first.
    CHECK(cmp.queries[0].base_n_plus_one);
    CHECK(!cmp.queries[0].target_n_plus_one);
    CHECK(cmp.queries[0].status == inspector::DiffStatus::Removed);
    CHECK(cmp.queries[1].status == inspector::DiffStatus::Added);

    // Regression test: two functions in the same file sharing the exact same SQL fingerprint.
    // first(): 4x (N+1) -> 4x (N+1), second(): 3x (N+1) -> 1x (fixed).
    {
        inspector::TraceData b2;
        b2.header.version = 2;
        b2.header.duration_ns = 10 * ms;
        for (int i = 0; i < 4; ++i) {
            b2.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 10,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/same.php",
                .origin_func = "first",
            });
        }
        for (int i = 0; i < 3; ++i) {
            b2.queries.push_back(inspector::QueryRecord{
                .start_ns = (5 + static_cast<uint64_t>(i)) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 25,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/same.php",
                .origin_func = "second",
            });
        }

        inspector::TraceData t2;
        t2.header.version = 2;
        t2.header.duration_ns = 8 * ms;
        for (int i = 0; i < 4; ++i) {
            t2.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 12,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/same.php",
                .origin_func = "first",
            });
        }
        t2.queries.push_back(inspector::QueryRecord{
            .start_ns = 5 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 27,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT 1 AS id",
            .origin_file = "/app/same.php",
            .origin_func = "second",
        });

        const auto cmp2 =
            inspector::compare_traces(b2, inspector::analyze_trace(b2), t2, inspector::analyze_trace(t2));
        CHECK(cmp2.delta_n_plus_one_groups == -1);
        CHECK(cmp2.fixed_n_plus_one == 1);
        CHECK(cmp2.new_n_plus_one == 0);
        CHECK(cmp2.queries.size() == 2);
        // Sorted with N+1 transition first: second() fixed, first() still N+1.
        CHECK(cmp2.queries[0].origin_func == "second");
        CHECK(cmp2.queries[0].base_n_plus_one);
        CHECK(!cmp2.queries[0].target_n_plus_one);
        CHECK(cmp2.queries[0].status == inspector::DiffStatus::Improved);
        CHECK(cmp2.queries[1].origin_func == "first");
        CHECK(cmp2.queries[1].base_n_plus_one);
        CHECK(cmp2.queries[1].target_n_plus_one);
    }

    // Regression test: two call sites inside the SAME function with the SAME fingerprint
    // on different lines: line 5 (4 -> 1, fixed N+1) and line 6 (1 -> 4, new N+1).
    {
        inspector::TraceData b3;
        b3.header.version = 2;
        b3.header.duration_ns = 10 * ms;
        for (int i = 0; i < 4; ++i) {
            b3.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 5,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/same_fn.php",
                .origin_func = "run",
            });
        }
        b3.queries.push_back(inspector::QueryRecord{
            .start_ns = 6 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 6,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT 9 AS id",
            .origin_file = "/app/same_fn.php",
            .origin_func = "run",
        });

        inspector::TraceData t3;
        t3.header.version = 2;
        t3.header.duration_ns = 10 * ms;
        t3.queries.push_back(inspector::QueryRecord{
            .start_ns = 1 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 5,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT 1 AS id",
            .origin_file = "/app/same_fn.php",
            .origin_func = "run",
        });
        for (int i = 0; i < 4; ++i) {
            t3.queries.push_back(inspector::QueryRecord{
                .start_ns = (2 + static_cast<uint64_t>(i)) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 6,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/same_fn.php",
                .origin_func = "run",
            });
        }

        const auto cmp3 =
            inspector::compare_traces(b3, inspector::analyze_trace(b3), t3, inspector::analyze_trace(t3));
        CHECK(cmp3.delta_n_plus_one_groups == 0);
        CHECK(cmp3.fixed_n_plus_one == 1);
        CHECK(cmp3.new_n_plus_one == 1);
        CHECK(cmp3.queries.size() == 2);

        const inspector::QueryDiffRow* line5 = nullptr;
        const inspector::QueryDiffRow* line6 = nullptr;
        for (const auto& q : cmp3.queries) {
            if (q.origin_line == 5) line5 = &q;
            if (q.origin_line == 6) line6 = &q;
        }
        CHECK(line5 != nullptr && line6 != nullptr);
        CHECK(line5->base_n_plus_one && !line5->target_n_plus_one);
        CHECK(line5->status == inspector::DiffStatus::Improved);
        CHECK(!line6->base_n_plus_one && line6->target_n_plus_one);
        CHECK(line6->status == inspector::DiffStatus::Regressed);
    }

    // Regression test: inserting a blank line above two call sites in the same function
    // shifts line 5 (4x) -> line 6 (4x) and line 6 (1x) -> line 7 (1x).
    // Order-preserving alignment must report fixed=0, new=0 (no crossed line-6 match).
    {
        inspector::TraceData b4;
        b4.header.version = 2;
        b4.header.duration_ns = 10 * ms;
        for (int i = 0; i < 4; ++i) {
            b4.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 5,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/shift.php",
                .origin_func = "run",
            });
        }
        b4.queries.push_back(inspector::QueryRecord{
            .start_ns = 6 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 6,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT 9 AS id",
            .origin_file = "/app/shift.php",
            .origin_func = "run",
        });

        inspector::TraceData t4;
        t4.header.version = 2;
        t4.header.duration_ns = 10 * ms;
        for (int i = 0; i < 4; ++i) {
            t4.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 6,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(i) + " AS id",
                .origin_file = "/app/shift.php",
                .origin_func = "run",
            });
        }
        t4.queries.push_back(inspector::QueryRecord{
            .start_ns = 6 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 7,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT 9 AS id",
            .origin_file = "/app/shift.php",
            .origin_func = "run",
        });

        const auto cmp4 =
            inspector::compare_traces(b4, inspector::analyze_trace(b4), t4, inspector::analyze_trace(t4));
        CHECK(cmp4.delta_n_plus_one_groups == 0);
        CHECK(cmp4.fixed_n_plus_one == 0);
        CHECK(cmp4.new_n_plus_one == 0);
        CHECK(cmp4.queries.size() == 2);
        CHECK(cmp4.queries[0].status == inspector::DiffStatus::Unchanged);
        CHECK(cmp4.queries[1].status == inspector::DiffStatus::Unchanged);
    }

    // Regression test: SQL error fast-fail must be Regressed (not Improved), and error fix must be Improved.
    {
        inspector::TraceData ok_tr;
        ok_tr.header.version = 2;
        ok_tr.header.duration_ns = 15 * ms;
        ok_tr.queries.push_back(inspector::QueryRecord{
            .start_ns = 1 * ms,
            .duration_ns = 14 * ms,
            .origin_line = 12,
            .op = inspector::QueryOp::Query,
            .flags = 0,
            .sql = "SELECT COUNT(*) FROM items",
            .origin_file = "/app/err.php",
            .origin_func = "countItems",
        });

        inspector::TraceData fail_tr;
        fail_tr.header.version = 2;
        fail_tr.header.duration_ns = 1 * ms;
        fail_tr.queries.push_back(inspector::QueryRecord{
            .start_ns = 100'000ULL,
            .duration_ns = 130'000ULL,
            .origin_line = 12,
            .op = inspector::QueryOp::Query,
            .flags = static_cast<uint8_t>(inspector::QueryFlags::Error),
            .sql = "SELECT COUNT(*) FROM items",
            .origin_file = "/app/err.php",
            .origin_func = "countItems",
        });

        const auto reg = inspector::compare_traces(
            ok_tr, inspector::analyze_trace(ok_tr), fail_tr, inspector::analyze_trace(fail_tr));
        CHECK(reg.delta_query_errors == 1);
        CHECK(reg.queries.size() == 1);
        CHECK(reg.queries[0].base_errors == 0);
        CHECK(reg.queries[0].target_errors == 1);
        CHECK(reg.queries[0].delta_errors == 1);
        CHECK(reg.queries[0].status == inspector::DiffStatus::Regressed);

        const auto fix = inspector::compare_traces(
            fail_tr, inspector::analyze_trace(fail_tr), ok_tr, inspector::analyze_trace(ok_tr));
        CHECK(fix.delta_query_errors == -1);
        CHECK(fix.queries.size() == 1);
        CHECK(fix.queries[0].status == inspector::DiffStatus::Improved);
    }

    // Regression test: truncated trace compare marks affected rows Incomplete instead of Improved/Removed/Added.
    {
        inspector::TraceData full;
        full.header.version = 2;
        full.header.duration_ns = 40 * ms;
        full.symbols = {
            inspector::Symbol{1, 10, 0, "work", "/app/t.php"},
            inspector::Symbol{2, 20, 0, "finishTask", "/app/t.php"},
        };
        full.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {1 * ms, 1, 0, inspector::EventType::FuncBegin, 0},
            {20 * ms, 1, 0, inspector::EventType::FuncEnd, 0},
            {21 * ms, 2, 0, inspector::EventType::FuncBegin, 0},
            {30 * ms, 2, 0, inspector::EventType::FuncEnd, 0},
            {40 * ms, 0, 0, inspector::EventType::RequestEnd, 0},
        };

        inspector::TraceData trunc;
        trunc.header.version = 2;
        trunc.header.flags = static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        trunc.header.dropped_events = 100;
        trunc.header.duration_ns = 40 * ms;
        trunc.symbols = {
            inspector::Symbol{1, 10, 0, "work", "/app/t.php"},
        };
        trunc.events = {
            {0, 0, 0, inspector::EventType::RequestBegin, 0},
            {1 * ms, 1, 0, inspector::EventType::FuncBegin, 0},
            {5 * ms, 1, 0, inspector::EventType::FuncEnd, 0},
            {40 * ms, 0, 0, inspector::EventType::RequestEnd,
             static_cast<uint8_t>(inspector::EventFlags::Truncated)},
        };

        const auto fwd = inspector::compare_traces(
            full, inspector::analyze_trace(full), trunc, inspector::analyze_trace(trunc));
        CHECK(!fwd.base_incomplete);
        CHECK(fwd.target_incomplete);
        CHECK(fwd.improved_functions == 0);
        CHECK(fwd.removed_functions == 0);
        CHECK(fwd.incomplete_functions == 2);

        const auto rev = inspector::compare_traces(
            trunc, inspector::analyze_trace(trunc), full, inspector::analyze_trace(full));
        CHECK(rev.base_incomplete);
        CHECK(!rev.target_incomplete);
        CHECK(rev.added_functions == 0);
        CHECK(rev.incomplete_functions == 2);
    }

    // Regression test: large SQL bucket (64 -> 65 with new query inserted above loop) aligns cleanly.
    {
        inspector::TraceData b64;
        b64.header.version = 2;
        b64.header.duration_ns = 100 * ms;
        for (int r = 0; r < 4; ++r) {
            b64.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(r) * 100'000ULL,
                .duration_ns = 50'000ULL,
                .origin_line = 10,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(r),
                .origin_file = "/app/many.php",
                .origin_func = "many",
            });
        }
        for (uint32_t ln = 11; ln < 74; ++ln) {
            b64.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(ln) * 100'000ULL,
                .duration_ns = 50'000ULL,
                .origin_line = ln,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT 1",
                .origin_file = "/app/many.php",
                .origin_func = "many",
            });
        }

        inspector::TraceData t65 = b64;
        t65.queries.insert(t65.queries.begin(),
                           inspector::QueryRecord{
                               .start_ns = 10'000ULL,
                               .duration_ns = 50'000ULL,
                               .origin_line = 5,
                               .op = inspector::QueryOp::Query,
                               .flags = 0,
                               .sql = "SELECT 99",
                               .origin_file = "/app/many.php",
                               .origin_func = "many",
                           });

        const auto c64_65 = inspector::compare_traces(
            b64, inspector::analyze_trace(b64), t65, inspector::analyze_trace(t65));
        CHECK(c64_65.fixed_n_plus_one == 0);
        CHECK(c64_65.new_n_plus_one == 0);
        size_t added_cnt = 0;
        for (const auto& q : c64_65.queries) {
            if (q.status == inspector::DiffStatus::Added) {
                ++added_cnt;
                CHECK(q.origin_line == 5);
            }
        }
        CHECK(added_cnt == 1);

        // Also verify reverse (65 -> 64) reports only line 5 Removed and 0 N+1 changes.
        // Also verify 512 -> 513 where BOTH ends shift (insert at line 3, blank line before last query).
        inspector::TraceData b512;
        b512.header.version = 2;
        b512.header.duration_ns = 200 * ms;
        for (int r = 0; r < 4; ++r) {
            b512.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(r) * 10'000ULL,
                .duration_ns = 5'000ULL,
                .origin_line = 4,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT " + std::to_string(r),
                .origin_file = "/app/many512.php",
                .origin_func = "many512",
            });
        }
        for (uint32_t ln = 5; ln <= 515; ++ln) {
            b512.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(ln) * 10'000ULL,
                .duration_ns = 5'000ULL,
                .origin_line = ln,
                .op = inspector::QueryOp::Query,
                .flags = 0,
                .sql = "SELECT 1",
                .origin_file = "/app/many512.php",
                .origin_func = "many512",
            });
        }

        inspector::TraceData t513 = b512;
        t513.queries.back().origin_line = 516;  // blank line inserted before last query
        t513.queries.insert(t513.queries.begin(),
                            inspector::QueryRecord{
                                .start_ns = 1'000ULL,
                                .duration_ns = 5'000ULL,
                                .origin_line = 3,
                                .op = inspector::QueryOp::Query,
                                .flags = 0,
                                .sql = "SELECT 99",
                                .origin_file = "/app/many512.php",
                                .origin_func = "many512",
                            });

        const auto c512_513 = inspector::compare_traces(
            b512, inspector::analyze_trace(b512), t513, inspector::analyze_trace(t513));
        CHECK(c512_513.fixed_n_plus_one == 0);
        CHECK(c512_513.new_n_plus_one == 0);
        size_t added513 = 0;
        for (const auto& q : c512_513.queries) {
            if (q.status == inspector::DiffStatus::Added) {
                ++added513;
                CHECK(q.origin_line == 3);
            }
        }
        CHECK(added513 == 1);

        const auto c513_512 = inspector::compare_traces(
            t513, inspector::analyze_trace(t513), b512, inspector::analyze_trace(b512));
        CHECK(c513_512.fixed_n_plus_one == 0);
        CHECK(c513_512.new_n_plus_one == 0);
    }

    // Regression test: dropping queries (>4096) sets stats().incomplete and TraceFlags::QueriesTruncated,
    // and prevents truncated SQL errors (4 -> 1) from being marked Improved / N+1 FIXED.
    {
        const std::string tdir = "/tmp/insp_qtrunc_" + std::to_string(::getpid());
        ::mkdir(tdir.c_str(), 0755);

        inspector::Runtime rt;
        CHECK(rt.init(64));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        for (size_t i = 0; i < inspector::Runtime::kMaxQueriesPerRequest + 1; ++i) {
            rt.on_pdo_query_begin(0x500, inspector::QueryOp::Query, "SELECT 1", 0, "/app/q.php", 1, "q");
            rt.on_pdo_query_end(0x500, false);
        }
        CHECK(rt.stats().dropped_queries == 1);
        CHECK(rt.stats().incomplete);
        rt.on_request_end(inspector::RequestMeta{
            .method = "CLI",
            .uri = "/qtrunc",
            .trace_dir = tdir,
            .socket_path = "",
            .peak_memory_bytes = 1024,
        });
        const std::string path = rt.last_trace_path();
        CHECK(!path.empty());
        rt.shutdown();

        inspector::TraceData decoded;
        CHECK(inspector::read_trace_file(path, decoded));
        CHECK((decoded.header.flags & static_cast<uint8_t>(inspector::TraceFlags::QueriesTruncated)) != 0);
        const auto an = inspector::analyze_trace(decoded);
        CHECK(an.queries_truncated);
        CHECK(an.incomplete);

        // Compare full 4x error query vs SQL-truncated 1x error query in both directions.
        inspector::TraceData a_err;
        a_err.header.version = 2;
        a_err.header.duration_ns = 10 * ms;
        for (int i = 0; i < 4; ++i) {
            a_err.queries.push_back(inspector::QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * ms,
                .duration_ns = 100'000ULL,
                .origin_line = 20,
                .op = inspector::QueryOp::Query,
                .flags = static_cast<uint8_t>(inspector::QueryFlags::Error),
                .sql = "SELECT * FROM missing_tbl",
                .origin_file = "/app/qerr.php",
                .origin_func = "f",
            });
        }
        inspector::TraceData b_err;
        b_err.header.version = 2;
        b_err.header.flags = static_cast<uint8_t>(inspector::TraceFlags::QueriesTruncated);
        b_err.header.duration_ns = 10 * ms;
        b_err.queries.push_back(inspector::QueryRecord{
            .start_ns = 1 * ms,
            .duration_ns = 100'000ULL,
            .origin_line = 20,
            .op = inspector::QueryOp::Query,
            .flags = static_cast<uint8_t>(inspector::QueryFlags::Error),
            .sql = "SELECT * FROM missing_tbl",
            .origin_file = "/app/qerr.php",
            .origin_func = "f",
        });

        const auto fwd_err = inspector::compare_traces(
            a_err, inspector::analyze_trace(a_err), b_err, inspector::analyze_trace(b_err));
        CHECK(fwd_err.fixed_n_plus_one == 0);
        CHECK(fwd_err.queries.size() == 1);
        CHECK(fwd_err.queries[0].status == inspector::DiffStatus::Incomplete);
        CHECK(!fwd_err.queries[0].n_plus_one_fixed);

        const auto rev_err = inspector::compare_traces(
            b_err, inspector::analyze_trace(b_err), a_err, inspector::analyze_trace(a_err));
        CHECK(rev_err.new_n_plus_one == 0);
        CHECK(rev_err.queries.size() == 1);
        CHECK(rev_err.queries[0].status == inspector::DiffStatus::Incomplete);
        CHECK(!rev_err.queries[0].n_plus_one_new);

        ::unlink(path.c_str());
        ::rmdir(tdir.c_str());
    }
}

void test_pdo_prepare_error_and_buffer_overflow_incomplete() {
    // 1. Failed PDO::prepare must record a QueryOp::Prepare error record and round-trip in .itrace v2.
    {
        inspector::Runtime rt;
        CHECK(rt.init(32));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);

        rt.on_pdo_prepare_begin(0x901, "SELECT * FROM missing_tbl WHERE id = ?");
        rt.on_pdo_prepare_end(0x901, 0, true, "/app/Controller.php", 42, "Controller::show");

        // Also test handle reuse: preparing a second statement on the same handle replaces SQL.
        rt.on_pdo_prepare_begin(0x902, "SELECT 1");
        rt.on_pdo_prepare_end(0x902, 55, false);
        rt.on_pdo_prepare_begin(0x903, "SELECT 2");
        rt.on_pdo_prepare_end(0x903, 55, false);
        rt.on_pdo_query_begin(0x904, inspector::QueryOp::Execute, {}, 55, "/app/Controller.php", 50, "Controller::show");
        rt.on_pdo_query_end(0x904, false);

        CHECK(rt.queries().size() == 2);
        CHECK(rt.queries()[0].op == inspector::QueryOp::Prepare);
        CHECK((rt.queries()[0].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);
        CHECK(rt.queries()[0].sql == "SELECT * FROM missing_tbl WHERE id = ?");
        CHECK(rt.queries()[0].origin_file == "/app/Controller.php");
        CHECK(rt.queries()[0].origin_line == 42);
        CHECK(rt.queries()[0].origin_func == "Controller::show");
        CHECK(rt.queries()[1].op == inspector::QueryOp::Execute);
        CHECK(rt.queries()[1].sql == "SELECT 2");

        const std::string tdir = "/tmp/inspector_prep_err_" + std::to_string(::getpid());
        ::mkdir(tdir.c_str(), 0755);
        rt.on_request_end(inspector::RequestMeta{
            .method = "GET",
            .uri = "/posts-error",
            .trace_dir = tdir,
            .socket_path = "",
            .peak_memory_bytes = 2048,
        });
        const std::string path = rt.last_trace_path();
        CHECK(!path.empty());
        rt.shutdown();

        inspector::TraceData decoded;
        CHECK(inspector::read_trace_file(path, decoded));
        CHECK(decoded.queries.size() == 2);
        CHECK(decoded.queries[0].op == inspector::QueryOp::Prepare);
        CHECK((decoded.queries[0].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);
        const auto qa = inspector::analyze_queries(decoded.queries);
        CHECK(qa.total_queries == 2);
        bool saw_prepare_err = false;
        for (const auto& g : qa.groups) {
            if (g.error_count == 1 && g.origin_line == 42) {
                saw_prepare_err = true;
            }
        }
        CHECK(saw_prepare_err);

        ::unlink(path.c_str());
        ::rmdir(tdir.c_str());
    }

    // 2. Event buffer overflow must set RuntimeStats::incomplete = true immediately.
    {
        inspector::Runtime rt;
        CHECK(rt.init(4));
        rt.on_request_begin(true, inspector::Mode::Deep);
        const uint32_t sym = rt.intern_symbol(0xABC, "", "loop", "/app/loop.php", 1, 0);
        CHECK(sym != 0);
        for (int i = 0; i < 6; ++i) {
            rt.on_func_begin(0x1000 + static_cast<uintptr_t>(i), sym, 0);
            rt.on_func_end(0x1000 + static_cast<uintptr_t>(i), 0);
        }
        const auto st = rt.stats();
        CHECK(st.dropped_count > 0);
        CHECK(st.incomplete);
        rt.on_request_end(inspector::RequestMeta{});
        rt.shutdown();
    }

    // 3. RequestEnd itself overflowing buffer_capacity=3 must still set TraceFlags::Truncated.
    {
        inspector::Runtime rt;
        CHECK(rt.init(3));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t sym = rt.intern_symbol(0xDEF, "", "empty_fn", "/app/e.php", 1, 0);
        CHECK(sym != 0);
        rt.on_func_begin(0x2000, sym, 0);
        rt.on_func_end(0x2000, 0);
        const std::string tdir = "/tmp/inspector_reqend_trunc_" + std::to_string(::getpid());
        ::mkdir(tdir.c_str(), 0755);
        rt.on_request_end(inspector::RequestMeta{
            .method = "CLI",
            .uri = "/trunc3",
            .trace_dir = tdir,
            .socket_path = "",
            .peak_memory_bytes = 1024,
        });
        const std::string path = rt.last_trace_path();
        CHECK(!path.empty());
        rt.shutdown();

        inspector::TraceData decoded;
        CHECK(inspector::read_trace_file(path, decoded));
        CHECK(decoded.header.dropped_events == 1);
        CHECK((decoded.header.flags & static_cast<uint8_t>(inspector::TraceFlags::Truncated)) != 0);

        ::unlink(path.c_str());
        ::rmdir(tdir.c_str());
    }
}

void test_http_sanitize_analyze_v3_and_compare() {
    // 1. URL sanitization: strip credentials, query, fragment, default ports, redact secrets.
    {
        const auto s1 = inspector::sanitize_http_url(
            "https://alice:topsecret@API.Payment.com:443/v1/charges/42?api_key=abc#frag");
        CHECK(s1.host == "api.payment.com");
        CHECK(s1.path == "/v1/charges/42");

        const auto s2 = inspector::sanitize_http_url(
            "https://api.example.com/v1/tokens/eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig/verify/my-code");
        CHECK(s2.host == "api.example.com");
        CHECK(s2.path == "/v1/tokens/<redacted>/verify/<redacted>");

        const auto s3 = inspector::sanitize_http_url(
            "http://127.0.0.1:18080/users/alice@example.com/keys/sk_live_1234567890abcdef");
        CHECK(s3.host == "127.0.0.1:18080");
        CHECK(s3.path == "/users/<redacted>/keys/<redacted>");

        const auto s4 = inspector::sanitize_http_url("http://[::1]:8080");
        CHECK(s4.host == "[::1]:8080");
        CHECK(s4.path == "/");

        // Percent-encoded emails, chained sensitive keywords, percent-encoded keywords, and %2F.
        const auto s5 = inspector::sanitize_http_url(
            "https://api.example.com/users/demo%40example.test/other/test%2B42%40example.test");
        CHECK(s5.path == "/users/<redacted>/other/<redacted>");

        const auto s6 = inspector::sanitize_http_url(
            "https://api.example.com/auth/token/SHORTDEMO/reset/verify/TESTCODE");
        CHECK(s6.path == "/auth/<redacted>/<redacted>/reset/<redacted>/<redacted>");

        const auto s7 = inspector::sanitize_http_url(
            "https://api.example.com/v1/tok%65n/MYVAL/box/token%2Finnersecret");
        CHECK(s7.path == "/v1/tok%65n/<redacted>/box/<redacted>");

        CHECK(inspector::normalize_http_path("/v1/users/42/orders/550e8400-e29b-41d4-a716-446655440000") ==
              "/v1/users/{id}/orders/{uuid}");
    }

    // 2. Runtime curl_exec capture, handle reuse, .itrace v3 roundtrip, and repeated detection.
    {
        inspector::Runtime rt;
        CHECK(rt.init(64));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);

        for (int i = 1; i <= 3; ++i) {
            rt.on_curl_exec_begin(0xC000 + static_cast<uintptr_t>(i),
                                  77,
                                  "/app/Client.php",
                                  31,
                                  "App\\Client::fetchUsers");
            inspector::HttpExecResult r;
            r.method = "get";
            const std::string url = "https://api.service.test/v1/users/" + std::to_string(i) + "?token=secret";
            r.raw_url = url;
            r.dns_ns = 1'000'000ULL;
            r.connect_ns = (i == 1) ? 2'000'000ULL : 0ULL;
            r.tls_ns = (i == 1) ? 3'000'000ULL : 0ULL;
            r.ttfb_ns = 10'000'000ULL;
            r.download_ns = 500'000ULL;
            r.upload_bytes = 0;
            r.download_bytes = 512;
            r.status_code = 200;
            r.curl_errno = 0;
            r.redirect_count = 0;
            r.connection_reused = (i > 1);
            rt.on_curl_exec_end(0xC000 + static_cast<uintptr_t>(i), r);
        }

        // 4th call: 500 error on new handle
        rt.on_curl_exec_begin(0xC010, 88, "/app/Client.php", 45, "App\\Client::charge");
        inspector::HttpExecResult err_r;
        err_r.method = "POST";
        err_r.raw_url = "https://api.service.test/v1/charges";
        err_r.status_code = 500;
        err_r.upload_bytes = 128;
        err_r.download_bytes = 64;
        rt.on_curl_exec_end(0xC010, err_r);

        CHECK(rt.stats().http_count == 4);
        CHECK(rt.stats().dropped_http == 0);
        CHECK((rt.http_requests()[0].flags & static_cast<uint8_t>(inspector::HttpFlags::HandleReused)) == 0);
        CHECK((rt.http_requests()[1].flags & static_cast<uint8_t>(inspector::HttpFlags::HandleReused)) != 0);
        CHECK((rt.http_requests()[1].flags & static_cast<uint8_t>(inspector::HttpFlags::ConnectionReused)) != 0);
        CHECK((rt.http_requests()[3].flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0);
        CHECK(rt.http_requests()[0].path == "/v1/users/1");
        CHECK(rt.http_requests()[0].method == "GET");

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7771;
        hdr.duration_ns = 50'000'000ULL;
        std::vector<uint8_t> bytes;
        CHECK(inspector::serialize_trace(hdr,
                                         "GET",
                                         "/http-test",
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         bytes,
                                         rt.queries(),
                                         rt.http_requests()));
        rt.on_request_end(inspector::RequestMeta{});
        rt.shutdown();

        inspector::TraceData decoded;
        CHECK(inspector::deserialize_trace(bytes, decoded));
        CHECK(decoded.header.version == inspector::kTraceFormatVersion);
        CHECK(decoded.http_requests.size() == 4);
        CHECK(decoded.http_requests[0].dns_ns == 1'000'000ULL);
        CHECK(decoded.http_requests[0].ttfb_ns == 10'000'000ULL);
        CHECK(decoded.http_requests[3].status_code == 500);

        const auto an = inspector::analyze_trace(decoded);
        CHECK(an.http_analysis.total_requests == 4);
        CHECK(an.http_analysis.error_count == 1);
        CHECK(an.http_analysis.repeated_groups == 1);
        CHECK(an.http_analysis.total_download_bytes == 512 * 3 + 64);
        CHECK(an.http_analysis.total_upload_bytes == 128);

        // Compare base (3x repeated + 1 error) vs target (1x batched, 0 errors).
        inspector::TraceData target;
        target.header.version = 3;
        target.header.duration_ns = 15'000'000ULL;
        target.http_requests.push_back(inspector::HttpRecord{
            .start_ns = 1'000'000ULL,
            .duration_ns = 5'000'000ULL,
            .origin_line = 31,
            .status_code = 200,
            .method = "GET",
            .host = "api.service.test",
            .path = "/v1/users/1",
            .origin_file = "/app/Client.php",
            .origin_func = "App\\Client::fetchUsers",
        });
        const auto target_an = inspector::analyze_trace(target);
        const auto cmp = inspector::compare_traces(decoded, an, target, target_an);
        CHECK(cmp.delta_total_http_requests == -3);
        CHECK(cmp.delta_http_errors == -1);
        CHECK(cmp.fixed_repeated_http == 1);
        CHECK(cmp.new_repeated_http == 0);
        CHECK(cmp.http_requests.size() == 2);

        // Verify HttpTruncated marks HTTP diff incomplete without false REPEATED FIXED.
        target.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HttpTruncated);
        const auto target_trunc_an = inspector::analyze_trace(target);
        CHECK(target_trunc_an.http_truncated);
        CHECK(target_trunc_an.incomplete);
        const auto trunc_cmp = inspector::compare_traces(decoded, an, target, target_trunc_an);
        CHECK(trunc_cmp.target_http_truncated);
        CHECK(trunc_cmp.fixed_repeated_http == 0);
        CHECK(trunc_cmp.incomplete_http == trunc_cmp.http_requests.size());
        for (const auto& row : trunc_cmp.http_requests) {
            CHECK(row.status == inspector::DiffStatus::Incomplete);
            CHECK(!row.repeated_fixed);
            CHECK(!row.repeated_new);
        }
    }

    // 3. HTTP Compare call-site alignment when inserting a new call site before an existing repeated loop,
    //    plus ensuring HttpTruncated alone does NOT mark Function Diff incomplete.
    {
        inspector::TraceData a;
        a.header.version = 3;
        a.header.duration_ns = 20'000'000ULL;
        a.symbols.push_back(inspector::Symbol{1, 1, 0, "onlyA", "/app/align.php"});
        a.events.push_back(inspector::Event{1'000'000ULL, 1, 0, inspector::EventType::FuncBegin, 0});
        a.events.push_back(inspector::Event{2'000'000ULL, 1, 0, inspector::EventType::FuncEnd, 0});
        for (int i = 0; i < 4; ++i) {
            a.http_requests.push_back(inspector::HttpRecord{
                .start_ns = static_cast<uint64_t>(i) * 1'000'000ULL,
                .duration_ns = 500'000ULL,
                .origin_line = 6,
                .status_code = 200,
                .method = "GET",
                .host = "mock.local",
                .path = "/v1/items/" + std::to_string(i + 1),
                .origin_file = "/app/align.php",
                .origin_func = "same",
            });
        }
        a.http_requests.push_back(inspector::HttpRecord{
            .start_ns = 5'000'000ULL,
            .duration_ns = 500'000ULL,
            .origin_line = 7,
            .status_code = 200,
            .method = "GET",
            .host = "mock.local",
            .path = "/v1/items/99",
            .origin_file = "/app/align.php",
            .origin_func = "same",
        });

        inspector::TraceData b = a;
        b.symbols.clear();
        b.events.clear();
        // Insert new single call at line 5 before lines 6 and 7.
        b.http_requests.insert(b.http_requests.begin(),
                               inspector::HttpRecord{
                                   .start_ns = 100'000ULL,
                                   .duration_ns = 500'000ULL,
                                   .origin_line = 5,
                                   .status_code = 200,
                                   .method = "GET",
                                   .host = "mock.local",
                                   .path = "/v1/items/0",
                                   .origin_file = "/app/align.php",
                                   .origin_func = "same",
                               });

        const auto aa = inspector::analyze_trace(a);
        const auto ba = inspector::analyze_trace(b);
        const auto fwd = inspector::compare_traces(a, aa, b, ba);
        CHECK(fwd.fixed_repeated_http == 0);
        CHECK(fwd.new_repeated_http == 0);
        CHECK(fwd.http_requests.size() == 3);
        const auto rev = inspector::compare_traces(b, ba, a, aa);
        CHECK(rev.fixed_repeated_http == 0);
        CHECK(rev.new_repeated_http == 0);

        // When b has ONLY HttpTruncated (no event drops), onlyA must still be Removed (not Incomplete).
        b.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HttpTruncated);
        const auto b_trunc_an = inspector::analyze_trace(b);
        const auto fn_cmp = inspector::compare_traces(a, aa, b, b_trunc_an);
        CHECK(fn_cmp.incomplete_functions == 0);
        CHECK(fn_cmp.removed_functions == 1);
        CHECK(fn_cmp.functions.size() == 1);
        CHECK(fn_cmp.functions[0].status == inspector::DiffStatus::Removed);

        // Non-HTTP file:// transfer must be skipped cleanly without consuming quota.
        inspector::Runtime rt;
        CHECK(rt.init(32));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        rt.on_curl_exec_begin(0xD001, 1, "/app/file.php", 10, "readLocal");
        inspector::HttpExecResult f_res;
        f_res.scheme = "FILE";
        f_res.raw_url = "file:///etc/hosts";
        f_res.download_bytes = 15;
        rt.on_curl_exec_end(0xD001, f_res);
        CHECK(rt.http_requests().empty());
        CHECK(rt.stats().http_count == 0);
        CHECK(rt.stats().dropped_http == 0);
        rt.on_request_end(inspector::RequestMeta{});
        rt.shutdown();
    }

    // 4. Async curl_multi lifecycle, concurrent overlap metrics (http_wall_ns, max_concurrency),
    //    unstarted cancel, and Compare delta_http_wall_ns.
    {
        inspector::Runtime rt;
        CHECK(rt.init(32));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);

        const uint64_t id_cancel = rt.on_curl_multi_add(0xAA01, "/app/Pool.php", 10, "Pool::run");
        CHECK(id_cancel != 0);
        CHECK(!rt.is_curl_multi_pending_started(id_cancel));
        rt.on_curl_multi_cancel(id_cancel);

        const uint64_t id1 = rt.on_curl_multi_add(1, "/app/Pool.php", 20, "Pool::run");
        const uint64_t id2 = rt.on_curl_multi_add(1, "/app/Pool.php", 21, "Pool::run");
        const uint64_t id3 = rt.on_curl_multi_add(1, "/app/Pool.php", 22, "Pool::run");
        rt.on_curl_multi_exec_begin(1);
        CHECK(rt.is_curl_multi_pending_started(id1));
        CHECK(rt.is_curl_multi_pending_started(id2));
        // Per-handle callback error on id2 must NOT affect sibling id1, and must persist across execs.
        rt.on_curl_multi_mark_error(id2);
        rt.on_curl_multi_exec_end(1);
        rt.on_curl_multi_exec_begin(1);
        rt.on_curl_multi_exec_end(1);

        inspector::HttpExecResult r1;
        r1.method = "GET";
        r1.raw_url = "https://api.async.test/v1/a";
        r1.status_code = 200;
        r1.libcurl_total_ns = 15'000'000ULL;
        rt.on_curl_multi_finish(id1, r1);

        inspector::HttpExecResult r2;
        r2.method = "GET";
        r2.raw_url = "https://api.async.test/v1/b";
        r2.status_code = 200;
        r2.libcurl_total_ns = 25'000'000ULL;
        rt.on_curl_multi_finish(id2, r2);

        // Removing id3 with is_error=true (e.g. incomplete body) must flag Error.
        inspector::HttpExecResult r3;
        r3.method = "GET";
        r3.raw_url = "https://api.async.test/v1/partial";
        r3.status_code = 200;
        r3.is_error = true;
        rt.on_curl_multi_finish(id3, r3);

        CHECK(rt.http_requests().size() == 3);
        CHECK((rt.http_requests()[0].flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0);
        CHECK((rt.http_requests()[0].flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) == 0);
        CHECK((rt.http_requests()[1].flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0);
        CHECK((rt.http_requests()[1].flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0);
        CHECK((rt.http_requests()[2].flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0);
        CHECK((rt.http_requests()[2].flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0);

        // Verify cancel_mh frees all pending entries belonging to a destroyed CurlMultiHandle.
        CHECK(rt.on_curl_multi_add(2, "/app/Pool.php", 30, "Pool::run") != 0);
        CHECK(rt.on_curl_multi_add(2, "/app/Pool.php", 31, "Pool::run") != 0);
        CHECK(rt.pending_multi_http_count() == 2);
        rt.on_curl_multi_cancel_mh(2);
        CHECK(rt.pending_multi_http_count() == 0);

        rt.on_request_end(inspector::RequestMeta{});
        rt.shutdown();

        // Direct sweep-line check: 3 overlapping async spans vs 3 serial spans.
        inspector::TraceData serial;
        serial.header.version = 3;
        serial.header.duration_ns = 100'000'000ULL;
        for (int i = 0; i < 3; ++i) {
            serial.http_requests.push_back(inspector::HttpRecord{
                .start_ns = static_cast<uint64_t>(i) * 30'000'000ULL,
                .duration_ns = 30'000'000ULL,
                .origin_line = 10,
                .status_code = 200,
                .flags = 0,
                .method = "GET",
                .host = "api.async.test",
                .path = "/v1/items/" + std::to_string(i + 1),
                .origin_file = "/app/S.php",
                .origin_func = "run",
            });
        }

        inspector::TraceData parallel;
        parallel.header.version = 3;
        parallel.header.duration_ns = 40'000'000ULL;
        for (int i = 0; i < 3; ++i) {
            parallel.http_requests.push_back(inspector::HttpRecord{
                .start_ns = 5'000'000ULL + static_cast<uint64_t>(i) * 2'000'000ULL,
                .duration_ns = 30'000'000ULL,
                .origin_line = 10,
                .status_code = 200,
                .flags = static_cast<uint8_t>(inspector::HttpFlags::Async),
                .method = "GET",
                .host = "api.async.test",
                .path = "/v1/items/" + std::to_string(i + 1),
                .origin_file = "/app/S.php",
                .origin_func = "run",
            });
        }

        const auto sa = inspector::analyze_trace(serial);
        const auto pa = inspector::analyze_trace(parallel);
        CHECK(sa.http_analysis.async_requests == 0);
        CHECK(sa.http_analysis.total_http_ns == 90'000'000ULL);
        CHECK(sa.http_analysis.http_wall_ns == 90'000'000ULL);
        CHECK(sa.http_analysis.max_concurrency == 1);

        CHECK(pa.http_analysis.async_requests == 3);
        CHECK(pa.http_analysis.total_http_ns == 90'000'000ULL);
        CHECK(pa.http_analysis.http_wall_ns == 34'000'000ULL);
        CHECK(pa.http_analysis.max_concurrency == 3);

        const auto cmp_wall = inspector::compare_traces(serial, sa, parallel, pa);
        CHECK(cmp_wall.delta_total_http_ns == 0);
        CHECK(cmp_wall.delta_http_wall_ns == -56'000'000LL);
    }
}

void test_memory_side_buffer_capture() {
    static_assert(sizeof(inspector::Event) == 16);

    // 1. Memory disabled (default): zero side-buffer allocation and empty memory_view.
    {
        inspector::Runtime rt;
        CHECK(rt.init(16, false));
        CHECK(!rt.is_memory_enabled());
        CHECK(!rt.buffer().has_memory());

        rt.on_request_begin(true, inspector::Mode::AlwaysOn, 100'000);
        const uint32_t s1 = rt.intern_symbol(0x101, "App", "work", "/app/a.php", 1, 0);
        rt.on_func_begin(0xA1, s1, 0, 120'000);
        rt.on_func_end(0xA1, 0, 180'000);
        inspector::RequestMeta meta{};
        meta.end_memory_bytes = 200'000;
        rt.on_request_end(meta);

        const auto st = rt.stats();
        CHECK(!st.memory_enabled);
        CHECK(st.event_count == 4);
        CHECK(st.memory_sample_count == 0);
        CHECK(rt.buffer().memory_view().empty());
        rt.shutdown();
    }

    // 2. Memory enabled: 1:1 aligned int64_t samples across RequestBegin, FuncBegin/End,
    //    FiberSwitch, and RequestEnd; truncation drops both event and memory sample together.
    {
        inspector::Runtime rt;
        CHECK(rt.init(6, true));
        CHECK(rt.is_memory_enabled());
        CHECK(rt.buffer().has_memory());

        rt.on_request_begin(true, inspector::Mode::AlwaysOn, 500'000);
        const uint32_t s1 = rt.intern_symbol(0x201, "App", "outer", "/app/m.php", 10, 0);
        const uint32_t s2 = rt.intern_symbol(0x202, "App", "inner", "/app/m.php", 20, 0);

        rt.on_func_begin(0xB1, s1, 0, 510'000);
        rt.on_fiber_switch(0xF0, 0xF1, 520'000);
        rt.on_func_begin(0xB2, s2, 0, 620'000);
        rt.on_func_end(0xB2, 0, 580'000);
        rt.on_fiber_switch(0xF1, 0xF0, 580'000);
        // Exceeds capacity 6 -> dropped cleanly without diverging memory_view size.
        rt.on_func_end(0xB1, 0, 550'000);
        inspector::RequestMeta meta{};
        meta.end_memory_bytes = 540'000;
        rt.on_request_end(meta);

        const auto st = rt.stats();
        CHECK(st.memory_enabled);
        CHECK(st.event_count == 6);
        CHECK(st.memory_sample_count == 6);
        CHECK(st.dropped_count == 2);
        CHECK(st.incomplete);

        const auto evs = rt.buffer().view();
        const auto mem = rt.buffer().memory_view();
        CHECK(evs.size() == 6);
        CHECK(mem.size() == 6);
        CHECK(mem[0] == 500'000);
        CHECK(mem[1] == 510'000);
        CHECK(mem[2] == 520'000);
        CHECK(mem[3] == 620'000);
        CHECK(mem[4] == 580'000);
        CHECK(mem[5] == 580'000);
        rt.shutdown();
    }
}

void test_trace_v4_memory_codec_and_compat() {
    inspector::Runtime rt;
    CHECK(rt.init(32, true));
    rt.on_request_begin(true, inspector::Mode::AlwaysOn, 1'000'000);
    const uint32_t s1 = rt.intern_symbol(0x501, "App", "big", "/app/big.php", 12, 0);
    rt.on_func_begin(0xE1, s1, 0, 1'010'000);
    // Include a >8 GiB sample to verify full signed int64_t preservation.
    rt.on_func_end(0xE1, 0, 10'000'000'000LL);
    inspector::RequestMeta meta{};
    meta.end_memory_bytes = 10'000'000'000LL;
    rt.on_request_end(meta);

    inspector::HttpRecord hr;
    hr.start_ns = 100;
    hr.duration_ns = 500;
    hr.status_code = 200;
    hr.method = "GET";
    hr.host = "api.local";
    hr.path = "/v1/ping";
    std::vector<inspector::HttpRecord> http_reqs{hr};

    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    hdr.pid = 4242;
    hdr.duration_ns = 10'000;

    // 1. Roundtrip v4 with HasMemory.
    std::vector<uint8_t> bytes_mem;
    CHECK(inspector::serialize_trace(hdr,
                                     "GET",
                                     "/mem",
                                     rt.symbols(),
                                     rt.buffer().view(),
                                     bytes_mem,
                                     {},
                                     http_reqs,
                                     rt.buffer().memory_view()));

    inspector::TraceData decoded;
    CHECK(inspector::deserialize_trace(bytes_mem, decoded));
    CHECK(decoded.header.version == inspector::kTraceFormatVersion);
    CHECK((decoded.header.flags & static_cast<uint8_t>(inspector::TraceFlags::HasMemory)) != 0);
    CHECK(decoded.events.size() == 4);
    CHECK(decoded.memory_samples.size() == 4);
    CHECK(decoded.memory_samples[0] == 1'000'000);
    CHECK(decoded.memory_samples[1] == 1'010'000);
    CHECK(decoded.memory_samples[2] == 10'000'000'000LL);
    CHECK(decoded.memory_samples[3] == 10'000'000'000LL);
    CHECK(decoded.http_requests.size() == 1);

    // 2. Reject mismatched memory_samples count in serialize_trace.
    std::vector<int64_t> bad_samples{1, 2};
    std::vector<uint8_t> bad_out;
    CHECK(!inspector::serialize_trace(hdr,
                                      "GET",
                                      "/bad",
                                      rt.symbols(),
                                      rt.buffer().view(),
                                      bad_out,
                                      {},
                                      http_reqs,
                                      bad_samples));

    // 3. Reject truncated memory section or trailing bytes in deserialize_trace.
    {
        auto trunc = bytes_mem;
        trunc.resize(trunc.size() - 4);
        inspector::TraceData tmp;
        CHECK(!inspector::deserialize_trace(trunc, tmp));

        auto extra = bytes_mem;
        extra.push_back(0xAA);
        CHECK(!inspector::deserialize_trace(extra, tmp));
    }

    // 4. Roundtrip v4 without memory clears HasMemory even if caller passed it in header_in.
    {
        inspector::TraceHeader hdr_flagged = hdr;
        hdr_flagged.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory);
        std::vector<uint8_t> bytes_nomem;
        CHECK(inspector::serialize_trace(hdr_flagged,
                                         "GET",
                                         "/nomem",
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         bytes_nomem,
                                         {},
                                         http_reqs));
        inspector::TraceData dec_nomem;
        CHECK(inspector::deserialize_trace(bytes_nomem, dec_nomem));
        CHECK(dec_nomem.header.version == inspector::kTraceFormatVersion);
        CHECK((dec_nomem.header.flags & static_cast<uint8_t>(inspector::TraceFlags::HasMemory)) == 0);
        CHECK(dec_nomem.memory_samples.empty());
        CHECK(dec_nomem.http_requests.size() == 1);

        // 5. Backward-compatible v3 decode: patch version=3 (and set bit 4 to verify v3 ignores it).
        auto bytes_v3 = bytes_nomem;
        CHECK(bytes_v3.size() >= 52);
        bytes_v3.resize(bytes_v3.size() - 52);  // drop v5..v8 empty sections (12B + 40B TraceContextRecordHeader)
        inspector::TraceHeader h3{};
        std::memcpy(&h3, bytes_v3.data(), sizeof(h3));
        h3.version = inspector::kTraceFormatVersionV3;
        h3.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory);
        std::memcpy(bytes_v3.data(), &h3, sizeof(h3));
        inspector::TraceData dec_v3;
        CHECK(inspector::deserialize_trace(bytes_v3, dec_v3));
        CHECK(dec_v3.header.version == inspector::kTraceFormatVersionV3);
        CHECK(dec_v3.http_requests.size() == 1);
        CHECK(dec_v3.memory_samples.empty());
        CHECK(dec_v3.errors.empty());
    }

    rt.shutdown();
}

void test_memory_analyzer_and_compare() {
    auto find_hs = [](const inspector::AnalysisResult& an,
                      uint32_t sym_id) -> const inspector::FunctionSummary* {
        for (const auto& hs : an.hotspots) {
            if (hs.symbol_id == sym_id) {
                return &hs;
            }
        }
        return nullptr;
    };

    // 1. Nested calls, alloc-in-A / free-in-B, exception unwind, and generator suspend/resume.
    {
        inspector::TraceData tr;
        tr.header.version = inspector::kTraceFormatVersion;
        tr.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory);
        tr.header.duration_ns = 10'000;
        tr.symbols = {
            inspector::Symbol{1, 1, 0, "parent", "/app/m.php"},
            inspector::Symbol{2, 2, 0, "allocA", "/app/m.php"},
            inspector::Symbol{3, 3, 0, "freeB", "/app/m.php"},
            inspector::Symbol{4, 4, 0, "unwoundFn", "/app/m.php"},
            inspector::Symbol{5, 5, 0, "genStep", "/app/m.php"},
        };
        auto add = [&](uint64_t ts, uint32_t sym, uint16_t depth, inspector::EventType type,
                       uint8_t flags, int64_t mem) {
            tr.events.push_back(inspector::Event{ts, sym, depth, type, flags});
            tr.memory_samples.push_back(mem);
        };

        add(0, 0, 0, inspector::EventType::RequestBegin, 0, 1000);
        add(100, 1, 0, inspector::EventType::FuncBegin, 0, 1000);
        // allocA retains +1000
        add(200, 2, 1, inspector::EventType::FuncBegin, 0, 1100);
        add(300, 2, 1, inspector::EventType::FuncEnd, 0, 2100);
        // freeB releases -1000
        add(400, 3, 1, inspector::EventType::FuncBegin, 0, 2100);
        add(500, 3, 1, inspector::EventType::FuncEnd, 0, 1100);
        // unwoundFn allocates +500 then throws (Unwound)
        add(600, 4, 1, inspector::EventType::FuncBegin, 0, 1100);
        add(700, 4, 1, inspector::EventType::FuncEnd,
            static_cast<uint8_t>(inspector::EventFlags::Unwound), 1600);
        // Generator step 1: +200
        add(800, 5, 1, inspector::EventType::FuncBegin, 0, 1600);
        add(900, 5, 1, inspector::EventType::FuncEnd, 0, 1800);
        // Caller allocates +4096 between generator yields (must NOT be attributed to genStep!)
        // Generator step 2: +300
        add(1000, 5, 1, inspector::EventType::FuncBegin, 0, 5896);
        add(1100, 5, 1, inspector::EventType::FuncEnd, 0, 6196);
        // parent ends at 6296 (+100 self after genStep + 100 before allocA + 4096 between yields = +4296 self)
        add(1200, 1, 0, inspector::EventType::FuncEnd, 0, 6296);
        add(1300, 0, 0, inspector::EventType::RequestEnd, 0, 6296);

        const auto an = inspector::analyze_trace(tr);
        CHECK(an.has_memory);
        CHECK(an.balanced);
        CHECK(an.total_net_memory_bytes == 5296);

        const auto* hs_parent = find_hs(an, 1);
        const auto* hs_allocA = find_hs(an, 2);
        const auto* hs_freeB = find_hs(an, 3);
        const auto* hs_unwound = find_hs(an, 4);
        const auto* hs_gen = find_hs(an, 5);
        CHECK(hs_parent && hs_allocA && hs_freeB && hs_unwound && hs_gen);

        CHECK(hs_allocA->net_memory_bytes == 1000);
        CHECK(hs_allocA->self_memory_bytes == 1000);
        CHECK(hs_freeB->net_memory_bytes == -1000);
        CHECK(hs_freeB->self_memory_bytes == -1000);
        CHECK(hs_freeB->max_net_memory_bytes == -1000);
        CHECK(hs_freeB->min_net_memory_bytes == -1000);
        CHECK(hs_unwound->unwound_calls == 1);
        CHECK(hs_unwound->net_memory_bytes == 500);
        CHECK(hs_gen->call_count == 2);
        CHECK(hs_gen->net_memory_bytes == 500);
        CHECK(hs_gen->self_memory_bytes == 500);
        CHECK(hs_gen->min_net_memory_bytes == 200);
        CHECK(hs_gen->max_net_memory_bytes == 300);
        CHECK(hs_parent->net_memory_bytes == 5296);
        CHECK(hs_parent->self_memory_bytes == 4296);
    }

    // 2. Recursion: net_memory_bytes must NOT double-count recursive frames; self_memory_bytes sums all.
    {
        inspector::TraceData tr;
        tr.header.version = inspector::kTraceFormatVersion;
        tr.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory);
        tr.header.duration_ns = 1000;
        tr.symbols = {inspector::Symbol{1, 10, 0, "rec", "/app/r.php"}};
        auto add = [&](uint64_t ts, uint32_t sym, uint16_t d, inspector::EventType t, int64_t m) {
            tr.events.push_back(inspector::Event{ts, sym, d, t, 0});
            tr.memory_samples.push_back(m);
        };
        add(0, 0, 0, inspector::EventType::RequestBegin, 1000);
        add(10, 1, 0, inspector::EventType::FuncBegin, 1000);
        add(20, 1, 1, inspector::EventType::FuncBegin, 1100);
        add(30, 1, 2, inspector::EventType::FuncBegin, 1200);
        add(40, 1, 2, inspector::EventType::FuncEnd, 1300);  // inner net=+100, self=+100
        add(50, 1, 1, inspector::EventType::FuncEnd, 1300);  // mid   net=+200, self=+100
        add(60, 1, 0, inspector::EventType::FuncEnd, 1300);  // outer net=+300, self=+100
        add(70, 0, 0, inspector::EventType::RequestEnd, 1300);

        const auto an = inspector::analyze_trace(tr);
        const auto* hs = find_hs(an, 1);
        CHECK(hs != nullptr);
        CHECK(hs->call_count == 3);
        CHECK(hs->recursive_calls == 2);
        CHECK(hs->net_memory_bytes == 300);
        CHECK(hs->self_memory_bytes == 300);
        CHECK(hs->min_net_memory_bytes == 100);
        CHECK(hs->max_net_memory_bytes == 300);
    }

    // 3. Fiber switch with +1 MiB allocation in main while Fiber is suspended -> Fiber net=0, self=0.
    {
        inspector::TraceData tr;
        tr.header.version = inspector::kTraceFormatVersion;
        tr.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory);
        tr.header.duration_ns = 10'000;
        tr.symbols = {
            inspector::Symbol{1, 10, 0, "mainDriver", "/app/f.php"},
            inspector::Symbol{2, 20, 0, "fiberBody", "/app/f.php"},
        };
        auto add = [&](uint64_t ts, uint32_t sym, uint16_t d, inspector::EventType t, int64_t m) {
            tr.events.push_back(inspector::Event{ts, sym, d, t, 0});
            tr.memory_samples.push_back(m);
        };
        constexpr int64_t k1MiB = 1024LL * 1024LL;
        add(0, 0, 0, inspector::EventType::RequestBegin, 500'000);
        add(100, 1, 0, inspector::EventType::FuncBegin, 500'000);
        add(200, 1, 0, inspector::EventType::FiberSwitch, 500'000);  // switch -> fiber 1
        add(250, 2, 0, inspector::EventType::FuncBegin, 500'000);
        // Fiber allocates +4096 then suspends
        add(400, 0, 0, inspector::EventType::FiberSwitch, 504'096);  // switch -> main (fiber 0)
        // Main allocates +1 MiB while fiber 1 is suspended
        add(600, 1, 0, inspector::EventType::FiberSwitch, 504'096 + k1MiB);  // resume fiber 1
        // Fiber frees its 4096 bytes and ends
        add(700, 2, 0, inspector::EventType::FuncEnd, 500'000 + k1MiB);
        add(750, 0, 0, inspector::EventType::FiberSwitch, 500'000 + k1MiB);  // back to main
        add(900, 1, 0, inspector::EventType::FuncEnd, 500'000 + k1MiB);
        add(1000, 0, 0, inspector::EventType::RequestEnd, 500'000 + k1MiB);

        const auto an = inspector::analyze_trace(tr);
        CHECK(an.has_memory);
        CHECK(an.total_net_memory_bytes == k1MiB);
        const auto* hs_main = find_hs(an, 1);
        const auto* hs_fiber = find_hs(an, 2);
        CHECK(hs_main != nullptr && hs_fiber != nullptr);
        CHECK(hs_fiber->net_memory_bytes == 0);
        CHECK(hs_fiber->self_memory_bytes == 0);
        CHECK(hs_main->net_memory_bytes == k1MiB);
        CHECK(hs_main->self_memory_bytes == k1MiB);
    }

    // 4. Truncation: unclosed frame closes at last_observed_mem, NOT at unobserved RequestEnd spike.
    {
        inspector::TraceData tr;
        tr.header.version = inspector::kTraceFormatVersion;
        tr.header.flags = static_cast<uint8_t>(inspector::TraceFlags::HasMemory) |
                          static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        tr.header.dropped_events = 50;
        tr.header.duration_ns = 100'000;
        tr.symbols = {
            inspector::Symbol{1, 10, 0, "outerUnclosed", "/app/t.php"},
            inspector::Symbol{2, 20, 0, "innerDone", "/app/t.php"},
        };
        auto add = [&](uint64_t ts, uint32_t sym, uint16_t d, inspector::EventType t, int64_t m) {
            tr.events.push_back(inspector::Event{ts, sym, d, t, 0});
            tr.memory_samples.push_back(m);
        };
        add(0, 0, 0, inspector::EventType::RequestBegin, 10'000);
        add(1000, 1, 0, inspector::EventType::FuncBegin, 10'000);
        add(2000, 2, 1, inspector::EventType::FuncBegin, 10'500);
        add(3000, 2, 1, inspector::EventType::FuncEnd, 11'500);
        // Unobserved +50 MiB spike happens before RequestEnd while outerUnclosed is still open.
        add(100'000, 0, 0, inspector::EventType::RequestEnd, 11'500 + 50LL * 1024 * 1024);

        const auto an = inspector::analyze_trace(tr);
        CHECK(an.has_memory);
        CHECK(an.incomplete);
        CHECK(an.unclosed_frames == 1);
        const auto* hs_outer = find_hs(an, 1);
        const auto* hs_inner = find_hs(an, 2);
        CHECK(hs_outer != nullptr && hs_inner != nullptr);
        CHECK(hs_outer->incomplete);
        CHECK(hs_outer->net_memory_bytes == 1'500);
        CHECK(hs_outer->self_memory_bytes == 500);
        CHECK(hs_inner->net_memory_bytes == 1'000);
        CHECK(hs_inner->self_memory_bytes == 1'000);
    }

    // 5. Compare: memory vs memory (exact signed deltas) and memory vs non-memory (not comparable).
    {
        auto make_mem_trace = [](int64_t alloc_bytes, bool with_mem) {
            inspector::TraceData tr;
            tr.header.version = inspector::kTraceFormatVersion;
            tr.header.flags =
                with_mem ? static_cast<uint8_t>(inspector::TraceFlags::HasMemory) : 0;
            tr.header.duration_ns = 2000;
            tr.symbols = {inspector::Symbol{1, 10, 0, "buildPayload", "/app/p.php"}};
            tr.events = {
                {0, 0, 0, inspector::EventType::RequestBegin, 0},
                {100, 1, 0, inspector::EventType::FuncBegin, 0},
                {1900, 1, 0, inspector::EventType::FuncEnd, 0},
                {2000, 0, 0, inspector::EventType::RequestEnd, 0},
            };
            if (with_mem) {
                tr.memory_samples = {100'000, 100'000, 100'000 + alloc_bytes, 100'000 + alloc_bytes};
            }
            return tr;
        };

        const auto base_m = make_mem_trace(500'000, true);
        const auto target_m = make_mem_trace(100'000, true);
        const auto target_nomem = make_mem_trace(100'000, false);

        const auto cmp_ok = inspector::compare_traces(base_m,
                                                      inspector::analyze_trace(base_m),
                                                      target_m,
                                                      inspector::analyze_trace(target_m));
        CHECK(cmp_ok.base_has_memory);
        CHECK(cmp_ok.target_has_memory);
        CHECK(cmp_ok.memory_comparable);
        CHECK(cmp_ok.base_has_total_net_memory);
        CHECK(cmp_ok.target_has_total_net_memory);
        CHECK(cmp_ok.total_net_memory_comparable);
        CHECK(cmp_ok.base_net_memory_bytes == 500'000);
        CHECK(cmp_ok.target_net_memory_bytes == 100'000);
        CHECK(cmp_ok.delta_net_memory_bytes == -400'000);
        CHECK(cmp_ok.functions.size() == 1);
        CHECK(cmp_ok.functions[0].has_memory);
        CHECK(cmp_ok.functions[0].delta_net_memory_bytes == -400'000);
        CHECK(cmp_ok.functions[0].delta_self_memory_bytes == -400'000);

        const auto cmp_mixed = inspector::compare_traces(base_m,
                                                         inspector::analyze_trace(base_m),
                                                         target_nomem,
                                                         inspector::analyze_trace(target_nomem));
        CHECK(cmp_mixed.base_has_memory);
        CHECK(!cmp_mixed.target_has_memory);
        CHECK(!cmp_mixed.memory_comparable);
        CHECK(cmp_mixed.base_has_total_net_memory);
        CHECK(!cmp_mixed.target_has_total_net_memory);
        CHECK(!cmp_mixed.total_net_memory_comparable);
        CHECK(cmp_mixed.functions.size() == 1);
        CHECK(!cmp_mixed.functions[0].has_memory);

        // Missing RequestEnd (e.g., buffer overflow dropped RequestEnd, or capacity=1):
        // span-level memory stays observable, but request total and total delta are unavailable.
        auto trunc_no_end = base_m;
        trunc_no_end.header.flags |= static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        trunc_no_end.header.dropped_events = 1;
        trunc_no_end.events.pop_back();
        trunc_no_end.memory_samples.pop_back();
        const auto an_no_end = inspector::analyze_trace(trunc_no_end);
        CHECK(an_no_end.has_memory);
        CHECK(!an_no_end.has_total_net_memory);
        CHECK(an_no_end.total_net_memory_bytes == 0);

        const auto cmp_fwd_no_end =
            inspector::compare_traces(base_m, inspector::analyze_trace(base_m), trunc_no_end, an_no_end);
        CHECK(cmp_fwd_no_end.memory_comparable);
        CHECK(cmp_fwd_no_end.base_has_total_net_memory);
        CHECK(!cmp_fwd_no_end.target_has_total_net_memory);
        CHECK(!cmp_fwd_no_end.total_net_memory_comparable);

        const auto cmp_rev_no_end =
            inspector::compare_traces(trunc_no_end, an_no_end, base_m, inspector::analyze_trace(base_m));
        CHECK(cmp_rev_no_end.memory_comparable);
        CHECK(!cmp_rev_no_end.base_has_total_net_memory);
        CHECK(cmp_rev_no_end.target_has_total_net_memory);
        CHECK(!cmp_rev_no_end.total_net_memory_comparable);

        // Capacity=1: only RequestBegin survived -> has_memory=true, has_total_net_memory=false.
        auto cap1 = base_m;
        cap1.header.flags |= static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        cap1.header.dropped_events = 3;
        cap1.events.resize(1);
        cap1.memory_samples.resize(1);
        const auto an_cap1 = inspector::analyze_trace(cap1);
        CHECK(an_cap1.has_memory);
        CHECK(!an_cap1.has_total_net_memory);

        // SQL-only truncation keeps RequestBegin and RequestEnd -> total_net_memory stays comparable.
        auto sql_trunc = target_m;
        sql_trunc.header.flags |= static_cast<uint8_t>(inspector::TraceFlags::QueriesTruncated);
        const auto an_sql_trunc = inspector::analyze_trace(sql_trunc);
        CHECK(an_sql_trunc.has_memory);
        CHECK(an_sql_trunc.has_total_net_memory);
        const auto cmp_sql_trunc =
            inspector::compare_traces(base_m, inspector::analyze_trace(base_m), sql_trunc, an_sql_trunc);
        CHECK(cmp_sql_trunc.total_net_memory_comparable);
        CHECK(cmp_sql_trunc.delta_net_memory_bytes == -400'000);
    }
}

void test_mysqli_driver_flags_ops_v4_and_compare() {
    static_assert(sizeof(inspector::Event) == 16);
    static_assert(sizeof(inspector::TraceHeader) == 64);
    static_assert(sizeof(inspector::QueryRecordHeader) == 32);

    const uint8_t kMysqli = static_cast<uint8_t>(inspector::QueryFlags::DriverMySQLi);

    inspector::Runtime rt;
    CHECK(rt.init(64, false));
    rt.on_request_begin(true, inspector::Mode::AlwaysOn);

    // 1. PDO query + MySQLi direct ops + MySQLi prepare error + MySQLi N+1 execute in same request.
    rt.on_pdo_query_begin(0x10, inspector::QueryOp::Query, "SELECT 1", 0, "/app/mix.php", 10, "run", 0);
    rt.on_pdo_query_end(0x10, false);

    rt.on_pdo_query_begin(0x11, inspector::QueryOp::RealQuery, "SELECT 2", 0, "/app/mix.php", 12, "run", kMysqli);
    rt.on_pdo_query_end(0x11, false);

    rt.on_pdo_query_begin(
        0x12, inspector::QueryOp::ExecuteQuery, "SELECT * FROM users WHERE id = ?", 0, "/app/mix.php", 14, "run", kMysqli);
    rt.on_pdo_query_end(0x12, false);

    rt.on_pdo_query_begin(
        0x13, inspector::QueryOp::MultiQuery, "SELECT 1; SELECT 2", 0, "/app/mix.php", 16, "run", kMysqli);
    rt.on_pdo_query_end(0x13, false);

    rt.on_pdo_prepare_begin(0x14, "SELECT * FROM bad_tbl", kMysqli);
    rt.on_pdo_prepare_end(0x14, 0, true, "/app/mix.php", 18, "run");

    for (int i = 0; i < 4; ++i) {
        rt.on_pdo_query_begin(0x20 + static_cast<uintptr_t>(i),
                              inspector::QueryOp::Execute,
                              "SELECT * FROM comments WHERE post_id = ?",
                              0,
                              "/app/mix.php",
                              22,
                              "loadComments",
                              kMysqli);
        rt.on_pdo_query_end(0x20 + static_cast<uintptr_t>(i), false);
    }

    rt.on_request_end(inspector::RequestMeta{});
    CHECK(rt.queries().size() == 9);
    CHECK(std::string(inspector::query_driver_str(rt.queries()[0].flags)) == "pdo");
    CHECK(std::string(inspector::query_driver_str(rt.queries()[1].flags)) == "mysqli");
    CHECK(rt.queries()[1].op == inspector::QueryOp::RealQuery);
    CHECK(rt.queries()[2].op == inspector::QueryOp::ExecuteQuery);
    CHECK(rt.queries()[3].op == inspector::QueryOp::MultiQuery);
    CHECK(rt.queries()[4].op == inspector::QueryOp::Prepare);
    CHECK((rt.queries()[4].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);
    CHECK((rt.queries()[4].flags & kMysqli) != 0);

    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    hdr.pid = 7771;
    hdr.duration_ns = 10'000'000ULL;
    std::vector<uint8_t> raw;
    CHECK(inspector::serialize_trace(
        hdr, "GET", "/mysqli-mix", rt.symbols(), rt.buffer().view(), raw, rt.queries()));
    rt.shutdown();

    inspector::TraceData base;
    CHECK(inspector::deserialize_trace(raw, base));
    CHECK(base.header.version == inspector::kTraceFormatVersion);
    CHECK(base.queries.size() == 9);
    CHECK(base.queries[1].op == inspector::QueryOp::RealQuery);
    CHECK(base.queries[2].op == inspector::QueryOp::ExecuteQuery);
    CHECK(base.queries[3].op == inspector::QueryOp::MultiQuery);
    CHECK(std::string(inspector::query_driver_str(base.queries[3].flags)) == "mysqli");

    const auto base_an = inspector::analyze_trace(base);
    CHECK(base_an.query_analysis.total_queries == 9);
    CHECK(base_an.query_analysis.n_plus_one_groups == 1);
    bool found_n1_mysqli = false;
    for (const auto& g : base_an.query_analysis.groups) {
        if (g.is_n_plus_one) {
            CHECK(g.has_mysqli);
            CHECK(!g.has_pdo);
            CHECK(g.count == 4);
            found_n1_mysqli = true;
        }
    }
    CHECK(found_n1_mysqli);

    // 2. Compare MySQLi N+1 trace -> MySQLi fixed trace.
    inspector::TraceData target = base;
    target.queries.clear();
    target.queries.push_back(inspector::QueryRecord{
        .start_ns = 1000,
        .duration_ns = 500,
        .origin_line = 22,
        .op = inspector::QueryOp::ExecuteQuery,
        .flags = kMysqli,
        .sql = "SELECT * FROM comments WHERE post_id IN (?, ?, ?, ?)",
        .origin_file = "/app/mix.php",
        .origin_func = "loadComments",
    });
    const auto target_an = inspector::analyze_trace(target);
    const auto cmp = inspector::compare_traces(base, base_an, target, target_an);
    CHECK(cmp.fixed_n_plus_one == 1);
    CHECK(cmp.new_n_plus_one == 0);
    bool found_fixed_row = false;
    for (const auto& q : cmp.queries) {
        if (q.n_plus_one_fixed) {
            CHECK(q.driver == "mysqli");
            found_fixed_row = true;
        }
    }
    CHECK(found_fixed_row);

    // 3. Deferred SQL resolution (Stringable coercion), late multi_query error via
    //    mark_query_error(), cancel (async skip), and record_dropped_query().
    {
        inspector::Runtime rt2;
        CHECK(rt2.init(32));
        rt2.on_request_begin(true, inspector::Mode::AlwaysOn);

        // Deferred direct query resolved at end.
        rt2.on_pdo_query_begin(
            0x30, inspector::QueryOp::Query, "", 0, "/app/s.php", 5, "run", kMysqli, true);
        const int64_t q0 = rt2.on_pdo_query_end(0x30, false, "SELECT 101 AS s", false);
        CHECK(q0 == 0);

        // Deferred direct query cancelled (e.g. MYSQLI_ASYNC).
        rt2.on_pdo_query_begin(
            0x31, inspector::QueryOp::Query, "", 0, "/app/s.php", 6, "run", kMysqli, true);
        const int64_t q_cancel = rt2.on_pdo_query_end(0x31, false, "SELECT 22", true);
        CHECK(q_cancel == -1);

        // Multi-query batch succeeds initially, then late next_result() marks it error.
        rt2.on_pdo_query_begin(
            0x32, inspector::QueryOp::MultiQuery, "SELECT 1; SELECT * FROM missing", 0,
            "/app/s.php", 8, "run", kMysqli, false);
        const int64_t q_multi = rt2.on_pdo_query_end(0x32, false);
        CHECK(q_multi == 1);
        CHECK((rt2.queries()[1].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) == 0);
        rt2.mark_query_error(static_cast<uint32_t>(q_multi));
        CHECK((rt2.queries()[1].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);

        // Deferred prepare failure resolved at end.
        rt2.on_pdo_prepare_begin(0x33, "", kMysqli, true);
        rt2.on_pdo_prepare_end(0x33, 0, true, "/app/s.php", 10, "run", "SELECT * FROM bad_str");
        CHECK(rt2.queries().size() == 3);
        CHECK(rt2.queries()[2].op == inspector::QueryOp::Prepare);
        CHECK(rt2.queries()[2].sql == "SELECT * FROM bad_str");
        CHECK((rt2.queries()[2].flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0);

        rt2.record_dropped_query();
        CHECK(rt2.stats().dropped_queries == 1);
        rt2.on_request_end(inspector::RequestMeta{});
        rt2.shutdown();
    }
}

void test_diagnosis_engine_ck18_1() {
    using namespace inspector;

    auto count_rule = [](const DiagnosisResult& r, std::string_view id) -> size_t {
        size_t n = 0;
        for (const auto& d : r.diagnostics) {
            if (d.rule_id == id) {
                ++n;
            }
        }
        return n;
    };
    auto find_rule = [](const DiagnosisResult& r, std::string_view id) -> const Diagnostic* {
        for (const auto& d : r.diagnostics) {
            if (d.rule_id == id) {
                return &d;
            }
        }
        return nullptr;
    };

    // 1. Rule registry integrity
    const auto& rules = registered_diagnosis_rules();
    CHECK(rules.size() == 24);
    for (size_t i = 0; i < rules.size(); ++i) {
        CHECK(!rules[i].rule_id.empty());
        CHECK(!rules[i].name.empty());
        for (size_t j = i + 1; j < rules.size(); ++j) {
            CHECK(rules[i].rule_id != rules[j].rule_id);
        }
    }

    // 2. Healthy fast request: zero false positives
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 2'000'000ULL;
        t.header.peak_memory_bytes = 2ULL * 1024 * 1024;
        t.symbols.push_back(Symbol{.id = 1, .line = 10, .flags = 0, .name = "ping", .filename = "/app/Ping.php"});
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 100'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 500'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 2'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(diag.diagnostics.empty());
        CHECK(diag.summary.total_diagnostics == 0);
        CHECK(diag.summary.primary_bottleneck == BottleneckKind::None);
        CHECK(diag.summary.confidence == DiagnosticConfidence::High);
        CHECK(!diag.summary.incomplete_trace);
    }

    // 3. Database N+1 deduplication: 15 slow queries (60ms each) -> 1 db.n_plus_one,
    //    0 db.duplicate_queries, 0 db.slow_query; plus 1 consolidated db.sql_error.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 1'000'000'000ULL;  // 1s
        for (uint64_t i = 0; i < 15; ++i) {
            t.queries.push_back(QueryRecord{
                .start_ns = 10'000'000ULL + i * 62'000'000ULL,
                .duration_ns = 60'000'000ULL,  // > 50ms slow_query_warn_ns!
                .origin_line = 26,
                .op = QueryOp::Execute,
                .flags = static_cast<uint8_t>(QueryFlags::DriverMySQLi),
                .sql = "SELECT * FROM comments WHERE post_id = " + std::to_string(i + 1),
                .origin_file = "/app/InspectorLabController.php",
                .origin_func = "InspectorLabController::posts",
            });
        }
        // Add 2 failed queries at a separate call site -> 1 consolidated db.sql_error
        for (uint64_t i = 0; i < 2; ++i) {
            t.queries.push_back(QueryRecord{
                .start_ns = 960'000'000ULL + i * 5'000'000ULL,
                .duration_ns = 2'000'000ULL,
                .origin_line = 80,
                .op = QueryOp::Prepare,
                .flags = static_cast<uint8_t>(QueryFlags::Error),
                .sql = "SELECT * FROM missing_tbl",
                .origin_file = "/app/InspectorLabController.php",
                .origin_func = "InspectorLabController::broken",
            });
        }
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "db.n_plus_one") == 1);
        CHECK(count_rule(diag, "db.slow_query") == 0);
        CHECK(count_rule(diag, "db.sql_error") == 1);
        const auto* n1 = find_rule(diag, "db.n_plus_one");
        CHECK(n1 != nullptr);
        CHECK(n1->severity == DiagnosticSeverity::Critical);
        CHECK(n1->impact_score >= 70);
        CHECK(n1->related_queries.size() == 15);
        CHECK(n1->origin_line == 26);
        CHECK(diag.summary.primary_bottleneck == BottleneckKind::Database);
        CHECK(diag.summary.breakdown.database_pct >= 89.0 && diag.summary.breakdown.database_pct <= 92.0);

        // Config override: raising n_plus_one_min_count above 15 falls back cleanly to duplicate + slow.
        DiagnosisConfig custom;
        custom.n_plus_one_min_count = 20;
        const auto diag_custom = diagnose_trace(t, an, custom);
        CHECK(count_rule(diag_custom, "db.n_plus_one") == 0);
        CHECK(count_rule(diag_custom, "db.duplicate_queries") == 1);
        CHECK(count_rule(diag_custom, "db.slow_query") == 1);
    }

    // 4. Principle #1: PHP self time subtracts SQL/HTTP I/O inside a function (no false positive),
    //    while genuine non-I/O heavy PHP + thin-wrapper suppression + recursion + excessive calls fire.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 200'000'000ULL;
        t.symbols = {
            Symbol{.id = 1, .line = 10, .flags = 0, .name = "getUsers", .filename = "/app/Repo.php"},
        };
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 5'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 195'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 200'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        // 185ms SQL inside getUsers (190ms total -> only 5ms non-I/O self time!)
        t.queries.push_back(QueryRecord{
            .start_ns = 8'000'000ULL,
            .duration_ns = 185'000'000ULL,
            .origin_line = 12,
            .op = QueryOp::Query,
            .flags = 0,
            .sql = "SELECT * FROM users ORDER BY created_at DESC",
            .origin_file = "/app/Repo.php",
            .origin_func = "getUsers",
        });
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "db.slow_query") == 1);
        CHECK(count_rule(diag, "php.high_self_time") == 0);
        CHECK(count_rule(diag, "php.expensive_function") == 0);
        CHECK(diag.summary.primary_bottleneck == BottleneckKind::Database);
    }

    // Genuine PHP hotspot + wrapper suppression + fan-out + recursion + excessive calls
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 300'000'000ULL;
        t.symbols = {
            Symbol{.id = 1, .line = 1, .flags = 0, .name = "thinWrapper", .filename = "/app/App.php"},
            Symbol{.id = 2, .line = 10, .flags = 0, .name = "orchestrator", .filename = "/app/App.php"},
            Symbol{.id = 3, .line = 20, .flags = 0, .name = "partA", .filename = "/app/App.php"},
            Symbol{.id = 4, .line = 30, .flags = 0, .name = "partB", .filename = "/app/App.php"},
            Symbol{.id = 5, .line = 40, .flags = 0, .name = "walkTree", .filename = "/app/App.php"},
            Symbol{.id = 6, .line = 50, .flags = 0, .name = "tinyHelper", .filename = "/app/App.php"},
        };
        t.events.push_back(Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0});
        // Call thinWrapper -> orchestrator -> (partA 75ms + partB 75ms)
        t.events.push_back(Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 1'500'000ULL, .symbol_id = 2, .depth = 1, .type = EventType::FuncBegin, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 2'000'000ULL, .symbol_id = 3, .depth = 2, .type = EventType::FuncBegin, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 77'000'000ULL, .symbol_id = 3, .depth = 2, .type = EventType::FuncEnd, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 78'000'000ULL, .symbol_id = 4, .depth = 2, .type = EventType::FuncBegin, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 153'000'000ULL, .symbol_id = 4, .depth = 2, .type = EventType::FuncEnd, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 154'000'000ULL, .symbol_id = 2, .depth = 1, .type = EventType::FuncEnd, .flags = 0});
        t.events.push_back(Event{.timestamp_ns = 155'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0});

        // Deep recursion of depth 25 on walkTree (symbol 5)
        uint64_t ts = 160'000'000ULL;
        for (uint16_t d = 0; d < 25; ++d) {
            t.events.push_back(Event{.timestamp_ns = ts, .symbol_id = 5, .depth = d, .type = EventType::FuncBegin, .flags = 0});
            ts += 50'000ULL;
        }
        for (int d = 24; d >= 0; --d) {
            t.events.push_back(Event{.timestamp_ns = ts, .symbol_id = 5, .depth = static_cast<uint16_t>(d), .type = EventType::FuncEnd, .flags = 0});
            ts += 50'000ULL;
        }

        // Excessive calls on tinyHelper (1200 calls, 10us each = 12ms total)
        ts = 180'000'000ULL;
        for (int i = 0; i < 1200; ++i) {
            t.events.push_back(Event{.timestamp_ns = ts, .symbol_id = 6, .depth = 0, .type = EventType::FuncBegin, .flags = 0});
            ts += 10'000ULL;
            t.events.push_back(Event{.timestamp_ns = ts, .symbol_id = 6, .depth = 0, .type = EventType::FuncEnd, .flags = 0});
            ts += 1'000ULL;
        }
        t.events.push_back(Event{.timestamp_ns = 300'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0});

        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "php.high_self_time") == 2);     // partA and partB
        CHECK(count_rule(diag, "php.expensive_function") == 1); // orchestrator only (thinWrapper suppressed!)
        const auto* exp = find_rule(diag, "php.expensive_function");
        CHECK(exp != nullptr && exp->origin_func == "orchestrator");
        CHECK(exp->confidence == DiagnosticConfidence::Medium);  // always_on mode caps PHP confidence
        CHECK(count_rule(diag, "php.deep_recursion") == 1);
        CHECK(count_rule(diag, "php.excessive_calls") == 1);
        CHECK(diag.summary.primary_bottleneck == BottleneckKind::Php);

        // Determinism check
        const auto diag2 = diagnose_trace(t, an);
        CHECK(diag.diagnostics.size() == diag2.diagnostics.size());
        for (size_t i = 0; i < diag.diagnostics.size(); ++i) {
            CHECK(diag.diagnostics[i].rule_id == diag2.diagnostics[i].rule_id);
            CHECK(diag.diagnostics[i].group_key == diag2.diagnostics[i].group_key);
            CHECK(diag.diagnostics[i].impact_score == diag2.diagnostics[i].impact_score);
        }
    }

    // 5. Principle #2: Parallel async HTTP (5 x 40ms concurrent in 50ms request) uses union wall
    //    (40ms = 80%, NOT 200ms = 400%) and does NOT fire http.sequential; whereas 5 sequential
    //    requests DO fire http.sequential. Also verify http.timeout dedupes http.error/slow/seq.
    {
        TraceData async_t;
        async_t.header.version = kTraceFormatVersion;
        async_t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        async_t.header.duration_ns = 50'000'000ULL;
        for (uint64_t i = 0; i < 5; ++i) {
            async_t.http_requests.push_back(HttpRecord{
                .start_ns = 5'000'000ULL,
                .duration_ns = 40'000'000ULL,
                .ttfb_ns = 35'000'000ULL,
                .origin_line = 20,
                .status_code = 200,
                .flags = static_cast<uint8_t>(HttpFlags::Async),
                .method = "GET",
                .host = "api.example.test",
                .path = "/v1/service-" + std::to_string(i),
                .origin_file = "/app/Pool.php",
                .origin_func = "fetchParallel",
            });
        }
        const auto an_async = analyze_trace(async_t);
        const auto d_async = diagnose_trace(async_t, an_async);
        CHECK(d_async.summary.breakdown.network_wall_ns == 40'000'000ULL);
        CHECK(d_async.summary.breakdown.network_sum_ns == 200'000'000ULL);
        CHECK(d_async.summary.breakdown.network_pct >= 79.9 && d_async.summary.breakdown.network_pct <= 80.1);
        CHECK(count_rule(d_async, "http.sequential") == 0);
        CHECK(count_rule(d_async, "http.slow_endpoint") == 0);

        // Sequential 5 x 40ms = 200ms wall in 220ms request -> fires http.sequential!
        TraceData seq_t;
        seq_t.header.version = kTraceFormatVersion;
        seq_t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        seq_t.header.duration_ns = 220'000'000ULL;
        for (uint64_t i = 0; i < 5; ++i) {
            seq_t.http_requests.push_back(HttpRecord{
                .start_ns = 5'000'000ULL + i * 41'000'000ULL,
                .duration_ns = 40'000'000ULL,
                .ttfb_ns = 35'000'000ULL,
                .origin_line = 20 + static_cast<uint32_t>(i),
                .status_code = 200,
                .flags = 0,
                .method = "GET",
                .host = "api.example.test",
                .path = "/v1/service-" + std::to_string(i),
                .origin_file = "/app/Serial.php",
                .origin_func = "fetchSerial",
            });
        }
        const auto an_seq = analyze_trace(seq_t);
        const auto d_seq = diagnose_trace(seq_t, an_seq);
        CHECK(count_rule(d_seq, "http.sequential") == 1);
        const auto* seq_diag = find_rule(d_seq, "http.sequential");
        CHECK(seq_diag != nullptr && seq_diag->related_http.size() == 5);
        CHECK(d_seq.summary.primary_bottleneck == BottleneckKind::Network);

        // 3 sequential timeouts (curl_errno=28) -> 1 http.timeout, 0 http.error, 0 http.slow_endpoint, 0 http.sequential!
        TraceData to_t;
        to_t.header.version = kTraceFormatVersion;
        to_t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        to_t.header.duration_ns = 1'600'000'000ULL;
        for (uint64_t i = 0; i < 3; ++i) {
            to_t.http_requests.push_back(HttpRecord{
                .start_ns = 10'000'000ULL + i * 510'000'000ULL,
                .duration_ns = 500'000'000ULL,
                .ttfb_ns = 490'000'000ULL,
                .origin_line = 44,
                .status_code = 0,
                .curl_errno = 28,
                .flags = static_cast<uint8_t>(HttpFlags::Error),
                .method = "POST",
                .host = "slow.vendor.test",
                .path = "/v1/charge",
                .origin_file = "/app/Pay.php",
                .origin_func = "charge",
            });
        }
        const auto an_to = analyze_trace(to_t);
        const auto d_to = diagnose_trace(to_t, an_to);
        CHECK(count_rule(d_to, "http.timeout") == 1);
        CHECK(count_rule(d_to, "http.error") == 0);
        CHECK(count_rule(d_to, "http.slow_endpoint") == 0);
        CHECK(count_rule(d_to, "http.sequential") == 0);
        CHECK(count_rule(d_to, "http.repeated") == 0);
    }

    // 6. Principle #3: Memory growth hotspot vs allocation churn vs observer semantics
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
        t.header.duration_ns = 30'000'000ULL;
        t.header.peak_memory_bytes = 40ULL * 1024 * 1024;
        t.symbols = {
            Symbol{.id = 1, .line = 10, .flags = 0, .name = "hydrateModels", .filename = "/app/Models.php"},
            Symbol{.id = 2, .line = 30, .flags = 0, .name = "churnBuffers", .filename = "/app/Models.php"},
        };
        const int64_t kMiB = 1024LL * 1024LL;
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            // hydrateModels: +18 MiB retained
            Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 5'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            // churnBuffers call 1: +12 MiB
            Event{.timestamp_ns = 6'000'000ULL, .symbol_id = 2, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 8'000'000ULL, .symbol_id = 2, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            // churnBuffers call 2: -12 MiB (net = 0 B, high churn!)
            Event{.timestamp_ns = 9'000'000ULL, .symbol_id = 2, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 11'000'000ULL, .symbol_id = 2, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 30'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        t.memory_samples = {
            2 * kMiB,
            2 * kMiB,
            20 * kMiB,
            20 * kMiB,
            32 * kMiB,
            32 * kMiB,
            20 * kMiB,
            20 * kMiB,
        };
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "mem.excessive_growth") == 1);
        CHECK(count_rule(diag, "mem.hotspot") == 1);
        CHECK(count_rule(diag, "mem.churn") == 1);
        const auto* mh = find_rule(diag, "mem.hotspot");
        CHECK(mh != nullptr && mh->origin_func == "hydrateModels");
        CHECK(mh->related_symbols.size() == 1 && mh->related_symbols[0] == 1);
        CHECK(mh->description.find("Zend Observer") != std::string::npos);
        const auto* mc = find_rule(diag, "mem.churn");
        CHECK(mc != nullptr && mc->origin_func == "churnBuffers");
    }

    // 7. Principle #4: Truncated trace emits req.truncated_trace, downgrades confidence,
    //    preserves observed diagnostics, and does NOT use truncated total net memory.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::Deep);
        t.header.flags = static_cast<uint8_t>(TraceFlags::Truncated) |
                         static_cast<uint8_t>(TraceFlags::HasMemory);
        t.header.duration_ns = 200'000'000ULL;
        t.header.dropped_events = 250;
        t.header.peak_memory_bytes = 30ULL * 1024 * 1024;  // Below 64 MiB peak warn
        t.symbols = {
            Symbol{.id = 1, .line = 12, .flags = 0, .name = "heavyLoop", .filename = "/app/Work.php"},
        };
        const int64_t kMiB = 1024LL * 1024LL;
        // RequestEnd missing due to truncation!
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 121'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
        };
        t.memory_samples = {2 * kMiB, 2 * kMiB, 24 * kMiB};

        const auto an = analyze_trace(t);
        CHECK(an.incomplete);
        CHECK(!an.has_total_net_memory);
        const auto diag = diagnose_trace(t, an);
        CHECK(diag.summary.incomplete_trace);
        CHECK(diag.summary.confidence == DiagnosticConfidence::Medium);
        CHECK(count_rule(diag, "req.truncated_trace") == 1);
        // Must NOT trigger mem.excessive_growth from truncated net memory when peak < 64 MiB!
        CHECK(count_rule(diag, "mem.excessive_growth") == 0);
        // Observed PHP hotspot & memory hotspot ARE still reported with downgraded confidence.
        const auto* php_d = find_rule(diag, "php.high_self_time");
        CHECK(php_d != nullptr);
        CHECK(php_d->truncated_evidence);
        CHECK(php_d->confidence == DiagnosticConfidence::Medium);  // Deep High -> Medium
        const auto* mem_d = find_rule(diag, "mem.hotspot");
        CHECK(mem_d != nullptr);
        CHECK(mem_d->truncated_evidence);
        CHECK(mem_d->confidence == DiagnosticConfidence::Low);     // Medium -> Low
    }

    // 8. Fiber-aware I/O subtraction: SQL running on main Fiber while Fiber 1 is suspended
    //    must NOT be subtracted from Fiber 1's active self time.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::Deep);
        t.header.duration_ns = 300'000'000ULL;
        t.symbols = {
            Symbol{.id = 1, .line = 5, .flags = 0, .name = "fiberCompute", .filename = "/app/Fib.php"},
        };
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FiberSwitch, .flags = 0},
            Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            // Fiber 1 computes for 50ms, then suspends back to main (fiber 0)
            Event{.timestamp_ns = 51'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::FiberSwitch, .flags = 0},
            // Main runs 150ms SQL query [60ms..210ms] while Fiber 1 is suspended!
            // Resume Fiber 1 at 220ms, computes another 60ms -> 110ms total active self time
            Event{.timestamp_ns = 220'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FiberSwitch, .flags = 0},
            Event{.timestamp_ns = 280'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 280'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::FiberSwitch, .flags = 0},
            Event{.timestamp_ns = 300'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        t.queries.push_back(QueryRecord{
            .start_ns = 60'000'000ULL,
            .duration_ns = 150'000'000ULL,
            .origin_line = 20,
            .op = QueryOp::Query,
            .flags = 0,
            .sql = "SELECT * FROM big_table",
            .origin_file = "/app/Fib.php",
            .origin_func = "{main}",
        });
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "db.slow_query") == 1);
        CHECK(count_rule(diag, "php.high_self_time") == 1);
        const auto* php_d = find_rule(diag, "php.high_self_time");
        CHECK(php_d != nullptr && php_d->origin_func == "fiberCompute");
        CHECK(php_d->confidence == DiagnosticConfidence::High);
        CHECK(diag.summary.primary_bottleneck == BottleneckKind::Mixed);
    }

    // 9. HTTP 5xx vs 4xx, slow TLS phase recommendation, repeated HTTP deduping slow_endpoint,
    //    and cross-origin duplicate SQL queries.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 1'200'000'000ULL;
        // Slow TLS endpoint (350ms, TLS = 280ms, no conn reuse)
        t.http_requests.push_back(HttpRecord{
            .start_ns = 10'000'000ULL,
            .duration_ns = 350'000'000ULL,
            .connect_ns = 20'000'000ULL,
            .tls_ns = 280'000'000ULL,
            .ttfb_ns = 40'000'000ULL,
            .origin_line = 11,
            .status_code = 200,
            .flags = 0,
            .method = "GET",
            .host = "tls.vendor.test",
            .path = "/v1/keys",
            .origin_file = "/app/Auth.php",
            .origin_func = "fetchKeys",
        });
        // 404 warning + 502 critical
        t.http_requests.push_back(HttpRecord{
            .start_ns = 370'000'000ULL,
            .duration_ns = 20'000'000ULL,
            .origin_line = 22,
            .status_code = 404,
            .flags = static_cast<uint8_t>(HttpFlags::Error),
            .method = "GET",
            .host = "api.test",
            .path = "/v1/missing",
            .origin_file = "/app/Api.php",
            .origin_func = "getMissing",
        });
        t.http_requests.push_back(HttpRecord{
            .start_ns = 400'000'000ULL,
            .duration_ns = 20'000'000ULL,
            .origin_line = 33,
            .status_code = 502,
            .flags = static_cast<uint8_t>(HttpFlags::Error),
            .method = "POST",
            .host = "api.test",
            .path = "/v1/upstream",
            .origin_file = "/app/Api.php",
            .origin_func = "callUpstream",
        });
        // 3 repeated slow calls (220ms each, parallel -> 220ms union wall) -> 1 http.repeated, NOT http.slow_endpoint
        for (int i = 0; i < 3; ++i) {
            t.http_requests.push_back(HttpRecord{
                .start_ns = 500'000'000ULL,
                .duration_ns = 220'000'000ULL,
                .ttfb_ns = 200'000'000ULL,
                .origin_line = 44,
                .status_code = 200,
                .flags = static_cast<uint8_t>(HttpFlags::Async),
                .method = "GET",
                .host = "catalog.test",
                .path = "/v1/items/" + std::to_string(i + 1),
                .origin_file = "/app/Catalog.php",
                .origin_func = "loadItems",
            });
        }
        // Cross-origin duplicate SQL (same fingerprint at 2 different call sites, 10ms each)
        t.queries.push_back(QueryRecord{
            .start_ns = 800'000'000ULL,
            .duration_ns = 10'000'000ULL,
            .origin_line = 15,
            .op = QueryOp::Query,
            .flags = 0,
            .sql = "SELECT * FROM settings WHERE tenant_id = 1",
            .origin_file = "/app/Header.php",
            .origin_func = "renderHeader",
        });
        t.queries.push_back(QueryRecord{
            .start_ns = 820'000'000ULL,
            .duration_ns = 10'000'000ULL,
            .origin_line = 42,
            .op = QueryOp::Query,
            .flags = 0,
            .sql = "SELECT * FROM settings WHERE tenant_id = 2",
            .origin_file = "/app/Footer.php",
            .origin_func = "renderFooter",
        });

        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);
        CHECK(count_rule(diag, "http.slow_endpoint") == 1);  // Only tls.vendor.test (catalog deduped by http.repeated!)
        const auto* slow_tls = find_rule(diag, "http.slow_endpoint");
        CHECK(slow_tls != nullptr && slow_tls->recommendation.find("keep-alive") != std::string::npos);
        CHECK(count_rule(diag, "http.repeated") == 1);
        CHECK(count_rule(diag, "http.error") == 2);
        bool saw_502_crit = false;
        bool saw_404_warn = false;
        for (const auto& d : diag.diagnostics) {
            if (d.rule_id == "http.error" && d.origin_func == "callUpstream") {
                CHECK(d.severity == DiagnosticSeverity::Critical);
                saw_502_crit = true;
            }
            if (d.rule_id == "http.error" && d.origin_func == "getMissing") {
                CHECK(d.severity == DiagnosticSeverity::Warning);
                saw_404_warn = true;
            }
        }
        CHECK(saw_502_crit && saw_404_warn);
        CHECK(count_rule(diag, "db.duplicate_queries") == 1);
    }

    // 10. Regression coverage for CK18.1 review items A-F + Minor 1-4:
    //     write-safe recommendations, async HTTP not hiding PHP compute, failed prepare/500
    //     dedup, SQL-only truncation leaving memory intact, Memory-only primary bottleneck,
    //     asymmetric release != churn, adjusted excessive_calls, and int64 saturation.
    {
        // 10a. Async HTTP overlapping PHP compute keeps php.high_self_time visible
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 180'000'000ULL;
        t.symbols.push_back(Symbol{.id = 1, .line = 10, .flags = 0, .name = "cpuOnly", .filename = "/app/Async.php"});
        t.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 10'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 120'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 180'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        t.http_requests.push_back(HttpRecord{
            .start_ns = 5'000'000ULL,
            .duration_ns = 165'000'000ULL,
            .origin_line = 5,
            .status_code = 200,
            .flags = static_cast<uint8_t>(HttpFlags::Async),
            .method = "GET",
            .host = "mock.local",
            .path = "/slow",
            .origin_file = "/app/Async.php",
            .origin_func = "{main}",
        });
        const auto d_async_cpu = diagnose_trace(t, analyze_trace(t));
        CHECK(count_rule(d_async_cpu, "php.high_self_time") == 1);

        // 10b. 4 failed prepares -> db.sql_error only (NO db.n_plus_one)
        TraceData t_fail;
        t_fail.header.version = kTraceFormatVersion;
        t_fail.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t_fail.header.duration_ns = 50'000'000ULL;
        for (uint64_t i = 0; i < 4; ++i) {
            t_fail.queries.push_back(QueryRecord{
                .start_ns = i * 5'000'000ULL,
                .duration_ns = 2'000'000ULL,
                .origin_line = 30,
                .op = QueryOp::Prepare,
                .flags = static_cast<uint8_t>(QueryFlags::Error),
                .sql = "SELECT * FROM no_such_table WHERE id = ?",
                .origin_file = "/app/Fail.php",
                .origin_func = "broken",
            });
        }
        const auto d_fail = diagnose_trace(t_fail, analyze_trace(t_fail));
        CHECK(count_rule(d_fail, "db.sql_error") == 1);
        CHECK(count_rule(d_fail, "db.n_plus_one") == 0);

        // 10c. SQL-only truncation does NOT taint complete Memory diagnostics
        TraceData t_sqlt;
        t_sqlt.header.version = kTraceFormatVersion;
        t_sqlt.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t_sqlt.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory) |
                              static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        t_sqlt.header.duration_ns = 100'000'000ULL;
        t_sqlt.header.peak_memory_bytes = 90ULL * 1024 * 1024;
        t_sqlt.symbols.push_back(Symbol{.id = 1, .line = 5, .flags = 0, .name = "grow", .filename = "/app/M.php"});
        const int64_t kMiB = 1024LL * 1024LL;
        t_sqlt.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 1'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 5'000'000ULL, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 100'000'000ULL, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        t_sqlt.memory_samples = {2 * kMiB, 2 * kMiB, 30 * kMiB, 30 * kMiB};
        const auto d_sqlt = diagnose_trace(t_sqlt, analyze_trace(t_sqlt));
        const auto* mg = find_rule(d_sqlt, "mem.excessive_growth");
        const auto* mh = find_rule(d_sqlt, "mem.hotspot");
        CHECK(mg != nullptr && !mg->truncated_evidence);
        CHECK(mh != nullptr && !mh->truncated_evidence);
        CHECK(d_sqlt.summary.primary_bottleneck == BottleneckKind::Memory);

        // 10d. Saturating int64 arithmetic (UBSan safe at 2^62 + 2^62)
        TraceData t_sat;
        t_sat.header.version = kTraceFormatVersion;
        t_sat.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
        t_sat.header.duration_ns = 10;
        t_sat.symbols.push_back(Symbol{.id = 1, .line = 1, .flags = 0, .name = "satMem", .filename = "/app/Sat.php"});
        t_sat.events = {
            Event{.timestamp_ns = 0, .symbol_id = 0, .depth = 0, .type = EventType::RequestBegin, .flags = 0},
            Event{.timestamp_ns = 1, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 2, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 3, .symbol_id = 1, .depth = 0, .type = EventType::FuncBegin, .flags = 0},
            Event{.timestamp_ns = 4, .symbol_id = 1, .depth = 0, .type = EventType::FuncEnd, .flags = 0},
            Event{.timestamp_ns = 10, .symbol_id = 0, .depth = 0, .type = EventType::RequestEnd, .flags = 0},
        };
        constexpr int64_t kHuge = 1LL << 62;
        t_sat.memory_samples = {0, 0, kHuge, 0, kHuge, 0};
        const auto d_sat = diagnose_trace(t_sat, analyze_trace(t_sat));
        CHECK(count_rule(d_sat, "mem.hotspot") == 1);

        // 10e. CTE write (WITH ... INSERT) and multi-statement batch (SELECT; INSERT) must NOT
        //      be classified as db.n_plus_one, while pure WITH ... SELECT still triggers N+1.
        TraceData t_cte;
        t_cte.header.version = kTraceFormatVersion;
        t_cte.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t_cte.header.duration_ns = 100'000'000ULL;
        for (uint64_t i = 0; i < 3; ++i) {
            t_cte.queries.push_back(QueryRecord{
                .start_ns = i * 5'000'000ULL,
                .duration_ns = 2'000'000ULL,
                .origin_line = 10,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "WITH data(id) AS (VALUES (1)) INSERT INTO logs SELECT id FROM data",
                .origin_file = "/app/Cte.php",
                .origin_func = "writeCte",
            });
            t_cte.queries.push_back(QueryRecord{
                .start_ns = 20'000'000ULL + i * 5'000'000ULL,
                .duration_ns = 2'000'000ULL,
                .origin_line = 20,
                .op = QueryOp::MultiQuery,
                .flags = static_cast<uint8_t>(QueryFlags::DriverMySQLi),
                .sql = "SELECT 1; INSERT INTO logs VALUES (1)",
                .origin_file = "/app/Cte.php",
                .origin_func = "batchWrite",
            });
            t_cte.queries.push_back(QueryRecord{
                .start_ns = 40'000'000ULL + i * 5'000'000ULL,
                .duration_ns = 2'000'000ULL,
                .origin_line = 30,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "WITH active AS (SELECT id FROM users) SELECT * FROM active WHERE id = 1",
                .origin_file = "/app/Cte.php",
                .origin_func = "readCte",
            });
        }
        const auto d_cte = diagnose_trace(t_cte, analyze_trace(t_cte));
        CHECK(count_rule(d_cte, "db.n_plus_one") == 1);
        const auto* cte_n1 = find_rule(d_cte, "db.n_plus_one");
        CHECK(cte_n1 != nullptr && cte_n1->origin_func == "readCte");

        // 10f. db.sql_error uses ONLY failed-query wall_ns and failed-query driver (not ok queries).
        TraceData t_mixerr;
        t_mixerr.header.version = kTraceFormatVersion;
        t_mixerr.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t_mixerr.header.duration_ns = 250'000'000ULL;
        for (uint64_t i = 0; i < 3; ++i) {
            t_mixerr.queries.push_back(QueryRecord{
                .start_ns = i * 72'000'000ULL,
                .duration_ns = 70'000'000ULL,
                .origin_line = 15,
                .op = QueryOp::Execute,
                .flags = 0,  // PDO ok
                .sql = "SELECT * FROM items WHERE id = ?",
                .origin_file = "/app/Mix.php",
                .origin_func = "load",
            });
        }
        t_mixerr.queries.push_back(QueryRecord{
            .start_ns = 220'000'000ULL,
            .duration_ns = 50'000ULL,  // 50 us error
            .origin_line = 15,
            .op = QueryOp::Execute,
            .flags = static_cast<uint8_t>(QueryFlags::Error) |
                     static_cast<uint8_t>(QueryFlags::DriverMySQLi),
            .sql = "SELECT * FROM items WHERE id = ?",
            .origin_file = "/app/Mix.php",
            .origin_func = "load",
        });
        const auto d_mixerr = diagnose_trace(t_mixerr, analyze_trace(t_mixerr));
        const auto* err_d = find_rule(d_mixerr, "db.sql_error");
        const auto* n1_d = find_rule(d_mixerr, "db.n_plus_one");
        CHECK(err_d != nullptr && n1_d != nullptr);
        bool err_wall_ok = false;
        bool err_drv_ok = false;
        for (const auto& ev : err_d->evidence) {
            if (ev.key == "wall_ns" && ev.has_numeric) err_wall_ok = (ev.numeric_value == 50'000LL);
            if (ev.key == "driver") err_drv_ok = (ev.value == "mysqli");
        }
        CHECK(err_wall_ok && err_drv_ok);
        bool n1_drv_ok = false;
        for (const auto& ev : n1_d->evidence) {
            if (ev.key == "driver") n1_drv_ok = (ev.value == "pdo");
        }
        CHECK(n1_drv_ok);

        // 10g. always_on wait-only PHP overlapping async HTTP downgrades to Low/Warning.
        CHECK(d_async_cpu.summary.primary_bottleneck == BottleneckKind::Php);
        CHECK(d_async_cpu.summary.confidence == DiagnosticConfidence::Low);
        const auto* async_php = find_rule(d_async_cpu, "php.high_self_time");
        CHECK(async_php != nullptr && async_php->severity == DiagnosticSeverity::Warning &&
              async_php->confidence == DiagnosticConfidence::Low);
    }
}

void test_diagnosis_json_serialization() {
    using namespace inspector;
    // 1. Clean empty diagnosis serializes to valid compact and pretty JSON.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        t.header.duration_ns = 3'000'000ULL;
        const auto an = analyze_trace(t);
        const auto diag = diagnose_trace(t, an);

        const std::string compact = diagnosis_to_json(diag, false);
        const std::string pretty = diagnosis_to_json(diag, true);
        CHECK(compact.find('\n') == std::string::npos);
        CHECK(pretty.find('\n') != std::string::npos);
        CHECK(compact.find("\"primary_bottleneck\":\"none\"") != std::string::npos);
        CHECK(compact.find("\"total_diagnostics\":0") != std::string::npos);
        CHECK(compact.find("\"diagnostics\":[]") != std::string::npos);
        CHECK(pretty.find("\"primary_bottleneck\": \"none\"") != std::string::npos);
        CHECK(pretty.find("\"diagnostics\": []") != std::string::npos);
    }

    // 2. Escaping, nullable numeric_value, INT64 extremes, and NaN/Inf/-0.0 safety.
    {
        DiagnosisResult r;
        r.summary.primary_bottleneck = BottleneckKind::Database;
        r.summary.confidence = DiagnosticConfidence::Medium;
        r.summary.total_diagnostics = 1;
        r.summary.critical_count = 1;
        r.summary.max_impact_score = 91;
        r.summary.headline = "Quote \"here\" \\ slash\nline2\t\b\f\r\x07";
        r.summary.incomplete_trace = true;
        r.summary.breakdown.request_wall_ns = 100'000'000ULL;
        r.summary.breakdown.database_pct = std::numeric_limits<double>::quiet_NaN();
        r.summary.breakdown.network_pct = std::numeric_limits<double>::infinity();
        r.summary.breakdown.io_overlap_pct = -0.0;
        r.summary.breakdown.php_other_pct = 12.3456;

        Diagnostic d;
        d.rule_id = "db.n_plus_one";
        d.group_key = "db.n_plus_one:k";
        d.severity = DiagnosticSeverity::Critical;
        d.category = DiagnosticCategory::Database;
        d.confidence = DiagnosticConfidence::Medium;
        d.impact_score = 91;
        d.title = "N+1 \"queries\"";
        d.description = "Desc \\ path";
        d.recommendation = "Fix\nit";
        d.origin_file = "/app/\"weird\"\\file.php";
        d.origin_func = "App\\Ctrl::index";
        d.origin_line = 42;
        d.truncated_evidence = true;
        d.evidence.push_back(DiagnosticEvidence{
            .key = "min_i64",
            .value = "min",
            .numeric_value = std::numeric_limits<int64_t>::min(),
            .has_numeric = true,
            .unit = "bytes",
        });
        d.evidence.push_back(DiagnosticEvidence{
            .key = "max_i64",
            .value = "max",
            .numeric_value = std::numeric_limits<int64_t>::max(),
            .has_numeric = true,
            .unit = "bytes",
        });
        d.evidence.push_back(DiagnosticEvidence{
            .key = "driver",
            .value = "pdo",
            .numeric_value = 0,
            .has_numeric = false,
            .unit = "",
        });
        d.related_nodes = {1, 2};
        d.related_queries = {0, 3, 4};
        d.related_http = {};
        d.related_symbols = {7};
        r.diagnostics.push_back(std::move(d));

        const std::string js = diagnosis_to_json(r, false);
        CHECK(js.find("\\\"here\\\" \\\\ slash\\nline2\\t\\b\\f\\r\\u0007") != std::string::npos);
        CHECK(js.find("\"database_pct\":0.000") != std::string::npos);
        CHECK(js.find("\"network_pct\":0.000") != std::string::npos);
        CHECK(js.find("\"io_overlap_pct\":0.000") != std::string::npos);
        CHECK(js.find("-0.000") == std::string::npos);
        CHECK(js.find("\"php_other_pct\":12.346") != std::string::npos);
        CHECK(js.find("\"numeric_value\":-9223372036854775808,\"has_numeric\":true") !=
              std::string::npos);
        CHECK(js.find("\"numeric_value\":9223372036854775807,\"has_numeric\":true") !=
              std::string::npos);
        CHECK(js.find("\"key\":\"driver\",\"value\":\"pdo\",\"numeric_value\":null,\"has_numeric\":false") !=
              std::string::npos);
        CHECK(js.find("\"related_nodes\":[1,2]") != std::string::npos);
        CHECK(js.find("\"related_queries\":[0,3,4]") != std::string::npos);
        CHECK(js.find("\"related_http\":[]") != std::string::npos);
        CHECK(js.find("\"related_symbols\":[7]") != std::string::npos);
        CHECK(js.find("\"truncated_evidence\":true") != std::string::npos);
    }

    // 3. UTF-8 validation: valid multi-byte UTF-8 passes through intact while truncated,
    //    overlong, surrogate, or invalid bytes are replaced with \ufffd.
    {
        DiagnosisResult r;
        r.summary.headline =
            std::string("lire\xC3\x89t\xC3\xA9 \xC4\x91 \xF0\x9F\x9A\x80|") +
            std::string("\xC4", 1) + "|" +           // truncated 2-byte (cut 'đ')
            std::string("\xE2\x82", 2) + "|" +       // truncated 3-byte
            std::string("\xF0\x9F\x98", 3) + "|" +   // truncated 4-byte
            std::string("\xC0\xAF", 2) + "|" +       // overlong
            std::string("\xED\xA0\x80", 3) + "|" +   // UTF-16 surrogate
            std::string("\x80\xFF", 2);              // lone continuation + invalid leader
        const std::string js = diagnosis_to_json(r, false);
        CHECK(js.find("lire\xC3\x89t\xC3\xA9 \xC4\x91 \xF0\x9F\x9A\x80") != std::string::npos);
        CHECK(js.find("|\\ufffd|\\ufffd|\\ufffd|\\ufffd\\ufffd|\\ufffd\\ufffd\\ufffd|\\ufffd\\ufffd\"") !=
              std::string::npos);
    }
}

void test_compare_insights_ck18_4() {
    using namespace inspector;

    auto find_item = [](const InsightCompareSummary& ins,
                        std::string_view rule_id,
                        uint32_t line = 0) -> const InsightDiffRow* {
        for (const auto& it : ins.items) {
            if (it.rule_id == rule_id && (line == 0 || it.origin_line == line)) {
                return &it;
            }
        }
        return nullptr;
    };

    // 1. N+1 fixed + SQL error fixed -> fixed_count == 2, primary_bottleneck Database -> None.
    {
        TraceData base;
        base.header.version = kTraceFormatVersion;
        base.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        base.header.duration_ns = 200'000'000ULL;
        for (uint64_t i = 0; i < 6; ++i) {
            base.queries.push_back(QueryRecord{
                .start_ns = 10'000'000ULL + i * 20'000'000ULL,
                .duration_ns = 15'000'000ULL,
                .origin_line = 26,
                .op = QueryOp::Execute,
                .flags = 0,
                .sql = "SELECT * FROM comments WHERE post_id = " + std::to_string(i + 1),
                .origin_file = "/app/Ctrl.php",
                .origin_func = "Ctrl::posts",
            });
        }
        base.queries.push_back(QueryRecord{
            .start_ns = 160'000'000ULL,
            .duration_ns = 2'000'000ULL,
            .origin_line = 80,
            .op = QueryOp::Prepare,
            .flags = static_cast<uint8_t>(QueryFlags::Error),
            .sql = "SELECT * FROM missing_tbl",
            .origin_file = "/app/Ctrl.php",
            .origin_func = "Ctrl::posts",
        });

        TraceData target;
        target.header.version = kTraceFormatVersion;
        target.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        target.header.duration_ns = 15'000'000ULL;
        target.queries.push_back(QueryRecord{
            .start_ns = 2'000'000ULL,
            .duration_ns = 4'000'000ULL,
            .origin_line = 26,
            .op = QueryOp::Query,
            .flags = 0,
            .sql = "SELECT * FROM comments WHERE post_id IN (1, 2, 3, 4, 5, 6)",
            .origin_file = "/app/Ctrl.php",
            .origin_func = "Ctrl::posts",
        });

        const auto cmp =
            compare_traces(base, analyze_trace(base), target, analyze_trace(target));
        CHECK(cmp.insights.base_primary_bottleneck == BottleneckKind::Database);
        CHECK(cmp.insights.target_primary_bottleneck == BottleneckKind::None);
        CHECK(cmp.insights.fixed_count == 2);
        CHECK(cmp.insights.new_count == 0);
        const auto* n1 = find_item(cmp.insights, "db.n_plus_one");
        const auto* err = find_item(cmp.insights, "db.sql_error");
        CHECK(n1 != nullptr && n1->status == InsightDiffStatus::Fixed && n1->in_base &&
              !n1->in_target && n1->delta_impact_score < 0);
        CHECK(err != nullptr && err->status == InsightDiffStatus::Fixed);
    }

    // 2. Line shift resilience: shifting 2 call sites by +1 line produces 0 false Fixed/New;
    //    inserting a new call site above an existing one marks only the inserted call site as New.
    {
        auto make_two_n1 = [](uint32_t line_a, uint32_t line_b) {
            TraceData t;
            t.header.version = kTraceFormatVersion;
            t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
            t.header.duration_ns = 200'000'000ULL;
            for (int i = 0; i < 4; ++i) {
                t.queries.push_back(QueryRecord{
                    .start_ns = static_cast<uint64_t>(i) * 10'000'000ULL,
                    .duration_ns = 5'000'000ULL,
                    .origin_line = line_a,
                    .op = QueryOp::Query,
                    .flags = 0,
                    .sql = "SELECT * FROM items WHERE id = " + std::to_string(i),
                    .origin_file = "/app/Shift.php",
                    .origin_func = "run",
                });
            }
            for (int i = 0; i < 4; ++i) {
                t.queries.push_back(QueryRecord{
                    .start_ns = 60'000'000ULL + static_cast<uint64_t>(i) * 10'000'000ULL,
                    .duration_ns = 5'000'000ULL,
                    .origin_line = line_b,
                    .op = QueryOp::Query,
                    .flags = 0,
                    .sql = "SELECT * FROM items WHERE id = " + std::to_string(i + 10),
                    .origin_file = "/app/Shift.php",
                    .origin_func = "run",
                });
            }
            return t;
        };

        const auto b_shift = make_two_n1(10, 11);
        const auto t_shift = make_two_n1(11, 12);
        const auto cmp_shift =
            compare_traces(b_shift, analyze_trace(b_shift), t_shift, analyze_trace(t_shift));
        CHECK(cmp_shift.insights.fixed_count == 0);
        CHECK(cmp_shift.insights.new_count == 0);
        CHECK(cmp_shift.insights.unchanged_count == 2);

        // One call site at line 20 -> two call sites at lines 10 (new) and 21 (shifted existing).
        TraceData b_one;
        b_one.header.version = kTraceFormatVersion;
        b_one.header.duration_ns = 200'000'000ULL;
        for (int i = 0; i < 4; ++i) {
            b_one.queries.push_back(QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * 10'000'000ULL,
                .duration_ns = 5'000'000ULL,
                .origin_line = 20,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "SELECT * FROM items WHERE id = " + std::to_string(i),
                .origin_file = "/app/Shift.php",
                .origin_func = "run",
            });
        }
        const auto t_ins = make_two_n1(10, 21);
        const auto cmp_ins =
            compare_traces(b_one, analyze_trace(b_one), t_ins, analyze_trace(t_ins));
        CHECK(cmp_ins.insights.fixed_count == 0);
        CHECK(cmp_ins.insights.new_count == 1);
        const auto* new_row = find_item(cmp_ins.insights, "db.n_plus_one", 10);
        CHECK(new_row != nullptr && new_row->status == InsightDiffStatus::New);
    }

    // 3. Domain-scoped truncation & comparability safety:
    //    a) SQL truncation on target prevents db.n_plus_one from falsely claiming Fixed.
    //    b) Memory disabled on target prevents mem.hotspot from falsely claiming Fixed.
    //    c) Peak-triggered mem.excessive_growth with memory disabled on BOTH sides IS Fixed.
    //    d) Mode mismatch prevents PHP diagnostic from falsely claiming Fixed/New.
    //    e) req.truncated_trace disappearing IS Fixed.
    {
        TraceData base;
        base.header.version = kTraceFormatVersion;
        base.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        base.header.duration_ns = 200'000'000ULL;
        base.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
        base.header.peak_memory_bytes = 20ULL * 1024 * 1024;
        base.symbols = {Symbol{.id = 1, .line = 5, .flags = 0, .name = "grow", .filename = "/app/M.php"}};
        base.events = {
            Event{0, 0, 0, EventType::RequestBegin, 0},
            Event{1'000'000ULL, 1, 0, EventType::FuncBegin, 0},
            Event{20'000'000ULL, 1, 0, EventType::FuncEnd, 0},
            Event{200'000'000ULL, 0, 0, EventType::RequestEnd, 0},
        };
        base.memory_samples = {1'000'000, 1'000'000, 11'000'000, 11'000'000};
        for (int i = 0; i < 4; ++i) {
            base.queries.push_back(QueryRecord{
                .start_ns = 30'000'000ULL + static_cast<uint64_t>(i) * 10'000'000ULL,
                .duration_ns = 5'000'000ULL,
                .origin_line = 12,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "SELECT * FROM users WHERE id = " + std::to_string(i),
                .origin_file = "/app/M.php",
                .origin_func = "grow",
            });
        }

        TraceData target;
        target.header.version = kTraceFormatVersion;
        target.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        target.header.flags = static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        target.header.duration_ns = 20'000'000ULL;
        target.header.peak_memory_bytes = 4ULL * 1024 * 1024;

        const auto cmp =
            compare_traces(base, analyze_trace(base), target, analyze_trace(target));
        const auto* n1 = find_item(cmp.insights, "db.n_plus_one");
        const auto* mhot = find_item(cmp.insights, "mem.hotspot");
        const auto* tr = find_item(cmp.insights, "req.truncated_trace");
        CHECK(n1 != nullptr && n1->status == InsightDiffStatus::Incomplete);
        CHECK(mhot != nullptr && mhot->status == InsightDiffStatus::Incomplete);
        CHECK(tr != nullptr && tr->status == InsightDiffStatus::New);
        CHECK(cmp.insights.fixed_count == 0);

        // Peak-only mem.excessive_growth (has_memory=false on both sides): 80 MiB -> 8 MiB IS Fixed!
        TraceData peak_b;
        peak_b.header.version = kTraceFormatVersion;
        peak_b.header.duration_ns = 20'000'000ULL;
        peak_b.header.peak_memory_bytes = 80ULL * 1024 * 1024;
        TraceData peak_t;
        peak_t.header.version = kTraceFormatVersion;
        peak_t.header.duration_ns = 20'000'000ULL;
        peak_t.header.peak_memory_bytes = 8ULL * 1024 * 1024;
        const auto cmp_peak =
            compare_traces(peak_b, analyze_trace(peak_b), peak_t, analyze_trace(peak_t));
        const auto* mg = find_item(cmp_peak.insights, "mem.excessive_growth");
        CHECK(mg != nullptr && mg->status == InsightDiffStatus::Fixed);

        // Mode mismatch (always_on vs deep) prevents PHP diagnostic from falsely claiming Fixed.
        TraceData php_deep;
        php_deep.header.version = kTraceFormatVersion;
        php_deep.header.mode = static_cast<uint8_t>(Mode::Deep);
        php_deep.header.duration_ns = 150'000'000ULL;
        php_deep.symbols = {Symbol{.id = 1, .line = 1, .flags = 0, .name = "busy", .filename = "/app/B.php"}};
        php_deep.events = {
            Event{0, 0, 0, EventType::RequestBegin, 0},
            Event{1'000'000ULL, 1, 0, EventType::FuncBegin, 0},
            Event{140'000'000ULL, 1, 0, EventType::FuncEnd, 0},
            Event{150'000'000ULL, 0, 0, EventType::RequestEnd, 0},
        };
        TraceData php_always;
        php_always.header.version = kTraceFormatVersion;
        php_always.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        php_always.header.duration_ns = 10'000'000ULL;
        const auto cmp_mode = compare_traces(
            php_deep, analyze_trace(php_deep), php_always, analyze_trace(php_always));
        const auto* ph = find_item(cmp_mode.insights, "php.high_self_time");
        CHECK(ph != nullptr && ph->status == InsightDiffStatus::Incomplete);
    }

    // 4. Regression & improvement on matched diagnostics (slow query 60ms -> 300ms Regressed; reverse Improved).
    {
        auto make_slow = [](uint64_t q_ns, uint64_t total_ns) {
            TraceData t;
            t.header.version = kTraceFormatVersion;
            t.header.duration_ns = total_ns;
            t.queries.push_back(QueryRecord{
                .start_ns = 1'000'000ULL,
                .duration_ns = q_ns,
                .origin_line = 40,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "SELECT * FROM big_reports ORDER BY created_at DESC",
                .origin_file = "/app/Rpt.php",
                .origin_func = "Rpt::run",
            });
            return t;
        };
        const auto s_warn = make_slow(60'000'000ULL, 100'000'000ULL);
        const auto s_crit = make_slow(300'000'000ULL, 350'000'000ULL);
        const auto cmp_reg =
            compare_traces(s_warn, analyze_trace(s_warn), s_crit, analyze_trace(s_crit));
        const auto* r_item = find_item(cmp_reg.insights, "db.slow_query");
        CHECK(r_item != nullptr && r_item->status == InsightDiffStatus::Regressed);
        CHECK(cmp_reg.insights.regressed_count == 1);

        const auto cmp_imp =
            compare_traces(s_crit, analyze_trace(s_crit), s_warn, analyze_trace(s_warn));
        const auto* i_item = find_item(cmp_imp.insights, "db.slow_query");
        CHECK(i_item != nullptr && i_item->status == InsightDiffStatus::Improved);
        CHECK(cmp_imp.insights.improved_count == 1);
    }

    // 5. CK18.4 follow-up regressions (A-D):
    //    5a) PHP & Memory declaration line shift (+1 comment line) -> unchanged (0 fixed, 0 new).
    {
        auto make_shifted_fn = [](uint32_t fn_line) {
            TraceData t;
            t.header.version = kTraceFormatVersion;
            t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
            t.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
            t.header.duration_ns = 150'000'000ULL;
            t.header.peak_memory_bytes = 12ULL * 1024 * 1024;
            t.symbols = {
                Symbol{.id = 1, .line = fn_line, .flags = 0, .name = "work", .filename = "/app/S.php"},
                Symbol{.id = 2,
                       .line = fn_line + 10,
                       .flags = 0,
                       .name = "{closure:/app/S.php:" + std::to_string(fn_line + 10) + "}",
                       .filename = "/app/S.php"},
            };
            t.events = {
                Event{0, 0, 0, EventType::RequestBegin, 0},
                Event{1'000'000ULL, 1, 0, EventType::FuncBegin, 0},
                Event{95'000'000ULL, 1, 0, EventType::FuncEnd, 0},
                Event{96'000'000ULL, 2, 0, EventType::FuncBegin, 0},
                Event{148'000'000ULL, 2, 0, EventType::FuncEnd, 0},
                Event{150'000'000ULL, 0, 0, EventType::RequestEnd, 0},
            };
            t.memory_samples = {1'000'000, 1'000'000, 7'000'000, 7'000'000, 12'500'000, 12'500'000};
            return t;
        };
        const auto b = make_shifted_fn(10);
        const auto t = make_shifted_fn(11);
        const auto cmp = compare_traces(b, analyze_trace(b), t, analyze_trace(t));
        CHECK(cmp.insights.fixed_count == 0);
        CHECK(cmp.insights.new_count == 0);
        CHECK(cmp.insights.regressed_count == 0);
        CHECK(cmp.insights.improved_count == 0);
        CHECK(cmp.insights.unchanged_count >= 4);
    }

    // PHP 8.4 closure names carry line numbers in both symbols and I/O origins.
    {
        TraceData t;
        t.header.version = kTraceFormatVersion;
        const auto analysis = analyze_trace(t);
        auto make = [](uint32_t line, const std::string& method) {
            DiagnosisResult result;
            const std::string loc = std::to_string(line);
            const std::string name = "C::{closure:{closure:C::" + method + "():" +
                                     loc + "}:" + std::to_string(line + 1) + "}";
            auto add = [&](const char* rule, DiagnosticCategory category, bool io) {
                Diagnostic d;
                d.rule_id = rule;
                d.category = category;
                d.origin_func = name;
                d.origin_file = "/app/C.php";
                d.origin_line = line;
                d.group_key = d.rule_id + (io ? ":subject\x1f/app/C.php\x1f" + loc
                                              : ":" + name + "@/app/C.php:" + loc);
                result.diagnostics.push_back(std::move(d));
            };
            add("php.high_self_time", DiagnosticCategory::Php, false);
            add("db.n_plus_one", DiagnosticCategory::Database, true);
            add("http.error", DiagnosticCategory::Network, true);
            result.summary.total_diagnostics = 3;
            return result;
        };
        const auto base = make(9, "run");
        const auto same = compare_diagnoses(t, analysis, base, t, analysis, make(10, "run"));
        CHECK(same.items.size() == 3 && same.unchanged_count == 3);
        const auto other = compare_diagnoses(t, analysis, base, t, analysis, make(10, "other"));
        CHECK(other.fixed_count == 3 && other.new_count == 3);
    }

    //    5b) Top-5 hotspot cap does not cause false fixed/new when a 6th larger hotspot is added.
    {
        auto make_mem_hotspots = [](int count, bool with_extra) {
            TraceData t;
            t.header.version = kTraceFormatVersion;
            t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
            t.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
            t.header.duration_ns = 100'000'000ULL;
            t.events.push_back(Event{0, 0, 0, EventType::RequestBegin, 0});
            t.memory_samples.push_back(1'000'000);
            int64_t cur_mem = 1'000'000;
            uint64_t cur_ts = 1'000'000ULL;
            uint32_t sym_id = 1;
            for (int i = 0; i < count; ++i) {
                t.symbols.push_back(Symbol{
                    .id = sym_id,
                    .line = static_cast<uint32_t>(10 + i * 5),
                    .flags = 0,
                    .name = "m" + std::to_string(i),
                    .filename = "/app/M.php",
                });
                t.events.push_back(Event{cur_ts, sym_id, 0, EventType::FuncBegin, 0});
                t.memory_samples.push_back(cur_mem);
                cur_ts += 2'000'000ULL;
                cur_mem += 5'247'000LL;  // > 4 MiB mem_hotspot_growth_warn_bytes
                t.events.push_back(Event{cur_ts, sym_id, 0, EventType::FuncEnd, 0});
                t.memory_samples.push_back(cur_mem);
                cur_ts += 1'000'000ULL;
                ++sym_id;
            }
            if (with_extra) {
                t.symbols.push_back(Symbol{
                    .id = sym_id,
                    .line = 99,
                    .flags = 0,
                    .name = "m_big",
                    .filename = "/app/M.php",
                });
                t.events.push_back(Event{cur_ts, sym_id, 0, EventType::FuncBegin, 0});
                t.memory_samples.push_back(cur_mem);
                cur_ts += 2'000'000ULL;
                cur_mem += 12'000'000LL;  // Larger than m0..m4 -> pushes m0 to rank #6
                t.events.push_back(Event{cur_ts, sym_id, 0, EventType::FuncEnd, 0});
                t.memory_samples.push_back(cur_mem);
                cur_ts += 1'000'000ULL;
            }
            t.events.push_back(Event{100'000'000ULL, 0, 0, EventType::RequestEnd, 0});
            t.memory_samples.push_back(cur_mem);
            t.header.peak_memory_bytes = static_cast<uint64_t>(cur_mem);
            return t;
        };

        const auto b5 = make_mem_hotspots(5, false);
        const auto t6 = make_mem_hotspots(5, true);
        const auto cmp_fwd = compare_traces(b5, analyze_trace(b5), t6, analyze_trace(t6));
        CHECK(cmp_fwd.insights.fixed_count == 0);
        CHECK(cmp_fwd.insights.new_count == 1);
        const auto* mbig_new = find_item(cmp_fwd.insights, "mem.hotspot", 99);
        CHECK(mbig_new != nullptr && mbig_new->status == InsightDiffStatus::New);

        const auto cmp_rev = compare_traces(t6, analyze_trace(t6), b5, analyze_trace(b5));
        CHECK(cmp_rev.insights.new_count == 0);
        CHECK(cmp_rev.insights.fixed_count == 1);
        const auto* mbig_fix = find_item(cmp_rev.insights, "mem.hotspot", 99);
        CHECK(mbig_fix != nullptr && mbig_fix->status == InsightDiffStatus::Fixed);
    }

    //    5c) always_on <-> deep mode mismatch marks per-function mem.hotspot diffs as Incomplete.
    {
        TraceData always_t;
        always_t.header.version = kTraceFormatVersion;
        always_t.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        always_t.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
        always_t.header.duration_ns = 20'000'000ULL;
        always_t.header.peak_memory_bytes = 8ULL * 1024 * 1024;
        always_t.symbols = {
            Symbol{.id = 1, .line = 5, .flags = 0, .name = "work", .filename = "/app/W.php"},
        };
        always_t.events = {
            Event{0, 0, 0, EventType::RequestBegin, 0},
            Event{1'000'000ULL, 1, 0, EventType::FuncBegin, 0},
            Event{15'000'000ULL, 1, 0, EventType::FuncEnd, 0},
            Event{20'000'000ULL, 0, 0, EventType::RequestEnd, 0},
        };
        always_t.memory_samples = {1'000'000, 1'000'000, 7'500'000, 7'500'000};

        TraceData deep_t;
        deep_t.header.version = kTraceFormatVersion;
        deep_t.header.mode = static_cast<uint8_t>(Mode::Deep);
        deep_t.header.flags = static_cast<uint8_t>(TraceFlags::HasMemory);
        deep_t.header.duration_ns = 20'000'000ULL;
        deep_t.header.peak_memory_bytes = 8ULL * 1024 * 1024;
        deep_t.symbols = {
            Symbol{.id = 1, .line = 5, .flags = 0, .name = "work", .filename = "/app/W.php"},
            Symbol{.id = 2, .line = 0, .flags = 1, .name = "str_repeat", .filename = ""},
        };
        deep_t.events = {
            Event{0, 0, 0, EventType::RequestBegin, 0},
            Event{1'000'000ULL, 1, 0, EventType::FuncBegin, 0},
            Event{2'000'000ULL, 2, 1, EventType::FuncBegin, 1},
            Event{14'000'000ULL, 2, 1, EventType::FuncEnd, 1},
            Event{15'000'000ULL, 1, 0, EventType::FuncEnd, 0},
            Event{20'000'000ULL, 0, 0, EventType::RequestEnd, 0},
        };
        deep_t.memory_samples = {1'000'000, 1'000'000, 1'000'000, 7'500'000, 7'500'000, 7'500'000};

        const auto cmp = compare_traces(
            always_t, analyze_trace(always_t), deep_t, analyze_trace(deep_t));
        CHECK(cmp.insights.fixed_count == 0);
        CHECK(cmp.insights.new_count == 0);
        CHECK(cmp.insights.incomplete_count == 2);
        for (const auto& it : cmp.insights.items) {
            CHECK(it.rule_id == "mem.hotspot" && it.status == InsightDiffStatus::Incomplete);
        }
    }

    //    5d) Legacy .itrace v1/v2 backward compatibility:
    //        v1 lacks SQL & HTTP capture; v2 lacks HTTP capture -> Incomplete instead of Fixed/New.
    {
        TraceData v4;
        v4.header.version = kTraceFormatVersion;
        v4.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        v4.header.duration_ns = 150'000'000ULL;
        for (int i = 0; i < 4; ++i) {
            v4.queries.push_back(QueryRecord{
                .start_ns = static_cast<uint64_t>(i) * 10'000'000ULL,
                .duration_ns = 5'000'000ULL,
                .origin_line = 12,
                .op = QueryOp::Query,
                .flags = 0,
                .sql = "SELECT * FROM orders WHERE id = " + std::to_string(i),
                .origin_file = "/app/Old.php",
                .origin_func = "run",
            });
        }
        v4.http_requests.push_back(HttpRecord{
            .start_ns = 50'000'000ULL,
            .duration_ns = 30'000'000ULL,
            .origin_line = 20,
            .status_code = 500,
            .flags = static_cast<uint8_t>(HttpFlags::Error),
            .method = "GET",
            .host = "api.test",
            .path = "/fail",
            .origin_file = "/app/Old.php",
            .origin_func = "run",
        });

        TraceData v1;
        v1.header.version = kTraceFormatVersionV1;
        v1.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        v1.header.duration_ns = 150'000'000ULL;

        TraceData v2;
        v2.header.version = kTraceFormatVersionV2;
        v2.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        v2.header.duration_ns = 150'000'000ULL;

        const auto cmp_v1_v4 = compare_traces(v1, analyze_trace(v1), v4, analyze_trace(v4));
        CHECK(cmp_v1_v4.insights.new_count == 0);
        CHECK(cmp_v1_v4.insights.fixed_count == 0);
        const auto* db_v1 = find_item(cmp_v1_v4.insights, "db.n_plus_one");
        const auto* http_v1 = find_item(cmp_v1_v4.insights, "http.error");
        CHECK(db_v1 != nullptr && db_v1->status == InsightDiffStatus::Incomplete);
        CHECK(http_v1 != nullptr && http_v1->status == InsightDiffStatus::Incomplete);
        CHECK(cmp_v1_v4.new_n_plus_one == 0);

        const auto cmp_v4_v1 = compare_traces(v4, analyze_trace(v4), v1, analyze_trace(v1));
        CHECK(cmp_v4_v1.insights.fixed_count == 0);
        CHECK(cmp_v4_v1.fixed_n_plus_one == 0);

        const auto cmp_v2_v4 = compare_traces(v2, analyze_trace(v2), v4, analyze_trace(v4));
        const auto* db_v2 = find_item(cmp_v2_v4.insights, "db.n_plus_one");
        const auto* http_v2 = find_item(cmp_v2_v4.insights, "http.error");
        CHECK(db_v2 != nullptr && db_v2->status == InsightDiffStatus::New);
        CHECK(http_v2 != nullptr && http_v2->status == InsightDiffStatus::Incomplete);
    }
}

void test_error_v5_codec_analyzer_diagnosis_and_compare() {
    using namespace inspector;

    // 1. Message URL credential/query redaction and UTF-8 safe truncation.
    {
        const std::string red = sanitize_error_message(
            "Failed connecting to https://alice:s3cr3t@api.example.test/v1/pay?token=abc&x=1 now");
        CHECK(red.find("s3cr3t") == std::string::npos);
        CHECK(red.find("token=abc") == std::string::npos);
        CHECK(red.find("https://<redacted>@api.example.test/v1/pay?<redacted>") !=
              std::string::npos);

        // Truncating right in the middle of 2-byte UTF-8 char 'đ' (0xC4 0x91) must not split it.
        const std::string vi = "abc\xC4\x91xyz";
        const std::string cut4 = truncate_utf8(vi, 4);
        CHECK(cut4 == "abc");
        const std::string cut5 = truncate_utf8(vi, 5);
        CHECK(cut5 == "abc\xC4\x91");
    }

    // 2. Runtime error capture, rethrow deduplication, uncaught promotion, and .itrace v5 round-trip.
    std::vector<uint8_t> raw_base;
    {
        Runtime rt;
        CHECK(rt.init(64, false));
        rt.on_request_begin(true, Mode::AlwaysOn);
        const uint32_t s1 = rt.intern_symbol(0x501, "App\\Svc", "handle", "/app/Svc.php", 10, 0);
        rt.on_func_begin(0xE1, s1, 0);

        const int64_t ex_idx = rt.on_error(ErrorKind::Exception,
                                           ErrorSeverity::Error,
                                           0,
                                           500,
                                           "RuntimeException",
                                           "Boom https://u:p@host/p?k=v",
                                           "/app/Svc.php",
                                           25,
                                           "/app/Svc.php",
                                           25,
                                           "App\\Svc::handle",
                                           "#0 App\\Svc::handle @ /app/Svc.php:25\n");
        CHECK(ex_idx == 0);
        rt.on_error_rethrow(0);
        CHECK(rt.try_mark_uncaught_exception("/app/Svc.php", 25));

        for (int i = 0; i < 4; ++i) {
            CHECK(rt.on_error(ErrorKind::PhpError,
                              ErrorSeverity::Warning,
                              0,
                              2,
                              "E_WARNING",
                              "Undefined array key",
                              "/app/Svc.php",
                              40,
                              "/app/Svc.php",
                              40,
                              "App\\Svc::handle",
                              "#0 App\\Svc::handle @ /app/Svc.php:40\n") > 0);
        }

        // Purely suppressed warning should be stored but NOT emit a diagnosis alert.
        CHECK(rt.on_error(ErrorKind::PhpError,
                          ErrorSeverity::Warning,
                          static_cast<uint8_t>(ErrorFlags::Suppressed),
                          2,
                          "E_WARNING",
                          "unlink failed",
                          "/app/Svc.php",
                          50,
                          "/app/Svc.php",
                          50,
                          "App\\Svc::handle",
                          "") > 0);

        rt.on_func_end(0xE1, 0);
        rt.on_request_end();

        const auto st = rt.stats();
        CHECK(st.error_count == 6);
        CHECK(st.dropped_errors == 0);

        TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        hdr.pid = 7001;
        hdr.duration_ns = 25'000'000ULL;
        CHECK(serialize_trace(hdr,
                              "GET",
                              "/err-base",
                              rt.symbols(),
                              rt.buffer().view(),
                              raw_base,
                              {},
                              {},
                              {},
                              rt.errors()));
        rt.shutdown();
    }

    TraceData tr_base;
    CHECK(deserialize_trace(raw_base, tr_base));
    CHECK(tr_base.header.version == kTraceFormatVersion);
    CHECK(tr_base.errors.size() == 6);
    CHECK(tr_base.errors[0].rethrow_count == 1);
    CHECK((tr_base.errors[0].flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0);
    CHECK(tr_base.errors[0].severity == ErrorSeverity::Fatal);
    CHECK(tr_base.errors[0].message.find("<redacted>") != std::string::npos);

    const AnalysisResult an_base = analyze_trace(tr_base);
    CHECK(an_base.error_analysis.total_errors == 6);
    CHECK(an_base.error_analysis.uncaught_count == 1);
    CHECK(an_base.error_analysis.warning_count == 5);
    CHECK(an_base.error_analysis.suppressed_count == 1);
    CHECK(an_base.error_analysis.repeated_groups == 1);

    const DiagnosisResult diag_base = diagnose_trace(tr_base, an_base);
    CHECK(diag_base.summary.primary_bottleneck == BottleneckKind::Errors);
    bool has_uncaught_rule = false;
    bool has_rep_rule = false;
    bool has_supp_rule = false;
    for (const auto& d : diag_base.diagnostics) {
        if (d.rule_id == "err.uncaught_exception") {
            has_uncaught_rule = true;
            CHECK(d.severity == DiagnosticSeverity::Critical);
            CHECK(d.related_errors.size() == 1 && d.related_errors[0] == 0);
        }
        if (d.rule_id == "err.repeated_errors") {
            has_rep_rule = true;
            CHECK(d.related_errors.size() == 4);
        }
        if (d.description.find("unlink failed") != std::string::npos) {
            has_supp_rule = true;
        }
    }
    CHECK(has_uncaught_rule);
    CHECK(has_rep_rule);
    CHECK(!has_supp_rule);

    // 3. Compare v5 base (with uncaught + repeated warnings) vs clean v5 target -> fixed!
    TraceData tr_clean;
    tr_clean.header.version = kTraceFormatVersion;
    tr_clean.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
    tr_clean.header.duration_ns = 10'000'000ULL;
    const AnalysisResult an_clean = analyze_trace(tr_clean);
    const CompareResult cmp_fix = compare_traces(tr_base, an_base, tr_clean, an_clean);
    CHECK(cmp_fix.delta_total_errors == -6);
    CHECK(cmp_fix.delta_uncaught_errors == -1);
    CHECK(cmp_fix.fixed_errors == 3);
    CHECK(cmp_fix.new_errors == 0);
    CHECK(cmp_fix.insights.fixed_count >= 2);
    CHECK(cmp_fix.insights.new_count == 0);

    // 4. Compare v4 (pre-CK20) vs v5 (with errors) -> marked Incomplete, NOT false New!
    TraceData tr_v4;
    tr_v4.header.version = kTraceFormatVersionV4;
    tr_v4.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
    tr_v4.header.duration_ns = 10'000'000ULL;
    const CompareResult cmp_v4 = compare_traces(tr_v4, analyze_trace(tr_v4), tr_base, an_base);
    CHECK(!cmp_v4.errors_comparable);
    CHECK(!cmp_v4.base_has_error_capture);
    CHECK(cmp_v4.target_has_error_capture);
    CHECK(cmp_v4.new_errors == 0);
    CHECK(cmp_v4.incomplete_errors == 3);
    CHECK(cmp_v4.insights.new_count == 0);
    CHECK(cmp_v4.insights.incomplete_count >= 2);

    // 5. IPv6, semicolon, bracket, paren, and apostrophe query redaction.
    const std::string red = sanitize_error_message(
        "Read https://[::1]/a?x=demo1 https://a/b?a=1;second=demo2 https://a/b?x=demo3#anchor "
        "https://example.test/path?filters[page]=demo4 "
        "https://example.test/path?name=some(value)&page=demo5 "
        "https://example.test/path?author=O'Connor&page=demo6 "
        "https://example.test/demo(2026)/page?q=demo7",
        1024);
    CHECK(red.find("demo1") == std::string::npos);
    CHECK(red.find("demo2") == std::string::npos);
    CHECK(red.find("demo3") == std::string::npos);
    CHECK(red.find("demo4") == std::string::npos);
    CHECK(red.find("demo5") == std::string::npos);
    CHECK(red.find("demo6") == std::string::npos);
    CHECK(red.find("demo7") == std::string::npos);
    CHECK(red.find("https://[::1]/a?<redacted>") != std::string::npos);
    CHECK(red.find("#anchor") != std::string::npos);
    CHECK(red.find("https://example.test/demo(2026)/page?<redacted>") != std::string::npos);

    // 6. Mixed suppressed+active and caught+uncaught groups target active/fatal record.
    {
        TraceData tr_mix;
        tr_mix.header.version = kTraceFormatVersion;
        tr_mix.header.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        tr_mix.header.duration_ns = 5'000'000ULL;
        ErrorRecord w_supp;
        w_supp.kind = ErrorKind::PhpError;
        w_supp.severity = ErrorSeverity::Warning;
        w_supp.flags = static_cast<uint8_t>(ErrorFlags::Suppressed);
        w_supp.type_name = "E_USER_WARNING";
        w_supp.message = "ignored";
        w_supp.file = "/app/Mix.php";
        w_supp.line = 10;
        w_supp.origin_file = "/app/Mix.php";
        w_supp.origin_line = 10;
        w_supp.origin_func = "warn";
        ErrorRecord w_act = w_supp;
        w_act.flags = 0;
        w_act.message = "real";
        ErrorRecord ex_c;
        ex_c.kind = ErrorKind::Exception;
        ex_c.severity = ErrorSeverity::Error;
        ex_c.type_name = "Exception";
        ex_c.message = "handled";
        ex_c.file = "/app/Mix.php";
        ex_c.line = 20;
        ex_c.origin_file = "/app/Mix.php";
        ex_c.origin_line = 20;
        ex_c.origin_func = "issue";
        ErrorRecord ex_u = ex_c;
        ex_u.severity = ErrorSeverity::Fatal;
        ex_u.flags = static_cast<uint8_t>(ErrorFlags::Uncaught);
        ex_u.message = "unhandled";
        tr_mix.errors = {w_supp, w_act, ex_c, ex_u};

        const AnalysisResult an_mix = analyze_trace(tr_mix);
        const DiagnosisResult dg_mix = diagnose_trace(tr_mix, an_mix);
        bool ok_w = false;
        bool ok_u = false;
        for (const auto& d : dg_mix.diagnostics) {
            if (d.rule_id == "err.php_errors") {
                ok_w = (d.description.find("real") != std::string::npos &&
                        !d.related_errors.empty() && d.related_errors[0] == 1);
            }
            if (d.rule_id == "err.uncaught_exception") {
                ok_u = (d.description.find("unhandled") != std::string::npos &&
                        !d.related_errors.empty() && d.related_errors[0] == 3);
            }
        }
        CHECK(ok_w);
        CHECK(ok_u);
    }

    // 7. Suppressed->Active error transition is Regressed (not Unchanged).
    {
        TraceData tr_s, tr_a;
        tr_s.header.version = tr_a.header.version = kTraceFormatVersion;
        tr_s.header.duration_ns = tr_a.header.duration_ns = 1'000'000ULL;
        for (int i = 0; i < 3; ++i) {
            ErrorRecord e;
            e.kind = ErrorKind::PhpError;
            e.severity = ErrorSeverity::Warning;
            e.type_name = "E_USER_WARNING";
            e.message = "site";
            e.file = "/app/Site.php";
            e.line = 5;
            e.origin_file = "/app/Site.php";
            e.origin_line = 5;
            e.origin_func = "f";
            e.flags = static_cast<uint8_t>(ErrorFlags::Suppressed);
            tr_s.errors.push_back(e);
            e.flags = 0;
            tr_a.errors.push_back(e);
        }
        const CompareResult cmp_sa =
            compare_traces(tr_s, analyze_trace(tr_s), tr_a, analyze_trace(tr_a));
        CHECK(cmp_sa.errors.size() == 1);
        CHECK(cmp_sa.errors[0].status == DiffStatus::Regressed);
        CHECK(cmp_sa.errors[0].base_active == 0);
        CHECK(cmp_sa.errors[0].target_active == 3);
        CHECK(cmp_sa.errors[0].delta_active == 3);
    }

    // 8. Cap overflow must NOT promote an earlier caught exception on the same line.
    {
        Runtime rt2;
        CHECK(rt2.init(256));
        rt2.on_request_begin(true, Mode::AlwaysOn);
        CHECK(rt2.on_error(ErrorKind::Exception,
                           ErrorSeverity::Error,
                           0,
                           0,
                           "Exception",
                           "not fatal",
                           "/app/Cap.php",
                           10,
                           "/app/Cap.php",
                           10,
                           "main",
                           "") == 0);
        for (size_t i = 1; i < Runtime::kMaxErrorsPerRequest; ++i) {
            CHECK(rt2.on_error(ErrorKind::PhpError,
                               ErrorSeverity::Warning,
                               static_cast<uint8_t>(ErrorFlags::Suppressed),
                               512,
                               "E_USER_WARNING",
                               "w",
                               "/app/Cap.php",
                               11,
                               "/app/Cap.php",
                               11,
                               "main",
                               "") >= 0);
        }
        CHECK(rt2.on_error(ErrorKind::Exception,
                           ErrorSeverity::Error,
                           0,
                           0,
                           "Exception",
                           "fatal",
                           "/app/Cap.php",
                           10,
                           "/app/Cap.php",
                           10,
                           "main",
                           "") == -1);
        CHECK(rt2.try_mark_uncaught_exception("/app/Cap.php", 10));
        CHECK((rt2.errors()[0].flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) == 0);
        rt2.on_request_end();
        rt2.shutdown();
    }
}

void test_redis_v6_codec_analyzer_diagnosis_and_compare() {
    using namespace inspector;

    // 1. Privacy-safe key normalization & command classification.
    CHECK(normalize_redis_command("get") == "GET");
    CHECK(normalize_redis_command("  hGetAll ") == "HGETALL");
    CHECK(normalize_redis_key("user:12345:profile") == "user:<id>:profile");
    CHECK(normalize_redis_key("session:550e8400-e29b-41d4-a716-446655440000:cart") ==
          "session:<uuid>:cart");
    CHECK(normalize_redis_key("email:alice@example.com:prefs") == "email:<email>:prefs");
    CHECK(normalize_redis_key("rate:192.168.1.42:minute") == "rate:<ip>:minute");
    CHECK(normalize_redis_key("rate:2001:db8:abcd::beef") == "rate:<ip>");
    CHECK(normalize_redis_key("rate:[2001:db8:abcd::beef]") == "rate:<ip>");
    CHECK(normalize_redis_key("rate:2001:db8:abcd::beef:minute") == "rate:<ip>:minute");
    CHECK(normalize_redis_key("rate:::1") == "rate:<ip>");
    CHECK(normalize_redis_key("app:cafe:123") == "app:cafe:<id>");
    CHECK(normalize_redis_key("hash:0123456789abcdef0123456789abcdef") == "hash:<hex>");
    CHECK(normalize_redis_key("tok:eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiIxIn0.abc") ==
          "tok:<token>");
    CHECK(is_redis_auth_command("AUTH"));
    CHECK(is_redis_auth_command("ACL"));
    CHECK(is_redis_auth_command("HELLO"));
    CHECK(!is_redis_auth_command("GET"));
    CHECK(sanitize_redis_host("redis://user:pass@127.0.0.1:6379/2?timeout=1") == "127.0.0.1:6379");
    CHECK(sanitize_redis_host("tls://cache.internal:6380") == "cache.internal:6380");
    CHECK(sanitize_redis_host("/var/run/redis/redis.sock") == "/var/run/redis/redis.sock");
    CHECK(is_redis_dangerous_command("KEYS"));
    CHECK(is_redis_dangerous_command("FLUSHALL"));
    CHECK(is_redis_dangerous_command("BGSAVE"));
    CHECK(is_redis_dangerous_command("BGREWRITEAOF"));
    CHECK(is_redis_dangerous_command("MIGRATE"));
    CHECK(!is_redis_dangerous_command("GET"));
    CHECK(is_redis_lookup_command("GET"));
    CHECK(is_redis_lookup_command("HGET"));
    CHECK(!is_redis_lookup_command("SET"));
    CHECK((classify_redis_command_flags("GET") & static_cast<uint8_t>(RedisFlags::Read)) != 0);
    CHECK((classify_redis_command_flags("SET") & static_cast<uint8_t>(RedisFlags::Write)) != 0);

    // 2. Runtime capture -> .itrace v6 encode/decode roundtrip.
    Runtime rt;
    CHECK(rt.init(256));
    rt.on_request_begin(true, Mode::AlwaysOn);
    const uint32_t fn_id =
        rt.intern_symbol(0xB001, "CacheService", "load", "/app/CacheService.php", 10, 0);
    rt.on_func_begin(0xF100, fn_id, 0);

    // 5 repeated GETs (1 hit, 4 misses = 20% hit rate) -> triggers redis.n_plus_one AND redis.low_hit_rate.
    for (int i = 0; i < 5; ++i) {
        const uintptr_t frame = 0xD000 + static_cast<uintptr_t>(i);
        rt.on_redis_begin(frame,
                          RedisClient::PhpRedis,
                          "GET",
                          "user:" + std::to_string(100 + i) + ":profile",
                          1,
                          1,
                          0,
                          "127.0.0.1:6379",
                          "/app/CacheService.php",
                          22,
                          "CacheService::load");
        const uint8_t hit_flag = static_cast<uint8_t>(i == 0 ? RedisFlags::Hit : RedisFlags::Miss);
        CHECK(rt.on_redis_end(frame, hit_flag) == i);
    }
    // 1 AUTH command (must redact key) + 1 failing command + 1 blocking KEYS command.
    {
        rt.on_redis_begin(0xD100,
                          RedisClient::Predis,
                          "AUTH",
                          "my-super-secret-password",
                          1,
                          1,
                          0,
                          "127.0.0.1:6379",
                          "/app/CacheService.php",
                          12,
                          "CacheService::connect");
        CHECK(rt.on_redis_end(0xD100, 0) == 5);

        rt.on_redis_begin(0xD101,
                          RedisClient::PhpRedis,
                          "SET",
                          "session:999",
                          1,
                          1,
                          0,
                          "127.0.0.1:6379",
                          "/app/CacheService.php",
                          30,
                          "CacheService::save");
        CHECK(rt.on_redis_end(0xD101, static_cast<uint8_t>(RedisFlags::Error)) == 6);

        rt.on_redis_begin(0xD102,
                          RedisClient::Predis,
                          "KEYS",
                          "user:*",
                          1,
                          1,
                          0,
                          "127.0.0.1:6379",
                          "/app/CacheService.php",
                          40,
                          "CacheService::scan");
        CHECK(rt.on_redis_end(0xD102, 0) == 7);
    }
    rt.on_func_end(0xF100, 0);
    rt.on_request_end();

    const RuntimeStats st = rt.stats();
    CHECK(st.redis_count == 8);
    CHECK(st.dropped_redis == 0);

    TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(Mode::AlwaysOn);
    hdr.pid = 7301;
    hdr.duration_ns = 120'000'000ULL;
    std::vector<uint8_t> encoded;
    CHECK(serialize_trace(hdr,
                          "GET",
                          "/redis-demo",
                          rt.symbols(),
                          rt.buffer().view(),
                          encoded,
                          {},
                          {},
                          {},
                          {},
                          rt.redis_commands()));
    // Verify secret password never appears anywhere in raw .itrace bytes.
    const std::string raw_str(reinterpret_cast<const char*>(encoded.data()), encoded.size());
    CHECK(raw_str.find("my-super-secret-password") == std::string::npos);

    TraceData decoded;
    CHECK(deserialize_trace(encoded, decoded));
    CHECK(decoded.header.version == kTraceFormatVersion);
    CHECK(decoded.redis_commands.size() == 8);
    CHECK(decoded.redis_commands[0].key_pattern == "user:<id>:profile");
    CHECK(decoded.redis_commands[5].command == "AUTH");
    CHECK(decoded.redis_commands[5].key_pattern == "<redacted>");

    // Make durations deterministic so slow/N+1 rules fire reliably.
    decoded.header.duration_ns = 120'000'000ULL;
    for (int i = 0; i < 5; ++i) {
        decoded.redis_commands[static_cast<size_t>(i)].start_ns = static_cast<uint64_t>(i) * 4'000'000ULL;
        decoded.redis_commands[static_cast<size_t>(i)].duration_ns = 3'000'000ULL;
    }
    decoded.redis_commands[6].duration_ns = 2'000'000ULL;
    decoded.redis_commands[7].duration_ns = 45'000'000ULL;

    // 3. Analyzer + Diagnosis (all 4 Redis rules).
    const AnalysisResult an = analyze_trace(decoded);
    CHECK(!an.redis_truncated);
    CHECK(an.redis_analysis.total_commands == 8);
    CHECK(an.redis_analysis.error_count == 1);
    CHECK(an.redis_analysis.hit_count == 1);
    CHECK(an.redis_analysis.miss_count == 4);
    CHECK(an.redis_analysis.repeated_groups == 1);
    CHECK(an.redis_analysis.slow_commands >= 1);
    CHECK(an.redis_analysis.hit_rate_pct > 19.0 && an.redis_analysis.hit_rate_pct < 21.0);

    const DiagnosisResult dg = diagnose_trace(decoded, an);
    bool saw_err = false, saw_n1 = false, saw_slow = false, saw_low_hit = false;
    for (const auto& d : dg.diagnostics) {
        if (d.rule_id == "redis.errors") saw_err = !d.related_redis.empty();
        if (d.rule_id == "redis.n_plus_one") saw_n1 = (d.related_redis.size() == 5);
        if (d.rule_id == "redis.slow_command") saw_slow = !d.related_redis.empty();
        if (d.rule_id == "redis.low_hit_rate") saw_low_hit = !d.related_redis.empty();
    }
    CHECK(saw_err);
    CHECK(saw_n1);
    CHECK(saw_slow);
    CHECK(saw_low_hit);

    // 3b. Sub-millisecond request (0.46 ms total, 0.16 ms Redis 6x GET) must NOT
    // cry wolf as a high-confidence "Redis bottleneck"; emits Info hint with BottleneckKind::None.
    {
        TraceData fast_tr;
        fast_tr.header.version = kTraceFormatVersion;
        fast_tr.header.duration_ns = 460'000ULL;
        for (int i = 0; i < 6; ++i) {
            RedisRecord r;
            r.client = RedisClient::PhpRedis;
            r.command = "GET";
            r.key_pattern = "demo:user:<id>";
            r.host = "127.0.0.1:6379";
            r.origin_file = "/app/CacheController.php";
            r.origin_line = 42;
            r.origin_func = "CacheController::show";
            r.key_count = 1;
            r.batch_size = 1;
            r.start_ns = 50'000ULL + static_cast<uint64_t>(i) * 30'000ULL;
            r.duration_ns = 26'000ULL;  // ~0.156 ms total across 6 GETs
            r.flags = static_cast<uint8_t>(static_cast<uint8_t>(RedisFlags::Read) |
                                           static_cast<uint8_t>(RedisFlags::Hit));
            fast_tr.redis_commands.push_back(std::move(r));
        }
        const AnalysisResult fast_an = analyze_trace(fast_tr);
        const DiagnosisResult fast_dg = diagnose_trace(fast_tr, fast_an);
        CHECK(fast_dg.summary.primary_bottleneck == BottleneckKind::None);
        CHECK(fast_dg.summary.confidence != DiagnosticConfidence::High);
        CHECK(fast_dg.summary.warning_count == 0);
        CHECK(fast_dg.summary.critical_count == 0);
        bool saw_info_n1 = false;
        for (const auto& d : fast_dg.diagnostics) {
            if (d.rule_id == "redis.n_plus_one") {
                CHECK(d.severity == DiagnosticSeverity::Info);
                CHECK(d.confidence != DiagnosticConfidence::High);
                saw_info_n1 = true;
            }
        }
        CHECK(saw_info_n1);
    }

    // 4. Compare (v6 vs optimized v6, plus pre-v6 v5 compatibility).
    TraceData target;
    target.header.version = kTraceFormatVersion;
    target.header.duration_ns = 20'000'000ULL;
    {
        RedisRecord mget;
        mget.client = RedisClient::PhpRedis;
        mget.command = "MGET";
        mget.key_pattern = "user:<id>:profile";
        mget.host = "127.0.0.1:6379";
        mget.origin_file = "/app/CacheService.php";
        mget.origin_line = 25;
        mget.origin_func = "CacheService::load";
        mget.key_count = 5;
        mget.batch_size = 1;
        mget.start_ns = 1'000'000ULL;
        mget.duration_ns = 1'500'000ULL;
        mget.flags = static_cast<uint8_t>(RedisFlags::Read) | static_cast<uint8_t>(RedisFlags::Hit);
        target.redis_commands.push_back(mget);
    }
    const AnalysisResult an_target = analyze_trace(target);
    const CompareResult cmp = compare_traces(decoded, an, target, an_target);
    CHECK(cmp.redis_comparable);
    CHECK(cmp.base_has_redis_capture && cmp.target_has_redis_capture);
    CHECK(cmp.delta_total_redis == -7);
    CHECK(cmp.delta_redis_errors == -1);
    CHECK(cmp.fixed_repeated_redis == 1);
    CHECK(cmp.new_repeated_redis == 0);

    // Pre-v6 (v5) trace vs v6 trace must mark redis_comparable = false and rows Incomplete.
    TraceData tr_v5;
    tr_v5.header.version = kTraceFormatVersionV5;
    tr_v5.header.duration_ns = 20'000'000ULL;
    const CompareResult cmp_v5 = compare_traces(tr_v5, analyze_trace(tr_v5), decoded, an);
    CHECK(!cmp_v5.base_has_redis_capture);
    CHECK(cmp_v5.target_has_redis_capture);
    CHECK(!cmp_v5.redis_comparable);
    CHECK(cmp_v5.incomplete_redis == cmp_v5.redis_commands.size());

    // Downgrade encoded v6 bytes -> v5 bytes (strip trailing 4B redis_count=0 on clean trace).
    {
        Runtime rt_clean;
        CHECK(rt_clean.init(64));
        rt_clean.on_request_begin(true, Mode::AlwaysOn);
        rt_clean.on_request_end();
        TraceHeader hc{};
        hc.mode = static_cast<uint8_t>(Mode::AlwaysOn);
        std::vector<uint8_t> v5_bytes;
        CHECK(serialize_trace(hc, "GET", "/clean", rt_clean.symbols(), rt_clean.buffer().view(),
                              v5_bytes));
        CHECK(v5_bytes.size() >= sizeof(TraceHeader) + 48);
        v5_bytes.resize(v5_bytes.size() - 48);
        TraceHeader h5{};
        std::memcpy(&h5, v5_bytes.data(), sizeof(h5));
        h5.version = kTraceFormatVersionV5;
        std::memcpy(v5_bytes.data(), &h5, sizeof(h5));
        TraceData dec_v5;
        CHECK(deserialize_trace(v5_bytes, dec_v5));
        CHECK(dec_v5.header.version == kTraceFormatVersionV5);
        CHECK(dec_v5.redis_commands.empty());
        rt_clean.shutdown();
    }

    rt.shutdown();
}

void test_trigger_policy_and_v7_codec() {
    using namespace inspector;

    // 1. Constant-time token comparison and trigger value checks
    CHECK(constant_time_equal("secret-123", "secret-123"));
    CHECK(!constant_time_equal("secret-123", "secret-124"));
    CHECK(!constant_time_equal("secret", "secret-123"));
    CHECK(!constant_time_equal("", ""));
    CHECK(matches_trigger_value("1", ""));
    CHECK(matches_trigger_value("true", ""));
    CHECK(matches_trigger_value(" YES ", ""));
    CHECK(!matches_trigger_value("0", ""));
    CHECK(!matches_trigger_value("false", ""));
    CHECK(matches_trigger_value("tok_abc", "tok_abc"));
    CHECK(!matches_trigger_value("1", "tok_abc"));
    CHECK(!matches_trigger_value("tok_ab", "tok_abc"));

    // 2. Glob / URI list matching (strips ?query and #fragment, handles multiple '*' safely)
    CHECK(match_uri_glob("/api/v1/orders/42", "/api/*"));
    CHECK(match_uri_glob("/api/v1/orders/42", "/api/*/orders/*"));
    CHECK(!match_uri_glob("/health", "/api/*"));
    CHECK(match_uri_glob("/a/b/c/d/e/f", "*a*b*c*d*e*f*"));
    CHECK(match_uri_list("/health?probe=1", "/metrics, /health , /_debugbar/*"));
    CHECK(match_uri_list("/_debugbar/open#top", "/metrics, /_debugbar/*"));
    CHECK(!match_uri_list("/api/posts", "/metrics, /health"));

    // 3. Header env key, query param, and cookie extraction
    CHECK(header_name_to_env_key("X-Inspector-Profile") == "HTTP_X_INSPECTOR_PROFILE");
    CHECK(header_name_to_env_key("HTTP_X_CUSTOM") == "HTTP_X_CUSTOM");
    CHECK(extract_query_param("/api/orders?a=1&_inspector=tok%2B1&b=2#frag", "_inspector") ==
          "tok+1");
    CHECK(extract_query_param("foo=1&_prof", "_prof") == "1");
    CHECK(extract_cookie_value("sid=abc; insp_key=\"sec=123\"; theme=dark", "insp_key") ==
          "sec=123");
    CHECK(extract_cookie_value("sid=abc", "insp_key").empty());

    // 4. Auto mode resolution & head/tail trigger evaluation
    {
        TriggerConfig cfg{};
        CHECK(resolve_effective_trigger_mode(cfg) == TriggerMode::Always);
        const auto h = evaluate_head_trigger(cfg, "/api/home", "", "", "", 0);
        CHECK(h.should_record && h.force_emit && h.head_reasons == 0);
        const auto t = evaluate_tail_trigger(cfg, h, false, 1'000'000, 1024, false, false);
        CHECK(t.should_emit && t.trigger_reasons == 0);
    }
    {
        // Token-only auto -> OnDemand (skips normal traffic, captures authorized header/query/cookie)
        TriggerConfig cfg{};
        cfg.token = "topsecret";
        cfg.query_param = "_prof";
        cfg.cookie_name = "prof_ck";
        cfg.exclude_uris = "/health";
        CHECK(resolve_effective_trigger_mode(cfg) == TriggerMode::OnDemand);

        const auto h_miss = evaluate_head_trigger(cfg, "/api/posts", "", "", "", 0);
        CHECK(!h_miss.should_record && !h_miss.force_emit);

        const auto h_bad = evaluate_head_trigger(cfg, "/api/posts", "wrong", "", "", 0);
        CHECK(!h_bad.should_record);

        const auto h_hdr = evaluate_head_trigger(cfg, "/health", "topsecret", "", "", 0);
        CHECK(h_hdr.should_record && h_hdr.force_emit && h_hdr.head_triggered);
        CHECK(h_hdr.head_reasons == static_cast<uint32_t>(TriggerReason::Manual));

        const auto h_qry = evaluate_head_trigger(cfg, "/api/posts", "", "topsecret", "", 0);
        CHECK(h_qry.should_record && h_qry.head_triggered);

        const auto h_ck = evaluate_head_trigger(cfg, "/api/posts", "", "", "topsecret", 0);
        CHECK(h_ck.should_record && h_ck.head_triggered);
    }
    {
        // Tail rules auto -> Conditional (records non-excluded, emits only on threshold/error/N+1/manual)
        TriggerConfig cfg{};
        cfg.slow_ms = 200;
        cfg.memory_mb = 64;
        cfg.on_error = true;
        cfg.on_n_plus_one = true;
        cfg.exclude_uris = "/health,/metrics";
        CHECK(resolve_effective_trigger_mode(cfg) == TriggerMode::Conditional);

        const auto h_excl = evaluate_head_trigger(cfg, "/health", "", "", "", 0);
        CHECK(!h_excl.should_record && h_excl.excluded_by_uri);

        const auto h_ok = evaluate_head_trigger(cfg, "/api/orders", "", "", "", 0);
        CHECK(h_ok.should_record && !h_ok.force_emit);

        // Fast clean request -> suppressed!
        const auto t_fast =
            evaluate_tail_trigger(cfg, h_ok, false, 10'000'000ULL, 4ULL * 1024 * 1024, false, false);
        CHECK(!t_fast.should_emit && t_fast.trigger_reasons == 0);

        // Slow + error + N+1 + memory -> emits with all 4 reasons combined!
        const auto t_all = evaluate_tail_trigger(
            cfg, h_ok, false, 250'000'000ULL, 70ULL * 1024 * 1024, true, true);
        CHECK(t_all.should_emit);
        CHECK((t_all.trigger_reasons & static_cast<uint32_t>(TriggerReason::Slow)) != 0);
        CHECK((t_all.trigger_reasons & static_cast<uint32_t>(TriggerReason::Memory)) != 0);
        CHECK((t_all.trigger_reasons & static_cast<uint32_t>(TriggerReason::Error)) != 0);
        CHECK((t_all.trigger_reasons & static_cast<uint32_t>(TriggerReason::NPlusOne)) != 0);
        CHECK(format_trigger_reasons(t_all.trigger_reasons) == "slow, error, memory, n_plus_one");

        // Programmatic inspector_trigger() -> forces emit with Manual
        const auto t_man =
            evaluate_tail_trigger(cfg, h_ok, true, 5'000'000ULL, 1024, false, false);
        CHECK(t_man.should_emit);
        CHECK(t_man.trigger_reasons == static_cast<uint32_t>(TriggerReason::Manual));
    }
    {
        // Head sampling rate check
        TriggerConfig cfg{};
        cfg.sample_rate_set = true;
        cfg.sample_rate = 0.25;
        int hits = 0;
        for (uint64_t i = 0; i < 1000; ++i) {
            const uint64_t r = i * (UINT64_MAX / 1000ULL);
            const auto h = evaluate_head_trigger(cfg, "/api/x", "", "", "", r);
            if (h.should_record) {
                CHECK(h.sampled);
                CHECK(h.head_reasons == static_cast<uint32_t>(TriggerReason::Sampled));
                ++hits;
            }
        }
        CHECK(hits >= 245 && hits <= 255);
    }

    // 5. Runtime integration (suppress fast trace, emit N+1/manual trace) + .itrace v7 codec & v6 compat
    {
        const std::string dir = "/tmp/inspector_ck23_core_" + std::to_string(::getpid());
        ::mkdir(dir.c_str(), 0755);

        Runtime rt;
        CHECK(rt.init(128));

        TriggerConfig cfg{};
        cfg.on_n_plus_one = true;
        cfg.on_error = true;

        // Request 1: clean -> suppressed (no .itrace file written)
        CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, cfg, "/clean", "", "", ""));
        RequestMeta meta1{};
        meta1.method = "GET";
        meta1.uri = "/clean";
        meta1.trace_dir = dir;
        rt.on_request_end(meta1);
        CHECK(rt.last_trace_path().empty());
        CHECK(rt.stats().suppressed_count == 1);

        // Request 2: N+1 SQL + manual trigger -> written as .itrace v7 with trigger_flags
        CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, cfg, "/n1", "", "", ""));
        CHECK(rt.trigger_manual());
        for (int i = 0; i < 4; ++i) {
            const uintptr_t qf = 0x500 + static_cast<uintptr_t>(i);
            rt.on_pdo_query_begin(qf, QueryOp::Execute, "SELECT * FROM t WHERE id = ?", 0, "/a.php", 10, "f");
            rt.on_pdo_query_end(qf, false);
        }
        RequestMeta meta2{};
        meta2.method = "GET";
        meta2.uri = "/n1";
        meta2.trace_dir = dir;
        rt.on_request_end(meta2);
        CHECK(!rt.last_trace_path().empty());

        TraceData dec;
        CHECK(read_trace_file(rt.last_trace_path(), dec));
        CHECK(dec.header.version == kTraceFormatVersion);
        CHECK((dec.trigger_flags & static_cast<uint32_t>(TriggerReason::Manual)) != 0);
        CHECK((dec.trigger_flags & static_cast<uint32_t>(TriggerReason::NPlusOne)) != 0);

        // Downgrade v8 -> v6 (strip trailing 40B TraceContextRecordHeader + 4B trigger_flags)
        std::vector<uint8_t> v6_bytes;
        CHECK(serialize_trace(dec.header, dec.method, dec.uri, rt.symbols(), rt.buffer().view(),
                              v6_bytes, dec.queries, dec.http_requests, dec.memory_samples,
                              dec.errors, dec.redis_commands, dec.trigger_flags));
        CHECK(v6_bytes.size() >= sizeof(TraceHeader) + 44);
        v6_bytes.resize(v6_bytes.size() - 44);
        TraceHeader h6{};
        std::memcpy(&h6, v6_bytes.data(), sizeof(h6));
        h6.version = kTraceFormatVersionV6;
        std::memcpy(v6_bytes.data(), &h6, sizeof(h6));
        TraceData dec_v6;
        CHECK(deserialize_trace(v6_bytes, dec_v6));
        CHECK(dec_v6.header.version == kTraceFormatVersionV6);
        CHECK(dec_v6.trigger_flags == 0);

        ::unlink(rt.last_trace_path().c_str());

        // 6. Regression A: URI trigger_query redaction (start/middle/end, repeated, percent-encoded,
        //    fragment, and '?' inside other param values) + end-to-end Runtime URI redaction
        CHECK(redact_uri_query_param("/api?_prof=sec", "_prof") == "/api");
        CHECK(redact_uri_query_param("/api?_prof=sec&a=1", "_prof") == "/api?a=1");
        CHECK(redact_uri_query_param("/api?a=1&_prof=sec&b=2", "_prof") == "/api?a=1&b=2");
        CHECK(redact_uri_query_param("/api?a=1&_prof=sec", "_prof") == "/api?a=1");
        CHECK(redact_uri_query_param("/api?a=1&%5Fprof=s1&_prof=s2&b=2#top", "_prof") ==
              "/api?a=1&b=2#top");
        CHECK(redact_uri_query_param("/return?_prof=sec&next=/home?tab=1", "_prof") ==
              "/return?next=/home?tab=1");
        CHECK(redact_uri_query_param("/api?_prof#frag", "_prof") == "/api#frag");
        CHECK(redact_uri_query_param("/api?a=1&b=2", "_prof") == "/api?a=1&b=2");

        // Regression E: raw query extraction preserves '?' inside other param values + encoded keys
        CHECK(extract_query_param_from_raw("prof=1&next=/home?tab=1", "prof") == "1");
        CHECK(extract_query_param_from_raw("%5Fprof=tok&next=/a?b=2", "_prof") == "tok");
        CHECK(extract_query_param_from_uri("/return?prof=1&next=/home?tab=1", "prof") == "1");
        CHECK(extract_query_param_from_uri("/prof", "prof").empty());

        // Regression F: URI glob handles literal '*' inside path
        CHECK(match_uri_glob("/assets/*all", "/assets/*"));
        CHECK(match_uri_glob("/assets/*a*b", "/assets/*b"));
        CHECK(match_uri_list("/assets/*all?v=1", "/assets/*"));

        // Regression B: explicit Conditional with no tail rules records so inspector_trigger() works
        {
            TriggerConfig cond_cfg{};
            cond_cfg.mode = TriggerMode::Conditional;
            cond_cfg.query_param = "_prof";
            cond_cfg.token = "tok123";
            const auto h_cond = evaluate_head_trigger(cond_cfg, "/cond", "", "", "", 0);
            CHECK(h_cond.should_record && !h_cond.force_emit);

            // Without calling inspector_trigger(), clean conditional request is suppressed.
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, cond_cfg, "/cond", "", "", ""));
            RequestMeta mc1{};
            mc1.method = "GET";
            mc1.uri = "/cond?_prof=tok123&keep=1";
            mc1.trace_dir = dir;
            rt.on_request_end(mc1);
            CHECK(rt.last_trace_path().empty());

            // Calling inspector_trigger() emits trace AND redacts _prof from stored URI.
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, cond_cfg, "/cond", "", "", ""));
            CHECK(rt.trigger_manual());
            rt.on_request_end(mc1);
            CHECK(!rt.last_trace_path().empty());
            TraceData dec_cond;
            CHECK(read_trace_file(rt.last_trace_path(), dec_cond));
            CHECK(dec_cond.uri == "/cond?keep=1");
            CHECK(dec_cond.trigger_flags == static_cast<uint32_t>(TriggerReason::Manual));
            ::unlink(rt.last_trace_path().c_str());
        }

        // Regression C: trigger_on_error accuracy beyond buffer caps (no false positive on >1024
        // suppressed warnings; no false negative on 4097th SQL/HTTP/Redis error).
        {
            TriggerConfig err_cfg{};
            err_cfg.on_error = true;

            // C1: 1025 suppressed PHP warnings must NOT trigger error
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, err_cfg, "/supp", "", "", ""));
            for (size_t i = 0; i < Runtime::kMaxErrorsPerRequest + 1; ++i) {
                (void)rt.on_error(ErrorKind::PhpError, ErrorSeverity::Warning,
                                  static_cast<uint8_t>(ErrorFlags::Suppressed), 2, "E_WARNING",
                                  "suppressed", "/a.php", 1, "/a.php", 1, "f", "");
            }
            RequestMeta me{};
            me.method = "GET";
            me.uri = "/supp";
            me.trace_dir = dir;
            rt.on_request_end(me);
            CHECK(rt.last_trace_path().empty());
            CHECK(rt.stats().trigger_reasons == 0);

            // C2: 4097th SQL error (dropped at cap) MUST trigger error
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, err_cfg, "/sqlcap", "", "", ""));
            for (size_t i = 0; i < Runtime::kMaxQueriesPerRequest; ++i) {
                const uintptr_t qf = 0x1000 + i;
                rt.on_pdo_query_begin(qf, QueryOp::Query, "SELECT 1", 0, "/a.php", 1, "f");
                rt.on_pdo_query_end(qf, false);
            }
            rt.on_pdo_query_begin(0x9999, QueryOp::Query, "SELECT bad", 0, "/a.php", 2, "f");
            rt.on_pdo_query_end(0x9999, true);
            rt.on_request_end(me);
            CHECK(!rt.last_trace_path().empty());
            CHECK((rt.stats().trigger_reasons & static_cast<uint32_t>(TriggerReason::Error)) != 0);
            ::unlink(rt.last_trace_path().c_str());

            // C3: 4097th HTTP 500 (dropped at cap) MUST trigger error
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, err_cfg, "/httpcap", "", "", ""));
            HttpExecResult ok_http{};
            ok_http.method = "GET";
            ok_http.raw_url = "https://api.test/ok";
            ok_http.status_code = 200;
            for (size_t i = 0; i < Runtime::kMaxHttpRequestsPerRequest; ++i) {
                const uintptr_t hf = 0x2000 + i;
                rt.on_curl_exec_begin(hf, 1, "/a.php", 1, "f");
                rt.on_curl_exec_end(hf, ok_http);
            }
            HttpExecResult err_http = ok_http;
            err_http.status_code = 500;
            rt.on_curl_exec_begin(0x8888, 1, "/a.php", 2, "f");
            rt.on_curl_exec_end(0x8888, err_http);
            rt.on_request_end(me);
            CHECK(!rt.last_trace_path().empty());
            CHECK((rt.stats().trigger_reasons & static_cast<uint32_t>(TriggerReason::Error)) != 0);
            ::unlink(rt.last_trace_path().c_str());

            // C4: 4097th Redis error (dropped at cap) MUST trigger error
            CHECK(rt.on_request_begin_triggered(true, Mode::AlwaysOn, 0, err_cfg, "/rediscap", "", "", ""));
            for (size_t i = 0; i < Runtime::kMaxRedisCommandsPerRequest; ++i) {
                const uintptr_t rf = 0x3000 + i;
                rt.on_redis_begin(rf, RedisClient::PhpRedis, "GET", "k:1", 1, 1, 0, "127.0.0.1:6379",
                                  "/a.php", 1, "f");
                rt.on_redis_end(rf, static_cast<uint8_t>(RedisFlags::Hit));
            }
            rt.on_redis_begin(0x7777, RedisClient::PhpRedis, "GET", "k:err", 1, 1, 0, "127.0.0.1:6379",
                              "/a.php", 2, "f");
            rt.on_redis_end(0x7777, static_cast<uint8_t>(RedisFlags::Error));
            rt.on_request_end(me);
            CHECK(!rt.last_trace_path().empty());
            CHECK((rt.stats().trigger_reasons & static_cast<uint32_t>(TriggerReason::Error)) != 0);
            ::unlink(rt.last_trace_path().c_str());
        }

        ::rmdir(dir.c_str());
        rt.shutdown();
    }
}

void test_distributed_tracing_w3c_and_v8_codec() {
    using namespace inspector;

    // 1. Strict W3C traceparent parsing (Level 1)
    {
        ParsedTraceparent tp{};
        CHECK(parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", tp));
        CHECK(tp.version == 0);
        CHECK(format_trace_id(tp.trace_id_hi, tp.trace_id_lo) == "4bf92f3577b34da6a3ce929d0e0e4736");
        CHECK(format_span_id(tp.parent_span_id) == "00f067aa0ba902b7");
        CHECK(tp.trace_flags == 0x01);
        CHECK(format_traceparent(tp.trace_id_hi, tp.trace_id_lo, tp.parent_span_id, tp.trace_flags) ==
              "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01");

        // Leading/trailing HTTP OWS allowed
        CHECK(parse_traceparent(" \t00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-00\t ", tp));
        CHECK(tp.trace_flags == 0x00);

        // Future version (01..fe) with trailing extension allowed
        CHECK(parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", tp));
        CHECK(tp.version == 1);

        // Invalid cases strictly rejected
        CHECK(!parse_traceparent("ff-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01", tp));
        CHECK(!parse_traceparent("00-00000000000000000000000000000000-00f067aa0ba902b7-01", tp));
        CHECK(!parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-0000000000000000-01", tp));
        CHECK(!parse_traceparent("00-4BF92F3577B34DA6A3CE929D0E0E4736-00f067aa0ba902b7-01", tp));
        CHECK(!parse_traceparent("00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01-extra", tp));
        CHECK(!parse_traceparent("01-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01extra", tp));
        CHECK(!parse_traceparent("not-a-traceparent", tp));
    }

    // 2. Service name sanitization (UTF-8 multi-byte boundary) & host propagation allowlist
    {
        CHECK(sanitize_service_name("  api-gateway\r\n ") == "api-gateway");
        // E: multi-byte UTF-8 endings must NOT be chopped when they fit within max_len
        CHECK(sanitize_service_name("d\xE1\xBB\x8B" "ch-v\xE1\xBB\xA5") == "d\xE1\xBB\x8B" "ch-v\xE1\xBB\xA5");
        const std::string utf8_2b_128 = std::string(126, 'a') + "\xC3\xA9";          // 128B exact
        const std::string utf8_3b_128 = std::string(125, 'a') + "\xE1\xBB\xA5";      // 128B exact
        const std::string utf8_4b_128 = std::string(124, 'a') + "\xF0\x9F\x9A\x80";  // 128B exact
        const std::string utf8_3b_129 = std::string(126, 'a') + "\xE1\xBB\xA5";      // 129B -> trim to 126B
        CHECK(sanitize_service_name(utf8_2b_128) == utf8_2b_128);
        CHECK(sanitize_service_name(utf8_3b_128) == utf8_3b_128);
        CHECK(sanitize_service_name(utf8_4b_128) == utf8_4b_128);
        CHECK(sanitize_service_name(utf8_3b_129) == std::string(126, 'a'));
        CHECK(is_http_or_https_url("https://api.internal:8443/v1/pay"));
        CHECK(is_http_or_https_url("HTTP://127.0.0.1:8080/ok"));
        CHECK(!is_http_or_https_url("file:///etc/passwd"));
        CHECK(!is_http_or_https_url("ftp://files.internal/a"));

        CHECK(match_propagate_host("http://127.0.0.1:8080/a", ""));
        CHECK(match_propagate_host("https://user:pw@pay.internal:443/x", "*.internal,localhost"));
        CHECK(match_propagate_host("http://[::1]:8080/x", "::1,localhost"));
        CHECK(!match_propagate_host("https://api.stripe.com/v1/charges", "*.internal,localhost"));
        CHECK(!match_propagate_host("file:///etc/passwd", ""));
    }

    // 3. Opt-in trigger_on_traceparent respects trigger_token security when off
    {
        TriggerConfig cfg{};
        cfg.token = "secret";
        cfg.on_traceparent = false;
        const auto h_off = evaluate_head_trigger(cfg, "/api", "", "", "", 0, true);
        CHECK(!h_off.should_record);

        cfg.on_traceparent = true;
        const auto h_on = evaluate_head_trigger(cfg, "/api", "", "", "", 0, true);
        CHECK(h_on.should_record && h_on.force_emit && h_on.head_triggered);
        CHECK((h_on.head_reasons & static_cast<uint32_t>(TriggerReason::Propagated)) != 0);
        CHECK(format_trigger_reasons(h_on.head_reasons) == "propagated");

        // Excluded URIs are still respected for propagated triggers
        cfg.exclude_uris = "/health";
        const auto h_ex = evaluate_head_trigger(cfg, "/health", "", "", "", 0, true);
        CHECK(!h_ex.should_record && !h_ex.head_triggered && h_ex.excluded_by_uri);
    }

    // 4. Runtime trace context inheritance, child_span_id on HTTP, .itrace v8 round-trip, v7 compat
    {
        const std::string dir = "/tmp/inspector_ck24_core_" + std::to_string(::getpid());
        ::mkdir(dir.c_str(), 0755);

        Runtime rt;
        CHECK(rt.init(64));

        TriggerConfig cfg{};
        const std::string incoming =
            "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01";
        CHECK(rt.on_request_begin_triggered(
            true, Mode::AlwaysOn, 0, cfg, "/checkout", "", "", "", true, incoming, "gateway-svc"));
        CHECK(format_trace_id(rt.trace_context().trace_id_hi, rt.trace_context().trace_id_lo) ==
              "4bf92f3577b34da6a3ce929d0e0e4736");
        CHECK(format_span_id(rt.trace_context().parent_span_id) == "00f067aa0ba902b7");
        CHECK(rt.trace_context().span_id != 0);
        CHECK(rt.trace_context().span_id != rt.trace_context().parent_span_id);
        CHECK(rt.trace_context().service_name == "gateway-svc");
        CHECK(rt.current_traceparent().size() == 55);

        const uint64_t child_sid = rt.allocate_child_span_id();
        CHECK(child_sid != 0 && child_sid != rt.trace_context().span_id);

        rt.on_curl_exec_begin(0x9001, 1, "/app/Checkout.php", 42, "charge");
        HttpExecResult hres{};
        hres.method = "POST";
        hres.raw_url = "http://billing.internal/charge";
        hres.status_code = 200;
        hres.child_span_id = child_sid;
        rt.on_curl_exec_end(0x9001, hres);

        RequestMeta meta{};
        meta.method = "POST";
        meta.uri = "/checkout";
        meta.trace_dir = dir;
        rt.on_request_end(meta);
        CHECK(!rt.last_trace_path().empty());

        TraceData dec;
        CHECK(read_trace_file(rt.last_trace_path(), dec));
        CHECK(dec.header.version == kTraceFormatVersion);
        CHECK(format_trace_id(dec.trace_context.trace_id_hi, dec.trace_context.trace_id_lo) ==
              "4bf92f3577b34da6a3ce929d0e0e4736");
        CHECK(format_span_id(dec.trace_context.parent_span_id) == "00f067aa0ba902b7");
        CHECK(dec.trace_context.span_id == rt.trace_context().span_id);
        CHECK(dec.trace_context.service_name == "gateway-svc");
        CHECK(dec.http_requests.size() == 1);
        CHECK(dec.http_requests[0].child_span_id == child_sid);

        // Downgrade v8 -> v7 (strip TraceContext section) decodes cleanly with empty trace_context
        std::vector<uint8_t> v7_bytes;
        CHECK(serialize_trace(dec.header, dec.method, dec.uri, rt.symbols(), rt.buffer().view(),
                              v7_bytes, dec.queries, dec.http_requests, dec.memory_samples,
                              dec.errors, dec.redis_commands, dec.trigger_flags, nullptr));
        const size_t strip_bytes =
            sizeof(TraceContextRecordHeader) + dec.http_requests.size() * sizeof(uint64_t);
        CHECK(v7_bytes.size() >= sizeof(TraceHeader) + strip_bytes);
        v7_bytes.resize(v7_bytes.size() - strip_bytes);
        TraceHeader h7{};
        std::memcpy(&h7, v7_bytes.data(), sizeof(h7));
        h7.version = kTraceFormatVersionV7;
        std::memcpy(v7_bytes.data(), &h7, sizeof(h7));
        TraceData dec_v7;
        CHECK(deserialize_trace(v7_bytes, dec_v7));
        CHECK(dec_v7.header.version == kTraceFormatVersionV7);
        CHECK(!dec_v7.trace_context.has_trace_id());
        CHECK(dec_v7.http_requests.size() == 1 && dec_v7.http_requests[0].child_span_id == 0);

        ::unlink(rt.last_trace_path().c_str());
        ::rmdir(dir.c_str());
        rt.shutdown();
    }
}

void test_ck26_assertion_engine() {
    using namespace inspector;

    // 1. Parser tests: valid expressions, units, aliases, min_delta, invalid syntax
    {
        AssertionRule r;
        std::string err;

        CHECK(parse_assertion_rule("duration <= 250ms", r, err));
        CHECK(r.metric == "duration" && r.op == AssertOp::Le && r.unit == AssertUnit::TimeNs);
        CHECK(r.threshold == 250'000'000.0 && !r.requires_compare && !r.has_min_delta);

        CHECK(parse_assertion_rule("duration < 1.5s", r, err));
        CHECK(r.op == AssertOp::Lt && r.threshold == 1'500'000'000.0);

        CHECK(parse_assertion_rule("sql_time <= 500us", r, err));
        CHECK(r.threshold == 500'000.0);

        CHECK(parse_assertion_rule("http_time <= 100\xC2\xB5s", r, err));
        CHECK(r.metric == "http_wall" && r.threshold == 100'000.0);

        CHECK(parse_assertion_rule("http_time.delta <= 0", r, err));
        CHECK(r.metric == "http_wall.delta" && r.threshold == 0.0 && r.requires_compare);

        CHECK(parse_assertion_rule("peak_memory.delta <= 5MiB", r, err));
        CHECK(r.metric == "peak_memory.delta" && r.unit == AssertUnit::Bytes);
        CHECK(r.threshold == 5.0 * 1024.0 * 1024.0 && r.requires_compare);

        CHECK(parse_assertion_rule("peak_memory <= 64MB", r, err));
        CHECK(r.threshold == 64.0 * 1000.0 * 1000.0);

        CHECK(parse_assertion_rule("net_memory.delta <= -2KiB", r, err));
        CHECK(r.threshold == -2048.0);

        CHECK(parse_assertion_rule("duration.regression_pct <= 10%, min_delta=5ms", r, err));
        CHECK(r.metric == "duration.regression_pct" && r.unit == AssertUnit::Percent);
        CHECK(r.threshold == 10.0 && r.has_min_delta && r.min_delta == 5'000'000.0);

        CHECK(parse_assertion_rule("peak_memory.regression_pct <= 15, min_delta=512KiB", r, err));
        CHECK(r.threshold == 15.0 && r.has_min_delta && r.min_delta == 512.0 * 1024.0);

        CHECK(parse_assertion_rule("new_n_plus_one == 0", r, err));
        CHECK(r.metric == "new_n_plus_one" && r.op == AssertOp::Eq && r.threshold == 0.0);

        CHECK(parse_assertion_rule("redis_hit_rate >= 80%", r, err));
        CHECK(r.op == AssertOp::Ge && r.unit == AssertUnit::Percent && r.threshold == 80.0);

        CHECK(parse_assertion_rule("queries != 0", r, err));
        CHECK(r.op == AssertOp::Ne && r.unit == AssertUnit::Count);

        // Invalid expressions must fail with clear diagnostics
        CHECK(!parse_assertion_rule("", r, err) && !err.empty());
        CHECK(!parse_assertion_rule("unknown_metric <= 10", r, err));
        CHECK(!parse_assertion_rule("duration = 10ms", r, err));        // single '='
        CHECK(!parse_assertion_rule("duration <= 10", r, err));         // missing time unit
        CHECK(!parse_assertion_rule("peak_memory <= 10", r, err));      // missing byte unit
        CHECK(!parse_assertion_rule("duration <= 10MiB", r, err));      // wrong unit class
        CHECK(!parse_assertion_rule("queries <= 10ms", r, err));        // count with unit
        CHECK(!parse_assertion_rule("duration <= NaNms", r, err));      // NaN
        CHECK(!parse_assertion_rule("duration <= 0x10ms", r, err));     // hex float/garbage
        CHECK(!parse_assertion_rule("queries <= 5, min_delta=1ms", r, err));  // min_delta unsupported
        CHECK(!parse_assertion_rule("duration.regression_pct >= 5, min_delta=5ms", r, err));  // non upper-bound
        CHECK(!parse_assertion_rule("duration.regression_pct <= -5, min_delta=5ms", r, err)); // negative threshold
        CHECK(!parse_assertion_rule("duration.regression_pct <= 10, min_delta=-1ms", r, err));
        CHECK(!parse_assertion_rule("duration.regression_pct <= 10, bogus=5ms", r, err));
        CHECK(!parse_assertion_rule("duration <= 10ms,", r, err));
    }

    auto make_rule = [](std::string_view expr) {
        AssertionRule r;
        std::string err;
        CHECK(parse_assertion_rule(expr, r, err));
        return r;
    };

    // Helper to synthesize a clean trace with optional SQL/HTTP/Redis/errors/memory
    auto make_base_trace = [](uint64_t duration_ns, uint64_t peak_mem, int64_t net_mem,
                              bool with_mem, uint32_t ver = kTraceFormatVersion) {
        TraceData tr;
        tr.header.version = ver;
        tr.header.duration_ns = duration_ns;
        tr.header.peak_memory_bytes = peak_mem;
        if (with_mem) {
            tr.header.flags |= static_cast<uint8_t>(TraceFlags::HasMemory);
        }
        tr.method = "GET";
        tr.uri = "/orders";
        tr.symbols.push_back(Symbol{1, 10, 0, "handleOrders", "/app/Orders.php"});

        Event e0{};
        e0.timestamp_ns = 0;
        e0.type = EventType::RequestBegin;
        Event e1{};
        e1.timestamp_ns = 1'000;
        e1.type = EventType::FuncBegin;
        e1.symbol_id = 1;
        Event e2{};
        e2.timestamp_ns = duration_ns - 1'000;
        e2.type = EventType::FuncEnd;
        e2.symbol_id = 1;
        Event e3{};
        e3.timestamp_ns = duration_ns;
        e3.type = EventType::RequestEnd;
        tr.events = {e0, e1, e2, e3};
        tr.header.event_count = static_cast<uint32_t>(tr.events.size());
        if (with_mem) {
            const int64_t base_m = 4 * 1024 * 1024;
            tr.memory_samples = {base_m, base_m, base_m + net_mem, base_m + net_mem};
        }
        return tr;
    };

    // 2. Single-trace evaluation: PASS, FAIL, INCONCLUSIVE (memory off, legacy v1, compare-only)
    {
        TraceData tr = make_base_trace(120'000'000, 12 * 1024 * 1024, 0, false);
        // Add 2 queries (1 error) + 1 Redis hit + 1 miss -> 50% hit rate
        QueryRecord q1{};
        q1.start_ns = 10'000;
        q1.duration_ns = 5'000'000;
        q1.sql = "SELECT * FROM orders WHERE id = 1";
        q1.origin_file = "/app/Orders.php";
        q1.origin_line = 20;
        QueryRecord q2 = q1;
        q2.start_ns = 6'000'000;
        q2.duration_ns = 2'000'000;
        q2.flags = static_cast<uint8_t>(QueryFlags::Error);
        tr.queries = {q1, q2};

        RedisRecord r1{};
        r1.start_ns = 9'000'000;
        r1.duration_ns = 500'000;
        r1.command = "GET";
        r1.key_pattern = "order:?";
        r1.flags = static_cast<uint8_t>(RedisFlags::Read) | static_cast<uint8_t>(RedisFlags::Hit);
        RedisRecord r2 = r1;
        r2.start_ns = 10'000'000;
        r2.flags = static_cast<uint8_t>(RedisFlags::Read) | static_cast<uint8_t>(RedisFlags::Miss);
        tr.redis_commands = {r1, r2};

        const AnalysisResult an = analyze_trace(tr);
        const DiagnosisResult dg = diagnose_trace(tr, an);

        std::vector<AssertionRule> rules = {
            make_rule("duration <= 200ms"),
            make_rule("queries <= 5"),
            make_rule("sql_errors == 0"),           // FAIL (1 error)
            make_rule("redis_hit_rate >= 50%"),     // PASS (50%)
            make_rule("net_memory <= 1MiB"),        // INCONCLUSIVE (memory disabled)
            make_rule("duration.regression_pct <= 10"),  // INCONCLUSIVE (requires --compare)
        };

        const AssertionReport rep = evaluate_assertions_single(tr, an, dg, rules, "sample.itrace");
        CHECK(!rep.is_compare);
        CHECK(rep.passed == 3);
        CHECK(rep.failed == 1);
        CHECK(rep.inconclusive == 2);
        CHECK(rep.overall_status() == AssertionStatus::Fail);
        CHECK(rep.exit_code(false) == 1);
        CHECK(rep.exit_code(true) == 1);  // FAIL always wins over allow_inconclusive
        CHECK(rep.results[2].status == AssertionStatus::Fail);
        CHECK(rep.results[4].status == AssertionStatus::Inconclusive);
        CHECK(rep.results[5].status == AssertionStatus::Inconclusive);

        // Legacy v1 trace -> SQL/HTTP/Redis/error metrics are INCONCLUSIVE
        TraceData v1 = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false, kTraceFormatVersionV1);
        const AnalysisResult v1_an = analyze_trace(v1);
        const DiagnosisResult v1_dg = diagnose_trace(v1, v1_an);
        const AssertionReport v1_rep = evaluate_assertions_single(
            v1, v1_an, v1_dg, {make_rule("queries == 0"), make_rule("http_errors == 0"),
                               make_rule("redis_commands == 0"), make_rule("errors == 0")}, "v1.itrace");
        CHECK(v1_rep.passed == 0 && v1_rep.failed == 0 && v1_rep.inconclusive == 4);
        CHECK(v1_rep.overall_status() == AssertionStatus::Inconclusive);
        CHECK(v1_rep.exit_code(false) == 2);
        CHECK(v1_rep.exit_code(true) == 0);
    }

    // 3. Compare mode: duration.regression_pct + min_delta, new_n_plus_one, new_sql_errors
    //    (including fixed error at site A + new error at site B => delta_query_errors=0 but new_sql_errors=1!)
    {
        TraceData base = make_base_trace(10'000'000, 8 * 1024 * 1024, 1 * 1024 * 1024, true);
        QueryRecord err_a{};
        err_a.start_ns = 1'000'000;
        err_a.duration_ns = 500'000;
        err_a.sql = "SELECT * FROM legacy_a";
        err_a.origin_file = "/app/A.php";
        err_a.origin_line = 12;
        err_a.flags = static_cast<uint8_t>(QueryFlags::Error);
        base.queries.push_back(err_a);

        // Target: +2ms (+20% on 10ms base), +8MiB peak, +2MiB net, fixed err_a, added err_b + 5x N+1
        TraceData target = make_base_trace(12'000'000, 16 * 1024 * 1024, 3 * 1024 * 1024, true);
        QueryRecord err_b{};
        err_b.start_ns = 1'000'000;
        err_b.duration_ns = 400'000;
        err_b.sql = "SELECT * FROM broken_b";
        err_b.origin_file = "/app/B.php";
        err_b.origin_line = 34;
        err_b.flags = static_cast<uint8_t>(QueryFlags::Error);
        target.queries.push_back(err_b);

        for (int i = 0; i < 5; ++i) {
            QueryRecord n1{};
            n1.start_ns = static_cast<uint64_t>(2'000'000 + i * 200'000);
            n1.duration_ns = 150'000;
            n1.sql = "SELECT * FROM items WHERE order_id = " + std::to_string(i + 1);
            n1.origin_file = "/app/Orders.php";
            n1.origin_line = 55;
            target.queries.push_back(n1);
        }

        const AnalysisResult base_an = analyze_trace(base);
        const AnalysisResult target_an = analyze_trace(target);
        const DiagnosisResult target_dg = diagnose_trace(target, target_an);
        const CompareResult cmp = compare_traces(base, base_an, target, target_an);
        CHECK(cmp.delta_query_errors == 0);  // net 0 (-1 + 1)

        std::vector<AssertionRule> rules = {
            make_rule("duration.regression_pct <= 10"),                  // FAIL (+20%)
            make_rule("duration.regression_pct <= 10, min_delta=5ms"),   // PASS (delta=+2ms < 5ms)
            make_rule("new_n_plus_one == 0"),                            // FAIL (1)
            make_rule("sql_errors.delta <= 0"),                          // PASS (net 0)
            make_rule("new_sql_errors == 0"),                            // FAIL (1 at site B!)
            make_rule("peak_memory.delta <= 5MiB"),                      // FAIL (+8 MiB)
            make_rule("net_memory.delta <= 3MiB"),                       // PASS (+2 MiB)
        };

        const AssertionReport rep = evaluate_assertions_compare(
            base, base_an, target, target_an, target_dg, cmp, rules, "base.itrace", "target.itrace");
        CHECK(rep.is_compare);
        CHECK(rep.passed == 3);
        CHECK(rep.failed == 4);
        CHECK(rep.inconclusive == 0);
        CHECK(rep.results[0].status == AssertionStatus::Fail);
        CHECK(rep.results[1].status == AssertionStatus::Pass);
        CHECK(rep.results[1].reason.find("min_delta") != std::string::npos);
        CHECK(rep.results[2].status == AssertionStatus::Fail && rep.results[2].actual == 1.0);
        CHECK(rep.results[3].status == AssertionStatus::Pass);
        CHECK(rep.results[4].status == AssertionStatus::Fail && rep.results[4].actual == 1.0);
        CHECK(rep.results[5].status == AssertionStatus::Fail);
        CHECK(rep.results[6].status == AssertionStatus::Pass);

        // Text, Markdown, and JSON formatting checks
        const std::string text = format_assertion_report_text(rep);
        CHECK(text.find("Performance Regression Report") != std::string::npos);
        CHECK(text.find("3 passed, 4 failed") != std::string::npos);

        const std::string md = format_assertion_report_markdown(rep);
        CHECK(md.find("## Performance Regression Report") != std::string::npos);
        CHECK(md.find("| **FAIL** |") != std::string::npos);
        CHECK(md.find("| **PASS** |") != std::string::npos);

        const std::string js = assertion_report_to_json(rep, true);
        CHECK(js.find("\"mode\": \"compare\"") != std::string::npos);
        CHECK(js.find("\"status\": \"fail\"") != std::string::npos);
        CHECK(js.find("\"failed\": 4") != std::string::npos);
        CHECK(js.find("\"metric\": \"new_sql_errors\"") != std::string::npos);
    }

    // 4. Truncation semantics:
    //    - Target-truncated with 0 observed violations => INCONCLUSIVE (cannot prove PASS)
    //    - Target-truncated with 1 observed violation on upper bound => confirmed FAIL
    //    - Base-truncated with 1 observed new_n_plus_one => INCONCLUSIVE (base may have dropped it!)
    {
        TraceData base_clean = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        TraceData target_trunc_0 = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        target_trunc_0.header.flags |= static_cast<uint8_t>(TraceFlags::QueriesTruncated);

        const AnalysisResult b_an = analyze_trace(base_clean);
        const AnalysisResult t0_an = analyze_trace(target_trunc_0);
        const DiagnosisResult t0_dg = diagnose_trace(target_trunc_0, t0_an);
        const CompareResult cmp0 = compare_traces(base_clean, b_an, target_trunc_0, t0_an);

        const AssertionReport rep_incon = evaluate_assertions_compare(
            base_clean, b_an, target_trunc_0, t0_an, t0_dg, cmp0,
            {make_rule("new_n_plus_one == 0"), make_rule("queries.delta <= 5")}, "b", "t0");
        CHECK(rep_incon.inconclusive == 2 && rep_incon.failed == 0 && rep_incon.passed == 0);
        CHECK(rep_incon.exit_code(false) == 2);
        CHECK(rep_incon.exit_code(true) == 0);

        // Now target is truncated AND already has a confirmed N+1 -> FAIL (not hidden by INCONCLUSIVE)
        TraceData target_trunc_n1 = target_trunc_0;
        for (int i = 0; i < 4; ++i) {
            QueryRecord q{};
            q.start_ns = static_cast<uint64_t>(1'000'000 + i * 100'000);
            q.duration_ns = 50'000;
            q.sql = "SELECT * FROM users WHERE id = " + std::to_string(i);
            q.origin_file = "/app/U.php";
            q.origin_line = 9;
            target_trunc_n1.queries.push_back(q);
        }
        const AnalysisResult tn1_an = analyze_trace(target_trunc_n1);
        const DiagnosisResult tn1_dg = diagnose_trace(target_trunc_n1, tn1_an);
        const CompareResult cmp_n1 = compare_traces(base_clean, b_an, target_trunc_n1, tn1_an);

        const AssertionReport rep_fail = evaluate_assertions_compare(
            base_clean, b_an, target_trunc_n1, tn1_an, tn1_dg, cmp_n1,
            {make_rule("new_n_plus_one == 0")}, "b", "tn1");
        CHECK(rep_fail.failed == 1 && rep_fail.inconclusive == 0);
        CHECK(rep_fail.exit_code(false) == 1);

        // Now BASE is truncated, target is complete with N+1 -> INCONCLUSIVE (base could have had same N+1)
        TraceData base_trunc = base_clean;
        base_trunc.header.flags |= static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        TraceData target_complete_n1 = target_trunc_n1;
        target_complete_n1.header.flags &= ~static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        const AnalysisResult bt_an = analyze_trace(base_trunc);
        const AnalysisResult tcn1_an = analyze_trace(target_complete_n1);
        const DiagnosisResult tcn1_dg = diagnose_trace(target_complete_n1, tcn1_an);
        const CompareResult cmp_bt = compare_traces(base_trunc, bt_an, target_complete_n1, tcn1_an);

        const AssertionReport rep_bt = evaluate_assertions_compare(
            base_trunc, bt_an, target_complete_n1, tcn1_an, tcn1_dg, cmp_bt,
            {make_rule("new_n_plus_one == 0")}, "bt", "tcn1");
        CHECK(rep_bt.inconclusive == 1 && rep_bt.failed == 0);
        CHECK(rep_bt.exit_code(false) == 2);
    }

    // 5. Follow-up regression coverage (A-I):
    //    A: observer_only -> INCONCLUSIVE on hook-backed metrics, PASS on duration/peak_memory
    //    B: peak_memory_bytes == 0 (USE_ZEND_ALLOC=0) -> INCONCLUSIVE on peak_memory/delta/pct
    //    C: PHP fatal errors (E_USER_ERROR) counted in uncaught_errors/new_uncaught_errors without double-counting exceptions
    //    D: active vs @-suppressed errors in errors.delta and new_errors
    //    E: confirmed FAIL under target-only truncation for queries == 1, queries.delta <= 5, new_http_repeated, new_redis_n_plus_one, new_errors
    //    F: calls / calls.delta stay valid when only SQL/HTTP/Redis/Errors truncated
    //    G: exact rational unit conversion (1.068s == 1068ms == 1068000000ns, min_delta=1.068s)
    //    H: JSON round-trip precision for tiny non-zero regression_pct (0.000001%, 0.0001%)
    //    I: reject double signs (+-1, -+1, ++1, --1)
    {
        // I: double signs rejected
        AssertionRule r_bad;
        std::string err_bad;
        CHECK(!parse_assertion_rule("queries >= +-1", r_bad, err_bad));
        CHECK(!parse_assertion_rule("queries >= -+1", r_bad, err_bad));
        CHECK(!parse_assertion_rule("queries >= ++1", r_bad, err_bad));
        CHECK(!parse_assertion_rule("queries >= --1", r_bad, err_bad));

        // A: observer_only
        TraceData base_ok = make_base_trace(100'000'000, 8 * 1024 * 1024, 0, false);
        TraceData obs = make_base_trace(100'000'000, 8 * 1024 * 1024, 0, false);
        obs.header.mode = static_cast<uint8_t>(Mode::ObserverOnly);
        const AnalysisResult obs_an = analyze_trace(obs);
        const DiagnosisResult obs_dg = diagnose_trace(obs, obs_an);
        const AssertionReport obs_rep = evaluate_assertions_single(
            obs, obs_an, obs_dg,
            {make_rule("duration <= 200ms"), make_rule("peak_memory <= 16MiB"),
             make_rule("calls == 0"), make_rule("queries == 0"), make_rule("errors == 0"),
             make_rule("critical_insights == 0")},
            "obs.itrace");
        CHECK(obs_rep.passed == 2 && obs_rep.failed == 0 && obs_rep.inconclusive == 4);

        const AnalysisResult bok_an = analyze_trace(base_ok);
        const CompareResult cmp_obs = compare_traces(base_ok, bok_an, obs, obs_an);
        const AssertionReport cmp_obs_rep = evaluate_assertions_compare(
            base_ok, bok_an, obs, obs_an, obs_dg, cmp_obs,
            {make_rule("new_n_plus_one == 0"), make_rule("new_errors == 0")}, "base", "obs");
        CHECK(cmp_obs_rep.inconclusive == 2 && cmp_obs_rep.failed == 0);

        // B: USE_ZEND_ALLOC=0 -> peak_memory_bytes == 0
        TraceData nomm = make_base_trace(100'000'000, 0, 0, false);
        const AnalysisResult nomm_an = analyze_trace(nomm);
        const DiagnosisResult nomm_dg = diagnose_trace(nomm, nomm_an);
        const AssertionReport nomm_rep = evaluate_assertions_single(
            nomm, nomm_an, nomm_dg, {make_rule("peak_memory <= 1MiB")}, "nomm.itrace");
        CHECK(nomm_rep.inconclusive == 1 && nomm_rep.exit_code(false) == 2);
        const CompareResult cmp_nomm = compare_traces(base_ok, bok_an, nomm, nomm_an);
        const AssertionReport cmp_nomm_rep = evaluate_assertions_compare(
            base_ok, bok_an, nomm, nomm_an, nomm_dg, cmp_nomm,
            {make_rule("peak_memory.delta <= 0"), make_rule("peak_memory.regression_pct <= 0")},
            "base", "nomm");
        CHECK(cmp_nomm_rep.inconclusive == 2 && cmp_nomm_rep.failed == 0);

        // C: PHP fatal error vs uncaught exception (both count as 1, never 2)
        TraceData fatal_tr = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        ErrorRecord fe{};
        fe.timestamp_ns = 1'000;
        fe.kind = ErrorKind::PhpError;
        fe.severity = ErrorSeverity::Fatal;
        fe.type_name = "E_USER_ERROR";
        fe.message = "boom";
        fe.file = "/app/F.php";
        fe.line = 10;
        fatal_tr.errors.push_back(fe);
        const AnalysisResult f_an = analyze_trace(fatal_tr);
        const DiagnosisResult f_dg = diagnose_trace(fatal_tr, f_an);
        const CompareResult cmp_f = compare_traces(base_ok, bok_an, fatal_tr, f_an);
        const AssertionReport f_rep = evaluate_assertions_compare(
            base_ok, bok_an, fatal_tr, f_an, f_dg, cmp_f,
            {make_rule("uncaught_errors == 0"), make_rule("new_uncaught_errors == 0")},
            "base", "fatal");
        CHECK(f_rep.failed == 2 && f_rep.results[0].actual == 1.0 && f_rep.results[1].actual == 1.0);

        TraceData exc_tr = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        ErrorRecord ex{};
        ex.timestamp_ns = 1'000;
        ex.kind = ErrorKind::Exception;
        ex.severity = ErrorSeverity::Fatal;
        ex.flags = static_cast<uint8_t>(ErrorFlags::Uncaught);
        ex.type_name = "RuntimeException";
        ex.message = "uncaught";
        ex.file = "/app/E.php";
        ex.line = 12;
        exc_tr.errors.push_back(ex);
        const AnalysisResult ex_an = analyze_trace(exc_tr);
        const DiagnosisResult ex_dg = diagnose_trace(exc_tr, ex_an);
        const CompareResult cmp_ex = compare_traces(base_ok, bok_an, exc_tr, ex_an);
        const AssertionReport ex_rep = evaluate_assertions_compare(
            base_ok, bok_an, exc_tr, ex_an, ex_dg, cmp_ex,
            {make_rule("uncaught_errors == 1"), make_rule("new_uncaught_errors == 1")},
            "base", "exc");
        CHECK(ex_rep.passed == 2 && ex_rep.failed == 0);

        // D: suppressed vs active errors
        TraceData silent_tr = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        ErrorRecord sw{};
        sw.timestamp_ns = 1'000;
        sw.kind = ErrorKind::PhpError;
        sw.severity = ErrorSeverity::Warning;
        sw.flags = static_cast<uint8_t>(ErrorFlags::Suppressed);
        sw.type_name = "E_USER_WARNING";
        sw.message = "muted";
        sw.file = "/app/W.php";
        sw.line = 5;
        silent_tr.errors.push_back(sw);

        TraceData warn_tr = silent_tr;
        warn_tr.errors[0].flags = 0;  // Remove @ suppression at same file/line

        const AnalysisResult sil_an = analyze_trace(silent_tr);
        const DiagnosisResult sil_dg = diagnose_trace(silent_tr, sil_an);
        const AnalysisResult wrn_an = analyze_trace(warn_tr);
        const DiagnosisResult wrn_dg = diagnose_trace(warn_tr, wrn_an);

        const CompareResult cmp_b_sil = compare_traces(base_ok, bok_an, silent_tr, sil_an);
        const AssertionReport r_bs = evaluate_assertions_compare(
            base_ok, bok_an, silent_tr, sil_an, sil_dg, cmp_b_sil,
            {make_rule("errors.delta == 0"), make_rule("new_errors == 0")}, "base", "silent");
        CHECK(r_bs.passed == 2);

        const CompareResult cmp_sil_wrn = compare_traces(silent_tr, sil_an, warn_tr, wrn_an);
        const AssertionReport r_sw = evaluate_assertions_compare(
            silent_tr, sil_an, warn_tr, wrn_an, wrn_dg, cmp_sil_wrn,
            {make_rule("errors.delta == 1"), make_rule("new_errors == 1")}, "silent", "warn");
        CHECK(r_sw.passed == 2);

        const CompareResult cmp_wrn_sil = compare_traces(warn_tr, wrn_an, silent_tr, sil_an);
        const AssertionReport r_ws = evaluate_assertions_compare(
            warn_tr, wrn_an, silent_tr, sil_an, sil_dg, cmp_wrn_sil,
            {make_rule("errors.delta == -1"), make_rule("new_errors == 0")}, "warn", "silent");
        CHECK(r_ws.passed == 2);

        // E + F: target truncated with confirmed violations + calls unaffected by SQL/HTTP truncation
        TraceData sql_tr = make_base_trace(50'000'000, 8 * 1024 * 1024, 0, false);
        sql_tr.header.flags |= static_cast<uint8_t>(TraceFlags::QueriesTruncated);
        for (int i = 0; i < 10; ++i) {
            QueryRecord q{};
            q.start_ns = static_cast<uint64_t>(1000 + i * 100);
            q.duration_ns = 50;
            q.sql = "SELECT * FROM t WHERE id = " + std::to_string(i);
            q.origin_file = "/app/Q.php";
            q.origin_line = 7;
            sql_tr.queries.push_back(q);
        }
        const AnalysisResult sq_an = analyze_trace(sql_tr);
        const DiagnosisResult sq_dg = diagnose_trace(sql_tr, sq_an);
        const CompareResult cmp_sq = compare_traces(base_ok, bok_an, sql_tr, sq_an);
        const AssertionReport r_ef = evaluate_assertions_compare(
            base_ok, bok_an, sql_tr, sq_an, sq_dg, cmp_sq,
            {make_rule("calls == 1"), make_rule("calls.delta == 0"),
             make_rule("queries == 1"), make_rule("queries.delta <= 5")},
            "base", "sql");
        CHECK(r_ef.results[0].status == AssertionStatus::Pass);  // F
        CHECK(r_ef.results[1].status == AssertionStatus::Pass);  // F
        CHECK(r_ef.results[2].status == AssertionStatus::Fail);  // E (10 > 1)
        CHECK(r_ef.results[3].status == AssertionStatus::Fail);  // E (10 > 5)

        // G: Exact 1.068s == 1068ms == 1068000000ns and min_delta=1.068s
        TraceData exact_tr = make_base_trace(1'068'000'000, 8 * 1024 * 1024, 0, false);
        const AnalysisResult ex_t_an = analyze_trace(exact_tr);
        const DiagnosisResult ex_t_dg = diagnose_trace(exact_tr, ex_t_an);
        const AssertionReport r_g1 = evaluate_assertions_single(
            exact_tr, ex_t_an, ex_t_dg,
            {make_rule("duration < 1.068s"), make_rule("duration == 1.068s"),
             make_rule("duration < 1068ms"), make_rule("duration == 1068ms")},
            "exact");
        CHECK(r_g1.results[0].status == AssertionStatus::Fail);
        CHECK(r_g1.results[1].status == AssertionStatus::Pass);
        CHECK(r_g1.results[2].status == AssertionStatus::Fail);
        CHECK(r_g1.results[3].status == AssertionStatus::Pass);

        TraceData d1_tr = make_base_trace(100'000'000, 8 * 1024 * 1024, 0, false);
        TraceData guard_tr = make_base_trace(1'168'000'000, 8 * 1024 * 1024, 0, false);
        const AnalysisResult d1_an = analyze_trace(d1_tr);
        const AnalysisResult g_an = analyze_trace(guard_tr);
        const DiagnosisResult g_dg = diagnose_trace(guard_tr, g_an);
        const CompareResult cmp_g = compare_traces(d1_tr, d1_an, guard_tr, g_an);
        const AssertionReport r_g2 = evaluate_assertions_compare(
            d1_tr, d1_an, guard_tr, g_an, g_dg, cmp_g,
            {make_rule("duration.regression_pct <= 0%, min_delta=1.068s"),
             make_rule("duration.regression_pct <= 0%, min_delta=1068ms")},
            "d1", "guard");
        CHECK(r_g2.results[0].status == AssertionStatus::Fail);
        CHECK(r_g2.results[1].status == AssertionStatus::Fail);

        // H: JSON precision for tiny non-zero regression_pct (100_000_000 -> 100_000_001 = 1e-6%)
        TraceData d2_tr = make_base_trace(100'000'001, 8 * 1024 * 1024, 0, false);
        const AnalysisResult d2_an = analyze_trace(d2_tr);
        const DiagnosisResult d2_dg = diagnose_trace(d2_tr, d2_an);
        const CompareResult cmp_h = compare_traces(d1_tr, d1_an, d2_tr, d2_an);
        const AssertionReport r_h = evaluate_assertions_compare(
            d1_tr, d1_an, d2_tr, d2_an, d2_dg, cmp_h,
            {make_rule("duration.regression_pct <= 0%"),
             make_rule("duration.regression_pct <= 0.0001%")},
            "d1", "d2");
        CHECK(r_h.results[0].status == AssertionStatus::Fail);
        CHECK(r_h.results[1].status == AssertionStatus::Pass);
        const std::string h_json = assertion_report_to_json(r_h, false);
        CHECK(h_json.find("\"actual\":0,") == std::string::npos);
        CHECK(h_json.find("\"threshold\":0.0001,") != std::string::npos ||
              h_json.find("\"threshold\":1e-04,") != std::string::npos);
        CHECK(r_h.results[1].rule.threshold_display == "0.0001%");
        CHECK(r_h.results[0].actual_display == "+0.000001%");
    }
}

}  // namespace

int main() {
    test_event_layout();
    test_event_buffer_capacity_and_drop();
    test_symbol_table_intern_grow_and_reset();
    test_runtime_lifecycle_and_calls();
    test_incomplete_on_frame_mismatch();
    test_fpm_fork_pid_refresh();
    test_monotonic_clock();
    test_trace_codec_roundtrip_and_corruption();
    test_analyzer_recursion_fibers_and_truncation();
    test_fiber_slot_reuse();
    test_sql_fingerprint_and_analysis();
    test_trace_v2_queries_and_v1_compat();
    test_compare_traces();
    test_pdo_prepare_error_and_buffer_overflow_incomplete();
    test_http_sanitize_analyze_v3_and_compare();
    test_memory_side_buffer_capture();
    test_trace_v4_memory_codec_and_compat();
    test_memory_analyzer_and_compare();
    test_mysqli_driver_flags_ops_v4_and_compare();
    test_diagnosis_engine_ck18_1();
    test_diagnosis_json_serialization();
    test_compare_insights_ck18_4();
    test_error_v5_codec_analyzer_diagnosis_and_compare();
    test_redis_v6_codec_analyzer_diagnosis_and_compare();
    test_trigger_policy_and_v7_codec();
    test_distributed_tracing_w3c_and_v8_codec();
    test_ck26_assertion_engine();
    std::puts("inspector_core_test: all tests passed");
    return 0;
}
