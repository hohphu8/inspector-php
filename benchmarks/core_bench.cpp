#include <cinttypes>
#include <cstdio>
#include <string>
#include <vector>

#include "inspector/clock.hpp"
#include "inspector/event_buffer.hpp"
#include "inspector/runtime.hpp"
#include "inspector/symbol_table.hpp"
#include "inspector/trace_format.hpp"

namespace {

volatile uint64_t g_sink = 0;

void bench_symbol_lookup() {
    inspector::SymbolTable table;
    table.reserve(2048);

    constexpr size_t kSymbols = 512;
    std::vector<uintptr_t> keys;
    keys.reserve(kSymbols);
    for (size_t i = 0; i < kSymbols; ++i) {
        const uintptr_t k = 0x100000 + i * 64;
        keys.push_back(k);
        table.intern(k, "App\\Service", "fn_" + std::to_string(i), "/app/Service.php", 10, 0);
    }

    constexpr size_t kIters = 2'000'000;
    const uint64_t t0 = inspector::monotonic_now_ns();
    uint64_t acc = 0;
    for (size_t i = 0; i < kIters; ++i) {
        acc += table.lookup(keys[i & (kSymbols - 1)]);
    }
    const uint64_t dt = inspector::monotonic_now_ns() - t0;
    g_sink = acc;

    std::printf("SymbolTable::lookup (512 syms, 2M ops): %.2f ns/op\n",
                static_cast<double>(dt) / static_cast<double>(kIters));
}

void bench_event_buffer_push() {
    constexpr size_t kCap = 100'000;
    const inspector::Event ev{12345, 7, 2, inspector::EventType::FuncBegin, 0};
    constexpr size_t kRounds = 50;
    const double total_ops = static_cast<double>(kCap) * static_cast<double>(kRounds);

    {
        inspector::EventBuffer buf;
        buf.allocate(kCap, false);
        const uint64_t t0 = inspector::monotonic_now_ns();
        for (size_t r = 0; r < kRounds; ++r) {
            buf.reset();
            for (size_t i = 0; i < kCap; ++i) {
                buf.push(ev);
            }
        }
        const uint64_t dt = inspector::monotonic_now_ns() - t0;
        g_sink = buf.size();
        std::printf("EventBuffer::push [mem=off] (5M ev):    %.2f ns/event\n",
                    static_cast<double>(dt) / total_ops);
    }

    {
        inspector::EventBuffer buf;
        buf.allocate(kCap, true);
        const uint64_t t0 = inspector::monotonic_now_ns();
        for (size_t r = 0; r < kRounds; ++r) {
            buf.reset();
            for (size_t i = 0; i < kCap; ++i) {
                buf.push_with_memory(ev, static_cast<int64_t>(1'048'576 + i * 64));
            }
        }
        const uint64_t dt = inspector::monotonic_now_ns() - t0;
        g_sink = buf.memory_view().size();
        std::printf("EventBuffer::push [mem=on ] (5M ev):    %.2f ns/event\n",
                    static_cast<double>(dt) / total_ops);
    }
}

void bench_runtime_begin_end_pair() {
    constexpr uint32_t kCalls = 200'000;
    for (const bool mem_on : {false, true}) {
        inspector::Runtime rt;
        rt.init(kCalls * 2 + 16, mem_on);
        rt.on_request_begin(true, inspector::Mode::AlwaysOn, 1'048'576);
        const uint32_t sym = rt.intern_symbol(0x1000, "App", "work", "/app/a.php", 1, 0);

        const uint64_t t0 = inspector::monotonic_now_ns();
        if (mem_on) {
            for (uint32_t i = 0; i < kCalls; ++i) {
                rt.on_func_begin(0xAAA0, sym, 0, 1'048'576 + static_cast<int64_t>(i));
                rt.on_func_end(0xAAA0, 0, 1'048'576 + static_cast<int64_t>(i) + 64);
            }
        } else {
            for (uint32_t i = 0; i < kCalls; ++i) {
                rt.on_func_begin(0xAAA0, sym, 0);
                rt.on_func_end(0xAAA0, 0);
            }
        }
        const uint64_t dt = inspector::monotonic_now_ns() - t0;
        rt.on_request_end();
        g_sink = rt.stats().event_count;

        std::printf("Runtime begin+end [mem=%-3s] (200k):     %.2f ns/call (%.2f ns/event)\n",
                    mem_on ? "on" : "off",
                    static_cast<double>(dt) / static_cast<double>(kCalls),
                    static_cast<double>(dt) / static_cast<double>(kCalls * 2));
        rt.shutdown();
    }
}

void bench_fiber_churn() {
    const uint32_t counts[] = {1000, 2000, 4000, 8000, 16000};
    inspector::Runtime rt;
    rt.init(65536);

    for (const uint32_t n : counts) {
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uintptr_t main_ctx = 0x1000;
        const uint64_t t0 = inspector::monotonic_now_ns();
        for (uint32_t i = 0; i < n; ++i) {
            const uintptr_t child = 0x20000 + static_cast<uintptr_t>(i) * 64;
            rt.on_fiber_switch(main_ctx, child);
            rt.on_fiber_switch(child, main_ctx);
            rt.on_fiber_destroy(child);
        }
        const uint64_t dt = inspector::monotonic_now_ns() - t0;
        const size_t slots = rt.fiber_slot_count();
        rt.on_request_end();

        std::printf("Fiber churn (%5u fibers, slots=%zu):    %.3f ms\n",
                    n,
                    slots,
                    static_cast<double>(dt) / 1'000'000.0);
    }

    rt.shutdown();
}

void bench_trace_codec() {
    constexpr uint32_t kCalls = 20'000;
    inspector::Runtime rt;
    rt.init(kCalls * 2 + 16);
    rt.on_request_begin(true, inspector::Mode::Deep);

    std::vector<uint32_t> syms;
    syms.reserve(256);
    for (uint32_t i = 0; i < 256; ++i) {
        syms.push_back(rt.intern_symbol(
            0x10000 + i * 32, "App\\Controller", "action_" + std::to_string(i), "/app/Ctrl.php", i, 0));
    }
    for (uint32_t i = 0; i < kCalls; ++i) {
        const uint32_t sym = syms[i & 255];
        rt.on_func_begin(0xBBB0, sym, 0);
        rt.on_func_end(0xBBB0, 0);
    }
    rt.on_request_end();

    inspector::TraceHeader hdr{};
    hdr.mode = 1;
    hdr.pid = 100;
    hdr.duration_ns = rt.stats().last_request_duration_ns;
    hdr.peak_memory_bytes = 24 * 1024 * 1024;

    std::vector<uint8_t> encoded;
    constexpr int kRounds = 20;
    const uint64_t t0 = inspector::monotonic_now_ns();
    for (int r = 0; r < kRounds; ++r) {
        inspector::serialize_trace(hdr, "GET", "/practice/123", rt.symbols(), rt.buffer().view(), encoded);
    }
    const uint64_t enc_dt = inspector::monotonic_now_ns() - t0;

    inspector::TraceData decoded;
    const uint64_t t1 = inspector::monotonic_now_ns();
    for (int r = 0; r < kRounds; ++r) {
        inspector::deserialize_trace(encoded, decoded);
    }
    const uint64_t dec_dt = inspector::monotonic_now_ns() - t1;
    g_sink = decoded.events.size();

    const double mib = static_cast<double>(encoded.size()) / (1024.0 * 1024.0);
    const double enc_ms = (static_cast<double>(enc_dt) / kRounds) / 1'000'000.0;
    const double dec_ms = (static_cast<double>(dec_dt) / kRounds) / 1'000'000.0;

    std::printf("Codec (40k events, %.2f MiB):            encode=%.3f ms (%.0f MiB/s), decode=%.3f ms (%.0f MiB/s)\n",
                mib,
                enc_ms,
                mib / (enc_ms / 1000.0),
                dec_ms,
                mib / (dec_ms / 1000.0));
    rt.shutdown();
}

}  // namespace

int main() {
    std::printf("=== inspector-php C++ core microbenchmarks ===\n");
    bench_symbol_lookup();
    bench_event_buffer_push();
    bench_runtime_begin_end_pair();
    bench_fiber_churn();
    bench_trace_codec();
    return 0;
}
