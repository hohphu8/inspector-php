#include <cinttypes>
#include <cstdio>
#include <string_view>

#include "inspector/event.hpp"
#include "inspector/trace_format.hpp"

namespace {

const char* event_type_str(inspector::EventType type) noexcept {
    switch (type) {
        case inspector::EventType::RequestBegin:
            return "REQ_BEGIN";
        case inspector::EventType::RequestEnd:
            return "REQ_END";
        case inspector::EventType::FuncBegin:
            return "BEGIN";
        case inspector::EventType::FuncEnd:
            return "END";
        case inspector::EventType::Exception:
            return "EXCEPTION";
        case inspector::EventType::Query:
            return "QUERY";
        case inspector::EventType::HttpRequest:
            return "HTTP";
    }
    return "UNKNOWN";
}

const char* mode_str(uint8_t mode) noexcept {
    return (mode == 1) ? "deep" : "always_on";
}

const inspector::Symbol* find_symbol(const inspector::TraceData& data, uint32_t id) noexcept {
    if (id == 0 || id > data.symbols.size()) {
        return nullptr;
    }
    if (data.symbols[id - 1].id == id) {
        return &data.symbols[id - 1];
    }
    for (const auto& sym : data.symbols) {
        if (sym.id == id) {
            return &sym;
        }
    }
    return nullptr;
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        std::fprintf(stderr, "Usage: %s <trace.itrace> [--events]\n", argv[0]);
        return 1;
    }

    const std::string_view path = argv[1];
    bool print_events = false;
    for (int i = 2; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--events") {
            print_events = true;
        }
    }

    inspector::TraceData data;
    if (!inspector::read_trace_file(path, data)) {
        std::fprintf(stderr, "Failed to read trace file: %s\n", argv[1]);
        return 1;
    }

    const double duration_ms = static_cast<double>(data.header.duration_ns) / 1'000'000.0;
    const double peak_mib = static_cast<double>(data.header.peak_memory_bytes) / (1024.0 * 1024.0);

    std::printf("Trace v%u (%s)\n", data.header.version, mode_str(data.header.mode));
    std::printf("Request:  %s %s\n", data.method.c_str(), data.uri.c_str());
    std::printf("PID:      %" PRIu32 "\n", data.header.pid);
    std::printf("Duration: %.3f ms (%" PRIu64 " ns)\n", duration_ms, data.header.duration_ns);
    std::printf("Peak mem: %.2f MiB (%" PRIu64 " bytes)\n", peak_mib, data.header.peak_memory_bytes);
    std::printf("Symbols:  %" PRIu32 "\n", data.header.symbol_count);
    std::printf("Events:   %" PRIu32 " (dropped: %" PRIu64 ")\n",
                data.header.event_count,
                data.header.dropped_events);

    if (print_events) {
        std::printf("\n%-12s %-10s %-6s %-6s %s\n", "TIME(us)", "EVENT", "DEPTH", "FLAGS", "SYMBOL");
        for (const inspector::Event& ev : data.events) {
            const inspector::Symbol* sym = find_symbol(data, ev.symbol_id);
            const char* name = (sym != nullptr) ? sym->name.c_str() : "-";
            const double ts_us = static_cast<double>(ev.timestamp_ns) / 1'000.0;
            std::printf("%-12.2f %-10s %-6u 0x%02x   %s\n",
                        ts_us,
                        event_type_str(ev.type),
                        static_cast<unsigned>(ev.depth),
                        static_cast<unsigned>(ev.flags),
                        name);
        }
    }

    return 0;
}
