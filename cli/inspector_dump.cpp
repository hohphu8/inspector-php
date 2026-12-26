#include <algorithm>
#include <cinttypes>
#include <cstdio>
#include <limits>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/assert_engine.hpp"
#include "inspector/compare.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/event.hpp"
#include "inspector/json.hpp"
#include "inspector/trace_format.hpp"
#include "inspector/trigger.hpp"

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
        case inspector::EventType::FiberSwitch:
            return "FIBER_SW";
    }
    return "UNKNOWN";
}

const char* mode_str(uint8_t mode) noexcept {
    return (mode == 1) ? "deep" : "always_on";
}

uint64_t abs_i64(int64_t v) noexcept {
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(v < 0 ? -v : v);
}

std::string format_signed_bytes(int64_t bytes) {
    if (bytes == 0) {
        return "0B";
    }
    const char sign = (bytes < 0) ? '-' : '+';
    const double mag = static_cast<double>(abs_i64(bytes));
    char buf[48];
    if (mag >= 1024.0 * 1024.0 * 1024.0) {
        std::snprintf(buf, sizeof(buf), "%c%.2fGB", sign, mag / (1024.0 * 1024.0 * 1024.0));
    } else if (mag >= 1024.0 * 1024.0) {
        std::snprintf(buf, sizeof(buf), "%c%.2fMB", sign, mag / (1024.0 * 1024.0));
    } else if (mag >= 1024.0) {
        std::snprintf(buf, sizeof(buf), "%c%.1fKB", sign, mag / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%c%" PRIu64 "B", sign, abs_i64(bytes));
    }
    return std::string(buf);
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

void print_summary(const inspector::TraceData& data, const inspector::AnalysisResult& analysis) {
    const double duration_ms = static_cast<double>(data.header.duration_ns) / 1'000'000.0;
    const double peak_mib = static_cast<double>(data.header.peak_memory_bytes) / (1024.0 * 1024.0);

    std::printf("Trace v%u (%s)\n", data.header.version, mode_str(data.header.mode));
    std::printf("Request:  %s %s\n", data.method.c_str(), data.uri.c_str());
    std::printf("PID:      %" PRIu32 "\n", data.header.pid);
    std::printf("Duration: %.3f ms (%" PRIu64 " ns)\n", duration_ms, data.header.duration_ns);
    std::printf("Peak mem: %.2f MiB (%" PRIu64 " bytes)\n", peak_mib, data.header.peak_memory_bytes);
    if (analysis.has_total_net_memory) {
        const std::string net_str = format_signed_bytes(analysis.total_net_memory_bytes);
        std::printf("Net mem:  %s (%+" PRId64 " bytes, observer delta)\n",
                    net_str.c_str(),
                    analysis.total_net_memory_bytes);
    } else if (analysis.has_memory) {
        std::printf("Net mem:  partial (missing RequestEnd; per-span deltas observed)\n");
    } else {
        std::printf("Net mem:  N/A (memory capture disabled)\n");
    }
    std::printf("Symbols:  %" PRIu32 "\n", data.header.symbol_count);
    std::printf("Calls:    %" PRIu64 " (events: %" PRIu32 ", dropped: %" PRIu64 ")\n",
                analysis.total_calls,
                data.header.event_count,
                data.header.dropped_events);
    std::printf("Status:   %s (balanced=%s, unclosed=%" PRIu32 ", mismatched=%" PRIu32
                ", fiber_switches=%" PRIu32 ")\n",
                analysis.incomplete ? "incomplete" : "complete",
                analysis.balanced ? "yes" : "no",
                analysis.unclosed_frames,
                analysis.mismatched_ends,
                analysis.fiber_switches);
    if (analysis.query_analysis.total_queries > 0) {
        const double sql_ms =
            static_cast<double>(analysis.query_analysis.total_query_ns) / 1'000'000.0;
        std::printf("SQL:      %" PRIu64 " queries (%.3f ms, duplicates=%" PRIu64
                    ", n+1_groups=%" PRIu32 ")\n",
                    analysis.query_analysis.total_queries,
                    sql_ms,
                    analysis.query_analysis.duplicate_queries,
                    analysis.query_analysis.n_plus_one_groups);
    }
    if (analysis.http_analysis.total_requests > 0) {
        const double http_ms =
            static_cast<double>(analysis.http_analysis.total_http_ns) / 1'000'000.0;
        const double http_wall_ms =
            static_cast<double>(analysis.http_analysis.http_wall_ns) / 1'000'000.0;
        std::printf("HTTP:     %" PRIu64 " requests (wall=%.3f ms, sum=%.3f ms, async=%" PRIu64
                    ", max_conc=%" PRIu32 ", errors=%" PRIu64 ", repeated=%" PRIu32
                    ", up=%" PRIu64 "B, down=%" PRIu64 "B)\n",
                    analysis.http_analysis.total_requests,
                    http_wall_ms,
                    http_ms,
                    analysis.http_analysis.async_requests,
                    analysis.http_analysis.max_concurrency,
                    analysis.http_analysis.error_count,
                    analysis.http_analysis.repeated_groups,
                    analysis.http_analysis.total_upload_bytes,
                    analysis.http_analysis.total_download_bytes);
    }
    if (analysis.error_analysis.total_errors > 0) {
        const auto& ea = analysis.error_analysis;
        std::printf("Errors:   %" PRIu64 " total (exceptions=%" PRIu64 ", uncaught=%" PRIu64
                    ", php_errors=%" PRIu64 ", warnings=%" PRIu64 ", deprecations=%" PRIu64
                    ", suppressed=%" PRIu64 ")\n",
                    ea.total_errors,
                    ea.exception_count,
                    ea.uncaught_count,
                    ea.php_error_count,
                    ea.warning_count,
                    ea.deprecation_count,
                    ea.suppressed_count);
    }
    if (analysis.redis_analysis.total_commands > 0) {
        const auto& ra = analysis.redis_analysis;
        std::printf("Redis:    %" PRIu64 " cmds (%.3f ms, errors=%" PRIu64 ", repeated=%" PRIu32
                    ", hits=%" PRIu64 ", misses=%" PRIu64,
                    ra.total_commands,
                    static_cast<double>(ra.total_redis_ns) / 1'000'000.0,
                    ra.error_count,
                    ra.repeated_groups,
                    ra.hit_count,
                    ra.miss_count);
        if (ra.hit_rate_pct >= 0.0) {
            std::printf(", hit_rate=%.1f%%", ra.hit_rate_pct);
        }
        std::printf(")\n");
    }
    if (data.trigger_flags != 0) {
        const std::string reasons = inspector::format_trigger_reasons(data.trigger_flags);
        std::printf("Trigger:  %s\n", reasons.c_str());
    }
    if (data.trace_context.has_trace_id()) {
        const std::string tid = inspector::format_trace_id(data.trace_context.trace_id_hi,
                                                           data.trace_context.trace_id_lo);
        const std::string sid = inspector::format_span_id(data.trace_context.span_id);
        const std::string psid = inspector::format_span_id(data.trace_context.parent_span_id);
        std::printf("Trace ID: %s (span=%s, parent=%s%s%s)\n",
                    tid.c_str(),
                    sid.empty() ? "-" : sid.c_str(),
                    psid.empty() ? "root" : psid.c_str(),
                    data.trace_context.service_name.empty() ? "" : ", service=",
                    data.trace_context.service_name.c_str());
    }
}

void print_errors(const inspector::TraceData& data, const inspector::AnalysisResult& analysis) {
    if (data.header.version > 0 && data.header.version < inspector::kTraceFormatVersionV5) {
        std::printf("\nErrors: unavailable (trace v%u; error capture requires .itrace v%u+)\n",
                    static_cast<unsigned>(data.header.version),
                    static_cast<unsigned>(inspector::kTraceFormatVersionV5));
        return;
    }
    const auto& ea = analysis.error_analysis;
    std::printf("\nError Groups (total=%" PRIu64 ", exceptions=%" PRIu64 ", uncaught=%" PRIu64
                ", php_errors=%" PRIu64 ", warnings=%" PRIu64 ", deprecations=%" PRIu64
                ", suppressed=%" PRIu64 "):\n",
                ea.total_errors,
                ea.exception_count,
                ea.uncaught_count,
                ea.php_error_count,
                ea.warning_count,
                ea.deprecation_count,
                ea.suppressed_count);
    for (const auto& g : ea.groups) {
        const std::string& eff_file = !g.origin_file.empty() ? g.origin_file : g.file;
        const uint32_t eff_line = !g.origin_file.empty() ? g.origin_line : g.line;
        std::printf("  [x%" PRIu64 "  %-11s%s%s%s] %s",
                    g.count,
                    inspector::error_severity_str(g.severity),
                    g.uncaught_count > 0 ? "  UNCAUGHT" : "",
                    g.is_repeated ? "  REPEATED" : "",
                    g.suppressed_count == g.count ? "  SUPPRESSED" : "",
                    g.type_name.c_str());
        if (!g.sample_message.empty()) {
            std::printf(": %s", g.sample_message.c_str());
        }
        std::printf("\n");
        if (!eff_file.empty()) {
            std::printf("    origin: %s:%" PRIu32, eff_file.c_str(), eff_line);
            if (!g.origin_func.empty()) {
                std::printf(" (%s)", g.origin_func.c_str());
            }
            std::printf("\n");
        }
    }
    if (!data.errors.empty()) {
        std::printf("\nError Timeline:\n");
        std::printf("%-10s %-11s %-10s %-24s %s\n", "TIME(ms)", "SEVERITY", "KIND", "TYPE", "MESSAGE");
        for (const auto& e : data.errors) {
            const bool uncaught =
                (e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0;
            const bool suppressed =
                (e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0;
            std::printf("%-10.3f %-11s %-10s %-24s %s%s%s\n",
                        static_cast<double>(e.timestamp_ns) / 1'000'000.0,
                        inspector::error_severity_str(e.severity),
                        inspector::error_kind_str(e.kind),
                        e.type_name.c_str(),
                        e.message.c_str(),
                        uncaught ? " [UNCAUGHT]" : "",
                        suppressed ? " [suppressed]" : "");
        }
    }
}

void print_http(const inspector::TraceData& data, const inspector::AnalysisResult& analysis) {
    const auto& ha = analysis.http_analysis;
    std::printf("\nHTTP Groups (total=%" PRIu64 ", async=%" PRIu64 ", wall=%.3fms, sum=%.3fms"
                ", max_conc=%" PRIu32 ", errors=%" PRIu64 ", repeated=%" PRIu32 "):\n",
                ha.total_requests,
                ha.async_requests,
                static_cast<double>(ha.http_wall_ns) / 1'000'000.0,
                static_cast<double>(ha.total_http_ns) / 1'000'000.0,
                ha.max_concurrency,
                ha.error_count,
                ha.repeated_groups);
    for (const auto& g : ha.groups) {
        const double total_ms = static_cast<double>(g.total_ns) / 1'000'000.0;
        std::printf("  [x%" PRIu64 "  %.3fms%s%s] %s %s%s\n",
                    g.count,
                    total_ms,
                    g.is_repeated ? "  REPEATED" : "",
                    g.error_count > 0 ? "  ERR" : "",
                    g.method.c_str(),
                    g.host.c_str(),
                    g.endpoint.c_str());
        if (!g.origin_file.empty()) {
            std::printf("    origin: %s:%" PRIu32 " (%s)\n",
                        g.origin_file.c_str(),
                        g.origin_line,
                        g.origin_func.c_str());
        }
    }
    if (!data.http_requests.empty()) {
        std::printf("\nHTTP Timeline:\n");
        std::printf("%-10s %-10s %-6s %-6s %-6s %-8s %s\n",
                    "START(ms)",
                    "DUR(ms)",
                    "MODE",
                    "CODE",
                    "METHOD",
                    "TTFB(ms)",
                    "TARGET");
        for (const auto& h : data.http_requests) {
            const bool is_async =
                (h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0;
            const std::string csid = inspector::format_span_id(h.child_span_id);
            std::printf("%-10.3f %-10.3f %-6s %-6u %-6s %-8.3f %s%s%s%s\n",
                        static_cast<double>(h.start_ns) / 1'000'000.0,
                        static_cast<double>(h.duration_ns) / 1'000'000.0,
                        is_async ? "async" : "sync",
                        static_cast<unsigned>(h.status_code),
                        h.method.c_str(),
                        static_cast<double>(h.ttfb_ns) / 1'000'000.0,
                        h.host.c_str(),
                        h.path.c_str(),
                        csid.empty() ? "" : "  span=",
                        csid.c_str());
        }
    }
}

void print_queries(const inspector::TraceData& data, const inspector::AnalysisResult& analysis) {
    const auto& qa = analysis.query_analysis;
    std::printf("\nSQL Groups (total=%" PRIu64 ", duplicates=%" PRIu64 ", n+1=%" PRIu32 "):\n",
                qa.total_queries,
                qa.duplicate_queries,
                qa.n_plus_one_groups);
    for (const auto& g : qa.groups) {
        const double total_ms = static_cast<double>(g.total_ns) / 1'000'000.0;
        const char* drv = inspector::query_group_driver_str(g.has_pdo, g.has_mysqli);
        std::printf("  [x%" PRIu64 "  %.3fms  %s%s%s] %s\n",
                    g.count,
                    total_ms,
                    drv,
                    g.is_n_plus_one ? "  N+1" : "",
                    g.is_duplicate ? "  DUP" : "",
                    g.fingerprint.c_str());
        if (!g.origin_file.empty()) {
            std::printf("    origin: %s:%" PRIu32 " (%s)\n",
                        g.origin_file.c_str(),
                        g.origin_line,
                        g.origin_func.c_str());
        }
    }
    if (!data.queries.empty()) {
        std::printf("\nSQL Timeline:\n");
        std::printf("%-10s %-10s %-7s %-14s %s\n", "START(ms)", "DUR(ms)", "DRIVER", "OP", "SQL");
        for (const auto& q : data.queries) {
            std::printf("%-10.3f %-10.3f %-7s %-14s %s\n",
                        static_cast<double>(q.start_ns) / 1'000'000.0,
                        static_cast<double>(q.duration_ns) / 1'000'000.0,
                        inspector::query_driver_str(q.flags),
                        inspector::query_op_str(q.op),
                        q.sql.c_str());
        }
    }
}

void print_hotspots(const inspector::TraceData& data,
                    const inspector::AnalysisResult& analysis,
                    size_t limit,
                    bool sort_mem = false) {
    const double total_ns =
        (data.header.duration_ns > 0) ? static_cast<double>(data.header.duration_ns) : 1.0;

    std::vector<const inspector::FunctionSummary*> rows;
    rows.reserve(analysis.hotspots.size());
    for (const auto& hs : analysis.hotspots) {
        rows.push_back(&hs);
    }
    if (sort_mem && analysis.has_memory) {
        std::sort(rows.begin(),
                  rows.end(),
                  [](const inspector::FunctionSummary* a, const inspector::FunctionSummary* b) {
                      const uint64_t sa = abs_i64(a->self_memory_bytes);
                      const uint64_t sb = abs_i64(b->self_memory_bytes);
                      if (sa != sb) return sa > sb;
                      const uint64_t na = abs_i64(a->net_memory_bytes);
                      const uint64_t nb = abs_i64(b->net_memory_bytes);
                      if (na != nb) return na > nb;
                      if (a->observed_self_ns != b->observed_self_ns) {
                          return a->observed_self_ns > b->observed_self_ns;
                      }
                      return a->symbol_id < b->symbol_id;
                  });
    }

    std::printf("\n%-8s %-6s %-11s %-11s %-11s %-11s %-12s %-7s %-11s %-11s %s\n",
                "CALLS",
                "REC",
                "WALL(ms)",
                "ACTIVE(ms)",
                "SUSP(ms)",
                "UNOBS(ms)",
                "OBS_SELF(ms)",
                "SELF%",
                "NET_MEM",
                "SELF_MEM",
                "SYMBOL");

    const size_t count = (limit == 0) ? rows.size() : std::min(limit, rows.size());

    for (size_t i = 0; i < count; ++i) {
        const inspector::FunctionSummary& hs = *rows[i];
        const inspector::Symbol* sym = find_symbol(data, hs.symbol_id);
        const char* name = (sym != nullptr) ? sym->name.c_str() : "<unknown>";

        const double wall_ms = static_cast<double>(hs.wall_ns) / 1'000'000.0;
        const double active_ms = static_cast<double>(hs.active_ns) / 1'000'000.0;
        const double susp_ms = static_cast<double>(hs.suspended_ns) / 1'000'000.0;
        const double unobs_ms = static_cast<double>(hs.unobserved_ns) / 1'000'000.0;
        const double self_ms = static_cast<double>(hs.observed_self_ns) / 1'000'000.0;
        const double self_pct = (static_cast<double>(hs.observed_self_ns) * 100.0) / total_ns;
        const std::string net_mem_s =
            analysis.has_memory ? format_signed_bytes(hs.net_memory_bytes) : std::string("N/A");
        const std::string self_mem_s =
            analysis.has_memory ? format_signed_bytes(hs.self_memory_bytes) : std::string("N/A");

        std::printf("%-8" PRIu64 " %-6" PRIu64
                    " %-11.3f %-11.3f %-11.3f %-11.3f %-12.3f %-6.1f%% %-11s %-11s %s%s\n",
                    hs.call_count,
                    hs.recursive_calls,
                    wall_ms,
                    active_ms,
                    susp_ms,
                    unobs_ms,
                    self_ms,
                    self_pct,
                    net_mem_s.c_str(),
                    self_mem_s.c_str(),
                    name,
                    hs.incomplete ? " [incomplete]" : "");
    }

    if (data.header.mode == 0 && count > 0) {
        std::printf("\nNote: always_on mode filters internal and vendor calls; OBS_SELF includes filtered callees.\n");
    }
    if (analysis.has_memory && count > 0) {
        std::printf("Note: NET_MEM/SELF_MEM are signed Zend memory deltas at observer FuncEnd (before local variable cleanup), not total allocated bytes.\n");
    }
}

void print_tree_node(const inspector::TraceData& data,
                     const inspector::AnalysisResult& analysis,
                     uint32_t node_id,
                     size_t indent) {
    const inspector::CallNode& node = analysis.nodes[node_id];
    const inspector::Symbol* sym = find_symbol(data, node.symbol_id);
    const char* name = (sym != nullptr) ? sym->name.c_str() : "<unknown>";

    for (size_t i = 0; i < indent; ++i) {
        std::printf("  ");
    }

    const double wall_ms = static_cast<double>(node.wall_ns) / 1'000'000.0;
    const double active_ms = static_cast<double>(node.active_ns) / 1'000'000.0;
    const double susp_ms = static_cast<double>(node.suspended_ns) / 1'000'000.0;
    const double self_ms = static_cast<double>(node.observed_self_ns) / 1'000'000.0;

    if (node.suspended_ns > 0) {
        std::printf("%s  wall=%.3fms active=%.3fms susp=%.3fms self=%.3fms",
                    name,
                    wall_ms,
                    active_ms,
                    susp_ms,
                    self_ms);
    } else {
        std::printf("%s  wall=%.3fms self=%.3fms", name, wall_ms, self_ms);
    }
    if (analysis.has_memory) {
        const std::string net_m = format_signed_bytes(node.net_memory_bytes);
        const std::string self_m = format_signed_bytes(node.self_memory_bytes);
        std::printf(" net_mem=%s self_mem=%s", net_m.c_str(), self_m.c_str());
    }
    if (node.fiber_id > 0) {
        std::printf(" [fiber=%" PRIu32 "]", node.fiber_id);
    }
    if ((node.flags & static_cast<uint8_t>(inspector::EventFlags::Internal)) != 0) {
        std::printf(" [internal]");
    }
    if ((node.flags & static_cast<uint8_t>(inspector::EventFlags::Unwound)) != 0) {
        std::printf(" [unwound]");
    }
    if (node.unclosed) {
        const double unobs_ms = static_cast<double>(node.unobserved_ns) / 1'000'000.0;
        std::printf(" [unclosed unobs=%.3fms]", unobs_ms);
    }
    std::printf("\n");

    for (const uint32_t child_id : node.children) {
        print_tree_node(data, analysis, child_id, indent + 1);
    }
}

void print_events(const inspector::TraceData& data) {
    const bool has_mem =
        !data.memory_samples.empty() && data.memory_samples.size() == data.events.size();
    if (has_mem) {
        std::printf("\n%-12s %-10s %-6s %-6s %-14s %s\n",
                    "TIME(us)",
                    "EVENT",
                    "DEPTH",
                    "FLAGS",
                    "MEM(B)",
                    "SYMBOL");
    } else {
        std::printf("\n%-12s %-10s %-6s %-6s %s\n", "TIME(us)", "EVENT", "DEPTH", "FLAGS", "SYMBOL");
    }
    for (size_t i = 0; i < data.events.size(); ++i) {
        const inspector::Event& ev = data.events[i];
        const double ts_us = static_cast<double>(ev.timestamp_ns) / 1'000.0;
        if (ev.type == inspector::EventType::FiberSwitch) {
            if (has_mem) {
                std::printf("%-12.2f %-10s %-6u 0x%02x   %-14" PRId64 " fiber=%" PRIu32 "\n",
                            ts_us,
                            event_type_str(ev.type),
                            static_cast<unsigned>(ev.depth),
                            static_cast<unsigned>(ev.flags),
                            data.memory_samples[i],
                            ev.symbol_id);
            } else {
                std::printf("%-12.2f %-10s %-6u 0x%02x   fiber=%" PRIu32 "\n",
                            ts_us,
                            event_type_str(ev.type),
                            static_cast<unsigned>(ev.depth),
                            static_cast<unsigned>(ev.flags),
                            ev.symbol_id);
            }
            continue;
        }
        const inspector::Symbol* sym = find_symbol(data, ev.symbol_id);
        const char* name = (sym != nullptr) ? sym->name.c_str() : "-";
        if (has_mem) {
            std::printf("%-12.2f %-10s %-6u 0x%02x   %-14" PRId64 " %s\n",
                        ts_us,
                        event_type_str(ev.type),
                        static_cast<unsigned>(ev.depth),
                        static_cast<unsigned>(ev.flags),
                        data.memory_samples[i],
                        name);
        } else {
            std::printf("%-12.2f %-10s %-6u 0x%02x   %s\n",
                        ts_us,
                        event_type_str(ev.type),
                        static_cast<unsigned>(ev.depth),
                        static_cast<unsigned>(ev.flags),
                        name);
        }
    }
}

std::string json_escape(std::string_view s) {
    return inspector::json_escape(s);
}

bool write_chrome_trace(const char* out_path,
                        const inspector::TraceData& data,
                        const inspector::AnalysisResult& analysis) {
    FILE* fp = std::fopen(out_path, "wb");
    if (fp == nullptr) {
        return false;
    }

    std::fprintf(fp, "{\"traceEvents\":[\n");
    bool need_comma = false;
    auto emit_sep = [&]() {
        if (need_comma) {
            std::fprintf(fp, ",\n");
        }
        need_comma = true;
    };

    for (size_t i = 0; i < analysis.nodes.size(); ++i) {
        const inspector::CallNode& node = analysis.nodes[i];
        const inspector::Symbol* sym = find_symbol(data, node.symbol_id);
        const std::string name = json_escape(sym != nullptr ? sym->name : "<unknown>");
        const std::string file = json_escape(sym != nullptr ? sym->filename : "");
        const uint32_t line = (sym != nullptr) ? sym->line : 0;

        const double ts_us = static_cast<double>(node.start_ns) / 1'000.0;
        const double dur_us = static_cast<double>(node.wall_ns) / 1'000.0;

        emit_sep();
        std::fprintf(fp,
                     "  {\"name\":\"%s\",\"cat\":\"php\",\"ph\":\"X\",\"ts\":%.3f,\"dur\":%.3f,"
                     "\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
                     ",\"args\":{\"file\":\"%s\",\"line\":%" PRIu32
                     ",\"active_us\":%.3f,\"suspended_us\":%.3f,\"self_us\":%.3f",
                     name.c_str(),
                     ts_us,
                     dur_us,
                     data.header.pid,
                     node.fiber_id,
                     file.c_str(),
                     line,
                     static_cast<double>(node.active_ns) / 1'000.0,
                     static_cast<double>(node.suspended_ns) / 1'000.0,
                     static_cast<double>(node.observed_self_ns) / 1'000.0);
        if (analysis.has_memory) {
            std::fprintf(fp,
                         ",\"net_mem_b\":%" PRId64 ",\"self_mem_b\":%" PRId64,
                         node.net_memory_bytes,
                         node.self_memory_bytes);
        }
        std::fprintf(fp, "}}");
    }

    if (!data.queries.empty()) {
        constexpr uint32_t kSqlTid = 999999U;
        emit_sep();
        std::fprintf(fp,
                     "  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":%" PRIu32
                     ",\"tid\":%" PRIu32 ",\"args\":{\"name\":\"SQL Queries\"}}",
                     data.header.pid,
                     kSqlTid);
        for (const auto& q : data.queries) {
            emit_sep();
            const std::string qname =
                json_escape(q.sql.size() > 80 ? std::string_view(q.sql).substr(0, 80)
                                              : std::string_view(q.sql));
            const std::string qsql = json_escape(q.sql);
            const std::string qfile = json_escape(q.origin_file);
            const std::string qfunc = json_escape(q.origin_func);
            std::fprintf(fp,
                         "  {\"name\":\"%s\",\"cat\":\"sql\",\"ph\":\"X\",\"ts\":%.3f,\"dur\":%.3f,"
                         "\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
                         ",\"args\":{\"driver\":\"%s\",\"op\":\"%s\",\"sql\":\"%s\","
                         "\"origin_file\":\"%s\",\"origin_line\":%" PRIu32
                         ",\"origin_func\":\"%s\",\"error\":%s}}",
                         qname.c_str(),
                         static_cast<double>(q.start_ns) / 1'000.0,
                         static_cast<double>(q.duration_ns) / 1'000.0,
                         data.header.pid,
                         kSqlTid,
                         inspector::query_driver_str(q.flags),
                         inspector::query_op_str(q.op),
                         qsql.c_str(),
                         qfile.c_str(),
                         q.origin_line,
                         qfunc.c_str(),
                         (q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0
                             ? "true"
                             : "false");
        }
    }

    if (!data.http_requests.empty()) {
        constexpr uint32_t kHttpTid = 999998U;
        emit_sep();
        std::fprintf(fp,
                     "  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":%" PRIu32
                     ",\"tid\":%" PRIu32 ",\"args\":{\"name\":\"HTTP Outbound\"}}",
                     data.header.pid,
                     kHttpTid);
        for (const auto& h : data.http_requests) {
            emit_sep();
            std::string raw_label = h.method + " " + h.host + h.path;
            if (raw_label.size() > 96) {
                raw_label.resize(96);
            }
            const std::string hname = json_escape(raw_label);
            const std::string hmeth = json_escape(h.method);
            const std::string hhost = json_escape(h.host);
            const std::string hpath = json_escape(h.path);
            const std::string hfile = json_escape(h.origin_file);
            const std::string hfunc = json_escape(h.origin_func);
            std::fprintf(fp,
                         "  {\"name\":\"%s\",\"cat\":\"http\",\"ph\":\"X\",\"ts\":%.3f,\"dur\":%.3f,"
                         "\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
                         ",\"args\":{\"method\":\"%s\",\"host\":\"%s\",\"path\":\"%s\","
                         "\"status_code\":%u,\"curl_errno\":%u,"
                         "\"dns_us\":%.3f,\"connect_us\":%.3f,\"tls_us\":%.3f,"
                         "\"ttfb_us\":%.3f,\"download_us\":%.3f,"
                         "\"origin_file\":\"%s\",\"origin_line\":%" PRIu32
                         ",\"origin_func\":\"%s\",\"error\":%s,\"async\":%s}}",
                         hname.c_str(),
                         static_cast<double>(h.start_ns) / 1'000.0,
                         static_cast<double>(h.duration_ns) / 1'000.0,
                         data.header.pid,
                         kHttpTid,
                         hmeth.c_str(),
                         hhost.c_str(),
                         hpath.c_str(),
                         static_cast<unsigned>(h.status_code),
                         static_cast<unsigned>(h.curl_errno),
                         static_cast<double>(h.dns_ns) / 1'000.0,
                         static_cast<double>(h.connect_ns) / 1'000.0,
                         static_cast<double>(h.tls_ns) / 1'000.0,
                         static_cast<double>(h.ttfb_ns) / 1'000.0,
                         static_cast<double>(h.download_ns) / 1'000.0,
                         hfile.c_str(),
                         h.origin_line,
                         hfunc.c_str(),
                         (h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0
                             ? "true"
                             : "false",
                         (h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0
                             ? "true"
                             : "false");
        }
    }

    if (!data.errors.empty()) {
        constexpr uint32_t kErrTid = 999997U;
        emit_sep();
        std::fprintf(fp,
                     "  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":%" PRIu32
                     ",\"tid\":%" PRIu32 ",\"args\":{\"name\":\"Errors & Exceptions\"}}",
                     data.header.pid,
                     kErrTid);
        for (const auto& e : data.errors) {
            emit_sep();
            const std::string ename = json_escape(e.type_name);
            const std::string emsg = json_escape(e.message);
            const std::string efile = json_escape(!e.origin_file.empty() ? e.origin_file : e.file);
            const uint32_t eline = !e.origin_file.empty() ? e.origin_line : e.line;
            const std::string efunc = json_escape(e.origin_func);
            std::fprintf(fp,
                         "  {\"name\":\"%s\",\"cat\":\"error\",\"ph\":\"i\",\"s\":\"t\",\"ts\":%.3f,"
                         "\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
                         ",\"args\":{\"kind\":\"%s\",\"severity\":\"%s\",\"message\":\"%s\","
                         "\"file\":\"%s\",\"line\":%" PRIu32 ",\"func\":\"%s\","
                         "\"uncaught\":%s,\"suppressed\":%s}}",
                         ename.c_str(),
                         static_cast<double>(e.timestamp_ns) / 1'000.0,
                         data.header.pid,
                         kErrTid,
                         inspector::error_kind_str(e.kind),
                         inspector::error_severity_str(e.severity),
                         emsg.c_str(),
                         efile.c_str(),
                         eline,
                         efunc.c_str(),
                         (e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0
                             ? "true"
                             : "false",
                         (e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0
                             ? "true"
                             : "false");
        }
    }

    if (!data.redis_commands.empty()) {
        constexpr uint32_t kRedisTid = 999996U;
        emit_sep();
        std::fprintf(fp,
                     "  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":%" PRIu32
                     ",\"tid\":%" PRIu32 ",\"args\":{\"name\":\"Redis\"}}",
                     data.header.pid,
                     kRedisTid);
        for (const auto& r : data.redis_commands) {
            emit_sep();
            std::string label = r.command;
            if (!r.key_pattern.empty()) {
                label.push_back(' ');
                label.append(r.key_pattern);
            }
            if (label.size() > 96) label.resize(96);
            const std::string rlabel = json_escape(label);
            const std::string rcmd = json_escape(r.command);
            const std::string rkey = json_escape(r.key_pattern);
            const std::string rhost = json_escape(r.host);
            const std::string rfile = json_escape(r.origin_file);
            const std::string rfunc = json_escape(r.origin_func);
            std::fprintf(fp,
                         "  {\"name\":\"%s\",\"cat\":\"redis\",\"ph\":\"X\",\"ts\":%.3f,\"dur\":%.3f,"
                         "\"pid\":%" PRIu32 ",\"tid\":%" PRIu32
                         ",\"args\":{\"client\":\"%s\",\"command\":\"%s\",\"key_pattern\":\"%s\","
                         "\"host\":\"%s\",\"db_index\":%u,\"key_count\":%u,\"batch_size\":%u,"
                         "\"origin_file\":\"%s\",\"origin_line\":%" PRIu32 ",\"origin_func\":\"%s\","
                         "\"error\":%s,\"hit\":%s,\"miss\":%s,\"pipeline\":%s}}",
                         rlabel.c_str(),
                         static_cast<double>(r.start_ns) / 1'000.0,
                         static_cast<double>(r.duration_ns) / 1'000.0,
                         data.header.pid,
                         kRedisTid,
                         inspector::redis_client_str(r.client),
                         rcmd.c_str(),
                         rkey.c_str(),
                         rhost.c_str(),
                         static_cast<unsigned>(r.db_index),
                         static_cast<unsigned>(r.key_count),
                         static_cast<unsigned>(r.batch_size),
                         rfile.c_str(),
                         r.origin_line,
                         rfunc.c_str(),
                         (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0 ? "true" : "false",
                         (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0 ? "true" : "false",
                         (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0 ? "true" : "false",
                         (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0 ? "true" : "false");
        }
    }

    if (need_comma) {
        std::fprintf(fp, "\n");
    }
    std::fprintf(fp, "]}\n");

    return std::fclose(fp) == 0;
}

void print_compare(const inspector::TraceData& base_data,
                   const inspector::TraceData& target_data,
                   const inspector::CompareResult& cmp) {
    const double base_ms = static_cast<double>(base_data.header.duration_ns) / 1'000'000.0;
    const double target_ms = static_cast<double>(target_data.header.duration_ns) / 1'000'000.0;
    const double d_ms = static_cast<double>(cmp.delta_duration_ns) / 1'000'000.0;
    const double d_mem_mb = static_cast<double>(cmp.delta_peak_memory_bytes) / (1024.0 * 1024.0);
    const double d_sql_ms = static_cast<double>(cmp.delta_total_query_ns) / 1'000'000.0;

    std::printf("Compare: %s %s [%s%s] -> %s %s [%s%s]\n",
                base_data.method.c_str(),
                base_data.uri.c_str(),
                mode_str(cmp.base_mode),
                cmp.base_incomplete ? ", incomplete" : "",
                target_data.method.c_str(),
                target_data.uri.c_str(),
                mode_str(cmp.target_mode),
                cmp.target_incomplete ? ", incomplete" : "");
    if (cmp.base_incomplete || cmp.target_incomplete) {
        std::printf("Warning: incomplete trace (%s%s%s); missing spans/queries are marked incomplete.\n",
                    cmp.base_incomplete ? (cmp.base_queries_truncated ? "base SQL truncated" : "base")
                                        : "",
                    (cmp.base_incomplete && cmp.target_incomplete) ? ", " : "",
                    cmp.target_incomplete
                        ? (cmp.target_queries_truncated ? "target SQL truncated" : "target")
                        : "");
    }
    if (cmp.mode_mismatch) {
        std::printf("Warning: mode mismatch (%s -> %s); internal/vendor visibility differs.\n",
                    mode_str(cmp.base_mode),
                    mode_str(cmp.target_mode));
    }
    std::printf("Duration: %.3f ms -> %.3f ms (%+.3f ms)\n", base_ms, target_ms, d_ms);
    std::printf("Memory:   %+.2f MiB (peak) | Net mem: %s | Calls: %+" PRId64 " | SQL: %+" PRId64
                " (%+.3f ms) | Dup: %+" PRId64 " | Errors: %+" PRId64 " | N+1: %+" PRId64
                " (fixed=%" PRIu32 ", new=%" PRIu32 ")\n",
                d_mem_mb,
                cmp.total_net_memory_comparable
                    ? format_signed_bytes(cmp.delta_net_memory_bytes).c_str()
                    : "N/A",
                cmp.delta_total_calls,
                cmp.delta_total_queries,
                d_sql_ms,
                cmp.delta_duplicate_queries,
                cmp.delta_query_errors,
                cmp.delta_n_plus_one_groups,
                cmp.fixed_n_plus_one,
                cmp.new_n_plus_one);
    if (!cmp.http_requests.empty() || cmp.delta_total_http_requests != 0 ||
        cmp.delta_http_errors != 0 || cmp.delta_http_wall_ns != 0) {
        std::printf("HTTP:     %+" PRId64 " req (wall %+.3f ms, sum %+.3f ms) | Errors: %+" PRId64
                    " | Repeated: %+" PRId64 " (fixed=%" PRIu32 ", new=%" PRIu32 ")\n",
                    cmp.delta_total_http_requests,
                    static_cast<double>(cmp.delta_http_wall_ns) / 1'000'000.0,
                    static_cast<double>(cmp.delta_total_http_ns) / 1'000'000.0,
                    cmp.delta_http_errors,
                    cmp.delta_repeated_http_groups,
                    cmp.fixed_repeated_http,
                    cmp.new_repeated_http);
    }
    if (!cmp.errors.empty() || !cmp.errors_comparable || cmp.delta_total_errors != 0 ||
        cmp.delta_uncaught_errors != 0) {
        if (!cmp.errors_comparable) {
            std::printf("Errors:   N/A (%s)\n",
                        (!cmp.base_has_error_capture || !cmp.target_has_error_capture)
                            ? "pre-v5 trace without error capture"
                            : "error capture truncated");
        } else {
            std::printf("Errors:   %+" PRId64 " total (uncaught %+" PRId64 ", warnings %+" PRId64
                        ", fixed=%" PRIu32 ", new=%" PRIu32 ")\n",
                        cmp.delta_total_errors,
                        cmp.delta_uncaught_errors,
                        cmp.delta_warnings,
                        cmp.fixed_errors,
                        cmp.new_errors);
        }
    }
    if (!cmp.redis_commands.empty() || !cmp.redis_comparable || cmp.delta_total_redis != 0 ||
        cmp.delta_redis_errors != 0) {
        if (!cmp.redis_comparable) {
            std::printf("Redis:    N/A (%s)\n",
                        (!cmp.base_has_redis_capture || !cmp.target_has_redis_capture)
                            ? "pre-v6 trace without Redis capture"
                            : "Redis capture truncated");
        } else {
            std::printf("Redis:    %+" PRId64 " cmds (%+.3f ms) | Errors: %+" PRId64
                        " | Repeated: %+" PRId64 " (fixed=%" PRIu32 ", new=%" PRIu32 ")\n",
                        cmp.delta_total_redis,
                        static_cast<double>(cmp.delta_total_redis_ns) / 1'000'000.0,
                        cmp.delta_redis_errors,
                        cmp.delta_repeated_redis_groups,
                        cmp.fixed_repeated_redis,
                        cmp.new_repeated_redis);
        }
    }
    const auto& ins = cmp.insights;
    const char* base_bn = (cmp.base_incomplete &&
                           ins.base_primary_bottleneck == inspector::BottleneckKind::None)
                              ? "partial"
                              : inspector::bottleneck_kind_str(ins.base_primary_bottleneck);
    const char* target_bn = (cmp.target_incomplete &&
                             ins.target_primary_bottleneck == inspector::BottleneckKind::None)
                                ? "partial"
                                : inspector::bottleneck_kind_str(ins.target_primary_bottleneck);
    std::printf("Insights: %s -> %s | fixed=%" PRIu32 " new=%" PRIu32 " regressed=%" PRIu32
                " improved=%" PRIu32 " unchanged=%" PRIu32 " incomplete=%" PRIu32 "\n",
                base_bn,
                target_bn,
                ins.fixed_count,
                ins.new_count,
                ins.regressed_count,
                ins.improved_count,
                ins.unchanged_count,
                ins.incomplete_count);

    if (!cmp.functions.empty()) {
        std::printf("\nFunction Diff (top 20 by |delta self|):\n");
        std::printf("%-10s %11s %11s %12s %11s %11s %11s  %s\n",
                    "STATUS",
                    "BASE_SELF",
                    "TARG_SELF",
                    "DELTA_SELF",
                    "DELTA_CALLS",
                    "D_SELF_MEM",
                    "D_NET_MEM",
                    "SYMBOL");
        const size_t lim = std::min<size_t>(20, cmp.functions.size());
        for (size_t i = 0; i < lim; ++i) {
            const auto& f = cmp.functions[i];
            const std::string d_smem =
                f.has_memory ? format_signed_bytes(f.delta_self_memory_bytes) : std::string("N/A");
            const std::string d_nmem =
                f.has_memory ? format_signed_bytes(f.delta_net_memory_bytes) : std::string("N/A");
            if (!f.filename.empty()) {
                std::printf("%-10s %9.3fms %9.3fms %+10.3fms %+11" PRId64
                            " %11s %11s  %s (%s:%" PRIu32 ")\n",
                            inspector::diff_status_str(f.status),
                            static_cast<double>(f.base_self_ns) / 1'000'000.0,
                            static_cast<double>(f.target_self_ns) / 1'000'000.0,
                            static_cast<double>(f.delta_self_ns) / 1'000'000.0,
                            f.delta_calls,
                            d_smem.c_str(),
                            d_nmem.c_str(),
                            f.name.c_str(),
                            f.filename.c_str(),
                            f.line);
            } else {
                std::printf("%-10s %9.3fms %9.3fms %+10.3fms %+11" PRId64 " %11s %11s  %s\n",
                            inspector::diff_status_str(f.status),
                            static_cast<double>(f.base_self_ns) / 1'000'000.0,
                            static_cast<double>(f.target_self_ns) / 1'000'000.0,
                            static_cast<double>(f.delta_self_ns) / 1'000'000.0,
                            f.delta_calls,
                            d_smem.c_str(),
                            d_nmem.c_str(),
                            f.name.c_str());
            }
        }
    }

    if (!cmp.queries.empty()) {
        std::printf("\nSQL Fingerprint Diff:\n");
        for (const auto& q : cmp.queries) {
            const char* n1_tag = "";
            if (q.n_plus_one_fixed) {
                n1_tag = " [N+1 FIXED]";
            } else if (q.n_plus_one_new) {
                n1_tag = " [NEW N+1]";
            } else if (q.target_n_plus_one && q.status != inspector::DiffStatus::Incomplete) {
                n1_tag = " [N+1]";
            }
            std::printf("  [%-10s %s x%" PRIu64 "->x%" PRIu64 " err=%" PRIu64 "->%" PRIu64
                        "  %+.3fms%s] %s",
                        inspector::diff_status_str(q.status),
                        q.driver.empty() ? "pdo" : q.driver.c_str(),
                        q.base_count,
                        q.target_count,
                        q.base_errors,
                        q.target_errors,
                        static_cast<double>(q.delta_total_ns) / 1'000'000.0,
                        n1_tag,
                        q.fingerprint.c_str());
            if (!q.origin_file.empty()) {
                std::printf(" @ %s:%" PRIu32, q.origin_file.c_str(), q.origin_line);
                if (!q.origin_func.empty()) {
                    std::printf(" (%s)", q.origin_func.c_str());
                }
            }
            std::printf("\n");
        }
    }

    if (!cmp.http_requests.empty()) {
        std::printf("\nHTTP Outbound Diff:\n");
        for (const auto& h : cmp.http_requests) {
            const char* rep_tag = "";
            if (h.repeated_fixed) {
                rep_tag = " [REPEATED FIXED]";
            } else if (h.repeated_new) {
                rep_tag = " [NEW REPEATED]";
            } else if (h.target_repeated && h.status != inspector::DiffStatus::Incomplete) {
                rep_tag = " [REPEATED]";
            }
            std::printf("  [%-10s x%" PRIu64 "->x%" PRIu64 " err=%" PRIu64 "->%" PRIu64
                        "  %+.3fms%s] %s %s%s",
                        inspector::diff_status_str(h.status),
                        h.base_count,
                        h.target_count,
                        h.base_errors,
                        h.target_errors,
                        static_cast<double>(h.delta_total_ns) / 1'000'000.0,
                        rep_tag,
                        h.method.c_str(),
                        h.host.c_str(),
                        h.endpoint.c_str());
            if (!h.origin_file.empty()) {
                std::printf(" @ %s:%" PRIu32, h.origin_file.c_str(), h.origin_line);
                if (!h.origin_func.empty()) {
                    std::printf(" (%s)", h.origin_func.c_str());
                }
            }
            std::printf("\n");
        }
    }

    if (!cmp.errors.empty()) {
        std::printf("\nError & Exception Diff:\n");
        for (const auto& e : cmp.errors) {
            std::printf("  [%-10s %-10s %-11s x%" PRIu64 "->x%" PRIu64
                        " uncaught=%" PRIu64 "->%" PRIu64 "] %s",
                        inspector::diff_status_str(e.status),
                        e.kind.c_str(),
                        e.severity.c_str(),
                        e.base_count,
                        e.target_count,
                        e.base_uncaught,
                        e.target_uncaught,
                        e.type_name.c_str());
            if (!e.origin_file.empty()) {
                std::printf(" @ %s:%" PRIu32, e.origin_file.c_str(), e.origin_line);
                if (!e.origin_func.empty()) {
                    std::printf(" (%s)", e.origin_func.c_str());
                }
            }
            std::printf("\n");
        }
    }

    if (!cmp.redis_commands.empty()) {
        std::printf("\nRedis Diff:\n");
        for (const auto& r : cmp.redis_commands) {
            std::printf("  [%-10s x%" PRIu64 "->x%" PRIu64 " %+.3fms err=%" PRIu64 "->%" PRIu64 "%s%s] %s",
                        inspector::diff_status_str(r.status),
                        r.base_count,
                        r.target_count,
                        static_cast<double>(r.delta_total_ns) / 1'000'000.0,
                        r.base_errors,
                        r.target_errors,
                        r.repeated_fixed ? " N+1_FIXED" : "",
                        r.repeated_new ? " NEW_N+1" : "",
                        r.command.c_str());
            if (!r.key_pattern.empty()) {
                std::printf(" %s", r.key_pattern.c_str());
            }
            if (!r.origin_file.empty()) {
                std::printf(" @ %s:%" PRIu32, r.origin_file.c_str(), r.origin_line);
                if (!r.origin_func.empty()) {
                    std::printf(" (%s)", r.origin_func.c_str());
                }
            }
            std::printf("\n");
        }
    }

    if (!ins.items.empty()) {
        std::printf("\nInsights Diff:\n");
        for (const auto& item : ins.items) {
            std::printf("  [%-10s %-8s] %-24s ",
                        inspector::insight_diff_status_str(item.status),
                        inspector::diagnostic_category_str(item.category),
                        item.rule_id.c_str());
            if (item.status == inspector::InsightDiffStatus::Incomplete && !item.in_target) {
                std::printf("impact %" PRIu32 "->N/A  %s",
                            item.base_impact_score,
                            item.title.c_str());
            } else if (item.status == inspector::InsightDiffStatus::Incomplete && !item.in_base) {
                std::printf("impact N/A->%" PRIu32 "  %s",
                            item.target_impact_score,
                            item.title.c_str());
            } else if (item.status == inspector::InsightDiffStatus::Incomplete) {
                std::printf("impact %" PRIu32 "->%" PRIu32 " (partial)  %s",
                            item.base_impact_score,
                            item.target_impact_score,
                            item.title.c_str());
            } else {
                std::printf("impact %" PRIu32 "->%" PRIu32 " (%+" PRId32 ")  %s",
                            item.base_impact_score,
                            item.target_impact_score,
                            item.delta_impact_score,
                            item.title.c_str());
            }
            if (!item.origin_file.empty()) {
                std::printf(" @ %s", item.origin_file.c_str());
                if (item.origin_line > 0) {
                    std::printf(":%" PRIu32, item.origin_line);
                }
                if (!item.origin_func.empty()) {
                    std::printf(" (%s)", item.origin_func.c_str());
                }
            } else if (!item.origin_func.empty()) {
                std::printf(" (%s)", item.origin_func.c_str());
            }
            std::printf("\n");
        }
    }
}

const char* severity_upper_str(inspector::DiagnosticSeverity s) noexcept {
    switch (s) {
        case inspector::DiagnosticSeverity::Critical:
            return "CRITICAL";
        case inspector::DiagnosticSeverity::Warning:
            return "WARNING";
        case inspector::DiagnosticSeverity::Info:
            return "INFO";
    }
    return "INFO";
}

void print_insights(const inspector::DiagnosisResult& diag, bool leading_newline) {
    if (leading_newline) {
        std::printf("\n");
    }
    const auto& s = diag.summary;
    const auto& bd = s.breakdown;
    std::printf("Insights: %s\n", s.headline.c_str());
    std::printf("Primary:  %s (confidence=%s, max_impact=%" PRIu32 ", diagnostics=%" PRIu32
                ": critical=%" PRIu32 ", warning=%" PRIu32 ", info=%" PRIu32 ")\n",
                inspector::bottleneck_kind_str(s.primary_bottleneck),
                inspector::diagnostic_confidence_str(s.confidence),
                s.max_impact_score,
                s.total_diagnostics,
                s.critical_count,
                s.warning_count,
                s.info_count);
    std::printf("Status:   %s\n",
                s.incomplete_trace ? "incomplete (confidence downgraded for affected domains)"
                                   : "complete");
    std::printf("Breakdown:\n");
    std::printf("  Request wall: %.3f ms\n", static_cast<double>(bd.request_wall_ns) / 1'000'000.0);
    std::printf("  Database:     %.3f ms (%.1f%%, sum=%.3f ms)\n",
                static_cast<double>(bd.database_wall_ns) / 1'000'000.0,
                bd.database_pct,
                static_cast<double>(bd.database_sum_ns) / 1'000'000.0);
    std::printf("  Network:      %.3f ms (%.1f%%, sum=%.3f ms)\n",
                static_cast<double>(bd.network_wall_ns) / 1'000'000.0,
                bd.network_pct,
                static_cast<double>(bd.network_sum_ns) / 1'000'000.0);
    std::printf("  PHP/Other:    %.3f ms (%.1f%%)\n",
                static_cast<double>(bd.php_other_wall_ns) / 1'000'000.0,
                bd.php_other_pct);
    if (bd.io_overlap_ns > 0) {
        std::printf("  I/O overlap:  %.3f ms (%.1f%%)\n",
                    static_cast<double>(bd.io_overlap_ns) / 1'000'000.0,
                    bd.io_overlap_pct);
    }

    if (diag.diagnostics.empty()) {
        std::printf("\nDiagnostics: none\n");
        return;
    }

    std::printf("\nDiagnostics:\n");
    for (size_t i = 0; i < diag.diagnostics.size(); ++i) {
        const auto& d = diag.diagnostics[i];
        std::printf("  %zu. [%s] [%" PRIu32 "] [%s] [%s] %s (%s)%s\n",
                    i + 1,
                    severity_upper_str(d.severity),
                    d.impact_score,
                    inspector::diagnostic_category_str(d.category),
                    inspector::diagnostic_confidence_str(d.confidence),
                    d.title.c_str(),
                    d.rule_id.c_str(),
                    d.truncated_evidence ? " [truncated]" : "");
        if (!d.origin_file.empty() || !d.origin_func.empty()) {
            std::printf("     Origin: ");
            if (!d.origin_file.empty()) {
                std::printf("%s", d.origin_file.c_str());
                if (d.origin_line > 0) {
                    std::printf(":%" PRIu32, d.origin_line);
                }
                if (!d.origin_func.empty()) {
                    std::printf(" (%s)", d.origin_func.c_str());
                }
            } else {
                std::printf("%s", d.origin_func.c_str());
            }
            std::printf("\n");
        }
        if (!d.description.empty()) {
            std::printf("     Detail: %s\n", d.description.c_str());
        }
        if (!d.recommendation.empty()) {
            std::printf("     Advice: %s\n", d.recommendation.c_str());
        }
        if (!d.evidence.empty()) {
            std::printf("     Evidence: ");
            for (size_t e = 0; e < d.evidence.size(); ++e) {
                if (e > 0) {
                    std::printf(", ");
                }
                std::printf("%s=%s", d.evidence[e].key.c_str(), d.evidence[e].value.c_str());
            }
            std::printf("\n");
        }
        if (!d.related_nodes.empty() || !d.related_queries.empty() || !d.related_http.empty() ||
            !d.related_symbols.empty()) {
            std::printf("     Related:");
            bool first = true;
            auto emit_rel = [&](const char* label, size_t n) {
                if (n == 0) {
                    return;
                }
                std::printf("%s %s=%zu", first ? "" : ",", label, n);
                first = false;
            };
            emit_rel("nodes", d.related_nodes.size());
            emit_rel("queries", d.related_queries.size());
            emit_rel("http", d.related_http.size());
            emit_rel("symbols", d.related_symbols.size());
            emit_rel("errors", d.related_errors.size());
            emit_rel("redis", d.related_redis.size());
            std::printf("\n");
        }
    }
}

void print_redis(const inspector::TraceData& data, const inspector::AnalysisResult& analysis) {
    if (data.header.version > 0 && data.header.version < inspector::kTraceFormatVersionV6) {
        std::printf("\nRedis: unavailable (trace v%u; Redis capture requires .itrace v%u+)\n",
                    static_cast<unsigned>(data.header.version),
                    static_cast<unsigned>(inspector::kTraceFormatVersionV6));
        return;
    }
    const auto& ra = analysis.redis_analysis;
    std::printf("\nRedis Commands (total=%" PRIu64 ", time=%.3fms, errors=%" PRIu64
                ", repeated=%" PRIu32 ", hits=%" PRIu64 ", misses=%" PRIu64,
                ra.total_commands,
                static_cast<double>(ra.total_redis_ns) / 1'000'000.0,
                ra.error_count,
                ra.repeated_groups,
                ra.hit_count,
                ra.miss_count);
    if (ra.hit_rate_pct >= 0.0) {
        std::printf(", hit_rate=%.1f%%", ra.hit_rate_pct);
    }
    std::printf("):\n");
    for (const auto& g : ra.groups) {
        std::printf("  [x%" PRIu64 "  %.3fms  %-8s%s%s%s] %s",
                    g.count,
                    static_cast<double>(g.total_ns) / 1'000'000.0,
                    inspector::redis_client_str(g.client),
                    g.error_count > 0 ? "  ERROR" : "",
                    g.is_repeated ? "  REPEATED" : "",
                    g.is_dangerous ? "  BLOCKING" : "",
                    g.command.c_str());
        if (!g.key_pattern.empty()) {
            std::printf(" %s", g.key_pattern.c_str());
        }
        std::printf("\n");
        if (!g.origin_file.empty()) {
            std::printf("    origin: %s:%" PRIu32, g.origin_file.c_str(), g.origin_line);
            if (!g.origin_func.empty()) {
                std::printf(" (%s)", g.origin_func.c_str());
            }
            std::printf("\n");
        }
    }
    if (!data.redis_commands.empty()) {
        std::printf("\nRedis Timeline:\n%-10s %-9s %-8s %-10s %-28s %s\n",
                    "START(ms)",
                    "DUR(ms)",
                    "CLIENT",
                    "COMMAND",
                    "KEY PATTERN",
                    "STATUS");
        for (const auto& r : data.redis_commands) {
            const char* st =
                (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0
                    ? "ERR"
                    : (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0
                          ? "HIT"
                          : (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0
                                ? "MISS"
                                : (r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0
                                      ? "PIPE"
                                      : "OK";
            std::printf("%-10.3f %-9.3f %-8s %-10s %-28s %s\n",
                        static_cast<double>(r.start_ns) / 1'000'000.0,
                        static_cast<double>(r.duration_ns) / 1'000'000.0,
                        inspector::redis_client_str(r.client),
                        r.command.c_str(),
                        r.key_pattern.empty() ? "-" : r.key_pattern.c_str(),
                        st);
        }
    }
}

void print_usage(FILE* stream, const char* prog) {
    std::fprintf(
        stream,
        "Usage: %s <trace.itrace> [--summary] [--tree] [--hotspots] [--sort-mem] [--queries] [--http] [--errors] [--redis] [--insights] [--json] [--events] [--chrome-trace <out.json>] [--compare <target.itrace>] [--assert <expr>]... [--format text|json|markdown] [--allow-inconclusive]\n",
        prog);
}

bool is_known_option(std::string_view arg) noexcept {
    return arg == "--summary" || arg == "--tree" || arg == "--hotspots" || arg == "--sort-mem" ||
           arg == "--queries" || arg == "--http" || arg == "--errors" || arg == "--redis" ||
           arg == "--insights" || arg == "--json" || arg == "--events" || arg == "--chrome-trace" ||
           arg == "--compare" || arg == "--assert" || arg == "--format" ||
           arg == "--allow-inconclusive" || arg == "--help" || arg == "-h";
}

bool write_all_stdout(std::string_view text, bool trailing_newline) {
    const bool wrote_body =
        text.empty() || std::fwrite(text.data(), 1, text.size(), stdout) == text.size();
    const bool wrote_nl =
        wrote_body && (!trailing_newline || std::fputc('\n', stdout) != EOF);
    return wrote_nl && (std::fflush(stdout) == 0) && !std::ferror(stdout);
}

}  // namespace

int main(int argc, char** argv) {
    if (argc < 2) {
        print_usage(stderr, argv[0]);
        return 1;
    }

    const std::string_view path = argv[1];
    if (path == "--help" || path == "-h") {
        print_usage(stdout, argv[0]);
        return 0;
    }

    // Pre-scan to detect whether --assert is present anywhere on the command line so that
    // parse/CLI/I/O errors in assertion mode consistently return exit code 3.
    bool has_assert_flag = false;
    for (int i = 1; i < argc; ++i) {
        if (std::string_view(argv[i]) == "--assert") {
            has_assert_flag = true;
            break;
        }
    }
    const int cli_err_code = has_assert_flag ? 3 : 1;

    if (is_known_option(path)) {
        std::fprintf(stderr, "Error: first argument must be a trace file path, got option '%s'\n",
                     argv[1]);
        print_usage(stderr, argv[0]);
        return cli_err_code;
    }

    bool show_summary = false;
    bool show_tree = false;
    bool show_hotspots = false;
    bool sort_mem = false;
    bool show_queries = false;
    bool show_http = false;
    bool show_errors = false;
    bool show_redis = false;
    bool show_insights = false;
    bool json_output = false;
    bool show_events = false;
    bool allow_inconclusive = false;
    const char* chrome_trace_path = nullptr;
    const char* compare_path = nullptr;
    std::string_view format_opt;
    std::vector<std::string> assert_exprs;

    for (int i = 2; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--summary") {
            show_summary = true;
        } else if (arg == "--tree") {
            show_tree = true;
        } else if (arg == "--hotspots") {
            show_hotspots = true;
        } else if (arg == "--sort-mem") {
            sort_mem = true;
            show_hotspots = true;
        } else if (arg == "--queries") {
            show_queries = true;
        } else if (arg == "--http") {
            show_http = true;
        } else if (arg == "--errors") {
            show_errors = true;
        } else if (arg == "--redis") {
            show_redis = true;
        } else if (arg == "--insights") {
            show_insights = true;
        } else if (arg == "--json") {
            json_output = true;
        } else if (arg == "--events") {
            show_events = true;
        } else if (arg == "--allow-inconclusive") {
            allow_inconclusive = true;
        } else if (arg == "--chrome-trace") {
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || is_known_option(argv[i + 1])) {
                std::fprintf(stderr, "Error: --chrome-trace requires an output file path\n");
                return cli_err_code;
            }
            chrome_trace_path = argv[++i];
        } else if (arg == "--compare") {
            if (compare_path != nullptr) {
                std::fprintf(stderr, "Error: --compare may only be specified once\n");
                return cli_err_code;
            }
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || is_known_option(argv[i + 1])) {
                std::fprintf(stderr, "Error: --compare requires a target trace file path\n");
                return cli_err_code;
            }
            compare_path = argv[++i];
        } else if (arg == "--assert") {
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || is_known_option(argv[i + 1])) {
                std::fprintf(stderr, "Error: --assert requires an assertion expression\n");
                return 3;
            }
            assert_exprs.emplace_back(argv[++i]);
        } else if (arg == "--format") {
            if (i + 1 >= argc || argv[i + 1][0] == '\0' || is_known_option(argv[i + 1])) {
                std::fprintf(stderr, "Error: --format requires one of: text, json, markdown\n");
                return cli_err_code;
            }
            format_opt = argv[++i];
            if (format_opt != "text" && format_opt != "json" && format_opt != "markdown") {
                std::fprintf(stderr,
                             "Error: unknown --format '%.*s' (expected text, json, or markdown)\n",
                             static_cast<int>(format_opt.size()),
                             format_opt.data());
                return cli_err_code;
            }
        } else {
            std::fprintf(stderr, "Unknown option: %s\n", argv[i]);
            return cli_err_code;
        }
    }

    const bool has_assertions = !assert_exprs.empty();

    if (!format_opt.empty() && !has_assertions) {
        std::fprintf(stderr, "Error: --format is currently supported only with --assert\n");
        return 1;
    }
    if (allow_inconclusive && !has_assertions) {
        std::fprintf(stderr, "Error: --allow-inconclusive requires at least one --assert rule\n");
        return 1;
    }
    if (json_output && !format_opt.empty() && format_opt != "json") {
        std::fprintf(stderr, "Error: --json conflicts with --format %.*s\n",
                     static_cast<int>(format_opt.size()), format_opt.data());
        return cli_err_code;
    }

    if (has_assertions) {
        if (show_summary || show_tree || show_hotspots || sort_mem || show_queries || show_http ||
            show_errors || show_redis || show_insights || show_events ||
            chrome_trace_path != nullptr) {
            std::fprintf(stderr,
                         "Error: --assert cannot be combined with display/export flags (only --compare, --format, --json, --allow-inconclusive)\n");
            return 3;
        }

        std::vector<inspector::AssertionRule> rules;
        rules.reserve(assert_exprs.size());
        for (const auto& expr : assert_exprs) {
            inspector::AssertionRule rule;
            std::string parse_err;
            if (!inspector::parse_assertion_rule(expr, rule, parse_err)) {
                std::fprintf(stderr, "Error: invalid assertion '%s': %s\n",
                             expr.c_str(), parse_err.c_str());
                return 3;
            }
            rules.push_back(std::move(rule));
        }

        inspector::TraceData data;
        if (!inspector::read_trace_file(path, data)) {
            std::fprintf(stderr, "Failed to read trace file: %s\n", argv[1]);
            return 3;
        }
        const inspector::AnalysisResult analysis = inspector::analyze_trace(data);

        inspector::AssertionReport report;
        if (compare_path != nullptr) {
            inspector::TraceData target_data;
            if (!inspector::read_trace_file(compare_path, target_data)) {
                std::fprintf(stderr, "Failed to read target trace file: %s\n", compare_path);
                return 3;
            }
            const inspector::AnalysisResult target_analysis = inspector::analyze_trace(target_data);
            const inspector::DiagnosisResult target_diag =
                inspector::diagnose_trace(target_data, target_analysis);
            const inspector::CompareResult cmp =
                inspector::compare_traces(data, analysis, target_data, target_analysis);
            report = inspector::evaluate_assertions_compare(
                data, analysis, target_data, target_analysis, target_diag, cmp, rules, path,
                compare_path);
        } else {
            const inspector::DiagnosisResult diag = inspector::diagnose_trace(data, analysis);
            report = inspector::evaluate_assertions_single(data, analysis, diag, rules, path);
        }

        const bool out_json = json_output || format_opt == "json";
        const bool out_md = format_opt == "markdown";
        std::string rendered;
        bool need_nl = false;
        if (out_json) {
            rendered = inspector::assertion_report_to_json(report, true);
            need_nl = true;
        } else if (out_md) {
            rendered = inspector::format_assertion_report_markdown(report);
            need_nl = false;
        } else {
            rendered = inspector::format_assertion_report_text(report);
            need_nl = false;
        }

        if (!write_all_stdout(rendered, need_nl)) {
            std::fprintf(stderr, "Error: failed to write assertion report to stdout\n");
            return 3;
        }
        return report.exit_code(allow_inconclusive);
    }

    if (json_output) {
        if (!show_insights) {
            std::fprintf(stderr,
                         "Error: --json is currently supported only with --insights or --assert\n");
            return 1;
        }
        if (show_summary || show_tree || show_hotspots || sort_mem || show_queries || show_http ||
            show_errors || show_redis || show_events || chrome_trace_path != nullptr ||
            compare_path != nullptr) {
            std::fprintf(stderr, "Error: --json cannot be combined with other output options\n");
            return 1;
        }
    }

    if (!show_summary && !show_tree && !show_hotspots && !show_queries && !show_http &&
        !show_errors && !show_redis && !show_insights && !show_events &&
        chrome_trace_path == nullptr && compare_path == nullptr) {
        show_summary = true;
    }

    inspector::TraceData data;
    if (!inspector::read_trace_file(path, data)) {
        std::fprintf(stderr, "Failed to read trace file: %s\n", argv[1]);
        return 1;
    }

    const inspector::AnalysisResult analysis = inspector::analyze_trace(data);

    if (show_insights && json_output) {
        const inspector::DiagnosisResult diag = inspector::diagnose_trace(data, analysis);
        const std::string json = inspector::diagnosis_to_json(diag, true);
        if (!write_all_stdout(json, true)) {
            std::fprintf(stderr, "Error: failed to write diagnosis JSON to stdout\n");
            return 1;
        }
        return 0;
    }

    bool printed_any = false;

    if (compare_path != nullptr) {
        inspector::TraceData target_data;
        if (!inspector::read_trace_file(compare_path, target_data)) {
            std::fprintf(stderr, "Failed to read target trace file: %s\n", compare_path);
            return 1;
        }
        const inspector::AnalysisResult target_analysis = inspector::analyze_trace(target_data);
        const inspector::CompareResult cmp =
            inspector::compare_traces(data, analysis, target_data, target_analysis);
        print_compare(data, target_data, cmp);
        printed_any = true;
    }

    if (show_summary) {
        print_summary(data, analysis);
        if (!show_hotspots && !analysis.hotspots.empty()) {
            print_hotspots(data, analysis, 10, sort_mem);
        }
        printed_any = true;
    }
    if (show_hotspots) {
        print_hotspots(data, analysis, 0, sort_mem);
        printed_any = true;
    }
    if (show_queries) {
        print_queries(data, analysis);
        printed_any = true;
    }
    if (show_http) {
        print_http(data, analysis);
        printed_any = true;
    }
    if (show_errors) {
        print_errors(data, analysis);
        printed_any = true;
    }
    if (show_redis) {
        print_redis(data, analysis);
        printed_any = true;
    }
    if (show_insights) {
        const inspector::DiagnosisResult diag = inspector::diagnose_trace(data, analysis);
        print_insights(diag, printed_any);
        printed_any = true;
    }
    if (show_tree) {
        std::printf("\nCall Tree:\n");
        for (const uint32_t root_id : analysis.root_nodes) {
            print_tree_node(data, analysis, root_id, 0);
        }
        printed_any = true;
    }
    if (show_events) {
        print_events(data);
        printed_any = true;
    }
    if (chrome_trace_path != nullptr) {
        if (!write_chrome_trace(chrome_trace_path, data, analysis)) {
            std::fprintf(stderr, "Failed to write Chrome Trace JSON: %s\n", chrome_trace_path);
            return 1;
        }
        std::printf("Wrote Chrome Trace JSON to %s (%zu spans)\n",
                    chrome_trace_path,
                    analysis.nodes.size());
    }

    return 0;
}
