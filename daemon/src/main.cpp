#include <sys/stat.h>

#include <atomic>
#include <cctype>
#include <charconv>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <limits>
#include <string>
#include <string_view>
#include <thread>

#include "inspectord/http_server.hpp"
#include "inspectord/server.hpp"
#include "inspectord/storage.hpp"

namespace {

std::atomic<bool> g_stop{false};

void handle_signal(int /*sig*/) {
    g_stop.store(true, std::memory_order_relaxed);
}

void print_usage(const char* prog) {
    std::fprintf(
        stderr,
        "Usage: %s [--socket <path>] [--db <path>] [--http <host:port>] [--no-http]\n"
        "          [--ui-dir <dir>] [--max-traces <N>] [--max-db-size <size>]\n"
        "          [--retention <duration>] [--cleanup-interval <duration>]\n"
        "          [--quiet] [--list [limit]]\n"
        "\n"
        "Retention options (0 = unlimited):\n"
        "  --max-traces <N>             Max stored traces (default: 10000)\n"
        "  --max-db-size <size>         Max SQLite DB size, e.g. 512M, 1G (default: 1G)\n"
        "  --retention <duration>       Max trace age, e.g. 30m, 24h, 7d (default: 24h)\n"
        "  --cleanup-interval <dur>     Background cleanup interval (default: 30s)\n",
        prog);
}

bool parse_u64_strict(std::string_view s, uint64_t& out) {
    if (s.empty()) {
        return false;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size()) {
        return false;
    }
    out = v;
    return true;
}

bool parse_byte_size(std::string_view spec, uint64_t& out) {
    if (spec.empty()) {
        return false;
    }
    size_t num_end = 0;
    while (num_end < spec.size() &&
           std::isdigit(static_cast<unsigned char>(spec[num_end])) != 0) {
        ++num_end;
    }
    if (num_end == 0) {
        return false;
    }
    uint64_t value = 0;
    if (!parse_u64_strict(spec.substr(0, num_end), value)) {
        return false;
    }
    std::string suffix;
    for (size_t i = num_end; i < spec.size(); ++i) {
        suffix.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(spec[i]))));
    }

    uint64_t mult = 1;
    if (suffix.empty() || suffix == "b") {
        mult = 1;
    } else if (suffix == "k" || suffix == "kb" || suffix == "kib") {
        mult = 1024ULL;
    } else if (suffix == "m" || suffix == "mb" || suffix == "mib") {
        mult = 1024ULL * 1024ULL;
    } else if (suffix == "g" || suffix == "gb" || suffix == "gib") {
        mult = 1024ULL * 1024ULL * 1024ULL;
    } else if (suffix == "t" || suffix == "tb" || suffix == "tib") {
        mult = 1024ULL * 1024ULL * 1024ULL * 1024ULL;
    } else {
        return false;
    }

    if (value > std::numeric_limits<uint64_t>::max() / mult) {
        return false;
    }
    out = value * mult;
    return true;
}

bool parse_duration_seconds(std::string_view spec, uint64_t& out) {
    if (spec.empty()) {
        return false;
    }
    size_t num_end = 0;
    while (num_end < spec.size() &&
           std::isdigit(static_cast<unsigned char>(spec[num_end])) != 0) {
        ++num_end;
    }
    if (num_end == 0) {
        return false;
    }
    uint64_t value = 0;
    if (!parse_u64_strict(spec.substr(0, num_end), value)) {
        return false;
    }
    std::string suffix;
    for (size_t i = num_end; i < spec.size(); ++i) {
        suffix.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(spec[i]))));
    }

    uint64_t mult = 1;
    if (suffix.empty() || suffix == "s" || suffix == "sec") {
        mult = 1;
    } else if (suffix == "m" || suffix == "min") {
        mult = 60ULL;
    } else if (suffix == "h" || suffix == "hr") {
        mult = 3600ULL;
    } else if (suffix == "d" || suffix == "day") {
        mult = 86400ULL;
    } else {
        return false;
    }

    if (value > std::numeric_limits<uint64_t>::max() / mult) {
        return false;
    }
    out = value * mult;
    return true;
}

std::string format_bytes_short(uint64_t bytes) {
    if (bytes == 0) {
        return "unlimited";
    }
    char buf[64];
    if (bytes >= 1024ULL * 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.2fGiB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0 * 1024.0));
    } else if (bytes >= 1024ULL * 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1fMiB",
                      static_cast<double>(bytes) / (1024.0 * 1024.0));
    } else if (bytes >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%.1fKiB", static_cast<double>(bytes) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%" PRIu64 "B", bytes);
    }
    return buf;
}

std::string format_duration_short(uint64_t sec) {
    if (sec == 0) {
        return "unlimited";
    }
    if (sec % 86400ULL == 0) {
        return std::to_string(sec / 86400ULL) + "d";
    }
    if (sec % 3600ULL == 0) {
        return std::to_string(sec / 3600ULL) + "h";
    }
    if (sec % 60ULL == 0) {
        return std::to_string(sec / 60ULL) + "m";
    }
    return std::to_string(sec) + "s";
}

bool dir_exists(const std::string& path) {
    struct stat st {};
    return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

std::string resolve_default_ui_dir(const char* argv0) {
    std::error_code ec;
    const auto executable = std::filesystem::read_symlink("/proc/self/exe", ec);
    if (!ec) {
        const auto installed = executable.parent_path().parent_path() / "share/inspectord/ui";
        if (std::filesystem::is_regular_file(installed / "index.html", ec)) {
            return installed.string();
        }
    }
    if (dir_exists("ui")) {
        return "ui";
    }
    if (argv0 != nullptr) {
        std::string bin(argv0);
        const size_t slash = bin.find_last_of('/');
        if (slash != std::string::npos) {
            const std::string candidate = bin.substr(0, slash) + "/../../ui";
            if (dir_exists(candidate)) {
                return candidate;
            }
        }
    }
    return "";
}

bool parse_host_port(std::string_view spec, std::string& host, uint16_t& port) {
    const size_t colon = spec.rfind(':');
    if (colon == std::string_view::npos) {
        return false;
    }
    host.assign(spec.substr(0, colon));
    const std::string port_s(spec.substr(colon + 1));
    char* endp = nullptr;
    const unsigned long p = std::strtoul(port_s.c_str(), &endp, 10);
    if (endp == nullptr || *endp != '\0' || p > 65535) {
        return false;
    }
    port = static_cast<uint16_t>(p);
    return true;
}

int run_list(const std::string& db_path, size_t limit) {
    inspectord::Storage storage;
    if (!storage.open(db_path)) {
        return 1;
    }

    const auto traces = storage.list_traces(limit);
    std::printf("%-6s %-7s %-6s %-10s %-10s %-8s %-8s %s\n",
                "ID",
                "PID",
                "METHOD",
                "DUR(ms)",
                "MEM(MiB)",
                "CALLS",
                "STATUS",
                "URI");

    for (const auto& t : traces) {
        const double dur_ms = static_cast<double>(t.duration_ns) / 1'000'000.0;
        const double mem_mib = static_cast<double>(t.peak_memory_bytes) / (1024.0 * 1024.0);
        const char* status = t.incomplete ? "incomp" : (t.balanced ? "ok" : "unbal");
        std::printf("%-6" PRId64 " %-7" PRIu32 " %-6s %-10.3f %-10.2f %-8" PRIu64 " %-8s %s\n",
                    t.id,
                    t.pid,
                    t.method.c_str(),
                    dur_ms,
                    mem_mib,
                    t.total_calls,
                    status,
                    t.uri.c_str());
    }

    return 0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string socket_path = "/tmp/php-inspector.sock";
    std::string db_path = "inspector.db";
    std::string http_host = "127.0.0.1";
    uint16_t http_port = 9090;
    bool enable_http = true;
    std::string ui_dir = resolve_default_ui_dir(argc > 0 ? argv[0] : nullptr);
    bool quiet = false;
    bool list_mode = false;
    size_t list_limit = 20;
    inspectord::RetentionPolicy retention_policy{};

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--socket" && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (arg == "--db" && i + 1 < argc) {
            db_path = argv[++i];
        } else if (arg == "--http" && i + 1 < argc) {
            const std::string_view spec = argv[++i];
            if (spec.empty()) {
                enable_http = false;
            } else if (!parse_host_port(spec, http_host, http_port)) {
                std::fprintf(stderr, "Invalid --http value (expected host:port): %s\n", argv[i]);
                return 1;
            } else {
                enable_http = true;
            }
        } else if (arg == "--no-http") {
            enable_http = false;
        } else if (arg == "--ui-dir" && i + 1 < argc) {
            ui_dir = argv[++i];
        } else if (arg == "--max-traces" && i + 1 < argc) {
            const std::string_view val = argv[++i];
            if (!parse_u64_strict(val, retention_policy.max_traces) ||
                retention_policy.max_traces >
                    static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                std::fprintf(stderr, "Invalid --max-traces value: %s\n", argv[i]);
                return 1;
            }
        } else if (arg == "--max-db-size" && i + 1 < argc) {
            const std::string_view val = argv[++i];
            if (!parse_byte_size(val, retention_policy.max_db_size_bytes) ||
                retention_policy.max_db_size_bytes >
                    static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                std::fprintf(stderr, "Invalid --max-db-size value: %s\n", argv[i]);
                return 1;
            }
        } else if (arg == "--retention" && i + 1 < argc) {
            const std::string_view val = argv[++i];
            if (!parse_duration_seconds(val, retention_policy.retention_seconds) ||
                retention_policy.retention_seconds >
                    static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
                std::fprintf(stderr, "Invalid --retention value: %s\n", argv[i]);
                return 1;
            }
        } else if (arg == "--cleanup-interval" && i + 1 < argc) {
            const std::string_view val = argv[++i];
            uint64_t sec = 0;
            if (!parse_duration_seconds(val, sec) ||
                sec > std::numeric_limits<uint32_t>::max()) {
                std::fprintf(stderr, "Invalid --cleanup-interval value: %s\n", argv[i]);
                return 1;
            }
            retention_policy.cleanup_interval_seconds = static_cast<uint32_t>(sec);
        } else if (arg == "--quiet") {
            quiet = true;
        } else if (arg == "--list") {
            list_mode = true;
            if (i + 1 < argc && argv[i + 1][0] != '-') {
                list_limit = static_cast<size_t>(std::strtoull(argv[++i], nullptr, 10));
            }
        } else if (arg == "-h" || arg == "--help") {
            print_usage(argv[0]);
            return 0;
        } else {
            print_usage(argv[0]);
            return 1;
        }
    }

    if (list_mode) {
        return run_list(db_path, list_limit);
    }

    std::signal(SIGINT, handle_signal);
    std::signal(SIGTERM, handle_signal);
    std::signal(SIGPIPE, SIG_IGN);

    inspectord::Storage storage;
    if (!storage.open(db_path)) {
        return 1;
    }

    inspectord::Server server(storage);
    server.set_retention_policy(retention_policy);
    inspectord::HttpServer http_server;
    std::thread http_thread;

    server.set_ingest_callback([&](int64_t trace_id,
                                   const inspector::TraceData& trace,
                                   const inspector::AnalysisResult& analysis) {
        if (enable_http) {
            inspectord::StoredTraceSummary summary;
            summary.id = trace_id;
            summary.pid = trace.header.pid;
            summary.mode = trace.header.mode;
            summary.flags = trace.header.flags;
            summary.method = trace.method;
            summary.uri = trace.uri;
            summary.endpoint = inspectord::normalize_trace_endpoint(trace.method, trace.uri);
            summary.wall_start_ns = trace.header.wall_start_ns;
            summary.duration_ns = trace.header.duration_ns;
            summary.peak_memory_bytes = trace.header.peak_memory_bytes;
            summary.symbol_count = trace.header.symbol_count;
            summary.event_count = trace.header.event_count;
            summary.dropped_events = trace.header.dropped_events;
            summary.total_calls = analysis.total_calls;
            summary.balanced = analysis.balanced;
            summary.incomplete = analysis.incomplete;
            summary.fiber_switches = analysis.fiber_switches;
            summary.query_count = static_cast<uint32_t>(analysis.query_analysis.total_queries);
            summary.query_time_ns = analysis.query_analysis.total_query_ns;
            summary.n_plus_one_count = analysis.query_analysis.n_plus_one_groups;
            uint32_t q_errs = 0;
            for (const auto& q : trace.queries) {
                if ((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0) {
                    ++q_errs;
                }
            }
            summary.query_errors = q_errs;
            summary.http_count = static_cast<uint32_t>(analysis.http_analysis.total_requests);
            summary.http_time_ns = analysis.http_analysis.total_http_ns;
            summary.http_errors = static_cast<uint32_t>(analysis.http_analysis.error_count);
            summary.http_repeated_count = analysis.http_analysis.repeated_groups;
            summary.error_count = static_cast<uint32_t>(analysis.error_analysis.total_errors);
            summary.uncaught_count = static_cast<uint32_t>(analysis.error_analysis.uncaught_count);
            summary.redis_count = static_cast<uint32_t>(analysis.redis_analysis.total_commands);
            summary.redis_time_ns = analysis.redis_analysis.total_redis_ns;
            summary.redis_errors = static_cast<uint32_t>(analysis.redis_analysis.error_count);
            summary.trigger_flags = trace.trigger_flags;
            summary.trace_id = inspector::format_trace_id(
                trace.trace_context.trace_id_hi, trace.trace_context.trace_id_lo);
            summary.span_id = inspector::format_span_id(trace.trace_context.span_id);
            summary.parent_span_id = inspector::format_span_id(trace.trace_context.parent_span_id);
            summary.service_name = trace.trace_context.service_name;
            summary.pinned = false;
            summary.created_at = static_cast<int64_t>(std::time(nullptr));
            http_server.notify_trace(summary);
        }

        if (!quiet) {
            const double dur_ms = static_cast<double>(trace.header.duration_ns) / 1'000'000.0;
            const double mem_mib =
                static_cast<double>(trace.header.peak_memory_bytes) / (1024.0 * 1024.0);
            std::printf("#%" PRId64 " pid=%" PRIu32 " %s %s  %.3fms  %.2fMiB  %" PRIu64 " calls [%s]\n",
                        trace_id,
                        trace.header.pid,
                        trace.method.c_str(),
                        trace.uri.c_str(),
                        dur_ms,
                        mem_mib,
                        analysis.total_calls,
                        analysis.incomplete ? "incomplete" : "ok");
            std::fflush(stdout);
        }
    });

    if (enable_http) {
        http_server.set_retention_policy(retention_policy);
        http_server.set_cleanup_stats_provider([&]() { return server.cleanup_stats(); });
        server.set_clear_callback([&]() { http_server.clear_pending_sse(); });
        server.set_storage_callback([&](const inspectord::StorageMetrics& metrics,
                                        const inspectord::CleanupStats& cumulative,
                                        uint64_t just_deleted) {
            http_server.notify_storage(metrics, cumulative, just_deleted);
        });
        http_server.set_clear_handler(
            [&](bool include_pinned) { return server.clear_and_wait(include_pinned); });
        http_server.set_cleanup_handler([&](inspectord::CleanupStats* last_pass) {
            return server.run_cleanup_and_wait(last_pass);
        });
    }

    if (!server.start(socket_path)) {
        return 1;
    }

    if (enable_http) {
        if (!http_server.start(http_host, http_port, db_path, ui_dir)) {
            server.stop();
            return 1;
        }
        http_thread = std::thread([&]() { http_server.run(g_stop); });
    }

    if (!quiet) {
        std::printf("inspectord listening on %s (db=%s)\n",
                    socket_path.c_str(),
                    db_path.c_str());
        const std::string max_t = retention_policy.max_traces == 0
                                      ? "unlimited"
                                      : std::to_string(retention_policy.max_traces);
        const std::string max_sz = format_bytes_short(retention_policy.max_db_size_bytes);
        const std::string max_age = format_duration_short(retention_policy.retention_seconds);
        const std::string interval =
            retention_policy.cleanup_interval_seconds == 0
                ? "off"
                : format_duration_short(retention_policy.cleanup_interval_seconds);
        std::printf("retention: max_traces=%s max_db_size=%s retention=%s interval=%s\n",
                    max_t.c_str(),
                    max_sz.c_str(),
                    max_age.c_str(),
                    interval.c_str());
        if (enable_http) {
            std::printf("inspector UI at http://%s:%u (ui=%s)\n",
                        http_host.c_str(),
                        static_cast<unsigned>(http_server.bound_port()),
                        ui_dir.empty() ? "<fallback>" : ui_dir.c_str());
        }
        std::fflush(stdout);
    }

    server.run(g_stop);

    if (http_thread.joinable()) {
        http_server.wakeup();
        http_thread.join();
    }
    http_server.stop();
    server.stop();

    if (!quiet) {
        const auto st = server.stats();
        std::printf(
            "inspectord stopped (ingested=%" PRIu64 ", invalid=%" PRIu64
            ", overload_dropped=%" PRIu64 ")\n",
            st.ingested_traces,
            st.invalid_frames,
            st.dropped_overload);
    }

    return 0;
}
