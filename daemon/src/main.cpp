#include <sys/stat.h>

#include <atomic>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <cstdlib>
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
        "Usage: %s [--socket <path>] [--db <path>] [--http <host:port>] [--no-http] "
        "[--ui-dir <dir>] [--quiet] [--list [limit]]\n",
        prog);
}

bool dir_exists(const std::string& path) {
    struct stat st {};
    return ::stat(path.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
}

std::string resolve_default_ui_dir(const char* argv0) {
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
        server.set_clear_callback([&]() { http_server.clear_pending_sse(); });
        http_server.set_clear_handler([&]() { return server.clear_and_wait(); });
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
