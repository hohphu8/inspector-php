#include <atomic>
#include <cinttypes>
#include <csignal>
#include <cstdio>
#include <string>
#include <string_view>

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
        "Usage: %s [--socket <path>] [--db <path>] [--quiet] [--list [limit]]\n",
        prog);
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
    bool quiet = false;
    bool list_mode = false;
    size_t list_limit = 20;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--socket" && i + 1 < argc) {
            socket_path = argv[++i];
        } else if (arg == "--db" && i + 1 < argc) {
            db_path = argv[++i];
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
    if (!quiet) {
        server.set_ingest_callback([](int64_t trace_id,
                                      const inspector::TraceData& trace,
                                      const inspector::AnalysisResult& analysis) {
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
        });
    }

    if (!server.start(socket_path)) {
        return 1;
    }

    if (!quiet) {
        std::printf("inspectord listening on %s (db=%s)\n",
                    socket_path.c_str(),
                    db_path.c_str());
        std::fflush(stdout);
    }

    server.run(g_stop);
    server.stop();

    if (!quiet) {
        const auto st = server.stats();
        std::printf("inspectord stopped (ingested=%" PRIu64 ", invalid=%" PRIu64 ")\n",
                    st.ingested_traces,
                    st.invalid_frames);
    }

    return 0;
}
