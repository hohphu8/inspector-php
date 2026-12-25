#include <arpa/inet.h>
#include <netinet/in.h>
#include <sqlite3.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <thread>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/clock.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/runtime.hpp"
#include "inspector/socket_transport.hpp"
#include "inspector/trace_format.hpp"
#include "inspector/trigger.hpp"
#include "inspectord/http_server.hpp"
#include "inspectord/server.hpp"
#include "inspectord/storage.hpp"

#define CHECK(cond)                                                                        \
    do {                                                                                   \
        if (!(cond)) {                                                                     \
            std::fprintf(stderr, "CHECK failed at %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            std::abort();                                                                  \
        }                                                                                  \
    } while (0)

namespace {

std::vector<uint8_t> build_sample_payload(uint32_t pid, const std::string& uri) {
    inspector::Runtime rt;
    CHECK(rt.init(64));
    rt.on_request_begin(true, inspector::Mode::AlwaysOn);

    const uint32_t s1 = rt.intern_symbol(0x100, "App\\Ctrl", "show", "/app/Ctrl.php", 10, 0);
    const uint32_t s2 = rt.intern_symbol(0x200, "App\\Svc", "load", "/app/Svc.php", 25, 0);
    rt.on_func_begin(0xA1, s1, 0);
    rt.on_func_begin(0xA2, s2, 0);
    rt.on_func_end(0xA2, 0);
    rt.on_func_end(0xA1, 0);
    rt.on_request_end();

    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    hdr.pid = pid;
    hdr.wall_start_ns = 1700000000000000000ULL;
    hdr.duration_ns = rt.stats().last_request_duration_ns;
    hdr.peak_memory_bytes = 8 * 1024 * 1024;

    std::vector<uint8_t> bytes;
    CHECK(inspector::serialize_trace(hdr, "GET", uri, rt.symbols(), rt.buffer().view(), bytes));
    rt.shutdown();
    return bytes;
}

void remove_db_files(const std::string& db_path) {
    ::unlink(db_path.c_str());
    ::unlink((db_path + "-wal").c_str());
    ::unlink((db_path + "-shm").c_str());
}

void test_storage_roundtrip() {
    const std::string db_path =
        "/tmp/inspectord_storage_test_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));
    CHECK(storage.count_traces() == 0);

    const std::vector<uint8_t> raw = build_sample_payload(1001, "/orders/42");
    inspector::TraceData trace;
    CHECK(inspector::deserialize_trace(raw, trace));
    const inspector::AnalysisResult analysis = inspector::analyze_trace(trace);

    const int64_t id = storage.insert_trace(trace, analysis, raw);
    CHECK(id == 1);
    CHECK(storage.count_traces() == 1);
    CHECK(storage.count_functions(id) == 2);

    const auto list = storage.list_traces(10);
    CHECK(list.size() == 1);
    CHECK(list[0].id == 1);
    CHECK(list[0].pid == 1001);
    CHECK(list[0].method == "GET");
    CHECK(list[0].uri == "/orders/42");
    CHECK(list[0].total_calls == 2);
    CHECK(list[0].balanced);
    CHECK(!list[0].incomplete);

    std::vector<uint8_t> blob;
    CHECK(storage.get_trace_blob(id, blob));
    CHECK(blob == raw);

    storage.close();
    remove_db_files(db_path);
}

void test_socket_fail_open() {
    const std::vector<uint8_t> raw = build_sample_payload(2002, "/missing");
    const bool ok = inspector::send_frame_unix_socket("/tmp/nonexistent_inspector_test.sock", raw, 5);
    CHECK(!ok);
}

void test_server_concurrent_ingest() {
    const std::string base = "/tmp/inspectord_srv_test_" + std::to_string(::getpid());
    const std::string sock_path = base + ".sock";
    const std::string db_path = base + ".db";
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));

    inspectord::Server server(storage);
    CHECK(server.start(sock_path));

    std::atomic<bool> stop_flag{false};
    std::thread server_thread([&]() { server.run(stop_flag); });

    // 4 concurrent workers x 5 traces = 20 valid traces.
    constexpr int kWorkers = 4;
    constexpr int kPerWorker = 5;
    std::vector<std::thread> workers;
    std::atomic<int> sent_ok{0};

    for (int w = 0; w < kWorkers; ++w) {
        workers.emplace_back([&, w]() {
            for (int r = 0; r < kPerWorker; ++r) {
                const auto raw = build_sample_payload(
                    static_cast<uint32_t>(3000 + w),
                    "/worker/" + std::to_string(w) + "/req/" + std::to_string(r));
                if (inspector::send_frame_unix_socket(sock_path, raw, 200)) {
                    sent_ok.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }

    for (auto& t : workers) {
        t.join();
    }
    CHECK(sent_ok.load() == kWorkers * kPerWorker);

    // Send 1 corrupted frame and verify server rejects it without crashing.
    const std::vector<uint8_t> garbage = {'B', 'A', 'D', '!', 0, 1, 2, 3, 4, 5};
    CHECK(inspector::send_frame_unix_socket(sock_path, garbage, 200));

    // Wait briefly until daemon finishes ingesting all frames.
    for (int i = 0; i < 100; ++i) {
        if (storage.count_traces() >= kWorkers * kPerWorker &&
            server.stats().invalid_frames >= 1) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    stop_flag.store(true, std::memory_order_relaxed);
    server_thread.join();
    server.stop();

    const auto st = server.stats();
    CHECK(st.ingested_traces == static_cast<uint64_t>(kWorkers * kPerWorker));
    CHECK(st.invalid_frames == 1);
    CHECK(st.storage_errors == 0);
    CHECK(storage.count_traces() == kWorkers * kPerWorker);

    // Verify socket file was cleanly removed on stop().
    struct stat sb {};
    CHECK(::lstat(sock_path.c_str(), &sb) != 0);

    storage.close();
    ::unlink((sock_path + ".lock").c_str());
    remove_db_files(db_path);
}

void test_socket_ownership_prevents_hijack() {
    const std::string base = "/tmp/inspectord_owner_test_" + std::to_string(::getpid());
    const std::string sock_path = base + ".sock";
    const std::string db1 = base + "_1.db";
    const std::string db2 = base + "_2.db";
    ::unlink(sock_path.c_str());
    ::unlink((sock_path + ".lock").c_str());
    remove_db_files(db1);
    remove_db_files(db2);

    inspectord::Storage s1;
    inspectord::Storage s2;
    CHECK(s1.open(db1));
    CHECK(s2.open(db2));

    inspectord::Server srv1(s1);
    inspectord::Server srv2(s2);
    CHECK(srv1.start(sock_path));

    // Second daemon must fail to start and must NOT unlink srv1's active socket.
    CHECK(!srv2.start(sock_path));

    std::atomic<bool> stop_flag{false};
    std::thread t([&]() { srv1.run(stop_flag); });

    const auto raw = build_sample_payload(4001, "/still-alive");
    CHECK(inspector::send_frame_unix_socket(sock_path, raw, 200));

    for (int i = 0; i < 100 && s1.count_traces() < 1; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    stop_flag.store(true, std::memory_order_relaxed);
    t.join();
    srv1.stop();

    CHECK(s1.count_traces() == 1);
    CHECK(s2.count_traces() == 0);

    s1.close();
    s2.close();
    ::unlink((sock_path + ".lock").c_str());
    remove_db_files(db1);
    remove_db_files(db2);
}

void test_backpressure_stalled_receiver() {
    const std::string sock_path =
        "/tmp/inspectord_stall_test_" + std::to_string(::getpid()) + ".sock";
    ::unlink(sock_path.c_str());

    const int lfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    CHECK(lfd >= 0);

    // Shrink receive buffer and never call recv() so a large send hits EAGAIN backpressure.
    int rcvbuf = 4096;
    (void)::setsockopt(lfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

    struct sockaddr_un addr {};
    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, sock_path.c_str(), sock_path.size() + 1);
    const socklen_t len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + sock_path.size() + 1);
    CHECK(::bind(lfd, reinterpret_cast<struct sockaddr*>(&addr), len) == 0);
    CHECK(::listen(lfd, 1) == 0);

    // 2 MiB payload guaranteed to exceed local AF_UNIX socket buffer when peer never reads.
    std::vector<uint8_t> big(2U * 1024U * 1024U, 0x42);

    const uint64_t t0 = inspector::monotonic_now_ns();
    const bool ok = inspector::send_frame_unix_socket(sock_path, big, 25);
    const uint64_t elapsed_ms = (inspector::monotonic_now_ns() - t0) / 1'000'000ULL;

    CHECK(!ok);
    CHECK(elapsed_ms < 250);

    ::close(lfd);
    ::unlink(sock_path.c_str());
}

std::string http_request_local(uint16_t port, const std::string& raw_req) {
    const int fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(fd >= 0);

    struct timeval tv {};
    tv.tv_sec = 2;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);

    const ssize_t wn = ::send(fd, raw_req.data(), raw_req.size(), MSG_NOSIGNAL);
    CHECK(wn == static_cast<ssize_t>(raw_req.size()));

    std::string resp;
    char buf[4096];
    while (true) {
        const ssize_t rn = ::recv(fd, buf, sizeof(buf), 0);
        if (rn <= 0) {
            break;
        }
        resp.append(buf, static_cast<size_t>(rn));
    }
    ::close(fd);
    return resp;
}

void test_http_api_and_sse() {
    const std::string db_path =
        "/tmp/inspectord_http_test_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    const auto raw = build_sample_payload(5001, "/practice/77");
    inspector::TraceData trace;
    CHECK(inspector::deserialize_trace(raw, trace));
    const auto analysis = inspector::analyze_trace(trace);
    const int64_t id = writer.insert_trace(trace, analysis, raw);
    CHECK(id == 1);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    CHECK(port > 0);

    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    // 1. Health endpoint
    const std::string health =
        http_request_local(port, "GET /api/health HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(health.find("200 OK") != std::string::npos);
    CHECK(health.find("\"traces\":1") != std::string::npos);

    // 2. List traces with URI filter
    const std::string list =
        http_request_local(port, "GET /api/traces?uri=practice HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(list.find("200 OK") != std::string::npos);
    CHECK(list.find("/practice/77") != std::string::npos);

    // 2b. Verify very long URI, symbol name, and filename never truncate JSON output.
    {
        inspector::Runtime rt;
        CHECK(rt.init(32));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const std::string long_file(400, 'f');
        const std::string long_fn(300, 'n');
        const std::string long_uri = "/" + std::string(600, 'u');
        const uint32_t s = rt.intern_symbol(0x999, "App\\DeepNamespace", long_fn, long_file, 99, 0);
        rt.on_func_begin(0x90, s, 0);
        rt.on_func_end(0x90, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = 0;
        hdr.pid = 5099;
        hdr.duration_ns = rt.stats().last_request_duration_ns;
        std::vector<uint8_t> long_raw;
        CHECK(inspector::serialize_trace(hdr, "GET", long_uri, rt.symbols(), rt.buffer().view(), long_raw));
        inspector::TraceData long_trace;
        CHECK(inspector::deserialize_trace(long_raw, long_trace));
        const int64_t lid = writer.insert_trace(long_trace, inspector::analyze_trace(long_trace), long_raw);
        CHECK(lid == 2);
        rt.shutdown();

        const std::string long_detail = http_request_local(
            port, "GET /api/traces/2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(long_detail.find("200 OK") != std::string::npos);
        CHECK(long_detail.find(long_fn) != std::string::npos);
        CHECK(long_detail.find(long_file) != std::string::npos);
        CHECK(long_detail.find("\"incomplete\":false}]") != std::string::npos);

        const std::string long_chrome = http_request_local(
            port, "GET /api/traces/2/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(long_chrome.find("200 OK") != std::string::npos);
        CHECK(long_chrome.find(long_file) != std::string::npos);
        CHECK(long_chrome.find("]}\n") != std::string::npos);
    }

    // 3. Trace detail JSON (hotspots + call tree nodes + symbols)
    const std::string detail =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(detail.find("200 OK") != std::string::npos);
    CHECK(detail.find("App\\\\Ctrl::show") != std::string::npos);
    CHECK(detail.find("\"nodes\":[") != std::string::npos);
    CHECK(detail.find("\"hotspots\":[") != std::string::npos);

    // 4. Chrome Trace export endpoint
    const std::string chrome = http_request_local(
        port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome.find("200 OK") != std::string::npos);
    CHECK(chrome.find("\"traceEvents\":[") != std::string::npos);

    // 5. Missing trace returns 404
    const std::string missing =
        http_request_local(port, "GET /api/traces/999 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(missing.find("404 Not Found") != std::string::npos);

    // 6. SSE stream receives live notification
    const int sse_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(sse_fd >= 0);
    struct timeval tv {};
    tv.tv_sec = 2;
    (void)::setsockopt(sse_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr) == 1);
    CHECK(::connect(sse_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) == 0);
    const std::string sse_req = "GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(::send(sse_fd, sse_req.data(), sse_req.size(), MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sse_req.size()));

    std::string sse_buf;
    char tmp[1024];
    while (sse_buf.find(": connected") == std::string::npos) {
        const ssize_t n = ::recv(sse_fd, tmp, sizeof(tmp), 0);
        CHECK(n > 0);
        sse_buf.append(tmp, static_cast<size_t>(n));
    }

    inspectord::StoredTraceSummary live_msg;
    live_msg.id = 2;
    live_msg.pid = 5002;
    live_msg.method = "POST";
    live_msg.uri = "/live/stream";
    live_msg.total_calls = 5;
    http.notify_trace(live_msg);

    while (sse_buf.find("/live/stream") == std::string::npos) {
        const ssize_t n = ::recv(sse_fd, tmp, sizeof(tmp), 0);
        CHECK(n > 0);
        sse_buf.append(tmp, static_cast<size_t>(n));
    }
    CHECK(sse_buf.find("event: trace") != std::string::npos);
    ::close(sse_fd);

    // 7. DELETE /api/traces clears DB
    const std::string cleared =
        http_request_local(port, "DELETE /api/traces HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cleared.find("200 OK") != std::string::npos);
    CHECK(writer.count_traces() == 0);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();

    remove_db_files(db_path);
}

void test_http_queries_and_sqlite_migration() {
    const std::string db_path =
        "/tmp/inspectord_sql_mig_test_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    // 1. Build a v2 trace with 1 SQL error, then insert it into a legacy DB missing query_errors
    // to verify one-time schema migration + backfill from raw_trace blobs.
    inspector::Runtime rt;
    CHECK(rt.init(64));
    rt.on_request_begin(true, inspector::Mode::AlwaysOn);
    const uint32_t s1 = rt.intern_symbol(0x100, "App\\Post", "index", "/app/Post.php", 10, 0);
    rt.on_func_begin(0xA1, s1, 0);
    rt.on_pdo_prepare_begin(0xB1, "SELECT * FROM comments WHERE post_id = ?");
    rt.on_pdo_prepare_end(0xB1, 101);
    for (int i = 0; i < 4; ++i) {
        rt.on_pdo_query_begin(0xC1 + static_cast<uintptr_t>(i),
                              inspector::QueryOp::Execute,
                              "",
                              101,
                              "/app/Post.php",
                              28,
                              "App\\Post::index");
        rt.on_pdo_query_end(0xC1 + static_cast<uintptr_t>(i), i == 3);
    }
    rt.on_func_end(0xA1, 0);
    rt.on_request_end();

    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
    hdr.pid = 6001;
    hdr.duration_ns = rt.stats().last_request_duration_ns;
    std::vector<uint8_t> raw;
    CHECK(inspector::serialize_trace(
        hdr, "GET", "/posts", rt.symbols(), rt.buffer().view(), raw, rt.queries()));
    rt.shutdown();

    {
        sqlite3* legacy = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &legacy) == SQLITE_OK);
        const char* legacy_ddl =
            "CREATE TABLE traces ("
            "  id INTEGER PRIMARY KEY AUTOINCREMENT,"
            "  pid INTEGER NOT NULL,"
            "  mode INTEGER NOT NULL,"
            "  flags INTEGER NOT NULL,"
            "  method TEXT NOT NULL,"
            "  uri TEXT NOT NULL,"
            "  wall_start_ns INTEGER NOT NULL,"
            "  duration_ns INTEGER NOT NULL,"
            "  peak_memory_bytes INTEGER NOT NULL,"
            "  symbol_count INTEGER NOT NULL,"
            "  event_count INTEGER NOT NULL,"
            "  dropped_events INTEGER NOT NULL,"
            "  total_calls INTEGER NOT NULL,"
            "  balanced INTEGER NOT NULL,"
            "  incomplete INTEGER NOT NULL,"
            "  fiber_switches INTEGER NOT NULL,"
            "  query_count INTEGER NOT NULL DEFAULT 0,"
            "  query_time_ns INTEGER NOT NULL DEFAULT 0,"
            "  n_plus_one_count INTEGER NOT NULL DEFAULT 0,"
            "  top_symbol TEXT NOT NULL DEFAULT '',"
            "  top_self_ns INTEGER NOT NULL DEFAULT 0,"
            "  raw_trace BLOB NOT NULL,"
            "  created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))"
            ");";
        CHECK(sqlite3_exec(legacy, legacy_ddl, nullptr, nullptr, nullptr) == SQLITE_OK);

        // Insert historical row with query_count=4, n_plus_one_count=1, but no query_errors column yet.
        sqlite3_stmt* ins = nullptr;
        const char* ins_sql =
            "INSERT INTO traces (pid, mode, flags, method, uri, wall_start_ns, duration_ns, "
            "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, balanced, "
            "incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, raw_trace) "
            "VALUES (6001, 0, 0, 'GET', '/posts', 100, 1000, 1024, 1, 4, 0, 1, 1, 0, 0, 4, 500, 1, ?1);";
        CHECK(sqlite3_prepare_v2(legacy, ins_sql, -1, &ins, nullptr) == SQLITE_OK);
        CHECK(sqlite3_bind_blob(ins, 1, raw.data(), static_cast<int>(raw.size()), SQLITE_TRANSIENT) ==
              SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        sqlite3_finalize(ins);
        // Install a fault-injection trigger to simulate an UPDATE failure mid-migration.
        const char* fault_trigger =
            "CREATE TRIGGER fail_backfill BEFORE UPDATE ON traces BEGIN "
            "  SELECT RAISE(ABORT, 'simulated backfill failure'); "
            "END;";
        CHECK(sqlite3_exec(legacy, fault_trigger, nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(legacy);
    }

    // 2a. First open must fail cleanly when backfill fails, leaving user_version < 2.
    inspectord::Storage writer;
    CHECK(!writer.open(db_path));

    // Remove the fault trigger; column already exists, so retry MUST still run via user_version < 2!
    {
        sqlite3* db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &db) == SQLITE_OK);
        CHECK(sqlite3_exec(db, "DROP TRIGGER fail_backfill;", nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(db);
    }

    // 2b. Second open must recover, backfill query_errors=1 from raw_trace, and advance user_version!
    CHECK(writer.open(db_path));

    const auto summaries = writer.list_traces(10);
    CHECK(summaries.size() == 1);
    CHECK(summaries[0].id == 1);
    CHECK(summaries[0].query_count == 4);
    CHECK(summaries[0].n_plus_one_count == 1);
    CHECK(summaries[0].query_errors == 1);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string list =
        http_request_local(port, "GET /api/traces HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(list.find("\"query_count\":4") != std::string::npos);
    CHECK(list.find("\"n_plus_one_count\":1") != std::string::npos);
    CHECK(list.find("\"query_errors\":1") != std::string::npos);

    const std::string detail =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(detail.find("\"queries\":[") != std::string::npos);
    CHECK(detail.find("\"query_groups\":[") != std::string::npos);
    CHECK(detail.find("\"is_n_plus_one\":true") != std::string::npos);
    CHECK(detail.find("\"origin_line\":28") != std::string::npos);

    const std::string chrome =
        http_request_local(port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome.find("\"cat\":\"sql\"") != std::string::npos);
    CHECK(chrome.find("SQL Queries") != std::string::npos);

    // 3. Insert a second trace (N+1 fixed with single query) and verify GET /api/compare.
    {
        inspector::Runtime rt2;
        CHECK(rt2.init(64));
        rt2.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t s1 = rt2.intern_symbol(0x100, "App\\Post", "index", "/app/Post.php", 10, 0);
        rt2.on_func_begin(0xA1, s1, 0);
        rt2.on_pdo_query_begin(0xD1,
                               inspector::QueryOp::Query,
                               "SELECT * FROM comments WHERE post_id IN (1, 2, 3, 4)",
                               0,
                               "/app/Post.php",
                               29,
                               "App\\Post::index");
        rt2.on_pdo_query_end(0xD1, false);
        rt2.on_func_end(0xA1, 0);
        rt2.on_request_end();

        inspector::TraceHeader hdr2{};
        hdr2.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr2.pid = 6002;
        hdr2.duration_ns = rt2.stats().last_request_duration_ns;
        std::vector<uint8_t> raw2;
        CHECK(inspector::serialize_trace(
            hdr2, "GET", "/posts", rt2.symbols(), rt2.buffer().view(), raw2, rt2.queries()));
        rt2.shutdown();

        inspector::TraceData t2;
        CHECK(inspector::deserialize_trace(raw2, t2));
        const int64_t id2 = writer.insert_trace(t2, inspector::analyze_trace(t2), raw2);
        CHECK(id2 == 2);
    }

    const std::string cmp_ok = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_ok.find("200 OK") != std::string::npos);
    CHECK(cmp_ok.find("\"total_queries\":-3") != std::string::npos);
    CHECK(cmp_ok.find("\"fixed_n_plus_one\":1") != std::string::npos);
    CHECK(cmp_ok.find("\"functions\":[") != std::string::npos);
    CHECK(cmp_ok.find("\"queries\":[") != std::string::npos);

    const std::string cmp_bad =
        http_request_local(port, "GET /api/compare?base=abc&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_bad.find("400 Bad Request") != std::string::npos);

    const std::string cmp_overflow = http_request_local(
        port, "GET /api/compare?base=1&target=9223372036854775808 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_overflow.find("400 Bad Request") != std::string::npos);

    const std::string cmp_nul =
        http_request_local(port, "GET /api/compare?base=1&target=2%00x HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_nul.find("400 Bad Request") != std::string::npos);

    const std::string cmp_space =
        http_request_local(port, "GET /api/compare?base=1&target=%202 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_space.find("400 Bad Request") != std::string::npos);

    const std::string cmp_missing =
        http_request_local(port, "GET /api/compare?base=1&target=999 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_missing.find("404 Not Found") != std::string::npos);

    const std::string cmp_max_i64 = http_request_local(
        port, "GET /api/compare?base=1&target=9223372036854775807 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_max_i64.find("404 Not Found") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();

    remove_db_files(db_path);
}

void test_large_deep_frame_burst_ingest() {
    const std::string base = "/tmp/inspectord_large_burst_" + std::to_string(::getpid());
    const std::string sock_path = base + ".sock";
    const std::string db_path = base + ".db";
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);

    // Build a ~1.1 MiB deep-style trace (65,536 events) matching real Laravel deep traces.
    inspector::Runtime rt;
    CHECK(rt.init(65536));
    rt.on_request_begin(true, inspector::Mode::Deep);
    const uint32_t sym = rt.intern_symbol(0xCAFE, "App\\Controller", "index", "/app/index.php", 10, 0);
    for (int i = 0; i < 32768; ++i) {
        rt.on_func_begin(0x5000, sym, 0);
        rt.on_func_end(0x5000, 0);
    }
    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::Deep);
    hdr.pid = 7777;
    hdr.duration_ns = 25'000'000ULL;
    hdr.peak_memory_bytes = 8U * 1024U * 1024U;
    std::vector<uint8_t> big_payload;
    CHECK(inspector::serialize_trace(hdr, "GET", "/laravel-deep", rt.symbols(), rt.buffer().view(), big_payload));
    CHECK(big_payload.size() > 1'000'000U);
    rt.on_request_end(inspector::RequestMeta{});
    rt.shutdown();

    inspectord::Storage storage;
    CHECK(storage.open(db_path));
    inspectord::Server server(storage);
    CHECK(server.start(sock_path));

    std::atomic<bool> stop_flag{false};
    std::thread server_thread([&]() { server.run(stop_flag); });

    constexpr int kBurst = 8;
    std::vector<std::thread> senders;
    std::atomic<int> sent_ok{0};
    for (int i = 0; i < kBurst; ++i) {
        senders.emplace_back([&]() {
            if (inspector::send_frame_unix_socket(sock_path, big_payload, 50)) {
                sent_ok.fetch_add(1, std::memory_order_relaxed);
            }
        });
    }
    for (auto& t : senders) {
        t.join();
    }
    CHECK(sent_ok.load() == kBurst);

    for (int i = 0; i < 200; ++i) {
        if (storage.count_traces() >= kBurst) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    stop_flag.store(true, std::memory_order_relaxed);
    server_thread.join();
    server.stop();

    const auto st = server.stats();
    CHECK(st.ingested_traces == static_cast<uint64_t>(kBurst));
    CHECK(st.invalid_frames == 0);
    CHECK(st.dropped_overload == 0);
    CHECK(st.storage_errors == 0);
    CHECK(storage.count_traces() == kBurst);

    storage.close();
    remove_db_files(db_path);
}

void test_clear_synchronizes_with_background_ingest() {
    const std::string base = "/tmp/inspectord_clear_sync_" + std::to_string(::getpid());
    const std::string sock_path = base + ".sock";
    const std::string db_path = base + ".db";
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);

    // Build a large deep-style trace so ingest_worker has real work queued when Clear fires.
    inspector::Runtime rt;
    CHECK(rt.init(65536));
    rt.on_request_begin(true, inspector::Mode::Deep);
    const uint32_t sym = rt.intern_symbol(0xBEEF, "App\\Ctrl", "work", "/app/w.php", 10, 0);
    for (int i = 0; i < 32768; ++i) {
        rt.on_func_begin(0x6000, sym, 0);
        rt.on_func_end(0x6000, 0);
    }
    inspector::TraceHeader hdr{};
    hdr.mode = static_cast<uint8_t>(inspector::Mode::Deep);
    hdr.pid = 8888;
    hdr.duration_ns = 15'000'000ULL;
    hdr.peak_memory_bytes = 4U * 1024U * 1024U;
    std::vector<uint8_t> big_payload;
    CHECK(inspector::serialize_trace(hdr, "GET", "/pre-clear", rt.symbols(), rt.buffer().view(), big_payload));
    rt.on_request_end(inspector::RequestMeta{});
    rt.shutdown();

    const auto post_clear_payload = build_sample_payload(8889, "/post-clear");

    inspectord::Storage storage;
    CHECK(storage.open(db_path));
    inspectord::Server server(storage);
    std::atomic<int> clear_cb_calls{0};
    server.set_clear_callback([&]() { clear_cb_calls.fetch_add(1, std::memory_order_relaxed); });
    CHECK(server.start(sock_path));

    std::atomic<bool> stop_flag{false};
    std::thread server_thread([&]() { server.run(stop_flag); });

    // Blast 12 large frames then immediately call clear_and_wait().
    for (int i = 0; i < 12; ++i) {
        CHECK(inspector::send_frame_unix_socket(sock_path, big_payload, 100));
    }
    CHECK(server.clear_and_wait());
    CHECK(clear_cb_calls.load() == 1);
    CHECK(storage.count_traces() == 0);

    // Give ingest worker time to ensure zero pre-clear traces reappear.
    std::this_thread::sleep_for(std::chrono::milliseconds(150));
    CHECK(storage.count_traces() == 0);

    // Send a new trace AFTER Clear and verify it is preserved.
    CHECK(inspector::send_frame_unix_socket(sock_path, post_clear_payload, 100));
    for (int i = 0; i < 100; ++i) {
        if (storage.count_traces() >= 1) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    stop_flag.store(true, std::memory_order_relaxed);
    server_thread.join();
    server.stop();

    CHECK(storage.count_traces() == 1);
    const auto list = storage.list_traces(10);
    CHECK(list.size() == 1);
    CHECK(list[0].uri == "/post-clear");

    storage.close();
    remove_db_files(db_path);
}

void test_failed_clear_preserves_queue_and_header_only_eof_counts_invalid() {
    const std::string base = "/tmp/inspectord_clear_fail_" + std::to_string(::getpid());
    const std::string sock_path = base + ".sock";
    const std::string db_path = base + ".db";
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));

    // Seed 1 trace and install a trigger that forces DELETE FROM traces to fail.
    const auto seed_payload = build_sample_payload(9001, "/seed");
    inspector::TraceData seed_trace;
    CHECK(inspector::deserialize_trace(seed_payload, seed_trace));
    CHECK(storage.insert_trace(seed_trace, inspector::analyze_trace(seed_trace), seed_payload) == 1);

    sqlite3* raw_db = nullptr;
    CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
    CHECK(sqlite3_exec(raw_db,
                       "CREATE TRIGGER block_clear BEFORE DELETE ON traces "
                       "BEGIN SELECT RAISE(ABORT, 'clear blocked'); END;",
                       nullptr,
                       nullptr,
                       nullptr) == SQLITE_OK);

    inspectord::Server server(storage);
    std::atomic<int> clear_cb_calls{0};
    server.set_clear_callback([&]() { clear_cb_calls.fetch_add(1, std::memory_order_relaxed); });
    CHECK(server.start(sock_path));

    std::atomic<bool> stop_flag{false};
    std::thread server_thread([&]() { server.run(stop_flag); });

    // Send 1 header-only truncated frame (4-byte length = 64, then immediate EOF).
    {
        const int cfd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
        CHECK(cfd >= 0);
        struct sockaddr_un addr {};
        addr.sun_family = AF_UNIX;
        std::memcpy(addr.sun_path, sock_path.data(), sock_path.size() + 1);
        const socklen_t alen =
            static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + sock_path.size() + 1);
        CHECK(::connect(cfd, reinterpret_cast<struct sockaddr*>(&addr), alen) == 0);
        const uint32_t len = 64;
        CHECK(::send(cfd, &len, sizeof(len), MSG_NOSIGNAL) == static_cast<ssize_t>(sizeof(len)));
        ::close(cfd);
    }

    // Queue 4 valid traces, then trigger Clear while DELETE is blocked -> must fail AND keep them.
    for (int i = 0; i < 4; ++i) {
        const auto p = build_sample_payload(static_cast<uint32_t>(9100 + i),
                                            "/queued/" + std::to_string(i));
        CHECK(inspector::send_frame_unix_socket(sock_path, p, 100));
    }

    CHECK(!server.clear_and_wait());
    CHECK(clear_cb_calls.load() == 0);

    for (int i = 0; i < 100; ++i) {
        if (storage.count_traces() >= 5 && server.stats().invalid_frames >= 1) {
            break;
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }

    stop_flag.store(true, std::memory_order_relaxed);
    server_thread.join();
    server.stop();

    CHECK(storage.count_traces() == 5);
    CHECK(server.stats().invalid_frames == 1);

    sqlite3_close(raw_db);
    storage.close();
    remove_db_files(db_path);
}

void test_http_outbound_storage_api_and_compare() {
    const std::string db_path =
        "/tmp/inspectord_http_outbound_test_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    auto make_http_trace = [](const std::string& uri, int repeat_calls, bool with_error) {
        inspector::Runtime rt;
        CHECK(rt.init(64));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t s1 = rt.intern_symbol(0x900, "App\\Svc", "callApi", "/app/Svc.php", 10, 0);
        rt.on_func_begin(0xE1, s1, 0);
        for (int i = 0; i < repeat_calls; ++i) {
            rt.on_curl_exec_begin(0xF00 + static_cast<uintptr_t>(i),
                                  10,
                                  "/app/Svc.php",
                                  18,
                                  "App\\Svc::callApi");
            inspector::HttpExecResult r;
            r.method = "GET";
            const std::string u = "https://api.payment.test/v1/items/" + std::to_string(i + 1);
            r.raw_url = u;
            r.dns_ns = 1'000'000ULL;
            r.connect_ns = 2'000'000ULL;
            r.tls_ns = 3'000'000ULL;
            r.ttfb_ns = 20'000'000ULL;
            r.download_ns = 500'000ULL;
            r.download_bytes = 256;
            r.status_code = 200;
            rt.on_curl_exec_end(0xF00 + static_cast<uintptr_t>(i), r);
        }
        if (with_error) {
            rt.on_curl_exec_begin(0xF99, 20, "/app/Svc.php", 25, "App\\Svc::callApi");
            inspector::HttpExecResult r;
            r.method = "POST";
            r.raw_url = "https://api.payment.test/v1/charges";
            r.status_code = 500;
            r.upload_bytes = 128;
            rt.on_curl_exec_end(0xF99, r);
        }
        rt.on_func_end(0xE1, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 6101;
        hdr.duration_ns = 40'000'000ULL;
        hdr.peak_memory_bytes = 4 * 1024 * 1024;
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(
            hdr, "GET", uri, rt.symbols(), rt.buffer().view(), raw, rt.queries(), rt.http_requests()));
        rt.shutdown();
        return raw;
    };

    const auto raw_base = make_http_trace("/http-base", 3, true);
    const auto raw_target = make_http_trace("/http-target", 1, false);

    inspectord::Storage writer;
    CHECK(writer.open(db_path));
    inspector::TraceData tb;
    inspector::TraceData tt;
    CHECK(inspector::deserialize_trace(raw_base, tb));
    CHECK(inspector::deserialize_trace(raw_target, tt));
    CHECK(writer.insert_trace(tb, inspector::analyze_trace(tb), raw_base) == 1);
    CHECK(writer.insert_trace(tt, inspector::analyze_trace(tt), raw_target) == 2);

    inspectord::StoredTraceSummary sum;
    CHECK(writer.get_trace_summary(1, sum));
    CHECK(sum.http_count == 4);
    CHECK(sum.http_errors == 1);
    CHECK(sum.http_repeated_count == 1);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string detail =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(detail.find("200 OK") != std::string::npos);
    CHECK(detail.find("\"http_requests\":[") != std::string::npos);
    CHECK(detail.find("\"http_groups\":[") != std::string::npos);
    CHECK(detail.find("api.payment.test") != std::string::npos);
    CHECK(detail.find("\"is_repeated\":true") != std::string::npos);

    const std::string chrome =
        http_request_local(port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome.find("HTTP Outbound") != std::string::npos);

    const std::string cmp =
        http_request_local(port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp.find("200 OK") != std::string::npos);
    CHECK(cmp.find("\"total_http_requests\":-3") != std::string::npos);
    CHECK(cmp.find("\"http_wall_ns\":") != std::string::npos);
    CHECK(cmp.find("\"http_errors\":-1") != std::string::npos);
    CHECK(cmp.find("\"fixed_repeated_http\":1") != std::string::npos);
    CHECK(cmp.find("\"http_requests\":[") != std::string::npos);

    // 4. Verify concurrent async HTTP requests expose async_http_requests, http_wall_ns,
    //    http_max_concurrency, and negative http_wall_ns delta vs sequential baseline.
    {
        auto make_raw_custom_http = [](const std::string& uri,
                                       const std::vector<inspector::HttpRecord>& reqs) {
            inspector::SymbolTable syms;
            const uint32_t s1 = syms.intern(0x950, "App\\Pool", "run", "/app/Pool.php", 10, 0);
            std::vector<inspector::Event> evs;
            evs.push_back(inspector::Event{0, 0, 0, inspector::EventType::RequestBegin, 0});
            evs.push_back(inspector::Event{1'000'000ULL, s1, 0, inspector::EventType::FuncBegin, 0});
            evs.push_back(inspector::Event{95'000'000ULL, s1, 0, inspector::EventType::FuncEnd, 0});
            evs.push_back(inspector::Event{96'000'000ULL, 0, 0, inspector::EventType::RequestEnd, 0});

            inspector::TraceHeader hdr{};
            hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
            hdr.pid = 6102;
            hdr.duration_ns = 96'000'000ULL;
            hdr.peak_memory_bytes = 4 * 1024 * 1024;
            std::vector<uint8_t> raw;
            CHECK(inspector::serialize_trace(hdr, "GET", uri, syms, evs, raw, {}, reqs));
            return raw;
        };

        std::vector<inspector::HttpRecord> serial_reqs;
        std::vector<inspector::HttpRecord> async_reqs;
        for (int i = 0; i < 3; ++i) {
            inspector::HttpRecord s;
            s.start_ns = 1'000'000ULL + static_cast<uint64_t>(i) * 30'000'000ULL;
            s.duration_ns = 30'000'000ULL;
            s.status_code = 200;
            s.method = "GET";
            s.host = "api.pool.test";
            s.path = "/v1/item/" + std::to_string(i + 1);
            s.origin_file = "/app/Pool.php";
            s.origin_line = 20;
            s.origin_func = "App\\Pool::run";
            serial_reqs.push_back(s);

            inspector::HttpRecord a = s;
            a.start_ns = 1'000'000ULL + static_cast<uint64_t>(i) * 2'000'000ULL;
            a.flags = static_cast<uint8_t>(inspector::HttpFlags::Async);
            async_reqs.push_back(a);
        }

        const auto raw_serial = make_raw_custom_http("/pool-serial", serial_reqs);
        const auto raw_async = make_raw_custom_http("/pool-async", async_reqs);
        inspector::TraceData ts;
        inspector::TraceData ta;
        CHECK(inspector::deserialize_trace(raw_serial, ts));
        CHECK(inspector::deserialize_trace(raw_async, ta));
        const int64_t id_serial = writer.insert_trace(ts, inspector::analyze_trace(ts), raw_serial);
        const int64_t id_async = writer.insert_trace(ta, inspector::analyze_trace(ta), raw_async);
        CHECK(id_serial == 3);
        CHECK(id_async == 4);

        const std::string detail_async =
            http_request_local(port, "GET /api/traces/4 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(detail_async.find("\"async_http_requests\":3") != std::string::npos);
        CHECK(detail_async.find("\"http_wall_ns\":34000000") != std::string::npos);
        CHECK(detail_async.find("\"http_max_concurrency\":3") != std::string::npos);
        CHECK(detail_async.find("\"async\":true") != std::string::npos);

        const std::string chrome_async = http_request_local(
            port, "GET /api/traces/4/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(chrome_async.find("\"async\":true") != std::string::npos);

        const std::string cmp_pool = http_request_local(
            port, "GET /api/compare?base=3&target=4 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(cmp_pool.find("200 OK") != std::string::npos);
        CHECK(cmp_pool.find("\"total_http_ns\":0") != std::string::npos);
        CHECK(cmp_pool.find("\"http_wall_ns\":-56000000") != std::string::npos);
    }

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();

    // Verify v3 -> v4 schema migration backfills http_* columns from raw_trace blobs.
    {
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        CHECK(sqlite3_exec(raw_db,
                           "UPDATE traces SET http_count = 0, http_time_ns = 0, "
                           "http_errors = 0, http_repeated_count = 0; "
                           "PRAGMA user_version = 3;",
                           nullptr,
                           nullptr,
                           nullptr) == SQLITE_OK);
        sqlite3_close(raw_db);

        inspectord::Storage migrated;
        CHECK(migrated.open(db_path));
        inspectord::StoredTraceSummary backfilled;
        CHECK(migrated.get_trace_summary(1, backfilled));
        CHECK(backfilled.http_count == 4);
        CHECK(backfilled.http_errors == 1);
        CHECK(backfilled.http_repeated_count == 1);
        migrated.close();
    }

    remove_db_files(db_path);
}

void test_memory_v4_api_chrome_trace_and_compare() {
    const std::string db_path =
        "/tmp/inspectord_mem_v4_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    auto make_trace = [](const char* uri, int64_t alloc_b, int64_t free_b, bool with_mem) {
        inspector::Runtime rt;
        CHECK(rt.init(32, with_mem));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn, 1'000'000);
        const uint32_t s_alloc = rt.intern_symbol(0x901, "App\\Mem", "allocFn", "/app/Mem.php", 10, 0);
        const uint32_t s_free = rt.intern_symbol(0x902, "App\\Mem", "freeFn", "/app/Mem.php", 20, 0);

        rt.on_func_begin(0xF1, s_alloc, 0, 1'000'000);
        rt.on_func_end(0xF1, 0, 1'000'000 + alloc_b);
        rt.on_func_begin(0xF2, s_free, 0, 1'000'000 + alloc_b);
        rt.on_func_end(0xF2, 0, 1'000'000 + alloc_b - free_b);

        inspector::RequestMeta meta{};
        meta.end_memory_bytes = 1'000'000 + alloc_b - free_b;
        rt.on_request_end(meta);

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7100;
        hdr.duration_ns = 5'000'000ULL;
        hdr.peak_memory_bytes = static_cast<uint64_t>(1'000'000 + alloc_b);
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(hdr,
                                         "GET",
                                         uri,
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         raw,
                                         {},
                                         {},
                                         rt.buffer().memory_view()));
        rt.shutdown();
        return raw;
    };

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    auto ingest = [&](const std::vector<uint8_t>& raw) -> int64_t {
        inspector::TraceData tr;
        CHECK(inspector::deserialize_trace(raw, tr));
        return writer.insert_trace(tr, inspector::analyze_trace(tr), raw);
    };

    const int64_t id_base = ingest(make_trace("/mem-base", 262'144, 65'536, true));
    const int64_t id_opt = ingest(make_trace("/mem-opt", 65'536, 65'536, true));
    const auto raw_nomem = make_trace("/mem-off", 65'536, 0, false);
    const int64_t id_nomem = ingest(raw_nomem);
    CHECK(id_base == 1 && id_opt == 2 && id_nomem == 3);

    // #4: Truncated trace missing RequestEnd (capacity=3 -> RequestBegin + allocFn Begin/End only).
    int64_t id_no_end = 0;
    {
        inspector::Runtime rt;
        CHECK(rt.init(3, true));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn, 1'000'000);
        const uint32_t s_alloc = rt.intern_symbol(0x901, "App\\Mem", "allocFn", "/app/Mem.php", 10, 0);
        rt.on_func_begin(0xF1, s_alloc, 0, 1'000'000);
        rt.on_func_end(0xF1, 0, 1'065'536);
        inspector::RequestMeta meta{};
        meta.end_memory_bytes = 2'000'000;
        rt.on_request_end(meta);  // RequestEnd dropped by capacity=3!

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.flags = static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        hdr.pid = 7101;
        hdr.duration_ns = 5'000'000ULL;
        hdr.dropped_events = rt.buffer().dropped();
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(hdr,
                                         "GET",
                                         "/mem-no-end",
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         raw,
                                         {},
                                         {},
                                         rt.buffer().memory_view()));
        rt.shutdown();
        id_no_end = ingest(raw);
        CHECK(id_no_end == 4);
    }

    // #5: Legacy v3 payload with reserved bit 4 set -> list/detail/compare all report has_memory=false,
    // while raw_trace BLOB remains byte-for-byte identical.
    int64_t id_v3_bit4 = 0;
    std::vector<uint8_t> raw_v3_bit4 = raw_nomem;
    {
        CHECK(raw_v3_bit4.size() >= 52);
        raw_v3_bit4.resize(raw_v3_bit4.size() - 52);  // drop v5..v8 empty sections (12B + 40B TraceContextRecordHeader)
        inspector::TraceHeader h3{};
        std::memcpy(&h3, raw_v3_bit4.data(), sizeof(h3));
        h3.version = inspector::kTraceFormatVersionV3;
        h3.flags = static_cast<uint8_t>(h3.flags | static_cast<uint8_t>(inspector::TraceFlags::HasMemory));
        std::memcpy(raw_v3_bit4.data(), &h3, sizeof(h3));
        id_v3_bit4 = ingest(raw_v3_bit4);
        CHECK(id_v3_bit4 == 5);

        std::vector<uint8_t> stored_blob;
        CHECK(writer.get_trace_blob(id_v3_bit4, stored_blob));
        CHECK(stored_blob == raw_v3_bit4);
    }

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string list =
        http_request_local(port, "GET /api/traces HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(list.find("\"has_memory\":true") != std::string::npos);
    CHECK(list.find("\"has_memory\":false") != std::string::npos);
    // Trace #5 is newest (first in list) and MUST report has_memory:false despite v3 reserved bit 4.
    const size_t pos_id5 = list.find("\"id\":5");
    CHECK(pos_id5 != std::string::npos);
    CHECK(list.find("\"has_memory\":false", pos_id5) < list.find("\"id\":4", pos_id5));

    const std::string det_mem =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det_mem.find("\"has_memory\":true") != std::string::npos);
    CHECK(det_mem.find("\"has_total_net_memory\":true") != std::string::npos);
    CHECK(det_mem.find("\"total_net_memory_bytes\":196608") != std::string::npos);
    CHECK(det_mem.find("\"net_memory_bytes\":262144") != std::string::npos);
    CHECK(det_mem.find("\"net_memory_bytes\":-65536") != std::string::npos);
    CHECK(det_mem.find("\"self_memory_bytes\":-65536") != std::string::npos);
    CHECK(det_mem.find("\"max_net_memory_bytes\":-65536") != std::string::npos);
    CHECK(det_mem.find("\"min_net_memory_bytes\":-65536") != std::string::npos);

    const std::string det_nomem =
        http_request_local(port, "GET /api/traces/3 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det_nomem.find("\"has_memory\":false") != std::string::npos);
    CHECK(det_nomem.find("\"has_total_net_memory\":false") != std::string::npos);
    CHECK(det_nomem.find("\"total_net_memory_bytes\":null") != std::string::npos);
    CHECK(det_nomem.find("\"net_memory_bytes\":null") != std::string::npos);
    CHECK(det_nomem.find("\"self_memory_bytes\":null") != std::string::npos);

    const std::string det_no_end =
        http_request_local(port, "GET /api/traces/4 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det_no_end.find("\"has_memory\":true") != std::string::npos);
    CHECK(det_no_end.find("\"has_total_net_memory\":false") != std::string::npos);
    CHECK(det_no_end.find("\"total_net_memory_bytes\":null") != std::string::npos);
    CHECK(det_no_end.find("\"net_memory_bytes\":65536") != std::string::npos);

    const std::string det_v3_bit4 =
        http_request_local(port, "GET /api/traces/5 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det_v3_bit4.find("\"has_memory\":false") != std::string::npos);

    const std::string chrome_mem =
        http_request_local(port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome_mem.find("\"net_mem_b\":262144") != std::string::npos);
    CHECK(chrome_mem.find("\"net_mem_b\":-65536") != std::string::npos);

    const std::string chrome_nomem =
        http_request_local(port, "GET /api/traces/3/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome_nomem.find("net_mem_b") == std::string::npos);

    const std::string cmp_mem = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_mem.find("200 OK") != std::string::npos);
    CHECK(cmp_mem.find("\"memory_comparable\":true") != std::string::npos);
    CHECK(cmp_mem.find("\"total_net_memory_comparable\":true") != std::string::npos);
    CHECK(cmp_mem.find("\"net_memory_bytes\":-196608") != std::string::npos);
    CHECK(cmp_mem.find("\"delta_self_memory_bytes\":-196608") != std::string::npos);
    CHECK(cmp_mem.find("\"delta_net_memory_bytes\":-196608") != std::string::npos);

    const std::string cmp_no_end = http_request_local(
        port, "GET /api/compare?base=1&target=4 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_no_end.find("200 OK") != std::string::npos);
    CHECK(cmp_no_end.find("\"memory_comparable\":true") != std::string::npos);
    CHECK(cmp_no_end.find("\"total_net_memory_comparable\":false") != std::string::npos);
    CHECK(cmp_no_end.find("\"net_memory_bytes\":null") != std::string::npos);
    CHECK(cmp_no_end.find("\"delta_self_memory_bytes\":-196608") != std::string::npos);

    const std::string cmp_v3_bit4 = http_request_local(
        port, "GET /api/compare?base=5&target=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_v3_bit4.find("200 OK") != std::string::npos);
    CHECK(cmp_v3_bit4.find("\"base_has_memory\":false") != std::string::npos);
    CHECK(cmp_v3_bit4.find("\"memory_comparable\":false") != std::string::npos);
    CHECK(cmp_v3_bit4.find("\"total_net_memory_comparable\":false") != std::string::npos);

    const std::string cmp_mixed = http_request_local(
        port, "GET /api/compare?base=1&target=3 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_mixed.find("200 OK") != std::string::npos);
    CHECK(cmp_mixed.find("\"base_has_memory\":true") != std::string::npos);
    CHECK(cmp_mixed.find("\"target_has_memory\":false") != std::string::npos);
    CHECK(cmp_mixed.find("\"memory_comparable\":false") != std::string::npos);
    CHECK(cmp_mixed.find("\"total_net_memory_comparable\":false") != std::string::npos);
    CHECK(cmp_mixed.find("\"net_memory_bytes\":null") != std::string::npos);
    CHECK(cmp_mixed.find("\"delta_self_memory_bytes\":null") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();
    remove_db_files(db_path);
}

void test_mysqli_driver_api_chrome_trace_and_compare() {
    const std::string db_path =
        "/tmp/inspectord_mysqli_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    const uint8_t kMysqli = static_cast<uint8_t>(inspector::QueryFlags::DriverMySQLi);

    auto make_trace = [&](const char* uri, bool with_n1) {
        inspector::Runtime rt;
        CHECK(rt.init(64, false));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t sym = rt.intern_symbol(0x950, "App\\Db", "run", "/app/Db.php", 10, 0);
        rt.on_func_begin(0xF1, sym, 0);
        // Mixed PDO + MySQLi ops in one trace.
        rt.on_pdo_query_begin(0x1, inspector::QueryOp::Query, "SELECT 1", 0, "/app/Db.php", 12, "App\\Db::run", 0);
        rt.on_pdo_query_end(0x1, false);
        rt.on_pdo_query_begin(0x2, inspector::QueryOp::RealQuery, "SELECT 2", 0, "/app/Db.php", 14, "App\\Db::run", kMysqli);
        rt.on_pdo_query_end(0x2, false);
        rt.on_pdo_query_begin(0x3, inspector::QueryOp::MultiQuery, "SELECT 3; SELECT 4", 0, "/app/Db.php", 16, "App\\Db::run", kMysqli);
        rt.on_pdo_query_end(0x3, false);
        if (with_n1) {
            rt.on_pdo_prepare_begin(0x4, "SELECT * FROM missing_tbl", kMysqli);
            rt.on_pdo_prepare_end(0x4, 0, true, "/app/Db.php", 18, "App\\Db::run");
            for (int i = 0; i < 4; ++i) {
                rt.on_pdo_query_begin(0x10 + static_cast<uintptr_t>(i),
                                      inspector::QueryOp::Execute,
                                      "SELECT * FROM items WHERE user_id = ?",
                                      0,
                                      "/app/Db.php",
                                      22,
                                      "App\\Db::run",
                                      kMysqli);
                rt.on_pdo_query_end(0x10 + static_cast<uintptr_t>(i), false);
            }
        } else {
            rt.on_pdo_query_begin(0x10,
                                  inspector::QueryOp::ExecuteQuery,
                                  "SELECT * FROM items WHERE user_id IN (?, ?, ?, ?)",
                                  0,
                                  "/app/Db.php",
                                  22,
                                  "App\\Db::run",
                                  kMysqli);
            rt.on_pdo_query_end(0x10, false);
        }
        rt.on_func_end(0xF1, 0);
        rt.on_request_end(inspector::RequestMeta{});

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7200;
        hdr.duration_ns = 4'000'000ULL;
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(
            hdr, "GET", uri, rt.symbols(), rt.buffer().view(), raw, rt.queries()));
        rt.shutdown();
        return raw;
    };

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    auto ingest = [&](const std::vector<uint8_t>& raw) -> int64_t {
        inspector::TraceData tr;
        CHECK(inspector::deserialize_trace(raw, tr));
        return writer.insert_trace(tr, inspector::analyze_trace(tr), raw);
    };
    CHECK(ingest(make_trace("/mysqli-n1", true)) == 1);
    CHECK(ingest(make_trace("/mysqli-opt", false)) == 2);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string det1 =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det1.find("\"driver\":\"pdo\"") != std::string::npos);
    CHECK(det1.find("\"driver\":\"mysqli\"") != std::string::npos);
    CHECK(det1.find("\"op\":\"real_query\"") != std::string::npos);
    CHECK(det1.find("\"op\":\"multi_query\"") != std::string::npos);
    CHECK(det1.find("\"op\":\"prepare\"") != std::string::npos);
    CHECK(det1.find("\"is_n_plus_one\":true") != std::string::npos);

    const std::string det2 =
        http_request_local(port, "GET /api/traces/2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det2.find("\"op\":\"execute_query\"") != std::string::npos);

    const std::string chrome1 =
        http_request_local(port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome1.find("\"driver\":\"mysqli\"") != std::string::npos);
    CHECK(chrome1.find("\"op\":\"multi_query\"") != std::string::npos);

    const std::string cmp = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp.find("200 OK") != std::string::npos);
    CHECK(cmp.find("\"driver\":\"mysqli\"") != std::string::npos);
    CHECK(cmp.find("\"fixed_n_plus_one\":1") != std::string::npos);
    CHECK(cmp.find("\"query_errors\":-1") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();
    remove_db_files(db_path);
}

void test_diagnosis_api_and_cli_parity() {
    const std::string db_path =
        "/tmp/inspectord_diag_api_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    auto extract_http_body = [](const std::string& resp) -> std::string {
        const size_t sep = resp.find("\r\n\r\n");
        CHECK(sep != std::string::npos);
        return resp.substr(sep + 4);
    };

    // Trace 1: clean fast trace (0 diagnostics).
    const auto raw_clean = build_sample_payload(7301, "/diag-clean");

    // Trace 2: multi-domain trace (SQL N+1 + SQL error + HTTP 500 + PHP high self + Memory growth).
    std::vector<uint8_t> raw_rich;
    {
        inspector::SymbolTable syms;
        const uint32_t s_ctrl =
            syms.intern(0xA01, "App\\Ctrl", "index", "/app/Ctrl.php", 10, 0);
        const uint32_t s_work =
            syms.intern(0xA02, "App\\Svc", "heavy\"Work", "/app/Svc.php", 25, 0);

        std::vector<inspector::Event> evs = {
            inspector::Event{0, 0, 0, inspector::EventType::RequestBegin, 0},
            inspector::Event{1'000'000ULL, s_ctrl, 0, inspector::EventType::FuncBegin, 0},
            inspector::Event{2'000'000ULL, s_work, 1, inspector::EventType::FuncBegin, 0},
            inspector::Event{112'000'000ULL, s_work, 1, inspector::EventType::FuncEnd, 0},
            inspector::Event{295'000'000ULL, s_ctrl, 0, inspector::EventType::FuncEnd, 0},
            inspector::Event{300'000'000ULL, 0, 0, inspector::EventType::RequestEnd, 0},
        };
        std::vector<int64_t> mem = {
            1'000'000LL,
            1'000'000LL,
            1'000'000LL,
            21'000'000LL,  // +20 MiB in heavy"Work
            21'000'000LL,
            21'000'000LL,
        };
        std::vector<inspector::QueryRecord> qs;
        for (int i = 0; i < 6; ++i) {
            qs.push_back(inspector::QueryRecord{
                .start_ns = 120'000'000ULL + static_cast<uint64_t>(i) * 15'000'000ULL,
                .duration_ns = 12'000'000ULL,
                .origin_line = 30,
                .op = inspector::QueryOp::Execute,
                .flags = static_cast<uint8_t>(inspector::QueryFlags::DriverMySQLi),
                .sql = "SELECT * FROM items WHERE user_id = " + std::to_string(i + 1),
                .origin_file = "/app/Ctrl.php",
                .origin_func = "App\\Ctrl::index",
            });
        }
        qs.push_back(inspector::QueryRecord{
            .start_ns = 220'000'000ULL,
            .duration_ns = 2'000'000ULL,
            .origin_line = 45,
            .op = inspector::QueryOp::Prepare,
            .flags = static_cast<uint8_t>(inspector::QueryFlags::Error),
            .sql = "SELECT * FROM missing_tbl",
            .origin_file = "/app/Ctrl.php",
            .origin_func = "App\\Ctrl::index",
        });

        std::vector<inspector::HttpRecord> hs = {
            inspector::HttpRecord{
                .start_ns = 230'000'000ULL,
                .duration_ns = 50'000'000ULL,
                .dns_ns = 1'000'000ULL,
                .connect_ns = 2'000'000ULL,
                .tls_ns = 3'000'000ULL,
                .ttfb_ns = 43'000'000ULL,
                .download_ns = 1'000'000ULL,
                .upload_bytes = 64,
                .download_bytes = 128,
                .origin_line = 52,
                .status_code = 502,
                .curl_errno = 0,
                .redirect_count = 0,
                .flags = static_cast<uint8_t>(inspector::HttpFlags::Error),
                .method = "POST",
                .host = "api.billing.test",
                .path = "/v1/charges",
                .origin_file = "/app/Ctrl.php",
                .origin_func = "App\\Ctrl::index",
            },
        };

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7302;
        hdr.duration_ns = 300'000'000ULL;
        hdr.peak_memory_bytes = 24ULL * 1024 * 1024;
        CHECK(inspector::serialize_trace(hdr, "POST", "/diag-rich", syms, evs, raw_rich, qs, hs, mem));
    }

    // Trace 3: truncated trace.
    std::vector<uint8_t> raw_trunc;
    {
        inspector::Runtime rt;
        CHECK(rt.init(3, false));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t s = rt.intern_symbol(0xA03, "App\\T", "run", "/app/T.php", 5, 0);
        rt.on_func_begin(0x1, s, 0);
        rt.on_func_end(0x1, 0);
        rt.on_request_end(inspector::RequestMeta{});
        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.flags = static_cast<uint8_t>(inspector::TraceFlags::Truncated);
        hdr.pid = 7303;
        hdr.duration_ns = 20'000'000ULL;
        hdr.dropped_events = rt.buffer().dropped();
        CHECK(inspector::serialize_trace(
            hdr, "GET", "/diag-trunc", rt.symbols(), rt.buffer().view(), raw_trunc));
        rt.shutdown();
    }

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    inspector::TraceData t_clean;
    inspector::TraceData t_rich;
    inspector::TraceData t_trunc;
    CHECK(inspector::deserialize_trace(raw_clean, t_clean));
    CHECK(inspector::deserialize_trace(raw_rich, t_rich));
    CHECK(inspector::deserialize_trace(raw_trunc, t_trunc));

    const auto an_clean = inspector::analyze_trace(t_clean);
    const auto an_rich = inspector::analyze_trace(t_rich);
    const auto an_trunc = inspector::analyze_trace(t_trunc);

    CHECK(writer.insert_trace(t_clean, an_clean, raw_clean) == 1);
    CHECK(writer.insert_trace(t_rich, an_rich, raw_rich) == 2);
    CHECK(writer.insert_trace(t_trunc, an_trunc, raw_trunc) == 3);

    // Trace 4: corrupt raw_trace BLOB and Trace 5: empty raw_trace BLOB -> both must return 500.
    {
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        const char* sqls[2] = {
            "INSERT INTO traces (pid, mode, flags, method, uri, wall_start_ns, duration_ns, "
            "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, balanced, "
            "incomplete, fiber_switches, raw_trace) "
            "VALUES (7304, 0, 0, 'GET', '/corrupt', 0, 100, 0, 0, 0, 0, 0, 1, 0, 0, X'42414421');",
            "INSERT INTO traces (pid, mode, flags, method, uri, wall_start_ns, duration_ns, "
            "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, balanced, "
            "incomplete, fiber_switches, raw_trace) "
            "VALUES (7305, 0, 0, 'GET', '/empty-blob', 0, 100, 0, 0, 0, 0, 0, 1, 0, 0, X'');",
        };
        for (const char* sql : sqls) {
            sqlite3_stmt* ins = nullptr;
            CHECK(sqlite3_prepare_v2(raw_db, sql, -1, &ins, nullptr) == SQLITE_OK);
            CHECK(sqlite3_step(ins) == SQLITE_DONE);
            sqlite3_finalize(ins);
        }
        sqlite3_close(raw_db);
    }

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    // 1. Clean trace diagnosis matches core diagnosis_to_json byte-for-byte.
    const std::string resp_clean = http_request_local(
        port, "GET /api/traces/1/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_clean.find("200 OK") != std::string::npos);
    CHECK(resp_clean.find("Content-Type: application/json") != std::string::npos);
    const std::string body_clean = extract_http_body(resp_clean);
    const std::string exp_clean =
        inspector::diagnosis_to_json(inspector::diagnose_trace(t_clean, an_clean), false);
    CHECK(body_clean == exp_clean);
    CHECK(body_clean.find("\"primary_bottleneck\":\"none\"") != std::string::npos);
    CHECK(body_clean.find("\"diagnostics\":[]") != std::string::npos);

    // 2. Rich multi-domain trace diagnosis matches core diagnosis_to_json byte-for-byte.
    const std::string resp_rich = http_request_local(
        port, "GET /api/traces/2/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_rich.find("200 OK") != std::string::npos);
    const std::string body_rich = extract_http_body(resp_rich);
    const std::string exp_rich =
        inspector::diagnosis_to_json(inspector::diagnose_trace(t_rich, an_rich), false);
    CHECK(body_rich == exp_rich);
    CHECK(body_rich.find("\"rule_id\":\"db.n_plus_one\"") != std::string::npos);
    CHECK(body_rich.find("\"rule_id\":\"db.sql_error\"") != std::string::npos);
    CHECK(body_rich.find("\"rule_id\":\"http.error\"") != std::string::npos);
    CHECK(body_rich.find("\"rule_id\":\"php.high_self_time\"") != std::string::npos);
    CHECK(body_rich.find("\"rule_id\":\"mem.hotspot\"") != std::string::npos);
    CHECK(body_rich.find("heavy\\\"Work") != std::string::npos);

    // 3. Truncated trace diagnosis sets incomplete_trace=true and emits req.truncated_trace.
    const std::string resp_trunc = http_request_local(
        port, "GET /api/traces/3/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_trunc.find("200 OK") != std::string::npos);
    const std::string body_trunc = extract_http_body(resp_trunc);
    const std::string exp_trunc =
        inspector::diagnosis_to_json(inspector::diagnose_trace(t_trunc, an_trunc), false);
    CHECK(body_trunc == exp_trunc);
    CHECK(body_trunc.find("\"incomplete_trace\":true") != std::string::npos);
    CHECK(body_trunc.find("\"rule_id\":\"req.truncated_trace\"") != std::string::npos);

    // 4. Error responses: corrupt/empty BLOB (500), missing (404), invalid IDs (400), unknown subpath (404).
    const std::string resp_corrupt = http_request_local(
        port, "GET /api/traces/4/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_corrupt.find("500 Internal Server Error") != std::string::npos);

    const std::string resp_empty_blob = http_request_local(
        port, "GET /api/traces/5/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_empty_blob.find("500 Internal Server Error") != std::string::npos);

    const std::string resp_missing = http_request_local(
        port, "GET /api/traces/999/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_missing.find("404 Not Found") != std::string::npos);

    const std::string resp_bad_id = http_request_local(
        port, "GET /api/traces/abc/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_bad_id.find("400 Bad Request") != std::string::npos);

    const std::string resp_zero_id = http_request_local(
        port, "GET /api/traces/0/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_zero_id.find("400 Bad Request") != std::string::npos);

    const std::string resp_overflow_id = http_request_local(
        port,
        "GET /api/traces/9223372036854775808/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_overflow_id.find("400 Bad Request") != std::string::npos);

    const std::string resp_unknown_sub = http_request_local(
        port, "GET /api/traces/1/unknown HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_unknown_sub.find("404 Not Found") != std::string::npos);

    const std::string resp_post = http_request_local(
        port, "POST /api/traces/1/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(resp_post.find("404 Not Found") != std::string::npos);

    // 5. Compare Insights via GET /api/compare?base=2&target=1 (rich -> clean: bottlenecks fixed)
    //    and GET /api/compare?base=1&target=2 (clean -> rich: new bottlenecks with target_related_*).
    const std::string cmp_fixed = http_request_local(
        port, "GET /api/compare?base=2&target=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_fixed.find("200 OK") != std::string::npos);
    CHECK(cmp_fixed.find("\"insights\":{") != std::string::npos);
    CHECK(cmp_fixed.find("\"target_primary_bottleneck\":\"none\"") != std::string::npos);
    CHECK(cmp_fixed.find("\"new_count\":0") != std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"db.n_plus_one\",\"category\":\"database\",\"status\":\"fixed\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"db.sql_error\",\"category\":\"database\",\"status\":\"fixed\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"http.error\",\"category\":\"network\",\"status\":\"fixed\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"php.high_self_time\",\"category\":\"php\",\"status\":\"fixed\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"mem.hotspot\",\"category\":\"memory\",\"status\":\"incomplete\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"rule_id\":\"mem.excessive_growth\",\"category\":\"memory\",\"status\":\"incomplete\"") !=
          std::string::npos);
    CHECK(cmp_fixed.find("\"target_severity\":null") != std::string::npos);

    const std::string cmp_new = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_new.find("200 OK") != std::string::npos);
    CHECK(cmp_new.find("\"base_primary_bottleneck\":\"none\"") != std::string::npos);
    CHECK(cmp_new.find("\"fixed_count\":0") != std::string::npos);
    CHECK(cmp_new.find("\"rule_id\":\"db.n_plus_one\",\"category\":\"database\",\"status\":\"new\"") !=
          std::string::npos);
    CHECK(cmp_new.find("\"rule_id\":\"mem.hotspot\",\"category\":\"memory\",\"status\":\"incomplete\"") !=
          std::string::npos);
    CHECK(cmp_new.find("\"base_severity\":null") != std::string::npos);
    CHECK(cmp_new.find("\"target_related_queries\":[0,1,2,3,4,5]") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();
    remove_db_files(db_path);
}

void test_retention_pin_vacuum_and_migration() {
    const std::string db_path =
        "/tmp/inspectord_ck19_retention_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    auto make_large_payload = [](uint32_t pid, const std::string& uri, size_t extra_events) {
        inspector::Runtime rt;
        CHECK(rt.init(extra_events * 2 + 16));
        rt.on_request_begin(true, inspector::Mode::Deep);
        const uint32_t s_main = rt.intern_symbol(0x101, "App\\Heavy", "run", "/app/Heavy.php", 10, 0);
        const uint32_t s_work =
            rt.intern_symbol(0x102, "App\\Heavy", "step", "/app/Heavy.php", 20, 0);
        rt.on_func_begin(0xA1, s_main, 0);
        for (size_t i = 0; i < extra_events; ++i) {
            rt.on_func_begin(0xB1, s_work, 0);
            rt.on_func_end(0xB1, 0);
        }
        rt.on_func_end(0xA1, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::Deep);
        hdr.pid = pid;
        hdr.duration_ns = 12'000'000ULL;
        hdr.peak_memory_bytes = 8 * 1024 * 1024;
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(hdr, "GET", uri, rt.symbols(), rt.buffer().view(), raw));
        rt.shutdown();
        return raw;
    };

    // 1. Fresh DB enables PRAGMA auto_vacuum = INCREMENTAL.
    inspectord::Storage storage;
    CHECK(storage.open(db_path));
    {
        const auto m0 = storage.get_metrics();
        CHECK(m0.auto_vacuum_mode == 2);
        CHECK(m0.trace_count == 0);
        CHECK(m0.pinned_count == 0);
    }

    // Insert 10 large traces (~256 KiB each => >2.5 MiB total).
    for (int i = 1; i <= 10; ++i) {
        const auto raw = make_large_payload(static_cast<uint32_t>(8000 + i),
                                            "/heavy/" + std::to_string(i),
                                            8000);
        inspector::TraceData tr;
        CHECK(inspector::deserialize_trace(raw, tr));
        const int64_t id = storage.insert_trace(tr, inspector::analyze_trace(tr), raw);
        CHECK(id == i);
    }
    CHECK(storage.count_traces() == 10);

    // Pin traces #2 and #5; verify missing ID reports found=false.
    bool found = false;
    CHECK(storage.set_trace_pinned(2, true, &found) && found);
    CHECK(storage.set_trace_pinned(5, true, &found) && found);
    CHECK(storage.set_trace_pinned(99999, true, &found) && !found);
    CHECK(storage.count_pinned_traces() == 2);

    // Backdate #1, #2 (pinned), #3 to 2 hours ago.
    const int64_t now_ts = 1'750'000'000;
    {
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        const std::string sql =
            "UPDATE traces SET created_at = " + std::to_string(now_ts) + ";"
            "UPDATE traces SET created_at = " + std::to_string(now_ts - 7200) +
            " WHERE id IN (1, 2, 3);";
        CHECK(sqlite3_exec(raw_db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_close(raw_db);
    }

    const auto m_before = storage.get_metrics();
    CHECK(m_before.disk_bytes > 2'000'000ULL);
    CHECK(m_before.trace_count == 10);
    CHECK(m_before.pinned_count == 2);
    CHECK(m_before.unpinned_count == 8);

    // 2. Age retention (1h): deletes #1 and #3, keeps pinned #2.
    {
        inspectord::RetentionPolicy pol{};
        pol.max_traces = 0;
        pol.max_db_size_bytes = 0;
        pol.retention_seconds = 3600;
        pol.cleanup_batch_size = 50;
        std::vector<int64_t> deleted;
        const auto st = storage.enforce_retention(pol, now_ts, &deleted);
        CHECK(st.deleted_by_age == 2);
        CHECK(st.deleted_total == 2);
        CHECK(!st.pinned_blocked);
        CHECK(storage.count_traces() == 8);

        inspectord::StoredTraceSummary sum;
        CHECK(!storage.get_trace_summary(1, sum));
        CHECK(storage.get_trace_summary(2, sum) && sum.pinned);
        CHECK(!storage.get_trace_summary(3, sum));
    }

    // 3. Count retention (max_traces=4): currently 8 traces (2 pinned + 6 unpinned) -> deletes 4 oldest unpinned (#4, #6, #7, #8).
    {
        inspectord::RetentionPolicy pol{};
        pol.max_traces = 4;
        pol.max_db_size_bytes = 0;
        pol.retention_seconds = 0;
        pol.cleanup_batch_size = 50;
        const auto st = storage.enforce_retention(pol, now_ts);
        CHECK(st.deleted_by_count == 4);
        CHECK(st.deleted_total == 4);
        CHECK(!st.pinned_blocked);
        CHECK(storage.count_traces() == 4);

        inspectord::StoredTraceSummary sum;
        CHECK(storage.get_trace_summary(2, sum) && sum.pinned);
        CHECK(storage.get_trace_summary(5, sum) && sum.pinned);
        CHECK(!storage.get_trace_summary(4, sum));
        CHECK(storage.get_trace_summary(9, sum));
        CHECK(storage.get_trace_summary(10, sum));
    }

    // 4. Size retention (max_db_size_bytes=700 KiB): evicts remaining unpinned (#9, #10),
    //    reclaims space via incremental_vacuum + WAL checkpoint, and preserves pinned #2 and #5.
    {
        inspectord::RetentionPolicy pol{};
        pol.max_traces = 0;
        pol.max_db_size_bytes = 700ULL * 1024;
        pol.retention_seconds = 0;
        pol.cleanup_batch_size = 50;
        pol.vacuum_pages_per_sweep = 4096;
        const auto st = storage.enforce_retention(pol, now_ts);
        CHECK(st.deleted_by_size == 2);
        CHECK(st.wal_checkpoints >= 1);
        CHECK(st.vacuum_steps >= 1);
        CHECK(storage.count_traces() == 2);
        CHECK(storage.count_pinned_traces() == 2);

        const auto m_after = storage.get_metrics();
        CHECK(m_after.disk_bytes < m_before.disk_bytes / 2);
    }

    // 5. Pinned-blocked detection when limits are smaller than pinned set.
    {
        inspectord::RetentionPolicy pol{};
        pol.max_traces = 1;
        pol.max_db_size_bytes = 1024;
        pol.retention_seconds = 0;
        const auto st = storage.enforce_retention(pol, now_ts);
        CHECK(st.deleted_total == 0);
        CHECK(st.pinned_blocked);
        CHECK(storage.count_traces() == 2);
    }

    // 6. Clear preserves pinned by default; include_pinned=true deletes everything.
    {
        const auto raw = build_sample_payload(8999, "/unpinned-extra");
        inspector::TraceData tr;
        CHECK(inspector::deserialize_trace(raw, tr));
        CHECK(storage.insert_trace(tr, inspector::analyze_trace(tr), raw) > 0);
        CHECK(storage.count_traces() == 3);

        CHECK(storage.clear_traces(false));
        CHECK(storage.count_traces() == 2);
        CHECK(storage.count_pinned_traces() == 2);

        CHECK(storage.clear_traces(true));
        CHECK(storage.count_traces() == 0);
        CHECK(storage.count_pinned_traces() == 0);

        // 6b. Empty DB with tiny max_db_size_bytes must NOT report pinned_blocked.
        inspectord::RetentionPolicy tiny_pol{};
        tiny_pol.max_traces = 0;
        tiny_pol.max_db_size_bytes = 16384;
        tiny_pol.retention_seconds = 0;
        const auto empty_st = storage.enforce_retention(tiny_pol, now_ts);
        CHECK(empty_st.ok);
        CHECK(!empty_st.pinned_blocked);
        CHECK(empty_st.deleted_total == 0);
    }

    // 6c. Huge uint64_t retention limits never overflow signed comparisons,
    //     list_traces(pinned_only=true) finds old pinned rows beyond limit,
    //     mixed-size eviction only deletes what is needed, and SQLite DELETE failures propagate.
    {
        const auto big_raw = make_large_payload(8200, "/mixed-big", 8000);
        const auto tiny_raw = build_sample_payload(8201, "/mixed-tiny");
        inspector::TraceData t_big;
        inspector::TraceData t_tiny;
        CHECK(inspector::deserialize_trace(big_raw, t_big));
        CHECK(inspector::deserialize_trace(tiny_raw, t_tiny));
        const int64_t big_id = storage.insert_trace(t_big, inspector::analyze_trace(t_big), big_raw);
        CHECK(big_id > 0);
        for (int i = 0; i < 20; ++i) {
            CHECK(storage.insert_trace(t_tiny, inspector::analyze_trace(t_tiny), tiny_raw) > 0);
        }

        // Huge unsigned limits delete 0 traces.
        inspectord::RetentionPolicy huge_pol{};
        huge_pol.max_traces = UINT64_MAX;
        huge_pol.max_db_size_bytes = 0;
        huge_pol.retention_seconds = UINT64_MAX;
        const auto huge_st = storage.enforce_retention(huge_pol, now_ts);
        CHECK(huge_st.ok);
        CHECK(huge_st.deleted_total == 0);
        CHECK(storage.count_traces() == 21);

        // Pin oldest trace and verify pinned_only=true finds it even with limit=5.
        bool pfound = false;
        CHECK(storage.set_trace_pinned(big_id, true, &pfound) && pfound);
        const auto pinned_list = storage.list_traces(5, {}, 0, true);
        CHECK(pinned_list.size() == 1 && pinned_list[0].id == big_id);
        CHECK(storage.set_trace_pinned(big_id, false, &pfound) && pfound);

        // Mixed-size eviction: cap just 4 KiB below active_bytes -> deleting only the 1 big trace suffices.
        CHECK(storage.checkpoint_wal(true));
        const auto m_mixed = storage.get_metrics();
        CHECK(m_mixed.active_bytes > 65536);
        inspectord::RetentionPolicy mixed_pol{};
        mixed_pol.max_traces = 0;
        mixed_pol.max_db_size_bytes = m_mixed.active_bytes - 4096;
        mixed_pol.retention_seconds = 0;
        mixed_pol.vacuum_pages_per_sweep = 4096;
        const auto mixed_st = storage.enforce_retention(mixed_pol, now_ts);
        CHECK(mixed_st.ok);
        CHECK(mixed_st.deleted_by_size == 1);
        CHECK(storage.count_traces() == 20);

        // SQLite DELETE failure propagates ok=false.
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        CHECK(sqlite3_exec(raw_db,
                           "CREATE TRIGGER block_ret BEFORE DELETE ON traces "
                           "BEGIN SELECT RAISE(ABORT, 'blocked'); END;",
                           nullptr,
                           nullptr,
                           nullptr) == SQLITE_OK);
        inspectord::RetentionPolicy fail_pol{};
        fail_pol.max_traces = 1;
        fail_pol.max_db_size_bytes = 0;
        fail_pol.retention_seconds = 0;
        const auto fail_st = storage.enforce_retention(fail_pol, now_ts);
        CHECK(!fail_st.ok);
        CHECK(storage.count_traces() == 20);
        CHECK(sqlite3_exec(raw_db, "DROP TRIGGER block_ret;", nullptr, nullptr, nullptr) ==
              SQLITE_OK);
        sqlite3_close(raw_db);

        // 6d. Incremental vacuum generating WAL frames must be checkpointed and must never
        //     cause eviction of live traces that fit within max_db_size_bytes.
        CHECK(storage.clear_traces(true));
        for (int i = 0; i < 40; ++i) {
            CHECK(storage.insert_trace(t_big, inspector::analyze_trace(t_big), big_raw) > 0);
        }
        CHECK(storage.clear_traces(true));  // leaves freelist pages ready for incremental_vacuum
        for (int i = 0; i < 3; ++i) {
            CHECK(storage.insert_trace(t_big, inspector::analyze_trace(t_big), big_raw) > 0);
        }
        CHECK(storage.checkpoint_wal(true));
        const auto m_vac = storage.get_metrics();
        const uint64_t live_vac =
            (m_vac.active_bytes >= m_vac.wal_file_bytes)
                ? (m_vac.active_bytes - m_vac.wal_file_bytes)
                : 0;
        inspectord::RetentionPolicy vac_pol{};
        vac_pol.max_traces = 0;
        vac_pol.max_db_size_bytes = live_vac + 16384;
        vac_pol.retention_seconds = 0;
        vac_pol.vacuum_pages_per_sweep = 512;
        for (int pass = 0; pass < 2; ++pass) {
            const auto vst = storage.enforce_retention(vac_pol, now_ts);
            CHECK(vst.ok);
            CHECK(vst.deleted_total == 0);
            CHECK(storage.count_traces() == 3);
        }
    }
    storage.close();
    remove_db_files(db_path);

    // 7. Legacy v4 DB migration to v5 adds pinned column + index without losing data.
    const std::string v4_db =
        "/tmp/inspectord_ck19_v4_mig_" + std::to_string(::getpid()) + ".db";
    remove_db_files(v4_db);
    {
        const auto raw = build_sample_payload(8111, "/legacy-v4");
        sqlite3* db = nullptr;
        CHECK(sqlite3_open(v4_db.c_str(), &db) == SQLITE_OK);
        const char* v4_schema = R"SQL(
            CREATE TABLE traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                flags INTEGER NOT NULL,
                method TEXT NOT NULL,
                uri TEXT NOT NULL,
                wall_start_ns INTEGER NOT NULL,
                duration_ns INTEGER NOT NULL,
                peak_memory_bytes INTEGER NOT NULL,
                symbol_count INTEGER NOT NULL,
                event_count INTEGER NOT NULL,
                dropped_events INTEGER NOT NULL,
                total_calls INTEGER NOT NULL,
                balanced INTEGER NOT NULL,
                incomplete INTEGER NOT NULL,
                fiber_switches INTEGER NOT NULL,
                query_count INTEGER NOT NULL DEFAULT 0,
                query_time_ns INTEGER NOT NULL DEFAULT 0,
                n_plus_one_count INTEGER NOT NULL DEFAULT 0,
                query_errors INTEGER NOT NULL DEFAULT 0,
                http_count INTEGER NOT NULL DEFAULT 0,
                http_time_ns INTEGER NOT NULL DEFAULT 0,
                http_errors INTEGER NOT NULL DEFAULT 0,
                http_repeated_count INTEGER NOT NULL DEFAULT 0,
                top_symbol TEXT NOT NULL DEFAULT '',
                top_self_ns INTEGER NOT NULL DEFAULT 0,
                raw_trace BLOB NOT NULL,
                created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
            );
            PRAGMA user_version = 4;
        )SQL";
        CHECK(sqlite3_exec(db, v4_schema, nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_stmt* ins = nullptr;
        CHECK(sqlite3_prepare_v2(
                  db,
                  "INSERT INTO traces (pid,mode,flags,method,uri,wall_start_ns,duration_ns,"
                  "peak_memory_bytes,symbol_count,event_count,dropped_events,total_calls,"
                  "balanced,incomplete,fiber_switches,raw_trace) "
                  "VALUES (8111,0,0,'GET','/legacy-v4',100,200,1024,1,2,0,1,1,0,0,?1);",
                  -1,
                  &ins,
                  nullptr) == SQLITE_OK);
        CHECK(sqlite3_bind_blob(ins, 1, raw.data(), static_cast<int>(raw.size()), SQLITE_TRANSIENT) ==
              SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        sqlite3_finalize(ins);
        sqlite3_close(db);

        inspectord::Storage migrated;
        CHECK(migrated.open(v4_db));
        inspectord::StoredTraceSummary sum;
        CHECK(migrated.get_trace_summary(1, sum));
        CHECK(sum.uri == "/legacy-v4");
        CHECK(sum.endpoint == "GET /legacy-v4");
        CHECK(!sum.pinned);
        bool mig_found = false;
        CHECK(migrated.set_trace_pinned(1, true, &mig_found) && mig_found);
        CHECK(migrated.get_trace_summary(1, sum) && sum.pinned);
        migrated.close();

        sqlite3* chk = nullptr;
        CHECK(sqlite3_open(v4_db.c_str(), &chk) == SQLITE_OK);
        sqlite3_stmt* vs = nullptr;
        CHECK(sqlite3_prepare_v2(chk, "PRAGMA user_version;", -1, &vs, nullptr) == SQLITE_OK);
        CHECK(sqlite3_step(vs) == SQLITE_ROW);
        CHECK(sqlite3_column_int(vs, 0) == 10);
        sqlite3_finalize(vs);
        sqlite3_close(chk);
    }
    remove_db_files(v4_db);
}

void test_concurrent_ingest_cleanup_compare_and_sse() {
    const std::string sock_path =
        "/tmp/inspectord_ck19_conc_" + std::to_string(::getpid()) + ".sock";
    const std::string db_path =
        "/tmp/inspectord_ck19_conc_" + std::to_string(::getpid()) + ".db";
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));

    inspectord::RetentionPolicy policy{};
    policy.max_traces = 8;
    policy.max_db_size_bytes = 0;
    policy.retention_seconds = 0;
    policy.cleanup_batch_size = 50;
    policy.cleanup_interval_seconds = 1;

    inspectord::Server server(storage);
    server.set_retention_policy(policy);
    inspectord::HttpServer http;
    http.set_retention_policy(policy);
    http.set_cleanup_stats_provider([&]() { return server.cleanup_stats(); });
    server.set_clear_callback([&]() { http.clear_pending_sse(); });
    server.set_storage_callback([&](const inspectord::StorageMetrics& m,
                                    const inspectord::CleanupStats& c,
                                    uint64_t just_deleted) {
        http.notify_storage(m, c, just_deleted);
    });
    http.set_clear_handler([&](bool inc) { return server.clear_and_wait(inc); });
    http.set_cleanup_handler(
        [&](inspectord::CleanupStats* out) { return server.run_cleanup_and_wait(out); });
    server.set_ingest_callback([&](int64_t trace_id,
                                   const inspector::TraceData& trace,
                                   const inspector::AnalysisResult& analysis) {
        inspectord::StoredTraceSummary summary;
        summary.id = trace_id;
        summary.pid = trace.header.pid;
        summary.mode = trace.header.mode;
        summary.flags = trace.header.flags;
        summary.method = trace.method;
        summary.uri = trace.uri;
        summary.duration_ns = trace.header.duration_ns;
        summary.peak_memory_bytes = trace.header.peak_memory_bytes;
        summary.total_calls = analysis.total_calls;
        summary.balanced = analysis.balanced;
        summary.incomplete = analysis.incomplete;
        http.notify_trace(summary);
    });

    CHECK(server.start(sock_path));
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();

    std::atomic<bool> stop_flag{false};
    std::thread server_thread([&]() { server.run(stop_flag); });
    std::thread http_thread([&]() { http.run(stop_flag); });

    // Open a live SSE client to observe both event: trace and event: storage.
    const int sse_fd = ::socket(AF_INET, SOCK_STREAM | SOCK_CLOEXEC, 0);
    CHECK(sse_fd >= 0);
    struct sockaddr_in saddr {};
    saddr.sin_family = AF_INET;
    saddr.sin_port = htons(port);
    CHECK(::inet_pton(AF_INET, "127.0.0.1", &saddr.sin_addr) == 1);
    CHECK(::connect(sse_fd, reinterpret_cast<struct sockaddr*>(&saddr), sizeof(saddr)) == 0);
    const char sse_req[] = "GET /api/events HTTP/1.1\r\nHost: localhost\r\n\r\n";
    CHECK(::send(sse_fd, sse_req, sizeof(sse_req) - 1, MSG_NOSIGNAL) ==
          static_cast<ssize_t>(sizeof(sse_req) - 1));

    std::atomic<bool> stop_sse_reader{false};
    std::string sse_buf;
    std::mutex sse_buf_mu;
    std::thread sse_reader([&]() {
        struct timeval tv {};
        tv.tv_sec = 0;
        tv.tv_usec = 100000;
        (void)::setsockopt(sse_fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        char tmp[2048];
        while (!stop_sse_reader.load(std::memory_order_relaxed)) {
            const ssize_t n = ::recv(sse_fd, tmp, sizeof(tmp), 0);
            if (n > 0) {
                std::lock_guard<std::mutex> lk(sse_buf_mu);
                sse_buf.append(tmp, static_cast<size_t>(n));
            } else if (n == 0) {
                break;
            }
        }
    });

    // Seed 2 traces and pin both via HTTP API.
    CHECK(inspector::send_frame_unix_socket(sock_path, build_sample_payload(9201, "/pin-a"), 100));
    CHECK(inspector::send_frame_unix_socket(sock_path, build_sample_payload(9202, "/pin-b"), 100));
    for (int i = 0; i < 100 && storage.count_traces() < 2; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    CHECK(storage.count_traces() == 2);

    const std::string pin1 =
        http_request_local(port, "POST /api/traces/1/pin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(pin1.find("200 OK") != std::string::npos);
    CHECK(pin1.find("\"pinned\":true") != std::string::npos);

    const std::string pin2 =
        http_request_local(port, "POST /api/traces/2/pin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(pin2.find("200 OK") != std::string::npos);

    const std::string pin_missing =
        http_request_local(port, "POST /api/traces/999/pin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(pin_missing.find("404 Not Found") != std::string::npos);

    const std::string pin_bad =
        http_request_local(port, "POST /api/traces/abc/pin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(pin_bad.find("400 Bad Request") != std::string::npos);

    // Concurrently ingest 40 traces across 2 producers while an HTTP worker queries Compare + Storage + Cleanup.
    std::atomic<bool> producers_done{false};
    std::atomic<int> compare_ok{0};
    std::atomic<int> storage_ok{0};

    std::thread http_worker([&]() {
        while (!producers_done.load(std::memory_order_relaxed)) {
            const std::string c = http_request_local(
                port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
            if (c.find("200 OK") != std::string::npos) {
                compare_ok.fetch_add(1, std::memory_order_relaxed);
            }
            const std::string s = http_request_local(
                port, "GET /api/storage HTTP/1.1\r\nHost: localhost\r\n\r\n");
            if (s.find("200 OK") != std::string::npos &&
                s.find("\"pinned_count\":2") != std::string::npos) {
                storage_ok.fetch_add(1, std::memory_order_relaxed);
            }
            std::this_thread::sleep_for(std::chrono::milliseconds(5));
        }
    });

    auto produce = [&](int start_idx, int count) {
        for (int i = 0; i < count; ++i) {
            const auto p = build_sample_payload(
                static_cast<uint32_t>(9300 + start_idx + i),
                "/burst/" + std::to_string(start_idx + i));
            CHECK(inspector::send_frame_unix_socket(sock_path, p, 200));
        }
    };
    std::thread p1(produce, 0, 20);
    std::thread p2(produce, 20, 20);
    p1.join();
    p2.join();

    for (int i = 0; i < 200 && server.stats().ingested_traces < 42; ++i) {
        std::this_thread::sleep_for(std::chrono::milliseconds(10));
    }
    producers_done.store(true, std::memory_order_relaxed);
    http_worker.join();

    CHECK(server.stats().ingested_traces == 42);
    CHECK(compare_ok.load() > 0);
    CHECK(storage_ok.load() > 0);

    // Trigger manual cleanup pass via HTTP API and verify retention limits + pinned survival.
    const std::string cleanup_resp =
        http_request_local(port, "POST /api/storage/cleanup HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cleanup_resp.find("200 OK") != std::string::npos);
    CHECK(cleanup_resp.find("\"trace_count\":8") != std::string::npos);
    CHECK(cleanup_resp.find("\"pinned_count\":2") != std::string::npos);
    CHECK(cleanup_resp.find("\"deleted_by_count\":34") != std::string::npos);
    CHECK(cleanup_resp.find("\"just_deleted\":") != std::string::npos);

    // Pinned traces #1 and #2 must still compare cleanly after retention evicted 34 older unpinned traces.
    const std::string cmp_after = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp_after.find("200 OK") != std::string::npos);

    // Default DELETE /api/traces keeps pinned traces #1 and #2.
    const std::string clear_def =
        http_request_local(port, "DELETE /api/traces HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(clear_def.find("200 OK") != std::string::npos);
    CHECK(clear_def.find("\"remaining_traces\":2") != std::string::npos);
    CHECK(clear_def.find("\"pinned_traces\":2") != std::string::npos);

    // Unpin trace #2 via DELETE /api/traces/2/pin, then default Clear leaves only #1.
    const std::string unpin2 =
        http_request_local(port, "DELETE /api/traces/2/pin HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(unpin2.find("200 OK") != std::string::npos);
    CHECK(unpin2.find("\"pinned\":false") != std::string::npos);

    const std::string clear_after_unpin =
        http_request_local(port, "DELETE /api/traces HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(clear_after_unpin.find("\"remaining_traces\":1") != std::string::npos);

    // DELETE /api/traces?include_pinned=1 removes the remaining pinned trace too.
    const std::string clear_all = http_request_local(
        port, "DELETE /api/traces?include_pinned=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(clear_all.find("200 OK") != std::string::npos);
    CHECK(clear_all.find("\"include_pinned\":true") != std::string::npos);
    CHECK(clear_all.find("\"remaining_traces\":0") != std::string::npos);

    // Wait briefly so final SSE storage event is flushed to client.
    std::this_thread::sleep_for(std::chrono::milliseconds(50));
    stop_sse_reader.store(true, std::memory_order_relaxed);
    ::shutdown(sse_fd, SHUT_RDWR);
    sse_reader.join();
    ::close(sse_fd);

    {
        std::lock_guard<std::mutex> lk(sse_buf_mu);
        CHECK(sse_buf.find("event: trace\n") != std::string::npos);
        CHECK(sse_buf.find("event: storage\n") != std::string::npos);
    }

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    server_thread.join();
    http.stop();
    server.stop();
    storage.close();
    ::unlink(sock_path.c_str());
    remove_db_files(db_path);
}

void test_errors_v5_api_chrome_trace_and_compare() {
    const std::string db_path =
        "/tmp/inspectord_ck20_errors_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    auto make_err_trace = [](const char* uri, bool with_errors) {
        inspector::Runtime rt;
        CHECK(rt.init(32, false));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t s1 = rt.intern_symbol(0x910, "App\\Api", "fail", "/app/Api.php", 12, 0);
        rt.on_func_begin(0xE1, s1, 0);
        if (with_errors) {
            CHECK(rt.on_error(inspector::ErrorKind::Exception,
                              inspector::ErrorSeverity::Error,
                              0,
                              42,
                              "RuntimeException",
                              "Bad token https://a:b@host/x?secret=1",
                              "/app/Api.php",
                              20,
                              "/app/Api.php",
                              20,
                              "App\\Api::fail",
                              "#0 App\\Api::fail @ /app/Api.php:20\n") == 0);
            rt.mark_error_uncaught(0);
            CHECK(rt.on_error(inspector::ErrorKind::PhpError,
                              inspector::ErrorSeverity::Deprecation,
                              0,
                              16384,
                              "E_USER_DEPRECATED",
                              "old method",
                              "/app/Api.php",
                              25,
                              "/app/Api.php",
                              25,
                              "App\\Api::fail",
                              "#0 App\\Api::fail @ /app/Api.php:25\n") == 1);
        }
        rt.on_func_end(0xE1, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7201;
        hdr.duration_ns = 12'000'000ULL;
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(
            hdr, "GET", uri, rt.symbols(), rt.buffer().view(), raw, {}, {}, {}, rt.errors()));
        rt.shutdown();
        return raw;
    };

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    const auto raw_err = make_err_trace("/err-fail", true);
    const auto raw_ok = make_err_trace("/err-ok", false);
    inspector::TraceData t_err;
    inspector::TraceData t_ok;
    CHECK(inspector::deserialize_trace(raw_err, t_err));
    CHECK(inspector::deserialize_trace(raw_ok, t_ok));
    CHECK(writer.insert_trace(t_err, inspector::analyze_trace(t_err), raw_err) == 1);
    CHECK(writer.insert_trace(t_ok, inspector::analyze_trace(t_ok), raw_ok) == 2);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string list_err = http_request_local(
        port, "GET /api/traces?errors=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(list_err.find("200 OK") != std::string::npos);
    CHECK(list_err.find("/err-fail") != std::string::npos);
    CHECK(list_err.find("/err-ok") == std::string::npos);
    CHECK(list_err.find("\"error_count\":2") != std::string::npos);
    CHECK(list_err.find("\"uncaught_count\":1") != std::string::npos);

    const std::string det =
        http_request_local(port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(det.find("200 OK") != std::string::npos);
    CHECK(det.find("\"errors\":[") != std::string::npos);
    CHECK(det.find("\"error_groups\":[") != std::string::npos);
    CHECK(det.find("RuntimeException") != std::string::npos);
    CHECK(det.find("\"uncaught\":true") != std::string::npos);
    CHECK(det.find("secret=1") == std::string::npos);

    const std::string diag =
        http_request_local(port, "GET /api/traces/1/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(diag.find("200 OK") != std::string::npos);
    CHECK(diag.find("\"primary_bottleneck\":\"errors\"") != std::string::npos);
    CHECK(diag.find("\"rule_id\":\"err.uncaught_exception\"") != std::string::npos);
    CHECK(diag.find("\"related_errors\":[0]") != std::string::npos);

    const std::string chrome = http_request_local(
        port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome.find("Errors & Exceptions") != std::string::npos);
    CHECK(chrome.find("RuntimeException") != std::string::npos);

    const std::string cmp = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp.find("200 OK") != std::string::npos);
    CHECK(cmp.find("\"total_errors\":-2") != std::string::npos);
    CHECK(cmp.find("\"uncaught_errors\":-1") != std::string::npos);
    CHECK(cmp.find("\"fixed_errors\":2") != std::string::npos);
    CHECK(cmp.find("\"errors\":[") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();
    remove_db_files(db_path);
}

void test_redis_v6_api_chrome_trace_and_compare() {
    const std::string db_path =
        "/tmp/inspectord_ck21_redis_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    inspectord::Storage writer;
    CHECK(writer.open(db_path));

    auto make_trace = [&](const char* uri, bool with_redis) {
        inspector::Runtime rt;
        CHECK(rt.init(256));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t fn = rt.intern_symbol(0x920, "App", "cache", "/app/App.php", 10, 0);
        rt.on_func_begin(0xE2, fn, 0);
        if (with_redis) {
            for (int i = 0; i < 4; ++i) {
                const uintptr_t frame = 0xE100 + static_cast<uintptr_t>(i);
                rt.on_redis_begin(frame,
                                  inspector::RedisClient::Predis,
                                  "GET",
                                  "item:" + std::to_string(i),
                                  1,
                                  1,
                                  0,
                                  "127.0.0.1:6379",
                                  "/app/App.php",
                                  15,
                                  "App::cache");
                rt.on_redis_end(frame, static_cast<uint8_t>(i == 0 ? inspector::RedisFlags::Hit
                                                                   : inspector::RedisFlags::Miss));
            }
            rt.on_redis_begin(0xE110,
                              inspector::RedisClient::PhpRedis,
                              "SET",
                              "item:99",
                              1,
                              1,
                              0,
                              "127.0.0.1:6379",
                              "/app/App.php",
                              20,
                              "App::cache");
            rt.on_redis_end(0xE110, static_cast<uint8_t>(inspector::RedisFlags::Error));
        }
        rt.on_func_end(0xE2, 0);
        rt.on_request_end();
        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7202;
        hdr.duration_ns = 15'000'000ULL;
        std::vector<uint8_t> bytes;
        CHECK(inspector::serialize_trace(hdr,
                                         "GET",
                                         uri,
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         bytes,
                                         {},
                                         {},
                                         {},
                                         {},
                                         rt.redis_commands()));
        rt.shutdown();
        return bytes;
    };

    const auto raw_redis = make_trace("/with-redis", true);
    const auto raw_clean = make_trace("/no-redis", false);
    inspector::TraceData tr1, tr2;
    CHECK(inspector::deserialize_trace(raw_redis, tr1));
    CHECK(inspector::deserialize_trace(raw_clean, tr2));
    CHECK(writer.insert_trace(tr1, inspector::analyze_trace(tr1), raw_redis) == 1);
    CHECK(writer.insert_trace(tr2, inspector::analyze_trace(tr2), raw_clean) == 2);

    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string list_redis = http_request_local(
        port, "GET /api/traces?redis=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(list_redis.find("200 OK") != std::string::npos);
    CHECK(list_redis.find("/with-redis") != std::string::npos);
    CHECK(list_redis.find("/no-redis") == std::string::npos);
    CHECK(list_redis.find("\"redis_count\":5") != std::string::npos);
    CHECK(list_redis.find("\"redis_errors\":1") != std::string::npos);

    const std::string detail = http_request_local(
        port, "GET /api/traces/1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(detail.find("200 OK") != std::string::npos);
    CHECK(detail.find("\"has_redis_capture\":true") != std::string::npos);
    CHECK(detail.find("\"total_redis_commands\":5") != std::string::npos);
    CHECK(detail.find("\"redis_hits\":1") != std::string::npos);
    CHECK(detail.find("\"redis_misses\":3") != std::string::npos);
    CHECK(detail.find("\"key_pattern\":\"item:<id>\"") != std::string::npos);
    CHECK(detail.find("\"redis_groups\":[") != std::string::npos);

    const std::string diag = http_request_local(
        port, "GET /api/traces/1/diagnosis HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(diag.find("200 OK") != std::string::npos);
    CHECK(diag.find("\"rule_id\":\"redis.errors\"") != std::string::npos);
    CHECK(diag.find("\"rule_id\":\"redis.n_plus_one\"") != std::string::npos);
    CHECK(diag.find("\"related_redis\":[") != std::string::npos);

    const std::string chrome = http_request_local(
        port, "GET /api/traces/1/chrome-trace HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(chrome.find("\"name\":\"Redis\"") != std::string::npos);
    CHECK(chrome.find("\"cat\":\"redis\"") != std::string::npos);

    const std::string cmp = http_request_local(
        port, "GET /api/compare?base=1&target=2 HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(cmp.find("200 OK") != std::string::npos);
    CHECK(cmp.find("\"redis_comparable\":true") != std::string::npos);
    CHECK(cmp.find("\"total_redis\":-5") != std::string::npos);
    CHECK(cmp.find("\"redis_errors\":-1") != std::string::npos);
    CHECK(cmp.find("\"fixed_repeated_redis\":1") != std::string::npos);
    CHECK(cmp.find("\"redis\":[") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    writer.close();
    remove_db_files(db_path);
}

void test_trends_v8_migration_percentiles_and_api() {
    // 1. Endpoint normalization checks
    CHECK(inspectord::normalize_trace_endpoint("get", "/api/posts/123?page=2&token=abc") ==
          "GET /api/posts/{id}");
    CHECK(inspectord::normalize_trace_endpoint(
              "POST", "/api/orders/550e8400-e29b-41d4-a716-446655440000/items") ==
          "POST /api/orders/{uuid}/items");
    CHECK(inspectord::normalize_trace_endpoint("CLI", "/app/worker.php") == "CLI /app/worker.php");
    CHECK(inspectord::normalize_trace_endpoint("", "") == "GET /");

    auto build_rich_trace = [](const char* method,
                               const char* uri,
                               uint64_t duration_ns,
                               bool with_sql_n1,
                               bool with_http_err,
                               bool with_redis) {
        inspector::Runtime rt;
        CHECK(rt.init(256));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t fn = rt.intern_symbol(0xA10, "App", "handle", "/app/Ctrl.php", 10, 0);
        rt.on_func_begin(0xF1, fn, 0);
        if (with_sql_n1) {
            for (int i = 0; i < 4; ++i) {
                const uintptr_t qf = 0xF100 + static_cast<uintptr_t>(i);
                rt.on_pdo_query_begin(
                    qf,
                    inspector::QueryOp::Execute,
                    "SELECT * FROM comments WHERE post_id = " + std::to_string(i + 1),
                    0,
                    "/app/Ctrl.php",
                    24,
                    "App::handle");
                rt.on_pdo_query_end(qf, i == 3);
            }
        }
        if (with_http_err) {
            rt.on_curl_exec_begin(0xF200, 1, "/app/Ctrl.php", 35, "App::handle");
            inspector::HttpExecResult hres{};
            hres.method = "POST";
            hres.raw_url = "https://api.payments.test/v1/charges/42";
            hres.scheme = "https";
            hres.libcurl_total_ns = 2'700'000ULL;
            hres.dns_ns = 100'000ULL;
            hres.connect_ns = 200'000ULL;
            hres.tls_ns = 300'000ULL;
            hres.ttfb_ns = 2'000'000ULL;
            hres.download_ns = 100'000ULL;
            hres.upload_bytes = 128;
            hres.download_bytes = 64;
            hres.status_code = 503;
            hres.is_error = true;
            rt.on_curl_exec_end(0xF200, hres);
        }
        if (with_redis) {
            for (int i = 0; i < 4; ++i) {
                const uintptr_t rf = 0xF300 + static_cast<uintptr_t>(i);
                rt.on_redis_begin(rf,
                                  inspector::RedisClient::PhpRedis,
                                  "GET",
                                  "post:" + std::to_string(i + 1),
                                  1,
                                  1,
                                  0,
                                  "127.0.0.1:6379",
                                  "/app/Ctrl.php",
                                  48,
                                  "App::handle");
                rt.on_redis_end(rf,
                                static_cast<uint8_t>(i < 3 ? inspector::RedisFlags::Hit
                                                           : inspector::RedisFlags::Miss));
            }
        }
        rt.on_func_end(0xF1, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 7301;
        hdr.duration_ns = duration_ns;
        hdr.peak_memory_bytes = 4 * 1024 * 1024;
        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(hdr,
                                         method,
                                         uri,
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         raw,
                                         rt.queries(),
                                         rt.http_requests(),
                                         {},
                                         {},
                                         rt.redis_commands()));
        rt.shutdown();
        return raw;
    };

    // 2. Test v7 -> v8 migration backfill of endpoint and SQL/HTTP/Redis stats tables.
    const std::string v7_db =
        "/tmp/inspectord_ck22_v7_mig_" + std::to_string(::getpid()) + ".db";
    remove_db_files(v7_db);
    {
        const auto raw = build_rich_trace("GET", "/api/posts/777?sort=asc", 25'000'000ULL, true, true, true);
        sqlite3* db = nullptr;
        CHECK(sqlite3_open(v7_db.c_str(), &db) == SQLITE_OK);
        const char* v7_schema = R"SQL(
            CREATE TABLE traces (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                pid INTEGER NOT NULL,
                mode INTEGER NOT NULL,
                flags INTEGER NOT NULL,
                method TEXT NOT NULL,
                uri TEXT NOT NULL,
                wall_start_ns INTEGER NOT NULL,
                duration_ns INTEGER NOT NULL,
                peak_memory_bytes INTEGER NOT NULL,
                symbol_count INTEGER NOT NULL,
                event_count INTEGER NOT NULL,
                dropped_events INTEGER NOT NULL,
                total_calls INTEGER NOT NULL,
                balanced INTEGER NOT NULL,
                incomplete INTEGER NOT NULL,
                fiber_switches INTEGER NOT NULL,
                query_count INTEGER NOT NULL DEFAULT 0,
                query_time_ns INTEGER NOT NULL DEFAULT 0,
                n_plus_one_count INTEGER NOT NULL DEFAULT 0,
                query_errors INTEGER NOT NULL DEFAULT 0,
                http_count INTEGER NOT NULL DEFAULT 0,
                http_time_ns INTEGER NOT NULL DEFAULT 0,
                http_errors INTEGER NOT NULL DEFAULT 0,
                http_repeated_count INTEGER NOT NULL DEFAULT 0,
                error_count INTEGER NOT NULL DEFAULT 0,
                uncaught_count INTEGER NOT NULL DEFAULT 0,
                redis_count INTEGER NOT NULL DEFAULT 0,
                redis_time_ns INTEGER NOT NULL DEFAULT 0,
                redis_errors INTEGER NOT NULL DEFAULT 0,
                top_symbol TEXT NOT NULL DEFAULT '',
                top_self_ns INTEGER NOT NULL DEFAULT 0,
                pinned INTEGER NOT NULL DEFAULT 0,
                raw_trace BLOB NOT NULL,
                created_at INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
            );
            PRAGMA user_version = 7;
        )SQL";
        CHECK(sqlite3_exec(db, v7_schema, nullptr, nullptr, nullptr) == SQLITE_OK);
        sqlite3_stmt* ins = nullptr;
        CHECK(sqlite3_prepare_v2(
                  db,
                  "INSERT INTO traces (pid,mode,flags,method,uri,wall_start_ns,duration_ns,"
                  "peak_memory_bytes,symbol_count,event_count,dropped_events,total_calls,"
                  "balanced,incomplete,fiber_switches,query_count,n_plus_one_count,query_errors,"
                  "http_count,http_errors,redis_count,raw_trace) "
                  "VALUES (7301,0,0,'GET','/api/posts/777?sort=asc',100,25000000,4194304,1,2,0,1,1,0,0,"
                  "4,1,1,1,1,4,?1);",
                  -1,
                  &ins,
                  nullptr) == SQLITE_OK);
        CHECK(sqlite3_bind_blob(ins, 1, raw.data(), static_cast<int>(raw.size()), SQLITE_TRANSIENT) ==
              SQLITE_OK);
        CHECK(sqlite3_step(ins) == SQLITE_DONE);
        sqlite3_finalize(ins);
        sqlite3_close(db);

        inspectord::Storage migrated;
        CHECK(migrated.open(v7_db));
        inspectord::StoredTraceSummary sum;
        CHECK(migrated.get_trace_summary(1, sum));
        CHECK(sum.endpoint == "GET /api/posts/{id}");

        inspectord::TrendsQuery tq;
        tq.window_seconds = 0;  // all time
        const auto tr = migrated.get_trends(tq);
        CHECK(tr.overview.total_requests == 1);
        CHECK(tr.endpoints.size() == 1);
        CHECK(tr.endpoints[0].endpoint == "GET /api/posts/{id}");
        CHECK(tr.top_sql.size() == 1);
        CHECK(tr.top_sql[0].n_plus_one_requests == 1);
        CHECK(tr.top_sql[0].error_count == 1);
        CHECK(tr.top_http.size() == 1);
        CHECK(tr.top_http[0].host == "api.payments.test");
        CHECK(tr.top_http[0].endpoint == "/v1/charges/{id}");
        CHECK(tr.top_http[0].error_count == 1);
        CHECK(tr.top_redis.size() == 1);
        CHECK(tr.top_redis[0].command == "GET");
        CHECK(tr.top_redis[0].key_pattern == "post:<id>");
        CHECK(tr.top_redis[0].hit_count == 3);
        CHECK(tr.top_redis[0].miss_count == 1);
        CHECK(tr.top_redis[0].hit_rate_pct > 74.9 && tr.top_redis[0].hit_rate_pct < 75.1);
        migrated.close();
    }
    remove_db_files(v7_db);

    // 3. Percentiles, chronological trend delta, time windows, endpoint filtering, CASCADE, and API.
    const std::string db_path =
        "/tmp/inspectord_ck22_trends_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));

    // Insert 8 traces for GET /api/posts/{id}: first 4 at 100ms, last 4 at 50ms -> -50% p50 trend.
    // Plus 2 traces for POST /api/checkout (200ms with HTTP error) and 1 old trace (2h ago).
    const int64_t now_ts = 1'700'000'000;
    std::vector<int64_t> ids;
    for (int i = 0; i < 8; ++i) {
        const uint64_t dur = (i < 4) ? 100'000'000ULL : 50'000'000ULL;
        const std::string uri = "/api/posts/" + std::to_string(100 + i) + "?tab=all";
        const auto raw = build_rich_trace("GET", uri.c_str(), dur, i < 4, false, true);
        inspector::TraceData td;
        CHECK(inspector::deserialize_trace(raw, td));
        const int64_t id = storage.insert_trace(td, inspector::analyze_trace(td), raw);
        CHECK(id > 0);
        ids.push_back(id);
    }
    for (int i = 0; i < 2; ++i) {
        const auto raw =
            build_rich_trace("POST", "/api/checkout", 200'000'000ULL, false, true, false);
        inspector::TraceData td;
        CHECK(inspector::deserialize_trace(raw, td));
        const int64_t id = storage.insert_trace(td, inspector::analyze_trace(td), raw);
        CHECK(id > 0);
        ids.push_back(id);
    }
    {
        // Old trace 2 hours ago (excluded by 1h window, included by all-time window)
        const auto raw =
            build_rich_trace("GET", "/api/legacy/99", 500'000'000ULL, false, false, false);
        inspector::TraceData td;
        CHECK(inspector::deserialize_trace(raw, td));
        const int64_t id = storage.insert_trace(td, inspector::analyze_trace(td), raw);
        CHECK(id > 0);
        ids.push_back(id);
    }

    // Set deterministic created_at timestamps directly for exact window/chronological testing.
    {
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        for (size_t i = 0; i < 8; ++i) {
            const std::string sql = "UPDATE traces SET created_at = " +
                                    std::to_string(now_ts - 600 + static_cast<int64_t>(i) * 60) +
                                    " WHERE id = " + std::to_string(ids[i]) + ";";
            CHECK(sqlite3_exec(raw_db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        }
        for (size_t i = 8; i < 10; ++i) {
            const std::string sql = "UPDATE traces SET created_at = " +
                                    std::to_string(now_ts - 120 + static_cast<int64_t>(i - 8) * 30) +
                                    " WHERE id = " + std::to_string(ids[i]) + ";";
            CHECK(sqlite3_exec(raw_db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        }
        {
            const std::string sql = "UPDATE traces SET created_at = " +
                                    std::to_string(now_ts - 7200) +
                                    " WHERE id = " + std::to_string(ids[10]) + ";";
            CHECK(sqlite3_exec(raw_db, sql.c_str(), nullptr, nullptr, nullptr) == SQLITE_OK);
        }
        sqlite3_close(raw_db);
    }

    // Query 1h window across all endpoints.
    {
        inspectord::TrendsQuery q;
        q.window_seconds = 3600;
        q.now_epoch_sec = now_ts;
        q.bucket_count = 12;
        q.sort_by = "p95";
        const auto res = storage.get_trends(q);
        CHECK(res.overview.total_requests == 10);  // excludes 2h-old /api/legacy/99
        CHECK(res.overview.unique_endpoints == 2);
        CHECK(res.overview.min_ns == 50'000'000ULL);
        CHECK(res.overview.max_ns == 200'000'000ULL);
        CHECK(res.overview.p50_ns == 100'000'000ULL);
        CHECK(res.overview.p95_ns == 200'000'000ULL);
        CHECK(res.overview.n_plus_one_requests == 4);
        CHECK(res.overview.error_requests == 6);  // 4 SQL errors + 2 HTTP errors
        CHECK(res.buckets.size() == 12);
        CHECK(res.endpoints.size() == 2);
        // Sorted by p95 desc: POST /api/checkout (200ms) first, GET /api/posts/{id} (100ms) second.
        CHECK(res.endpoints[0].endpoint == "POST /api/checkout");
        CHECK(res.endpoints[0].request_count == 2);
        CHECK(res.endpoints[0].p95_ns == 200'000'000ULL);
        CHECK(res.endpoints[1].endpoint == "GET /api/posts/{id}");
        CHECK(res.endpoints[1].request_count == 8);
        CHECK(res.endpoints[1].has_trend);
        CHECK(res.endpoints[1].trend_p50_pct < -49.9 && res.endpoints[1].trend_p50_pct > -50.1);
        CHECK(res.top_sql.size() == 1);
        CHECK(res.top_sql[0].total_executions == 16);
        CHECK(res.top_sql[0].n_plus_one_requests == 4);
        CHECK(res.top_http.size() == 1);
        CHECK(res.top_http[0].total_calls == 2);
        CHECK(res.top_http[0].error_count == 2);
        CHECK(res.top_redis.size() == 1);
        CHECK(res.top_redis[0].total_calls == 32);
        CHECK(res.top_redis[0].hit_count == 24);
        CHECK(res.top_redis[0].miss_count == 8);
        CHECK(res.slowest_traces.size() == 10);
        CHECK(res.slowest_traces[0].duration_ns == 200'000'000ULL);
        CHECK(res.recent_traces.size() == 10);
    }

    // Query filtered to GET /api/posts/{id} in 1h window.
    {
        inspectord::TrendsQuery q;
        q.window_seconds = 3600;
        q.now_epoch_sec = now_ts;
        q.endpoint_filter = "GET /api/posts/{id}";
        const auto res = storage.get_trends(q);
        CHECK(res.overview.total_requests == 8);
        CHECK(res.overview.has_trend);
        CHECK(res.overview.prev_p50_ns == 100'000'000ULL);
        CHECK(res.overview.curr_p50_ns == 50'000'000ULL);
        CHECK(res.overview.trend_p50_pct < -49.9 && res.overview.trend_p50_pct > -50.1);
        CHECK(res.top_http.empty());
        CHECK(res.top_sql.size() == 1);
        CHECK(res.top_redis.size() == 1);
    }

    // Query all-time window includes the 2h-old trace; test count sort, error-rate sort,
    // and full buckets=4..120 range with strict bucket_start < bucket_end.
    {
        inspectord::TrendsQuery q;
        q.window_seconds = 0;
        q.now_epoch_sec = now_ts;
        q.sort_by = "count";
        q.bucket_count = 4;
        const auto res = storage.get_trends(q);
        CHECK(res.ok && !res.truncated);
        CHECK(res.overview.total_requests == 11);
        CHECK(res.overview.unique_endpoints == 3);
        CHECK(res.endpoints[0].endpoint == "GET /api/posts/{id}");
        CHECK(res.buckets.size() == 4);
        for (const auto& b : res.buckets) {
            CHECK(b.bucket_start < b.bucket_end);
        }
    }
    {
        // POST /api/checkout has 2/2 = 100% errors vs GET /api/posts/{id} 4/8 = 50% errors.
        inspectord::TrendsQuery q;
        q.window_seconds = 3600;
        q.now_epoch_sec = now_ts;
        q.sort_by = "errors";
        q.bucket_count = 120;
        const auto res = storage.get_trends(q);
        CHECK(res.ok);
        CHECK(res.buckets.size() == 120);
        for (const auto& b : res.buckets) {
            CHECK(b.bucket_start < b.bucket_end);
        }
        CHECK(res.endpoints.size() == 2);
        CHECK(res.endpoints[0].endpoint == "POST /api/checkout");
        CHECK(res.endpoints[1].endpoint == "GET /api/posts/{id}");
    }
    {
        // Multi-origin repeated HTTP & Redis inside one trace must count as 1 repeated request.
        sqlite3* raw_db = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &raw_db) == SQLITE_OK);
        CHECK(sqlite3_exec(
                  raw_db,
                  "INSERT INTO trace_http_stats (trace_id, method, host, endpoint, origin_file, "
                  "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, is_repeated) "
                  "VALUES (9, 'GET', 'multi.test', '/dup', '/a.php', 10, 'f', 3, 3000, 1000, 0, 1), "
                  "       (9, 'GET', 'multi.test', '/dup', '/a.php', 11, 'f', 3, 3000, 1000, 0, 1);"
                  "INSERT INTO trace_redis_stats (trace_id, command, key_pattern, client, "
                  "origin_file, origin_line, origin_func, exec_count, total_ns, max_ns, "
                  "error_count, hit_count, miss_count, is_repeated) "
                  "VALUES (1, 'HGET', 'cfg:<id>', 'phpredis', '/a.php', 20, 'g', 3, 3000, 1000, 0, 3, 0, 1), "
                  "       (1, 'HGET', 'cfg:<id>', 'phpredis', '/a.php', 21, 'g', 3, 3000, 1000, 0, 3, 0, 1);",
                  nullptr,
                  nullptr,
                  nullptr) == SQLITE_OK);
        sqlite3_close(raw_db);

        inspectord::TrendsQuery q;
        q.window_seconds = 3600;
        q.now_epoch_sec = now_ts;
        const auto res = storage.get_trends(q);
        CHECK(res.ok);
        bool saw_multi_http = false;
        for (const auto& h : res.top_http) {
            if (h.host == "multi.test" && h.endpoint == "/dup") {
                saw_multi_http = true;
                CHECK(h.total_calls == 6);
                CHECK(h.request_count == 1);
                CHECK(h.repeated_requests == 1);
            }
        }
        CHECK(saw_multi_http);
        bool saw_multi_redis = false;
        for (const auto& r : res.top_redis) {
            if (r.command == "HGET" && r.key_pattern == "cfg:<id>") {
                saw_multi_redis = true;
                CHECK(r.total_calls == 6);
                CHECK(r.request_count == 1);
                CHECK(r.repeated_requests == 1);
            }
        }
        CHECK(saw_multi_redis);
    }

    // A short custom window must never create future buckets.
    {
        inspectord::TrendsQuery q;
        q.now_epoch_sec = now_ts - 90;
        q.window_seconds = 5;
        q.bucket_count = 30;
        const auto res = storage.get_trends(q);
        CHECK(res.ok && res.overview.total_requests > 0);
        CHECK(res.buckets.size() == 5);
        CHECK(res.buckets.front().bucket_start == res.since_ts);
        CHECK(res.buckets.back().bucket_end == res.until_ts);
        uint64_t total = 0;
        for (const auto& b : res.buckets) {
            CHECK(b.bucket_end == b.bucket_start + 1);
            total += b.count;
        }
        CHECK(total == res.overview.total_requests);
    }

    // 4. Live HTTP GET /api/trends and GET /api/traces endpoint field.
    {
        inspectord::HttpServer http;
        CHECK(http.start("127.0.0.1", 0, db_path, ""));
        const uint16_t port = http.bound_port();
        std::atomic<bool> stop_flag{false};
        std::thread http_thread([&]() { http.run(stop_flag); });

        const std::string tr_all = http_request_local(
            port, "GET /api/trends?window=all&sort=count&buckets=10 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(tr_all.find("200 OK") != std::string::npos);
        CHECK(tr_all.find("\"total_requests\":11") != std::string::npos);
        CHECK(tr_all.find("\"unique_endpoints\":3") != std::string::npos);
        CHECK(tr_all.find("\"endpoint\":\"GET /api/posts/{id}\"") != std::string::npos);
        CHECK(tr_all.find("\"top_sql\":[") != std::string::npos);
        CHECK(tr_all.find("\"top_http\":[") != std::string::npos);
        CHECK(tr_all.find("\"top_redis\":[") != std::string::npos);

        const std::string tr_ep = http_request_local(
            port,
            "GET /api/trends?window=all&endpoint=GET%20%2Fapi%2Fposts%2F%7Bid%7D HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(tr_ep.find("200 OK") != std::string::npos);
        CHECK(tr_ep.find("\"total_requests\":8") != std::string::npos);
        CHECK(tr_ep.find("\"trend_p50_pct\":-50") != std::string::npos);

        const std::string bad_win = http_request_local(
            port, "GET /api/trends?window=invalid HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(bad_win.find("400 Bad Request") != std::string::npos);

        const std::string bad_sort = http_request_local(
            port, "GET /api/trends?sort=bogus HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(bad_sort.find("400 Bad Request") != std::string::npos);

        const std::string bad_lim = http_request_local(
            port, "GET /api/trends?limit=0 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(bad_lim.find("400 Bad Request") != std::string::npos);

        const std::string list_resp = http_request_local(
            port, "GET /api/traces?limit=5 HTTP/1.1\r\nHost: localhost\r\n\r\n");
        CHECK(list_resp.find("200 OK") != std::string::npos);
        CHECK(list_resp.find("\"endpoint\":") != std::string::npos);

        // CK23: verify trigger_flags / trigger_reasons and ?triggered=1 filter
        {
            const auto raw_trig =
                build_rich_trace("GET", "/api/triggered", 250'000'000ULL, false, false, false);
            inspector::TraceData td_trig;
            CHECK(inspector::deserialize_trace(raw_trig, td_trig));
            td_trig.trigger_flags =
                static_cast<uint32_t>(inspector::TriggerReason::Manual) |
                static_cast<uint32_t>(inspector::TriggerReason::Slow);
            std::vector<uint8_t> raw_trig_v7;
            inspector::SymbolTable sym_tbl;
            CHECK(sym_tbl.reserve());
            CHECK(inspector::serialize_trace(td_trig.header,
                                             td_trig.method,
                                             td_trig.uri,
                                             sym_tbl,
                                             td_trig.events,
                                             raw_trig_v7,
                                             td_trig.queries,
                                             td_trig.http_requests,
                                             td_trig.memory_samples,
                                             td_trig.errors,
                                             td_trig.redis_commands,
                                             td_trig.trigger_flags));
            inspector::TraceData dec_t;
            CHECK(inspector::deserialize_trace(raw_trig_v7, dec_t));
            CHECK(storage.insert_trace(dec_t, inspector::analyze_trace(dec_t), raw_trig_v7) > 0);

            const std::string trig_list = http_request_local(
                port, "GET /api/traces?triggered=1 HTTP/1.1\r\nHost: localhost\r\n\r\n");
            CHECK(trig_list.find("200 OK") != std::string::npos);
            CHECK(trig_list.find("/api/triggered") != std::string::npos);
            CHECK(trig_list.find("/api/checkout") == std::string::npos);
            CHECK(trig_list.find("\"trigger_reasons\":[\"manual\",\"slow\"]") != std::string::npos);
        }

        stop_flag.store(true, std::memory_order_relaxed);
        http.wakeup();
        http_thread.join();
        http.stop();
    }

    // 5. Clear traces must ON DELETE CASCADE all trends stats tables (zero orphans).
    CHECK(storage.clear_traces(true));
    storage.close();
    {
        sqlite3* chk = nullptr;
        CHECK(sqlite3_open(db_path.c_str(), &chk) == SQLITE_OK);
        for (const char* tbl : {"trace_query_stats", "trace_http_stats", "trace_redis_stats"}) {
            sqlite3_stmt* st = nullptr;
            const std::string q = std::string("SELECT COUNT(*) FROM ") + tbl + ";";
            CHECK(sqlite3_prepare_v2(chk, q.c_str(), -1, &st, nullptr) == SQLITE_OK);
            CHECK(sqlite3_step(st) == SQLITE_ROW);
            CHECK(sqlite3_column_int64(st, 0) == 0);
            sqlite3_finalize(st);
        }
        sqlite3_close(chk);
    }
    remove_db_files(db_path);
}

void test_distributed_tracing_v10_and_api() {
    const std::string db_path =
        "/tmp/inspectord_ck24_dist_" + std::to_string(::getpid()) + ".db";
    remove_db_files(db_path);

    inspectord::Storage storage;
    CHECK(storage.open(db_path));

    auto make_dist_trace = [](const char* method,
                              const char* uri,
                              uint64_t wall_start_ns,
                              uint64_t dur_ns,
                              uint64_t tid_hi,
                              uint64_t tid_lo,
                              uint64_t span_id,
                              uint64_t parent_span_id,
                              const char* svc,
                              uint64_t out_http_child_span_id) -> std::vector<uint8_t> {
        inspector::Runtime rt;
        CHECK(rt.init(64));
        rt.on_request_begin(true, inspector::Mode::AlwaysOn);
        const uint32_t sym = rt.intern_symbol(0x101, "Svc", "handle", "/app/Svc.php", 10, 0);
        rt.on_func_begin(0xA1, sym, 0);
        if (out_http_child_span_id != 0) {
            rt.on_curl_exec_begin(0xB1, 1, "/app/Svc.php", 20, "Svc::handle");
            inspector::HttpExecResult h{};
            h.method = "POST";
            h.raw_url = "http://billing.internal/charge";
            h.status_code = 200;
            h.child_span_id = out_http_child_span_id;
            rt.on_curl_exec_end(0xB1, h);
        }
        rt.on_func_end(0xA1, 0);
        rt.on_request_end();

        inspector::TraceHeader hdr{};
        hdr.mode = static_cast<uint8_t>(inspector::Mode::AlwaysOn);
        hdr.pid = 8001;
        hdr.wall_start_ns = wall_start_ns;
        hdr.duration_ns = dur_ns;
        hdr.peak_memory_bytes = 2ULL * 1024 * 1024;

        inspector::TraceContext tc{};
        tc.trace_id_hi = tid_hi;
        tc.trace_id_lo = tid_lo;
        tc.span_id = span_id;
        tc.parent_span_id = parent_span_id;
        tc.trace_flags = 0x01;
        tc.service_name = svc;

        std::vector<uint8_t> raw;
        CHECK(inspector::serialize_trace(hdr,
                                         method,
                                         uri,
                                         rt.symbols(),
                                         rt.buffer().view(),
                                         raw,
                                         rt.queries(),
                                         rt.http_requests(),
                                         {},
                                         {},
                                         {},
                                         0,
                                         &tc));
        rt.shutdown();
        return raw;
    };

    const uint64_t tid_hi = 0x4bf92f3577b34da6ULL;
    const uint64_t tid_lo = 0xa3ce929d0e0e4736ULL;
    const std::string tid_hex = inspector::format_trace_id(tid_hi, tid_lo);

    // Gateway (root) -> calls Billing via HTTP child_span_id=0x2222, and Inventory via direct span_id=0x1111.
    // Plus an orphan span D referencing missing parent 0x9999.
    const auto raw_gw = make_dist_trace(
        "POST", "/checkout", 1'000'000'000ULL, 120'000'000ULL, tid_hi, tid_lo, 0x1111, 0, "gateway", 0x2222);
    const auto raw_bill = make_dist_trace(
        "POST", "/charge", 1'015'000'000ULL, 60'000'000ULL, tid_hi, tid_lo, 0x3333, 0x2222, "billing", 0);
    const auto raw_inv = make_dist_trace(
        "GET", "/stock", 1'080'000'000ULL, 30'000'000ULL, tid_hi, tid_lo, 0x4444, 0x1111, "inventory", 0);
    const auto raw_orphan = make_dist_trace(
        "GET", "/async-hook", 1'130'000'000ULL, 10'000'000ULL, tid_hi, tid_lo, 0x5555, 0x9999, "worker", 0);

    auto ingest = [&](const std::vector<uint8_t>& raw) -> int64_t {
        inspector::TraceData td;
        CHECK(inspector::deserialize_trace(raw, td));
        return storage.insert_trace(td, inspector::analyze_trace(td), raw);
    };
    const int64_t id_gw = ingest(raw_gw);
    const int64_t id_bill = ingest(raw_bill);
    const int64_t id_inv = ingest(raw_inv);
    const int64_t id_orph = ingest(raw_orphan);
    CHECK(id_gw > 0 && id_bill > 0 && id_inv > 0 && id_orph > 0);

    // Cycle safety check (separate trace_id where two spans point to each other).
    const uint64_t cyc_hi = 0x1111222233334444ULL;
    const uint64_t cyc_lo = 0x5555666677778888ULL;
    const std::string cyc_hex = inspector::format_trace_id(cyc_hi, cyc_lo);
    CHECK(ingest(make_dist_trace("GET", "/c1", 2'000'000'000ULL, 10'000'000ULL, cyc_hi, cyc_lo, 0xaaaa, 0xbbbb, "svc-a", 0)) > 0);
    CHECK(ingest(make_dist_trace("GET", "/c2", 2'001'000'000ULL, 10'000'000ULL, cyc_hi, cyc_lo, 0xbbbb, 0xaaaa, "svc-b", 0)) > 0);

    const auto dist = storage.get_distributed_trace(tid_hex);
    CHECK(dist.ok && dist.found && !dist.truncated);
    CHECK(dist.spans.size() == 4);
    CHECK(dist.service_count == 4);
    CHECK(dist.root_count == 1 && dist.orphan_count == 1);
    CHECK(dist.total_duration_ns == 140'000'000ULL);
    CHECK(dist.spans[0].summary.id == id_gw && dist.spans[0].depth == 0 && dist.spans[0].link_type == "root");
    CHECK(dist.spans[0].outbound_links.size() == 1 && dist.spans[0].outbound_links[0].child_trace_id == id_bill);
    CHECK(dist.spans[1].summary.id == id_bill && dist.spans[1].depth == 1 &&
          dist.spans[1].parent_trace_id == id_gw && dist.spans[1].link_type == "http_span" &&
          dist.spans[1].parent_http_index == 0);
    CHECK(dist.spans[2].summary.id == id_inv && dist.spans[2].depth == 1 &&
          dist.spans[2].parent_trace_id == id_gw && dist.spans[2].link_type == "direct_span");
    CHECK(dist.spans[3].summary.id == id_orph && dist.spans[3].depth == 0 && dist.spans[3].orphan);

    const auto cyc_dist = storage.get_distributed_trace(cyc_hex);
    CHECK(cyc_dist.ok && cyc_dist.found && cyc_dist.spans.size() == 2);

    // HTTP API checks: /api/traces?trace_id=... and /api/distributed/{trace_id}
    inspectord::HttpServer http;
    CHECK(http.start("127.0.0.1", 0, db_path, ""));
    const uint16_t port = http.bound_port();
    std::atomic<bool> stop_flag{false};
    std::thread http_thread([&]() { http.run(stop_flag); });

    const std::string filt = http_request_local(
        port, "GET /api/traces?trace_id=" + tid_hex + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(filt.find("200 OK") != std::string::npos);
    CHECK(filt.find("\"service_name\":\"gateway\"") != std::string::npos);
    CHECK(filt.find("\"service_name\":\"svc-a\"") == std::string::npos);

    const std::string dist_resp = http_request_local(
        port, "GET /api/distributed/" + tid_hex + " HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(dist_resp.find("200 OK") != std::string::npos);
    CHECK(dist_resp.find("\"link_type\":\"http_span\"") != std::string::npos);
    CHECK(dist_resp.find("\"link_type\":\"direct_span\"") != std::string::npos);
    CHECK(dist_resp.find("\"orphan\":true") != std::string::npos);

    const std::string bad_resp = http_request_local(
        port, "GET /api/distributed/not-valid-hex HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(bad_resp.find("400 Bad Request") != std::string::npos);

    const std::string miss_resp = http_request_local(
        port,
        "GET /api/distributed/ffffffffffffffffffffffffffffffff HTTP/1.1\r\nHost: localhost\r\n\r\n");
    CHECK(miss_resp.find("404 Not Found") != std::string::npos);

    stop_flag.store(true, std::memory_order_relaxed);
    http.wakeup();
    http_thread.join();
    http.stop();
    storage.close();
    remove_db_files(db_path);
}

}  // namespace

int main() {
    test_storage_roundtrip();
    test_socket_fail_open();
    test_server_concurrent_ingest();
    test_socket_ownership_prevents_hijack();
    test_backpressure_stalled_receiver();
    test_http_api_and_sse();
    test_http_queries_and_sqlite_migration();
    test_large_deep_frame_burst_ingest();
    test_clear_synchronizes_with_background_ingest();
    test_failed_clear_preserves_queue_and_header_only_eof_counts_invalid();
    test_http_outbound_storage_api_and_compare();
    test_memory_v4_api_chrome_trace_and_compare();
    test_mysqli_driver_api_chrome_trace_and_compare();
    test_diagnosis_api_and_cli_parity();
    test_retention_pin_vacuum_and_migration();
    test_concurrent_ingest_cleanup_compare_and_sse();
    test_errors_v5_api_chrome_trace_and_compare();
    test_redis_v6_api_chrome_trace_and_compare();
    test_trends_v8_migration_percentiles_and_api();
    test_distributed_tracing_v10_and_api();
    std::puts("inspectord_test: all tests passed");
    return 0;
}
