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
    std::puts("inspectord_test: all tests passed");
    return 0;
}
