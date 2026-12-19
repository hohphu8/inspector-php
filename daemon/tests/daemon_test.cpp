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
#include "inspector/runtime.hpp"
#include "inspector/socket_transport.hpp"
#include "inspector/trace_format.hpp"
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

}  // namespace

int main() {
    test_storage_roundtrip();
    test_socket_fail_open();
    test_server_concurrent_ingest();
    test_socket_ownership_prevents_hijack();
    test_backpressure_stalled_receiver();
    std::puts("inspectord_test: all tests passed");
    return 0;
}
