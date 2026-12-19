#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <string>
#include <unordered_map>
#include <vector>

#include "inspectord/storage.hpp"

namespace inspectord {

struct ServerStats {
    uint64_t accepted_connections = 0;
    uint64_t ingested_traces = 0;
    uint64_t invalid_frames = 0;
    uint64_t storage_errors = 0;
    uint64_t timed_out_connections = 0;
};

using IngestCallback = std::function<void(int64_t trace_id,
                                          const inspector::TraceData& trace,
                                          const inspector::AnalysisResult& analysis)>;

class Server {
public:
    static constexpr size_t kMaxClients = 512;
    static constexpr size_t kMaxBatchSize = 64;
    static constexpr uint64_t kClientIdleTimeoutNs = 5'000'000'000ULL;

    explicit Server(Storage& storage) noexcept;
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    bool start(const std::string& socket_path);
    void run(std::atomic<bool>& stop_flag);
    void stop() noexcept;

    void set_ingest_callback(IngestCallback cb) { on_ingest_ = std::move(cb); }
    [[nodiscard]] ServerStats stats() const noexcept { return stats_; }
    [[nodiscard]] bool is_running() const noexcept { return listen_fd_ >= 0; }

private:
    struct ClientConn {
        int fd = -1;
        uint8_t header_buf[4]{};
        size_t header_read = 0;
        uint32_t expected_len = 0;
        std::vector<uint8_t> payload;
        size_t payload_read = 0;
        uint64_t last_activity_ns = 0;
    };

    void accept_all();
    bool handle_client_read(int fd);
    void close_client(int fd) noexcept;
    void evict_idle_clients(uint64_t now_ns) noexcept;
    bool enqueue_payload(std::vector<uint8_t>&& payload);
    void flush_pending_batch();

    Storage& storage_;
    std::string socket_path_;
    int lock_fd_ = -1;
    int listen_fd_ = -1;
    int epoll_fd_ = -1;
    bool owns_socket_ = false;
    std::unordered_map<int, ClientConn> clients_;
    std::vector<PendingTrace> pending_batch_;
    ServerStats stats_{};
    IngestCallback on_ingest_;
};

}  // namespace inspectord
