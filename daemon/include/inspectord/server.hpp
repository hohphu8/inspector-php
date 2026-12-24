#pragma once

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <thread>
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
    uint64_t dropped_overload = 0;
};

using IngestCallback = std::function<void(int64_t trace_id,
                                          const inspector::TraceData& trace,
                                          const inspector::AnalysisResult& analysis)>;
using ClearCallback = std::function<void()>;
using StorageCallback = std::function<void(const StorageMetrics& metrics,
                                           const CleanupStats& cumulative,
                                           uint64_t just_deleted)>;

class Server {
public:
    static constexpr size_t kMaxClients = 512;
    static constexpr size_t kMaxBatchSize = 64;
    static constexpr size_t kMaxQueuedFrames = 256;
    static constexpr size_t kMaxQueuedBytes = 128U * 1024U * 1024U;
    static constexpr int kClientRecvBufBytes = 1024 * 1024;
    static constexpr uint64_t kClientIdleTimeoutNs = 5'000'000'000ULL;

    explicit Server(Storage& storage) noexcept;
    ~Server();

    Server(const Server&) = delete;
    Server& operator=(const Server&) = delete;

    bool start(const std::string& socket_path);
    void run(std::atomic<bool>& stop_flag);
    void stop() noexcept;

    // Synchronizes a clear operation with the background ingest worker:
    // drops queued and in-flight pre-clear frames, clears SQLite storage, invokes
    // on_clear_ (to purge stale SSE), and preserves frames arriving after Clear.
    bool clear_and_wait(bool include_pinned = false);

    // Runs a single retention cleanup pass on the ingest worker thread and waits for completion.
    bool run_cleanup_and_wait(CleanupStats* last_pass_out = nullptr);

    void set_retention_policy(const RetentionPolicy& policy);
    [[nodiscard]] RetentionPolicy retention_policy() const;
    [[nodiscard]] CleanupStats cleanup_stats() const;

    void set_ingest_callback(IngestCallback cb) { on_ingest_ = std::move(cb); }
    void set_clear_callback(ClearCallback cb) { on_clear_ = std::move(cb); }
    void set_storage_callback(StorageCallback cb) { on_storage_ = std::move(cb); }
    [[nodiscard]] ServerStats stats() const noexcept;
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
        uint64_t frame_gen = 0;
    };

    struct QueuedFrame {
        uint64_t gen = 0;
        std::vector<uint8_t> payload;
    };

    void accept_all();
    bool handle_client_read(int fd);
    void close_client(int fd) noexcept;
    void evict_idle_clients(uint64_t now_ns) noexcept;
    void enqueue_raw_frame(std::vector<uint8_t>&& payload, uint64_t frame_gen);
    void ingest_worker();
    void stop_ingest_worker() noexcept;
    void flush_batch(std::vector<PendingTrace>& batch);
    CleanupStats execute_retention_pass(bool notify_even_if_zero);

    Storage& storage_;
    std::string socket_path_;
    int lock_fd_ = -1;
    int listen_fd_ = -1;
    int epoll_fd_ = -1;
    bool owns_socket_ = false;
    std::unordered_map<int, ClientConn> clients_;

    std::mutex queue_mu_;
    std::condition_variable queue_cv_;
    std::condition_variable clear_cv_;
    std::deque<QueuedFrame> raw_queue_;
    size_t queued_bytes_ = 0;
    std::atomic<uint64_t> current_gen_{0};
    uint64_t pending_clear_gen_ = 0;
    uint64_t completed_clear_gen_ = 0;
    bool pending_clear_include_pinned_ = false;
    uint64_t pending_cleanup_seq_ = 0;
    uint64_t completed_cleanup_seq_ = 0;
    CleanupStats last_manual_cleanup_{};
    // Only a successful SQLite DELETE invalidates frames from an earlier generation.
    uint64_t committed_clear_gen_ = 0;
    bool clear_ok_ = true;
    bool queue_closed_ = false;
    bool worker_active_ = false;
    std::thread ingest_thread_;

    mutable std::mutex retention_mu_;
    RetentionPolicy retention_policy_{};
    CleanupStats cumulative_cleanup_{};

    std::atomic<uint64_t> accepted_connections_{0};
    std::atomic<uint64_t> ingested_traces_{0};
    std::atomic<uint64_t> invalid_frames_{0};
    std::atomic<uint64_t> storage_errors_{0};
    std::atomic<uint64_t> timed_out_connections_{0};
    std::atomic<uint64_t> dropped_overload_{0};
    IngestCallback on_ingest_;
    ClearCallback on_clear_;
    StorageCallback on_storage_;
};

}  // namespace inspectord
