#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>
#include <string>
#include <vector>

#include "inspectord/storage.hpp"

namespace inspectord {

class HttpServer {
public:
    static constexpr size_t kMaxSseClients = 32;
    static constexpr size_t kMaxPendingEvents = 256;
    static constexpr size_t kMaxHttpRequestBytes = 65536;

    HttpServer() noexcept = default;
    ~HttpServer();

    HttpServer(const HttpServer&) = delete;
    HttpServer& operator=(const HttpServer&) = delete;

    // Starts TCP listener on host:port (port 0 binds an ephemeral port).
    bool start(const std::string& host,
               uint16_t port,
               const std::string& db_path,
               const std::string& ui_dir);

    void run(std::atomic<bool>& stop_flag);
    void stop() noexcept;

    // Thread-safe notification called by the Unix-socket collector when a new trace is committed.
    void notify_trace(const StoredTraceSummary& summary);
    void clear_pending_sse();
    void set_clear_handler(std::function<bool()> handler) { clear_handler_ = std::move(handler); }
    void wakeup() noexcept;

    [[nodiscard]] uint16_t bound_port() const noexcept { return bound_port_; }
    [[nodiscard]] bool is_running() const noexcept { return listen_fd_ >= 0; }

private:
    void handle_http_client(int fd);
    void broadcast_pending_sse();
    void send_sse_keepalive();

    Storage storage_;
    std::string ui_dir_;
    int listen_fd_ = -1;
    int wakeup_fd_ = -1;
    uint16_t bound_port_ = 0;

    std::vector<int> sse_clients_;
    std::mutex sse_mu_;
    std::deque<std::string> pending_sse_;
    std::function<bool()> clear_handler_;
};

}  // namespace inspectord
