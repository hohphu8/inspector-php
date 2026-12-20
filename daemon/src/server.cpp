#include "inspectord/server.hpp"

#include <fcntl.h>
#include <sys/epoll.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <thread>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/clock.hpp"
#include "inspector/socket_transport.hpp"
#include "inspector/trace_format.hpp"

namespace inspectord {

namespace {

bool is_unix_socket_active(const std::string& socket_path) noexcept {
    struct sockaddr_un probe_addr {};
    if (socket_path.size() >= sizeof(probe_addr.sun_path)) {
        return true;
    }

    const int probe_fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (probe_fd < 0) {
        return true;
    }

    probe_addr.sun_family = AF_UNIX;
    std::memcpy(probe_addr.sun_path, socket_path.data(), socket_path.size());
    probe_addr.sun_path[socket_path.size()] = '\0';

    const socklen_t len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + socket_path.size() + 1);
    const int rc =
        ::connect(probe_fd, reinterpret_cast<const struct sockaddr*>(&probe_addr), len);
    const int err = errno;
    ::close(probe_fd);

    if (rc == 0) {
        return true;
    }
    // ECONNREFUSED or ENOENT means no live listener; anything else (EAGAIN, EINPROGRESS, EACCES)
    // is treated conservatively as active/in-use.
    return (err != ECONNREFUSED && err != ENOENT);
}

}  // namespace

Server::Server(Storage& storage) noexcept : storage_(storage) {}

Server::~Server() {
    stop();
}

bool Server::start(const std::string& socket_path) {
    stop();

    if (socket_path.empty()) {
        std::fprintf(stderr, "inspectord: empty socket path\n");
        return false;
    }

    struct sockaddr_un addr {};
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        std::fprintf(stderr, "inspectord: socket path too long: %s\n", socket_path.c_str());
        return false;
    }

    // Acquire an exclusive non-blocking flock before inspecting or unlinking the socket
    // so a second inspectord instance can never steal or unlink a live daemon's socket.
    const std::string lock_path = socket_path + ".lock";
    lock_fd_ = ::open(lock_path.c_str(), O_CREAT | O_RDWR | O_CLOEXEC, 0666);
    if (lock_fd_ < 0) {
        std::fprintf(stderr,
                     "inspectord: failed to open lock file %s: %s\n",
                     lock_path.c_str(),
                     std::strerror(errno));
        return false;
    }
    if (::flock(lock_fd_, LOCK_EX | LOCK_NB) != 0) {
        std::fprintf(stderr,
                     "inspectord: socket %s is already owned by another inspectord instance\n",
                     socket_path.c_str());
        ::close(lock_fd_);
        lock_fd_ = -1;
        return false;
    }

    // Refuse to overwrite non-socket files or actively listening sockets.
    struct stat st {};
    if (::lstat(socket_path.c_str(), &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            std::fprintf(stderr,
                         "inspectord: path exists and is not a Unix socket: %s\n",
                         socket_path.c_str());
            stop();
            return false;
        }
        if (is_unix_socket_active(socket_path)) {
            std::fprintf(stderr,
                         "inspectord: another process is actively listening on %s\n",
                         socket_path.c_str());
            stop();
            return false;
        }
        if (::unlink(socket_path.c_str()) != 0) {
            std::fprintf(stderr,
                         "inspectord: failed to unlink stale socket %s: %s\n",
                         socket_path.c_str(),
                         std::strerror(errno));
            stop();
            return false;
        }
    }

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        std::fprintf(stderr, "inspectord: socket() failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
    addr.sun_path[socket_path.size()] = '\0';

    const socklen_t addr_len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + socket_path.size() + 1);

    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), addr_len) != 0) {
        std::fprintf(stderr,
                     "inspectord: bind(%s) failed: %s\n",
                     socket_path.c_str(),
                     std::strerror(errno));
        stop();
        return false;
    }

    socket_path_ = socket_path;
    owns_socket_ = true;

    // Allow local PHP-FPM workers (which may run as www-data) to connect.
    (void)::chmod(socket_path.c_str(), 0666);

    if (::listen(listen_fd_, 512) != 0) {
        std::fprintf(stderr, "inspectord: listen() failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        std::fprintf(stderr, "inspectord: epoll_create1() failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    struct epoll_event ev {};
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd_;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, listen_fd_, &ev) != 0) {
        std::fprintf(stderr, "inspectord: epoll_ctl(listen) failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        queue_closed_ = false;
        worker_active_ = true;
    }
    ingest_thread_ = std::thread(&Server::ingest_worker, this);

    return true;
}

void Server::stop_ingest_worker() noexcept {
    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        queue_closed_ = true;
    }
    queue_cv_.notify_all();
    if (ingest_thread_.joinable()) {
        ingest_thread_.join();
    }
    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        worker_active_ = false;
    }
    clear_cv_.notify_all();
}

void Server::stop() noexcept {
    stop_ingest_worker();

    for (auto& [fd, conn] : clients_) {
        (void)conn;
        ::close(fd);
    }
    clients_.clear();

    if (epoll_fd_ >= 0) {
        ::close(epoll_fd_);
        epoll_fd_ = -1;
    }
    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (owns_socket_ && !socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        owns_socket_ = false;
    }
    socket_path_.clear();
    if (lock_fd_ >= 0) {
        ::close(lock_fd_);
        lock_fd_ = -1;
    }
}

ServerStats Server::stats() const noexcept {
    return ServerStats{
        .accepted_connections = accepted_connections_.load(std::memory_order_relaxed),
        .ingested_traces = ingested_traces_.load(std::memory_order_relaxed),
        .invalid_frames = invalid_frames_.load(std::memory_order_relaxed),
        .storage_errors = storage_errors_.load(std::memory_order_relaxed),
        .timed_out_connections = timed_out_connections_.load(std::memory_order_relaxed),
        .dropped_overload = dropped_overload_.load(std::memory_order_relaxed),
    };
}

void Server::accept_all() {
    while (true) {
        const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_NONBLOCK | SOCK_CLOEXEC);
        if (cfd < 0) {
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                break;
            }
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if (clients_.size() >= kMaxClients) {
            ::close(cfd);
            continue;
        }

        // Best-effort larger receive buffer so multi-megabyte deep traces drain
        // quickly without stalling PHP workers' short non-blocking send timeout.
        const int rcvbuf = kClientRecvBufBytes;
        (void)::setsockopt(cfd, SOL_SOCKET, SO_RCVBUF, &rcvbuf, sizeof(rcvbuf));

        struct epoll_event ev {};
        ev.events = EPOLLIN | EPOLLRDHUP;
        ev.data.fd = cfd;
        if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, cfd, &ev) != 0) {
            ::close(cfd);
            continue;
        }

        ClientConn conn;
        conn.fd = cfd;
        conn.last_activity_ns = inspector::monotonic_now_ns();
        clients_.emplace(cfd, std::move(conn));
        accepted_connections_.fetch_add(1, std::memory_order_relaxed);
    }
}

void Server::close_client(int fd) noexcept {
    if (epoll_fd_ >= 0) {
        ::epoll_ctl(epoll_fd_, EPOLL_CTL_DEL, fd, nullptr);
    }
    ::close(fd);
    clients_.erase(fd);
}

void Server::evict_idle_clients(uint64_t now_ns) noexcept {
    std::vector<int> stale;
    for (const auto& [fd, conn] : clients_) {
        if (now_ns > conn.last_activity_ns &&
            (now_ns - conn.last_activity_ns) > kClientIdleTimeoutNs) {
            stale.push_back(fd);
        }
    }
    for (const int fd : stale) {
        close_client(fd);
        timed_out_connections_.fetch_add(1, std::memory_order_relaxed);
    }
}

bool Server::clear_and_wait() {
    std::unique_lock<std::mutex> lock(queue_mu_);
    if (!worker_active_) {
        return false;
    }

    const uint64_t my_gen = current_gen_.fetch_add(1, std::memory_order_acq_rel) + 1;
    // Tag new arrivals now, but keep older queued frames until SQLite confirms the delete.
    pending_clear_gen_ = my_gen;
    queue_cv_.notify_one();

    clear_cv_.wait(lock, [&]() {
        return completed_clear_gen_ >= my_gen || !worker_active_;
    });
    return completed_clear_gen_ >= my_gen && clear_ok_;
}

void Server::enqueue_raw_frame(std::vector<uint8_t>&& payload, uint64_t frame_gen) {
    const size_t sz = payload.size();
    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        if (frame_gen < committed_clear_gen_) {
            return;
        }
        if (raw_queue_.size() >= kMaxQueuedFrames ||
            (queued_bytes_ + sz) > kMaxQueuedBytes) {
            dropped_overload_.fetch_add(1, std::memory_order_relaxed);
            return;
        }
        raw_queue_.push_back(QueuedFrame{
            .gen = frame_gen,
            .payload = std::move(payload),
        });
        queued_bytes_ += sz;
    }
    queue_cv_.notify_one();
}

void Server::flush_batch(std::vector<PendingTrace>& batch) {
    if (batch.empty()) {
        return;
    }

    // The single writer finishes this batch before handling the next Clear.
    // Its rows survive a failed DELETE and are removed by a successful one.
    const auto ids = storage_.insert_traces_batch(batch);
    if (ids.size() != batch.size()) {
        storage_errors_.fetch_add(batch.size(), std::memory_order_relaxed);
        batch.clear();
        return;
    }

    ingested_traces_.fetch_add(ids.size(), std::memory_order_relaxed);
    if (on_ingest_) {
        for (size_t i = 0; i < ids.size(); ++i) {
            on_ingest_(ids[i], batch[i].trace, batch[i].analysis);
        }
    }
    batch.clear();
}

void Server::ingest_worker() {
    std::vector<QueuedFrame> raw_batch;
    std::vector<PendingTrace> decoded_batch;
    raw_batch.reserve(kMaxBatchSize);
    decoded_batch.reserve(kMaxBatchSize);

    while (true) {
        uint64_t clear_target_gen = 0;
        raw_batch.clear();
        {
            std::unique_lock<std::mutex> lock(queue_mu_);
            queue_cv_.wait(lock, [&]() {
                return pending_clear_gen_ > completed_clear_gen_ || !raw_queue_.empty() ||
                       queue_closed_;
            });

            if (pending_clear_gen_ > completed_clear_gen_) {
                clear_target_gen = pending_clear_gen_;
            } else if (!raw_queue_.empty()) {
                while (!raw_queue_.empty() && raw_batch.size() < kMaxBatchSize) {
                    queued_bytes_ -= raw_queue_.front().payload.size();
                    raw_batch.push_back(std::move(raw_queue_.front()));
                    raw_queue_.pop_front();
                }
            } else if (queue_closed_) {
                break;
            }
        }

        if (clear_target_gen > 0) {
            const bool ok = storage_.clear_traces();
            if (ok && on_clear_) {
                on_clear_();
            }
            {
                std::lock_guard<std::mutex> lock(queue_mu_);
                if (ok) {
                    committed_clear_gen_ = clear_target_gen;
                    // A frame that started before Clear may finish behind newer frames.
                    std::erase_if(raw_queue_, [&](const QueuedFrame& frame) {
                        if (frame.gen >= committed_clear_gen_) {
                            return false;
                        }
                        queued_bytes_ -= frame.payload.size();
                        return true;
                    });
                }
                clear_ok_ = ok;
                if (clear_target_gen > completed_clear_gen_) {
                    completed_clear_gen_ = clear_target_gen;
                }
            }
            clear_cv_.notify_all();
            continue;
        }

        decoded_batch.clear();
        for (auto& item : raw_batch) {
            inspector::TraceData trace;
            if (!inspector::deserialize_trace(item.payload, trace)) {
                invalid_frames_.fetch_add(1, std::memory_order_relaxed);
                continue;
            }
            inspector::AnalysisResult analysis = inspector::analyze_trace(trace);
            decoded_batch.push_back(PendingTrace{
                .trace = std::move(trace),
                .analysis = std::move(analysis),
                .raw_bytes = std::move(item.payload),
            });
        }
        flush_batch(decoded_batch);
    }

    {
        std::lock_guard<std::mutex> lock(queue_mu_);
        worker_active_ = false;
    }
    clear_cv_.notify_all();
}

bool Server::handle_client_read(int fd) {
    auto it = clients_.find(fd);
    if (it == clients_.end()) {
        return false;
    }
    ClientConn& conn = it->second;

    while (true) {
        if (conn.header_read < sizeof(conn.header_buf)) {
            const ssize_t n = ::recv(fd,
                                     conn.header_buf + conn.header_read,
                                     sizeof(conn.header_buf) - conn.header_read,
                                     0);
            if (n > 0) {
                if (conn.header_read == 0) {
                    conn.frame_gen = current_gen_.load(std::memory_order_acquire);
                }
                conn.header_read += static_cast<size_t>(n);
                conn.last_activity_ns = inspector::monotonic_now_ns();
                if (conn.header_read == sizeof(conn.header_buf)) {
                    std::memcpy(&conn.expected_len, conn.header_buf, sizeof(conn.expected_len));
                    if (conn.expected_len == 0 ||
                        conn.expected_len > inspector::kMaxWireFrameBytes) {
                        invalid_frames_.fetch_add(1, std::memory_order_relaxed);
                        return false;
                    }
                    try {
                        conn.payload.resize(conn.expected_len);
                        conn.payload_read = 0;
                    } catch (...) {
                        invalid_frames_.fetch_add(1, std::memory_order_relaxed);
                        return false;
                    }
                }
                continue;
            }
            if (n == 0) {
                // Clean EOF between frames (header_read == 0) or truncated header.
                if (conn.header_read > 0) {
                    invalid_frames_.fetch_add(1, std::memory_order_relaxed);
                }
                return false;
            }
            if (errno == EINTR) {
                continue;
            }
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                return true;
            }
            return false;
        }

        const ssize_t n = ::recv(fd,
                                 conn.payload.data() + conn.payload_read,
                                 conn.expected_len - conn.payload_read,
                                 0);
        if (n > 0) {
            conn.payload_read += static_cast<size_t>(n);
            conn.last_activity_ns = inspector::monotonic_now_ns();
            if (conn.payload_read == conn.expected_len) {
                enqueue_raw_frame(std::move(conn.payload), conn.frame_gen);
                conn.header_read = 0;
                conn.expected_len = 0;
                conn.payload_read = 0;
                conn.frame_gen = 0;
                conn.payload.clear();
            }
            continue;
        }
        if (n == 0) {
            // We already read a nonzero length. EOF here always truncates a frame.
            invalid_frames_.fetch_add(1, std::memory_order_relaxed);
            return false;
        }
        if (errno == EINTR) {
            continue;
        }
        if (errno == EAGAIN || errno == EWOULDBLOCK) {
            return true;
        }
        return false;
    }
}

void Server::run(std::atomic<bool>& stop_flag) {
    if (epoll_fd_ < 0) {
        return;
    }

    constexpr int kMaxEvents = 128;
    struct epoll_event events[kMaxEvents];

    while (!stop_flag.load(std::memory_order_relaxed)) {
        const int n = ::epoll_wait(epoll_fd_, events, kMaxEvents, 50);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        // First accept any queued connections so listen backlog drains promptly.
        for (int i = 0; i < n; ++i) {
            if (events[i].data.fd == listen_fd_) {
                accept_all();
            }
        }

        for (int i = 0; i < n; ++i) {
            const int fd = events[i].data.fd;
            const uint32_t ev_mask = events[i].events;

            if (fd == listen_fd_) {
                continue;
            }

            // Always drain readable bytes before tearing down on HUP/RDHUP.
            bool keep = true;
            if ((ev_mask & (EPOLLIN | EPOLLRDHUP | EPOLLHUP)) != 0) {
                keep = handle_client_read(fd);
            }
            if (!keep || (ev_mask & (EPOLLERR | EPOLLHUP | EPOLLRDHUP)) != 0) {
                close_client(fd);
            }
        }

        if (!clients_.empty()) {
            evict_idle_clients(inspector::monotonic_now_ns());
        }
    }

    stop_ingest_worker();
}

}  // namespace inspectord
