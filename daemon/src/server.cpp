#include "inspectord/server.hpp"

#include <sys/epoll.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstring>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/clock.hpp"
#include "inspector/socket_transport.hpp"
#include "inspector/trace_format.hpp"

namespace inspectord {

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

    // Refuse to overwrite non-socket files; clean up stale Unix socket safely.
    struct stat st {};
    if (::lstat(socket_path.c_str(), &st) == 0) {
        if (!S_ISSOCK(st.st_mode)) {
            std::fprintf(stderr,
                         "inspectord: path exists and is not a Unix socket: %s\n",
                         socket_path.c_str());
            return false;
        }
        if (::unlink(socket_path.c_str()) != 0) {
            std::fprintf(stderr,
                         "inspectord: failed to unlink stale socket %s: %s\n",
                         socket_path.c_str(),
                         std::strerror(errno));
            return false;
        }
    }

    listen_fd_ = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        std::fprintf(stderr, "inspectord: socket() failed: %s\n", std::strerror(errno));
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

    // Allow local PHP-FPM workers (which may run as www-data) to connect.
    (void)::chmod(socket_path.c_str(), 0666);

    if (::listen(listen_fd_, 128) != 0) {
        std::fprintf(stderr, "inspectord: listen() failed: %s\n", std::strerror(errno));
        socket_path_ = socket_path;
        stop();
        return false;
    }

    epoll_fd_ = ::epoll_create1(EPOLL_CLOEXEC);
    if (epoll_fd_ < 0) {
        std::fprintf(stderr, "inspectord: epoll_create1() failed: %s\n", std::strerror(errno));
        socket_path_ = socket_path;
        stop();
        return false;
    }

    struct epoll_event ev {};
    ev.events = EPOLLIN;
    ev.data.fd = listen_fd_;
    if (::epoll_ctl(epoll_fd_, EPOLL_CTL_ADD, listen_fd_, &ev) != 0) {
        std::fprintf(stderr, "inspectord: epoll_ctl(listen) failed: %s\n", std::strerror(errno));
        socket_path_ = socket_path;
        stop();
        return false;
    }

    socket_path_ = socket_path;
    return true;
}

void Server::stop() noexcept {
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
    if (!socket_path_.empty()) {
        ::unlink(socket_path_.c_str());
        socket_path_.clear();
    }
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
        ++stats_.accepted_connections;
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
        ++stats_.timed_out_connections;
    }
}

bool Server::ingest_payload(const std::vector<uint8_t>& payload) {
    inspector::TraceData trace;
    if (!inspector::deserialize_trace(payload, trace)) {
        ++stats_.invalid_frames;
        return false;
    }

    const inspector::AnalysisResult analysis = inspector::analyze_trace(trace);
    const int64_t trace_id = storage_.insert_trace(trace, analysis, payload);
    if (trace_id < 0) {
        ++stats_.storage_errors;
        return false;
    }

    ++stats_.ingested_traces;
    if (on_ingest_) {
        on_ingest_(trace_id, trace, analysis);
    }
    return true;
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
                conn.header_read += static_cast<size_t>(n);
                conn.last_activity_ns = inspector::monotonic_now_ns();
                if (conn.header_read == sizeof(conn.header_buf)) {
                    std::memcpy(&conn.expected_len, conn.header_buf, sizeof(conn.expected_len));
                    if (conn.expected_len == 0 ||
                        conn.expected_len > inspector::kMaxWireFrameBytes) {
                        ++stats_.invalid_frames;
                        return false;
                    }
                    try {
                        conn.payload.resize(conn.expected_len);
                        conn.payload_read = 0;
                    } catch (...) {
                        ++stats_.invalid_frames;
                        return false;
                    }
                }
                continue;
            }
            if (n == 0) {
                // Clean EOF between frames (header_read == 0) or truncated header.
                if (conn.header_read > 0) {
                    ++stats_.invalid_frames;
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
                (void)ingest_payload(conn.payload);
                conn.header_read = 0;
                conn.expected_len = 0;
                conn.payload_read = 0;
                conn.payload.clear();
            }
            continue;
        }
        if (n == 0) {
            if (conn.payload_read > 0) {
                ++stats_.invalid_frames;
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
}

void Server::run(std::atomic<bool>& stop_flag) {
    constexpr int kMaxEvents = 64;
    struct epoll_event events[kMaxEvents];

    while (!stop_flag.load(std::memory_order_relaxed)) {
        const int n = ::epoll_wait(epoll_fd_, events, kMaxEvents, 100);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        for (int i = 0; i < n; ++i) {
            const int fd = events[i].data.fd;
            const uint32_t ev_mask = events[i].events;

            if (fd == listen_fd_) {
                accept_all();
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
}

}  // namespace inspectord
