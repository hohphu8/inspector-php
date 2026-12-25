#include "inspector/socket_transport.hpp"

#include <poll.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <cerrno>
#include <cstring>
#include <vector>

#include "inspector/clock.hpp"

namespace inspector {

namespace {

int connect_nonblocking_unix(std::string_view socket_path, int timeout_ms) noexcept {
    if (socket_path.empty()) {
        return -1;
    }

    struct sockaddr_un addr {};
    if (socket_path.size() >= sizeof(addr.sun_path)) {
        return -1;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return -1;
    }

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, socket_path.data(), socket_path.size());
    addr.sun_path[socket_path.size()] = '\0';

    const socklen_t addr_len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + socket_path.size() + 1);

    const int rc = ::connect(fd, reinterpret_cast<const struct sockaddr*>(&addr), addr_len);
    if (rc == 0) {
        return fd;
    }

    if (errno != EINPROGRESS) {
        ::close(fd);
        return -1;
    }

    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLOUT;
    const int prc = ::poll(&pfd, 1, timeout_ms > 0 ? timeout_ms : 1);
    if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
        ::close(fd);
        return -1;
    }

    int so_err = 0;
    socklen_t so_len = sizeof(so_err);
    if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
        ::close(fd);
        return -1;
    }

    return fd;
}

bool send_all_bounded(int fd,
                      const uint8_t* data,
                      size_t len,
                      uint64_t stall_budget_ns,
                      uint64_t hard_deadline_ns) noexcept {
    size_t sent = 0;
    uint64_t stall_deadline_ns = monotonic_now_ns() + stall_budget_ns;
    while (sent < len) {
        if (monotonic_now_ns() >= hard_deadline_ns) {
            return false;
        }
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            if (sent < len) {
                const uint64_t now = monotonic_now_ns();
                if (now >= hard_deadline_ns) {
                    return false;
                }
                stall_deadline_ns = now + stall_budget_ns;
            }
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            const uint64_t now = monotonic_now_ns();
            const uint64_t eff_deadline =
                (stall_deadline_ns < hard_deadline_ns) ? stall_deadline_ns : hard_deadline_ns;
            if (now >= eff_deadline) {
                return false;
            }
            const uint64_t rem_ns = eff_deadline - now;
            const int rem_ms = static_cast<int>((rem_ns + 999'999ULL) / 1'000'000ULL);
            struct pollfd pfd {};
            pfd.fd = fd;
            pfd.events = POLLOUT;
            const int prc = ::poll(&pfd, 1, rem_ms > 0 ? rem_ms : 1);
            if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) != 0) {
                return false;
            }
            continue;
        }
        return false;
    }
    return true;
}

bool send_framed_on_fd(int fd, std::span<const uint8_t> payload, int timeout_ms) noexcept {
    if (payload.empty() || payload.size() > kMaxWireFrameBytes) {
        return false;
    }

    // timeout_ms bounds connect and per-stall inactivity when the daemon is frozen;
    // hard_deadline caps total transfer duration even for multi-MiB deep traces.
    const uint64_t stall_budget_ns =
        static_cast<uint64_t>(timeout_ms > 0 ? timeout_ms : 1) * 1'000'000ULL;
    const uint64_t hard_budget_ns =
        (stall_budget_ns * 10ULL > 100'000'000ULL) ? (stall_budget_ns * 10ULL) : 100'000'000ULL;
    const uint64_t hard_deadline_ns = monotonic_now_ns() + hard_budget_ns;

    const uint32_t frame_len = static_cast<uint32_t>(payload.size());
    uint8_t len_bytes[4];
    std::memcpy(len_bytes, &frame_len, sizeof(len_bytes));

    if (!send_all_bounded(fd, len_bytes, sizeof(len_bytes), stall_budget_ns, hard_deadline_ns)) {
        return false;
    }
    return send_all_bounded(fd, payload.data(), payload.size(), stall_budget_ns, hard_deadline_ns);
}

}  // namespace

bool send_frame_unix_socket(std::string_view socket_path,
                            std::span<const uint8_t> payload,
                            int timeout_ms) noexcept {
    if (payload.empty() || payload.size() > kMaxWireFrameBytes) {
        return false;
    }

    const int fd = connect_nonblocking_unix(socket_path, timeout_ms);
    if (fd < 0) {
        return false;
    }

    const bool ok = send_framed_on_fd(fd, payload, timeout_ms);
    ::close(fd);
    return ok;
}

bool send_trace_unix_socket(std::string_view socket_path,
                            const TraceHeader& header,
                            std::string_view method,
                            std::string_view uri,
                            const SymbolTable& symbols,
                            std::span<const Event> events,
                            int timeout_ms,
                            std::span<const QueryRecord> queries,
                            std::span<const HttpRecord> http_requests,
                            std::span<const int64_t> memory_samples,
                            std::span<const ErrorRecord> errors,
                            std::span<const RedisRecord> redis_commands,
                            uint32_t trigger_flags,
                            const TraceContext* trace_context) noexcept {
    // Connect BEFORE serializing so requests pay zero serialization cost when
    // no daemon is listening on socket_path.
    const int fd = connect_nonblocking_unix(socket_path, timeout_ms);
    if (fd < 0) {
        return false;
    }

    std::vector<uint8_t> payload;
    if (!serialize_trace(header,
                         method,
                         uri,
                         symbols,
                         events,
                         payload,
                         queries,
                         http_requests,
                         memory_samples,
                         errors,
                         redis_commands,
                         trigger_flags,
                         trace_context)) {
        ::close(fd);
        return false;
    }

    const bool ok = send_framed_on_fd(fd, payload, timeout_ms);
    ::close(fd);
    return ok;
}

}  // namespace inspector
