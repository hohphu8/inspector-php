#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

#include <algorithm>
#include <atomic>
#include <cerrno>
#include <cinttypes>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "inspector/clock.hpp"

namespace {

constexpr uint8_t kFcgiVersion = 1;
constexpr uint8_t kFcgiBeginRequest = 1;
constexpr uint8_t kFcgiEndRequest = 3;
constexpr uint8_t kFcgiParams = 4;
constexpr uint8_t kFcgiStdin = 5;
constexpr uint8_t kFcgiStdout = 6;
constexpr uint8_t kFcgiStderr = 7;

void append_record(std::vector<uint8_t>& out, uint8_t type, const uint8_t* body, size_t len) {
    const uint8_t pad = static_cast<uint8_t>((8 - (len % 8)) % 8);
    const uint8_t hdr[8] = {
        kFcgiVersion,
        type,
        0,
        1,
        static_cast<uint8_t>((len >> 8) & 0xFF),
        static_cast<uint8_t>(len & 0xFF),
        pad,
        0,
    };
    out.insert(out.end(), hdr, hdr + 8);
    if (len > 0) {
        out.insert(out.end(), body, body + len);
    }
    for (uint8_t i = 0; i < pad; ++i) {
        out.push_back(0);
    }
}

void append_fcgi_len(std::vector<uint8_t>& buf, size_t len) {
    if (len < 128) {
        buf.push_back(static_cast<uint8_t>(len));
    } else {
        buf.push_back(static_cast<uint8_t>(((len >> 24) & 0x7F) | 0x80));
        buf.push_back(static_cast<uint8_t>((len >> 16) & 0xFF));
        buf.push_back(static_cast<uint8_t>((len >> 8) & 0xFF));
        buf.push_back(static_cast<uint8_t>(len & 0xFF));
    }
}

void append_param(std::vector<uint8_t>& buf, std::string_view k, std::string_view v) {
    append_fcgi_len(buf, k.size());
    append_fcgi_len(buf, v.size());
    buf.insert(buf.end(), k.begin(), k.end());
    buf.insert(buf.end(), v.begin(), v.end());
}

bool write_all(int fd, const uint8_t* data, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool read_exact(int fd, uint8_t* dst, size_t len) {
    size_t got = 0;
    while (got < len) {
        const ssize_t n = ::recv(fd, dst + got, len - got, 0);
        if (n > 0) {
            got += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

bool parse_fcgi_http_response(const std::string& raw, int& status_code, std::string_view& body) {
    status_code = 200;
    size_t sep = raw.find("\r\n\r\n");
    size_t sep_len = 4;
    if (sep == std::string::npos) {
        sep = raw.find("\n\n");
        sep_len = 2;
    }
    if (sep == std::string::npos) {
        return false;
    }

    const std::string_view headers(raw.data(), sep);
    body = std::string_view(raw.data() + sep + sep_len, raw.size() - sep - sep_len);

    size_t pos = 0;
    while (pos < headers.size()) {
        size_t eol = headers.find('\n', pos);
        if (eol == std::string_view::npos) {
            eol = headers.size();
        }
        std::string_view line = headers.substr(pos, eol - pos);
        if (!line.empty() && line.back() == '\r') {
            line.remove_suffix(1);
        }
        if (line.size() >= 7 &&
            (line[0] == 'S' || line[0] == 's') &&
            (line[1] == 'T' || line[1] == 't') &&
            (line[2] == 'A' || line[2] == 'a') &&
            (line[3] == 'T' || line[3] == 't') &&
            (line[4] == 'U' || line[4] == 'u') &&
            (line[5] == 'S' || line[5] == 's') &&
            line[6] == ':') {
            std::string_view val = line.substr(7);
            while (!val.empty() && (val.front() == ' ' || val.front() == '\t')) {
                val.remove_prefix(1);
            }
            if (val.size() >= 3 &&
                val[0] >= '0' && val[0] <= '9' &&
                val[1] >= '0' && val[1] <= '9' &&
                val[2] >= '0' && val[2] <= '9') {
                status_code = (val[0] - '0') * 100 + (val[1] - '0') * 10 + (val[2] - '0');
            } else {
                return false;
            }
        }
        pos = (eol < headers.size()) ? (eol + 1) : headers.size();
    }

    return true;
}

bool fcgi_request(const std::string& fpm_sock,
                  std::string_view script_filename,
                  std::string_view request_uri,
                  std::string_view expect_substr,
                  int expect_status) {
    struct sockaddr_un addr {};
    if (fpm_sock.size() >= sizeof(addr.sun_path)) {
        return false;
    }

    const int fd = ::socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        return false;
    }

    struct timeval tv {};
    tv.tv_sec = 5;
    tv.tv_usec = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    addr.sun_family = AF_UNIX;
    std::memcpy(addr.sun_path, fpm_sock.c_str(), fpm_sock.size() + 1);
    const socklen_t addr_len =
        static_cast<socklen_t>(offsetof(struct sockaddr_un, sun_path) + fpm_sock.size() + 1);

    if (::connect(fd, reinterpret_cast<struct sockaddr*>(&addr), addr_len) != 0) {
        ::close(fd);
        return false;
    }

    std::vector<uint8_t> req;
    req.reserve(512);

    const uint8_t begin_body[8] = {0, 1, 0, 0, 0, 0, 0, 0};
    append_record(req, kFcgiBeginRequest, begin_body, sizeof(begin_body));

    const size_t qpos = request_uri.find('?');
    const std::string_view qs =
        (qpos == std::string_view::npos) ? std::string_view{} : request_uri.substr(qpos + 1);

    std::vector<uint8_t> params;
    params.reserve(320);
    append_param(params, "SCRIPT_FILENAME", script_filename);
    append_param(params, "SCRIPT_NAME", "/index.php");
    append_param(params, "REQUEST_METHOD", "GET");
    append_param(params, "REQUEST_URI", request_uri);
    append_param(params, "QUERY_STRING", qs);
    append_param(params, "HTTP_HOST", "localhost");
    append_param(params, "SERVER_NAME", "localhost");
    append_param(params, "SERVER_PORT", "80");
    append_param(params, "SERVER_PROTOCOL", "HTTP/1.1");
    append_param(params, "GATEWAY_INTERFACE", "CGI/1.1");
    append_param(params, "CONTENT_LENGTH", "0");

    append_record(req, kFcgiParams, params.data(), params.size());
    append_record(req, kFcgiParams, nullptr, 0);
    append_record(req, kFcgiStdin, nullptr, 0);

    if (!write_all(fd, req.data(), req.size())) {
        ::close(fd);
        return false;
    }

    std::string stdout_buf;
    bool ended = false;
    bool end_ok = false;

    while (!ended) {
        uint8_t hdr[8];
        if (!read_exact(fd, hdr, sizeof(hdr))) {
            break;
        }
        const uint8_t type = hdr[1];
        const size_t content_len = (static_cast<size_t>(hdr[4]) << 8) | hdr[5];
        const size_t pad_len = hdr[6];

        std::vector<uint8_t> body(content_len);
        if (content_len > 0 && !read_exact(fd, body.data(), content_len)) {
            break;
        }
        if (pad_len > 0) {
            uint8_t pad_buf[256];
            if (!read_exact(fd, pad_buf, pad_len)) {
                break;
            }
        }

        if (type == kFcgiStdout && content_len > 0) {
            stdout_buf.append(reinterpret_cast<const char*>(body.data()), content_len);
        } else if (type == kFcgiStderr) {
            // Ignore stderr warnings unless app status fails.
        } else if (type == kFcgiEndRequest) {
            ended = true;
            if (content_len >= 8) {
                const uint32_t app_status = (static_cast<uint32_t>(body[0]) << 24) |
                                            (static_cast<uint32_t>(body[1]) << 16) |
                                            (static_cast<uint32_t>(body[2]) << 8) |
                                            static_cast<uint32_t>(body[3]);
                const uint8_t proto_status = body[4];
                end_ok = (app_status == 0 && proto_status == 0);
            }
        }
    }

    ::close(fd);
    if (!ended || !end_ok) {
        return false;
    }

    int status_code = 0;
    std::string_view body;
    if (!parse_fcgi_http_response(stdout_buf, status_code, body)) {
        return false;
    }
    if (status_code != expect_status) {
        return false;
    }
    if (!expect_substr.empty() && body.find(expect_substr) == std::string_view::npos) {
        return false;
    }
    return true;
}

double percentile_ms(std::vector<uint64_t>& ns_vals, double p) {
    if (ns_vals.empty()) {
        return 0.0;
    }
    std::sort(ns_vals.begin(), ns_vals.end());
    const double idx = (p / 100.0) * static_cast<double>(ns_vals.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(idx));
    const size_t hi = static_cast<size_t>(std::ceil(idx));
    const double v = (lo == hi) ? static_cast<double>(ns_vals[lo])
                                : static_cast<double>(ns_vals[lo]) +
                                      (static_cast<double>(ns_vals[hi]) -
                                       static_cast<double>(ns_vals[lo])) *
                                          (idx - static_cast<double>(lo));
    return v / 1'000'000.0;
}

}  // namespace

int main(int argc, char** argv) {
    std::string fpm_sock;
    std::string script_filename;
    std::string uri_prefix = "/req";
    std::string exact_uri;
    std::string expect_substr = "OK";
    int expect_status = 200;
    uint64_t total_requests = 100;
    uint64_t warmup_requests = 0;
    uint32_t concurrency = 4;

    for (int i = 1; i < argc; ++i) {
        const std::string_view arg = argv[i];
        if (arg == "--fpm-socket" && i + 1 < argc) {
            fpm_sock = argv[++i];
        } else if (arg == "--script" && i + 1 < argc) {
            script_filename = argv[++i];
        } else if (arg == "--requests" && i + 1 < argc) {
            total_requests = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--warmup" && i + 1 < argc) {
            warmup_requests = std::strtoull(argv[++i], nullptr, 10);
        } else if (arg == "--concurrency" && i + 1 < argc) {
            concurrency = static_cast<uint32_t>(std::strtoul(argv[++i], nullptr, 10));
        } else if (arg == "--uri-prefix" && i + 1 < argc) {
            uri_prefix = argv[++i];
        } else if (arg == "--exact-uri" && i + 1 < argc) {
            exact_uri = argv[++i];
        } else if (arg == "--expect" && i + 1 < argc) {
            expect_substr = argv[++i];
        } else if (arg == "--expect-status" && i + 1 < argc) {
            expect_status = std::atoi(argv[++i]);
        } else {
            std::fprintf(stderr,
                         "Usage: %s --fpm-socket <sock> --script <file> [--requests N] "
                         "[--warmup W] [--concurrency C] [--uri-prefix /req] [--exact-uri /path] "
                         "[--expect OK] [--expect-status 200]\n",
                         argv[0]);
            return 1;
        }
    }

    if (fpm_sock.empty() || script_filename.empty() || concurrency == 0) {
        std::fprintf(stderr, "Missing required arguments\n");
        return 1;
    }

    for (uint64_t i = 0; i < warmup_requests; ++i) {
        const std::string uri = exact_uri.empty() ? ("/warmup/" + std::to_string(i)) : exact_uri;
        if (!fcgi_request(fpm_sock, script_filename, uri, expect_substr, expect_status)) {
            std::fprintf(stderr, "Warmup request %" PRIu64 " failed\n", i);
            return 1;
        }
    }

    std::atomic<uint64_t> next_id{0};
    std::atomic<uint64_t> ok_count{0};
    std::atomic<uint64_t> err_count{0};
    std::vector<std::vector<uint64_t>> thread_latencies(concurrency);

    const uint64_t t0 = inspector::monotonic_now_ns();
    std::vector<std::thread> workers;
    workers.reserve(concurrency);

    for (uint32_t w = 0; w < concurrency; ++w) {
        workers.emplace_back([&, w]() {
            auto& lats = thread_latencies[w];
            lats.reserve(static_cast<size_t>((total_requests / concurrency) + 16));
            while (true) {
                const uint64_t id = next_id.fetch_add(1, std::memory_order_relaxed);
                if (id >= total_requests) {
                    break;
                }
                const std::string uri =
                    exact_uri.empty() ? (uri_prefix + "/" + std::to_string(id)) : exact_uri;
                const uint64_t r0 = inspector::monotonic_now_ns();
                const bool ok =
                    fcgi_request(fpm_sock, script_filename, uri, expect_substr, expect_status);
                const uint64_t r1 = inspector::monotonic_now_ns();
                if (ok) {
                    ok_count.fetch_add(1, std::memory_order_relaxed);
                    lats.push_back(r1 - r0);
                } else {
                    err_count.fetch_add(1, std::memory_order_relaxed);
                }
            }
        });
    }

    for (auto& t : workers) {
        t.join();
    }
    const uint64_t elapsed_ns = inspector::monotonic_now_ns() - t0;

    std::vector<uint64_t> all_latencies;
    all_latencies.reserve(static_cast<size_t>(ok_count.load()));
    for (const auto& lats : thread_latencies) {
        all_latencies.insert(all_latencies.end(), lats.begin(), lats.end());
    }

    const double total_ms = static_cast<double>(elapsed_ns) / 1'000'000.0;
    const double rps =
        (elapsed_ns > 0) ? (static_cast<double>(ok_count.load()) * 1e9 / static_cast<double>(elapsed_ns))
                         : 0.0;
    const double med_ms = percentile_ms(all_latencies, 50.0);
    const double p95_ms = percentile_ms(all_latencies, 95.0);
    const double p99_ms = percentile_ms(all_latencies, 99.0);

    std::printf(
        "OK=%llu ERR=%llu TOTAL_MS=%.2f RPS=%.1f MED_MS=%.3f P95_MS=%.3f P99_MS=%.3f\n",
        static_cast<unsigned long long>(ok_count.load()),
        static_cast<unsigned long long>(err_count.load()),
        total_ms,
        rps,
        med_ms,
        p95_ms,
        p99_ms);

    return err_count.load() == 0 ? 0 : 2;
}
