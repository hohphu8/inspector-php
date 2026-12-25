#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class HttpFlags : uint8_t {
    None = 0,
    Error = 1U << 0,
    HandleReused = 1U << 1,
    ConnectionReused = 1U << 2,
    Async = 1U << 3,
};

struct SanitizedUrl {
    std::string host;  // Lowercase host[:non-default-port]; credentials stripped.
    std::string path;  // Sanitized path with query/fragment stripped and secrets redacted.
};

struct HttpRecord {
    uint64_t start_ns = 0;
    uint64_t duration_ns = 0;
    uint64_t dns_ns = 0;
    uint64_t connect_ns = 0;
    uint64_t tls_ns = 0;
    uint64_t ttfb_ns = 0;
    uint64_t download_ns = 0;
    uint64_t upload_bytes = 0;
    uint64_t download_bytes = 0;
    uint32_t origin_line = 0;
    uint16_t status_code = 0;
    uint16_t curl_errno = 0;
    uint16_t redirect_count = 0;
    uint8_t flags = 0;
    uint64_t child_span_id = 0;  // CK24: W3C child span ID propagated on outbound request (0 = none)
    std::string method;
    std::string host;
    std::string path;
    std::string origin_file;
    std::string origin_func;
};

struct HttpGroupSummary {
    std::string method;
    std::string host;
    std::string endpoint;     // Normalized path (numeric IDs -> {id}, UUIDs -> {uuid})
    std::string sample_path;  // First observed sanitized path
    std::string origin_file;
    std::string origin_func;
    uint32_t origin_line = 0;
    uint64_t count = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t total_upload_bytes = 0;
    uint64_t total_download_bytes = 0;
    uint64_t error_count = 0;
    bool is_repeated = false;
};

struct HttpAnalysis {
    uint64_t total_requests = 0;
    uint64_t async_requests = 0;
    uint64_t total_http_ns = 0;
    uint64_t http_wall_ns = 0;
    uint64_t total_upload_bytes = 0;
    uint64_t total_download_bytes = 0;
    uint64_t error_count = 0;
    uint32_t repeated_groups = 0;
    uint32_t max_concurrency = 0;
    std::vector<HttpGroupSummary> groups;
};

// Strips credentials, query string, fragment, and redacts sensitive path segments.
SanitizedUrl sanitize_http_url(std::string_view raw_url);

// Normalizes dynamic numeric/UUID path segments for endpoint grouping.
std::string normalize_http_path(std::string_view sanitized_path);

// Groups outbound HTTP calls by (method, host, normalized endpoint, origin) and flags repeats.
HttpAnalysis analyze_http(const std::vector<HttpRecord>& requests,
                          uint64_t repeated_threshold = 3);

}  // namespace inspector
