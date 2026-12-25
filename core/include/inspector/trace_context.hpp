#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace inspector {

struct TraceContext {
    uint64_t trace_id_hi = 0;
    uint64_t trace_id_lo = 0;
    uint64_t span_id = 0;
    uint64_t parent_span_id = 0;  // 0 = root request span
    uint8_t trace_flags = 0;      // W3C Trace Context flags (bit 0 = sampled)
    std::string service_name;     // sanitized <= 128 bytes

    [[nodiscard]] bool has_trace_id() const noexcept {
        return trace_id_hi != 0 || trace_id_lo != 0;
    }
    [[nodiscard]] bool has_span_id() const noexcept { return span_id != 0; }
    [[nodiscard]] bool has_parent_span_id() const noexcept { return parent_span_id != 0; }
    [[nodiscard]] bool is_sampled() const noexcept { return (trace_flags & 0x01U) != 0; }
};

struct ParsedTraceparent {
    uint64_t trace_id_hi = 0;
    uint64_t trace_id_lo = 0;
    uint64_t parent_span_id = 0;
    uint8_t trace_flags = 0;
    uint8_t version = 0;
};

// Strictly parses a W3C Trace Context `traceparent` header value (Level 1):
//   version "-" trace-id "-" parent-id "-" trace-flags
// Rejects uppercase hex, version 0xff, all-zero trace-id, all-zero parent-id,
// and malformed lengths (version 00 must be exactly 55 chars; versions 01..fe
// may carry trailing "-..." extensions).
[[nodiscard]] bool parse_traceparent(std::string_view header, ParsedTraceparent& out) noexcept;

// Strict lowercase hex parsers/formatters for 128-bit trace_id and 64-bit span_id.
[[nodiscard]] bool parse_trace_id_hex(std::string_view hex, uint64_t& hi, uint64_t& lo) noexcept;
[[nodiscard]] bool parse_span_id_hex(std::string_view hex, uint64_t& out) noexcept;
[[nodiscard]] std::string format_trace_id(uint64_t hi, uint64_t lo);
[[nodiscard]] std::string format_span_id(uint64_t span_id);
[[nodiscard]] std::string format_traceparent(uint64_t trace_id_hi,
                                             uint64_t trace_id_lo,
                                             uint64_t span_id,
                                             uint8_t trace_flags);

// Strips ASCII control characters / CR / LF, trims whitespace, and UTF-8-safely truncates.
[[nodiscard]] std::string sanitize_service_name(std::string_view raw, size_t max_len = 128);

// Returns true iff raw_url begins with an explicit http:// or https:// scheme (case-insensitive).
[[nodiscard]] bool is_http_or_https_url(std::string_view raw_url) noexcept;

// Extracts lowercase hostname (without scheme, credentials, port, or path) from URL or host:port
// and checks it against comma-separated '*' glob patterns (empty list = allow all HTTP hosts).
[[nodiscard]] bool match_propagate_host(std::string_view url_or_host,
                                        std::string_view csv_host_globs) noexcept;

}  // namespace inspector
