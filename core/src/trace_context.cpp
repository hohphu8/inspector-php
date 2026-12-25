#include "inspector/trace_context.hpp"

#include <algorithm>
#include <cctype>

#include "inspector/trigger.hpp"

namespace inspector {
namespace {

constexpr char kHexDigits[16] = {'0', '1', '2', '3', '4', '5', '6', '7',
                                 '8', '9', 'a', 'b', 'c', 'd', 'e', 'f'};

int from_lower_hex(char ch) noexcept {
    if (ch >= '0' && ch <= '9') {
        return ch - '0';
    }
    if (ch >= 'a' && ch <= 'f') {
        return 10 + (ch - 'a');
    }
    return -1;
}

bool parse_hex_u8(std::string_view s, uint8_t& out) noexcept {
    if (s.size() != 2) {
        return false;
    }
    const int hi = from_lower_hex(s[0]);
    const int lo = from_lower_hex(s[1]);
    if (hi < 0 || lo < 0) {
        return false;
    }
    out = static_cast<uint8_t>((hi << 4) | lo);
    return true;
}

bool parse_hex_u64(std::string_view s, uint64_t& out) noexcept {
    if (s.size() != 16) {
        return false;
    }
    uint64_t val = 0;
    for (char ch : s) {
        const int d = from_lower_hex(ch);
        if (d < 0) {
            return false;
        }
        val = (val << 4) | static_cast<uint64_t>(d);
    }
    out = val;
    return true;
}

void append_hex_u64(std::string& out, uint64_t v) {
    for (int shift = 60; shift >= 0; shift -= 4) {
        out.push_back(kHexDigits[(v >> shift) & 0xFU]);
    }
}

std::string_view trim_ows(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) {
        s.remove_suffix(1);
    }
    return s;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char ch : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

bool iequals_ascii(std::string_view a, std::string_view b) noexcept {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) !=
            std::tolower(static_cast<unsigned char>(b[i]))) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool parse_trace_id_hex(std::string_view hex, uint64_t& hi, uint64_t& lo) noexcept {
    if (hex.size() != 32) {
        return false;
    }
    uint64_t h = 0;
    uint64_t l = 0;
    if (!parse_hex_u64(hex.substr(0, 16), h) || !parse_hex_u64(hex.substr(16, 16), l)) {
        return false;
    }
    if (h == 0 && l == 0) {
        return false;
    }
    hi = h;
    lo = l;
    return true;
}

bool parse_span_id_hex(std::string_view hex, uint64_t& out) noexcept {
    uint64_t v = 0;
    if (!parse_hex_u64(hex, v) || v == 0) {
        return false;
    }
    out = v;
    return true;
}

bool parse_traceparent(std::string_view header, ParsedTraceparent& out) noexcept {
    header = trim_ows(header);
    if (header.size() < 55) {
        return false;
    }
    if (header[2] != '-' || header[35] != '-' || header[52] != '-') {
        return false;
    }

    uint8_t version = 0;
    if (!parse_hex_u8(header.substr(0, 2), version) || version == 0xFFU) {
        return false;
    }
    if (version == 0x00U) {
        if (header.size() != 55) {
            return false;
        }
    } else if (header.size() > 55 && header[55] != '-') {
        return false;
    }

    uint64_t tid_hi = 0;
    uint64_t tid_lo = 0;
    uint64_t pid = 0;
    uint8_t flags = 0;
    if (!parse_trace_id_hex(header.substr(3, 32), tid_hi, tid_lo)) {
        return false;
    }
    if (!parse_span_id_hex(header.substr(36, 16), pid)) {
        return false;
    }
    if (!parse_hex_u8(header.substr(53, 2), flags)) {
        return false;
    }

    out.trace_id_hi = tid_hi;
    out.trace_id_lo = tid_lo;
    out.parent_span_id = pid;
    out.trace_flags = flags;
    out.version = version;
    return true;
}

std::string format_trace_id(uint64_t hi, uint64_t lo) {
    if (hi == 0 && lo == 0) {
        return {};
    }
    std::string out;
    out.reserve(32);
    append_hex_u64(out, hi);
    append_hex_u64(out, lo);
    return out;
}

std::string format_span_id(uint64_t span_id) {
    if (span_id == 0) {
        return {};
    }
    std::string out;
    out.reserve(16);
    append_hex_u64(out, span_id);
    return out;
}

std::string format_traceparent(uint64_t trace_id_hi,
                               uint64_t trace_id_lo,
                               uint64_t span_id,
                               uint8_t trace_flags) {
    if ((trace_id_hi == 0 && trace_id_lo == 0) || span_id == 0) {
        return {};
    }
    std::string out;
    out.reserve(55);
    out.append("00-");
    append_hex_u64(out, trace_id_hi);
    append_hex_u64(out, trace_id_lo);
    out.push_back('-');
    append_hex_u64(out, span_id);
    out.push_back('-');
    out.push_back(kHexDigits[(trace_flags >> 4) & 0xFU]);
    out.push_back(kHexDigits[trace_flags & 0xFU]);
    return out;
}

std::string sanitize_service_name(std::string_view raw, size_t max_len) {
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.front()))) {
        raw.remove_prefix(1);
    }
    while (!raw.empty() && std::isspace(static_cast<unsigned char>(raw.back()))) {
        raw.remove_suffix(1);
    }
    std::string out;
    out.reserve(std::min(raw.size(), max_len));
    for (unsigned char ch : raw) {
        if (ch < 0x20U || ch == 0x7FU) {
            continue;
        }
        if (out.size() >= max_len) {
            break;
        }
        out.push_back(static_cast<char>(ch));
    }
    // Keep the final character if its full UTF-8 sequence fits.
    if (!out.empty()) {
        size_t start = out.size() - 1;
        while (start > 0 && (static_cast<unsigned char>(out[start]) & 0xC0U) == 0x80U) {
            --start;
        }
        const unsigned char lead = static_cast<unsigned char>(out[start]);
        const size_t need = lead < 0xC0U ? 1 : lead < 0xE0U ? 2 : lead < 0xF0U ? 3 : 4;
        if (out.size() - start < need) {
            out.resize(start);
        }
    }
    return out;
}

bool is_http_or_https_url(std::string_view raw_url) noexcept {
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.front()))) {
        raw_url.remove_prefix(1);
    }
    const size_t sep = raw_url.find("://");
    if (sep == std::string_view::npos) {
        return false;
    }
    const std::string_view scheme = raw_url.substr(0, sep);
    return iequals_ascii(scheme, "http") || iequals_ascii(scheme, "https");
}

bool match_propagate_host(std::string_view url_or_host,
                          std::string_view csv_host_globs) noexcept {
    while (!url_or_host.empty() && std::isspace(static_cast<unsigned char>(url_or_host.front()))) {
        url_or_host.remove_prefix(1);
    }
    if (url_or_host.empty()) {
        return false;
    }
    std::string_view authority = url_or_host;
    const size_t sep = authority.find("://");
    if (sep != std::string_view::npos) {
        const std::string_view scheme = authority.substr(0, sep);
        if (!iequals_ascii(scheme, "http") && !iequals_ascii(scheme, "https")) {
            return false;
        }
        authority.remove_prefix(sep + 3);
    }
    const size_t path_pos = authority.find_first_of("/?#");
    if (path_pos != std::string_view::npos) {
        authority = authority.substr(0, path_pos);
    }
    const size_t at = authority.rfind('@');
    if (at != std::string_view::npos) {
        authority.remove_prefix(at + 1);
    }
    if (authority.empty()) {
        return false;
    }

    std::string_view host;
    if (authority.front() == '[') {
        const size_t close = authority.find(']');
        if (close == std::string_view::npos || close <= 1) {
            return false;
        }
        host = authority.substr(1, close - 1);
    } else {
        const size_t colon = authority.find(':');
        host = (colon == std::string_view::npos) ? authority : authority.substr(0, colon);
    }
    if (host.empty()) {
        return false;
    }

    // Empty allowlist means allow all valid HTTP/HTTPS hosts when propagation is enabled.
    size_t non_ws = 0;
    while (non_ws < csv_host_globs.size() &&
           (csv_host_globs[non_ws] == ' ' || csv_host_globs[non_ws] == '\t' ||
            csv_host_globs[non_ws] == ',')) {
        ++non_ws;
    }
    if (non_ws == csv_host_globs.size()) {
        return true;
    }

    try {
        const std::string lower_host = to_lower_ascii(host);
        size_t pos = 0;
        while (pos <= csv_host_globs.size()) {
            size_t comma = csv_host_globs.find(',', pos);
            if (comma == std::string_view::npos) {
                comma = csv_host_globs.size();
            }
            std::string_view pat = csv_host_globs.substr(pos, comma - pos);
            while (!pat.empty() && std::isspace(static_cast<unsigned char>(pat.front()))) {
                pat.remove_prefix(1);
            }
            while (!pat.empty() && std::isspace(static_cast<unsigned char>(pat.back()))) {
                pat.remove_suffix(1);
            }
            if (pat.size() >= 2 && pat.front() == '[' && pat.back() == ']') {
                pat.remove_prefix(1);
                pat.remove_suffix(1);
            }
            if (!pat.empty()) {
                const std::string lower_pat = to_lower_ascii(pat);
                if (match_uri_glob(lower_host, lower_pat)) {
                    return true;
                }
            }
            if (comma == csv_host_globs.size()) {
                break;
            }
            pos = comma + 1;
        }
        return false;
    } catch (...) {
        return false;
    }
}

}  // namespace inspector
