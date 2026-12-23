#include "inspector/http.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace inspector {

namespace {

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (const char ch : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(ch))));
    }
    return out;
}

bool is_hex_char(char ch) noexcept {
    return (ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F');
}

int hex_val(char ch) noexcept {
    if (ch >= '0' && ch <= '9') return ch - '0';
    if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
    if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
    return -1;
}

std::string percent_decode_segment(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    for (size_t i = 0; i < raw.size(); ++i) {
        if (raw[i] == '%' && i + 2 < raw.size()) {
            const int hi = hex_val(raw[i + 1]);
            const int lo = hex_val(raw[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
        }
        out.push_back(raw[i]);
    }
    return out;
}

bool is_all_digits(std::string_view s) noexcept {
    if (s.empty()) {
        return false;
    }
    for (const char ch : s) {
        if (ch < '0' || ch > '9') {
            return false;
        }
    }
    return true;
}

bool is_uuid(std::string_view s) noexcept {
    if (s.size() != 36) {
        return false;
    }
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') {
                return false;
            }
        } else if (!is_hex_char(s[i])) {
            return false;
        }
    }
    return true;
}

bool is_jwt_like(std::string_view s) noexcept {
    // 3 dot-separated non-empty base64url segments starting with eyJ (base64 of '{"')
    // or any 3-part dot-separated token >= 30 chars.
    if (s.size() < 24) {
        return false;
    }
    const size_t d1 = s.find('.');
    if (d1 == std::string_view::npos || d1 < 4) {
        return false;
    }
    const size_t d2 = s.find('.', d1 + 1);
    if (d2 == std::string_view::npos || d2 <= d1 + 4 || d2 + 4 >= s.size()) {
        return false;
    }
    if (s.find('.', d2 + 1) != std::string_view::npos) {
        return false;
    }
    for (const char ch : s) {
        const unsigned char uc = static_cast<unsigned char>(ch);
        if (!std::isalnum(uc) && ch != '-' && ch != '_' && ch != '.' && ch != '=') {
            return false;
        }
    }
    return s.starts_with("eyJ") || s.size() >= 36;
}

bool is_sensitive_keyword_segment(std::string_view seg_lower) noexcept {
    return seg_lower == "token" || seg_lower == "tokens" || seg_lower == "secret" ||
           seg_lower == "secrets" || seg_lower == "apikey" || seg_lower == "api-key" ||
           seg_lower == "api_key" || seg_lower == "password" || seg_lower == "passwd" ||
           seg_lower == "auth" || seg_lower == "oauth" || seg_lower == "reset" ||
           seg_lower == "verify" || seg_lower == "invite" || seg_lower == "signature" ||
           seg_lower == "session" || seg_lower == "sessions" || seg_lower == "key" ||
           seg_lower == "keys" || seg_lower == "credential" || seg_lower == "credentials";
}

bool looks_like_secret_segment(std::string_view seg) noexcept {
    if (seg.empty()) {
        return false;
    }
    // Redact emails in path segments.
    if (seg.find('@') != std::string_view::npos) {
        return true;
    }
    // Redact JWTs.
    if (is_jwt_like(seg)) {
        return true;
    }
    // Common secret/API key prefixes.
    const std::string lower = to_lower_ascii(seg.substr(0, std::min<size_t>(seg.size(), 8)));
    if (seg.size() >= 12 &&
        (lower.starts_with("sk_") || lower.starts_with("pk_") || lower.starts_with("rk_") ||
         lower.starts_with("ghp_") || lower.starts_with("gho_") || lower.starts_with("ghs_") ||
         lower.starts_with("xoxb-") || lower.starts_with("xoxp-") || lower.starts_with("pat_") ||
         lower.starts_with("tok_") || lower.starts_with("key_") || lower.starts_with("akia"))) {
        return true;
    }
    // Long hex blobs (>= 16 hex chars, excluding standard UUIDs which get normalized separately).
    if (!is_uuid(seg) && seg.size() >= 16) {
        bool all_hex = true;
        for (const char ch : seg) {
            if (!is_hex_char(ch)) {
                all_hex = false;
                break;
            }
        }
        if (all_hex) {
            return true;
        }
    }
    // High-entropy opaque tokens: >= 24 chars of base64url/alnum with both digits and letters
    // (and no natural-language dashes/spaces separating multiple words).
    if (!is_uuid(seg) && seg.size() >= 24) {
        bool has_digit = false;
        bool has_alpha = false;
        size_t dash_count = 0;
        bool token_chars = true;
        for (const char ch : seg) {
            const unsigned char uc = static_cast<unsigned char>(ch);
            if (std::isdigit(uc)) {
                has_digit = true;
            } else if (std::isalpha(uc)) {
                has_alpha = true;
            } else if (ch == '-') {
                ++dash_count;
            } else if (ch != '_' && ch != '=') {
                token_chars = false;
                break;
            }
        }
        if (token_chars && has_digit && has_alpha && dash_count <= 2) {
            return true;
        }
    }
    return false;
}

std::string sanitize_path_segments(std::string_view raw_path) {
    if (raw_path.empty()) {
        return "/";
    }

    std::string out;
    out.reserve(raw_path.size() + 1);
    if (raw_path.front() != '/') {
        out.push_back('/');
    }

    bool redact_next = false;
    size_t pos = 0;
    while (pos < raw_path.size()) {
        if (raw_path[pos] == '/') {
            if (out.empty() || out.back() != '/') {
                out.push_back('/');
            }
            ++pos;
            continue;
        }
        size_t end = raw_path.find('/', pos);
        if (end == std::string_view::npos) {
            end = raw_path.size();
        }
        const std::string_view seg = raw_path.substr(pos, end - pos);
        const std::string decoded = percent_decode_segment(seg);
        const std::string decoded_lower = to_lower_ascii(decoded);

        bool seg_sensitive = looks_like_secret_segment(decoded);
        bool triggers_next = is_sensitive_keyword_segment(decoded_lower);

        // Handle encoded slashes (%2F) inside a single segment without splitting segment boundaries.
        if (decoded.find('/') != std::string::npos) {
            bool sub_redact_next = false;
            size_t spos = 0;
            while (spos < decoded.size()) {
                if (decoded[spos] == '/') {
                    ++spos;
                    continue;
                }
                size_t send = decoded.find('/', spos);
                if (send == std::string::npos) {
                    send = decoded.size();
                }
                const std::string_view sub(decoded.data() + spos, send - spos);
                const std::string sub_lower = to_lower_ascii(sub);
                if (sub_redact_next || looks_like_secret_segment(sub)) {
                    seg_sensitive = true;
                }
                sub_redact_next = is_sensitive_keyword_segment(sub_lower);
                spos = send;
            }
            if (sub_redact_next) {
                triggers_next = true;
            }
        }

        if (redact_next || seg_sensitive) {
            out.append("<redacted>");
        } else {
            out.append(seg);
        }
        // Compute next-segment redaction independently so chained keywords
        // like /auth/token/SECRET or /reset/verify/CODE redact the trailing value too.
        redact_next = triggers_next;
        pos = end;
    }

    if (out.empty()) {
        return "/";
    }
    return out;
}

}  // namespace

SanitizedUrl sanitize_http_url(std::string_view raw_url) {
    SanitizedUrl res;

    // Trim leading/trailing ASCII whitespace.
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.front()))) {
        raw_url.remove_prefix(1);
    }
    while (!raw_url.empty() && std::isspace(static_cast<unsigned char>(raw_url.back()))) {
        raw_url.remove_suffix(1);
    }

    // Strip query string and fragment first so credentials or tokens inside them never leak.
    const size_t q_or_f = raw_url.find_first_of("?#");
    if (q_or_f != std::string_view::npos) {
        raw_url = raw_url.substr(0, q_or_f);
    }

    std::string scheme;
    std::string_view rest = raw_url;
    const size_t scheme_sep = rest.find("://");
    if (scheme_sep != std::string_view::npos) {
        scheme = to_lower_ascii(rest.substr(0, scheme_sep));
        rest = rest.substr(scheme_sep + 3);
    }

    const size_t slash = rest.find('/');
    std::string_view authority = (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
    std::string_view raw_path =
        (slash == std::string_view::npos) ? std::string_view("/") : rest.substr(slash);

    // Strip userinfo (user:pass@) from authority.
    const size_t at = authority.rfind('@');
    if (at != std::string_view::npos) {
        authority = authority.substr(at + 1);
    }

    // Strip default ports (:80 for http, :443 for https) while preserving IPv6 brackets.
    std::string host = to_lower_ascii(authority);
    if (!host.empty()) {
        const size_t close_bracket = (host.front() == '[') ? host.find(']') : std::string::npos;
        const size_t colon = host.rfind(':');
        const bool has_port =
            colon != std::string::npos &&
            (close_bracket == std::string::npos || colon > close_bracket);
        if (has_port) {
            const std::string_view port = std::string_view(host).substr(colon + 1);
            if ((scheme == "http" && port == "80") || (scheme == "https" && port == "443")) {
                host.resize(colon);
            }
        }
    }

    res.host = std::move(host);
    res.path = sanitize_path_segments(raw_path);
    return res;
}

std::string normalize_http_path(std::string_view sanitized_path) {
    if (sanitized_path.empty()) {
        return "/";
    }

    std::string out;
    out.reserve(sanitized_path.size());
    size_t pos = 0;
    while (pos < sanitized_path.size()) {
        if (sanitized_path[pos] == '/') {
            out.push_back('/');
            ++pos;
            continue;
        }
        size_t end = sanitized_path.find('/', pos);
        if (end == std::string_view::npos) {
            end = sanitized_path.size();
        }
        const std::string_view seg = sanitized_path.substr(pos, end - pos);
        if (is_all_digits(seg)) {
            out.append("{id}");
        } else if (is_uuid(seg)) {
            out.append("{uuid}");
        } else {
            out.append(seg);
        }
        pos = end;
    }
    return out.empty() ? std::string("/") : out;
}

HttpAnalysis analyze_http(const std::vector<HttpRecord>& requests,
                          uint64_t repeated_threshold) {
    HttpAnalysis out;
    out.total_requests = requests.size();
    if (requests.empty()) {
        return out;
    }

    std::unordered_map<std::string, size_t> group_index;
    group_index.reserve(requests.size());

    struct SweepEvent {
        uint64_t ts;
        int8_t delta;  // -1 = end, +1 = start
    };
    std::vector<SweepEvent> sweep;
    sweep.reserve(requests.size() * 2);

    for (const auto& r : requests) {
        out.total_http_ns += r.duration_ns;
        out.total_upload_bytes += r.upload_bytes;
        out.total_download_bytes += r.download_bytes;
        if ((r.flags & static_cast<uint8_t>(HttpFlags::Async)) != 0) {
            ++out.async_requests;
        }
        if (r.duration_ns > 0) {
            const uint64_t end_ns = (UINT64_MAX - r.start_ns < r.duration_ns)
                                        ? UINT64_MAX
                                        : (r.start_ns + r.duration_ns);
            sweep.push_back(SweepEvent{r.start_ns, 1});
            sweep.push_back(SweepEvent{end_ns, -1});
        }
        const bool is_err =
            (r.flags & static_cast<uint8_t>(HttpFlags::Error)) != 0 || r.curl_errno != 0 ||
            r.status_code >= 400 || r.status_code == 0;
        if (is_err) {
            ++out.error_count;
        }

        const std::string endpoint = normalize_http_path(r.path);
        std::string key;
        key.reserve(r.method.size() + r.host.size() + endpoint.size() + r.origin_file.size() +
                    r.origin_func.size() + 24);
        key.append(r.method);
        key.push_back('\x1F');
        key.append(r.host);
        key.push_back('\x1F');
        key.append(endpoint);
        key.push_back('\x1F');
        key.append(r.origin_file);
        key.push_back('\x1F');
        key.append(std::to_string(r.origin_line));
        key.push_back('\x1F');
        key.append(r.origin_func);

        auto it = group_index.find(key);
        if (it == group_index.end()) {
            HttpGroupSummary g;
            g.method = r.method;
            g.host = r.host;
            g.endpoint = endpoint;
            g.sample_path = r.path;
            g.origin_file = r.origin_file;
            g.origin_func = r.origin_func;
            g.origin_line = r.origin_line;
            g.count = 1;
            g.total_ns = r.duration_ns;
            g.max_ns = r.duration_ns;
            g.total_upload_bytes = r.upload_bytes;
            g.total_download_bytes = r.download_bytes;
            g.error_count = is_err ? 1 : 0;
            group_index.emplace(std::move(key), out.groups.size());
            out.groups.push_back(std::move(g));
        } else {
            auto& g = out.groups[it->second];
            ++g.count;
            g.total_ns += r.duration_ns;
            if (r.duration_ns > g.max_ns) {
                g.max_ns = r.duration_ns;
            }
            g.total_upload_bytes += r.upload_bytes;
            g.total_download_bytes += r.download_bytes;
            if (is_err) {
                ++g.error_count;
            }
        }
    }

    for (auto& g : out.groups) {
        if (g.count >= repeated_threshold) {
            g.is_repeated = true;
            ++out.repeated_groups;
        }
    }

    // Sweep-line union duration (wall time spent in outbound HTTP) and peak concurrency.
    if (!sweep.empty()) {
        std::sort(sweep.begin(), sweep.end(), [](const SweepEvent& a, const SweepEvent& b) {
            if (a.ts != b.ts) {
                return a.ts < b.ts;
            }
            return a.delta < b.delta;  // Process ends (-1) before starts (+1) at equal timestamps.
        });
        int64_t active = 0;
        int64_t max_conc = 0;
        uint64_t prev_ts = sweep[0].ts;
        for (const auto& ev : sweep) {
            if (active > 0 && ev.ts > prev_ts) {
                out.http_wall_ns += (ev.ts - prev_ts);
            }
            active += ev.delta;
            if (active > max_conc) {
                max_conc = active;
            }
            prev_ts = ev.ts;
        }
        out.max_concurrency = static_cast<uint32_t>(max_conc);
    } else {
        out.max_concurrency = 1;
    }

    std::sort(out.groups.begin(),
              out.groups.end(),
              [](const HttpGroupSummary& a, const HttpGroupSummary& b) {
                  if (a.is_repeated != b.is_repeated) {
                      return a.is_repeated > b.is_repeated;
                  }
                  if (a.error_count != b.error_count) {
                      return a.error_count > b.error_count;
                  }
                  if (a.total_ns != b.total_ns) {
                      return a.total_ns > b.total_ns;
                  }
                  return a.count > b.count;
              });

    return out;
}

}  // namespace inspector
