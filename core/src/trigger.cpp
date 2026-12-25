#include "inspector/trigger.hpp"

#include <algorithm>
#include <cctype>

namespace inspector {

namespace {

std::string_view trim_ascii(std::string_view s) noexcept {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t' || s.front() == '\r' || s.front() == '\n')) {
        s.remove_prefix(1);
    }
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r' || s.back() == '\n')) {
        s.remove_suffix(1);
    }
    return s;
}

bool iequals(std::string_view a, std::string_view b) noexcept {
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

int hex_nibble(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'F') return 10 + (c - 'A');
    return -1;
}

std::string percent_decode_query(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+') {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size()) {
            const int hi = hex_nibble(in[i + 1]);
            const int lo = hex_nibble(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

double u64_to_unit_double(uint64_t x) noexcept {
    // Use top 53 bits for uniform double in [0.0, 1.0).
    return static_cast<double>(x >> 11) * (1.0 / 9007199254740992.0);
}

}  // namespace

TriggerMode trigger_mode_from_str(std::string_view s) noexcept {
    s = trim_ascii(s);
    if (iequals(s, "always")) {
        return TriggerMode::Always;
    }
    if (iequals(s, "conditional")) {
        return TriggerMode::Conditional;
    }
    if (iequals(s, "on_demand") || iequals(s, "ondemand") || iequals(s, "header")) {
        return TriggerMode::OnDemand;
    }
    return TriggerMode::Auto;
}

const char* trigger_mode_str(TriggerMode mode) noexcept {
    switch (mode) {
        case TriggerMode::Always:
            return "always";
        case TriggerMode::Conditional:
            return "conditional";
        case TriggerMode::OnDemand:
            return "on_demand";
        case TriggerMode::Auto:
        default:
            return "auto";
    }
}

std::vector<std::string_view> trigger_reasons_to_strings(uint32_t flags) {
    std::vector<std::string_view> out;
    if ((flags & static_cast<uint32_t>(TriggerReason::Manual)) != 0) out.emplace_back("manual");
    if ((flags & static_cast<uint32_t>(TriggerReason::Slow)) != 0) out.emplace_back("slow");
    if ((flags & static_cast<uint32_t>(TriggerReason::Error)) != 0) out.emplace_back("error");
    if ((flags & static_cast<uint32_t>(TriggerReason::Memory)) != 0) out.emplace_back("memory");
    if ((flags & static_cast<uint32_t>(TriggerReason::NPlusOne)) != 0) out.emplace_back("n_plus_one");
    if ((flags & static_cast<uint32_t>(TriggerReason::Sampled)) != 0) out.emplace_back("sampled");
    if ((flags & static_cast<uint32_t>(TriggerReason::Propagated)) != 0) out.emplace_back("propagated");
    return out;
}

std::string format_trigger_reasons(uint32_t flags) {
    const auto list = trigger_reasons_to_strings(flags);
    std::string out;
    for (size_t i = 0; i < list.size(); ++i) {
        if (i > 0) out.append(", ");
        out.append(list[i]);
    }
    return out;
}

bool constant_time_equal(std::string_view a, std::string_view b) noexcept {
    if (a.empty() || b.empty()) {
        return false;
    }
    volatile uint8_t diff = (a.size() == b.size()) ? 0U : 1U;
    const size_t n = b.size();
    for (size_t i = 0; i < n; ++i) {
        const uint8_t ca = static_cast<uint8_t>(a[i % a.size()]);
        const uint8_t cb = static_cast<uint8_t>(b[i]);
        diff = static_cast<uint8_t>(diff | static_cast<uint8_t>(ca ^ cb));
    }
    return diff == 0U;
}

bool matches_trigger_value(std::string_view value, std::string_view token) noexcept {
    value = trim_ascii(value);
    if (value.empty()) {
        return false;
    }
    if (!token.empty()) {
        return constant_time_equal(value, token);
    }
    return value == "1" || iequals(value, "true") || iequals(value, "yes") || iequals(value, "on");
}

bool match_uri_glob(std::string_view path, std::string_view pattern) noexcept {
    size_t pi = 0;
    size_t ti = 0;
    size_t star_pi = std::string_view::npos;
    size_t star_ti = 0;

    while (ti < path.size()) {
        if (pi < pattern.size() && pattern[pi] == '*') {
            star_pi = pi++;
            star_ti = ti;
        } else if (pi < pattern.size() && pattern[pi] == path[ti]) {
            ++pi;
            ++ti;
        } else if (star_pi != std::string_view::npos) {
            pi = star_pi + 1;
            ti = ++star_ti;
        } else {
            return false;
        }
    }

    while (pi < pattern.size() && pattern[pi] == '*') {
        ++pi;
    }
    return pi == pattern.size();
}

bool match_uri_list(std::string_view uri, std::string_view csv_patterns) noexcept {
    if (csv_patterns.empty()) {
        return false;
    }

    const size_t q = uri.find_first_of("?#");
    std::string_view path = (q == std::string_view::npos) ? uri : uri.substr(0, q);
    if (path.empty()) {
        path = "/";
    }

    size_t pos = 0;
    while (pos <= csv_patterns.size()) {
        size_t comma = csv_patterns.find(',', pos);
        if (comma == std::string_view::npos) {
            comma = csv_patterns.size();
        }
        const std::string_view pat = trim_ascii(csv_patterns.substr(pos, comma - pos));
        if (!pat.empty() && match_uri_glob(path, pat)) {
            return true;
        }
        if (comma == csv_patterns.size()) {
            break;
        }
        pos = comma + 1;
    }
    return false;
}

std::string header_name_to_env_key(std::string_view header_name) {
    header_name = trim_ascii(header_name);
    if (header_name.empty()) {
        return {};
    }
    std::string out;
    out.reserve(header_name.size() + 5);
    const bool has_http_prefix =
        header_name.size() >= 5 && iequals(header_name.substr(0, 5), "HTTP_");
    if (!has_http_prefix) {
        out.append("HTTP_");
    }
    for (const char ch : header_name) {
        if (ch == '-') {
            out.push_back('_');
        } else {
            out.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(ch))));
        }
    }
    return out;
}

std::string extract_query_param_from_raw(std::string_view raw_query, std::string_view key) {
    key = trim_ascii(key);
    if (raw_query.empty() || key.empty()) {
        return {};
    }
    const size_t hash = raw_query.find('#');
    if (hash != std::string_view::npos) {
        raw_query = raw_query.substr(0, hash);
    }
    if (raw_query.empty()) {
        return {};
    }

    size_t pos = 0;
    while (pos < raw_query.size()) {
        size_t amp = raw_query.find('&', pos);
        if (amp == std::string_view::npos) {
            amp = raw_query.size();
        }
        const std::string_view pair = raw_query.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        const std::string_view raw_k = (eq != std::string_view::npos) ? pair.substr(0, eq) : pair;
        if (raw_k == key || percent_decode_query(raw_k) == key) {
            if (eq != std::string_view::npos) {
                return percent_decode_query(pair.substr(eq + 1));
            }
            // Bare ?_inspector flag without =value treats as "1".
            return "1";
        }
        pos = (amp < raw_query.size()) ? (amp + 1) : raw_query.size();
    }
    return {};
}

std::string extract_query_param_from_uri(std::string_view uri, std::string_view key) {
    key = trim_ascii(key);
    if (uri.empty() || key.empty()) {
        return {};
    }
    const size_t hash = uri.find('#');
    if (hash != std::string_view::npos) {
        uri = uri.substr(0, hash);
    }
    const size_t q = uri.find('?');
    if (q == std::string_view::npos) {
        return {};
    }
    return extract_query_param_from_raw(uri.substr(q + 1), key);
}

std::string extract_query_param(std::string_view query_or_uri, std::string_view key) {
    key = trim_ascii(key);
    if (query_or_uri.empty() || key.empty()) {
        return {};
    }
    if (query_or_uri.front() == '/' || query_or_uri.find("://") != std::string_view::npos) {
        return extract_query_param_from_uri(query_or_uri, key);
    }
    return extract_query_param_from_raw(query_or_uri, key);
}

std::string redact_uri_query_param(std::string_view uri, std::string_view key) {
    key = trim_ascii(key);
    if (uri.empty() || key.empty()) {
        return std::string(uri);
    }
    const size_t hash = uri.find('#');
    const std::string_view base = (hash == std::string_view::npos) ? uri : uri.substr(0, hash);
    const std::string_view frag = (hash == std::string_view::npos) ? std::string_view{} : uri.substr(hash);

    const size_t q = base.find('?');
    if (q == std::string_view::npos) {
        return std::string(uri);
    }
    const std::string_view path = base.substr(0, q);
    const std::string_view qs = base.substr(q + 1);

    std::string out;
    out.reserve(uri.size());
    out.append(path);

    bool wrote_param = false;
    size_t pos = 0;
    while (pos < qs.size()) {
        size_t amp = qs.find('&', pos);
        if (amp == std::string_view::npos) {
            amp = qs.size();
        }
        const std::string_view pair = qs.substr(pos, amp - pos);
        if (!pair.empty()) {
            const size_t eq = pair.find('=');
            const std::string_view raw_k =
                (eq != std::string_view::npos) ? pair.substr(0, eq) : pair;
            const bool is_trigger_key = (raw_k == key || percent_decode_query(raw_k) == key);
            if (!is_trigger_key) {
                out.push_back(wrote_param ? '&' : '?');
                out.append(pair);
                wrote_param = true;
            }
        }
        pos = (amp < qs.size()) ? (amp + 1) : qs.size();
    }

    out.append(frag);
    return out;
}

std::string extract_cookie_value(std::string_view cookie_header, std::string_view key) {
    key = trim_ascii(key);
    if (cookie_header.empty() || key.empty()) {
        return {};
    }
    size_t pos = 0;
    while (pos < cookie_header.size()) {
        size_t semi = cookie_header.find(';', pos);
        if (semi == std::string_view::npos) {
            semi = cookie_header.size();
        }
        const std::string_view pair = trim_ascii(cookie_header.substr(pos, semi - pos));
        const size_t eq = pair.find('=');
        if (eq != std::string_view::npos) {
            const std::string_view k = trim_ascii(pair.substr(0, eq));
            if (k == key) {
                std::string_view v = trim_ascii(pair.substr(eq + 1));
                if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
                    v.remove_prefix(1);
                    v.remove_suffix(1);
                }
                return std::string(v);
            }
        }
        pos = (semi < cookie_header.size()) ? (semi + 1) : cookie_header.size();
    }
    return {};
}

bool has_tail_trigger_rules(const TriggerConfig& cfg) noexcept {
    return cfg.slow_ms > 0 || cfg.memory_mb > 0 || cfg.on_error || cfg.on_n_plus_one;
}

TriggerMode resolve_effective_trigger_mode(const TriggerConfig& cfg) noexcept {
    if (cfg.mode != TriggerMode::Auto) {
        return cfg.mode;
    }
    if (has_tail_trigger_rules(cfg)) {
        return TriggerMode::Conditional;
    }
    if ((!cfg.token.empty() || !cfg.query_param.empty() || !cfg.cookie_name.empty()) &&
        !cfg.sample_rate_set) {
        return TriggerMode::OnDemand;
    }
    return TriggerMode::Always;
}

HeadTriggerDecision evaluate_head_trigger(const TriggerConfig& cfg,
                                          std::string_view uri,
                                          std::string_view header_value,
                                          std::string_view query_value,
                                          std::string_view cookie_value,
                                          uint64_t rand_u64,
                                          bool traceparent_sampled) noexcept {
    HeadTriggerDecision d{};
    d.effective_mode = resolve_effective_trigger_mode(cfg);

    const bool head_ok =
        matches_trigger_value(header_value, cfg.token) ||
        (!cfg.query_param.empty() && matches_trigger_value(query_value, cfg.token)) ||
        (!cfg.cookie_name.empty() && matches_trigger_value(cookie_value, cfg.token));
    const bool propagated_ok = cfg.on_traceparent && traceparent_sampled;

    if (!head_ok) {
        if (!cfg.exclude_uris.empty() && match_uri_list(uri, cfg.exclude_uris)) {
            d.should_record = false;
            d.force_emit = false;
            d.excluded_by_uri = true;
            return d;
        }
        if (!cfg.include_uris.empty() && !match_uri_list(uri, cfg.include_uris)) {
            d.should_record = false;
            d.force_emit = false;
            d.excluded_by_uri = true;
            return d;
        }
    }

    d.head_triggered = head_ok || propagated_ok;

    if (d.effective_mode == TriggerMode::OnDemand) {
        if (head_ok || propagated_ok) {
            d.should_record = true;
            d.force_emit = true;
            if (head_ok) {
                d.head_reasons |= static_cast<uint32_t>(TriggerReason::Manual);
            }
            if (propagated_ok) {
                d.head_reasons |= static_cast<uint32_t>(TriggerReason::Propagated);
            }
        } else {
            d.should_record = false;
            d.force_emit = false;
        }
        return d;
    }

    if (d.effective_mode == TriggerMode::Always) {
        const double rate = cfg.sample_rate_set ? std::clamp(cfg.sample_rate, 0.0, 1.0) : 1.0;
        if (head_ok || propagated_ok) {
            d.should_record = true;
            d.force_emit = true;
            if (head_ok) {
                d.head_reasons |= static_cast<uint32_t>(TriggerReason::Manual);
            }
            if (propagated_ok) {
                d.head_reasons |= static_cast<uint32_t>(TriggerReason::Propagated);
            }
            return d;
        }
        if (rate >= 1.0) {
            d.should_record = true;
            d.force_emit = true;
            d.head_reasons = static_cast<uint32_t>(TriggerReason::None);
            return d;
        }
        if (rate <= 0.0) {
            d.should_record = false;
            d.force_emit = false;
            return d;
        }
        if (u64_to_unit_double(rand_u64) < rate) {
            d.should_record = true;
            d.force_emit = true;
            d.sampled = true;
            d.head_reasons = static_cast<uint32_t>(TriggerReason::Sampled);
        } else {
            d.should_record = false;
            d.force_emit = false;
        }
        return d;
    }

    // TriggerMode::Conditional (URI filter already passed above).
    // Always record in-memory so programmatic inspector_trigger() and/or tail rules can
    // promote the request; clean requests are discarded at shutdown with zero I/O.
    const double rate = cfg.sample_rate_set ? std::clamp(cfg.sample_rate, 0.0, 1.0) : 0.0;
    bool sampled = false;
    if (rate >= 1.0) {
        sampled = true;
    } else if (rate > 0.0 && u64_to_unit_double(rand_u64) < rate) {
        sampled = true;
    }
    d.sampled = sampled;
    d.force_emit = head_ok || propagated_ok || sampled;
    if (head_ok) {
        d.head_reasons |= static_cast<uint32_t>(TriggerReason::Manual);
    }
    if (propagated_ok) {
        d.head_reasons |= static_cast<uint32_t>(TriggerReason::Propagated);
    }
    if (sampled) {
        d.head_reasons |= static_cast<uint32_t>(TriggerReason::Sampled);
    }
    d.should_record = true;
    return d;
}

TailTriggerDecision evaluate_tail_trigger(const TriggerConfig& cfg,
                                          const HeadTriggerDecision& head,
                                          bool manual_triggered,
                                          uint64_t elapsed_ns,
                                          uint64_t peak_memory_bytes,
                                          bool has_active_error,
                                          bool has_n_plus_one) noexcept {
    TailTriggerDecision out{};
    uint32_t reasons = head.head_reasons;
    if (manual_triggered) {
        reasons |= static_cast<uint32_t>(TriggerReason::Manual);
    }
    if (cfg.slow_ms > 0) {
        const uint64_t thr_ns = cfg.slow_ms * 1'000'000ULL;
        if (elapsed_ns >= thr_ns) {
            reasons |= static_cast<uint32_t>(TriggerReason::Slow);
        }
    }
    if (cfg.memory_mb > 0) {
        const uint64_t thr_bytes = cfg.memory_mb * 1024ULL * 1024ULL;
        if (peak_memory_bytes >= thr_bytes) {
            reasons |= static_cast<uint32_t>(TriggerReason::Memory);
        }
    }
    if (cfg.on_error && has_active_error) {
        reasons |= static_cast<uint32_t>(TriggerReason::Error);
    }
    if (cfg.on_n_plus_one && has_n_plus_one) {
        reasons |= static_cast<uint32_t>(TriggerReason::NPlusOne);
    }

    out.trigger_reasons = reasons;
    out.should_emit = head.force_emit || manual_triggered || (reasons != 0);
    return out;
}

}  // namespace inspector
