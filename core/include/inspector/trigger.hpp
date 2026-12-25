#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class TriggerMode : uint8_t {
    Auto = 0,
    Always = 1,
    Conditional = 2,
    OnDemand = 3,
};

enum class TriggerReason : uint32_t {
    None = 0,
    Manual = 1U << 0,
    Slow = 1U << 1,
    Error = 1U << 2,
    Memory = 1U << 3,
    NPlusOne = 1U << 4,
    Sampled = 1U << 5,
    Propagated = 1U << 6,
};

struct TriggerConfig {
    TriggerMode mode = TriggerMode::Auto;
    std::string header_name = "X-Inspector-Profile";
    std::string query_param;
    std::string cookie_name;
    std::string token;
    uint64_t slow_ms = 0;      // 0 = disabled
    uint64_t memory_mb = 0;    // 0 = disabled
    bool on_error = false;
    bool on_n_plus_one = false;
    bool on_traceparent = false;  // CK24: opt-in head trigger when incoming W3C traceparent sampled=1
    bool sample_rate_set = false;
    double sample_rate = 1.0;  // clamped to [0.0, 1.0] when sample_rate_set == true
    std::string include_uris;  // comma-separated glob patterns
    std::string exclude_uris;  // comma-separated glob patterns
};

struct HeadTriggerDecision {
    TriggerMode effective_mode = TriggerMode::Always;
    bool should_record = true;
    bool force_emit = true;
    bool head_triggered = false;
    bool sampled = false;
    bool excluded_by_uri = false;
    uint32_t head_reasons = 0;
};

struct TailTriggerDecision {
    bool should_emit = false;
    uint32_t trigger_reasons = 0;
};

[[nodiscard]] TriggerMode trigger_mode_from_str(std::string_view s) noexcept;
[[nodiscard]] const char* trigger_mode_str(TriggerMode mode) noexcept;
[[nodiscard]] std::vector<std::string_view> trigger_reasons_to_strings(uint32_t flags);
[[nodiscard]] std::string format_trigger_reasons(uint32_t flags);

// Constant-time string equality for trigger tokens (returns false if either is empty).
[[nodiscard]] bool constant_time_equal(std::string_view a, std::string_view b) noexcept;

// Checks whether a header/query/cookie trigger value authorizes on-demand profiling.
[[nodiscard]] bool matches_trigger_value(std::string_view value, std::string_view token) noexcept;

// Iterative two-pointer glob matching supporting '*' wildcards (O(1) auxiliary space,
// zero recursion; O(N+M) typical, O(N*M) worst-case on adversarial multi-star patterns).
[[nodiscard]] bool match_uri_glob(std::string_view path, std::string_view pattern) noexcept;

// Matches URI path (with ?query and #fragment stripped) against comma-separated glob patterns.
[[nodiscard]] bool match_uri_list(std::string_view uri, std::string_view csv_patterns) noexcept;

// Converts an HTTP header name like "X-Inspector-Profile" to "HTTP_X_INSPECTOR_PROFILE".
[[nodiscard]] std::string header_name_to_env_key(std::string_view header_name);

// Extracts a percent-decoded query parameter from a raw query string (no leading '?' or path).
[[nodiscard]] std::string extract_query_param_from_raw(std::string_view raw_query,
                                                       std::string_view key);

// Extracts a percent-decoded query parameter from a full URI (splits at the first '?').
[[nodiscard]] std::string extract_query_param_from_uri(std::string_view uri,
                                                       std::string_view key);

// Convenience wrapper: treats inputs starting with '/' or containing "://" as a full URI,
// otherwise treats the input as a raw query string (or URI if it has a path before '?').
[[nodiscard]] std::string extract_query_param(std::string_view query_or_uri, std::string_view key);

// Strips all occurrences (including percent-encoded key variants) of `key` from `uri`'s
// query string so trigger secrets never leak into stored traces, SQLite, APIs, or UI.
[[nodiscard]] std::string redact_uri_query_param(std::string_view uri, std::string_view key);

// Extracts a cookie value from a raw HTTP Cookie header string (RFC 6265 style).
[[nodiscard]] std::string extract_cookie_value(std::string_view cookie_header, std::string_view key);

[[nodiscard]] bool has_tail_trigger_rules(const TriggerConfig& cfg) noexcept;
[[nodiscard]] TriggerMode resolve_effective_trigger_mode(const TriggerConfig& cfg) noexcept;

[[nodiscard]] HeadTriggerDecision evaluate_head_trigger(const TriggerConfig& cfg,
                                                        std::string_view uri,
                                                        std::string_view header_value,
                                                        std::string_view query_value,
                                                        std::string_view cookie_value,
                                                        uint64_t rand_u64,
                                                        bool traceparent_sampled = false) noexcept;

[[nodiscard]] TailTriggerDecision evaluate_tail_trigger(const TriggerConfig& cfg,
                                                        const HeadTriggerDecision& head,
                                                        bool manual_triggered,
                                                        uint64_t elapsed_ns,
                                                        uint64_t peak_memory_bytes,
                                                        bool has_active_error,
                                                        bool has_n_plus_one) noexcept;

}  // namespace inspector
