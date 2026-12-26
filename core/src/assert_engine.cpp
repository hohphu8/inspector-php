#include "inspector/assert_engine.hpp"

#include <algorithm>
#include <array>
#include <map>
#include <cctype>
#include <charconv>
#include <cmath>
#include <limits>
#include <numeric>
#include <string>
#include <string_view>

#include "inspector/json.hpp"
#include "inspector/runtime.hpp"

namespace inspector {

namespace {

std::string_view trim_sv(std::string_view s) noexcept {
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.front()))) {
        s.remove_prefix(1);
    }
    while (!s.empty() && std::isspace(static_cast<unsigned char>(s.back()))) {
        s.remove_suffix(1);
    }
    return s;
}

std::string to_lower_ascii(std::string_view s) {
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        out.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    }
    return out;
}

// Portable 128-bit unsigned integer for exact rational cross-multiplication
// without relying on non-standard __int128 under -Wpedantic -Werror.
struct U128 {
    uint64_t hi = 0;
    uint64_t lo = 0;
};

U128 mul_u64(uint64_t a, uint64_t b) noexcept {
    const uint64_t a_lo = a & 0xFFFFFFFFULL;
    const uint64_t a_hi = a >> 32;
    const uint64_t b_lo = b & 0xFFFFFFFFULL;
    const uint64_t b_hi = b >> 32;

    const uint64_t p0 = a_lo * b_lo;
    const uint64_t p1 = a_lo * b_hi;
    const uint64_t p2 = a_hi * b_lo;
    const uint64_t p3 = a_hi * b_hi;

    const uint64_t mid1 = (p0 >> 32) + (p1 & 0xFFFFFFFFULL) + (p2 & 0xFFFFFFFFULL);
    const uint64_t lo = (p0 & 0xFFFFFFFFULL) | (mid1 << 32);
    const uint64_t hi = p3 + (p1 >> 32) + (p2 >> 32) + (mid1 >> 32);
    return U128{hi, lo};
}

int cmp_u128(U128 a, U128 b) noexcept {
    if (a.hi != b.hi) return (a.hi < b.hi) ? -1 : 1;
    if (a.lo != b.lo) return (a.lo < b.lo) ? -1 : 1;
    return 0;
}

uint64_t abs_to_u64(int64_t v) noexcept {
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(v < 0 ? -v : v);
}

// Exact three-way comparison of signed rationals (an / ad) vs (bn / bd), where ad > 0 and bd > 0.
int cmp_rational(int64_t an, int64_t ad, int64_t bn, int64_t bd) noexcept {
    if (an < 0 && bn >= 0) return -1;
    if (an >= 0 && bn < 0) return 1;
    if (an == 0 && bn == 0) return 0;

    const U128 lhs = mul_u64(abs_to_u64(an), static_cast<uint64_t>(bd));
    const U128 rhs = mul_u64(abs_to_u64(bn), static_cast<uint64_t>(ad));
    const int mag_cmp = cmp_u128(lhs, rhs);
    return (an < 0) ? -mag_cmp : mag_cmp;
}

bool safe_mul_u64(uint64_t a, uint64_t b, uint64_t& out) noexcept {
    if (a == 0 || b == 0) {
        out = 0;
        return true;
    }
    if (a > std::numeric_limits<uint64_t>::max() / b) {
        return false;
    }
    out = a * b;
    return true;
}

// Attempts to parse a decimal numeric literal (optional leading +/-, digits, optional '.',
// optional e/E exponent) multiplied by unit_mult into an exact reduced int64_t rational
// (out_num / out_den) with out_den >= 1. Returns false if it overflows int64_t.
bool try_parse_exact_rational(std::string_view num_sv,
                              uint64_t unit_mult,
                              int64_t& out_num,
                              int64_t& out_den) {
    if (num_sv.empty()) {
        return false;
    }
    size_t i = 0;
    bool neg = false;
    if (num_sv[i] == '+') {
        ++i;
    } else if (num_sv[i] == '-') {
        neg = true;
        ++i;
    }

    // from_chars already validated the token. Reduce before converting to
    // uint64_t so padded literals and exact binary-unit fractions fit.
    const size_t exponent = num_sv.find_first_of("eE", i);
    const auto digits = num_sv.substr(i, exponent - i);
    int64_t exp10 = 0;
    if (exponent != std::string_view::npos) {
        auto power = num_sv.substr(exponent + 1);
        if (power.starts_with('+')) power.remove_prefix(1);
        const auto [end, ec] = std::from_chars(power.data(), power.data() + power.size(), exp10);
        if (ec != std::errc{} || end != power.data() + power.size()) return false;
    }
    std::string significant(digits);
    const auto point = significant.find('.');
    if (point != std::string::npos) {
        const auto places = static_cast<int64_t>(significant.size() - point - 1);
        if (exp10 < std::numeric_limits<int64_t>::min() + places) return false;
        exp10 -= places;
        significant.erase(point, 1);
    }
    significant.erase(0, significant.find_first_not_of('0'));
    if (significant.empty()) {
        out_num = 0;
        out_den = 1;
        return true;
    }
    while (significant.back() == '0') {
        significant.pop_back();
        if (exp10 == std::numeric_limits<int64_t>::max()) return false;
        ++exp10;
    }
    // After removing trailing zeros the numerator lacks at least one of
    // 2 and 5. Even GiB contributes at most 30 extra factors of two.
    if (exp10 < -100 || exp10 > 19 || significant.size() > 120) return false;
    while (significant.size() > 19 && exp10 < 0) {
        const unsigned last = static_cast<unsigned>(significant.back() - '0');
        const unsigned divisor = last % 2 == 0 ? 2U : 5U;
        if (last % divisor != 0 || unit_mult % (10U / divisor) != 0) break;
        unsigned rem = 0;
        for (char& c : significant) {
            const unsigned val = rem * 10 + static_cast<unsigned>(c - '0');
            c = static_cast<char>('0' + val / divisor);
            rem = val % divisor;
        }
        if (significant.front() == '0') significant.erase(0, 1);
        unit_mult /= 10U / divisor;
        ++exp10;
    }
    uint64_t mantissa = 0;
    const auto [end, ec] = std::from_chars(significant.data(), significant.data() + significant.size(), mantissa);
    if (ec != std::errc{} || end != significant.data() + significant.size()) return false;

    // Build num / den = (mantissa * unit_mult * 10^max(exp10,0)) / 10^max(-exp10,0),
    // cancelling factors of 2 and 5 before multiplying.
    uint64_t mult = unit_mult;
    uint64_t den = 1;
    while (exp10 < 0) {
        if (mult % 10ULL == 0) {
            mult /= 10ULL;
            ++exp10;
            continue;
        }
        uint64_t step_den = 10ULL;
        const uint64_t g1 = std::gcd(mantissa, step_den);
        mantissa /= g1;
        step_den /= g1;
        const uint64_t g2 = std::gcd(mult, step_den);
        mult /= g2;
        step_den /= g2;
        if (!safe_mul_u64(den, step_den, den)) {
            return false;
        }
        ++exp10;
    }

    uint64_t num = 0;
    if (!safe_mul_u64(mantissa, mult, num)) {
        return false;
    }
    while (exp10 > 0) {
        if (!safe_mul_u64(num, 10ULL, num)) {
            return false;
        }
        --exp10;
    }

    const uint64_t g = std::gcd(num, den);
    num /= g;
    den /= g;

    constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (den == 0 || den > kMaxI64) {
        return false;
    }
    if (!neg) {
        if (num > kMaxI64) return false;
        out_num = static_cast<int64_t>(num);
    } else {
        if (num > kMaxI64) return false;
        out_num = -static_cast<int64_t>(num);
    }
    out_den = static_cast<int64_t>(den);
    return true;
}

std::string fmt_fixed(double v, int precision) {
    if (!std::isfinite(v) || v == 0.0) {
        v = 0.0;
    }
    char buf[96];
    const auto [ptr, ec] =
        std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::fixed, precision);
    if (ec == std::errc{}) {
        return std::string(buf, static_cast<size_t>(ptr - buf));
    }
    return "0";
}

std::string fmt_shortest(double v) {
    if (!std::isfinite(v) || v == 0.0) {
        return "0";
    }
    char buf[96];
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        return std::string(buf, static_cast<size_t>(ptr - buf));
    }
    return fmt_fixed(v, 6);
}

std::string fmt_i64(int64_t v) {
    char buf[32];
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        return std::string(buf, static_cast<size_t>(ptr - buf));
    }
    return "0";
}

std::string fmt_count(double v, bool signed_delta) {
    if (!std::isfinite(v) || v == 0.0) {
        return "0";
    }
    const double rounded = std::round(v);
    if (std::fabs(v - rounded) < 1e-9 &&
        rounded >= static_cast<double>(std::numeric_limits<int64_t>::min() / 2) &&
        rounded <= static_cast<double>(std::numeric_limits<int64_t>::max() / 2)) {
        const int64_t iv = static_cast<int64_t>(rounded);
        if (signed_delta && iv > 0) {
            return "+" + fmt_i64(iv);
        }
        return fmt_i64(iv);
    }
    std::string s = fmt_shortest(v);
    if (signed_delta && v > 0.0) {
        return "+" + s;
    }
    return s;
}

std::string fmt_time_ns(double ns, bool signed_delta) {
    if (!std::isfinite(ns) || ns == 0.0) {
        return "0 ms";
    }
    const bool neg = ns < 0.0;
    const double mag = std::fabs(ns);
    const char* sign = neg ? "-" : (signed_delta ? "+" : "");
    if (mag >= 1'000'000'000.0) {
        return std::string(sign) + fmt_fixed(mag / 1'000'000'000.0, 2) + " s";
    }
    if (mag >= 1'000'000.0) {
        return std::string(sign) + fmt_fixed(mag / 1'000'000.0, 2) + " ms";
    }
    if (mag >= 1'000.0) {
        return std::string(sign) + fmt_fixed(mag / 1'000.0, 1) + " us";
    }
    if (mag >= 1.0) {
        return std::string(sign) + fmt_fixed(mag, 0) + " ns";
    }
    return std::string(sign) + fmt_shortest(mag) + " ns";
}

std::string fmt_bytes_val(double bytes, bool signed_delta) {
    if (!std::isfinite(bytes) || bytes == 0.0) {
        return "0 B";
    }
    const bool neg = bytes < 0.0;
    const double mag = std::fabs(bytes);
    const char* sign = neg ? "-" : (signed_delta ? "+" : "");
    constexpr double kKiB = 1024.0;
    constexpr double kMiB = 1024.0 * 1024.0;
    constexpr double kGiB = 1024.0 * 1024.0 * 1024.0;
    if (mag >= kGiB) {
        return std::string(sign) + fmt_fixed(mag / kGiB, 2) + " GiB";
    }
    if (mag >= kMiB) {
        return std::string(sign) + fmt_fixed(mag / kMiB, 2) + " MiB";
    }
    if (mag >= kKiB) {
        return std::string(sign) + fmt_fixed(mag / kKiB, 1) + " KiB";
    }
    if (mag >= 1.0) {
        return std::string(sign) + fmt_fixed(mag, 0) + " B";
    }
    return std::string(sign) + fmt_shortest(mag) + " B";
}

std::string fmt_percent(double pct, bool signed_delta) {
    if (!std::isfinite(pct) || pct == 0.0) {
        return "0.0%";
    }
    const char* sign = (pct > 0.0 && signed_delta) ? "+" : "";
    const double mag = std::fabs(pct);
    if (mag < 0.05) {
        // Avoid rounding small non-zero percentages (e.g. 0.0001% or 1e-6%) to "0.0%".
        if (mag >= 1e-6) {
            std::string s = fmt_fixed(pct, 6);
            while (s.size() > 1 && s.back() == '0') {
                s.pop_back();
            }
            if (!s.empty() && s.back() == '.') {
                s.pop_back();
            }
            return std::string(sign) + s + "%";
        }
        return std::string(sign) + fmt_shortest(pct) + "%";
    }
    return std::string(sign) + fmt_fixed(pct, 1) + "%";
}

std::string fmt_value(double val, AssertUnit unit, bool signed_delta) {
    switch (unit) {
        case AssertUnit::Count:
            return fmt_count(val, signed_delta);
        case AssertUnit::TimeNs:
            return fmt_time_ns(val, signed_delta);
        case AssertUnit::Bytes:
            return fmt_bytes_val(val, signed_delta);
        case AssertUnit::Percent:
            return fmt_percent(val, signed_delta);
    }
    return fmt_count(val, signed_delta);
}

void append_json_exact_double(std::string& out, double v) {
    if (!std::isfinite(v) || v == 0.0) {
        out.push_back('0');
        return;
    }
    char buf[96];
    const auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<size_t>(ptr - buf));
        return;
    }
    append_json_double(out, v, 6);
}

struct MetricSpec {
    std::string_view canonical;
    std::string_view label;
    AssertUnit unit;
    bool requires_compare;
    bool signed_display;
    bool supports_min_delta;
    AssertUnit min_delta_unit;
};

constexpr MetricSpec kMetricSpecs[] = {
    // Single-trace metrics (also usable in compare mode against target trace)
    {"duration",               "Duration",               AssertUnit::TimeNs,  false, false, false, AssertUnit::TimeNs},
    {"calls",                  "Function calls",         AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"peak_memory",            "Peak memory",            AssertUnit::Bytes,   false, false, false, AssertUnit::Bytes},
    {"net_memory",             "Net memory",             AssertUnit::Bytes,   false, true,  false, AssertUnit::Bytes},
    {"queries",                "SQL queries",            AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"sql_time",               "SQL time",               AssertUnit::TimeNs,  false, false, false, AssertUnit::TimeNs},
    {"n_plus_one",             "SQL N+1 groups",         AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"duplicate_queries",      "Duplicate SQL",          AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"sql_errors",             "SQL errors",             AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"http_requests",          "HTTP requests",          AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"http_wall",              "HTTP wall time",         AssertUnit::TimeNs,  false, false, false, AssertUnit::TimeNs},
    {"http_errors",            "HTTP errors",            AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"http_repeated",          "Repeated HTTP",          AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"redis_commands",         "Redis commands",         AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"redis_time",             "Redis time",             AssertUnit::TimeNs,  false, false, false, AssertUnit::TimeNs},
    {"redis_errors",           "Redis errors",           AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"redis_n_plus_one",       "Redis N+1 groups",       AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"redis_hit_rate",         "Redis hit rate",         AssertUnit::Percent, false, false, false, AssertUnit::Percent},
    {"errors",                 "PHP errors",             AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"uncaught_errors",        "Uncaught errors",        AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"critical_insights",      "Critical insights",      AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"warning_insights",       "Warning insights",       AssertUnit::Count,   false, false, false, AssertUnit::Count},
    {"max_impact",             "Max insight impact",     AssertUnit::Count,   false, false, false, AssertUnit::Count},

    // Compare-pair metrics (require --compare)
    {"duration.delta",         "Duration delta",         AssertUnit::TimeNs,  true,  true,  false, AssertUnit::TimeNs},
    {"duration.regression_pct","Duration",               AssertUnit::Percent, true,  true,  true,  AssertUnit::TimeNs},
    {"peak_memory.delta",      "Peak memory",            AssertUnit::Bytes,   true,  true,  false, AssertUnit::Bytes},
    {"peak_memory.regression_pct", "Peak memory %",      AssertUnit::Percent, true,  true,  true,  AssertUnit::Bytes},
    {"net_memory.delta",       "Net memory",             AssertUnit::Bytes,   true,  true,  false, AssertUnit::Bytes},
    {"calls.delta",            "Calls delta",            AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"queries.delta",          "SQL queries delta",      AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"sql_time.delta",         "SQL time delta",         AssertUnit::TimeNs,  true,  true,  false, AssertUnit::TimeNs},
    {"new_n_plus_one",         "New N+1",                AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"sql_errors.delta",       "SQL errors delta",       AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"new_sql_errors",         "New SQL errors",         AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"http_requests.delta",    "HTTP requests delta",    AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"http_wall.delta",        "HTTP wall delta",        AssertUnit::TimeNs,  true,  true,  false, AssertUnit::TimeNs},
    {"http_errors.delta",      "HTTP errors delta",      AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"new_http_errors",        "New HTTP errors",        AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"new_http_repeated",      "New repeated HTTP",      AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"redis_commands.delta",   "Redis commands delta",   AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"redis_time.delta",       "Redis time delta",       AssertUnit::TimeNs,  true,  true,  false, AssertUnit::TimeNs},
    {"redis_errors.delta",     "Redis errors delta",     AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"new_redis_errors",       "New Redis errors",       AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"new_redis_n_plus_one",   "New Redis N+1",          AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"errors.delta",           "PHP errors delta",       AssertUnit::Count,   true,  true,  false, AssertUnit::Count},
    {"new_errors",             "New PHP errors",         AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"new_uncaught_errors",    "New uncaught errors",    AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"new_insights",           "New insights",           AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"regressed_insights",     "Regressed insights",     AssertUnit::Count,   true,  false, false, AssertUnit::Count},
    {"new_critical_insights",  "New critical insights",  AssertUnit::Count,   true,  false, false, AssertUnit::Count},
};

const MetricSpec* lookup_metric(std::string_view raw_name) {
    std::string lower = to_lower_ascii(raw_name);
    if (lower == "http_time") {
        lower = "http_wall";
    } else if (lower == "http_time.delta") {
        lower = "http_wall.delta";
    }
    for (const auto& spec : kMetricSpecs) {
        if (spec.canonical == lower) {
            return &spec;
        }
    }
    return nullptr;
}

struct ParsedValue {
    double val = 0.0;
    bool has_exact = false;
    int64_t num = 0;
    int64_t den = 1;
    std::string display;
};

bool parse_number_and_unit(std::string_view token,
                           AssertUnit expected_unit,
                           std::string_view metric_name,
                           ParsedValue& out,
                           std::string& err) {
    out = ParsedValue{};
    token = trim_sv(token);
    if (token.empty()) {
        err = "missing threshold value";
        return false;
    }

    const char* begin = token.data();
    const char* end = token.data() + token.size();

    // Allow at most one leading sign ('+' or '-'), immediately followed by a digit or '.digit'.
    const bool had_plus = (*begin == '+');
    const bool had_minus = (*begin == '-');
    const char* mag_begin = (had_plus || had_minus) ? (begin + 1) : begin;
    if (mag_begin >= end) {
        err = "invalid numeric threshold '" + std::string(token) + "'";
        return false;
    }
    const bool starts_digit = std::isdigit(static_cast<unsigned char>(*mag_begin)) != 0;
    const bool starts_dot_digit =
        (*mag_begin == '.' && mag_begin + 1 < end &&
         std::isdigit(static_cast<unsigned char>(mag_begin[1])) != 0);
    if (!starts_digit && !starts_dot_digit) {
        err = "invalid numeric threshold '" + std::string(token) + "'";
        return false;
    }

    // std::from_chars does not accept leading '+', so start at mag_begin when '+' was given.
    const char* num_begin = had_plus ? mag_begin : begin;
    double num = 0.0;
    const auto [ptr, ec] = std::from_chars(num_begin, end, num);
    if (ec != std::errc{} || !std::isfinite(num)) {
        err = "invalid numeric threshold '" + std::string(token) + "'";
        return false;
    }

    const std::string_view num_sv(begin, static_cast<size_t>(ptr - begin));
    const std::string_view unit_sv = trim_sv(std::string_view(ptr, static_cast<size_t>(end - ptr)));
    const std::string unit_lc = to_lower_ascii(unit_sv);

    uint64_t mult_u64 = 1;

    switch (expected_unit) {
        case AssertUnit::Count: {
            if (!unit_lc.empty()) {
                err = "metric '" + std::string(metric_name) +
                      "' expects a unitless count, got unit '" + std::string(unit_sv) + "'";
                return false;
            }
            break;
        }
        case AssertUnit::Percent: {
            if (!unit_lc.empty() && unit_lc != "%" && unit_lc != "pct") {
                err = "metric '" + std::string(metric_name) +
                      "' expects a percentage (% or unitless), got unit '" + std::string(unit_sv) +
                      "'";
                return false;
            }
            break;
        }
        case AssertUnit::TimeNs: {
            if (unit_lc.empty()) {
                if (num == 0.0) {
                    out.val = 0.0;
                    out.has_exact = true;
                    out.num = 0;
                    out.den = 1;
                    out.display = "0 ms";
                    return true;
                }
                err = "time metric '" + std::string(metric_name) +
                      "' requires a unit (ns, us, ms, s)";
                return false;
            } else if (unit_lc == "ns") {
                mult_u64 = 1ULL;
            } else if (unit_lc == "us" || unit_sv == "\xC2\xB5s") {
                mult_u64 = 1'000ULL;
            } else if (unit_lc == "ms") {
                mult_u64 = 1'000'000ULL;
            } else if (unit_lc == "s") {
                mult_u64 = 1'000'000'000ULL;
            } else {
                err = "unknown time unit '" + std::string(unit_sv) + "' for metric '" +
                      std::string(metric_name) + "' (expected ns, us, ms, s)";
                return false;
            }
            break;
        }
        case AssertUnit::Bytes: {
            if (unit_lc.empty()) {
                if (num == 0.0) {
                    out.val = 0.0;
                    out.has_exact = true;
                    out.num = 0;
                    out.den = 1;
                    out.display = "0 B";
                    return true;
                }
                err = "memory metric '" + std::string(metric_name) +
                      "' requires a unit (B, KB, KiB, MB, MiB, GB, GiB)";
                return false;
            } else if (unit_lc == "b") {
                mult_u64 = 1ULL;
            } else if (unit_lc == "kb") {
                mult_u64 = 1'000ULL;
            } else if (unit_lc == "kib") {
                mult_u64 = 1024ULL;
            } else if (unit_lc == "mb") {
                mult_u64 = 1'000'000ULL;
            } else if (unit_lc == "mib") {
                mult_u64 = 1024ULL * 1024ULL;
            } else if (unit_lc == "gb") {
                mult_u64 = 1'000'000'000ULL;
            } else if (unit_lc == "gib") {
                mult_u64 = 1024ULL * 1024ULL * 1024ULL;
            } else {
                err = "unknown memory unit '" + std::string(unit_sv) + "' for metric '" +
                      std::string(metric_name) + "' (expected B, KB, KiB, MB, MiB, GB, GiB)";
                return false;
            }
            break;
        }
    }

    int64_t rn = 0;
    int64_t rd = 1;
    if (try_parse_exact_rational(num_sv, mult_u64, rn, rd)) {
        out.has_exact = true;
        out.num = rn;
        out.den = rd;
        out.val = (rd == 1) ? static_cast<double>(rn)
                            : (static_cast<double>(rn) / static_cast<double>(rd));
    } else {
        err = "threshold outside exact rational range for metric '" + std::string(metric_name) + "'";
        return false;
    }

    if (!std::isfinite(out.val)) {
        err = "threshold overflow for metric '" + std::string(metric_name) + "'";
        return false;
    }

    out.display = fmt_value(out.val, expected_unit, false);
    return true;
}

struct MetricEval {
    bool available = false;
    bool truncated = false;
    // True when restoring dropped records can only keep or increase the true value
    // relative to the observed value (true_value >= observed_value).
    bool lower_bounded = false;
    // A line-aligned observation may be higher than the guaranteed minimum.
    int64_t proven_minimum = -1;
    double value = 0.0;
    bool has_exact = false;
    int64_t exact_num = 0;
    int64_t exact_den = 1;

    bool has_guard_delta = false;
    double abs_guard_delta = 0.0;
    bool has_exact_guard = false;
    int64_t guard_num = 0;
    int64_t guard_den = 1;

    std::string reason;
};

void set_exact_i64(MetricEval& m, int64_t v) noexcept {
    m.value = static_cast<double>(v);
    m.has_exact = true;
    m.exact_num = v;
    m.exact_den = 1;
}

void set_exact_u64(MetricEval& m, uint64_t v) noexcept {
    m.value = static_cast<double>(v);
    if (v <= static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        m.has_exact = true;
        m.exact_num = static_cast<int64_t>(v);
        m.exact_den = 1;
    } else {
        m.has_exact = false;
    }
}

void set_exact_pct_ratio(MetricEval& m, int64_t delta, uint64_t base) noexcept {
    m.value = (static_cast<double>(delta) / static_cast<double>(base)) * 100.0;
    if (base == 0 || base > static_cast<uint64_t>(std::numeric_limits<int64_t>::max())) {
        m.has_exact = false;
        return;
    }
    const bool neg = delta < 0;
    const uint64_t mag = abs_to_u64(delta);
    uint64_t mult = 100ULL;
    uint64_t den = base;
    const uint64_t g1 = std::gcd(mult, den);
    mult /= g1;
    den /= g1;
    const uint64_t g2 = std::gcd(mag, den);
    const uint64_t mag_r = mag / g2;
    den /= g2;

    uint64_t num = 0;
    constexpr uint64_t kMaxI64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    if (safe_mul_u64(mag_r, mult, num) && num <= kMaxI64 && den > 0 && den <= kMaxI64) {
        m.has_exact = true;
        m.exact_num = neg ? -static_cast<int64_t>(num) : static_cast<int64_t>(num);
        m.exact_den = static_cast<int64_t>(den);
        m.value = static_cast<double>(m.exact_num) / static_cast<double>(m.exact_den);
    } else {
        m.has_exact = false;
    }
}

int compare_metric_vs_threshold(const MetricEval& ev, const AssertionRule& rule) noexcept {
    if (ev.has_exact && rule.has_exact_threshold) {
        return cmp_rational(ev.exact_num, ev.exact_den, rule.threshold_num, rule.threshold_den);
    }
    if (ev.value < rule.threshold) return -1;
    if (ev.value > rule.threshold) return 1;
    return 0;
}

bool eval_op(int cmp, AssertOp op) noexcept {
    switch (op) {
        case AssertOp::Le: return cmp <= 0;
        case AssertOp::Lt: return cmp < 0;
        case AssertOp::Ge: return cmp >= 0;
        case AssertOp::Gt: return cmp > 0;
        case AssertOp::Eq: return cmp == 0;
        case AssertOp::Ne: return cmp != 0;
    }
    return false;
}

bool guard_below_min_delta(const MetricEval& ev, const AssertionRule& rule) noexcept {
    if (ev.has_exact_guard && rule.has_exact_min_delta) {
        return cmp_rational(ev.guard_num, ev.guard_den, rule.min_delta_num, rule.min_delta_den) < 0;
    }
    return ev.abs_guard_delta < rule.min_delta;
}

bool has_trace_flag(const TraceData& tr, TraceFlags flag) noexcept {
    return (tr.header.flags & static_cast<uint8_t>(flag)) != 0;
}

bool is_observer_only(const TraceData& tr) noexcept {
    return tr.header.mode == static_cast<uint8_t>(Mode::ObserverOnly);
}

bool is_events_incomplete(const TraceData& tr, const AnalysisResult& an) noexcept {
    if (tr.header.dropped_events > 0 ||
        (tr.header.flags & (static_cast<uint8_t>(TraceFlags::Truncated) |
                            static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
        an.unclosed_frames > 0 || an.mismatched_ends > 0) {
        return true;
    }
    return an.incomplete && !an.queries_truncated && !an.http_truncated &&
           !an.errors_truncated && !an.redis_truncated;
}

bool version_supports(const TraceData& tr, uint32_t min_ver) noexcept {
    // Version 0 means synthetic in-memory TraceData constructed directly in tests.
    return tr.header.version == 0 || tr.header.version >= min_ver;
}

uint64_t count_active_errors(const ErrorAnalysis& ea) noexcept {
    return (ea.total_errors >= ea.suppressed_count) ? (ea.total_errors - ea.suppressed_count) : 0ULL;
}

// Count records that are uncaught exceptions OR PHP fatal errors, once per record.
uint64_t count_uncaught_or_fatal_errors(const TraceData& tr) noexcept {
    uint64_t count = 0;
    for (const auto& e : tr.errors) {
        const bool is_uncaught = (e.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0;
        const bool is_fatal = (e.severity == ErrorSeverity::Fatal);
        if (is_uncaught || is_fatal) {
            ++count;
        }
    }
    return count;
}

int64_t signed_diff_u64(uint64_t a, uint64_t b) noexcept {
    if (a >= b) {
        const uint64_t d = a - b;
        constexpr uint64_t kMax = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        return static_cast<int64_t>(d > kMax ? kMax : d);
    }
    const uint64_t d = b - a;
    constexpr uint64_t kMax = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    return -static_cast<int64_t>(d > kMax ? kMax : d);
}

MetricEval extract_single_metric(std::string_view metric,
                                 const TraceData& tr,
                                 const AnalysisResult& an,
                                 const DiagnosisResult& dg) {
    MetricEval m;
    if (metric == "duration") {
        m.available = true;
        set_exact_u64(m, tr.header.duration_ns);
        return m;
    }
    if (metric == "peak_memory") {
        if (tr.header.peak_memory_bytes == 0) {
            m.available = false;
            m.reason = "peak memory unavailable (peak_memory_bytes is 0, e.g. USE_ZEND_ALLOC=0)";
            return m;
        }
        m.available = true;
        set_exact_u64(m, tr.header.peak_memory_bytes);
        return m;
    }
    if (metric == "net_memory") {
        if (!an.has_total_net_memory) {
            m.available = false;
            m.reason = an.has_memory ? "net memory is partial (missing RequestEnd)"
                                     : "memory capture disabled in trace";
            return m;
        }
        m.available = true;
        set_exact_i64(m, an.total_net_memory_bytes);
        return m;
    }

    // All remaining metrics depend on function/SQL/HTTP/Redis/Error hooks, which are
    // disabled in observer_only mode.
    if (is_observer_only(tr)) {
        m.available = false;
        m.reason = "trace ran in observer_only mode (instrumentation disabled)";
        return m;
    }

    if (metric == "calls") {
        m.available = true;
        m.lower_bounded = true;
        set_exact_u64(m, an.total_calls);
        if (is_events_incomplete(tr, an)) {
            m.truncated = true;
            m.reason = "trace event buffer was truncated";
        }
        return m;
    }
    if (metric == "queries" || metric == "sql_time" || metric == "n_plus_one" ||
        metric == "duplicate_queries" || metric == "sql_errors") {
        if (!version_supports(tr, kTraceFormatVersionV2)) {
            m.available = false;
            m.reason = "trace v1 does not include SQL capture";
            return m;
        }
        m.available = true;
        m.lower_bounded = true;
        if (has_trace_flag(tr, TraceFlags::QueriesTruncated)) {
            m.truncated = true;
            m.reason = "SQL queries were truncated in trace";
        }
        if (metric == "queries") {
            set_exact_u64(m, an.query_analysis.total_queries);
        } else if (metric == "sql_time") {
            set_exact_u64(m, an.query_analysis.total_query_ns);
        } else if (metric == "n_plus_one") {
            set_exact_u64(m, an.query_analysis.n_plus_one_groups);
        } else if (metric == "duplicate_queries") {
            set_exact_u64(m, an.query_analysis.duplicate_queries);
        } else {
            uint64_t err_q = 0;
            for (const auto& g : an.query_analysis.groups) {
                err_q += g.error_count;
            }
            set_exact_u64(m, err_q);
        }
        return m;
    }
    if (metric == "http_requests" || metric == "http_wall" || metric == "http_errors" ||
        metric == "http_repeated") {
        if (!version_supports(tr, kTraceFormatVersionV3)) {
            m.available = false;
            m.reason = "trace format precedes HTTP capture (requires v3+)";
            return m;
        }
        m.available = true;
        m.lower_bounded = true;
        if (has_trace_flag(tr, TraceFlags::HttpTruncated)) {
            m.truncated = true;
            m.reason = "HTTP requests were truncated in trace";
        }
        if (metric == "http_requests") {
            set_exact_u64(m, an.http_analysis.total_requests);
        } else if (metric == "http_wall") {
            set_exact_u64(m, an.http_analysis.http_wall_ns);
        } else if (metric == "http_errors") {
            set_exact_u64(m, an.http_analysis.error_count);
        } else {
            set_exact_u64(m, an.http_analysis.repeated_groups);
        }
        return m;
    }
    if (metric == "redis_commands" || metric == "redis_time" || metric == "redis_errors" ||
        metric == "redis_n_plus_one" || metric == "redis_hit_rate") {
        if (!version_supports(tr, kTraceFormatVersionV6)) {
            m.available = false;
            m.reason = "trace format precedes Redis capture (requires v6+)";
            return m;
        }
        if (metric == "redis_hit_rate") {
            if (has_trace_flag(tr, TraceFlags::RedisTruncated)) {
                m.available = false;
                m.reason = "Redis commands were truncated in trace";
                return m;
            }
            const uint64_t lookups = an.redis_analysis.hit_count + an.redis_analysis.miss_count;
            if (lookups == 0 || an.redis_analysis.hit_rate_pct < 0.0) {
                m.available = false;
                m.reason = "no Redis cache lookups observed in trace";
                return m;
            }
            m.available = true;
            set_exact_pct_ratio(m, static_cast<int64_t>(an.redis_analysis.hit_count), lookups);
            return m;
        }
        m.available = true;
        m.lower_bounded = true;
        if (has_trace_flag(tr, TraceFlags::RedisTruncated)) {
            m.truncated = true;
            m.reason = "Redis commands were truncated in trace";
        }
        if (metric == "redis_commands") {
            set_exact_u64(m, an.redis_analysis.total_commands);
        } else if (metric == "redis_time") {
            set_exact_u64(m, an.redis_analysis.total_redis_ns);
        } else if (metric == "redis_errors") {
            set_exact_u64(m, an.redis_analysis.error_count);
        } else {
            set_exact_u64(m, an.redis_analysis.repeated_groups);
        }
        return m;
    }
    if (metric == "errors" || metric == "uncaught_errors") {
        if (!version_supports(tr, kTraceFormatVersionV5)) {
            m.available = false;
            m.reason = "trace format precedes error capture (requires v5+)";
            return m;
        }
        m.available = true;
        m.lower_bounded = true;
        if (has_trace_flag(tr, TraceFlags::ErrorsTruncated)) {
            m.truncated = true;
            m.reason = "PHP errors were truncated in trace";
        }
        if (metric == "errors") {
            set_exact_u64(m, count_active_errors(an.error_analysis));
        } else {
            set_exact_u64(m, count_uncaught_or_fatal_errors(tr));
        }
        return m;
    }
    if (metric == "critical_insights" || metric == "warning_insights" || metric == "max_impact") {
        m.available = true;
        // Insights depend on multiple domains and ratios; do not assume monotonicity when truncated.
        m.lower_bounded = false;
        if (dg.summary.incomplete_trace) {
            m.truncated = true;
            m.reason = "trace was truncated; diagnosis evidence is partial";
        }
        if (metric == "critical_insights") {
            set_exact_u64(m, dg.summary.critical_count);
        } else if (metric == "warning_insights") {
            set_exact_u64(m, dg.summary.warning_count);
        } else {
            set_exact_u64(m, dg.summary.max_impact_score);
        }
        return m;
    }

    m.available = false;
    m.reason = "unsupported metric";
    return m;
}

// Additional call sites can change the minimum-distance line matching in Compare.
// Aggregate inside each stable identity before taking the positive part. The sum
// of positive per-row deltas can never be less than this bound, for any alignment.
using BucketKey = std::array<std::string_view, 5>;

std::string_view stable_func(std::string_view name) {
    // Compare normalizes PHP closure line numbers in Redis and error buckets.
    // Pool closures conservatively for the proof, preserving observed row data.
    return name.find("{closure:") == std::string_view::npos ? name : std::string_view{};
}

template <class Rows, class Key, class Delta>
int64_t guaranteed_increase(const Rows& rows, Key key, Delta delta) {
    std::map<BucketKey, int64_t> sums;
    for (const auto& row : rows) sums[key(row)] += delta(row);
    int64_t total = 0;
    for (const auto& entry : sums) total += std::max<int64_t>(0, entry.second);
    return total;
}

MetricEval extract_compare_metric(std::string_view metric,
                                  const TraceData& base_tr,
                                  const AnalysisResult& base_an,
                                  const TraceData& target_tr,
                                  const AnalysisResult& target_an,
                                  const DiagnosisResult& target_dg,
                                  const CompareResult& cmp) {
    MetricEval m;
    if (metric == "duration.delta") {
        m.available = true;
        set_exact_i64(m, cmp.delta_duration_ns);
        return m;
    }
    if (metric == "duration.regression_pct") {
        if (base_tr.header.duration_ns == 0) {
            m.available = false;
            m.reason = "base trace duration is 0 ns";
            return m;
        }
        m.available = true;
        set_exact_pct_ratio(m, cmp.delta_duration_ns, base_tr.header.duration_ns);
        m.has_guard_delta = true;
        m.abs_guard_delta = static_cast<double>(cmp.delta_duration_ns);
        m.has_exact_guard = true;
        m.guard_num = cmp.delta_duration_ns;
        m.guard_den = 1;
        return m;
    }
    if (metric == "peak_memory.delta") {
        if (base_tr.header.peak_memory_bytes == 0 || target_tr.header.peak_memory_bytes == 0) {
            m.available = false;
            m.reason = (base_tr.header.peak_memory_bytes == 0)
                           ? "base trace peak memory unavailable (peak_memory_bytes is 0)"
                           : "target trace peak memory unavailable (peak_memory_bytes is 0)";
            return m;
        }
        m.available = true;
        set_exact_i64(m, cmp.delta_peak_memory_bytes);
        return m;
    }
    if (metric == "peak_memory.regression_pct") {
        if (base_tr.header.peak_memory_bytes == 0 || target_tr.header.peak_memory_bytes == 0) {
            m.available = false;
            m.reason = (base_tr.header.peak_memory_bytes == 0)
                           ? "base trace peak memory unavailable (peak_memory_bytes is 0)"
                           : "target trace peak memory unavailable (peak_memory_bytes is 0)";
            return m;
        }
        m.available = true;
        set_exact_pct_ratio(m, cmp.delta_peak_memory_bytes, base_tr.header.peak_memory_bytes);
        m.has_guard_delta = true;
        m.abs_guard_delta = static_cast<double>(cmp.delta_peak_memory_bytes);
        m.has_exact_guard = true;
        m.guard_num = cmp.delta_peak_memory_bytes;
        m.guard_den = 1;
        return m;
    }
    if (metric == "net_memory.delta") {
        if (!cmp.total_net_memory_comparable) {
            m.available = false;
            if (!cmp.base_has_memory && !cmp.target_has_memory) {
                m.reason = "memory capture disabled in base and target traces";
            } else if (!cmp.base_has_memory) {
                m.reason = "memory capture disabled in base trace";
            } else if (!cmp.target_has_memory) {
                m.reason = "memory capture disabled in target trace";
            } else {
                m.reason = "net memory is partial (truncated trace missing RequestEnd)";
            }
            return m;
        }
        m.available = true;
        set_exact_i64(m, cmp.delta_net_memory_bytes);
        return m;
    }

    // Check if this is a compare-only metric (requires instrumentation on both traces)
    // vs a single-trace metric evaluated against target in compare mode.
    const MetricSpec* spec = lookup_metric(metric);
    if (spec == nullptr || !spec->requires_compare) {
        return extract_single_metric(metric, target_tr, target_an, target_dg);
    }

    // Remaining compare-only metrics require hooks on both base and target.
    if (is_observer_only(base_tr) || is_observer_only(target_tr)) {
        m.available = false;
        m.reason = is_observer_only(base_tr)
                       ? "base trace ran in observer_only mode (instrumentation disabled)"
                       : "target trace ran in observer_only mode (instrumentation disabled)";
        return m;
    }

    if (metric == "calls.delta") {
        if (cmp.mode_mismatch) {
            m.available = false;
            m.reason = "base and target used different tracing modes";
            return m;
        }
        const bool base_ev_inc = is_events_incomplete(base_tr, base_an);
        const bool target_ev_inc = is_events_incomplete(target_tr, target_an);
        m.available = true;
        set_exact_i64(m, cmp.delta_total_calls);
        if (base_ev_inc || target_ev_inc) {
            m.truncated = true;
            m.lower_bounded = !base_ev_inc;
            m.reason = base_ev_inc ? "base trace event buffer was truncated"
                                   : "target trace event buffer was truncated";
        }
        return m;
    }
    if (metric == "queries.delta" || metric == "sql_time.delta" || metric == "new_n_plus_one" ||
        metric == "sql_errors.delta" || metric == "new_sql_errors") {
        if (!version_supports(base_tr, kTraceFormatVersionV2) ||
            !version_supports(target_tr, kTraceFormatVersionV2)) {
            m.available = false;
            m.reason = "base or target trace precedes SQL capture (v1)";
            return m;
        }
        const bool base_trunc = cmp.base_queries_truncated;
        const bool target_trunc = cmp.target_queries_truncated;
        m.available = true;
        m.lower_bounded = !base_trunc;
        if (base_trunc || target_trunc) {
            m.truncated = true;
            m.reason = base_trunc ? "SQL queries were truncated in base trace"
                                  : "SQL queries were truncated in target trace";
        }
        if (target_trunc && !base_trunc && metric.starts_with("new_")) {
            m.proven_minimum = guaranteed_increase(
                cmp.queries,
                [](const auto& r) {
                    return BucketKey{r.fingerprint, r.origin_file, r.origin_func};
                },
                [&](const auto& r) -> int64_t {
                    if (metric == "new_n_plus_one") {
                        return static_cast<int>(r.target_n_plus_one != 0) -
                               static_cast<int>(r.base_n_plus_one != 0);
                    }
                    return r.delta_errors;
                });
        }
        if (metric == "new_n_plus_one") {
            uint64_t new_n1 = 0;
            for (const auto& q : cmp.queries) {
                if (!q.base_n_plus_one && q.target_n_plus_one) {
                    ++new_n1;
                }
            }
            set_exact_u64(m, new_n1);
        } else if (metric == "new_sql_errors") {
            uint64_t added_err = 0;
            for (const auto& q : cmp.queries) {
                if (q.delta_errors > 0) {
                    added_err += static_cast<uint64_t>(q.delta_errors);
                }
            }
            set_exact_u64(m, added_err);
        } else if (metric == "queries.delta") {
            set_exact_i64(m, cmp.delta_total_queries);
        } else if (metric == "sql_time.delta") {
            set_exact_i64(m, cmp.delta_total_query_ns);
        } else {
            set_exact_i64(m, cmp.delta_query_errors);
        }
        return m;
    }
    if (metric == "http_requests.delta" || metric == "http_wall.delta" ||
        metric == "http_errors.delta" || metric == "new_http_errors" ||
        metric == "new_http_repeated") {
        if (!version_supports(base_tr, kTraceFormatVersionV3) ||
            !version_supports(target_tr, kTraceFormatVersionV3)) {
            m.available = false;
            m.reason = "base or target trace precedes HTTP capture (requires v3+)";
            return m;
        }
        const bool base_trunc = cmp.base_http_truncated;
        const bool target_trunc = cmp.target_http_truncated;
        m.available = true;
        m.lower_bounded = !base_trunc;
        if (base_trunc || target_trunc) {
            m.truncated = true;
            m.reason = base_trunc ? "HTTP requests were truncated in base trace"
                                  : "HTTP requests were truncated in target trace";
        }
        if (target_trunc && !base_trunc && metric.starts_with("new_")) {
            m.proven_minimum = guaranteed_increase(
                cmp.http_requests,
                [](const auto& r) {
                    return BucketKey{r.method, r.host, r.endpoint, r.origin_file, r.origin_func};
                },
                [&](const auto& r) -> int64_t {
                    if (metric == "new_http_repeated") {
                        return static_cast<int>(r.target_repeated != 0) -
                               static_cast<int>(r.base_repeated != 0);
                    }
                    return r.delta_errors;
                });
        }
        if (metric == "new_http_repeated") {
            uint64_t new_rep = 0;
            for (const auto& h : cmp.http_requests) {
                if (!h.base_repeated && h.target_repeated) {
                    ++new_rep;
                }
            }
            set_exact_u64(m, new_rep);
        } else if (metric == "new_http_errors") {
            uint64_t added_err = 0;
            for (const auto& h : cmp.http_requests) {
                if (h.delta_errors > 0) {
                    added_err += static_cast<uint64_t>(h.delta_errors);
                }
            }
            set_exact_u64(m, added_err);
        } else if (metric == "http_requests.delta") {
            set_exact_i64(m, cmp.delta_total_http_requests);
        } else if (metric == "http_wall.delta") {
            set_exact_i64(m, cmp.delta_http_wall_ns);
        } else {
            set_exact_i64(m, cmp.delta_http_errors);
        }
        return m;
    }
    if (metric == "redis_commands.delta" || metric == "redis_time.delta" ||
        metric == "redis_errors.delta" || metric == "new_redis_errors" ||
        metric == "new_redis_n_plus_one") {
        if (!cmp.base_has_redis_capture || !cmp.target_has_redis_capture) {
            m.available = false;
            m.reason = "base or target trace precedes Redis capture (requires v6+)";
            return m;
        }
        const bool base_trunc = cmp.base_redis_truncated;
        const bool target_trunc = cmp.target_redis_truncated;
        m.available = true;
        m.lower_bounded = !base_trunc;
        if (base_trunc || target_trunc) {
            m.truncated = true;
            m.reason = base_trunc ? "Redis commands were truncated in base trace"
                                  : "Redis commands were truncated in target trace";
        }
        if (target_trunc && !base_trunc && metric.starts_with("new_")) {
            m.proven_minimum = guaranteed_increase(
                cmp.redis_commands,
                [](const auto& r) {
                    return BucketKey{r.command, r.key_pattern, r.origin_file, stable_func(r.origin_func)};
                },
                [&](const auto& r) -> int64_t {
                    if (metric == "new_redis_n_plus_one") {
                        return static_cast<int>(r.target_repeated != 0) -
                               static_cast<int>(r.base_repeated != 0);
                    }
                    return r.delta_errors;
                });
        }
        if (metric == "new_redis_n_plus_one") {
            uint64_t new_rep = 0;
            for (const auto& r : cmp.redis_commands) {
                if (!r.base_repeated && r.target_repeated) {
                    ++new_rep;
                }
            }
            set_exact_u64(m, new_rep);
        } else if (metric == "new_redis_errors") {
            uint64_t added_err = 0;
            for (const auto& r : cmp.redis_commands) {
                if (r.delta_errors > 0) {
                    added_err += static_cast<uint64_t>(r.delta_errors);
                }
            }
            set_exact_u64(m, added_err);
        } else if (metric == "redis_commands.delta") {
            set_exact_i64(m, signed_diff_u64(target_an.redis_analysis.total_commands,
                                             base_an.redis_analysis.total_commands));
        } else if (metric == "redis_time.delta") {
            set_exact_i64(m, signed_diff_u64(target_an.redis_analysis.total_redis_ns,
                                             base_an.redis_analysis.total_redis_ns));
        } else {
            set_exact_i64(m, signed_diff_u64(target_an.redis_analysis.error_count,
                                             base_an.redis_analysis.error_count));
        }
        return m;
    }
    if (metric == "errors.delta" || metric == "new_errors" || metric == "new_uncaught_errors") {
        if (!cmp.base_has_error_capture || !cmp.target_has_error_capture) {
            m.available = false;
            m.reason = "base or target trace precedes error capture (requires v5+)";
            return m;
        }
        const bool base_trunc = cmp.base_errors_truncated;
        const bool target_trunc = cmp.target_errors_truncated;
        m.available = true;
        m.lower_bounded = !base_trunc;
        if (base_trunc || target_trunc) {
            m.truncated = true;
            m.reason = base_trunc ? "PHP errors were truncated in base trace"
                                  : "PHP errors were truncated in target trace";
        }
        if (target_trunc && !base_trunc && metric.starts_with("new_")) {
            m.proven_minimum = guaranteed_increase(
                cmp.errors,
                [](const auto& r) {
                    return BucketKey{r.kind, r.type_name, r.origin_file, stable_func(r.origin_func)};
                },
                [&](const auto& r) -> int64_t {
                    if (metric == "new_errors") {
                        return static_cast<int>(r.target_active != 0) -
                               static_cast<int>(r.base_active != 0);
                    }
                    return r.kind == "php_error" && r.severity == "fatal"
                               ? r.delta_count : r.delta_uncaught;
                });
        }
        if (metric == "new_errors") {
            // Count groups that became active (base_active == 0 && target_active > 0).
            uint64_t new_active = 0;
            for (const auto& e : cmp.errors) {
                if (e.base_active == 0 && e.target_active > 0) {
                    ++new_active;
                }
            }
            set_exact_u64(m, new_active);
        } else if (metric == "new_uncaught_errors") {
            // Union of uncaught exceptions and PHP fatal errors per aligned group (counted once per record).
            uint64_t added_uf = 0;
            for (const auto& e : cmp.errors) {
                const bool is_php_fatal = (e.kind == "php_error" && e.severity == "fatal");
                const uint64_t b_uf = is_php_fatal ? e.base_count : e.base_uncaught;
                const uint64_t t_uf = is_php_fatal ? e.target_count : e.target_uncaught;
                if (t_uf > b_uf) {
                    added_uf += (t_uf - b_uf);
                }
            }
            set_exact_u64(m, added_uf);
        } else {
            const uint64_t b_act = count_active_errors(base_an.error_analysis);
            const uint64_t t_act = count_active_errors(target_an.error_analysis);
            set_exact_i64(m, signed_diff_u64(t_act, b_act));
        }
        return m;
    }
    if (metric == "new_insights" || metric == "regressed_insights" ||
        metric == "new_critical_insights") {
        m.available = true;
        m.lower_bounded = false;
        if (cmp.insights.incomplete_count > 0 || cmp.base_incomplete || cmp.target_incomplete) {
            m.truncated = true;
            m.reason = "comparison contains incomplete insight domains";
        }
        if (metric == "new_insights") {
            set_exact_u64(m, cmp.insights.new_count);
        } else if (metric == "regressed_insights") {
            set_exact_u64(m, cmp.insights.regressed_count);
        } else {
            uint64_t crit = 0;
            for (const auto& item : cmp.insights.items) {
                if ((item.status == InsightDiffStatus::New ||
                     item.status == InsightDiffStatus::Regressed) &&
                    item.target_severity == DiagnosticSeverity::Critical) {
                    ++crit;
                }
            }
            set_exact_u64(m, crit);
        }
        return m;
    }

    m.available = false;
    m.reason = "unsupported metric";
    return m;
}

AssertionOutcome finalize_outcome(const AssertionRule& rule,
                                  const MetricSpec* spec,
                                  const MetricEval& ev) {
    AssertionOutcome out;
    out.rule = rule;
    const bool signed_disp = (spec != nullptr) ? spec->signed_display : false;

    if (!ev.available) {
        out.status = AssertionStatus::Inconclusive;
        out.has_actual = false;
        out.actual_display = "N/A";
        out.reason = ev.reason.empty() ? "metric unavailable" : ev.reason;
        return out;
    }

    out.has_actual = true;
    out.actual = ev.value;
    out.actual_display = fmt_value(ev.value, rule.unit, signed_disp);

    const int cmp = compare_metric_vs_threshold(ev, rule);
    const bool cmp_pass = eval_op(cmp, rule.op);

    if (ev.truncated) {
        // When true_value >= observed_value (ev.lower_bounded):
        // - <= T fails iff obs > T (cmp > 0)
        // - <  T fails iff obs >= T (cmp >= 0)
        // - == T fails iff obs > T (cmp > 0), since true_value >= obs > T != T
        int bound_cmp = cmp;
        if (ev.proven_minimum >= 0) {
            MetricEval bound;
            set_exact_i64(bound, ev.proven_minimum);
            bound_cmp = compare_metric_vs_threshold(bound, rule);
        }
        const bool proven_fail =
            ev.lower_bounded &&
            ((rule.op == AssertOp::Le && bound_cmp > 0) ||
             (rule.op == AssertOp::Lt && bound_cmp >= 0) ||
             (rule.op == AssertOp::Eq && bound_cmp > 0));
        if (proven_fail) {
            out.status = AssertionStatus::Fail;
            out.reason = ev.reason + " (violation already confirmed)";
            return out;
        }
        out.status = AssertionStatus::Inconclusive;
        out.reason = ev.reason;
        return out;
    }

    if (cmp_pass) {
        out.status = AssertionStatus::Pass;
        return out;
    }

    // Apply optional min_delta noise guard on upper-bound percentage regression rules.
    if (rule.has_min_delta && ev.has_guard_delta &&
        (rule.op == AssertOp::Le || rule.op == AssertOp::Lt) &&
        rule.threshold >= 0.0 && guard_below_min_delta(ev, rule)) {
        out.status = AssertionStatus::Pass;
        out.reason = "within min_delta noise guard (" + rule.min_delta_display + ")";
        return out;
    }

    out.status = AssertionStatus::Fail;
    return out;
}

void tally_outcome(AssertionReport& report, AssertionOutcome&& out) {
    switch (out.status) {
        case AssertionStatus::Pass:
            ++report.passed;
            break;
        case AssertionStatus::Fail:
            ++report.failed;
            break;
        case AssertionStatus::Inconclusive:
            ++report.inconclusive;
            break;
    }
    report.results.push_back(std::move(out));
}

}  // namespace

const char* assert_op_str(AssertOp op) noexcept {
    switch (op) {
        case AssertOp::Le: return "<=";
        case AssertOp::Lt: return "<";
        case AssertOp::Ge: return ">=";
        case AssertOp::Gt: return ">";
        case AssertOp::Eq: return "==";
        case AssertOp::Ne: return "!=";
    }
    return "<=";
}

const char* assert_unit_str(AssertUnit unit) noexcept {
    switch (unit) {
        case AssertUnit::Count:   return "count";
        case AssertUnit::TimeNs:  return "ns";
        case AssertUnit::Bytes:   return "bytes";
        case AssertUnit::Percent: return "percent";
    }
    return "count";
}

const char* assertion_status_str(AssertionStatus status) noexcept {
    switch (status) {
        case AssertionStatus::Pass:         return "pass";
        case AssertionStatus::Fail:         return "fail";
        case AssertionStatus::Inconclusive: return "inconclusive";
    }
    return "inconclusive";
}

bool parse_assertion_rule(std::string_view expr, AssertionRule& out, std::string& error_out) {
    out = AssertionRule{};
    error_out.clear();

    const std::string_view trimmed = trim_sv(expr);
    if (trimmed.empty()) {
        error_out = "empty assertion expression";
        return false;
    }
    out.raw = std::string(trimmed);

    // Optional comma-separated modifier, e.g. "duration.regression_pct <= 10, min_delta=5ms".
    std::string_view main_part = trimmed;
    std::string_view mod_part;
    const size_t comma = trimmed.find(',');
    if (comma != std::string_view::npos) {
        main_part = trim_sv(trimmed.substr(0, comma));
        mod_part = trim_sv(trimmed.substr(comma + 1));
        if (mod_part.empty()) {
            error_out = "trailing comma with empty modifier in assertion";
            return false;
        }
    }

    // Locate operator (2-char operators first, then 1-char).
    size_t op_pos = std::string_view::npos;
    size_t op_len = 0;
    AssertOp op = AssertOp::Le;

    for (size_t i = 0; i < main_part.size(); ++i) {
        const char c = main_part[i];
        const char next = (i + 1 < main_part.size()) ? main_part[i + 1] : '\0';
        if (c == '<' && next == '=') {
            op_pos = i; op_len = 2; op = AssertOp::Le; break;
        }
        if (c == '>' && next == '=') {
            op_pos = i; op_len = 2; op = AssertOp::Ge; break;
        }
        if (c == '=' && next == '=') {
            op_pos = i; op_len = 2; op = AssertOp::Eq; break;
        }
        if (c == '!' && next == '=') {
            op_pos = i; op_len = 2; op = AssertOp::Ne; break;
        }
        if (c == '<') {
            op_pos = i; op_len = 1; op = AssertOp::Lt; break;
        }
        if (c == '>') {
            op_pos = i; op_len = 1; op = AssertOp::Gt; break;
        }
        if (c == '=') {
            error_out = "use '==' for equality instead of '=' in '" + std::string(trimmed) + "'";
            return false;
        }
    }

    if (op_pos == std::string_view::npos) {
        error_out = "missing comparison operator (<=, <, >=, >, ==, !=) in '" +
                    std::string(trimmed) + "'";
        return false;
    }

    const std::string_view metric_sv = trim_sv(main_part.substr(0, op_pos));
    const std::string_view rhs_sv = trim_sv(main_part.substr(op_pos + op_len));
    if (metric_sv.empty()) {
        error_out = "missing metric name before operator in '" + std::string(trimmed) + "'";
        return false;
    }
    if (rhs_sv.empty()) {
        error_out = "missing threshold after operator in '" + std::string(trimmed) + "'";
        return false;
    }

    const MetricSpec* spec = lookup_metric(metric_sv);
    if (spec == nullptr) {
        error_out = "unknown assertion metric '" + std::string(metric_sv) + "'";
        return false;
    }

    ParsedValue pv;
    if (!parse_number_and_unit(rhs_sv, spec->unit, spec->canonical, pv, error_out)) {
        return false;
    }

    out.metric = std::string(spec->canonical);
    out.label = std::string(spec->label);
    out.op = op;
    out.unit = spec->unit;
    out.threshold = pv.val;
    out.has_exact_threshold = pv.has_exact;
    out.threshold_num = pv.num;
    out.threshold_den = pv.den;
    out.threshold_display = std::move(pv.display);
    out.requires_compare = spec->requires_compare;

    if (!mod_part.empty()) {
        const size_t eq = mod_part.find('=');
        if (eq == std::string_view::npos) {
            error_out = "invalid modifier '" + std::string(mod_part) + "' (expected min_delta=<value>)";
            return false;
        }
        const std::string mod_key = to_lower_ascii(trim_sv(mod_part.substr(0, eq)));
        const std::string_view mod_val = trim_sv(mod_part.substr(eq + 1));
        if (mod_key != "min_delta") {
            error_out = "unknown assertion modifier '" + mod_key + "' (only min_delta is supported)";
            return false;
        }
        if (!spec->supports_min_delta) {
            error_out = "min_delta modifier is only supported on regression_pct metrics, not '" +
                        out.metric + "'";
            return false;
        }
        if ((op != AssertOp::Le && op != AssertOp::Lt) || out.threshold < 0.0) {
            error_out = "min_delta requires an upper-bound operator (<= or <) with non-negative threshold";
            return false;
        }
        ParsedValue md;
        if (!parse_number_and_unit(mod_val, spec->min_delta_unit, "min_delta", md, error_out)) {
            return false;
        }
        if (md.val < 0.0) {
            error_out = "min_delta must be non-negative";
            return false;
        }
        out.has_min_delta = true;
        out.min_delta = md.val;
        out.has_exact_min_delta = md.has_exact;
        out.min_delta_num = md.num;
        out.min_delta_den = md.den;
        out.min_delta_display = std::move(md.display);
    }

    return true;
}

AssertionReport evaluate_assertions_single(const TraceData& trace,
                                           const AnalysisResult& analysis,
                                           const DiagnosisResult& diagnosis,
                                           const std::vector<AssertionRule>& rules,
                                           std::string_view target_label) {
    AssertionReport report;
    report.is_compare = false;
    report.target_label = std::string(target_label);
    report.results.reserve(rules.size());

    for (const auto& rule : rules) {
        const MetricSpec* spec = lookup_metric(rule.metric);
        if (rule.requires_compare) {
            MetricEval ev;
            ev.available = false;
            ev.reason = "metric '" + rule.metric + "' requires --compare <target.itrace>";
            tally_outcome(report, finalize_outcome(rule, spec, ev));
            continue;
        }
        const MetricEval ev = extract_single_metric(rule.metric, trace, analysis, diagnosis);
        tally_outcome(report, finalize_outcome(rule, spec, ev));
    }

    return report;
}

AssertionReport evaluate_assertions_compare(const TraceData& base_trace,
                                            const AnalysisResult& base_analysis,
                                            const TraceData& target_trace,
                                            const AnalysisResult& target_analysis,
                                            const DiagnosisResult& target_diagnosis,
                                            const CompareResult& compare,
                                            const std::vector<AssertionRule>& rules,
                                            std::string_view base_label,
                                            std::string_view target_label) {
    AssertionReport report;
    report.is_compare = true;
    report.base_label = std::string(base_label);
    report.target_label = std::string(target_label);
    report.results.reserve(rules.size());

    for (const auto& rule : rules) {
        const MetricSpec* spec = lookup_metric(rule.metric);
        const MetricEval ev = extract_compare_metric(
            rule.metric, base_trace, base_analysis, target_trace, target_analysis, target_diagnosis, compare);
        tally_outcome(report, finalize_outcome(rule, spec, ev));
    }

    return report;
}

std::string format_assertion_report_text(const AssertionReport& report) {
    std::string out;
    out.append(report.is_compare ? "Performance Regression Report\n" : "Performance Assertion Report\n");
    if (report.is_compare && (!report.base_label.empty() || !report.target_label.empty())) {
        out.append("Base:   ");
        out.append(report.base_label);
        out.append("\nTarget: ");
        out.append(report.target_label);
        out.append("\n");
    } else if (!report.target_label.empty()) {
        out.append("Trace:  ");
        out.append(report.target_label);
        out.append("\n");
    }
    out.push_back('\n');

    auto fmt_cond = [](const AssertionRule& rule) {
        std::string cond = std::string(assert_op_str(rule.op)) + " " + rule.threshold_display;
        if (rule.has_min_delta) {
            cond += ", min_delta=" + rule.min_delta_display;
        }
        return cond;
    };

    size_t label_w = 18;
    size_t actual_w = 10;
    size_t cond_w = 10;
    for (const auto& r : report.results) {
        label_w = std::max(label_w, r.rule.label.size());
        actual_w = std::max(actual_w, r.actual_display.size());
        cond_w = std::max(cond_w, fmt_cond(r.rule).size());
    }

    auto pad = [&](const std::string& s, size_t width) {
        out.append(s);
        if (s.size() < width) {
            out.append(width - s.size(), ' ');
        }
    };

    for (const auto& r : report.results) {
        const char* tag = "INCON";
        if (r.status == AssertionStatus::Pass) {
            tag = " PASS";
        } else if (r.status == AssertionStatus::Fail) {
            tag = " FAIL";
        }
        out.append(tag);
        out.append("  ");
        pad(r.rule.label, label_w);
        out.append("  ");
        pad(r.actual_display, actual_w);
        out.append("  ");
        const std::string cond = fmt_cond(r.rule);
        if (!r.reason.empty()) {
            pad(cond, cond_w);
            out.append("  (");
            out.append(r.reason);
            out.push_back(')');
        } else {
            out.append(cond);
        }
        out.push_back('\n');
    }

    out.push_back('\n');
    out.append(fmt_i64(report.passed));
    out.append(" passed, ");
    out.append(fmt_i64(report.failed));
    out.append(" failed");
    if (report.inconclusive > 0) {
        out.append(", ");
        out.append(fmt_i64(report.inconclusive));
        out.append(" inconclusive");
    }
    out.push_back('\n');
    return out;
}

std::string format_assertion_report_markdown(const AssertionReport& report) {
    auto esc_md = [](std::string_view sv) {
        std::string s;
        s.reserve(sv.size());
        for (char c : sv) {
            if (c == '|') {
                s.append("\\|");
            } else if (c == '`' || c == '\r' || c == '\n') {
                s.push_back(' ');
            } else {
                s.push_back(c);
            }
        }
        return s;
    };

    std::string out;
    out.append(report.is_compare ? "## Performance Regression Report\n\n"
                                 : "## Performance Assertion Report\n\n");
    if (report.is_compare && (!report.base_label.empty() || !report.target_label.empty())) {
        out.append("- **Base**: `");
        out.append(esc_md(report.base_label));
        out.append("`\n- **Target**: `");
        out.append(esc_md(report.target_label));
        out.append("`\n\n");
    } else if (!report.target_label.empty()) {
        out.append("- **Trace**: `");
        out.append(esc_md(report.target_label));
        out.append("`\n\n");
    }

    out.append("| Status | Metric | Actual | Threshold | Note |\n");
    out.append("|---|---|---:|---|---|\n");
    for (const auto& r : report.results) {
        const char* badge = "INCONCLUSIVE";
        if (r.status == AssertionStatus::Pass) {
            badge = "PASS";
        } else if (r.status == AssertionStatus::Fail) {
            badge = "FAIL";
        }
        out.append("| **");
        out.append(badge);
        out.append("** | ");
        out.append(r.rule.label);
        out.append(" (`");
        out.append(r.rule.metric);
        out.append("`) | ");
        out.append(r.actual_display);
        out.append(" | `");
        out.append(assert_op_str(r.rule.op));
        out.push_back(' ');
        out.append(r.rule.threshold_display);
        if (r.rule.has_min_delta) {
            out.append(", min_delta=");
            out.append(r.rule.min_delta_display);
        }
        out.append("` | ");
        out.append(r.reason.empty() ? "-" : esc_md(r.reason));
        out.append(" |\n");
    }

    out.append("\n**Summary:** ");
    out.append(fmt_i64(report.passed));
    out.append(" passed, ");
    out.append(fmt_i64(report.failed));
    out.append(" failed, ");
    out.append(fmt_i64(report.inconclusive));
    out.append(" inconclusive.\n");
    return out;
}

std::string assertion_report_to_json(const AssertionReport& report, bool pretty) {
    std::string out;
    out.reserve(512 + report.results.size() * 256);
    const char* nl = pretty ? "\n" : "";
    const char* sp = pretty ? " " : "";
    const char* ind1 = pretty ? "  " : "";
    const char* ind2 = pretty ? "    " : "";
    const char* ind3 = pretty ? "      " : "";

    out.push_back('{');
    out.append(nl);
    out.append(ind1);
    out.append("\"mode\":");
    out.append(sp);
    append_json_string(out, report.is_compare ? "compare" : "single");
    out.push_back(',');
    out.append(nl);

    out.append(ind1);
    out.append("\"status\":");
    out.append(sp);
    append_json_string(out, assertion_status_str(report.overall_status()));
    out.push_back(',');
    out.append(nl);

    if (report.is_compare) {
        out.append(ind1);
        out.append("\"base\":");
        out.append(sp);
        append_json_string(out, report.base_label);
        out.push_back(',');
        out.append(nl);
    }

    out.append(ind1);
    out.append("\"target\":");
    out.append(sp);
    append_json_string(out, report.target_label);
    out.push_back(',');
    out.append(nl);

    out.append(ind1);
    out.append("\"summary\":");
    out.append(sp);
    out.push_back('{');
    out.append("\"passed\":");
    out.append(sp);
    out.append(fmt_i64(report.passed));
    out.append(",\"failed\":");
    out.append(sp);
    out.append(fmt_i64(report.failed));
    out.append(",\"inconclusive\":");
    out.append(sp);
    out.append(fmt_i64(report.inconclusive));
    out.append(",\"total\":");
    out.append(sp);
    out.append(fmt_i64(static_cast<int64_t>(report.results.size())));
    out.append("},");
    out.append(nl);

    out.append(ind1);
    out.append("\"results\":");
    out.append(sp);
    out.push_back('[');
    if (!report.results.empty()) {
        out.append(nl);
    }
    for (size_t i = 0; i < report.results.size(); ++i) {
        const auto& r = report.results[i];
        out.append(ind2);
        out.push_back('{');
        out.append(nl);

        out.append(ind3);
        out.append("\"status\":");
        out.append(sp);
        append_json_string(out, assertion_status_str(r.status));
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"metric\":");
        out.append(sp);
        append_json_string(out, r.rule.metric);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"label\":");
        out.append(sp);
        append_json_string(out, r.rule.label);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"expression\":");
        out.append(sp);
        append_json_string(out, r.rule.raw);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"operator\":");
        out.append(sp);
        append_json_string(out, assert_op_str(r.rule.op));
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"unit\":");
        out.append(sp);
        append_json_string(out, assert_unit_str(r.rule.unit));
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"threshold\":");
        out.append(sp);
        append_json_exact_double(out, r.rule.threshold);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"threshold_display\":");
        out.append(sp);
        append_json_string(out, r.rule.threshold_display);
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"actual\":");
        out.append(sp);
        if (r.has_actual) {
            append_json_exact_double(out, r.actual);
        } else {
            out.append("null");
        }
        out.push_back(',');
        out.append(nl);

        out.append(ind3);
        out.append("\"actual_display\":");
        out.append(sp);
        append_json_string(out, r.actual_display);
        out.push_back(',');
        out.append(nl);

        if (r.rule.has_min_delta) {
            out.append(ind3);
            out.append("\"min_delta\":");
            out.append(sp);
            append_json_exact_double(out, r.rule.min_delta);
            out.push_back(',');
            out.append(nl);
        }

        out.append(ind3);
        out.append("\"reason\":");
        out.append(sp);
        append_json_string(out, r.reason);
        out.append(nl);

        out.append(ind2);
        out.push_back('}');
        if (i + 1 < report.results.size()) {
            out.push_back(',');
        }
        out.append(nl);
    }
    if (!report.results.empty()) {
        out.append(ind1);
    }
    out.push_back(']');
    out.append(nl);
    out.push_back('}');
    return out;
}

}  // namespace inspector
