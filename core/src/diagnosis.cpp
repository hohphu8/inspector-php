#include "inspector/diagnosis.hpp"
#include "inspector/json.hpp"
#include "inspector/runtime.hpp"

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <limits>
#include <map>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace inspector {

namespace {

struct Interval {
    uint64_t start = 0;
    uint64_t end = 0;
};

std::vector<Interval> merge_intervals(std::vector<Interval> ivs) {
    ivs.erase(
        std::remove_if(ivs.begin(), ivs.end(), [](const Interval& iv) { return iv.end <= iv.start; }),
        ivs.end());
    if (ivs.empty()) {
        return ivs;
    }
    std::sort(ivs.begin(), ivs.end(), [](const Interval& a, const Interval& b) {
        return a.start < b.start || (a.start == b.start && a.end < b.end);
    });
    std::vector<Interval> merged;
    merged.reserve(ivs.size());
    merged.push_back(ivs[0]);
    for (size_t i = 1; i < ivs.size(); ++i) {
        if (ivs[i].start <= merged.back().end) {
            merged.back().end = std::max(merged.back().end, ivs[i].end);
        } else {
            merged.push_back(ivs[i]);
        }
    }
    return merged;
}

uint64_t sum_intervals(const std::vector<Interval>& merged) noexcept {
    uint64_t total = 0;
    for (const auto& iv : merged) {
        if (iv.end > iv.start) {
            total += (iv.end - iv.start);
        }
    }
    return total;
}

uint64_t intersect_range_with_merged(const std::vector<Interval>& merged,
                                     uint64_t start,
                                     uint64_t end) noexcept {
    if (merged.empty() || end <= start) {
        return 0;
    }
    auto it = std::lower_bound(merged.begin(),
                               merged.end(),
                               start,
                               [](const Interval& iv, uint64_t s) { return iv.end <= s; });
    uint64_t overlap = 0;
    for (; it != merged.end() && it->start < end; ++it) {
        const uint64_t s = std::max(start, it->start);
        const uint64_t e = std::min(end, it->end);
        if (e > s) {
            overlap += (e - s);
        }
    }
    return overlap;
}

int64_t sat_add_i64(int64_t a, int64_t b) noexcept {
    if (b > 0 && a > std::numeric_limits<int64_t>::max() - b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b < 0 && a < std::numeric_limits<int64_t>::min() - b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a + b;
}

int64_t sat_sub_i64(int64_t a, int64_t b) noexcept {
    if (b < 0 && a > std::numeric_limits<int64_t>::max() + b) {
        return std::numeric_limits<int64_t>::max();
    }
    if (b > 0 && a < std::numeric_limits<int64_t>::min() + b) {
        return std::numeric_limits<int64_t>::min();
    }
    return a - b;
}

int64_t sat_neg_to_pos_i64(int64_t v) noexcept {
    if (v >= 0) {
        return 0;
    }
    if (v == std::numeric_limits<int64_t>::min()) {
        return std::numeric_limits<int64_t>::max();
    }
    return -v;
}

int64_t sat_abs_i64(int64_t v) noexcept {
    if (v == std::numeric_limits<int64_t>::min()) {
        return std::numeric_limits<int64_t>::max();
    }
    return v < 0 ? -v : v;
}

std::string fmt_ms(uint64_t ns) {
    char buf[64];
    const double ms = static_cast<double>(ns) / 1'000'000.0;
    if (ms >= 100.0) {
        std::snprintf(buf, sizeof(buf), "%.0f ms", ms);
    } else if (ms >= 10.0) {
        std::snprintf(buf, sizeof(buf), "%.1f ms", ms);
    } else if (ms >= 0.1) {
        std::snprintf(buf, sizeof(buf), "%.2f ms", ms);
    } else {
        std::snprintf(buf, sizeof(buf), "%.0f us", static_cast<double>(ns) / 1'000.0);
    }
    return std::string(buf);
}

std::string fmt_pct(double pct) {
    char buf[32];
    if (pct >= 10.0) {
        std::snprintf(buf, sizeof(buf), "%.0f%%", pct);
    } else {
        std::snprintf(buf, sizeof(buf), "%.1f%%", pct);
    }
    return std::string(buf);
}

std::string fmt_bytes(int64_t bytes, bool signed_prefix = false) {
    const bool neg = bytes < 0;
    const uint64_t mag = neg ? static_cast<uint64_t>(-(bytes + 1)) + 1ULL
                             : static_cast<uint64_t>(bytes);
    const char* sign = neg ? "-" : (signed_prefix && bytes > 0 ? "+" : "");
    char buf[64];
    if (mag >= 1024ULL * 1024ULL * 1024ULL) {
        std::snprintf(buf,
                      sizeof(buf),
                      "%s%.2f GiB",
                      sign,
                      static_cast<double>(mag) / (1024.0 * 1024.0 * 1024.0));
    } else if (mag >= 1024ULL * 1024ULL) {
        std::snprintf(buf,
                      sizeof(buf),
                      "%s%.1f MiB",
                      sign,
                      static_cast<double>(mag) / (1024.0 * 1024.0));
    } else if (mag >= 1024ULL) {
        std::snprintf(buf, sizeof(buf), "%s%.1f KiB", sign, static_cast<double>(mag) / 1024.0);
    } else {
        std::snprintf(buf, sizeof(buf), "%s%llu B", sign, static_cast<unsigned long long>(mag));
    }
    return std::string(buf);
}

std::string basename_of(const std::string& path) {
    const auto pos = path.find_last_of('/');
    return (pos == std::string::npos) ? path : path.substr(pos + 1);
}

std::string format_origin(const std::string& file, uint32_t line, const std::string& func) {
    std::string out;
    if (!file.empty()) {
        out = basename_of(file);
        if (line > 0) {
            out += ":" + std::to_string(line);
        }
    }
    if (!func.empty()) {
        if (!out.empty()) {
            out += " (";
            out += func;
            out += ")";
        } else {
            out = func;
        }
    }
    return out;
}

uint32_t clamp_score(double raw) noexcept {
    if (raw <= 0.0) {
        return 0;
    }
    if (raw >= 100.0) {
        return 100;
    }
    return static_cast<uint32_t>(std::llround(raw));
}

DiagnosticConfidence downgrade_confidence(DiagnosticConfidence c, int steps = 1) noexcept {
    int v = static_cast<int>(c) - steps;
    if (v < 0) {
        v = 0;
    }
    return static_cast<DiagnosticConfidence>(v);
}

DiagnosticEvidence ev_num(std::string key,
                          std::string value,
                          int64_t num,
                          std::string unit = {}) {
    return DiagnosticEvidence{
        .key = std::move(key),
        .value = std::move(value),
        .numeric_value = num,
        .has_numeric = true,
        .unit = std::move(unit),
    };
}

DiagnosticEvidence ev_str(std::string key, std::string value) {
    return DiagnosticEvidence{
        .key = std::move(key),
        .value = std::move(value),
        .numeric_value = 0,
        .has_numeric = false,
        .unit = {},
    };
}

void push_limited(std::vector<uint32_t>& dst, uint32_t val, size_t max_items) {
    if (dst.size() < max_items) {
        dst.push_back(val);
    }
}

uint64_t resolve_request_wall_ns(const TraceData& trace, const AnalysisResult& analysis) noexcept {
    uint64_t wall = trace.header.duration_ns;
    wall = std::max(wall, analysis.last_observed_ns);
    for (const auto& q : trace.queries) {
        wall = std::max(wall, q.start_ns + q.duration_ns);
    }
    for (const auto& h : trace.http_requests) {
        wall = std::max(wall, h.start_ns + h.duration_ns);
    }
    return wall;
}

std::string query_group_key(const std::string& fp,
                            const std::string& file,
                            uint32_t line) {
    return fp + "\x1f" + file + "\x1f" + std::to_string(line);
}

std::string http_group_key(const std::string& method,
                           const std::string& host,
                           const std::string& endpoint,
                           const std::string& file,
                           uint32_t line) {
    return method + " " + host + endpoint + "\x1f" + file + "\x1f" + std::to_string(line);
}

bool is_sql_ident_char(unsigned char c) noexcept {
    return std::isalnum(c) != 0 || c == '_';
}

bool sql_starts_with_kw(std::string_view fp, std::string_view kw) noexcept {
    size_t i = 0;
    while (i < fp.size() && std::isspace(static_cast<unsigned char>(fp[i])) != 0) {
        ++i;
    }
    if (fp.size() - i < kw.size()) {
        return false;
    }
    for (size_t k = 0; k < kw.size(); ++k) {
        if (std::tolower(static_cast<unsigned char>(fp[i + k])) != kw[k]) {
            return false;
        }
    }
    if (i + kw.size() < fp.size() &&
        is_sql_ident_char(static_cast<unsigned char>(fp[i + kw.size()]))) {
        return false;
    }
    return true;
}

bool sql_is_write(std::string_view fp) noexcept {
    return sql_starts_with_kw(fp, "insert") || sql_starts_with_kw(fp, "update") ||
           sql_starts_with_kw(fp, "delete") || sql_starts_with_kw(fp, "replace") ||
           sql_starts_with_kw(fp, "merge") || sql_starts_with_kw(fp, "create") ||
           sql_starts_with_kw(fp, "alter") || sql_starts_with_kw(fp, "drop") ||
           sql_starts_with_kw(fp, "truncate");
}

// A read-looking prefix alone cannot establish that a batch or CTE is read-only.
// For ambiguous fingerprints prefer generic repetition advice over eager loading.
bool sql_is_select_like(std::string_view fp) noexcept {
    if (!sql_starts_with_kw(fp, "select") && !sql_starts_with_kw(fp, "with")) {
        return false;
    }
    if (const auto end = fp.find(';'); end != std::string_view::npos) {
        if (fp.find_first_not_of(" \t\r\n", end + 1) != std::string_view::npos) {
            return false;
        }
        fp = fp.substr(0, end);
    }
    bool saw_select = false;
    for (size_t i = 0; i < fp.size();) {
        const size_t start = i;
        while (i < fp.size() && is_sql_ident_char(static_cast<unsigned char>(fp[i]))) {
            ++i;
        }
        if (start == i) {
            ++i;
            continue;
        }
        const auto token = fp.substr(start, i - start);
        if (sql_is_write(token) || sql_starts_with_kw(token, "into")) {
            return false;
        }
        saw_select |= sql_starts_with_kw(token, "select");
    }
    return saw_select;
}

bool sql_is_pure_select(std::string_view fp) noexcept {
    return sql_starts_with_kw(fp, "select") && sql_is_select_like(fp);
}

bool sql_looks_like_point_lookup(std::string_view fp) noexcept {
    return fp.find("WHERE") != std::string_view::npos &&
           fp.find("= ?") != std::string_view::npos &&
           fp.find("IN (?)") == std::string_view::npos;
}

bool str_ieq(std::string_view a, std::string_view b) noexcept {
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

bool http_is_safe_read(std::string_view method) noexcept {
    return str_ieq(method, "get") || str_ieq(method, "head");
}

bool http_is_mutating(std::string_view method) noexcept {
    return str_ieq(method, "post") || str_ieq(method, "put") || str_ieq(method, "patch") ||
           str_ieq(method, "delete");
}

bool is_curl_async_wait_symbol(std::string_view name) noexcept {
    return str_ieq(name, "curl_multi_select") || str_ieq(name, "curl_multi_exec");
}

// Reconstruct per-fiber active wall intervals from FiberSwitch events so I/O subtraction
// inside suspended Fibers never subtracts I/O executed on a different Fiber.
std::unordered_map<uint32_t, std::vector<Interval>> build_fiber_active_intervals(
    const TraceData& trace,
    uint64_t request_wall_ns) {
    std::unordered_map<uint32_t, std::vector<Interval>> per_fiber;
    uint32_t active_fiber = 0;
    uint64_t seg_start = 0;

    for (const auto& ev : trace.events) {
        const auto type = static_cast<EventType>(ev.type);
        if (type == EventType::RequestBegin) {
            seg_start = ev.timestamp_ns;
        } else if (type == EventType::FiberSwitch) {
            if (ev.timestamp_ns > seg_start) {
                per_fiber[active_fiber].push_back(Interval{seg_start, ev.timestamp_ns});
            }
            active_fiber = ev.symbol_id;
            seg_start = ev.timestamp_ns;
        }
    }
    const uint64_t end_ts = std::max(seg_start, request_wall_ns);
    if (end_ts > seg_start) {
        per_fiber[active_fiber].push_back(Interval{seg_start, end_ts});
    }
    for (auto& kv : per_fiber) {
        kv.second = merge_intervals(std::move(kv.second));
    }
    return per_fiber;
}

// Compute I/O wall time directly inside `node` (excluding its observed children,
// and seeking per self-gap in O(log S) over Fiber active intervals).
uint64_t compute_direct_io_ns(
    const CallNode& node,
    const std::vector<CallNode>& all_nodes,
    const std::vector<Interval>& io_merged,
    const std::unordered_map<uint32_t, std::vector<Interval>>& fiber_active,
    bool has_fiber_switches) {
    if (io_merged.empty() || node.end_ns <= node.start_ns || node.observed_self_ns == 0) {
        return 0;
    }

    std::vector<Interval> child_ivs;
    child_ivs.reserve(node.children.size());
    for (uint32_t cid : node.children) {
        if (cid < all_nodes.size()) {
            const auto& c = all_nodes[cid];
            const uint64_t cs = std::max(node.start_ns, c.start_ns);
            const uint64_t ce = std::min(node.end_ns, c.end_ns);
            if (ce > cs) {
                child_ivs.push_back(Interval{cs, ce});
            }
        }
    }
    child_ivs = merge_intervals(std::move(child_ivs));

    std::vector<Interval> self_gaps;
    uint64_t cursor = node.start_ns;
    for (const auto& c : child_ivs) {
        if (c.start > cursor) {
            self_gaps.push_back(Interval{cursor, c.start});
        }
        cursor = std::max(cursor, c.end);
    }
    if (node.end_ns > cursor) {
        self_gaps.push_back(Interval{cursor, node.end_ns});
    }

    const auto active = fiber_active.find(node.fiber_id);
    uint64_t direct_io = 0;
    for (const auto& gap : self_gaps) {
        if (!has_fiber_switches || node.suspended_ns == 0 || active == fiber_active.end()) {
            direct_io += intersect_range_with_merged(io_merged, gap.start, gap.end);
            continue;
        }
        const auto& spans = active->second;
        auto it = std::lower_bound(spans.begin(),
                                   spans.end(),
                                   gap.start,
                                   [](const Interval& iv, uint64_t s) { return iv.end <= s; });
        for (; it != spans.end() && it->start < gap.end; ++it) {
            direct_io += intersect_range_with_merged(
                io_merged, std::max(gap.start, it->start), std::min(gap.end, it->end));
        }
    }
    return std::min(direct_io, node.observed_self_ns);
}

struct SymbolLookup {
    std::unordered_map<uint32_t, const Symbol*> by_id;

    explicit SymbolLookup(const TraceData& trace) {
        by_id.reserve(trace.symbols.size() * 2 + 1);
        for (const auto& s : trace.symbols) {
            by_id.emplace(s.id, &s);
        }
    }

    const Symbol* get(uint32_t id) const noexcept {
        auto it = by_id.find(id);
        return (it != by_id.end()) ? it->second : nullptr;
    }

    std::string name(uint32_t id) const {
        if (const auto* s = get(id); s != nullptr && !s->name.empty()) {
            return s->name;
        }
        return "(symbol #" + std::to_string(id) + ")";
    }
};

struct PhaseInfo {
    const char* name = "unknown";
    uint64_t ns = 0;
    bool known = false;
};

PhaseInfo dominant_http_phase(const HttpRecord& h, bool require_majority = false) noexcept {
    const uint64_t total_completed =
        h.dns_ns + h.connect_ns + h.tls_ns + h.ttfb_ns + h.download_ns;
    if (total_completed == 0) {
        return PhaseInfo{"unknown", 0, false};
    }
    if (require_majority && h.duration_ns > 0 && total_completed * 2 < h.duration_ns) {
        return PhaseInfo{"unknown", 0, false};
    }

    PhaseInfo best{"Waiting (TTFB)", h.ttfb_ns, true};
    if (h.dns_ns > best.ns) best = {"DNS Lookup", h.dns_ns, true};
    if (h.connect_ns > best.ns) best = {"TCP Connect", h.connect_ns, true};
    if (h.tls_ns > best.ns) best = {"TLS Handshake", h.tls_ns, true};
    if (h.download_ns > best.ns) best = {"Content Download", h.download_ns, true};
    if (best.ns == 0) {
        return PhaseInfo{"unknown", 0, false};
    }
    return best;
}

std::string sql_duplicate_recommendation(std::string_view fp, bool cross_origin) {
    if (sql_is_write(fp)) {
        return "Repeated write statements share this SQL pattern (bound parameters are not "
               "inspected). Do not cache or skip valid writes; consider batching multi-row writes "
               "or wrapping them in a single transaction if semantics allow.";
    }
    if (sql_is_pure_select(fp)) {
        return cross_origin
                   ? "If these SELECT queries use identical parameters, authorization context, "
                     "and freshness requirements, consider consolidating them into a shared "
                     "per-request lookup."
                   : "Fingerprints normalize literals and omit bound values. If the parameters "
                     "and freshness requirements are identical, consider reusing the result "
                     "within the request.";
    }
    return "Inspect whether these repeated statements perform independent work or redundant "
           "reads; verify side-effect safety and bound parameters before consolidating.";
}

}  // namespace

const std::vector<DiagnosisRuleInfo>& registered_diagnosis_rules() noexcept {
    static const std::vector<DiagnosisRuleInfo> kRules = {
        {"db.n_plus_one", DiagnosticCategory::Database, "N+1 Database Queries",
         "Repeated successful SELECT/WITH queries at the same origin indicating an N+1 loop"},
        {"db.duplicate_queries", DiagnosticCategory::Database, "Duplicate Database Queries",
         "Identical query fingerprint executed multiple times in the same request"},
        {"db.slow_query", DiagnosticCategory::Database, "Slow Database Query",
         "Single or grouped query exceeding the slow query duration threshold"},
        {"db.sql_error", DiagnosticCategory::Database, "Failed Database Queries",
         "One or more PDO or MySQLi queries failed during the request"},
        {"http.timeout", DiagnosticCategory::Network, "Outbound HTTP Timeout",
         "Outbound cURL request timed out (curl_errno=28)"},
        {"http.error", DiagnosticCategory::Network, "Outbound HTTP Error",
         "Outbound HTTP request failed with a transport error or 4xx/5xx status"},
        {"http.repeated", DiagnosticCategory::Network, "Repeated Outbound HTTP Calls",
         "Same outbound HTTP endpoint called repeatedly from the same origin"},
        {"http.sequential", DiagnosticCategory::Network, "Sequential Outbound HTTP Requests",
         "Multiple blocking outbound HTTP requests executed serially (peak concurrency 1)"},
        {"http.slow_endpoint", DiagnosticCategory::Network, "Slow Outbound HTTP Endpoint",
         "Outbound HTTP endpoint with high union wall-clock latency"},
        {"php.high_self_time", DiagnosticCategory::Php, "High Function Self Time",
         "Function with high observed self wall time after subtracting blocking SQL/HTTP I/O"},
        {"php.expensive_function", DiagnosticCategory::Php, "Expensive Function",
         "Function with high inclusive non-blocking-I/O active time"},
        {"php.excessive_calls", DiagnosticCategory::Php, "Excessive Function Calls",
         "Function invoked an unusually high number of times during one request"},
        {"php.deep_recursion", DiagnosticCategory::Php, "Deep Recursion",
         "Function exhibiting deep or heavy recursive nesting"},
        {"mem.excessive_growth", DiagnosticCategory::Memory, "High Request Memory Usage",
         "Excessive net memory growth or peak memory usage observed during the request"},
        {"mem.hotspot", DiagnosticCategory::Memory, "Memory Growth Hotspot",
         "Function with high retained self memory growth at Zend Observer boundaries"},
        {"mem.churn", DiagnosticCategory::Memory, "High Memory Allocation Churn",
         "Function with high balanced observed growth and release (near-zero net delta)"},
        {"err.uncaught_exception", DiagnosticCategory::Errors, "Uncaught Exception or Fatal Error",
         "An uncaught Throwable or fatal PHP error terminated or failed the request"},
        {"err.repeated_errors", DiagnosticCategory::Errors, "Repeated Exceptions or PHP Errors",
         "Same exception or PHP warning/deprecation occurred repeatedly at the same origin"},
        {"err.php_errors", DiagnosticCategory::Errors, "PHP Warnings, Deprecations, or Caught Exceptions",
         "Non-suppressed PHP runtime warnings, deprecations, notices, or caught exceptions"},
        {"redis.errors", DiagnosticCategory::Redis, "Redis Command Error",
         "One or more Redis commands failed or threw an exception during the request"},
        {"redis.n_plus_one", DiagnosticCategory::Redis, "Repeated Redis Commands (N+1)",
         "Same Redis command and key pattern executed repeatedly at one origin instead of MGET/pipeline"},
        {"redis.slow_command", DiagnosticCategory::Redis, "Slow or Blocking Redis Command",
         "Individual Redis command exceeded latency threshold or used an O(N) blocking operation"},
        {"redis.low_hit_rate", DiagnosticCategory::Redis, "Low Redis Cache Hit Rate",
         "Cache hit rate fell below threshold across multiple Redis lookup commands"},
        {"req.truncated_trace", DiagnosticCategory::Request, "Incomplete or Truncated Trace",
         "Events, SQL queries, HTTP spans, error records, or Redis commands were truncated or call stack was unbalanced"},
    };
    return kRules;
}

DiagnosisResult diagnose_trace(const TraceData& trace,
                               const AnalysisResult& analysis,
                               const DiagnosisConfig& config) {
    DiagnosisResult result;
    const SymbolLookup symbols(trace);
    const bool is_always_on = (static_cast<Mode>(trace.header.mode) == Mode::AlwaysOn);

    // ------------------------------------------------------------------
    // 1. Compute union-based breakdown & separate blocking vs async I/O
    // ------------------------------------------------------------------
    const uint64_t request_wall_ns = resolve_request_wall_ns(trace, analysis);

    std::vector<Interval> db_ivs;
    db_ivs.reserve(trace.queries.size());
    for (const auto& q : trace.queries) {
        if (q.duration_ns > 0) {
            db_ivs.push_back(Interval{q.start_ns, q.start_ns + q.duration_ns});
        }
    }
    const auto db_merged = merge_intervals(std::move(db_ivs));
    const uint64_t db_wall_ns = std::min(request_wall_ns, sum_intervals(db_merged));

    std::vector<Interval> http_ivs;
    std::vector<Interval> sync_http_ivs;
    std::vector<Interval> async_http_ivs;
    http_ivs.reserve(trace.http_requests.size());
    for (const auto& h : trace.http_requests) {
        if (h.duration_ns > 0) {
            const Interval iv{h.start_ns, h.start_ns + h.duration_ns};
            http_ivs.push_back(iv);
            if ((h.flags & static_cast<uint8_t>(HttpFlags::Async)) != 0) {
                async_http_ivs.push_back(iv);
            } else {
                sync_http_ivs.push_back(iv);
            }
        }
    }
    const auto http_merged = merge_intervals(std::move(http_ivs));
    const auto sync_http_merged = merge_intervals(std::move(sync_http_ivs));
    const auto async_http_merged = merge_intervals(std::move(async_http_ivs));

    const uint64_t http_wall_ns = std::min(
        request_wall_ns,
        analysis.http_analysis.http_wall_ns > 0 ? analysis.http_analysis.http_wall_ns
                                                : sum_intervals(http_merged));

    std::vector<Interval> redis_ivs;
    redis_ivs.reserve(trace.redis_commands.size());
    for (const auto& r : trace.redis_commands) {
        if (r.duration_ns > 0) {
            redis_ivs.push_back(Interval{r.start_ns, r.start_ns + r.duration_ns});
        }
    }
    const auto redis_merged = merge_intervals(std::move(redis_ivs));
    const uint64_t redis_wall_ns = std::min(request_wall_ns, sum_intervals(redis_merged));

    std::vector<Interval> io_all;
    io_all.reserve(db_merged.size() + http_merged.size() + redis_merged.size());
    io_all.insert(io_all.end(), db_merged.begin(), db_merged.end());
    io_all.insert(io_all.end(), http_merged.begin(), http_merged.end());
    io_all.insert(io_all.end(), redis_merged.begin(), redis_merged.end());
    const auto io_merged = merge_intervals(std::move(io_all));

    // Blocking I/O only (SQL + synchronous HTTP + Redis): async HTTP transfers run in the
    // background and must NOT be subtracted from concurrent userland PHP compute nodes.
    std::vector<Interval> blocking_all;
    blocking_all.reserve(db_merged.size() + sync_http_merged.size() + redis_merged.size());
    blocking_all.insert(blocking_all.end(), db_merged.begin(), db_merged.end());
    blocking_all.insert(blocking_all.end(), sync_http_merged.begin(), sync_http_merged.end());
    blocking_all.insert(blocking_all.end(), redis_merged.begin(), redis_merged.end());
    const auto blocking_io_merged = merge_intervals(std::move(blocking_all));

    const uint64_t io_union_ns = std::min(request_wall_ns, sum_intervals(io_merged));
    const uint64_t io_sum_wall_ns = db_wall_ns + http_wall_ns + redis_wall_ns;
    const uint64_t io_overlap_ns =
        (io_sum_wall_ns > io_union_ns) ? (io_sum_wall_ns - io_union_ns) : 0ULL;
    const uint64_t php_other_ns =
        (request_wall_ns > io_union_ns) ? (request_wall_ns - io_union_ns) : 0ULL;

    auto share_of = [&](uint64_t ns) noexcept -> double {
        if (request_wall_ns == 0) {
            return 0.0;
        }
        return std::min(1.0, static_cast<double>(ns) / static_cast<double>(request_wall_ns));
    };

    auto& bd = result.summary.breakdown;
    bd.request_wall_ns = request_wall_ns;
    bd.database_wall_ns = db_wall_ns;
    bd.database_sum_ns = analysis.query_analysis.total_query_ns;
    bd.network_wall_ns = http_wall_ns;
    bd.network_sum_ns = analysis.http_analysis.total_http_ns;
    bd.redis_wall_ns = redis_wall_ns;
    bd.redis_sum_ns = analysis.redis_analysis.total_redis_ns;
    bd.io_union_ns = io_union_ns;
    bd.io_overlap_ns = io_overlap_ns;
    bd.php_other_wall_ns = php_other_ns;
    bd.database_pct = share_of(db_wall_ns) * 100.0;
    bd.network_pct = share_of(http_wall_ns) * 100.0;
    bd.redis_pct = share_of(redis_wall_ns) * 100.0;
    bd.io_overlap_pct = share_of(io_overlap_ns) * 100.0;
    bd.php_other_pct = share_of(php_other_ns) * 100.0;

    // Separate domain truncation flags strictly (SQL-only truncation must NOT taint Memory).
    const bool events_truncated =
        ((trace.header.flags & static_cast<uint8_t>(TraceFlags::Truncated)) != 0) ||
        ((trace.header.flags & static_cast<uint8_t>(TraceFlags::Incomplete)) != 0) ||
        trace.header.dropped_events > 0 || !analysis.balanced || analysis.unclosed_frames > 0;
    const bool db_truncated =
        analysis.queries_truncated ||
        ((trace.header.flags & static_cast<uint8_t>(TraceFlags::QueriesTruncated)) != 0);
    const bool http_truncated =
        analysis.http_truncated ||
        ((trace.header.flags & static_cast<uint8_t>(TraceFlags::HttpTruncated)) != 0);
    const bool errors_truncated =
        analysis.errors_truncated ||
        ((trace.header.version == 0 || trace.header.version >= kTraceFormatVersionV5) &&
         (trace.header.flags & static_cast<uint8_t>(TraceFlags::ErrorsTruncated)) != 0);
    const bool redis_truncated =
        analysis.redis_truncated ||
        ((trace.header.version == 0 || trace.header.version >= kTraceFormatVersionV6) &&
         (trace.header.flags & static_cast<uint8_t>(TraceFlags::RedisTruncated)) != 0);
    const bool any_truncated =
        events_truncated || db_truncated || http_truncated || errors_truncated || redis_truncated;
    result.summary.incomplete_trace = any_truncated;

    auto emit = [&](Diagnostic d) {
        // Apply Principle #4 confidence downgrades strictly by affected domain.
        if (d.category == DiagnosticCategory::Memory) {
            if (events_truncated) {
                d.confidence = downgrade_confidence(d.confidence, analysis.balanced ? 1 : 2);
                d.truncated_evidence = true;
            }
        } else if (d.category == DiagnosticCategory::Php) {
            if (events_truncated) {
                d.confidence = downgrade_confidence(d.confidence, analysis.balanced ? 1 : 2);
                d.truncated_evidence = true;
            } else if ((db_truncated || http_truncated || redis_truncated) &&
                       d.rule_id != "php.deep_recursion") {
                // Missing SQL/HTTP/Redis spans can overstate I/O-adjusted PHP self/inclusive time.
                d.confidence = downgrade_confidence(d.confidence, 1);
                d.truncated_evidence = true;
            }
        } else if (d.category == DiagnosticCategory::Database) {
            if (db_truncated) {
                d.confidence = downgrade_confidence(d.confidence, 1);
                d.truncated_evidence = true;
            }
        } else if (d.category == DiagnosticCategory::Network) {
            if (http_truncated) {
                d.confidence = downgrade_confidence(d.confidence, 1);
                d.truncated_evidence = true;
            }
        } else if (d.category == DiagnosticCategory::Errors) {
            if (errors_truncated) {
                d.confidence = downgrade_confidence(d.confidence, 1);
                d.truncated_evidence = true;
            }
        } else if (d.category == DiagnosticCategory::Redis) {
            if (redis_truncated) {
                d.confidence = downgrade_confidence(d.confidence, 1);
                d.truncated_evidence = true;
            }
        }
        result.diagnostics.push_back(std::move(d));
    };

    // ------------------------------------------------------------------
    // 2. Database rules (failed queries isolated; write-safe advice)
    // ------------------------------------------------------------------
    struct QueryGroupBucket {
        std::vector<uint32_t> error_indices;
        std::vector<uint32_t> ok_indices;
        std::vector<Interval> error_intervals;
        std::vector<Interval> ok_intervals;
    };
    const auto driver_for = [&](const std::vector<uint32_t>& indices) {
        bool pdo = false;
        bool mysqli = false;
        for (uint32_t i : indices) {
            if ((trace.queries[i].flags & static_cast<uint8_t>(QueryFlags::DriverMySQLi)) != 0) {
                mysqli = true;
            } else {
                pdo = true;
            }
        }
        return query_group_driver_str(pdo, mysqli);
    };
    std::unordered_map<std::string, QueryGroupBucket> query_buckets;
    std::unordered_map<std::string, std::vector<uint32_t>> queries_by_fp;
    std::vector<std::string> query_fps(trace.queries.size());

    for (uint32_t i = 0; i < trace.queries.size(); ++i) {
        const auto& q = trace.queries[i];
        query_fps[i] = fingerprint_sql(q.sql);
        const std::string gkey = query_group_key(query_fps[i], q.origin_file, q.origin_line);
        auto& bucket = query_buckets[gkey];
        const bool is_err = (q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0;
        auto& indices = is_err ? bucket.error_indices : bucket.ok_indices;
        auto& intervals = is_err ? bucket.error_intervals : bucket.ok_intervals;
        indices.push_back(i);
        if (q.duration_ns > 0) {
            intervals.push_back(Interval{q.start_ns, q.start_ns + q.duration_ns});
        }
        queries_by_fp[query_fps[i]].push_back(i);
    }

    std::vector<bool> query_covered_by_n1(trace.queries.size(), false);
    std::vector<bool> query_covered_by_dup(trace.queries.size(), false);

    // 2a. db.n_plus_one (successful SELECT/WITH only) & db.sql_error (consolidated)
    for (const auto& g : analysis.query_analysis.groups) {
        const std::string gkey = query_group_key(g.fingerprint, g.origin_file, g.origin_line);
        const auto bit = query_buckets.find(gkey);
        if (bit == query_buckets.end()) {
            continue;
        }
        const auto& ok_indices = bit->second.ok_indices;
        const auto& error_indices = bit->second.error_indices;
        const uint64_t ok_wall_ns = sum_intervals(merge_intervals(bit->second.ok_intervals));

        const uint64_t ok_count = ok_indices.size();
        const bool is_n1 = (ok_count >= config.n_plus_one_min_count) &&
                           sql_is_select_like(g.fingerprint);
        if (is_n1) {
            const char* driver = driver_for(ok_indices);
            for (uint32_t qi : ok_indices) {
                query_covered_by_n1[qi] = true;
            }
            const double wshare = share_of(ok_wall_ns);
            uint64_t ok_max_ns = 0;
            for (uint32_t qi : ok_indices) {
                ok_max_ns = std::max(ok_max_ns, trace.queries[qi].duration_ns);
            }

            const double time_pts =
                std::min(45.0, (static_cast<double>(ok_wall_ns) / 100'000'000.0) * 45.0);
            const double share_pts = wshare * 35.0;
            const double count_pts =
                std::min(20.0, 5.0 + std::log2(static_cast<double>(ok_count)) * 3.5);
            uint32_t score = std::max<uint32_t>(35U, clamp_score(time_pts + share_pts + count_pts));

            const bool is_crit =
                (ok_count >= config.n_plus_one_critical_count &&
                 (ok_wall_ns >= 20'000'000ULL || wshare >= 0.25)) ||
                (ok_wall_ns >= 100'000'000ULL) ||
                (wshare >= 0.40 && ok_wall_ns >= 10'000'000ULL);
            const DiagnosticSeverity sev =
                is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            if (is_crit && score < 70) {
                score = 70;
            }

            Diagnostic d;
            d.rule_id = "db.n_plus_one";
            d.group_key = "db.n_plus_one:" + gkey;
            d.severity = sev;
            d.category = DiagnosticCategory::Database;
            d.confidence =
                sql_is_pure_select(g.fingerprint) ? DiagnosticConfidence::High
                                                  : DiagnosticConfidence::Medium;
            d.impact_score = score;
            d.title = "N+1 database queries";
            d.origin_file = g.origin_file;
            d.origin_func = g.origin_func;
            d.origin_line = g.origin_line;
            d.description = std::to_string(ok_count) + " queries with identical fingerprint (" +
                            fmt_ms(ok_wall_ns) + ", " + fmt_pct(wshare * 100.0) +
                            " of request wall, driver=" + driver + ") at " +
                            format_origin(g.origin_file, g.origin_line, g.origin_func) + ".";
            if (sql_looks_like_point_lookup(g.fingerprint)) {
                d.recommendation =
                    "Batch the loop queries into a single WHERE ... IN (...) query, a JOIN, "
                    "or eager loading (for example with(...) in Laravel Eloquent).";
            } else {
                d.recommendation =
                    "Consolidate repeated read queries from this loop into a single batched query "
                    "where parameters and freshness allow.";
            }
            d.evidence = {
                ev_num("count", std::to_string(ok_count), static_cast<int64_t>(ok_count), "count"),
                ev_num("wall_ns", fmt_ms(ok_wall_ns), static_cast<int64_t>(ok_wall_ns), "ns"),
                ev_num("max_ns", fmt_ms(ok_max_ns), static_cast<int64_t>(ok_max_ns), "ns"),
                ev_num("wall_share_pct",
                       fmt_pct(wshare * 100.0),
                       static_cast<int64_t>(std::llround(wshare * 100.0)),
                       "pct"),
                ev_str("driver", driver),
                ev_str("fingerprint", g.fingerprint),
            };
            for (uint32_t qi : ok_indices) {
                push_limited(d.related_queries, qi, config.max_related_items);
            }
            emit(std::move(d));
        }

        // 2b. db.sql_error (consolidated per group)
        if (!error_indices.empty()) {
            const char* driver = driver_for(error_indices);
            const uint64_t error_wall_ns = sum_intervals(merge_intervals(bit->second.error_intervals));
            const double err_share = share_of(error_wall_ns);
            Diagnostic d;
            d.rule_id = "db.sql_error";
            d.group_key = "db.sql_error:" + gkey;
            d.severity = DiagnosticSeverity::Critical;
            d.category = DiagnosticCategory::Database;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = clamp_score(
                75.0 + std::min(15.0, static_cast<double>(g.error_count) * 3.0) + err_share * 10.0);
            d.title = (g.error_count == 1) ? "Failed database query" : "Failed database queries";
            d.origin_file = g.origin_file;
            d.origin_func = g.origin_func;
            d.origin_line = g.origin_line;
            d.description = std::to_string(g.error_count) + " of " + std::to_string(g.count) +
                            " queries failed (driver=" + driver + ", " + fmt_ms(error_wall_ns) + ") at " +
                            format_origin(g.origin_file, g.origin_line, g.origin_func) + ".";
            d.recommendation =
                "Inspect the failing SQL statement, schema/table names, and bound constraints; "
                "handle error paths explicitly instead of retrying failing queries.";
            d.evidence = {
                ev_num("error_count",
                       std::to_string(g.error_count),
                       static_cast<int64_t>(g.error_count),
                       "count"),
                ev_num("total_count",
                       std::to_string(g.count),
                       static_cast<int64_t>(g.count),
                       "count"),
                ev_num("wall_ns", fmt_ms(error_wall_ns), static_cast<int64_t>(error_wall_ns), "ns"),
                ev_str("driver", driver),
                ev_str("fingerprint", g.fingerprint),
            };
            for (uint32_t qi : error_indices) {
                push_limited(d.related_queries, qi, config.max_related_items);
            }
            emit(std::move(d));
        }
    }

    // 2c. db.duplicate_queries (same-origin successful duplicates not covered by db.n_plus_one)
    for (const auto& g : analysis.query_analysis.groups) {
        const std::string gkey = query_group_key(g.fingerprint, g.origin_file, g.origin_line);
        const auto bit = query_buckets.find(gkey);
        if (bit == query_buckets.end()) {
            continue;
        }
        const auto& ok_indices = bit->second.ok_indices;
        const uint64_t ok_count = ok_indices.size();
        const bool is_n1 = (ok_count >= config.n_plus_one_min_count) &&
                           sql_is_select_like(g.fingerprint);
        if (ok_count < 2 || is_n1) {
            continue;
        }

        const uint64_t ok_wall_ns = sum_intervals(merge_intervals(bit->second.ok_intervals));
        const double wshare = share_of(ok_wall_ns);
        const char* driver = driver_for(ok_indices);
        const bool is_write = sql_is_write(g.fingerprint);

        for (uint32_t qi : ok_indices) {
            query_covered_by_dup[qi] = true;
        }

        const uint32_t score = std::max<uint32_t>(
            20U,
            clamp_score(18.0 + wshare * 40.0 +
                        std::min(25.0, (static_cast<double>(ok_wall_ns) / 50'000'000.0) * 25.0)));

        Diagnostic d;
        d.rule_id = "db.duplicate_queries";
        d.group_key = "db.duplicate_queries:" + gkey;
        d.severity =
            (ok_wall_ns >= 20'000'000ULL || wshare >= 0.15) ? DiagnosticSeverity::Warning
                                                            : DiagnosticSeverity::Info;
        d.category = DiagnosticCategory::Database;
        d.confidence = is_write ? DiagnosticConfidence::Medium : DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = is_write ? "Repeated write database queries" : "Duplicate database queries";
        d.origin_file = g.origin_file;
        d.origin_func = g.origin_func;
        d.origin_line = g.origin_line;
        d.description = "Query fingerprint executed " + std::to_string(ok_count) + " times (" +
                        fmt_ms(ok_wall_ns) + ", " + fmt_pct(wshare * 100.0) +
                        " of request wall, driver=" + driver + ") at " +
                        format_origin(g.origin_file, g.origin_line, g.origin_func) + ".";
        d.recommendation = sql_duplicate_recommendation(g.fingerprint, false);
        d.evidence = {
            ev_num("count", std::to_string(ok_count), static_cast<int64_t>(ok_count), "count"),
            ev_num("wall_ns", fmt_ms(ok_wall_ns), static_cast<int64_t>(ok_wall_ns), "ns"),
            ev_num("wall_share_pct",
                   fmt_pct(wshare * 100.0),
                   static_cast<int64_t>(std::llround(wshare * 100.0)),
                   "pct"),
            ev_str("driver", driver),
            ev_str("fingerprint", g.fingerprint),
        };
        for (uint32_t qi : ok_indices) {
            push_limited(d.related_queries, qi, config.max_related_items);
        }
        emit(std::move(d));
    }

    // 2c-ii. Cross-origin duplicate identical fingerprint (counting ONLY uncovered origins!)
    for (const auto& kv : queries_by_fp) {
        const std::string& fp = kv.first;
        const auto& all_idx = kv.second;
        if (all_idx.size() < 2) {
            continue;
        }
        std::vector<uint32_t> uncovered;
        std::unordered_set<std::string> uncovered_origins;
        std::vector<Interval> ivs;
        bool has_pdo = false;
        bool has_mysqli = false;
        for (uint32_t qi : all_idx) {
            if (query_covered_by_n1[qi] || query_covered_by_dup[qi]) {
                continue;
            }
            const auto& q = trace.queries[qi];
            if ((q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0) {
                continue;
            }
            uncovered.push_back(qi);
            uncovered_origins.insert(q.origin_file + ":" + std::to_string(q.origin_line));
            if (q.duration_ns > 0) {
                ivs.push_back(Interval{q.start_ns, q.start_ns + q.duration_ns});
            }
            if ((q.flags & static_cast<uint8_t>(QueryFlags::DriverMySQLi)) != 0) {
                has_mysqli = true;
            } else {
                has_pdo = true;
            }
        }
        if (uncovered.size() < 2 || uncovered_origins.size() < 2) {
            continue;
        }
        const uint64_t wall_ns = sum_intervals(merge_intervals(std::move(ivs)));
        const double wshare = share_of(wall_ns);
        if (wall_ns < config.duplicate_min_total_ns && wshare < 0.05) {
            continue;
        }
        const auto& first_q = trace.queries[uncovered[0]];
        const char* driver = query_group_driver_str(has_pdo, has_mysqli);
        const bool is_write = sql_is_write(fp);
        const uint32_t score = std::max<uint32_t>(
            20U,
            clamp_score(18.0 + wshare * 40.0 +
                        std::min(20.0, (static_cast<double>(wall_ns) / 50'000'000.0) * 20.0)));
        Diagnostic d;
        d.rule_id = "db.duplicate_queries";
        d.group_key = "db.duplicate_queries:cross:" + fp;
        d.severity =
            (wall_ns >= 20'000'000ULL || wshare >= 0.15) ? DiagnosticSeverity::Warning
                                                         : DiagnosticSeverity::Info;
        d.category = DiagnosticCategory::Database;
        d.confidence = DiagnosticConfidence::Medium;
        d.impact_score = score;
        d.title = is_write ? "Repeated write database queries across call sites"
                           : "Duplicate database queries across call sites";
        d.origin_file = first_q.origin_file;
        d.origin_func = first_q.origin_func;
        d.origin_line = first_q.origin_line;
        d.description = "Query fingerprint executed " + std::to_string(uncovered.size()) +
                        " times across " + std::to_string(uncovered_origins.size()) +
                        " call sites (" + fmt_ms(wall_ns) + ", " + fmt_pct(wshare * 100.0) +
                        " of request wall, driver=" + driver + ").";
        d.recommendation = sql_duplicate_recommendation(fp, true);
        d.evidence = {
            ev_num("count",
                   std::to_string(uncovered.size()),
                   static_cast<int64_t>(uncovered.size()),
                   "count"),
            ev_num("call_sites",
                   std::to_string(uncovered_origins.size()),
                   static_cast<int64_t>(uncovered_origins.size()),
                   "count"),
            ev_num("wall_ns", fmt_ms(wall_ns), static_cast<int64_t>(wall_ns), "ns"),
            ev_str("driver", driver),
            ev_str("fingerprint", fp),
        };
        for (uint32_t qi : uncovered) {
            push_limited(d.related_queries, qi, config.max_related_items);
        }
        emit(std::move(d));
    }

    // 2d. db.slow_query (excluding N+1 and failed queries already reported by db.sql_error)
    for (const auto& g : analysis.query_analysis.groups) {
        const std::string gkey = query_group_key(g.fingerprint, g.origin_file, g.origin_line);
        const auto bit = query_buckets.find(gkey);
        if (bit == query_buckets.end()) {
            continue;
        }
        std::vector<uint32_t> slow_indices;
        uint64_t max_dur = 0;
        std::vector<Interval> slow_ivs;
        for (uint32_t qi : bit->second.ok_indices) {
            if (query_covered_by_n1[qi]) {
                continue;
            }
            const auto& q = trace.queries[qi];
            if (q.duration_ns >= config.slow_query_warn_ns) {
                slow_indices.push_back(qi);
                max_dur = std::max(max_dur, q.duration_ns);
                slow_ivs.push_back(Interval{q.start_ns, q.start_ns + q.duration_ns});
            }
        }
        if (slow_indices.empty()) {
            continue;
        }

        const uint64_t slow_wall_ns = sum_intervals(merge_intervals(std::move(slow_ivs)));
        const double wshare = share_of(slow_wall_ns);
        const char* driver = driver_for(slow_indices);
        const bool is_crit =
            (max_dur >= config.slow_query_critical_ns) ||
            (slow_wall_ns >= config.slow_query_critical_ns) ||
            (wshare >= 0.40 && slow_wall_ns >= config.slow_query_warn_ns);

        const double dur_pts = std::min(
            55.0,
            (static_cast<double>(slow_wall_ns) / static_cast<double>(config.slow_query_critical_ns)) *
                55.0);
        uint32_t score = std::max<uint32_t>(35U, clamp_score(dur_pts + wshare * 45.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "db.slow_query";
        d.group_key = "db.slow_query:" + gkey;
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Database;
        d.confidence = DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = (slow_indices.size() == 1) ? "Slow database query" : "Slow database queries";
        d.origin_file = g.origin_file;
        d.origin_func = g.origin_func;
        d.origin_line = g.origin_line;
        d.description = "Query at " + format_origin(g.origin_file, g.origin_line, g.origin_func) +
                        " took " + fmt_ms(max_dur) + " max (" + fmt_ms(slow_wall_ns) + " total, " +
                        fmt_pct(wshare * 100.0) + " of request wall, driver=" + driver + ").";
        d.recommendation =
            "Run EXPLAIN on this query, verify selective indexes cover the WHERE/JOIN/ORDER BY "
            "clauses, and reduce scanned rows or selected columns.";
        d.evidence = {
            ev_num("max_ns", fmt_ms(max_dur), static_cast<int64_t>(max_dur), "ns"),
            ev_num("wall_ns", fmt_ms(slow_wall_ns), static_cast<int64_t>(slow_wall_ns), "ns"),
            ev_num("count",
                   std::to_string(slow_indices.size()),
                   static_cast<int64_t>(slow_indices.size()),
                   "count"),
            ev_num("wall_share_pct",
                   fmt_pct(wshare * 100.0),
                   static_cast<int64_t>(std::llround(wshare * 100.0)),
                   "pct"),
            ev_str("driver", driver),
            ev_str("fingerprint", g.fingerprint),
        };
        for (uint32_t qi : slow_indices) {
            push_limited(d.related_queries, qi, config.max_related_items);
        }
        emit(std::move(d));
    }

    // ------------------------------------------------------------------
    // 3. Network rules (union wall-clock; strict error/success separation)
    // ------------------------------------------------------------------
    struct HttpGroupBucket {
        std::vector<uint32_t> indices;
        std::vector<uint32_t> ok_indices;
        std::vector<Interval> ok_intervals;
    };
    std::unordered_map<std::string, HttpGroupBucket> http_buckets;
    std::vector<bool> http_is_error_req(trace.http_requests.size(), false);
    for (uint32_t i = 0; i < trace.http_requests.size(); ++i) {
        const auto& h = trace.http_requests[i];
        const bool is_err = ((h.flags & static_cast<uint8_t>(HttpFlags::Error)) != 0) ||
                            h.status_code >= 400 || h.curl_errno != 0;
        http_is_error_req[i] = is_err;
        const std::string ep = normalize_http_path(h.path);
        const std::string gkey =
            http_group_key(h.method, h.host, ep, h.origin_file, h.origin_line);
        auto& bucket = http_buckets[gkey];
        bucket.indices.push_back(i);
        if (!is_err) {
            bucket.ok_indices.push_back(i);
            if (h.duration_ns > 0) {
                bucket.ok_intervals.push_back(Interval{h.start_ns, h.start_ns + h.duration_ns});
            }
        }
    }

    std::vector<bool> http_covered_by_repeated(trace.http_requests.size(), false);

    // 3a. http.timeout, http.error, and http.repeated (successful calls only)
    for (const auto& g : analysis.http_analysis.groups) {
        const std::string gkey =
            http_group_key(g.method, g.host, g.endpoint, g.origin_file, g.origin_line);
        const auto bit = http_buckets.find(gkey);
        const std::vector<uint32_t> empty_idx;
        const auto& h_indices = (bit != http_buckets.end()) ? bit->second.indices : empty_idx;
        const auto& ok_indices = (bit != http_buckets.end()) ? bit->second.ok_indices : empty_idx;

        std::vector<uint32_t> timeout_idx;
        std::vector<Interval> timeout_ivs;
        std::vector<uint32_t> other_err_idx;
        std::vector<Interval> other_err_ivs;
        bool has_transport_or_5xx = false;
        uint16_t worst_status = 0;
        uint16_t sample_errno = 0;
        std::map<uint16_t, uint32_t> status_counts;

        for (uint32_t hi : h_indices) {
            const auto& h = trace.http_requests[hi];
            const bool is_timeout = (h.curl_errno == 28);
            if (is_timeout) {
                timeout_idx.push_back(hi);
                if (h.duration_ns > 0) {
                    timeout_ivs.push_back(Interval{h.start_ns, h.start_ns + h.duration_ns});
                }
            } else if (http_is_error_req[hi]) {
                other_err_idx.push_back(hi);
                if (h.duration_ns > 0) {
                    other_err_ivs.push_back(Interval{h.start_ns, h.start_ns + h.duration_ns});
                }
                if (h.curl_errno != 0 || h.status_code >= 500 || h.status_code == 0) {
                    has_transport_or_5xx = true;
                }
                if (h.status_code > 0) {
                    ++status_counts[h.status_code];
                    if (h.status_code > worst_status) {
                        worst_status = h.status_code;
                    }
                }
                if (sample_errno == 0 && h.curl_errno > 0) {
                    sample_errno = h.curl_errno;
                }
            }
        }

        if (!timeout_idx.empty()) {
            const uint64_t t_wall = sum_intervals(merge_intervals(std::move(timeout_ivs)));
            const double t_share = share_of(t_wall);
            const auto& sample = trace.http_requests[timeout_idx[0]];
            // Only attribute a specific phase when completed phase timings account for >= 50%
            // of transfer duration (otherwise the timed-out phase never completed).
            const auto phase = dominant_http_phase(sample, /*require_majority=*/true);

            Diagnostic d;
            d.rule_id = "http.timeout";
            d.group_key = "http.timeout:" + gkey;
            d.severity = DiagnosticSeverity::Critical;
            d.category = DiagnosticCategory::Network;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = std::max<uint32_t>(80U, clamp_score(78.0 + t_share * 22.0));
            d.title = "Outbound HTTP timeout";
            d.origin_file = g.origin_file;
            d.origin_func = g.origin_func;
            d.origin_line = g.origin_line;
            d.description = g.method + " " + g.host + g.endpoint + " timed out " +
                            std::to_string(timeout_idx.size()) + " time(s) (" + fmt_ms(t_wall) +
                            " wall, " + fmt_pct(t_share * 100.0) + " of request wall).";
            if (phase.known) {
                d.recommendation =
                    std::string("Dominant completed phase was ") + phase.name + " (" +
                    fmt_ms(phase.ns) +
                    "). Verify connect vs transfer timeouts, add circuit breaking, and inspect "
                    "upstream service latency.";
            } else {
                d.recommendation =
                    "Transfer timed out before response phases completed (exact stall phase "
                    "unknown from partial timings). Verify connect vs transfer timeouts, add "
                    "circuit breaking, and inspect upstream latency.";
            }
            d.evidence = {
                ev_num("count",
                       std::to_string(timeout_idx.size()),
                       static_cast<int64_t>(timeout_idx.size()),
                       "count"),
                ev_num("wall_ns", fmt_ms(t_wall), static_cast<int64_t>(t_wall), "ns"),
                ev_num("curl_errno", "28", 28, ""),
                ev_str("endpoint", g.method + " " + g.host + g.endpoint),
                ev_str("dominant_phase", phase.name),
            };
            for (uint32_t hi : timeout_idx) {
                push_limited(d.related_http, hi, config.max_related_items);
            }
            emit(std::move(d));
        }

        if (!other_err_idx.empty()) {
            const uint64_t e_wall = sum_intervals(merge_intervals(std::move(other_err_ivs)));
            const double e_share = share_of(e_wall);

            // Format status breakdown highest status first so 5xx always leads mixed 4xx+5xx.
            std::string status_desc;
            for (auto it = status_counts.rbegin(); it != status_counts.rend(); ++it) {
                if (!status_desc.empty()) {
                    status_desc += ", ";
                }
                status_desc += "HTTP " + std::to_string(it->first);
                if (status_counts.size() > 1 || it->second > 1) {
                    status_desc += " x" + std::to_string(it->second);
                }
            }
            if (sample_errno > 0) {
                if (!status_desc.empty()) {
                    status_desc += ", ";
                }
                status_desc += "curl_errno=" + std::to_string(sample_errno);
            }

            Diagnostic d;
            d.rule_id = "http.error";
            d.group_key = "http.error:" + gkey;
            d.severity = has_transport_or_5xx ? DiagnosticSeverity::Critical
                                              : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Network;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = has_transport_or_5xx
                                 ? std::max<uint32_t>(72U, clamp_score(72.0 + e_share * 23.0))
                                 : std::max<uint32_t>(45U, clamp_score(45.0 + e_share * 25.0));
            d.title = "Outbound HTTP error";
            d.origin_file = g.origin_file;
            d.origin_func = g.origin_func;
            d.origin_line = g.origin_line;
            d.description = g.method + " " + g.host + g.endpoint + " failed " +
                            std::to_string(other_err_idx.size()) + " time(s)";
            if (!status_desc.empty()) {
                d.description += " (" + status_desc + ")";
            }
            d.description += " across " + fmt_ms(e_wall) + " wall.";
            d.recommendation =
                has_transport_or_5xx
                    ? "Investigate upstream 5xx/transport failures, validate TLS/DNS "
                      "reachability, and add graceful fallback handling (avoid blind retries on "
                      "non-idempotent calls)."
                    : "Check request payload, authentication, or resource paths causing upstream "
                      "4xx responses.";
            d.evidence = {
                ev_num("error_count",
                       std::to_string(other_err_idx.size()),
                       static_cast<int64_t>(other_err_idx.size()),
                       "count"),
                ev_num("wall_ns", fmt_ms(e_wall), static_cast<int64_t>(e_wall), "ns"),
                ev_str("endpoint", g.method + " " + g.host + g.endpoint),
            };
            if (worst_status > 0) {
                d.evidence.push_back(ev_num("status_code",
                                            std::to_string(worst_status),
                                            static_cast<int64_t>(worst_status)));
            }
            if (!status_desc.empty()) {
                d.evidence.push_back(ev_str("status_breakdown", status_desc));
            }
            if (sample_errno > 0) {
                d.evidence.push_back(ev_num("curl_errno",
                                            std::to_string(sample_errno),
                                            static_cast<int64_t>(sample_errno)));
            }
            for (uint32_t hi : other_err_idx) {
                push_limited(d.related_http, hi, config.max_related_items);
            }
            emit(std::move(d));
        }

        const uint64_t ok_count = ok_indices.size();
        if (ok_count >= config.http_repeated_min_count) {
            for (uint32_t hi : ok_indices) {
                http_covered_by_repeated[hi] = true;
            }
            const uint64_t ok_wall_ns =
                (bit != http_buckets.end())
                    ? sum_intervals(merge_intervals(bit->second.ok_intervals))
                    : 0ULL;
            uint64_t ok_sum_ns = 0;
            for (uint32_t hi : ok_indices) {
                ok_sum_ns += trace.http_requests[hi].duration_ns;
            }
            const double wshare = share_of(ok_wall_ns);
            const bool is_mutating = http_is_mutating(g.method);
            const bool is_safe = http_is_safe_read(g.method);

            const double time_pts =
                std::min(40.0, (static_cast<double>(ok_wall_ns) / 200'000'000.0) * 40.0);
            const double share_pts = wshare * 40.0;
            const double count_pts =
                std::min(20.0, 5.0 + std::log2(static_cast<double>(ok_count)) * 3.5);
            uint32_t score = std::max<uint32_t>(35U, clamp_score(time_pts + share_pts + count_pts));
            const bool is_crit =
                (ok_wall_ns >= 300'000'000ULL) ||
                (wshare >= 0.45 && ok_wall_ns >= 50'000'000ULL);
            if (is_crit && score < 70) {
                score = 70;
            }

            Diagnostic d;
            d.rule_id = "http.repeated";
            d.group_key = "http.repeated:" + gkey;
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Network;
            d.confidence = is_safe ? DiagnosticConfidence::High : DiagnosticConfidence::Medium;
            d.impact_score = score;
            d.title = "Repeated outbound HTTP calls";
            d.origin_file = g.origin_file;
            d.origin_func = g.origin_func;
            d.origin_line = g.origin_line;
            d.description = g.method + " " + g.host + g.endpoint + " called " +
                            std::to_string(ok_count) + " times (" + fmt_ms(ok_wall_ns) +
                            " wall, " + fmt_pct(wshare * 100.0) + " of request wall) at " +
                            format_origin(g.origin_file, g.origin_line, g.origin_func) + ".";
            if (is_mutating) {
                d.recommendation =
                    "Multiple non-idempotent " + g.method +
                    " requests hit this endpoint (request payloads are not inspected). Do not "
                    "deduplicate or skip writes; if the upstream provides a bulk API, consider "
                    "batching them explicitly.";
            } else if (is_safe) {
                d.recommendation =
                    "Consider a bulk endpoint or caching responses only when query parameters, "
                    "headers, authorization context, and freshness requirements allow.";
            } else {
                d.recommendation =
                    "Verify whether these repeated requests are independent or can be consolidated "
                    "without altering side effects.";
            }
            d.evidence = {
                ev_num("count", std::to_string(ok_count), static_cast<int64_t>(ok_count), "count"),
                ev_num("wall_ns", fmt_ms(ok_wall_ns), static_cast<int64_t>(ok_wall_ns), "ns"),
                ev_num("sum_ns", fmt_ms(ok_sum_ns), static_cast<int64_t>(ok_sum_ns), "ns"),
                ev_num("wall_share_pct",
                       fmt_pct(wshare * 100.0),
                       static_cast<int64_t>(std::llround(wshare * 100.0)),
                       "pct"),
                ev_str("endpoint", g.method + " " + g.host + g.endpoint),
            };
            for (uint32_t hi : ok_indices) {
                push_limited(d.related_http, hi, config.max_related_items);
            }
            emit(std::move(d));
        }
    }

    // 3b. http.sequential (only successful serial requests, max_concurrency <= 1)
    if (trace.http_requests.size() >= config.http_sequential_min_count &&
        analysis.http_analysis.max_concurrency <= 1) {
        uint64_t ok_seq_count = 0;
        uint64_t max_single_ns = 0;
        bool any_mutating = false;
        std::vector<Interval> seq_ivs;
        std::vector<uint32_t> seq_indices;
        seq_ivs.reserve(trace.http_requests.size());
        seq_indices.reserve(trace.http_requests.size());
        for (uint32_t hi = 0; hi < trace.http_requests.size(); ++hi) {
            if (http_is_error_req[hi]) {
                continue;
            }
            const auto& h = trace.http_requests[hi];
            ++ok_seq_count;
            max_single_ns = std::max(max_single_ns, h.duration_ns);
            if (http_is_mutating(h.method)) {
                any_mutating = true;
            }
            if (h.duration_ns > 0) {
                seq_ivs.push_back(Interval{h.start_ns, h.start_ns + h.duration_ns});
            }
            seq_indices.push_back(hi);
        }
        const uint64_t seq_wall_ns =
            std::min(request_wall_ns, sum_intervals(merge_intervals(std::move(seq_ivs))));
        const double wshare = share_of(seq_wall_ns);
        if (ok_seq_count >= config.http_sequential_min_count &&
            seq_wall_ns >= config.http_sequential_min_wall_ns &&
            wshare >= config.http_sequential_min_share) {
            const uint64_t potential_savings_ns =
                (seq_wall_ns > max_single_ns) ? (seq_wall_ns - max_single_ns) : 0ULL;
            const double save_share = share_of(potential_savings_ns);
            const bool is_crit =
                (seq_wall_ns >= 300'000'000ULL && wshare >= 0.40) ||
                (potential_savings_ns >= 250'000'000ULL);
            uint32_t score = std::max<uint32_t>(
                40U,
                clamp_score(25.0 + wshare * 40.0 + save_share * 25.0 +
                            std::min(10.0, static_cast<double>(ok_seq_count) * 1.5)));
            if (is_crit && score < 70) {
                score = 70;
            }

            const auto& first_h = trace.http_requests[seq_indices[0]];
            Diagnostic d;
            d.rule_id = "http.sequential";
            d.group_key = "http.sequential:request";
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Network;
            d.confidence = any_mutating ? DiagnosticConfidence::Medium : DiagnosticConfidence::High;
            d.impact_score = score;
            d.title = "Sequential outbound HTTP requests";
            d.origin_file = first_h.origin_file;
            d.origin_func = first_h.origin_func;
            d.origin_line = first_h.origin_line;
            d.description = std::to_string(ok_seq_count) +
                            " outbound HTTP requests ran sequentially (" + fmt_ms(seq_wall_ns) +
                            " combined wall, " + fmt_pct(wshare * 100.0) +
                            " of request wall, peak concurrency: 1).";
            d.recommendation =
                any_mutating
                    ? "Includes mutating HTTP requests; if ordering and side effects are "
                      "independent, consider concurrent execution with curl_multi or Http::pool() "
                      "(up to ~" +
                          fmt_ms(potential_savings_ns) + " potential wall-time reduction)."
                    : "If these requests are independent, execute them concurrently with "
                      "curl_multi or Http::pool() (up to ~" +
                          fmt_ms(potential_savings_ns) + " potential wall-time reduction).";
            d.evidence = {
                ev_num("count",
                       std::to_string(ok_seq_count),
                       static_cast<int64_t>(ok_seq_count),
                       "count"),
                ev_num("wall_ns", fmt_ms(seq_wall_ns), static_cast<int64_t>(seq_wall_ns), "ns"),
                ev_num("max_concurrency", "1", 1, "count"),
                ev_num("potential_savings_ns",
                       fmt_ms(potential_savings_ns),
                       static_cast<int64_t>(potential_savings_ns),
                       "ns"),
                ev_num("wall_share_pct",
                       fmt_pct(wshare * 100.0),
                       static_cast<int64_t>(std::llround(wshare * 100.0)),
                       "pct"),
            };
            for (uint32_t hi : seq_indices) {
                push_limited(d.related_http, hi, config.max_related_items);
            }
            emit(std::move(d));
        }
    }

    // 3c. http.slow_endpoint (successful non-repeated requests only; union wall-clock)
    for (const auto& g : analysis.http_analysis.groups) {
        const std::string gkey =
            http_group_key(g.method, g.host, g.endpoint, g.origin_file, g.origin_line);
        const auto bit = http_buckets.find(gkey);
        if (bit == http_buckets.end()) {
            continue;
        }

        std::vector<uint32_t> slow_idx;
        std::vector<Interval> slow_ivs;
        uint64_t max_dur = 0;
        uint32_t slowest_hi = 0;
        bool any_non_reused_conn = false;

        for (uint32_t hi : bit->second.ok_indices) {
            if (http_covered_by_repeated[hi]) {
                continue;
            }
            const auto& h = trace.http_requests[hi];
            if (h.duration_ns >= config.slow_http_warn_ns) {
                slow_idx.push_back(hi);
                slow_ivs.push_back(Interval{h.start_ns, h.start_ns + h.duration_ns});
                if (h.duration_ns >= max_dur) {
                    max_dur = h.duration_ns;
                    slowest_hi = hi;
                }
                if ((h.flags & static_cast<uint8_t>(HttpFlags::ConnectionReused)) == 0) {
                    any_non_reused_conn = true;
                }
            }
        }
        if (slow_idx.empty()) {
            continue;
        }

        const uint64_t slow_wall_ns = sum_intervals(merge_intervals(std::move(slow_ivs)));
        const double wshare = share_of(slow_wall_ns);
        const auto& slowest = trace.http_requests[slowest_hi];
        const auto phase = dominant_http_phase(slowest, /*require_majority=*/false);
        const bool is_crit =
            (slow_wall_ns >= config.slow_http_critical_ns) ||
            (wshare >= 0.45 && slow_wall_ns >= config.slow_http_warn_ns);

        const double dur_pts = std::min(
            55.0,
            (static_cast<double>(slow_wall_ns) / static_cast<double>(config.slow_http_critical_ns)) *
                55.0);
        uint32_t score = std::max<uint32_t>(35U, clamp_score(dur_pts + wshare * 45.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "http.slow_endpoint";
        d.group_key = "http.slow_endpoint:" + gkey;
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Network;
        d.confidence = DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = "Slow outbound HTTP endpoint";
        d.origin_file = g.origin_file;
        d.origin_func = g.origin_func;
        d.origin_line = g.origin_line;
        d.description = g.method + " " + g.host + g.endpoint + " took " + fmt_ms(slow_wall_ns) +
                        " wall (" + fmt_pct(wshare * 100.0) +
                        " of request wall; dominant phase: " + phase.name + " " +
                        fmt_ms(phase.ns) + ").";
        if ((std::string_view(phase.name) == "TCP Connect" ||
             std::string_view(phase.name) == "TLS Handshake") &&
            any_non_reused_conn) {
            d.recommendation =
                "Reuse persistent HTTP keep-alive connections (shared cURL/Guzzle client) to "
                "avoid repeated TCP/TLS handshakes.";
        } else if (std::string_view(phase.name) == "DNS Lookup") {
            d.recommendation =
                "Investigate DNS resolver latency or enable local DNS caching for " + g.host + ".";
        } else if (http_is_mutating(g.method)) {
            d.recommendation =
                "Upstream response time dominates this " + g.method +
                " request. Enforce tight timeouts, inspect upstream latency, or offload "
                "non-critical mutations to an asynchronous job.";
        } else if (http_is_safe_read(g.method)) {
            d.recommendation =
                "Upstream response time dominates latency. Consider caching responses only when "
                "parameters, authorization, and freshness allow, or enforce tight timeouts.";
        } else {
            d.recommendation =
                "Upstream response time dominates latency. Enforce tight timeouts and inspect "
                "upstream service performance.";
        }
        d.evidence = {
            ev_num("wall_ns", fmt_ms(slow_wall_ns), static_cast<int64_t>(slow_wall_ns), "ns"),
            ev_num("max_ns", fmt_ms(max_dur), static_cast<int64_t>(max_dur), "ns"),
            ev_num("wall_share_pct",
                   fmt_pct(wshare * 100.0),
                   static_cast<int64_t>(std::llround(wshare * 100.0)),
                   "pct"),
            ev_str("endpoint", g.method + " " + g.host + g.endpoint),
            ev_str("dominant_phase", phase.name),
            ev_num("dominant_phase_ns", fmt_ms(phase.ns), static_cast<int64_t>(phase.ns), "ns"),
        };
        for (uint32_t hi : slow_idx) {
            push_limited(d.related_http, hi, config.max_related_items);
        }
        emit(std::move(d));
    }

    // ------------------------------------------------------------------
    // 4. Per-node PHP & Memory metrics (O(N log S) bottom-up + blocking-only I/O subtraction)
    // ------------------------------------------------------------------
    const bool has_fiber_switches = (analysis.fiber_switches > 0);
    std::unordered_map<uint32_t, std::vector<Interval>> fiber_active;
    if (has_fiber_switches) {
        fiber_active = build_fiber_active_intervals(trace, request_wall_ns);
    }

    const size_t n_nodes = analysis.nodes.size();
    std::vector<uint64_t> node_adj_self_ns(n_nodes, 0);
    std::vector<uint64_t> node_adj_incl_ns(n_nodes, 0);
    std::vector<uint64_t> node_async_overlap_ns(n_nodes, 0);

    // analyze_trace appends parents before children; bottom-up computes adjusted inclusive time
    // in O(N) without re-scanning Fiber intervals per ancestor.
    for (size_t i = n_nodes; i-- > 0;) {
        const auto& node = analysis.nodes[i];
        const auto* sym = symbols.get(node.symbol_id);
        const bool is_async_wait_fn =
            ((node.flags & static_cast<uint8_t>(EventFlags::Internal)) != 0) && sym != nullptr &&
            is_curl_async_wait_symbol(sym->name);
        // Subtract blocking I/O (SQL + sync HTTP) from normal PHP nodes, and full I/O from
        // internal curl_multi_select / curl_multi_exec wait frames in deep mode.
        const auto& sub_ivs = is_async_wait_fn ? io_merged : blocking_io_merged;
        const uint64_t dir_io =
            compute_direct_io_ns(node, analysis.nodes, sub_ivs, fiber_active, has_fiber_switches);
        node_adj_self_ns[i] = node.observed_self_ns - dir_io;

        if (!is_async_wait_fn && !async_http_merged.empty()) {
            // Only async overlap within adjusted self time belongs in its evidence.
            const uint64_t all_io = compute_direct_io_ns(
                node, analysis.nodes, io_merged, fiber_active, has_fiber_switches);
            node_async_overlap_ns[i] = all_io > dir_io ? all_io - dir_io : 0;
        }

        uint64_t adjusted = node_adj_self_ns[i];
        for (uint32_t cid : node.children) {
            if (cid < n_nodes) {
                adjusted += node_adj_incl_ns[cid];
            }
        }
        node_adj_incl_ns[i] = std::min(node.active_ns, adjusted);
    }

    struct SymbolDiagStats {
        uint64_t adj_self_ns = 0;
        uint64_t adj_incl_ns = 0;
        uint64_t async_overlap_ns = 0;
        uint64_t dominant_child_adj_incl_ns = 0;
        uint32_t max_recursion_depth = 0;
        int64_t self_growth_bytes = 0;
        int64_t self_released_bytes = 0;
        std::vector<uint32_t> nodes_by_self;
        std::vector<uint32_t> nodes_by_growth;
        std::vector<uint32_t> nodes_by_release;
        std::vector<uint32_t> nodes_by_rec;
    };
    std::unordered_map<uint32_t, SymbolDiagStats> sym_stats;
    sym_stats.reserve(analysis.hotspots.size() * 2 + 1);

    for (uint32_t i = 0; i < n_nodes; ++i) {
        const auto& node = analysis.nodes[i];
        auto& st = sym_stats[node.symbol_id];
        st.adj_self_ns += node_adj_self_ns[i];
        st.async_overlap_ns += node_async_overlap_ns[i];
        if (!node.recursive) {
            st.adj_incl_ns += node_adj_incl_ns[i];
        }
        if (analysis.has_memory) {
            if (node.self_memory_bytes > 0) {
                st.self_growth_bytes = sat_add_i64(st.self_growth_bytes, node.self_memory_bytes);
                st.nodes_by_growth.push_back(i);
            } else if (node.self_memory_bytes < 0) {
                st.self_released_bytes =
                    sat_add_i64(st.self_released_bytes, sat_neg_to_pos_i64(node.self_memory_bytes));
                st.nodes_by_release.push_back(i);
            }
        }
        st.nodes_by_self.push_back(i);
    }

    for (uint32_t i = 0; i < n_nodes; ++i) {
        const auto& node = analysis.nodes[i];
        if (node.recursive) {
            continue;
        }
        uint64_t best_child = 0;
        for (uint32_t cid : node.children) {
            if (cid < n_nodes) {
                best_child = std::max(best_child, node_adj_incl_ns[cid]);
            }
        }
        sym_stats[node.symbol_id].dominant_child_adj_incl_ns += best_child;
    }

    // Iterative DFS for exact per-symbol recursion depth.
    {
        std::unordered_map<uint32_t, uint32_t> active_sym_depth;
        struct Frame {
            uint32_t node_id = 0;
            size_t child_pos = 0;
        };
        std::vector<Frame> stack;
        stack.reserve(64);
        for (uint32_t root_id : analysis.root_nodes) {
            if (root_id >= n_nodes) {
                continue;
            }
            const uint32_t rsym = analysis.nodes[root_id].symbol_id;
            const uint32_t d0 = ++active_sym_depth[rsym];
            auto& rst = sym_stats[rsym];
            if (d0 > rst.max_recursion_depth) {
                rst.max_recursion_depth = d0;
            }
            stack.push_back(Frame{root_id, 0});

            while (!stack.empty()) {
                auto& top = stack.back();
                const auto& cur = analysis.nodes[top.node_id];
                if (top.child_pos < cur.children.size()) {
                    const uint32_t cid = cur.children[top.child_pos++];
                    if (cid >= n_nodes) {
                        continue;
                    }
                    const uint32_t csym = analysis.nodes[cid].symbol_id;
                    const uint32_t cd = ++active_sym_depth[csym];
                    auto& cst = sym_stats[csym];
                    if (cd > cst.max_recursion_depth) {
                        cst.max_recursion_depth = cd;
                    }
                    if (cd >= 2) {
                        cst.nodes_by_rec.push_back(cid);
                    }
                    stack.push_back(Frame{cid, 0});
                } else {
                    const uint32_t s = cur.symbol_id;
                    if (auto it = active_sym_depth.find(s);
                        it != active_sym_depth.end() && it->second > 0) {
                        --it->second;
                    }
                    stack.pop_back();
                }
            }
        }
    }

    // ------------------------------------------------------------------
    // 5. PHP Execution rules (Principle #1: blocking I/O subtracted, async preserved)
    // ------------------------------------------------------------------
    std::unordered_set<uint32_t> php_high_self_syms;
    std::unordered_set<uint32_t> php_rec_syms;

    // 5a. php.high_self_time
    std::vector<const FunctionSummary*> self_candidates;
    for (const auto& fn : analysis.hotspots) {
        const auto it = sym_stats.find(fn.symbol_id);
        if (it == sym_stats.end()) {
            continue;
        }
        const uint64_t adj_self = it->second.adj_self_ns;
        const double wshare = share_of(adj_self);
        if (adj_self >= config.php_high_self_warn_ns && wshare >= config.php_high_self_min_share) {
            self_candidates.push_back(&fn);
        }
    }
    std::sort(self_candidates.begin(),
              self_candidates.end(),
              [&](const FunctionSummary* a, const FunctionSummary* b) {
                  const uint64_t sa = sym_stats[a->symbol_id].adj_self_ns;
                  const uint64_t sb = sym_stats[b->symbol_id].adj_self_ns;
                  return sa > sb || (sa == sb && a->symbol_id < b->symbol_id);
              });

    size_t php_emitted = 0;
    for (const FunctionSummary* fn : self_candidates) {
        if (php_emitted >= config.max_php_hotspots) {
            break;
        }
        auto& st = sym_stats[fn->symbol_id];
        const uint64_t adj_self = st.adj_self_ns;
        const double wshare = share_of(adj_self);
        const auto* sym = symbols.get(fn->symbol_id);
        const std::string sym_name = symbols.name(fn->symbol_id);

        const bool is_crit =
            (adj_self >= config.php_high_self_critical_ns) ||
            (wshare >= 0.50 && adj_self >= config.php_high_self_warn_ns);
        uint32_t score = std::max<uint32_t>(
            35U,
            clamp_score(
                std::min(50.0,
                         (static_cast<double>(adj_self) /
                          static_cast<double>(config.php_high_self_critical_ns)) *
                             50.0) +
                wshare * 50.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        std::sort(st.nodes_by_self.begin(),
                  st.nodes_by_self.end(),
                  [&](uint32_t a, uint32_t b) { return node_adj_self_ns[a] > node_adj_self_ns[b]; });

        Diagnostic d;
        d.rule_id = "php.high_self_time";
        d.group_key = "php.high_self_time:" + sym_name + "@" +
                      (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Php;
        d.confidence = is_always_on ? DiagnosticConfidence::Medium : DiagnosticConfidence::High;
        // Filtered internal calls can hide curl_multi_select waits in always_on.
        const bool uncertain_wait = is_always_on && st.async_overlap_ns > 0 &&
                                    adj_self - st.async_overlap_ns < config.php_high_self_warn_ns;
        if (uncertain_wait) {
            d.confidence = DiagnosticConfidence::Low;
            d.severity = DiagnosticSeverity::Warning;
        }
        d.impact_score = score;
        d.title = "High function self time: " + sym_name;
        if (sym != nullptr) {
            d.origin_file = sym->filename;
            d.origin_line = sym->line;
            d.origin_func = sym->name;
        }
        d.description = sym_name + " accumulated " + fmt_ms(adj_self) +
                        " self wall time outside blocking SQL/HTTP (" + fmt_pct(wshare * 100.0) +
                        " of request wall across " + std::to_string(fn->call_count) + " call(s))";
        if (st.async_overlap_ns > 0) {
            d.description += " (" + fmt_ms(st.async_overlap_ns) +
                             " overlapped concurrent async HTTP transfers)";
        }
        if (is_always_on) {
            d.description +=
                ". Note: always_on mode filters /vendor/ and internal calls, so this wall time "
                "is not pure CPU time and may include uninstrumented I/O or library work.";
        } else {
            d.description +=
                ". Note: wall self time is not pure CPU time and may include uninstrumented "
                "blocking I/O.";
        }
        if (uncertain_wait) {
            d.recommendation =
                "Re-profile in deep mode to separate async HTTP waits from PHP work.";
        } else if (fn->call_count >= config.php_excessive_calls_warn) {
            d.recommendation =
                "Called " + std::to_string(fn->call_count) +
                " times. Reduce invocation count (batching or hoisting invariant work) and "
                "optimize inner-loop computation.";
        } else if (is_always_on) {
            d.recommendation =
                "Re-profile in deep mode to inspect internal/vendor calls inside " + sym_name +
                ", or optimize heavy loops and serialization.";
        } else {
            d.recommendation =
                "Optimize hot loops, avoid redundant work inside " + sym_name +
                ", or check for uninstrumented blocking I/O (filesystem, Redis, sleep).";
        }
        d.evidence = {
            ev_str("symbol", sym_name),
            ev_num("adjusted_self_ns", fmt_ms(adj_self), static_cast<int64_t>(adj_self), "ns"),
            ev_num("observed_self_ns",
                   fmt_ms(fn->observed_self_ns),
                   static_cast<int64_t>(fn->observed_self_ns),
                   "ns"),
            ev_num("call_count",
                   std::to_string(fn->call_count),
                   static_cast<int64_t>(fn->call_count),
                   "count"),
            ev_num("wall_share_pct",
                   fmt_pct(wshare * 100.0),
                   static_cast<int64_t>(std::llround(wshare * 100.0)),
                   "pct"),
        };
        if (st.async_overlap_ns > 0) {
            d.evidence.push_back(ev_num("async_http_overlap_ns",
                                        fmt_ms(st.async_overlap_ns),
                                        static_cast<int64_t>(st.async_overlap_ns),
                                        "ns"));
        }
        d.related_symbols.push_back(fn->symbol_id);
        for (uint32_t nid : st.nodes_by_self) {
            push_limited(d.related_nodes, nid, config.max_related_items);
        }
        emit(std::move(d));
        php_high_self_syms.insert(fn->symbol_id);
        ++php_emitted;
    }

    // 5b. php.deep_recursion
    for (const auto& fn : analysis.hotspots) {
        auto it = sym_stats.find(fn.symbol_id);
        if (it == sym_stats.end()) {
            continue;
        }
        auto& st = it->second;
        const bool depth_hit = (st.max_recursion_depth >= config.php_recursion_depth_warn);
        const bool count_hit = (fn.recursive_calls >= config.php_recursion_calls_warn &&
                                st.adj_self_ns >= config.php_recursion_min_ns);
        if (!depth_hit && !count_hit) {
            continue;
        }

        const auto* sym = symbols.get(fn.symbol_id);
        const std::string sym_name = symbols.name(fn.symbol_id);
        const bool is_crit = (st.max_recursion_depth >= config.php_recursion_depth_critical);
        const double depth_pts =
            std::min(55.0,
                     (static_cast<double>(st.max_recursion_depth) /
                      static_cast<double>(config.php_recursion_depth_critical)) *
                         55.0);
        const double share_pts = share_of(st.adj_self_ns) * 35.0;
        uint32_t score = std::max<uint32_t>(35U, clamp_score(15.0 + depth_pts + share_pts));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "php.deep_recursion";
        d.group_key = "php.deep_recursion:" + sym_name + "@" +
                      (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Php;
        d.confidence = DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = "Deep recursion: " + sym_name;
        if (sym != nullptr) {
            d.origin_file = sym->filename;
            d.origin_line = sym->line;
            d.origin_func = sym->name;
        }
        d.description = sym_name + " reached recursion depth " +
                        std::to_string(st.max_recursion_depth) + " (" +
                        std::to_string(fn.recursive_calls) + " recursive call(s), " +
                        fmt_ms(st.adj_self_ns) + " non-I/O self time).";
        d.recommendation =
            "Convert deep recursion to an explicit stack/loop or memoize pure subproblems "
            "to reduce call overhead and stack risk.";
        d.evidence = {
            ev_str("symbol", sym_name),
            ev_num("max_recursion_depth",
                   std::to_string(st.max_recursion_depth),
                   static_cast<int64_t>(st.max_recursion_depth),
                   "count"),
            ev_num("recursive_calls",
                   std::to_string(fn.recursive_calls),
                   static_cast<int64_t>(fn.recursive_calls),
                   "count"),
            ev_num("adjusted_self_ns",
                   fmt_ms(st.adj_self_ns),
                   static_cast<int64_t>(st.adj_self_ns),
                   "ns"),
        };
        d.related_symbols.push_back(fn.symbol_id);
        for (uint32_t nid : st.nodes_by_rec) {
            push_limited(d.related_nodes, nid, config.max_related_items);
        }
        emit(std::move(d));
        php_rec_syms.insert(fn.symbol_id);
    }

    // 5c. php.excessive_calls (uses adjusted_self_ns, deduplicated against high_self/recursion)
    std::vector<const FunctionSummary*> call_candidates;
    for (const auto& fn : analysis.hotspots) {
        if (php_high_self_syms.count(fn.symbol_id) > 0 || php_rec_syms.count(fn.symbol_id) > 0) {
            continue;
        }
        if (fn.call_count < config.php_excessive_calls_warn) {
            continue;
        }
        const auto it = sym_stats.find(fn.symbol_id);
        const uint64_t adj_self = (it != sym_stats.end()) ? it->second.adj_self_ns : 0ULL;
        if (adj_self < config.php_excessive_calls_min_ns &&
            fn.call_count < config.php_excessive_calls_critical) {
            continue;
        }
        call_candidates.push_back(&fn);
    }
    std::sort(call_candidates.begin(),
              call_candidates.end(),
              [](const FunctionSummary* a, const FunctionSummary* b) {
                  return a->call_count > b->call_count ||
                         (a->call_count == b->call_count && a->symbol_id < b->symbol_id);
              });
    for (size_t i = 0; i < std::min(call_candidates.size(), config.max_php_hotspots); ++i) {
        const auto* fn = call_candidates[i];
        const auto* sym = symbols.get(fn->symbol_id);
        const std::string sym_name = symbols.name(fn->symbol_id);
        auto& st = sym_stats[fn->symbol_id];
        const bool is_crit = (fn->call_count >= config.php_excessive_calls_critical &&
                              st.adj_self_ns >= config.php_excessive_calls_min_ns);
        const double call_pts =
            std::min(50.0,
                     (static_cast<double>(fn->call_count) /
                      static_cast<double>(config.php_excessive_calls_critical)) *
                         50.0);
        uint32_t score =
            std::max<uint32_t>(25U, clamp_score(15.0 + call_pts + share_of(st.adj_self_ns) * 35.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "php.excessive_calls";
        d.group_key = "php.excessive_calls:" + sym_name + "@" +
                      (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Php;
        d.confidence = DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = "Excessive function calls: " + sym_name;
        if (sym != nullptr) {
            d.origin_file = sym->filename;
            d.origin_line = sym->line;
            d.origin_func = sym->name;
        }
        d.description = sym_name + " was invoked " + std::to_string(fn->call_count) +
                        " times (" + fmt_ms(st.adj_self_ns) + " non-I/O self time).";
        d.recommendation =
            "Hoist invariant work out of loops or batch operations instead of invoking " +
            sym_name + " per item (only cache results if the function is pure).";
        d.evidence = {
            ev_str("symbol", sym_name),
            ev_num("call_count",
                   std::to_string(fn->call_count),
                   static_cast<int64_t>(fn->call_count),
                   "count"),
            ev_num("adjusted_self_ns",
                   fmt_ms(st.adj_self_ns),
                   static_cast<int64_t>(st.adj_self_ns),
                   "ns"),
        };
        d.related_symbols.push_back(fn->symbol_id);
        for (uint32_t nid : st.nodes_by_self) {
            push_limited(d.related_nodes, nid, config.max_related_items);
        }
        emit(std::move(d));
    }

    // 5d. php.expensive_function (inclusive non-blocking-I/O time; skips thin wrappers)
    std::vector<const FunctionSummary*> exp_candidates;
    for (const auto& fn : analysis.hotspots) {
        if (php_high_self_syms.count(fn.symbol_id) > 0) {
            continue;
        }
        const auto it = sym_stats.find(fn.symbol_id);
        if (it == sym_stats.end()) {
            continue;
        }
        const auto& st = it->second;
        if (st.adj_incl_ns < config.php_expensive_fn_warn_ns) {
            continue;
        }
        if (share_of(st.adj_incl_ns) < config.php_expensive_fn_min_share) {
            continue;
        }
        if (st.adj_incl_ns > 0 &&
            static_cast<double>(st.dominant_child_adj_incl_ns) /
                    static_cast<double>(st.adj_incl_ns) >=
                0.85) {
            continue;
        }
        exp_candidates.push_back(&fn);
    }
    std::sort(exp_candidates.begin(),
              exp_candidates.end(),
              [&](const FunctionSummary* a, const FunctionSummary* b) {
                  return sym_stats[a->symbol_id].adj_incl_ns > sym_stats[b->symbol_id].adj_incl_ns;
              });
    for (size_t i = 0; i < std::min(exp_candidates.size(), config.max_php_hotspots); ++i) {
        const auto* fn = exp_candidates[i];
        auto& st = sym_stats[fn->symbol_id];
        const auto* sym = symbols.get(fn->symbol_id);
        const std::string sym_name = symbols.name(fn->symbol_id);
        const double wshare = share_of(st.adj_incl_ns);
        const bool is_crit = (st.adj_incl_ns >= config.php_expensive_fn_critical_ns);
        uint32_t score = std::max<uint32_t>(
            35U,
            clamp_score(
                std::min(45.0,
                         (static_cast<double>(st.adj_incl_ns) /
                          static_cast<double>(config.php_expensive_fn_critical_ns)) *
                             45.0) +
                wshare * 45.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "php.expensive_function";
        d.group_key = "php.expensive_function:" + sym_name + "@" +
                      (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Php;
        d.confidence = is_always_on ? DiagnosticConfidence::Medium : DiagnosticConfidence::High;
        d.impact_score = score;
        d.title = "Expensive function subtree: " + sym_name;
        if (sym != nullptr) {
            d.origin_file = sym->filename;
            d.origin_line = sym->line;
            d.origin_func = sym->name;
        }
        d.description = sym_name + " and its callees spent " + fmt_ms(st.adj_incl_ns) +
                        " active wall time outside blocking SQL/HTTP (" + fmt_pct(wshare * 100.0) +
                        " of request wall across " + std::to_string(fn->call_count) + " call(s)).";
        d.recommendation =
            "Inspect the call tree under " + sym_name +
            " to optimize fan-out work, avoid redundant computation, or defer non-critical steps.";
        d.evidence = {
            ev_str("symbol", sym_name),
            ev_num("adjusted_inclusive_ns",
                   fmt_ms(st.adj_incl_ns),
                   static_cast<int64_t>(st.adj_incl_ns),
                   "ns"),
            ev_num("adjusted_self_ns",
                   fmt_ms(st.adj_self_ns),
                   static_cast<int64_t>(st.adj_self_ns),
                   "ns"),
            ev_num("call_count",
                   std::to_string(fn->call_count),
                   static_cast<int64_t>(fn->call_count),
                   "count"),
            ev_num("wall_share_pct",
                   fmt_pct(wshare * 100.0),
                   static_cast<int64_t>(std::llround(wshare * 100.0)),
                   "pct"),
        };
        d.related_symbols.push_back(fn->symbol_id);
        for (uint32_t nid : st.nodes_by_self) {
            push_limited(d.related_nodes, nid, config.max_related_items);
        }
        emit(std::move(d));
    }

    // ------------------------------------------------------------------
    // 6. Memory rules (Principle #3: observer-boundary semantics + saturating math)
    // ------------------------------------------------------------------
    const bool high_net_growth =
        analysis.has_memory && analysis.has_total_net_memory &&
        analysis.total_net_memory_bytes >= config.mem_request_growth_warn_bytes;
    const bool high_peak = (trace.header.peak_memory_bytes >= config.mem_peak_warn_bytes);

    if (high_net_growth || high_peak) {
        const bool is_crit =
            (high_net_growth &&
             analysis.total_net_memory_bytes >= config.mem_request_growth_critical_bytes) ||
            (trace.header.peak_memory_bytes >= config.mem_peak_critical_bytes);
        const double growth_ratio =
            high_net_growth
                ? static_cast<double>(analysis.total_net_memory_bytes) /
                      static_cast<double>(config.mem_request_growth_critical_bytes)
                : 0.0;
        const double peak_ratio =
            static_cast<double>(trace.header.peak_memory_bytes) /
            static_cast<double>(config.mem_peak_critical_bytes);
        uint32_t score = std::max<uint32_t>(
            40U, clamp_score(30.0 + std::min(1.0, std::max(growth_ratio, peak_ratio)) * 60.0));
        if (is_crit && score < 70) {
            score = 70;
        }

        Diagnostic d;
        d.rule_id = "mem.excessive_growth";
        d.group_key = "mem.excessive_growth:request";
        d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
        d.category = DiagnosticCategory::Memory;
        d.confidence = analysis.has_memory ? DiagnosticConfidence::High : DiagnosticConfidence::Medium;
        d.impact_score = score;
        d.title = high_net_growth ? "High request memory growth" : "High request peak memory";
        if (high_net_growth && high_peak) {
            d.description = "Request observed " + fmt_bytes(analysis.total_net_memory_bytes, true) +
                            " net Zend memory growth and " +
                            fmt_bytes(static_cast<int64_t>(trace.header.peak_memory_bytes)) +
                            " peak memory.";
        } else if (high_net_growth) {
            d.description = "Request observed " + fmt_bytes(analysis.total_net_memory_bytes, true) +
                            " net Zend memory growth between RequestBegin and RequestEnd.";
        } else {
            d.description = "Request reached " +
                            fmt_bytes(static_cast<int64_t>(trace.header.peak_memory_bytes)) +
                            " peak memory usage.";
        }
        d.recommendation =
            analysis.has_memory
                ? "Inspect the Memory Flame Graph (Growth mode) to locate large retained "
                  "structures; stream or chunk large datasets instead of hydrating all rows at once."
                : "Enable inspector.memory_enabled=1 to capture per-function memory deltas and "
                  "identify which functions drive peak memory.";
        if (high_net_growth) {
            d.evidence.push_back(ev_num("total_net_memory_bytes",
                                        fmt_bytes(analysis.total_net_memory_bytes, true),
                                        analysis.total_net_memory_bytes,
                                        "bytes"));
        }
        d.evidence.push_back(ev_num("peak_memory_bytes",
                                    fmt_bytes(static_cast<int64_t>(trace.header.peak_memory_bytes)),
                                    static_cast<int64_t>(trace.header.peak_memory_bytes),
                                    "bytes"));
        emit(std::move(d));
    }

    if (analysis.has_memory) {
        std::vector<const FunctionSummary*> mem_hotspot_cands;
        std::vector<const FunctionSummary*> mem_churn_cands;

        for (const auto& fn : analysis.hotspots) {
            const auto it = sym_stats.find(fn.symbol_id);
            if (it == sym_stats.end()) {
                continue;
            }
            const auto& st = it->second;
            const int64_t net_self = sat_sub_i64(st.self_growth_bytes, st.self_released_bytes);
            const int64_t abs_net = sat_abs_i64(net_self);
            const int64_t peak_side = std::max(st.self_growth_bytes, st.self_released_bytes);
            if (st.self_growth_bytes >= config.mem_hotspot_growth_warn_bytes &&
                net_self >= (st.self_growth_bytes / 2)) {
                mem_hotspot_cands.push_back(&fn);
            } else if (st.self_growth_bytes >= config.mem_churn_warn_bytes &&
                       st.self_released_bytes >= config.mem_churn_warn_bytes &&
                       abs_net <= (peak_side / 4)) {
                // Balanced observed growth and release with small net delta (true churn,
                // excluding asymmetric net-release patterns such as +8 MiB / -80 MiB).
                mem_churn_cands.push_back(&fn);
            }
        }

        std::sort(mem_hotspot_cands.begin(),
                  mem_hotspot_cands.end(),
                  [&](const FunctionSummary* a, const FunctionSummary* b) {
                      return sym_stats[a->symbol_id].self_growth_bytes >
                             sym_stats[b->symbol_id].self_growth_bytes;
                  });
        for (size_t i = 0; i < std::min(mem_hotspot_cands.size(), config.max_mem_hotspots); ++i) {
            const auto* fn = mem_hotspot_cands[i];
            auto& st = sym_stats[fn->symbol_id];
            const auto* sym = symbols.get(fn->symbol_id);
            const std::string sym_name = symbols.name(fn->symbol_id);
            const int64_t net_self = sat_sub_i64(st.self_growth_bytes, st.self_released_bytes);
            const bool is_crit = (st.self_growth_bytes >= config.mem_hotspot_growth_critical_bytes);
            const double ratio =
                static_cast<double>(st.self_growth_bytes) /
                static_cast<double>(config.mem_hotspot_growth_critical_bytes);
            uint32_t score =
                std::max<uint32_t>(35U, clamp_score(30.0 + std::min(1.0, ratio) * 55.0));
            if (is_crit && score < 70) {
                score = 70;
            }

            std::sort(st.nodes_by_growth.begin(),
                      st.nodes_by_growth.end(),
                      [&](uint32_t a, uint32_t b) {
                          return analysis.nodes[a].self_memory_bytes >
                                 analysis.nodes[b].self_memory_bytes;
                      });

            Diagnostic d;
            d.rule_id = "mem.hotspot";
            d.group_key = "mem.hotspot:" + sym_name + "@" +
                          (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Memory;
            d.confidence = DiagnosticConfidence::Medium;
            d.impact_score = score;
            d.title = "High memory growth: " + sym_name;
            if (sym != nullptr) {
                d.origin_file = sym->filename;
                d.origin_line = sym->line;
                d.origin_func = sym->name;
            }
            d.description =
                sym_name + " observed " + fmt_bytes(st.self_growth_bytes, true) +
                " self memory growth (" + fmt_bytes(net_self, true) + " net self across " +
                std::to_string(fn->call_count) +
                " call(s)). Measured at Zend Observer boundaries; includes live locals at FuncEnd "
                "and is not by itself proof of a memory leak.";
            d.recommendation =
                "Inspect callers in Memory Flame Graph (Growth) to verify whether allocations "
                "remain retained after return; consider generators, chunked hydration, or "
                "selecting fewer columns.";
            d.evidence = {
                ev_str("symbol", sym_name),
                ev_num("self_growth_bytes",
                       fmt_bytes(st.self_growth_bytes, true),
                       st.self_growth_bytes,
                       "bytes"),
                ev_num("self_released_bytes",
                       fmt_bytes(-st.self_released_bytes, true),
                       st.self_released_bytes,
                       "bytes"),
                ev_num("net_self_bytes", fmt_bytes(net_self, true), net_self, "bytes"),
                ev_num("call_count",
                       std::to_string(fn->call_count),
                       static_cast<int64_t>(fn->call_count),
                       "count"),
            };
            d.related_symbols.push_back(fn->symbol_id);
            for (uint32_t nid : st.nodes_by_growth) {
                push_limited(d.related_nodes, nid, config.max_related_items);
            }
            emit(std::move(d));
        }

        std::sort(mem_churn_cands.begin(),
                  mem_churn_cands.end(),
                  [&](const FunctionSummary* a, const FunctionSummary* b) {
                      return sym_stats[a->symbol_id].self_growth_bytes >
                             sym_stats[b->symbol_id].self_growth_bytes;
                  });
        for (size_t i = 0; i < std::min(mem_churn_cands.size(), config.max_mem_hotspots); ++i) {
            const auto* fn = mem_churn_cands[i];
            auto& st = sym_stats[fn->symbol_id];
            const auto* sym = symbols.get(fn->symbol_id);
            const std::string sym_name = symbols.name(fn->symbol_id);
            const int64_t net_self = sat_sub_i64(st.self_growth_bytes, st.self_released_bytes);
            const bool is_crit = (st.self_growth_bytes >= config.mem_churn_critical_bytes);
            const double ratio =
                static_cast<double>(st.self_growth_bytes) /
                static_cast<double>(config.mem_churn_critical_bytes);
            uint32_t score =
                std::max<uint32_t>(30U, clamp_score(25.0 + std::min(1.0, ratio) * 50.0));
            if (is_crit && score < 70) {
                score = 70;
            }

            std::sort(st.nodes_by_growth.begin(),
                      st.nodes_by_growth.end(),
                      [&](uint32_t a, uint32_t b) {
                          return analysis.nodes[a].self_memory_bytes >
                                 analysis.nodes[b].self_memory_bytes;
                      });
            std::sort(st.nodes_by_release.begin(),
                      st.nodes_by_release.end(),
                      [&](uint32_t a, uint32_t b) {
                          return analysis.nodes[a].self_memory_bytes <
                                 analysis.nodes[b].self_memory_bytes;
                      });

            Diagnostic d;
            d.rule_id = "mem.churn";
            d.group_key = "mem.churn:" + sym_name + "@" +
                          (sym ? sym->filename : "") + ":" + std::to_string(sym ? sym->line : 0);
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Memory;
            d.confidence = DiagnosticConfidence::Medium;
            d.impact_score = score;
            d.title = "High memory allocation churn: " + sym_name;
            if (sym != nullptr) {
                d.origin_file = sym->filename;
                d.origin_line = sym->line;
                d.origin_func = sym->name;
            }
            d.description = sym_name + " had " + fmt_bytes(st.self_growth_bytes, true) +
                            " observed self growth and " +
                            fmt_bytes(-st.self_released_bytes, true) +
                            " observed self release across " + std::to_string(fn->call_count) +
                            " call(s) (net self: " + fmt_bytes(net_self, true) + ").";
            d.recommendation =
                "Reuse temporary buffers or avoid repeated large array/string copies inside loops "
                "to reduce allocator and GC pressure.";
            d.evidence = {
                ev_str("symbol", sym_name),
                ev_num("self_growth_bytes",
                       fmt_bytes(st.self_growth_bytes, true),
                       st.self_growth_bytes,
                       "bytes"),
                ev_num("self_released_bytes",
                       fmt_bytes(-st.self_released_bytes, true),
                       st.self_released_bytes,
                       "bytes"),
                ev_num("net_self_bytes", fmt_bytes(net_self, true), net_self, "bytes"),
                ev_num("call_count",
                       std::to_string(fn->call_count),
                       static_cast<int64_t>(fn->call_count),
                       "count"),
            };
            d.related_symbols.push_back(fn->symbol_id);
            const size_t half_cap = std::max<size_t>(1, config.max_related_items / 2);
            for (size_t k = 0; k < std::min(st.nodes_by_growth.size(), half_cap); ++k) {
                push_limited(d.related_nodes, st.nodes_by_growth[k], config.max_related_items);
            }
            for (size_t k = 0; k < std::min(st.nodes_by_release.size(), half_cap); ++k) {
                push_limited(d.related_nodes, st.nodes_by_release[k], config.max_related_items);
            }
            emit(std::move(d));
        }
    }

    // ------------------------------------------------------------------
    // 6b. Exception and PHP error rules (CK20)
    // ------------------------------------------------------------------
    for (const auto& g : analysis.error_analysis.groups) {
        const uint64_t unsuppressed =
            (g.count > g.suppressed_count) ? (g.count - g.suppressed_count) : 0;
        if (unsuppressed == 0 && g.uncaught_count == 0 && g.severity != ErrorSeverity::Fatal) {
            continue;
        }

        const std::string& eff_file = !g.origin_file.empty() ? g.origin_file : g.file;
        const uint32_t eff_line = !g.origin_file.empty() ? g.origin_line : g.line;

        auto fill_related_errors = [&](Diagnostic& d, bool fatal_only, bool active_only) {
            for (const uint32_t idx : g.error_indices) {
                if (idx >= trace.errors.size()) {
                    continue;
                }
                const auto& rec = trace.errors[idx];
                const bool is_fatal =
                    (rec.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0 ||
                    rec.severity == ErrorSeverity::Fatal;
                const bool is_supp =
                    (rec.flags & static_cast<uint8_t>(ErrorFlags::Suppressed)) != 0;
                if (fatal_only && !is_fatal) {
                    continue;
                }
                if (active_only && is_supp) {
                    continue;
                }
                push_limited(d.related_errors, idx, config.max_related_items);
            }
            if (d.related_errors.empty()) {
                for (const uint32_t idx : g.error_indices) {
                    push_limited(d.related_errors, idx, config.max_related_items);
                }
            }
        };

        auto pick_sample_message = [&](const Diagnostic& d) -> const std::string& {
            for (const uint32_t idx : d.related_errors) {
                if (idx < trace.errors.size() && !trace.errors[idx].message.empty()) {
                    return trace.errors[idx].message;
                }
            }
            return g.sample_message;
        };

        if (g.uncaught_count > 0 || g.severity == ErrorSeverity::Fatal) {
            Diagnostic d;
            fill_related_errors(d, true, false);
            const std::string& sample_msg = pick_sample_message(d);
            d.rule_id = "err.uncaught_exception";
            d.group_key = "err.uncaught_exception:" + g.type_name + "\x1f" + eff_file + "\x1f" +
                          std::to_string(eff_line);
            d.severity = DiagnosticSeverity::Critical;
            d.category = DiagnosticCategory::Errors;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = (g.uncaught_count > 0) ? 98U : 95U;
            d.title = (g.kind == ErrorKind::Exception ? "Uncaught exception: " : "Fatal PHP error: ") +
                      g.type_name;
            d.origin_file = eff_file;
            d.origin_line = eff_line;
            d.origin_func = g.origin_func;
            d.description = g.type_name +
                            (sample_msg.empty() ? "" : (": " + sample_msg));
            d.recommendation =
                (g.kind == ErrorKind::Exception)
                    ? "Handle or fix the root cause of this uncaught exception so the request "
                      "fails gracefully instead of aborting."
                    : "Fix this fatal PHP runtime error; it terminated request execution.";
            d.evidence = {
                ev_str("type", g.type_name),
                ev_str("kind", error_kind_str(g.kind)),
                ev_num("count", std::to_string(g.count), static_cast<int64_t>(g.count), "count"),
                ev_num("uncaught",
                       std::to_string(g.uncaught_count),
                       static_cast<int64_t>(g.uncaught_count),
                       "count"),
            };
            if (!sample_msg.empty()) {
                d.evidence.push_back(ev_str("message", sample_msg));
            }
            emit(std::move(d));
        } else if (g.is_repeated) {
            const bool is_crit = (unsuppressed >= 10);
            Diagnostic d;
            fill_related_errors(d, false, true);
            const std::string& sample_msg = pick_sample_message(d);
            d.rule_id = "err.repeated_errors";
            d.group_key = "err.repeated_errors:" + g.type_name + "\x1f" + eff_file + "\x1f" +
                          std::to_string(eff_line);
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Errors;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score =
                clamp_score(52.0 + std::min<double>(33.0, static_cast<double>(unsuppressed) * 2.5));
            d.title = "Repeated " + g.type_name + " (" + std::to_string(unsuppressed) + "x)";
            d.origin_file = eff_file;
            d.origin_line = eff_line;
            d.origin_func = g.origin_func;
            d.description = g.type_name + " occurred " + std::to_string(unsuppressed) +
                            " times at the same call site" +
                            (sample_msg.empty() ? "." : (": " + sample_msg));
            d.recommendation =
                (g.kind == ErrorKind::Exception)
                    ? "Avoid exception-driven control flow inside loops; validate preconditions "
                      "before throwing to eliminate repeated stack unwinding overhead."
                    : "Resolve this repeated PHP warning/deprecation at its origin to reduce error "
                      "handler overhead and log noise.";
            d.evidence = {
                ev_str("type", g.type_name),
                ev_str("kind", error_kind_str(g.kind)),
                ev_num("count",
                       std::to_string(unsuppressed),
                       static_cast<int64_t>(unsuppressed),
                       "count"),
            };
            if (!sample_msg.empty()) {
                d.evidence.push_back(ev_str("message", sample_msg));
            }
            emit(std::move(d));
        } else {
            const bool is_warn = (g.severity == ErrorSeverity::Error ||
                                  g.severity == ErrorSeverity::Warning);
            Diagnostic d;
            fill_related_errors(d, false, true);
            const std::string& sample_msg = pick_sample_message(d);
            d.rule_id = "err.php_errors";
            d.group_key = "err.php_errors:" + g.type_name + "\x1f" + eff_file + "\x1f" +
                          std::to_string(eff_line);
            d.severity = is_warn ? DiagnosticSeverity::Warning : DiagnosticSeverity::Info;
            d.category = DiagnosticCategory::Errors;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = (g.severity == ErrorSeverity::Error)
                                 ? 58U
                                 : (g.severity == ErrorSeverity::Warning ? 45U : 30U);
            d.title = (g.kind == ErrorKind::Exception ? "Caught exception: " : "PHP ") +
                      g.type_name;
            d.origin_file = eff_file;
            d.origin_line = eff_line;
            d.origin_func = g.origin_func;
            d.description = g.type_name + " (" + std::to_string(unsuppressed) + "x)" +
                            (sample_msg.empty() ? "" : (": " + sample_msg));
            d.recommendation =
                (g.kind == ErrorKind::Exception)
                    ? "Verify whether this caught exception indicates an avoidable error path or "
                      "missing validation."
                    : "Address this PHP " + std::string(error_severity_str(g.severity)) +
                          " for cleaner runtime behavior and PHP version compatibility.";
            d.evidence = {
                ev_str("type", g.type_name),
                ev_str("severity", error_severity_str(g.severity)),
                ev_num("count",
                       std::to_string(unsuppressed),
                       static_cast<int64_t>(unsuppressed),
                       "count"),
            };
            if (!sample_msg.empty()) {
                d.evidence.push_back(ev_str("message", sample_msg));
            }
            emit(std::move(d));
        }
    }

    // ------------------------------------------------------------------
    // 6c. Redis rules (CK21: errors, N+1/repeated, slow/O(N), low hit rate)
    // ------------------------------------------------------------------
    for (const auto& g : analysis.redis_analysis.groups) {
        const std::string subject =
            g.key_pattern.empty() ? g.command : (g.command + " " + g.key_pattern);

        if (g.error_count > 0) {
            Diagnostic d;
            d.rule_id = "redis.errors";
            d.group_key = "redis.errors:" + subject + "\x1f" + g.origin_file + "\x1f" +
                          std::to_string(g.origin_line);
            d.severity = DiagnosticSeverity::Critical;
            d.category = DiagnosticCategory::Redis;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = clamp_score(80.0 + std::min<double>(15.0, static_cast<double>(g.error_count) * 3.0));
            d.title = "Redis command error: " + subject + " (" + std::to_string(g.error_count) + "x)";
            d.origin_file = g.origin_file;
            d.origin_line = g.origin_line;
            d.origin_func = g.origin_func;
            d.description = subject + " failed " + std::to_string(g.error_count) + " of " +
                            std::to_string(g.count) + " executions.";
            d.recommendation =
                "Check Redis connectivity, command arguments, key types (WRONGTYPE), and timeouts.";
            d.evidence = {
                ev_str("command", g.command),
                ev_str("key_pattern", g.key_pattern),
                ev_num("errors", std::to_string(g.error_count), static_cast<int64_t>(g.error_count), "count"),
                ev_num("count", std::to_string(g.count), static_cast<int64_t>(g.count), "count"),
            };
            for (uint32_t idx : g.redis_indices) {
                if (idx < trace.redis_commands.size() &&
                    (trace.redis_commands[idx].flags & static_cast<uint8_t>(RedisFlags::Error)) != 0) {
                    push_limited(d.related_redis, idx, config.max_related_items);
                }
            }
            emit(std::move(d));
            continue;
        }

        if (g.is_repeated && g.count >= config.redis_repeated_min_count) {
            const bool is_crit = (g.count >= config.redis_repeated_critical_count) ||
                                 (g.total_ns >= config.slow_redis_critical_ns);
            const bool is_minor_fast = !is_crit &&
                                       g.total_ns < config.redis_repeated_warn_min_ns &&
                                       trace.header.duration_ns < config.fast_request_max_ns;
            Diagnostic d;
            d.rule_id = "redis.n_plus_one";
            d.group_key = "redis.n_plus_one:" + subject + "\x1f" + g.origin_file + "\x1f" +
                          std::to_string(g.origin_line);
            d.severity = is_crit ? DiagnosticSeverity::Critical
                                 : (is_minor_fast ? DiagnosticSeverity::Info
                                                  : DiagnosticSeverity::Warning);
            d.category = DiagnosticCategory::Redis;
            d.confidence = is_minor_fast ? DiagnosticConfidence::Medium : DiagnosticConfidence::High;
            d.impact_score = is_minor_fast
                                 ? clamp_score(16.0 + std::min<double>(12.0, static_cast<double>(g.count)))
                                 : clamp_score(
                                       54.0 + std::min<double>(26.0, static_cast<double>(g.count) * 1.5) +
                                       share_of(g.total_ns) * 25.0);
            d.title = "Repeated Redis " + subject + " (" + std::to_string(g.count) + "x)";
            d.origin_file = g.origin_file;
            d.origin_line = g.origin_line;
            d.origin_func = g.origin_func;
            d.description = subject + " executed " + std::to_string(g.count) +
                            " times sequentially from the same call site (" + fmt_ms(g.total_ns) +
                            " total).";
            d.recommendation =
                (g.command == "GET" || g.command == "HGET")
                    ? "Batch repeated lookups with MGET/HMGET or pipeline() to eliminate round-trip latency."
                    : "Use Redis pipeline() or batch commands (MSET/DEL with multiple keys) to combine round-trips.";
            d.evidence = {
                ev_str("command", g.command),
                ev_str("key_pattern", g.key_pattern),
                ev_num("count", std::to_string(g.count), static_cast<int64_t>(g.count), "count"),
                ev_num("total_ns", fmt_ms(g.total_ns), static_cast<int64_t>(g.total_ns), "ns"),
            };
            for (uint32_t idx : g.redis_indices) {
                push_limited(d.related_redis, idx, config.max_related_items);
            }
            emit(std::move(d));
        } else if (g.is_dangerous || g.max_ns >= config.slow_redis_warn_ns) {
            const bool is_crit = g.is_dangerous || (g.max_ns >= config.slow_redis_critical_ns);
            Diagnostic d;
            d.rule_id = "redis.slow_command";
            d.group_key = "redis.slow_command:" + subject + "\x1f" + g.origin_file + "\x1f" +
                          std::to_string(g.origin_line);
            d.severity = is_crit ? DiagnosticSeverity::Critical : DiagnosticSeverity::Warning;
            d.category = DiagnosticCategory::Redis;
            d.confidence = DiagnosticConfidence::High;
            d.impact_score = g.is_dangerous
                                 ? 82U
                                 : clamp_score(52.0 + share_of(g.total_ns) * 40.0);
            d.title = g.is_dangerous
                          ? ("Blocking Redis command: " + subject)
                          : ("Slow Redis command: " + subject + " (" + fmt_ms(g.max_ns) + ")");
            d.origin_file = g.origin_file;
            d.origin_line = g.origin_line;
            d.origin_func = g.origin_func;
            d.description = g.is_dangerous
                                ? (subject + " is an O(N) / blocking Redis command that can stall the Redis server (" +
                                   fmt_ms(g.max_ns) + ").")
                                : (subject + " took up to " + fmt_ms(g.max_ns) + " (" +
                                   std::to_string(g.count) + "x, " + fmt_ms(g.total_ns) + " total).");
            d.recommendation =
                g.is_dangerous
                    ? "Replace KEYS with incremental SCAN and avoid FLUSHDB/FLUSHALL/SAVE in request paths."
                    : "Inspect payload size, server latency, or large collection scans for this Redis command.";
            d.evidence = {
                ev_str("command", g.command),
                ev_str("key_pattern", g.key_pattern),
                ev_num("max_ns", fmt_ms(g.max_ns), static_cast<int64_t>(g.max_ns), "ns"),
                ev_num("count", std::to_string(g.count), static_cast<int64_t>(g.count), "count"),
            };
            for (uint32_t idx : g.redis_indices) {
                push_limited(d.related_redis, idx, config.max_related_items);
            }
            emit(std::move(d));
        }
    }

    {
        const auto& ra = analysis.redis_analysis;
        const uint64_t lookups = ra.hit_count + ra.miss_count;
        if (lookups >= config.redis_low_hit_rate_min_lookups &&
            ra.hit_rate_pct >= 0.0 && ra.hit_rate_pct < config.redis_low_hit_rate_warn_pct) {
            Diagnostic d;
            d.rule_id = "redis.low_hit_rate";
            d.group_key = "redis.low_hit_rate:request";
            d.severity = (ra.hit_rate_pct < 20.0 && lookups >= 10) ? DiagnosticSeverity::Warning
                                                                    : DiagnosticSeverity::Info;
            d.category = DiagnosticCategory::Redis;
            d.confidence = DiagnosticConfidence::Medium;
            d.impact_score = clamp_score(35.0 + (50.0 - ra.hit_rate_pct) * 0.5);
            d.title = "Low Redis cache hit rate (" + fmt_pct(ra.hit_rate_pct) + ")";
            d.description = std::to_string(ra.hit_count) + " hits / " +
                            std::to_string(ra.miss_count) + " misses across " +
                            std::to_string(lookups) + " Redis cache lookups.";
            d.recommendation =
                "Review cache key TTLs, key naming consistency, and cache warming for hot paths.";
            d.evidence = {
                ev_num("hits", std::to_string(ra.hit_count), static_cast<int64_t>(ra.hit_count), "count"),
                ev_num("misses", std::to_string(ra.miss_count), static_cast<int64_t>(ra.miss_count), "count"),
                ev_str("hit_rate", fmt_pct(ra.hit_rate_pct)),
            };
            for (uint32_t idx = 0; idx < static_cast<uint32_t>(trace.redis_commands.size()); ++idx) {
                if ((trace.redis_commands[idx].flags & static_cast<uint8_t>(RedisFlags::Miss)) != 0) {
                    push_limited(d.related_redis, idx, config.max_related_items);
                }
            }
            emit(std::move(d));
        }
    }

    // ------------------------------------------------------------------
    // 7. Request completeness rule (domain-aware truncation advice)
    // ------------------------------------------------------------------
    if (any_truncated) {
        Diagnostic d;
        d.rule_id = "req.truncated_trace";
        d.group_key = "req.truncated_trace:request";
        d.severity = (!analysis.balanced || db_truncated || http_truncated || errors_truncated ||
                      redis_truncated)
                         ? DiagnosticSeverity::Warning
                         : DiagnosticSeverity::Info;
        d.category = DiagnosticCategory::Request;
        d.confidence = DiagnosticConfidence::High;
        d.impact_score = (!analysis.balanced) ? 45U : 25U;
        d.title = "Incomplete or truncated trace";

        std::string parts;
        auto add_part = [&](const std::string& p) {
            if (!parts.empty()) parts += ", ";
            parts += p;
        };
        if (trace.header.dropped_events > 0) {
            add_part(std::to_string(trace.header.dropped_events) + " dropped events");
        }
        if (db_truncated) {
            add_part("queries truncated (4,096/request cap)");
        }
        if (http_truncated) {
            add_part("HTTP spans truncated (4,096/request cap)");
        }
        if (errors_truncated) {
            add_part("errors truncated (1,024/request cap)");
        }
        if (redis_truncated) {
            add_part("Redis commands truncated (4,096/request cap)");
        }
        if (analysis.unclosed_frames > 0) {
            add_part(std::to_string(analysis.unclosed_frames) + " unclosed frames");
        }
        if (!analysis.balanced) {
            add_part("unbalanced call stack");
        }
        if (parts.empty()) {
            parts = "trace flagged incomplete";
        }
        d.description = "Trace capture was incomplete (" + parts +
                        "). Affected domain diagnostics remain reported from observed data with "
                        "reduced confidence.";
        if (events_truncated && (db_truncated || http_truncated || errors_truncated)) {
            d.recommendation =
                "Increase inspector.buffer_capacity (or use inspector.mode=always_on) for dropped "
                "function events, and reduce per-request SQL/HTTP/error volume below capture caps.";
        } else if (events_truncated) {
            d.recommendation =
                "Increase inspector.buffer_capacity or use inspector.mode=always_on to avoid "
                "dropping tail events on large requests.";
        } else if (errors_truncated) {
            d.recommendation =
                "Per-request error capture reached its 1,024-record cap. Fix repeated warnings or "
                "exceptions inside loops for full visibility.";
        } else {
            d.recommendation =
                "Per-request SQL/HTTP capture reached its 4,096-record cap. Reduce query or "
                "outbound HTTP volume per request (batching/pagination) for full visibility.";
        }
        d.evidence = {
            ev_num("dropped_events",
                   std::to_string(trace.header.dropped_events),
                   static_cast<int64_t>(trace.header.dropped_events),
                   "count"),
            ev_num("events_truncated",
                   events_truncated ? "true" : "false",
                   events_truncated ? 1 : 0,
                   ""),
            ev_num("queries_truncated", db_truncated ? "true" : "false", db_truncated ? 1 : 0, ""),
            ev_num("http_truncated", http_truncated ? "true" : "false", http_truncated ? 1 : 0, ""),
            ev_num("errors_truncated",
                   errors_truncated ? "true" : "false",
                   errors_truncated ? 1 : 0,
                   ""),
            ev_num("redis_truncated",
                   redis_truncated ? "true" : "false",
                   redis_truncated ? 1 : 0,
                   ""),
            ev_num("unobserved_tail_ns",
                   fmt_ms(analysis.unobserved_tail_ns),
                   static_cast<int64_t>(analysis.unobserved_tail_ns),
                   "ns"),
        };
        d.truncated_evidence = true;
        result.diagnostics.push_back(std::move(d));
    }

    // ------------------------------------------------------------------
    // 8. Deterministic sort + Request summary & primary bottleneck
    // ------------------------------------------------------------------
    std::sort(result.diagnostics.begin(),
              result.diagnostics.end(),
              [](const Diagnostic& a, const Diagnostic& b) {
                  if (a.severity != b.severity) {
                      return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
                  }
                  if (a.impact_score != b.impact_score) {
                      return a.impact_score > b.impact_score;
                  }
                  if (a.rule_id != b.rule_id) {
                      return a.rule_id < b.rule_id;
                  }
                  return a.group_key < b.group_key;
              });

    auto& sum = result.summary;
    sum.total_diagnostics = static_cast<uint32_t>(result.diagnostics.size());
    bool has_non_trunc_diag = false;
    bool has_db_diag = false;
    bool has_http_diag = false;
    bool has_php_diag = false;
    bool has_mem_diag = false;
    bool has_mem_crit = false;
    bool has_err_diag = false;
    bool has_err_fatal = false;
    bool has_redis_diag = false;

    for (const auto& d : result.diagnostics) {
        if (d.severity == DiagnosticSeverity::Critical) {
            ++sum.critical_count;
        } else if (d.severity == DiagnosticSeverity::Warning) {
            ++sum.warning_count;
        } else {
            ++sum.info_count;
        }
        sum.max_impact_score = std::max(sum.max_impact_score, d.impact_score);
        if (d.rule_id != "req.truncated_trace") {
            has_non_trunc_diag = true;
        }
        if (d.category == DiagnosticCategory::Database) {
            has_db_diag = true;
        } else if (d.category == DiagnosticCategory::Network) {
            has_http_diag = true;
        } else if (d.category == DiagnosticCategory::Php) {
            has_php_diag = true;
        } else if (d.category == DiagnosticCategory::Memory) {
            has_mem_diag = true;
            if (d.severity == DiagnosticSeverity::Critical) {
                has_mem_crit = true;
            }
        } else if (d.category == DiagnosticCategory::Errors) {
            has_err_diag = true;
            if (d.rule_id == "err.uncaught_exception") {
                has_err_fatal = true;
            }
        } else if (d.category == DiagnosticCategory::Redis) {
            has_redis_diag = true;
        }
    }

    if (any_truncated) {
        sum.confidence =
            (!analysis.balanced) ? DiagnosticConfidence::Low : DiagnosticConfidence::Medium;
    } else {
        sum.confidence = DiagnosticConfidence::High;
    }

    const double db_s = share_of(db_wall_ns);
    const double http_s = share_of(http_wall_ns);
    const double redis_s = share_of(redis_wall_ns);
    const double php_s = share_of(php_other_ns);
    const int active_diag_domains = (has_db_diag ? 1 : 0) + (has_http_diag ? 1 : 0) +
                                    (has_php_diag ? 1 : 0) + (has_mem_diag ? 1 : 0) +
                                    (has_err_diag ? 1 : 0) + (has_redis_diag ? 1 : 0);

    auto append_overlap_note = [&](std::string& hl) {
        if (bd.io_overlap_ns > 0) {
            hl += " (SQL/HTTP overlap " + fmt_pct(bd.io_overlap_pct) + ")";
        }
    };

    auto php_headline = [&]() -> std::string {
        if (!async_http_merged.empty()) {
            for (const auto& finding : result.diagnostics) {
                if (finding.category != DiagnosticCategory::Php) continue;
                sum.confidence = std::min(sum.confidence, finding.confidence);
                if (is_always_on && finding.confidence == DiagnosticConfidence::Low) {
                    return "PHP wall time may include async HTTP waits. Check deep mode.";
                }
                return finding.title + " (async HTTP measured separately)";
            }
        }
        return "PHP/non-I/O execution bottleneck (" + fmt_pct(bd.php_other_pct) +
               " wall outside SQL/HTTP)";
    };

    if (!has_non_trunc_diag) {
        sum.primary_bottleneck = BottleneckKind::None;
        sum.headline = any_truncated
                           ? "Trace was truncated; no bottlenecks detected in observed data"
                           : "No significant bottlenecks detected";
        append_overlap_note(sum.headline);
    } else if (sum.critical_count == 0 && sum.warning_count == 0 &&
               trace.header.duration_ns < config.fast_request_max_ns) {
        sum.primary_bottleneck = BottleneckKind::None;
        if (sum.confidence == DiagnosticConfidence::High) {
            sum.confidence = DiagnosticConfidence::Medium;
        }
        sum.headline = "Fast request (" + fmt_ms(trace.header.duration_ns) +
                       "); minor optimization hints only";
        append_overlap_note(sum.headline);
    } else if (has_err_fatal) {
        sum.primary_bottleneck = BottleneckKind::Errors;
        sum.headline = result.diagnostics[0].title;
    } else if (active_diag_domains == 1) {
        // When evidence points exclusively to one domain, report that domain directly
        // rather than misattributing uninstrumented residual wall time to PHP.
        if (has_err_diag) {
            sum.primary_bottleneck = BottleneckKind::Errors;
            sum.headline = result.diagnostics[0].title;
        } else if (has_db_diag) {
            sum.primary_bottleneck = BottleneckKind::Database;
            sum.headline =
                "Database bottleneck (" + fmt_pct(bd.database_pct) + " wall in SQL)";
        } else if (has_http_diag) {
            sum.primary_bottleneck = BottleneckKind::Network;
            sum.headline =
                "Network bottleneck (" + fmt_pct(bd.network_pct) + " wall in outbound HTTP)";
        } else if (has_redis_diag) {
            sum.primary_bottleneck = BottleneckKind::Redis;
            sum.headline =
                "Redis bottleneck (" + fmt_pct(bd.redis_pct) + " wall in Redis)";
        } else if (has_mem_diag) {
            sum.primary_bottleneck = BottleneckKind::Memory;
            sum.headline =
                "Memory-heavy request (" +
                fmt_bytes(static_cast<int64_t>(trace.header.peak_memory_bytes)) + " peak)";
        } else {
            sum.primary_bottleneck = BottleneckKind::Php;
            sum.headline = php_headline();
        }
        append_overlap_note(sum.headline);
    } else if (redis_s >= 0.50 && redis_s > db_s + 0.15 && redis_s > http_s + 0.15 &&
               (!has_php_diag || redis_s > php_s + 0.15)) {
        sum.primary_bottleneck = BottleneckKind::Redis;
        sum.headline =
            "Redis-bound request (" + fmt_pct(bd.redis_pct) + " wall in Redis)";
        append_overlap_note(sum.headline);
    } else if (db_s >= 0.50 && db_s > http_s + 0.15 && (!has_php_diag || db_s > php_s + 0.15)) {
        sum.primary_bottleneck = BottleneckKind::Database;
        sum.headline =
            "Database-bound request (" + fmt_pct(bd.database_pct) + " wall in SQL)";
        append_overlap_note(sum.headline);
    } else if (http_s >= 0.50 && http_s > db_s + 0.15 && (!has_php_diag || http_s > php_s + 0.15)) {
        sum.primary_bottleneck = BottleneckKind::Network;
        sum.headline =
            "Network-bound request (" + fmt_pct(bd.network_pct) + " wall in outbound HTTP)";
        append_overlap_note(sum.headline);
    } else if (php_s >= 0.60 && has_php_diag) {
        sum.primary_bottleneck = BottleneckKind::Php;
        sum.headline = php_headline();
        append_overlap_note(sum.headline);
    } else {
        const int major_domains = (db_s >= 0.25 && has_db_diag ? 1 : 0) +
                                  (http_s >= 0.25 && has_http_diag ? 1 : 0) +
                                  (php_s >= 0.25 && has_php_diag ? 1 : 0);
        if (major_domains >= 2) {
            sum.primary_bottleneck = BottleneckKind::Mixed;
            sum.headline = "Mixed bottleneck (SQL " + fmt_pct(bd.database_pct) + ", HTTP " +
                           fmt_pct(bd.network_pct) +
                           (bd.io_overlap_ns > 0
                                ? ", overlap " + fmt_pct(bd.io_overlap_pct)
                                : "") +
                           ", PHP/other " + fmt_pct(bd.php_other_pct) + ")";
        } else if (has_db_diag && db_s >= http_s && db_s >= 0.35) {
            sum.primary_bottleneck = BottleneckKind::Database;
            sum.headline = "Database bottleneck (" + fmt_pct(bd.database_pct) + " wall in SQL)";
            append_overlap_note(sum.headline);
        } else if (has_http_diag && http_s > db_s && http_s >= 0.35) {
            sum.primary_bottleneck = BottleneckKind::Network;
            sum.headline =
                "Network bottleneck (" + fmt_pct(bd.network_pct) + " wall in outbound HTTP)";
            append_overlap_note(sum.headline);
        } else if (has_mem_crit) {
            sum.primary_bottleneck = BottleneckKind::Memory;
            sum.headline = "Memory pressure detected (" +
                           fmt_bytes(static_cast<int64_t>(trace.header.peak_memory_bytes)) +
                           " peak)";
            append_overlap_note(sum.headline);
        } else if (has_php_diag) {
            sum.primary_bottleneck = BottleneckKind::Php;
            sum.headline = php_headline();
            append_overlap_note(sum.headline);
        } else {
            sum.primary_bottleneck = BottleneckKind::Mixed;
            sum.headline = result.diagnostics[0].title;
            append_overlap_note(sum.headline);
        }
    }

    return result;
}

namespace {

void append_json_escaped(std::string& out, std::string_view s) {
    inspector::append_json_string(out, s);
}

void append_indent(std::string& out, bool pretty, size_t level) {
    if (!pretty) {
        return;
    }
    out.push_back('\n');
    out.append(level * 2, ' ');
}

void append_u32_array(std::string& out, const std::vector<uint32_t>& items, bool pretty) {
    out.push_back('[');
    for (size_t i = 0; i < items.size(); ++i) {
        if (i > 0) {
            out.append(pretty ? ", " : ",");
        }
        out.append(std::to_string(items[i]));
    }
    out.push_back(']');
}

}  // namespace

std::string diagnosis_to_json(const DiagnosisResult& result, bool pretty) {
    const char* colon = pretty ? ": " : ":";
    std::string out;
    out.reserve(1024 + result.diagnostics.size() * 512);

    const auto& s = result.summary;
    const auto& bd = s.breakdown;

    out.push_back('{');
    append_indent(out, pretty, 1);
    out.append("\"summary\"");
    out.append(colon);
    out.push_back('{');

    append_indent(out, pretty, 2);
    out.append("\"primary_bottleneck\"");
    out.append(colon);
    append_json_escaped(out, bottleneck_kind_str(s.primary_bottleneck));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"confidence\"");
    out.append(colon);
    append_json_escaped(out, diagnostic_confidence_str(s.confidence));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"total_diagnostics\"");
    out.append(colon);
    out.append(std::to_string(s.total_diagnostics));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"critical_count\"");
    out.append(colon);
    out.append(std::to_string(s.critical_count));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"warning_count\"");
    out.append(colon);
    out.append(std::to_string(s.warning_count));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"info_count\"");
    out.append(colon);
    out.append(std::to_string(s.info_count));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"max_impact_score\"");
    out.append(colon);
    out.append(std::to_string(s.max_impact_score));

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"headline\"");
    out.append(colon);
    append_json_escaped(out, s.headline);

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"incomplete_trace\"");
    out.append(colon);
    out.append(s.incomplete_trace ? "true" : "false");

    out.push_back(',');
    append_indent(out, pretty, 2);
    out.append("\"breakdown\"");
    out.append(colon);
    out.push_back('{');

    append_indent(out, pretty, 3);
    out.append("\"request_wall_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.request_wall_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"database_wall_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.database_wall_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"database_sum_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.database_sum_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"network_wall_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.network_wall_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"network_sum_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.network_sum_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"redis_wall_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.redis_wall_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"redis_sum_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.redis_sum_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"io_union_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.io_union_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"io_overlap_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.io_overlap_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"php_other_wall_ns\"");
    out.append(colon);
    out.append(std::to_string(bd.php_other_wall_ns));

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"database_pct\"");
    out.append(colon);
    append_json_double(out, bd.database_pct);

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"network_pct\"");
    out.append(colon);
    append_json_double(out, bd.network_pct);

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"redis_pct\"");
    out.append(colon);
    append_json_double(out, bd.redis_pct);

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"io_overlap_pct\"");
    out.append(colon);
    append_json_double(out, bd.io_overlap_pct);

    out.push_back(',');
    append_indent(out, pretty, 3);
    out.append("\"php_other_pct\"");
    out.append(colon);
    append_json_double(out, bd.php_other_pct);

    append_indent(out, pretty, 2);
    out.push_back('}');

    append_indent(out, pretty, 1);
    out.push_back('}');

    out.push_back(',');
    append_indent(out, pretty, 1);
    out.append("\"diagnostics\"");
    out.append(colon);
    out.push_back('[');

    for (size_t i = 0; i < result.diagnostics.size(); ++i) {
        const auto& d = result.diagnostics[i];
        if (i > 0) {
            out.push_back(',');
        }
        append_indent(out, pretty, 2);
        out.push_back('{');

        append_indent(out, pretty, 3);
        out.append("\"rule_id\"");
        out.append(colon);
        append_json_escaped(out, d.rule_id);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"group_key\"");
        out.append(colon);
        append_json_escaped(out, d.group_key);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"severity\"");
        out.append(colon);
        append_json_escaped(out, diagnostic_severity_str(d.severity));

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"category\"");
        out.append(colon);
        append_json_escaped(out, diagnostic_category_str(d.category));

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"confidence\"");
        out.append(colon);
        append_json_escaped(out, diagnostic_confidence_str(d.confidence));

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"impact_score\"");
        out.append(colon);
        out.append(std::to_string(d.impact_score));

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"title\"");
        out.append(colon);
        append_json_escaped(out, d.title);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"description\"");
        out.append(colon);
        append_json_escaped(out, d.description);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"recommendation\"");
        out.append(colon);
        append_json_escaped(out, d.recommendation);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"origin_file\"");
        out.append(colon);
        append_json_escaped(out, d.origin_file);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"origin_func\"");
        out.append(colon);
        append_json_escaped(out, d.origin_func);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"origin_line\"");
        out.append(colon);
        out.append(std::to_string(d.origin_line));

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"truncated_evidence\"");
        out.append(colon);
        out.append(d.truncated_evidence ? "true" : "false");

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"evidence\"");
        out.append(colon);
        out.push_back('[');
        for (size_t e = 0; e < d.evidence.size(); ++e) {
            const auto& ev = d.evidence[e];
            if (e > 0) {
                out.push_back(',');
            }
            append_indent(out, pretty, 4);
            out.push_back('{');
            out.append("\"key\"");
            out.append(colon);
            append_json_escaped(out, ev.key);
            out.append(pretty ? ", \"value\"" : ",\"value\"");
            out.append(colon);
            append_json_escaped(out, ev.value);
            out.append(pretty ? ", \"numeric_value\"" : ",\"numeric_value\"");
            out.append(colon);
            if (ev.has_numeric) {
                out.append(std::to_string(ev.numeric_value));
            } else {
                out.append("null");
            }
            out.append(pretty ? ", \"has_numeric\"" : ",\"has_numeric\"");
            out.append(colon);
            out.append(ev.has_numeric ? "true" : "false");
            out.append(pretty ? ", \"unit\"" : ",\"unit\"");
            out.append(colon);
            append_json_escaped(out, ev.unit);
            out.push_back('}');
        }
        if (!d.evidence.empty()) {
            append_indent(out, pretty, 3);
        }
        out.push_back(']');

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_nodes\"");
        out.append(colon);
        append_u32_array(out, d.related_nodes, pretty);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_queries\"");
        out.append(colon);
        append_u32_array(out, d.related_queries, pretty);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_http\"");
        out.append(colon);
        append_u32_array(out, d.related_http, pretty);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_symbols\"");
        out.append(colon);
        append_u32_array(out, d.related_symbols, pretty);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_errors\"");
        out.append(colon);
        append_u32_array(out, d.related_errors, pretty);

        out.push_back(',');
        append_indent(out, pretty, 3);
        out.append("\"related_redis\"");
        out.append(colon);
        append_u32_array(out, d.related_redis, pretty);

        append_indent(out, pretty, 2);
        out.push_back('}');
    }

    if (!result.diagnostics.empty()) {
        append_indent(out, pretty, 1);
    }
    out.push_back(']');

    append_indent(out, pretty, 0);
    out.push_back('}');
    return out;
}

}  // namespace inspector
