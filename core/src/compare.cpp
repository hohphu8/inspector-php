#include "inspector/compare.hpp"
#include "inspector/runtime.hpp"

#include <algorithm>
#include <cmath>
#include <cstdlib>
#include <limits>
#include <unordered_map>

namespace inspector {

namespace {

int64_t signed_diff(uint64_t target, uint64_t base) noexcept {
    if (target >= base) {
        const uint64_t d = target - base;
        const uint64_t max_i64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
        return (d > max_i64) ? std::numeric_limits<int64_t>::max() : static_cast<int64_t>(d);
    }
    const uint64_t d = base - target;
    const uint64_t max_i64 = static_cast<uint64_t>(std::numeric_limits<int64_t>::max());
    return (d > max_i64) ? std::numeric_limits<int64_t>::min() : -static_cast<int64_t>(d);
}

int64_t signed_diff_i64(int64_t target, int64_t base) noexcept {
    if (base < 0 && target > std::numeric_limits<int64_t>::max() + base) {
        return std::numeric_limits<int64_t>::max();
    }
    if (base > 0 && target < std::numeric_limits<int64_t>::min() + base) {
        return std::numeric_limits<int64_t>::min();
    }
    return target - base;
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

uint64_t abs_i64(int64_t v) noexcept {
    if (v == std::numeric_limits<int64_t>::min()) {
        return static_cast<uint64_t>(std::numeric_limits<int64_t>::max()) + 1ULL;
    }
    return static_cast<uint64_t>(v < 0 ? -v : v);
}

const Symbol* find_sym(const TraceData& trace, uint32_t id) noexcept {
    if (id == 0 || id > trace.symbols.size()) {
        return nullptr;
    }
    if (trace.symbols[id - 1].id == id) {
        return &trace.symbols[id - 1];
    }
    for (const auto& s : trace.symbols) {
        if (s.id == id) {
            return &s;
        }
    }
    return nullptr;
}

std::string make_func_key(const std::string& name, const std::string& filename) {
    std::string key;
    key.reserve(name.size() + filename.size() + 1);
    key.append(name);
    key.push_back('\0');
    key.append(filename);
    return key;
}

std::string make_query_key(const std::string& fingerprint,
                           const std::string& origin_file,
                           const std::string& origin_func) {
    std::string key;
    key.reserve(fingerprint.size() + origin_file.size() + origin_func.size() + 2);
    key.append(fingerprint);
    key.push_back('\0');
    key.append(origin_file);
    key.push_back('\0');
    key.append(origin_func);
    return key;
}

std::string normalize_closure_name(std::string_view name) {
    // PHP 8.4 may prefix closures with a class and embed an enclosing
    // closure's line as well, e.g. C::{closure:{closure:C::f():10}:11}.
    const size_t first = name.find("{closure:");
    if (first == std::string_view::npos || !name.ends_with('}')) {
        return std::string(name);
    }
    std::string key;
    key.reserve(name.size());
    size_t start = 0;
    for (size_t end = name.find('}', first); end != std::string_view::npos;
         end = name.find('}', end + 1)) {
        size_t pos = end;
        while (pos > start && name[pos - 1] >= '0' && name[pos - 1] <= '9') --pos;
        if (pos < end && pos > start && name[pos - 1] == ':') {
            key.append(name.substr(start, pos - 1 - start));
            start = end;
        }
    }
    key.append(name.substr(start));
    return key;
}

uint64_t count_query_errors(const TraceData& trace) noexcept {
    uint64_t errs = 0;
    for (const auto& q : trace.queries) {
        if ((q.flags & static_cast<uint8_t>(QueryFlags::Error)) != 0) {
            ++errs;
        }
    }
    return errs;
}

}  // namespace

const char* diff_status_str(DiffStatus status) noexcept {
    switch (status) {
        case DiffStatus::Unchanged:
            return "unchanged";
        case DiffStatus::Improved:
            return "improved";
        case DiffStatus::Regressed:
            return "regressed";
        case DiffStatus::Added:
            return "added";
        case DiffStatus::Removed:
            return "removed";
        case DiffStatus::Incomplete:
            return "incomplete";
    }
    return "unchanged";
}

const char* insight_diff_status_str(InsightDiffStatus status) noexcept {
    switch (status) {
        case InsightDiffStatus::Unchanged:
            return "unchanged";
        case InsightDiffStatus::Improved:
            return "improved";
        case InsightDiffStatus::Regressed:
            return "regressed";
        case InsightDiffStatus::Fixed:
            return "fixed";
        case InsightDiffStatus::New:
            return "new";
        case InsightDiffStatus::Incomplete:
            return "incomplete";
    }
    return "unchanged";
}

InsightCompareSummary compare_diagnoses(const TraceData& base_trace,
                                        const AnalysisResult& base_analysis,
                                        const DiagnosisResult& base_diag,
                                        const TraceData& target_trace,
                                        const AnalysisResult& target_analysis,
                                        const DiagnosisResult& target_diag) {
    InsightCompareSummary out;
    out.base_primary_bottleneck = base_diag.summary.primary_bottleneck;
    out.target_primary_bottleneck = target_diag.summary.primary_bottleneck;
    out.base_headline = base_diag.summary.headline;
    out.target_headline = target_diag.summary.headline;
    out.base_total = base_diag.summary.total_diagnostics;
    out.target_total = target_diag.summary.total_diagnostics;
    out.base_critical = base_diag.summary.critical_count;
    out.target_critical = target_diag.summary.critical_count;
    out.base_warning = base_diag.summary.warning_count;
    out.target_warning = target_diag.summary.warning_count;

    const bool base_events_trunc =
        (base_trace.header.flags & (static_cast<uint8_t>(TraceFlags::Truncated) |
                                    static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
        base_trace.header.dropped_events > 0 || !base_analysis.balanced ||
        base_analysis.unclosed_frames > 0;
    const bool target_events_trunc =
        (target_trace.header.flags & (static_cast<uint8_t>(TraceFlags::Truncated) |
                                      static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
        target_trace.header.dropped_events > 0 || !target_analysis.balanced ||
        target_analysis.unclosed_frames > 0;
    const bool base_db_trunc = base_analysis.queries_truncated;
    const bool target_db_trunc = target_analysis.queries_truncated;
    const bool base_http_trunc = base_analysis.http_truncated;
    const bool target_http_trunc = target_analysis.http_truncated;
    const bool base_err_trunc = base_analysis.errors_truncated;
    const bool target_err_trunc = target_analysis.errors_truncated;
    const bool base_redis_trunc = base_analysis.redis_truncated;
    const bool target_redis_trunc = target_analysis.redis_truncated;
    // Real .itrace v1 lacked SQL/HTTP/error/redis; v2 lacked HTTP/error/redis;
    // v3-v4 lacked error/redis; v5 lacked redis. Version 0 is in-memory synthetic fixtures.
    const bool base_has_db_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV2);
    const bool target_has_db_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV2);
    const bool base_has_http_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV3);
    const bool target_has_http_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV3);
    const bool base_has_err_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV5);
    const bool target_has_err_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV5);
    const bool base_has_redis_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV6);
    const bool target_has_redis_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV6);
    const bool mode_mismatch = base_trace.header.mode != target_trace.header.mode;
    const bool mem_comparable = base_analysis.has_memory && target_analysis.has_memory;
    const DiagnosisConfig default_cfg{};

    // Line-independent alignment bucket key:
    // - DB/HTTP per-call-site keys "<rule>:<subject>\x1F<file>\x1F<line>" strip trailing line
    //   and include origin_func so line shifts align via order-preserving DP.
    // - PHP and Memory per-symbol keys "<rule>:<sym>@<file>:<line>" strip declaration line
    //   (and PHP 8.4 closure line numbers) so adding comments/lines never causes false diffs.
    auto make_bucket_key = [&](const Diagnostic& d) -> std::string {
        const size_t sep1 = d.group_key.find('\x1F');
        if (sep1 != std::string::npos) {
            const size_t sep2 = d.group_key.find('\x1F', sep1 + 1);
            if (sep2 != std::string::npos) {
                std::string k = d.group_key.substr(0, sep2 + 1);
                k.append(normalize_closure_name(d.origin_func));
                return k;
            }
        }
        if (d.category == DiagnosticCategory::Php || d.rule_id == "mem.hotspot" ||
            d.rule_id == "mem.churn") {
            if (!d.origin_func.empty() || !d.origin_file.empty()) {
                const std::string sym_key = normalize_closure_name(d.origin_func);
                std::string k;
                k.reserve(d.rule_id.size() + sym_key.size() + d.origin_file.size() + 2);
                k.append(d.rule_id);
                k.push_back('\x1F');
                k.append(sym_key);
                k.push_back('\x1F');
                k.append(d.origin_file);
                return k;
            }
            const size_t at = d.group_key.rfind('@');
            if (at != std::string::npos) {
                const size_t colon = d.group_key.rfind(':');
                if (colon != std::string::npos && colon > at) {
                    return d.group_key.substr(0, colon);
                }
            }
        }
        return d.group_key;
    };

    struct Bucket {
        std::vector<const Diagnostic*> base;
        std::vector<const Diagnostic*> target;
    };
    std::unordered_map<std::string, Bucket> buckets;
    buckets.reserve(base_diag.diagnostics.size() + target_diag.diagnostics.size());

    for (const auto& d : base_diag.diagnostics) {
        buckets[make_bucket_key(d)].base.push_back(&d);
    }
    for (const auto& d : target_diag.diagnostics) {
        buckets[make_bucket_key(d)].target.push_back(&d);
    }

    auto missing_side_unreliable = [&](const Diagnostic& present, bool missing_is_target) -> bool {
        if (present.rule_id == "req.truncated_trace") {
            return false;
        }
        if (present.category == DiagnosticCategory::Database) {
            return missing_is_target ? (target_db_trunc || !target_has_db_capture)
                                     : (base_db_trunc || !base_has_db_capture);
        }
        if (present.category == DiagnosticCategory::Network) {
            return missing_is_target ? (target_http_trunc || !target_has_http_capture)
                                     : (base_http_trunc || !base_has_http_capture);
        }
        if (present.category == DiagnosticCategory::Errors) {
            return missing_is_target ? (target_err_trunc || !target_has_err_capture)
                                     : (base_err_trunc || !base_has_err_capture);
        }
        if (present.category == DiagnosticCategory::Redis) {
            return missing_is_target ? (target_redis_trunc || !target_has_redis_capture)
                                     : (base_redis_trunc || !base_has_redis_capture);
        }
        if (present.category == DiagnosticCategory::Php) {
            return mode_mismatch || (missing_is_target ? target_events_trunc : base_events_trunc);
        }
        if (present.category == DiagnosticCategory::Memory) {
            if (present.rule_id == "mem.hotspot" || present.rule_id == "mem.churn") {
                return mode_mismatch || !mem_comparable ||
                       (missing_is_target ? target_events_trunc : base_events_trunc);
            }
            if (present.rule_id == "mem.excessive_growth") {
                const bool missing_has_net =
                    missing_is_target ? target_analysis.has_total_net_memory
                                      : base_analysis.has_total_net_memory;
                const uint64_t present_peak = missing_is_target
                                                  ? base_trace.header.peak_memory_bytes
                                                  : target_trace.header.peak_memory_bytes;
                // Peak memory is always exact in TraceHeader on both sides; only net-only growth
                // is non-comparable when the missing side lacks total net memory.
                if (present_peak < default_cfg.mem_peak_warn_bytes && !missing_has_net) {
                    return true;
                }
            }
        }
        return false;
    };

    auto emit_pair = [&](const Diagnostic* bd, const Diagnostic* td) {
        const Diagnostic* ref = (td != nullptr) ? td : bd;
        if (ref == nullptr) {
            return;
        }
        InsightDiffRow row;
        row.rule_id = ref->rule_id;
        row.category = ref->category;
        row.in_base = (bd != nullptr);
        row.in_target = (td != nullptr);
        if (bd != nullptr) {
            row.base_severity = bd->severity;
            row.base_confidence = bd->confidence;
            row.base_impact_score = bd->impact_score;
            row.base_truncated = bd->truncated_evidence;
        }
        if (td != nullptr) {
            row.target_severity = td->severity;
            row.target_confidence = td->confidence;
            row.target_impact_score = td->impact_score;
            row.target_truncated = td->truncated_evidence;
            row.target_related_nodes = td->related_nodes;
            row.target_related_queries = td->related_queries;
            row.target_related_http = td->related_http;
            row.target_related_symbols = td->related_symbols;
            row.target_related_errors = td->related_errors;
            row.target_related_redis = td->related_redis;
        }
        row.delta_impact_score = static_cast<int32_t>(row.target_impact_score) -
                                 static_cast<int32_t>(row.base_impact_score);
        row.title = ref->title;
        row.description = ref->description;
        row.recommendation = ref->recommendation;
        row.origin_file = ref->origin_file;
        row.origin_func = ref->origin_func;
        row.origin_line = (td != nullptr && td->origin_line != 0)
                              ? td->origin_line
                              : (bd != nullptr ? bd->origin_line : 0);

        if (bd != nullptr && td == nullptr) {
            if (missing_side_unreliable(*bd, /*missing_is_target=*/true)) {
                row.status = InsightDiffStatus::Incomplete;
            } else {
                row.status = InsightDiffStatus::Fixed;
            }
        } else if (bd == nullptr && td != nullptr) {
            if (missing_side_unreliable(*td, /*missing_is_target=*/false)) {
                row.status = InsightDiffStatus::Incomplete;
            } else {
                row.status = InsightDiffStatus::New;
            }
        } else {
            const int sev_delta =
                static_cast<int>(td->severity) - static_cast<int>(bd->severity);
            constexpr int32_t kImpactNoise = 5;
            const bool mode_sensitive_fn =
                mode_mismatch &&
                (ref->category == DiagnosticCategory::Php || ref->rule_id == "mem.hotspot" ||
                 ref->rule_id == "mem.churn");
            if (sev_delta > 0 || row.delta_impact_score >= kImpactNoise) {
                row.status = (bd->truncated_evidence || mode_sensitive_fn)
                                 ? InsightDiffStatus::Incomplete
                                 : InsightDiffStatus::Regressed;
            } else if (sev_delta < 0 || row.delta_impact_score <= -kImpactNoise) {
                row.status = (td->truncated_evidence || mode_sensitive_fn)
                                 ? InsightDiffStatus::Incomplete
                                 : InsightDiffStatus::Improved;
            } else {
                row.status = InsightDiffStatus::Unchanged;
            }
        }

        switch (row.status) {
            case InsightDiffStatus::Fixed:
                ++out.fixed_count;
                break;
            case InsightDiffStatus::New:
                ++out.new_count;
                break;
            case InsightDiffStatus::Regressed:
                ++out.regressed_count;
                break;
            case InsightDiffStatus::Improved:
                ++out.improved_count;
                break;
            case InsightDiffStatus::Incomplete:
                ++out.incomplete_count;
                break;
            case InsightDiffStatus::Unchanged:
                ++out.unchanged_count;
                break;
        }
        out.items.push_back(std::move(row));
    };

    for (auto& [bkey, bucket] : buckets) {
        (void)bkey;
        auto by_line = [](const Diagnostic* a, const Diagnostic* b) {
            if (a->origin_line != b->origin_line) {
                return a->origin_line < b->origin_line;
            }
            return a->group_key < b->group_key;
        };
        std::sort(bucket.base.begin(), bucket.base.end(), by_line);
        std::sort(bucket.target.begin(), bucket.target.end(), by_line);

        const size_t full_m = bucket.base.size();
        const size_t full_n = bucket.target.size();
        if (full_m == full_n) {
            for (size_t k = 0; k < full_m; ++k) {
                emit_pair(bucket.base[k], bucket.target[k]);
            }
            continue;
        }

        const bool swapped = (full_m > full_n);
        const auto& small_vec = swapped ? bucket.target : bucket.base;
        const auto& large_vec = swapped ? bucket.base : bucket.target;
        const size_t s_len = small_vec.size();
        const size_t l_len = large_vec.size();
        const size_t diff = l_len - s_len;

        auto emit_oriented = [&](const Diagnostic* small_item, const Diagnostic* large_item) {
            if (swapped) {
                emit_pair(large_item, small_item);
            } else {
                emit_pair(small_item, large_item);
            }
        };

        if (s_len == 0) {
            for (const auto* item : large_vec) {
                emit_oriented(nullptr, item);
            }
            continue;
        }

        constexpr size_t limit = Runtime::kMaxQueriesPerRequest;
        constexpr size_t kMaxChoiceBytes = (limit / 2 + 1) * (limit - limit / 2 + 1);
        const size_t cols = diff + 1;
        if ((s_len + 1) <= kMaxChoiceBytes / cols) {
            constexpr uint64_t kInf = std::numeric_limits<uint64_t>::max() / 4;
            std::vector<uint64_t> prev_dp(cols, 0);
            std::vector<uint64_t> curr_dp(cols, kInf);
            std::vector<uint8_t> choice((s_len + 1) * cols, 0);

            for (size_t k = 1; k <= diff; ++k) {
                choice[k] = 1;
            }
            for (size_t i = 1; i <= s_len; ++i) {
                const uint32_t sl = small_vec[i - 1]->origin_line;
                for (size_t k = 0; k <= diff; ++k) {
                    const uint32_t ll = large_vec[i + k - 1]->origin_line;
                    const uint64_t dist = (sl >= ll) ? static_cast<uint64_t>(sl - ll)
                                                     : static_cast<uint64_t>(ll - sl);
                    uint64_t best = prev_dp[k] + dist;
                    uint8_t ch = 0;
                    if (k > 0 && curr_dp[k - 1] < best) {
                        best = curr_dp[k - 1];
                        ch = 1;
                    }
                    curr_dp[k] = best;
                    choice[i * cols + k] = ch;
                }
                prev_dp.swap(curr_dp);
                std::fill(curr_dp.begin(), curr_dp.end(), kInf);
            }

            std::vector<std::pair<const Diagnostic*, const Diagnostic*>> aligned;
            aligned.reserve(l_len);
            size_t i = s_len;
            size_t k = diff;
            while (i > 0 || k > 0) {
                if (choice[i * cols + k] == 1 && k > 0) {
                    aligned.emplace_back(nullptr, large_vec[i + k - 1]);
                    --k;
                } else {
                    aligned.emplace_back(small_vec[i - 1], large_vec[i + k - 1]);
                    --i;
                }
            }
            std::reverse(aligned.begin(), aligned.end());
            for (const auto& [si, li] : aligned) {
                emit_oriented(si, li);
            }
        } else {
            for (size_t k = 0; k < s_len; ++k) {
                emit_oriented(small_vec[k], large_vec[k]);
            }
            for (size_t k = s_len; k < l_len; ++k) {
                emit_oriented(nullptr, large_vec[k]);
            }
        }
    }

    auto status_rank = [](InsightDiffStatus st) noexcept -> int {
        switch (st) {
            case InsightDiffStatus::New:
                return 0;
            case InsightDiffStatus::Regressed:
                return 1;
            case InsightDiffStatus::Fixed:
                return 2;
            case InsightDiffStatus::Improved:
                return 3;
            case InsightDiffStatus::Incomplete:
                return 4;
            case InsightDiffStatus::Unchanged:
                return 5;
        }
        return 6;
    };

    std::sort(out.items.begin(),
              out.items.end(),
              [&](const InsightDiffRow& a, const InsightDiffRow& b) {
                  const int ra = status_rank(a.status);
                  const int rb = status_rank(b.status);
                  if (ra != rb) return ra < rb;
                  const uint8_t sa = std::max(
                      a.in_base ? static_cast<uint8_t>(a.base_severity) : uint8_t{0},
                      a.in_target ? static_cast<uint8_t>(a.target_severity) : uint8_t{0});
                  const uint8_t sb = std::max(
                      b.in_base ? static_cast<uint8_t>(b.base_severity) : uint8_t{0},
                      b.in_target ? static_cast<uint8_t>(b.target_severity) : uint8_t{0});
                  if (sa != sb) return sa > sb;
                  const uint32_t da =
                      static_cast<uint32_t>(a.delta_impact_score < 0 ? -a.delta_impact_score
                                                                     : a.delta_impact_score);
                  const uint32_t db =
                      static_cast<uint32_t>(b.delta_impact_score < 0 ? -b.delta_impact_score
                                                                     : b.delta_impact_score);
                  if (da != db) return da > db;
                  const uint32_t ma = std::max(a.base_impact_score, a.target_impact_score);
                  const uint32_t mb = std::max(b.base_impact_score, b.target_impact_score);
                  if (ma != mb) return ma > mb;
                  if (a.rule_id != b.rule_id) return a.rule_id < b.rule_id;
                  if (a.origin_file != b.origin_file) return a.origin_file < b.origin_file;
                  if (a.origin_line != b.origin_line) return a.origin_line < b.origin_line;
                  return a.title < b.title;
              });

    return out;
}

CompareResult compare_traces(const TraceData& base_trace,
                             const AnalysisResult& base_analysis,
                             const TraceData& target_trace,
                             const AnalysisResult& target_analysis) {
    CompareResult res;

    const bool base_events_incomplete =
        (base_analysis.incomplete && !base_analysis.queries_truncated &&
         !base_analysis.http_truncated && !base_analysis.errors_truncated &&
         !base_analysis.redis_truncated)
            ? true
            : (base_trace.header.dropped_events > 0 ||
               (base_trace.header.flags &
                (static_cast<uint8_t>(TraceFlags::Truncated) |
                 static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
               base_analysis.unclosed_frames > 0 || base_analysis.mismatched_ends > 0);
    const bool target_events_incomplete =
        (target_analysis.incomplete && !target_analysis.queries_truncated &&
         !target_analysis.http_truncated && !target_analysis.errors_truncated &&
         !target_analysis.redis_truncated)
            ? true
            : (target_trace.header.dropped_events > 0 ||
               (target_trace.header.flags &
                (static_cast<uint8_t>(TraceFlags::Truncated) |
                 static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
               target_analysis.unclosed_frames > 0 || target_analysis.mismatched_ends > 0);

    res.base_incomplete = base_analysis.incomplete;
    res.target_incomplete = target_analysis.incomplete;
    res.base_queries_truncated = base_analysis.queries_truncated;
    res.target_queries_truncated = target_analysis.queries_truncated;
    res.base_http_truncated = base_analysis.http_truncated;
    res.target_http_truncated = target_analysis.http_truncated;
    res.base_errors_truncated = base_analysis.errors_truncated;
    res.target_errors_truncated = target_analysis.errors_truncated;
    res.base_redis_truncated = base_analysis.redis_truncated;
    res.target_redis_truncated = target_analysis.redis_truncated;
    res.base_has_memory = base_analysis.has_memory;
    res.target_has_memory = target_analysis.has_memory;
    res.memory_comparable = base_analysis.has_memory && target_analysis.has_memory;
    res.base_has_total_net_memory = base_analysis.has_total_net_memory;
    res.target_has_total_net_memory = target_analysis.has_total_net_memory;
    res.total_net_memory_comparable =
        base_analysis.has_total_net_memory && target_analysis.has_total_net_memory;
    res.base_mode = base_trace.header.mode;
    res.target_mode = target_trace.header.mode;
    res.mode_mismatch = (base_trace.header.mode != target_trace.header.mode);

    const uint64_t base_q_errors = count_query_errors(base_trace);
    const uint64_t target_q_errors = count_query_errors(target_trace);

    res.delta_duration_ns = signed_diff(target_trace.header.duration_ns, base_trace.header.duration_ns);
    res.delta_peak_memory_bytes =
        signed_diff(target_trace.header.peak_memory_bytes, base_trace.header.peak_memory_bytes);
    if (res.base_has_total_net_memory) {
        res.base_net_memory_bytes = base_analysis.total_net_memory_bytes;
    }
    if (res.target_has_total_net_memory) {
        res.target_net_memory_bytes = target_analysis.total_net_memory_bytes;
    }
    if (res.total_net_memory_comparable) {
        res.delta_net_memory_bytes =
            signed_diff_i64(res.target_net_memory_bytes, res.base_net_memory_bytes);
    }
    res.delta_total_calls = signed_diff(target_analysis.total_calls, base_analysis.total_calls);
    res.delta_total_queries = signed_diff(target_analysis.query_analysis.total_queries,
                                          base_analysis.query_analysis.total_queries);
    res.delta_total_query_ns = signed_diff(target_analysis.query_analysis.total_query_ns,
                                           base_analysis.query_analysis.total_query_ns);
    res.delta_duplicate_queries = signed_diff(target_analysis.query_analysis.duplicate_queries,
                                              base_analysis.query_analysis.duplicate_queries);
    res.delta_n_plus_one_groups = signed_diff(target_analysis.query_analysis.n_plus_one_groups,
                                              base_analysis.query_analysis.n_plus_one_groups);
    res.delta_query_errors = signed_diff(target_q_errors, base_q_errors);
    res.delta_total_http_requests = signed_diff(target_analysis.http_analysis.total_requests,
                                                base_analysis.http_analysis.total_requests);
    res.delta_total_http_ns = signed_diff(target_analysis.http_analysis.total_http_ns,
                                          base_analysis.http_analysis.total_http_ns);
    res.delta_http_wall_ns = signed_diff(target_analysis.http_analysis.http_wall_ns,
                                         base_analysis.http_analysis.http_wall_ns);
    res.delta_http_errors = signed_diff(target_analysis.http_analysis.error_count,
                                        base_analysis.http_analysis.error_count);
    res.delta_repeated_http_groups = signed_diff(target_analysis.http_analysis.repeated_groups,
                                                 base_analysis.http_analysis.repeated_groups);
    res.base_has_error_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV5);
    res.target_has_error_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV5);
    res.errors_comparable = res.base_has_error_capture && res.target_has_error_capture &&
                            !res.base_errors_truncated && !res.target_errors_truncated;
    if (res.errors_comparable) {
        res.delta_total_errors = signed_diff(target_analysis.error_analysis.total_errors,
                                             base_analysis.error_analysis.total_errors);
        res.delta_uncaught_errors = signed_diff(target_analysis.error_analysis.uncaught_count,
                                                base_analysis.error_analysis.uncaught_count);
        res.delta_warnings = signed_diff(target_analysis.error_analysis.warning_count,
                                         base_analysis.error_analysis.warning_count);
    }
    res.base_has_redis_capture =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV6);
    res.target_has_redis_capture =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV6);
    res.redis_comparable = res.base_has_redis_capture && res.target_has_redis_capture &&
                           !res.base_redis_truncated && !res.target_redis_truncated;
    if (res.redis_comparable) {
        res.delta_total_redis = signed_diff(target_analysis.redis_analysis.total_commands,
                                            base_analysis.redis_analysis.total_commands);
        res.delta_total_redis_ns = signed_diff(target_analysis.redis_analysis.total_redis_ns,
                                               base_analysis.redis_analysis.total_redis_ns);
        res.delta_redis_errors = signed_diff(target_analysis.redis_analysis.error_count,
                                             base_analysis.redis_analysis.error_count);
        res.delta_repeated_redis_groups = signed_diff(target_analysis.redis_analysis.repeated_groups,
                                                      base_analysis.redis_analysis.repeated_groups);
    }

    // 1. Function diff keyed by (name, filename) so per-request symbol IDs and line shifts match cleanly.
    std::unordered_map<std::string, size_t> func_map;
    func_map.reserve(base_analysis.hotspots.size() + target_analysis.hotspots.size());

    auto get_or_create_func = [&](const Symbol* sym) -> FunctionDiffRow& {
        const std::string name = (sym != nullptr) ? sym->name : std::string("<unknown>");
        const std::string file = (sym != nullptr) ? sym->filename : std::string{};
        const std::string key = make_func_key(name, file);
        auto it = func_map.find(key);
        if (it == func_map.end()) {
            const size_t idx = res.functions.size();
            func_map.emplace(key, idx);
            FunctionDiffRow row;
            row.name = name;
            row.filename = file;
            row.line = (sym != nullptr) ? sym->line : 0;
            res.functions.push_back(std::move(row));
            return res.functions.back();
        }
        return res.functions[it->second];
    };

    for (const auto& hs : base_analysis.hotspots) {
        const Symbol* sym = find_sym(base_trace, hs.symbol_id);
        FunctionDiffRow& row = get_or_create_func(sym);
        row.base_calls += hs.call_count;
        row.base_wall_ns += hs.wall_ns;
        row.base_self_ns += hs.observed_self_ns;
        if (res.memory_comparable) {
            row.base_net_memory_bytes = sat_add_i64(row.base_net_memory_bytes, hs.net_memory_bytes);
            row.base_self_memory_bytes =
                sat_add_i64(row.base_self_memory_bytes, hs.self_memory_bytes);
        }
        row.base_incomplete = row.base_incomplete || hs.incomplete;
    }

    for (const auto& hs : target_analysis.hotspots) {
        const Symbol* sym = find_sym(target_trace, hs.symbol_id);
        FunctionDiffRow& row = get_or_create_func(sym);
        if (sym != nullptr && sym->line != 0) {
            row.line = sym->line;
        }
        row.target_calls += hs.call_count;
        row.target_wall_ns += hs.wall_ns;
        row.target_self_ns += hs.observed_self_ns;
        if (res.memory_comparable) {
            row.target_net_memory_bytes =
                sat_add_i64(row.target_net_memory_bytes, hs.net_memory_bytes);
            row.target_self_memory_bytes =
                sat_add_i64(row.target_self_memory_bytes, hs.self_memory_bytes);
        }
        row.target_incomplete = row.target_incomplete || hs.incomplete;
    }

    for (auto& row : res.functions) {
        row.delta_calls = signed_diff(row.target_calls, row.base_calls);
        row.delta_wall_ns = signed_diff(row.target_wall_ns, row.base_wall_ns);
        row.delta_self_ns = signed_diff(row.target_self_ns, row.base_self_ns);
        if (res.memory_comparable) {
            row.has_memory = true;
            row.delta_net_memory_bytes =
                signed_diff_i64(row.target_net_memory_bytes, row.base_net_memory_bytes);
            row.delta_self_memory_bytes =
                signed_diff_i64(row.target_self_memory_bytes, row.base_self_memory_bytes);
        }

        const bool base_fn_inc = base_events_incomplete || row.base_incomplete;
        const bool target_fn_inc = target_events_incomplete || row.target_incomplete;

        if (row.base_calls == 0 && row.target_calls > 0) {
            if (base_fn_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_functions;
            } else {
                row.status = DiffStatus::Added;
                ++res.added_functions;
            }
        } else if (row.target_calls == 0 && row.base_calls > 0) {
            if (target_fn_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_functions;
            } else {
                row.status = DiffStatus::Removed;
                ++res.removed_functions;
            }
        } else if (row.delta_self_ns > 0 ||
                   (row.delta_self_ns == 0 && row.delta_wall_ns > 0) ||
                   (row.delta_self_ns == 0 && row.delta_wall_ns == 0 && row.delta_calls > 0)) {
            if (base_fn_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_functions;
            } else {
                row.status = DiffStatus::Regressed;
                ++res.regressed_functions;
            }
        } else if (row.delta_self_ns < 0 ||
                   (row.delta_self_ns == 0 && row.delta_wall_ns < 0) ||
                   (row.delta_self_ns == 0 && row.delta_wall_ns == 0 && row.delta_calls < 0)) {
            if (target_fn_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_functions;
            } else {
                row.status = DiffStatus::Improved;
                ++res.improved_functions;
            }
        } else {
            row.status = DiffStatus::Unchanged;
        }
    }

    std::sort(res.functions.begin(),
              res.functions.end(),
              [](const FunctionDiffRow& a, const FunctionDiffRow& b) {
                  const uint64_t da = abs_i64(a.delta_self_ns);
                  const uint64_t db = abs_i64(b.delta_self_ns);
                  if (da != db) return da > db;
                  const uint64_t wa = abs_i64(a.delta_wall_ns);
                  const uint64_t wb = abs_i64(b.delta_wall_ns);
                  if (wa != wb) return wa > wb;
                  return a.name < b.name;
              });

    // 2. SQL query group diff: bucket by (fingerprint, origin_file, origin_func), then
    // match exact origin_line first so distinct call sites inside the same function stay separate,
    // and fall back to line-ordered pairing for remaining groups so minor line shifts still match.
    struct QueryBucket {
        std::vector<const QueryGroupSummary*> base;
        std::vector<const QueryGroupSummary*> target;
    };
    std::unordered_map<std::string, QueryBucket> buckets;
    std::vector<std::string> bucket_order;
    const size_t approx_q =
        base_analysis.query_analysis.groups.size() + target_analysis.query_analysis.groups.size();
    buckets.reserve(approx_q);
    bucket_order.reserve(approx_q);

    auto get_bucket = [&](const QueryGroupSummary& g) -> QueryBucket& {
        const std::string key = make_query_key(g.fingerprint, g.origin_file, g.origin_func);
        auto it = buckets.find(key);
        if (it == buckets.end()) {
            bucket_order.push_back(key);
            it = buckets.emplace(key, QueryBucket{}).first;
        }
        return it->second;
    };

    for (const auto& g : base_analysis.query_analysis.groups) {
        get_bucket(g).base.push_back(&g);
    }
    for (const auto& g : target_analysis.query_analysis.groups) {
        get_bucket(g).target.push_back(&g);
    }

    auto emit_query_row = [&](const QueryGroupSummary* b, const QueryGroupSummary* t) {
        QueryDiffRow row;
        const QueryGroupSummary* meta = (t != nullptr) ? t : b;
        row.fingerprint = meta->fingerprint;
        const bool has_pdo = (b != nullptr && b->has_pdo) || (t != nullptr && t->has_pdo);
        const bool has_mysqli = (b != nullptr && b->has_mysqli) || (t != nullptr && t->has_mysqli);
        row.driver = query_group_driver_str(has_pdo, has_mysqli);
        row.origin_file = meta->origin_file;
        row.origin_line = meta->origin_line;
        row.origin_func = meta->origin_func;

        if (b != nullptr) {
            row.base_count = b->count;
            row.base_total_ns = b->total_ns;
            row.base_errors = b->error_count;
            row.base_n_plus_one = b->is_n_plus_one;
        }
        if (t != nullptr) {
            row.target_count = t->count;
            row.target_total_ns = t->total_ns;
            row.target_errors = t->error_count;
            row.target_n_plus_one = t->is_n_plus_one;
        }

        row.delta_count = signed_diff(row.target_count, row.base_count);
        row.delta_total_ns = signed_diff(row.target_total_ns, row.base_total_ns);
        row.delta_errors = signed_diff(row.target_errors, row.base_errors);

        const bool base_sql_inc = res.base_queries_truncated ||
                                  (base_trace.header.version != 0 &&
                                   base_trace.header.version < kTraceFormatVersionV2);
        const bool target_sql_inc = res.target_queries_truncated ||
                                    (target_trace.header.version != 0 &&
                                     target_trace.header.version < kTraceFormatVersionV2);

        row.n_plus_one_fixed = (row.base_n_plus_one && !row.target_n_plus_one && !target_sql_inc);
        row.n_plus_one_new = (!row.base_n_plus_one && row.target_n_plus_one && !base_sql_inc);
        if (row.n_plus_one_fixed) {
            ++res.fixed_n_plus_one;
        }
        if (row.n_plus_one_new) {
            ++res.new_n_plus_one;
        }

        // Prioritize SQL error regressions/fixes above raw timing so fast-failing queries
        // are never misclassified as improved, while guarding against truncated SQL traces.
        if (row.delta_errors > 0) {
            if (base_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Regressed;
            }
        } else if (row.delta_errors < 0) {
            if (target_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Improved;
            }
        } else if (row.base_count == 0 && row.target_count > 0) {
            if (base_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Added;
            }
        } else if (row.target_count == 0 && row.base_count > 0) {
            if (target_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Removed;
            }
        } else if (!row.base_n_plus_one && row.target_n_plus_one) {
            if (base_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Regressed;
            }
        } else if (row.base_n_plus_one && !row.target_n_plus_one) {
            if (target_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Improved;
            }
        } else if (row.delta_count > 0 || (row.delta_count == 0 && row.delta_total_ns > 0)) {
            if (base_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Regressed;
            }
        } else if (row.delta_count < 0 || (row.delta_count == 0 && row.delta_total_ns < 0)) {
            if (target_sql_inc) {
                row.status = DiffStatus::Incomplete;
                ++res.incomplete_queries;
            } else {
                row.status = DiffStatus::Improved;
            }
        } else {
            row.status = DiffStatus::Unchanged;
        }

        res.queries.push_back(std::move(row));
    };

    for (const std::string& key : bucket_order) {
        auto& bucket = buckets[key];
        auto by_line = [](const QueryGroupSummary* a, const QueryGroupSummary* b) {
            return a->origin_line < b->origin_line;
        };
        std::sort(bucket.base.begin(), bucket.base.end(), by_line);
        std::sort(bucket.target.begin(), bucket.target.end(), by_line);

        const size_t full_m = bucket.base.size();
        const size_t full_n = bucket.target.size();

        // When m == n, pair in source-line order (preserves order across blank-line shifts).
        if (full_m == full_n) {
            for (size_t k = 0; k < full_m; ++k) {
                emit_query_row(bucket.base[k], bucket.target[k]);
            }
            continue;
        }

        // Banded exact monotonic alignment using minimum gap count |m - n|:
        // Aligns the smaller sequence S (len s) into the larger sequence L (len l = s + diff)
        // in O(s * (diff + 1)) time and O(diff) DP cost memory + (s + 1) * (diff + 1) choice bytes.
        // Even 512 -> 513 uses only 1,026 bytes and finds the exact global minimum line-distance alignment.
        const bool swapped = (full_m > full_n);
        const auto& small_vec = swapped ? bucket.target : bucket.base;
        const auto& large_vec = swapped ? bucket.base : bucket.target;
        const size_t s_len = small_vec.size();
        const size_t l_len = large_vec.size();
        const size_t diff = l_len - s_len;

        auto emit_oriented = [&](const QueryGroupSummary* small_item,
                                 const QueryGroupSummary* large_item) {
            if (swapped) {
                emit_query_row(large_item, small_item);
            } else {
                emit_query_row(small_item, large_item);
            }
        };

        if (s_len == 0) {
            for (const auto* item : large_vec) {
                emit_oriented(nullptr, item);
            }
            continue;
        }

        // (s + 1) * (l - s + 1) is largest when s is closest to l / 2.
        constexpr size_t limit = Runtime::kMaxQueriesPerRequest;
        constexpr size_t kMaxChoiceBytes = (limit / 2 + 1) * (limit - limit / 2 + 1);
        const size_t cols = diff + 1;
        if ((s_len + 1) <= kMaxChoiceBytes / cols) {
            constexpr uint64_t kInf = std::numeric_limits<uint64_t>::max() / 4;
            std::vector<uint64_t> prev_dp(cols, 0);
            std::vector<uint64_t> curr_dp(cols, kInf);
            // choice[i * cols + k]: 0 = match small[i-1] with large[i+k-1], 1 = skip large[i+k-1]
            std::vector<uint8_t> choice((s_len + 1) * cols, 0);

            for (size_t k = 1; k <= diff; ++k) {
                choice[k] = 1;
            }

            for (size_t i = 1; i <= s_len; ++i) {
                const uint32_t sl = small_vec[i - 1]->origin_line;
                for (size_t k = 0; k <= diff; ++k) {
                    const uint32_t ll = large_vec[i + k - 1]->origin_line;
                    const uint64_t dist = (sl >= ll) ? static_cast<uint64_t>(sl - ll)
                                                     : static_cast<uint64_t>(ll - sl);
                    uint64_t best = prev_dp[k] + dist;
                    uint8_t ch = 0;
                    if (k > 0 && curr_dp[k - 1] < best) {
                        best = curr_dp[k - 1];
                        ch = 1;
                    }
                    curr_dp[k] = best;
                    choice[i * cols + k] = ch;
                }
                prev_dp.swap(curr_dp);
                std::fill(curr_dp.begin(), curr_dp.end(), kInf);
            }

            std::vector<std::pair<const QueryGroupSummary*, const QueryGroupSummary*>> aligned;
            aligned.reserve(l_len);
            size_t i = s_len;
            size_t k = diff;
            while (i > 0 || k > 0) {
                if (choice[i * cols + k] == 1 && k > 0) {
                    aligned.emplace_back(nullptr, large_vec[i + k - 1]);
                    --k;
                } else {
                    aligned.emplace_back(small_vec[i - 1], large_vec[i + k - 1]);
                    --i;
                }
            }
            std::reverse(aligned.begin(), aligned.end());
            for (const auto& [si, li] : aligned) {
                emit_oriented(si, li);
            }
        } else {
            // Bound the choice table for inputs beyond the runtime query limit.
            for (size_t k = 0; k < s_len; ++k) {
                emit_oriented(small_vec[k], large_vec[k]);
            }
            for (size_t k = s_len; k < l_len; ++k) {
                emit_oriented(nullptr, large_vec[k]);
            }
        }
    }

    std::sort(res.queries.begin(),
              res.queries.end(),
              [](const QueryDiffRow& a, const QueryDiffRow& b) {
                  const bool a_err_chg = (a.delta_errors != 0);
                  const bool b_err_chg = (b.delta_errors != 0);
                  if (a_err_chg != b_err_chg) return a_err_chg;
                  const bool a_n1_chg = (a.n_plus_one_fixed || a.n_plus_one_new);
                  const bool b_n1_chg = (b.n_plus_one_fixed || b.n_plus_one_new);
                  if (a_n1_chg != b_n1_chg) return a_n1_chg;
                  const uint64_t ta = abs_i64(a.delta_total_ns);
                  const uint64_t tb = abs_i64(b.delta_total_ns);
                  if (ta != tb) return ta > tb;
                  const uint64_t ca = abs_i64(a.delta_count);
                  const uint64_t cb = abs_i64(b.delta_count);
                  if (ca != cb) return ca > cb;
                  return a.fingerprint < b.fingerprint;
              });

    // 3. Outbound HTTP diff bucketed by (method, host, endpoint, origin_file, origin_func)
    // with line-ordered call-site matching and HTTP truncation / v1-v2 compatibility awareness.
    const bool base_has_http_cap =
        (base_trace.header.version == 0 || base_trace.header.version >= kTraceFormatVersionV3);
    const bool target_has_http_cap =
        (target_trace.header.version == 0 || target_trace.header.version >= kTraceFormatVersionV3);
    const bool http_truncated_either = res.base_http_truncated || res.target_http_truncated ||
                                       !base_has_http_cap || !target_has_http_cap;
    auto make_http_bucket_key = [](const HttpGroupSummary& g) -> std::string {
        std::string k;
        k.reserve(g.method.size() + g.host.size() + g.endpoint.size() + g.origin_file.size() +
                  g.origin_func.size() + 6);
        k.append(g.method);
        k.push_back('\x1F');
        k.append(g.host);
        k.push_back('\x1F');
        k.append(g.endpoint);
        k.push_back('\x1F');
        k.append(g.origin_file);
        k.push_back('\x1F');
        k.append(g.origin_func);
        return k;
    };

    struct HttpBucket {
        std::vector<const HttpGroupSummary*> base;
        std::vector<const HttpGroupSummary*> target;
    };
    std::unordered_map<std::string, HttpBucket> http_buckets;
    http_buckets.reserve(base_analysis.http_analysis.groups.size() +
                         target_analysis.http_analysis.groups.size());

    for (const auto& g : base_analysis.http_analysis.groups) {
        http_buckets[make_http_bucket_key(g)].base.push_back(&g);
    }
    for (const auto& g : target_analysis.http_analysis.groups) {
        http_buckets[make_http_bucket_key(g)].target.push_back(&g);
    }

    auto emit_http_pair = [&](const HttpGroupSummary* bg, const HttpGroupSummary* tg) {
        const HttpGroupSummary* ref = (tg != nullptr) ? tg : bg;
        if (ref == nullptr) {
            return;
        }
        HttpDiffRow row;
        row.method = ref->method;
        row.host = ref->host;
        row.endpoint = ref->endpoint;
        row.origin_file = ref->origin_file;
        row.origin_line = (tg != nullptr && tg->origin_line != 0)
                              ? tg->origin_line
                              : (bg != nullptr ? bg->origin_line : 0);
        row.origin_func = ref->origin_func;
        if (bg != nullptr) {
            row.base_count = bg->count;
            row.base_total_ns = bg->total_ns;
            row.base_errors = bg->error_count;
            row.base_repeated = bg->is_repeated;
        }
        if (tg != nullptr) {
            row.target_count = tg->count;
            row.target_total_ns = tg->total_ns;
            row.target_errors = tg->error_count;
            row.target_repeated = tg->is_repeated;
        }
        row.delta_count = signed_diff(row.target_count, row.base_count);
        row.delta_total_ns = signed_diff(row.target_total_ns, row.base_total_ns);
        row.delta_errors = signed_diff(row.target_errors, row.base_errors);

        if (http_truncated_either) {
            row.status = DiffStatus::Incomplete;
            ++res.incomplete_http;
        } else {
            row.repeated_fixed = row.base_repeated && !row.target_repeated;
            row.repeated_new = !row.base_repeated && row.target_repeated;
            if (row.repeated_fixed) {
                ++res.fixed_repeated_http;
            }
            if (row.repeated_new) {
                ++res.new_repeated_http;
            }
            constexpr int64_t kHttpNoiseThresholdNs = 500'000LL;  // 0.5 ms
            if (row.base_count == 0 && row.target_count > 0) {
                row.status = DiffStatus::Added;
            } else if (row.base_count > 0 && row.target_count == 0) {
                row.status = DiffStatus::Removed;
            } else if (row.delta_errors > 0 || row.repeated_new) {
                row.status = DiffStatus::Regressed;
            } else if (row.delta_errors < 0 || row.repeated_fixed) {
                row.status = DiffStatus::Improved;
            } else if (row.delta_count > 0 ||
                       (row.delta_count == 0 && row.delta_total_ns > kHttpNoiseThresholdNs)) {
                row.status = DiffStatus::Regressed;
            } else if (row.delta_count < 0 ||
                       (row.delta_count == 0 && row.delta_total_ns < -kHttpNoiseThresholdNs)) {
                row.status = DiffStatus::Improved;
            } else {
                row.status = DiffStatus::Unchanged;
            }
        }
        res.http_requests.push_back(std::move(row));
    };

    for (auto& [bkey, bucket] : http_buckets) {
        (void)bkey;
        auto by_line = [](const HttpGroupSummary* a, const HttpGroupSummary* b) {
            return a->origin_line < b->origin_line;
        };
        std::sort(bucket.base.begin(), bucket.base.end(), by_line);
        std::sort(bucket.target.begin(), bucket.target.end(), by_line);

        const size_t full_m = bucket.base.size();
        const size_t full_n = bucket.target.size();

        if (full_m == full_n) {
            for (size_t k = 0; k < full_m; ++k) {
                emit_http_pair(bucket.base[k], bucket.target[k]);
            }
            continue;
        }

        const bool swapped = (full_m > full_n);
        const auto& small_vec = swapped ? bucket.target : bucket.base;
        const auto& large_vec = swapped ? bucket.base : bucket.target;
        const size_t s_len = small_vec.size();
        const size_t l_len = large_vec.size();
        const size_t diff = l_len - s_len;

        auto emit_oriented = [&](const HttpGroupSummary* small_item,
                                 const HttpGroupSummary* large_item) {
            if (swapped) {
                emit_http_pair(large_item, small_item);
            } else {
                emit_http_pair(small_item, large_item);
            }
        };

        if (s_len == 0) {
            for (const auto* item : large_vec) {
                emit_oriented(nullptr, item);
            }
            continue;
        }

        constexpr size_t limit = Runtime::kMaxHttpRequestsPerRequest;
        constexpr size_t kMaxChoiceBytes = (limit / 2 + 1) * (limit - limit / 2 + 1);
        const size_t cols = diff + 1;
        if ((s_len + 1) <= kMaxChoiceBytes / cols) {
            constexpr uint64_t kInf = std::numeric_limits<uint64_t>::max() / 4;
            std::vector<uint64_t> prev_dp(cols, 0);
            std::vector<uint64_t> curr_dp(cols, kInf);
            std::vector<uint8_t> choice((s_len + 1) * cols, 0);

            for (size_t k = 1; k <= diff; ++k) {
                choice[k] = 1;
            }

            for (size_t i = 1; i <= s_len; ++i) {
                const uint32_t sl = small_vec[i - 1]->origin_line;
                for (size_t k = 0; k <= diff; ++k) {
                    const uint32_t ll = large_vec[i + k - 1]->origin_line;
                    const uint64_t dist = (sl >= ll) ? static_cast<uint64_t>(sl - ll)
                                                     : static_cast<uint64_t>(ll - sl);
                    uint64_t best = prev_dp[k] + dist;
                    uint8_t ch = 0;
                    if (k > 0 && curr_dp[k - 1] < best) {
                        best = curr_dp[k - 1];
                        ch = 1;
                    }
                    curr_dp[k] = best;
                    choice[i * cols + k] = ch;
                }
                prev_dp.swap(curr_dp);
                std::fill(curr_dp.begin(), curr_dp.end(), kInf);
            }

            std::vector<std::pair<const HttpGroupSummary*, const HttpGroupSummary*>> aligned;
            aligned.reserve(l_len);
            size_t i = s_len;
            size_t k = diff;
            while (i > 0 || k > 0) {
                if (choice[i * cols + k] == 1 && k > 0) {
                    aligned.emplace_back(nullptr, large_vec[i + k - 1]);
                    --k;
                } else {
                    aligned.emplace_back(small_vec[i - 1], large_vec[i + k - 1]);
                    --i;
                }
            }
            std::reverse(aligned.begin(), aligned.end());
            for (const auto& [si, li] : aligned) {
                emit_oriented(si, li);
            }
        } else {
            for (size_t k = 0; k < s_len; ++k) {
                emit_oriented(small_vec[k], large_vec[k]);
            }
            for (size_t k = s_len; k < l_len; ++k) {
                emit_oriented(nullptr, large_vec[k]);
            }
        }
    }

    std::sort(res.http_requests.begin(),
              res.http_requests.end(),
              [](const HttpDiffRow& a, const HttpDiffRow& b) {
                  const bool a_err = (a.delta_errors != 0);
                  const bool b_err = (b.delta_errors != 0);
                  if (a_err != b_err) return a_err;
                  const bool a_rep = (a.repeated_fixed || a.repeated_new);
                  const bool b_rep = (b.repeated_fixed || b.repeated_new);
                  if (a_rep != b_rep) return a_rep;
                  const uint64_t ta = abs_i64(a.delta_total_ns);
                  const uint64_t tb = abs_i64(b.delta_total_ns);
                  if (ta != tb) return ta > tb;
                  if (a.host != b.host) return a.host < b.host;
                  return a.endpoint < b.endpoint;
              });

    // 3b. Error & exception diff aligned by (kind, type_name, eff_file, normalized origin_func)
    // using order-preserving banded DP over line numbers so distinct call sites in the same
    // function are preserved while line shifts remain resilient.
    {
        const bool err_unreliable = !res.errors_comparable;

        struct ErrBucket {
            std::vector<const ErrorGroup*> base;
            std::vector<const ErrorGroup*> target;
        };
        std::unordered_map<std::string, ErrBucket> err_buckets;
        err_buckets.reserve(base_analysis.error_analysis.groups.size() +
                            target_analysis.error_analysis.groups.size());

        auto eff_file_of = [](const ErrorGroup& g) -> const std::string& {
            return !g.origin_file.empty() ? g.origin_file : g.file;
        };
        auto eff_line_of = [](const ErrorGroup& g) -> uint32_t {
            return !g.origin_file.empty() ? g.origin_line : g.line;
        };
        auto make_err_bucket_key = [&](const ErrorGroup& g) -> std::string {
            const std::string& eff_file = eff_file_of(g);
            const std::string norm_func = normalize_closure_name(g.origin_func);
            std::string key;
            key.reserve(2 + g.type_name.size() + eff_file.size() + norm_func.size() + 3);
            key.push_back(static_cast<char>('0' + static_cast<uint8_t>(g.kind)));
            key.push_back('\0');
            key.append(g.type_name);
            key.push_back('\0');
            key.append(eff_file);
            key.push_back('\0');
            key.append(norm_func);
            return key;
        };

        for (const auto& g : base_analysis.error_analysis.groups) {
            err_buckets[make_err_bucket_key(g)].base.push_back(&g);
        }
        for (const auto& g : target_analysis.error_analysis.groups) {
            err_buckets[make_err_bucket_key(g)].target.push_back(&g);
        }

        auto emit_err_pair = [&](const ErrorGroup* b, const ErrorGroup* t) {
            const ErrorGroup* ref = t ? t : b;
            ErrorDiffRow r;
            r.kind = error_kind_str(ref->kind);
            r.type_name = ref->type_name;
            r.severity = error_severity_str(ref->severity);
            r.origin_file = eff_file_of(*ref);
            r.origin_line = eff_line_of(*ref);
            r.origin_func = ref->origin_func;
            if (b) {
                r.base_count = b->count;
                r.base_uncaught = b->uncaught_count;
                r.base_suppressed = b->suppressed_count;
                r.base_repeated = b->is_repeated;
            }
            if (t) {
                r.target_count = t->count;
                r.target_uncaught = t->uncaught_count;
                r.target_suppressed = t->suppressed_count;
                r.target_repeated = t->is_repeated;
            }
            r.base_active = (r.base_count > r.base_suppressed) ? (r.base_count - r.base_suppressed) : 0;
            r.target_active =
                (r.target_count > r.target_suppressed) ? (r.target_count - r.target_suppressed) : 0;
            r.delta_active = signed_diff(r.target_active, r.base_active);
            r.delta_count = signed_diff(r.target_count, r.base_count);
            r.delta_uncaught = signed_diff(r.target_uncaught, r.base_uncaught);
            if (err_unreliable) {
                r.status = DiffStatus::Incomplete;
                ++res.incomplete_errors;
            } else if (r.base_count == 0 && r.target_count > 0) {
                r.status = DiffStatus::Added;
                ++res.new_errors;
            } else if (r.base_count > 0 && r.target_count == 0) {
                r.status = DiffStatus::Removed;
                ++res.fixed_errors;
            } else if (r.delta_uncaught > 0 || (!r.base_repeated && r.target_repeated) ||
                       r.delta_active > 0 || (r.delta_active == 0 && r.delta_count > 0)) {
                r.status = DiffStatus::Regressed;
            } else if (r.delta_uncaught < 0 || (r.base_repeated && !r.target_repeated) ||
                       r.delta_active < 0 || (r.delta_active == 0 && r.delta_count < 0)) {
                r.status = DiffStatus::Improved;
            } else {
                r.status = DiffStatus::Unchanged;
            }
            res.errors.push_back(std::move(r));
        };

        for (auto& [bkey, bucket] : err_buckets) {
            (void)bkey;
            auto by_line = [&](const ErrorGroup* a, const ErrorGroup* b) {
                return eff_line_of(*a) < eff_line_of(*b);
            };
            std::sort(bucket.base.begin(), bucket.base.end(), by_line);
            std::sort(bucket.target.begin(), bucket.target.end(), by_line);

            const size_t full_m = bucket.base.size();
            const size_t full_n = bucket.target.size();
            if (full_m == full_n) {
                for (size_t k = 0; k < full_m; ++k) {
                    emit_err_pair(bucket.base[k], bucket.target[k]);
                }
                continue;
            }

            const bool swapped = (full_m > full_n);
            const auto& small_vec = swapped ? bucket.target : bucket.base;
            const auto& large_vec = swapped ? bucket.base : bucket.target;
            const size_t s_len = small_vec.size();
            const size_t l_len = large_vec.size();
            const size_t diff = l_len - s_len;

            auto emit_oriented = [&](const ErrorGroup* small_item,
                                     const ErrorGroup* large_item) {
                if (swapped) {
                    emit_err_pair(large_item, small_item);
                } else {
                    emit_err_pair(small_item, large_item);
                }
            };

            if (s_len == 0) {
                for (const auto* item : large_vec) {
                    emit_oriented(nullptr, item);
                }
                continue;
            }

            constexpr size_t limit = Runtime::kMaxErrorsPerRequest;
            constexpr size_t kMaxChoiceBytes = (limit / 2 + 1) * (limit - limit / 2 + 1);
            const size_t cols = diff + 1;
            if ((s_len + 1) <= kMaxChoiceBytes / cols) {
                constexpr uint64_t kInf = std::numeric_limits<uint64_t>::max() / 4;
                std::vector<uint64_t> prev_dp(cols, 0);
                std::vector<uint64_t> curr_dp(cols, kInf);
                std::vector<uint8_t> choice((s_len + 1) * cols, 0);
                for (size_t k = 1; k <= diff; ++k) {
                    choice[k] = 1;
                }
                for (size_t i = 1; i <= s_len; ++i) {
                    const uint32_t sl = eff_line_of(*small_vec[i - 1]);
                    for (size_t k = 0; k <= diff; ++k) {
                        const uint32_t ll = eff_line_of(*large_vec[i + k - 1]);
                        const uint64_t dist = (sl >= ll) ? static_cast<uint64_t>(sl - ll)
                                                         : static_cast<uint64_t>(ll - sl);
                        uint64_t best = prev_dp[k] + dist;
                        uint8_t ch = 0;
                        if (k > 0 && curr_dp[k - 1] < best) {
                            best = curr_dp[k - 1];
                            ch = 1;
                        }
                        curr_dp[k] = best;
                        choice[i * cols + k] = ch;
                    }
                    prev_dp.swap(curr_dp);
                    std::fill(curr_dp.begin(), curr_dp.end(), kInf);
                }
                std::vector<std::pair<const ErrorGroup*, const ErrorGroup*>> aligned;
                aligned.reserve(l_len);
                size_t i = s_len;
                size_t k = diff;
                while (i > 0 || k > 0) {
                    if (choice[i * cols + k] == 1 && k > 0) {
                        aligned.emplace_back(nullptr, large_vec[i + k - 1]);
                        --k;
                    } else {
                        aligned.emplace_back(small_vec[i - 1], large_vec[i + k - 1]);
                        --i;
                    }
                }
                std::reverse(aligned.begin(), aligned.end());
                for (const auto& [si, li] : aligned) {
                    emit_oriented(si, li);
                }
            } else {
                for (size_t k = 0; k < s_len; ++k) {
                    emit_oriented(small_vec[k], large_vec[k]);
                }
                for (size_t k = s_len; k < l_len; ++k) {
                    emit_oriented(nullptr, large_vec[k]);
                }
            }
        }

        std::sort(res.errors.begin(),
                  res.errors.end(),
                  [](const ErrorDiffRow& a, const ErrorDiffRow& b) {
                      if (abs_i64(a.delta_uncaught) != abs_i64(b.delta_uncaught)) {
                          return abs_i64(a.delta_uncaught) > abs_i64(b.delta_uncaught);
                      }
                      if (abs_i64(a.delta_active) != abs_i64(b.delta_active)) {
                          return abs_i64(a.delta_active) > abs_i64(b.delta_active);
                      }
                      if (abs_i64(a.delta_count) != abs_i64(b.delta_count)) {
                          return abs_i64(a.delta_count) > abs_i64(b.delta_count);
                      }
                      if (a.type_name != b.type_name) return a.type_name < b.type_name;
                      if (a.origin_file != b.origin_file) return a.origin_file < b.origin_file;
                      return a.origin_line < b.origin_line;
                  });
    }

    // 3c. Redis diff aligned by (command, key_pattern, origin_file, normalized origin_func)
    // using order-preserving banded DP over line numbers.
    {
        const bool redis_unreliable = !res.redis_comparable;

        struct RedisBucket {
            std::vector<const RedisGroup*> base;
            std::vector<const RedisGroup*> target;
        };
        std::unordered_map<std::string, RedisBucket> redis_buckets;
        redis_buckets.reserve(base_analysis.redis_analysis.groups.size() +
                              target_analysis.redis_analysis.groups.size());

        auto make_redis_bucket_key = [](const RedisGroup& g) -> std::string {
            const std::string norm_func = normalize_closure_name(g.origin_func);
            std::string key;
            key.reserve(g.command.size() + g.key_pattern.size() + g.origin_file.size() +
                        norm_func.size() + 3);
            key.append(g.command);
            key.push_back('\0');
            key.append(g.key_pattern);
            key.push_back('\0');
            key.append(g.origin_file);
            key.push_back('\0');
            key.append(norm_func);
            return key;
        };

        for (const auto& g : base_analysis.redis_analysis.groups) {
            redis_buckets[make_redis_bucket_key(g)].base.push_back(&g);
        }
        for (const auto& g : target_analysis.redis_analysis.groups) {
            redis_buckets[make_redis_bucket_key(g)].target.push_back(&g);
        }

        auto emit_redis_pair = [&](const RedisGroup* b, const RedisGroup* t) {
            const RedisGroup* ref = t ? t : b;
            RedisDiffRow r;
            r.command = ref->command;
            r.key_pattern = ref->key_pattern;
            r.host = ref->host;
            r.origin_file = ref->origin_file;
            r.origin_line = ref->origin_line;
            r.origin_func = ref->origin_func;
            if (b) {
                r.base_count = b->count;
                r.base_total_ns = b->total_ns;
                r.base_errors = b->error_count;
                r.base_hits = b->hit_count;
                r.base_misses = b->miss_count;
                r.base_repeated = b->is_repeated;
            }
            if (t) {
                r.target_count = t->count;
                r.target_total_ns = t->total_ns;
                r.target_errors = t->error_count;
                r.target_hits = t->hit_count;
                r.target_misses = t->miss_count;
                r.target_repeated = t->is_repeated;
            }
            r.delta_count = signed_diff(r.target_count, r.base_count);
            r.delta_total_ns = signed_diff(r.target_total_ns, r.base_total_ns);
            r.delta_errors = signed_diff(r.target_errors, r.base_errors);
            if (redis_unreliable) {
                r.status = DiffStatus::Incomplete;
                ++res.incomplete_redis;
            } else {
                r.repeated_fixed = (r.base_repeated && !r.target_repeated);
                r.repeated_new = (!r.base_repeated && r.target_repeated);
                if (r.repeated_fixed) ++res.fixed_repeated_redis;
                if (r.repeated_new) ++res.new_repeated_redis;
                constexpr int64_t kRedisNoiseThresholdNs = 250'000LL;  // 0.25 ms
                if (r.base_count == 0 && r.target_count > 0) {
                    r.status = DiffStatus::Added;
                } else if (r.base_count > 0 && r.target_count == 0) {
                    r.status = DiffStatus::Removed;
                } else if (r.delta_errors > 0 || r.repeated_new) {
                    r.status = DiffStatus::Regressed;
                } else if (r.delta_errors < 0 || r.repeated_fixed) {
                    r.status = DiffStatus::Improved;
                } else if (r.delta_count > 0 ||
                           (r.delta_count == 0 && r.delta_total_ns > kRedisNoiseThresholdNs)) {
                    r.status = DiffStatus::Regressed;
                } else if (r.delta_count < 0 ||
                           (r.delta_count == 0 && r.delta_total_ns < -kRedisNoiseThresholdNs)) {
                    r.status = DiffStatus::Improved;
                } else {
                    r.status = DiffStatus::Unchanged;
                }
            }
            res.redis_commands.push_back(std::move(r));
        };

        for (auto& [bkey, bucket] : redis_buckets) {
            (void)bkey;
            auto by_line = [](const RedisGroup* a, const RedisGroup* b) {
                return a->origin_line < b->origin_line;
            };
            std::sort(bucket.base.begin(), bucket.base.end(), by_line);
            std::sort(bucket.target.begin(), bucket.target.end(), by_line);

            const size_t full_m = bucket.base.size();
            const size_t full_n = bucket.target.size();
            if (full_m == full_n) {
                for (size_t k = 0; k < full_m; ++k) {
                    emit_redis_pair(bucket.base[k], bucket.target[k]);
                }
                continue;
            }

            const bool swapped = (full_m > full_n);
            const auto& small_vec = swapped ? bucket.target : bucket.base;
            const auto& large_vec = swapped ? bucket.base : bucket.target;
            const size_t s_len = small_vec.size();
            const size_t l_len = large_vec.size();
            const size_t diff = l_len - s_len;

            auto emit_oriented = [&](const RedisGroup* si, const RedisGroup* li) {
                if (swapped) emit_redis_pair(li, si);
                else emit_redis_pair(si, li);
            };
            if (s_len == 0) {
                for (const auto* item : large_vec) emit_oriented(nullptr, item);
                continue;
            }

            constexpr size_t limit = Runtime::kMaxRedisCommandsPerRequest;
            constexpr size_t kMaxChoiceBytes = (limit / 2 + 1) * (limit - limit / 2 + 1);
            const size_t cols = diff + 1;
            if ((s_len + 1) <= kMaxChoiceBytes / cols) {
                constexpr uint64_t kInf = std::numeric_limits<uint64_t>::max() / 4;
                std::vector<uint64_t> prev_dp(cols, 0);
                std::vector<uint64_t> curr_dp(cols, kInf);
                std::vector<uint8_t> choice((s_len + 1) * cols, 0);
                for (size_t k = 1; k <= diff; ++k) choice[k] = 1;
                for (size_t i = 1; i <= s_len; ++i) {
                    const uint32_t sl = small_vec[i - 1]->origin_line;
                    for (size_t k = 0; k <= diff; ++k) {
                        const uint32_t ll = large_vec[i + k - 1]->origin_line;
                        const uint64_t dist = (sl >= ll) ? static_cast<uint64_t>(sl - ll)
                                                         : static_cast<uint64_t>(ll - sl);
                        uint64_t best = prev_dp[k] + dist;
                        uint8_t ch = 0;
                        if (k > 0 && curr_dp[k - 1] < best) {
                            best = curr_dp[k - 1];
                            ch = 1;
                        }
                        curr_dp[k] = best;
                        choice[i * cols + k] = ch;
                    }
                    prev_dp.swap(curr_dp);
                    std::fill(curr_dp.begin(), curr_dp.end(), kInf);
                }
                std::vector<std::pair<const RedisGroup*, const RedisGroup*>> aligned;
                aligned.reserve(l_len);
                size_t i = s_len;
                size_t k = diff;
                while (i > 0 || k > 0) {
                    if (choice[i * cols + k] == 1 && k > 0) {
                        aligned.emplace_back(nullptr, large_vec[i + k - 1]);
                        --k;
                    } else {
                        aligned.emplace_back(small_vec[i - 1], large_vec[i + k - 1]);
                        --i;
                    }
                }
                std::reverse(aligned.begin(), aligned.end());
                for (const auto& [si, li] : aligned) emit_oriented(si, li);
            } else {
                for (size_t k = 0; k < s_len; ++k) emit_oriented(small_vec[k], large_vec[k]);
                for (size_t k = s_len; k < l_len; ++k) emit_oriented(nullptr, large_vec[k]);
            }
        }

        std::sort(res.redis_commands.begin(),
                  res.redis_commands.end(),
                  [](const RedisDiffRow& a, const RedisDiffRow& b) {
                      if ((a.delta_errors != 0) != (b.delta_errors != 0)) {
                          return a.delta_errors != 0;
                      }
                      if ((a.repeated_fixed || a.repeated_new) !=
                          (b.repeated_fixed || b.repeated_new)) {
                          return a.repeated_fixed || a.repeated_new;
                      }
                      if (abs_i64(a.delta_total_ns) != abs_i64(b.delta_total_ns)) {
                          return abs_i64(a.delta_total_ns) > abs_i64(b.delta_total_ns);
                      }
                      if (a.command != b.command) return a.command < b.command;
                      return a.key_pattern < b.key_pattern;
                  });
    }

    // 4. Compare automated insights across base and target traces (reusing AnalysisResult).
    // Lift display-only top-N hotspot caps so an unchanged hotspot falling from rank 5 to 6
    // is never falsely reported as fixed or new.
    DiagnosisConfig cmp_diag_cfg{};
    cmp_diag_cfg.max_php_hotspots = std::numeric_limits<size_t>::max();
    cmp_diag_cfg.max_mem_hotspots = std::numeric_limits<size_t>::max();
    const DiagnosisResult base_diag = diagnose_trace(base_trace, base_analysis, cmp_diag_cfg);
    const DiagnosisResult target_diag = diagnose_trace(target_trace, target_analysis, cmp_diag_cfg);
    res.insights = compare_diagnoses(
        base_trace, base_analysis, base_diag, target_trace, target_analysis, target_diag);

    return res;
}

}  // namespace inspector
