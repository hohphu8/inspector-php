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

CompareResult compare_traces(const TraceData& base_trace,
                             const AnalysisResult& base_analysis,
                             const TraceData& target_trace,
                             const AnalysisResult& target_analysis) {
    CompareResult res;

    const bool base_events_incomplete =
        (base_analysis.incomplete && !base_analysis.queries_truncated && !base_analysis.http_truncated)
            ? true
            : (base_trace.header.dropped_events > 0 ||
               (base_trace.header.flags &
                (static_cast<uint8_t>(TraceFlags::Truncated) |
                 static_cast<uint8_t>(TraceFlags::Incomplete))) != 0 ||
               base_analysis.unclosed_frames > 0 || base_analysis.mismatched_ends > 0);
    const bool target_events_incomplete =
        (target_analysis.incomplete && !target_analysis.queries_truncated &&
         !target_analysis.http_truncated)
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

        const bool base_sql_inc = res.base_queries_truncated;
        const bool target_sql_inc = res.target_queries_truncated;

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
    // with line-ordered call-site matching and HTTP truncation awareness.
    const bool http_truncated_either = res.base_http_truncated || res.target_http_truncated;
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

    return res;
}

}  // namespace inspector
