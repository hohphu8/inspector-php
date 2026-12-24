#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

enum class DiffStatus : uint8_t {
    Unchanged  = 0,
    Improved   = 1,
    Regressed  = 2,
    Added      = 3,
    Removed    = 4,
    Incomplete = 5,
};

struct FunctionDiffRow {
    std::string name;
    std::string filename;
    uint32_t line = 0;

    uint64_t base_calls = 0;
    uint64_t target_calls = 0;
    int64_t delta_calls = 0;

    uint64_t base_wall_ns = 0;
    uint64_t target_wall_ns = 0;
    int64_t delta_wall_ns = 0;

    uint64_t base_self_ns = 0;
    uint64_t target_self_ns = 0;
    int64_t delta_self_ns = 0;

    bool has_memory = false;
    int64_t base_net_memory_bytes = 0;
    int64_t target_net_memory_bytes = 0;
    int64_t delta_net_memory_bytes = 0;
    int64_t base_self_memory_bytes = 0;
    int64_t target_self_memory_bytes = 0;
    int64_t delta_self_memory_bytes = 0;

    bool base_incomplete = false;
    bool target_incomplete = false;
    DiffStatus status = DiffStatus::Unchanged;
};

struct QueryDiffRow {
    std::string fingerprint;
    std::string driver;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;

    uint64_t base_count = 0;
    uint64_t target_count = 0;
    int64_t delta_count = 0;

    uint64_t base_total_ns = 0;
    uint64_t target_total_ns = 0;
    int64_t delta_total_ns = 0;

    uint64_t base_errors = 0;
    uint64_t target_errors = 0;
    int64_t delta_errors = 0;
    bool base_n_plus_one = false;
    bool target_n_plus_one = false;
    bool n_plus_one_fixed = false;
    bool n_plus_one_new = false;
    DiffStatus status = DiffStatus::Unchanged;
};

struct HttpDiffRow {
    std::string method;
    std::string host;
    std::string endpoint;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;

    uint64_t base_count = 0;
    uint64_t target_count = 0;
    int64_t delta_count = 0;

    uint64_t base_total_ns = 0;
    uint64_t target_total_ns = 0;
    int64_t delta_total_ns = 0;

    uint64_t base_errors = 0;
    uint64_t target_errors = 0;
    int64_t delta_errors = 0;

    bool base_repeated = false;
    bool target_repeated = false;
    bool repeated_fixed = false;
    bool repeated_new = false;
    DiffStatus status = DiffStatus::Unchanged;
};

struct CompareResult {
    bool base_incomplete = false;
    bool target_incomplete = false;
    bool base_queries_truncated = false;
    bool target_queries_truncated = false;
    bool base_http_truncated = false;
    bool target_http_truncated = false;
    bool base_has_memory = false;
    bool target_has_memory = false;
    bool memory_comparable = false;
    bool base_has_total_net_memory = false;
    bool target_has_total_net_memory = false;
    bool total_net_memory_comparable = false;
    bool mode_mismatch = false;
    uint8_t base_mode = 0;
    uint8_t target_mode = 0;

    int64_t delta_duration_ns = 0;
    int64_t delta_peak_memory_bytes = 0;
    int64_t base_net_memory_bytes = 0;
    int64_t target_net_memory_bytes = 0;
    int64_t delta_net_memory_bytes = 0;
    int64_t delta_total_calls = 0;
    int64_t delta_total_queries = 0;
    int64_t delta_total_query_ns = 0;
    int64_t delta_duplicate_queries = 0;
    int64_t delta_n_plus_one_groups = 0;
    int64_t delta_query_errors = 0;
    int64_t delta_total_http_requests = 0;
    int64_t delta_total_http_ns = 0;
    int64_t delta_http_wall_ns = 0;
    int64_t delta_http_errors = 0;
    int64_t delta_repeated_http_groups = 0;

    uint32_t regressed_functions = 0;
    uint32_t improved_functions = 0;
    uint32_t added_functions = 0;
    uint32_t removed_functions = 0;
    uint32_t incomplete_functions = 0;

    uint32_t fixed_n_plus_one = 0;
    uint32_t new_n_plus_one = 0;
    uint32_t incomplete_queries = 0;

    uint32_t fixed_repeated_http = 0;
    uint32_t new_repeated_http = 0;
    uint32_t incomplete_http = 0;

    std::vector<FunctionDiffRow> functions;
    std::vector<QueryDiffRow> queries;
    std::vector<HttpDiffRow> http_requests;
};

[[nodiscard]] const char* diff_status_str(DiffStatus status) noexcept;

[[nodiscard]] CompareResult compare_traces(const TraceData& base_trace,
                                           const AnalysisResult& base_analysis,
                                           const TraceData& target_trace,
                                           const AnalysisResult& target_analysis);

}  // namespace inspector
