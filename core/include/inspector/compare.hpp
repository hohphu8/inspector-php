#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/diagnosis.hpp"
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

enum class InsightDiffStatus : uint8_t {
    Unchanged  = 0,
    Improved   = 1,
    Regressed  = 2,
    Fixed      = 3,
    New        = 4,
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

struct ErrorDiffRow {
    std::string kind;
    std::string type_name;
    std::string severity;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;

    uint64_t base_count = 0;
    uint64_t target_count = 0;
    int64_t delta_count = 0;

    uint64_t base_uncaught = 0;
    uint64_t target_uncaught = 0;
    int64_t delta_uncaught = 0;

    uint64_t base_suppressed = 0;
    uint64_t target_suppressed = 0;

    uint64_t base_active = 0;
    uint64_t target_active = 0;
    int64_t delta_active = 0;

    bool base_repeated = false;
    bool target_repeated = false;
    DiffStatus status = DiffStatus::Unchanged;
};

struct RedisDiffRow {
    std::string command;
    std::string key_pattern;
    std::string host;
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

    uint64_t base_hits = 0;
    uint64_t target_hits = 0;
    uint64_t base_misses = 0;
    uint64_t target_misses = 0;

    bool base_repeated = false;
    bool target_repeated = false;
    bool repeated_fixed = false;
    bool repeated_new = false;
    DiffStatus status = DiffStatus::Unchanged;
};

struct InsightDiffRow {
    std::string rule_id;
    DiagnosticCategory category = DiagnosticCategory::Request;
    InsightDiffStatus status = InsightDiffStatus::Unchanged;

    bool in_base = false;
    bool in_target = false;

    DiagnosticSeverity base_severity = DiagnosticSeverity::Info;
    DiagnosticSeverity target_severity = DiagnosticSeverity::Info;
    DiagnosticConfidence base_confidence = DiagnosticConfidence::Low;
    DiagnosticConfidence target_confidence = DiagnosticConfidence::Low;

    uint32_t base_impact_score = 0;
    uint32_t target_impact_score = 0;
    int32_t delta_impact_score = 0;

    std::string title;
    std::string description;
    std::string recommendation;
    std::string origin_file;
    std::string origin_func;
    uint32_t origin_line = 0;

    bool base_truncated = false;
    bool target_truncated = false;

    std::vector<uint32_t> target_related_nodes;
    std::vector<uint32_t> target_related_queries;
    std::vector<uint32_t> target_related_http;
    std::vector<uint32_t> target_related_symbols;
    std::vector<uint32_t> target_related_errors;
    std::vector<uint32_t> target_related_redis;
};

struct InsightCompareSummary {
    BottleneckKind base_primary_bottleneck = BottleneckKind::None;
    BottleneckKind target_primary_bottleneck = BottleneckKind::None;
    std::string base_headline;
    std::string target_headline;

    uint32_t base_total = 0;
    uint32_t target_total = 0;
    uint32_t base_critical = 0;
    uint32_t target_critical = 0;
    uint32_t base_warning = 0;
    uint32_t target_warning = 0;

    uint32_t fixed_count = 0;
    uint32_t new_count = 0;
    uint32_t regressed_count = 0;
    uint32_t improved_count = 0;
    uint32_t unchanged_count = 0;
    uint32_t incomplete_count = 0;

    std::vector<InsightDiffRow> items;
};

struct CompareResult {
    bool base_incomplete = false;
    bool target_incomplete = false;
    bool base_queries_truncated = false;
    bool target_queries_truncated = false;
    bool base_http_truncated = false;
    bool target_http_truncated = false;
    bool base_errors_truncated = false;
    bool target_errors_truncated = false;
    bool base_has_error_capture = true;
    bool target_has_error_capture = true;
    bool errors_comparable = true;
    bool base_redis_truncated = false;
    bool target_redis_truncated = false;
    bool base_has_redis_capture = true;
    bool target_has_redis_capture = true;
    bool redis_comparable = true;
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
    int64_t delta_total_errors = 0;
    int64_t delta_uncaught_errors = 0;
    int64_t delta_warnings = 0;
    int64_t delta_total_redis = 0;
    int64_t delta_total_redis_ns = 0;
    int64_t delta_redis_errors = 0;
    int64_t delta_repeated_redis_groups = 0;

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

    uint32_t fixed_errors = 0;
    uint32_t new_errors = 0;
    uint32_t incomplete_errors = 0;

    uint32_t fixed_repeated_redis = 0;
    uint32_t new_repeated_redis = 0;
    uint32_t incomplete_redis = 0;

    std::vector<FunctionDiffRow> functions;
    std::vector<QueryDiffRow> queries;
    std::vector<HttpDiffRow> http_requests;
    std::vector<ErrorDiffRow> errors;
    std::vector<RedisDiffRow> redis_commands;
    InsightCompareSummary insights;
};

[[nodiscard]] const char* diff_status_str(DiffStatus status) noexcept;
[[nodiscard]] const char* insight_diff_status_str(InsightDiffStatus status) noexcept;

[[nodiscard]] InsightCompareSummary compare_diagnoses(const TraceData& base_trace,
                                                      const AnalysisResult& base_analysis,
                                                      const DiagnosisResult& base_diag,
                                                      const TraceData& target_trace,
                                                      const AnalysisResult& target_analysis,
                                                      const DiagnosisResult& target_diag);

[[nodiscard]] CompareResult compare_traces(const TraceData& base_trace,
                                           const AnalysisResult& base_analysis,
                                           const TraceData& target_trace,
                                           const AnalysisResult& target_analysis);

}  // namespace inspector
