#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

enum class DiagnosticSeverity : uint8_t {
    Info = 0,
    Warning = 1,
    Critical = 2,
};

enum class DiagnosticCategory : uint8_t {
    Php = 0,
    Database = 1,
    Network = 2,
    Memory = 3,
    Request = 4,
    Errors = 5,
    Redis = 6,
};

enum class DiagnosticConfidence : uint8_t {
    Low = 0,
    Medium = 1,
    High = 2,
};

enum class BottleneckKind : uint8_t {
    None = 0,
    Php = 1,
    Database = 2,
    Network = 3,
    Memory = 4,
    Mixed = 5,
    Errors = 6,
    Redis = 7,
};

[[nodiscard]] inline const char* diagnostic_severity_str(DiagnosticSeverity s) noexcept {
    switch (s) {
        case DiagnosticSeverity::Info:
            return "info";
        case DiagnosticSeverity::Warning:
            return "warning";
        case DiagnosticSeverity::Critical:
            return "critical";
    }
    return "info";
}

[[nodiscard]] inline const char* diagnostic_category_str(DiagnosticCategory c) noexcept {
    switch (c) {
        case DiagnosticCategory::Php:
            return "php";
        case DiagnosticCategory::Database:
            return "database";
        case DiagnosticCategory::Network:
            return "network";
        case DiagnosticCategory::Memory:
            return "memory";
        case DiagnosticCategory::Request:
            return "request";
        case DiagnosticCategory::Errors:
            return "errors";
        case DiagnosticCategory::Redis:
            return "redis";
    }
    return "request";
}

[[nodiscard]] inline const char* diagnostic_confidence_str(DiagnosticConfidence c) noexcept {
    switch (c) {
        case DiagnosticConfidence::Low:
            return "low";
        case DiagnosticConfidence::Medium:
            return "medium";
        case DiagnosticConfidence::High:
            return "high";
    }
    return "low";
}

[[nodiscard]] inline const char* bottleneck_kind_str(BottleneckKind k) noexcept {
    switch (k) {
        case BottleneckKind::None:
            return "none";
        case BottleneckKind::Php:
            return "php";
        case BottleneckKind::Database:
            return "database";
        case BottleneckKind::Network:
            return "network";
        case BottleneckKind::Memory:
            return "memory";
        case BottleneckKind::Mixed:
            return "mixed";
        case BottleneckKind::Errors:
            return "errors";
        case BottleneckKind::Redis:
            return "redis";
    }
    return "none";
}

struct DiagnosisRuleInfo {
    std::string_view rule_id;
    DiagnosticCategory category = DiagnosticCategory::Request;
    std::string_view name;
    std::string_view summary;
};

struct DiagnosisConfig {
    // Database thresholds
    uint64_t n_plus_one_min_count = 3;
    uint64_t n_plus_one_critical_count = 10;
    uint64_t duplicate_min_total_ns = 2'000'000ULL;         // 2 ms (for cross-origin duplicates)
    uint64_t slow_query_warn_ns = 50'000'000ULL;            // 50 ms
    uint64_t slow_query_critical_ns = 250'000'000ULL;       // 250 ms

    // Network thresholds
    uint64_t http_repeated_min_count = 3;
    uint64_t http_sequential_min_count = 3;
    uint64_t http_sequential_min_wall_ns = 50'000'000ULL;   // 50 ms
    double http_sequential_min_share = 0.15;                // 15% of request wall
    uint64_t slow_http_warn_ns = 200'000'000ULL;            // 200 ms
    uint64_t slow_http_critical_ns = 1'000'000'000ULL;      // 1000 ms

    // PHP execution thresholds (applied to SQL/HTTP-adjusted non-I/O time)
    uint64_t php_high_self_warn_ns = 50'000'000ULL;         // 50 ms
    uint64_t php_high_self_critical_ns = 250'000'000ULL;    // 250 ms
    double php_high_self_min_share = 0.20;                  // 20% of request wall
    uint64_t php_expensive_fn_warn_ns = 100'000'000ULL;     // 100 ms
    uint64_t php_expensive_fn_critical_ns = 500'000'000ULL; // 500 ms
    double php_expensive_fn_min_share = 0.35;               // 35% of request wall
    uint64_t php_excessive_calls_warn = 1000;
    uint64_t php_excessive_calls_critical = 10000;
    uint64_t php_excessive_calls_min_ns = 5'000'000ULL;     // 5 ms
    uint32_t php_recursion_depth_warn = 20;
    uint32_t php_recursion_depth_critical = 100;
    uint64_t php_recursion_calls_warn = 50;
    uint64_t php_recursion_min_ns = 10'000'000ULL;          // 10 ms

    // Memory thresholds (CK16 observer-boundary semantics)
    int64_t mem_request_growth_warn_bytes = 16LL * 1024 * 1024;     // 16 MiB
    int64_t mem_request_growth_critical_bytes = 64LL * 1024 * 1024; // 64 MiB
    uint64_t mem_peak_warn_bytes = 64ULL * 1024 * 1024;             // 64 MiB
    uint64_t mem_peak_critical_bytes = 128ULL * 1024 * 1024;        // 128 MiB
    int64_t mem_hotspot_growth_warn_bytes = 4LL * 1024 * 1024;      // 4 MiB
    int64_t mem_hotspot_growth_critical_bytes = 32LL * 1024 * 1024; // 32 MiB
    int64_t mem_churn_warn_bytes = 8LL * 1024 * 1024;               // 8 MiB
    int64_t mem_churn_critical_bytes = 64LL * 1024 * 1024;          // 64 MiB

    // Redis thresholds (CK21)
    uint64_t redis_repeated_min_count = 3;
    uint64_t redis_repeated_critical_count = 15;
    uint64_t redis_repeated_warn_min_ns = 2'000'000ULL;     // 2 ms (below this on fast requests -> Info)
    uint64_t slow_redis_warn_ns = 10'000'000ULL;            // 10 ms
    uint64_t slow_redis_critical_ns = 50'000'000ULL;        // 50 ms
    uint64_t redis_low_hit_rate_min_lookups = 5;
    double redis_low_hit_rate_warn_pct = 50.0;
    uint64_t fast_request_max_ns = 5'000'000ULL;            // 5 ms (Info-only requests stay BottleneckKind::None)

    // Output caps to prevent noisy reports
    size_t max_php_hotspots = 5;
    size_t max_mem_hotspots = 5;
    size_t max_related_items = 64;
};

struct DiagnosticEvidence {
    std::string key;
    std::string value;
    int64_t numeric_value = 0;
    bool has_numeric = false;
    std::string unit;
};

struct Diagnostic {
    std::string rule_id;
    std::string group_key;
    DiagnosticSeverity severity = DiagnosticSeverity::Info;
    DiagnosticCategory category = DiagnosticCategory::Request;
    DiagnosticConfidence confidence = DiagnosticConfidence::High;
    uint32_t impact_score = 0;  // 0..100
    std::string title;
    std::string description;
    std::string recommendation;
    std::string origin_file;
    std::string origin_func;
    uint32_t origin_line = 0;
    std::vector<DiagnosticEvidence> evidence;
    std::vector<uint32_t> related_nodes;
    std::vector<uint32_t> related_queries;
    std::vector<uint32_t> related_http;
    std::vector<uint32_t> related_symbols;
    std::vector<uint32_t> related_errors;
    std::vector<uint32_t> related_redis;
    bool truncated_evidence = false;
};

struct RequestTimeBreakdown {
    uint64_t request_wall_ns = 0;
    uint64_t database_wall_ns = 0;
    uint64_t database_sum_ns = 0;
    uint64_t network_wall_ns = 0;
    uint64_t network_sum_ns = 0;
    uint64_t redis_wall_ns = 0;
    uint64_t redis_sum_ns = 0;
    uint64_t io_union_ns = 0;
    uint64_t io_overlap_ns = 0;
    uint64_t php_other_wall_ns = 0;
    double database_pct = 0.0;
    double network_pct = 0.0;
    double redis_pct = 0.0;
    double io_overlap_pct = 0.0;
    double php_other_pct = 0.0;
};

struct DiagnosisSummary {
    BottleneckKind primary_bottleneck = BottleneckKind::None;
    DiagnosticConfidence confidence = DiagnosticConfidence::High;
    uint32_t total_diagnostics = 0;
    uint32_t critical_count = 0;
    uint32_t warning_count = 0;
    uint32_t info_count = 0;
    uint32_t max_impact_score = 0;
    std::string headline;
    RequestTimeBreakdown breakdown;
    bool incomplete_trace = false;
};

struct DiagnosisResult {
    DiagnosisSummary summary;
    std::vector<Diagnostic> diagnostics;
};

[[nodiscard]] const std::vector<DiagnosisRuleInfo>& registered_diagnosis_rules() noexcept;

[[nodiscard]] DiagnosisResult diagnose_trace(const TraceData& trace,
                                             const AnalysisResult& analysis,
                                             const DiagnosisConfig& config = {});

[[nodiscard]] std::string diagnosis_to_json(const DiagnosisResult& result,
                                            bool pretty = false);

}  // namespace inspector
