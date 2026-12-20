#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class QueryOp : uint8_t {
    Query = 0,
    Exec = 1,
    Execute = 2,
    Prepare = 3,
};

enum class QueryFlags : uint8_t {
    None = 0,
    Error = 1U << 0,
};

struct QueryRecord {
    uint64_t start_ns = 0;
    uint64_t duration_ns = 0;
    uint32_t origin_line = 0;
    QueryOp op = QueryOp::Query;
    uint8_t flags = 0;
    std::string sql;
    std::string origin_file;
    std::string origin_func;
};

struct QueryGroupSummary {
    std::string fingerprint;
    std::string sample_sql;
    std::string origin_file;
    std::string origin_func;
    uint32_t origin_line = 0;
    uint64_t count = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t error_count = 0;
    bool is_duplicate = false;
    bool is_n_plus_one = false;
};

struct QueryAnalysis {
    uint64_t total_queries = 0;
    uint64_t total_query_ns = 0;
    uint64_t duplicate_queries = 0;
    uint32_t n_plus_one_groups = 0;
    std::vector<QueryGroupSummary> groups;
};

// Normalizes literals, named placeholders, comments, whitespace, and IN (...) lists.
std::string fingerprint_sql(std::string_view sql);

// Groups queries by (fingerprint, origin) and detects duplicate queries and N+1 patterns.
QueryAnalysis analyze_queries(const std::vector<QueryRecord>& queries,
                              uint64_t n_plus_one_threshold = 3);

}  // namespace inspector
