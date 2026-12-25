#pragma once

#include <cstdint>
#include <limits>
#include <vector>

#include "inspector/trace_format.hpp"

namespace inspector {

inline constexpr uint32_t kNoParent = std::numeric_limits<uint32_t>::max();

struct CallNode {
    uint32_t node_id = 0;
    uint32_t parent_id = kNoParent;
    uint32_t symbol_id = 0;
    uint32_t fiber_id = 0;
    uint16_t depth = 0;
    uint8_t flags = 0;
    bool recursive = false;
    bool unclosed = false;
    uint64_t start_ns = 0;
    uint64_t end_ns = 0;
    uint64_t start_active_ns = 0;
    uint64_t wall_ns = 0;
    uint64_t active_ns = 0;
    uint64_t suspended_ns = 0;
    uint64_t unobserved_ns = 0;
    uint64_t observed_self_ns = 0;
    int64_t start_active_mem = 0;
    int64_t net_memory_bytes = 0;
    int64_t self_memory_bytes = 0;
    std::vector<uint32_t> children;
};

struct FunctionSummary {
    uint32_t symbol_id = 0;
    uint64_t call_count = 0;
    uint64_t recursive_calls = 0;
    uint64_t unwound_calls = 0;
    uint64_t unclosed_calls = 0;
    uint64_t wall_ns = 0;
    uint64_t active_ns = 0;
    uint64_t suspended_ns = 0;
    uint64_t unobserved_ns = 0;
    uint64_t observed_self_ns = 0;
    uint64_t max_wall_ns = 0;
    bool has_memory = false;
    int64_t net_memory_bytes = 0;
    int64_t self_memory_bytes = 0;
    int64_t max_net_memory_bytes = 0;
    int64_t min_net_memory_bytes = 0;
    bool incomplete = false;
};

struct AnalysisResult {
    bool balanced = true;
    bool incomplete = false;
    bool queries_truncated = false;
    bool http_truncated = false;
    bool errors_truncated = false;
    bool redis_truncated = false;
    bool has_memory = false;
    bool has_total_net_memory = false;
    uint32_t unclosed_frames = 0;
    uint32_t mismatched_ends = 0;
    uint32_t fiber_switches = 0;
    uint64_t total_calls = 0;
    uint64_t last_observed_ns = 0;
    uint64_t unobserved_tail_ns = 0;
    int64_t total_net_memory_bytes = 0;
    std::vector<CallNode> nodes;
    std::vector<uint32_t> root_nodes;
    std::vector<FunctionSummary> hotspots;
    QueryAnalysis query_analysis;
    HttpAnalysis http_analysis;
    ErrorAnalysis error_analysis;
    RedisAnalysis redis_analysis;
};

AnalysisResult analyze_trace(const TraceData& trace);

}  // namespace inspector
