#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/trace_format.hpp"

struct sqlite3;

namespace inspectord {

struct StoredTraceSummary {
    int64_t id = 0;
    uint32_t pid = 0;
    uint8_t mode = 0;
    uint8_t flags = 0;
    std::string method;
    std::string uri;
    uint64_t wall_start_ns = 0;
    uint64_t duration_ns = 0;
    uint64_t peak_memory_bytes = 0;
    uint32_t symbol_count = 0;
    uint32_t event_count = 0;
    uint64_t dropped_events = 0;
    uint64_t total_calls = 0;
    bool balanced = true;
    bool incomplete = false;
    uint32_t fiber_switches = 0;
    uint32_t query_count = 0;
    uint64_t query_time_ns = 0;
    uint32_t n_plus_one_count = 0;
    uint32_t query_errors = 0;
    uint32_t http_count = 0;
    uint64_t http_time_ns = 0;
    uint32_t http_errors = 0;
    uint32_t http_repeated_count = 0;
    std::string top_symbol;
    uint64_t top_self_ns = 0;
};

struct StoredFunctionRow {
    uint32_t symbol_id = 0;
    std::string name;
    std::string filename;
    uint32_t line = 0;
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
    bool incomplete = false;
};

struct PendingTrace {
    inspector::TraceData trace;
    inspector::AnalysisResult analysis;
    std::vector<uint8_t> raw_bytes;
};

class Storage {
public:
    Storage() noexcept = default;
    ~Storage();

    Storage(const Storage&) = delete;
    Storage& operator=(const Storage&) = delete;

    bool open(const std::string& db_path);
    void close() noexcept;
    [[nodiscard]] bool is_open() const noexcept { return db_ != nullptr; }

    int64_t insert_trace(const inspector::TraceData& trace,
                         const inspector::AnalysisResult& analysis,
                         std::span<const uint8_t> raw_bytes);

    // Inserts a batch of traces inside a single SQLite transaction for high
    // multi-worker throughput. Returns inserted trace IDs (empty on failure).
    std::vector<int64_t> insert_traces_batch(const std::vector<PendingTrace>& batch);

    [[nodiscard]] std::vector<StoredTraceSummary> list_traces(
        size_t limit = 50, std::string_view uri_filter = {}, int64_t after_id = 0) const;
    [[nodiscard]] bool get_trace_summary(int64_t trace_id, StoredTraceSummary& out) const;
    [[nodiscard]] std::vector<StoredFunctionRow> list_functions(int64_t trace_id) const;
    [[nodiscard]] bool get_trace_blob(int64_t trace_id, std::vector<uint8_t>& out) const;
    [[nodiscard]] int64_t count_traces() const;
    [[nodiscard]] int64_t count_functions(int64_t trace_id) const;
    bool clear_traces();

private:
    bool exec_sql(const char* sql) const;

    sqlite3* db_ = nullptr;
};

}  // namespace inspectord
