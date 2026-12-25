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
    uint32_t error_count = 0;
    uint32_t uncaught_count = 0;
    uint32_t redis_count = 0;
    uint64_t redis_time_ns = 0;
    uint32_t redis_errors = 0;
    std::string top_symbol;
    uint64_t top_self_ns = 0;
    bool pinned = false;
    int64_t created_at = 0;
};

struct RetentionPolicy {
    uint64_t max_traces = 10'000;                        // 0 = unlimited
    uint64_t max_db_size_bytes = 1024ULL * 1024 * 1024;  // 1 GiB; 0 = unlimited
    uint64_t retention_seconds = 24ULL * 3600;           // 24h; 0 = unlimited
    uint32_t cleanup_batch_size = 200;
    uint32_t cleanup_interval_seconds = 30;
    uint32_t vacuum_pages_per_sweep = 512;
};

struct CleanupStats {
    uint64_t deleted_total = 0;
    uint64_t deleted_by_age = 0;
    uint64_t deleted_by_count = 0;
    uint64_t deleted_by_size = 0;
    uint64_t wal_checkpoints = 0;
    uint64_t vacuum_steps = 0;
    int64_t last_cleanup_ts = 0;
    bool pinned_blocked = false;
    bool ok = true;
};

struct StorageMetrics {
    int64_t trace_count = 0;
    int64_t pinned_count = 0;
    int64_t unpinned_count = 0;
    uint64_t db_file_bytes = 0;
    uint64_t wal_file_bytes = 0;
    uint64_t shm_file_bytes = 0;
    uint64_t disk_bytes = 0;
    uint64_t active_bytes = 0;
    uint64_t reclaimable_bytes = 0;
    int auto_vacuum_mode = 0;  // 0=none, 1=full, 2=incremental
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

    [[nodiscard]] std::vector<StoredTraceSummary> list_traces(size_t limit = 50,
                                                            std::string_view uri_filter = {},
                                                            int64_t after_id = 0,
                                                            bool pinned_only = false,
                                                            bool errors_only = false,
                                                            bool redis_only = false) const;
    [[nodiscard]] bool get_trace_summary(int64_t trace_id, StoredTraceSummary& out) const;
    [[nodiscard]] std::vector<StoredFunctionRow> list_functions(int64_t trace_id) const;
    [[nodiscard]] bool get_trace_blob(int64_t trace_id, std::vector<uint8_t>& out) const;
    [[nodiscard]] int64_t count_traces() const;
    [[nodiscard]] int64_t count_pinned_traces() const;
    [[nodiscard]] int64_t count_functions(int64_t trace_id) const;
    bool set_trace_pinned(int64_t trace_id, bool pinned, bool* found_out = nullptr);
    bool clear_traces(bool include_pinned = false);
    [[nodiscard]] StorageMetrics get_metrics() const;
    CleanupStats enforce_retention(const RetentionPolicy& policy,
                                   int64_t now_epoch_sec = 0,
                                   std::vector<int64_t>* deleted_ids_out = nullptr);
    bool checkpoint_wal(bool truncate = true, bool* busy_out = nullptr);
    bool incremental_vacuum(uint32_t max_pages = 512);

private:
    bool exec_sql(const char* sql) const;
    int64_t query_pragma_i64(const char* pragma_sql) const;
    uint64_t delete_unpinned_ids(const std::vector<int64_t>& ids,
                                 std::vector<int64_t>* deleted_ids_out,
                                 bool* ok_out);
    uint64_t delete_unpinned_batch(uint32_t limit,
                                   int64_t max_created_at_exclusive,
                                   std::vector<int64_t>* deleted_ids_out,
                                   bool* ok_out = nullptr);
    uint64_t delete_unpinned_for_bytes(uint32_t max_rows,
                                       uint64_t target_bytes,
                                       std::vector<int64_t>* deleted_ids_out,
                                       bool* ok_out = nullptr);

    sqlite3* db_ = nullptr;
    std::string db_path_;
};

}  // namespace inspectord
