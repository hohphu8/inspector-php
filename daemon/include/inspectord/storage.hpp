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
    std::string endpoint;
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
    uint32_t trigger_flags = 0;
    std::string trace_id;
    std::string span_id;
    std::string parent_span_id;
    std::string service_name;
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

struct TrendsQuery {
    int64_t window_seconds = 3600;   // 0 = all time
    int64_t now_epoch_sec = 0;       // 0 = current wall time
    std::string endpoint_filter;     // optional exact normalized endpoint filter
    std::string sort_by = "p95";     // p95|p50|p99|avg|count|total_time|errors|n1
    size_t limit = 50;               // max endpoints returned
    size_t bucket_count = 30;        // time-series buckets
};

struct TrendOverview {
    uint64_t total_requests = 0;
    uint64_t unique_endpoints = 0;
    uint64_t p50_ns = 0;
    uint64_t p95_ns = 0;
    uint64_t p99_ns = 0;
    uint64_t avg_ns = 0;
    uint64_t max_ns = 0;
    uint64_t min_ns = 0;
    uint64_t avg_memory_bytes = 0;
    uint64_t max_memory_bytes = 0;
    uint64_t error_requests = 0;
    double error_rate_pct = 0.0;
    uint64_t n_plus_one_requests = 0;
    uint64_t total_queries = 0;
    uint64_t total_http = 0;
    uint64_t total_redis = 0;
    bool has_trend = false;
    uint64_t prev_p50_ns = 0;
    uint64_t curr_p50_ns = 0;
    double trend_p50_pct = 0.0;
};

struct TrendBucket {
    int64_t bucket_start = 0;
    int64_t bucket_end = 0;
    uint64_t count = 0;
    uint64_t p50_ns = 0;
    uint64_t p95_ns = 0;
    uint64_t avg_ns = 0;
    uint64_t error_count = 0;
    uint64_t n_plus_one_count = 0;
    uint64_t avg_query_ns = 0;
    uint64_t avg_http_ns = 0;
    uint64_t avg_redis_ns = 0;
};

struct EndpointTrendRow {
    std::string endpoint;
    std::string method;
    uint64_t request_count = 0;
    uint64_t total_ns = 0;
    uint64_t p50_ns = 0;
    uint64_t p95_ns = 0;
    uint64_t p99_ns = 0;
    uint64_t avg_ns = 0;
    uint64_t max_ns = 0;
    uint64_t min_ns = 0;
    uint64_t avg_memory_bytes = 0;
    double avg_queries = 0.0;
    double avg_http = 0.0;
    double avg_redis = 0.0;
    uint64_t n_plus_one_requests = 0;
    uint64_t sql_error_requests = 0;
    uint64_t http_error_requests = 0;
    uint64_t redis_error_requests = 0;
    uint64_t error_requests = 0;
    double error_rate_pct = 0.0;
    bool has_trend = false;
    double trend_p50_pct = 0.0;
    int64_t last_trace_id = 0;
    int64_t slowest_trace_id = 0;
    int64_t last_seen_at = 0;
};

struct TopSqlTrendRow {
    std::string fingerprint;
    std::string driver;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;
    uint64_t total_executions = 0;
    uint64_t request_count = 0;
    uint64_t n_plus_one_requests = 0;
    uint64_t error_count = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t avg_ns = 0;
    int64_t sample_trace_id = 0;
};

struct TopHttpTrendRow {
    std::string method;
    std::string host;
    std::string endpoint;
    uint64_t total_calls = 0;
    uint64_t request_count = 0;
    uint64_t error_count = 0;
    double error_rate_pct = 0.0;
    uint64_t repeated_requests = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t avg_ns = 0;
    int64_t sample_trace_id = 0;
};

struct TopRedisTrendRow {
    std::string command;
    std::string key_pattern;
    std::string client;
    uint64_t total_calls = 0;
    uint64_t request_count = 0;
    uint64_t error_count = 0;
    uint64_t repeated_requests = 0;
    uint64_t hit_count = 0;
    uint64_t miss_count = 0;
    double hit_rate_pct = -1.0;  // -1.0 when hit+miss == 0
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t avg_ns = 0;
    int64_t sample_trace_id = 0;
};

struct TrendsResult {
    bool ok = true;
    bool truncated = false;
    size_t scan_limit = 50000;
    int64_t window_seconds = 3600;
    int64_t since_ts = 0;
    int64_t until_ts = 0;
    std::string endpoint_filter;
    std::string sort_by;
    TrendOverview overview;
    std::vector<TrendBucket> buckets;
    std::vector<EndpointTrendRow> endpoints;
    std::vector<TopSqlTrendRow> top_sql;
    std::vector<TopHttpTrendRow> top_http;
    std::vector<TopRedisTrendRow> top_redis;
    std::vector<StoredTraceSummary> slowest_traces;
    std::vector<StoredTraceSummary> recent_traces;
};

struct DistributedOutboundLink {
    uint32_t http_index = 0;
    std::string child_span_id;
    std::string method;
    std::string host;
    std::string path;
    uint64_t start_ns = 0;
    uint64_t duration_ns = 0;
    uint16_t status_code = 0;
    bool error = false;
    int64_t child_trace_id = 0;  // 0 if downstream trace not stored
};

struct DistributedSpanNode {
    StoredTraceSummary summary;
    int64_t parent_trace_id = 0;
    int32_t parent_http_index = -1;
    uint32_t depth = 0;
    uint64_t rel_start_ns = 0;
    bool orphan = false;
    std::string link_type;  // "root" | "http_span" | "direct_span" | "orphan"
    std::vector<DistributedOutboundLink> outbound_links;
};

struct DistributedTraceResult {
    bool ok = true;
    bool found = false;
    bool truncated = false;
    std::string trace_id;
    uint64_t min_wall_start_ns = 0;
    uint64_t max_wall_end_ns = 0;
    uint64_t total_duration_ns = 0;
    uint32_t service_count = 0;
    uint32_t root_count = 0;
    uint32_t orphan_count = 0;
    uint32_t error_spans = 0;
    uint64_t total_queries = 0;
    uint64_t total_http = 0;
    uint64_t total_redis = 0;
    std::vector<std::string> services;
    std::vector<DistributedSpanNode> spans;
};

[[nodiscard]] std::string normalize_trace_endpoint(std::string_view method, std::string_view uri);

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
                                                            bool redis_only = false,
                                                            bool triggered_only = false,
                                                            std::string_view trace_id_filter = {}) const;
    [[nodiscard]] DistributedTraceResult get_distributed_trace(std::string_view trace_id,
                                                               size_t max_spans = 512) const;
    [[nodiscard]] bool get_trace_summary(int64_t trace_id, StoredTraceSummary& out) const;
    [[nodiscard]] std::vector<StoredFunctionRow> list_functions(int64_t trace_id) const;
    [[nodiscard]] bool get_trace_blob(int64_t trace_id, std::vector<uint8_t>& out) const;
    [[nodiscard]] int64_t count_traces() const;
    [[nodiscard]] int64_t count_pinned_traces() const;
    [[nodiscard]] int64_t count_functions(int64_t trace_id) const;
    bool set_trace_pinned(int64_t trace_id, bool pinned, bool* found_out = nullptr);
    bool clear_traces(bool include_pinned = false);
    [[nodiscard]] StorageMetrics get_metrics() const;
    [[nodiscard]] TrendsResult get_trends(const TrendsQuery& query) const;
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
