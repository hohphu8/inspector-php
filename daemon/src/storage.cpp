#include "inspectord/storage.hpp"

#include <sqlite3.h>
#include <sys/stat.h>

#include <algorithm>
#include <cctype>
#include <cmath>
#include <cstdio>
#include <cstring>
#include <ctime>
#include <unordered_map>
#include <unordered_set>

#include "inspector/error.hpp"
#include "inspector/http.hpp"
#include "inspector/query.hpp"
#include "inspector/redis.hpp"
#include "inspector/trace_context.hpp"

namespace inspectord {

namespace {

constexpr const char* kSchemaSql = R"SQL(
PRAGMA auto_vacuum = INCREMENTAL;
PRAGMA journal_mode = WAL;
PRAGMA synchronous = NORMAL;
PRAGMA busy_timeout = 5000;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS traces (
    id                INTEGER PRIMARY KEY AUTOINCREMENT,
    pid               INTEGER NOT NULL,
    mode              INTEGER NOT NULL,
    flags             INTEGER NOT NULL,
    method            TEXT    NOT NULL,
    uri               TEXT    NOT NULL,
    endpoint          TEXT    NOT NULL DEFAULT '',
    wall_start_ns     INTEGER NOT NULL,
    duration_ns       INTEGER NOT NULL,
    peak_memory_bytes INTEGER NOT NULL,
    symbol_count      INTEGER NOT NULL,
    event_count       INTEGER NOT NULL,
    dropped_events    INTEGER NOT NULL,
    total_calls       INTEGER NOT NULL,
    balanced          INTEGER NOT NULL,
    incomplete        INTEGER NOT NULL,
    fiber_switches    INTEGER NOT NULL,
    query_count       INTEGER NOT NULL DEFAULT 0,
    query_time_ns     INTEGER NOT NULL DEFAULT 0,
    n_plus_one_count  INTEGER NOT NULL DEFAULT 0,
    query_errors      INTEGER NOT NULL DEFAULT 0,
    http_count        INTEGER NOT NULL DEFAULT 0,
    http_time_ns      INTEGER NOT NULL DEFAULT 0,
    http_errors       INTEGER NOT NULL DEFAULT 0,
    http_repeated_count INTEGER NOT NULL DEFAULT 0,
    error_count       INTEGER NOT NULL DEFAULT 0,
    uncaught_count    INTEGER NOT NULL DEFAULT 0,
    redis_count       INTEGER NOT NULL DEFAULT 0,
    redis_time_ns     INTEGER NOT NULL DEFAULT 0,
    redis_errors      INTEGER NOT NULL DEFAULT 0,
    top_symbol        TEXT    NOT NULL DEFAULT '',
    top_self_ns       INTEGER NOT NULL DEFAULT 0,
    pinned            INTEGER NOT NULL DEFAULT 0,
    trigger_flags     INTEGER NOT NULL DEFAULT 0,
    trace_id          TEXT    NOT NULL DEFAULT '',
    span_id           TEXT    NOT NULL DEFAULT '',
    parent_span_id    TEXT    NOT NULL DEFAULT '',
    service_name      TEXT    NOT NULL DEFAULT '',
    raw_trace         BLOB    NOT NULL,
    created_at        INTEGER NOT NULL DEFAULT (CAST(strftime('%s', 'now') AS INTEGER))
);

CREATE INDEX IF NOT EXISTS idx_traces_wall_start ON traces(wall_start_ns DESC);
CREATE INDEX IF NOT EXISTS idx_traces_uri ON traces(uri);

CREATE TABLE IF NOT EXISTS trace_functions (
    trace_id          INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
    symbol_id         INTEGER NOT NULL,
    name              TEXT    NOT NULL,
    filename          TEXT    NOT NULL,
    line              INTEGER NOT NULL,
    call_count        INTEGER NOT NULL,
    recursive_calls   INTEGER NOT NULL,
    unwound_calls     INTEGER NOT NULL,
    unclosed_calls    INTEGER NOT NULL DEFAULT 0,
    wall_ns           INTEGER NOT NULL,
    active_ns         INTEGER NOT NULL,
    suspended_ns      INTEGER NOT NULL,
    unobserved_ns     INTEGER NOT NULL DEFAULT 0,
    observed_self_ns  INTEGER NOT NULL,
    max_wall_ns       INTEGER NOT NULL,
    incomplete        INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_trace_functions_trace ON trace_functions(trace_id);

CREATE TABLE IF NOT EXISTS trace_query_stats (
    trace_id          INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
    fingerprint       TEXT    NOT NULL,
    driver            TEXT    NOT NULL DEFAULT 'pdo',
    origin_file       TEXT    NOT NULL DEFAULT '',
    origin_line       INTEGER NOT NULL DEFAULT 0,
    origin_func       TEXT    NOT NULL DEFAULT '',
    exec_count        INTEGER NOT NULL,
    total_ns          INTEGER NOT NULL,
    max_ns            INTEGER NOT NULL,
    error_count       INTEGER NOT NULL DEFAULT 0,
    is_n_plus_one     INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_tqs_trace ON trace_query_stats(trace_id);

CREATE TABLE IF NOT EXISTS trace_http_stats (
    trace_id          INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
    method            TEXT    NOT NULL,
    host              TEXT    NOT NULL,
    endpoint          TEXT    NOT NULL,
    origin_file       TEXT    NOT NULL DEFAULT '',
    origin_line       INTEGER NOT NULL DEFAULT 0,
    origin_func       TEXT    NOT NULL DEFAULT '',
    exec_count        INTEGER NOT NULL,
    total_ns          INTEGER NOT NULL,
    max_ns            INTEGER NOT NULL,
    error_count       INTEGER NOT NULL DEFAULT 0,
    is_repeated       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_ths_trace ON trace_http_stats(trace_id);

CREATE TABLE IF NOT EXISTS trace_redis_stats (
    trace_id          INTEGER NOT NULL REFERENCES traces(id) ON DELETE CASCADE,
    command           TEXT    NOT NULL,
    key_pattern       TEXT    NOT NULL DEFAULT '',
    client            TEXT    NOT NULL DEFAULT 'unknown',
    origin_file       TEXT    NOT NULL DEFAULT '',
    origin_line       INTEGER NOT NULL DEFAULT 0,
    origin_func       TEXT    NOT NULL DEFAULT '',
    exec_count        INTEGER NOT NULL,
    total_ns          INTEGER NOT NULL,
    max_ns            INTEGER NOT NULL,
    error_count       INTEGER NOT NULL DEFAULT 0,
    hit_count         INTEGER NOT NULL DEFAULT 0,
    miss_count        INTEGER NOT NULL DEFAULT 0,
    is_repeated       INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_trs_trace ON trace_redis_stats(trace_id);
)SQL";

const inspector::Symbol* find_symbol(const inspector::TraceData& data, uint32_t id) noexcept {
    if (id == 0 || id > data.symbols.size()) {
        return nullptr;
    }
    if (data.symbols[id - 1].id == id) {
        return &data.symbols[id - 1];
    }
    for (const auto& sym : data.symbols) {
        if (sym.id == id) {
            return &sym;
        }
    }
    return nullptr;
}

class StmtGuard {
public:
    explicit StmtGuard(sqlite3_stmt* stmt = nullptr) noexcept : stmt_(stmt) {}
    ~StmtGuard() {
        if (stmt_ != nullptr) {
            sqlite3_finalize(stmt_);
        }
    }

    StmtGuard(const StmtGuard&) = delete;
    StmtGuard& operator=(const StmtGuard&) = delete;

    sqlite3_stmt* get() const noexcept { return stmt_; }
    sqlite3_stmt** put() noexcept { return &stmt_; }

private:
    sqlite3_stmt* stmt_ = nullptr;
};

}  // namespace

Storage::~Storage() {
    close();
}

bool Storage::open(const std::string& db_path) {
    close();

    if (sqlite3_open(db_path.c_str(), &db_) != SQLITE_OK) {
        std::fprintf(stderr, "inspectord: failed to open sqlite db %s: %s\n",
                     db_path.c_str(),
                     db_ != nullptr ? sqlite3_errmsg(db_) : "oom");
        close();
        return false;
    }
    db_path_ = db_path;

    if (!exec_sql(kSchemaSql)) {
        close();
        return false;
    }

    // Idempotent column check + versioned transactional backfill via PRAGMA user_version.
    // v4 adds outbound HTTP summary columns with raw_trace backfill.
    // v5 adds pinned column + idx_traces_pinned_created for CK19 retention and auto-cleanup.
    // v6 adds error_count and uncaught_count for CK20 exception & PHP error instrumentation.
    // v7 adds redis_count, redis_time_ns, and redis_errors for CK21 Redis instrumentation.
    // v8 adds traces.endpoint and domain stats tables (SQL/HTTP/Redis) for CK22 Performance Trends.
    // v9 adds traces.trigger_flags for CK23 trigger-based profiling.
    // v10 adds traces.trace_id, span_id, parent_span_id, service_name for CK24 distributed tracing.
    constexpr int kQueryHttpBackfillVersion = 4;
    constexpr int kTrendsBackfillVersion = 8;
    constexpr int kCurrentSchemaVersion = 10;

    int user_version = 0;
    {
        StmtGuard ver_stmt;
        if (sqlite3_prepare_v2(db_, "PRAGMA user_version;", -1, ver_stmt.put(), nullptr) !=
            SQLITE_OK) {
            close();
            return false;
        }
        if (sqlite3_step(ver_stmt.get()) == SQLITE_ROW) {
            user_version = sqlite3_column_int(ver_stmt.get(), 0);
        }
    }

    auto ensure_column = [&](const char* col_name, const char* alter_sql) -> bool {
        StmtGuard pragma;
        if (sqlite3_prepare_v2(db_, "PRAGMA table_info(traces);", -1, pragma.put(), nullptr) !=
            SQLITE_OK) {
            return false;
        }
        bool found = false;
        while (sqlite3_step(pragma.get()) == SQLITE_ROW) {
            const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(pragma.get(), 1));
            if (name != nullptr && std::strcmp(name, col_name) == 0) {
                found = true;
                break;
            }
        }
        return found ? true : exec_sql(alter_sql);
    };

    if (!ensure_column("query_count",
                       "ALTER TABLE traces ADD COLUMN query_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("query_time_ns",
                       "ALTER TABLE traces ADD COLUMN query_time_ns INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column(
            "n_plus_one_count",
            "ALTER TABLE traces ADD COLUMN n_plus_one_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("query_errors",
                       "ALTER TABLE traces ADD COLUMN query_errors INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("http_count",
                       "ALTER TABLE traces ADD COLUMN http_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("http_time_ns",
                       "ALTER TABLE traces ADD COLUMN http_time_ns INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("http_errors",
                       "ALTER TABLE traces ADD COLUMN http_errors INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column(
            "http_repeated_count",
            "ALTER TABLE traces ADD COLUMN http_repeated_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("pinned",
                       "ALTER TABLE traces ADD COLUMN pinned INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("error_count",
                       "ALTER TABLE traces ADD COLUMN error_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("uncaught_count",
                       "ALTER TABLE traces ADD COLUMN uncaught_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("redis_count",
                       "ALTER TABLE traces ADD COLUMN redis_count INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("redis_time_ns",
                       "ALTER TABLE traces ADD COLUMN redis_time_ns INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("redis_errors",
                       "ALTER TABLE traces ADD COLUMN redis_errors INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("endpoint",
                       "ALTER TABLE traces ADD COLUMN endpoint TEXT NOT NULL DEFAULT '';") ||
        !ensure_column("trigger_flags",
                       "ALTER TABLE traces ADD COLUMN trigger_flags INTEGER NOT NULL DEFAULT 0;") ||
        !ensure_column("trace_id",
                       "ALTER TABLE traces ADD COLUMN trace_id TEXT NOT NULL DEFAULT '';") ||
        !ensure_column("span_id",
                       "ALTER TABLE traces ADD COLUMN span_id TEXT NOT NULL DEFAULT '';") ||
        !ensure_column("parent_span_id",
                       "ALTER TABLE traces ADD COLUMN parent_span_id TEXT NOT NULL DEFAULT '';") ||
        !ensure_column("service_name",
                       "ALTER TABLE traces ADD COLUMN service_name TEXT NOT NULL DEFAULT '';") ||
        !exec_sql("CREATE INDEX IF NOT EXISTS idx_traces_pinned_created "
                  "ON traces(pinned, created_at, id);") ||
        !exec_sql("CREATE INDEX IF NOT EXISTS idx_traces_created_endpoint "
                  "ON traces(created_at DESC, endpoint);") ||
        !exec_sql("CREATE INDEX IF NOT EXISTS idx_traces_trace_id "
                  "ON traces(trace_id, wall_start_ns, id);")) {
        close();
        return false;
    }

    // Atomically backfill query/HTTP summary columns from raw_trace blobs for pre-v4 DBs
    // and advance PRAGMA user_version inside the same transaction so failed migrations safely
    // roll back and retry. For v4 -> v5, pinned defaults to 0 with no blob re-decode needed.
    if (user_version < kQueryHttpBackfillVersion) {
        bool migrated = false;
        {
            StmtGuard sel;
            StmtGuard upd;
            constexpr const char* kSelSql = "SELECT id, raw_trace FROM traces;";
            constexpr const char* kUpdSql =
                "UPDATE traces SET query_count = ?1, query_time_ns = ?2, "
                "n_plus_one_count = ?3, query_errors = ?4, "
                "http_count = ?5, http_time_ns = ?6, http_errors = ?7, "
                "http_repeated_count = ?8 WHERE id = ?9;";

            if (sqlite3_prepare_v2(db_, kSelSql, -1, sel.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kUpdSql, -1, upd.put(), nullptr) == SQLITE_OK) {
                struct BackfillRow {
                    int64_t id = 0;
                    uint32_t query_count = 0;
                    uint64_t query_time_ns = 0;
                    uint32_t n_plus_one_count = 0;
                    uint32_t query_errors = 0;
                    uint32_t http_count = 0;
                    uint64_t http_time_ns = 0;
                    uint32_t http_errors = 0;
                    uint32_t http_repeated_count = 0;
                };
                std::vector<BackfillRow> updates;

                size_t corrupt_blobs = 0;
                int step_rc = SQLITE_OK;
                while ((step_rc = sqlite3_step(sel.get())) == SQLITE_ROW) {
                    const int64_t id = sqlite3_column_int64(sel.get(), 0);
                    const auto* blob = static_cast<const uint8_t*>(sqlite3_column_blob(sel.get(), 1));
                    const int blob_sz = sqlite3_column_bytes(sel.get(), 1);
                    if (blob == nullptr || blob_sz <= 0) {
                        ++corrupt_blobs;
                        continue;
                    }
                    inspector::TraceData trace;
                    if (!inspector::deserialize_trace(
                            std::span<const uint8_t>(blob, static_cast<size_t>(blob_sz)), trace)) {
                        ++corrupt_blobs;
                        continue;
                    }
                    const auto qa = inspector::analyze_queries(trace.queries);
                    const auto ha = inspector::analyze_http(trace.http_requests);
                    uint32_t q_errs = 0;
                    for (const auto& q : trace.queries) {
                        if ((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0) {
                            ++q_errs;
                        }
                    }
                    updates.push_back(BackfillRow{
                        .id = id,
                        .query_count = static_cast<uint32_t>(qa.total_queries),
                        .query_time_ns = qa.total_query_ns,
                        .n_plus_one_count = qa.n_plus_one_groups,
                        .query_errors = q_errs,
                        .http_count = static_cast<uint32_t>(ha.total_requests),
                        .http_time_ns = ha.total_http_ns,
                        .http_errors = static_cast<uint32_t>(ha.error_count),
                        .http_repeated_count = ha.repeated_groups,
                    });
                }

                if (step_rc == SQLITE_DONE && exec_sql("BEGIN IMMEDIATE;")) {
                    bool ok = true;
                    for (const auto& u : updates) {
                        sqlite3_reset(upd.get());
                        sqlite3_clear_bindings(upd.get());
                        sqlite3_bind_int64(upd.get(), 1, static_cast<sqlite3_int64>(u.query_count));
                        sqlite3_bind_int64(upd.get(), 2, static_cast<sqlite3_int64>(u.query_time_ns));
                        sqlite3_bind_int64(upd.get(), 3, static_cast<sqlite3_int64>(u.n_plus_one_count));
                        sqlite3_bind_int64(upd.get(), 4, static_cast<sqlite3_int64>(u.query_errors));
                        sqlite3_bind_int64(upd.get(), 5, static_cast<sqlite3_int64>(u.http_count));
                        sqlite3_bind_int64(upd.get(), 6, static_cast<sqlite3_int64>(u.http_time_ns));
                        sqlite3_bind_int64(upd.get(), 7, static_cast<sqlite3_int64>(u.http_errors));
                        sqlite3_bind_int64(upd.get(), 8, static_cast<sqlite3_int64>(u.http_repeated_count));
                        sqlite3_bind_int64(upd.get(), 9, u.id);
                        if (sqlite3_step(upd.get()) != SQLITE_DONE) {
                            ok = false;
                            break;
                        }
                    }
                    char ver_sql[64];
                    std::snprintf(
                        ver_sql, sizeof(ver_sql), "PRAGMA user_version = %d;", kQueryHttpBackfillVersion);
                    if (ok && exec_sql(ver_sql) && exec_sql("COMMIT;")) {
                        migrated = true;
                        user_version = kQueryHttpBackfillVersion;
                        if (corrupt_blobs > 0) {
                            std::fprintf(
                                stderr,
                                "inspectord: migration skipped %zu corrupt raw_trace blob(s)\n",
                                corrupt_blobs);
                        }
                    } else {
                        (void)exec_sql("ROLLBACK;");
                    }
                }
            }
        }
        if (!migrated) {
            close();
            return false;
        }
    }

    if (user_version < kTrendsBackfillVersion) {
        bool migrated_v8 = false;
        {
            StmtGuard sel;
            StmtGuard upd_ep;
            StmtGuard del_q;
            StmtGuard del_h;
            StmtGuard del_r;
            StmtGuard ins_q;
            StmtGuard ins_h;
            StmtGuard ins_r;

            constexpr const char* kSelSql =
                "SELECT id, method, uri, raw_trace FROM traces "
                "WHERE id > ?1 ORDER BY id ASC LIMIT 128;";
            constexpr const char* kUpdEpSql = "UPDATE traces SET endpoint = ?1 WHERE id = ?2;";
            constexpr const char* kDelQSql = "DELETE FROM trace_query_stats WHERE trace_id = ?1;";
            constexpr const char* kDelHSql = "DELETE FROM trace_http_stats WHERE trace_id = ?1;";
            constexpr const char* kDelRSql = "DELETE FROM trace_redis_stats WHERE trace_id = ?1;";
            constexpr const char* kInsQSql =
                "INSERT INTO trace_query_stats (trace_id, fingerprint, driver, origin_file, "
                "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, is_n_plus_one) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);";
            constexpr const char* kInsHSql =
                "INSERT INTO trace_http_stats (trace_id, method, host, endpoint, origin_file, "
                "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, is_repeated) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);";
            constexpr const char* kInsRSql =
                "INSERT INTO trace_redis_stats (trace_id, command, key_pattern, client, origin_file, "
                "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, hit_count, "
                "miss_count, is_repeated) "
                "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);";

            if (sqlite3_prepare_v2(db_, kSelSql, -1, sel.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kUpdEpSql, -1, upd_ep.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kDelQSql, -1, del_q.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kDelHSql, -1, del_h.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kDelRSql, -1, del_r.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kInsQSql, -1, ins_q.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kInsHSql, -1, ins_h.put(), nullptr) == SQLITE_OK &&
                sqlite3_prepare_v2(db_, kInsRSql, -1, ins_r.put(), nullptr) == SQLITE_OK &&
                exec_sql("BEGIN IMMEDIATE;")) {
                struct V8Row {
                    int64_t id = 0;
                    std::string endpoint;
                    inspector::QueryAnalysis qa;
                    inspector::HttpAnalysis ha;
                    inspector::RedisAnalysis ra;
                };
                std::vector<V8Row> batch;
                batch.reserve(128);
                int64_t last_id = 0;
                bool ok = true;

                while (ok) {
                    batch.clear();
                    sqlite3_reset(sel.get());
                    sqlite3_clear_bindings(sel.get());
                    sqlite3_bind_int64(sel.get(), 1, last_id);
                    int step_rc = SQLITE_OK;
                    while ((step_rc = sqlite3_step(sel.get())) == SQLITE_ROW) {
                        V8Row r;
                        r.id = sqlite3_column_int64(sel.get(), 0);
                        last_id = r.id;
                        const auto* m =
                            reinterpret_cast<const char*>(sqlite3_column_text(sel.get(), 1));
                        const auto* u =
                            reinterpret_cast<const char*>(sqlite3_column_text(sel.get(), 2));
                        r.endpoint =
                            normalize_trace_endpoint(m != nullptr ? m : "", u != nullptr ? u : "");
                        const auto* blob =
                            static_cast<const uint8_t*>(sqlite3_column_blob(sel.get(), 3));
                        const int blob_sz = sqlite3_column_bytes(sel.get(), 3);
                        if (blob != nullptr && blob_sz > 0) {
                            inspector::TraceData tr;
                            if (inspector::deserialize_trace(
                                    std::span<const uint8_t>(blob, static_cast<size_t>(blob_sz)),
                                    tr)) {
                                r.qa = inspector::analyze_queries(tr.queries);
                                r.ha = inspector::analyze_http(tr.http_requests);
                                r.ra = inspector::analyze_redis(tr.redis_commands);
                            }
                        }
                        batch.push_back(std::move(r));
                    }
                    if (step_rc != SQLITE_DONE) {
                        ok = false;
                        break;
                    }
                    if (batch.empty()) {
                        break;
                    }

                    for (const auto& r : batch) {
                        sqlite3_reset(upd_ep.get());
                        sqlite3_clear_bindings(upd_ep.get());
                        sqlite3_bind_text(upd_ep.get(),
                                          1,
                                          r.endpoint.data(),
                                          static_cast<int>(r.endpoint.size()),
                                          SQLITE_TRANSIENT);
                        sqlite3_bind_int64(upd_ep.get(), 2, r.id);
                        if (sqlite3_step(upd_ep.get()) != SQLITE_DONE) {
                            ok = false;
                            break;
                        }

                        for (sqlite3_stmt* ds : {del_q.get(), del_h.get(), del_r.get()}) {
                            sqlite3_reset(ds);
                            sqlite3_clear_bindings(ds);
                            sqlite3_bind_int64(ds, 1, r.id);
                            if (sqlite3_step(ds) != SQLITE_DONE) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok) break;

                        for (const auto& g : r.qa.groups) {
                            const char* drv =
                                inspector::query_group_driver_str(g.has_pdo, g.has_mysqli);
                            sqlite3_reset(ins_q.get());
                            sqlite3_clear_bindings(ins_q.get());
                            sqlite3_bind_int64(ins_q.get(), 1, r.id);
                            sqlite3_bind_text(ins_q.get(),
                                              2,
                                              g.fingerprint.data(),
                                              static_cast<int>(g.fingerprint.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_q.get(), 3, drv, -1, SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_q.get(),
                                              4,
                                              g.origin_file.data(),
                                              static_cast<int>(g.origin_file.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_q.get(), 5, static_cast<sqlite3_int64>(g.origin_line));
                            sqlite3_bind_text(ins_q.get(),
                                              6,
                                              g.origin_func.data(),
                                              static_cast<int>(g.origin_func.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_q.get(), 7, static_cast<sqlite3_int64>(g.count));
                            sqlite3_bind_int64(
                                ins_q.get(), 8, static_cast<sqlite3_int64>(g.total_ns));
                            sqlite3_bind_int64(
                                ins_q.get(), 9, static_cast<sqlite3_int64>(g.max_ns));
                            sqlite3_bind_int64(
                                ins_q.get(), 10, static_cast<sqlite3_int64>(g.error_count));
                            sqlite3_bind_int(ins_q.get(), 11, g.is_n_plus_one ? 1 : 0);
                            if (sqlite3_step(ins_q.get()) != SQLITE_DONE) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok) break;

                        for (const auto& g : r.ha.groups) {
                            sqlite3_reset(ins_h.get());
                            sqlite3_clear_bindings(ins_h.get());
                            sqlite3_bind_int64(ins_h.get(), 1, r.id);
                            sqlite3_bind_text(ins_h.get(),
                                              2,
                                              g.method.data(),
                                              static_cast<int>(g.method.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_h.get(),
                                              3,
                                              g.host.data(),
                                              static_cast<int>(g.host.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_h.get(),
                                              4,
                                              g.endpoint.data(),
                                              static_cast<int>(g.endpoint.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_h.get(),
                                              5,
                                              g.origin_file.data(),
                                              static_cast<int>(g.origin_file.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_h.get(), 6, static_cast<sqlite3_int64>(g.origin_line));
                            sqlite3_bind_text(ins_h.get(),
                                              7,
                                              g.origin_func.data(),
                                              static_cast<int>(g.origin_func.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_h.get(), 8, static_cast<sqlite3_int64>(g.count));
                            sqlite3_bind_int64(
                                ins_h.get(), 9, static_cast<sqlite3_int64>(g.total_ns));
                            sqlite3_bind_int64(
                                ins_h.get(), 10, static_cast<sqlite3_int64>(g.max_ns));
                            sqlite3_bind_int64(
                                ins_h.get(), 11, static_cast<sqlite3_int64>(g.error_count));
                            sqlite3_bind_int(ins_h.get(), 12, g.is_repeated ? 1 : 0);
                            if (sqlite3_step(ins_h.get()) != SQLITE_DONE) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok) break;

                        for (const auto& g : r.ra.groups) {
                            const char* cli = inspector::redis_client_str(g.client);
                            sqlite3_reset(ins_r.get());
                            sqlite3_clear_bindings(ins_r.get());
                            sqlite3_bind_int64(ins_r.get(), 1, r.id);
                            sqlite3_bind_text(ins_r.get(),
                                              2,
                                              g.command.data(),
                                              static_cast<int>(g.command.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_r.get(),
                                              3,
                                              g.key_pattern.data(),
                                              static_cast<int>(g.key_pattern.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_r.get(), 4, cli, -1, SQLITE_TRANSIENT);
                            sqlite3_bind_text(ins_r.get(),
                                              5,
                                              g.origin_file.data(),
                                              static_cast<int>(g.origin_file.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_r.get(), 6, static_cast<sqlite3_int64>(g.origin_line));
                            sqlite3_bind_text(ins_r.get(),
                                              7,
                                              g.origin_func.data(),
                                              static_cast<int>(g.origin_func.size()),
                                              SQLITE_TRANSIENT);
                            sqlite3_bind_int64(
                                ins_r.get(), 8, static_cast<sqlite3_int64>(g.count));
                            sqlite3_bind_int64(
                                ins_r.get(), 9, static_cast<sqlite3_int64>(g.total_ns));
                            sqlite3_bind_int64(
                                ins_r.get(), 10, static_cast<sqlite3_int64>(g.max_ns));
                            sqlite3_bind_int64(
                                ins_r.get(), 11, static_cast<sqlite3_int64>(g.error_count));
                            sqlite3_bind_int64(
                                ins_r.get(), 12, static_cast<sqlite3_int64>(g.hit_count));
                            sqlite3_bind_int64(
                                ins_r.get(), 13, static_cast<sqlite3_int64>(g.miss_count));
                            sqlite3_bind_int(ins_r.get(), 14, g.is_repeated ? 1 : 0);
                            if (sqlite3_step(ins_r.get()) != SQLITE_DONE) {
                                ok = false;
                                break;
                            }
                        }
                        if (!ok) break;
                    }
                }

                char ver_sql[64];
                std::snprintf(
                    ver_sql, sizeof(ver_sql), "PRAGMA user_version = %d;", kTrendsBackfillVersion);
                if (ok && exec_sql(ver_sql) && exec_sql("COMMIT;")) {
                    migrated_v8 = true;
                    user_version = kTrendsBackfillVersion;
                } else {
                    (void)exec_sql("ROLLBACK;");
                }
            }
        }
        if (!migrated_v8) {
            close();
            return false;
        }
    }

    if (user_version < kCurrentSchemaVersion) {
        char ver_sql[64];
        std::snprintf(ver_sql, sizeof(ver_sql), "PRAGMA user_version = %d;", kCurrentSchemaVersion);
        if (!exec_sql(ver_sql)) {
            close();
            return false;
        }
    }

    return true;
}

void Storage::close() noexcept {
    if (db_ != nullptr) {
        sqlite3_close_v2(db_);
        db_ = nullptr;
    }
    db_path_.clear();
}

bool Storage::exec_sql(const char* sql) const {
    if (db_ == nullptr) {
        return false;
    }
    char* errmsg = nullptr;
    const int rc = sqlite3_exec(db_, sql, nullptr, nullptr, &errmsg);
    if (rc != SQLITE_OK) {
        std::fprintf(stderr, "inspectord: sqlite error: %s\n", errmsg != nullptr ? errmsg : "unknown");
        if (errmsg != nullptr) {
            sqlite3_free(errmsg);
        }
        return false;
    }
    return true;
}

std::string normalize_trace_endpoint(std::string_view method, std::string_view uri) {
    std::string m;
    m.reserve(std::min<size_t>(method.size(), 16));
    for (unsigned char c : method) {
        if (m.size() >= 16) break;
        if (c >= 'a' && c <= 'z') {
            m.push_back(static_cast<char>(c - 'a' + 'A'));
        } else if (c >= 0x21 && c <= 0x7E) {
            m.push_back(static_cast<char>(c));
        }
    }
    if (m.empty()) {
        m = "GET";
    }

    // Strip query string and fragment before normalizing path segments.
    const size_t q = uri.find_first_of("?#");
    std::string_view path = (q == std::string_view::npos) ? uri : uri.substr(0, q);
    if (path.empty()) {
        path = "/";
    }
    const std::string norm_path = inspector::normalize_http_path(path);
    std::string out;
    out.reserve(m.size() + 1 + norm_path.size());
    out.append(m);
    out.push_back(' ');
    out.append(norm_path);
    return inspector::truncate_utf8(out, 256);
}

int64_t Storage::insert_trace(const inspector::TraceData& trace,
                              const inspector::AnalysisResult& analysis,
                              std::span<const uint8_t> raw_bytes) {
    PendingTrace item;
    item.trace = trace;
    item.analysis = analysis;
    item.raw_bytes.assign(raw_bytes.begin(), raw_bytes.end());

    std::vector<PendingTrace> batch;
    batch.push_back(std::move(item));
    const auto ids = insert_traces_batch(batch);
    return ids.empty() ? -1 : ids[0];
}

std::vector<int64_t> Storage::insert_traces_batch(const std::vector<PendingTrace>& batch) {
    std::vector<int64_t> ids;
    if (db_ == nullptr || batch.empty()) {
        return ids;
    }

    if (!exec_sql("BEGIN IMMEDIATE;")) {
        return ids;
    }

    constexpr const char* kInsertTraceSql =
        "INSERT INTO traces ("
        "pid, mode, flags, method, uri, endpoint, wall_start_ns, duration_ns, peak_memory_bytes, "
        "symbol_count, event_count, dropped_events, total_calls, balanced, incomplete, "
        "fiber_switches, query_count, query_time_ns, n_plus_one_count, query_errors, "
        "http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, trigger_flags, trace_id, span_id, parent_span_id, "
        "service_name, raw_trace"
        ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31, ?32, ?33, ?34, ?35, ?36, ?37);";

    constexpr const char* kInsertFnSql =
        "INSERT INTO trace_functions ("
        "trace_id, symbol_id, name, filename, line, call_count, recursive_calls, "
        "unwound_calls, unclosed_calls, wall_ns, active_ns, suspended_ns, unobserved_ns, "
        "observed_self_ns, max_wall_ns, incomplete"
        ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16);";

    constexpr const char* kInsertQStatSql =
        "INSERT INTO trace_query_stats (trace_id, fingerprint, driver, origin_file, "
        "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, is_n_plus_one) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11);";

    constexpr const char* kInsertHStatSql =
        "INSERT INTO trace_http_stats (trace_id, method, host, endpoint, origin_file, "
        "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, is_repeated) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12);";

    constexpr const char* kInsertRStatSql =
        "INSERT INTO trace_redis_stats (trace_id, command, key_pattern, client, origin_file, "
        "origin_line, origin_func, exec_count, total_ns, max_ns, error_count, hit_count, "
        "miss_count, is_repeated) "
        "VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14);";

    StmtGuard trace_stmt;
    StmtGuard fn_stmt;
    StmtGuard qstat_stmt;
    StmtGuard hstat_stmt;
    StmtGuard rstat_stmt;
    if (sqlite3_prepare_v2(db_, kInsertTraceSql, -1, trace_stmt.put(), nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kInsertFnSql, -1, fn_stmt.put(), nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kInsertQStatSql, -1, qstat_stmt.put(), nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kInsertHStatSql, -1, hstat_stmt.put(), nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kInsertRStatSql, -1, rstat_stmt.put(), nullptr) != SQLITE_OK) {
        (void)exec_sql("ROLLBACK;");
        return ids;
    }

    sqlite3_stmt* s = trace_stmt.get();
    sqlite3_stmt* fs = fn_stmt.get();
    sqlite3_stmt* qs = qstat_stmt.get();
    sqlite3_stmt* hs_st = hstat_stmt.get();
    sqlite3_stmt* rs = rstat_stmt.get();
    ids.reserve(batch.size());

    for (const auto& item : batch) {
        const auto& trace = item.trace;
        const auto& analysis = item.analysis;
        const auto& raw_bytes = item.raw_bytes;

        std::string top_symbol;
        uint64_t top_self_ns = 0;
        if (!analysis.hotspots.empty()) {
            const auto& top = analysis.hotspots[0];
            top_self_ns = top.observed_self_ns;
            if (const auto* sym = find_symbol(trace, top.symbol_id); sym != nullptr) {
                top_symbol = sym->name;
            }
        }

        uint8_t stored_flags = static_cast<uint8_t>(
            trace.header.flags &
            static_cast<uint8_t>(~static_cast<uint8_t>(inspector::TraceFlags::HasMemory)));
        if (analysis.has_memory) {
            stored_flags = static_cast<uint8_t>(
                stored_flags | static_cast<uint8_t>(inspector::TraceFlags::HasMemory));
        }

        const std::string endpoint = normalize_trace_endpoint(trace.method, trace.uri);

        sqlite3_reset(s);
        sqlite3_clear_bindings(s);
        sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(trace.header.pid));
        sqlite3_bind_int(s, 2, static_cast<int>(trace.header.mode));
        sqlite3_bind_int(s, 3, static_cast<int>(stored_flags));
        sqlite3_bind_text(s, 4, trace.method.data(), static_cast<int>(trace.method.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 5, trace.uri.data(), static_cast<int>(trace.uri.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 6, endpoint.data(), static_cast<int>(endpoint.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(trace.header.wall_start_ns));
        sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(trace.header.duration_ns));
        sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(trace.header.peak_memory_bytes));
        sqlite3_bind_int64(s, 10, static_cast<sqlite3_int64>(trace.header.symbol_count));
        sqlite3_bind_int64(s, 11, static_cast<sqlite3_int64>(trace.header.event_count));
        sqlite3_bind_int64(s, 12, static_cast<sqlite3_int64>(trace.header.dropped_events));
        sqlite3_bind_int64(s, 13, static_cast<sqlite3_int64>(analysis.total_calls));
        sqlite3_bind_int(s, 14, analysis.balanced ? 1 : 0);
        sqlite3_bind_int(s, 15, analysis.incomplete ? 1 : 0);
        uint32_t query_errors = 0;
        for (const auto& q : trace.queries) {
            if ((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0) {
                ++query_errors;
            }
        }

        sqlite3_bind_int64(s, 16, static_cast<sqlite3_int64>(analysis.fiber_switches));
        sqlite3_bind_int64(s, 17, static_cast<sqlite3_int64>(analysis.query_analysis.total_queries));
        sqlite3_bind_int64(s, 18, static_cast<sqlite3_int64>(analysis.query_analysis.total_query_ns));
        sqlite3_bind_int64(s, 19, static_cast<sqlite3_int64>(analysis.query_analysis.n_plus_one_groups));
        sqlite3_bind_int64(s, 20, static_cast<sqlite3_int64>(query_errors));
        sqlite3_bind_int64(s, 21, static_cast<sqlite3_int64>(analysis.http_analysis.total_requests));
        sqlite3_bind_int64(s, 22, static_cast<sqlite3_int64>(analysis.http_analysis.total_http_ns));
        sqlite3_bind_int64(s, 23, static_cast<sqlite3_int64>(analysis.http_analysis.error_count));
        sqlite3_bind_int64(s, 24, static_cast<sqlite3_int64>(analysis.http_analysis.repeated_groups));
        sqlite3_bind_int64(s, 25, static_cast<sqlite3_int64>(analysis.error_analysis.total_errors));
        sqlite3_bind_int64(s, 26, static_cast<sqlite3_int64>(analysis.error_analysis.uncaught_count));
        sqlite3_bind_int64(s, 27, static_cast<sqlite3_int64>(analysis.redis_analysis.total_commands));
        sqlite3_bind_int64(s, 28, static_cast<sqlite3_int64>(analysis.redis_analysis.total_redis_ns));
        sqlite3_bind_int64(s, 29, static_cast<sqlite3_int64>(analysis.redis_analysis.error_count));
        sqlite3_bind_text(s, 30, top_symbol.data(), static_cast<int>(top_symbol.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 31, static_cast<sqlite3_int64>(top_self_ns));
        const std::string tid_str =
            inspector::format_trace_id(trace.trace_context.trace_id_hi, trace.trace_context.trace_id_lo);
        const std::string sid_str = inspector::format_span_id(trace.trace_context.span_id);
        const std::string pid_str = inspector::format_span_id(trace.trace_context.parent_span_id);
        const std::string& svc_str = trace.trace_context.service_name;

        sqlite3_bind_int64(s, 32, static_cast<sqlite3_int64>(trace.trigger_flags));
        sqlite3_bind_text(s, 33, tid_str.data(), static_cast<int>(tid_str.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 34, sid_str.data(), static_cast<int>(sid_str.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 35, pid_str.data(), static_cast<int>(pid_str.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 36, svc_str.data(), static_cast<int>(svc_str.size()), SQLITE_TRANSIENT);
        sqlite3_bind_blob(s, 37, raw_bytes.data(), static_cast<int>(raw_bytes.size()), SQLITE_TRANSIENT);

        if (sqlite3_step(s) != SQLITE_DONE) {
            (void)exec_sql("ROLLBACK;");
            ids.clear();
            return ids;
        }

        const int64_t trace_id = sqlite3_last_insert_rowid(db_);
        ids.push_back(trace_id);

        for (const auto& hs : analysis.hotspots) {
            const auto* sym = find_symbol(trace, hs.symbol_id);
            const char* name = (sym != nullptr) ? sym->name.c_str() : "";
            const char* filename = (sym != nullptr) ? sym->filename.c_str() : "";
            const uint32_t line = (sym != nullptr) ? sym->line : 0;

            sqlite3_reset(fs);
            sqlite3_clear_bindings(fs);
            sqlite3_bind_int64(fs, 1, trace_id);
            sqlite3_bind_int64(fs, 2, static_cast<sqlite3_int64>(hs.symbol_id));
            sqlite3_bind_text(fs, 3, name, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(fs, 4, filename, -1, SQLITE_TRANSIENT);
            sqlite3_bind_int64(fs, 5, static_cast<sqlite3_int64>(line));
            sqlite3_bind_int64(fs, 6, static_cast<sqlite3_int64>(hs.call_count));
            sqlite3_bind_int64(fs, 7, static_cast<sqlite3_int64>(hs.recursive_calls));
            sqlite3_bind_int64(fs, 8, static_cast<sqlite3_int64>(hs.unwound_calls));
            sqlite3_bind_int64(fs, 9, static_cast<sqlite3_int64>(hs.unclosed_calls));
            sqlite3_bind_int64(fs, 10, static_cast<sqlite3_int64>(hs.wall_ns));
            sqlite3_bind_int64(fs, 11, static_cast<sqlite3_int64>(hs.active_ns));
            sqlite3_bind_int64(fs, 12, static_cast<sqlite3_int64>(hs.suspended_ns));
            sqlite3_bind_int64(fs, 13, static_cast<sqlite3_int64>(hs.unobserved_ns));
            sqlite3_bind_int64(fs, 14, static_cast<sqlite3_int64>(hs.observed_self_ns));
            sqlite3_bind_int64(fs, 15, static_cast<sqlite3_int64>(hs.max_wall_ns));
            sqlite3_bind_int(fs, 16, hs.incomplete ? 1 : 0);

            if (sqlite3_step(fs) != SQLITE_DONE) {
                (void)exec_sql("ROLLBACK;");
                ids.clear();
                return ids;
            }
        }

        for (const auto& g : analysis.query_analysis.groups) {
            const char* drv = inspector::query_group_driver_str(g.has_pdo, g.has_mysqli);
            sqlite3_reset(qs);
            sqlite3_clear_bindings(qs);
            sqlite3_bind_int64(qs, 1, trace_id);
            sqlite3_bind_text(qs, 2, g.fingerprint.data(), static_cast<int>(g.fingerprint.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(qs, 3, drv, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(qs, 4, g.origin_file.data(), static_cast<int>(g.origin_file.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(qs, 5, static_cast<sqlite3_int64>(g.origin_line));
            sqlite3_bind_text(qs, 6, g.origin_func.data(), static_cast<int>(g.origin_func.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(qs, 7, static_cast<sqlite3_int64>(g.count));
            sqlite3_bind_int64(qs, 8, static_cast<sqlite3_int64>(g.total_ns));
            sqlite3_bind_int64(qs, 9, static_cast<sqlite3_int64>(g.max_ns));
            sqlite3_bind_int64(qs, 10, static_cast<sqlite3_int64>(g.error_count));
            sqlite3_bind_int(qs, 11, g.is_n_plus_one ? 1 : 0);
            if (sqlite3_step(qs) != SQLITE_DONE) {
                (void)exec_sql("ROLLBACK;");
                ids.clear();
                return ids;
            }
        }

        for (const auto& g : analysis.http_analysis.groups) {
            sqlite3_reset(hs_st);
            sqlite3_clear_bindings(hs_st);
            sqlite3_bind_int64(hs_st, 1, trace_id);
            sqlite3_bind_text(hs_st, 2, g.method.data(), static_cast<int>(g.method.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(hs_st, 3, g.host.data(), static_cast<int>(g.host.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(hs_st, 4, g.endpoint.data(), static_cast<int>(g.endpoint.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(hs_st, 5, g.origin_file.data(), static_cast<int>(g.origin_file.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(hs_st, 6, static_cast<sqlite3_int64>(g.origin_line));
            sqlite3_bind_text(hs_st, 7, g.origin_func.data(), static_cast<int>(g.origin_func.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(hs_st, 8, static_cast<sqlite3_int64>(g.count));
            sqlite3_bind_int64(hs_st, 9, static_cast<sqlite3_int64>(g.total_ns));
            sqlite3_bind_int64(hs_st, 10, static_cast<sqlite3_int64>(g.max_ns));
            sqlite3_bind_int64(hs_st, 11, static_cast<sqlite3_int64>(g.error_count));
            sqlite3_bind_int(hs_st, 12, g.is_repeated ? 1 : 0);
            if (sqlite3_step(hs_st) != SQLITE_DONE) {
                (void)exec_sql("ROLLBACK;");
                ids.clear();
                return ids;
            }
        }

        for (const auto& g : analysis.redis_analysis.groups) {
            const char* cli = inspector::redis_client_str(g.client);
            sqlite3_reset(rs);
            sqlite3_clear_bindings(rs);
            sqlite3_bind_int64(rs, 1, trace_id);
            sqlite3_bind_text(rs, 2, g.command.data(), static_cast<int>(g.command.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(rs, 3, g.key_pattern.data(), static_cast<int>(g.key_pattern.size()), SQLITE_TRANSIENT);
            sqlite3_bind_text(rs, 4, cli, -1, SQLITE_TRANSIENT);
            sqlite3_bind_text(rs, 5, g.origin_file.data(), static_cast<int>(g.origin_file.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(rs, 6, static_cast<sqlite3_int64>(g.origin_line));
            sqlite3_bind_text(rs, 7, g.origin_func.data(), static_cast<int>(g.origin_func.size()), SQLITE_TRANSIENT);
            sqlite3_bind_int64(rs, 8, static_cast<sqlite3_int64>(g.count));
            sqlite3_bind_int64(rs, 9, static_cast<sqlite3_int64>(g.total_ns));
            sqlite3_bind_int64(rs, 10, static_cast<sqlite3_int64>(g.max_ns));
            sqlite3_bind_int64(rs, 11, static_cast<sqlite3_int64>(g.error_count));
            sqlite3_bind_int64(rs, 12, static_cast<sqlite3_int64>(g.hit_count));
            sqlite3_bind_int64(rs, 13, static_cast<sqlite3_int64>(g.miss_count));
            sqlite3_bind_int(rs, 14, g.is_repeated ? 1 : 0);
            if (sqlite3_step(rs) != SQLITE_DONE) {
                (void)exec_sql("ROLLBACK;");
                ids.clear();
                return ids;
            }
        }
    }

    if (!exec_sql("COMMIT;")) {
        (void)exec_sql("ROLLBACK;");
        ids.clear();
        return ids;
    }

    return ids;
}

namespace {

StoredTraceSummary read_summary_row(sqlite3_stmt* s) {
    StoredTraceSummary row;
    row.id = sqlite3_column_int64(s, 0);
    row.pid = static_cast<uint32_t>(sqlite3_column_int64(s, 1));
    row.mode = static_cast<uint8_t>(sqlite3_column_int(s, 2));
    row.flags = static_cast<uint8_t>(sqlite3_column_int(s, 3));
    const auto* method = reinterpret_cast<const char*>(sqlite3_column_text(s, 4));
    const auto* uri = reinterpret_cast<const char*>(sqlite3_column_text(s, 5));
    const auto* ep = reinterpret_cast<const char*>(sqlite3_column_text(s, 6));
    row.method = method != nullptr ? method : "";
    row.uri = uri != nullptr ? uri : "";
    row.endpoint = (ep != nullptr && ep[0] != '\0') ? std::string(ep)
                                                    : normalize_trace_endpoint(row.method, row.uri);
    row.wall_start_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
    row.duration_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
    row.peak_memory_bytes = static_cast<uint64_t>(sqlite3_column_int64(s, 9));
    row.symbol_count = static_cast<uint32_t>(sqlite3_column_int64(s, 10));
    row.event_count = static_cast<uint32_t>(sqlite3_column_int64(s, 11));
    row.dropped_events = static_cast<uint64_t>(sqlite3_column_int64(s, 12));
    row.total_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 13));
    row.balanced = sqlite3_column_int(s, 14) != 0;
    row.incomplete = sqlite3_column_int(s, 15) != 0;
    row.fiber_switches = static_cast<uint32_t>(sqlite3_column_int64(s, 16));
    row.query_count = static_cast<uint32_t>(sqlite3_column_int64(s, 17));
    row.query_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 18));
    row.n_plus_one_count = static_cast<uint32_t>(sqlite3_column_int64(s, 19));
    row.query_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 20));
    row.http_count = static_cast<uint32_t>(sqlite3_column_int64(s, 21));
    row.http_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 22));
    row.http_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 23));
    row.http_repeated_count = static_cast<uint32_t>(sqlite3_column_int64(s, 24));
    row.error_count = static_cast<uint32_t>(sqlite3_column_int64(s, 25));
    row.uncaught_count = static_cast<uint32_t>(sqlite3_column_int64(s, 26));
    row.redis_count = static_cast<uint32_t>(sqlite3_column_int64(s, 27));
    row.redis_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 28));
    row.redis_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 29));
    const auto* top_sym = reinterpret_cast<const char*>(sqlite3_column_text(s, 30));
    row.top_symbol = top_sym != nullptr ? top_sym : "";
    row.top_self_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 31));
    row.pinned = sqlite3_column_int(s, 32) != 0;
    row.created_at = sqlite3_column_int64(s, 33);
    row.trigger_flags = static_cast<uint32_t>(sqlite3_column_int64(s, 34));
    const auto* tid = reinterpret_cast<const char*>(sqlite3_column_text(s, 35));
    const auto* sid = reinterpret_cast<const char*>(sqlite3_column_text(s, 36));
    const auto* psid = reinterpret_cast<const char*>(sqlite3_column_text(s, 37));
    const auto* svc = reinterpret_cast<const char*>(sqlite3_column_text(s, 38));
    row.trace_id = tid != nullptr ? tid : "";
    row.span_id = sid != nullptr ? sid : "";
    row.parent_span_id = psid != nullptr ? psid : "";
    row.service_name = svc != nullptr ? svc : "";
    return row;
}

uint64_t file_size_or_zero(const std::string& path) noexcept {
    if (path.empty() || path == ":memory:") {
        return 0;
    }
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0 || st.st_size < 0) {
        return 0;
    }
    return static_cast<uint64_t>(st.st_size);
}

uint64_t linear_percentile(const std::vector<uint64_t>& sorted, double p) noexcept {
    if (sorted.empty()) {
        return 0;
    }
    if (sorted.size() == 1) {
        return sorted[0];
    }
    const double clamped = std::clamp(p, 0.0, 1.0);
    const double idx = clamped * static_cast<double>(sorted.size() - 1);
    const size_t lo = static_cast<size_t>(std::floor(idx));
    const size_t hi = static_cast<size_t>(std::ceil(idx));
    if (lo == hi) {
        return sorted[lo];
    }
    const double frac = idx - static_cast<double>(lo);
    const double val = static_cast<double>(sorted[lo]) +
                       frac * (static_cast<double>(sorted[hi]) - static_cast<double>(sorted[lo]));
    return static_cast<uint64_t>(std::llround(val));
}

bool row_has_any_error(const StoredTraceSummary& r) noexcept {
    return r.error_count > 0 || r.query_errors > 0 || r.http_errors > 0 || r.redis_errors > 0;
}

}  // namespace

std::vector<StoredTraceSummary> Storage::list_traces(size_t limit,
                                                     std::string_view uri_filter,
                                                     int64_t after_id,
                                                     bool pinned_only,
                                                     bool errors_only,
                                                     bool redis_only,
                                                     bool triggered_only,
                                                     std::string_view trace_id_filter) const {
    std::vector<StoredTraceSummary> out;
    if (db_ == nullptr) {
        return out;
    }

    constexpr const char* kListSql =
        "SELECT id, pid, mode, flags, method, uri, endpoint, wall_start_ns, duration_ns, "
        "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
        "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
        "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, pinned, created_at, trigger_flags, "
        "trace_id, span_id, parent_span_id, service_name "
        "FROM traces "
        "WHERE (?2 = '' OR instr(lower(uri), lower(?2)) > 0) "
        "  AND (?3 <= 0 OR id > ?3) "
        "  AND (?4 = 0 OR pinned != 0) "
        "  AND (?5 = 0 OR error_count > 0) "
        "  AND (?6 = 0 OR redis_count > 0) "
        "  AND (?7 = 0 OR trigger_flags != 0) "
        "  AND (?8 = '' OR trace_id = ?8) "
        "ORDER BY id DESC LIMIT ?1;";

    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, kListSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return out;
    }

    sqlite3_stmt* s = stmt.get();
    sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(limit));
    sqlite3_bind_text(s,
                      2,
                      uri_filter.empty() ? "" : uri_filter.data(),
                      static_cast<int>(uri_filter.size()),
                      SQLITE_TRANSIENT);
    sqlite3_bind_int64(s, 3, after_id);
    sqlite3_bind_int(s, 4, pinned_only ? 1 : 0);
    sqlite3_bind_int(s, 5, errors_only ? 1 : 0);
    sqlite3_bind_int(s, 6, redis_only ? 1 : 0);
    sqlite3_bind_int(s, 7, triggered_only ? 1 : 0);
    sqlite3_bind_text(s,
                      8,
                      trace_id_filter.empty() ? "" : trace_id_filter.data(),
                      static_cast<int>(trace_id_filter.size()),
                      SQLITE_TRANSIENT);

    while (sqlite3_step(s) == SQLITE_ROW) {
        out.push_back(read_summary_row(s));
    }

    return out;
}

bool Storage::get_trace_summary(int64_t trace_id, StoredTraceSummary& out) const {
    if (db_ == nullptr) {
        return false;
    }

    constexpr const char* kOneSql =
        "SELECT id, pid, mode, flags, method, uri, endpoint, wall_start_ns, duration_ns, "
        "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
        "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
        "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, pinned, created_at, trigger_flags, "
        "trace_id, span_id, parent_span_id, service_name "
        "FROM traces WHERE id = ?1;";

    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, kOneSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_int64(stmt.get(), 1, trace_id);
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return false;
    }
    out = read_summary_row(stmt.get());
    return true;
}

std::vector<StoredFunctionRow> Storage::list_functions(int64_t trace_id) const {
    std::vector<StoredFunctionRow> out;
    if (db_ == nullptr) {
        return out;
    }

    constexpr const char* kFnSql =
        "SELECT symbol_id, name, filename, line, call_count, recursive_calls, "
        "unwound_calls, unclosed_calls, wall_ns, active_ns, suspended_ns, "
        "unobserved_ns, observed_self_ns, max_wall_ns, incomplete "
        "FROM trace_functions WHERE trace_id = ?1 "
        "ORDER BY observed_self_ns DESC, active_ns DESC;";

    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, kFnSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return out;
    }
    sqlite3_bind_int64(stmt.get(), 1, trace_id);

    sqlite3_stmt* s = stmt.get();
    while (sqlite3_step(s) == SQLITE_ROW) {
        StoredFunctionRow row;
        row.symbol_id = static_cast<uint32_t>(sqlite3_column_int64(s, 0));
        const auto* name = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
        const auto* filename = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
        row.name = name != nullptr ? name : "";
        row.filename = filename != nullptr ? filename : "";
        row.line = static_cast<uint32_t>(sqlite3_column_int64(s, 3));
        row.call_count = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
        row.recursive_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
        row.unwound_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
        row.unclosed_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
        row.wall_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
        row.active_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 9));
        row.suspended_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
        row.unobserved_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
        row.observed_self_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 12));
        row.max_wall_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 13));
        row.incomplete = sqlite3_column_int(s, 14) != 0;
        out.push_back(std::move(row));
    }
    return out;
}

bool Storage::set_trace_pinned(int64_t trace_id, bool pinned, bool* found_out) {
    if (found_out != nullptr) {
        *found_out = false;
    }
    if (db_ == nullptr || trace_id <= 0) {
        return false;
    }
    StmtGuard stmt;
    constexpr const char* kPinSql = "UPDATE traces SET pinned = ?1 WHERE id = ?2;";
    if (sqlite3_prepare_v2(db_, kPinSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return false;
    }
    sqlite3_bind_int(stmt.get(), 1, pinned ? 1 : 0);
    sqlite3_bind_int64(stmt.get(), 2, trace_id);
    if (sqlite3_step(stmt.get()) != SQLITE_DONE) {
        return false;
    }
    if (found_out != nullptr) {
        *found_out = sqlite3_changes(db_) > 0;
    }
    return true;
}

bool Storage::clear_traces(bool include_pinned) {
    if (db_ == nullptr) {
        return false;
    }
    const char* sql =
        include_pinned ? "DELETE FROM traces;" : "DELETE FROM traces WHERE pinned = 0;";
    if (!exec_sql(sql)) {
        return false;
    }
    (void)incremental_vacuum(2048);
    (void)checkpoint_wal(true);
    return true;
}

int64_t Storage::query_pragma_i64(const char* pragma_sql) const {
    if (db_ == nullptr) {
        return 0;
    }
    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, pragma_sql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return 0;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return 0;
    }
    return sqlite3_column_int64(stmt.get(), 0);
}

bool Storage::checkpoint_wal(bool truncate, bool* busy_out) {
    if (busy_out != nullptr) {
        *busy_out = false;
    }
    if (db_ == nullptr) {
        return false;
    }

    struct BusyTimeoutGuard {
        sqlite3* db;
        ~BusyTimeoutGuard() { sqlite3_busy_timeout(db, 5000); }
    } guard{db_};

    // Bound checkpoint wait so an external SQLite reader cannot stall the ingest worker
    // for the full 5s busy_timeout.
    sqlite3_busy_timeout(db_, truncate ? 50 : 0);
    const int mode = truncate ? SQLITE_CHECKPOINT_TRUNCATE : SQLITE_CHECKPOINT_PASSIVE;
    int log_frames = 0;
    int ckpt_frames = 0;
    const int rc = sqlite3_wal_checkpoint_v2(db_, nullptr, mode, &log_frames, &ckpt_frames);
    if (rc == SQLITE_OK && (log_frames <= 0 || ckpt_frames >= log_frames)) {
        return true;
    }
    if (rc == SQLITE_BUSY || rc == SQLITE_LOCKED ||
        (rc == SQLITE_OK && log_frames > 0 && ckpt_frames < log_frames)) {
        if (truncate) {
            sqlite3_busy_timeout(db_, 0);
            (void)sqlite3_wal_checkpoint_v2(
                db_, nullptr, SQLITE_CHECKPOINT_PASSIVE, &log_frames, &ckpt_frames);
        }
        if (busy_out != nullptr) {
            *busy_out = true;
        }
        return false;
    }
    return false;
}

bool Storage::incremental_vacuum(uint32_t max_pages) {
    if (db_ == nullptr || max_pages == 0) {
        return false;
    }
    char sql[64];
    std::snprintf(sql, sizeof(sql), "PRAGMA incremental_vacuum(%u);", max_pages);
    return exec_sql(sql);
}

int64_t Storage::count_pinned_traces() const {
    if (db_ == nullptr) {
        return -1;
    }
    StmtGuard stmt;
    if (sqlite3_prepare_v2(
            db_, "SELECT COUNT(*) FROM traces WHERE pinned != 0;", -1, stmt.put(), nullptr) !=
        SQLITE_OK) {
        return -1;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return -1;
    }
    return sqlite3_column_int64(stmt.get(), 0);
}

StorageMetrics Storage::get_metrics() const {
    StorageMetrics m;
    if (db_ == nullptr) {
        return m;
    }

    {
        StmtGuard stmt;
        constexpr const char* kCntSql =
            "SELECT COUNT(*), COALESCE(SUM(CASE WHEN pinned != 0 THEN 1 ELSE 0 END), 0) "
            "FROM traces;";
        if (sqlite3_prepare_v2(db_, kCntSql, -1, stmt.put(), nullptr) == SQLITE_OK &&
            sqlite3_step(stmt.get()) == SQLITE_ROW) {
            m.trace_count = sqlite3_column_int64(stmt.get(), 0);
            m.pinned_count = sqlite3_column_int64(stmt.get(), 1);
            m.unpinned_count = std::max<int64_t>(0, m.trace_count - m.pinned_count);
        }
    }

    const uint64_t page_size =
        static_cast<uint64_t>(std::max<int64_t>(0, query_pragma_i64("PRAGMA page_size;")));
    const uint64_t page_count =
        static_cast<uint64_t>(std::max<int64_t>(0, query_pragma_i64("PRAGMA page_count;")));
    const uint64_t freelist_count =
        static_cast<uint64_t>(std::max<int64_t>(0, query_pragma_i64("PRAGMA freelist_count;")));
    m.auto_vacuum_mode = static_cast<int>(query_pragma_i64("PRAGMA auto_vacuum;"));

    m.db_file_bytes = file_size_or_zero(db_path_);
    m.wal_file_bytes = file_size_or_zero(db_path_ + "-wal");
    m.shm_file_bytes = file_size_or_zero(db_path_ + "-shm");
    m.disk_bytes = m.db_file_bytes + m.wal_file_bytes + m.shm_file_bytes;
    m.reclaimable_bytes = freelist_count * page_size;
    const uint64_t live_pages = (page_count > freelist_count) ? (page_count - freelist_count) : 0;
    m.active_bytes = live_pages * page_size + m.wal_file_bytes;
    return m;
}

uint64_t Storage::delete_unpinned_ids(const std::vector<int64_t>& ids,
                                      std::vector<int64_t>* deleted_ids_out,
                                      bool* ok_out) {
    if (ok_out != nullptr) {
        *ok_out = true;
    }
    if (db_ == nullptr) {
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }
    if (ids.empty()) {
        return 0;
    }

    if (!exec_sql("BEGIN IMMEDIATE;")) {
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }

    StmtGuard del;
    constexpr const char* kDelSql = "DELETE FROM traces WHERE id = ?1 AND pinned = 0;";
    if (sqlite3_prepare_v2(db_, kDelSql, -1, del.put(), nullptr) != SQLITE_OK) {
        (void)exec_sql("ROLLBACK;");
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }

    std::vector<int64_t> committed_ids;
    if (deleted_ids_out != nullptr) {
        committed_ids.reserve(ids.size());
    }
    uint64_t removed = 0;
    bool ok = true;
    for (const int64_t id : ids) {
        sqlite3_reset(del.get());
        sqlite3_clear_bindings(del.get());
        sqlite3_bind_int64(del.get(), 1, id);
        if (sqlite3_step(del.get()) != SQLITE_DONE) {
            ok = false;
            break;
        }
        if (sqlite3_changes(db_) > 0) {
            ++removed;
            if (deleted_ids_out != nullptr) {
                committed_ids.push_back(id);
            }
        }
    }

    if (!ok || !exec_sql("COMMIT;")) {
        (void)exec_sql("ROLLBACK;");
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }
    if (deleted_ids_out != nullptr) {
        deleted_ids_out->insert(
            deleted_ids_out->end(), committed_ids.begin(), committed_ids.end());
    }
    return removed;
}

uint64_t Storage::delete_unpinned_batch(uint32_t limit,
                                        int64_t max_created_at_exclusive,
                                        std::vector<int64_t>* deleted_ids_out,
                                        bool* ok_out) {
    if (ok_out != nullptr) {
        *ok_out = true;
    }
    if (db_ == nullptr) {
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }
    if (limit == 0) {
        return 0;
    }

    std::vector<int64_t> ids;
    ids.reserve(limit);

    {
        StmtGuard sel;
        const char* sel_sql =
            (max_created_at_exclusive > 0)
                ? "SELECT id FROM traces WHERE pinned = 0 AND created_at < ?1 "
                  "ORDER BY id ASC LIMIT ?2;"
                : "SELECT id FROM traces WHERE pinned = 0 ORDER BY id ASC LIMIT ?1;";
        if (sqlite3_prepare_v2(db_, sel_sql, -1, sel.put(), nullptr) != SQLITE_OK) {
            if (ok_out != nullptr) {
                *ok_out = false;
            }
            return 0;
        }
        if (max_created_at_exclusive > 0) {
            sqlite3_bind_int64(sel.get(), 1, max_created_at_exclusive);
            sqlite3_bind_int64(sel.get(), 2, static_cast<sqlite3_int64>(limit));
        } else {
            sqlite3_bind_int64(sel.get(), 1, static_cast<sqlite3_int64>(limit));
        }
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(sel.get())) == SQLITE_ROW) {
            ids.push_back(sqlite3_column_int64(sel.get(), 0));
        }
        if (step_rc != SQLITE_DONE) {
            if (ok_out != nullptr) {
                *ok_out = false;
            }
            return 0;
        }
    }

    return delete_unpinned_ids(ids, deleted_ids_out, ok_out);
}

uint64_t Storage::delete_unpinned_for_bytes(uint32_t max_rows,
                                            uint64_t target_bytes,
                                            std::vector<int64_t>* deleted_ids_out,
                                            bool* ok_out) {
    if (ok_out != nullptr) {
        *ok_out = true;
    }
    if (db_ == nullptr) {
        if (ok_out != nullptr) {
            *ok_out = false;
        }
        return 0;
    }
    if (max_rows == 0) {
        return 0;
    }

    std::vector<int64_t> ids;
    ids.reserve(std::min<uint32_t>(max_rows, 64));

    {
        StmtGuard sel;
        constexpr const char* kSelSql =
            "SELECT id, COALESCE(LENGTH(raw_trace), 0) FROM traces "
            "WHERE pinned = 0 ORDER BY id ASC LIMIT ?1;";
        if (sqlite3_prepare_v2(db_, kSelSql, -1, sel.put(), nullptr) != SQLITE_OK) {
            if (ok_out != nullptr) {
                *ok_out = false;
            }
            return 0;
        }
        sqlite3_bind_int64(sel.get(), 1, static_cast<sqlite3_int64>(max_rows));

        uint64_t est_reclaimed = 0;
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(sel.get())) == SQLITE_ROW) {
            const int64_t id = sqlite3_column_int64(sel.get(), 0);
            const int64_t blob_len = std::max<int64_t>(0, sqlite3_column_int64(sel.get(), 1));
            ids.push_back(id);
            est_reclaimed += static_cast<uint64_t>(blob_len) + 256ULL;
            if (target_bytes > 0 && est_reclaimed >= target_bytes) {
                break;
            }
        }
        if (step_rc != SQLITE_ROW && step_rc != SQLITE_DONE) {
            if (ok_out != nullptr) {
                *ok_out = false;
            }
            return 0;
        }
    }

    return delete_unpinned_ids(ids, deleted_ids_out, ok_out);
}

CleanupStats Storage::enforce_retention(const RetentionPolicy& policy,
                                        int64_t now_epoch_sec,
                                        std::vector<int64_t>* deleted_ids_out) {
    CleanupStats st;
    if (db_ == nullptr) {
        st.ok = false;
        return st;
    }

    const int64_t now_sec = (now_epoch_sec > 0) ? now_epoch_sec : static_cast<int64_t>(std::time(nullptr));
    const uint64_t now_u = (now_sec > 0) ? static_cast<uint64_t>(now_sec) : 0;
    st.last_cleanup_ts = now_sec;
    const uint32_t batch_size = std::max<uint32_t>(1, policy.cleanup_batch_size);
    const uint32_t vac_pages = std::max<uint32_t>(64, policy.vacuum_pages_per_sweep);
    constexpr uint32_t kMaxBatchesPerPhase = 32;

    // 1. Time-based retention: delete unpinned traces older than retention_seconds.
    //    Use unsigned comparison so huge retention_seconds never wraps signed cutoff.
    if (policy.retention_seconds > 0 && policy.retention_seconds < now_u) {
        const int64_t cutoff = static_cast<int64_t>(now_u - policy.retention_seconds);
        if (cutoff > 0) {
            for (uint32_t b = 0; b < kMaxBatchesPerPhase; ++b) {
                bool batch_ok = true;
                const uint64_t n =
                    delete_unpinned_batch(batch_size, cutoff, deleted_ids_out, &batch_ok);
                if (!batch_ok) {
                    st.ok = false;
                    return st;
                }
                st.deleted_by_age += n;
                st.deleted_total += n;
                if (n < batch_size) {
                    break;
                }
            }
        }
    }

    // 2. Count-based retention: keep at most max_traces total (skipping pinned traces).
    if (policy.max_traces > 0) {
        for (uint32_t b = 0; b < kMaxBatchesPerPhase; ++b) {
            const StorageMetrics m = get_metrics();
            const uint64_t count_u = (m.trace_count > 0) ? static_cast<uint64_t>(m.trace_count) : 0;
            if (count_u <= policy.max_traces) {
                break;
            }
            if (m.unpinned_count <= 0) {
                if (m.pinned_count > 0) {
                    st.pinned_blocked = true;
                }
                break;
            }
            const uint64_t excess = count_u - policy.max_traces;
            const uint32_t to_del = static_cast<uint32_t>(std::min<uint64_t>(
                {excess, static_cast<uint64_t>(m.unpinned_count), static_cast<uint64_t>(batch_size)}));
            bool batch_ok = true;
            const uint64_t n = delete_unpinned_batch(to_del, 0, deleted_ids_out, &batch_ok);
            if (!batch_ok) {
                st.ok = false;
                return st;
            }
            st.deleted_by_count += n;
            st.deleted_total += n;
            if (n == 0) {
                break;
            }
        }
        const StorageMetrics after_cnt = get_metrics();
        const uint64_t after_u =
            (after_cnt.trace_count > 0) ? static_cast<uint64_t>(after_cnt.trace_count) : 0;
        if (after_u > policy.max_traces && after_cnt.unpinned_count <= 0 &&
            after_cnt.pinned_count > 0) {
            st.pinned_blocked = true;
        }
    }

    // 3. Size-based retention: reclaim freelist/WAL first, then evict oldest unpinned rows
    //    sized to the actual byte excess (never evicting solely due to reader-pinned WAL).
    if (policy.max_db_size_bytes > 0) {
        auto live_db_bytes = [](const StorageMetrics& x) noexcept -> uint64_t {
            return (x.active_bytes >= x.wal_file_bytes) ? (x.active_bytes - x.wal_file_bytes) : 0;
        };

        StorageMetrics m = get_metrics();
        if (m.active_bytes > policy.max_db_size_bytes || m.disk_bytes > policy.max_db_size_bytes) {
            if (m.reclaimable_bytes > 0 && incremental_vacuum(vac_pages * 4)) {
                ++st.vacuum_steps;
                // Moving live pages can create a new WAL even if it was empty at entry.
                m = get_metrics();
            }
            if (m.wal_file_bytes > 0 && checkpoint_wal(true)) {
                ++st.wal_checkpoints;
            }
            m = get_metrics();
        }

        // WAL frames can duplicate live pages. Use disk/WAL size to trigger maintenance,
        // but require excess live data before removing any user traces.
        for (uint32_t b = 0;
             b < kMaxBatchesPerPhase && live_db_bytes(m) > policy.max_db_size_bytes;
             ++b) {
            if (m.unpinned_count <= 0) {
                if (m.pinned_count > 0) {
                    st.pinned_blocked = true;
                }
                break;
            }
            const uint64_t excess_bytes = live_db_bytes(m) - policy.max_db_size_bytes;
            const uint32_t max_rows = static_cast<uint32_t>(
                std::min<uint64_t>(static_cast<uint64_t>(batch_size),
                                   static_cast<uint64_t>(m.unpinned_count)));
            bool batch_ok = true;
            const uint64_t n =
                delete_unpinned_for_bytes(max_rows, excess_bytes, deleted_ids_out, &batch_ok);
            if (!batch_ok) {
                st.ok = false;
                return st;
            }
            st.deleted_by_size += n;
            st.deleted_total += n;
            if (n == 0) {
                break;
            }
            if (incremental_vacuum(vac_pages * 4)) {
                ++st.vacuum_steps;
            }
            if (checkpoint_wal(true)) {
                ++st.wal_checkpoints;
            }
            m = get_metrics();
        }
        if (live_db_bytes(m) > policy.max_db_size_bytes && m.unpinned_count <= 0 &&
            m.pinned_count > 0) {
            st.pinned_blocked = true;
        }
    }

    // 4. Post-cleanup maintenance: reclaim freed pages and truncate WAL if rows were deleted
    //    or if WAL / freelist has grown noticeably.
    if (st.deleted_total > 0) {
        if (incremental_vacuum(vac_pages)) {
            ++st.vacuum_steps;
        }
        if (checkpoint_wal(true)) {
            ++st.wal_checkpoints;
        }
    } else {
        const StorageMetrics m = get_metrics();
        if (m.reclaimable_bytes >= 8ULL * 1024 * 1024 && incremental_vacuum(vac_pages)) {
            ++st.vacuum_steps;
        }
        if (m.wal_file_bytes >= 16ULL * 1024 * 1024 && checkpoint_wal(false)) {
            ++st.wal_checkpoints;
        }
    }

    return st;
}

bool Storage::get_trace_blob(int64_t trace_id, std::vector<uint8_t>& out) const {
    out.clear();
    if (db_ == nullptr) {
        return false;
    }

    constexpr const char* kBlobSql = "SELECT raw_trace FROM traces WHERE id = ?1;";
    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, kBlobSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
        return false;
    }

    sqlite3_stmt* s = stmt.get();
    sqlite3_bind_int64(s, 1, trace_id);
    if (sqlite3_step(s) != SQLITE_ROW) {
        return false;
    }

    const auto* blob = static_cast<const uint8_t*>(sqlite3_column_blob(s, 0));
    const int size = sqlite3_column_bytes(s, 0);
    if (blob != nullptr && size > 0) {
        out.assign(blob, blob + size);
    }
    return true;
}

int64_t Storage::count_traces() const {
    if (db_ == nullptr) {
        return -1;
    }
    StmtGuard stmt;
    if (sqlite3_prepare_v2(db_, "SELECT COUNT(*) FROM traces;", -1, stmt.put(), nullptr) != SQLITE_OK) {
        return -1;
    }
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return -1;
    }
    return sqlite3_column_int64(stmt.get(), 0);
}

int64_t Storage::count_functions(int64_t trace_id) const {
    if (db_ == nullptr) {
        return -1;
    }
    StmtGuard stmt;
    if (sqlite3_prepare_v2(
            db_, "SELECT COUNT(*) FROM trace_functions WHERE trace_id = ?1;", -1, stmt.put(), nullptr) !=
        SQLITE_OK) {
        return -1;
    }
    sqlite3_bind_int64(stmt.get(), 1, trace_id);
    if (sqlite3_step(stmt.get()) != SQLITE_ROW) {
        return -1;
    }
    return sqlite3_column_int64(stmt.get(), 0);
}

TrendsResult Storage::get_trends(const TrendsQuery& query) const {
    TrendsResult res;
    res.window_seconds = query.window_seconds > 0 ? query.window_seconds : 0;
    res.endpoint_filter = query.endpoint_filter;
    res.sort_by = query.sort_by.empty() ? "p95" : query.sort_by;

    const int64_t now_ts =
        (query.now_epoch_sec > 0) ? query.now_epoch_sec : static_cast<int64_t>(std::time(nullptr));
    const int64_t since_ts =
        (res.window_seconds > 0) ? std::max<int64_t>(0, now_ts - res.window_seconds) : 0;
    res.since_ts = since_ts;
    res.until_ts = now_ts;

    if (db_ == nullptr) {
        res.ok = false;
        return res;
    }

    constexpr size_t kMaxTrendsScan = 50000;
    res.scan_limit = kMaxTrendsScan;
    const size_t limit = std::clamp<size_t>(query.limit == 0 ? 50 : query.limit, 1, 200);
    const size_t requested_buckets =
        std::clamp<size_t>(query.bucket_count == 0 ? 30 : query.bucket_count, 4, 120);

    // Hold a single SQLite read transaction across all four SELECT queries so WAL
    // concurrent writers and retention sweeps never cause overview/offender snapshot skew.
    struct ReadTxGuard {
        const Storage* self = nullptr;
        bool active = false;
        ~ReadTxGuard() {
            if (active && self != nullptr) {
                (void)self->exec_sql("ROLLBACK;");
            }
        }
        void commit() {
            if (active && self != nullptr) {
                (void)self->exec_sql("COMMIT;");
                active = false;
            }
        }
    };
    ReadTxGuard tx{this, exec_sql("BEGIN DEFERRED;")};
    if (!tx.active) {
        res.ok = false;
        return res;
    }

    // 1. Load trace summary rows in the requested window (bounded to latest 50,000 traces;
    //    fetch +1 row to detect truncation).
    constexpr const char* kTracesSql =
        "SELECT id, pid, mode, flags, method, uri, endpoint, wall_start_ns, duration_ns, "
        "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
        "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
        "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, pinned, created_at, trigger_flags, "
        "trace_id, span_id, parent_span_id, service_name "
        "FROM traces "
        "WHERE (?1 <= 0 OR created_at >= ?1) "
        "  AND created_at <= ?2 "
        "  AND (?3 = '' OR endpoint = ?3) "
        "ORDER BY created_at DESC, id DESC LIMIT 50001;";

    std::vector<StoredTraceSummary> rows;
    {
        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, kTracesSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
            res.ok = false;
            return res;
        }
        sqlite3_stmt* s = stmt.get();
        sqlite3_bind_int64(s, 1, since_ts);
        sqlite3_bind_int64(s, 2, now_ts);
        sqlite3_bind_text(s,
                          3,
                          query.endpoint_filter.empty() ? "" : query.endpoint_filter.data(),
                          static_cast<int>(query.endpoint_filter.size()),
                          SQLITE_TRANSIENT);
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(s)) == SQLITE_ROW) {
            rows.push_back(read_summary_row(s));
        }
        if (step_rc != SQLITE_DONE) {
            res.ok = false;
            return res;
        }
    }
    if (rows.size() > kMaxTrendsScan) {
        res.truncated = true;
        rows.resize(kMaxTrendsScan);
    }

    // Reverse into chronological order (created_at ASC, id ASC).
    std::reverse(rows.begin(), rows.end());

    if (!rows.empty()) {
        // Recent traces (top 10 latest) and slowest traces (top 10 slowest).
        const size_t recent_n = std::min<size_t>(rows.size(), 10);
        res.recent_traces.reserve(recent_n);
        for (size_t i = 0; i < recent_n; ++i) {
            res.recent_traces.push_back(rows[rows.size() - 1 - i]);
        }

        std::vector<size_t> slow_idx(rows.size());
        for (size_t i = 0; i < rows.size(); ++i) slow_idx[i] = i;
        const size_t slow_n = std::min<size_t>(rows.size(), 10);
        std::partial_sort(slow_idx.begin(),
                          slow_idx.begin() + static_cast<std::ptrdiff_t>(slow_n),
                          slow_idx.end(),
                          [&](size_t a, size_t b) {
                              if (rows[a].duration_ns != rows[b].duration_ns) {
                                  return rows[a].duration_ns > rows[b].duration_ns;
                              }
                              return rows[a].id > rows[b].id;
                          });
        res.slowest_traces.reserve(slow_n);
        for (size_t i = 0; i < slow_n; ++i) {
            res.slowest_traces.push_back(rows[slow_idx[i]]);
        }

        // Compute overall overview + group by normalized endpoint.
        struct EpAccum {
            std::string endpoint;
            std::string method;
            std::vector<uint64_t> chrono_durs;
            uint64_t total_ns = 0;
            uint64_t total_mem = 0;
            uint64_t total_queries = 0;
            uint64_t total_http = 0;
            uint64_t total_redis = 0;
            uint64_t n1_reqs = 0;
            uint64_t sql_err_reqs = 0;
            uint64_t http_err_reqs = 0;
            uint64_t redis_err_reqs = 0;
            uint64_t err_reqs = 0;
            int64_t last_trace_id = 0;
            int64_t slowest_trace_id = 0;
            uint64_t slowest_ns = 0;
            int64_t last_seen_at = 0;
        };

        std::vector<uint64_t> all_durs;
        all_durs.reserve(rows.size());
        uint64_t sum_dur = 0;
        uint64_t sum_mem = 0;
        uint64_t max_mem = 0;
        std::unordered_map<std::string, size_t> ep_map;
        std::vector<EpAccum> ep_accums;

        int64_t min_ts = rows.front().created_at;
        int64_t max_ts = rows.front().created_at;

        for (const auto& r : rows) {
            if (r.created_at < min_ts) min_ts = r.created_at;
            if (r.created_at > max_ts) max_ts = r.created_at;

            all_durs.push_back(r.duration_ns);
            sum_dur += r.duration_ns;
            sum_mem += r.peak_memory_bytes;
            if (r.peak_memory_bytes > max_mem) max_mem = r.peak_memory_bytes;

            const bool has_err = row_has_any_error(r);
            if (has_err) ++res.overview.error_requests;
            if (r.n_plus_one_count > 0) ++res.overview.n_plus_one_requests;
            res.overview.total_queries += r.query_count;
            res.overview.total_http += r.http_count;
            res.overview.total_redis += r.redis_count;

            auto it = ep_map.find(r.endpoint);
            size_t eidx = 0;
            if (it == ep_map.end()) {
                eidx = ep_accums.size();
                ep_map.emplace(r.endpoint, eidx);
                EpAccum acc;
                acc.endpoint = r.endpoint;
                acc.method = r.method;
                ep_accums.push_back(std::move(acc));
            } else {
                eidx = it->second;
            }

            auto& acc = ep_accums[eidx];
            acc.chrono_durs.push_back(r.duration_ns);
            acc.total_ns += r.duration_ns;
            acc.total_mem += r.peak_memory_bytes;
            acc.total_queries += r.query_count;
            acc.total_http += r.http_count;
            acc.total_redis += r.redis_count;
            if (r.n_plus_one_count > 0) ++acc.n1_reqs;
            if (r.query_errors > 0) ++acc.sql_err_reqs;
            if (r.http_errors > 0) ++acc.http_err_reqs;
            if (r.redis_errors > 0) ++acc.redis_err_reqs;
            if (has_err) ++acc.err_reqs;
            acc.last_trace_id = r.id;
            acc.last_seen_at = r.created_at;
            if (acc.slowest_trace_id == 0 || r.duration_ns > acc.slowest_ns) {
                acc.slowest_ns = r.duration_ns;
                acc.slowest_trace_id = r.id;
            }
        }

        // First-half vs second-half trend delta on chronological durations.
        if (all_durs.size() >= 4) {
            const size_t mid = all_durs.size() / 2;
            std::vector<uint64_t> prev_d(all_durs.begin(),
                                         all_durs.begin() + static_cast<std::ptrdiff_t>(mid));
            std::vector<uint64_t> curr_d(all_durs.begin() + static_cast<std::ptrdiff_t>(mid),
                                         all_durs.end());
            std::sort(prev_d.begin(), prev_d.end());
            std::sort(curr_d.begin(), curr_d.end());
            res.overview.prev_p50_ns = linear_percentile(prev_d, 0.50);
            res.overview.curr_p50_ns = linear_percentile(curr_d, 0.50);
            if (res.overview.prev_p50_ns > 0) {
                res.overview.has_trend = true;
                res.overview.trend_p50_pct =
                    (static_cast<double>(res.overview.curr_p50_ns) -
                     static_cast<double>(res.overview.prev_p50_ns)) *
                    100.0 / static_cast<double>(res.overview.prev_p50_ns);
            }
        }

        std::sort(all_durs.begin(), all_durs.end());
        res.overview.total_requests = rows.size();
        res.overview.unique_endpoints = ep_accums.size();
        res.overview.min_ns = all_durs.front();
        res.overview.max_ns = all_durs.back();
        res.overview.avg_ns = sum_dur / rows.size();
        res.overview.p50_ns = linear_percentile(all_durs, 0.50);
        res.overview.p95_ns = linear_percentile(all_durs, 0.95);
        res.overview.p99_ns = linear_percentile(all_durs, 0.99);
        res.overview.avg_memory_bytes = sum_mem / rows.size();
        res.overview.max_memory_bytes = max_mem;
        res.overview.error_rate_pct =
            static_cast<double>(res.overview.error_requests) * 100.0 /
            static_cast<double>(rows.size());

        // Finalize per-endpoint rows.
        res.endpoints.reserve(ep_accums.size());
        for (auto& acc : ep_accums) {
            EndpointTrendRow er;
            er.endpoint = std::move(acc.endpoint);
            er.method = std::move(acc.method);
            er.request_count = acc.chrono_durs.size();
            er.total_ns = acc.total_ns;
            er.avg_ns = acc.total_ns / er.request_count;
            er.avg_memory_bytes = acc.total_mem / er.request_count;
            er.avg_queries =
                static_cast<double>(acc.total_queries) / static_cast<double>(er.request_count);
            er.avg_http =
                static_cast<double>(acc.total_http) / static_cast<double>(er.request_count);
            er.avg_redis =
                static_cast<double>(acc.total_redis) / static_cast<double>(er.request_count);
            er.n_plus_one_requests = acc.n1_reqs;
            er.sql_error_requests = acc.sql_err_reqs;
            er.http_error_requests = acc.http_err_reqs;
            er.redis_error_requests = acc.redis_err_reqs;
            er.error_requests = acc.err_reqs;
            er.error_rate_pct = static_cast<double>(acc.err_reqs) * 100.0 /
                                static_cast<double>(er.request_count);
            er.last_trace_id = acc.last_trace_id;
            er.slowest_trace_id = acc.slowest_trace_id;
            er.last_seen_at = acc.last_seen_at;

            if (acc.chrono_durs.size() >= 4) {
                const size_t mid = acc.chrono_durs.size() / 2;
                std::vector<uint64_t> prev_d(
                    acc.chrono_durs.begin(),
                    acc.chrono_durs.begin() + static_cast<std::ptrdiff_t>(mid));
                std::vector<uint64_t> curr_d(
                    acc.chrono_durs.begin() + static_cast<std::ptrdiff_t>(mid),
                    acc.chrono_durs.end());
                std::sort(prev_d.begin(), prev_d.end());
                std::sort(curr_d.begin(), curr_d.end());
                const uint64_t p0 = linear_percentile(prev_d, 0.50);
                const uint64_t p1 = linear_percentile(curr_d, 0.50);
                if (p0 > 0) {
                    er.has_trend = true;
                    er.trend_p50_pct =
                        (static_cast<double>(p1) - static_cast<double>(p0)) * 100.0 /
                        static_cast<double>(p0);
                }
            }

            std::sort(acc.chrono_durs.begin(), acc.chrono_durs.end());
            er.min_ns = acc.chrono_durs.front();
            er.max_ns = acc.chrono_durs.back();
            er.p50_ns = linear_percentile(acc.chrono_durs, 0.50);
            er.p95_ns = linear_percentile(acc.chrono_durs, 0.95);
            er.p99_ns = linear_percentile(acc.chrono_durs, 0.99);
            res.endpoints.push_back(std::move(er));
        }

        std::sort(res.endpoints.begin(), res.endpoints.end(), [&](const auto& a, const auto& b) {
            if (res.sort_by == "p50") {
                if (a.p50_ns != b.p50_ns) return a.p50_ns > b.p50_ns;
            } else if (res.sort_by == "p99") {
                if (a.p99_ns != b.p99_ns) return a.p99_ns > b.p99_ns;
            } else if (res.sort_by == "avg") {
                if (a.avg_ns != b.avg_ns) return a.avg_ns > b.avg_ns;
            } else if (res.sort_by == "count") {
                if (a.request_count != b.request_count) return a.request_count > b.request_count;
            } else if (res.sort_by == "total_time") {
                if (a.total_ns != b.total_ns) return a.total_ns > b.total_ns;
            } else if (res.sort_by == "errors") {
                // Sort by error rate descending (exact cross-multiplication), tiebreak by count.
                const uint64_t lhs = a.error_requests * b.request_count;
                const uint64_t rhs = b.error_requests * a.request_count;
                if (lhs != rhs) return lhs > rhs;
                if (a.error_requests != b.error_requests) return a.error_requests > b.error_requests;
            } else if (res.sort_by == "n1") {
                if (a.n_plus_one_requests != b.n_plus_one_requests) {
                    return a.n_plus_one_requests > b.n_plus_one_requests;
                }
            } else {
                if (a.p95_ns != b.p95_ns) return a.p95_ns > b.p95_ns;
            }
            if (a.total_ns != b.total_ns) return a.total_ns > b.total_ns;
            return a.endpoint < b.endpoint;
        });
        if (res.endpoints.size() > limit) {
            res.endpoints.resize(limit);
        }

        // Build time-series buckets using exact integer boundaries with guaranteed >= 1s width.
        int64_t b_start = (res.window_seconds > 0) ? since_ts : min_ts;
        int64_t b_end = (res.window_seconds > 0) ? now_ts : max_ts;
        if (res.window_seconds == 0) {
            // Pad an all-time chart on the left only, keeping the newest trace at the end.
            b_start = std::min(b_start, std::max<int64_t>(
                0, b_end - static_cast<int64_t>(requested_buckets)));
            res.since_ts = b_start;
            res.until_ts = b_end;
        }
        // Integer-second buckets cannot outnumber seconds in an explicit window.
        const int64_t span = std::max<int64_t>(1, b_end - b_start);
        const size_t bucket_count = std::min(requested_buckets, static_cast<size_t>(span));
        std::vector<int64_t> b_starts(bucket_count);
        std::vector<int64_t> b_ends(bucket_count);
        for (size_t i = 0; i < bucket_count; ++i) {
            b_starts[i] = b_start + (span * static_cast<int64_t>(i)) /
                                        static_cast<int64_t>(bucket_count);
            b_ends[i] = b_start + (span * static_cast<int64_t>(i + 1)) /
                                      static_cast<int64_t>(bucket_count);
        }

        struct BucketAccum {
            std::vector<uint64_t> durs;
            uint64_t sum_dur = 0;
            uint64_t err_cnt = 0;
            uint64_t n1_cnt = 0;
            uint64_t sum_q_ns = 0;
            uint64_t sum_h_ns = 0;
            uint64_t sum_r_ns = 0;
        };
        std::vector<BucketAccum> bacc(bucket_count);
        for (const auto& r : rows) {
            auto it = std::upper_bound(b_starts.begin(), b_starts.end(), r.created_at);
            size_t bi = (it == b_starts.begin()) ? 0 : static_cast<size_t>(it - b_starts.begin() - 1);
            if (bi >= bucket_count) bi = bucket_count - 1;
            auto& b = bacc[bi];
            b.durs.push_back(r.duration_ns);
            b.sum_dur += r.duration_ns;
            if (row_has_any_error(r)) ++b.err_cnt;
            if (r.n_plus_one_count > 0) ++b.n1_cnt;
            b.sum_q_ns += r.query_time_ns;
            b.sum_h_ns += r.http_time_ns;
            b.sum_r_ns += r.redis_time_ns;
        }

        res.buckets.reserve(bucket_count);
        for (size_t i = 0; i < bucket_count; ++i) {
            TrendBucket tb;
            tb.bucket_start = b_starts[i];
            tb.bucket_end = b_ends[i];
            auto& b = bacc[i];
            tb.count = b.durs.size();
            tb.error_count = b.err_cnt;
            tb.n_plus_one_count = b.n1_cnt;
            if (!b.durs.empty()) {
                std::sort(b.durs.begin(), b.durs.end());
                tb.p50_ns = linear_percentile(b.durs, 0.50);
                tb.p95_ns = linear_percentile(b.durs, 0.95);
                tb.avg_ns = b.sum_dur / tb.count;
                tb.avg_query_ns = b.sum_q_ns / tb.count;
                tb.avg_http_ns = b.sum_h_ns / tb.count;
                tb.avg_redis_ns = b.sum_r_ns / tb.count;
            }
            res.buckets.push_back(tb);
        }
    }

    if (rows.empty()) {
        tx.commit();
        return res;
    }

    // 2. Top SQL fingerprints (bounded to the exact same 50,000-trace snapshot).
    {
        constexpr const char* kTopSql =
            "WITH scoped AS ("
            "  SELECT id FROM traces "
            "  WHERE (?1 <= 0 OR created_at >= ?1) "
            "    AND created_at <= ?2 "
            "    AND (?3 = '' OR endpoint = ?3) "
            "  ORDER BY created_at DESC, id DESC LIMIT 50000"
            ") "
            "SELECT q.fingerprint, q.driver, q.origin_file, q.origin_line, q.origin_func, "
            "       SUM(q.exec_count), COUNT(DISTINCT q.trace_id), "
            "       COUNT(DISTINCT CASE WHEN q.is_n_plus_one != 0 THEN q.trace_id END), "
            "       SUM(q.error_count), SUM(q.total_ns), MAX(q.max_ns), MAX(q.trace_id) "
            "FROM trace_query_stats q "
            "JOIN scoped t ON t.id = q.trace_id "
            "GROUP BY q.fingerprint, q.driver, q.origin_file, q.origin_line, q.origin_func "
            "ORDER BY COUNT(DISTINCT CASE WHEN q.is_n_plus_one != 0 THEN q.trace_id END) DESC, "
            "         SUM(q.error_count) DESC, SUM(q.total_ns) DESC "
            "LIMIT 25;";

        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, kTopSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
            res.ok = false;
            return res;
        }
        sqlite3_stmt* s = stmt.get();
        sqlite3_bind_int64(s, 1, since_ts);
        sqlite3_bind_int64(s, 2, now_ts);
        sqlite3_bind_text(s,
                          3,
                          query.endpoint_filter.empty() ? "" : query.endpoint_filter.data(),
                          static_cast<int>(query.endpoint_filter.size()),
                          SQLITE_TRANSIENT);
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(s)) == SQLITE_ROW) {
            TopSqlTrendRow row;
            const auto* fp = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
            const auto* drv = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
            const auto* of = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
            const auto* fn = reinterpret_cast<const char*>(sqlite3_column_text(s, 4));
            row.fingerprint = fp != nullptr ? fp : "";
            row.driver = drv != nullptr ? drv : "pdo";
            row.origin_file = of != nullptr ? of : "";
            row.origin_line = static_cast<uint32_t>(sqlite3_column_int64(s, 3));
            row.origin_func = fn != nullptr ? fn : "";
            row.total_executions = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
            row.request_count = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
            row.n_plus_one_requests = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
            row.error_count = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
            row.total_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 9));
            row.max_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
            row.avg_ns = row.total_executions > 0 ? (row.total_ns / row.total_executions) : 0;
            row.sample_trace_id = sqlite3_column_int64(s, 11);
            res.top_sql.push_back(std::move(row));
        }
        if (step_rc != SQLITE_DONE) {
            res.ok = false;
            return res;
        }
    }

    // 3. Top outbound HTTP endpoints/hosts (bounded to the exact same 50,000-trace snapshot).
    {
        constexpr const char* kTopHttp =
            "WITH scoped AS ("
            "  SELECT id FROM traces "
            "  WHERE (?1 <= 0 OR created_at >= ?1) "
            "    AND created_at <= ?2 "
            "    AND (?3 = '' OR endpoint = ?3) "
            "  ORDER BY created_at DESC, id DESC LIMIT 50000"
            ") "
            "SELECT h.method, h.host, h.endpoint, "
            "       SUM(h.exec_count), COUNT(DISTINCT h.trace_id), "
            "       SUM(h.error_count), "
            "       COUNT(DISTINCT CASE WHEN h.is_repeated != 0 THEN h.trace_id END), "
            "       SUM(h.total_ns), MAX(h.max_ns), MAX(h.trace_id) "
            "FROM trace_http_stats h "
            "JOIN scoped t ON t.id = h.trace_id "
            "GROUP BY h.method, h.host, h.endpoint "
            "ORDER BY SUM(h.error_count) DESC, SUM(h.total_ns) DESC "
            "LIMIT 25;";

        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, kTopHttp, -1, stmt.put(), nullptr) != SQLITE_OK) {
            res.ok = false;
            return res;
        }
        sqlite3_stmt* s = stmt.get();
        sqlite3_bind_int64(s, 1, since_ts);
        sqlite3_bind_int64(s, 2, now_ts);
        sqlite3_bind_text(s,
                          3,
                          query.endpoint_filter.empty() ? "" : query.endpoint_filter.data(),
                          static_cast<int>(query.endpoint_filter.size()),
                          SQLITE_TRANSIENT);
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(s)) == SQLITE_ROW) {
            TopHttpTrendRow row;
            const auto* m = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
            const auto* host = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
            const auto* ep = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
            row.method = m != nullptr ? m : "";
            row.host = host != nullptr ? host : "";
            row.endpoint = ep != nullptr ? ep : "";
            row.total_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
            row.request_count = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
            row.error_count = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
            row.error_rate_pct =
                row.total_calls > 0
                    ? (static_cast<double>(row.error_count) * 100.0 /
                       static_cast<double>(row.total_calls))
                    : 0.0;
            row.repeated_requests = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
            row.total_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
            row.max_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
            row.avg_ns = row.total_calls > 0 ? (row.total_ns / row.total_calls) : 0;
            row.sample_trace_id = sqlite3_column_int64(s, 9);
            res.top_http.push_back(std::move(row));
        }
        if (step_rc != SQLITE_DONE) {
            res.ok = false;
            return res;
        }
    }

    // 4. Top Redis command+key patterns (bounded to the exact same 50,000-trace snapshot).
    {
        constexpr const char* kTopRedis =
            "WITH scoped AS ("
            "  SELECT id FROM traces "
            "  WHERE (?1 <= 0 OR created_at >= ?1) "
            "    AND created_at <= ?2 "
            "    AND (?3 = '' OR endpoint = ?3) "
            "  ORDER BY created_at DESC, id DESC LIMIT 50000"
            ") "
            "SELECT r.command, r.key_pattern, r.client, "
            "       SUM(r.exec_count), COUNT(DISTINCT r.trace_id), "
            "       SUM(r.error_count), "
            "       COUNT(DISTINCT CASE WHEN r.is_repeated != 0 THEN r.trace_id END), "
            "       SUM(r.hit_count), SUM(r.miss_count), "
            "       SUM(r.total_ns), MAX(r.max_ns), MAX(r.trace_id) "
            "FROM trace_redis_stats r "
            "JOIN scoped t ON t.id = r.trace_id "
            "GROUP BY r.command, r.key_pattern, r.client "
            "ORDER BY SUM(r.error_count) DESC, "
            "         COUNT(DISTINCT CASE WHEN r.is_repeated != 0 THEN r.trace_id END) DESC, "
            "         SUM(r.total_ns) DESC "
            "LIMIT 25;";

        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, kTopRedis, -1, stmt.put(), nullptr) != SQLITE_OK) {
            res.ok = false;
            return res;
        }
        sqlite3_stmt* s = stmt.get();
        sqlite3_bind_int64(s, 1, since_ts);
        sqlite3_bind_int64(s, 2, now_ts);
        sqlite3_bind_text(s,
                          3,
                          query.endpoint_filter.empty() ? "" : query.endpoint_filter.data(),
                          static_cast<int>(query.endpoint_filter.size()),
                          SQLITE_TRANSIENT);
        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(s)) == SQLITE_ROW) {
            TopRedisTrendRow row;
            const auto* cmd = reinterpret_cast<const char*>(sqlite3_column_text(s, 0));
            const auto* kp = reinterpret_cast<const char*>(sqlite3_column_text(s, 1));
            const auto* cli = reinterpret_cast<const char*>(sqlite3_column_text(s, 2));
            row.command = cmd != nullptr ? cmd : "";
            row.key_pattern = kp != nullptr ? kp : "";
            row.client = cli != nullptr ? cli : "unknown";
            row.total_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 3));
            row.request_count = static_cast<uint64_t>(sqlite3_column_int64(s, 4));
            row.error_count = static_cast<uint64_t>(sqlite3_column_int64(s, 5));
            row.repeated_requests = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
            row.hit_count = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
            row.miss_count = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
            const uint64_t lookups = row.hit_count + row.miss_count;
            row.hit_rate_pct =
                lookups > 0
                    ? (static_cast<double>(row.hit_count) * 100.0 /
                       static_cast<double>(lookups))
                    : -1.0;
            row.total_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 9));
            row.max_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 10));
            row.avg_ns = row.total_calls > 0 ? (row.total_ns / row.total_calls) : 0;
            row.sample_trace_id = sqlite3_column_int64(s, 11);
            res.top_redis.push_back(std::move(row));
        }
        if (step_rc != SQLITE_DONE) {
            res.ok = false;
            return res;
        }
    }

    tx.commit();
    return res;
}

DistributedTraceResult Storage::get_distributed_trace(std::string_view trace_id,
                                                      size_t max_spans) const {
    DistributedTraceResult res;
    res.trace_id = std::string(trace_id);
    if (db_ == nullptr || trace_id.empty()) {
        res.ok = (db_ != nullptr);
        return res;
    }

    const size_t cap = std::clamp<size_t>(max_spans == 0 ? 512 : max_spans, 1, 2048);

    struct RawEntry {
        StoredTraceSummary summary;
        std::vector<DistributedOutboundLink> outbound;
    };
    std::vector<RawEntry> entries;

    {
        constexpr const char* kSql =
            "SELECT id, pid, mode, flags, method, uri, endpoint, wall_start_ns, duration_ns, "
            "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
            "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
            "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
            "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
            "top_symbol, top_self_ns, pinned, created_at, trigger_flags, "
            "trace_id, span_id, parent_span_id, service_name, raw_trace "
            "FROM traces WHERE trace_id = ?1 "
            "ORDER BY wall_start_ns ASC, id ASC LIMIT ?2;";

        StmtGuard stmt;
        if (sqlite3_prepare_v2(db_, kSql, -1, stmt.put(), nullptr) != SQLITE_OK) {
            res.ok = false;
            return res;
        }
        sqlite3_stmt* s = stmt.get();
        sqlite3_bind_text(
            s, 1, trace_id.data(), static_cast<int>(trace_id.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 2, static_cast<sqlite3_int64>(cap + 1));

        int step_rc = SQLITE_OK;
        while ((step_rc = sqlite3_step(s)) == SQLITE_ROW) {
            if (entries.size() >= cap) {
                res.truncated = true;
                break;
            }
            RawEntry e;
            e.summary = read_summary_row(s);
            if (e.summary.http_count > 0) {
                const auto* blob = static_cast<const uint8_t*>(sqlite3_column_blob(s, 39));
                const int blob_sz = sqlite3_column_bytes(s, 39);
                if (blob != nullptr && blob_sz > 0) {
                    inspector::TraceData td;
                    if (inspector::deserialize_trace(
                            std::span<const uint8_t>(blob, static_cast<size_t>(blob_sz)), td)) {
                        for (size_t hi = 0; hi < td.http_requests.size(); ++hi) {
                            const auto& h = td.http_requests[hi];
                            if (h.child_span_id == 0) {
                                continue;
                            }
                            DistributedOutboundLink link;
                            link.http_index = static_cast<uint32_t>(hi);
                            link.child_span_id = inspector::format_span_id(h.child_span_id);
                            link.method = h.method;
                            link.host = h.host;
                            link.path = h.path;
                            link.start_ns = h.start_ns;
                            link.duration_ns = h.duration_ns;
                            link.status_code = h.status_code;
                            link.error =
                                (h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0;
                            e.outbound.push_back(std::move(link));
                        }
                    }
                }
            }
            entries.push_back(std::move(e));
        }
        if (step_rc != SQLITE_DONE && step_rc != SQLITE_ROW) {
            res.ok = false;
            return res;
        }
    }

    if (entries.empty()) {
        res.found = false;
        return res;
    }
    res.found = true;

    const size_t n = entries.size();
    std::unordered_map<std::string, size_t> span_to_idx;
    struct HttpSpanRef {
        size_t entry_idx = 0;
        size_t outbound_idx = 0;
    };
    std::unordered_map<std::string, HttpSpanRef> http_child_to_ref;
    span_to_idx.reserve(n);

    uint64_t min_start = UINT64_MAX;
    uint64_t max_end = 0;
    std::unordered_set<std::string> seen_services;

    for (size_t i = 0; i < n; ++i) {
        const auto& sum = entries[i].summary;
        if (!sum.span_id.empty()) {
            span_to_idx.emplace(sum.span_id, i);
        }
        for (size_t oi = 0; oi < entries[i].outbound.size(); ++oi) {
            const auto& lnk = entries[i].outbound[oi];
            if (!lnk.child_span_id.empty()) {
                http_child_to_ref.emplace(lnk.child_span_id, HttpSpanRef{i, oi});
            }
        }
        min_start = std::min(min_start, sum.wall_start_ns);
        const uint64_t end_ns =
            (UINT64_MAX - sum.wall_start_ns < sum.duration_ns) ? UINT64_MAX
                                                               : (sum.wall_start_ns + sum.duration_ns);
        max_end = std::max(max_end, end_ns);

        const std::string svc = sum.service_name.empty() ? "php" : sum.service_name;
        if (seen_services.insert(svc).second) {
            res.services.push_back(svc);
        }
        if (row_has_any_error(sum)) {
            ++res.error_spans;
        }
        res.total_queries += sum.query_count;
        res.total_http += sum.http_count;
        res.total_redis += sum.redis_count;
    }

    res.min_wall_start_ns = (min_start == UINT64_MAX) ? 0 : min_start;
    res.max_wall_end_ns = max_end;
    res.total_duration_ns =
        (max_end >= res.min_wall_start_ns) ? (max_end - res.min_wall_start_ns) : 0;
    res.service_count = static_cast<uint32_t>(res.services.size());

    // Build parent-child adjacency (HTTP child_span_id link takes precedence over direct span_id).
    std::vector<int64_t> parent_idx(n, -1);
    std::vector<int32_t> parent_http_idx(n, -1);
    std::vector<std::string> link_types(n, "root");
    std::vector<bool> is_orphan(n, false);

    for (size_t i = 0; i < n; ++i) {
        const std::string& psid = entries[i].summary.parent_span_id;
        if (psid.empty()) {
            link_types[i] = "root";
            continue;
        }
        if (auto hit = http_child_to_ref.find(psid);
            hit != http_child_to_ref.end() && hit->second.entry_idx != i) {
            const size_t p = hit->second.entry_idx;
            const size_t oi = hit->second.outbound_idx;
            parent_idx[i] = static_cast<int64_t>(p);
            parent_http_idx[i] = static_cast<int32_t>(entries[p].outbound[oi].http_index);
            if (entries[p].outbound[oi].child_trace_id == 0) {
                entries[p].outbound[oi].child_trace_id = entries[i].summary.id;
            }
            link_types[i] = "http_span";
        } else if (auto sit = span_to_idx.find(psid);
                   sit != span_to_idx.end() && sit->second != i) {
            parent_idx[i] = static_cast<int64_t>(sit->second);
            link_types[i] = "direct_span";
        } else {
            is_orphan[i] = true;
            link_types[i] = "orphan";
        }
    }

    // Break any cycle from forged/corrupted parent_span_id headers cleanly.
    std::vector<uint8_t> color(n, 0);  // 0=unvisited, 1=visiting, 2=done
    for (size_t i = 0; i < n; ++i) {
        if (color[i] != 0) {
            continue;
        }
        std::vector<size_t> chain;
        int64_t cur = static_cast<int64_t>(i);
        while (cur >= 0 && color[static_cast<size_t>(cur)] == 0) {
            color[static_cast<size_t>(cur)] = 1;
            chain.push_back(static_cast<size_t>(cur));
            cur = parent_idx[static_cast<size_t>(cur)];
        }
        if (cur >= 0 && color[static_cast<size_t>(cur)] == 1) {
            // Detach the cycle entry point so the forest is guaranteed acyclic.
            const size_t cyc = static_cast<size_t>(cur);
            parent_idx[cyc] = -1;
            parent_http_idx[cyc] = -1;
            is_orphan[cyc] = true;
            link_types[cyc] = "orphan";
        }
        for (size_t idx : chain) {
            color[idx] = 2;
        }
    }

    std::vector<std::vector<size_t>> children(n);
    std::vector<size_t> roots;
    for (size_t i = 0; i < n; ++i) {
        if (parent_idx[i] >= 0) {
            children[static_cast<size_t>(parent_idx[i])].push_back(i);
        } else {
            roots.push_back(i);
            if (is_orphan[i]) {
                ++res.orphan_count;
            } else {
                ++res.root_count;
            }
        }
    }

    std::vector<int64_t> entry_trace_ids(n, 0);
    for (size_t i = 0; i < n; ++i) {
        entry_trace_ids[i] = entries[i].summary.id;
    }

    // Iterative DFS preorder into res.spans (entries are already sorted by wall_start_ns, id).
    res.spans.reserve(n);
    std::vector<std::pair<size_t, uint32_t>> stack;
    for (size_t ri = roots.size(); ri > 0; --ri) {
        stack.emplace_back(roots[ri - 1], 0U);
    }
    while (!stack.empty()) {
        const auto [u, depth] = stack.back();
        stack.pop_back();

        DistributedSpanNode node;
        node.summary = std::move(entries[u].summary);
        node.parent_trace_id = (parent_idx[u] >= 0) ? entry_trace_ids[static_cast<size_t>(parent_idx[u])] : 0;
        node.parent_http_index = parent_http_idx[u];
        node.depth = depth;
        node.rel_start_ns = (node.summary.wall_start_ns >= res.min_wall_start_ns)
                                ? (node.summary.wall_start_ns - res.min_wall_start_ns)
                                : 0;
        node.orphan = is_orphan[u];
        node.link_type = std::move(link_types[u]);
        node.outbound_links = std::move(entries[u].outbound);
        res.spans.push_back(std::move(node));

        const auto& kids = children[u];
        for (size_t ki = kids.size(); ki > 0; --ki) {
            stack.emplace_back(kids[ki - 1], depth + 1);
        }
    }

    return res;
}

}  // namespace inspectord
