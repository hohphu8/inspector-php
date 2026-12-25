#include "inspectord/storage.hpp"

#include <sqlite3.h>
#include <sys/stat.h>

#include <algorithm>
#include <cstdio>
#include <cstring>
#include <ctime>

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
    constexpr int kQueryHttpBackfillVersion = 4;
    constexpr int kCurrentSchemaVersion = 7;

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
        !exec_sql("CREATE INDEX IF NOT EXISTS idx_traces_pinned_created "
                  "ON traces(pinned, created_at, id);")) {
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
                        ver_sql, sizeof(ver_sql), "PRAGMA user_version = %d;", kCurrentSchemaVersion);
                    if (ok && exec_sql(ver_sql) && exec_sql("COMMIT;")) {
                        migrated = true;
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
    } else if (user_version < kCurrentSchemaVersion) {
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
        "pid, mode, flags, method, uri, wall_start_ns, duration_ns, peak_memory_bytes, "
        "symbol_count, event_count, dropped_events, total_calls, balanced, incomplete, "
        "fiber_switches, query_count, query_time_ns, n_plus_one_count, query_errors, "
        "http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, raw_trace"
        ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16, ?17, ?18, ?19, ?20, ?21, ?22, ?23, ?24, ?25, ?26, ?27, ?28, ?29, ?30, ?31);";

    constexpr const char* kInsertFnSql =
        "INSERT INTO trace_functions ("
        "trace_id, symbol_id, name, filename, line, call_count, recursive_calls, "
        "unwound_calls, unclosed_calls, wall_ns, active_ns, suspended_ns, unobserved_ns, "
        "observed_self_ns, max_wall_ns, incomplete"
        ") VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16);";

    StmtGuard trace_stmt;
    StmtGuard fn_stmt;
    if (sqlite3_prepare_v2(db_, kInsertTraceSql, -1, trace_stmt.put(), nullptr) != SQLITE_OK ||
        sqlite3_prepare_v2(db_, kInsertFnSql, -1, fn_stmt.put(), nullptr) != SQLITE_OK) {
        (void)exec_sql("ROLLBACK;");
        return ids;
    }

    sqlite3_stmt* s = trace_stmt.get();
    sqlite3_stmt* fs = fn_stmt.get();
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

        sqlite3_reset(s);
        sqlite3_clear_bindings(s);
        sqlite3_bind_int64(s, 1, static_cast<sqlite3_int64>(trace.header.pid));
        sqlite3_bind_int(s, 2, static_cast<int>(trace.header.mode));
        sqlite3_bind_int(s, 3, static_cast<int>(stored_flags));
        sqlite3_bind_text(s, 4, trace.method.data(), static_cast<int>(trace.method.size()), SQLITE_TRANSIENT);
        sqlite3_bind_text(s, 5, trace.uri.data(), static_cast<int>(trace.uri.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 6, static_cast<sqlite3_int64>(trace.header.wall_start_ns));
        sqlite3_bind_int64(s, 7, static_cast<sqlite3_int64>(trace.header.duration_ns));
        sqlite3_bind_int64(s, 8, static_cast<sqlite3_int64>(trace.header.peak_memory_bytes));
        sqlite3_bind_int64(s, 9, static_cast<sqlite3_int64>(trace.header.symbol_count));
        sqlite3_bind_int64(s, 10, static_cast<sqlite3_int64>(trace.header.event_count));
        sqlite3_bind_int64(s, 11, static_cast<sqlite3_int64>(trace.header.dropped_events));
        sqlite3_bind_int64(s, 12, static_cast<sqlite3_int64>(analysis.total_calls));
        sqlite3_bind_int(s, 13, analysis.balanced ? 1 : 0);
        sqlite3_bind_int(s, 14, analysis.incomplete ? 1 : 0);
        uint32_t query_errors = 0;
        for (const auto& q : trace.queries) {
            if ((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0) {
                ++query_errors;
            }
        }

        sqlite3_bind_int64(s, 15, static_cast<sqlite3_int64>(analysis.fiber_switches));
        sqlite3_bind_int64(s, 16, static_cast<sqlite3_int64>(analysis.query_analysis.total_queries));
        sqlite3_bind_int64(s, 17, static_cast<sqlite3_int64>(analysis.query_analysis.total_query_ns));
        sqlite3_bind_int64(s, 18, static_cast<sqlite3_int64>(analysis.query_analysis.n_plus_one_groups));
        sqlite3_bind_int64(s, 19, static_cast<sqlite3_int64>(query_errors));
        sqlite3_bind_int64(s, 20, static_cast<sqlite3_int64>(analysis.http_analysis.total_requests));
        sqlite3_bind_int64(s, 21, static_cast<sqlite3_int64>(analysis.http_analysis.total_http_ns));
        sqlite3_bind_int64(s, 22, static_cast<sqlite3_int64>(analysis.http_analysis.error_count));
        sqlite3_bind_int64(s, 23, static_cast<sqlite3_int64>(analysis.http_analysis.repeated_groups));
        sqlite3_bind_int64(s, 24, static_cast<sqlite3_int64>(analysis.error_analysis.total_errors));
        sqlite3_bind_int64(s, 25, static_cast<sqlite3_int64>(analysis.error_analysis.uncaught_count));
        sqlite3_bind_int64(s, 26, static_cast<sqlite3_int64>(analysis.redis_analysis.total_commands));
        sqlite3_bind_int64(s, 27, static_cast<sqlite3_int64>(analysis.redis_analysis.total_redis_ns));
        sqlite3_bind_int64(s, 28, static_cast<sqlite3_int64>(analysis.redis_analysis.error_count));
        sqlite3_bind_text(s, 29, top_symbol.data(), static_cast<int>(top_symbol.size()), SQLITE_TRANSIENT);
        sqlite3_bind_int64(s, 30, static_cast<sqlite3_int64>(top_self_ns));
        sqlite3_bind_blob(s, 31, raw_bytes.data(), static_cast<int>(raw_bytes.size()), SQLITE_TRANSIENT);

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
    row.method = method != nullptr ? method : "";
    row.uri = uri != nullptr ? uri : "";
    row.wall_start_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 6));
    row.duration_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 7));
    row.peak_memory_bytes = static_cast<uint64_t>(sqlite3_column_int64(s, 8));
    row.symbol_count = static_cast<uint32_t>(sqlite3_column_int64(s, 9));
    row.event_count = static_cast<uint32_t>(sqlite3_column_int64(s, 10));
    row.dropped_events = static_cast<uint64_t>(sqlite3_column_int64(s, 11));
    row.total_calls = static_cast<uint64_t>(sqlite3_column_int64(s, 12));
    row.balanced = sqlite3_column_int(s, 13) != 0;
    row.incomplete = sqlite3_column_int(s, 14) != 0;
    row.fiber_switches = static_cast<uint32_t>(sqlite3_column_int64(s, 15));
    row.query_count = static_cast<uint32_t>(sqlite3_column_int64(s, 16));
    row.query_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 17));
    row.n_plus_one_count = static_cast<uint32_t>(sqlite3_column_int64(s, 18));
    row.query_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 19));
    row.http_count = static_cast<uint32_t>(sqlite3_column_int64(s, 20));
    row.http_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 21));
    row.http_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 22));
    row.http_repeated_count = static_cast<uint32_t>(sqlite3_column_int64(s, 23));
    row.error_count = static_cast<uint32_t>(sqlite3_column_int64(s, 24));
    row.uncaught_count = static_cast<uint32_t>(sqlite3_column_int64(s, 25));
    row.redis_count = static_cast<uint32_t>(sqlite3_column_int64(s, 26));
    row.redis_time_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 27));
    row.redis_errors = static_cast<uint32_t>(sqlite3_column_int64(s, 28));
    const auto* top_sym = reinterpret_cast<const char*>(sqlite3_column_text(s, 29));
    row.top_symbol = top_sym != nullptr ? top_sym : "";
    row.top_self_ns = static_cast<uint64_t>(sqlite3_column_int64(s, 30));
    row.pinned = sqlite3_column_int(s, 31) != 0;
    row.created_at = sqlite3_column_int64(s, 32);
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

}  // namespace

std::vector<StoredTraceSummary> Storage::list_traces(size_t limit,
                                                     std::string_view uri_filter,
                                                     int64_t after_id,
                                                     bool pinned_only,
                                                     bool errors_only,
                                                     bool redis_only) const {
    std::vector<StoredTraceSummary> out;
    if (db_ == nullptr) {
        return out;
    }

    constexpr const char* kListSql =
        "SELECT id, pid, mode, flags, method, uri, wall_start_ns, duration_ns, "
        "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
        "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
        "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, pinned, created_at "
        "FROM traces "
        "WHERE (?2 = '' OR instr(lower(uri), lower(?2)) > 0) "
        "  AND (?3 <= 0 OR id > ?3) "
        "  AND (?4 = 0 OR pinned != 0) "
        "  AND (?5 = 0 OR error_count > 0) "
        "  AND (?6 = 0 OR redis_count > 0) "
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
        "SELECT id, pid, mode, flags, method, uri, wall_start_ns, duration_ns, "
        "peak_memory_bytes, symbol_count, event_count, dropped_events, total_calls, "
        "balanced, incomplete, fiber_switches, query_count, query_time_ns, n_plus_one_count, "
        "query_errors, http_count, http_time_ns, http_errors, http_repeated_count, "
        "error_count, uncaught_count, redis_count, redis_time_ns, redis_errors, "
        "top_symbol, top_self_ns, pinned, created_at "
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

}  // namespace inspectord
