#include "inspectord/http_server.hpp"

#include <arpa/inet.h>
#include <netinet/in.h>
#include <poll.h>
#include <sys/eventfd.h>
#include <sys/socket.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <charconv>
#include <cinttypes>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fstream>
#include <sstream>
#include <string_view>

#include "inspector/analyzer.hpp"
#include "inspector/clock.hpp"
#include "inspector/compare.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/event.hpp"
#include "inspector/json.hpp"
#include "inspector/trace_context.hpp"
#include "inspector/trace_format.hpp"
#include "inspector/trigger.hpp"

namespace inspectord {

namespace {

std::string json_escape(std::string_view s) {
    return inspector::json_escape(s);
}

const char* mode_str(uint8_t mode) noexcept {
    if (mode == 1) {
        return "deep";
    }
    if (mode == 2) {
        return "observer_only";
    }
    return "always_on";
}

void append_json_string(std::string& out, std::string_view s) {
    inspector::append_json_string(out, s);
}

void append_json_double(std::string& out, double v) {
    inspector::append_json_double(out, v, 3);
}

void append_json_i64_or_null(std::string& out, bool present, int64_t v) {
    if (!present) {
        out.append("null");
        return;
    }
    out.append(std::to_string(v));
}

std::string summary_to_json(const StoredTraceSummary& t) {
    std::string out;
    out.reserve(288 + t.method.size() + t.uri.size() + t.endpoint.size() + t.top_symbol.size());
    out.append("{\"id\":");
    out.append(std::to_string(t.id));
    out.append(",\"pid\":");
    out.append(std::to_string(t.pid));
    out.append(",\"mode\":");
    append_json_string(out, mode_str(t.mode));
    out.append(",\"flags\":");
    out.append(std::to_string(static_cast<unsigned>(t.flags)));
    out.append(",\"has_memory\":");
    out.append((t.flags & static_cast<uint8_t>(inspector::TraceFlags::HasMemory)) != 0 ? "true"
                                                                                       : "false");
    out.append(",\"method\":");
    append_json_string(out, t.method);
    out.append(",\"uri\":");
    append_json_string(out, t.uri);
    out.append(",\"endpoint\":");
    append_json_string(out, t.endpoint);
    out.append(",\"wall_start_ns\":");
    out.append(std::to_string(t.wall_start_ns));
    out.append(",\"duration_ns\":");
    out.append(std::to_string(t.duration_ns));
    out.append(",\"peak_memory_bytes\":");
    out.append(std::to_string(t.peak_memory_bytes));
    out.append(",\"symbol_count\":");
    out.append(std::to_string(t.symbol_count));
    out.append(",\"event_count\":");
    out.append(std::to_string(t.event_count));
    out.append(",\"dropped_events\":");
    out.append(std::to_string(t.dropped_events));
    out.append(",\"total_calls\":");
    out.append(std::to_string(t.total_calls));
    out.append(",\"balanced\":");
    out.append(t.balanced ? "true" : "false");
    out.append(",\"incomplete\":");
    out.append(t.incomplete ? "true" : "false");
    out.append(",\"fiber_switches\":");
    out.append(std::to_string(t.fiber_switches));
    out.append(",\"query_count\":");
    out.append(std::to_string(t.query_count));
    out.append(",\"query_time_ns\":");
    out.append(std::to_string(t.query_time_ns));
    out.append(",\"n_plus_one_count\":");
    out.append(std::to_string(t.n_plus_one_count));
    out.append(",\"query_errors\":");
    out.append(std::to_string(t.query_errors));
    out.append(",\"http_count\":");
    out.append(std::to_string(t.http_count));
    out.append(",\"http_time_ns\":");
    out.append(std::to_string(t.http_time_ns));
    out.append(",\"http_errors\":");
    out.append(std::to_string(t.http_errors));
    out.append(",\"http_repeated_count\":");
    out.append(std::to_string(t.http_repeated_count));
    out.append(",\"error_count\":");
    out.append(std::to_string(t.error_count));
    out.append(",\"uncaught_count\":");
    out.append(std::to_string(t.uncaught_count));
    out.append(",\"redis_count\":");
    out.append(std::to_string(t.redis_count));
    out.append(",\"redis_time_ns\":");
    out.append(std::to_string(t.redis_time_ns));
    out.append(",\"redis_errors\":");
    out.append(std::to_string(t.redis_errors));
    out.append(",\"top_symbol\":");
    append_json_string(out, t.top_symbol);
    out.append(",\"top_self_ns\":");
    out.append(std::to_string(t.top_self_ns));
    out.append(",\"pinned\":");
    out.append(t.pinned ? "true" : "false");
    out.append(",\"trigger_flags\":");
    out.append(std::to_string(t.trigger_flags));
    out.append(",\"trigger_reasons\":[");
    {
        const auto reasons = inspector::trigger_reasons_to_strings(t.trigger_flags);
        for (size_t i = 0; i < reasons.size(); ++i) {
            if (i > 0) out.push_back(',');
            append_json_string(out, reasons[i]);
        }
    }
    out.append("],\"trace_id\":");
    append_json_string(out, t.trace_id);
    out.append(",\"span_id\":");
    append_json_string(out, t.span_id);
    out.append(",\"parent_span_id\":");
    append_json_string(out, t.parent_span_id);
    out.append(",\"service_name\":");
    append_json_string(out, t.service_name);
    out.append(",\"created_at\":");
    out.append(std::to_string(t.created_at));
    out.push_back('}');
    return out;
}

std::string build_distributed_json(const DistributedTraceResult& dist) {
    std::string out;
    out.reserve(1024 + dist.spans.size() * 512);
    out.append("{\"trace_id\":");
    append_json_string(out, dist.trace_id);
    out.append(",\"truncated\":");
    out.append(dist.truncated ? "true" : "false");
    out.append(",\"span_count\":");
    out.append(std::to_string(dist.spans.size()));
    out.append(",\"service_count\":");
    out.append(std::to_string(dist.service_count));
    out.append(",\"root_count\":");
    out.append(std::to_string(dist.root_count));
    out.append(",\"orphan_count\":");
    out.append(std::to_string(dist.orphan_count));
    out.append(",\"error_spans\":");
    out.append(std::to_string(dist.error_spans));
    out.append(",\"total_queries\":");
    out.append(std::to_string(dist.total_queries));
    out.append(",\"total_http\":");
    out.append(std::to_string(dist.total_http));
    out.append(",\"total_redis\":");
    out.append(std::to_string(dist.total_redis));
    out.append(",\"min_wall_start_ns\":");
    out.append(std::to_string(dist.min_wall_start_ns));
    out.append(",\"max_wall_end_ns\":");
    out.append(std::to_string(dist.max_wall_end_ns));
    out.append(",\"total_duration_ns\":");
    out.append(std::to_string(dist.total_duration_ns));
    out.append(",\"services\":[");
    for (size_t i = 0; i < dist.services.size(); ++i) {
        if (i > 0) out.push_back(',');
        append_json_string(out, dist.services[i]);
    }
    out.append("],\"spans\":[");
    for (size_t i = 0; i < dist.spans.size(); ++i) {
        if (i > 0) out.push_back(',');
        const auto& sp = dist.spans[i];
        out.append("{\"summary\":");
        out.append(summary_to_json(sp.summary));
        out.append(",\"parent_trace_id\":");
        out.append(std::to_string(sp.parent_trace_id));
        out.append(",\"parent_http_index\":");
        out.append(std::to_string(sp.parent_http_index));
        out.append(",\"depth\":");
        out.append(std::to_string(sp.depth));
        out.append(",\"rel_start_ns\":");
        out.append(std::to_string(sp.rel_start_ns));
        out.append(",\"orphan\":");
        out.append(sp.orphan ? "true" : "false");
        out.append(",\"link_type\":");
        append_json_string(out, sp.link_type);
        out.append(",\"outbound_links\":[");
        for (size_t li = 0; li < sp.outbound_links.size(); ++li) {
            if (li > 0) out.push_back(',');
            const auto& lnk = sp.outbound_links[li];
            out.append("{\"http_index\":");
            out.append(std::to_string(lnk.http_index));
            out.append(",\"child_span_id\":");
            append_json_string(out, lnk.child_span_id);
            out.append(",\"method\":");
            append_json_string(out, lnk.method);
            out.append(",\"host\":");
            append_json_string(out, lnk.host);
            out.append(",\"path\":");
            append_json_string(out, lnk.path);
            out.append(",\"start_ns\":");
            out.append(std::to_string(lnk.start_ns));
            out.append(",\"duration_ns\":");
            out.append(std::to_string(lnk.duration_ns));
            out.append(",\"status_code\":");
            out.append(std::to_string(lnk.status_code));
            out.append(",\"error\":");
            out.append(lnk.error ? "true" : "false");
            out.append(",\"child_trace_id\":");
            out.append(std::to_string(lnk.child_trace_id));
            out.push_back('}');
        }
        out.append("]}");
    }
    out.append("]}");
    return out;
}

const char* auto_vacuum_mode_str(int mode) noexcept {
    if (mode == 2) {
        return "incremental";
    }
    if (mode == 1) {
        return "full";
    }
    return "none";
}

std::string build_storage_json(const StorageMetrics& metrics,
                               const RetentionPolicy& policy,
                               const CleanupStats& cleanup,
                               bool include_just_deleted,
                               uint64_t just_deleted,
                               int64_t pin_change_id = 0,
                               bool pin_change_val = false) {
    const auto live_bytes = metrics.active_bytes >= metrics.wal_file_bytes
                                ? metrics.active_bytes - metrics.wal_file_bytes
                                : 0;
    const bool effective_pinned_blocked =
        metrics.pinned_count > 0 && metrics.unpinned_count == 0 &&
        ((policy.max_traces > 0 &&
          static_cast<uint64_t>(metrics.pinned_count) > policy.max_traces) ||
         (policy.max_db_size_bytes > 0 && live_bytes > policy.max_db_size_bytes));
    std::string out;
    out.reserve(512);
    out.append("{\"metrics\":{\"trace_count\":");
    out.append(std::to_string(metrics.trace_count));
    out.append(",\"pinned_count\":");
    out.append(std::to_string(metrics.pinned_count));
    out.append(",\"unpinned_count\":");
    out.append(std::to_string(metrics.unpinned_count));
    out.append(",\"db_file_bytes\":");
    out.append(std::to_string(metrics.db_file_bytes));
    out.append(",\"wal_file_bytes\":");
    out.append(std::to_string(metrics.wal_file_bytes));
    out.append(",\"shm_file_bytes\":");
    out.append(std::to_string(metrics.shm_file_bytes));
    out.append(",\"disk_bytes\":");
    out.append(std::to_string(metrics.disk_bytes));
    out.append(",\"active_bytes\":");
    out.append(std::to_string(metrics.active_bytes));
    out.append(",\"reclaimable_bytes\":");
    out.append(std::to_string(metrics.reclaimable_bytes));
    out.append(",\"auto_vacuum_mode\":");
    append_json_string(out, auto_vacuum_mode_str(metrics.auto_vacuum_mode));

    out.append("},\"policy\":{\"max_traces\":");
    out.append(std::to_string(policy.max_traces));
    out.append(",\"max_db_size_bytes\":");
    out.append(std::to_string(policy.max_db_size_bytes));
    out.append(",\"retention_seconds\":");
    out.append(std::to_string(policy.retention_seconds));
    out.append(",\"cleanup_batch_size\":");
    out.append(std::to_string(policy.cleanup_batch_size));
    out.append(",\"cleanup_interval_seconds\":");
    out.append(std::to_string(policy.cleanup_interval_seconds));
    out.append(",\"vacuum_pages_per_sweep\":");
    out.append(std::to_string(policy.vacuum_pages_per_sweep));

    out.append("},\"cleanup\":{\"deleted_total\":");
    out.append(std::to_string(cleanup.deleted_total));
    out.append(",\"deleted_by_age\":");
    out.append(std::to_string(cleanup.deleted_by_age));
    out.append(",\"deleted_by_count\":");
    out.append(std::to_string(cleanup.deleted_by_count));
    out.append(",\"deleted_by_size\":");
    out.append(std::to_string(cleanup.deleted_by_size));
    out.append(",\"wal_checkpoints\":");
    out.append(std::to_string(cleanup.wal_checkpoints));
    out.append(",\"vacuum_steps\":");
    out.append(std::to_string(cleanup.vacuum_steps));
    out.append(",\"last_cleanup_ts\":");
    out.append(std::to_string(cleanup.last_cleanup_ts));
    out.append(",\"pinned_blocked\":");
    out.append(effective_pinned_blocked ? "true" : "false");
    out.push_back('}');

    if (include_just_deleted) {
        out.append(",\"just_deleted\":");
        out.append(std::to_string(just_deleted));
    }
    if (pin_change_id > 0) {
        out.append(",\"pin_change\":{\"id\":");
        out.append(std::to_string(pin_change_id));
        out.append(",\"pinned\":");
        out.append(pin_change_val ? "true" : "false");
        out.push_back('}');
    }
    out.push_back('}');
    return out;
}

std::string url_decode(std::string_view in) {
    std::string out;
    out.reserve(in.size());
    for (size_t i = 0; i < in.size(); ++i) {
        if (in[i] == '+') {
            out.push_back(' ');
        } else if (in[i] == '%' && i + 2 < in.size()) {
            auto hex_val = [](char ch) -> int {
                if (ch >= '0' && ch <= '9') return ch - '0';
                if (ch >= 'a' && ch <= 'f') return 10 + (ch - 'a');
                if (ch >= 'A' && ch <= 'F') return 10 + (ch - 'A');
                return -1;
            };
            const int hi = hex_val(in[i + 1]);
            const int lo = hex_val(in[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.push_back(static_cast<char>((hi << 4) | lo));
                i += 2;
                continue;
            }
            out.push_back(in[i]);
        } else {
            out.push_back(in[i]);
        }
    }
    return out;
}

std::string get_query_param(std::string_view query, std::string_view key) {
    size_t pos = 0;
    while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        if (amp == std::string_view::npos) {
            amp = query.size();
        }
        const std::string_view pair = query.substr(pos, amp - pos);
        const size_t eq = pair.find('=');
        if (eq != std::string_view::npos && pair.substr(0, eq) == key) {
            return url_decode(pair.substr(eq + 1));
        }
        pos = (amp < query.size()) ? (amp + 1) : query.size();
    }
    return {};
}

bool send_all(int fd, const char* data, size_t len) noexcept {
    size_t sent = 0;
    while (sent < len) {
        const ssize_t n = ::send(fd, data + sent, len - sent, MSG_NOSIGNAL);
        if (n > 0) {
            sent += static_cast<size_t>(n);
            continue;
        }
        if (n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return true;
}

void send_http_response(int fd,
                        int status_code,
                        const char* status_text,
                        const char* content_type,
                        std::string_view body,
                        const char* extra_headers = nullptr) {
    char hdr[512];
    const int n = std::snprintf(
        hdr,
        sizeof(hdr),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %zu\r\n"
        "Cache-Control: no-store\r\n"
        "Connection: close\r\n"
        "%s"
        "\r\n",
        status_code,
        status_text,
        content_type,
        body.size(),
        extra_headers != nullptr ? extra_headers : "");
    if (n > 0) {
        (void)send_all(fd, hdr, static_cast<size_t>(n));
    }
    if (!body.empty()) {
        (void)send_all(fd, body.data(), body.size());
    }
}

bool read_file_bytes(const std::string& path, std::string& out) {
    std::ifstream ifs(path, std::ios::binary);
    if (!ifs) {
        return false;
    }
    std::ostringstream oss;
    oss << ifs.rdbuf();
    out = oss.str();
    return true;
}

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

std::string build_trace_detail_json(const StoredTraceSummary& summary,
                                    const inspector::TraceData& trace,
                                    const inspector::AnalysisResult& analysis) {
    std::string out;
    out.reserve(4096 + analysis.nodes.size() * 128);

    out.append("{\"summary\":");
    out.append(summary_to_json(summary));

    out.append(",\"analysis\":{");
    {
        const bool has_err_cap =
            (trace.header.version == 0 || trace.header.version >= inspector::kTraceFormatVersionV5);
        const bool has_redis_cap =
            (trace.header.version == 0 || trace.header.version >= inspector::kTraceFormatVersionV6);
        char buf[2048];
        std::snprintf(buf,
                      sizeof(buf),
                      "\"trace_version\":%u,\"has_error_capture\":%s,\"has_redis_capture\":%s,"
                      "\"balanced\":%s,\"incomplete\":%s,\"queries_truncated\":%s"
                      ",\"http_truncated\":%s,\"errors_truncated\":%s,\"redis_truncated\":%s"
                      ",\"has_memory\":%s,\"has_total_net_memory\":%s"
                      ",\"unclosed_frames\":%" PRIu32 ",\"mismatched_ends\":%" PRIu32
                      ",\"fiber_switches\":%" PRIu32 ",\"total_calls\":%" PRIu64
                      ",\"last_observed_ns\":%" PRIu64 ",\"unobserved_tail_ns\":%" PRIu64
                      ",\"total_queries\":%" PRIu64 ",\"total_query_ns\":%" PRIu64
                      ",\"duplicate_queries\":%" PRIu64 ",\"n_plus_one_groups\":%" PRIu32
                      ",\"total_http_requests\":%" PRIu64 ",\"async_http_requests\":%" PRIu64
                      ",\"total_http_ns\":%" PRIu64 ",\"http_wall_ns\":%" PRIu64
                      ",\"http_max_concurrency\":%" PRIu32
                      ",\"total_http_upload_bytes\":%" PRIu64
                      ",\"total_http_download_bytes\":%" PRIu64
                      ",\"http_errors\":%" PRIu64 ",\"repeated_http_groups\":%" PRIu32
                      ",\"total_errors\":%" PRIu64 ",\"exception_count\":%" PRIu64
                      ",\"uncaught_count\":%" PRIu64 ",\"caught_count\":%" PRIu64
                      ",\"php_error_count\":%" PRIu64 ",\"fatal_error_count\":%" PRIu64
                      ",\"warning_count\":%" PRIu64 ",\"deprecation_count\":%" PRIu64
                      ",\"notice_count\":%" PRIu64 ",\"suppressed_error_count\":%" PRIu64
                      ",\"repeated_error_groups\":%" PRIu32
                      ",\"total_redis_commands\":%" PRIu64 ",\"total_redis_ns\":%" PRIu64
                      ",\"redis_errors\":%" PRIu64 ",\"redis_hits\":%" PRIu64
                      ",\"redis_misses\":%" PRIu64 ",\"redis_reads\":%" PRIu64
                      ",\"redis_writes\":%" PRIu64 ",\"redis_pipelines\":%" PRIu64
                      ",\"repeated_redis_groups\":%" PRIu32 ",\"slow_redis_commands\":%" PRIu32,
                      static_cast<unsigned>(trace.header.version),
                      has_err_cap ? "true" : "false",
                      has_redis_cap ? "true" : "false",
                      analysis.balanced ? "true" : "false",
                      analysis.incomplete ? "true" : "false",
                      analysis.queries_truncated ? "true" : "false",
                      analysis.http_truncated ? "true" : "false",
                      analysis.errors_truncated ? "true" : "false",
                      analysis.redis_truncated ? "true" : "false",
                      analysis.has_memory ? "true" : "false",
                      analysis.has_total_net_memory ? "true" : "false",
                      analysis.unclosed_frames,
                      analysis.mismatched_ends,
                      analysis.fiber_switches,
                      analysis.total_calls,
                      analysis.last_observed_ns,
                      analysis.unobserved_tail_ns,
                      analysis.query_analysis.total_queries,
                      analysis.query_analysis.total_query_ns,
                      analysis.query_analysis.duplicate_queries,
                      analysis.query_analysis.n_plus_one_groups,
                      analysis.http_analysis.total_requests,
                      analysis.http_analysis.async_requests,
                      analysis.http_analysis.total_http_ns,
                      analysis.http_analysis.http_wall_ns,
                      analysis.http_analysis.max_concurrency,
                      analysis.http_analysis.total_upload_bytes,
                      analysis.http_analysis.total_download_bytes,
                      analysis.http_analysis.error_count,
                      analysis.http_analysis.repeated_groups,
                      analysis.error_analysis.total_errors,
                      analysis.error_analysis.exception_count,
                      analysis.error_analysis.uncaught_count,
                      analysis.error_analysis.caught_count,
                      analysis.error_analysis.php_error_count,
                      analysis.error_analysis.fatal_count,
                      analysis.error_analysis.warning_count,
                      analysis.error_analysis.deprecation_count,
                      analysis.error_analysis.notice_count,
                      analysis.error_analysis.suppressed_count,
                      analysis.error_analysis.repeated_groups,
                      analysis.redis_analysis.total_commands,
                      analysis.redis_analysis.total_redis_ns,
                      analysis.redis_analysis.error_count,
                      analysis.redis_analysis.hit_count,
                      analysis.redis_analysis.miss_count,
                      analysis.redis_analysis.read_count,
                      analysis.redis_analysis.write_count,
                      analysis.redis_analysis.pipeline_count,
                      analysis.redis_analysis.repeated_groups,
                      analysis.redis_analysis.slow_commands);
        out.append(buf);
        out.append(",\"redis_hit_rate_pct\":");
        if (analysis.redis_analysis.hit_rate_pct >= 0.0) {
            append_json_double(out, analysis.redis_analysis.hit_rate_pct);
        } else {
            out.append("null");
        }
        out.append(",\"total_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_total_net_memory, analysis.total_net_memory_bytes);
    }
    out.append("},\"symbols\":{");

    for (size_t i = 0; i < trace.symbols.size(); ++i) {
        const auto& sym = trace.symbols[i];
        if (i > 0) {
            out.push_back(',');
        }
        char idbuf[32];
        std::snprintf(idbuf, sizeof(idbuf), "\"%" PRIu32 "\":", sym.id);
        out.append(idbuf);
        out.append("{\"name\":\"");
        out.append(json_escape(sym.name));
        out.append("\",\"filename\":\"");
        out.append(json_escape(sym.filename));
        char tail[96];
        std::snprintf(tail, sizeof(tail), "\",\"line\":%" PRIu32 ",\"flags\":%u}", sym.line, sym.flags);
        out.append(tail);
    }

    out.append("},\"hotspots\":[");
    for (size_t i = 0; i < analysis.hotspots.size(); ++i) {
        const auto& hs = analysis.hotspots[i];
        const auto* sym = find_symbol(trace, hs.symbol_id);
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"symbol_id\":");
        out.append(std::to_string(hs.symbol_id));
        out.append(",\"name\":");
        append_json_string(out, sym != nullptr ? std::string_view(sym->name) : std::string_view{});
        out.append(",\"filename\":");
        append_json_string(out,
                           sym != nullptr ? std::string_view(sym->filename) : std::string_view{});
        out.append(",\"line\":");
        out.append(std::to_string(sym != nullptr ? sym->line : 0));
        out.append(",\"call_count\":");
        out.append(std::to_string(hs.call_count));
        out.append(",\"recursive_calls\":");
        out.append(std::to_string(hs.recursive_calls));
        out.append(",\"unwound_calls\":");
        out.append(std::to_string(hs.unwound_calls));
        out.append(",\"unclosed_calls\":");
        out.append(std::to_string(hs.unclosed_calls));
        out.append(",\"wall_ns\":");
        out.append(std::to_string(hs.wall_ns));
        out.append(",\"active_ns\":");
        out.append(std::to_string(hs.active_ns));
        out.append(",\"suspended_ns\":");
        out.append(std::to_string(hs.suspended_ns));
        out.append(",\"unobserved_ns\":");
        out.append(std::to_string(hs.unobserved_ns));
        out.append(",\"observed_self_ns\":");
        out.append(std::to_string(hs.observed_self_ns));
        out.append(",\"max_wall_ns\":");
        out.append(std::to_string(hs.max_wall_ns));
        out.append(",\"net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.net_memory_bytes);
        out.append(",\"self_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.self_memory_bytes);
        out.append(",\"max_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.max_net_memory_bytes);
        out.append(",\"min_net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, hs.min_net_memory_bytes);
        out.append(",\"incomplete\":");
        out.append(hs.incomplete ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"root_nodes\":[");
    for (size_t i = 0; i < analysis.root_nodes.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(std::to_string(analysis.root_nodes[i]));
    }

    out.append("],\"nodes\":[");
    for (size_t i = 0; i < analysis.nodes.size(); ++i) {
        const auto& node = analysis.nodes[i];
        if (i > 0) {
            out.push_back(',');
        }
        char buf[512];
        std::snprintf(
            buf,
            sizeof(buf),
            "{\"id\":%" PRIu32 ",\"parent_id\":%" PRId64 ",\"symbol_id\":%" PRIu32
            ",\"fiber_id\":%" PRIu32 ",\"depth\":%u,\"flags\":%u,\"recursive\":%s"
            ",\"unclosed\":%s,\"start_ns\":%" PRIu64 ",\"end_ns\":%" PRIu64
            ",\"wall_ns\":%" PRIu64 ",\"active_ns\":%" PRIu64 ",\"suspended_ns\":%" PRIu64
            ",\"unobserved_ns\":%" PRIu64 ",\"observed_self_ns\":%" PRIu64,
            node.node_id,
            node.parent_id == inspector::kNoParent ? int64_t{-1}
                                                   : static_cast<int64_t>(node.parent_id),
            node.symbol_id,
            node.fiber_id,
            static_cast<unsigned>(node.depth),
            static_cast<unsigned>(node.flags),
            node.recursive ? "true" : "false",
            node.unclosed ? "true" : "false",
            node.start_ns,
            node.end_ns,
            node.wall_ns,
            node.active_ns,
            node.suspended_ns,
            node.unobserved_ns,
            node.observed_self_ns);
        out.append(buf);
        out.append(",\"net_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, node.net_memory_bytes);
        out.append(",\"self_memory_bytes\":");
        append_json_i64_or_null(out, analysis.has_memory, node.self_memory_bytes);
        out.append(",\"children\":[");
        for (size_t c = 0; c < node.children.size(); ++c) {
            if (c > 0) {
                out.push_back(',');
            }
            out.append(std::to_string(node.children[c]));
        }
        out.append("]}");
    }

    out.append("],\"queries\":[");
    for (size_t i = 0; i < trace.queries.size(); ++i) {
        const auto& q = trace.queries[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(out, inspector::query_driver_str(q.flags));
        out.append(",\"op\":");
        append_json_string(out, inspector::query_op_str(q.op));
        out.append(",\"sql\":");
        append_json_string(out, q.sql);
        out.append(",\"fingerprint\":");
        append_json_string(out, inspector::fingerprint_sql(q.sql));
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"start_ns\":");
        out.append(std::to_string(q.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(q.duration_ns));
        out.append(",\"error\":");
        out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0 ? "true"
                                                                                       : "false");
        out.push_back('}');
    }

    out.append("],\"query_groups\":[");
    for (size_t i = 0; i < analysis.query_analysis.groups.size(); ++i) {
        const auto& g = analysis.query_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(out, inspector::query_group_driver_str(g.has_pdo, g.has_mysqli));
        out.append(",\"fingerprint\":");
        append_json_string(out, g.fingerprint);
        out.append(",\"sample_sql\":");
        append_json_string(out, g.sample_sql);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"is_duplicate\":");
        out.append(g.is_duplicate ? "true" : "false");
        out.append(",\"is_n_plus_one\":");
        out.append(g.is_n_plus_one ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"http_requests\":[");
    for (size_t i = 0; i < trace.http_requests.size(); ++i) {
        const auto& h = trace.http_requests[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"path\":");
        append_json_string(out, h.path);
        out.append(",\"status_code\":");
        out.append(std::to_string(h.status_code));
        out.append(",\"curl_errno\":");
        out.append(std::to_string(h.curl_errno));
        out.append(",\"redirect_count\":");
        out.append(std::to_string(h.redirect_count));
        out.append(",\"start_ns\":");
        out.append(std::to_string(h.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(h.duration_ns));
        out.append(",\"dns_ns\":");
        out.append(std::to_string(h.dns_ns));
        out.append(",\"connect_ns\":");
        out.append(std::to_string(h.connect_ns));
        out.append(",\"tls_ns\":");
        out.append(std::to_string(h.tls_ns));
        out.append(",\"ttfb_ns\":");
        out.append(std::to_string(h.ttfb_ns));
        out.append(",\"download_ns\":");
        out.append(std::to_string(h.download_ns));
        out.append(",\"upload_bytes\":");
        out.append(std::to_string(h.upload_bytes));
        out.append(",\"download_bytes\":");
        out.append(std::to_string(h.download_bytes));
        out.append(",\"origin_file\":");
        append_json_string(out, h.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(h.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, h.origin_func);
        out.append(",\"error\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0 ? "true" : "false");
        out.append(",\"handle_reused\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::HandleReused)) != 0 ? "true" : "false");
        out.append(",\"connection_reused\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::ConnectionReused)) != 0 ? "true" : "false");
        out.append(",\"async\":");
        out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0 ? "true" : "false");
        out.append(",\"child_span_id\":");
        append_json_string(out, inspector::format_span_id(h.child_span_id));
        out.push_back('}');
    }

    out.append("],\"http_groups\":[");
    for (size_t i = 0; i < analysis.http_analysis.groups.size(); ++i) {
        const auto& g = analysis.http_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, g.method);
        out.append(",\"host\":");
        append_json_string(out, g.host);
        out.append(",\"endpoint\":");
        append_json_string(out, g.endpoint);
        out.append(",\"sample_path\":");
        append_json_string(out, g.sample_path);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"total_upload_bytes\":");
        out.append(std::to_string(g.total_upload_bytes));
        out.append(",\"total_download_bytes\":");
        out.append(std::to_string(g.total_download_bytes));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"errors\":[");
    for (size_t i = 0; i < trace.errors.size(); ++i) {
        const auto& e = trace.errors[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, inspector::error_kind_str(e.kind));
        out.append(",\"severity\":");
        append_json_string(out, inspector::error_severity_str(e.severity));
        out.append(",\"type\":");
        append_json_string(out, e.type_name);
        out.append(",\"message\":");
        append_json_string(out, e.message);
        out.append(",\"code\":");
        out.append(std::to_string(e.code));
        out.append(",\"file\":");
        append_json_string(out, e.file);
        out.append(",\"line\":");
        out.append(std::to_string(e.line));
        out.append(",\"origin_file\":");
        append_json_string(out, e.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(e.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, e.origin_func);
        out.append(",\"stack_trace\":");
        append_json_string(out, e.stack_trace);
        out.append(",\"timestamp_ns\":");
        out.append(std::to_string(e.timestamp_ns));
        out.append(",\"fiber_id\":");
        out.append(std::to_string(e.fiber_id));
        out.append(",\"rethrow_count\":");
        out.append(std::to_string(e.rethrow_count));
        out.append(",\"uncaught\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0 ? "true"
                                                                                          : "false");
        out.append(",\"suppressed\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0
                       ? "true"
                       : "false");
        out.append(",\"in_vendor\":");
        out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::InVendor)) != 0 ? "true"
                                                                                          : "false");
        out.push_back('}');
    }

    out.append("],\"error_groups\":[");
    for (size_t i = 0; i < analysis.error_analysis.groups.size(); ++i) {
        const auto& g = analysis.error_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, inspector::error_kind_str(g.kind));
        out.append(",\"severity\":");
        append_json_string(out, inspector::error_severity_str(g.severity));
        out.append(",\"type\":");
        append_json_string(out, g.type_name);
        out.append(",\"sample_message\":");
        append_json_string(out, g.sample_message);
        out.append(",\"file\":");
        append_json_string(out, g.file);
        out.append(",\"line\":");
        out.append(std::to_string(g.line));
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"uncaught_count\":");
        out.append(std::to_string(g.uncaught_count));
        out.append(",\"suppressed_count\":");
        out.append(std::to_string(g.suppressed_count));
        out.append(",\"first_timestamp_ns\":");
        out.append(std::to_string(g.first_timestamp_ns));
        out.append(",\"last_timestamp_ns\":");
        out.append(std::to_string(g.last_timestamp_ns));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.append(",\"error_indices\":[");
        for (size_t k = 0; k < g.error_indices.size(); ++k) {
            if (k > 0) out.push_back(',');
            out.append(std::to_string(g.error_indices[k]));
        }
        out.append("]}");
    }

    out.append("],\"redis_commands\":[");
    for (size_t i = 0; i < trace.redis_commands.size(); ++i) {
        const auto& r = trace.redis_commands[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"client\":");
        append_json_string(out, inspector::redis_client_str(r.client));
        out.append(",\"command\":");
        append_json_string(out, r.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, r.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, r.host);
        out.append(",\"db_index\":");
        out.append(std::to_string(r.db_index));
        out.append(",\"key_count\":");
        out.append(std::to_string(r.key_count));
        out.append(",\"batch_size\":");
        out.append(std::to_string(r.batch_size));
        out.append(",\"start_ns\":");
        out.append(std::to_string(r.start_ns));
        out.append(",\"duration_ns\":");
        out.append(std::to_string(r.duration_ns));
        out.append(",\"fiber_id\":");
        out.append(std::to_string(r.fiber_id));
        out.append(",\"origin_file\":");
        append_json_string(out, r.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(r.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, r.origin_func);
        out.append(",\"error\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0 ? "true" : "false");
        out.append(",\"pipeline\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0 ? "true" : "false");
        out.append(",\"hit\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0 ? "true" : "false");
        out.append(",\"miss\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0 ? "true" : "false");
        out.append(",\"read\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Read)) != 0 ? "true" : "false");
        out.append(",\"write\":");
        out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Write)) != 0 ? "true" : "false");
        out.push_back('}');
    }

    out.append("],\"redis_groups\":[");
    for (size_t i = 0; i < analysis.redis_analysis.groups.size(); ++i) {
        const auto& g = analysis.redis_analysis.groups[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"client\":");
        append_json_string(out, inspector::redis_client_str(g.client));
        out.append(",\"command\":");
        append_json_string(out, g.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, g.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, g.host);
        out.append(",\"origin_file\":");
        append_json_string(out, g.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(g.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, g.origin_func);
        out.append(",\"count\":");
        out.append(std::to_string(g.count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(g.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(g.max_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(g.error_count));
        out.append(",\"hit_count\":");
        out.append(std::to_string(g.hit_count));
        out.append(",\"miss_count\":");
        out.append(std::to_string(g.miss_count));
        out.append(",\"pipeline_count\":");
        out.append(std::to_string(g.pipeline_count));
        out.append(",\"is_repeated\":");
        out.append(g.is_repeated ? "true" : "false");
        out.append(",\"is_slow\":");
        out.append(g.is_slow ? "true" : "false");
        out.append(",\"is_dangerous\":");
        out.append(g.is_dangerous ? "true" : "false");
        out.append(",\"redis_indices\":[");
        for (size_t k = 0; k < g.redis_indices.size(); ++k) {
            if (k > 0) out.push_back(',');
            out.append(std::to_string(g.redis_indices[k]));
        }
        out.append("]}");
    }

    out.append("]}");
    return out;
}

std::string build_chrome_trace_json(const inspector::TraceData& trace,
                                    const inspector::AnalysisResult& analysis) {
    std::string out;
    out.reserve(256 + (analysis.nodes.size() + trace.queries.size()) * 180);
    out.append("{\"traceEvents\":[\n");
    bool need_comma = false;
    auto emit_sep = [&]() {
        if (need_comma) {
            out.append(",\n");
        }
        need_comma = true;
    };

    for (size_t i = 0; i < analysis.nodes.size(); ++i) {
        const auto& node = analysis.nodes[i];
        const auto* sym = find_symbol(trace, node.symbol_id);
        const std::string_view name =
            (sym != nullptr) ? std::string_view(sym->name) : std::string_view("<unknown>");
        const std::string_view file =
            (sym != nullptr) ? std::string_view(sym->filename) : std::string_view{};
        const uint32_t line = (sym != nullptr) ? sym->line : 0;

        emit_sep();
        out.append("  {\"name\":");
        append_json_string(out, name);
        out.append(",\"cat\":\"php\",\"ph\":\"X\",\"ts\":");
        append_json_double(out, static_cast<double>(node.start_ns) / 1'000.0);
        out.append(",\"dur\":");
        append_json_double(out, static_cast<double>(node.wall_ns) / 1'000.0);
        out.append(",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(node.fiber_id));
        out.append(",\"args\":{\"file\":");
        append_json_string(out, file);
        out.append(",\"line\":");
        out.append(std::to_string(line));
        out.append(",\"active_us\":");
        append_json_double(out, static_cast<double>(node.active_ns) / 1'000.0);
        out.append(",\"suspended_us\":");
        append_json_double(out, static_cast<double>(node.suspended_ns) / 1'000.0);
        out.append(",\"unobserved_us\":");
        append_json_double(out, static_cast<double>(node.unobserved_ns) / 1'000.0);
        out.append(",\"self_us\":");
        append_json_double(out, static_cast<double>(node.observed_self_ns) / 1'000.0);
        if (analysis.has_memory) {
            out.append(",\"net_mem_b\":");
            out.append(std::to_string(node.net_memory_bytes));
            out.append(",\"self_mem_b\":");
            out.append(std::to_string(node.self_memory_bytes));
        }
        out.append("}}");
    }

    if (!trace.queries.empty()) {
        constexpr uint32_t kSqlTid = 999999U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kSqlTid));
        out.append(",\"args\":{\"name\":\"SQL Queries\"}}");

        for (const auto& q : trace.queries) {
            emit_sep();
            out.append("  {\"name\":");
            append_json_string(out, q.sql.size() > 80 ? std::string_view(q.sql).substr(0, 80)
                                                      : std::string_view(q.sql));
            out.append(",\"cat\":\"sql\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(q.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(q.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kSqlTid));
            out.append(",\"args\":{\"driver\":");
            append_json_string(out, inspector::query_driver_str(q.flags));
            out.append(",\"op\":");
            append_json_string(out, inspector::query_op_str(q.op));
            out.append(",\"sql\":");
            append_json_string(out, q.sql);
            out.append(",\"origin_file\":");
            append_json_string(out, q.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(q.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, q.origin_func);
            out.append(",\"error\":");
            out.append((q.flags & static_cast<uint8_t>(inspector::QueryFlags::Error)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.http_requests.empty()) {
        constexpr uint32_t kHttpTid = 999998U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kHttpTid));
        out.append(",\"args\":{\"name\":\"HTTP Outbound\"}}");

        for (const auto& h : trace.http_requests) {
            emit_sep();
            std::string label = h.method + " " + h.host + h.path;
            if (label.size() > 96) {
                label.resize(96);
            }
            out.append("  {\"name\":");
            append_json_string(out, label);
            out.append(",\"cat\":\"http\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(h.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(h.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kHttpTid));
            out.append(",\"args\":{\"method\":");
            append_json_string(out, h.method);
            out.append(",\"host\":");
            append_json_string(out, h.host);
            out.append(",\"path\":");
            append_json_string(out, h.path);
            out.append(",\"status_code\":");
            out.append(std::to_string(h.status_code));
            out.append(",\"curl_errno\":");
            out.append(std::to_string(h.curl_errno));
            out.append(",\"dns_us\":");
            append_json_double(out, static_cast<double>(h.dns_ns) / 1'000.0);
            out.append(",\"connect_us\":");
            append_json_double(out, static_cast<double>(h.connect_ns) / 1'000.0);
            out.append(",\"tls_us\":");
            append_json_double(out, static_cast<double>(h.tls_ns) / 1'000.0);
            out.append(",\"ttfb_us\":");
            append_json_double(out, static_cast<double>(h.ttfb_ns) / 1'000.0);
            out.append(",\"download_us\":");
            append_json_double(out, static_cast<double>(h.download_ns) / 1'000.0);
            out.append(",\"origin_file\":");
            append_json_string(out, h.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(h.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, h.origin_func);
            out.append(",\"error\":");
            out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Error)) != 0
                           ? "true"
                           : "false");
            out.append(",\"async\":");
            out.append((h.flags & static_cast<uint8_t>(inspector::HttpFlags::Async)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.errors.empty()) {
        constexpr uint32_t kErrTid = 999997U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kErrTid));
        out.append(",\"args\":{\"name\":\"Errors & Exceptions\"}}");

        for (const auto& e : trace.errors) {
            emit_sep();
            out.append("  {\"name\":");
            append_json_string(out, e.type_name);
            out.append(",\"cat\":\"error\",\"ph\":\"i\",\"s\":\"t\",\"ts\":");
            append_json_double(out, static_cast<double>(e.timestamp_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kErrTid));
            out.append(",\"args\":{\"kind\":");
            append_json_string(out, inspector::error_kind_str(e.kind));
            out.append(",\"severity\":");
            append_json_string(out, inspector::error_severity_str(e.severity));
            out.append(",\"message\":");
            append_json_string(out, e.message);
            out.append(",\"file\":");
            append_json_string(out, !e.origin_file.empty() ? e.origin_file : e.file);
            out.append(",\"line\":");
            out.append(std::to_string(!e.origin_file.empty() ? e.origin_line : e.line));
            out.append(",\"func\":");
            append_json_string(out, e.origin_func);
            out.append(",\"uncaught\":");
            out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Uncaught)) != 0
                           ? "true"
                           : "false");
            out.append(",\"suppressed\":");
            out.append((e.flags & static_cast<uint8_t>(inspector::ErrorFlags::Suppressed)) != 0
                           ? "true"
                           : "false");
            out.append("}}");
        }
    }

    if (!trace.redis_commands.empty()) {
        constexpr uint32_t kRedisTid = 999996U;
        emit_sep();
        out.append("  {\"name\":\"thread_name\",\"ph\":\"M\",\"pid\":");
        out.append(std::to_string(trace.header.pid));
        out.append(",\"tid\":");
        out.append(std::to_string(kRedisTid));
        out.append(",\"args\":{\"name\":\"Redis\"}}");

        for (const auto& r : trace.redis_commands) {
            emit_sep();
            std::string label = r.command;
            if (!r.key_pattern.empty()) {
                label.push_back(' ');
                label.append(r.key_pattern);
            }
            if (label.size() > 96) label.resize(96);
            out.append("  {\"name\":");
            append_json_string(out, label);
            out.append(",\"cat\":\"redis\",\"ph\":\"X\",\"ts\":");
            append_json_double(out, static_cast<double>(r.start_ns) / 1'000.0);
            out.append(",\"dur\":");
            append_json_double(out, static_cast<double>(r.duration_ns) / 1'000.0);
            out.append(",\"pid\":");
            out.append(std::to_string(trace.header.pid));
            out.append(",\"tid\":");
            out.append(std::to_string(kRedisTid));
            out.append(",\"args\":{\"client\":");
            append_json_string(out, inspector::redis_client_str(r.client));
            out.append(",\"command\":");
            append_json_string(out, r.command);
            out.append(",\"key_pattern\":");
            append_json_string(out, r.key_pattern);
            out.append(",\"host\":");
            append_json_string(out, r.host);
            out.append(",\"db_index\":");
            out.append(std::to_string(r.db_index));
            out.append(",\"key_count\":");
            out.append(std::to_string(r.key_count));
            out.append(",\"batch_size\":");
            out.append(std::to_string(r.batch_size));
            out.append(",\"origin_file\":");
            append_json_string(out, r.origin_file);
            out.append(",\"origin_line\":");
            out.append(std::to_string(r.origin_line));
            out.append(",\"origin_func\":");
            append_json_string(out, r.origin_func);
            out.append(",\"error\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Error)) != 0 ? "true" : "false");
            out.append(",\"hit\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Hit)) != 0 ? "true" : "false");
            out.append(",\"miss\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Miss)) != 0 ? "true" : "false");
            out.append(",\"pipeline\":");
            out.append((r.flags & static_cast<uint8_t>(inspector::RedisFlags::Pipeline)) != 0 ? "true" : "false");
            out.append("}}");
        }
    }

    if (need_comma) {
        out.push_back('\n');
    }
    out.append("]}\n");
    return out;
}

std::string build_compare_json(const StoredTraceSummary& base_summary,
                               const StoredTraceSummary& target_summary,
                               const inspector::CompareResult& cmp) {
    std::string out;
    out.reserve(2048 + cmp.functions.size() * 180 + cmp.queries.size() * 200);

    out.append("{\"base\":");
    out.append(summary_to_json(base_summary));
    out.append(",\"target\":");
    out.append(summary_to_json(target_summary));

    out.append(",\"meta\":{\"base_incomplete\":");
    out.append(cmp.base_incomplete ? "true" : "false");
    out.append(",\"target_incomplete\":");
    out.append(cmp.target_incomplete ? "true" : "false");
    out.append(",\"base_queries_truncated\":");
    out.append(cmp.base_queries_truncated ? "true" : "false");
    out.append(",\"target_queries_truncated\":");
    out.append(cmp.target_queries_truncated ? "true" : "false");
    out.append(",\"base_http_truncated\":");
    out.append(cmp.base_http_truncated ? "true" : "false");
    out.append(",\"target_http_truncated\":");
    out.append(cmp.target_http_truncated ? "true" : "false");
    out.append(",\"base_errors_truncated\":");
    out.append(cmp.base_errors_truncated ? "true" : "false");
    out.append(",\"target_errors_truncated\":");
    out.append(cmp.target_errors_truncated ? "true" : "false");
    out.append(",\"base_has_error_capture\":");
    out.append(cmp.base_has_error_capture ? "true" : "false");
    out.append(",\"target_has_error_capture\":");
    out.append(cmp.target_has_error_capture ? "true" : "false");
    out.append(",\"errors_comparable\":");
    out.append(cmp.errors_comparable ? "true" : "false");
    out.append(",\"base_redis_truncated\":");
    out.append(cmp.base_redis_truncated ? "true" : "false");
    out.append(",\"target_redis_truncated\":");
    out.append(cmp.target_redis_truncated ? "true" : "false");
    out.append(",\"base_has_redis_capture\":");
    out.append(cmp.base_has_redis_capture ? "true" : "false");
    out.append(",\"target_has_redis_capture\":");
    out.append(cmp.target_has_redis_capture ? "true" : "false");
    out.append(",\"redis_comparable\":");
    out.append(cmp.redis_comparable ? "true" : "false");
    out.append(",\"base_has_memory\":");
    out.append(cmp.base_has_memory ? "true" : "false");
    out.append(",\"target_has_memory\":");
    out.append(cmp.target_has_memory ? "true" : "false");
    out.append(",\"memory_comparable\":");
    out.append(cmp.memory_comparable ? "true" : "false");
    out.append(",\"base_has_total_net_memory\":");
    out.append(cmp.base_has_total_net_memory ? "true" : "false");
    out.append(",\"target_has_total_net_memory\":");
    out.append(cmp.target_has_total_net_memory ? "true" : "false");
    out.append(",\"total_net_memory_comparable\":");
    out.append(cmp.total_net_memory_comparable ? "true" : "false");
    out.append(",\"base_net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.base_has_total_net_memory, cmp.base_net_memory_bytes);
    out.append(",\"target_net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.target_has_total_net_memory, cmp.target_net_memory_bytes);
    out.append(",\"mode_mismatch\":");
    out.append(cmp.mode_mismatch ? "true" : "false");
    out.append(",\"base_mode\":");
    append_json_string(out, mode_str(cmp.base_mode));
    out.append(",\"target_mode\":");
    append_json_string(out, mode_str(cmp.target_mode));

    out.append("},\"errors_comparable\":");
    out.append(cmp.errors_comparable ? "true" : "false");
    out.append(",\"redis_comparable\":");
    out.append(cmp.redis_comparable ? "true" : "false");
    out.append(",\"deltas\":{\"duration_ns\":");
    out.append(std::to_string(cmp.delta_duration_ns));
    out.append(",\"peak_memory_bytes\":");
    out.append(std::to_string(cmp.delta_peak_memory_bytes));
    out.append(",\"net_memory_bytes\":");
    append_json_i64_or_null(out, cmp.total_net_memory_comparable, cmp.delta_net_memory_bytes);
    out.append(",\"total_calls\":");
    out.append(std::to_string(cmp.delta_total_calls));
    out.append(",\"total_queries\":");
    out.append(std::to_string(cmp.delta_total_queries));
    out.append(",\"total_query_ns\":");
    out.append(std::to_string(cmp.delta_total_query_ns));
    out.append(",\"duplicate_queries\":");
    out.append(std::to_string(cmp.delta_duplicate_queries));
    out.append(",\"n_plus_one_groups\":");
    out.append(std::to_string(cmp.delta_n_plus_one_groups));
    out.append(",\"query_errors\":");
    out.append(std::to_string(cmp.delta_query_errors));
    out.append(",\"total_http_requests\":");
    out.append(std::to_string(cmp.delta_total_http_requests));
    out.append(",\"total_http_ns\":");
    out.append(std::to_string(cmp.delta_total_http_ns));
    out.append(",\"http_wall_ns\":");
    out.append(std::to_string(cmp.delta_http_wall_ns));
    out.append(",\"http_errors\":");
    out.append(std::to_string(cmp.delta_http_errors));
    out.append(",\"repeated_http_groups\":");
    out.append(std::to_string(cmp.delta_repeated_http_groups));
    out.append(",\"total_errors\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_total_errors);
    out.append(",\"uncaught_errors\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_uncaught_errors);
    out.append(",\"warnings\":");
    append_json_i64_or_null(out, cmp.errors_comparable, cmp.delta_warnings);
    out.append(",\"total_redis\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_total_redis);
    out.append(",\"total_redis_ns\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_total_redis_ns);
    out.append(",\"redis_errors\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_redis_errors);
    out.append(",\"repeated_redis_groups\":");
    append_json_i64_or_null(out, cmp.redis_comparable, cmp.delta_repeated_redis_groups);

    out.append("},\"counts\":{\"regressed_functions\":");
    out.append(std::to_string(cmp.regressed_functions));
    out.append(",\"improved_functions\":");
    out.append(std::to_string(cmp.improved_functions));
    out.append(",\"added_functions\":");
    out.append(std::to_string(cmp.added_functions));
    out.append(",\"removed_functions\":");
    out.append(std::to_string(cmp.removed_functions));
    out.append(",\"incomplete_functions\":");
    out.append(std::to_string(cmp.incomplete_functions));
    out.append(",\"fixed_n_plus_one\":");
    out.append(std::to_string(cmp.fixed_n_plus_one));
    out.append(",\"new_n_plus_one\":");
    out.append(std::to_string(cmp.new_n_plus_one));
    out.append(",\"incomplete_queries\":");
    out.append(std::to_string(cmp.incomplete_queries));
    out.append(",\"fixed_repeated_http\":");
    out.append(std::to_string(cmp.fixed_repeated_http));
    out.append(",\"new_repeated_http\":");
    out.append(std::to_string(cmp.new_repeated_http));
    out.append(",\"incomplete_http\":");
    out.append(std::to_string(cmp.incomplete_http));
    out.append(",\"fixed_errors\":");
    out.append(std::to_string(cmp.fixed_errors));
    out.append(",\"new_errors\":");
    out.append(std::to_string(cmp.new_errors));
    out.append(",\"incomplete_errors\":");
    out.append(std::to_string(cmp.incomplete_errors));
    out.append(",\"fixed_repeated_redis\":");
    out.append(std::to_string(cmp.fixed_repeated_redis));
    out.append(",\"new_repeated_redis\":");
    out.append(std::to_string(cmp.new_repeated_redis));
    out.append(",\"incomplete_redis\":");
    out.append(std::to_string(cmp.incomplete_redis));

    out.append("},\"functions\":[");
    for (size_t i = 0; i < cmp.functions.size(); ++i) {
        const auto& fn = cmp.functions[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"name\":");
        append_json_string(out, fn.name);
        out.append(",\"filename\":");
        append_json_string(out, fn.filename);
        out.append(",\"line\":");
        out.append(std::to_string(fn.line));
        out.append(",\"base_calls\":");
        out.append(std::to_string(fn.base_calls));
        out.append(",\"target_calls\":");
        out.append(std::to_string(fn.target_calls));
        out.append(",\"delta_calls\":");
        out.append(std::to_string(fn.delta_calls));
        out.append(",\"base_wall_ns\":");
        out.append(std::to_string(fn.base_wall_ns));
        out.append(",\"target_wall_ns\":");
        out.append(std::to_string(fn.target_wall_ns));
        out.append(",\"delta_wall_ns\":");
        out.append(std::to_string(fn.delta_wall_ns));
        out.append(",\"base_self_ns\":");
        out.append(std::to_string(fn.base_self_ns));
        out.append(",\"target_self_ns\":");
        out.append(std::to_string(fn.target_self_ns));
        out.append(",\"delta_self_ns\":");
        out.append(std::to_string(fn.delta_self_ns));
        out.append(",\"has_memory\":");
        out.append(fn.has_memory ? "true" : "false");
        out.append(",\"base_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.base_net_memory_bytes);
        out.append(",\"target_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.target_net_memory_bytes);
        out.append(",\"delta_net_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.delta_net_memory_bytes);
        out.append(",\"base_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.base_self_memory_bytes);
        out.append(",\"target_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.target_self_memory_bytes);
        out.append(",\"delta_self_memory_bytes\":");
        append_json_i64_or_null(out, fn.has_memory, fn.delta_self_memory_bytes);
        out.append(",\"base_incomplete\":");
        out.append(fn.base_incomplete ? "true" : "false");
        out.append(",\"target_incomplete\":");
        out.append(fn.target_incomplete ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(fn.status));
        out.push_back('}');
    }

    out.append("],\"queries\":[");
    for (size_t i = 0; i < cmp.queries.size(); ++i) {
        const auto& q = cmp.queries[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"driver\":");
        append_json_string(out, q.driver.empty() ? std::string_view("pdo") : std::string_view(q.driver));
        out.append(",\"fingerprint\":");
        append_json_string(out, q.fingerprint);
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(q.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(q.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(q.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(q.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(q.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(q.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(q.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(q.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(q.delta_errors));
        out.append(",\"base_n_plus_one\":");
        out.append(q.base_n_plus_one ? "true" : "false");
        out.append(",\"target_n_plus_one\":");
        out.append(q.target_n_plus_one ? "true" : "false");
        out.append(",\"n_plus_one_fixed\":");
        out.append(q.n_plus_one_fixed ? "true" : "false");
        out.append(",\"n_plus_one_new\":");
        out.append(q.n_plus_one_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(q.status));
        out.push_back('}');
    }

    out.append("],\"http_requests\":[");
    for (size_t i = 0; i < cmp.http_requests.size(); ++i) {
        const auto& h = cmp.http_requests[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"endpoint\":");
        append_json_string(out, h.endpoint);
        out.append(",\"origin_file\":");
        append_json_string(out, h.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(h.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, h.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(h.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(h.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(h.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(h.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(h.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(h.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(h.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(h.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(h.delta_errors));
        out.append(",\"base_repeated\":");
        out.append(h.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(h.target_repeated ? "true" : "false");
        out.append(",\"repeated_fixed\":");
        out.append(h.repeated_fixed ? "true" : "false");
        out.append(",\"repeated_new\":");
        out.append(h.repeated_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(h.status));
        out.push_back('}');
    }

    out.append("],\"errors\":[");
    for (size_t i = 0; i < cmp.errors.size(); ++i) {
        const auto& e = cmp.errors[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"kind\":");
        append_json_string(out, e.kind);
        out.append(",\"type\":");
        append_json_string(out, e.type_name);
        out.append(",\"severity\":");
        append_json_string(out, e.severity);
        out.append(",\"origin_file\":");
        append_json_string(out, e.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(e.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, e.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(e.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(e.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(e.delta_count));
        out.append(",\"base_uncaught\":");
        out.append(std::to_string(e.base_uncaught));
        out.append(",\"target_uncaught\":");
        out.append(std::to_string(e.target_uncaught));
        out.append(",\"delta_uncaught\":");
        out.append(std::to_string(e.delta_uncaught));
        out.append(",\"base_suppressed\":");
        out.append(std::to_string(e.base_suppressed));
        out.append(",\"target_suppressed\":");
        out.append(std::to_string(e.target_suppressed));
        out.append(",\"base_active\":");
        out.append(std::to_string(e.base_active));
        out.append(",\"target_active\":");
        out.append(std::to_string(e.target_active));
        out.append(",\"delta_active\":");
        out.append(std::to_string(e.delta_active));
        out.append(",\"base_repeated\":");
        out.append(e.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(e.target_repeated ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(e.status));
        out.push_back('}');
    }

    out.append("],\"redis\":[");
    for (size_t i = 0; i < cmp.redis_commands.size(); ++i) {
        const auto& r = cmp.redis_commands[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"command\":");
        append_json_string(out, r.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, r.key_pattern);
        out.append(",\"host\":");
        append_json_string(out, r.host);
        out.append(",\"origin_file\":");
        append_json_string(out, r.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(r.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, r.origin_func);
        out.append(",\"base_count\":");
        out.append(std::to_string(r.base_count));
        out.append(",\"target_count\":");
        out.append(std::to_string(r.target_count));
        out.append(",\"delta_count\":");
        out.append(std::to_string(r.delta_count));
        out.append(",\"base_total_ns\":");
        out.append(std::to_string(r.base_total_ns));
        out.append(",\"target_total_ns\":");
        out.append(std::to_string(r.target_total_ns));
        out.append(",\"delta_total_ns\":");
        out.append(std::to_string(r.delta_total_ns));
        out.append(",\"base_errors\":");
        out.append(std::to_string(r.base_errors));
        out.append(",\"target_errors\":");
        out.append(std::to_string(r.target_errors));
        out.append(",\"delta_errors\":");
        out.append(std::to_string(r.delta_errors));
        out.append(",\"base_hits\":");
        out.append(std::to_string(r.base_hits));
        out.append(",\"target_hits\":");
        out.append(std::to_string(r.target_hits));
        out.append(",\"base_misses\":");
        out.append(std::to_string(r.base_misses));
        out.append(",\"target_misses\":");
        out.append(std::to_string(r.target_misses));
        out.append(",\"base_repeated\":");
        out.append(r.base_repeated ? "true" : "false");
        out.append(",\"target_repeated\":");
        out.append(r.target_repeated ? "true" : "false");
        out.append(",\"repeated_fixed\":");
        out.append(r.repeated_fixed ? "true" : "false");
        out.append(",\"repeated_new\":");
        out.append(r.repeated_new ? "true" : "false");
        out.append(",\"status\":");
        append_json_string(out, inspector::diff_status_str(r.status));
        out.push_back('}');
    }

    auto append_u32_vec = [&](const std::vector<uint32_t>& vec) {
        out.push_back('[');
        for (size_t k = 0; k < vec.size(); ++k) {
            if (k > 0) {
                out.push_back(',');
            }
            out.append(std::to_string(vec[k]));
        }
        out.push_back(']');
    };

    const auto& ins = cmp.insights;
    out.append("],\"insights\":{\"base_primary_bottleneck\":");
    append_json_string(out, inspector::bottleneck_kind_str(ins.base_primary_bottleneck));
    out.append(",\"target_primary_bottleneck\":");
    append_json_string(out, inspector::bottleneck_kind_str(ins.target_primary_bottleneck));
    out.append(",\"base_headline\":");
    append_json_string(out, ins.base_headline);
    out.append(",\"target_headline\":");
    append_json_string(out, ins.target_headline);
    out.append(",\"base_total\":");
    out.append(std::to_string(ins.base_total));
    out.append(",\"target_total\":");
    out.append(std::to_string(ins.target_total));
    out.append(",\"base_critical\":");
    out.append(std::to_string(ins.base_critical));
    out.append(",\"target_critical\":");
    out.append(std::to_string(ins.target_critical));
    out.append(",\"base_warning\":");
    out.append(std::to_string(ins.base_warning));
    out.append(",\"target_warning\":");
    out.append(std::to_string(ins.target_warning));
    out.append(",\"fixed_count\":");
    out.append(std::to_string(ins.fixed_count));
    out.append(",\"new_count\":");
    out.append(std::to_string(ins.new_count));
    out.append(",\"regressed_count\":");
    out.append(std::to_string(ins.regressed_count));
    out.append(",\"improved_count\":");
    out.append(std::to_string(ins.improved_count));
    out.append(",\"unchanged_count\":");
    out.append(std::to_string(ins.unchanged_count));
    out.append(",\"incomplete_count\":");
    out.append(std::to_string(ins.incomplete_count));
    out.append(",\"items\":[");

    for (size_t i = 0; i < ins.items.size(); ++i) {
        const auto& item = ins.items[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"rule_id\":");
        append_json_string(out, item.rule_id);
        out.append(",\"category\":");
        append_json_string(out, inspector::diagnostic_category_str(item.category));
        out.append(",\"status\":");
        append_json_string(out, inspector::insight_diff_status_str(item.status));
        out.append(",\"in_base\":");
        out.append(item.in_base ? "true" : "false");
        out.append(",\"in_target\":");
        out.append(item.in_target ? "true" : "false");
        out.append(",\"base_severity\":");
        if (item.in_base) {
            append_json_string(out, inspector::diagnostic_severity_str(item.base_severity));
        } else {
            out.append("null");
        }
        out.append(",\"target_severity\":");
        if (item.in_target) {
            append_json_string(out, inspector::diagnostic_severity_str(item.target_severity));
        } else {
            out.append("null");
        }
        out.append(",\"base_confidence\":");
        if (item.in_base) {
            append_json_string(out, inspector::diagnostic_confidence_str(item.base_confidence));
        } else {
            out.append("null");
        }
        out.append(",\"target_confidence\":");
        if (item.in_target) {
            append_json_string(out, inspector::diagnostic_confidence_str(item.target_confidence));
        } else {
            out.append("null");
        }
        out.append(",\"base_impact_score\":");
        out.append(std::to_string(item.base_impact_score));
        out.append(",\"target_impact_score\":");
        out.append(std::to_string(item.target_impact_score));
        out.append(",\"delta_impact_score\":");
        out.append(std::to_string(item.delta_impact_score));
        out.append(",\"title\":");
        append_json_string(out, item.title);
        out.append(",\"description\":");
        append_json_string(out, item.description);
        out.append(",\"recommendation\":");
        append_json_string(out, item.recommendation);
        out.append(",\"origin_file\":");
        append_json_string(out, item.origin_file);
        out.append(",\"origin_func\":");
        append_json_string(out, item.origin_func);
        out.append(",\"origin_line\":");
        out.append(std::to_string(item.origin_line));
        out.append(",\"base_truncated\":");
        out.append(item.base_truncated ? "true" : "false");
        out.append(",\"target_truncated\":");
        out.append(item.target_truncated ? "true" : "false");
        out.append(",\"target_related_nodes\":");
        append_u32_vec(item.target_related_nodes);
        out.append(",\"target_related_queries\":");
        append_u32_vec(item.target_related_queries);
        out.append(",\"target_related_http\":");
        append_u32_vec(item.target_related_http);
        out.append(",\"target_related_symbols\":");
        append_u32_vec(item.target_related_symbols);
        out.append(",\"target_related_errors\":");
        append_u32_vec(item.target_related_errors);
        out.append(",\"target_related_redis\":");
        append_u32_vec(item.target_related_redis);
        out.push_back('}');
    }

    out.append("]}}");
    return out;
}

bool parse_positive_id(std::string_view s, int64_t& out_id) noexcept {
    if (s.empty()) {
        return false;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v <= 0) {
        return false;
    }
    out_id = v;
    return true;
}

bool parse_trends_window(std::string_view s, int64_t& out_seconds) noexcept {
    if (s.empty()) {
        out_seconds = 3600;
        return true;
    }
    if (s == "15m") {
        out_seconds = 900;
        return true;
    }
    if (s == "1h") {
        out_seconds = 3600;
        return true;
    }
    if (s == "6h") {
        out_seconds = 21600;
        return true;
    }
    if (s == "24h" || s == "1d") {
        out_seconds = 86400;
        return true;
    }
    if (s == "7d") {
        out_seconds = 604800;
        return true;
    }
    if (s == "30d") {
        out_seconds = 2592000;
        return true;
    }
    if (s == "all") {
        out_seconds = 0;
        return true;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    int64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    constexpr int64_t kMaxWindowSec = 315360000;  // 10 years
    if (ec != std::errc{} || ptr != s.data() + s.size() || v < 0 || v > kMaxWindowSec) {
        return false;
    }
    out_seconds = v;
    return true;
}

bool is_valid_trends_sort(std::string_view s) noexcept {
    return s.empty() || s == "p95" || s == "p50" || s == "p99" || s == "avg" || s == "count" ||
           s == "total_time" || s == "errors" || s == "n1";
}

bool parse_clamped_positive_size(std::string_view s,
                                 size_t min_v,
                                 size_t max_v,
                                 size_t& out_v) noexcept {
    if (s.empty()) {
        return true;
    }
    for (const unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    uint64_t v = 0;
    const auto [ptr, ec] = std::from_chars(s.data(), s.data() + s.size(), v);
    if (ec != std::errc{} || ptr != s.data() + s.size() || v == 0) {
        return false;
    }
    if (v < min_v) {
        out_v = min_v;
    } else if (v > max_v) {
        out_v = max_v;
    } else {
        out_v = static_cast<size_t>(v);
    }
    return true;
}

std::string build_trends_json(const TrendsResult& r) {
    std::string out;
    out.reserve(2048 + r.buckets.size() * 140 + r.endpoints.size() * 240 +
                r.top_sql.size() * 220 + r.top_http.size() * 180 + r.top_redis.size() * 180);

    out.append("{\"window_seconds\":");
    out.append(std::to_string(r.window_seconds));
    out.append(",\"truncated\":");
    out.append(r.truncated ? "true" : "false");
    out.append(",\"scan_limit\":");
    out.append(std::to_string(r.scan_limit));
    out.append(",\"since_ts\":");
    out.append(std::to_string(r.since_ts));
    out.append(",\"until_ts\":");
    out.append(std::to_string(r.until_ts));
    out.append(",\"endpoint_filter\":");
    append_json_string(out, r.endpoint_filter);
    out.append(",\"sort_by\":");
    append_json_string(out, r.sort_by);

    const auto& ov = r.overview;
    out.append(",\"overview\":{\"total_requests\":");
    out.append(std::to_string(ov.total_requests));
    out.append(",\"unique_endpoints\":");
    out.append(std::to_string(ov.unique_endpoints));
    out.append(",\"p50_ns\":");
    out.append(std::to_string(ov.p50_ns));
    out.append(",\"p95_ns\":");
    out.append(std::to_string(ov.p95_ns));
    out.append(",\"p99_ns\":");
    out.append(std::to_string(ov.p99_ns));
    out.append(",\"avg_ns\":");
    out.append(std::to_string(ov.avg_ns));
    out.append(",\"max_ns\":");
    out.append(std::to_string(ov.max_ns));
    out.append(",\"min_ns\":");
    out.append(std::to_string(ov.min_ns));
    out.append(",\"avg_memory_bytes\":");
    out.append(std::to_string(ov.avg_memory_bytes));
    out.append(",\"max_memory_bytes\":");
    out.append(std::to_string(ov.max_memory_bytes));
    out.append(",\"error_requests\":");
    out.append(std::to_string(ov.error_requests));
    out.append(",\"error_rate_pct\":");
    append_json_double(out, ov.error_rate_pct);
    out.append(",\"n_plus_one_requests\":");
    out.append(std::to_string(ov.n_plus_one_requests));
    out.append(",\"total_queries\":");
    out.append(std::to_string(ov.total_queries));
    out.append(",\"total_http\":");
    out.append(std::to_string(ov.total_http));
    out.append(",\"total_redis\":");
    out.append(std::to_string(ov.total_redis));
    out.append(",\"has_trend\":");
    out.append(ov.has_trend ? "true" : "false");
    out.append(",\"prev_p50_ns\":");
    if (ov.has_trend) {
        out.append(std::to_string(ov.prev_p50_ns));
    } else {
        out.append("null");
    }
    out.append(",\"curr_p50_ns\":");
    if (ov.has_trend) {
        out.append(std::to_string(ov.curr_p50_ns));
    } else {
        out.append("null");
    }
    out.append(",\"trend_p50_pct\":");
    if (ov.has_trend) {
        append_json_double(out, ov.trend_p50_pct);
    } else {
        out.append("null");
    }

    out.append("},\"buckets\":[");
    for (size_t i = 0; i < r.buckets.size(); ++i) {
        const auto& b = r.buckets[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"bucket_start\":");
        out.append(std::to_string(b.bucket_start));
        out.append(",\"bucket_end\":");
        out.append(std::to_string(b.bucket_end));
        out.append(",\"count\":");
        out.append(std::to_string(b.count));
        out.append(",\"p50_ns\":");
        out.append(std::to_string(b.p50_ns));
        out.append(",\"p95_ns\":");
        out.append(std::to_string(b.p95_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(b.avg_ns));
        out.append(",\"error_count\":");
        out.append(std::to_string(b.error_count));
        out.append(",\"n_plus_one_count\":");
        out.append(std::to_string(b.n_plus_one_count));
        out.append(",\"avg_query_ns\":");
        out.append(std::to_string(b.avg_query_ns));
        out.append(",\"avg_http_ns\":");
        out.append(std::to_string(b.avg_http_ns));
        out.append(",\"avg_redis_ns\":");
        out.append(std::to_string(b.avg_redis_ns));
        out.push_back('}');
    }

    out.append("],\"endpoints\":[");
    for (size_t i = 0; i < r.endpoints.size(); ++i) {
        const auto& e = r.endpoints[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"endpoint\":");
        append_json_string(out, e.endpoint);
        out.append(",\"method\":");
        append_json_string(out, e.method);
        out.append(",\"request_count\":");
        out.append(std::to_string(e.request_count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(e.total_ns));
        out.append(",\"p50_ns\":");
        out.append(std::to_string(e.p50_ns));
        out.append(",\"p95_ns\":");
        out.append(std::to_string(e.p95_ns));
        out.append(",\"p99_ns\":");
        out.append(std::to_string(e.p99_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(e.avg_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(e.max_ns));
        out.append(",\"min_ns\":");
        out.append(std::to_string(e.min_ns));
        out.append(",\"avg_memory_bytes\":");
        out.append(std::to_string(e.avg_memory_bytes));
        out.append(",\"avg_queries\":");
        append_json_double(out, e.avg_queries);
        out.append(",\"avg_http\":");
        append_json_double(out, e.avg_http);
        out.append(",\"avg_redis\":");
        append_json_double(out, e.avg_redis);
        out.append(",\"n_plus_one_requests\":");
        out.append(std::to_string(e.n_plus_one_requests));
        out.append(",\"sql_error_requests\":");
        out.append(std::to_string(e.sql_error_requests));
        out.append(",\"http_error_requests\":");
        out.append(std::to_string(e.http_error_requests));
        out.append(",\"redis_error_requests\":");
        out.append(std::to_string(e.redis_error_requests));
        out.append(",\"error_requests\":");
        out.append(std::to_string(e.error_requests));
        out.append(",\"error_rate_pct\":");
        append_json_double(out, e.error_rate_pct);
        out.append(",\"has_trend\":");
        out.append(e.has_trend ? "true" : "false");
        out.append(",\"trend_p50_pct\":");
        if (e.has_trend) {
            append_json_double(out, e.trend_p50_pct);
        } else {
            out.append("null");
        }
        out.append(",\"last_trace_id\":");
        out.append(std::to_string(e.last_trace_id));
        out.append(",\"slowest_trace_id\":");
        out.append(std::to_string(e.slowest_trace_id));
        out.append(",\"last_seen_at\":");
        out.append(std::to_string(e.last_seen_at));
        out.push_back('}');
    }

    out.append("],\"top_sql\":[");
    for (size_t i = 0; i < r.top_sql.size(); ++i) {
        const auto& q = r.top_sql[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"fingerprint\":");
        append_json_string(out, q.fingerprint);
        out.append(",\"driver\":");
        append_json_string(out, q.driver);
        out.append(",\"origin_file\":");
        append_json_string(out, q.origin_file);
        out.append(",\"origin_line\":");
        out.append(std::to_string(q.origin_line));
        out.append(",\"origin_func\":");
        append_json_string(out, q.origin_func);
        out.append(",\"total_executions\":");
        out.append(std::to_string(q.total_executions));
        out.append(",\"request_count\":");
        out.append(std::to_string(q.request_count));
        out.append(",\"n_plus_one_requests\":");
        out.append(std::to_string(q.n_plus_one_requests));
        out.append(",\"error_count\":");
        out.append(std::to_string(q.error_count));
        out.append(",\"total_ns\":");
        out.append(std::to_string(q.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(q.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(q.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(q.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"top_http\":[");
    for (size_t i = 0; i < r.top_http.size(); ++i) {
        const auto& h = r.top_http[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"method\":");
        append_json_string(out, h.method);
        out.append(",\"host\":");
        append_json_string(out, h.host);
        out.append(",\"endpoint\":");
        append_json_string(out, h.endpoint);
        out.append(",\"total_calls\":");
        out.append(std::to_string(h.total_calls));
        out.append(",\"request_count\":");
        out.append(std::to_string(h.request_count));
        out.append(",\"error_count\":");
        out.append(std::to_string(h.error_count));
        out.append(",\"error_rate_pct\":");
        append_json_double(out, h.error_rate_pct);
        out.append(",\"repeated_requests\":");
        out.append(std::to_string(h.repeated_requests));
        out.append(",\"total_ns\":");
        out.append(std::to_string(h.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(h.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(h.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(h.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"top_redis\":[");
    for (size_t i = 0; i < r.top_redis.size(); ++i) {
        const auto& rd = r.top_redis[i];
        if (i > 0) {
            out.push_back(',');
        }
        out.append("{\"command\":");
        append_json_string(out, rd.command);
        out.append(",\"key_pattern\":");
        append_json_string(out, rd.key_pattern);
        out.append(",\"client\":");
        append_json_string(out, rd.client);
        out.append(",\"total_calls\":");
        out.append(std::to_string(rd.total_calls));
        out.append(",\"request_count\":");
        out.append(std::to_string(rd.request_count));
        out.append(",\"error_count\":");
        out.append(std::to_string(rd.error_count));
        out.append(",\"repeated_requests\":");
        out.append(std::to_string(rd.repeated_requests));
        out.append(",\"hit_count\":");
        out.append(std::to_string(rd.hit_count));
        out.append(",\"miss_count\":");
        out.append(std::to_string(rd.miss_count));
        out.append(",\"hit_rate_pct\":");
        if (rd.hit_rate_pct >= 0.0) {
            append_json_double(out, rd.hit_rate_pct);
        } else {
            out.append("null");
        }
        out.append(",\"total_ns\":");
        out.append(std::to_string(rd.total_ns));
        out.append(",\"max_ns\":");
        out.append(std::to_string(rd.max_ns));
        out.append(",\"avg_ns\":");
        out.append(std::to_string(rd.avg_ns));
        out.append(",\"sample_trace_id\":");
        out.append(std::to_string(rd.sample_trace_id));
        out.push_back('}');
    }

    out.append("],\"slowest_traces\":[");
    for (size_t i = 0; i < r.slowest_traces.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(summary_to_json(r.slowest_traces[i]));
    }

    out.append("],\"recent_traces\":[");
    for (size_t i = 0; i < r.recent_traces.size(); ++i) {
        if (i > 0) {
            out.push_back(',');
        }
        out.append(summary_to_json(r.recent_traces[i]));
    }

    out.append("]}");
    return out;
}

}  // namespace

HttpServer::~HttpServer() {
    stop();
}

bool HttpServer::start(const std::string& host,
                       uint16_t port,
                       const std::string& db_path,
                       const std::string& ui_dir) {
    stop();

    if (!storage_.open(db_path)) {
        return false;
    }

    wakeup_fd_ = ::eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    if (wakeup_fd_ < 0) {
        stop();
        return false;
    }

    listen_fd_ = ::socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (listen_fd_ < 0) {
        stop();
        return false;
    }

    int opt = 1;
    (void)::setsockopt(listen_fd_, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr {};
    addr.sin_family = AF_INET;
    addr.sin_port = htons(port);
    if (host.empty() || host == "0.0.0.0") {
        addr.sin_addr.s_addr = htonl(INADDR_ANY);
    } else if (::inet_pton(AF_INET, host.c_str(), &addr.sin_addr) != 1) {
        std::fprintf(stderr, "inspectord: invalid HTTP bind host: %s\n", host.c_str());
        stop();
        return false;
    }

    if (::bind(listen_fd_, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
        std::fprintf(stderr,
                     "inspectord: HTTP bind(%s:%u) failed: %s\n",
                     host.c_str(),
                     static_cast<unsigned>(port),
                     std::strerror(errno));
        stop();
        return false;
    }

    struct sockaddr_in bound {};
    socklen_t bound_len = sizeof(bound);
    if (::getsockname(listen_fd_, reinterpret_cast<struct sockaddr*>(&bound), &bound_len) == 0) {
        bound_port_ = ntohs(bound.sin_port);
    } else {
        bound_port_ = port;
    }

    if (::listen(listen_fd_, 64) != 0) {
        std::fprintf(stderr, "inspectord: HTTP listen() failed: %s\n", std::strerror(errno));
        stop();
        return false;
    }

    ui_dir_ = ui_dir;
    return true;
}

void HttpServer::stop() noexcept {
    for (const int fd : sse_clients_) {
        ::close(fd);
    }
    sse_clients_.clear();

    if (listen_fd_ >= 0) {
        ::close(listen_fd_);
        listen_fd_ = -1;
    }
    if (wakeup_fd_ >= 0) {
        ::close(wakeup_fd_);
        wakeup_fd_ = -1;
    }
    bound_port_ = 0;
    storage_.close();
}

void HttpServer::wakeup() noexcept {
    if (wakeup_fd_ >= 0) {
        const uint64_t one = 1;
        const ssize_t rc = ::write(wakeup_fd_, &one, sizeof(one));
        (void)rc;
    }
}

void HttpServer::set_retention_policy(const RetentionPolicy& policy) {
    std::lock_guard<std::mutex> lock(policy_mu_);
    retention_policy_ = policy;
}

void HttpServer::notify_trace(const StoredTraceSummary& summary) {
    std::string msg = "event: trace\ndata: " + summary_to_json(summary) + "\n\n";
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        if (pending_sse_.size() >= kMaxPendingEvents) {
            pending_sse_.pop_front();
        }
        pending_sse_.push_back(std::move(msg));
    }
    wakeup();
}

void HttpServer::notify_storage(const StorageMetrics& metrics,
                                const CleanupStats& cleanup,
                                uint64_t just_deleted,
                                int64_t pin_change_id,
                                bool pin_change_val) {
    RetentionPolicy pol;
    {
        std::lock_guard<std::mutex> lock(policy_mu_);
        pol = retention_policy_;
    }
    std::string msg = "event: storage\ndata: " +
                      build_storage_json(metrics,
                                         pol,
                                         cleanup,
                                         true,
                                         just_deleted,
                                         pin_change_id,
                                         pin_change_val) +
                      "\n\n";
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        if (pending_sse_.size() >= kMaxPendingEvents) {
            pending_sse_.pop_front();
        }
        pending_sse_.push_back(std::move(msg));
    }
    wakeup();
}

void HttpServer::clear_pending_sse() {
    std::lock_guard<std::mutex> lock(sse_mu_);
    pending_sse_.clear();
}

void HttpServer::broadcast_pending_sse() {
    std::deque<std::string> batch;
    {
        std::lock_guard<std::mutex> lock(sse_mu_);
        batch.swap(pending_sse_);
    }
    if (batch.empty() || sse_clients_.empty()) {
        return;
    }

    std::string combined;
    for (const auto& msg : batch) {
        combined.append(msg);
    }

    auto it = sse_clients_.begin();
    while (it != sse_clients_.end()) {
        const int fd = *it;
        const ssize_t n =
            ::send(fd, combined.data(), combined.size(), MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0 || static_cast<size_t>(n) != combined.size()) {
            ::close(fd);
            it = sse_clients_.erase(it);
        } else {
            ++it;
        }
    }
}

void HttpServer::send_sse_keepalive() {
    if (sse_clients_.empty()) {
        return;
    }
    constexpr const char kPing[] = ": ping\n\n";
    auto it = sse_clients_.begin();
    while (it != sse_clients_.end()) {
        const int fd = *it;
        const ssize_t n = ::send(fd, kPing, sizeof(kPing) - 1, MSG_NOSIGNAL | MSG_DONTWAIT);
        if (n < 0) {
            ::close(fd);
            it = sse_clients_.erase(it);
        } else {
            ++it;
        }
    }
}

void HttpServer::handle_http_client(int fd) {
    struct timeval tv {};
    tv.tv_sec = 2;
    tv.tv_usec = 0;
    (void)::setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    (void)::setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));

    std::string req;
    req.reserve(1024);
    char buf[2048];
    while (req.size() < kMaxHttpRequestBytes) {
        const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
        if (n <= 0) {
            break;
        }
        req.append(buf, static_cast<size_t>(n));
        if (req.find("\r\n\r\n") != std::string::npos || req.find("\n\n") != std::string::npos) {
            break;
        }
    }

    const size_t line_end = req.find('\n');
    if (line_end == std::string::npos) {
        ::close(fd);
        return;
    }

    std::string_view req_line(req.data(), line_end);
    if (!req_line.empty() && req_line.back() == '\r') {
        req_line.remove_suffix(1);
    }

    const size_t sp1 = req_line.find(' ');
    if (sp1 == std::string_view::npos) {
        send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"bad request\"}");
        ::close(fd);
        return;
    }
    const size_t sp2 = req_line.find(' ', sp1 + 1);
    const std::string_view method = req_line.substr(0, sp1);
    const std::string_view target =
        (sp2 == std::string_view::npos) ? req_line.substr(sp1 + 1)
                                        : req_line.substr(sp1 + 1, sp2 - sp1 - 1);

    const size_t qpos = target.find('?');
    const std::string_view path = (qpos == std::string_view::npos) ? target : target.substr(0, qpos);
    const std::string_view query =
        (qpos == std::string_view::npos) ? std::string_view{} : target.substr(qpos + 1);

    // Server-Sent Events stream for realtime request notifications.
    if (method == "GET" && path == "/api/events") {
        if (sse_clients_.size() >= kMaxSseClients) {
            send_http_response(
                fd, 503, "Service Unavailable", "application/json", "{\"error\":\"too many streams\"}");
            ::close(fd);
            return;
        }
        constexpr const char kSseHeader[] =
            "HTTP/1.1 200 OK\r\n"
            "Content-Type: text/event-stream\r\n"
            "Cache-Control: no-cache\r\n"
            "Connection: keep-alive\r\n"
            "\r\n"
            ": connected\n\n";
        if (send_all(fd, kSseHeader, sizeof(kSseHeader) - 1)) {
            sse_clients_.push_back(fd);
            return;  // Keep fd open in sse_clients_
        }
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/health") {
        const int64_t count = storage_.count_traces();
        char body[128];
        std::snprintf(body, sizeof(body), "{\"status\":\"ok\",\"traces\":%" PRId64 "}", count);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/storage") {
        RetentionPolicy pol;
        CleanupStats cleanup;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            pol = retention_policy_;
            cleanup = standalone_cleanup_stats_;
        }
        if (cleanup_stats_provider_) {
            cleanup = cleanup_stats_provider_();
        }
        const StorageMetrics metrics = storage_.get_metrics();
        const std::string body = build_storage_json(metrics, pol, cleanup, false, 0);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "POST" && path == "/api/storage/cleanup") {
        RetentionPolicy pol;
        {
            std::lock_guard<std::mutex> lock(policy_mu_);
            pol = retention_policy_;
        }
        CleanupStats pass;
        CleanupStats cumulative;
        if (cleanup_handler_) {
            if (!cleanup_handler_(&pass)) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"cleanup failed\"}");
                ::close(fd);
                return;
            }
            cumulative = cleanup_stats_provider_ ? cleanup_stats_provider_() : pass;
        } else {
            pass = storage_.enforce_retention(pol);
            if (!pass.ok) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"cleanup failed\"}");
                ::close(fd);
                return;
            }
            {
                std::lock_guard<std::mutex> lock(policy_mu_);
                standalone_cleanup_stats_.deleted_total += pass.deleted_total;
                standalone_cleanup_stats_.deleted_by_age += pass.deleted_by_age;
                standalone_cleanup_stats_.deleted_by_count += pass.deleted_by_count;
                standalone_cleanup_stats_.deleted_by_size += pass.deleted_by_size;
                standalone_cleanup_stats_.wal_checkpoints += pass.wal_checkpoints;
                standalone_cleanup_stats_.vacuum_steps += pass.vacuum_steps;
                standalone_cleanup_stats_.last_cleanup_ts = pass.last_cleanup_ts;
                standalone_cleanup_stats_.pinned_blocked = pass.pinned_blocked;
                cumulative = standalone_cleanup_stats_;
            }
            notify_storage(storage_.get_metrics(), cumulative, pass.deleted_total);
        }
        const StorageMetrics metrics = storage_.get_metrics();
        const std::string body =
            build_storage_json(metrics, pol, cumulative, true, pass.deleted_total);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "DELETE" && path == "/api/traces") {
        const std::string inc_s = get_query_param(query, "include_pinned");
        const bool include_pinned = (inc_s == "1" || inc_s == "true");
        const bool ok = clear_handler_ ? clear_handler_(include_pinned)
                                       : storage_.clear_traces(include_pinned);
        if (ok) {
            if (!clear_handler_) {
                clear_pending_sse();
                CleanupStats cleanup;
                {
                    std::lock_guard<std::mutex> lock(policy_mu_);
                    if (include_pinned) {
                        standalone_cleanup_stats_.pinned_blocked = false;
                    }
                    cleanup = standalone_cleanup_stats_;
                }
                notify_storage(storage_.get_metrics(), cleanup, 0);
            }
            const int64_t remaining = storage_.count_traces();
            const int64_t pinned_rem = storage_.count_pinned_traces();
            char body[192];
            std::snprintf(body,
                          sizeof(body),
                          "{\"cleared\":true,\"include_pinned\":%s,\"remaining_traces\":%" PRId64
                          ",\"pinned_traces\":%" PRId64 "}",
                          include_pinned ? "true" : "false",
                          remaining,
                          pinned_rem);
            send_http_response(fd, 200, "OK", "application/json", body);
        } else {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"clear failed\"}");
        }
        ::close(fd);
        return;
    }

    if ((method == "POST" || method == "DELETE") && path.starts_with("/api/traces/")) {
        const std::string_view rest = path.substr(12);
        const size_t slash = rest.find('/');
        if (slash != std::string_view::npos && rest.substr(slash) == "/pin") {
            const std::string_view id_part = rest.substr(0, slash);
            int64_t trace_id = 0;
            if (!parse_positive_id(id_part, trace_id)) {
                send_http_response(
                    fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid id\"}");
                ::close(fd);
                return;
            }
            const bool want_pin = (method == "POST");
            bool found = false;
            const bool ok = storage_.set_trace_pinned(trace_id, want_pin, &found);
            if (!found && ok) {
                send_http_response(
                    fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
                ::close(fd);
                return;
            }
            if (!ok) {
                send_http_response(fd,
                                   500,
                                   "Internal Server Error",
                                   "application/json",
                                   "{\"error\":\"pin update failed\"}");
                ::close(fd);
                return;
            }
            CleanupStats cleanup;
            if (cleanup_stats_provider_) {
                cleanup = cleanup_stats_provider_();
            } else {
                std::lock_guard<std::mutex> lock(policy_mu_);
                cleanup = standalone_cleanup_stats_;
            }
            notify_storage(storage_.get_metrics(), cleanup, 0, trace_id, want_pin);
            char body[96];
            std::snprintf(body,
                          sizeof(body),
                          "{\"id\":%" PRId64 ",\"pinned\":%s}",
                          trace_id,
                          want_pin ? "true" : "false");
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
    }

    if (method == "GET" && path == "/api/trends") {
        TrendsQuery tq;
        const std::string window_s = get_query_param(query, "window");
        if (!parse_trends_window(window_s, tq.window_seconds)) {
            send_http_response(
                fd,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid window (expected 15m, 1h, 6h, 24h, 7d, 30d, all, or seconds)\"}");
            ::close(fd);
            return;
        }
        const std::string sort_s = get_query_param(query, "sort");
        if (!is_valid_trends_sort(sort_s)) {
            send_http_response(
                fd,
                400,
                "Bad Request",
                "application/json",
                "{\"error\":\"invalid sort (expected p95, p50, p99, avg, count, total_time, errors, or n1)\"}");
            ::close(fd);
            return;
        }
        if (!sort_s.empty()) {
            tq.sort_by = sort_s;
        }
        const std::string limit_s = get_query_param(query, "limit");
        if (!parse_clamped_positive_size(limit_s, 1, 200, tq.limit)) {
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid limit\"}");
            ::close(fd);
            return;
        }
        const std::string buckets_s = get_query_param(query, "buckets");
        if (!parse_clamped_positive_size(buckets_s, 4, 120, tq.bucket_count)) {
            send_http_response(
                fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid buckets\"}");
            ::close(fd);
            return;
        }
        tq.endpoint_filter = get_query_param(query, "endpoint");

        const TrendsResult result = storage_.get_trends(tq);
        if (!result.ok) {
            send_http_response(fd,
                               500,
                               "Internal Server Error",
                               "application/json",
                               "{\"error\":\"failed to compute trends\"}");
            ::close(fd);
            return;
        }
        const std::string body = build_trends_json(result);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/compare") {
        int64_t base_id = 0;
        int64_t target_id = 0;
        const std::string base_s = get_query_param(query, "base");
        const std::string target_s = get_query_param(query, "target");
        if (!parse_positive_id(base_s, base_id) || !parse_positive_id(target_s, target_id)) {
            send_http_response(fd,
                               400,
                               "Bad Request",
                               "application/json",
                               "{\"error\":\"base and target must be positive trace ids\"}");
            ::close(fd);
            return;
        }

        StoredTraceSummary base_summary;
        StoredTraceSummary target_summary;
        std::vector<uint8_t> base_raw;
        std::vector<uint8_t> target_raw;
        if (!storage_.get_trace_summary(base_id, base_summary) ||
            !storage_.get_trace_blob(base_id, base_raw) ||
            !storage_.get_trace_summary(target_id, target_summary) ||
            !storage_.get_trace_blob(target_id, target_raw)) {
            send_http_response(
                fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
            ::close(fd);
            return;
        }

        inspector::TraceData base_trace;
        inspector::TraceData target_trace;
        if (!inspector::deserialize_trace(base_raw, base_trace) ||
            !inspector::deserialize_trace(target_raw, target_trace)) {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"corrupt trace\"}");
            ::close(fd);
            return;
        }

        const inspector::AnalysisResult base_analysis = inspector::analyze_trace(base_trace);
        const inspector::AnalysisResult target_analysis = inspector::analyze_trace(target_trace);
        const inspector::CompareResult cmp =
            inspector::compare_traces(base_trace, base_analysis, target_trace, target_analysis);
        const std::string body = build_compare_json(base_summary, target_summary, cmp);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path == "/api/traces") {
        size_t limit = 50;
        const std::string limit_s = get_query_param(query, "limit");
        if (!limit_s.empty()) {
            const unsigned long v = std::strtoul(limit_s.c_str(), nullptr, 10);
            if (v > 0 && v <= 500) {
                limit = static_cast<size_t>(v);
            }
        }
        int64_t after_id = 0;
        const std::string after_s = get_query_param(query, "after_id");
        if (!after_s.empty()) {
            after_id = std::strtoll(after_s.c_str(), nullptr, 10);
        }
        const std::string uri_filter = get_query_param(query, "uri");
        const std::string pinned_s = get_query_param(query, "pinned");
        const bool pinned_only = (pinned_s == "1" || pinned_s == "true");
        const std::string errors_s = get_query_param(query, "errors");
        const bool errors_only = (errors_s == "1" || errors_s == "true");
        const std::string redis_s = get_query_param(query, "redis");
        const bool redis_only = (redis_s == "1" || redis_s == "true");
        const std::string trig_s = get_query_param(query, "triggered");
        const bool triggered_only = (trig_s == "1" || trig_s == "true");
        const std::string trace_id_filter = get_query_param(query, "trace_id");

        const auto traces = storage_.list_traces(limit,
                                                 uri_filter,
                                                 after_id,
                                                 pinned_only,
                                                 errors_only,
                                                 redis_only,
                                                 triggered_only,
                                                 trace_id_filter);
        std::string body = "{\"traces\":[";
        for (size_t i = 0; i < traces.size(); ++i) {
            if (i > 0) {
                body.push_back(',');
            }
            body.append(summary_to_json(traces[i]));
        }
        body.append("]}");
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path.starts_with("/api/distributed/")) {
        const std::string_view tid_part = path.substr(17);
        uint64_t tid_hi = 0;
        uint64_t tid_lo = 0;
        if (!inspector::parse_trace_id_hex(tid_part, tid_hi, tid_lo)) {
            send_http_response(fd,
                               400,
                               "Bad Request",
                               "application/json",
                               "{\"error\":\"invalid trace_id (expected 32 lowercase hex chars)\"}");
            ::close(fd);
            return;
        }
        const DistributedTraceResult dist = storage_.get_distributed_trace(tid_part);
        if (!dist.ok) {
            send_http_response(fd,
                               500,
                               "Internal Server Error",
                               "application/json",
                               "{\"error\":\"failed to query distributed trace\"}");
            ::close(fd);
            return;
        }
        if (!dist.found) {
            send_http_response(fd,
                               404,
                               "Not Found",
                               "application/json",
                               "{\"error\":\"distributed trace not found\"}");
            ::close(fd);
            return;
        }
        const std::string body = build_distributed_json(dist);
        send_http_response(fd, 200, "OK", "application/json", body);
        ::close(fd);
        return;
    }

    if (method == "GET" && path.starts_with("/api/traces/")) {
        const std::string_view rest = path.substr(12);
        const size_t slash = rest.find('/');
        const std::string_view id_part =
            (slash == std::string_view::npos) ? rest : rest.substr(0, slash);
        const std::string_view sub_part =
            (slash == std::string_view::npos) ? std::string_view{} : rest.substr(slash);

        if (id_part.empty()) {
            send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"missing id\"}");
            ::close(fd);
            return;
        }
        int64_t trace_id = 0;
        if (!parse_positive_id(id_part, trace_id)) {
            send_http_response(fd, 400, "Bad Request", "application/json", "{\"error\":\"invalid id\"}");
            ::close(fd);
            return;
        }
        const bool valid_sub =
            sub_part.empty() || sub_part == "/chrome-trace" || sub_part == "/diagnosis";
        if (!valid_sub) {
            send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
            ::close(fd);
            return;
        }

        StoredTraceSummary summary;
        std::vector<uint8_t> raw;
        const bool found = sub_part.empty()
                               ? (storage_.get_trace_summary(trace_id, summary) &&
                                  storage_.get_trace_blob(trace_id, raw))
                               : storage_.get_trace_blob(trace_id, raw);
        if (!found) {
            send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"trace not found\"}");
            ::close(fd);
            return;
        }

        inspector::TraceData trace;
        if (!inspector::deserialize_trace(raw, trace)) {
            send_http_response(
                fd, 500, "Internal Server Error", "application/json", "{\"error\":\"corrupt trace\"}");
            ::close(fd);
            return;
        }
        const inspector::AnalysisResult analysis = inspector::analyze_trace(trace);

        if (sub_part.empty()) {
            const std::string body = build_trace_detail_json(summary, trace, analysis);
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
        if (sub_part == "/diagnosis") {
            const inspector::DiagnosisResult diag = inspector::diagnose_trace(trace, analysis);
            const std::string body = inspector::diagnosis_to_json(diag, false);
            send_http_response(fd, 200, "OK", "application/json", body);
            ::close(fd);
            return;
        }
        if (sub_part == "/chrome-trace") {
            const std::string body = build_chrome_trace_json(trace, analysis);
            char disp[128];
            std::snprintf(disp,
                          sizeof(disp),
                          "Content-Disposition: attachment; filename=\"trace-%" PRId64 ".json\"\r\n",
                          trace_id);
            send_http_response(fd, 200, "OK", "application/json", body, disp);
            ::close(fd);
            return;
        }
    }

    // Strict allowlisted static UI assets.
    if (method == "GET" && (path == "/" || path == "/index.html" || path == "/app.js" || path == "/style.css")) {
        const char* rel = "index.html";
        const char* mime = "text/html; charset=utf-8";
        if (path == "/app.js") {
            rel = "app.js";
            mime = "application/javascript; charset=utf-8";
        } else if (path == "/style.css") {
            rel = "style.css";
            mime = "text/css; charset=utf-8";
        }

        std::string content;
        if (!ui_dir_.empty() && read_file_bytes(ui_dir_ + "/" + rel, content)) {
            send_http_response(fd, 200, "OK", mime, content);
        } else if (std::strcmp(rel, "index.html") == 0) {
            constexpr const char kFallback[] =
                "<!doctype html><html><body><h1>inspectord</h1>"
                "<p>UI directory not found. Pass --ui-dir &lt;path-to-ui&gt; or query /api/traces.</p>"
                "</body></html>";
            send_http_response(fd, 200, "OK", mime, kFallback);
        } else {
            send_http_response(fd, 404, "Not Found", "text/plain", "not found");
        }
        ::close(fd);
        return;
    }

    send_http_response(fd, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
    ::close(fd);
}

void HttpServer::run(std::atomic<bool>& stop_flag) {
    uint64_t last_ping_ns = inspector::monotonic_now_ns();

    while (!stop_flag.load(std::memory_order_relaxed)) {
        struct pollfd pfds[2];
        pfds[0].fd = listen_fd_;
        pfds[0].events = POLLIN;
        pfds[1].fd = wakeup_fd_;
        pfds[1].events = POLLIN;

        const int rc = ::poll(pfds, 2, 200);
        if (rc < 0) {
            if (errno == EINTR) {
                continue;
            }
            break;
        }

        if ((pfds[1].revents & POLLIN) != 0) {
            uint64_t val = 0;
            while (::read(wakeup_fd_, &val, sizeof(val)) > 0) {
            }
            broadcast_pending_sse();
        }

        if ((pfds[0].revents & POLLIN) != 0) {
            while (true) {
                const int cfd = ::accept4(listen_fd_, nullptr, nullptr, SOCK_CLOEXEC);
                if (cfd < 0) {
                    if (errno == EAGAIN || errno == EWOULDBLOCK) {
                        break;
                    }
                    if (errno == EINTR) {
                        continue;
                    }
                    break;
                }
                handle_http_client(cfd);
            }
        }

        const uint64_t now = inspector::monotonic_now_ns();
        if (now - last_ping_ns >= 15'000'000'000ULL) {
            send_sse_keepalive();
            last_ping_ns = now;
        }
    }
}

}  // namespace inspectord
