#include "inspector/trace_format.hpp"

#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <cstring>
#include <limits>

namespace inspector {

namespace {

constexpr size_t kMaxStringLen = std::numeric_limits<uint16_t>::max();

void append_bytes(std::vector<uint8_t>& out, const void* data, size_t len) {
    if (len == 0) {
        return;
    }
    const auto* ptr = static_cast<const uint8_t*>(data);
    out.insert(out.end(), ptr, ptr + len);
}

bool write_all(int fd, const uint8_t* data, size_t len) noexcept {
    size_t written = 0;
    while (written < len) {
        const ssize_t n = ::write(fd, data + written, len - written);
        if (n < 0) {
            if (errno == EINTR) {
                continue;
            }
            return false;
        }
        written += static_cast<size_t>(n);
    }
    return true;
}

}  // namespace

bool serialize_trace(const TraceHeader& header_in,
                     std::string_view method,
                     std::string_view uri,
                     const SymbolTable& symbols,
                     std::span<const Event> events,
                     std::vector<uint8_t>& out,
                     std::span<const QueryRecord> queries,
                     std::span<const HttpRecord> http_requests,
                     std::span<const int64_t> memory_samples,
                     std::span<const ErrorRecord> errors,
                     std::span<const RedisRecord> redis_commands,
                     uint32_t trigger_flags,
                     const TraceContext* trace_context) noexcept {
    try {
        const size_t method_len = std::min(method.size(), kMaxStringLen);
        const size_t uri_len = std::min(uri.size(), kMaxStringLen);

        const auto& sym_list = symbols.symbols();
        if (sym_list.size() > std::numeric_limits<uint32_t>::max() ||
            events.size() > std::numeric_limits<uint32_t>::max() ||
            queries.size() > std::numeric_limits<uint32_t>::max() ||
            http_requests.size() > std::numeric_limits<uint32_t>::max() ||
            errors.size() > std::numeric_limits<uint32_t>::max() ||
            redis_commands.size() > std::numeric_limits<uint32_t>::max()) {
            return false;
        }
        if (!memory_samples.empty() && memory_samples.size() != events.size()) {
            return false;
        }

        const bool has_memory = !memory_samples.empty();

        TraceHeader header = header_in;
        std::memcpy(header.magic, kTraceMagic, sizeof(kTraceMagic));
        header.version = kTraceFormatVersion;
        if (has_memory) {
            header.flags = static_cast<uint8_t>(header.flags |
                                                static_cast<uint8_t>(TraceFlags::HasMemory));
        } else {
            header.flags = static_cast<uint8_t>(
                header.flags & static_cast<uint8_t>(~static_cast<uint8_t>(TraceFlags::HasMemory)));
        }
        header.symbol_count = static_cast<uint32_t>(sym_list.size());
        header.event_count = static_cast<uint32_t>(events.size());
        header.method_len = static_cast<uint16_t>(method_len);
        header.uri_len = static_cast<uint16_t>(uri_len);
        header.query_count = static_cast<uint32_t>(queries.size());

        size_t total_size = sizeof(TraceHeader) + method_len + uri_len;
        for (const Symbol& sym : sym_list) {
            total_size += sizeof(SymbolRecordHeader);
            total_size += std::min(sym.name.size(), kMaxStringLen);
            total_size += std::min(sym.filename.size(), kMaxStringLen);
        }
        total_size += events.size() * sizeof(Event);
        for (const QueryRecord& q : queries) {
            total_size += sizeof(QueryRecordHeader);
            total_size += std::min(q.sql.size(), kMaxStringLen);
            total_size += std::min(q.origin_file.size(), kMaxStringLen);
            total_size += std::min(q.origin_func.size(), kMaxStringLen);
        }
        total_size += sizeof(uint32_t);
        for (const HttpRecord& h : http_requests) {
            total_size += sizeof(HttpRecordHeader);
            total_size += std::min(h.method.size(), kMaxStringLen);
            total_size += std::min(h.host.size(), kMaxStringLen);
            total_size += std::min(h.path.size(), kMaxStringLen);
            total_size += std::min(h.origin_file.size(), kMaxStringLen);
            total_size += std::min(h.origin_func.size(), kMaxStringLen);
        }
        if (has_memory) {
            total_size += memory_samples.size() * sizeof(int64_t);
        }
        total_size += sizeof(uint32_t);
        for (const ErrorRecord& e : errors) {
            total_size += sizeof(ErrorRecordHeader);
            total_size += std::min(e.type_name.size(), kMaxStringLen);
            total_size += std::min(e.message.size(), kMaxStringLen);
            total_size += std::min(e.file.size(), kMaxStringLen);
            total_size += std::min(e.origin_file.size(), kMaxStringLen);
            total_size += std::min(e.origin_func.size(), kMaxStringLen);
            total_size += std::min(e.stack_trace.size(), kMaxStringLen);
        }
        total_size += sizeof(uint32_t);
        for (const RedisRecord& r : redis_commands) {
            total_size += sizeof(RedisRecordHeader);
            total_size += std::min(r.command.size(), kMaxStringLen);
            total_size += std::min(r.key_pattern.size(), kMaxStringLen);
            total_size += std::min(r.host.size(), kMaxStringLen);
            total_size += std::min(r.origin_file.size(), kMaxStringLen);
            total_size += std::min(r.origin_func.size(), kMaxStringLen);
        }
        total_size += sizeof(uint32_t);  // v7 trigger_flags
        const size_t svc_len = (trace_context != nullptr)
                                   ? std::min<size_t>(trace_context->service_name.size(), 128U)
                                   : 0U;
        bool any_http_child_span = false;
        for (const HttpRecord& h : http_requests) {
            if (h.child_span_id != 0) {
                any_http_child_span = true;
                break;
            }
        }
        const uint32_t http_span_id_count =
            any_http_child_span ? static_cast<uint32_t>(http_requests.size()) : 0U;
        total_size += sizeof(TraceContextRecordHeader) + svc_len +
                      static_cast<size_t>(http_span_id_count) * sizeof(uint64_t);

        out.clear();
        out.reserve(total_size);

        append_bytes(out, &header, sizeof(header));
        append_bytes(out, method.data(), method_len);
        append_bytes(out, uri.data(), uri_len);

        for (const Symbol& sym : sym_list) {
            const size_t name_len = std::min(sym.name.size(), kMaxStringLen);
            const size_t filename_len = std::min(sym.filename.size(), kMaxStringLen);

            SymbolRecordHeader rec{};
            rec.id = sym.id;
            rec.line = sym.line;
            rec.name_len = static_cast<uint16_t>(name_len);
            rec.filename_len = static_cast<uint16_t>(filename_len);
            rec.flags = sym.flags;

            append_bytes(out, &rec, sizeof(rec));
            append_bytes(out, sym.name.data(), name_len);
            append_bytes(out, sym.filename.data(), filename_len);
        }

        if (!events.empty()) {
            append_bytes(out, events.data(), events.size() * sizeof(Event));
        }

        for (const QueryRecord& q : queries) {
            const size_t sql_len = std::min(q.sql.size(), kMaxStringLen);
            const size_t file_len = std::min(q.origin_file.size(), kMaxStringLen);
            const size_t func_len = std::min(q.origin_func.size(), kMaxStringLen);

            QueryRecordHeader qrec{};
            qrec.start_ns = q.start_ns;
            qrec.duration_ns = q.duration_ns;
            qrec.origin_line = q.origin_line;
            qrec.sql_len = static_cast<uint16_t>(sql_len);
            qrec.origin_file_len = static_cast<uint16_t>(file_len);
            qrec.origin_func_len = static_cast<uint16_t>(func_len);
            qrec.driver_op = static_cast<uint8_t>(q.op);
            qrec.flags = q.flags;
            qrec.reserved = 0;

            append_bytes(out, &qrec, sizeof(qrec));
            append_bytes(out, q.sql.data(), sql_len);
            append_bytes(out, q.origin_file.data(), file_len);
            append_bytes(out, q.origin_func.data(), func_len);
        }

        const uint32_t http_count = static_cast<uint32_t>(http_requests.size());
        append_bytes(out, &http_count, sizeof(http_count));

        for (const HttpRecord& h : http_requests) {
            const size_t hm_len = std::min(h.method.size(), kMaxStringLen);
            const size_t host_len = std::min(h.host.size(), kMaxStringLen);
            const size_t path_len = std::min(h.path.size(), kMaxStringLen);
            const size_t file_len = std::min(h.origin_file.size(), kMaxStringLen);
            const size_t func_len = std::min(h.origin_func.size(), kMaxStringLen);

            HttpRecordHeader hrec{};
            hrec.start_ns = h.start_ns;
            hrec.duration_ns = h.duration_ns;
            hrec.dns_ns = h.dns_ns;
            hrec.connect_ns = h.connect_ns;
            hrec.tls_ns = h.tls_ns;
            hrec.ttfb_ns = h.ttfb_ns;
            hrec.download_ns = h.download_ns;
            hrec.upload_bytes = h.upload_bytes;
            hrec.download_bytes = h.download_bytes;
            hrec.origin_line = h.origin_line;
            hrec.status_code = h.status_code;
            hrec.curl_errno = h.curl_errno;
            hrec.redirect_count = h.redirect_count;
            hrec.method_len = static_cast<uint16_t>(hm_len);
            hrec.host_len = static_cast<uint16_t>(host_len);
            hrec.path_len = static_cast<uint16_t>(path_len);
            hrec.origin_file_len = static_cast<uint16_t>(file_len);
            hrec.origin_func_len = static_cast<uint16_t>(func_len);
            hrec.flags = h.flags;

            append_bytes(out, &hrec, sizeof(hrec));
            append_bytes(out, h.method.data(), hm_len);
            append_bytes(out, h.host.data(), host_len);
            append_bytes(out, h.path.data(), path_len);
            append_bytes(out, h.origin_file.data(), file_len);
            append_bytes(out, h.origin_func.data(), func_len);
        }

        if (has_memory) {
            append_bytes(out, memory_samples.data(), memory_samples.size() * sizeof(int64_t));
        }

        const uint32_t error_count = static_cast<uint32_t>(errors.size());
        append_bytes(out, &error_count, sizeof(error_count));
        for (const ErrorRecord& e : errors) {
            const size_t type_len = std::min(e.type_name.size(), kMaxStringLen);
            const size_t msg_len = std::min(e.message.size(), kMaxStringLen);
            const size_t file_len = std::min(e.file.size(), kMaxStringLen);
            const size_t ofile_len = std::min(e.origin_file.size(), kMaxStringLen);
            const size_t ofunc_len = std::min(e.origin_func.size(), kMaxStringLen);
            const size_t trace_len = std::min(e.stack_trace.size(), kMaxStringLen);

            ErrorRecordHeader erec{};
            erec.timestamp_ns = e.timestamp_ns;
            erec.code = e.code;
            erec.line = e.line;
            erec.origin_line = e.origin_line;
            erec.fiber_id = e.fiber_id;
            erec.rethrow_count = e.rethrow_count;
            erec.type_name_len = static_cast<uint16_t>(type_len);
            erec.message_len = static_cast<uint16_t>(msg_len);
            erec.file_len = static_cast<uint16_t>(file_len);
            erec.origin_file_len = static_cast<uint16_t>(ofile_len);
            erec.origin_func_len = static_cast<uint16_t>(ofunc_len);
            erec.stack_trace_len = static_cast<uint16_t>(trace_len);
            erec.kind = static_cast<uint8_t>(e.kind);
            erec.severity = static_cast<uint8_t>(e.severity);
            erec.flags = e.flags;

            append_bytes(out, &erec, sizeof(erec));
            append_bytes(out, e.type_name.data(), type_len);
            append_bytes(out, e.message.data(), msg_len);
            append_bytes(out, e.file.data(), file_len);
            append_bytes(out, e.origin_file.data(), ofile_len);
            append_bytes(out, e.origin_func.data(), ofunc_len);
            append_bytes(out, e.stack_trace.data(), trace_len);
        }

        const uint32_t redis_count = static_cast<uint32_t>(redis_commands.size());
        append_bytes(out, &redis_count, sizeof(redis_count));
        for (const RedisRecord& r : redis_commands) {
            const size_t cmd_len = std::min(r.command.size(), kMaxStringLen);
            const size_t key_len = std::min(r.key_pattern.size(), kMaxStringLen);
            const size_t host_len = std::min(r.host.size(), kMaxStringLen);
            const size_t ofile_len = std::min(r.origin_file.size(), kMaxStringLen);
            const size_t ofunc_len = std::min(r.origin_func.size(), kMaxStringLen);

            RedisRecordHeader rrec{};
            rrec.start_ns = r.start_ns;
            rrec.duration_ns = r.duration_ns;
            rrec.origin_line = r.origin_line;
            rrec.fiber_id = r.fiber_id;
            rrec.key_count = r.key_count;
            rrec.batch_size = r.batch_size;
            rrec.db_index = r.db_index;
            rrec.command_len = static_cast<uint16_t>(cmd_len);
            rrec.key_pattern_len = static_cast<uint16_t>(key_len);
            rrec.host_len = static_cast<uint16_t>(host_len);
            rrec.origin_file_len = static_cast<uint16_t>(ofile_len);
            rrec.origin_func_len = static_cast<uint16_t>(ofunc_len);
            rrec.client = static_cast<uint8_t>(r.client);
            rrec.flags = r.flags;

            append_bytes(out, &rrec, sizeof(rrec));
            append_bytes(out, r.command.data(), cmd_len);
            append_bytes(out, r.key_pattern.data(), key_len);
            append_bytes(out, r.host.data(), host_len);
            append_bytes(out, r.origin_file.data(), ofile_len);
            append_bytes(out, r.origin_func.data(), ofunc_len);
        }

        append_bytes(out, &trigger_flags, sizeof(trigger_flags));

        TraceContextRecordHeader tcrec{};
        if (trace_context != nullptr) {
            tcrec.trace_id_hi = trace_context->trace_id_hi;
            tcrec.trace_id_lo = trace_context->trace_id_lo;
            tcrec.span_id = trace_context->span_id;
            tcrec.parent_span_id = trace_context->parent_span_id;
            tcrec.trace_flags = trace_context->trace_flags;
            tcrec.service_name_len = static_cast<uint16_t>(svc_len);
        }
        tcrec.http_span_id_count = http_span_id_count;
        append_bytes(out, &tcrec, sizeof(tcrec));
        if (svc_len > 0 && trace_context != nullptr) {
            append_bytes(out, trace_context->service_name.data(), svc_len);
        }
        if (http_span_id_count > 0) {
            for (const HttpRecord& h : http_requests) {
                append_bytes(out, &h.child_span_id, sizeof(h.child_span_id));
            }
        }

        return true;
    } catch (...) {
        out.clear();
        return false;
    }
}

bool deserialize_trace(std::span<const uint8_t> bytes, TraceData& out) noexcept {
    try {
        if (bytes.size() < sizeof(TraceHeader)) {
            return false;
        }

        TraceHeader header{};
        std::memcpy(&header, bytes.data(), sizeof(header));

        if (std::memcmp(header.magic, kTraceMagic, sizeof(kTraceMagic)) != 0) {
            return false;
        }
        if (header.version != kTraceFormatVersionV1 &&
            header.version != kTraceFormatVersionV2 &&
            header.version != kTraceFormatVersionV3 &&
            header.version != kTraceFormatVersionV4 &&
            header.version != kTraceFormatVersionV5 &&
            header.version != kTraceFormatVersionV6 &&
            header.version != kTraceFormatVersionV7 &&
            header.version != kTraceFormatVersion) {
            return false;
        }

        size_t pos = sizeof(TraceHeader);

        if (bytes.size() - pos < header.method_len) {
            return false;
        }
        std::string method(reinterpret_cast<const char*>(bytes.data() + pos), header.method_len);
        pos += header.method_len;

        if (bytes.size() - pos < header.uri_len) {
            return false;
        }
        std::string uri(reinterpret_cast<const char*>(bytes.data() + pos), header.uri_len);
        pos += header.uri_len;

        std::vector<Symbol> symbols;
        symbols.reserve(header.symbol_count);

        for (uint32_t i = 0; i < header.symbol_count; ++i) {
            if (bytes.size() - pos < sizeof(SymbolRecordHeader)) {
                return false;
            }
            SymbolRecordHeader rec{};
            std::memcpy(&rec, bytes.data() + pos, sizeof(rec));
            pos += sizeof(rec);

            if (bytes.size() - pos < rec.name_len) {
                return false;
            }
            std::string name(reinterpret_cast<const char*>(bytes.data() + pos), rec.name_len);
            pos += rec.name_len;

            if (bytes.size() - pos < rec.filename_len) {
                return false;
            }
            std::string filename(reinterpret_cast<const char*>(bytes.data() + pos),
                                 rec.filename_len);
            pos += rec.filename_len;

            symbols.push_back(Symbol{
                .id = rec.id,
                .line = rec.line,
                .flags = rec.flags,
                .name = std::move(name),
                .filename = std::move(filename),
            });
        }

        const size_t events_bytes = static_cast<size_t>(header.event_count) * sizeof(Event);
        if (header.event_count != 0 && events_bytes / sizeof(Event) != header.event_count) {
            return false;
        }
        if (bytes.size() - pos < events_bytes) {
            return false;
        }

        std::vector<Event> events(header.event_count);
        if (events_bytes > 0) {
            std::memcpy(events.data(), bytes.data() + pos, events_bytes);
            pos += events_bytes;
        }

        std::vector<QueryRecord> queries;
        const uint32_t qcount = (header.version >= kTraceFormatVersionV2) ? header.query_count : 0;
        queries.reserve(qcount);

        for (uint32_t i = 0; i < qcount; ++i) {
            if (bytes.size() - pos < sizeof(QueryRecordHeader)) {
                return false;
            }
            QueryRecordHeader qrec{};
            std::memcpy(&qrec, bytes.data() + pos, sizeof(qrec));
            pos += sizeof(qrec);

            if (bytes.size() - pos < qrec.sql_len) {
                return false;
            }
            std::string sql(reinterpret_cast<const char*>(bytes.data() + pos), qrec.sql_len);
            pos += qrec.sql_len;

            if (bytes.size() - pos < qrec.origin_file_len) {
                return false;
            }
            std::string ofile(reinterpret_cast<const char*>(bytes.data() + pos),
                              qrec.origin_file_len);
            pos += qrec.origin_file_len;

            if (bytes.size() - pos < qrec.origin_func_len) {
                return false;
            }
            std::string ofunc(reinterpret_cast<const char*>(bytes.data() + pos),
                              qrec.origin_func_len);
            pos += qrec.origin_func_len;

            QueryRecord qr;
            qr.start_ns = qrec.start_ns;
            qr.duration_ns = qrec.duration_ns;
            qr.origin_line = qrec.origin_line;
            qr.op = static_cast<QueryOp>(qrec.driver_op);
            qr.flags = qrec.flags;
            qr.sql = std::move(sql);
            qr.origin_file = std::move(ofile);
            qr.origin_func = std::move(ofunc);
            queries.push_back(std::move(qr));
        }

        std::vector<HttpRecord> http_requests;
        if (header.version >= kTraceFormatVersionV3) {
            if (bytes.size() - pos < sizeof(uint32_t)) {
                return false;
            }
            uint32_t http_count = 0;
            std::memcpy(&http_count, bytes.data() + pos, sizeof(http_count));
            pos += sizeof(http_count);

            const size_t min_http_bytes = static_cast<size_t>(http_count) * sizeof(HttpRecordHeader);
            if (http_count != 0 && min_http_bytes / sizeof(HttpRecordHeader) != http_count) {
                return false;
            }
            if (bytes.size() - pos < min_http_bytes) {
                return false;
            }

            http_requests.reserve(http_count);
            for (uint32_t i = 0; i < http_count; ++i) {
                if (bytes.size() - pos < sizeof(HttpRecordHeader)) {
                    return false;
                }
                HttpRecordHeader hrec{};
                std::memcpy(&hrec, bytes.data() + pos, sizeof(hrec));
                pos += sizeof(hrec);

                auto read_str = [&](uint16_t len, std::string& dst) -> bool {
                    if (bytes.size() - pos < len) {
                        return false;
                    }
                    dst.assign(reinterpret_cast<const char*>(bytes.data() + pos), len);
                    pos += len;
                    return true;
                };

                HttpRecord hr;
                hr.start_ns = hrec.start_ns;
                hr.duration_ns = hrec.duration_ns;
                hr.dns_ns = hrec.dns_ns;
                hr.connect_ns = hrec.connect_ns;
                hr.tls_ns = hrec.tls_ns;
                hr.ttfb_ns = hrec.ttfb_ns;
                hr.download_ns = hrec.download_ns;
                hr.upload_bytes = hrec.upload_bytes;
                hr.download_bytes = hrec.download_bytes;
                hr.origin_line = hrec.origin_line;
                hr.status_code = hrec.status_code;
                hr.curl_errno = hrec.curl_errno;
                hr.redirect_count = hrec.redirect_count;
                hr.flags = hrec.flags;
                if (!read_str(hrec.method_len, hr.method) ||
                    !read_str(hrec.host_len, hr.host) ||
                    !read_str(hrec.path_len, hr.path) ||
                    !read_str(hrec.origin_file_len, hr.origin_file) ||
                    !read_str(hrec.origin_func_len, hr.origin_func)) {
                    return false;
                }
                http_requests.push_back(std::move(hr));
            }
        }

        std::vector<int64_t> memory_samples;
        if (header.version >= kTraceFormatVersionV4 &&
            (header.flags & static_cast<uint8_t>(TraceFlags::HasMemory)) != 0) {
            const size_t mem_bytes = static_cast<size_t>(header.event_count) * sizeof(int64_t);
            if (header.event_count != 0 && mem_bytes / sizeof(int64_t) != header.event_count) {
                return false;
            }
            if (bytes.size() - pos < mem_bytes) {
                return false;
            }
            memory_samples.resize(header.event_count);
            if (mem_bytes > 0) {
                std::memcpy(memory_samples.data(), bytes.data() + pos, mem_bytes);
                pos += mem_bytes;
            }
        }

        std::vector<ErrorRecord> errors;
        if (header.version >= kTraceFormatVersionV5) {
            if (bytes.size() - pos < sizeof(uint32_t)) {
                return false;
            }
            uint32_t error_count = 0;
            std::memcpy(&error_count, bytes.data() + pos, sizeof(error_count));
            pos += sizeof(error_count);

            const size_t min_err_bytes = static_cast<size_t>(error_count) * sizeof(ErrorRecordHeader);
            if (error_count != 0 && min_err_bytes / sizeof(ErrorRecordHeader) != error_count) {
                return false;
            }
            if (bytes.size() - pos < min_err_bytes) {
                return false;
            }

            errors.reserve(error_count);
            for (uint32_t i = 0; i < error_count; ++i) {
                if (bytes.size() - pos < sizeof(ErrorRecordHeader)) {
                    return false;
                }
                ErrorRecordHeader erec{};
                std::memcpy(&erec, bytes.data() + pos, sizeof(erec));
                pos += sizeof(erec);

                auto read_str = [&](uint16_t len, std::string& dst) -> bool {
                    if (bytes.size() - pos < len) {
                        return false;
                    }
                    dst.assign(reinterpret_cast<const char*>(bytes.data() + pos), len);
                    pos += len;
                    return true;
                };

                ErrorRecord er;
                er.timestamp_ns = erec.timestamp_ns;
                er.code = erec.code;
                er.line = erec.line;
                er.origin_line = erec.origin_line;
                er.fiber_id = erec.fiber_id;
                er.rethrow_count = erec.rethrow_count;
                er.kind = static_cast<ErrorKind>(erec.kind);
                er.severity = static_cast<ErrorSeverity>(erec.severity);
                er.flags = erec.flags;
                if (!read_str(erec.type_name_len, er.type_name) ||
                    !read_str(erec.message_len, er.message) ||
                    !read_str(erec.file_len, er.file) ||
                    !read_str(erec.origin_file_len, er.origin_file) ||
                    !read_str(erec.origin_func_len, er.origin_func) ||
                    !read_str(erec.stack_trace_len, er.stack_trace)) {
                    return false;
                }
                errors.push_back(std::move(er));
            }
        }

        std::vector<RedisRecord> redis_commands;
        if (header.version >= kTraceFormatVersionV6) {
            if (bytes.size() - pos < sizeof(uint32_t)) {
                return false;
            }
            uint32_t redis_count = 0;
            std::memcpy(&redis_count, bytes.data() + pos, sizeof(redis_count));
            pos += sizeof(redis_count);

            const size_t min_redis_bytes =
                static_cast<size_t>(redis_count) * sizeof(RedisRecordHeader);
            if (redis_count != 0 &&
                min_redis_bytes / sizeof(RedisRecordHeader) != redis_count) {
                return false;
            }
            if (bytes.size() - pos < min_redis_bytes) {
                return false;
            }

            redis_commands.reserve(redis_count);
            for (uint32_t i = 0; i < redis_count; ++i) {
                if (bytes.size() - pos < sizeof(RedisRecordHeader)) {
                    return false;
                }
                RedisRecordHeader rrec{};
                std::memcpy(&rrec, bytes.data() + pos, sizeof(rrec));
                pos += sizeof(rrec);

                auto read_str = [&](uint16_t len, std::string& dst) -> bool {
                    if (bytes.size() - pos < len) {
                        return false;
                    }
                    dst.assign(reinterpret_cast<const char*>(bytes.data() + pos), len);
                    pos += len;
                    return true;
                };

                RedisRecord rr;
                rr.start_ns = rrec.start_ns;
                rr.duration_ns = rrec.duration_ns;
                rr.origin_line = rrec.origin_line;
                rr.fiber_id = rrec.fiber_id;
                rr.key_count = rrec.key_count;
                rr.batch_size = rrec.batch_size;
                rr.db_index = rrec.db_index;
                rr.client = static_cast<RedisClient>(rrec.client);
                rr.flags = rrec.flags;
                if (!read_str(rrec.command_len, rr.command) ||
                    !read_str(rrec.key_pattern_len, rr.key_pattern) ||
                    !read_str(rrec.host_len, rr.host) ||
                    !read_str(rrec.origin_file_len, rr.origin_file) ||
                    !read_str(rrec.origin_func_len, rr.origin_func)) {
                    return false;
                }
                redis_commands.push_back(std::move(rr));
            }
        }

        uint32_t trigger_flags = 0;
        if (header.version >= kTraceFormatVersionV7) {
            if (bytes.size() - pos < sizeof(trigger_flags)) {
                return false;
            }
            std::memcpy(&trigger_flags, bytes.data() + pos, sizeof(trigger_flags));
            pos += sizeof(trigger_flags);
        }

        TraceContext trace_context{};
        if (header.version >= kTraceFormatVersion) {
            TraceContextRecordHeader tcrec{};
            if (bytes.size() - pos < sizeof(tcrec)) {
                return false;
            }
            std::memcpy(&tcrec, bytes.data() + pos, sizeof(tcrec));
            pos += sizeof(tcrec);
            if (tcrec.service_name_len > 128U || bytes.size() - pos < tcrec.service_name_len) {
                return false;
            }
            trace_context.service_name.assign(
                reinterpret_cast<const char*>(bytes.data() + pos), tcrec.service_name_len);
            pos += tcrec.service_name_len;
            if (tcrec.http_span_id_count > http_requests.size()) {
                return false;
            }
            const size_t span_bytes =
                static_cast<size_t>(tcrec.http_span_id_count) * sizeof(uint64_t);
            if (bytes.size() - pos < span_bytes) {
                return false;
            }
            for (uint32_t i = 0; i < tcrec.http_span_id_count; ++i) {
                uint64_t csid = 0;
                std::memcpy(&csid, bytes.data() + pos, sizeof(csid));
                pos += sizeof(csid);
                http_requests[i].child_span_id = csid;
            }
            trace_context.trace_id_hi = tcrec.trace_id_hi;
            trace_context.trace_id_lo = tcrec.trace_id_lo;
            trace_context.span_id = tcrec.span_id;
            trace_context.parent_span_id = tcrec.parent_span_id;
            trace_context.trace_flags = tcrec.trace_flags;
            trace_context.service_name = sanitize_service_name(trace_context.service_name);
        }

        if (pos != bytes.size()) {
            return false;
        }

        out.header = header;
        out.method = std::move(method);
        out.uri = std::move(uri);
        out.symbols = std::move(symbols);
        out.events = std::move(events);
        out.queries = std::move(queries);
        out.http_requests = std::move(http_requests);
        out.memory_samples = std::move(memory_samples);
        out.errors = std::move(errors);
        out.redis_commands = std::move(redis_commands);
        out.trigger_flags = trigger_flags;
        out.trace_context = std::move(trace_context);
        return true;
    } catch (...) {
        return false;
    }
}

bool write_trace_file(std::string_view path,
                      const TraceHeader& header,
                      std::string_view method,
                      std::string_view uri,
                      const SymbolTable& symbols,
                      std::span<const Event> events,
                      std::span<const QueryRecord> queries,
                      std::span<const HttpRecord> http_requests,
                      std::span<const int64_t> memory_samples,
                      std::span<const ErrorRecord> errors,
                      std::span<const RedisRecord> redis_commands,
                      uint32_t trigger_flags,
                      const TraceContext* trace_context) noexcept {
    if (path.empty()) {
        return false;
    }

    std::vector<uint8_t> payload;
    if (!serialize_trace(header,
                         method,
                         uri,
                         symbols,
                         events,
                         payload,
                         queries,
                         http_requests,
                         memory_samples,
                         errors,
                         redis_commands,
                         trigger_flags,
                         trace_context)) {
        return false;
    }

    try {
        const std::string target(path);
        const std::string tmp = target + ".tmp";

        const int fd = ::open(tmp.c_str(), O_WRONLY | O_CREAT | O_TRUNC, 0644);
        if (fd < 0) {
            return false;
        }

        const bool ok = write_all(fd, payload.data(), payload.size());
        const int close_rc = ::close(fd);
        if (!ok || close_rc != 0) {
            ::unlink(tmp.c_str());
            return false;
        }

        if (::rename(tmp.c_str(), target.c_str()) != 0) {
            ::unlink(tmp.c_str());
            return false;
        }
        return true;
    } catch (...) {
        return false;
    }
}

bool read_trace_file(std::string_view path, TraceData& out) noexcept {
    if (path.empty()) {
        return false;
    }

    try {
        const std::string target(path);
        const int fd = ::open(target.c_str(), O_RDONLY);
        if (fd < 0) {
            return false;
        }

        struct stat st {};
        if (::fstat(fd, &st) != 0 || st.st_size < 0) {
            ::close(fd);
            return false;
        }

        std::vector<uint8_t> buf(static_cast<size_t>(st.st_size));
        size_t offset = 0;
        while (offset < buf.size()) {
            const ssize_t n = ::read(fd, buf.data() + offset, buf.size() - offset);
            if (n < 0) {
                if (errno == EINTR) {
                    continue;
                }
                ::close(fd);
                return false;
            }
            if (n == 0) {
                break;
            }
            offset += static_cast<size_t>(n);
        }
        ::close(fd);

        if (offset != buf.size()) {
            return false;
        }

        return deserialize_trace(buf, out);
    } catch (...) {
        return false;
    }
}

}  // namespace inspector
