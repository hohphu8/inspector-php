#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <type_traits>
#include <vector>

#include "inspector/error.hpp"
#include "inspector/event.hpp"
#include "inspector/http.hpp"
#include "inspector/query.hpp"
#include "inspector/redis.hpp"
#include "inspector/symbol_table.hpp"
#include "inspector/trace_context.hpp"

namespace inspector {

inline constexpr uint8_t kTraceMagic[8] = {'I', 'N', 'S', 'P', 'T', 'R', 'C', '\0'};
inline constexpr uint16_t kTraceFormatVersionV1 = 1;
inline constexpr uint16_t kTraceFormatVersionV2 = 2;
inline constexpr uint16_t kTraceFormatVersionV3 = 3;
inline constexpr uint16_t kTraceFormatVersionV4 = 4;
inline constexpr uint16_t kTraceFormatVersionV5 = 5;
inline constexpr uint16_t kTraceFormatVersionV6 = 6;
inline constexpr uint16_t kTraceFormatVersionV7 = 7;
inline constexpr uint16_t kTraceFormatVersion = 8;

enum class TraceFlags : uint8_t {
    None = 0,
    Truncated = 1U << 0,
    Incomplete = 1U << 1,
    QueriesTruncated = 1U << 2,
    HttpTruncated = 1U << 3,
    HasMemory = 1U << 4,
    ErrorsTruncated = 1U << 5,
    RedisTruncated = 1U << 6,
};

struct TraceHeader {
    uint8_t magic[8];
    uint16_t version;
    uint8_t mode;
    uint8_t flags;
    uint32_t pid;
    uint64_t wall_start_ns;
    uint64_t duration_ns;
    uint64_t peak_memory_bytes;
    uint64_t dropped_events;
    uint32_t symbol_count;
    uint32_t event_count;
    uint16_t method_len;
    uint16_t uri_len;
    uint32_t query_count;  // v1: reserved (0); v2: number of QueryRecord entries
};

static_assert(sizeof(TraceHeader) == 64, "TraceHeader must be 64 bytes");
static_assert(alignof(TraceHeader) == 8, "TraceHeader must be 8-byte aligned");
static_assert(offsetof(TraceHeader, magic) == 0);
static_assert(offsetof(TraceHeader, version) == 8);
static_assert(offsetof(TraceHeader, mode) == 10);
static_assert(offsetof(TraceHeader, flags) == 11);
static_assert(offsetof(TraceHeader, pid) == 12);
static_assert(offsetof(TraceHeader, wall_start_ns) == 16);
static_assert(offsetof(TraceHeader, duration_ns) == 24);
static_assert(offsetof(TraceHeader, peak_memory_bytes) == 32);
static_assert(offsetof(TraceHeader, dropped_events) == 40);
static_assert(offsetof(TraceHeader, symbol_count) == 48);
static_assert(offsetof(TraceHeader, event_count) == 52);
static_assert(offsetof(TraceHeader, method_len) == 56);
static_assert(offsetof(TraceHeader, uri_len) == 58);
static_assert(offsetof(TraceHeader, query_count) == 60);
static_assert(std::is_trivially_copyable_v<TraceHeader>);
static_assert(std::is_standard_layout_v<TraceHeader>);

struct SymbolRecordHeader {
    uint32_t id;
    uint32_t line;
    uint16_t name_len;
    uint16_t filename_len;
    uint8_t flags;
    uint8_t reserved[3];
};

static_assert(sizeof(SymbolRecordHeader) == 16, "SymbolRecordHeader must be 16 bytes");
static_assert(alignof(SymbolRecordHeader) == 4, "SymbolRecordHeader must be 4-byte aligned");
static_assert(std::is_trivially_copyable_v<SymbolRecordHeader>);
static_assert(std::is_standard_layout_v<SymbolRecordHeader>);

struct QueryRecordHeader {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint32_t origin_line;
    uint16_t sql_len;
    uint16_t origin_file_len;
    uint16_t origin_func_len;
    uint8_t driver_op;
    uint8_t flags;
    uint32_t reserved;
};

static_assert(sizeof(QueryRecordHeader) == 32, "QueryRecordHeader must be 32 bytes");
static_assert(alignof(QueryRecordHeader) == 8, "QueryRecordHeader must be 8-byte aligned");
static_assert(std::is_trivially_copyable_v<QueryRecordHeader>);
static_assert(std::is_standard_layout_v<QueryRecordHeader>);

struct HttpRecordHeader {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint64_t dns_ns;
    uint64_t connect_ns;
    uint64_t tls_ns;
    uint64_t ttfb_ns;
    uint64_t download_ns;
    uint64_t upload_bytes;
    uint64_t download_bytes;
    uint32_t origin_line;
    uint16_t status_code;
    uint16_t curl_errno;
    uint16_t redirect_count;
    uint16_t method_len;
    uint16_t host_len;
    uint16_t path_len;
    uint16_t origin_file_len;
    uint16_t origin_func_len;
    uint8_t flags;
    uint8_t reserved[3];
};

static_assert(sizeof(HttpRecordHeader) == 96, "HttpRecordHeader must be 96 bytes");
static_assert(alignof(HttpRecordHeader) == 8, "HttpRecordHeader must be 8-byte aligned");
static_assert(std::is_trivially_copyable_v<HttpRecordHeader>);
static_assert(std::is_standard_layout_v<HttpRecordHeader>);

struct ErrorRecordHeader {
    uint64_t timestamp_ns;
    int64_t code;
    uint32_t line;
    uint32_t origin_line;
    uint32_t fiber_id;
    uint16_t rethrow_count;
    uint16_t type_name_len;
    uint16_t message_len;
    uint16_t file_len;
    uint16_t origin_file_len;
    uint16_t origin_func_len;
    uint16_t stack_trace_len;
    uint8_t kind;
    uint8_t severity;
    uint8_t flags;
    uint8_t reserved[3];
};

static_assert(sizeof(ErrorRecordHeader) == 48, "ErrorRecordHeader must be 48 bytes");
static_assert(alignof(ErrorRecordHeader) == 8, "ErrorRecordHeader must be 8-byte aligned");
static_assert(std::is_trivially_copyable_v<ErrorRecordHeader>);
static_assert(std::is_standard_layout_v<ErrorRecordHeader>);

struct RedisRecordHeader {
    uint64_t start_ns;
    uint64_t duration_ns;
    uint32_t origin_line;
    uint32_t fiber_id;
    uint16_t key_count;
    uint16_t batch_size;
    uint16_t db_index;
    uint16_t command_len;
    uint16_t key_pattern_len;
    uint16_t host_len;
    uint16_t origin_file_len;
    uint16_t origin_func_len;
    uint8_t client;
    uint8_t flags;
    uint8_t reserved[6];
};

static_assert(sizeof(RedisRecordHeader) == 48, "RedisRecordHeader must be 48 bytes");
static_assert(alignof(RedisRecordHeader) == 8, "RedisRecordHeader must be 8-byte aligned");
static_assert(std::is_trivially_copyable_v<RedisRecordHeader>);
static_assert(std::is_standard_layout_v<RedisRecordHeader>);

struct TraceContextRecordHeader {
    uint64_t trace_id_hi;
    uint64_t trace_id_lo;
    uint64_t span_id;
    uint64_t parent_span_id;
    uint8_t trace_flags;
    uint8_t reserved;
    uint16_t service_name_len;
    uint32_t http_span_id_count;
};

static_assert(sizeof(TraceContextRecordHeader) == 40, "TraceContextRecordHeader must be 40 bytes");
static_assert(alignof(TraceContextRecordHeader) == 8, "TraceContextRecordHeader must be 8-byte aligned");
static_assert(std::is_trivially_copyable_v<TraceContextRecordHeader>);
static_assert(std::is_standard_layout_v<TraceContextRecordHeader>);

struct TraceData {
    TraceHeader header{};
    std::string method;
    std::string uri;
    std::vector<Symbol> symbols;
    std::vector<Event> events;
    std::vector<QueryRecord> queries;
    std::vector<HttpRecord> http_requests;
    std::vector<int64_t> memory_samples;
    std::vector<ErrorRecord> errors;
    std::vector<RedisRecord> redis_commands;
    uint32_t trigger_flags = 0;
    TraceContext trace_context{};
};

bool serialize_trace(const TraceHeader& header,
                     std::string_view method,
                     std::string_view uri,
                     const SymbolTable& symbols,
                     std::span<const Event> events,
                     std::vector<uint8_t>& out,
                     std::span<const QueryRecord> queries = {},
                     std::span<const HttpRecord> http_requests = {},
                     std::span<const int64_t> memory_samples = {},
                     std::span<const ErrorRecord> errors = {},
                     std::span<const RedisRecord> redis_commands = {},
                     uint32_t trigger_flags = 0,
                     const TraceContext* trace_context = nullptr) noexcept;

bool deserialize_trace(std::span<const uint8_t> bytes, TraceData& out) noexcept;

bool write_trace_file(std::string_view path,
                      const TraceHeader& header,
                      std::string_view method,
                      std::string_view uri,
                      const SymbolTable& symbols,
                      std::span<const Event> events,
                      std::span<const QueryRecord> queries = {},
                      std::span<const HttpRecord> http_requests = {},
                      std::span<const int64_t> memory_samples = {},
                      std::span<const ErrorRecord> errors = {},
                      std::span<const RedisRecord> redis_commands = {},
                      uint32_t trigger_flags = 0,
                      const TraceContext* trace_context = nullptr) noexcept;

bool read_trace_file(std::string_view path, TraceData& out) noexcept;

}  // namespace inspector
