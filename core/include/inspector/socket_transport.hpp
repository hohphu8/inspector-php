#pragma once

#include <cstdint>
#include <span>
#include <string_view>

#include "inspector/symbol_table.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

inline constexpr uint32_t kMaxWireFrameBytes = 64U * 1024U * 1024U;
inline constexpr int kDefaultSocketTimeoutMs = 10;

// Connects non-blocking to a local AF_UNIX stream socket first; only serializes
// and sends the trace if a daemon is actively accepting connections.
// Always fail-open and MSG_NOSIGNAL-safe so PHP workers never block or receive SIGPIPE.
bool send_trace_unix_socket(std::string_view socket_path,
                            const TraceHeader& header,
                            std::string_view method,
                            std::string_view uri,
                            const SymbolTable& symbols,
                            std::span<const Event> events,
                            int timeout_ms = kDefaultSocketTimeoutMs,
                            std::span<const QueryRecord> queries = {},
                            std::span<const HttpRecord> http_requests = {},
                            std::span<const int64_t> memory_samples = {},
                            std::span<const ErrorRecord> errors = {},
                            std::span<const RedisRecord> redis_commands = {},
                            uint32_t trigger_flags = 0,
                            const TraceContext* trace_context = nullptr) noexcept;

// Sends an already-serialized .itrace payload framed with a 4-byte little-endian length prefix.
bool send_frame_unix_socket(std::string_view socket_path,
                            std::span<const uint8_t> payload,
                            int timeout_ms = kDefaultSocketTimeoutMs) noexcept;

}  // namespace inspector
