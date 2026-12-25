#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class ErrorKind : uint8_t {
    Exception = 0,
    PhpError = 1,
};

enum class ErrorSeverity : uint8_t {
    Notice = 0,
    Deprecation = 1,
    Warning = 2,
    Error = 3,
    Fatal = 4,
};

enum class ErrorFlags : uint8_t {
    None = 0,
    Uncaught = 1U << 0,
    Suppressed = 1U << 1,
    Rethrown = 1U << 2,
    InVendor = 1U << 3,
};

struct ErrorRecord {
    uint64_t timestamp_ns = 0;
    int64_t code = 0;
    uint32_t line = 0;
    uint32_t origin_line = 0;
    uint32_t fiber_id = 0;
    uint16_t rethrow_count = 0;
    ErrorKind kind = ErrorKind::Exception;
    ErrorSeverity severity = ErrorSeverity::Error;
    uint8_t flags = 0;
    std::string type_name;
    std::string message;
    std::string file;
    std::string origin_file;
    std::string origin_func;
    std::string stack_trace;
};

struct ErrorGroup {
    ErrorKind kind = ErrorKind::Exception;
    ErrorSeverity severity = ErrorSeverity::Error;
    std::string type_name;
    std::string sample_message;
    std::string file;
    uint32_t line = 0;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;
    uint64_t count = 0;
    uint64_t uncaught_count = 0;
    uint64_t suppressed_count = 0;
    uint64_t first_timestamp_ns = 0;
    uint64_t last_timestamp_ns = 0;
    bool is_repeated = false;
    std::vector<uint32_t> error_indices;
};

struct ErrorAnalysis {
    uint64_t total_errors = 0;
    uint64_t exception_count = 0;
    uint64_t uncaught_count = 0;
    uint64_t caught_count = 0;
    uint64_t php_error_count = 0;
    uint64_t fatal_count = 0;
    uint64_t warning_count = 0;
    uint64_t deprecation_count = 0;
    uint64_t notice_count = 0;
    uint64_t suppressed_count = 0;
    uint32_t repeated_groups = 0;
    std::vector<ErrorGroup> groups;
};

[[nodiscard]] const char* error_kind_str(ErrorKind kind) noexcept;
[[nodiscard]] const char* error_severity_str(ErrorSeverity severity) noexcept;
[[nodiscard]] const char* php_error_type_name(int php_errno) noexcept;
[[nodiscard]] ErrorSeverity php_error_type_severity(int php_errno) noexcept;

// Sanitizes URL credentials/query strings and truncates cleanly on a UTF-8 boundary.
[[nodiscard]] std::string sanitize_error_message(std::string_view raw,
                                                 size_t max_bytes = 512);

// Truncates any UTF-8 string without splitting a multi-byte sequence.
[[nodiscard]] std::string truncate_utf8(std::string_view s, size_t max_bytes);

[[nodiscard]] ErrorAnalysis analyze_errors(std::span<const ErrorRecord> errors);

}  // namespace inspector
