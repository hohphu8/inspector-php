#pragma once

#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace inspector {

enum class RedisClient : uint8_t {
    PhpRedis = 0,
    Predis = 1,
    Unknown = 2,
};

enum class RedisFlags : uint8_t {
    None = 0,
    Error = 1U << 0,
    Pipeline = 1U << 1,
    Miss = 1U << 2,
    Hit = 1U << 3,
    Write = 1U << 4,
    Read = 1U << 5,
    Batch = 1U << 6,
};

struct RedisRecord {
    uint64_t start_ns = 0;
    uint64_t duration_ns = 0;
    uint32_t origin_line = 0;
    uint32_t fiber_id = 0;
    uint16_t key_count = 0;
    uint16_t batch_size = 0;
    uint16_t db_index = 0;
    RedisClient client = RedisClient::PhpRedis;
    uint8_t flags = 0;
    std::string command;
    std::string key_pattern;
    std::string host;
    std::string origin_file;
    std::string origin_func;
};

struct RedisGroup {
    std::string command;
    std::string key_pattern;
    std::string host;
    std::string origin_file;
    uint32_t origin_line = 0;
    std::string origin_func;
    RedisClient client = RedisClient::PhpRedis;

    uint64_t count = 0;
    uint64_t total_ns = 0;
    uint64_t max_ns = 0;
    uint64_t error_count = 0;
    uint64_t hit_count = 0;
    uint64_t miss_count = 0;
    uint64_t pipeline_count = 0;
    bool is_repeated = false;
    bool is_slow = false;
    bool is_dangerous = false;
    std::vector<uint32_t> redis_indices;
};

struct RedisAnalysis {
    uint64_t total_commands = 0;
    uint64_t total_redis_ns = 0;
    uint64_t error_count = 0;
    uint64_t hit_count = 0;
    uint64_t miss_count = 0;
    uint64_t read_count = 0;
    uint64_t write_count = 0;
    uint64_t pipeline_count = 0;
    uint32_t repeated_groups = 0;
    uint32_t slow_commands = 0;
    double hit_rate_pct = -1.0;  // -1.0 when hit_count + miss_count == 0
    std::vector<RedisGroup> groups;
};

[[nodiscard]] const char* redis_client_str(RedisClient client) noexcept;

// Uppercase and normalize a Redis command name (max 32 bytes).
[[nodiscard]] std::string normalize_redis_command(std::string_view cmd);

// Privacy-safe key normalization: replaces numeric IDs, UUIDs, long hex hashes,
// emails, IPs, and token-like segments with typed placeholders while preserving
// structural prefixes like "user:<id>:profile".
[[nodiscard]] std::string normalize_redis_key(std::string_view key, size_t max_bytes = 256);

// Sanitize a Redis endpoint/host string (strips auth credentials and query strings).
[[nodiscard]] std::string sanitize_redis_host(std::string_view host, size_t max_bytes = 128);

// Classify command into Read / Write / Batch flags and dangerous O(N) command check.
[[nodiscard]] uint8_t classify_redis_command_flags(std::string_view upper_cmd) noexcept;
[[nodiscard]] bool is_redis_dangerous_command(std::string_view upper_cmd) noexcept;
[[nodiscard]] bool is_redis_lookup_command(std::string_view upper_cmd) noexcept;
[[nodiscard]] bool is_redis_auth_command(std::string_view upper_cmd) noexcept;

[[nodiscard]] RedisAnalysis analyze_redis(std::span<const RedisRecord> commands);

}  // namespace inspector
