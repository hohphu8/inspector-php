#include "inspector/redis.hpp"
#include "inspector/error.hpp"

#include <algorithm>
#include <cctype>
#include <unordered_map>

namespace inspector {

namespace {

bool is_hex_digit(unsigned char c) noexcept {
    return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

bool is_all_digits(std::string_view s) noexcept {
    if (s.empty()) {
        return false;
    }
    for (unsigned char c : s) {
        if (c < '0' || c > '9') {
            return false;
        }
    }
    return true;
}

bool is_all_hex(std::string_view s) noexcept {
    if (s.size() < 16) {
        return false;
    }
    for (unsigned char c : s) {
        if (!is_hex_digit(c)) {
            return false;
        }
    }
    return true;
}

bool is_uuid_like(std::string_view s) noexcept {
    if (s.size() != 36) {
        return false;
    }
    for (size_t i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') {
                return false;
            }
        } else if (!is_hex_digit(static_cast<unsigned char>(s[i]))) {
            return false;
        }
    }
    return true;
}

bool is_ipv4_like(std::string_view s) noexcept {
    if (s.size() < 7 || s.size() > 15) {
        return false;
    }
    int dots = 0;
    int part_digits = 0;
    int part_val = 0;
    for (unsigned char c : s) {
        if (c == '.') {
            if (part_digits == 0 || part_val > 255) {
                return false;
            }
            ++dots;
            part_digits = 0;
            part_val = 0;
        } else if (c >= '0' && c <= '9') {
            if (++part_digits > 3) {
                return false;
            }
            part_val = part_val * 10 + (c - '0');
        } else {
            return false;
        }
    }
    return dots == 3 && part_digits > 0 && part_val <= 255;
}

// Try to match an unbracketed IPv6 literal starting at clipped[pos] (on a delimiter boundary).
// Returns the length of the matched IPv6 literal, or 0 if not an IPv6 literal.
size_t match_unbracketed_ipv6(std::string_view s, size_t pos) noexcept {
    if (pos >= s.size()) {
        return 0;
    }
    size_t cur = pos;
    int hex_groups = 0;
    int double_colons = 0;
    int colons = 0;
    bool has_ipv4_tail = false;
    size_t last_valid_end = pos;

    // Leading "::" (e.g., "::1" or "::ffff:192.0.2.1")
    if (cur + 1 < s.size() && s[cur] == ':' && s[cur + 1] == ':') {
        double_colons = 1;
        colons = 2;
        cur += 2;
    } else if (s[cur] == ':') {
        return 0;
    }

    while (cur < s.size()) {
        // Parse one group up to next delimiter
        size_t gstart = cur;
        while (cur < s.size()) {
            const char c = s[cur];
            if (c == ':' || c == '/' || c == '|' || c == '{' || c == '}' || c == '[' ||
                c == ']' || static_cast<unsigned char>(c) <= 0x20) {
                break;
            }
            ++cur;
        }
        const std::string_view grp = s.substr(gstart, cur - gstart);
        if (grp.empty()) {
            // Only valid right after a "::" at end of string
            break;
        }
        // Check IPv4 tail (e.g. ::ffff:192.168.1.1)
        if (colons >= 2 && is_ipv4_like(grp)) {
            has_ipv4_tail = true;
            last_valid_end = cur;
            break;
        }
        // Must be 1..4 hex digits
        if (grp.size() > 4) {
            break;
        }
        bool ok_hex = true;
        for (unsigned char c : grp) {
            if (!is_hex_digit(c)) {
                ok_hex = false;
                break;
            }
        }
        if (!ok_hex) {
            break;
        }
        ++hex_groups;
        if (hex_groups > 8 || (double_colons > 0 && hex_groups > 7)) {
            break;
        }
        last_valid_end = cur;

        if (cur >= s.size() || s[cur] != ':') {
            break;
        }
        if (cur + 1 < s.size() && s[cur + 1] == ':') {
            if (double_colons > 0) {
                break;
            }
            ++double_colons;
            colons += 2;
            cur += 2;
            last_valid_end = cur;  // allows trailing "::" (e.g. fe80::)
        } else {
            ++colons;
            ++cur;
        }
    }

    if (last_valid_end <= pos) {
        return 0;
    }
    // Must end on string end or a structural delimiter.
    if (last_valid_end < s.size()) {
        const char next_c = s[last_valid_end];
        if (next_c != ':' && next_c != '/' && next_c != '|' && next_c != '{' && next_c != '}' &&
            next_c != '[' && next_c != ']' && static_cast<unsigned char>(next_c) > 0x20) {
            return 0;
        }
    }
    // Unambiguous IPv6 check:
    // - Compressed IPv6 with "::" and at least 1 hex group or IPv4 tail (e.g., "::1", "2001:db8::beef")
    // - Full 8-group IPv6 (e.g., "2001:0db8:85a3:0000:0000:8a2e:0370:7334")
    // - 6-group IPv6 + IPv4 tail
    const bool valid =
        (double_colons == 1 && (hex_groups >= 1 || has_ipv4_tail)) ||
        (double_colons == 0 && hex_groups == 8 && !has_ipv4_tail) ||
        (double_colons == 0 && hex_groups == 6 && has_ipv4_tail);
    return valid ? (last_valid_end - pos) : 0;
}

bool is_email_like(std::string_view s) noexcept {
    const size_t at = s.find('@');
    if (at == std::string_view::npos || at == 0 || at + 3 >= s.size()) {
        return false;
    }
    return s.find('.', at + 1) != std::string_view::npos;
}

bool is_token_like(std::string_view s) noexcept {
    if (s.size() < 24) {
        return false;
    }
    bool has_alpha = false;
    bool has_digit = false;
    for (unsigned char c : s) {
        if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
            has_alpha = true;
        } else if (c >= '0' && c <= '9') {
            has_digit = true;
        } else if (c != '-' && c != '_' && c != '.' && c != '=' && c != '+' && c != '/') {
            return false;
        }
    }
    return has_alpha && has_digit;
}

std::string_view normalize_segment(std::string_view seg) noexcept {
    if (seg.empty()) {
        return seg;
    }
    if (is_all_digits(seg)) {
        return "<id>";
    }
    if (is_uuid_like(seg)) {
        return "<uuid>";
    }
    if (is_email_like(seg)) {
        return "<email>";
    }
    if (is_ipv4_like(seg)) {
        return "<ip>";
    }
    if (is_all_hex(seg)) {
        return "<hex>";
    }
    if (is_token_like(seg)) {
        return "<token>";
    }
    return seg;
}

constexpr uint64_t kSlowRedisThresholdNs = 10'000'000ULL;  // 10 ms

}  // namespace

const char* redis_client_str(RedisClient client) noexcept {
    switch (client) {
        case RedisClient::PhpRedis:
            return "phpredis";
        case RedisClient::Predis:
            return "predis";
        case RedisClient::Unknown:
            return "unknown";
    }
    return "unknown";
}

std::string normalize_redis_command(std::string_view cmd) {
    std::string out;
    const size_t n = std::min<size_t>(cmd.size(), 32);
    out.reserve(n);
    for (size_t i = 0; i < n; ++i) {
        const unsigned char c = static_cast<unsigned char>(cmd[i]);
        if (c >= 'a' && c <= 'z') {
            out.push_back(static_cast<char>(c - 'a' + 'A'));
        } else if (c >= 0x21 && c <= 0x7E) {
            out.push_back(static_cast<char>(c));
        }
    }
    if (out == "GETMULTIPLE") {
        return "MGET";
    }
    if (out == "DELETE") {
        return "DEL";
    }
    if (out == "SETEX" || out == "PSETEX" || out == "SETNX") {
        return out;
    }
    return out;
}

std::string normalize_redis_key(std::string_view key, size_t max_bytes) {
    if (key.empty() || max_bytes == 0) {
        return {};
    }
    // Strip embedded control chars / NUL and truncate input defensively first.
    const std::string_view clipped = key.substr(0, std::min<size_t>(key.size(), 512));
    // Handle bracketed IPv6 literal segments like "rate:[::1]" or "rate:[2001:db8::1]".
    std::string out;
    out.reserve(std::min(clipped.size(), max_bytes));

    size_t i = 0;
    while (i < clipped.size()) {
        if (clipped[i] == '[') {
            const size_t close = clipped.find(']', i + 1);
            if (close != std::string_view::npos &&
                clipped.substr(i + 1, close - i - 1).find(':') != std::string_view::npos) {
                out.append("<ip>");
                i = close + 1;
                continue;
            }
        }
        // Check unbracketed IPv6 literal starting at a segment boundary (e.g., "rate:2001:db8::1").
        if (i == 0 || clipped[i - 1] == ':' || clipped[i - 1] == '/' || clipped[i - 1] == '|' ||
            clipped[i - 1] == '{' || clipped[i - 1] == '}' ||
            static_cast<unsigned char>(clipped[i - 1]) <= 0x20) {
            const size_t ipv6_len = match_unbracketed_ipv6(clipped, i);
            if (ipv6_len > 0) {
                out.append("<ip>");
                i += ipv6_len;
                continue;
            }
        }
        // Split on structural Redis key delimiters (':', '/', '|', '{', '}').
        size_t j = i;
        while (j < clipped.size()) {
            const char c = clipped[j];
            if (c == ':' || c == '/' || c == '|' || c == '{' || c == '}' || c == '[' ||
                static_cast<unsigned char>(c) <= 0x20) {
                break;
            }
            ++j;
        }
        if (j > i) {
            const std::string_view seg = clipped.substr(i, j - i);
            out.append(normalize_segment(seg));
            i = j;
        } else {
            const unsigned char c = static_cast<unsigned char>(clipped[i]);
            if (c > 0x20 && c != 0x7F) {
                out.push_back(static_cast<char>(c));
            } else {
                out.push_back('_');
            }
            ++i;
        }
    }

    return truncate_utf8(out, max_bytes);
}

std::string sanitize_redis_host(std::string_view host, size_t max_bytes) {
    if (host.empty() || max_bytes == 0) {
        return {};
    }
    // Strip scheme prefix (redis://, rediss://, tcp://, tls://, unix://) if present.
    std::string_view s = host;
    const size_t scheme = s.find("://");
    if (scheme != std::string_view::npos) {
        s = s.substr(scheme + 3);
    }
    // Strip query string / fragment.
    const size_t q = s.find_first_of("?#");
    if (q != std::string_view::npos) {
        s = s.substr(0, q);
    }
    // Strip credentials before '@'.
    const size_t at = s.rfind('@');
    if (at != std::string_view::npos) {
        s = s.substr(at + 1);
    }
    // Strip path if not a unix socket path (starts with '/').
    if (!s.empty() && s[0] != '/') {
        const size_t slash = s.find('/');
        if (slash != std::string_view::npos) {
            s = s.substr(0, slash);
        }
    }
    return truncate_utf8(s, max_bytes);
}

bool is_redis_auth_command(std::string_view upper_cmd) noexcept {
    return upper_cmd == "AUTH" || upper_cmd == "HELLO" || upper_cmd == "ACL";
}

bool is_redis_dangerous_command(std::string_view upper_cmd) noexcept {
    return upper_cmd == "KEYS" || upper_cmd == "FLUSHALL" || upper_cmd == "FLUSHDB" ||
           upper_cmd == "DEBUG" || upper_cmd == "SAVE" || upper_cmd == "BGSAVE" ||
           upper_cmd == "BGREWRITEAOF" || upper_cmd == "MIGRATE";
}

bool is_redis_lookup_command(std::string_view upper_cmd) noexcept {
    return upper_cmd == "GET" || upper_cmd == "GETDEL" || upper_cmd == "GETEX" ||
           upper_cmd == "GETSET" || upper_cmd == "HGET" || upper_cmd == "LINDEX" ||
           upper_cmd == "ZSCORE" || upper_cmd == "ZRANK" || upper_cmd == "ZREVRANK" ||
           upper_cmd == "EXISTS" || upper_cmd == "HEXISTS" || upper_cmd == "SISMEMBER" ||
           upper_cmd == "MGET" || upper_cmd == "HMGET";
}

uint8_t classify_redis_command_flags(std::string_view upper_cmd) noexcept {
    uint8_t flags = 0;
    if (upper_cmd == "MGET" || upper_cmd == "MSET" || upper_cmd == "MSETNX" ||
        upper_cmd == "HMGET" || upper_cmd == "HMSET" || upper_cmd == "EXEC" ||
        upper_cmd == "PIPELINE") {
        flags |= static_cast<uint8_t>(RedisFlags::Batch);
    }
    if (upper_cmd == "EXEC" || upper_cmd == "PIPELINE") {
        flags |= static_cast<uint8_t>(RedisFlags::Pipeline);
    }
    if (upper_cmd == "GET" || upper_cmd == "MGET" || upper_cmd == "EXISTS" ||
        upper_cmd == "TTL" || upper_cmd == "PTTL" || upper_cmd == "TYPE" ||
        upper_cmd == "STRLEN" || upper_cmd == "GETRANGE" ||
        upper_cmd == "HGET" || upper_cmd == "HMGET" || upper_cmd == "HGETALL" ||
        upper_cmd == "HEXISTS" || upper_cmd == "HLEN" || upper_cmd == "HKEYS" ||
        upper_cmd == "HVALS" || upper_cmd == "LRANGE" || upper_cmd == "LLEN" ||
        upper_cmd == "LINDEX" || upper_cmd == "SMEMBERS" || upper_cmd == "SISMEMBER" ||
        upper_cmd == "SCARD" || upper_cmd == "SRANDMEMBER" || upper_cmd == "ZRANGE" ||
        upper_cmd == "ZREVRANGE" || upper_cmd == "ZRANGEBYSCORE" || upper_cmd == "ZSCORE" ||
        upper_cmd == "ZRANK" || upper_cmd == "ZREVRANK" || upper_cmd == "ZCARD" ||
        upper_cmd == "ZCOUNT" || upper_cmd == "KEYS" || upper_cmd == "SCAN" ||
        upper_cmd == "HSCAN" || upper_cmd == "SSCAN" || upper_cmd == "ZSCAN") {
        flags |= static_cast<uint8_t>(RedisFlags::Read);
    } else if (upper_cmd == "SET" || upper_cmd == "SETEX" || upper_cmd == "PSETEX" ||
               upper_cmd == "SETNX" || upper_cmd == "MSET" || upper_cmd == "MSETNX" ||
               upper_cmd == "GETDEL" || upper_cmd == "GETEX" || upper_cmd == "GETSET" ||
               upper_cmd == "DEL" || upper_cmd == "UNLINK" || upper_cmd == "EXPIRE" ||
               upper_cmd == "PEXPIRE" || upper_cmd == "EXPIREAT" || upper_cmd == "PERSIST" ||
               upper_cmd == "INCR" || upper_cmd == "INCRBY" || upper_cmd == "INCRBYFLOAT" ||
               upper_cmd == "DECR" || upper_cmd == "DECRBY" || upper_cmd == "APPEND" ||
               upper_cmd == "RENAME" || upper_cmd == "RENAMENX" ||
               upper_cmd == "HSET" || upper_cmd == "HSETNX" || upper_cmd == "HMSET" ||
               upper_cmd == "HDEL" || upper_cmd == "HINCRBY" || upper_cmd == "HINCRBYFLOAT" ||
               upper_cmd == "LPUSH" || upper_cmd == "RPUSH" || upper_cmd == "LPOP" ||
               upper_cmd == "RPOP" || upper_cmd == "LREM" || upper_cmd == "LTRIM" ||
               upper_cmd == "LSET" || upper_cmd == "SADD" || upper_cmd == "SREM" ||
               upper_cmd == "SPOP" || upper_cmd == "ZADD" || upper_cmd == "ZREM" ||
               upper_cmd == "ZINCRBY" || upper_cmd == "ZREMRANGEBYSCORE" ||
               upper_cmd == "ZREMRANGEBYRANK" || upper_cmd == "PUBLISH" ||
               upper_cmd == "FLUSHDB" || upper_cmd == "FLUSHALL" || upper_cmd == "EVAL" ||
               upper_cmd == "EVALSHA" || upper_cmd == "XADD" || upper_cmd == "XDEL") {
        flags |= static_cast<uint8_t>(RedisFlags::Write);
    }
    return flags;
}

RedisAnalysis analyze_redis(std::span<const RedisRecord> commands) {
    RedisAnalysis out;
    if (commands.empty()) {
        return out;
    }

    out.total_commands = commands.size();
    std::unordered_map<std::string, size_t> group_index;
    group_index.reserve(commands.size());

    for (uint32_t idx = 0; idx < static_cast<uint32_t>(commands.size()); ++idx) {
        const auto& r = commands[idx];
        out.total_redis_ns += r.duration_ns;

        const bool is_err = (r.flags & static_cast<uint8_t>(RedisFlags::Error)) != 0;
        const bool is_hit = (r.flags & static_cast<uint8_t>(RedisFlags::Hit)) != 0;
        const bool is_miss = (r.flags & static_cast<uint8_t>(RedisFlags::Miss)) != 0;
        const bool is_read = (r.flags & static_cast<uint8_t>(RedisFlags::Read)) != 0;
        const bool is_write = (r.flags & static_cast<uint8_t>(RedisFlags::Write)) != 0;
        const bool is_pipe = (r.flags & static_cast<uint8_t>(RedisFlags::Pipeline)) != 0;
        const bool is_slow = r.duration_ns >= kSlowRedisThresholdNs;
        const bool is_dangerous = is_redis_dangerous_command(r.command);

        if (is_err) ++out.error_count;
        if (is_hit) ++out.hit_count;
        if (is_miss) ++out.miss_count;
        if (is_read) ++out.read_count;
        if (is_write) ++out.write_count;
        if (is_pipe) ++out.pipeline_count;
        if (is_slow) ++out.slow_commands;

        std::string key;
        key.reserve(r.command.size() + r.key_pattern.size() + r.origin_file.size() +
                    r.origin_func.size() + 24);
        key.append(r.command);
        key.push_back('\x1f');
        key.append(r.key_pattern);
        key.push_back('\x1f');
        key.append(r.origin_file);
        key.push_back(':');
        key.append(std::to_string(r.origin_line));
        key.push_back('\x1f');
        key.append(r.origin_func);

        auto it = group_index.find(key);
        if (it == group_index.end()) {
            const size_t gidx = out.groups.size();
            group_index.emplace(std::move(key), gidx);
            RedisGroup g;
            g.command = r.command;
            g.key_pattern = r.key_pattern;
            g.host = r.host;
            g.origin_file = r.origin_file;
            g.origin_line = r.origin_line;
            g.origin_func = r.origin_func;
            g.client = r.client;
            g.count = 1;
            g.total_ns = r.duration_ns;
            g.max_ns = r.duration_ns;
            g.error_count = is_err ? 1 : 0;
            g.hit_count = is_hit ? 1 : 0;
            g.miss_count = is_miss ? 1 : 0;
            g.pipeline_count = is_pipe ? 1 : 0;
            g.is_slow = is_slow;
            g.is_dangerous = is_dangerous;
            g.redis_indices.push_back(idx);
            out.groups.push_back(std::move(g));
        } else {
            auto& g = out.groups[it->second];
            ++g.count;
            g.total_ns += r.duration_ns;
            if (r.duration_ns > g.max_ns) {
                g.max_ns = r.duration_ns;
            }
            if (is_err) ++g.error_count;
            if (is_hit) ++g.hit_count;
            if (is_miss) ++g.miss_count;
            if (is_pipe) ++g.pipeline_count;
            if (is_slow) g.is_slow = true;
            if (is_dangerous) g.is_dangerous = true;
            if (g.host.empty() && !r.host.empty()) g.host = r.host;
            g.redis_indices.push_back(idx);
        }
    }

    const uint64_t lookups = out.hit_count + out.miss_count;
    if (lookups > 0) {
        out.hit_rate_pct = (static_cast<double>(out.hit_count) * 100.0) / static_cast<double>(lookups);
    }

    for (auto& g : out.groups) {
        // Repeated single-command Redis calls at the same call site (classic Redis N+1,
        // e.g. calling GET/HGET/EXISTS in a loop instead of MGET or pipeline()).
        if (g.count >= 3 && g.pipeline_count == 0 &&
            g.command != "PING" && g.command != "SELECT" && g.command != "AUTH") {
            g.is_repeated = true;
            ++out.repeated_groups;
        }
    }

    std::sort(out.groups.begin(), out.groups.end(), [](const RedisGroup& a, const RedisGroup& b) {
        if (a.error_count != b.error_count) {
            return a.error_count > b.error_count;
        }
        if (a.is_repeated != b.is_repeated) {
            return a.is_repeated;
        }
        if (a.total_ns != b.total_ns) {
            return a.total_ns > b.total_ns;
        }
        if (a.count != b.count) {
            return a.count > b.count;
        }
        if (a.command != b.command) {
            return a.command < b.command;
        }
        return a.key_pattern < b.key_pattern;
    });

    return out;
}

}  // namespace inspector
