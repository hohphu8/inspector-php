#include "inspector/error.hpp"

#include <algorithm>
#include <unordered_map>

namespace inspector {

namespace {

// Standard PHP E_* bitmask constants (stable across PHP 8.x).
constexpr int kPhpEError = 1;
constexpr int kPhpEWarning = 2;
constexpr int kPhpEParse = 4;
constexpr int kPhpENotice = 8;
constexpr int kPhpECoreError = 16;
constexpr int kPhpECoreWarning = 32;
constexpr int kPhpECompileError = 64;
constexpr int kPhpECompileWarning = 128;
constexpr int kPhpEUserError = 256;
constexpr int kPhpEUserWarning = 512;
constexpr int kPhpEUserNotice = 1024;
constexpr int kPhpEStrict = 2048;
constexpr int kPhpERecoverableError = 4096;
constexpr int kPhpEDeprecated = 8192;
constexpr int kPhpEUserDeprecated = 16384;

bool is_url_terminator(unsigned char ch) noexcept {
    return ch <= 0x20 || ch == '"' || ch == '<' || ch == '>';
}

std::string redact_urls_in_text(std::string_view raw) {
    std::string out;
    out.reserve(raw.size());
    size_t i = 0;
    while (i < raw.size()) {
        const size_t sep = raw.find("://", i);
        if (sep == std::string_view::npos) {
            out.append(raw.substr(i));
            break;
        }
        // Check scheme prefix (alphanumeric/+/-/.).
        size_t scheme_start = sep;
        while (scheme_start > i) {
            const unsigned char c = static_cast<unsigned char>(raw[scheme_start - 1]);
            if ((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
                (c >= '0' && c <= '9') || c == '+' || c == '-' || c == '.') {
                --scheme_start;
            } else {
                break;
            }
        }
        const bool single_quoted = (scheme_start > i && raw[scheme_start - 1] == '\'');
        const size_t authority_start = sep + 3;
        size_t url_end = authority_start;
        // Parentheses and apostrophes are valid inside URLs. Consume the
        // complete token before removing unmatched prose delimiters.
        int64_t parens = 0, brackets = 0, braces = 0;
        while (url_end < raw.size()) {
            const unsigned char ch = static_cast<unsigned char>(raw[url_end]);
            if (is_url_terminator(ch)) break;
            parens += (ch == '(') - (ch == ')');
            brackets += (ch == '[') - (ch == ']');
            braces += (ch == '{') - (ch == '}');
            ++url_end;
        }
        while (url_end > authority_start) {
            const char last = raw[url_end - 1];
            if (last == ')' && parens < 0) {
                ++parens;
            } else if (last == ']' && brackets < 0) {
                ++brackets;
            } else if (last == '}' && braces < 0) {
                ++braces;
            } else if (last != '.' && last != ',' && last != ';' &&
                       !(single_quoted && last == '\'')) {
                break;
            }
            --url_end;
        }

        // Emit everything before the authority verbatim (including scheme + "://").
        out.append(raw.substr(i, authority_start - i));

        const std::string_view rest = raw.substr(authority_start, url_end - authority_start);
        // Find authority end ('/', '?', '#').
        size_t auth_end = rest.find_first_of("/?#");
        if (auth_end == std::string_view::npos) {
            auth_end = rest.size();
        }
        const std::string_view authority = rest.substr(0, auth_end);
        const size_t at = authority.rfind('@');
        if (at != std::string_view::npos) {
            out.append("<redacted>@");
            out.append(authority.substr(at + 1));
        } else {
            out.append(authority);
        }

        const std::string_view tail = rest.substr(auth_end);
        const size_t q = tail.find('?');
        if (q != std::string_view::npos) {
            out.append(tail.substr(0, q));
            out.append("?<redacted>");
            const size_t hash = tail.find('#', q);
            if (hash != std::string_view::npos) {
                out.append(tail.substr(hash));
            }
        } else {
            out.append(tail);
        }

        i = url_end;
    }
    return out;
}

}  // namespace

const char* error_kind_str(ErrorKind kind) noexcept {
    switch (kind) {
        case ErrorKind::Exception:
            return "exception";
        case ErrorKind::PhpError:
            return "php_error";
    }
    return "exception";
}

const char* error_severity_str(ErrorSeverity severity) noexcept {
    switch (severity) {
        case ErrorSeverity::Notice:
            return "notice";
        case ErrorSeverity::Deprecation:
            return "deprecation";
        case ErrorSeverity::Warning:
            return "warning";
        case ErrorSeverity::Error:
            return "error";
        case ErrorSeverity::Fatal:
            return "fatal";
    }
    return "error";
}

const char* php_error_type_name(int php_errno) noexcept {
    switch (php_errno) {
        case kPhpEError:
            return "E_ERROR";
        case kPhpEWarning:
            return "E_WARNING";
        case kPhpEParse:
            return "E_PARSE";
        case kPhpENotice:
            return "E_NOTICE";
        case kPhpECoreError:
            return "E_CORE_ERROR";
        case kPhpECoreWarning:
            return "E_CORE_WARNING";
        case kPhpECompileError:
            return "E_COMPILE_ERROR";
        case kPhpECompileWarning:
            return "E_COMPILE_WARNING";
        case kPhpEUserError:
            return "E_USER_ERROR";
        case kPhpEUserWarning:
            return "E_USER_WARNING";
        case kPhpEUserNotice:
            return "E_USER_NOTICE";
        case kPhpEStrict:
            return "E_STRICT";
        case kPhpERecoverableError:
            return "E_RECOVERABLE_ERROR";
        case kPhpEDeprecated:
            return "E_DEPRECATED";
        case kPhpEUserDeprecated:
            return "E_USER_DEPRECATED";
        default:
            return "E_UNKNOWN";
    }
}

ErrorSeverity php_error_type_severity(int php_errno) noexcept {
    switch (php_errno) {
        case kPhpEError:
        case kPhpEParse:
        case kPhpECoreError:
        case kPhpECompileError:
            return ErrorSeverity::Fatal;
        case kPhpEUserError:
        case kPhpERecoverableError:
            return ErrorSeverity::Error;
        case kPhpEWarning:
        case kPhpECoreWarning:
        case kPhpECompileWarning:
        case kPhpEUserWarning:
            return ErrorSeverity::Warning;
        case kPhpEDeprecated:
        case kPhpEUserDeprecated:
            return ErrorSeverity::Deprecation;
        case kPhpENotice:
        case kPhpEUserNotice:
        case kPhpEStrict:
        default:
            return ErrorSeverity::Notice;
    }
}

std::string truncate_utf8(std::string_view s, size_t max_bytes) {
    if (s.size() <= max_bytes) {
        return std::string(s);
    }
    if (max_bytes == 0) {
        return {};
    }
    size_t cut = max_bytes;
    // Step back over UTF-8 continuation bytes (10xxxxxx).
    while (cut > 0 && (static_cast<unsigned char>(s[cut]) & 0xC0U) == 0x80U) {
        --cut;
    }
    // Verify the leading byte at cut-1 doesn't start a sequence extending past max_bytes.
    if (cut > 0) {
        size_t lead = cut;
        while (lead > 0 && (static_cast<unsigned char>(s[lead - 1]) & 0xC0U) == 0x80U) {
            --lead;
        }
        if (lead > 0) {
            const unsigned char b = static_cast<unsigned char>(s[lead - 1]);
            size_t seq_len = 1;
            if ((b & 0xE0U) == 0xC0U) seq_len = 2;
            else if ((b & 0xF0U) == 0xE0U) seq_len = 3;
            else if ((b & 0xF8U) == 0xF0U) seq_len = 4;
            if ((lead - 1) + seq_len > max_bytes) {
                cut = lead - 1;
            }
        }
    }
    return std::string(s.substr(0, cut));
}

std::string sanitize_error_message(std::string_view raw, size_t max_bytes) {
    std::string redacted = redact_urls_in_text(raw);
    return truncate_utf8(redacted, max_bytes);
}

ErrorAnalysis analyze_errors(std::span<const ErrorRecord> errors) {
    ErrorAnalysis out;
    if (errors.empty()) {
        return out;
    }

    out.total_errors = errors.size();
    std::unordered_map<std::string, size_t> group_index;
    group_index.reserve(errors.size());
    // Representative message priority per group: 3=uncaught/fatal, 2=active, 1=suppressed.
    std::vector<uint8_t> group_sample_prio;
    group_sample_prio.reserve(errors.size());

    for (uint32_t idx = 0; idx < errors.size(); ++idx) {
        const auto& e = errors[idx];
        const bool uncaught =
            (e.flags & static_cast<uint8_t>(ErrorFlags::Uncaught)) != 0;
        const bool suppressed =
            (e.flags & static_cast<uint8_t>(ErrorFlags::Suppressed)) != 0;
        const uint8_t sample_prio =
            (uncaught || e.severity == ErrorSeverity::Fatal) ? 3U : (suppressed ? 1U : 2U);

        if (suppressed) {
            ++out.suppressed_count;
        }
        if (e.kind == ErrorKind::Exception) {
            ++out.exception_count;
            if (uncaught) {
                ++out.uncaught_count;
            } else {
                ++out.caught_count;
            }
        } else {
            ++out.php_error_count;
        }

        if (e.severity == ErrorSeverity::Fatal) {
            ++out.fatal_count;
        } else if (e.severity == ErrorSeverity::Warning) {
            ++out.warning_count;
        } else if (e.severity == ErrorSeverity::Deprecation) {
            ++out.deprecation_count;
        } else if (e.severity == ErrorSeverity::Notice) {
            ++out.notice_count;
        }

        const std::string& eff_file = !e.origin_file.empty() ? e.origin_file : e.file;
        const uint32_t eff_line = !e.origin_file.empty() ? e.origin_line : e.line;

        std::string key;
        key.reserve(e.type_name.size() + eff_file.size() + e.origin_func.size() + 32);
        key.push_back(static_cast<char>('0' + static_cast<uint8_t>(e.kind)));
        key.push_back('\x1f');
        key.append(e.type_name);
        key.push_back('\x1f');
        key.append(eff_file);
        key.push_back(':');
        key.append(std::to_string(eff_line));
        key.push_back('\x1f');
        key.append(e.origin_func);

        auto it = group_index.find(key);
        if (it == group_index.end()) {
            const size_t gidx = out.groups.size();
            group_index.emplace(std::move(key), gidx);
            ErrorGroup g;
            g.kind = e.kind;
            g.severity = e.severity;
            g.type_name = e.type_name;
            g.sample_message = e.message;
            g.file = e.file;
            g.line = e.line;
            g.origin_file = e.origin_file;
            g.origin_line = e.origin_line;
            g.origin_func = e.origin_func;
            g.count = 1;
            g.uncaught_count = uncaught ? 1 : 0;
            g.suppressed_count = suppressed ? 1 : 0;
            g.first_timestamp_ns = e.timestamp_ns;
            g.last_timestamp_ns = e.timestamp_ns;
            g.error_indices.push_back(idx);
            out.groups.push_back(std::move(g));
            group_sample_prio.push_back(sample_prio);
        } else {
            const size_t gidx = it->second;
            auto& g = out.groups[gidx];
            ++g.count;
            if (static_cast<uint8_t>(e.severity) > static_cast<uint8_t>(g.severity)) {
                g.severity = e.severity;
            }
            if (sample_prio > group_sample_prio[gidx] ||
                (sample_prio == group_sample_prio[gidx] && g.sample_message.empty() &&
                 !e.message.empty())) {
                g.sample_message = e.message;
                group_sample_prio[gidx] = sample_prio;
            }
            if (uncaught) {
                ++g.uncaught_count;
            }
            if (suppressed) {
                ++g.suppressed_count;
            }
            if (e.timestamp_ns < g.first_timestamp_ns) {
                g.first_timestamp_ns = e.timestamp_ns;
            }
            if (e.timestamp_ns > g.last_timestamp_ns) {
                g.last_timestamp_ns = e.timestamp_ns;
            }
            g.error_indices.push_back(idx);
        }
    }

    for (auto& g : out.groups) {
        const uint64_t unsuppressed = (g.count > g.suppressed_count) ? (g.count - g.suppressed_count) : 0;
        if (unsuppressed >= 3) {
            g.is_repeated = true;
            ++out.repeated_groups;
        }
    }

    std::sort(out.groups.begin(), out.groups.end(), [](const ErrorGroup& a, const ErrorGroup& b) {
        if (a.uncaught_count != b.uncaught_count) {
            return a.uncaught_count > b.uncaught_count;
        }
        if (a.severity != b.severity) {
            return static_cast<uint8_t>(a.severity) > static_cast<uint8_t>(b.severity);
        }
        if (a.count != b.count) {
            return a.count > b.count;
        }
        if (a.type_name != b.type_name) {
            return a.type_name < b.type_name;
        }
        if (a.origin_file != b.origin_file) {
            return a.origin_file < b.origin_file;
        }
        return a.origin_line < b.origin_line;
    });

    return out;
}

}  // namespace inspector
