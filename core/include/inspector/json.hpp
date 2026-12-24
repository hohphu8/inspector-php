#pragma once

#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <string>
#include <string_view>

namespace inspector {

// Append RFC 8259 JSON-escaped content (without surrounding quotes) while validating UTF-8.
// Any malformed or truncated UTF-8 byte sequence (such as a string cut mid-character at a
// fixed byte cap) is replaced with U+FFFD (\ufffd) using Unicode maximal-subpart stepping
// so emitted JSON is always strict valid UTF-8.
inline void append_json_escaped_content(std::string& out, std::string_view s) {
    out.reserve(out.size() + s.size() + 8);
    const auto* bytes = reinterpret_cast<const uint8_t*>(s.data());
    const size_t n = s.size();
    size_t i = 0;

    while (i < n) {
        const uint8_t b0 = bytes[i];
        if (b0 < 0x80U) {
            switch (b0) {
                case '"':
                    out.append("\\\"");
                    break;
                case '\\':
                    out.append("\\\\");
                    break;
                case '\b':
                    out.append("\\b");
                    break;
                case '\f':
                    out.append("\\f");
                    break;
                case '\n':
                    out.append("\\n");
                    break;
                case '\r':
                    out.append("\\r");
                    break;
                case '\t':
                    out.append("\\t");
                    break;
                default:
                    if (b0 < 0x20U) {
                        char buf[8];
                        std::snprintf(buf, sizeof(buf), "\\u%04x", static_cast<unsigned>(b0));
                        out.append(buf);
                    } else {
                        out.push_back(static_cast<char>(b0));
                    }
                    break;
            }
            ++i;
            continue;
        }

        // 2-byte UTF-8: C2..DF 80..BF
        if (b0 >= 0xC2U && b0 <= 0xDFU) {
            if (i + 1 < n && (bytes[i + 1] & 0xC0U) == 0x80U) {
                out.append(s.data() + i, 2);
                i += 2;
            } else {
                out.append("\\ufffd");
                ++i;
            }
            continue;
        }

        // 3-byte UTF-8: E0 A0..BF 80..BF | E1..EC/EE..EF 80..BF 80..BF | ED 80..9F 80..BF
        if (b0 >= 0xE0U && b0 <= 0xEFU) {
            const uint8_t b1_min = (b0 == 0xE0U) ? 0xA0U : 0x80U;
            const uint8_t b1_max = (b0 == 0xEDU) ? 0x9FU : 0xBFU;
            if (i + 1 < n && bytes[i + 1] >= b1_min && bytes[i + 1] <= b1_max) {
                if (i + 2 < n && (bytes[i + 2] & 0xC0U) == 0x80U) {
                    out.append(s.data() + i, 3);
                    i += 3;
                } else {
                    out.append("\\ufffd");
                    i += 2;
                }
            } else {
                out.append("\\ufffd");
                ++i;
            }
            continue;
        }

        // 4-byte UTF-8: F0 90..BF 80..BF 80..BF | F1..F3 80..BF{3} | F4 80..8F 80..BF 80..BF
        if (b0 >= 0xF0U && b0 <= 0xF4U) {
            const uint8_t b1_min = (b0 == 0xF0U) ? 0x90U : 0x80U;
            const uint8_t b1_max = (b0 == 0xF4U) ? 0x8FU : 0xBFU;
            if (i + 1 < n && bytes[i + 1] >= b1_min && bytes[i + 1] <= b1_max) {
                if (i + 2 < n && (bytes[i + 2] & 0xC0U) == 0x80U) {
                    if (i + 3 < n && (bytes[i + 3] & 0xC0U) == 0x80U) {
                        out.append(s.data() + i, 4);
                        i += 4;
                    } else {
                        out.append("\\ufffd");
                        i += 3;
                    }
                } else {
                    out.append("\\ufffd");
                    i += 2;
                }
            } else {
                out.append("\\ufffd");
                ++i;
            }
            continue;
        }

        // Lone continuation byte (80..BF), overlong leader (C0..C1), or invalid leader (F5..FF).
        out.append("\\ufffd");
        ++i;
    }
}

inline void append_json_string(std::string& out, std::string_view s) {
    out.push_back('"');
    append_json_escaped_content(out, s);
    out.push_back('"');
}

[[nodiscard]] inline std::string json_escape(std::string_view s) {
    std::string out;
    append_json_escaped_content(out, s);
    return out;
}

// Locale-independent JSON fixed-precision floating-point serializer (immune to LC_NUMERIC).
inline void append_json_double(std::string& out, double v, int precision = 3) {
    if (!std::isfinite(v) || v == 0.0) {
        v = 0.0;
    }
    char buf[128];
    const auto [ptr, ec] =
        std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::fixed, precision);
    if (ec == std::errc{}) {
        out.append(buf, static_cast<size_t>(ptr - buf));
        return;
    }
    const auto [ptr2, ec2] = std::to_chars(buf, buf + sizeof(buf), v, std::chars_format::general);
    if (ec2 == std::errc{}) {
        out.append(buf, static_cast<size_t>(ptr2 - buf));
    } else {
        out.append("0.000");
    }
}

}  // namespace inspector
