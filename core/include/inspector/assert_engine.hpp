#pragma once

#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "inspector/analyzer.hpp"
#include "inspector/compare.hpp"
#include "inspector/diagnosis.hpp"
#include "inspector/trace_format.hpp"

namespace inspector {

enum class AssertOp : uint8_t {
    Le = 0,  // <=
    Lt = 1,  // <
    Ge = 2,  // >=
    Gt = 3,  // >
    Eq = 4,  // ==
    Ne = 5,  // !=
};

enum class AssertUnit : uint8_t {
    Count   = 0,
    TimeNs  = 1,
    Bytes   = 2,
    Percent = 3,
};

enum class AssertionStatus : uint8_t {
    Pass         = 0,
    Fail         = 1,
    Inconclusive = 2,
};

struct AssertionRule {
    std::string raw;             // Original expression string
    std::string metric;          // Canonical metric name (e.g. "duration.regression_pct")
    std::string label;           // Human-readable display label (e.g. "Duration")
    AssertOp op = AssertOp::Le;
    AssertUnit unit = AssertUnit::Count;
    double threshold = 0.0;      // Normalized in canonical unit (ns, bytes, pct, count)
    bool has_exact_threshold = false;
    int64_t threshold_num = 0;   // Exact rational numerator (threshold_num / threshold_den)
    int64_t threshold_den = 1;   // Exact rational denominator (>= 1)
    std::string threshold_display;
    bool requires_compare = false;
    bool has_min_delta = false;
    double min_delta = 0.0;      // Normalized in guard unit (ns for duration, bytes for memory)
    bool has_exact_min_delta = false;
    int64_t min_delta_num = 0;
    int64_t min_delta_den = 1;
    std::string min_delta_display;
};

struct AssertionOutcome {
    AssertionRule rule;
    AssertionStatus status = AssertionStatus::Inconclusive;
    bool has_actual = false;
    double actual = 0.0;         // Normalized in rule.unit
    std::string actual_display;  // Formatted value (e.g. "+4.2%", "+8.40 MiB", "N/A")
    std::string reason;          // Diagnostic note for Inconclusive or noise-guard Pass
};

struct AssertionReport {
    bool is_compare = false;
    std::string base_label;
    std::string target_label;
    uint32_t passed = 0;
    uint32_t failed = 0;
    uint32_t inconclusive = 0;
    std::vector<AssertionOutcome> results;

    [[nodiscard]] AssertionStatus overall_status() const noexcept {
        if (failed > 0) {
            return AssertionStatus::Fail;
        }
        if (inconclusive > 0) {
            return AssertionStatus::Inconclusive;
        }
        return AssertionStatus::Pass;
    }

    // Exit codes: 0 = PASS, 1 = FAIL, 2 = INCONCLUSIVE (or 0 if allow_inconclusive).
    [[nodiscard]] int exit_code(bool allow_inconclusive = false) const noexcept {
        if (failed > 0) {
            return 1;
        }
        if (inconclusive > 0) {
            return allow_inconclusive ? 0 : 2;
        }
        return 0;
    }
};

[[nodiscard]] const char* assert_op_str(AssertOp op) noexcept;
[[nodiscard]] const char* assert_unit_str(AssertUnit unit) noexcept;
[[nodiscard]] const char* assertion_status_str(AssertionStatus status) noexcept;

// Parse a single assertion expression such as:
//   "duration.regression_pct <= 10"
//   "duration.regression_pct <= 10, min_delta=5ms"
//   "new_n_plus_one == 0"
//   "peak_memory.delta <= 5MiB"
//   "queries <= 20"
// Returns true on success; sets error_out on parse/unit/metric error.
[[nodiscard]] bool parse_assertion_rule(std::string_view expr,
                                        AssertionRule& out,
                                        std::string& error_out);

// Evaluate assertions against a single trace.
// Compare-only rules evaluate as Inconclusive with a clear reason.
[[nodiscard]] AssertionReport evaluate_assertions_single(
    const TraceData& trace,
    const AnalysisResult& analysis,
    const DiagnosisResult& diagnosis,
    const std::vector<AssertionRule>& rules,
    std::string_view target_label = {});

// Evaluate assertions against a base vs target trace comparison.
// Supports both compare-pair metrics and target single-trace metrics.
[[nodiscard]] AssertionReport evaluate_assertions_compare(
    const TraceData& base_trace,
    const AnalysisResult& base_analysis,
    const TraceData& target_trace,
    const AnalysisResult& target_analysis,
    const DiagnosisResult& target_diagnosis,
    const CompareResult& compare,
    const std::vector<AssertionRule>& rules,
    std::string_view base_label = {},
    std::string_view target_label = {});

// Format report as human-readable aligned text table.
[[nodiscard]] std::string format_assertion_report_text(const AssertionReport& report);

// Format report as GitHub-flavored Markdown (suitable for $GITHUB_STEP_SUMMARY).
[[nodiscard]] std::string format_assertion_report_markdown(const AssertionReport& report);

// Serialize report as deterministic RFC 8259 UTF-8 JSON (immune to LC_NUMERIC).
[[nodiscard]] std::string assertion_report_to_json(const AssertionReport& report,
                                                   bool pretty = true);

}  // namespace inspector
