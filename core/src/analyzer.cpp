#include "inspector/analyzer.hpp"

#include <algorithm>
#include <unordered_map>

namespace inspector {

namespace {

struct FiberAnalysisState {
    std::vector<uint32_t> open_nodes;
    std::unordered_map<uint32_t, uint32_t> active_symbol_depth;
};

}  // namespace

AnalysisResult analyze_trace(const TraceData& trace) {
    AnalysisResult result;

    const bool header_truncated =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::Truncated)) != 0 ||
        trace.header.dropped_events > 0;
    const bool header_incomplete =
        (trace.header.flags & static_cast<uint8_t>(TraceFlags::Incomplete)) != 0;
    result.incomplete = header_truncated || header_incomplete;

    std::vector<FiberAnalysisState> fibers(1);
    uint32_t active_fiber = 0;
    uint64_t max_ts = trace.header.duration_ns;

    result.nodes.reserve(trace.events.size() / 2);

    for (const Event& ev : trace.events) {
        if (ev.timestamp_ns > max_ts) {
            max_ts = ev.timestamp_ns;
        }

        switch (ev.type) {
            case EventType::FiberSwitch: {
                active_fiber = ev.symbol_id;
                if (active_fiber >= fibers.size()) {
                    fibers.resize(static_cast<size_t>(active_fiber) + 1);
                }
                ++result.fiber_switches;
                break;
            }

            case EventType::FuncBegin: {
                auto& fstate = fibers[active_fiber];
                const uint32_t node_id = static_cast<uint32_t>(result.nodes.size());
                const uint32_t parent_id =
                    fstate.open_nodes.empty() ? kNoParent : fstate.open_nodes.back();

                uint32_t& sym_depth = fstate.active_symbol_depth[ev.symbol_id];
                const bool is_recursive = (sym_depth > 0);
                ++sym_depth;

                CallNode node{};
                node.node_id = node_id;
                node.parent_id = parent_id;
                node.symbol_id = ev.symbol_id;
                node.fiber_id = active_fiber;
                node.depth = ev.depth;
                node.flags = ev.flags;
                node.recursive = is_recursive;
                node.start_ns = ev.timestamp_ns;

                result.nodes.push_back(std::move(node));
                if (parent_id == kNoParent) {
                    result.root_nodes.push_back(node_id);
                } else {
                    result.nodes[parent_id].children.push_back(node_id);
                }

                fstate.open_nodes.push_back(node_id);
                ++result.total_calls;
                break;
            }

            case EventType::FuncEnd: {
                auto& fstate = fibers[active_fiber];
                if (fstate.open_nodes.empty()) {
                    ++result.mismatched_ends;
                    result.balanced = false;
                    result.incomplete = true;
                    break;
                }

                const uint32_t node_id = fstate.open_nodes.back();
                CallNode& node = result.nodes[node_id];
                if (node.symbol_id != ev.symbol_id) {
                    ++result.mismatched_ends;
                    result.balanced = false;
                    result.incomplete = true;
                    break;
                }

                fstate.open_nodes.pop_back();
                auto it = fstate.active_symbol_depth.find(node.symbol_id);
                if (it != fstate.active_symbol_depth.end() && it->second > 0) {
                    --it->second;
                }

                node.end_ns = std::max(ev.timestamp_ns, node.start_ns);
                node.inclusive_ns = node.end_ns - node.start_ns;
                node.flags = static_cast<uint8_t>(node.flags | ev.flags);
                break;
            }

            case EventType::RequestBegin:
            case EventType::RequestEnd:
            case EventType::Exception:
            case EventType::Query:
            case EventType::HttpRequest:
                break;
        }
    }

    // Close any remaining open frames (e.g. due to buffer truncation or incomplete trace).
    for (auto& fstate : fibers) {
        while (!fstate.open_nodes.empty()) {
            const uint32_t node_id = fstate.open_nodes.back();
            fstate.open_nodes.pop_back();

            CallNode& node = result.nodes[node_id];
            node.unclosed = true;
            node.end_ns = std::max(max_ts, node.start_ns);
            node.inclusive_ns = node.end_ns - node.start_ns;

            ++result.unclosed_frames;
            result.balanced = false;
            result.incomplete = true;
        }
    }

    // Compute observed self time for every node and aggregate per-symbol metrics.
    std::unordered_map<uint32_t, FunctionSummary> by_symbol;
    by_symbol.reserve(trace.symbols.size());

    for (CallNode& node : result.nodes) {
        uint64_t children_ns = 0;
        for (const uint32_t child_id : node.children) {
            children_ns += result.nodes[child_id].inclusive_ns;
        }
        node.observed_self_ns =
            (node.inclusive_ns >= children_ns) ? (node.inclusive_ns - children_ns) : 0;

        FunctionSummary& summary = by_symbol[node.symbol_id];
        summary.symbol_id = node.symbol_id;
        ++summary.call_count;
        if (node.recursive) {
            ++summary.recursive_calls;
        } else {
            // Only accumulate inclusive time for non-recursive entries to avoid double counting.
            summary.inclusive_ns += node.inclusive_ns;
        }
        if ((node.flags & static_cast<uint8_t>(EventFlags::Unwound)) != 0) {
            ++summary.unwound_calls;
        }
        summary.observed_self_ns += node.observed_self_ns;
        if (node.inclusive_ns > summary.max_inclusive_ns) {
            summary.max_inclusive_ns = node.inclusive_ns;
        }
    }

    result.hotspots.reserve(by_symbol.size());
    for (const auto& [sym_id, summary] : by_symbol) {
        (void)sym_id;
        result.hotspots.push_back(summary);
    }

    std::sort(result.hotspots.begin(),
              result.hotspots.end(),
              [](const FunctionSummary& a, const FunctionSummary& b) {
                  if (a.observed_self_ns != b.observed_self_ns) {
                      return a.observed_self_ns > b.observed_self_ns;
                  }
                  if (a.inclusive_ns != b.inclusive_ns) {
                      return a.inclusive_ns > b.inclusive_ns;
                  }
                  return a.symbol_id < b.symbol_id;
              });

    return result;
}

}  // namespace inspector
