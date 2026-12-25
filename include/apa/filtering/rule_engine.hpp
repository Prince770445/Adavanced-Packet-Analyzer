// SPDX-License-Identifier: MIT
// Evaluates a RuleSet against packets (with their flow context) and keeps
// per-rule match statistics. Offline filtering never touches the original
// capture: decisions only select which packets are written to a new file.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "apa/filtering/rule.hpp"
#include "apa/flows/flow.hpp"
#include "apa/parsers/layers.hpp"

namespace apa {

struct MatchContext {
    const ParsedPacket* packet = nullptr;
    const Flow* flow = nullptr;                      // may be null (non-IP packets)
    FlowDirection direction = FlowDirection::Forward;
    // Optional final classification (two-pass offline filtering): when set it
    // replaces the flow's current (possibly incomplete) knowledge.
    const Classification* final_classification = nullptr;
    const std::string* final_server_name = nullptr;
    Protocol final_app_protocol = Protocol::Unknown;
    double flow_duration_s = 0;
};

struct Decision {
    RuleAction action = RuleAction::Allow;
    const Rule* rule = nullptr;    // null = default action
    std::string reason;            // human-readable explanation of the match
    [[nodiscard]] bool retained() const noexcept { return action == RuleAction::Allow; }
};

struct RuleStats {
    std::string rule_id;
    std::string rule_name;
    RuleAction action = RuleAction::Allow;
    uint64_t packets = 0;
    uint64_t bytes = 0;
};

struct FilterStats {
    uint64_t evaluated = 0;
    uint64_t retained = 0;
    uint64_t excluded = 0;
    uint64_t retained_bytes = 0;
    uint64_t excluded_bytes = 0;
    uint64_t default_action_hits = 0;
    std::vector<RuleStats> per_rule;
};

class RuleEngine {
public:
    explicit RuleEngine(const RuleSet& rules);

    // Evaluates and records statistics.
    Decision evaluate(const MatchContext& ctx);
    // Evaluates without recording statistics (used by the GUI "test rule" feature).
    [[nodiscard]] Decision test(const MatchContext& ctx) const;

    [[nodiscard]] const FilterStats& stats() const noexcept { return stats_; }
    [[nodiscard]] bool hasFlowLevelConditions() const noexcept { return flow_level_; }
    [[nodiscard]] bool empty() const noexcept { return ordered_.empty(); }
    void merge(const FilterStats& other);

private:
    [[nodiscard]] bool matches(const Rule& rule, const MatchContext& ctx, std::string& why) const;

    RuleSet rules_;
    std::vector<const Rule*> ordered_;
    std::vector<std::size_t> stats_index_;  // ordered_ position -> stats_.per_rule index
    FilterStats stats_;
    bool flow_level_ = false;
};

}  // namespace apa
