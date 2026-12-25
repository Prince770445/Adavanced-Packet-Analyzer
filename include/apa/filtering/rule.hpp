// SPDX-License-Identifier: MIT
// Filtering rules: declarative match conditions with allow/deny actions,
// loaded from and saved to JSON (see docs/FILTERING_RULES.md).
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "apa/core/ip_address.hpp"
#include "apa/core/result.hpp"
#include "apa/core/timestamp.hpp"
#include "apa/flows/flow.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

enum class RuleAction : uint8_t { Allow = 0, Deny = 1 };
const char* ruleActionName(RuleAction a);
std::optional<RuleAction> ruleActionFromName(std::string_view s);

enum class TrafficDirection : uint8_t { Any = 0, Outbound = 1, Inbound = 2 };  // relative to the flow initiator
const char* trafficDirectionName(TrafficDirection d);

struct PortRange {
    uint16_t low = 0;
    uint16_t high = 0;
    [[nodiscard]] bool contains(uint16_t p) const noexcept { return p >= low && p <= high; }
    [[nodiscard]] std::string toString() const { return low == high ? std::to_string(low) : std::to_string(low) + "-" + std::to_string(high); }
    static std::optional<PortRange> parse(std::string_view text);
};

struct RuleMatch {
    std::vector<CidrRange> src_ips;
    std::vector<CidrRange> dst_ips;
    std::vector<CidrRange> any_ips;          // either endpoint
    std::vector<PortRange> src_ports;
    std::vector<PortRange> dst_ports;
    std::vector<PortRange> any_ports;
    std::vector<Protocol> protocols;         // link/network/transport/application protocol of the packet or its flow
    std::vector<std::string> applications;   // signature names (case-insensitive)
    std::vector<std::string> domains;        // suffix match on SNI/Host/DNS name ("*.x.com" allowed)
    std::optional<uint32_t> min_packet_size;
    std::optional<uint32_t> max_packet_size;
    std::optional<double> min_duration_s;    // flow duration at the time of the packet
    std::optional<double> max_duration_s;
    TrafficDirection direction = TrafficDirection::Any;
    std::optional<Timestamp> time_from;
    std::optional<Timestamp> time_to;
    Confidence min_confidence = Confidence::Inferred;  // for application matches
    [[nodiscard]] bool empty() const noexcept;
};

struct Rule {
    std::string id;
    std::string name;
    std::string description;
    bool enabled = true;
    int priority = 100;          // higher value = evaluated first
    RuleAction action = RuleAction::Deny;
    RuleMatch match;

    [[nodiscard]] std::string describeMatch() const;
};

struct RuleSet {
    std::vector<Rule> rules;
    RuleAction default_action = RuleAction::Allow;
    std::string source_path;

    Status loadFromFile(const std::string& path);
    Status loadFromJson(std::string_view text, const std::string& source_name = "<memory>");
    [[nodiscard]] std::string toJson() const;
    Status saveToFile(const std::string& path) const;
    Status validate() const;
    // Rules ordered for evaluation (priority desc, then declaration order).
    [[nodiscard]] std::vector<const Rule*> ordered() const;
    [[nodiscard]] const Rule* findById(std::string_view id) const;
    // Convenience builders for the legacy CLI switches.
    void addDenyApplication(const std::string& app);
    void addDenyIp(const std::string& cidr, bool source_only);
    void addDenyDomain(const std::string& domain);
    void addDenyPort(uint16_t port);
    void addDenyProtocol(Protocol protocol);
};

// Suffix match used by domain rules: "*.x.com"/"x.com" match x.com and a.x.com.
bool domainRuleMatches(std::string_view rule_domain, std::string_view host);

}  // namespace apa
