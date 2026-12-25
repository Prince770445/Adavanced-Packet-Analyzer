// SPDX-License-Identifier: MIT
#include "apa/filtering/rule_engine.hpp"

#include "apa/core/sanitize.hpp"

namespace apa {

RuleEngine::RuleEngine(const RuleSet& rules) : rules_(rules) {
    ordered_ = rules_.ordered();
    for (const Rule* r : ordered_) {
        stats_index_.push_back(stats_.per_rule.size());
        stats_.per_rule.push_back(RuleStats{r->id, r->name, r->action, 0, 0});
        if (!r->match.applications.empty() || !r->match.domains.empty() || r->match.min_duration_s || r->match.max_duration_s ||
            !r->match.protocols.empty())
            flow_level_ = true;
    }
}

namespace {

bool anyCidr(const std::vector<CidrRange>& ranges, const IpAddress& a) {
    for (const auto& r : ranges)
        if (r.contains(a)) return true;
    return false;
}

bool anyPort(const std::vector<PortRange>& ranges, uint16_t p) {
    for (const auto& r : ranges)
        if (r.contains(p)) return true;
    return false;
}

bool iequal(std::string_view a, std::string_view b) { return toLowerAscii(a) == toLowerAscii(b); }

}  // namespace

bool RuleEngine::matches(const Rule& rule, const MatchContext& ctx, std::string& why) const {
    const RuleMatch& m = rule.match;
    const ParsedPacket& pkt = *ctx.packet;
    const Flow* flow = ctx.flow;
    why.clear();

    if (!m.src_ips.empty() || !m.dst_ips.empty() || !m.any_ips.empty()) {
        if (!pkt.has_network) return false;
        if (!m.src_ips.empty() && !anyCidr(m.src_ips, pkt.network.src)) return false;
        if (!m.dst_ips.empty() && !anyCidr(m.dst_ips, pkt.network.dst)) return false;
        if (!m.any_ips.empty() && !anyCidr(m.any_ips, pkt.network.src) && !anyCidr(m.any_ips, pkt.network.dst)) return false;
        why += "ip " + pkt.network.src.toString() + "->" + pkt.network.dst.toString() + "; ";
    }
    if (!m.src_ports.empty() || !m.dst_ports.empty() || !m.any_ports.empty()) {
        if (!pkt.has_transport) return false;
        if (!m.src_ports.empty() && !anyPort(m.src_ports, pkt.transport.src_port)) return false;
        if (!m.dst_ports.empty() && !anyPort(m.dst_ports, pkt.transport.dst_port)) return false;
        if (!m.any_ports.empty() && !anyPort(m.any_ports, pkt.transport.src_port) && !anyPort(m.any_ports, pkt.transport.dst_port)) return false;
        why += "port " + std::to_string(pkt.transport.src_port) + "->" + std::to_string(pkt.transport.dst_port) + "; ";
    }
    if (!m.protocols.empty()) {
        const Protocol app = ctx.final_app_protocol != Protocol::Unknown ? ctx.final_app_protocol : (flow ? flow->app_protocol : Protocol::Unknown);
        bool hit = false;
        Protocol which = Protocol::Unknown;
        for (Protocol p : m.protocols) {
            if (p == pkt.top_protocol || (pkt.has_link && p == pkt.link.protocol) || (pkt.has_network && p == pkt.network.protocol) ||
                (pkt.has_transport && p == pkt.transport.protocol) || (pkt.arp && p == Protocol::Arp) || (pkt.icmp && (p == Protocol::Icmp || p == Protocol::IcmpV6) && p == pkt.top_protocol) ||
                (app != Protocol::Unknown && p == app) || (pkt.has_link && pkt.link.vlan_count && p == Protocol::Vlan)) {
                hit = true;
                which = p;
                break;
            }
        }
        if (!hit) return false;
        why += std::string("protocol ") + protocolName(which) + "; ";
    }
    if (!m.applications.empty()) {
        const Classification* c = ctx.final_classification ? ctx.final_classification : (flow ? &flow->classification : nullptr);
        if (!c || !c->known()) return false;
        if (static_cast<uint8_t>(c->confidence) < static_cast<uint8_t>(m.min_confidence)) return false;
        bool hit = false;
        for (const auto& a : m.applications)
            if (iequal(a, c->application)) { hit = true; break; }
        if (!hit) return false;
        why += "application " + c->application + " (" + confidenceName(c->confidence) + ", " + c->evidence_detail + "); ";
    }
    if (!m.domains.empty()) {
        const std::string* name = ctx.final_server_name ? ctx.final_server_name : (flow ? &flow->server_name : nullptr);
        const std::string* dnsq = flow ? &flow->dns_query : nullptr;
        bool hit = false;
        std::string matched;
        for (const auto& d : m.domains) {
            if (name && !name->empty() && domainRuleMatches(d, *name)) { hit = true; matched = *name; break; }
            if (dnsq && !dnsq->empty() && domainRuleMatches(d, *dnsq)) { hit = true; matched = *dnsq; break; }
        }
        if (!hit) return false;
        why += "domain " + matched + "; ";
    }
    if (m.min_packet_size && pkt.raw->original_length < *m.min_packet_size) return false;
    if (m.max_packet_size && pkt.raw->original_length > *m.max_packet_size) return false;
    if (m.min_packet_size || m.max_packet_size) why += "size " + std::to_string(pkt.raw->original_length) + "; ";
    if (m.min_duration_s || m.max_duration_s) {
        if (!flow) return false;
        const double d = ctx.flow_duration_s;
        if (m.min_duration_s && d < *m.min_duration_s) return false;
        if (m.max_duration_s && d > *m.max_duration_s) return false;
        why += "duration " + std::to_string(d) + "s; ";
    }
    if (m.direction != TrafficDirection::Any) {
        if (!flow) return false;
        const bool outbound = ctx.direction == FlowDirection::Forward;
        if (m.direction == TrafficDirection::Outbound && !outbound) return false;
        if (m.direction == TrafficDirection::Inbound && outbound) return false;
        why += std::string("direction ") + (outbound ? "outbound" : "inbound") + "; ";
    }
    if (m.time_from && pkt.raw->timestamp < *m.time_from) return false;
    if (m.time_to && pkt.raw->timestamp > *m.time_to) return false;
    if (m.time_from || m.time_to) why += "time " + pkt.raw->timestamp.toIsoString() + "; ";
    if (why.size() >= 2) why.resize(why.size() - 2);
    return true;
}

Decision RuleEngine::test(const MatchContext& ctx) const {
    Decision d;
    std::string why;
    for (const Rule* r : ordered_) {
        if (!r->enabled) continue;
        if (matches(*r, ctx, why)) {
            d.action = r->action;
            d.rule = r;
            d.reason = why.empty() ? "matches everything" : why;
            return d;
        }
    }
    d.action = rules_.default_action;
    d.reason = "default action";
    return d;
}

Decision RuleEngine::evaluate(const MatchContext& ctx) {
    Decision d;
    std::string why;
    const uint64_t bytes = ctx.packet->raw->original_length;
    ++stats_.evaluated;
    for (std::size_t i = 0; i < ordered_.size(); ++i) {
        const Rule* r = ordered_[i];
        if (!r->enabled) continue;
        if (matches(*r, ctx, why)) {
            d.action = r->action;
            d.rule = r;
            d.reason = why.empty() ? "matches everything" : why;
            RuleStats& rs = stats_.per_rule[stats_index_[i]];
            ++rs.packets;
            rs.bytes += bytes;
            break;
        }
    }
    if (!d.rule) {
        d.action = rules_.default_action;
        d.reason = "default action";
        ++stats_.default_action_hits;
    }
    if (d.action == RuleAction::Allow) { ++stats_.retained; stats_.retained_bytes += bytes; }
    else { ++stats_.excluded; stats_.excluded_bytes += bytes; }
    return d;
}

void RuleEngine::merge(const FilterStats& other) {
    stats_.evaluated += other.evaluated;
    stats_.retained += other.retained;
    stats_.excluded += other.excluded;
    stats_.retained_bytes += other.retained_bytes;
    stats_.excluded_bytes += other.excluded_bytes;
    stats_.default_action_hits += other.default_action_hits;
    for (const auto& o : other.per_rule) {
        for (auto& mine : stats_.per_rule) {
            if (mine.rule_id == o.rule_id) {
                mine.packets += o.packets;
                mine.bytes += o.bytes;
                break;
            }
        }
    }
}

}  // namespace apa
