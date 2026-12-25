// SPDX-License-Identifier: MIT
#include "apa/filtering/rule.hpp"

#include <algorithm>
#include <charconv>
#include <nlohmann/json.hpp>

#include "apa/core/file_util.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/dpi/signature_db.hpp"

namespace apa {

using nlohmann::json;

const char* ruleActionName(RuleAction a) { return a == RuleAction::Allow ? "allow" : "deny"; }

std::optional<RuleAction> ruleActionFromName(std::string_view s) {
    const std::string l = toLowerAscii(s);
    if (l == "allow" || l == "permit" || l == "accept" || l == "forward") return RuleAction::Allow;
    if (l == "deny" || l == "block" || l == "drop" || l == "exclude") return RuleAction::Deny;
    return std::nullopt;
}

const char* trafficDirectionName(TrafficDirection d) {
    switch (d) {
        case TrafficDirection::Any: return "any";
        case TrafficDirection::Outbound: return "outbound";
        case TrafficDirection::Inbound: return "inbound";
    }
    return "any";
}

std::optional<PortRange> PortRange::parse(std::string_view text) {
    auto parseNum = [](std::string_view s, uint16_t& out) -> bool {
        if (s.empty() || s.size() > 5) return false;
        unsigned v = 0;
        for (char c : s) {
            if (c < '0' || c > '9') return false;
            v = v * 10 + static_cast<unsigned>(c - '0');
        }
        if (v > 65535) return false;
        out = static_cast<uint16_t>(v);
        return true;
    };
    PortRange r;
    auto dash = text.find('-');
    if (dash == std::string_view::npos) {
        if (!parseNum(text, r.low)) return std::nullopt;
        r.high = r.low;
    } else {
        if (!parseNum(text.substr(0, dash), r.low) || !parseNum(text.substr(dash + 1), r.high)) return std::nullopt;
        if (r.low > r.high) std::swap(r.low, r.high);
    }
    return r;
}

bool domainRuleMatches(std::string_view rule_domain, std::string_view host) {
    std::string rule = canonicalHostname(rule_domain);
    if (rule.rfind("*.", 0) == 0) rule = rule.substr(2);
    return hostMatchesDomain(canonicalHostname(host), rule);
}

bool RuleMatch::empty() const noexcept {
    return src_ips.empty() && dst_ips.empty() && any_ips.empty() && src_ports.empty() && dst_ports.empty() && any_ports.empty() &&
           protocols.empty() && applications.empty() && domains.empty() && !min_packet_size && !max_packet_size && !min_duration_s &&
           !max_duration_s && direction == TrafficDirection::Any && !time_from && !time_to;
}

std::string Rule::describeMatch() const {
    std::vector<std::string> parts;
    auto join = [](const auto& items, auto fn) {
        std::string s;
        for (const auto& i : items) s += (s.empty() ? "" : ",") + fn(i);
        return s;
    };
    const auto& m = match;
    if (!m.src_ips.empty()) parts.push_back("src_ip in [" + join(m.src_ips, [](const CidrRange& c) { return c.toString(); }) + "]");
    if (!m.dst_ips.empty()) parts.push_back("dst_ip in [" + join(m.dst_ips, [](const CidrRange& c) { return c.toString(); }) + "]");
    if (!m.any_ips.empty()) parts.push_back("ip in [" + join(m.any_ips, [](const CidrRange& c) { return c.toString(); }) + "]");
    if (!m.src_ports.empty()) parts.push_back("src_port in [" + join(m.src_ports, [](const PortRange& p) { return p.toString(); }) + "]");
    if (!m.dst_ports.empty()) parts.push_back("dst_port in [" + join(m.dst_ports, [](const PortRange& p) { return p.toString(); }) + "]");
    if (!m.any_ports.empty()) parts.push_back("port in [" + join(m.any_ports, [](const PortRange& p) { return p.toString(); }) + "]");
    if (!m.protocols.empty()) parts.push_back("protocol in [" + join(m.protocols, [](Protocol p) { return std::string(protocolName(p)); }) + "]");
    if (!m.applications.empty()) parts.push_back("application in [" + join(m.applications, [](const std::string& s) { return s; }) + "] (>= " + confidenceName(m.min_confidence) + ")");
    if (!m.domains.empty()) parts.push_back("domain matches [" + join(m.domains, [](const std::string& s) { return s; }) + "]");
    if (m.min_packet_size) parts.push_back("size >= " + std::to_string(*m.min_packet_size));
    if (m.max_packet_size) parts.push_back("size <= " + std::to_string(*m.max_packet_size));
    if (m.min_duration_s) parts.push_back("duration >= " + std::to_string(*m.min_duration_s) + "s");
    if (m.max_duration_s) parts.push_back("duration <= " + std::to_string(*m.max_duration_s) + "s");
    if (m.direction != TrafficDirection::Any) parts.push_back(std::string("direction = ") + trafficDirectionName(m.direction));
    if (m.time_from) parts.push_back("time >= " + m.time_from->toIsoString());
    if (m.time_to) parts.push_back("time <= " + m.time_to->toIsoString());
    if (parts.empty()) return "(matches everything)";
    std::string out;
    for (const auto& p : parts) out += (out.empty() ? "" : " AND ") + p;
    return out;
}

namespace {

std::optional<Timestamp> parseTimestamp(const json& v) {
    if (v.is_number()) {
        const double d = v.get<double>();
        return Timestamp::fromTotalNanos(static_cast<int64_t>(d * 1e9));
    }
    if (!v.is_string()) return std::nullopt;
    const std::string s = v.get<std::string>();
    // Accept "YYYY-MM-DD HH:MM:SS" / "YYYY-MM-DDTHH:MM:SS[.frac][Z]" (UTC) or epoch seconds.
    int Y, M, D, h = 0, m = 0;
    double sec = 0;
    if (std::sscanf(s.c_str(), "%d-%d-%d%*[T ]%d:%d:%lf", &Y, &M, &D, &h, &m, &sec) >= 3) {
        // days from civil (Howard Hinnant's algorithm)
        const int y = M <= 2 ? Y - 1 : Y;
        const int era = (y >= 0 ? y : y - 399) / 400;
        const unsigned yoe = static_cast<unsigned>(y - era * 400);
        const unsigned doy = (153 * static_cast<unsigned>(M + (M > 2 ? -3 : 9)) + 2) / 5 + static_cast<unsigned>(D) - 1;
        const unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        const int64_t days = static_cast<int64_t>(era) * 146097 + static_cast<int64_t>(doe) - 719468;
        const double total = static_cast<double>(days) * 86400.0 + h * 3600.0 + m * 60.0 + sec;
        return Timestamp::fromTotalNanos(static_cast<int64_t>(total * 1e9));
    }
    double epoch = 0;
    if (std::sscanf(s.c_str(), "%lf", &epoch) == 1) return Timestamp::fromTotalNanos(static_cast<int64_t>(epoch * 1e9));
    return std::nullopt;
}

Status parseStringArray(const json& v, const std::string& ctx, std::vector<std::string>& out) {
    if (v.is_string()) { out.push_back(v.get<std::string>()); return okStatus(); }
    if (!v.is_array()) return failStatus(ErrorCode::InvalidConfig, ctx + " must be a string or an array of strings");
    for (const auto& e : v) {
        if (!e.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + " entries must be strings");
        out.push_back(e.get<std::string>());
    }
    return okStatus();
}

Status parseCidrs(const json& v, const std::string& ctx, std::vector<CidrRange>& out) {
    std::vector<std::string> items;
    Status st = parseStringArray(v, ctx, items);
    if (!st.ok()) return st;
    for (const auto& s : items) {
        auto c = CidrRange::parse(s);
        if (!c) return failStatus(ErrorCode::InvalidConfig, ctx + ": invalid IP address or CIDR \"" + sanitizeForDisplay(s) + "\"");
        out.push_back(*c);
    }
    return okStatus();
}

Status parsePorts(const json& v, const std::string& ctx, std::vector<PortRange>& out) {
    auto one = [&](const json& e) -> Status {
        if (e.is_number_integer()) {
            const auto n = e.get<int64_t>();
            if (n < 0 || n > 65535) return failStatus(ErrorCode::InvalidConfig, ctx + ": port " + std::to_string(n) + " out of range");
            out.push_back(PortRange{static_cast<uint16_t>(n), static_cast<uint16_t>(n)});
            return okStatus();
        }
        if (e.is_string()) {
            auto r = PortRange::parse(e.get<std::string>());
            if (!r) return failStatus(ErrorCode::InvalidConfig, ctx + ": invalid port or range \"" + sanitizeForDisplay(e.get<std::string>()) + "\"");
            out.push_back(*r);
            return okStatus();
        }
        return failStatus(ErrorCode::InvalidConfig, ctx + ": ports must be integers or \"low-high\" strings");
    };
    if (v.is_array()) {
        for (const auto& e : v) { Status st = one(e); if (!st.ok()) return st; }
        return okStatus();
    }
    return one(v);
}

Status parseMatch(const json& m, const std::string& ctx, RuleMatch& out) {
    if (!m.is_object()) return failStatus(ErrorCode::InvalidConfig, ctx + ": \"match\" must be an object");
    for (auto it = m.begin(); it != m.end(); ++it) {
        const std::string key = it.key();
        const json& v = it.value();
        Status st = okStatus();
        if (key == "src_ip" || key == "src_ips") st = parseCidrs(v, ctx + ".src_ip", out.src_ips);
        else if (key == "dst_ip" || key == "dst_ips") st = parseCidrs(v, ctx + ".dst_ip", out.dst_ips);
        else if (key == "ip" || key == "ips" || key == "any_ip") st = parseCidrs(v, ctx + ".ip", out.any_ips);
        else if (key == "src_port" || key == "src_ports") st = parsePorts(v, ctx + ".src_port", out.src_ports);
        else if (key == "dst_port" || key == "dst_ports") st = parsePorts(v, ctx + ".dst_port", out.dst_ports);
        else if (key == "port" || key == "ports" || key == "any_port") st = parsePorts(v, ctx + ".port", out.any_ports);
        else if (key == "protocol" || key == "protocols") {
            std::vector<std::string> names;
            st = parseStringArray(v, ctx + ".protocol", names);
            if (st.ok()) {
                for (const auto& n : names) {
                    const Protocol p = protocolFromName(n);
                    if (p == Protocol::Unknown) return failStatus(ErrorCode::InvalidConfig, ctx + ".protocol: unknown protocol \"" + sanitizeForDisplay(n) + "\"");
                    out.protocols.push_back(p);
                }
            }
        } else if (key == "application" || key == "applications" || key == "app" || key == "apps") st = parseStringArray(v, ctx + ".application", out.applications);
        else if (key == "domain" || key == "domains") {
            st = parseStringArray(v, ctx + ".domain", out.domains);
            if (st.ok()) {
                for (auto& d : out.domains) {
                    d = canonicalHostname(d);
                    std::string check = d.rfind("*.", 0) == 0 ? d.substr(2) : d;
                    if (!isPlausibleHostname(check)) return failStatus(ErrorCode::InvalidConfig, ctx + ".domain: invalid domain \"" + sanitizeForDisplay(d) + "\"");
                }
            }
        } else if (key == "min_packet_size" || key == "max_packet_size") {
            if (!v.is_number_integer() || v.get<int64_t>() < 0 || v.get<int64_t>() > 0xFFFFFFFFLL) return failStatus(ErrorCode::InvalidConfig, ctx + "." + key + " must be a non-negative integer");
            (key == "min_packet_size" ? out.min_packet_size : out.max_packet_size) = static_cast<uint32_t>(v.get<int64_t>());
        } else if (key == "min_duration" || key == "max_duration" || key == "min_duration_s" || key == "max_duration_s") {
            if (!v.is_number() || v.get<double>() < 0) return failStatus(ErrorCode::InvalidConfig, ctx + "." + key + " must be a non-negative number of seconds");
            (key.rfind("min", 0) == 0 ? out.min_duration_s : out.max_duration_s) = v.get<double>();
        } else if (key == "direction") {
            if (!v.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ".direction must be a string");
            const std::string d = toLowerAscii(v.get<std::string>());
            if (d == "any") out.direction = TrafficDirection::Any;
            else if (d == "outbound" || d == "upload" || d == "forward") out.direction = TrafficDirection::Outbound;
            else if (d == "inbound" || d == "download" || d == "reverse") out.direction = TrafficDirection::Inbound;
            else return failStatus(ErrorCode::InvalidConfig, ctx + ".direction must be any, outbound or inbound");
        } else if (key == "time_from" || key == "time_to") {
            auto t = parseTimestamp(v);
            if (!t) return failStatus(ErrorCode::InvalidConfig, ctx + "." + key + " must be \"YYYY-MM-DD HH:MM:SS\" (UTC) or epoch seconds");
            (key == "time_from" ? out.time_from : out.time_to) = t;
        } else if (key == "min_confidence") {
            if (!v.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ".min_confidence must be a string");
            const std::string c = toLowerAscii(v.get<std::string>());
            if (c == "confirmed") out.min_confidence = Confidence::Confirmed;
            else if (c == "inferred") out.min_confidence = Confidence::Inferred;
            else return failStatus(ErrorCode::InvalidConfig, ctx + ".min_confidence must be confirmed or inferred");
        } else {
            return failStatus(ErrorCode::InvalidConfig, ctx + ": unknown match field \"" + sanitizeForDisplay(key) + "\"");
        }
        if (!st.ok()) return st;
    }
    if (out.min_packet_size && out.max_packet_size && *out.min_packet_size > *out.max_packet_size)
        return failStatus(ErrorCode::InvalidConfig, ctx + ": min_packet_size > max_packet_size");
    if (out.min_duration_s && out.max_duration_s && *out.min_duration_s > *out.max_duration_s)
        return failStatus(ErrorCode::InvalidConfig, ctx + ": min_duration > max_duration");
    if (out.time_from && out.time_to && *out.time_to < *out.time_from)
        return failStatus(ErrorCode::InvalidConfig, ctx + ": time_to earlier than time_from");
    return okStatus();
}

json matchToJson(const RuleMatch& m) {
    json j = json::object();
    auto cidrs = [](const std::vector<CidrRange>& v) { json a = json::array(); for (const auto& c : v) a.push_back(c.toString()); return a; };
    auto ports = [](const std::vector<PortRange>& v) { json a = json::array(); for (const auto& p : v) a.push_back(p.toString()); return a; };
    if (!m.src_ips.empty()) j["src_ip"] = cidrs(m.src_ips);
    if (!m.dst_ips.empty()) j["dst_ip"] = cidrs(m.dst_ips);
    if (!m.any_ips.empty()) j["ip"] = cidrs(m.any_ips);
    if (!m.src_ports.empty()) j["src_port"] = ports(m.src_ports);
    if (!m.dst_ports.empty()) j["dst_port"] = ports(m.dst_ports);
    if (!m.any_ports.empty()) j["port"] = ports(m.any_ports);
    if (!m.protocols.empty()) { json a = json::array(); for (auto p : m.protocols) a.push_back(protocolName(p)); j["protocol"] = a; }
    if (!m.applications.empty()) j["application"] = m.applications;
    if (!m.domains.empty()) j["domain"] = m.domains;
    if (m.min_packet_size) j["min_packet_size"] = *m.min_packet_size;
    if (m.max_packet_size) j["max_packet_size"] = *m.max_packet_size;
    if (m.min_duration_s) j["min_duration"] = *m.min_duration_s;
    if (m.max_duration_s) j["max_duration"] = *m.max_duration_s;
    if (m.direction != TrafficDirection::Any) j["direction"] = trafficDirectionName(m.direction);
    if (m.time_from) j["time_from"] = m.time_from->toIsoString();
    if (m.time_to) j["time_to"] = m.time_to->toIsoString();
    if (!m.applications.empty() && m.min_confidence != Confidence::Inferred) j["min_confidence"] = confidenceName(m.min_confidence);
    return j;
}

}  // namespace

Status RuleSet::loadFromFile(const std::string& path) {
    bool ok = false;
    const std::string content = readTextFile(path, &ok);
    if (!ok) return failStatus(ErrorCode::FileOpenFailed, "cannot read rules file: " + path);
    Status st = loadFromJson(content, path);
    if (st.ok()) source_path = path;
    return st;
}

Status RuleSet::loadFromJson(std::string_view text, const std::string& source_name) {
    json doc;
    try {
        doc = json::parse(text);
    } catch (const json::exception& e) {
        return failStatus(ErrorCode::InvalidConfig, source_name + ": invalid JSON (" + std::string(e.what()) + ")");
    }
    if (!doc.is_object()) return failStatus(ErrorCode::InvalidConfig, source_name + ": top level must be an object");
    RuleSet parsed;
    if (doc.contains("default_action")) {
        if (!doc["default_action"].is_string()) return failStatus(ErrorCode::InvalidConfig, source_name + ": default_action must be a string");
        auto a = ruleActionFromName(doc["default_action"].get<std::string>());
        if (!a) return failStatus(ErrorCode::InvalidConfig, source_name + ": default_action must be allow or deny");
        parsed.default_action = *a;
    }
    if (!doc.contains("rules") || !doc["rules"].is_array()) return failStatus(ErrorCode::InvalidConfig, source_name + ": expected a \"rules\" array");
    std::size_t n = 0;
    for (const auto& item : doc["rules"]) {
        ++n;
        const std::string ctx = source_name + ": rule #" + std::to_string(n);
        if (!item.is_object()) return failStatus(ErrorCode::InvalidConfig, ctx + " must be an object");
        Rule r;
        if (item.contains("id")) {
            if (!item["id"].is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": id must be a string");
            r.id = sanitizeForDisplay(item["id"].get<std::string>(), 64);
        }
        if (r.id.empty()) r.id = "rule-" + std::to_string(n);
        if (item.contains("name")) {
            if (!item["name"].is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": name must be a string");
            r.name = sanitizeForDisplay(item["name"].get<std::string>(), 128);
        }
        if (r.name.empty()) r.name = r.id;
        if (item.contains("description")) {
            if (!item["description"].is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": description must be a string");
            r.description = sanitizeForDisplay(item["description"].get<std::string>(), 512);
        }
        if (item.contains("enabled")) {
            if (!item["enabled"].is_boolean()) return failStatus(ErrorCode::InvalidConfig, ctx + ": enabled must be true/false");
            r.enabled = item["enabled"].get<bool>();
        }
        if (item.contains("priority")) {
            if (!item["priority"].is_number_integer() || item["priority"].get<int64_t>() < -1000000 || item["priority"].get<int64_t>() > 1000000)
                return failStatus(ErrorCode::InvalidConfig, ctx + ": priority must be an integer");
            r.priority = static_cast<int>(item["priority"].get<int64_t>());
        }
        if (!item.contains("action") || !item["action"].is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": action (allow/deny) is required");
        auto a = ruleActionFromName(item["action"].get<std::string>());
        if (!a) return failStatus(ErrorCode::InvalidConfig, ctx + ": action must be allow or deny");
        r.action = *a;
        if (item.contains("match")) {
            Status st = parseMatch(item["match"], ctx, r.match);
            if (!st.ok()) return st;
        }
        for (const auto& existing : parsed.rules)
            if (existing.id == r.id) return failStatus(ErrorCode::InvalidConfig, ctx + ": duplicate rule id \"" + r.id + "\"");
        parsed.rules.push_back(std::move(r));
    }
    rules = std::move(parsed.rules);
    default_action = parsed.default_action;
    source_path = source_name;
    return okStatus();
}

std::string RuleSet::toJson() const {
    json doc;
    doc["version"] = 1;
    doc["default_action"] = ruleActionName(default_action);
    json arr = json::array();
    for (const auto& r : rules) {
        json j;
        j["id"] = r.id;
        j["name"] = r.name;
        if (!r.description.empty()) j["description"] = r.description;
        j["enabled"] = r.enabled;
        j["priority"] = r.priority;
        j["action"] = ruleActionName(r.action);
        j["match"] = matchToJson(r.match);
        arr.push_back(j);
    }
    doc["rules"] = arr;
    return doc.dump(2) + "\n";
}

Status RuleSet::saveToFile(const std::string& path) const {
    if (!writeTextFile(path, toJson())) return failStatus(ErrorCode::IoError, "cannot write rules file: " + path);
    return okStatus();
}

Status RuleSet::validate() const {
    for (std::size_t i = 0; i < rules.size(); ++i) {
        for (std::size_t j = i + 1; j < rules.size(); ++j)
            if (rules[i].id == rules[j].id) return failStatus(ErrorCode::InvalidConfig, "duplicate rule id \"" + rules[i].id + "\"");
        if (rules[i].id.empty()) return failStatus(ErrorCode::InvalidConfig, "rule without id");
    }
    return okStatus();
}

std::vector<const Rule*> RuleSet::ordered() const {
    std::vector<const Rule*> out;
    out.reserve(rules.size());
    for (const auto& r : rules) out.push_back(&r);
    std::stable_sort(out.begin(), out.end(), [](const Rule* a, const Rule* b) { return a->priority > b->priority; });
    return out;
}

const Rule* RuleSet::findById(std::string_view id) const {
    for (const auto& r : rules)
        if (r.id == id) return &r;
    return nullptr;
}

void RuleSet::addDenyApplication(const std::string& app) {
    Rule r;
    r.id = "deny-app-" + toLowerAscii(app);
    for (auto& c : r.id) if (c == ' ' || c == '(' || c == ')') c = '-';
    r.name = "Block application " + app;
    r.action = RuleAction::Deny;
    r.match.applications.push_back(app);
    rules.push_back(std::move(r));
}

void RuleSet::addDenyIp(const std::string& cidr, bool source_only) {
    Rule r;
    r.id = std::string(source_only ? "deny-src-" : "deny-ip-") + cidr;
    for (auto& c : r.id) if (c == '/' || c == ':') c = '_';
    r.name = std::string("Block ") + (source_only ? "source " : "") + cidr;
    r.action = RuleAction::Deny;
    if (auto c = CidrRange::parse(cidr)) (source_only ? r.match.src_ips : r.match.any_ips).push_back(*c);
    rules.push_back(std::move(r));
}

void RuleSet::addDenyDomain(const std::string& domain) {
    Rule r;
    r.id = "deny-domain-" + canonicalHostname(domain);
    r.name = "Block domain " + domain;
    r.action = RuleAction::Deny;
    r.match.domains.push_back(canonicalHostname(domain));
    rules.push_back(std::move(r));
}

void RuleSet::addDenyPort(uint16_t port) {
    Rule r;
    r.id = "deny-port-" + std::to_string(port);
    r.name = "Block port " + std::to_string(port);
    r.action = RuleAction::Deny;
    r.match.any_ports.push_back(PortRange{port, port});
    rules.push_back(std::move(r));
}

void RuleSet::addDenyProtocol(Protocol protocol) {
    Rule r;
    r.id = std::string("deny-proto-") + toLowerAscii(protocolName(protocol));
    r.name = std::string("Block protocol ") + protocolName(protocol);
    r.action = RuleAction::Deny;
    r.match.protocols.push_back(protocol);
    rules.push_back(std::move(r));
}

}  // namespace apa
