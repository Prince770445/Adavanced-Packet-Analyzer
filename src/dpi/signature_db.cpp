// SPDX-License-Identifier: MIT
#include "apa/dpi/signature_db.hpp"

#include <nlohmann/json.hpp>

#include "apa/core/file_util.hpp"
#include "apa/core/sanitize.hpp"

namespace apa {

using nlohmann::json;

std::string canonicalHostname(std::string_view host) {
    std::string h = toLowerAscii(host);
    while (!h.empty() && h.back() == '.') h.pop_back();
    while (!h.empty() && h.front() == '.') h.erase(h.begin());
    return h;
}

bool hostMatchesDomain(std::string_view host, std::string_view domain) {
    if (domain.empty() || host.size() < domain.size()) return false;
    if (host.size() == domain.size()) return host == domain;
    return host[host.size() - domain.size() - 1] == '.' && host.substr(host.size() - domain.size()) == domain;
}

namespace {

Status validatePort(const json& v, uint16_t& out, const std::string& ctx) {
    if (!v.is_number_integer()) return failStatus(ErrorCode::InvalidConfig, ctx + ": port must be an integer");
    const auto n = v.get<int64_t>();
    if (n < 1 || n > 65535) return failStatus(ErrorCode::InvalidConfig, ctx + ": port " + std::to_string(n) + " out of range 1..65535");
    out = static_cast<uint16_t>(n);
    return okStatus();
}

}  // namespace

Status SignatureDatabase::loadFromFile(const std::string& path) {
    bool ok = false;
    const std::string content = readTextFile(path, &ok);
    if (!ok) return failStatus(ErrorCode::FileOpenFailed, "cannot read signature file: " + path);
    Status st = loadFromJson(content, path);
    if (st.ok()) source_ = path;
    return st;
}

Status SignatureDatabase::loadFromJson(std::string_view json_text, const std::string& source_name) {
    json doc;
    try {
        doc = json::parse(json_text);
    } catch (const json::exception& e) {
        return failStatus(ErrorCode::InvalidConfig, source_name + ": invalid JSON (" + std::string(e.what()) + ")");
    }
    if (!doc.is_object() || !doc.contains("applications") || !doc["applications"].is_array()) {
        return failStatus(ErrorCode::InvalidConfig, source_name + ": expected an object with an \"applications\" array");
    }
    std::vector<AppSignature> apps;
    std::unordered_map<std::string, std::string> seen_domains;
    for (const auto& item : doc["applications"]) {
        if (!item.is_object() || !item.contains("name") || !item["name"].is_string()) {
            return failStatus(ErrorCode::InvalidConfig, source_name + ": every application needs a string \"name\"");
        }
        AppSignature app;
        app.name = sanitizeForDisplay(item["name"].get<std::string>(), 64);
        if (app.name.empty()) return failStatus(ErrorCode::InvalidConfig, source_name + ": application name must not be empty");
        const std::string ctx = source_name + ": application \"" + app.name + "\"";
        if (item.contains("category")) {
            if (!item["category"].is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": category must be a string");
            app.category = sanitizeForDisplay(item["category"].get<std::string>(), 64);
        }
        if (item.contains("domains")) {
            if (!item["domains"].is_array()) return failStatus(ErrorCode::InvalidConfig, ctx + ": domains must be an array of strings");
            for (const auto& d : item["domains"]) {
                if (!d.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": domains must be strings");
                std::string dom = canonicalHostname(d.get<std::string>());
                if (dom.rfind("*.", 0) == 0) dom = dom.substr(2);  // "*.example.com" == "example.com" suffix
                if (!isPlausibleHostname(dom)) return failStatus(ErrorCode::InvalidConfig, ctx + ": invalid domain \"" + sanitizeForDisplay(dom) + "\"");
                if (auto it = seen_domains.find(dom); it != seen_domains.end() && it->second != app.name) {
                    return failStatus(ErrorCode::InvalidConfig, ctx + ": domain \"" + dom + "\" already assigned to \"" + it->second + "\"");
                }
                seen_domains[dom] = app.name;
                app.domains.push_back(dom);
            }
        }
        if (item.contains("alpn")) {
            if (!item["alpn"].is_array()) return failStatus(ErrorCode::InvalidConfig, ctx + ": alpn must be an array");
            for (const auto& a : item["alpn"]) {
                if (!a.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": alpn entries must be strings");
                app.alpn.push_back(sanitizeForDisplay(a.get<std::string>(), 32));
            }
        }
        if (item.contains("user_agents")) {
            if (!item["user_agents"].is_array()) return failStatus(ErrorCode::InvalidConfig, ctx + ": user_agents must be an array");
            for (const auto& a : item["user_agents"]) {
                if (!a.is_string()) return failStatus(ErrorCode::InvalidConfig, ctx + ": user_agents entries must be strings");
                app.user_agents.push_back(toLowerAscii(sanitizeForDisplay(a.get<std::string>(), 64)));
            }
        }
        for (const char* key : {"tcp_ports", "udp_ports"}) {
            if (!item.contains(key)) continue;
            if (!item[key].is_array()) return failStatus(ErrorCode::InvalidConfig, ctx + ": " + key + " must be an array");
            for (const auto& p : item[key]) {
                uint16_t port = 0;
                Status st = validatePort(p, port, ctx);
                if (!st.ok()) return st;
                (std::string(key) == "tcp_ports" ? app.tcp_ports : app.udp_ports).push_back(port);
            }
        }
        apps.push_back(std::move(app));
    }
    apps_ = std::move(apps);
    source_ = source_name;
    rebuildIndex();
    return okStatus();
}

Status SignatureDatabase::saveToFile(const std::string& path) const {
    json doc;
    doc["version"] = 1;
    doc["description"] = "Application signatures for Advanced Packet Analyzer. Domains match on label boundaries (suffix match).";
    json arr = json::array();
    for (const auto& app : apps_) {
        json a;
        a["name"] = app.name;
        a["category"] = app.category;
        a["domains"] = app.domains;
        if (!app.alpn.empty()) a["alpn"] = app.alpn;
        if (!app.user_agents.empty()) a["user_agents"] = app.user_agents;
        if (!app.tcp_ports.empty()) a["tcp_ports"] = app.tcp_ports;
        if (!app.udp_ports.empty()) a["udp_ports"] = app.udp_ports;
        arr.push_back(a);
    }
    doc["applications"] = arr;
    if (!writeTextFile(path, doc.dump(2) + "\n")) return failStatus(ErrorCode::IoError, "cannot write " + path);
    return okStatus();
}

void SignatureDatabase::setApplications(std::vector<AppSignature> apps) {
    apps_ = std::move(apps);
    rebuildIndex();
}

void SignatureDatabase::rebuildIndex() {
    domain_index_.clear();
    alpn_index_.clear();
    for (std::size_t i = 0; i < apps_.size(); ++i) {
        for (const auto& d : apps_[i].domains) domain_index_.emplace(d, i);
        for (const auto& a : apps_[i].alpn) alpn_index_.emplace(a, i);
    }
}

std::optional<DomainMatch> SignatureDatabase::matchDomain(std::string_view hostname) const {
    const std::string host = canonicalHostname(hostname);
    if (host.empty()) return std::nullopt;
    // Try the full name, then each parent domain at a label boundary (longest match first).
    std::size_t pos = 0;
    while (pos < host.size()) {
        std::string_view candidate(host.data() + pos, host.size() - pos);
        auto it = domain_index_.find(std::string(candidate));
        if (it != domain_index_.end()) return DomainMatch{it->second, std::string(candidate)};
        const std::size_t dot = host.find('.', pos);
        if (dot == std::string::npos) break;
        pos = dot + 1;
    }
    return std::nullopt;
}

std::optional<std::size_t> SignatureDatabase::matchAlpn(std::string_view alpn) const {
    auto it = alpn_index_.find(std::string(alpn));
    if (it == alpn_index_.end()) return std::nullopt;
    return it->second;
}

std::optional<std::size_t> SignatureDatabase::matchUserAgent(std::string_view user_agent) const {
    const std::string ua = toLowerAscii(user_agent);
    for (std::size_t i = 0; i < apps_.size(); ++i)
        for (const auto& needle : apps_[i].user_agents)
            if (!needle.empty() && ua.find(needle) != std::string::npos) return i;
    return std::nullopt;
}

std::optional<std::size_t> SignatureDatabase::matchPort(Protocol transport, uint16_t port) const {
    for (std::size_t i = 0; i < apps_.size(); ++i) {
        const auto& ports = transport == Protocol::Tcp ? apps_[i].tcp_ports : apps_[i].udp_ports;
        for (uint16_t p : ports)
            if (p == port) return i;
    }
    return std::nullopt;
}

std::optional<std::size_t> SignatureDatabase::findByName(std::string_view name) const {
    const std::string lower = toLowerAscii(name);
    for (std::size_t i = 0; i < apps_.size(); ++i)
        if (toLowerAscii(apps_[i].name) == lower) return i;
    return std::nullopt;
}

std::string SignatureDatabase::locateDefaultFile(const std::string& exe_dir) {
    const std::string candidates[] = {
        exe_dir + "/config/app_signatures.json",
        exe_dir + "/../config/app_signatures.json",
        exe_dir + "/../../config/app_signatures.json",
        exe_dir + "/../../../config/app_signatures.json",
        "config/app_signatures.json",
        "app_signatures.json",
    };
    for (const auto& c : candidates)
        if (fileExists(c)) return c;
    return {};
}

}  // namespace apa
