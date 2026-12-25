// SPDX-License-Identifier: MIT
// Application signature database loaded from config/app_signatures.json.
// Matching is done on DNS label boundaries: "x.com" matches "x.com" and
// "api.x.com" but never "netflix.com".
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_map>
#include <vector>

#include "apa/core/result.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

struct AppSignature {
    std::string name;
    std::string category;
    std::vector<std::string> domains;        // suffix domains, lower-case, no leading dot
    std::vector<std::string> alpn;           // ALPN identifiers unique to the app (rare)
    std::vector<std::string> user_agents;    // substrings of HTTP User-Agent (Inferred evidence)
    std::vector<uint16_t> tcp_ports;         // port hints -> Inferred only
    std::vector<uint16_t> udp_ports;
};

struct DomainMatch {
    std::size_t app_index = 0;
    std::string matched_domain;              // the signature entry that matched
};

class SignatureDatabase {
public:
    SignatureDatabase() = default;

    // Loads and validates the JSON file. On error the database is left unchanged.
    Status loadFromFile(const std::string& path);
    Status loadFromJson(std::string_view json_text, const std::string& source_name = "<memory>");
    Status saveToFile(const std::string& path) const;

    [[nodiscard]] std::optional<DomainMatch> matchDomain(std::string_view hostname) const;
    [[nodiscard]] std::optional<std::size_t> matchAlpn(std::string_view alpn) const;
    [[nodiscard]] std::optional<std::size_t> matchUserAgent(std::string_view user_agent) const;
    [[nodiscard]] std::optional<std::size_t> matchPort(Protocol transport, uint16_t port) const;
    [[nodiscard]] std::optional<std::size_t> findByName(std::string_view name) const;

    [[nodiscard]] const std::vector<AppSignature>& applications() const noexcept { return apps_; }
    [[nodiscard]] const AppSignature& application(std::size_t index) const { return apps_.at(index); }
    [[nodiscard]] bool empty() const noexcept { return apps_.empty(); }
    [[nodiscard]] const std::string& sourcePath() const noexcept { return source_; }

    // Searches the usual locations (exe dir, ../config, cwd) for app_signatures.json.
    static std::string locateDefaultFile(const std::string& exe_dir);

    // Mutators used by the GUI editor.
    void setApplications(std::vector<AppSignature> apps);

private:
    void rebuildIndex();

    std::vector<AppSignature> apps_;
    std::unordered_map<std::string, std::size_t> domain_index_;  // domain -> app index
    std::unordered_map<std::string, std::size_t> alpn_index_;
    std::string source_;
};

// Canonicalises a hostname for matching: lower-case, trailing dot removed.
std::string canonicalHostname(std::string_view host);
// True when `host` equals `domain` or ends with "." + domain.
bool hostMatchesDomain(std::string_view host, std::string_view domain);

}  // namespace apa
