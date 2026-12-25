// SPDX-License-Identifier: MIT
// Flow classifier: combines application-layer evidence (SNI, Host, ALPN, DNS)
// with the signature database to label flows with an application name and an
// explicit confidence level. IP addresses or ports alone never produce a
// "Confirmed" result.
#pragma once

#include <cstdint>
#include <string>
#include <unordered_map>
#include <vector>

#include "apa/core/ip_address.hpp"
#include "apa/core/timestamp.hpp"
#include "apa/dpi/signature_db.hpp"
#include "apa/flows/flow.hpp"
#include "apa/parsers/app_layer.hpp"

namespace apa {

// Remembers which domain name resolved to which IP address (from DNS answers
// seen in the capture) so flows to that address can be labelled as "Inferred"
// even when their own handshake carries no name (e.g. ECH, QUIC).
// Maintained by the ordered output stage, so results do not depend on thread timing.
class DnsCache {
public:
    explicit DnsCache(std::size_t max_entries = 100000) : max_entries_(max_entries) {}
    void remember(const IpAddress& address, const std::string& domain, const Timestamp& when);
    [[nodiscard]] std::string lookup(const IpAddress& address) const;
    [[nodiscard]] std::size_t size() const noexcept { return map_.size(); }
    void clear() { map_.clear(); }

private:
    struct Entry {
        std::string domain;
        Timestamp when;
    };
    std::size_t max_entries_;
    std::unordered_map<IpAddress, Entry, IpAddressHash> map_;
};

struct DnsAnswerRecord {
    IpAddress address;
    std::string name;
};

class Classifier {
public:
    explicit Classifier(const SignatureDatabase& db) : db_(db) {}

    // Updates flow.app_protocol, flow.classification and the observed metadata
    // from the application-layer information of one packet. DNS answers are
    // appended to `dns_answers` for the DNS cache. Returns true when the
    // classification changed.
    bool apply(Flow& flow, const AppLayerInfo& app, FlowDirection direction, std::vector<DnsAnswerRecord>* dns_answers);

    // Called when no application-layer parser matched: protocol/port fallback (Inferred).
    bool applyPortFallback(Flow& flow, Protocol transport, uint16_t initiator_port, uint16_t responder_port);

    // DNS correlation for flows without stronger evidence (Inferred). Returns true when applied.
    bool applyDnsCorrelation(Classification& classification, const IpAddress& responder, const DnsCache& cache, std::string* domain_out = nullptr) const;

    [[nodiscard]] const SignatureDatabase& database() const noexcept { return db_; }

private:
    bool setApplication(Classification& c, std::size_t app_index, Confidence confidence, EvidenceKind kind, const std::string& detail) const;
    bool classifyByDomain(Classification& c, const std::string& host, EvidenceKind kind, Confidence confidence) const;
    const SignatureDatabase& db_;
};

}  // namespace apa
