// SPDX-License-Identifier: MIT
#include "apa/dpi/classifier.hpp"

#include <algorithm>

#include "apa/parsers/app_detector.hpp"

namespace apa {

// ---------------------------------------------------------------------------
// DnsCache
// ---------------------------------------------------------------------------

void DnsCache::remember(const IpAddress& address, const std::string& domain, const Timestamp& when) {
    if (!address.isValid() || domain.empty()) return;
    if (map_.size() >= max_entries_ && map_.find(address) == map_.end()) {
        // Bounded memory: drop the oldest half when full.
        std::vector<std::pair<Timestamp, IpAddress>> entries;
        entries.reserve(map_.size());
        for (const auto& [ip, e] : map_) entries.emplace_back(e.when, ip);
        std::sort(entries.begin(), entries.end(), [](const auto& a, const auto& b) { return a.first < b.first; });
        for (std::size_t i = 0; i < entries.size() / 2; ++i) map_.erase(entries[i].second);
    }
    map_[address] = Entry{domain, when};
}

std::string DnsCache::lookup(const IpAddress& address) const {
    auto it = map_.find(address);
    return it == map_.end() ? std::string() : it->second.domain;
}

// ---------------------------------------------------------------------------
// Classifier
// ---------------------------------------------------------------------------

namespace {
bool stronger(Confidence a, Confidence b) { return static_cast<uint8_t>(a) > static_cast<uint8_t>(b); }
}  // namespace

bool Classifier::setApplication(Classification& c, std::size_t app_index, Confidence confidence, EvidenceKind kind, const std::string& detail) const {
    const auto& app = db_.application(app_index);
    // Never downgrade: a confirmed result is kept over an inferred one.
    if (c.known() && stronger(c.confidence, confidence)) return false;
    if (c.application == app.name && c.confidence == confidence) return false;
    c.application = app.name;
    c.category = app.category;
    c.confidence = confidence;
    c.evidence = kind;
    c.evidence_detail = detail;
    return true;
}

bool Classifier::classifyByDomain(Classification& c, const std::string& host, EvidenceKind kind, Confidence confidence) const {
    if (host.empty()) return false;
    auto match = db_.matchDomain(host);
    if (!match) {
        // Unknown domain: keep the name as evidence so the user can add a signature.
        if (!c.known() && c.evidence == EvidenceKind::None) {
            c.evidence = kind;
            c.evidence_detail = std::string(evidenceKindName(kind)) + "=" + host + " (no signature)";
        }
        return false;
    }
    return setApplication(c, match->app_index, confidence, kind, std::string(evidenceKindName(kind)) + "=" + host + " matches " + match->matched_domain);
}

bool Classifier::apply(Flow& flow, const AppLayerInfo& app, FlowDirection direction, std::vector<DnsAnswerRecord>* dns_answers) {
    bool changed = false;
    Classification& c = flow.classification;
    if (app.protocol != Protocol::Unknown) {
        if (flow.app_protocol != app.protocol && (flow.protocol_confidence != Confidence::Confirmed || app.protocol == Protocol::WebSocket)) {
            flow.app_protocol = app.protocol;
            flow.protocol_confidence = Confidence::Confirmed;
            changed = true;
        }
    }

    if (app.tls) {
        const TlsInfo& t = *app.tls;
        if (t.handshake_type == 1 && direction == FlowDirection::Forward) {
            if (!t.server_name.empty() && flow.server_name.empty()) flow.server_name = t.server_name;
            if (!t.alpn.empty() && flow.alpn.empty()) flow.alpn = t.alpn;
            if (t.has_ech) flow.tls_ech = true;
            if (t.complete) flow.metadata_complete = true;
            if (!t.server_name.empty()) changed |= classifyByDomain(c, t.server_name, EvidenceKind::TlsSni, Confidence::Confirmed);
            else if (t.has_ech && !c.known()) {
                c.evidence = EvidenceKind::TlsSni;
                c.evidence_detail = "encrypted-client-hello (SNI hidden)";
            }
            for (const auto& a : t.alpn) {
                if (auto idx = db_.matchAlpn(a)) changed |= setApplication(c, *idx, Confidence::Inferred, EvidenceKind::Alpn, "alpn=" + a);
            }
        } else if (t.handshake_type == 2) {
            const uint16_t v = t.negotiated_version ? t.negotiated_version : t.handshake_version;
            if (v) flow.tls_version = tls::versionName(v);
            if (!t.alpn.empty()) flow.alpn = t.alpn;  // the server's selection is authoritative
        }
    }

    if (app.http) {
        const HttpInfo& h = *app.http;
        if (h.is_request) {
            if (!h.host.empty() && flow.server_name.empty()) flow.server_name = h.host;
            if (!h.user_agent.empty() && flow.user_agent.empty()) flow.user_agent = h.user_agent;
            if (flow.http_summary.empty()) flow.http_summary = h.method + " " + h.target;
            if (h.headers_complete) flow.metadata_complete = true;
            if (!h.host.empty()) changed |= classifyByDomain(c, h.host, EvidenceKind::HttpHost, Confidence::Confirmed);
            if (!c.known() && !h.user_agent.empty()) {
                if (auto idx = db_.matchUserAgent(h.user_agent)) changed |= setApplication(c, *idx, Confidence::Inferred, EvidenceKind::ProtocolSignature, "user-agent=" + h.user_agent.substr(0, 40));
            }
        }
        if (h.websocket_upgrade && h.is_response && h.status_code == 101) flow.websocket = true;
    }

    if (app.dns) {
        const DnsInfo& d = *app.dns;
        if (!d.questions.empty()) {
            flow.dns_query = d.questions.front().name;
            // The DNS flow itself is labelled as an *inferred* lookup for the application.
            changed |= classifyByDomain(c, flow.dns_query, EvidenceKind::DnsQuery, Confidence::Inferred);
        }
        if (d.is_response && dns_answers) {
            const std::string& qname = !d.questions.empty() ? d.questions.front().name : flow.dns_query;
            for (const auto& a : d.answers)
                if (a.address.isValid() && !qname.empty()) dns_answers->push_back(DnsAnswerRecord{a.address, qname});
        }
        flow.metadata_complete = true;
    }

    if (app.quic && !app.quic->server_name.empty()) {
        if (flow.server_name.empty()) flow.server_name = app.quic->server_name;
        changed |= classifyByDomain(c, app.quic->server_name, EvidenceKind::QuicSni, Confidence::Confirmed);
    }

    if (app.ssh && flow.http_summary.empty()) flow.http_summary = app.ssh->banner;
    return changed;
}

bool Classifier::applyPortFallback(Flow& flow, Protocol transport, uint16_t initiator_port, uint16_t responder_port) {
    bool changed = false;
    if (flow.app_protocol == Protocol::Unknown) {
        const Protocol guess = protocolFromPorts(transport, initiator_port, responder_port);
        if (guess != Protocol::Unknown) {
            flow.app_protocol = guess;
            flow.protocol_confidence = Confidence::Inferred;
            changed = true;
        }
    }
    if (!flow.classification.known()) {
        if (auto idx = db_.matchPort(transport, responder_port))
            changed |= setApplication(flow.classification, *idx, Confidence::Inferred, EvidenceKind::Port, "port=" + std::to_string(responder_port));
    }
    return changed;
}

bool Classifier::applyDnsCorrelation(Classification& c, const IpAddress& responder, const DnsCache& cache, std::string* domain_out) const {
    if (c.known() && c.confidence == Confidence::Confirmed) return false;
    const std::string domain = cache.lookup(responder);
    if (domain.empty()) return false;
    if (domain_out) *domain_out = domain;
    auto match = db_.matchDomain(domain);
    if (!match) {
        if (!c.known() && c.evidence == EvidenceKind::None) {
            c.evidence = EvidenceKind::DnsCorrelation;
            c.evidence_detail = "dns-correlation=" + domain + " (no signature)";
        }
        return false;
    }
    return setApplication(c, match->app_index, Confidence::Inferred, EvidenceKind::DnsCorrelation,
                          "dns-correlation=" + domain + " matches " + match->matched_domain);
}

}  // namespace apa
