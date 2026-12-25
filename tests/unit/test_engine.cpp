// SPDX-License-Identifier: MIT
// Integration tests through the public AnalysisSession API.
#include <doctest/doctest.h>

#include <cstdio>
#include <nlohmann/json.hpp>

#include "apa/capture/capture_reader.hpp"
#include "apa/core/file_util.hpp"
#include "apa/engine/analysis_session.hpp"
#include "apa/reporting/report.hpp"
#include "test_helpers.hpp"

using namespace apa;

namespace {

std::shared_ptr<SignatureDatabase> signatures() {
    auto db = std::make_shared<SignatureDatabase>();
    std::string path = SignatureDatabase::locateDefaultFile(executableDirectory());
    if (path.empty()) path = "config/app_signatures.json";
    const std::string message = "signature database not found: " + path;
    REQUIRE_MESSAGE(db->loadFromFile(path).ok(), message);
    return db;
}

AnalysisResult analyze(const std::string& file, unsigned threads, const std::string& output = "", RuleSet rules = {}, FilterMode mode = FilterMode::Auto) {
    AnalysisOptions o;
    o.input_path = file;
    o.threads = threads;
    o.output_path = output;
    o.overwrite_output = true;
    o.rules = std::move(rules);
    o.signatures = signatures();
    o.filter_mode = mode;
    AnalysisSession s(o);
    auto r = s.run();
    REQUIRE_MESSAGE(r.ok(), r.error().message);
    return std::move(r.value());
}

std::string readAll(const std::string& path) {
    bool ok = false;
    std::string s = readTextFile(path, &ok);
    REQUIRE(ok);
    return s;
}

const FlowSummary* flowWithName(const AnalysisResult& r, const std::string& name) {
    for (const auto& f : r.flows)
        if (f.server_name == name) return &f;
    return nullptr;
}

}  // namespace

TEST_CASE("basic_dpi fixture: counts, classification and metadata") {
    AnalysisResult r = analyze(test::fixture("basic_dpi.pcap"), 1);
    CHECK(r.stats.packets == 311);
    CHECK(r.stats.flows_created == 35);
    CHECK(r.stats.tls_client_hellos == 19);
    CHECK(r.stats.tls_ech == 1);
    CHECK(r.stats.dns_queries == 8);
    CHECK(r.stats.dns_responses == 8);
    CHECK(r.stats.retransmissions == 0);
    CHECK(r.stats.packets_with_warnings == 0);  // every checksum in the fixture is valid
    CHECK(r.stats.transport_protocols.at(Protocol::Tcp).packets + r.stats.transport_protocols.at(Protocol::Udp).packets + r.stats.transport_protocols.at(Protocol::Icmp).packets == 309);
    CHECK(r.stats.network_protocols.at(Protocol::Arp).packets == 2);
    CHECK(r.packets.size() == 311);
    CHECK(r.flows.size() == 35);

    const FlowSummary* yt = flowWithName(r, "www.youtube.com");
    REQUIRE(yt);
    CHECK(yt->classification.application == "YouTube");
    CHECK(yt->classification.confidence == Confidence::Confirmed);
    CHECK(yt->app_protocol == Protocol::Tls);
    CHECK(yt->tcp_state == TcpConnState::Closed);
    CHECK(yt->alpn == "h2");
    CHECK(yt->tls_version == "TLS 1.3");
    CHECK(yt->packets_forward == 8);
    CHECK(yt->packets_reverse == 6);
    CHECK_FALSE(yt->active);

    const FlowSummary* nf = flowWithName(r, "www.netflix.com");
    REQUIRE(nf);
    CHECK(nf->classification.application == "Netflix");
    const FlowSummary* ms = flowWithName(r, "www.microsoft.com");
    REQUIRE(ms);
    CHECK(ms->classification.application == "Microsoft");
    const FlowSummary* unk = flowWithName(r, "unknown-service.example.invalid");
    REQUIRE(unk);
    CHECK_FALSE(unk->classification.known());
    CHECK(unk->classification.evidence == EvidenceKind::TlsSni);

    // ECH flow to a Facebook address: SNI hidden, inferred through the DNS answer seen earlier.
    const FlowSummary* ech = nullptr;
    for (const auto& f : r.flows)
        if (f.responder.toString() == "157.240.1.35" && f.server_name.empty() && f.transport == Protocol::Tcp) ech = &f;
    REQUIRE(ech);
    CHECK(ech->classification.application == "Facebook");
    CHECK(ech->classification.confidence == Confidence::Inferred);
    CHECK(ech->classification.evidence == EvidenceKind::DnsCorrelation);

    // HTTP flow
    bool http_found = false;
    for (const auto& f : r.flows)
        if (f.server_name == "example.com" && f.app_protocol == Protocol::Http) {
            http_found = true;
            CHECK(f.classification.application == "Example / Test");
            CHECK(f.http_summary == "GET /index.html");
            CHECK(f.user_agent == "APA-Test/2.0");
        }
    CHECK(http_found);

    // DNS query flows are inferred
    bool dns_found = false;
    for (const auto& f : r.flows)
        if (f.dns_query == "www.google.com") {
            dns_found = true;
            CHECK(f.classification.application == "Google");
            CHECK(f.classification.evidence == EvidenceKind::DnsQuery);
        }
    CHECK(dns_found);

    // Per-packet records are relabelled with the final flow classification.
    std::size_t yt_packets = 0;
    for (const auto& p : r.packets)
        if (p.flow_id == yt->id) { ++yt_packets; CHECK(p.application == "YouTube"); }
    CHECK(yt_packets == 14);
    CHECK(r.stats.applications.at("YouTube").packets == 16);  // 14 TLS packets + DNS query/response
    CHECK(r.stats.applications.at("YouTube").flows == 2);  // TLS flow + DNS lookup
}

TEST_CASE("Results are identical for every thread count and input encoding") {
    const AnalysisResult one = analyze(test::fixture("basic_dpi.pcap"), 1);
    for (unsigned threads : {2u, 3u, 8u}) {
        AnalysisResult n = analyze(test::fixture("basic_dpi.pcap"), threads);
        CHECK(n.threads_used == threads);
        CHECK(n.stats.packets == one.stats.packets);
        CHECK(n.stats.flows_created == one.stats.flows_created);
        REQUIRE(n.flows.size() == one.flows.size());
        for (std::size_t i = 0; i < one.flows.size(); ++i) {
            CHECK(n.flows[i].id == one.flows[i].id);
            CHECK(n.flows[i].initiator == one.flows[i].initiator);
            CHECK(n.flows[i].classification.application == one.flows[i].classification.application);
            CHECK(n.flows[i].packets() == one.flows[i].packets());
            CHECK(n.flows[i].tcp_state == one.flows[i].tcp_state);
        }
        REQUIRE(n.packets.size() == one.packets.size());
        for (std::size_t i = 0; i < one.packets.size(); ++i) {
            CHECK(n.packets[i].flow_id == one.packets[i].flow_id);
            CHECK(n.packets[i].application == one.packets[i].application);
            CHECK(n.packets[i].info == one.packets[i].info);
        }
        auto strip = [](const AnalysisResult& x) {
            auto doc = nlohmann::json::parse(renderJsonReport(x));
            doc["summary"].erase("elapsed_seconds");
            doc["summary"].erase("threads");
            return doc;
        };
        CHECK(strip(n) == strip(one));
    }
    for (const char* variant : {"basic_dpi_be.pcap", "basic_dpi_ns.pcap", "basic_dpi_be.pcapng"}) {
        AnalysisResult v = analyze(test::fixture(variant), 2);
        CHECK(v.stats.packets == one.stats.packets);
        CHECK(v.flows.size() == one.flows.size());
        CHECK(v.stats.applications.size() == one.stats.applications.size());
    }
}

TEST_CASE("Filtering writes a valid PCAP with complete connections removed (two-pass) and identical output for any thread count") {
    RuleSet rules;
    rules.addDenyApplication("YouTube");
    rules.addDenyIp("192.168.1.50", true);
    const std::string out1 = test::scratchPath("filter_t1.pcap");
    const std::string out4 = test::scratchPath("filter_t4.pcap");
    const std::string outs = test::scratchPath("filter_stream.pcap");
    AnalysisResult r1 = analyze(test::fixture("basic_dpi.pcap"), 1, out1, rules);
    AnalysisResult r4 = analyze(test::fixture("basic_dpi.pcap"), 4, out4, rules);
    CHECK(r1.two_pass);

    // Analysis without an output file must report exactly what an export would remove.
    AnalysisResult r0 = analyze(test::fixture("basic_dpi.pcap"), 2, "", rules);
    CHECK(r0.two_pass);
    CHECK(r0.stats.excluded_packets == r1.stats.excluded_packets);
    CHECK(r0.stats.retained_packets == r1.stats.retained_packets);
    CHECK(r0.filter_stats.per_rule.size() == r1.filter_stats.per_rule.size());
    for (std::size_t i = 0; i < r0.filter_stats.per_rule.size(); ++i) CHECK(r0.filter_stats.per_rule[i].packets == r1.filter_stats.per_rule[i].packets);
    CHECK(r1.output_packets == r4.output_packets);
    CHECK(readAll(out1) == readAll(out4));
    CHECK(r1.stats.excluded_packets == r1.stats.packets - r1.output_packets);
    // Whole YouTube connection (14 packets) + its DNS query/response (2) + 5 blocked SYNs
    CHECK(r1.stats.excluded_packets == 14 + 2 + 5);
    CHECK(r1.filter_stats.per_rule.size() == 2);
    CHECK(r1.filter_stats.per_rule[0].packets + r1.filter_stats.per_rule[1].packets == 21);

    // The exported file re-opens and contains exactly the retained packets in order.
    auto reader = openCaptureFile(out1);
    REQUIRE(reader.ok());
    std::size_t n = 0;
    RawPacket p;
    Timestamp last{};
    while (reader.value()->next(p) == ReadStatus::Ok) {
        CHECK(p.timestamp >= last);
        last = p.timestamp;
        ++n;
    }
    CHECK(n == r1.output_packets);
    CHECK(n == 311 - 21);

    // Streaming mode decides per packet: packets before the Client Hello stay.
    AnalysisResult rs = analyze(test::fixture("basic_dpi.pcap"), 2, outs, rules, FilterMode::Streaming);
    CHECK_FALSE(rs.two_pass);
    CHECK(rs.output_packets > r1.output_packets);
    CHECK(rs.output_packets < 311);

    // Refuses to overwrite without permission.
    AnalysisOptions o;
    o.input_path = test::fixture("basic_dpi.pcap");
    o.output_path = out1;
    o.rules = rules;
    o.signatures = signatures();
    AnalysisSession s(o);
    auto res = s.run();
    CHECK_FALSE(res.ok());
    CHECK(res.error().code == ErrorCode::OutputExists);
    std::remove(out1.c_str());
    std::remove(out4.c_str());
    std::remove(outs.c_str());
}

TEST_CASE("Malformed, truncated and special captures are handled without crashing") {
    AnalysisResult m = analyze(test::fixture("malformed.pcap"), 3);
    CHECK(m.stats.packets == 22);
    CHECK(m.stats.packets_with_warnings >= 15);
    CHECK(m.stats.warning_counts.count("bad-checksum") == 1);
    AnalysisResult t = analyze(test::fixture("truncated.pcap"), 2);
    CHECK(t.input_truncated);
    CHECK(t.stats.packets == 1);
    AnalysisResult c = analyze(test::fixture("corrupt_length.pcap"), 1);
    CHECK(c.input_corrupt);
    AnalysisResult e = analyze(test::fixture("empty.pcap"), 2);
    CHECK(e.stats.packets == 0);
    CHECK(e.flows.empty());
    AnalysisResult frag = analyze(test::fixture("fragments.pcap"), 1);
    CHECK(frag.stats.fragments == 4);
    AnalysisResult v6 = analyze(test::fixture("ipv6_mixed.pcap"), 2);
    CHECK(v6.stats.network_protocols.at(Protocol::IPv6).packets == 21);
    CHECK(v6.stats.fragments == 2);
    bool v6tls = false;
    for (const auto& f : v6.flows)
        if (f.server_name == "www.google.com" && f.initiator.isV6()) v6tls = true;
    CHECK(v6tls);
    AnalysisResult anomalies = analyze(test::fixture("tcp_anomalies.pcap"), 1);
    CHECK(anomalies.stats.retransmissions == 1);
    CHECK(anomalies.stats.out_of_order == 2);
    const FlowSummary* yt = flowWithName(anomalies, "www.youtube.com");
    REQUIRE(yt);
    CHECK(yt->classification.application == "YouTube");  // Client Hello was reassembled from two segments
    CHECK(yt->tcp_state == TcpConnState::Reset);
    AnalysisResult vlan = analyze(test::fixture("vlan.pcap"), 2);
    CHECK(vlan.flows.size() == 2);
    CHECK(vlan.stats.link_protocols.at(Protocol::Ethernet).packets == 28);
    AnalysisResult sll = analyze(test::fixture("linux_sll.pcap"), 1);
    CHECK(sll.flows.size() == 1);
    CHECK(sll.flows[0].classification.application == "Example / Test");
    AnalysisResult raw = analyze(test::fixture("raw_ip.pcap"), 1);
    CHECK(raw.stats.dns_queries == 2);
    AnalysisResult misc = analyze(test::fixture("misc_protocols.pcap"), 2);
    for (Protocol p : {Protocol::Dhcp, Protocol::Ftp, Protocol::Ssh, Protocol::Smtp, Protocol::Pop3, Protocol::Imap, Protocol::Quic, Protocol::Ntp, Protocol::WebSocket, Protocol::Mdns, Protocol::Ssdp})
        CHECK_MESSAGE(misc.stats.app_protocols.count(p) == 1, protocolName(p));
    AnalysisResult sliced = analyze(test::fixture("sliced_96.pcap"), 2);
    CHECK(sliced.stats.truncated_packets == 81);
    CHECK(sliced.stats.tls_client_hellos == 19);
}

TEST_CASE("Packet limit, cancellation and progress callbacks") {
    AnalysisOptions o;
    o.input_path = test::fixture("basic_dpi.pcap");
    o.max_packets = 50;
    o.signatures = signatures();
    o.threads = 2;
    AnalysisSession s(o);
    int progress_calls = 0;
    s.setProgressCallback([&](const ProgressInfo& p) { ++progress_calls; CHECK(p.passes == 1); }, 1);
    auto r = s.run();
    REQUIRE(r.ok());
    CHECK(r->stats.packets == 50);
    CHECK(progress_calls >= 1);

    AnalysisSession cancelled(o);
    cancelled.cancel();
    auto rc = cancelled.run();
    REQUIRE(rc.ok());
    CHECK(rc->cancelled);
    CHECK(rc->stats.packets == 0);
}

TEST_CASE("Reports are well-formed") {
    AnalysisResult r = analyze(test::fixture("basic_dpi.pcap"), 2);
    ReportOptions ro;
    ro.max_packets_in_report = 10;
    const std::string json = renderJsonReport(r, ro);
    auto doc = nlohmann::json::parse(json);
    CHECK(doc["summary"]["packets"] == 311);
    CHECK(doc["flows"].size() == 35);
    CHECK(doc["packets"].size() == 10);
    CHECK(doc["applications"].is_array());
    const std::string html = renderHtmlReport(r);
    CHECK(html.find("<svg") != std::string::npos);
    CHECK(html.find("YouTube") != std::string::npos);
    CHECK(html.find("<script") == std::string::npos);
    const std::string csv = renderCsvPackets(r, 5);
    CHECK(csv.find("index,timestamp_utc") == 0);
    CHECK(renderCsvFlows(r).find("www.youtube.com") != std::string::npos);
    CHECK(renderTextSummary(r).find("Packets:          311") != std::string::npos);
}
