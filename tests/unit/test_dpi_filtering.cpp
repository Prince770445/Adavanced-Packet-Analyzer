// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include "apa/dpi/classifier.hpp"
#include "apa/dpi/signature_db.hpp"
#include "apa/filtering/rule.hpp"
#include "apa/filtering/rule_engine.hpp"
#include "apa/parsers/app_detector.hpp"
#include "apa/parsers/packet_parser.hpp"
#include "apa/threading/bounded_queue.hpp"
#include "test_helpers.hpp"

#include <thread>

using namespace apa;
using namespace test;

namespace {
const char* kSignatures = R"json({"applications": [
  {"name": "X (Twitter)", "category": "Social", "domains": ["x.com", "twimg.com", "t.co"]},
  {"name": "Netflix", "category": "Video", "domains": ["netflix.com", "nflxvideo.net"]},
  {"name": "Google", "category": "Web", "domains": ["google.com", "ggpht.com"]},
  {"name": "YouTube", "category": "Video", "domains": ["youtube.com", "yt3.ggpht.com", "googlevideo.com"], "user_agents": ["com.google.android.youtube"]},
  {"name": "Zoom", "category": "Meetings", "domains": ["zoom.us"], "tcp_ports": [8801]}
]})json";
}

TEST_CASE("Signature matching respects DNS label boundaries and prefers the longest match") {
    SignatureDatabase db;
    REQUIRE(db.loadFromJson(kSignatures).ok());
    auto name = [&](const std::string& host) -> std::string {
        auto m = db.matchDomain(host);
        return m ? db.application(m->app_index).name : "(none)";
    };
    CHECK(name("x.com") == "X (Twitter)");
    CHECK(name("api.x.com") == "X (Twitter)");
    CHECK(name("www.netflix.com") == "Netflix");         // the original project reported Twitter here
    CHECK(name("www.microsoft.com") == "(none)");        // "t.co" must not match "...t.com"
    CHECK(name("notx.com") == "(none)");
    CHECK(name("zoomcar.com") == "(none)");
    CHECK(name("yt3.ggpht.com") == "YouTube");           // longest match wins over ggpht.com -> Google
    CHECK(name("lh3.ggpht.com") == "Google");
    CHECK(name("r1---sn-abc.googlevideo.com") == "YouTube");
    CHECK(name("WWW.YOUTUBE.COM.") == "YouTube");         // case and trailing dot
    CHECK(name("") == "(none)");
    CHECK(db.matchUserAgent("Mozilla/5.0 com.google.android.youtube/19").value() == 3);
    CHECK(db.matchPort(Protocol::Tcp, 8801).value() == 4);
    CHECK_FALSE(db.matchPort(Protocol::Udp, 8801).has_value());
}

TEST_CASE("Signature database validation rejects bad input") {
    SignatureDatabase db;
    CHECK(db.loadFromJson("{not json").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": 5})").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": [{"name": ""}]})").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": [{"name": "A", "domains": ["bad host"]}]})").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": [{"name": "A", "domains": ["a.com"]}, {"name": "B", "domains": ["a.com"]}]})").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": [{"name": "A", "tcp_ports": [70000]}]})").code == ErrorCode::InvalidConfig);
    CHECK(db.loadFromJson(R"({"applications": [{"name": "A", "domains": ["*.a.com"]}]})").ok());
    CHECK(db.matchDomain("x.a.com").has_value());
}

TEST_CASE("Classifier confidence and evidence") {
    SignatureDatabase db;
    REQUIRE(db.loadFromJson(kSignatures).ok());
    Classifier cls(db);
    Flow flow;
    flow.transport = Protocol::Tcp;
    AppLayerInfo app;
    app.protocol = Protocol::Tls;
    app.tls = TlsInfo{};
    app.tls->handshake_type = 1;
    app.tls->server_name = "www.netflix.com";
    app.tls->complete = true;
    std::vector<DnsAnswerRecord> answers;
    CHECK(cls.apply(flow, app, FlowDirection::Forward, &answers));
    CHECK(flow.classification.application == "Netflix");
    CHECK(flow.classification.confidence == Confidence::Confirmed);
    CHECK(flow.classification.evidence == EvidenceKind::TlsSni);
    CHECK(flow.app_protocol == Protocol::Tls);
    CHECK(flow.server_name == "www.netflix.com");
    // Weaker evidence never downgrades a confirmed result.
    CHECK_FALSE(cls.applyPortFallback(flow, Protocol::Tcp, 50000, 8801));
    CHECK(flow.classification.application == "Netflix");

    Flow unknown;
    unknown.transport = Protocol::Tcp;
    CHECK(cls.applyPortFallback(unknown, Protocol::Tcp, 50000, 8801));
    CHECK(unknown.classification.application == "Zoom");
    CHECK(unknown.classification.confidence == Confidence::Inferred);
    CHECK(unknown.classification.evidence == EvidenceKind::Port);

    // DNS correlation is inferred and only applies to unknown/inferred flows.
    DnsCache cache;
    cache.remember(*IpAddress::parse("23.52.167.61"), "www.netflix.com", Timestamp{1, 0});
    Classification c;
    CHECK(cls.applyDnsCorrelation(c, *IpAddress::parse("23.52.167.61"), cache));
    CHECK(c.application == "Netflix");
    CHECK(c.confidence == Confidence::Inferred);
    CHECK(c.evidence == EvidenceKind::DnsCorrelation);
    Classification none;
    CHECK_FALSE(cls.applyDnsCorrelation(none, *IpAddress::parse("1.2.3.4"), cache));
    CHECK_FALSE(none.known());

    // Unknown SNI keeps the evidence for the user.
    Flow other;
    AppLayerInfo app2 = app;
    app2.tls->server_name = "unknown.example";
    cls.apply(other, app2, FlowDirection::Forward, nullptr);
    CHECK_FALSE(other.classification.known());
    CHECK(other.classification.evidence_detail.find("unknown.example") != std::string::npos);

    // DNS query flow -> inferred, answers recorded
    Flow dnsflow;
    AppLayerInfo dapp;
    dapp.protocol = Protocol::Dns;
    dapp.dns = DnsInfo{};
    dapp.dns->is_response = true;
    dapp.dns->questions.push_back(DnsQuestion{"www.youtube.com", 1, 1});
    DnsRecord rec;
    rec.type = 1;
    rec.address = *IpAddress::parse("142.250.185.110");
    dapp.dns->answers.push_back(rec);
    cls.apply(dnsflow, dapp, FlowDirection::Reverse, &answers);
    CHECK(dnsflow.classification.application == "YouTube");
    CHECK(dnsflow.classification.confidence == Confidence::Inferred);
    CHECK(dnsflow.classification.evidence == EvidenceKind::DnsQuery);
    REQUIRE(answers.size() == 1);
    CHECK(answers[0].name == "www.youtube.com");
}

TEST_CASE("Rule JSON parsing, validation and ordering") {
    RuleSet rules;
    const char* json = R"({"default_action": "allow", "rules": [
        {"id": "a", "name": "A", "action": "deny", "priority": 10, "match": {"application": ["YouTube"]}},
        {"id": "b", "action": "allow", "priority": 100, "match": {"src_ip": "192.168.1.0/24", "dst_port": [443, "8000-8080"]}},
        {"id": "c", "action": "deny", "enabled": false, "match": {"domain": ["*.tiktok.com"], "direction": "outbound", "min_packet_size": 60, "time_from": "2023-11-14 00:00:00"}}
    ]})";
    REQUIRE_MESSAGE(rules.loadFromJson(json).ok(), rules.loadFromJson(json).message);
    REQUIRE(rules.rules.size() == 3);
    auto ordered = rules.ordered();
    CHECK(ordered[0]->id == "b");  // priority 100, declared first
    CHECK(ordered[1]->id == "c");  // priority 100 (default), declared later
    CHECK(ordered[2]->id == "a");  // priority 10
    CHECK(rules.rules[1].match.dst_ports.size() == 2);
    CHECK(rules.rules[1].match.dst_ports[1].high == 8080);
    CHECK(rules.rules[2].match.direction == TrafficDirection::Outbound);
    CHECK(rules.rules[2].match.time_from->toIsoString() == "2023-11-14 00:00:00.000000000");
    CHECK(rules.rules[0].describeMatch() == "application in [YouTube] (>= inferred)");
    // Round trip
    RuleSet again;
    REQUIRE(again.loadFromJson(rules.toJson()).ok());
    CHECK(again.rules.size() == 3);
    CHECK(again.rules[2].match.domains[0] == "*.tiktok.com");

    RuleSet bad;
    CHECK(bad.loadFromJson("[]").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "maybe"}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "deny", "match": {"src_ip": "999.1.1.1"}}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "deny", "match": {"dst_port": 70000}}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "deny", "match": {"protocol": "nosuch"}}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "deny", "match": {"bogus": 1}}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"id": "x", "action": "deny"}, {"id": "x", "action": "allow"}]})").code == ErrorCode::InvalidConfig);
    CHECK(bad.loadFromJson(R"({"rules": [{"action": "deny", "match": {"min_packet_size": 100, "max_packet_size": 10}}]})").code == ErrorCode::InvalidConfig);
    CHECK(PortRange::parse("80-70")->low == 70);
    CHECK_FALSE(PortRange::parse("abc").has_value());
}

TEST_CASE("RuleEngine evaluates by priority and explains matches") {
    RuleSet rules;
    rules.default_action = RuleAction::Allow;
    REQUIRE(rules.loadFromJson(R"({"rules": [
        {"id": "deny-yt", "action": "deny", "priority": 50, "match": {"application": "YouTube"}},
        {"id": "allow-dns", "action": "allow", "priority": 90, "match": {"protocol": "DNS"}},
        {"id": "deny-src", "action": "deny", "priority": 10, "match": {"src_ip": "192.168.1.50"}},
        {"id": "deny-big", "action": "deny", "match": {"min_packet_size": 1000, "direction": "inbound"}}
    ]})").ok());
    RuleEngine engine(rules);
    CHECK(engine.hasFlowLevelConditions());
    PacketParser parser;

    Flow yt;
    yt.classification.application = "YouTube";
    yt.classification.confidence = Confidence::Confirmed;
    yt.classification.evidence_detail = "sni=www.youtube.com";
    RawPacket p1 = rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 443, 1, 0, 0x02))));
    ParsedPacket pp1 = parser.parse(p1);
    MatchContext ctx;
    ctx.packet = &pp1;
    ctx.flow = &yt;
    Decision d = engine.evaluate(ctx);
    CHECK(d.action == RuleAction::Deny);
    REQUIRE(d.rule);
    CHECK(d.rule->id == "deny-yt");
    CHECK(d.reason.find("YouTube") != std::string::npos);

    // Final classification overrides the flow's current (unknown) state in two-pass mode.
    Flow unknown;
    Classification final;
    final.application = "YouTube";
    final.confidence = Confidence::Inferred;
    ctx.flow = &unknown;
    ctx.final_classification = &final;
    CHECK(engine.evaluate(ctx).rule->id == "deny-yt");
    ctx.final_classification = nullptr;
    CHECK(engine.evaluate(ctx).action == RuleAction::Allow);  // default

    // Blocked source address
    const uint8_t blocked[4] = {192, 168, 1, 50};
    RawPacket p2 = rawPacket(ethernet(0x0800, ipv4(blocked, kServer, 6, tcp(blocked, kServer, 1, 443, 1, 0, 0x02))));
    ParsedPacket pp2 = parser.parse(p2);
    ctx.packet = &pp2;
    ctx.flow = nullptr;
    CHECK(engine.evaluate(ctx).rule->id == "deny-src");

    // DNS allowed even for YouTube lookups because allow-dns has higher priority
    Flow dnsflow;
    dnsflow.app_protocol = Protocol::Dns;
    dnsflow.classification = yt.classification;
    RawPacket p3 = rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 4000, 53, dnsQuery(1, "www.youtube.com")))));
    ParsedPacket pp3 = parser.parse(p3);
    ctx.packet = &pp3;
    ctx.flow = &dnsflow;
    CHECK(engine.evaluate(ctx).rule->id == "allow-dns");

    // Direction + size
    Flow f;
    RawPacket p4 = rawPacket(ethernet(0x0800, ipv4(kServer, kClient, 6, tcp(kServer, kClient, 443, 50000, 1, 1, 0x18, std::vector<uint8_t>(1200, 'x')))));
    ParsedPacket pp4 = parser.parse(p4);
    ctx.packet = &pp4;
    ctx.flow = &f;
    ctx.direction = FlowDirection::Reverse;
    CHECK(engine.evaluate(ctx).rule->id == "deny-big");
    ctx.direction = FlowDirection::Forward;
    CHECK(engine.evaluate(ctx).action == RuleAction::Allow);

    const auto& st = engine.stats();
    CHECK(st.evaluated == 7);
    CHECK(st.excluded == 4);
    CHECK(st.retained == 3);
    CHECK(st.per_rule.size() == 4);
    FilterStats copy = st;
    engine.merge(copy);
    CHECK(engine.stats().evaluated == 14);
}

TEST_CASE("Legacy shortcuts build equivalent rules") {
    RuleSet r;
    r.addDenyApplication("YouTube");
    r.addDenyIp("10.0.0.0/8", true);
    r.addDenyDomain("*.tiktok.com");
    r.addDenyPort(23);
    r.addDenyProtocol(Protocol::Ftp);
    CHECK(r.validate().ok());
    CHECK(r.rules.size() == 5);
    CHECK(r.rules[0].match.applications[0] == "YouTube");
    CHECK(r.rules[1].match.src_ips[0].toString() == "10.0.0.0/8");
    CHECK(domainRuleMatches(r.rules[2].match.domains[0], "v16.tiktok.com"));
    CHECK(domainRuleMatches("tiktok.com", "tiktok.com"));
    CHECK_FALSE(domainRuleMatches("tiktok.com", "nottiktok.com"));
}

TEST_CASE("BoundedQueue blocks, drains after close and loses nothing") {
    BoundedQueue<int> q(4);
    std::thread producer([&] {
        for (int i = 0; i < 1000; ++i) q.push(i);
        q.close();
    });
    long sum = 0;
    int count = 0;
    while (auto v = q.pop()) { sum += *v; ++count; }
    producer.join();
    CHECK(count == 1000);
    CHECK(sum == 499500);
    CHECK_FALSE(q.push(1));  // closed
    Credits credits(2);
    credits.acquire();
    credits.acquire();
    std::thread releaser([&] { credits.release(); });
    credits.acquire();  // would block forever without the release
    releaser.join();
}
