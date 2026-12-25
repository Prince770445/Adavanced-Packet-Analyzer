// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include "apa/parsers/app_detector.hpp"
#include "apa/parsers/app_layer.hpp"
#include "apa/parsers/packet_parser.hpp"
#include "test_helpers.hpp"

using namespace apa;
using namespace test;

TEST_CASE("TLS Client Hello: SNI, ALPN, versions, GREASE filtering, ECH") {
    auto rec = tlsClientHello("www.YouTube.com", {"h2", "http/1.1"});
    CHECK(tls::looksLikeTls(ByteView(rec)));
    bool more = false;
    auto info = tls::parse(ByteView(rec), &more);
    REQUIRE(info.has_value());
    CHECK_FALSE(more);
    CHECK(info->handshake_type == 1);
    CHECK(info->server_name == "www.youtube.com");  // lower-cased
    REQUIRE(info->alpn.size() == 2);
    CHECK(info->alpn[0] == "h2");
    CHECK(info->negotiated_version == 0x0304);
    CHECK(info->cipher_suites.size() == 2);
    CHECK(info->complete);
    CHECK_FALSE(info->has_ech);

    auto ech = tlsClientHello("", {"h2"}, true);
    auto e = tls::parse(ByteView(ech));
    REQUIRE(e.has_value());
    CHECK(e->server_name.empty());
    CHECK(e->has_ech);
}

TEST_CASE("TLS: truncated Client Hello requests more data and never reads out of bounds") {
    auto rec = tlsClientHello("www.example.com");
    for (std::size_t cut = 1; cut < rec.size(); ++cut) {
        std::vector<uint8_t> part(rec.begin(), rec.begin() + static_cast<std::ptrdiff_t>(cut));
        bool more = false;
        std::size_t needed = 0;
        auto info = tls::parse(ByteView(part), &more, &needed);
        if (cut >= 6 && info) {
            if (info->handshake_type == 1 && !info->complete) {
                CHECK(more);
                CHECK(needed >= rec.size());
            }
        }
    }
    // Two records carrying one handshake message (handshake spans records).
    auto body = std::vector<uint8_t>(rec.begin() + 5, rec.end());
    std::vector<uint8_t> split = {0x16, 0x03, 0x01};
    put16(split, 10);
    split.insert(split.end(), body.begin(), body.begin() + 10);
    split.push_back(0x16); split.push_back(0x03); split.push_back(0x01);
    put16(split, static_cast<uint16_t>(body.size() - 10));
    split.insert(split.end(), body.begin() + 10, body.end());
    auto s = tls::parse(ByteView(split));
    REQUIRE(s.has_value());
    CHECK(s->server_name == "www.example.com");
    CHECK(s->record_count == 2);
}

TEST_CASE("TLS Server Hello and non-TLS data") {
    std::vector<uint8_t> body;
    put16(body, 0x0303);
    for (int i = 0; i < 32; ++i) body.push_back(1);
    body.push_back(0);
    put16(body, 0x1302);
    body.push_back(0);
    std::vector<uint8_t> ext;
    put16(ext, 43); put16(ext, 2); put16(ext, 0x0304);
    put16(body, static_cast<uint16_t>(ext.size()));
    append(body, ext);
    std::vector<uint8_t> hs = {2, 0};
    put16(hs, static_cast<uint16_t>(body.size()));
    append(hs, body);
    std::vector<uint8_t> rec = {0x16, 0x03, 0x03};
    put16(rec, static_cast<uint16_t>(hs.size()));
    append(rec, hs);
    auto sh = tls::parse(ByteView(rec));
    REQUIRE(sh.has_value());
    CHECK(sh->handshake_type == 2);
    CHECK(sh->selected_cipher == 0x1302);
    CHECK(sh->negotiated_version == 0x0304);
    CHECK(std::string(tls::versionName(sh->negotiated_version)) == "TLS 1.3");
    CHECK_FALSE(tls::looksLikeTls(ByteView(bytes("GET / HTTP/1.1\r\n"))));
    std::vector<uint8_t> bogus = {0x16, 0x09, 0x09, 0x00, 0x05, 0x01};
    CHECK_FALSE(tls::looksLikeTls(ByteView(bogus)));
    std::vector<uint8_t> app = {0x17, 0x03, 0x03, 0x00, 0x03, 1, 2, 3};
    auto a = tls::parse(ByteView(app));
    REQUIRE(a.has_value());
    CHECK(a->content_type == 23);
}

TEST_CASE("HTTP request/response parsing") {
    auto req = http::parse(ByteView(bytes("GET /index.html HTTP/1.1\r\nHost: Example.COM:8080\r\nUser-Agent: Test/1\r\nContent-Length: 12\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\nbody")));
    REQUIRE(req.has_value());
    CHECK(req->is_request);
    CHECK(req->method == "GET");
    CHECK(req->target == "/index.html");
    CHECK(req->version == "HTTP/1.1");
    CHECK(req->host == "example.com");
    CHECK(req->user_agent == "Test/1");
    CHECK(req->content_length == 12);
    CHECK(req->websocket_upgrade);
    CHECK(req->headers_complete);
    auto resp = http::parse(ByteView(bytes("HTTP/1.1 404 Not Found\r\nContent-Type: text/html\r\n\r\n")));
    REQUIRE(resp.has_value());
    CHECK(resp->is_response);
    CHECK(resp->status_code == 404);
    CHECK(resp->reason == "Not Found");
    CHECK(resp->content_type == "text/html");
    CHECK_FALSE(http::parse(ByteView(bytes("HTTP/1.1 999 Nope\r\n\r\n"))).has_value());
    CHECK_FALSE(http::parse(ByteView(bytes("GETX / HTTP/1.1\r\n"))).has_value());
    auto partial = http::parse(ByteView(bytes("POST /api HTTP/1.1\r\nHost: a.b\r\nX-Partial: ye")));
    REQUIRE(partial.has_value());
    CHECK_FALSE(partial->headers_complete);
    // Hostile values are sanitised.
    auto evil = http::parse(ByteView(bytes("GET / HTTP/1.1\r\nHost: \x1b[31mevil\r\n\r\n")));
    REQUIRE(evil.has_value());
    CHECK(evil->host.find('\x1b') == std::string::npos);
}

TEST_CASE("DNS parsing including compression and hostile pointers") {
    auto q = dns::parse(ByteView(dnsQuery(0x1234, "www.google.com")), false);
    REQUIRE(q.has_value());
    CHECK(q->transaction_id == 0x1234);
    CHECK_FALSE(q->is_response);
    REQUIRE(q->questions.size() == 1);
    CHECK(q->questions[0].name == "www.google.com");
    CHECK(q->questions[0].type == 1);

    // Response with CNAME + A record using compression pointers.
    std::vector<uint8_t> r;
    put16(r, 0x1234); put16(r, 0x8180); put16(r, 1); put16(r, 2); put16(r, 0); put16(r, 0);
    std::vector<uint8_t> qname = {3, 'w', 'w', 'w', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0};
    append(r, qname); put16(r, 1); put16(r, 1);
    const std::size_t cname_rr = r.size();
    put16(r, 0xC00C); put16(r, 5); put16(r, 1); put32(r, 300);
    std::vector<uint8_t> cname = {3, 'c', 'd', 'n', 0xC0, 0x10};  // cdn.example.com via pointer to "example.com"
    put16(r, static_cast<uint16_t>(cname.size())); append(r, cname);
    put16(r, static_cast<uint16_t>(0xC000 | (cname_rr + 12))); put16(r, 1); put16(r, 1); put32(r, 60); put16(r, 4);
    r.push_back(93); r.push_back(184); r.push_back(216); r.push_back(34);
    auto resp = dns::parse(ByteView(r), false);
    REQUIRE(resp.has_value());
    CHECK(resp->is_response);
    REQUIRE(resp->answers.size() == 2);
    CHECK(resp->answers[0].type == 5);
    CHECK(resp->answers[0].data == "cdn.example.com");
    CHECK(resp->answers[1].type == 1);
    CHECK(resp->answers[1].name == "cdn.example.com");
    CHECK(resp->answers[1].address.toString() == "93.184.216.34");

    // Pointer loop: must terminate without crashing.
    std::vector<uint8_t> loop;
    put16(loop, 1); put16(loop, 0x0100); put16(loop, 1); put16(loop, 0); put16(loop, 0); put16(loop, 0);
    loop.push_back(0xC0); loop.push_back(0x0C); put16(loop, 1); put16(loop, 1);
    auto l = dns::parse(ByteView(loop), false);
    CHECK((!l.has_value() || l->questions.empty()));
    // Forward pointer (points past itself) is rejected.
    std::vector<uint8_t> fwd = loop;
    fwd[13] = 0x20;
    CHECK((!dns::parse(ByteView(fwd), false).has_value() || dns::parse(ByteView(fwd), false)->questions.empty()));
    // Label > 63
    std::vector<uint8_t> bad;
    put16(bad, 2); put16(bad, 0x0100); put16(bad, 1); put16(bad, 0); put16(bad, 0); put16(bad, 0);
    bad.push_back(70); for (int i = 0; i < 20; ++i) bad.push_back('x');
    auto b = dns::parse(ByteView(bad), false);
    CHECK((!b.has_value() || b->questions.empty()));
    // DNS over TCP framing
    auto qt = dnsQuery(7, "a.example");
    std::vector<uint8_t> framed;
    put16(framed, static_cast<uint16_t>(qt.size()));
    append(framed, qt);
    auto t = dns::parse(ByteView(framed), true);
    REQUIRE(t.has_value());
    CHECK(t->questions[0].name == "a.example");
}

TEST_CASE("DHCP, QUIC, SSH, line protocols and WebSocket") {
    std::vector<uint8_t> d(240, 0);
    d[0] = 1; d[1] = 1; d[2] = 6;
    d[4] = 0x39; d[5] = 0x03; d[6] = 0xF3; d[7] = 0x26;
    d[28] = 0x00; d[29] = 0x11; d[30] = 0x22; d[31] = 0x33; d[32] = 0x44; d[33] = 0x55;
    d[236] = 0x63; d[237] = 0x82; d[238] = 0x53; d[239] = 0x63;
    std::vector<uint8_t> opts = {53, 1, 1, 12, 4, 'h', 'o', 's', 't', 50, 4, 192, 168, 1, 7, 255};
    append(d, opts);
    auto dh = dhcp::parse(ByteView(d));
    REQUIRE(dh.has_value());
    CHECK(dh->message_type == 1);
    CHECK(dh->hostname == "host");
    CHECK(dh->requested_ip.toString() == "192.168.1.7");
    CHECK(dh->client_mac.toString() == "00:11:22:33:44:55");
    CHECK(dh->transaction_id == 0x3903F326u);
    CHECK_FALSE(dhcp::parse(ByteView(std::vector<uint8_t>(100, 0))).has_value());

    std::vector<uint8_t> quic = {0xC3, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8, 0};
    for (int i = 0; i < 40; ++i) quic.push_back(0);
    CHECK(quic::looksLikeQuic(ByteView(quic)));
    auto q = quic::parse(ByteView(quic));
    REQUIRE(q.has_value());
    CHECK(q->version == 1);
    CHECK(q->packet_type == 0);
    CHECK(q->dcid_hex == "0102030405060708");
    std::vector<uint8_t> notquic = {0x43, 0, 0, 0, 1, 8, 1, 2, 3, 4, 5, 6, 7, 8};
    CHECK_FALSE(quic::looksLikeQuic(ByteView(notquic)));

    auto s = ssh::parse(ByteView(bytes("SSH-2.0-OpenSSH_9.6 Debian\r\n")));
    REQUIRE(s.has_value());
    CHECK(s->software == "OpenSSH_9.6");
    CHECK_FALSE(ssh::parse(ByteView(bytes("SSH-9.9-x"))).has_value());

    auto f = line_protocol::parseFtp(ByteView(bytes("PASS secret\r\n")));
    REQUIRE(f.has_value());
    CHECK(f->command == "PASS");
    CHECK(f->argument == "<hidden>");
    auto fr = line_protocol::parseFtp(ByteView(bytes("220 Welcome\r\n")));
    REQUIRE(fr.has_value());
    CHECK(fr->is_response);
    CHECK(fr->status_code == 220);
    CHECK_FALSE(line_protocol::parseFtp(ByteView(bytes("\x16\x03\x01"))).has_value());
    auto sm = line_protocol::parseSmtp(ByteView(bytes("EHLO mail.example.org\r\n")));
    REQUIRE(sm.has_value());
    CHECK(sm->command == "EHLO");
    auto pop = line_protocol::parsePop3(ByteView(bytes("+OK ready\r\n")));
    REQUIRE(pop.has_value());
    CHECK(pop->is_response);
    auto im = line_protocol::parseImap(ByteView(bytes("a001 LOGIN user pass\r\n")));
    REQUIRE(im.has_value());
    CHECK(im->command == "LOGIN");
    CHECK(im->argument == "<hidden>");
    CHECK_FALSE(line_protocol::parseImap(ByteView(bytes("GET / HTTP/1.1"))).has_value());

    std::vector<uint8_t> ws = {0x81, 0x85, 1, 2, 3, 4, 'h' ^ 1, 'e' ^ 2, 'l' ^ 3, 'l' ^ 4, 'o' ^ 1};
    auto w = websocket::parseFrame(ByteView(ws));
    REQUIRE(w.has_value());
    CHECK(w->fin);
    CHECK(w->opcode == 1);
    CHECK(w->masked);
    CHECK(w->payload_length == 5);
    std::vector<uint8_t> badws = {0xF1, 0x05};
    CHECK_FALSE(websocket::parseFrame(ByteView(badws)).has_value());
}

TEST_CASE("Application detector uses signatures first and ports only as hints") {
    PacketParser parser;
    auto frame = rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 8443, 1, 1, 0x18, tlsClientHello("www.google.com")))));
    ParsedPacket p = parser.parse(frame);
    AppLayerInfo app = detectApplicationLayer(p, p.payload());
    CHECK(app.protocol == Protocol::Tls);  // identified on a non-standard port
    CHECK(app.summary.find("www.google.com") != std::string::npos);
    auto httpf = rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 9999, 1, 1, 0x18, bytes("GET / HTTP/1.1\r\nHost: x.y\r\n\r\n")))));
    ParsedPacket h = parser.parse(httpf);
    CHECK(detectApplicationLayer(h, h.payload()).protocol == Protocol::Http);
    auto dnsf = rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 5000, 53, dnsQuery(1, "x.example")))));
    ParsedPacket d = parser.parse(dnsf);
    AppLayerInfo di = detectApplicationLayer(d, d.payload());
    CHECK(di.protocol == Protocol::Dns);
    CHECK(di.summary == "Standard query 0x0001 A x.example");
    auto junk = rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 443, 1, 1, 0x18, std::vector<uint8_t>(30, 0xAB)))));
    ParsedPacket j = parser.parse(junk);
    CHECK(detectApplicationLayer(j, j.payload()).protocol == Protocol::Unknown);
    CHECK(protocolFromPorts(Protocol::Tcp, 50000, 443) == Protocol::Tls);
    CHECK(protocolFromPorts(Protocol::Udp, 50000, 443) == Protocol::Quic);
    CHECK(protocolFromPorts(Protocol::Tcp, 50000, 40000) == Protocol::Unknown);
}
