// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include "apa/parsers/app_detector.hpp"
#include "apa/parsers/packet_parser.hpp"
#include "test_helpers.hpp"

using namespace apa;
using namespace test;

namespace {
bool hasWarning(const ParsedPacket& p, ParseWarning::Code code) {
    for (const auto& w : p.warnings)
        if (w.code == code) return true;
    return false;
}
}  // namespace

TEST_CASE("Ethernet/IPv4/TCP parsing with valid checksums") {
    PacketParser parser;
    std::vector<uint8_t> opts = {2, 4, 0x05, 0xB4, 1, 3, 3, 7};  // MSS 1460, NOP, window scale 7
    auto raw = rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 443, 1000, 2000, 0x18, bytes("hello"), opts))));
    ParsedPacket p = parser.parse(raw);
    REQUIRE(p.has_link);
    CHECK(p.link.protocol == Protocol::Ethernet);
    CHECK(p.link.src_mac.toString() == "00:11:22:33:44:55");
    CHECK(p.link.dst_mac.toString() == "aa:bb:cc:dd:ee:ff");
    CHECK(p.link.ethertype == 0x0800);
    REQUIRE(p.has_network);
    CHECK(p.network.version == 4);
    CHECK(p.network.src.toString() == "192.168.1.100");
    CHECK(p.network.dst.toString() == "142.250.185.110");
    CHECK(p.network.ttl == 64);
    CHECK(p.network.dont_fragment);
    CHECK(p.network.checksum_valid == true);
    REQUIRE(p.has_transport);
    CHECK(p.transport.protocol == Protocol::Tcp);
    CHECK(p.transport.src_port == 50000);
    CHECK(p.transport.dst_port == 443);
    CHECK(p.transport.seq == 1000);
    CHECK(p.transport.ack == 2000);
    CHECK(p.transport.flags == 0x18);
    CHECK(p.transport.header_length == 28);
    CHECK(p.transport.options.mss == 1460);
    CHECK(p.transport.options.window_scale == 7);
    CHECK(p.transport.checksum_valid == true);
    CHECK(p.payload_length == 5);
    CHECK(p.payload().asStringView() == "hello");
    CHECK(p.top_protocol == Protocol::Tcp);
    CHECK(p.warnings.empty());
}

TEST_CASE("Ethernet padding is excluded from the payload") {
    PacketParser parser;
    auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 2, 0, 0, 0x02)));
    while (frame.size() < 60) frame.push_back(0);  // minimum Ethernet frame padding
    ParsedPacket p = parser.parse(rawPacket(frame));
    CHECK(p.payload_length == 0);
    CHECK(p.transport.checksum_valid == true);
}

TEST_CASE("UDP + VLAN + checksum verification") {
    PacketParser parser;
    auto frame = ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 5555, 53, dnsQuery(1, "www.google.com"))), {100});
    ParsedPacket p = parser.parse(rawPacket(frame));
    CHECK(p.link.vlan_count == 1);
    CHECK(p.link.vlan_ids[0] == 100);
    CHECK(p.top_protocol == Protocol::Udp);
    CHECK(p.transport.dst_port == 53);
    CHECK(p.transport.checksum_valid == true);
    CHECK(p.payload_length == dnsQuery(1, "www.google.com").size());
    auto qinq = ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 5555, 53, dnsQuery(1, "a.b"))), {200, 300});
    ParsedPacket q = parser.parse(rawPacket(qinq));
    CHECK(q.link.vlan_count == 2);
    CHECK(q.link.vlan_ids[1] == 300);
    CHECK(q.has_transport);
}

TEST_CASE("Bad checksums are flagged but parsing continues") {
    PacketParser parser;
    auto seg = tcp(kClient, kServer, 1, 2, 0, 0, 0x02);
    seg[16] ^= 0x55;
    auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, seg));
    frame[14 + 10] ^= 0x01;  // corrupt IP checksum too
    ParsedPacket p = parser.parse(rawPacket(frame));
    CHECK(p.has_transport);
    CHECK(p.network.checksum_valid == false);
    CHECK(p.transport.checksum_valid == false);
    CHECK(hasWarning(p, ParseWarning::Code::BadChecksum));
    PacketParser lenient(PacketParserOptions{false});
    ParsedPacket q = lenient.parse(rawPacket(frame));
    CHECK_FALSE(q.network.checksum_valid.has_value());
}

TEST_CASE("ARP and ICMP") {
    PacketParser parser;
    std::vector<uint8_t> arp = {0, 1, 8, 0, 6, 4, 0, 1, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 192, 168, 1, 100, 0, 0, 0, 0, 0, 0, 192, 168, 1, 1};
    ParsedPacket p = parser.parse(rawPacket(ethernet(0x0806, arp)));
    REQUIRE(p.arp.has_value());
    CHECK(p.arp->opcode == 1);
    CHECK(p.arp->sender_ip.toString() == "192.168.1.100");
    CHECK(p.arp->target_ip.toString() == "192.168.1.1");
    CHECK(p.top_protocol == Protocol::Arp);
    CHECK(summarizePacket(p, nullptr) == "Who has 192.168.1.1? Tell 192.168.1.100");

    std::vector<uint8_t> icmp = {8, 0, 0, 0, 0x12, 0x34, 0, 7, 'a', 'b', 'c', 'd'};
    const uint16_t c = internetChecksum(icmp.data(), icmp.size());
    icmp[2] = static_cast<uint8_t>(c >> 8);
    icmp[3] = static_cast<uint8_t>(c);
    ParsedPacket q = parser.parse(rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 1, icmp))));
    REQUIRE(q.icmp.has_value());
    CHECK(q.icmp->type == 8);
    CHECK(q.icmp->identifier == 0x1234);
    CHECK(q.icmp->sequence == 7);
    CHECK(q.top_protocol == Protocol::Icmp);
    CHECK(q.payload_length == 4);
}

TEST_CASE("IPv6 with extension headers and fragments") {
    PacketParser parser;
    std::vector<uint8_t> v6;
    put32(v6, 0x60000000u);
    std::vector<uint8_t> hbh = {17, 0, 1, 2, 0, 0, 0, 0};
    std::vector<uint8_t> payload = {0x00, 0x35, 0x00, 0x35, 0x00, 0x0c, 0x00, 0x00, 'a', 'b', 'c', 'd'};
    put16(v6, static_cast<uint16_t>(hbh.size() + payload.size()));
    v6.push_back(0);   // next header: hop-by-hop
    v6.push_back(64);
    for (int i = 0; i < 16; ++i) v6.push_back(static_cast<uint8_t>(i == 0 ? 0x20 : (i == 15 ? 1 : 0)));
    for (int i = 0; i < 16; ++i) v6.push_back(static_cast<uint8_t>(i == 0 ? 0x20 : (i == 15 ? 2 : 0)));
    append(v6, hbh);
    append(v6, payload);
    ParsedPacket p = parser.parse(rawPacket(ethernet(0x86DD, v6)));
    REQUIRE(p.has_network);
    CHECK(p.network.version == 6);
    CHECK(p.network.src.toString() == "2000::1");
    CHECK(p.network.ip_protocol == 17);
    CHECK(p.network.extension_headers.size() == 1);
    CHECK(p.network.header_length == 48);
    REQUIRE(p.has_transport);
    CHECK(p.transport.dst_port == 53);
    CHECK(p.payload_length == 4);

    // Non-first fragment: transport must not be parsed.
    std::vector<uint8_t> frag;
    put32(frag, 0x60000000u);
    put16(frag, 8 + 10);
    frag.push_back(44);
    frag.push_back(64);
    for (int i = 0; i < 32; ++i) frag.push_back(static_cast<uint8_t>(i == 15 ? 1 : 0));
    frag.push_back(6); frag.push_back(0);
    put16(frag, static_cast<uint16_t>(1200 | 0));
    put32(frag, 0xABCDu);
    for (int i = 0; i < 10; ++i) frag.push_back(0xEE);
    ParsedPacket f = parser.parse(rawPacket(ethernet(0x86DD, frag)));
    CHECK(f.has_network);
    CHECK_FALSE(f.has_transport);
    CHECK(f.network.isFragment());
    CHECK(f.network.fragment_offset == 1200);
    CHECK(hasWarning(f, ParseWarning::Code::Fragment));
}

TEST_CASE("IPv4 fragments: only the first fragment carries the transport header") {
    PacketParser parser;
    auto seg = udp(kClient, kDns, 1000, 2000, std::vector<uint8_t>(100, 'x'));
    ParsedPacket first = parser.parse(rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 17, seg, 0x2000))));
    CHECK(first.has_transport);
    CHECK(first.network.isFirstFragment());
    ParsedPacket second = parser.parse(rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 17, std::vector<uint8_t>(60, 'y'), 0x0000 | (1480 / 8)))));
    CHECK_FALSE(second.has_transport);
    CHECK(second.network.fragment_offset == 1480);
    CHECK(second.payload_length == 60);
}

TEST_CASE("Malformed headers produce warnings instead of crashes") {
    PacketParser parser;
    SUBCASE("truncated ethernet") {
        ParsedPacket p = parser.parse(rawPacket({1, 2, 3}));
        CHECK_FALSE(p.has_network);
        CHECK(hasWarning(p, ParseWarning::Code::TruncatedHeader));
    }
    SUBCASE("bad IHL") {
        auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 2, 0, 0, 2)));
        frame[14] = 0x43;
        ParsedPacket p = parser.parse(rawPacket(frame));
        CHECK_FALSE(p.has_network);
        CHECK(hasWarning(p, ParseWarning::Code::BadHeaderLength));
    }
    SUBCASE("IP version 7") {
        auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 2, 0, 0, 2)));
        frame[14] = 0x75;
        ParsedPacket p = parser.parse(rawPacket(frame));
        CHECK_FALSE(p.has_network);
        CHECK(hasWarning(p, ParseWarning::Code::BadVersion));
    }
    SUBCASE("TCP data offset too small / too large") {
        auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 2, 0, 0, 2)));
        frame[14 + 20 + 12] = 0x20;
        ParsedPacket p = parser.parse(rawPacket(frame));
        CHECK_FALSE(p.has_transport);
        CHECK(hasWarning(p, ParseWarning::Code::BadHeaderLength));
        frame[14 + 20 + 12] = 0xF0;
        ParsedPacket q = parser.parse(rawPacket(frame));
        CHECK(q.has_transport);  // ports are still available
        CHECK(hasWarning(q, ParseWarning::Code::TruncatedHeader));
    }
    SUBCASE("UDP length smaller than header") {
        auto frame = ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 1, 2, bytes("abc"))));
        frame[14 + 20 + 4] = 0;
        frame[14 + 20 + 5] = 3;
        ParsedPacket p = parser.parse(rawPacket(frame));
        CHECK(p.has_transport);
        CHECK(hasWarning(p, ParseWarning::Code::BadTotalLength));
    }
    SUBCASE("total length larger than frame (not sliced) is a warning") {
        auto frame = ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 2, 0, 0, 2)));
        frame[14 + 2] = 0x10;
        ParsedPacket p = parser.parse(rawPacket(frame));
        CHECK(p.has_transport);
        CHECK(hasWarning(p, ParseWarning::Code::BadTotalLength));
    }
    SUBCASE("unknown ethertype and link type") {
        ParsedPacket p = parser.parse(rawPacket(ethernet(0x1234, std::vector<uint8_t>(20, 0))));
        CHECK_FALSE(p.has_network);
        CHECK(hasWarning(p, ParseWarning::Code::UnknownEtherType));
        ParsedPacket q = parser.parse(rawPacket(std::vector<uint8_t>(40, 0), 1, 0, 0, LinkType::Unknown));
        CHECK(hasWarning(q, ParseWarning::Code::UnknownLinkType));
    }
    SUBCASE("empty packet") {
        ParsedPacket p = parser.parse(rawPacket({}));
        CHECK_FALSE(p.has_link == false);
        CHECK(summarizePacket(p, nullptr).size() > 0);
    }
}

TEST_CASE("Linux cooked, raw IP and loopback link types") {
    PacketParser parser;
    std::vector<uint8_t> sll = {0, 4, 0, 1, 0, 6, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0, 0, 0x08, 0x00};
    append(sll, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 443, 0, 0, 2)));
    ParsedPacket p = parser.parse(rawPacket(sll, 1, 0, 0, LinkType::LinuxSll));
    CHECK(p.link.protocol == Protocol::LinuxCooked);
    CHECK(p.has_transport);
    CHECK(p.transport.dst_port == 443);

    ParsedPacket r = parser.parse(rawPacket(ipv4(kClient, kServer, 6, tcp(kClient, kServer, 1, 80, 0, 0, 2)), 1, 0, 0, LinkType::Raw));
    CHECK(r.has_transport);
    CHECK(r.transport.dst_port == 80);

    std::vector<uint8_t> loop = {2, 0, 0, 0};
    append(loop, ipv4(kClient, kServer, 17, udp(kClient, kServer, 1, 53, bytes("x"))));
    ParsedPacket l = parser.parse(rawPacket(loop, 1, 0, 0, LinkType::Null));
    CHECK(l.has_transport);
    CHECK(l.transport.protocol == Protocol::Udp);
}

TEST_CASE("Packet summaries") {
    PacketParser parser;
    ParsedPacket p = parser.parse(rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 443, 5, 0, 0x02)))));
    CHECK(summarizePacket(p, nullptr) == "50000 -> 443 [SYN] Seq=5 Win=65535 Len=0");
    ParsedPacket q = parser.parse(rawPacket(ethernet(0x0800, ipv4(kClient, kServer, 6, tcp(kClient, kServer, 50000, 443, 5, 9, 0x11)))));
    CHECK(summarizePacket(q, nullptr) == "50000 -> 443 [ACK, FIN] Seq=5 Ack=9 Win=65535 Len=0");
}
