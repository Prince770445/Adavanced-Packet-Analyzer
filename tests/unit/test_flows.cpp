// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include "apa/flows/flow_table.hpp"
#include "apa/flows/tcp_reassembler.hpp"
#include "apa/parsers/packet_parser.hpp"
#include "test_helpers.hpp"

using namespace apa;
using namespace test;

namespace {
RawPacket tcpPacket(const uint8_t* src, const uint8_t* dst, uint16_t sp, uint16_t dp, uint32_t seq, uint32_t ack, uint8_t flags, std::vector<uint8_t> payload = {}, int64_t t = 1700000000) {
    static uint64_t index = 0;
    return rawPacket(ethernet(0x0800, ipv4(src, dst, 6, tcp(src, dst, sp, dp, seq, ack, flags, payload))), ++index, t);
}
}  // namespace

TEST_CASE("FlowKey is direction independent") {
    PacketParser parser;
    RawPacket a = tcpPacket(kClient, kServer, 50000, 443, 1, 0, 0x02);
    RawPacket b = tcpPacket(kServer, kClient, 443, 50000, 1, 2, 0x12);
    ParsedPacket pa = parser.parse(a), pb = parser.parse(b);
    FlowKey ka, kb;
    bool sa = false, sb = false;
    REQUIRE(FlowKey::fromPacket(pa, ka, sa));
    REQUIRE(FlowKey::fromPacket(pb, kb, sb));
    CHECK(ka == kb);
    CHECK(ka.hash() == kb.hash());
    CHECK(sa != sb);
}

TEST_CASE("FlowTracker: initiator detection, direction, TCP state machine and counters") {
    PacketParser parser;
    FlowTracker tracker;
    FlowTracker::Update u;
    auto feed = [&](RawPacket p) {
        ParsedPacket parsed = parser.parse(p);
        REQUIRE(tracker.track(parsed, u));
        return u;
    };
    feed(tcpPacket(kClient, kServer, 50000, 443, 100, 0, 0x02));
    CHECK(u.created);
    CHECK(u.direction == FlowDirection::Forward);
    CHECK(u.flow->tcp_state == TcpConnState::SynSent);
    feed(tcpPacket(kServer, kClient, 443, 50000, 500, 101, 0x12));
    CHECK_FALSE(u.created);
    CHECK(u.direction == FlowDirection::Reverse);
    CHECK(u.flow->tcp_state == TcpConnState::SynReceived);
    feed(tcpPacket(kClient, kServer, 50000, 443, 101, 501, 0x10));
    CHECK(u.flow->tcp_state == TcpConnState::Established);
    feed(tcpPacket(kClient, kServer, 50000, 443, 101, 501, 0x18, bytes("hello")));
    CHECK(u.flow->packets_forward == 3);
    CHECK(u.flow->packets_reverse == 1);
    CHECK(u.flow->tcp_forward.next_seq == 106);
    // Retransmission of the same data
    feed(tcpPacket(kClient, kServer, 50000, 443, 101, 501, 0x18, bytes("hello")));
    CHECK(u.retransmission);
    CHECK(u.flow->retransmissions() == 1);
    // Out-of-order: segment at 116 arrives before 106..116
    feed(tcpPacket(kClient, kServer, 50000, 443, 116, 501, 0x18, bytes("0123456789")));
    CHECK(u.out_of_order);
    feed(tcpPacket(kClient, kServer, 50000, 443, 106, 501, 0x18, bytes("abcdefghij")));
    CHECK(u.out_of_order);
    CHECK_FALSE(u.retransmission);
    CHECK(u.flow->outOfOrder() == 2);
    // Keep-alive probe
    feed(tcpPacket(kClient, kServer, 50000, 443, 125, 501, 0x10));
    CHECK(u.keep_alive);
    // Orderly close
    feed(tcpPacket(kClient, kServer, 50000, 443, 126, 501, 0x11));
    CHECK(u.flow->tcp_state == TcpConnState::FinWait);
    feed(tcpPacket(kServer, kClient, 443, 50000, 501, 127, 0x11));
    CHECK(u.flow->tcp_state == TcpConnState::Closing);
    feed(tcpPacket(kClient, kServer, 50000, 443, 127, 502, 0x10));
    CHECK(u.flow->tcp_state == TcpConnState::Closed);
    CHECK(u.flow->closed);
    CHECK(u.flow->initiator().toString() == "192.168.1.100");
    CHECK(u.flow->responderPort() == 443);
    CHECK(tracker.table().size() == 1);
}

TEST_CASE("Flow seen mid-stream from the server side picks the server port heuristic") {
    PacketParser parser;
    FlowTracker tracker;
    FlowTracker::Update u;
    RawPacket rp = tcpPacket(kServer, kClient, 443, 50000, 9, 9, 0x18, bytes("data"));
    ParsedPacket p = parser.parse(rp);
    REQUIRE(tracker.track(p, u));
    CHECK(u.flow->initiator().toString() == "192.168.1.100");
    CHECK(u.direction == FlowDirection::Reverse);
    CHECK(u.flow->tcp_state == TcpConnState::MidStream);
    RawPacket rr = tcpPacket(kServer, kClient, 443, 50000, 13, 9, 0x14);
    ParsedPacket r = parser.parse(rr);
    REQUIRE(tracker.track(r, u));
    CHECK(u.flow->tcp_state == TcpConnState::Reset);
}

TEST_CASE("Flow expiry is driven by capture time and is deterministic") {
    PacketParser parser;
    FlowTableLimits limits;
    limits.udp_timeout_s = 10;
    FlowTracker tracker(limits);
    FlowTracker::Update u;
    auto udpPacket = [&](int64_t t) { return rawPacket(ethernet(0x0800, ipv4(kClient, kDns, 17, udp(kClient, kDns, 4000, 53, dnsQuery(1, "x.y")))), 1, t); };
    // ParsedPacket refers to the RawPacket it was parsed from: keep the packets alive.
    RawPacket ra = udpPacket(1000), rb = udpPacket(1005), rc = udpPacket(1020);
    ParsedPacket a = parser.parse(ra);
    REQUIRE(tracker.track(a, u));
    CHECK(u.created);
    const uint64_t first_id = u.flow->id;
    ParsedPacket b = parser.parse(rb);
    REQUIRE(tracker.track(b, u));
    CHECK_FALSE(u.created);
    CHECK(u.flow->id == first_id);
    ParsedPacket c = parser.parse(rc);  // idle 15 s > 10 s -> new flow
    REQUIRE(tracker.track(c, u));
    CHECK(u.created);
    CHECK(u.flow->id != first_id);
    CHECK(tracker.table().totalEvicted() == 1);
}

TEST_CASE("FlowTable evicts least recently used flows when full") {
    FlowTableLimits limits;
    limits.max_flows = 3;
    FlowTable table(limits);
    int evicted = 0;
    table.setEvictCallback([&](Flow&) { ++evicted; });
    Timestamp t{1, 0};
    bool created;
    for (int i = 0; i < 5; ++i) {
        FlowKey k;
        k.addr_a = IpAddress::v4(static_cast<uint32_t>(i));
        k.addr_b = IpAddress::v4(99);
        k.ip_protocol = 6;
        table.getOrCreate(k, t, created);
        CHECK(created);
    }
    CHECK(table.size() == 3);
    CHECK(evicted == 2);
    table.flush();
    CHECK(table.size() == 0);
    CHECK(evicted == 5);
}

TEST_CASE("TcpReassembler orders, de-duplicates and bounds segments") {
    TcpReassembler r;
    r.start(1000);
    CHECK(r.add(1010, ByteView(bytes("CCCCC"))) == TcpReassembler::Result::Buffered);
    CHECK(r.add(1005, ByteView(bytes("BBBBB"))) == TcpReassembler::Result::Buffered);
    CHECK(r.contiguous().empty());
    CHECK(r.add(1000, ByteView(bytes("AAAAA"))) == TcpReassembler::Result::Appended);
    CHECK(r.contiguous().asStringView() == "AAAAABBBBBCCCCC");
    CHECK(r.nextSeq() == 1015);
    CHECK(r.add(1005, ByteView(bytes("BBBBB"))) == TcpReassembler::Result::Duplicate);
    CHECK(r.add(1013, ByteView(bytes("CCDD"))) == TcpReassembler::Result::Appended);  // partial overlap trimmed
    CHECK(r.contiguous().asStringView() == "AAAAABBBBBCCCCCDD");
    r.consume(5);
    CHECK(r.contiguous().asStringView() == "BBBBBCCCCCDD");
    CHECK(r.nextSeq() == 1017);
    // Wrap-around sequence numbers
    TcpReassembler w;
    w.start(0xFFFFFFF0u);
    CHECK(w.add(0xFFFFFFF0u, ByteView(std::vector<uint8_t>(16, 'x'))) == TcpReassembler::Result::Appended);
    CHECK(w.add(0, ByteView(bytes("yy"))) == TcpReassembler::Result::Appended);
    CHECK(w.contiguous().size() == 18);
    // Bounded buffering
    TcpReassembler::Limits lim;
    lim.max_pending_bytes = 100;
    lim.max_stream_bytes = 50;
    TcpReassembler b(lim);
    b.start(0);
    CHECK(b.add(1000, ByteView(std::vector<uint8_t>(200, 'z'))) == TcpReassembler::Result::Overflow);
    CHECK(b.add(0, ByteView(std::vector<uint8_t>(80, 'q'))) == TcpReassembler::Result::Overflow);
    CHECK(b.contiguous().size() == 50);
    CHECK(b.overflowed());
}
