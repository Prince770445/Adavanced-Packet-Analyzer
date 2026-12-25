// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include <cstdio>
#include <fstream>

#include "apa/capture/capture_reader.hpp"
#include "apa/capture/pcap_writer.hpp"
#include "test_helpers.hpp"

using namespace apa;

namespace {
std::size_t countPackets(const std::string& path, ReadStatus* final_status = nullptr, CaptureFileInfo* info = nullptr) {
    auto r = openCaptureFile(path);
    REQUIRE_MESSAGE(r.ok(), r.error().message);
    std::size_t n = 0;
    RawPacket p;
    ReadStatus st;
    while ((st = r.value()->next(p)) == ReadStatus::Ok) {
        CHECK(p.index == n + 1);
        ++n;
    }
    if (final_status) *final_status = st;
    if (info) *info = r.value()->info();
    return n;
}
}  // namespace

TEST_CASE("Format detection") {
    CHECK(detectCaptureFormat(test::fixture("basic_dpi.pcap")) == CaptureFormat::Pcap);
    CHECK(detectCaptureFormat(test::fixture("basic_dpi_be.pcap")) == CaptureFormat::Pcap);
    CHECK(detectCaptureFormat(test::fixture("basic_dpi_ns.pcap")) == CaptureFormat::Pcap);
    CHECK(detectCaptureFormat(test::fixture("basic_dpi.pcapng")) == CaptureFormat::PcapNg);
    CHECK(detectCaptureFormat(test::fixture("basic_dpi_be.pcapng")) == CaptureFormat::PcapNg);
    CHECK(detectCaptureFormat(test::fixture("garbage.pcap")) == CaptureFormat::Unknown);
    CHECK(detectCaptureFormat(test::fixture("does-not-exist.pcap")) == CaptureFormat::Unknown);
}

TEST_CASE("PCAP readers agree across byte order and resolution") {
    CaptureFileInfo le, be, ns;
    ReadStatus st;
    CHECK(countPackets(test::fixture("basic_dpi.pcap"), &st, &le) == 311);
    CHECK(st == ReadStatus::EndOfStream);
    CHECK(countPackets(test::fixture("basic_dpi_be.pcap"), &st, &be) == 311);
    CHECK(st == ReadStatus::EndOfStream);
    CHECK(countPackets(test::fixture("basic_dpi_ns.pcap"), &st, &ns) == 311);
    CHECK(st == ReadStatus::EndOfStream);
    CHECK_FALSE(le.big_endian);
    CHECK(be.big_endian);
    CHECK(ns.nanosecond_resolution);
    CHECK(le.link_type == LinkType::Ethernet);
    CHECK(le.snaplen == 262144);

    // Timestamps and bytes must be identical between the three encodings.
    auto a = openCaptureFile(test::fixture("basic_dpi.pcap"));
    auto b = openCaptureFile(test::fixture("basic_dpi_be.pcap"));
    auto c = openCaptureFile(test::fixture("basic_dpi_ns.pcap"));
    RawPacket pa, pb, pc;
    while (a.value()->next(pa) == ReadStatus::Ok) {
        REQUIRE(b.value()->next(pb) == ReadStatus::Ok);
        REQUIRE(c.value()->next(pc) == ReadStatus::Ok);
        CHECK(pa.data == pb.data);
        CHECK(pa.data == pc.data);
        CHECK(pa.timestamp == pb.timestamp);
        CHECK(pa.timestamp == pc.timestamp);
        CHECK(pa.original_length == pb.original_length);
    }
}

TEST_CASE("PCAPNG reader handles interfaces, resolutions, unknown blocks and simple packets") {
    CaptureFileInfo info;
    ReadStatus st;
    CHECK(countPackets(test::fixture("basic_dpi.pcapng"), &st, &info) == 312);
    CHECK(st == ReadStatus::EndOfStream);
    REQUIRE(info.interfaces.size() == 2);
    CHECK(info.interfaces[0].name == "eth0");
    CHECK(info.interfaces[1].name == "wlan0");
    CHECK(info.interfaces[1].ticks_per_second == 1000000000ull);
    CHECK(info.application == "generate_test_pcap.py");
    // Packets alternate between the two interfaces and keep identical timestamps to the pcap version.
    auto ng = openCaptureFile(test::fixture("basic_dpi.pcapng"));
    auto pc = openCaptureFile(test::fixture("basic_dpi.pcap"));
    RawPacket a, b;
    std::size_t n = 0;
    while (pc.value()->next(b) == ReadStatus::Ok) {
        REQUIRE(ng.value()->next(a) == ReadStatus::Ok);
        CHECK(a.data == b.data);
        CHECK(a.interface_id == n % 2);
        CHECK(a.timestamp.seconds == b.timestamp.seconds);
        CHECK(std::abs(static_cast<int64_t>(a.timestamp.nanos) - static_cast<int64_t>(b.timestamp.nanos)) < 1000);
        ++n;
    }
    // The trailing Simple Packet Block has no timestamp.
    REQUIRE(ng.value()->next(a) == ReadStatus::Ok);
    CHECK(a.timestamp.isZero());
    CHECK(ng.value()->next(a) == ReadStatus::EndOfStream);
    CHECK(countPackets(test::fixture("basic_dpi_be.pcapng"), &st) == 311);
}

TEST_CASE("Truncated, corrupt and empty captures are reported, never crash") {
    ReadStatus st;
    CHECK(countPackets(test::fixture("truncated.pcap"), &st) == 1);
    CHECK(st == ReadStatus::Truncated);
    CHECK(countPackets(test::fixture("truncated_header.pcap"), &st) == 1);
    CHECK(st == ReadStatus::Truncated);
    CHECK(countPackets(test::fixture("corrupt_length.pcap"), &st) == 1);
    CHECK(st == ReadStatus::Corrupt);
    CHECK(countPackets(test::fixture("empty.pcap"), &st) == 0);
    CHECK(st == ReadStatus::EndOfStream);
    std::size_t n = countPackets(test::fixture("pcapng_truncated.pcapng"), &st);
    CHECK(n > 0);
    CHECK(st == ReadStatus::Truncated);
    auto zero = openCaptureFile(test::fixture("zero_bytes.pcap"));
    CHECK_FALSE(zero.ok());
    CHECK(zero.error().code == ErrorCode::Truncated);
    auto garbage = openCaptureFile(test::fixture("garbage.pcap"));
    CHECK_FALSE(garbage.ok());
    CHECK(garbage.error().code == ErrorCode::InvalidFormat);
    auto missing = openCaptureFile(test::fixture("no-such-file.pcap"));
    CHECK_FALSE(missing.ok());
    CHECK(missing.error().code == ErrorCode::FileNotFound);
}

TEST_CASE("Random access readAt returns the same packet as sequential reading") {
    auto r = openCaptureFile(test::fixture("basic_dpi.pcapng"));
    std::vector<RawPacket> all;
    RawPacket p;
    while (r.value()->next(p) == ReadStatus::Ok) all.push_back(p);
    REQUIRE(all.size() > 10);
    RawPacket q;
    CHECK(r.value()->readAt(all[7].file_offset, q) == ReadStatus::Ok);
    CHECK(q.data == all[7].data);
    CHECK(q.timestamp == all[7].timestamp);
    auto r2 = openCaptureFile(test::fixture("basic_dpi_be.pcap"));
    std::vector<RawPacket> all2;
    while (r2.value()->next(p) == ReadStatus::Ok) all2.push_back(p);
    CHECK(r2.value()->readAt(all2.back().file_offset, q) == ReadStatus::Ok);
    CHECK(q.data == all2.back().data);
    CHECK(r2.value()->readAt(all2.back().file_offset + 3, q) != ReadStatus::Ok);  // misaligned offset -> no crash
}

TEST_CASE("PcapWriter round-trips packets and refuses to overwrite") {
    const std::string path = test::scratchPath("writer_roundtrip.pcap");
    std::remove(path.c_str());
    {
        PcapWriter w;
        PcapWriterOptions o;
        o.nanosecond_resolution = true;
        REQUIRE(w.open(path, o).ok());
        RawPacket p = test::rawPacket(test::ethernet(0x0800, test::ipv4(test::kClient, test::kServer, 6, test::tcp(test::kClient, test::kServer, 1, 2, 3, 4, 0x02))), 1, 1700000000, 123456789);
        p.original_length = 9000;  // sliced packet keeps its original length
        REQUIRE(w.write(p).ok());
        REQUIRE(w.close().ok());
        CHECK(w.packetsWritten() == 1);
    }
    {
        PcapWriter w;
        PcapWriterOptions o;
        CHECK(w.open(path, o).code == ErrorCode::OutputExists);
        o.allow_overwrite = true;
        CHECK(w.open(test::scratchPath("dir_does_not_exist/x/y.pcap"), o).code == ErrorCode::FileOpenFailed);
    }
    auto r = openCaptureFile(path);
    REQUIRE(r.ok());
    CHECK(r.value()->info().nanosecond_resolution);
    RawPacket back;
    REQUIRE(r.value()->next(back) == ReadStatus::Ok);
    CHECK(back.original_length == 9000);
    CHECK(back.timestamp.nanos == 123456789u);
    CHECK(back.data.size() == 54);
    CHECK(r.value()->next(back) == ReadStatus::EndOfStream);
    std::remove(path.c_str());
}
