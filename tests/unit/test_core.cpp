// SPDX-License-Identifier: MIT
#include <doctest/doctest.h>

#include "apa/core/byte_view.hpp"
#include "apa/core/ip_address.hpp"
#include "apa/core/sanitize.hpp"
#include "apa/core/timestamp.hpp"

using namespace apa;

TEST_CASE("ByteView bounds checking never reads outside the buffer") {
    const uint8_t data[] = {0x01, 0x02, 0x03, 0x04, 0x05};
    ByteView v(data, sizeof data);
    CHECK(v.u8(0) == 0x01);
    CHECK(v.u8(4) == 0x05);
    CHECK_FALSE(v.u8(5).has_value());
    CHECK(v.be16(0) == 0x0102);
    CHECK(v.le16(0) == 0x0201);
    CHECK(v.be32(1) == 0x02030405u);
    CHECK_FALSE(v.be32(2).has_value());
    CHECK_FALSE(v.be64(0).has_value());
    CHECK(v.be24(2) == 0x030405u);
    CHECK_FALSE(v.sub(3, 3).has_value());
    CHECK(v.sub(3, 2)->size() == 2);
    CHECK(v.from(5)->empty());
    CHECK_FALSE(v.from(6).has_value());
    // Overflow-safe has(): huge length must not wrap around.
    CHECK_FALSE(v.has(1, static_cast<std::size_t>(-1)));
    CHECK_FALSE(v.has(static_cast<std::size_t>(-1), 1));
    ByteView empty;
    CHECK(empty.empty());
    CHECK_FALSE(empty.u8(0).has_value());
    CHECK(empty.first(10).empty());
}

TEST_CASE("ByteCursor advances and reports failure") {
    const uint8_t data[] = {0xAA, 0xBB, 0xCC};
    ByteCursor c{ByteView(data, 3)};
    CHECK(c.u8() == 0xAA);
    CHECK(c.be16() == 0xBBCC);
    CHECK(c.remaining() == 0);
    CHECK_FALSE(c.u8().has_value());
    CHECK(c.failed());
}

TEST_CASE("IPv4 parsing and formatting") {
    auto a = IpAddress::parse("192.168.1.100");
    REQUIRE(a.has_value());
    CHECK(a->isV4());
    CHECK(a->toString() == "192.168.1.100");
    CHECK(a->isPrivate());
    CHECK(a->v4HostOrder() == 0xC0A80164u);
    CHECK_FALSE(IpAddress::parse("256.1.1.1").has_value());
    CHECK_FALSE(IpAddress::parse("1.2.3").has_value());
    CHECK_FALSE(IpAddress::parse("1.2.3.4.5").has_value());
    CHECK_FALSE(IpAddress::parse("abc").has_value());
    CHECK_FALSE(IpAddress::parse("").has_value());
    CHECK_FALSE(IpAddress::parse("999.999.999.999").has_value());
    CHECK(IpAddress::parse("8.8.8.8")->isPrivate() == false);
    CHECK(IpAddress::parse("224.0.0.251")->isMulticast());
}

TEST_CASE("IPv6 parsing and canonical formatting") {
    auto a = IpAddress::parse("2001:db8:0:0:0:0:0:1");
    REQUIRE(a.has_value());
    CHECK(a->isV6());
    CHECK(a->toString() == "2001:db8::1");
    CHECK(IpAddress::parse("::1")->toString() == "::1");
    CHECK(IpAddress::parse("::")->toString() == "::");
    CHECK(IpAddress::parse("fe80::1%eth0")->toString() == "fe80::1");
    CHECK(IpAddress::parse("[2001:db8::2]")->toString() == "2001:db8::2");
    CHECK(IpAddress::parse("::ffff:192.0.2.1")->toString() == "::ffff:c000:201");
    CHECK(IpAddress::parse("2001:0db8:0000:0000:0001:0000:0000:0001")->toString() == "2001:db8::1:0:0:1");
    CHECK_FALSE(IpAddress::parse("1:2:3:4:5:6:7:8:9").has_value());
    CHECK_FALSE(IpAddress::parse("1::2::3").has_value());
    CHECK_FALSE(IpAddress::parse("12345::").has_value());
    CHECK(IpAddress::parse("fe80::1")->isPrivate());
    CHECK(IpAddress::parse("fc00::1")->isPrivate());
    CHECK(IpAddress::parse("ff02::1")->isMulticast());
}

TEST_CASE("CIDR ranges") {
    auto r = CidrRange::parse("192.168.0.0/16");
    REQUIRE(r.has_value());
    CHECK(r->contains(*IpAddress::parse("192.168.44.3")));
    CHECK_FALSE(r->contains(*IpAddress::parse("192.169.0.1")));
    CHECK_FALSE(r->contains(*IpAddress::parse("2001:db8::1")));
    CHECK(CidrRange::parse("10.1.2.3/8")->toString() == "10.0.0.0/8");
    CHECK(CidrRange::parse("10.1.2.3")->prefixLength() == 32);
    CHECK(CidrRange::parse("2001:db8::/32")->contains(*IpAddress::parse("2001:db8:ffff::1")));
    CHECK_FALSE(CidrRange::parse("2001:db8::/32")->contains(*IpAddress::parse("2001:db9::1")));
    CHECK_FALSE(CidrRange::parse("10.0.0.0/33").has_value());
    CHECK_FALSE(CidrRange::parse("10.0.0.0/").has_value());
    CHECK_FALSE(CidrRange::parse("10.0.0.0/x").has_value());
    CHECK(CidrRange::parse("1.2.3.4/0")->contains(*IpAddress::parse("200.1.1.1")));
}

TEST_CASE("Timestamps") {
    Timestamp t = Timestamp::fromMicros(1700000000, 337777);
    CHECK(t.seconds == 1700000000);
    CHECK(t.nanos == 337777000u);
    CHECK(t.toEpochString() == "1700000000.337777");
    CHECK(t.toIsoString() == "2023-11-14 22:13:20.337777000");
    Timestamp u = Timestamp::fromMicros(1700000000, 1500000);  // overflowing fraction normalises
    CHECK(u.seconds == 1700000001);
    CHECK(u.nanos == 500000000u);
    CHECK(secondsBetween(t, u) == doctest::Approx(1.162223));
    CHECK(Timestamp::fromTotalNanos(-1).seconds == -1);
    CHECK(Timestamp::fromTotalNanos(-1).nanos == 999999999u);
    CHECK(formatBytes(1536) == "1.50 KiB");
    CHECK(formatBytes(10) == "10 B");
    CHECK(formatDuration(0.25) == "250 ms");
}

TEST_CASE("Sanitising untrusted strings") {
    CHECK(sanitizeForDisplay("abc\x1b[31m") == "abc\\x1B[31m");
    CHECK(sanitizeForDisplay(std::string(10, 'a'), 4) == "aaaa...");
    CHECK(isPlausibleHostname("www.example.com"));
    CHECK(isPlausibleHostname("xn--bcher-kva.example"));
    CHECK_FALSE(isPlausibleHostname("www..example.com"));
    CHECK_FALSE(isPlausibleHostname("bad host.com"));
    CHECK_FALSE(isPlausibleHostname(std::string(64, 'a') + ".com"));
    CHECK_FALSE(isPlausibleHostname(""));
    CHECK(escapeHtml("<a href=\"x\">&</a>") == "&lt;a href=&quot;x&quot;&gt;&amp;&lt;/a&gt;");
    CHECK(escapeCsv("plain") == "plain");
    CHECK(escapeCsv("a,b") == "\"a,b\"");
    CHECK(escapeCsv("say \"hi\"") == "\"say \"\"hi\"\"\"");
    CHECK(escapeCsv("=cmd()") == "'=cmd()");
    CHECK(escapeJson("a\"b\\c\n") == "a\\\"b\\\\c\\n");
    CHECK(toLowerAscii("MiXeD") == "mixed");
    const uint8_t raw[] = {0xde, 0xad};
    CHECK(toHex(raw) == "dead");
}
