// SPDX-License-Identifier: MIT
// Shared helpers for unit tests: packet builders with valid checksums and fixture lookup.
#pragma once

#include <cstdint>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>

#include "apa/capture/packet.hpp"
#include "apa/core/file_util.hpp"
#include "apa/parsers/packet_parser.hpp"

namespace test {

inline std::string fixtureDir() {
    if (const char* env = std::getenv("APA_FIXTURES")) return env;
    return "tests/fixtures";
}

inline std::string fixture(const std::string& name) { return fixtureDir() + "/" + name; }

// Scratch files written by tests go to a per-process directory under the system temp directory,
// so running the test binary never leaves files in the current working directory.
inline std::string scratchPath(const std::string& name) {
    static const std::filesystem::path dir = [] {
        std::filesystem::path d = std::filesystem::temp_directory_path() / "apa-unit-tests";
        std::error_code ec;
        std::filesystem::create_directories(d, ec);
        return d;
    }();
    return (dir / name).string();
}

inline void put16(std::vector<uint8_t>& v, uint16_t x) {
    v.push_back(static_cast<uint8_t>(x >> 8));
    v.push_back(static_cast<uint8_t>(x));
}
inline void put32(std::vector<uint8_t>& v, uint32_t x) {
    put16(v, static_cast<uint16_t>(x >> 16));
    put16(v, static_cast<uint16_t>(x));
}
inline void append(std::vector<uint8_t>& v, const std::vector<uint8_t>& w) { v.insert(v.end(), w.begin(), w.end()); }
inline std::vector<uint8_t> bytes(const std::string& s) { return {s.begin(), s.end()}; }

inline std::vector<uint8_t> ethernet(uint16_t ethertype, const std::vector<uint8_t>& payload, std::vector<uint16_t> vlans = {}) {
    std::vector<uint8_t> v = {0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55};
    for (std::size_t i = 0; i < vlans.size(); ++i) {
        put16(v, (vlans.size() == 2 && i == 0) ? 0x88A8 : 0x8100);
        put16(v, vlans[i]);
    }
    put16(v, ethertype);
    append(v, payload);
    return v;
}

inline std::vector<uint8_t> ipv4(const uint8_t src[4], const uint8_t dst[4], uint8_t proto, const std::vector<uint8_t>& payload, uint16_t flags_frag = 0x4000, uint16_t ident = 1) {
    std::vector<uint8_t> h;
    h.push_back(0x45);
    h.push_back(0);
    put16(h, static_cast<uint16_t>(20 + payload.size()));
    put16(h, ident);
    put16(h, flags_frag);
    h.push_back(64);
    h.push_back(proto);
    put16(h, 0);
    h.insert(h.end(), src, src + 4);
    h.insert(h.end(), dst, dst + 4);
    const uint16_t c = apa::internetChecksum(h.data(), h.size());
    h[10] = static_cast<uint8_t>(c >> 8);
    h[11] = static_cast<uint8_t>(c);
    append(h, payload);
    return h;
}

inline uint16_t pseudoChecksum(const uint8_t* src, const uint8_t* dst, std::size_t addr_len, uint8_t proto, const std::vector<uint8_t>& seg) {
    uint32_t sum = 0;
    for (std::size_t i = 0; i + 1 < addr_len; i += 2) {
        sum += static_cast<uint32_t>((src[i] << 8) | src[i + 1]);
        sum += static_cast<uint32_t>((dst[i] << 8) | dst[i + 1]);
    }
    sum += proto;
    sum += static_cast<uint32_t>(seg.size() & 0xFFFF);
    if (addr_len == 16) sum += static_cast<uint32_t>(seg.size() >> 16);
    return apa::internetChecksum(seg.data(), seg.size(), sum);
}

inline std::vector<uint8_t> tcp(const uint8_t src[4], const uint8_t dst[4], uint16_t sport, uint16_t dport, uint32_t seq, uint32_t ack, uint8_t flags, const std::vector<uint8_t>& payload = {}, const std::vector<uint8_t>& options = {}) {
    std::vector<uint8_t> h;
    put16(h, sport);
    put16(h, dport);
    put32(h, seq);
    put32(h, ack);
    std::vector<uint8_t> opts = options;
    while (opts.size() % 4) opts.push_back(0);
    h.push_back(static_cast<uint8_t>((5 + opts.size() / 4) << 4));
    h.push_back(flags);
    put16(h, 65535);
    put16(h, 0);
    put16(h, 0);
    append(h, opts);
    append(h, payload);
    const uint16_t c = pseudoChecksum(src, dst, 4, 6, h);
    h[16] = static_cast<uint8_t>(c >> 8);
    h[17] = static_cast<uint8_t>(c);
    return h;
}

inline std::vector<uint8_t> udp(const uint8_t src[4], const uint8_t dst[4], uint16_t sport, uint16_t dport, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> h;
    put16(h, sport);
    put16(h, dport);
    put16(h, static_cast<uint16_t>(8 + payload.size()));
    put16(h, 0);
    append(h, payload);
    uint16_t c = pseudoChecksum(src, dst, 4, 17, h);
    if (c == 0) c = 0xFFFF;
    h[6] = static_cast<uint8_t>(c >> 8);
    h[7] = static_cast<uint8_t>(c);
    return h;
}

inline std::vector<uint8_t> tlsClientHello(const std::string& sni, const std::vector<std::string>& alpn = {"h2", "http/1.1"}, bool ech = false) {
    std::vector<uint8_t> ext;
    if (!sni.empty()) {
        std::vector<uint8_t> entry;
        entry.push_back(0);
        put16(entry, static_cast<uint16_t>(sni.size()));
        append(entry, bytes(sni));
        std::vector<uint8_t> list;
        put16(list, static_cast<uint16_t>(entry.size()));
        append(list, entry);
        put16(ext, 0);
        put16(ext, static_cast<uint16_t>(list.size()));
        append(ext, list);
    }
    if (!alpn.empty()) {
        std::vector<uint8_t> body;
        for (const auto& a : alpn) { body.push_back(static_cast<uint8_t>(a.size())); append(body, bytes(a)); }
        std::vector<uint8_t> list;
        put16(list, static_cast<uint16_t>(body.size()));
        append(list, body);
        put16(ext, 16);
        put16(ext, static_cast<uint16_t>(list.size()));
        append(ext, list);
    }
    put16(ext, 43);
    put16(ext, 5);
    ext.push_back(4);
    put16(ext, 0x0304);
    put16(ext, 0x0303);
    if (ech) {
        put16(ext, 0xFE0D);
        put16(ext, 8);
        for (int i = 0; i < 8; ++i) ext.push_back(0x42);
    }
    std::vector<uint8_t> body;
    put16(body, 0x0303);
    for (int i = 0; i < 32; ++i) body.push_back(static_cast<uint8_t>(i));
    body.push_back(0);  // session id length
    put16(body, 4);
    put16(body, 0x1301);
    put16(body, 0x1302);
    body.push_back(1);
    body.push_back(0);
    put16(body, static_cast<uint16_t>(ext.size()));
    append(body, ext);
    std::vector<uint8_t> hs;
    hs.push_back(1);
    hs.push_back(static_cast<uint8_t>(body.size() >> 16));
    put16(hs, static_cast<uint16_t>(body.size()));
    append(hs, body);
    std::vector<uint8_t> rec = {0x16, 0x03, 0x01};
    put16(rec, static_cast<uint16_t>(hs.size()));
    append(rec, hs);
    return rec;
}

inline std::vector<uint8_t> dnsQuery(uint16_t id, const std::string& name, uint16_t type = 1) {
    std::vector<uint8_t> m;
    put16(m, id);
    put16(m, 0x0100);
    put16(m, 1);
    put16(m, 0);
    put16(m, 0);
    put16(m, 0);
    std::size_t start = 0;
    while (true) {
        std::size_t dot = name.find('.', start);
        std::string label = name.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        m.push_back(static_cast<uint8_t>(label.size()));
        append(m, bytes(label));
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    m.push_back(0);
    put16(m, type);
    put16(m, 1);
    return m;
}

inline apa::RawPacket rawPacket(std::vector<uint8_t> data, uint64_t index = 1, int64_t sec = 1700000000, uint32_t nanos = 0, apa::LinkType link = apa::LinkType::Ethernet) {
    apa::RawPacket p;
    p.index = index;
    p.timestamp = apa::Timestamp{sec, nanos};
    p.original_length = static_cast<uint32_t>(data.size());
    p.link_type = link;
    p.data = std::move(data);
    return p;
}

constexpr uint8_t kClient[4] = {192, 168, 1, 100};
constexpr uint8_t kServer[4] = {142, 250, 185, 110};
constexpr uint8_t kDns[4] = {8, 8, 8, 8};

}  // namespace test
