// SPDX-License-Identifier: MIT
#include "apa/core/ip_address.hpp"

#include <charconv>
#include <cstdio>
#include <vector>

namespace apa {

namespace {

bool parseDecimalOctet(std::string_view s, uint8_t& out) {
    if (s.empty() || s.size() > 3) return false;
    unsigned value = 0;
    for (char c : s) {
        if (c < '0' || c > '9') return false;
        value = value * 10 + static_cast<unsigned>(c - '0');
    }
    if (value > 255) return false;
    out = static_cast<uint8_t>(value);
    return true;
}

bool parseV4(std::string_view text, uint8_t out[4]) {
    std::size_t start = 0;
    for (int i = 0; i < 4; ++i) {
        std::size_t dot = text.find('.', start);
        std::string_view part = (i == 3) ? text.substr(start) : text.substr(start, dot == std::string_view::npos ? std::string_view::npos : dot - start);
        if (i < 3 && dot == std::string_view::npos) return false;
        if (!parseDecimalOctet(part, out[i])) return false;
        start = dot + 1;
    }
    return true;
}

bool parseHexGroup(std::string_view s, uint16_t& out) {
    if (s.empty() || s.size() > 4) return false;
    unsigned value = 0;
    for (char c : s) {
        unsigned d;
        if (c >= '0' && c <= '9') d = static_cast<unsigned>(c - '0');
        else if (c >= 'a' && c <= 'f') d = static_cast<unsigned>(c - 'a' + 10);
        else if (c >= 'A' && c <= 'F') d = static_cast<unsigned>(c - 'A' + 10);
        else return false;
        value = (value << 4) | d;
    }
    out = static_cast<uint16_t>(value);
    return true;
}

bool parseV6(std::string_view text, uint8_t out[16]) {
    // Strip optional brackets and zone id.
    if (!text.empty() && text.front() == '[' && text.back() == ']') text = text.substr(1, text.size() - 2);
    if (auto pct = text.find('%'); pct != std::string_view::npos) text = text.substr(0, pct);
    if (text.empty()) return false;

    std::vector<uint16_t> head, tail;
    bool seen_double_colon = false;
    std::string_view rest = text;

    auto consumeGroups = [&](std::string_view part, std::vector<uint16_t>& dst) -> bool {
        if (part.empty()) return true;
        std::size_t start = 0;
        while (true) {
            std::size_t colon = part.find(':', start);
            std::string_view group = part.substr(start, colon == std::string_view::npos ? std::string_view::npos : colon - start);
            // Embedded IPv4 suffix (e.g. ::ffff:192.0.2.1) only allowed as last group.
            if (group.find('.') != std::string_view::npos) {
                if (colon != std::string_view::npos) return false;
                uint8_t v4[4];
                if (!parseV4(group, v4)) return false;
                dst.push_back(static_cast<uint16_t>((v4[0] << 8) | v4[1]));
                dst.push_back(static_cast<uint16_t>((v4[2] << 8) | v4[3]));
                return true;
            }
            uint16_t g;
            if (!parseHexGroup(group, g)) return false;
            dst.push_back(g);
            if (colon == std::string_view::npos) return true;
            start = colon + 1;
        }
    };

    if (auto dc = rest.find("::"); dc != std::string_view::npos) {
        seen_double_colon = true;
        if (rest.find("::", dc + 1) != std::string_view::npos) return false;  // only one "::"
        if (!consumeGroups(rest.substr(0, dc), head)) return false;
        if (!consumeGroups(rest.substr(dc + 2), tail)) return false;
    } else {
        if (!consumeGroups(rest, head)) return false;
    }
    const std::size_t total = head.size() + tail.size();
    if (seen_double_colon ? total > 7 : total != 8) return false;

    std::vector<uint16_t> groups(8, 0);
    for (std::size_t i = 0; i < head.size(); ++i) groups[i] = head[i];
    for (std::size_t i = 0; i < tail.size(); ++i) groups[8 - tail.size() + i] = tail[i];
    for (int i = 0; i < 8; ++i) {
        out[2 * i] = static_cast<uint8_t>(groups[static_cast<std::size_t>(i)] >> 8);
        out[2 * i + 1] = static_cast<uint8_t>(groups[static_cast<std::size_t>(i)] & 0xFF);
    }
    return true;
}

}  // namespace

std::optional<IpAddress> IpAddress::parse(std::string_view text) {
    while (!text.empty() && (text.front() == ' ' || text.front() == '\t')) text.remove_prefix(1);
    while (!text.empty() && (text.back() == ' ' || text.back() == '\t' || text.back() == '\r' || text.back() == '\n')) text.remove_suffix(1);
    if (text.empty() || text.size() > 64) return std::nullopt;
    uint8_t buf[16];
    if (text.find(':') != std::string_view::npos) {
        if (parseV6(text, buf)) return IpAddress::v6(buf);
        return std::nullopt;
    }
    if (parseV4(text, buf)) return IpAddress::v4(buf);
    return std::nullopt;
}

bool IpAddress::isMulticast() const noexcept {
    if (isV4()) return (bytes_[0] & 0xF0) == 0xE0;
    if (isV6()) return bytes_[0] == 0xFF;
    return false;
}

bool IpAddress::isPrivate() const noexcept {
    if (isV4()) {
        const uint8_t a = bytes_[0], b = bytes_[1];
        return a == 10 || (a == 172 && (b & 0xF0) == 16) || (a == 192 && b == 168) || a == 127 ||
               (a == 169 && b == 254);
    }
    if (isV6()) {
        if ((bytes_[0] & 0xFE) == 0xFC) return true;                       // fc00::/7 ULA
        if (bytes_[0] == 0xFE && (bytes_[1] & 0xC0) == 0x80) return true;  // fe80::/10 link local
        bool loopback = true;
        for (int i = 0; i < 15; ++i) loopback = loopback && bytes_[static_cast<std::size_t>(i)] == 0;
        return loopback && bytes_[15] == 1;
    }
    return false;
}

std::string IpAddress::toString() const {
    if (isV4()) {
        char buf[16];
        std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", bytes_[0], bytes_[1], bytes_[2], bytes_[3]);
        return buf;
    }
    if (!isV6()) return "";
    // RFC 5952 canonical text: longest run of zero groups (len >= 2) becomes "::".
    uint16_t groups[8];
    for (int i = 0; i < 8; ++i)
        groups[i] = static_cast<uint16_t>((bytes_[static_cast<std::size_t>(2 * i)] << 8) | bytes_[static_cast<std::size_t>(2 * i + 1)]);
    int best_start = -1, best_len = 0;
    for (int i = 0; i < 8;) {
        if (groups[i] != 0) { ++i; continue; }
        int j = i;
        while (j < 8 && groups[j] == 0) ++j;
        if (j - i > best_len && j - i >= 2) { best_start = i; best_len = j - i; }
        i = j;
    }
    std::string out;
    char buf[8];
    for (int i = 0; i < 8;) {
        if (i == best_start) {
            out += "::";
            i += best_len;
            continue;
        }
        if (!out.empty() && out.back() != ':') out += ':';
        std::snprintf(buf, sizeof buf, "%x", groups[i]);
        out += buf;
        ++i;
    }
    return out;
}

std::size_t IpAddress::hash() const noexcept {
    // FNV-1a over family + significant bytes.
    uint64_t h = 1469598103934665603ULL;
    auto mix = [&h](uint8_t b) { h ^= b; h *= 1099511628211ULL; };
    mix(static_cast<uint8_t>(family_));
    for (std::size_t i = 0; i < byteLength(); ++i) mix(bytes_[i]);
    return static_cast<std::size_t>(h);
}

std::optional<CidrRange> CidrRange::parse(std::string_view text) {
    auto slash = text.find('/');
    auto addr = IpAddress::parse(slash == std::string_view::npos ? text : text.substr(0, slash));
    if (!addr) return std::nullopt;
    const unsigned max_prefix = addr->isV4() ? 32u : 128u;
    unsigned prefix = max_prefix;
    if (slash != std::string_view::npos) {
        std::string_view p = text.substr(slash + 1);
        if (p.empty() || p.size() > 3) return std::nullopt;
        unsigned v = 0;
        for (char c : p) {
            if (c < '0' || c > '9') return std::nullopt;
            v = v * 10 + static_cast<unsigned>(c - '0');
        }
        if (v > max_prefix) return std::nullopt;
        prefix = v;
    }
    // Normalise host bits to zero so that toString() is canonical.
    std::array<uint8_t, 16> b = addr->bytes();
    for (unsigned bit = prefix; bit < max_prefix; ++bit) b[bit / 8] &= static_cast<uint8_t>(~(0x80u >> (bit % 8)));
    IpAddress net = addr->isV4() ? IpAddress::v4(b.data()) : IpAddress::v6(b.data());
    return CidrRange(net, static_cast<uint8_t>(prefix));
}

bool CidrRange::contains(const IpAddress& addr) const noexcept {
    if (addr.family() != network_.family()) return false;
    const auto& a = addr.bytes();
    const auto& n = network_.bytes();
    unsigned full = prefix_ / 8, rem = prefix_ % 8;
    for (unsigned i = 0; i < full; ++i)
        if (a[i] != n[i]) return false;
    if (rem) {
        const uint8_t mask = static_cast<uint8_t>(0xFF << (8 - rem));
        if ((a[full] & mask) != (n[full] & mask)) return false;
    }
    return true;
}

std::string CidrRange::toString() const { return network_.toString() + "/" + std::to_string(prefix_); }

std::string MacAddress::toString() const {
    char buf[18];
    std::snprintf(buf, sizeof buf, "%02x:%02x:%02x:%02x:%02x:%02x", bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5]);
    return buf;
}

bool MacAddress::isBroadcast() const noexcept {
    for (auto b : bytes)
        if (b != 0xFF) return false;
    return true;
}

}  // namespace apa
