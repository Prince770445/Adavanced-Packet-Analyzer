// SPDX-License-Identifier: MIT
// Raw captured packet as delivered by a capture file or a live interface.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "apa/core/timestamp.hpp"

namespace apa {

// Link-layer header types (values follow the tcpdump.org LINKTYPE registry).
enum class LinkType : uint32_t {
    Null = 0,          // BSD loopback: 4-byte AF family
    Ethernet = 1,
    Ppp = 9,
    Raw = 101,         // raw IPv4/IPv6 (no link header)
    Ieee80211 = 105,
    Loop = 108,        // OpenBSD loopback (AF in network byte order)
    LinuxSll = 113,    // Linux "cooked" v1
    Ieee80211Radiotap = 127,
    Ipv4 = 228,
    Ipv6 = 229,
    LinuxSll2 = 276,   // Linux "cooked" v2
    Unknown = 0xFFFFFFFF,
};

const char* linkTypeName(LinkType type);
LinkType linkTypeFromValue(uint32_t value);

// Hard upper bound on a single captured packet. libpcap's MAXIMUM_SNAPLEN is
// 262144; anything larger in a file is treated as corruption.
constexpr uint32_t kMaxPacketBytes = 262144;

struct RawPacket {
    uint64_t index = 0;            // 1-based position in the capture (stable id)
    Timestamp timestamp;
    uint32_t original_length = 0;  // length on the wire
    uint32_t interface_id = 0;     // pcapng interface id (0 for pcap/live)
    LinkType link_type = LinkType::Ethernet;
    uint64_t file_offset = 0;      // offset of the packet record in the source file (0 for live)
    std::vector<uint8_t> data;     // captured bytes (may be shorter than original_length)

    [[nodiscard]] uint32_t capturedLength() const noexcept { return static_cast<uint32_t>(data.size()); }
    [[nodiscard]] bool isSliced() const noexcept { return data.size() < original_length; }
};

}  // namespace apa
