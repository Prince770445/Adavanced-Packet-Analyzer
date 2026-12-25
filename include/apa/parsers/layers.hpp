// SPDX-License-Identifier: MIT
// Result of header parsing: offsets and decoded fields for every layer that was
// found. Parsing never copies packet bytes; views refer into RawPacket::data.
#pragma once

#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "apa/capture/packet.hpp"
#include "apa/core/byte_view.hpp"
#include "apa/core/ip_address.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

struct LinkLayer {
    LinkType link_type = LinkType::Ethernet;
    Protocol protocol = Protocol::Unknown;
    bool has_mac = false;
    MacAddress src_mac;
    MacAddress dst_mac;
    uint16_t ethertype = 0;          // final EtherType after VLAN tags (0 if none)
    uint8_t vlan_count = 0;
    std::array<uint16_t, 2> vlan_ids{};
    std::size_t header_length = 0;   // bytes consumed by all link-layer headers
    uint16_t sll_packet_type = 0;    // Linux cooked: 0=to us,1=broadcast,2=multicast,3=other host,4=sent by us
};

struct ArpInfo {
    uint16_t hardware_type = 0;
    uint16_t protocol_type = 0;
    uint16_t opcode = 0;             // 1 request, 2 reply
    MacAddress sender_mac;
    MacAddress target_mac;
    IpAddress sender_ip;
    IpAddress target_ip;
};

struct NetworkLayer {
    Protocol protocol = Protocol::Unknown;   // IPv4 or IPv6
    uint8_t version = 0;
    IpAddress src;
    IpAddress dst;
    uint8_t ip_protocol = 0;                 // next-level protocol number (after IPv6 extension headers)
    uint8_t ttl = 0;                         // TTL / hop limit
    uint8_t tos = 0;                         // DSCP/ECN byte (traffic class for v6)
    uint32_t flow_label = 0;                 // IPv6
    uint16_t identification = 0;             // IPv4 id
    uint32_t fragment_id = 0;                // IPv6 fragment identification
    bool dont_fragment = false;
    bool more_fragments = false;
    uint16_t fragment_offset = 0;            // in bytes
    std::size_t header_offset = 0;           // start of the IP header in the packet
    std::size_t header_length = 0;           // IPv4 IHL*4, or 40 + extension headers for IPv6
    std::size_t total_length = 0;            // IPv4 total length / IPv6 40 + payload length (as declared)
    std::size_t payload_end = 0;             // clamped end of IP payload within captured data
    std::optional<bool> checksum_valid;      // IPv4 only
    std::vector<uint8_t> extension_headers;  // IPv6 extension header chain
    bool reassembled = false;                // payload came from fragment reassembly

    [[nodiscard]] bool isFragment() const noexcept { return more_fragments || fragment_offset != 0; }
    [[nodiscard]] bool isFirstFragment() const noexcept { return more_fragments && fragment_offset == 0; }
};

struct IcmpInfo {
    uint8_t type = 0;
    uint8_t code = 0;
    uint16_t identifier = 0;
    uint16_t sequence = 0;
    std::string description;
};

struct TcpOptions {
    std::optional<uint16_t> mss;
    std::optional<uint8_t> window_scale;
    bool sack_permitted = false;
    std::optional<uint32_t> timestamp_value;
    std::optional<uint32_t> timestamp_echo;
    uint8_t sack_blocks = 0;
};

struct TransportLayer {
    Protocol protocol = Protocol::Unknown;   // Tcp / Udp / Sctp
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    std::size_t header_offset = 0;
    std::size_t header_length = 0;
    uint16_t checksum = 0;
    std::optional<bool> checksum_valid;
    // TCP
    uint32_t seq = 0;
    uint32_t ack = 0;
    uint8_t flags = 0;
    uint16_t window = 0;
    uint16_t urgent_pointer = 0;
    TcpOptions options;
    // UDP
    uint16_t udp_length = 0;

    [[nodiscard]] bool hasFlag(uint8_t f) const noexcept { return (flags & f) != 0; }
};

struct ParseWarning {
    enum class Code : uint8_t {
        TruncatedCapture,      // captured length < original length
        TruncatedHeader,       // header does not fit in captured data
        BadVersion,
        BadHeaderLength,
        BadTotalLength,
        BadChecksum,
        TrailingBytes,
        UnknownEtherType,
        UnknownLinkType,
        UnsupportedIpProtocol,
        Fragment,              // IP fragment (transport header may be absent)
        ExtensionHeaderLoop,
        InvalidOption,
        MalformedPayload,
    } code;
    std::string message;
};

const char* parseWarningName(ParseWarning::Code code);

struct ParsedPacket {
    const RawPacket* raw = nullptr;

    bool has_link = false;
    LinkLayer link;
    std::optional<ArpInfo> arp;

    bool has_network = false;
    NetworkLayer network;
    std::optional<IcmpInfo> icmp;

    bool has_transport = false;
    TransportLayer transport;

    // Transport payload (application data) within raw->data, excluding link-layer padding.
    std::size_t payload_offset = 0;
    std::size_t payload_length = 0;

    // Highest protocol identified by header parsing (before DPI).
    Protocol top_protocol = Protocol::Unknown;
    std::vector<ParseWarning> warnings;

    [[nodiscard]] ByteView payload() const noexcept {
        if (!raw) return {};
        return ByteView(raw->data).sub(payload_offset, payload_length).value_or(ByteView{});
    }
    [[nodiscard]] bool isTcp() const noexcept { return has_transport && transport.protocol == Protocol::Tcp; }
    [[nodiscard]] bool isUdp() const noexcept { return has_transport && transport.protocol == Protocol::Udp; }
    void warn(ParseWarning::Code code, std::string message) {
        if (warnings.size() < 16) warnings.push_back(ParseWarning{code, std::move(message)});
    }
};

}  // namespace apa
