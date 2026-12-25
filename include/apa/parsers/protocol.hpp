// SPDX-License-Identifier: MIT
// Protocol identifiers used throughout parsing, flow tracking, filtering and reporting.
#pragma once

#include <cstdint>
#include <string_view>

namespace apa {

enum class Protocol : uint16_t {
    Unknown = 0,
    // Link layer
    Ethernet,
    Vlan,
    Arp,
    LinuxCooked,
    Loopback,
    Ppp,
    Ieee80211,
    // Network layer
    IPv4,
    IPv6,
    Icmp,
    IcmpV6,
    Igmp,
    // Transport layer
    Tcp,
    Udp,
    Sctp,
    // Application layer
    Http,
    Tls,
    Dns,
    Dhcp,
    DhcpV6,
    Ftp,
    FtpData,
    Ssh,
    Smtp,
    Pop3,
    Imap,
    Quic,
    WebSocket,
    Ntp,
    Mdns,
    Ssdp,
    Snmp,
    Telnet,
    Count_
};

const char* protocolName(Protocol protocol);
// Reverse lookup, case-insensitive ("tls", "HTTP", ...). Returns Unknown when not found.
Protocol protocolFromName(std::string_view name);
// Layer classification helpers.
bool isLinkLayer(Protocol p);
bool isNetworkLayer(Protocol p);
bool isTransportLayer(Protocol p);
bool isApplicationLayer(Protocol p);

// IP protocol numbers (IANA).
namespace ip_proto {
constexpr uint8_t kHopByHop = 0;
constexpr uint8_t kIcmp = 1;
constexpr uint8_t kIgmp = 2;
constexpr uint8_t kTcp = 6;
constexpr uint8_t kUdp = 17;
constexpr uint8_t kIpv6Route = 43;
constexpr uint8_t kIpv6Frag = 44;
constexpr uint8_t kEsp = 50;
constexpr uint8_t kAh = 51;
constexpr uint8_t kIcmpV6 = 58;
constexpr uint8_t kIpv6NoNext = 59;
constexpr uint8_t kIpv6Dest = 60;
constexpr uint8_t kSctp = 132;
constexpr uint8_t kMobility = 135;
constexpr uint8_t kHip = 139;
constexpr uint8_t kShim6 = 140;
}  // namespace ip_proto

const char* ipProtocolName(uint8_t number);

// EtherType values.
namespace ethertype {
constexpr uint16_t kIPv4 = 0x0800;
constexpr uint16_t kArp = 0x0806;
constexpr uint16_t kVlan = 0x8100;
constexpr uint16_t kIPv6 = 0x86DD;
constexpr uint16_t kQinQ = 0x88A8;
constexpr uint16_t kVlan9100 = 0x9100;
constexpr uint16_t kMpls = 0x8847;
constexpr uint16_t kPppoeSession = 0x8864;
constexpr uint16_t kLldp = 0x88CC;
}  // namespace ethertype

// TCP flag bits.
namespace tcp_flags {
constexpr uint8_t kFin = 0x01;
constexpr uint8_t kSyn = 0x02;
constexpr uint8_t kRst = 0x04;
constexpr uint8_t kPsh = 0x08;
constexpr uint8_t kAck = 0x10;
constexpr uint8_t kUrg = 0x20;
constexpr uint8_t kEce = 0x40;
constexpr uint8_t kCwr = 0x80;
}  // namespace tcp_flags

// "[SYN, ACK]" style rendering.
std::string_view tcpFlagName(uint8_t single_flag);
void appendTcpFlags(uint8_t flags, std::string& out);

}  // namespace apa
