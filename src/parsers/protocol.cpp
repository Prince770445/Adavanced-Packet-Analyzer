// SPDX-License-Identifier: MIT
#include "apa/parsers/protocol.hpp"

#include <string>

#include "apa/core/sanitize.hpp"

namespace apa {

const char* protocolName(Protocol protocol) {
    switch (protocol) {
        case Protocol::Unknown: return "Unknown";
        case Protocol::Ethernet: return "Ethernet";
        case Protocol::Vlan: return "VLAN";
        case Protocol::Arp: return "ARP";
        case Protocol::LinuxCooked: return "Linux cooked";
        case Protocol::Loopback: return "Loopback";
        case Protocol::Ppp: return "PPP";
        case Protocol::Ieee80211: return "802.11";
        case Protocol::IPv4: return "IPv4";
        case Protocol::IPv6: return "IPv6";
        case Protocol::Icmp: return "ICMP";
        case Protocol::IcmpV6: return "ICMPv6";
        case Protocol::Igmp: return "IGMP";
        case Protocol::Tcp: return "TCP";
        case Protocol::Udp: return "UDP";
        case Protocol::Sctp: return "SCTP";
        case Protocol::Http: return "HTTP";
        case Protocol::Tls: return "TLS";
        case Protocol::Dns: return "DNS";
        case Protocol::Dhcp: return "DHCP";
        case Protocol::DhcpV6: return "DHCPv6";
        case Protocol::Ftp: return "FTP";
        case Protocol::FtpData: return "FTP-DATA";
        case Protocol::Ssh: return "SSH";
        case Protocol::Smtp: return "SMTP";
        case Protocol::Pop3: return "POP3";
        case Protocol::Imap: return "IMAP";
        case Protocol::Quic: return "QUIC";
        case Protocol::WebSocket: return "WebSocket";
        case Protocol::Ntp: return "NTP";
        case Protocol::Mdns: return "mDNS";
        case Protocol::Ssdp: return "SSDP";
        case Protocol::Snmp: return "SNMP";
        case Protocol::Telnet: return "Telnet";
        case Protocol::Count_: break;
    }
    return "Unknown";
}

Protocol protocolFromName(std::string_view name) {
    const std::string lower = toLowerAscii(name);
    for (uint16_t i = 0; i < static_cast<uint16_t>(Protocol::Count_); ++i) {
        const auto p = static_cast<Protocol>(i);
        if (toLowerAscii(protocolName(p)) == lower) return p;
    }
    if (lower == "https") return Protocol::Tls;
    if (lower == "ip") return Protocol::IPv4;
    if (lower == "linux-cooked" || lower == "sll") return Protocol::LinuxCooked;
    if (lower == "ftp-data" || lower == "ftpdata") return Protocol::FtpData;
    if (lower == "websocket" || lower == "ws") return Protocol::WebSocket;
    return Protocol::Unknown;
}

bool isLinkLayer(Protocol p) { return p >= Protocol::Ethernet && p <= Protocol::Ieee80211; }
bool isNetworkLayer(Protocol p) { return p >= Protocol::IPv4 && p <= Protocol::Igmp; }
bool isTransportLayer(Protocol p) { return p >= Protocol::Tcp && p <= Protocol::Sctp; }
bool isApplicationLayer(Protocol p) { return p >= Protocol::Http && p < Protocol::Count_; }

const char* ipProtocolName(uint8_t number) {
    switch (number) {
        case ip_proto::kHopByHop: return "HOPOPT";
        case ip_proto::kIcmp: return "ICMP";
        case ip_proto::kIgmp: return "IGMP";
        case ip_proto::kTcp: return "TCP";
        case ip_proto::kUdp: return "UDP";
        case ip_proto::kIpv6Route: return "IPv6-Route";
        case ip_proto::kIpv6Frag: return "IPv6-Frag";
        case ip_proto::kEsp: return "ESP";
        case ip_proto::kAh: return "AH";
        case ip_proto::kIcmpV6: return "ICMPv6";
        case ip_proto::kIpv6NoNext: return "IPv6-NoNxt";
        case ip_proto::kIpv6Dest: return "IPv6-Opts";
        case ip_proto::kSctp: return "SCTP";
        case 41: return "IPv6-in-IPv4";
        case 47: return "GRE";
        case 89: return "OSPF";
        case 103: return "PIM";
        case 112: return "VRRP";
        case 115: return "L2TP";
        default: return "";
    }
}

std::string_view tcpFlagName(uint8_t flag) {
    switch (flag) {
        case tcp_flags::kFin: return "FIN";
        case tcp_flags::kSyn: return "SYN";
        case tcp_flags::kRst: return "RST";
        case tcp_flags::kPsh: return "PSH";
        case tcp_flags::kAck: return "ACK";
        case tcp_flags::kUrg: return "URG";
        case tcp_flags::kEce: return "ECE";
        case tcp_flags::kCwr: return "CWR";
        default: return "";
    }
}

void appendTcpFlags(uint8_t flags, std::string& out) {
    static const uint8_t order[] = {tcp_flags::kCwr, tcp_flags::kEce, tcp_flags::kUrg, tcp_flags::kAck,
                                    tcp_flags::kPsh, tcp_flags::kRst, tcp_flags::kSyn, tcp_flags::kFin};
    out += '[';
    bool first = true;
    for (uint8_t f : order) {
        if (!(flags & f)) continue;
        if (!first) out += ", ";
        out += tcpFlagName(f);
        first = false;
    }
    if (first) out += "none";
    out += ']';
}

}  // namespace apa
