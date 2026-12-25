// SPDX-License-Identifier: MIT
#include "apa/parsers/packet_parser.hpp"

#include <cstring>
#include <string>

namespace apa {

const char* parseWarningName(ParseWarning::Code code) {
    switch (code) {
        case ParseWarning::Code::TruncatedCapture: return "truncated-capture";
        case ParseWarning::Code::TruncatedHeader: return "truncated-header";
        case ParseWarning::Code::BadVersion: return "bad-version";
        case ParseWarning::Code::BadHeaderLength: return "bad-header-length";
        case ParseWarning::Code::BadTotalLength: return "bad-total-length";
        case ParseWarning::Code::BadChecksum: return "bad-checksum";
        case ParseWarning::Code::TrailingBytes: return "trailing-bytes";
        case ParseWarning::Code::UnknownEtherType: return "unknown-ethertype";
        case ParseWarning::Code::UnknownLinkType: return "unknown-link-type";
        case ParseWarning::Code::UnsupportedIpProtocol: return "unsupported-ip-protocol";
        case ParseWarning::Code::Fragment: return "ip-fragment";
        case ParseWarning::Code::ExtensionHeaderLoop: return "extension-header-chain";
        case ParseWarning::Code::InvalidOption: return "invalid-option";
        case ParseWarning::Code::MalformedPayload: return "malformed-payload";
    }
    return "warning";
}

uint16_t internetChecksum(const uint8_t* data, std::size_t length, uint32_t sum) {
    std::size_t i = 0;
    for (; i + 1 < length; i += 2) sum += static_cast<uint32_t>((data[i] << 8) | data[i + 1]);
    if (i < length) sum += static_cast<uint32_t>(data[i] << 8);
    while (sum >> 16) sum = (sum & 0xFFFFu) + (sum >> 16);
    return static_cast<uint16_t>(~sum & 0xFFFFu);
}

bool verifyTransportChecksum(const NetworkLayer& net, const uint8_t* segment, std::size_t length) {
    uint32_t sum = 0;
    const auto& s = net.src.bytes();
    const auto& d = net.dst.bytes();
    const std::size_t n = net.src.byteLength();
    for (std::size_t i = 0; i + 1 < n; i += 2) {
        sum += static_cast<uint32_t>((s[i] << 8) | s[i + 1]);
        sum += static_cast<uint32_t>((d[i] << 8) | d[i + 1]);
    }
    sum += net.ip_protocol;
    sum += static_cast<uint32_t>(length & 0xFFFFu);
    if (net.version == 6) sum += static_cast<uint32_t>(length >> 16);
    return internetChecksum(segment, length, sum) == 0;
}

namespace {

MacAddress readMac(ByteView v, std::size_t off) {
    MacAddress m;
    if (auto s = v.sub(off, 6)) std::memcpy(m.bytes.data(), s->data(), 6);
    return m;
}

const char* icmpDescription(uint8_t type, uint8_t code) {
    switch (type) {
        case 0: return "Echo reply";
        case 3:
            switch (code) {
                case 0: return "Destination unreachable (network)";
                case 1: return "Destination unreachable (host)";
                case 2: return "Destination unreachable (protocol)";
                case 3: return "Destination unreachable (port)";
                case 4: return "Destination unreachable (fragmentation needed)";
                default: return "Destination unreachable";
            }
        case 4: return "Source quench";
        case 5: return "Redirect";
        case 8: return "Echo request";
        case 9: return "Router advertisement";
        case 10: return "Router solicitation";
        case 11: return code == 0 ? "Time exceeded (TTL)" : "Time exceeded (reassembly)";
        case 12: return "Parameter problem";
        case 13: return "Timestamp request";
        case 14: return "Timestamp reply";
        default: return "ICMP";
    }
}

const char* icmpv6Description(uint8_t type) {
    switch (type) {
        case 1: return "Destination unreachable";
        case 2: return "Packet too big";
        case 3: return "Time exceeded";
        case 4: return "Parameter problem";
        case 128: return "Echo request";
        case 129: return "Echo reply";
        case 130: return "Multicast listener query";
        case 131: return "Multicast listener report";
        case 132: return "Multicast listener done";
        case 133: return "Router solicitation";
        case 134: return "Router advertisement";
        case 135: return "Neighbor solicitation";
        case 136: return "Neighbor advertisement";
        case 137: return "Redirect";
        case 143: return "Multicast listener report v2";
        default: return "ICMPv6";
    }
}

}  // namespace

ParsedPacket PacketParser::parse(const RawPacket& packet) const {
    ParsedPacket out;
    out.raw = &packet;
    if (packet.isSliced()) {
        out.warn(ParseWarning::Code::TruncatedCapture,
                 "captured " + std::to_string(packet.data.size()) + " of " + std::to_string(packet.original_length) + " bytes");
    }
    parseLink(out);
    return out;
}

void PacketParser::parseLink(ParsedPacket& out) const {
    const ByteView v(out.raw->data);
    out.has_link = true;
    out.link.link_type = out.raw->link_type;
    switch (out.raw->link_type) {
        case LinkType::Ethernet:
            parseEthernet(out, 0);
            return;
        case LinkType::LinuxSll: {
            out.link.protocol = Protocol::LinuxCooked;
            out.top_protocol = Protocol::LinuxCooked;
            if (!v.has(0, 16)) { out.warn(ParseWarning::Code::TruncatedHeader, "Linux cooked header truncated"); return; }
            out.link.sll_packet_type = *v.be16(0);
            const uint16_t arphrd = *v.be16(2);
            const uint16_t addr_len = *v.be16(4);
            if (arphrd == 1 && addr_len == 6) { out.link.has_mac = true; out.link.src_mac = readMac(v, 6); }
            const uint16_t proto = *v.be16(14);
            out.link.header_length = 16;
            if (arphrd == 1 || arphrd == 772 /*loopback*/ || arphrd == 65534 /*none*/ || arphrd == 65535) {
                dispatchEtherType(out, proto, 16);
            }
            return;
        }
        case LinkType::LinuxSll2: {
            out.link.protocol = Protocol::LinuxCooked;
            out.top_protocol = Protocol::LinuxCooked;
            if (!v.has(0, 20)) { out.warn(ParseWarning::Code::TruncatedHeader, "Linux cooked v2 header truncated"); return; }
            const uint16_t proto = *v.be16(0);
            const uint16_t arphrd = *v.be16(8);
            out.link.sll_packet_type = *v.u8(10);
            const uint8_t addr_len = *v.u8(11);
            if (arphrd == 1 && addr_len == 6) { out.link.has_mac = true; out.link.src_mac = readMac(v, 12); }
            out.link.header_length = 20;
            dispatchEtherType(out, proto, 20);
            return;
        }
        case LinkType::Null:
        case LinkType::Loop: {
            out.link.protocol = Protocol::Loopback;
            out.top_protocol = Protocol::Loopback;
            if (!v.has(0, 4)) { out.warn(ParseWarning::Code::TruncatedHeader, "loopback header truncated"); return; }
            auto isFamily = [](uint32_t f) { return f == 2 || f == 24 || f == 28 || f == 30 || f == 10; };
            uint32_t family = out.raw->link_type == LinkType::Loop ? *v.be32(0) : *v.le32(0);
            if (!isFamily(family)) {
                const uint32_t alt = out.raw->link_type == LinkType::Loop ? *v.le32(0) : *v.be32(0);
                if (isFamily(alt)) family = alt;
            }
            out.link.header_length = 4;
            if (family == 2) parseIPv4(out, 4);
            else if (isFamily(family)) parseIPv6(out, 4);
            else out.warn(ParseWarning::Code::UnknownEtherType, "unknown loopback address family " + std::to_string(family));
            return;
        }
        case LinkType::Raw:
        case LinkType::Ipv4:
        case LinkType::Ipv6: {
            out.link.protocol = Protocol::Unknown;
            out.link.header_length = 0;
            parseNetwork(out, 0);
            return;
        }
        case LinkType::Ppp: {
            out.link.protocol = Protocol::Ppp;
            out.top_protocol = Protocol::Ppp;
            std::size_t off = 0;
            if (v.be16(0) == 0xFF03) off = 2;
            auto proto = v.be16(off);
            if (!proto) { out.warn(ParseWarning::Code::TruncatedHeader, "PPP header truncated"); return; }
            out.link.header_length = off + 2;
            if (*proto == 0x0021) parseIPv4(out, off + 2);
            else if (*proto == 0x0057) parseIPv6(out, off + 2);
            return;
        }
        case LinkType::Ieee80211:
        case LinkType::Ieee80211Radiotap:
            out.link.protocol = Protocol::Ieee80211;
            out.top_protocol = Protocol::Ieee80211;
            return;  // 802.11 frames are identified but not decoded further (see PROTOCOL_SUPPORT.md)
        case LinkType::Unknown:
        default:
            out.link.protocol = Protocol::Unknown;
            out.warn(ParseWarning::Code::UnknownLinkType, "unsupported link-layer type " + std::to_string(static_cast<uint32_t>(out.raw->link_type)));
            return;
    }
}

void PacketParser::parseEthernet(ParsedPacket& out, std::size_t offset) const {
    const ByteView v(out.raw->data);
    out.link.protocol = Protocol::Ethernet;
    out.top_protocol = Protocol::Ethernet;
    if (!v.has(offset, 14)) {
        out.warn(ParseWarning::Code::TruncatedHeader, "Ethernet header truncated");
        return;
    }
    out.link.has_mac = true;
    out.link.dst_mac = readMac(v, offset);
    out.link.src_mac = readMac(v, offset + 6);
    uint16_t ethertype = *v.be16(offset + 12);
    std::size_t pos = offset + 14;
    while ((ethertype == ethertype::kVlan || ethertype == ethertype::kQinQ || ethertype == ethertype::kVlan9100) && out.link.vlan_count < 2) {
        auto tci = v.be16(pos);
        auto next = v.be16(pos + 2);
        if (!tci || !next) {
            out.warn(ParseWarning::Code::TruncatedHeader, "VLAN tag truncated");
            out.link.header_length = pos;
            return;
        }
        out.link.vlan_ids[out.link.vlan_count++] = static_cast<uint16_t>(*tci & 0x0FFF);
        out.top_protocol = Protocol::Vlan;
        ethertype = *next;
        pos += 4;
    }
    out.link.ethertype = ethertype;
    out.link.header_length = pos;
    if (ethertype <= 1500) {
        // IEEE 802.3 length field: LLC/SNAP frame (STP, old IPX ...). Not decoded further.
        return;
    }
    dispatchEtherType(out, ethertype, pos);
}

void PacketParser::dispatchEtherType(ParsedPacket& out, uint16_t ethertype, std::size_t offset) const {
    out.link.ethertype = ethertype;
    switch (ethertype) {
        case ethertype::kIPv4: parseIPv4(out, offset); break;
        case ethertype::kIPv6: parseIPv6(out, offset); break;
        case ethertype::kArp: parseArp(out, offset); break;
        default:
            if (ethertype > 1500) {
                char buf[32];
                std::snprintf(buf, sizeof buf, "0x%04x", ethertype);
                out.warn(ParseWarning::Code::UnknownEtherType, std::string("EtherType ") + buf + " not decoded");
            }
            break;
    }
}

void PacketParser::parseNetwork(ParsedPacket& out, std::size_t offset) const {
    auto first = ByteView(out.raw->data).u8(offset);
    if (!first) { out.warn(ParseWarning::Code::TruncatedHeader, "IP header truncated"); return; }
    const uint8_t version = *first >> 4;
    if (version == 4) parseIPv4(out, offset);
    else if (version == 6) parseIPv6(out, offset);
    else out.warn(ParseWarning::Code::BadVersion, "IP version " + std::to_string(version) + " is not 4 or 6");
}

void PacketParser::parseArp(ParsedPacket& out, std::size_t offset) const {
    const ByteView v(out.raw->data);
    out.top_protocol = Protocol::Arp;
    if (!v.has(offset, 8)) { out.warn(ParseWarning::Code::TruncatedHeader, "ARP header truncated"); return; }
    ArpInfo arp;
    arp.hardware_type = *v.be16(offset);
    arp.protocol_type = *v.be16(offset + 2);
    const uint8_t hlen = *v.u8(offset + 4);
    const uint8_t plen = *v.u8(offset + 5);
    arp.opcode = *v.be16(offset + 6);
    std::size_t pos = offset + 8;
    if (hlen == 6 && plen == 4 && v.has(pos, 20)) {
        arp.sender_mac = readMac(v, pos);
        arp.sender_ip = IpAddress::v4(v.data() + pos + 6);
        arp.target_mac = readMac(v, pos + 10);
        arp.target_ip = IpAddress::v4(v.data() + pos + 16);
    } else if (!v.has(pos, static_cast<std::size_t>(2 * hlen + 2 * plen))) {
        out.warn(ParseWarning::Code::TruncatedHeader, "ARP addresses truncated");
    }
    out.arp = arp;
    out.payload_offset = pos;
    out.payload_length = 0;
}

void PacketParser::parseIPv4(ParsedPacket& out, std::size_t offset) const {
    const ByteView v(out.raw->data);
    NetworkLayer& net = out.network;
    net.protocol = Protocol::IPv4;
    net.version = 4;
    net.header_offset = offset;
    out.top_protocol = Protocol::IPv4;
    if (!v.has(offset, 20)) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv4 header truncated"); return; }
    const uint8_t vihl = *v.u8(offset);
    if ((vihl >> 4) != 4) { out.warn(ParseWarning::Code::BadVersion, "IPv4 version field is " + std::to_string(vihl >> 4)); return; }
    const std::size_t ihl = static_cast<std::size_t>(vihl & 0x0F) * 4;
    if (ihl < 20) { out.warn(ParseWarning::Code::BadHeaderLength, "IPv4 header length " + std::to_string(ihl) + " < 20"); return; }
    if (!v.has(offset, ihl)) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv4 options truncated"); return; }
    net.tos = *v.u8(offset + 1);
    net.total_length = *v.be16(offset + 2);
    net.identification = *v.be16(offset + 4);
    const uint16_t frag = *v.be16(offset + 6);
    net.dont_fragment = (frag & 0x4000) != 0;
    net.more_fragments = (frag & 0x2000) != 0;
    net.fragment_offset = static_cast<uint16_t>((frag & 0x1FFF) * 8);
    net.ttl = *v.u8(offset + 8);
    net.ip_protocol = *v.u8(offset + 9);
    net.src = IpAddress::v4(v.data() + offset + 12);
    net.dst = IpAddress::v4(v.data() + offset + 16);
    net.header_length = ihl;
    out.has_network = true;

    if (options_.validate_checksums) net.checksum_valid = internetChecksum(v.data() + offset, ihl) == 0;
    if (net.checksum_valid.has_value() && !*net.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "IPv4 header checksum incorrect");

    const std::size_t available = v.size() - offset;
    if (net.total_length < ihl) {
        out.warn(ParseWarning::Code::BadTotalLength, "IPv4 total length " + std::to_string(net.total_length) + " smaller than header");
        net.payload_end = v.size();
    } else if (net.total_length > available) {
        if (!out.raw->isSliced()) out.warn(ParseWarning::Code::BadTotalLength, "IPv4 total length " + std::to_string(net.total_length) + " exceeds captured frame");
        net.payload_end = v.size();
    } else {
        net.payload_end = offset + net.total_length;  // excludes Ethernet padding / trailer
    }
    const std::size_t payload_start = offset + ihl;
    if (net.isFragment() && net.fragment_offset != 0) {
        out.warn(ParseWarning::Code::Fragment, "IPv4 fragment (offset " + std::to_string(net.fragment_offset) + ")");
        out.payload_offset = payload_start;
        out.payload_length = net.payload_end > payload_start ? net.payload_end - payload_start : 0;
        return;
    }
    if (net.more_fragments) out.warn(ParseWarning::Code::Fragment, "first IPv4 fragment (more fragments follow)");
    parseTransport(out, payload_start, net.payload_end);
}

void PacketParser::parseIPv6(ParsedPacket& out, std::size_t offset) const {
    const ByteView v(out.raw->data);
    NetworkLayer& net = out.network;
    net.protocol = Protocol::IPv6;
    net.version = 6;
    net.header_offset = offset;
    out.top_protocol = Protocol::IPv6;
    if (!v.has(offset, 40)) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv6 header truncated"); return; }
    const uint32_t first = *v.be32(offset);
    if ((first >> 28) != 6) { out.warn(ParseWarning::Code::BadVersion, "IPv6 version field is " + std::to_string(first >> 28)); return; }
    net.tos = static_cast<uint8_t>((first >> 20) & 0xFF);
    net.flow_label = first & 0xFFFFF;
    const uint16_t payload_length = *v.be16(offset + 4);
    uint8_t next = *v.u8(offset + 6);
    net.ttl = *v.u8(offset + 7);
    net.src = IpAddress::v6(v.data() + offset + 8);
    net.dst = IpAddress::v6(v.data() + offset + 24);
    out.has_network = true;

    const std::size_t available = v.size() - offset;
    net.total_length = 40 + static_cast<std::size_t>(payload_length);
    if (payload_length == 0) {
        net.payload_end = v.size();  // jumbogram or unknown; use what we have
    } else if (net.total_length > available) {
        if (!out.raw->isSliced()) out.warn(ParseWarning::Code::BadTotalLength, "IPv6 payload length exceeds captured frame");
        net.payload_end = v.size();
    } else {
        net.payload_end = offset + net.total_length;
    }

    std::size_t pos = offset + 40;
    bool fragment_non_first = false;
    for (int guard = 0; guard < 8; ++guard) {
        bool is_ext = true;
        std::size_t ext_len = 0;
        switch (next) {
            case ip_proto::kHopByHop:
            case ip_proto::kIpv6Route:
            case ip_proto::kIpv6Dest:
            case ip_proto::kMobility:
            case ip_proto::kHip:
            case ip_proto::kShim6: {
                auto l = v.u8(pos + 1);
                if (!l) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv6 extension header truncated"); return; }
                ext_len = (static_cast<std::size_t>(*l) + 1) * 8;
                break;
            }
            case ip_proto::kAh: {
                auto l = v.u8(pos + 1);
                if (!l) { out.warn(ParseWarning::Code::TruncatedHeader, "AH header truncated"); return; }
                ext_len = (static_cast<std::size_t>(*l) + 2) * 4;
                break;
            }
            case ip_proto::kIpv6Frag: {
                if (!v.has(pos, 8)) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv6 fragment header truncated"); return; }
                const uint16_t fo = *v.be16(pos + 2);
                net.fragment_offset = static_cast<uint16_t>(fo & 0xFFF8);
                net.more_fragments = (fo & 0x1) != 0;
                net.fragment_id = *v.be32(pos + 4);
                ext_len = 8;
                if (net.fragment_offset != 0) fragment_non_first = true;
                break;
            }
            default:
                is_ext = false;
                break;
        }
        if (!is_ext) break;
        net.extension_headers.push_back(next);
        auto nh = v.u8(pos);
        if (!nh || !v.has(pos, ext_len)) { out.warn(ParseWarning::Code::TruncatedHeader, "IPv6 extension header truncated"); return; }
        next = *nh;
        pos += ext_len;
        if (guard == 7) out.warn(ParseWarning::Code::ExtensionHeaderLoop, "too many IPv6 extension headers");
    }
    net.ip_protocol = next;
    net.header_length = pos - offset;
    if (fragment_non_first) {
        out.warn(ParseWarning::Code::Fragment, "IPv6 fragment (offset " + std::to_string(net.fragment_offset) + ")");
        out.payload_offset = pos;
        out.payload_length = net.payload_end > pos ? net.payload_end - pos : 0;
        return;
    }
    if (net.more_fragments) out.warn(ParseWarning::Code::Fragment, "first IPv6 fragment (more fragments follow)");
    if (next == ip_proto::kIpv6NoNext) { out.payload_offset = pos; out.payload_length = 0; return; }
    parseTransport(out, pos, net.payload_end);
}

void PacketParser::parseTransport(ParsedPacket& out, std::size_t offset, std::size_t end) const {
    if (end < offset) end = offset;
    switch (out.network.ip_protocol) {
        case ip_proto::kTcp: parseTcp(out, offset, end); break;
        case ip_proto::kUdp: parseUdp(out, offset, end); break;
        case ip_proto::kSctp: parseSctp(out, offset, end); break;
        case ip_proto::kIcmp: parseIcmp(out, offset, end, false); break;
        case ip_proto::kIcmpV6: parseIcmp(out, offset, end, true); break;
        case ip_proto::kIgmp:
            out.top_protocol = Protocol::Igmp;
            out.payload_offset = offset;
            out.payload_length = end - offset;
            break;
        default:
            out.payload_offset = offset;
            out.payload_length = end - offset;
            if (out.network.ip_protocol != ip_proto::kEsp && out.network.ip_protocol != ip_proto::kAh) {
                out.warn(ParseWarning::Code::UnsupportedIpProtocol, "IP protocol " + std::to_string(out.network.ip_protocol) + " not decoded");
            }
            break;
    }
}

void PacketParser::parseTcp(ParsedPacket& out, std::size_t offset, std::size_t end) const {
    const ByteView v(out.raw->data);
    TransportLayer& t = out.transport;
    t.protocol = Protocol::Tcp;
    t.header_offset = offset;
    out.top_protocol = Protocol::Tcp;
    if (!v.has(offset, 20) || end - offset < 20) { out.warn(ParseWarning::Code::TruncatedHeader, "TCP header truncated"); return; }
    t.src_port = *v.be16(offset);
    t.dst_port = *v.be16(offset + 2);
    t.seq = *v.be32(offset + 4);
    t.ack = *v.be32(offset + 8);
    const std::size_t doff = static_cast<std::size_t>(*v.u8(offset + 12) >> 4) * 4;
    t.flags = *v.u8(offset + 13);
    t.window = *v.be16(offset + 14);
    t.checksum = *v.be16(offset + 16);
    t.urgent_pointer = *v.be16(offset + 18);
    if (doff < 20) { out.warn(ParseWarning::Code::BadHeaderLength, "TCP data offset " + std::to_string(doff) + " < 20"); return; }
    if (!v.has(offset, doff) || offset + doff > end) { out.warn(ParseWarning::Code::TruncatedHeader, "TCP options truncated"); t.header_length = 20; out.has_transport = true; return; }
    t.header_length = doff;
    out.has_transport = true;

    // Options
    std::size_t pos = offset + 20;
    const std::size_t opt_end = offset + doff;
    while (pos < opt_end) {
        const uint8_t kind = *v.u8(pos);
        if (kind == 0) break;
        if (kind == 1) { ++pos; continue; }
        auto len_opt = v.u8(pos + 1);
        if (!len_opt || *len_opt < 2 || pos + *len_opt > opt_end) {
            out.warn(ParseWarning::Code::InvalidOption, "invalid TCP option length");
            break;
        }
        const std::size_t len = *len_opt;
        switch (kind) {
            case 2: if (len == 4) t.options.mss = *v.be16(pos + 2); break;
            case 3: if (len == 3) t.options.window_scale = *v.u8(pos + 2); break;
            case 4: if (len == 2) t.options.sack_permitted = true; break;
            case 5: t.options.sack_blocks = static_cast<uint8_t>((len - 2) / 8); break;
            case 8:
                if (len == 10) { t.options.timestamp_value = *v.be32(pos + 2); t.options.timestamp_echo = *v.be32(pos + 6); }
                break;
            default: break;
        }
        pos += len;
    }

    out.payload_offset = opt_end;
    out.payload_length = end > opt_end ? end - opt_end : 0;
    if (options_.validate_checksums && out.has_network && !out.network.isFragment() && end <= v.size() && !out.raw->isSliced() &&
        end == out.network.payload_end && out.network.payload_end == out.network.header_offset + out.network.total_length) {
        t.checksum_valid = verifyTransportChecksum(out.network, v.data() + offset, end - offset);
        if (!*t.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "TCP checksum incorrect");
    }
}

void PacketParser::parseUdp(ParsedPacket& out, std::size_t offset, std::size_t end) const {
    const ByteView v(out.raw->data);
    TransportLayer& t = out.transport;
    t.protocol = Protocol::Udp;
    t.header_offset = offset;
    out.top_protocol = Protocol::Udp;
    if (!v.has(offset, 8) || end - offset < 8) { out.warn(ParseWarning::Code::TruncatedHeader, "UDP header truncated"); return; }
    t.src_port = *v.be16(offset);
    t.dst_port = *v.be16(offset + 2);
    t.udp_length = *v.be16(offset + 4);
    t.checksum = *v.be16(offset + 6);
    t.header_length = 8;
    out.has_transport = true;
    std::size_t payload_end = end;
    if (t.udp_length < 8) {
        out.warn(ParseWarning::Code::BadTotalLength, "UDP length " + std::to_string(t.udp_length) + " < 8");
    } else if (offset + t.udp_length > end) {
        if (!out.raw->isSliced()) out.warn(ParseWarning::Code::BadTotalLength, "UDP length exceeds IP payload");
    } else {
        payload_end = offset + t.udp_length;
    }
    out.payload_offset = offset + 8;
    out.payload_length = payload_end > offset + 8 ? payload_end - offset - 8 : 0;
    if (options_.validate_checksums && out.has_network && !out.network.isFragment() && t.checksum != 0 && !out.raw->isSliced() &&
        t.udp_length >= 8 && offset + t.udp_length <= v.size() && offset + t.udp_length <= end) {
        t.checksum_valid = verifyTransportChecksum(out.network, v.data() + offset, t.udp_length);
        if (!*t.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "UDP checksum incorrect");
    }
}

void PacketParser::parseSctp(ParsedPacket& out, std::size_t offset, std::size_t end) const {
    const ByteView v(out.raw->data);
    TransportLayer& t = out.transport;
    t.protocol = Protocol::Sctp;
    t.header_offset = offset;
    out.top_protocol = Protocol::Sctp;
    if (!v.has(offset, 12) || end - offset < 12) { out.warn(ParseWarning::Code::TruncatedHeader, "SCTP header truncated"); return; }
    t.src_port = *v.be16(offset);
    t.dst_port = *v.be16(offset + 2);
    t.header_length = 12;
    out.has_transport = true;
    out.payload_offset = offset + 12;
    out.payload_length = end - offset - 12;
}

void PacketParser::parseIcmp(ParsedPacket& out, std::size_t offset, std::size_t end, bool v6) const {
    const ByteView v(out.raw->data);
    out.top_protocol = v6 ? Protocol::IcmpV6 : Protocol::Icmp;
    if (!v.has(offset, 4) || end - offset < 4) { out.warn(ParseWarning::Code::TruncatedHeader, "ICMP header truncated"); return; }
    IcmpInfo info;
    info.type = *v.u8(offset);
    info.code = *v.u8(offset + 1);
    const bool echo = v6 ? (info.type == 128 || info.type == 129) : (info.type == 0 || info.type == 8);
    if (echo && v.has(offset + 4, 4)) {
        info.identifier = *v.be16(offset + 4);
        info.sequence = *v.be16(offset + 6);
    }
    info.description = v6 ? icmpv6Description(info.type) : icmpDescription(info.type, info.code);
    out.icmp = info;
    const std::size_t hdr = 8;
    out.payload_offset = offset + (end - offset >= hdr ? hdr : end - offset);
    out.payload_length = end > out.payload_offset ? end - out.payload_offset : 0;
}

void PacketParser::verifyChecksums(ParsedPacket& out) {
    if (!out.has_network || !out.raw) return;
    const ByteView v(out.raw->data);
    NetworkLayer& net = out.network;
    if (net.version == 4 && !net.checksum_valid.has_value() && v.has(net.header_offset, net.header_length)) {
        net.checksum_valid = internetChecksum(v.data() + net.header_offset, net.header_length) == 0;
        if (!*net.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "IPv4 header checksum incorrect");
    }
    if (!out.has_transport || net.isFragment() || out.raw->isSliced()) return;
    TransportLayer& t = out.transport;
    const std::size_t offset = t.header_offset;
    if (t.protocol == Protocol::Tcp && !t.checksum_valid.has_value()) {
        const std::size_t end = out.payload_offset + out.payload_length;
        if (end <= v.size() && end == net.payload_end && net.payload_end == net.header_offset + net.total_length && end >= offset + t.header_length) {
            t.checksum_valid = verifyTransportChecksum(net, v.data() + offset, end - offset);
            if (!*t.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "TCP checksum incorrect");
        }
    } else if (t.protocol == Protocol::Udp && !t.checksum_valid.has_value() && t.checksum != 0 && t.udp_length >= 8 &&
               offset + t.udp_length <= v.size() && offset + t.udp_length <= net.payload_end) {
        t.checksum_valid = verifyTransportChecksum(net, v.data() + offset, t.udp_length);
        if (!*t.checksum_valid) out.warn(ParseWarning::Code::BadChecksum, "UDP checksum incorrect");
    }
}

}  // namespace apa
