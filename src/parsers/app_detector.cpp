// SPDX-License-Identifier: MIT
#include "apa/parsers/app_detector.hpp"

#include <cstdio>

#include "apa/core/sanitize.hpp"

namespace apa {

namespace {

bool anyPort(uint16_t a, uint16_t b, uint16_t p) { return a == p || b == p; }

std::string hexId(uint32_t id, int width) {
    char buf[16];
    std::snprintf(buf, sizeof buf, "0x%0*x", width, id);
    return buf;
}

std::string tlsSummary(const TlsInfo& t) {
    std::string s;
    if (t.content_type == 22) {
        switch (t.handshake_type) {
            case 1: {
                s = "Client Hello";
                if (!t.server_name.empty()) s += " (SNI: " + t.server_name + ")";
                else if (t.has_ech) s += " (Encrypted Client Hello - SNI hidden)";
                if (!t.alpn.empty()) {
                    s += " ALPN: ";
                    for (std::size_t i = 0; i < t.alpn.size() && i < 3; ++i) s += (i ? "," : "") + t.alpn[i];
                }
                if (!t.complete) s += " [incomplete]";
                break;
            }
            case 2: {
                s = "Server Hello";
                const uint16_t v = t.negotiated_version ? t.negotiated_version : t.handshake_version;
                s += std::string(" (") + tls::versionName(v);
                const char* cs = tls::cipherSuiteName(t.selected_cipher);
                if (*cs) s += std::string(", ") + cs;
                s += ")";
                break;
            }
            case 11: s = "Certificate"; break;
            case 12: s = "Server Key Exchange"; break;
            case 14: s = "Server Hello Done"; break;
            case 16: s = "Client Key Exchange"; break;
            case 4: s = "New Session Ticket"; break;
            case 8: s = "Encrypted Extensions"; break;
            default: s = "Handshake"; break;
        }
    } else if (t.content_type == 23) {
        s = "Application Data";
    } else if (t.content_type == 21) {
        s = "Alert";
    } else if (t.content_type == 20) {
        s = "Change Cipher Spec";
    } else {
        s = "TLS";
    }
    if (t.record_count > 1) s += " [" + std::to_string(t.record_count) + " records]";
    return s;
}

std::string dnsSummary(const DnsInfo& d) {
    std::string s = d.is_response ? "Standard query response " : "Standard query ";
    if (d.opcode == 1) s = d.is_response ? "Inverse query response " : "Inverse query ";
    else if (d.opcode == 2) s = d.is_response ? "Status response " : "Status request ";
    s += hexId(d.transaction_id, 4);
    if (d.is_response && d.rcode != 0) s += std::string(" ") + dns::rcodeName(d.rcode);
    for (std::size_t i = 0; i < d.questions.size() && i < 2; ++i) {
        s += std::string(" ") + dns::recordTypeName(d.questions[i].type) + " " + d.questions[i].name;
    }
    std::size_t shown = 0;
    for (const auto& a : d.answers) {
        if ((a.type == 1 || a.type == 28 || a.type == 5) && !a.data.empty() && shown < 3) {
            s += std::string(" ") + dns::recordTypeName(a.type) + " " + a.data;
            ++shown;
        }
    }
    if (d.truncated) s += " [truncated]";
    return s;
}

}  // namespace

Protocol protocolFromPorts(Protocol transport, uint16_t a, uint16_t b) {
    if (transport == Protocol::Tcp) {
        if (anyPort(a, b, 80) || anyPort(a, b, 8080) || anyPort(a, b, 8000)) return Protocol::Http;
        if (anyPort(a, b, 443) || anyPort(a, b, 8443) || anyPort(a, b, 993) || anyPort(a, b, 995) || anyPort(a, b, 465)) return Protocol::Tls;
        if (anyPort(a, b, 53)) return Protocol::Dns;
        if (anyPort(a, b, 21)) return Protocol::Ftp;
        if (anyPort(a, b, 20)) return Protocol::FtpData;
        if (anyPort(a, b, 22)) return Protocol::Ssh;
        if (anyPort(a, b, 23)) return Protocol::Telnet;
        if (anyPort(a, b, 25) || anyPort(a, b, 587)) return Protocol::Smtp;
        if (anyPort(a, b, 110)) return Protocol::Pop3;
        if (anyPort(a, b, 143)) return Protocol::Imap;
    } else if (transport == Protocol::Udp) {
        if (anyPort(a, b, 53)) return Protocol::Dns;
        if (anyPort(a, b, 5353)) return Protocol::Mdns;
        if (anyPort(a, b, 67) || anyPort(a, b, 68)) return Protocol::Dhcp;
        if (anyPort(a, b, 546) || anyPort(a, b, 547)) return Protocol::DhcpV6;
        if (anyPort(a, b, 443)) return Protocol::Quic;
        if (anyPort(a, b, 123)) return Protocol::Ntp;
        if (anyPort(a, b, 1900)) return Protocol::Ssdp;
        if (anyPort(a, b, 161) || anyPort(a, b, 162)) return Protocol::Snmp;
    }
    return Protocol::Unknown;
}

AppLayerInfo detectApplicationLayer(const ParsedPacket& pkt, ByteView payload, const AppDetectHints& hints) {
    AppLayerInfo info;
    if (!pkt.has_transport || payload.empty()) return info;
    const uint16_t sp = pkt.transport.src_port;
    const uint16_t dp = pkt.transport.dst_port;

    if (pkt.transport.protocol == Protocol::Tcp) {
        if (hints.websocket) {
            if (auto ws = websocket::parseFrame(payload)) {
                info.protocol = Protocol::WebSocket;
                info.websocket = ws;
                static const char* names[] = {"Continuation", "Text", "Binary", "", "", "", "", "", "Close", "Ping", "Pong"};
                info.summary = std::string("WebSocket ") + (ws->opcode <= 10 ? names[ws->opcode] : "") + " frame, len=" + std::to_string(ws->payload_length) + (ws->masked ? " [masked]" : "");
                return info;
            }
        }
        if (tls::looksLikeTls(payload)) {
            bool more = false;
            std::size_t needed = 0;
            if (auto t = tls::parse(payload, &more, &needed)) {
                info.protocol = Protocol::Tls;
                info.tls = t;
                info.needs_more_data = more;
                info.bytes_needed = needed;
                info.summary = tlsSummary(*t);
                return info;
            }
        }
        if (http::looksLikeRequest(payload) || http::looksLikeResponse(payload)) {
            if (auto h = http::parse(payload)) {
                info.protocol = Protocol::Http;
                info.http = h;
                if (h->is_request) {
                    info.summary = h->method + " " + h->target + " " + h->version;
                    if (!h->host.empty()) info.summary += " (Host: " + h->host + ")";
                } else {
                    info.summary = h->version + " " + std::to_string(h->status_code) + " " + h->reason;
                }
                if (h->websocket_upgrade) info.summary += " [WebSocket upgrade]";
                if (!h->headers_complete) info.needs_more_data = true;
                return info;
            }
        }
        if (auto s = ssh::parse(payload)) {
            info.protocol = Protocol::Ssh;
            info.ssh = s;
            info.summary = (hints.from_initiator ? "Client: " : "Server: ") + s->banner;
            return info;
        }
        if (anyPort(sp, dp, 53)) {
            if (auto d = dns::parse(payload, true)) {
                info.protocol = Protocol::Dns;
                info.dns = d;
                info.summary = dnsSummary(*d);
                return info;
            }
        }
        auto tryLine = [&](Protocol proto, std::optional<LineProtocolInfo> (*fn)(ByteView)) -> bool {
            if (auto l = fn(payload)) {
                info.protocol = proto;
                info.line = l;
                info.summary = l->is_response ? "Response: " + l->first_line : "Request: " + l->command + (l->argument.empty() ? "" : " " + l->argument);
                return true;
            }
            return false;
        };
        if (hints.flow_protocol == Protocol::Ftp || anyPort(sp, dp, 21)) { if (tryLine(Protocol::Ftp, line_protocol::parseFtp)) return info; }
        if (hints.flow_protocol == Protocol::Smtp || anyPort(sp, dp, 25) || anyPort(sp, dp, 587) || anyPort(sp, dp, 2525)) { if (tryLine(Protocol::Smtp, line_protocol::parseSmtp)) return info; }
        if (hints.flow_protocol == Protocol::Pop3 || anyPort(sp, dp, 110)) { if (tryLine(Protocol::Pop3, line_protocol::parsePop3)) return info; }
        if (hints.flow_protocol == Protocol::Imap || anyPort(sp, dp, 143)) { if (tryLine(Protocol::Imap, line_protocol::parseImap)) return info; }
        if (anyPort(sp, dp, 23) && payload.u8(0) == 0xFF) {
            info.protocol = Protocol::Telnet;
            info.summary = "Telnet negotiation";
            return info;
        }
        if (hints.flow_protocol == Protocol::FtpData || anyPort(sp, dp, 20)) {
            info.protocol = Protocol::FtpData;
            info.summary = "FTP data: " + std::to_string(payload.size()) + " bytes";
            return info;
        }
        if (hints.flow_protocol == Protocol::Tls) {
            info.protocol = Protocol::Tls;
            info.summary = "TLS continuation data (" + std::to_string(payload.size()) + " bytes)";
            return info;
        }
        if (hints.flow_protocol == Protocol::Http) {
            info.protocol = Protocol::Http;
            info.summary = "HTTP continuation data (" + std::to_string(payload.size()) + " bytes)";
            return info;
        }
        if (hints.flow_protocol == Protocol::Ssh) {
            info.protocol = Protocol::Ssh;
            info.summary = "SSH encrypted packet (" + std::to_string(payload.size()) + " bytes)";
            return info;
        }
        return info;
    }

    if (pkt.transport.protocol == Protocol::Udp) {
        if (anyPort(sp, dp, 53) || anyPort(sp, dp, 5353) || anyPort(sp, dp, 5355)) {
            if (auto d = dns::parse(payload, false)) {
                info.protocol = anyPort(sp, dp, 5353) ? Protocol::Mdns : Protocol::Dns;
                info.dns = d;
                info.summary = dnsSummary(*d);
                return info;
            }
        }
        if (anyPort(sp, dp, 67) || anyPort(sp, dp, 68)) {
            if (auto d = dhcp::parse(payload)) {
                info.protocol = Protocol::Dhcp;
                info.dhcp = d;
                info.summary = std::string("DHCP ") + dhcp::messageTypeName(d->message_type) + " - Transaction ID " + hexId(d->transaction_id, 8);
                if (!d->hostname.empty()) info.summary += " (host " + d->hostname + ")";
                return info;
            }
        }
        if (anyPort(sp, dp, 546) || anyPort(sp, dp, 547)) {
            if (auto t = payload.u8(0); t && *t >= 1 && *t <= 13) {
                info.protocol = Protocol::DhcpV6;
                info.summary = "DHCPv6 message type " + std::to_string(*t);
                return info;
            }
        }
        if (quic::looksLikeQuic(payload)) {
            if (auto q = quic::parse(payload)) {
                info.protocol = Protocol::Quic;
                info.quic = q;
                if (q->version_negotiation) {
                    info.summary = "QUIC Version Negotiation";
                } else {
                    static const char* types[] = {"Initial", "0-RTT", "Handshake", "Retry"};
                    info.summary = std::string("QUIC ") + types[q->packet_type & 3] + ", DCID=" + q->dcid_hex;
                    if (q->version == 1) info.summary += ", v1";
                    else if (q->version == 0x6b3343cf) info.summary += ", v2";
                    else info.summary += ", version " + hexId(q->version, 8);
                }
                return info;
            }
        }
        if (anyPort(sp, dp, 443) && (payload.u8(0).value_or(0) & 0x80) == 0 && (payload.u8(0).value_or(0) & 0x40)) {
            info.protocol = Protocol::Quic;
            info.summary = "QUIC short header (protected payload, " + std::to_string(payload.size()) + " bytes)";
            return info;
        }
        if (anyPort(sp, dp, 123) && payload.size() >= 48) {
            const uint8_t b = *payload.u8(0);
            const uint8_t vn = (b >> 3) & 7, mode = b & 7;
            if (vn >= 1 && vn <= 4 && mode >= 1 && mode <= 5) {
                info.protocol = Protocol::Ntp;
                static const char* modes[] = {"", "symmetric active", "symmetric passive", "client", "server", "broadcast"};
                info.summary = std::string("NTP v") + std::to_string(vn) + ", " + modes[mode];
                return info;
            }
        }
        if (anyPort(sp, dp, 1900) && (payload.startsWith("M-SEARCH") || payload.startsWith("NOTIFY") || payload.startsWith("HTTP/1.1"))) {
            info.protocol = Protocol::Ssdp;
            std::string_view line = payload.first(80).asStringView();
            info.summary = "SSDP " + sanitizeForDisplay(line.substr(0, line.find('\r')), 80);
            return info;
        }
        if ((anyPort(sp, dp, 161) || anyPort(sp, dp, 162)) && payload.u8(0) == 0x30) {
            info.protocol = Protocol::Snmp;
            info.summary = "SNMP message";
            return info;
        }
        if (hints.flow_protocol == Protocol::Quic) {
            info.protocol = Protocol::Quic;
            info.summary = "QUIC protected payload (" + std::to_string(payload.size()) + " bytes)";
            return info;
        }
    }
    return info;
}

std::string summarizePacket(const ParsedPacket& pkt, const AppLayerInfo* app) {
    if (app && app->identified() && !app->summary.empty()) return app->summary;
    std::string s;
    if (pkt.arp) {
        const auto& a = *pkt.arp;
        if (a.opcode == 1) s = "Who has " + a.target_ip.toString() + "? Tell " + a.sender_ip.toString();
        else if (a.opcode == 2) s = a.sender_ip.toString() + " is at " + a.sender_mac.toString();
        else s = "ARP opcode " + std::to_string(a.opcode);
        return s;
    }
    if (pkt.icmp) {
        s = pkt.icmp->description;
        if (pkt.icmp->identifier || pkt.icmp->sequence) s += " id=" + std::to_string(pkt.icmp->identifier) + " seq=" + std::to_string(pkt.icmp->sequence);
        return s;
    }
    if (pkt.has_transport) {
        const auto& t = pkt.transport;
        s = std::to_string(t.src_port) + " -> " + std::to_string(t.dst_port);
        if (t.protocol == Protocol::Tcp) {
            s += ' ';
            appendTcpFlags(t.flags, s);
            s += " Seq=" + std::to_string(t.seq);
            if (t.flags & tcp_flags::kAck) s += " Ack=" + std::to_string(t.ack);
            s += " Win=" + std::to_string(t.window) + " Len=" + std::to_string(pkt.payload_length);
            if (t.options.mss) s += " MSS=" + std::to_string(*t.options.mss);
        } else {
            s += " Len=" + std::to_string(pkt.payload_length);
        }
        return s;
    }
    if (pkt.has_network) {
        if (pkt.network.isFragment()) {
            s = "Fragmented IP protocol (proto=" + std::to_string(pkt.network.ip_protocol) + ", off=" + std::to_string(pkt.network.fragment_offset) + ", id=" + hexId(pkt.network.version == 4 ? pkt.network.identification : pkt.network.fragment_id, 4) + ")";
        } else {
            const char* name = ipProtocolName(pkt.network.ip_protocol);
            s = std::string("IP protocol ") + (*name ? name : std::to_string(pkt.network.ip_protocol).c_str());
        }
        return s;
    }
    if (pkt.has_link) {
        if (pkt.link.ethertype) {
            char buf[32];
            std::snprintf(buf, sizeof buf, "EtherType 0x%04x", pkt.link.ethertype);
            s = buf;
        } else {
            s = std::string(linkTypeName(pkt.link.link_type)) + " frame";
        }
        if (!pkt.warnings.empty()) s += " [" + pkt.warnings.front().message + "]";
        return s;
    }
    return "Undecoded frame";
}

}  // namespace apa
