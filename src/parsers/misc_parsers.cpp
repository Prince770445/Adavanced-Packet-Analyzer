// SPDX-License-Identifier: MIT
// DHCP, QUIC, SSH, FTP/SMTP/POP3/IMAP and WebSocket metadata parsers.
#include <cstring>
#include <string_view>

#include "apa/core/sanitize.hpp"
#include "apa/parsers/app_layer.hpp"

namespace apa {

// ---------------------------------------------------------------------------
// DHCP (BOOTP + options)
// ---------------------------------------------------------------------------
namespace dhcp {

std::optional<DhcpInfo> parse(ByteView data) {
    if (data.size() < 240) return std::nullopt;
    const uint8_t op = *data.u8(0);
    const uint8_t htype = *data.u8(1);
    const uint8_t hlen = *data.u8(2);
    if ((op != 1 && op != 2) || *data.be32(236) != 0x63825363u) return std::nullopt;
    DhcpInfo info;
    info.op = op;
    info.transaction_id = *data.be32(4);
    info.client_ip = IpAddress::v4(data.data() + 12);
    info.your_ip = IpAddress::v4(data.data() + 16);
    info.server_ip = IpAddress::v4(data.data() + 20);
    if (htype == 1 && hlen == 6) std::memcpy(info.client_mac.bytes.data(), data.data() + 28, 6);
    std::size_t pos = 240;
    int guard = 0;
    while (pos < data.size() && guard++ < 256) {
        const uint8_t code = *data.u8(pos);
        if (code == 255) break;
        if (code == 0) { ++pos; continue; }
        auto len = data.u8(pos + 1);
        if (!len) break;
        auto value = data.sub(pos + 2, *len);
        if (!value) break;
        switch (code) {
            case 12: info.hostname = sanitizeForDisplay(value->asStringView(), 64); break;
            case 50: if (value->size() == 4) info.requested_ip = IpAddress::v4(value->data()); break;
            case 53: if (value->size() >= 1) info.message_type = *value->u8(0); break;
            case 54: if (value->size() == 4) info.server_identifier = IpAddress::v4(value->data()); break;
            case 60: info.vendor_class = sanitizeForDisplay(value->asStringView(), 64); break;
            default: break;
        }
        pos += 2 + *len;
    }
    return info;
}

const char* messageTypeName(uint8_t type) {
    switch (type) {
        case 1: return "Discover";
        case 2: return "Offer";
        case 3: return "Request";
        case 4: return "Decline";
        case 5: return "ACK";
        case 6: return "NAK";
        case 7: return "Release";
        case 8: return "Inform";
        default: return "DHCP";
    }
}

}  // namespace dhcp

// ---------------------------------------------------------------------------
// QUIC (RFC 8999/9000 invariants: long/short header metadata only)
// ---------------------------------------------------------------------------
namespace quic {

bool looksLikeQuic(ByteView data) {
    if (data.size() < 7) return false;
    const uint8_t first = *data.u8(0);
    if ((first & 0x80) == 0) return false;  // short header: not identifiable without state
    if ((first & 0x40) == 0) return false;  // fixed bit must be 1 (except version negotiation)
    const uint32_t version = *data.be32(1);
    const uint8_t dcid_len = *data.u8(5);
    if (dcid_len > 20) return false;
    if (version == 0) return true;  // version negotiation
    // Known versions: v1, v2, drafts (0xff0000xx), Google Q0xx (0x51303xx)
    const bool known = version == 0x00000001 || version == 0x6b3343cf || (version & 0xFFFFFF00u) == 0xFF000000u || (version & 0xFFFFFF00u) == 0x51303000u || (version & 0x0F0F0F0Fu) == 0x0a0a0a0au;
    return known;
}

std::optional<QuicInfo> parse(ByteView data) {
    if (!looksLikeQuic(data)) return std::nullopt;
    QuicInfo info;
    const uint8_t first = *data.u8(0);
    info.long_header = true;
    info.version = *data.be32(1);
    info.version_negotiation = info.version == 0;
    const uint8_t dcid_len = *data.u8(5);
    auto dcid = data.sub(6, dcid_len);
    if (!dcid) return std::nullopt;
    info.dcid_hex = toHex(dcid->span());
    auto scid_len = data.u8(6 + dcid_len);
    if (scid_len && *scid_len <= 20) {
        if (auto scid = data.sub(7 + dcid_len, *scid_len)) info.scid_hex = toHex(scid->span());
    }
    if (!info.version_negotiation) {
        const uint8_t t = static_cast<uint8_t>((first >> 4) & 0x03);
        // v2 (0x6b3343cf) uses a different type encoding: Initial=1, 0-RTT=2, Handshake=3, Retry=0
        if (info.version == 0x6b3343cf) info.packet_type = static_cast<uint8_t>((t + 3) % 4);
        else info.packet_type = t;
    }
    return info;
}

}  // namespace quic

// ---------------------------------------------------------------------------
// SSH identification string
// ---------------------------------------------------------------------------
namespace ssh {

std::optional<SshInfo> parse(ByteView data) {
    if (!data.startsWith("SSH-")) return std::nullopt;
    std::string_view s = data.first(255).asStringView();
    std::size_t end = s.find('\n');
    if (end == std::string_view::npos) end = s.size();
    std::string_view line = s.substr(0, end);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    if (line.size() < 7 || (line.substr(4, 4) != "2.0-" && line.substr(4, 4) != "1.99" && line.substr(4, 3) != "1.5")) return std::nullopt;
    SshInfo info;
    info.banner = sanitizeForDisplay(line, 255);
    std::size_t dash = line.find('-', 4);
    if (dash != std::string_view::npos) {
        std::string_view sw = line.substr(dash + 1);
        if (auto sp = sw.find(' '); sp != std::string_view::npos) sw = sw.substr(0, sp);
        info.software = sanitizeForDisplay(sw, 64);
    }
    return info;
}

}  // namespace ssh

// ---------------------------------------------------------------------------
// Line-oriented text protocols
// ---------------------------------------------------------------------------
namespace line_protocol {

namespace {

std::string_view firstLine(ByteView data) {
    std::string_view s = data.first(512).asStringView();
    std::size_t end = s.find('\n');
    if (end == std::string_view::npos) end = s.size();
    std::string_view line = s.substr(0, end);
    if (!line.empty() && line.back() == '\r') line.remove_suffix(1);
    return line;
}

bool printableLine(std::string_view line) {
    if (line.empty()) return false;
    for (unsigned char c : line)
        if (c < 0x20 || c > 0x7E) return false;
    return true;
}

bool threeDigitCode(std::string_view line, int& code) {
    if (line.size() < 3) return false;
    for (int i = 0; i < 3; ++i)
        if (line[static_cast<std::size_t>(i)] < '0' || line[static_cast<std::size_t>(i)] > '9') return false;
    if (line.size() > 3 && line[3] != ' ' && line[3] != '-') return false;
    code = (line[0] - '0') * 100 + (line[1] - '0') * 10 + (line[2] - '0');
    return true;
}

bool upperCommand(std::string_view line, std::string& verb, std::string& arg, std::size_t max_len) {
    std::size_t sp = line.find(' ');
    std::string_view v = sp == std::string_view::npos ? line : line.substr(0, sp);
    if (v.empty() || v.size() > max_len) return false;
    for (char c : v)
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9'))) return false;
    verb.clear();
    for (char c : v) verb.push_back((c >= 'a' && c <= 'z') ? static_cast<char>(c - 'a' + 'A') : c);
    arg = sp == std::string_view::npos ? std::string() : sanitizeForDisplay(line.substr(sp + 1), 128);
    return true;
}

bool oneOf(const std::string& verb, std::initializer_list<const char*> list) {
    for (const char* v : list)
        if (verb == v) return true;
    return false;
}

}  // namespace

std::optional<LineProtocolInfo> parseFtp(ByteView data) {
    std::string_view line = firstLine(data);
    if (!printableLine(line)) return std::nullopt;
    LineProtocolInfo info;
    info.first_line = sanitizeForDisplay(line, 200);
    int code = 0;
    if (threeDigitCode(line, code) && code >= 100 && code <= 599) {
        info.is_response = true;
        info.status_code = code;
        return info;
    }
    std::string verb, arg;
    if (!upperCommand(line, verb, arg, 4)) return std::nullopt;
    if (!oneOf(verb, {"USER", "PASS", "QUIT", "PORT", "PASV", "EPSV", "EPRT", "TYPE", "RETR", "STOR", "LIST", "NLST", "CWD", "PWD", "CDUP", "DELE", "MKD", "RMD", "SIZE", "MDTM", "FEAT", "SYST", "AUTH", "PBSZ", "PROT", "NOOP", "REST", "ABOR", "STAT", "HELP", "OPTS", "MLSD", "MLST"}))
        return std::nullopt;
    info.command = verb;
    info.argument = (verb == "PASS") ? "<hidden>" : arg;
    return info;
}

std::optional<LineProtocolInfo> parseSmtp(ByteView data) {
    std::string_view line = firstLine(data);
    if (!printableLine(line)) return std::nullopt;
    LineProtocolInfo info;
    info.first_line = sanitizeForDisplay(line, 200);
    int code = 0;
    if (threeDigitCode(line, code) && code >= 200 && code <= 599) {
        info.is_response = true;
        info.status_code = code;
        return info;
    }
    std::string verb, arg;
    if (!upperCommand(line, verb, arg, 8)) return std::nullopt;
    if (!oneOf(verb, {"HELO", "EHLO", "MAIL", "RCPT", "DATA", "QUIT", "RSET", "NOOP", "VRFY", "EXPN", "STARTTLS", "AUTH", "HELP", "BDAT"})) return std::nullopt;
    info.command = verb;
    info.argument = (verb == "AUTH") ? "<hidden>" : arg;
    return info;
}

std::optional<LineProtocolInfo> parsePop3(ByteView data) {
    std::string_view line = firstLine(data);
    if (!printableLine(line)) return std::nullopt;
    LineProtocolInfo info;
    info.first_line = sanitizeForDisplay(line, 200);
    if (line.substr(0, 3) == "+OK" || line.substr(0, 4) == "-ERR") {
        info.is_response = true;
        info.command = line.substr(0, 3) == "+OK" ? "+OK" : "-ERR";
        return info;
    }
    std::string verb, arg;
    if (!upperCommand(line, verb, arg, 4)) return std::nullopt;
    if (!oneOf(verb, {"USER", "PASS", "STAT", "LIST", "RETR", "DELE", "NOOP", "RSET", "QUIT", "TOP", "UIDL", "APOP", "CAPA", "STLS", "AUTH"})) return std::nullopt;
    info.command = verb;
    info.argument = (verb == "PASS" || verb == "APOP") ? "<hidden>" : arg;
    return info;
}

std::optional<LineProtocolInfo> parseImap(ByteView data) {
    std::string_view line = firstLine(data);
    if (!printableLine(line)) return std::nullopt;
    LineProtocolInfo info;
    info.first_line = sanitizeForDisplay(line, 200);
    if (line.substr(0, 2) == "* " || line.substr(0, 2) == "+ ") {
        info.is_response = true;
        info.command = line.substr(1, 0).empty() ? std::string(line.substr(0, 1)) : "*";
        std::size_t sp = line.find(' ', 2);
        info.argument = sanitizeForDisplay(line.substr(2, sp == std::string_view::npos ? std::string_view::npos : sp - 2), 32);
        return info;
    }
    // "<tag> <COMMAND> [args]" where tag is alphanumeric
    std::size_t sp = line.find(' ');
    if (sp == std::string_view::npos || sp == 0 || sp > 16) return std::nullopt;
    for (char c : line.substr(0, sp))
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '.' || c == '-')) return std::nullopt;
    std::string verb, arg;
    if (!upperCommand(line.substr(sp + 1), verb, arg, 12)) return std::nullopt;
    const bool is_response = oneOf(verb, {"OK", "NO", "BAD", "BYE"});
    if (!is_response && !oneOf(verb, {"CAPABILITY", "NOOP", "LOGOUT", "STARTTLS", "AUTHENTICATE", "LOGIN", "SELECT", "EXAMINE", "CREATE", "DELETE", "RENAME", "SUBSCRIBE", "UNSUBSCRIBE", "LIST", "LSUB", "STATUS", "APPEND", "CHECK", "CLOSE", "EXPUNGE", "SEARCH", "FETCH", "STORE", "COPY", "UID", "IDLE", "ENABLE", "ID", "NAMESPACE", "MOVE"}))
        return std::nullopt;
    info.is_response = is_response;
    info.command = verb;
    info.argument = (verb == "LOGIN" || verb == "AUTHENTICATE") ? "<hidden>" : arg;
    return info;
}

}  // namespace line_protocol

// ---------------------------------------------------------------------------
// WebSocket frame header (RFC 6455)
// ---------------------------------------------------------------------------
namespace websocket {

std::optional<WebSocketInfo> parseFrame(ByteView data) {
    if (data.size() < 2) return std::nullopt;
    const uint8_t b0 = *data.u8(0);
    const uint8_t b1 = *data.u8(1);
    WebSocketInfo info;
    info.fin = (b0 & 0x80) != 0;
    info.opcode = b0 & 0x0F;
    if ((b0 & 0x70) != 0) return std::nullopt;  // RSV bits must be zero without extensions
    if (!((info.opcode <= 2) || (info.opcode >= 8 && info.opcode <= 10))) return std::nullopt;
    info.masked = (b1 & 0x80) != 0;
    uint64_t len = b1 & 0x7F;
    std::size_t pos = 2;
    if (len == 126) {
        auto l = data.be16(2);
        if (!l) return std::nullopt;
        len = *l;
        pos = 4;
    } else if (len == 127) {
        auto l = data.be64(2);
        if (!l || (*l >> 63)) return std::nullopt;
        len = *l;
        pos = 10;
    }
    if (info.masked) pos += 4;
    if (pos > data.size()) return std::nullopt;
    info.payload_length = len;
    return info;
}

}  // namespace websocket

}  // namespace apa
