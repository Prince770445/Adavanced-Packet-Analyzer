// SPDX-License-Identifier: MIT
// Application-layer metadata extracted by the DPI parsers. Only observable
// plaintext metadata is extracted; encrypted payloads are never decrypted.
#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "apa/core/byte_view.hpp"
#include "apa/core/ip_address.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

struct TlsInfo {
    uint8_t content_type = 0;        // 22 handshake, 23 application data, 21 alert, 20 CCS
    uint8_t handshake_type = 0;      // 1 ClientHello, 2 ServerHello, 11 Certificate ...
    uint16_t record_version = 0;
    uint16_t handshake_version = 0;  // legacy_version from Client/ServerHello
    uint16_t negotiated_version = 0; // from supported_versions (TLS 1.3) when present
    std::string server_name;         // SNI (ClientHello)
    std::vector<std::string> alpn;   // offered (ClientHello) or selected (ServerHello)
    std::vector<uint16_t> cipher_suites;
    uint16_t selected_cipher = 0;
    bool has_ech = false;            // Encrypted Client Hello extension present: real SNI hidden
    bool has_session_ticket = false;
    std::size_t record_count = 0;
    bool complete = false;           // the handshake message was fully available
};

struct HttpHeader {
    std::string name;
    std::string value;
};

struct HttpInfo {
    bool is_request = false;
    bool is_response = false;
    std::string method;
    std::string target;
    std::string version;
    int status_code = 0;
    std::string reason;
    std::string host;
    std::string user_agent;
    std::string content_type;
    std::optional<uint64_t> content_length;
    bool websocket_upgrade = false;
    bool headers_complete = false;
    std::vector<HttpHeader> headers;  // bounded
};

struct DnsQuestion {
    std::string name;
    uint16_t type = 0;
    uint16_t cls = 0;
};

struct DnsRecord {
    std::string name;
    uint16_t type = 0;
    uint32_t ttl = 0;
    std::string data;        // textual form for A/AAAA/CNAME/PTR/TXT/MX/NS/SRV; hex otherwise
    IpAddress address;       // valid for A/AAAA
};

struct DnsInfo {
    uint16_t transaction_id = 0;
    bool is_response = false;
    uint8_t opcode = 0;
    uint8_t rcode = 0;
    bool truncated = false;
    bool recursion_desired = false;
    bool authoritative = false;
    std::vector<DnsQuestion> questions;
    std::vector<DnsRecord> answers;
    uint16_t answer_count = 0;
    uint16_t authority_count = 0;
    uint16_t additional_count = 0;
};

struct DhcpInfo {
    bool is_v6 = false;
    uint8_t op = 0;                  // 1 request, 2 reply
    uint8_t message_type = 0;        // option 53: 1 DISCOVER, 2 OFFER, 3 REQUEST, 5 ACK ...
    uint32_t transaction_id = 0;
    MacAddress client_mac;
    IpAddress client_ip;
    IpAddress your_ip;
    IpAddress server_ip;
    IpAddress requested_ip;
    IpAddress server_identifier;
    std::string hostname;
    std::string vendor_class;
};

struct QuicInfo {
    bool long_header = false;
    uint8_t packet_type = 0;         // 0 Initial, 1 0-RTT, 2 Handshake, 3 Retry (v1 encoding)
    uint32_t version = 0;
    bool version_negotiation = false;
    std::string dcid_hex;
    std::string scid_hex;
    std::string server_name;         // only when the Initial packet could be decoded (see DPI_ENGINE.md)
    std::vector<std::string> alpn;
    bool initial_decoded = false;
};

struct LineProtocolInfo {              // FTP, SMTP, POP3, IMAP, Telnet-ish text protocols
    bool is_response = false;
    std::string command;               // verb / tag
    std::string argument;
    int status_code = 0;               // numeric reply code (FTP/SMTP)
    std::string first_line;
};

struct SshInfo {
    std::string banner;                // "SSH-2.0-OpenSSH_9.6"
    std::string software;
};

struct WebSocketInfo {
    bool fin = false;
    uint8_t opcode = 0;
    bool masked = false;
    uint64_t payload_length = 0;
};

struct AppLayerInfo {
    Protocol protocol = Protocol::Unknown;
    std::optional<TlsInfo> tls;
    std::optional<HttpInfo> http;
    std::optional<DnsInfo> dns;
    std::optional<DhcpInfo> dhcp;
    std::optional<QuicInfo> quic;
    std::optional<LineProtocolInfo> line;
    std::optional<SshInfo> ssh;
    std::optional<WebSocketInfo> websocket;
    std::string summary;               // one-line description for the Info column
    bool needs_more_data = false;      // message is incomplete; reassembly may complete it
    std::size_t bytes_needed = 0;
    [[nodiscard]] bool identified() const noexcept { return protocol != Protocol::Unknown; }
};

// ---- Individual parsers (stateless, bounds-safe) ------------------------------

namespace tls {
bool looksLikeTls(ByteView data);
// Parses one or more TLS records from `data`. Returns nullopt when `data` is not TLS.
std::optional<TlsInfo> parse(ByteView data, bool* needs_more = nullptr, std::size_t* bytes_needed = nullptr);
const char* cipherSuiteName(uint16_t id);
const char* versionName(uint16_t version);
}  // namespace tls

namespace http {
bool looksLikeRequest(ByteView data);
bool looksLikeResponse(ByteView data);
std::optional<HttpInfo> parse(ByteView data);
}  // namespace http

namespace dns {
// `tcp_framed` = payload carries a 2-byte length prefix (DNS over TCP).
std::optional<DnsInfo> parse(ByteView data, bool tcp_framed);
const char* recordTypeName(uint16_t type);
const char* rcodeName(uint8_t rcode);
}  // namespace dns

namespace dhcp {
std::optional<DhcpInfo> parse(ByteView data);
const char* messageTypeName(uint8_t type);
}  // namespace dhcp

namespace quic {
bool looksLikeQuic(ByteView data);
std::optional<QuicInfo> parse(ByteView data);
}  // namespace quic

namespace ssh {
std::optional<SshInfo> parse(ByteView data);
}

namespace line_protocol {
std::optional<LineProtocolInfo> parseFtp(ByteView data);
std::optional<LineProtocolInfo> parseSmtp(ByteView data);
std::optional<LineProtocolInfo> parsePop3(ByteView data);
std::optional<LineProtocolInfo> parseImap(ByteView data);
}  // namespace line_protocol

namespace websocket {
std::optional<WebSocketInfo> parseFrame(ByteView data);
}

}  // namespace apa
