// SPDX-License-Identifier: MIT
// Network flow (bidirectional connection) model.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "apa/core/ip_address.hpp"
#include "apa/core/timestamp.hpp"
#include "apa/parsers/layers.hpp"
#include "apa/flows/tcp_reassembler.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

// Direction-independent key: endpoint A is the lexicographically smaller
// (address, port) pair so both directions of a connection map to one key.
struct FlowKey {
    IpAddress addr_a;
    IpAddress addr_b;
    uint16_t port_a = 0;
    uint16_t port_b = 0;
    uint8_t ip_protocol = 0;
    uint16_t vlan_id = 0;

    // Builds the key from a parsed packet. `source_is_a` reports whether the
    // packet's source endpoint became endpoint A.
    static bool fromPacket(const ParsedPacket& pkt, FlowKey& out, bool& source_is_a);

    bool operator==(const FlowKey& o) const noexcept {
        return ip_protocol == o.ip_protocol && port_a == o.port_a && port_b == o.port_b && vlan_id == o.vlan_id &&
               addr_a == o.addr_a && addr_b == o.addr_b;
    }
    [[nodiscard]] std::size_t hash() const noexcept;
};

struct FlowKeyHash {
    std::size_t operator()(const FlowKey& k) const noexcept { return k.hash(); }
};

enum class FlowDirection : uint8_t { Forward = 0, Reverse = 1 };  // relative to the initiator

enum class TcpConnState : uint8_t {
    None = 0,      // not TCP or nothing seen
    SynSent,
    SynReceived,
    Established,
    FinWait,       // one side sent FIN
    Closing,       // both sides sent FIN, awaiting final ACK
    Closed,        // orderly close completed
    Reset,
    MidStream,     // observed without handshake (capture started mid-connection)
};
const char* tcpConnStateName(TcpConnState state);

enum class Confidence : uint8_t { Unknown = 0, Inferred = 1, Confirmed = 2 };
const char* confidenceName(Confidence c);

enum class EvidenceKind : uint8_t {
    None = 0,
    TlsSni,
    HttpHost,
    QuicSni,
    Alpn,
    DnsQuery,          // the flow is a DNS lookup of a known domain
    DnsCorrelation,    // destination IP was resolved from a known domain earlier in the capture
    ProtocolSignature, // protocol confirmed by payload signature, application unknown
    Port,
    None_
};
const char* evidenceKindName(EvidenceKind kind);

struct Classification {
    std::string application;       // e.g. "YouTube"; empty when unknown
    std::string category;          // e.g. "Video"
    Confidence confidence = Confidence::Unknown;
    EvidenceKind evidence = EvidenceKind::None;
    std::string evidence_detail;   // "sni=www.youtube.com"
    [[nodiscard]] bool known() const noexcept { return !application.empty(); }
};

struct TcpDirectionState {
    bool seen = false;
    bool next_seq_valid = false;
    uint32_t next_seq = 0;         // next expected sequence number
    uint32_t highest_seq_end = 0;  // highest (seq + len) observed
    bool fin_seen = false;
    bool syn_seen = false;
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;
    uint64_t payload_bytes = 0;
    bool gap_valid = false;        // a hole [gap_start, gap_end) is waiting to be filled
    uint32_t gap_start = 0;
    uint32_t gap_end = 0;
};

struct Flow {
    uint64_t id = 0;
    FlowKey key;
    bool initiator_is_a = true;    // which key endpoint initiated the flow
    Protocol transport = Protocol::Unknown;
    Protocol app_protocol = Protocol::Unknown;        // identified L7 protocol
    Confidence protocol_confidence = Confidence::Unknown;
    Classification classification;

    Timestamp first_seen;
    Timestamp last_seen;
    uint64_t packets_forward = 0;
    uint64_t packets_reverse = 0;
    uint64_t bytes_forward = 0;    // frame bytes initiator -> responder (upload)
    uint64_t bytes_reverse = 0;    // frame bytes responder -> initiator (download)
    uint64_t packets_retained = 0;
    uint64_t packets_excluded = 0;

    TcpConnState tcp_state = TcpConnState::None;
    TcpDirectionState tcp_forward;
    TcpDirectionState tcp_reverse;
    bool closed = false;

    // Observed metadata (plaintext only)
    std::string server_name;       // TLS SNI, HTTP Host or QUIC SNI
    std::vector<std::string> alpn;
    std::string user_agent;
    std::string tls_version;
    std::string dns_query;         // for DNS flows: last query name
    std::string http_summary;      // first request line
    bool websocket = false;
    bool tls_ech = false;
    bool tls_client_hello_seen = false;
    bool metadata_complete = false;  // handshake/request metadata fully parsed
    uint32_t inspected_forward = 0;  // payload bytes already inspected per direction
    uint32_t inspected_reverse = 0;

    std::unique_ptr<TcpReassembler> reasm_forward;
    std::unique_ptr<TcpReassembler> reasm_reverse;

    [[nodiscard]] IpAddress initiator() const noexcept { return initiator_is_a ? key.addr_a : key.addr_b; }
    [[nodiscard]] IpAddress responder() const noexcept { return initiator_is_a ? key.addr_b : key.addr_a; }
    [[nodiscard]] uint16_t initiatorPort() const noexcept { return initiator_is_a ? key.port_a : key.port_b; }
    [[nodiscard]] uint16_t responderPort() const noexcept { return initiator_is_a ? key.port_b : key.port_a; }
    [[nodiscard]] uint64_t packets() const noexcept { return packets_forward + packets_reverse; }
    [[nodiscard]] uint64_t bytes() const noexcept { return bytes_forward + bytes_reverse; }
    [[nodiscard]] double durationSeconds() const noexcept { return secondsBetween(first_seen, last_seen); }
    [[nodiscard]] uint64_t retransmissions() const noexcept { return tcp_forward.retransmissions + tcp_reverse.retransmissions; }
    [[nodiscard]] uint64_t outOfOrder() const noexcept { return tcp_forward.out_of_order + tcp_reverse.out_of_order; }
};

// Plain-data snapshot of a flow for reporting / GUI (no reassembly buffers).
struct FlowSummary {
    uint64_t id = 0;
    FlowKey key;
    IpAddress initiator;
    IpAddress responder;
    uint16_t initiator_port = 0;
    uint16_t responder_port = 0;
    Protocol transport = Protocol::Unknown;
    Protocol app_protocol = Protocol::Unknown;
    Classification classification;
    Timestamp first_seen;
    Timestamp last_seen;
    uint64_t packets_forward = 0;
    uint64_t packets_reverse = 0;
    uint64_t bytes_forward = 0;
    uint64_t bytes_reverse = 0;
    uint64_t packets_retained = 0;
    uint64_t packets_excluded = 0;
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;
    TcpConnState tcp_state = TcpConnState::None;
    bool active = true;
    std::string server_name;
    std::string alpn;
    std::string tls_version;
    std::string user_agent;
    std::string dns_query;
    std::string http_summary;

    static FlowSummary fromFlow(const Flow& f, bool active);
    [[nodiscard]] uint64_t packets() const noexcept { return packets_forward + packets_reverse; }
    [[nodiscard]] uint64_t bytes() const noexcept { return bytes_forward + bytes_reverse; }
    [[nodiscard]] double durationSeconds() const noexcept { return secondsBetween(first_seen, last_seen); }
};

}  // namespace apa
