// SPDX-License-Identifier: MIT
#include "apa/flows/flow_table.hpp"

#include <cstring>

namespace apa {

// ---------------------------------------------------------------------------
// FlowKey / names
// ---------------------------------------------------------------------------

bool FlowKey::fromPacket(const ParsedPacket& pkt, FlowKey& out, bool& source_is_a) {
    if (!pkt.has_network) return false;
    const auto& net = pkt.network;
    uint16_t sp = 0, dp = 0;
    if (pkt.has_transport) {
        sp = pkt.transport.src_port;
        dp = pkt.transport.dst_port;
    } else if (pkt.icmp) {
        // Group ICMP echo request/reply pairs by identifier.
        sp = dp = pkt.icmp->identifier;
    }
    const uint16_t vlan = (pkt.has_link && pkt.link.vlan_count) ? pkt.link.vlan_ids[0] : 0;
    bool src_first;
    if (net.src < net.dst) src_first = true;
    else if (net.dst < net.src) src_first = false;
    else src_first = sp <= dp;
    out.ip_protocol = net.ip_protocol;
    out.vlan_id = vlan;
    if (src_first) {
        out.addr_a = net.src; out.port_a = sp;
        out.addr_b = net.dst; out.port_b = dp;
    } else {
        out.addr_a = net.dst; out.port_a = dp;
        out.addr_b = net.src; out.port_b = sp;
    }
    source_is_a = src_first;
    return true;
}

std::size_t FlowKey::hash() const noexcept {
    uint64_t h = addr_a.hash();
    h ^= addr_b.hash() + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= (static_cast<uint64_t>(port_a) << 16 | port_b) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    h ^= (static_cast<uint64_t>(ip_protocol) << 16 | vlan_id) + 0x9e3779b97f4a7c15ULL + (h << 6) + (h >> 2);
    return static_cast<std::size_t>(h);
}

const char* tcpConnStateName(TcpConnState state) {
    switch (state) {
        case TcpConnState::None: return "-";
        case TcpConnState::SynSent: return "SYN_SENT";
        case TcpConnState::SynReceived: return "SYN_RECEIVED";
        case TcpConnState::Established: return "ESTABLISHED";
        case TcpConnState::FinWait: return "FIN_WAIT";
        case TcpConnState::Closing: return "CLOSING";
        case TcpConnState::Closed: return "CLOSED";
        case TcpConnState::Reset: return "RESET";
        case TcpConnState::MidStream: return "MID_STREAM";
    }
    return "?";
}

const char* confidenceName(Confidence c) {
    switch (c) {
        case Confidence::Unknown: return "unknown";
        case Confidence::Inferred: return "inferred";
        case Confidence::Confirmed: return "confirmed";
    }
    return "?";
}

const char* evidenceKindName(EvidenceKind kind) {
    switch (kind) {
        case EvidenceKind::None: return "none";
        case EvidenceKind::TlsSni: return "tls-sni";
        case EvidenceKind::HttpHost: return "http-host";
        case EvidenceKind::QuicSni: return "quic-sni";
        case EvidenceKind::Alpn: return "alpn";
        case EvidenceKind::DnsQuery: return "dns-query";
        case EvidenceKind::DnsCorrelation: return "dns-correlation";
        case EvidenceKind::ProtocolSignature: return "protocol-signature";
        case EvidenceKind::Port: return "port";
        case EvidenceKind::None_: break;
    }
    return "none";
}

FlowSummary FlowSummary::fromFlow(const Flow& f, bool active) {
    FlowSummary s;
    s.id = f.id;
    s.key = f.key;
    s.initiator = f.initiator();
    s.responder = f.responder();
    s.initiator_port = f.initiatorPort();
    s.responder_port = f.responderPort();
    s.transport = f.transport;
    s.app_protocol = f.app_protocol;
    s.classification = f.classification;
    s.first_seen = f.first_seen;
    s.last_seen = f.last_seen;
    s.packets_forward = f.packets_forward;
    s.packets_reverse = f.packets_reverse;
    s.bytes_forward = f.bytes_forward;
    s.bytes_reverse = f.bytes_reverse;
    s.packets_retained = f.packets_retained;
    s.packets_excluded = f.packets_excluded;
    s.retransmissions = f.retransmissions();
    s.out_of_order = f.outOfOrder();
    s.tcp_state = f.tcp_state;
    s.active = active && !f.closed;
    s.server_name = f.server_name;
    for (const auto& a : f.alpn) s.alpn += (s.alpn.empty() ? "" : ",") + a;
    s.tls_version = f.tls_version;
    s.user_agent = f.user_agent;
    s.dns_query = f.dns_query;
    s.http_summary = f.http_summary;
    return s;
}

// ---------------------------------------------------------------------------
// FlowTable
// ---------------------------------------------------------------------------

FlowTable::FlowTable(FlowTableLimits limits, uint64_t first_id, uint64_t id_stride)
    : limits_(limits), next_id_(first_id), id_stride_(id_stride ? id_stride : 1) {}

Flow& FlowTable::getOrCreate(const FlowKey& key, const Timestamp& now, bool& created) {
    auto it = index_.find(key);
    if (it != index_.end()) {
        // Deterministic expiry: a flow idle for longer than its timeout is
        // replaced by a new one, regardless of when maintenance last ran.
        const double idle = secondsBetween(it->second->last_seen, now);
        if (idle >= timeoutFor(*it->second) || (it->second->closed && idle >= limits_.tcp_closed_linger_s)) {
            evict(it->second);
        } else {
            created = false;
            touch(*it->second);
            return *it->second;
        }
    }
    if (index_.size() >= limits_.max_flows && !lru_.empty()) {
        evict(std::prev(lru_.end()));  // least recently used
    }
    lru_.emplace_front();
    Flow& f = lru_.front();
    f.id = next_id_;
    next_id_ += id_stride_;
    f.key = key;
    f.first_seen = now;
    f.last_seen = now;
    index_.emplace(key, lru_.begin());
    ++created_;
    created = true;
    return f;
}

Flow* FlowTable::find(const FlowKey& key) {
    auto it = index_.find(key);
    return it == index_.end() ? nullptr : &*it->second;
}

void FlowTable::touch(Flow& flow) {
    auto it = index_.find(flow.key);
    if (it == index_.end() || it->second == lru_.begin()) return;
    lru_.splice(lru_.begin(), lru_, it->second);
}

double flowTimeoutSeconds(const FlowTableLimits& limits, Protocol transport, TcpConnState state) {
    if (transport == Protocol::Tcp) {
        switch (state) {
            case TcpConnState::Closed:
            case TcpConnState::Reset: return limits.tcp_closed_linger_s;
            case TcpConnState::SynSent:
            case TcpConnState::SynReceived: return limits.tcp_handshake_timeout_s;
            default: return limits.tcp_established_timeout_s;
        }
    }
    if (transport == Protocol::Udp) return limits.udp_timeout_s;
    return limits.other_timeout_s;
}

double FlowTable::timeoutFor(const Flow& f) const noexcept { return flowTimeoutSeconds(limits_, f.transport, f.tcp_state); }

std::size_t FlowTable::expire(const Timestamp& now) {
    std::size_t removed = 0;
    // Walk from the least recently used end; stop at the first flow that is still fresh
    // for the strictest timeout (closed linger) to keep this cheap.
    while (!lru_.empty()) {
        auto it = std::prev(lru_.end());
        const double idle = secondsBetween(it->last_seen, now);
        if (idle < limits_.tcp_closed_linger_s && idle >= 0) break;
        if (idle >= timeoutFor(*it) || idle < 0) {
            evict(it);
            ++removed;
        } else {
            // Not expirable but it is the LRU tail: scan a bounded number of older entries.
            std::size_t scanned = 0;
            bool any = false;
            for (auto scan = std::prev(lru_.end()); scanned < 64 && scan != lru_.begin(); ++scanned) {
                auto prev = std::prev(scan);
                const double idle2 = secondsBetween(scan->last_seen, now);
                if (idle2 >= timeoutFor(*scan)) { evict(scan); ++removed; any = true; }
                scan = prev;
            }
            if (!any) break;
        }
    }
    return removed;
}

void FlowTable::evict(List::iterator it) {
    if (on_evict_) on_evict_(*it);
    index_.erase(it->key);
    lru_.erase(it);
    ++evicted_;
}

void FlowTable::flush() {
    while (!lru_.empty()) evict(lru_.begin());
}

// ---------------------------------------------------------------------------
// FlowTracker
// ---------------------------------------------------------------------------

namespace {

bool looksLikeServerPort(uint16_t port) {
    return port < 1024 || port == 8080 || port == 8443 || port == 3306 || port == 5432 || port == 1900 || port == 5353 || port == 3389;
}

}  // namespace

bool FlowTracker::track(const ParsedPacket& pkt, Update& out) {
    out = Update{};
    FlowKey key;
    bool source_is_a = true;
    if (!FlowKey::fromPacket(pkt, key, source_is_a)) return false;
    const Timestamp& ts = pkt.raw->timestamp;
    bool created = false;
    Flow& flow = table_.getOrCreate(key, ts, created);
    out.flow = &flow;
    out.created = created;

    if (created) {
        flow.transport = pkt.has_transport ? pkt.transport.protocol : (pkt.icmp ? (pkt.network.version == 6 ? Protocol::IcmpV6 : Protocol::Icmp) : Protocol::Unknown);
        // Decide the initiator.
        bool source_is_initiator = true;
        if (pkt.isTcp()) {
            const uint8_t f = pkt.transport.flags;
            if ((f & tcp_flags::kSyn) && (f & tcp_flags::kAck)) source_is_initiator = false;  // SYN-ACK: destination initiated
            else if (f & tcp_flags::kSyn) source_is_initiator = true;
            else {
                const bool sp_srv = looksLikeServerPort(pkt.transport.src_port);
                const bool dp_srv = looksLikeServerPort(pkt.transport.dst_port);
                if (sp_srv && !dp_srv) source_is_initiator = false;
            }
        } else if (pkt.has_transport) {
            const bool sp_srv = looksLikeServerPort(pkt.transport.src_port);
            const bool dp_srv = looksLikeServerPort(pkt.transport.dst_port);
            if (sp_srv && !dp_srv) source_is_initiator = false;
        } else if (pkt.icmp && (pkt.icmp->type == 0 || pkt.icmp->type == 129)) {
            source_is_initiator = false;  // echo reply
        }
        flow.initiator_is_a = (source_is_a == source_is_initiator);
    }

    const bool from_initiator = (source_is_a == flow.initiator_is_a);
    out.direction = from_initiator ? FlowDirection::Forward : FlowDirection::Reverse;
    if (ts > flow.last_seen) flow.last_seen = ts;
    if (ts < flow.first_seen) flow.first_seen = ts;
    const uint64_t frame_bytes = pkt.raw->original_length;
    if (from_initiator) { ++flow.packets_forward; flow.bytes_forward += frame_bytes; }
    else { ++flow.packets_reverse; flow.bytes_reverse += frame_bytes; }

    if (pkt.isTcp()) updateTcp(flow, pkt, out.direction, out);
    return true;
}

void FlowTracker::updateTcp(Flow& flow, const ParsedPacket& pkt, FlowDirection dir, Update& out) {
    const auto& t = pkt.transport;
    const uint8_t f = t.flags;
    TcpDirectionState& ds = (dir == FlowDirection::Forward) ? flow.tcp_forward : flow.tcp_reverse;
    const uint32_t len = static_cast<uint32_t>(pkt.payload_length);

    // --- sequence tracking: retransmission / out-of-order detection ---
    if (f & tcp_flags::kRst) {
        flow.tcp_state = TcpConnState::Reset;
        flow.closed = true;
    }
    const bool syn = (f & tcp_flags::kSyn) != 0;
    if (!ds.seen) {
        ds.seen = true;
        ds.syn_seen = syn;
        ds.next_seq = t.seq + (syn ? 1u : 0u) + len + ((f & tcp_flags::kFin) ? 1u : 0u);
        ds.highest_seq_end = ds.next_seq;
        ds.next_seq_valid = true;
        ds.payload_bytes += len;
    } else if (ds.next_seq_valid) {
        const uint32_t seq_end = t.seq + len + (syn ? 1u : 0u) + ((f & tcp_flags::kFin) ? 1u : 0u);
        if (syn && ds.syn_seen && !(f & tcp_flags::kAck)) {
            out.retransmission = true;  // repeated SYN
            ++ds.retransmissions;
        } else if (len == 0 && !syn && !(f & tcp_flags::kFin) && (f & tcp_flags::kAck) && t.seq == ds.next_seq - 1 && ds.payload_bytes > 0) {
            out.keep_alive = true;
        } else if (len > 0 && ds.gap_valid && !seqBefore(t.seq, ds.gap_start) && seqBefore(t.seq, ds.gap_end)) {
            // Fills (part of) a hole left by an earlier out-of-order segment.
            out.out_of_order = true;
            ++ds.out_of_order;
            if (!seqBefore(seq_end, ds.gap_end)) ds.gap_valid = false;
            else ds.gap_start = seq_end;
        } else if (len > 0 && seqBefore(t.seq, ds.next_seq) && !seqAfter(seq_end, ds.highest_seq_end)) {
            // Data entirely below what we already saw -> retransmission.
            out.retransmission = true;
            ++ds.retransmissions;
        } else if (len > 0 && seqAfter(t.seq, ds.next_seq)) {
            // Segment ahead of the expected position: previous data missing or reordered.
            out.out_of_order = true;
            ++ds.out_of_order;
            ds.gap_valid = true;
            ds.gap_start = ds.next_seq;
            ds.gap_end = t.seq;
            if (seqAfter(seq_end, ds.highest_seq_end)) ds.highest_seq_end = seq_end;
            ds.next_seq = seq_end;  // resynchronise on the newest data
        } else {
            if (seqAfter(seq_end, ds.highest_seq_end)) ds.highest_seq_end = seq_end;
            if (seqAfter(seq_end, ds.next_seq) || syn) ds.next_seq = seq_end;
        }
        if (!out.retransmission) ds.payload_bytes += len;
    }
    if (syn) ds.syn_seen = true;
    if (f & tcp_flags::kFin) ds.fin_seen = true;

    // --- connection state machine (observer's view) ---
    if (flow.tcp_state == TcpConnState::Reset) return;
    switch (flow.tcp_state) {
        case TcpConnState::None:
            if (syn && !(f & tcp_flags::kAck)) flow.tcp_state = TcpConnState::SynSent;
            else if (syn && (f & tcp_flags::kAck)) flow.tcp_state = TcpConnState::SynReceived;
            else flow.tcp_state = TcpConnState::MidStream;
            break;
        case TcpConnState::SynSent:
            if (syn && (f & tcp_flags::kAck) && dir == FlowDirection::Reverse) flow.tcp_state = TcpConnState::SynReceived;
            else if (!syn && (f & tcp_flags::kAck) && dir == FlowDirection::Forward && flow.tcp_reverse.seen) flow.tcp_state = TcpConnState::Established;
            break;
        case TcpConnState::SynReceived:
            if (!syn && (f & tcp_flags::kAck)) flow.tcp_state = TcpConnState::Established;
            break;
        case TcpConnState::MidStream:
        case TcpConnState::Established:
            if (f & tcp_flags::kFin) flow.tcp_state = TcpConnState::FinWait;
            break;
        case TcpConnState::FinWait:
            if (flow.tcp_forward.fin_seen && flow.tcp_reverse.fin_seen) flow.tcp_state = TcpConnState::Closing;
            break;
        case TcpConnState::Closing:
            if ((f & tcp_flags::kAck) && !(f & tcp_flags::kFin)) { flow.tcp_state = TcpConnState::Closed; flow.closed = true; }
            break;
        default:
            break;
    }
    if (flow.tcp_state == TcpConnState::FinWait && flow.tcp_forward.fin_seen && flow.tcp_reverse.fin_seen) flow.tcp_state = TcpConnState::Closing;
}

}  // namespace apa
