// SPDX-License-Identifier: MIT
#include "apa/analytics/statistics.hpp"

namespace apa {

const char* CaptureStatistics::sizeBucketLabel(std::size_t bucket) {
    static const char* labels[kSizeBuckets] = {"0-63", "64-127", "128-255", "256-511", "512-1023", "1024-1518", "1519-9000", "> 9000"};
    return bucket < kSizeBuckets ? labels[bucket] : "?";
}

std::size_t CaptureStatistics::sizeBucketFor(uint32_t len) {
    if (len < 64) return 0;
    if (len < 128) return 1;
    if (len < 256) return 2;
    if (len < 512) return 3;
    if (len < 1024) return 4;
    if (len <= 1518) return 5;
    if (len <= 9000) return 6;
    return 7;
}

StatisticsAggregator::StatisticsAggregator() { stats_.size_histogram.assign(CaptureStatistics::kSizeBuckets, 0); }

void StatisticsAggregator::add(const PacketFacts& f) {
    const ParsedPacket& p = *f.packet;
    const RawPacket& raw = *p.raw;
    const uint64_t bytes = raw.original_length;
    CaptureStatistics& s = stats_;

    if (s.packets == 0 || raw.timestamp < s.first_timestamp) s.first_timestamp = raw.timestamp;
    if (s.packets == 0 || raw.timestamp > s.last_timestamp) s.last_timestamp = raw.timestamp;
    ++s.packets;
    s.bytes += bytes;
    s.captured_bytes += raw.data.size();
    if (!p.warnings.empty()) ++s.packets_with_warnings;
    if (raw.isSliced()) ++s.truncated_packets;
    for (const auto& w : p.warnings) s.warning_counts[parseWarningName(w.code)].add(bytes);
    if (f.retained) { ++s.retained_packets; s.retained_bytes += bytes; }
    else { ++s.excluded_packets; s.excluded_bytes += bytes; }
    if (f.retransmission) ++s.retransmissions;
    if (f.out_of_order) ++s.out_of_order;
    if (p.has_network && p.network.isFragment()) ++s.fragments;
    if (f.dns_query) ++s.dns_queries;
    if (f.dns_response) ++s.dns_responses;
    if (f.tls_client_hello) ++s.tls_client_hellos;
    if (f.tls_ech) ++s.tls_ech;

    if (p.has_link) s.link_protocols[p.link.protocol == Protocol::Unknown ? Protocol::Unknown : p.link.protocol].add(bytes);
    if (p.has_network) s.network_protocols[p.network.protocol].add(bytes);
    else if (p.arp) s.network_protocols[Protocol::Arp].add(bytes);
    if (p.has_transport) s.transport_protocols[p.transport.protocol].add(bytes);
    else if (p.icmp) s.transport_protocols[p.top_protocol].add(bytes);
    const Protocol top = f.app_protocol != Protocol::Unknown ? f.app_protocol : p.top_protocol;
    s.app_protocols[top].add(bytes);

    // Application accounting is flow-based (see addFlowSummary); packets without a
    // flow (ARP, unsupported link types ...) are attributed to "unknown" here.
    if (!f.has_flow) {
        ApplicationStats& as = s.applications[std::string()];
        ++as.packets;
        as.bytes += bytes;
    }

    if (p.has_network) {
        EndpointStats& src = s.endpoints[p.network.src];
        ++src.packets_sent;
        src.bytes_sent += bytes;
        EndpointStats& dst = s.endpoints[p.network.dst];
        ++dst.packets_received;
        dst.bytes_received += bytes;
    }
    ++s.size_histogram[CaptureStatistics::sizeBucketFor(raw.original_length)];

    // Timeline: fixed-width buckets since the first packet. When the capture
    // outgrows the bucket limit the resolution is doubled and buckets merged, so
    // memory stays bounded for captures of any length.
    if (!timeline_started_) { timeline_base_ns_ = raw.timestamp.totalNanos(); timeline_started_ = true; }
    const int64_t rel_ns = raw.timestamp.totalNanos() - timeline_base_ns_;
    if (rel_ns >= 0) {
        while (static_cast<uint64_t>(rel_ns / bucket_ns_) >= CaptureStatistics::kMaxTimelineBuckets) {
            bucket_ns_ *= 2;
            std::vector<TimeBucket> merged((s.timeline.size() + 1) / 2);
            for (std::size_t i = 0; i < s.timeline.size(); ++i) {
                TimeBucket& m = merged[i / 2];
                const TimeBucket& b = s.timeline[i];
                m.packets += b.packets; m.bytes += b.bytes;
                m.retained_packets += b.retained_packets; m.excluded_packets += b.excluded_packets;
                m.retained_bytes += b.retained_bytes; m.excluded_bytes += b.excluded_bytes;
            }
            for (std::size_t i = 0; i < merged.size(); ++i) merged[i].start_seconds = static_cast<double>(i) * static_cast<double>(bucket_ns_) / 1e9;
            s.timeline = std::move(merged);
            s.timeline_bucket_seconds = static_cast<double>(bucket_ns_) / 1e9;
        }
        const std::size_t idx = static_cast<std::size_t>(rel_ns / bucket_ns_);
        if (s.timeline.size() <= idx) {
            const std::size_t old = s.timeline.size();
            s.timeline.resize(idx + 1);
            for (std::size_t i = old; i < s.timeline.size(); ++i) s.timeline[i].start_seconds = static_cast<double>(i) * static_cast<double>(bucket_ns_) / 1e9;
        }
        TimeBucket& b = s.timeline[idx];
        ++b.packets;
        b.bytes += bytes;
        if (f.retained) { ++b.retained_packets; b.retained_bytes += bytes; }
        else { ++b.excluded_packets; b.excluded_bytes += bytes; }
    }

    if (f.server_name && !f.server_name->empty() && (s.server_names.size() < CaptureStatistics::kMaxNamedEntries || s.server_names.count(*f.server_name)))
        ++s.server_names[*f.server_name];
    if (f.dns_name && !f.dns_name->empty() && (s.dns_names.size() < CaptureStatistics::kMaxNamedEntries || s.dns_names.count(*f.dns_name)))
        ++s.dns_names[*f.dns_name];
}

void StatisticsAggregator::addFlowSummary(const FlowSummary& flow) {
    const std::string name = flow.classification.known() ? flow.classification.application : std::string();
    ApplicationStats& as = stats_.applications[name];
    if (as.name.empty() && !name.empty()) { as.name = name; as.category = flow.classification.category; }
    ++as.flows;
    as.packets += flow.packets();
    as.bytes += flow.bytes();
    as.upload_bytes += flow.bytes_forward;
    as.download_bytes += flow.bytes_reverse;
    if (flow.classification.confidence == Confidence::Confirmed) ++as.confirmed_flows;
    else if (flow.classification.confidence == Confidence::Inferred) ++as.inferred_flows;
}

}  // namespace apa
