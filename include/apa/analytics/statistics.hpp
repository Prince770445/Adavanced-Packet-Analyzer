// SPDX-License-Identifier: MIT
// Aggregated statistics of an analysis run. Every number shown by the CLI, the
// reports and the GUI comes from this structure.
#pragma once

#include <cstdint>
#include <map>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "apa/core/ip_address.hpp"
#include "apa/core/timestamp.hpp"
#include "apa/flows/flow.hpp"
#include "apa/parsers/layers.hpp"
#include "apa/parsers/protocol.hpp"

namespace apa {

struct Counter {
    uint64_t packets = 0;
    uint64_t bytes = 0;
    void add(uint64_t b) noexcept { ++packets; bytes += b; }
};

struct EndpointStats {
    uint64_t packets_sent = 0;
    uint64_t packets_received = 0;
    uint64_t bytes_sent = 0;
    uint64_t bytes_received = 0;
    [[nodiscard]] uint64_t packets() const noexcept { return packets_sent + packets_received; }
    [[nodiscard]] uint64_t bytes() const noexcept { return bytes_sent + bytes_received; }
};

struct ApplicationStats {
    std::string name;
    std::string category;
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t flows = 0;
    uint64_t confirmed_flows = 0;
    uint64_t inferred_flows = 0;
    uint64_t upload_bytes = 0;
    uint64_t download_bytes = 0;
};

struct TimeBucket {
    double start_seconds = 0;      // seconds since the first packet
    uint64_t packets = 0;
    uint64_t bytes = 0;
    uint64_t retained_packets = 0;
    uint64_t excluded_packets = 0;
    uint64_t retained_bytes = 0;
    uint64_t excluded_bytes = 0;
};

struct CaptureStatistics {
    // Summary
    uint64_t packets = 0;
    uint64_t bytes = 0;                 // original (on-the-wire) bytes
    uint64_t captured_bytes = 0;        // bytes present in the capture
    Timestamp first_timestamp;
    Timestamp last_timestamp;
    uint64_t packets_with_warnings = 0;
    uint64_t truncated_packets = 0;
    uint64_t retained_packets = 0;
    uint64_t excluded_packets = 0;
    uint64_t retained_bytes = 0;
    uint64_t excluded_bytes = 0;
    uint64_t retransmissions = 0;
    uint64_t out_of_order = 0;
    uint64_t fragments = 0;
    uint64_t flows_created = 0;
    uint64_t flows_active = 0;
    uint64_t dns_queries = 0;
    uint64_t dns_responses = 0;
    uint64_t tls_client_hellos = 0;
    uint64_t tls_ech = 0;

    // Distributions
    std::map<Protocol, Counter> link_protocols;
    std::map<Protocol, Counter> network_protocols;
    std::map<Protocol, Counter> transport_protocols;
    std::map<Protocol, Counter> app_protocols;        // highest identified protocol per packet
    std::map<std::string, ApplicationStats> applications;  // by application name ("" = unknown)
    std::unordered_map<IpAddress, EndpointStats, IpAddressHash> endpoints;
    std::map<std::string, Counter> warning_counts;    // by warning code name
    std::vector<uint64_t> size_histogram;             // buckets, see sizeBucketLabel()
    std::vector<TimeBucket> timeline;                 // fixed-width buckets since the first packet (bounded)
    double timeline_bucket_seconds = 0.1;             // width of one timeline bucket (grows for long captures)
    std::map<std::string, uint64_t> server_names;     // SNI/Host -> packets (bounded)
    std::map<std::string, uint64_t> dns_names;        // queried names -> count (bounded)

    [[nodiscard]] double durationSeconds() const noexcept { return packets ? secondsBetween(first_timestamp, last_timestamp) : 0.0; }
    [[nodiscard]] double packetsPerSecond() const noexcept { const double d = durationSeconds(); return d > 0 ? static_cast<double>(packets) / d : 0.0; }
    [[nodiscard]] double bytesPerSecond() const noexcept { const double d = durationSeconds(); return d > 0 ? static_cast<double>(bytes) / d : 0.0; }
    [[nodiscard]] std::size_t uniqueAddresses() const noexcept { return endpoints.size(); }

    static const char* sizeBucketLabel(std::size_t bucket);
    static std::size_t sizeBucketFor(uint32_t length);
    static constexpr std::size_t kSizeBuckets = 8;
    static constexpr std::size_t kMaxTimelineBuckets = 100000;
    static constexpr std::size_t kMaxNamedEntries = 5000;
};

// Incrementally builds CaptureStatistics; single-threaded (fed by the ordered output stage).
class StatisticsAggregator {
public:
    StatisticsAggregator();

    struct PacketFacts {
        const ParsedPacket* packet = nullptr;
        bool has_flow = false;
        FlowDirection direction = FlowDirection::Forward;
        Protocol app_protocol = Protocol::Unknown;      // identified for this packet/flow
        const Classification* classification = nullptr; // may be null
        bool retained = true;
        bool retransmission = false;
        bool out_of_order = false;
        bool flow_created = false;
        bool dns_query = false;
        bool dns_response = false;
        bool tls_client_hello = false;
        bool tls_ech = false;
        const std::string* server_name = nullptr;
        const std::string* dns_name = nullptr;
    };

    void add(const PacketFacts& facts);
    // Flow-level application accounting (called when a flow is finished or snapshotted).
    void addFlowSummary(const FlowSummary& flow);
    void setActiveFlows(uint64_t n) { stats_.flows_active = n; }
    void setFlowsCreated(uint64_t n) { stats_.flows_created = n; }

    [[nodiscard]] const CaptureStatistics& stats() const noexcept { return stats_; }
    CaptureStatistics& mutableStats() noexcept { return stats_; }

private:
    CaptureStatistics stats_;
    int64_t timeline_base_ns_ = 0;
    int64_t bucket_ns_ = 100000000;  // 100 ms
    bool timeline_started_ = false;
};

}  // namespace apa
