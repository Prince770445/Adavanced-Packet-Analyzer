// SPDX-License-Identifier: MIT
// Internal pipeline components of AnalysisSession (not part of the public API).
#pragma once

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "apa/analytics/statistics.hpp"
#include "apa/capture/pcap_writer.hpp"
#include "apa/dpi/classifier.hpp"
#include "apa/engine/analysis_session.hpp"
#include "apa/filtering/rule_engine.hpp"
#include "apa/flows/flow_table.hpp"
#include "apa/parsers/packet_parser.hpp"

namespace apa::engine_detail {

// Final per-flow knowledge gathered by pass 1 of two-pass filtering.
struct FinalFlowInfo {
    Classification classification;
    std::string server_name;
    Protocol app_protocol = Protocol::Unknown;
};

struct FinalFlowList {
    std::vector<FinalFlowInfo> entries;  // in creation order for this key
    std::size_t next = 0;                // consumed by pass 2 (one worker per key)
};

using FinalTable = std::unordered_map<FlowKey, FinalFlowList, FlowKeyHash>;

struct Job {
    RawPacket raw;
    ParsedPacket parsed;   // parsed.raw points at `raw` (fixed up after moves)
    uint32_t worker = 0;
};

struct PacketResult {
    uint64_t index = 0;
    RawPacket raw;
    ParsedPacket parsed;
    PacketRecord record;                 // record.flow_id holds the worker-local id
    uint32_t worker = 0;
    bool has_flow = false;
    bool flow_created = false;
    IpAddress responder;                 // flow responder (for DNS correlation)
    Classification classification;
    Protocol app_protocol = Protocol::Unknown;
    bool dns_query = false;
    bool dns_response = false;
    bool tls_client_hello = false;
    bool tls_ech = false;
    std::string server_name;
    std::string dns_name;
    std::vector<DnsAnswerRecord> dns_answers;
    std::vector<FlowSummary> finished_flows;   // flows evicted while processing this packet (local ids)
    bool retained = true;
    int16_t rule_index = -1;
    bool retransmission = false;
    bool out_of_order = false;
    double flow_duration_s = 0;
};

class Worker {
public:
    Worker(uint32_t index, const AnalysisOptions& options, const SignatureDatabase& signatures, const RuleSet& rules, FinalTable* final_table);
    ~Worker();

    void process(Job&& job, PacketResult& out);
    void processBatch(std::vector<Job>&& jobs, std::vector<PacketResult>& out);
    // Flushes every remaining flow into `out` (local ids), marking them active unless closed.
    void finish(std::vector<FlowSummary>& out);
    [[nodiscard]] std::vector<FlowSummary> snapshot(std::size_t max_flows) const;
    [[nodiscard]] const FilterStats& filterStats() const noexcept { return rules_.stats(); }
    [[nodiscard]] uint64_t flowsCreated() const noexcept { return tracker_.table().totalCreated(); }
    [[nodiscard]] std::size_t activeFlows() const noexcept { return tracker_.table().size(); }

private:
    void processLocked(Job&& job, PacketResult& out);
    void inspect(Flow& flow, FlowDirection dir, const ParsedPacket& pkt, bool retransmission, PacketResult& out, AppLayerInfo& app);

    uint32_t index_;
    const AnalysisOptions& options_;
    Classifier classifier_;
    RuleEngine rules_;
    FlowTracker tracker_;
    FinalTable* final_table_;
    std::unordered_map<uint64_t, const FinalFlowInfo*> final_by_flow_;
    std::vector<FlowSummary> evicted_;   // filled by the table's eviction callback
    bool flushing_ = false;
    mutable std::mutex mutex_;           // protects the flow table during snapshots
};

class OrderedSink {
public:
    OrderedSink(const AnalysisOptions& options, const SignatureDatabase& signatures, bool collect_only, FinalTable* final_out);

    Status openWriter(const CaptureFileInfo& info);
    void consume(PacketResult&& r);
    void addFinishedFlows(std::vector<FlowSummary>&& flows, uint32_t worker);
    void finalize();

    // Thread-safe accessors used for snapshots.
    [[nodiscard]] CaptureStatistics statisticsSnapshot() const;
    [[nodiscard]] std::vector<PacketRecord> packetsSnapshot(std::size_t from, std::size_t max_count) const;
    [[nodiscard]] std::size_t packetsIndexed() const;
    uint64_t mapFlowId(uint32_t worker, uint64_t local_id) const;

    // Results (valid after finalize()).
    CaptureStatistics& stats() noexcept { return aggregator_.mutableStats(); }
    std::vector<FlowSummary>& flows() noexcept { return flows_; }
    std::vector<PacketRecord>& packets() noexcept { return packets_; }
    [[nodiscard]] bool packetIndexTruncated() const noexcept { return index_truncated_; }
    [[nodiscard]] uint64_t outputPackets() const noexcept { return writer_.packetsWritten(); }
    [[nodiscard]] uint64_t packetsSeen() const noexcept { return packets_seen_; }
    [[nodiscard]] uint64_t retained() const noexcept { return retained_; }
    [[nodiscard]] uint64_t excluded() const noexcept { return excluded_; }
    [[nodiscard]] std::vector<std::string> takeWarnings() { return std::move(warnings_); }
    Status closeWriter() { return writer_.close(); }
    [[nodiscard]] bool completedFlowsTruncated() const noexcept { return flows_truncated_; }

private:
    const AnalysisOptions& options_;
    Classifier classifier_;
    bool collect_only_;
    FinalTable* final_out_;
    PcapWriter writer_;
    bool writer_open_ = false;
    LinkType writer_link_type_ = LinkType::Ethernet;
    uint64_t writer_skipped_ = 0;
    DnsCache dns_cache_;
    StatisticsAggregator aggregator_;
    std::vector<FlowSummary> flows_;
    std::vector<PacketRecord> packets_;
    bool index_truncated_ = false;
    bool flows_truncated_ = false;
    uint64_t packets_seen_ = 0;
    uint64_t retained_ = 0;
    uint64_t excluded_ = 0;
    uint64_t next_flow_id_ = 1;
    Timestamp last_timestamp_;
    std::unordered_map<uint64_t, uint64_t> flow_id_map_;  // (worker<<40 | local) -> global
    std::vector<std::string> warnings_;
    mutable std::mutex mutex_;
};

inline uint64_t flowMapKey(uint32_t worker, uint64_t local_id) { return (static_cast<uint64_t>(worker) << 40) | (local_id & 0xFFFFFFFFFFull); }

}  // namespace apa::engine_detail
