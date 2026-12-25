// SPDX-License-Identifier: MIT
// AnalysisSession: the façade used by the CLI and the GUI. Runs the complete
// pipeline (capture -> parse -> flows -> DPI -> rules -> statistics -> export)
// either inline (single thread) or with a worker pool whose output is
// re-sequenced so results are identical for any thread count.
#pragma once

#include <atomic>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <vector>

#include "apa/analytics/statistics.hpp"
#include "apa/capture/capture_reader.hpp"
#include "apa/core/result.hpp"
#include "apa/dpi/signature_db.hpp"
#include "apa/filtering/rule.hpp"
#include "apa/filtering/rule_engine.hpp"
#include "apa/flows/flow_table.hpp"

namespace apa {

enum class FilterMode { Auto, Streaming, TwoPass };

struct AnalysisOptions {
    std::string input_path;                 // capture file to analyse (offline mode)
    std::string output_path;                // optional filtered PCAP to write
    bool overwrite_output = false;
    RuleSet rules;
    std::shared_ptr<const SignatureDatabase> signatures;  // null = empty database (everything unknown)
    unsigned threads = 0;                   // 0 = automatic, 1 = single-threaded inline
    uint64_t max_packets = 0;               // 0 = unlimited
    std::size_t max_indexed_packets = 2000000;   // per-packet records kept for listing/GUI
    std::size_t max_completed_flows = 500000;
    FlowTableLimits flow_limits;
    FilterMode filter_mode = FilterMode::Auto;
    bool validate_checksums = true;
    bool keep_packet_index = true;
    std::size_t queue_capacity = 1024;      // per worker
    std::size_t max_in_flight = 16384;      // packets between reader and ordered output
};

// Compact per-packet record kept in memory for the packet list.
struct PacketRecord {
    uint64_t index = 0;
    Timestamp timestamp;
    uint64_t file_offset = 0;
    uint32_t length = 0;            // original length
    uint32_t captured_length = 0;
    IpAddress src;
    IpAddress dst;
    uint16_t src_port = 0;
    uint16_t dst_port = 0;
    Protocol protocol = Protocol::Unknown;   // highest identified protocol
    std::string application;                 // empty = unknown
    Confidence confidence = Confidence::Unknown;
    uint64_t flow_id = 0;                    // 0 = none
    FlowDirection direction = FlowDirection::Forward;
    bool retained = true;
    int16_t rule_index = -1;                 // index into FilterStats::per_rule, -1 = default action
    uint8_t warning_count = 0;
    bool retransmission = false;
    bool out_of_order = false;
    std::string info;
};

struct ProgressInfo {
    uint64_t packets = 0;
    uint64_t bytes_consumed = 0;
    uint64_t total_bytes = 0;      // 0 when unknown (live)
    uint64_t retained = 0;
    uint64_t excluded = 0;
    uint64_t flows_active = 0;
    double elapsed_seconds = 0;
    int pass = 1;
    int passes = 1;
};

struct AnalysisResult {
    CaptureFileInfo file_info;
    CaptureStatistics stats;
    FilterStats filter_stats;
    std::vector<FlowSummary> flows;      // completed and still-active flows, ordered by first packet
    std::vector<PacketRecord> packets;   // bounded by max_indexed_packets
    bool packet_index_truncated = false;
    std::vector<std::string> warnings;   // file-level warnings and limitations
    bool cancelled = false;
    bool input_truncated = false;        // capture ended inside a record
    bool input_corrupt = false;
    std::string input_message;           // reader message for truncated/corrupt input
    std::string output_path;
    uint64_t output_packets = 0;
    double elapsed_seconds = 0;
    unsigned threads_used = 1;
    bool two_pass = false;
    std::string signatures_source;
    std::string rules_source;
};

// Re-evaluates the rule set for one packet using the final knowledge of its
// flow (from the result) and returns the decision with a human-readable reason.
// Used by the GUI packet inspector ("why was this packet excluded?").
Decision explainDecision(const RuleSet& rules, const ParsedPacket& packet, const PacketRecord& record, const FlowSummary* flow);

class AnalysisSession {
public:
    using ProgressCallback = std::function<void(const ProgressInfo&)>;

    explicit AnalysisSession(AnalysisOptions options);
    ~AnalysisSession();
    AnalysisSession(const AnalysisSession&) = delete;
    AnalysisSession& operator=(const AnalysisSession&) = delete;

    // Runs to completion (blocking). Safe to call from a worker thread of a GUI.
    Result<AnalysisResult> run();
    // Requests cancellation; run() returns a partial result with cancelled = true.
    void cancel();
    [[nodiscard]] bool cancelled() const noexcept { return cancel_.load(); }

    void setProgressCallback(ProgressCallback cb, unsigned interval_ms = 200);

    // Snapshots usable while run() is in progress (thread-safe).
    [[nodiscard]] CaptureStatistics statisticsSnapshot() const;
    [[nodiscard]] std::vector<FlowSummary> activeFlowsSnapshot(std::size_t max_flows = 20000) const;
    [[nodiscard]] std::vector<PacketRecord> packetsSnapshot(std::size_t from_index, std::size_t max_count) const;
    [[nodiscard]] std::size_t packetsIndexed() const;

    // Effective number of worker threads chosen for `threads`.
    static unsigned resolveThreads(unsigned requested);

    [[nodiscard]] const AnalysisOptions& options() const noexcept { return options_; }

private:
    struct Impl;
    AnalysisOptions options_;
    std::unique_ptr<Impl> impl_;
    std::atomic<bool> cancel_{false};
};

}  // namespace apa
