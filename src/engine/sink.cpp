// SPDX-License-Identifier: MIT
#include <algorithm>

#include "apa/core/logger.hpp"
#include "pipeline.hpp"

namespace apa::engine_detail {

OrderedSink::OrderedSink(const AnalysisOptions& options, const SignatureDatabase& signatures, bool collect_only, FinalTable* final_out)
    : options_(options), classifier_(signatures), collect_only_(collect_only), final_out_(final_out) {}

Status OrderedSink::openWriter(const CaptureFileInfo& info) {
    if (collect_only_ || options_.output_path.empty()) return okStatus();
    PcapWriterOptions wo;
    wo.link_type = info.link_type;
    wo.nanosecond_resolution = info.nanosecond_resolution;
    wo.snaplen = info.snaplen ? info.snaplen : kMaxPacketBytes;
    wo.allow_overwrite = options_.overwrite_output;
    Status st = writer_.open(options_.output_path, wo);
    if (!st.ok()) return st;
    writer_open_ = true;
    writer_link_type_ = info.link_type;
    return okStatus();
}

uint64_t OrderedSink::mapFlowId(uint32_t worker, uint64_t local_id) const {
    std::lock_guard<std::mutex> lock(mutex_);
    auto it = flow_id_map_.find(flowMapKey(worker, local_id));
    return it == flow_id_map_.end() ? 0 : it->second;
}

void OrderedSink::consume(PacketResult&& r) {
    std::lock_guard<std::mutex> lock(mutex_);
    r.parsed.raw = &r.raw;
    ++packets_seen_;
    if (packets_seen_ == 1 || last_timestamp_ < r.raw.timestamp) last_timestamp_ = r.raw.timestamp;

    // Flow id mapping (first packet of a flow assigns the next global id).
    uint64_t global_flow = 0;
    if (r.has_flow) {
        const uint64_t key = flowMapKey(r.worker, r.record.flow_id);
        if (r.flow_created) {
            global_flow = next_flow_id_++;
            flow_id_map_[key] = global_flow;
        } else {
            auto it = flow_id_map_.find(key);
            global_flow = it == flow_id_map_.end() ? 0 : it->second;
        }
        r.record.flow_id = global_flow;
    }

    // DNS cache (ordered) and correlation for flows without stronger evidence.
    for (const auto& a : r.dns_answers) dns_cache_.remember(a.address, a.name, r.raw.timestamp);
    if (r.has_flow && !(r.classification.known() && r.classification.confidence == Confidence::Confirmed)) {
        classifier_.applyDnsCorrelation(r.classification, r.responder, dns_cache_);
        r.record.application = r.classification.application;
        r.record.confidence = r.classification.confidence;
    }

    // Flows finished while this packet was processed.
    for (auto& f : r.finished_flows) {
        const uint64_t key = flowMapKey(r.worker, f.id);
        auto it = flow_id_map_.find(key);
        f.id = it == flow_id_map_.end() ? 0 : it->second;
        if (it != flow_id_map_.end()) flow_id_map_.erase(it);
        classifier_.applyDnsCorrelation(f.classification, f.responder, dns_cache_);
        if (final_out_) {
            FinalFlowList& list = (*final_out_)[f.key];
            list.entries.push_back(FinalFlowInfo{f.classification, f.server_name, f.app_protocol});
        }
        if (!collect_only_) {
            aggregator_.addFlowSummary(f);
            if (flows_.size() < options_.max_completed_flows) flows_.push_back(std::move(f));
            else flows_truncated_ = true;
        }
    }

    if (r.retained) ++retained_; else ++excluded_;

    if (collect_only_) return;

    // Statistics
    StatisticsAggregator::PacketFacts facts;
    facts.packet = &r.parsed;
    facts.has_flow = r.has_flow;
    facts.direction = r.record.direction;
    facts.app_protocol = r.app_protocol;
    facts.classification = &r.classification;
    facts.retained = r.retained;
    facts.retransmission = r.retransmission;
    facts.out_of_order = r.out_of_order;
    facts.flow_created = r.flow_created;
    facts.dns_query = r.dns_query;
    facts.dns_response = r.dns_response;
    facts.tls_client_hello = r.tls_client_hello;
    facts.tls_ech = r.tls_ech;
    facts.server_name = r.server_name.empty() ? nullptr : &r.server_name;
    facts.dns_name = r.dns_name.empty() ? nullptr : &r.dns_name;
    aggregator_.add(facts);

    // Export
    if (writer_open_ && r.retained) {
        if (r.raw.link_type == writer_link_type_) {
            Status st = writer_.write(r.raw);
            if (!st.ok() && warnings_.size() < 16) warnings_.push_back("output write failed: " + st.message);
        } else {
            ++writer_skipped_;
        }
    }

    // Packet index
    if (options_.keep_packet_index) {
        if (packets_.size() < options_.max_indexed_packets) packets_.push_back(std::move(r.record));
        else index_truncated_ = true;
    }
}

void OrderedSink::addFinishedFlows(std::vector<FlowSummary>&& flows, uint32_t worker) {
    std::lock_guard<std::mutex> lock(mutex_);
    // Flows flushed at the end of the capture: decide "active at end" from the
    // global capture end time so the answer does not depend on thread timing.
    const Timestamp capture_end = last_timestamp_;
    for (auto& f : flows) {
        const uint64_t key = flowMapKey(worker, f.id);
        auto it = flow_id_map_.find(key);
        f.id = it == flow_id_map_.end() ? 0 : it->second;
        if (f.active) {
            const bool closed = f.transport == Protocol::Tcp && (f.tcp_state == TcpConnState::Closed || f.tcp_state == TcpConnState::Reset);
            const double idle = secondsBetween(f.last_seen, capture_end);
            f.active = !closed && idle < flowTimeoutSeconds(options_.flow_limits, f.transport, f.tcp_state);
        }
        classifier_.applyDnsCorrelation(f.classification, f.responder, dns_cache_);
        if (final_out_) {
            FinalFlowList& list = (*final_out_)[f.key];
            list.entries.push_back(FinalFlowInfo{f.classification, f.server_name, f.app_protocol});
        }
        if (!collect_only_) {
            aggregator_.addFlowSummary(f);
            if (flows_.size() < options_.max_completed_flows) flows_.push_back(std::move(f));
            else flows_truncated_ = true;
        }
    }
}

void OrderedSink::finalize() {
    std::lock_guard<std::mutex> lock(mutex_);
    std::sort(flows_.begin(), flows_.end(), [](const FlowSummary& a, const FlowSummary& b) { return a.id < b.id; });
    if (final_out_) {
        // For one key, flows complete in the order they were created (a key is
        // unique in the table), so the entry lists are already in creation order.
        for (auto& [key, list] : *final_out_) {
            (void)key;
            list.next = 0;
        }
    }
    if (writer_skipped_) warnings_.push_back(std::to_string(writer_skipped_) + " packets with a different link-layer type were not written to the output file");
    if (index_truncated_) warnings_.push_back("packet list limited to " + std::to_string(options_.max_indexed_packets) + " entries (statistics cover all packets)");
    if (flows_truncated_) warnings_.push_back("flow list limited to " + std::to_string(options_.max_completed_flows) + " flows (statistics cover all flows)");
    aggregator_.setFlowsCreated(next_flow_id_ - 1);
}

CaptureStatistics OrderedSink::statisticsSnapshot() const {
    std::lock_guard<std::mutex> lock(mutex_);
    CaptureStatistics copy = aggregator_.stats();
    copy.flows_created = next_flow_id_ - 1;
    return copy;
}

std::vector<PacketRecord> OrderedSink::packetsSnapshot(std::size_t from, std::size_t max_count) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<PacketRecord> out;
    if (from >= packets_.size()) return out;
    const std::size_t end = std::min(packets_.size(), from + max_count);
    out.assign(packets_.begin() + static_cast<std::ptrdiff_t>(from), packets_.begin() + static_cast<std::ptrdiff_t>(end));
    return out;
}

std::size_t OrderedSink::packetsIndexed() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return packets_.size();
}

}  // namespace apa::engine_detail
