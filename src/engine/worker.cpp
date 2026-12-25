// SPDX-License-Identifier: MIT
#include "apa/parsers/app_detector.hpp"
#include "pipeline.hpp"

namespace apa::engine_detail {

Worker::Worker(uint32_t index, const AnalysisOptions& options, const SignatureDatabase& signatures, const RuleSet& rules, FinalTable* final_table)
    : index_(index), options_(options), classifier_(signatures), rules_(rules), tracker_(options.flow_limits, 1, 1), final_table_(final_table) {
    tracker_.table().setEvictCallback([this](Flow& f) {
        FlowSummary s = FlowSummary::fromFlow(f, flushing_ && !f.closed);
        final_by_flow_.erase(f.id);
        evicted_.push_back(std::move(s));
    });
}

Worker::~Worker() = default;

void Worker::inspect(Flow& flow, FlowDirection dir, const ParsedPacket& pkt, bool retransmission, PacketResult& out, AppLayerInfo& app) {
    (void)out;
    ByteView payload = pkt.payload();
    if (payload.empty()) return;
    AppDetectHints hints;
    hints.flow_protocol = flow.app_protocol;
    hints.websocket = flow.websocket;
    hints.from_initiator = dir == FlowDirection::Forward;

    constexpr uint32_t kMaxInspectBytes = 32 * 1024;  // per direction; afterwards only cheap labelling
    uint32_t& inspected = dir == FlowDirection::Forward ? flow.inspected_forward : flow.inspected_reverse;
    if (inspected >= kMaxInspectBytes || flow.websocket) {
        app = detectApplicationLayer(pkt, payload, hints);
        return;
    }

    if (pkt.isTcp()) {
        auto& reasm = dir == FlowDirection::Forward ? flow.reasm_forward : flow.reasm_reverse;
        if (reasm) {
            // Continue an incomplete message: feed the reassembler, parse the contiguous stream.
            reasm->add(pkt.transport.seq, payload);
            app = detectApplicationLayer(pkt, reasm->contiguous(), hints);
            if (!app.needs_more_data || reasm->overflowed()) {
                if (app.identified() && (app.tls ? app.tls->complete : true)) flow.metadata_complete = true;
                inspected += static_cast<uint32_t>(reasm->contiguous().size());
                reasm.reset();
            }
            if (!app.identified() || app.needs_more_data) {
                // Packet-level description for the Info column while the message is incomplete.
                AppLayerInfo single = detectApplicationLayer(pkt, payload, hints);
                if (single.identified() && !app.identified()) app = single;
                else if (app.identified() && app.needs_more_data) app.summary += " [reassembling]";
            }
            return;
        }
        app = detectApplicationLayer(pkt, payload, hints);
        if (retransmission) return;
        if (app.needs_more_data && !flow.metadata_complete && app.bytes_needed <= 64 * 1024 && !pkt.raw->isSliced()) {
            reasm = std::make_unique<TcpReassembler>();
            reasm->start(pkt.transport.seq);
            reasm->add(pkt.transport.seq, payload);
            return;  // bytes counted when the message completes
        }
        if (app.identified() && (app.tls ? app.tls->complete : true) && (app.tls || app.http)) flow.metadata_complete = true;
        inspected += static_cast<uint32_t>(payload.size());
        return;
    }
    app = detectApplicationLayer(pkt, payload, hints);
    inspected += static_cast<uint32_t>(payload.size());
}

void Worker::process(Job&& job, PacketResult& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    processLocked(std::move(job), out);
}

void Worker::processBatch(std::vector<Job>&& jobs, std::vector<PacketResult>& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    out.resize(jobs.size());
    for (std::size_t i = 0; i < jobs.size(); ++i) processLocked(std::move(jobs[i]), out[i]);
}

void Worker::processLocked(Job&& job, PacketResult& out) {
    out.index = job.raw.index;
    out.worker = index_;
    out.raw = std::move(job.raw);
    out.parsed = std::move(job.parsed);
    out.parsed.raw = &out.raw;
    if (options_.validate_checksums) PacketParser::verifyChecksums(out.parsed);
    const ParsedPacket& pkt = out.parsed;
    const RawPacket& raw = out.raw;

    PacketRecord& rec = out.record;
    rec.index = raw.index;
    rec.timestamp = raw.timestamp;
    rec.file_offset = raw.file_offset;
    rec.length = raw.original_length;
    rec.captured_length = raw.capturedLength();
    rec.warning_count = static_cast<uint8_t>(pkt.warnings.size() > 255 ? 255 : pkt.warnings.size());
    rec.protocol = pkt.top_protocol;
    if (pkt.has_network) { rec.src = pkt.network.src; rec.dst = pkt.network.dst; }
    else if (pkt.arp) { rec.src = pkt.arp->sender_ip; rec.dst = pkt.arp->target_ip; }
    if (pkt.has_transport) { rec.src_port = pkt.transport.src_port; rec.dst_port = pkt.transport.dst_port; }

    FlowTracker::Update upd;
    Flow* flow = nullptr;
    AppLayerInfo app;
    const FinalFlowInfo* final_info = nullptr;

    tracker_.maintain(raw.timestamp);
    if (tracker_.track(pkt, upd)) {
        flow = upd.flow;
        out.has_flow = true;
        out.flow_created = upd.created;
        rec.flow_id = flow->id;
        rec.direction = upd.direction;
        out.responder = flow->responder();
        out.retransmission = upd.retransmission;
        out.out_of_order = upd.out_of_order;
        rec.retransmission = upd.retransmission;
        rec.out_of_order = upd.out_of_order;

        if (final_table_) {
            if (upd.created) {
                auto it = final_table_->find(flow->key);
                if (it != final_table_->end() && it->second.next < it->second.entries.size()) {
                    final_by_flow_[flow->id] = &it->second.entries[it->second.next++];
                }
            }
            auto fit = final_by_flow_.find(flow->id);
            if (fit != final_by_flow_.end()) final_info = fit->second;
        }

        inspect(*flow, upd.direction, pkt, upd.retransmission, out, app);
        if (app.identified()) {
            classifier_.apply(*flow, app, upd.direction, &out.dns_answers);
        } else if (flow->app_protocol == Protocol::Unknown || !flow->classification.known()) {
            classifier_.applyPortFallback(*flow, flow->transport, flow->initiatorPort(), flow->responderPort());
        }
        if (app.dns) {
            out.dns_query = !app.dns->is_response;
            out.dns_response = app.dns->is_response;
            if (!app.dns->questions.empty()) out.dns_name = app.dns->questions.front().name;
        }
        if (app.tls && app.tls->handshake_type == 1 && !flow->tls_client_hello_seen) {
            flow->tls_client_hello_seen = true;
            out.tls_client_hello = true;
            out.tls_ech = app.tls->has_ech;
        }
        out.app_protocol = app.identified() ? app.protocol : (flow->app_protocol != Protocol::Unknown ? flow->app_protocol : pkt.top_protocol);
        out.classification = final_info ? final_info->classification : flow->classification;
        out.server_name = final_info ? final_info->server_name : flow->server_name;
        if (final_info && final_info->app_protocol != Protocol::Unknown && !app.identified()) out.app_protocol = final_info->app_protocol;
        out.flow_duration_s = secondsBetween(flow->first_seen, raw.timestamp);
    } else {
        out.app_protocol = pkt.top_protocol;
    }

    rec.protocol = out.app_protocol != Protocol::Unknown ? out.app_protocol : pkt.top_protocol;
    rec.application = out.classification.application;
    rec.confidence = out.classification.confidence;
    if (options_.keep_packet_index) {
        rec.info = summarizePacket(pkt, app.identified() ? &app : nullptr);
        if (upd.retransmission) rec.info = "[TCP Retransmission] " + rec.info;
        else if (upd.out_of_order) rec.info = "[TCP Out-Of-Order] " + rec.info;
        else if (upd.keep_alive) rec.info = "[TCP Keep-Alive] " + rec.info;
    }

    // Rule evaluation
    MatchContext ctx;
    ctx.packet = &pkt;
    ctx.flow = flow;
    ctx.direction = upd.direction;
    ctx.flow_duration_s = out.flow_duration_s;
    if (final_info) {
        ctx.final_classification = &final_info->classification;
        ctx.final_server_name = &final_info->server_name;
        ctx.final_app_protocol = final_info->app_protocol;
    }
    const Decision d = rules_.evaluate(ctx);
    out.retained = d.retained();
    rec.retained = d.retained();
    rec.rule_index = -1;
    if (d.rule) {
        const auto& per_rule = rules_.stats().per_rule;
        for (std::size_t i = 0; i < per_rule.size(); ++i)
            if (per_rule[i].rule_id == d.rule->id) { rec.rule_index = static_cast<int16_t>(i); break; }
    }
    out.rule_index = rec.rule_index;
    if (flow) {
        if (out.retained) ++flow->packets_retained;
        else ++flow->packets_excluded;
    }
    if (!evicted_.empty()) {
        out.finished_flows = std::move(evicted_);
        evicted_.clear();
    }
}

void Worker::finish(std::vector<FlowSummary>& out) {
    std::lock_guard<std::mutex> lock(mutex_);
    flushing_ = true;
    tracker_.table().flush();
    flushing_ = false;
    out.insert(out.end(), std::make_move_iterator(evicted_.begin()), std::make_move_iterator(evicted_.end()));
    evicted_.clear();
}

std::vector<FlowSummary> Worker::snapshot(std::size_t max_flows) const {
    std::lock_guard<std::mutex> lock(mutex_);
    std::vector<FlowSummary> out;
    tracker_.table().forEach([&](const Flow& f) {
        if (out.size() < max_flows) out.push_back(FlowSummary::fromFlow(f, true));
    });
    return out;
}

}  // namespace apa::engine_detail
