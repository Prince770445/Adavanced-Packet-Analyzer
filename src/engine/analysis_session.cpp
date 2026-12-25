// SPDX-License-Identifier: MIT
#include "apa/engine/analysis_session.hpp"

#include <algorithm>
#include <chrono>
#include <map>
#include <thread>
#include <unordered_map>

#include "apa/core/file_util.hpp"
#include "apa/core/logger.hpp"
#include "apa/threading/bounded_queue.hpp"
#include "pipeline.hpp"

namespace apa {

using namespace engine_detail;

struct AnalysisSession::Impl {
    std::shared_ptr<const SignatureDatabase> signatures;
    SignatureDatabase empty_signatures;
    std::vector<std::unique_ptr<Worker>> workers;
    std::unique_ptr<OrderedSink> sink;
    ProgressCallback progress;
    unsigned progress_interval_ms = 200;
    std::chrono::steady_clock::time_point started;
    std::chrono::steady_clock::time_point last_progress;
    int pass = 1;
    int passes = 1;
    uint64_t total_bytes = 0;
    mutable std::mutex state_mutex;  // guards workers/sink pointers during snapshots
};

AnalysisSession::AnalysisSession(AnalysisOptions options) : options_(std::move(options)), impl_(std::make_unique<Impl>()) {
    impl_->signatures = options_.signatures;
}

AnalysisSession::~AnalysisSession() = default;

void AnalysisSession::cancel() { cancel_.store(true); }

void AnalysisSession::setProgressCallback(ProgressCallback cb, unsigned interval_ms) {
    impl_->progress = std::move(cb);
    impl_->progress_interval_ms = interval_ms ? interval_ms : 200;
}

unsigned AnalysisSession::resolveThreads(unsigned requested) {
    if (requested >= 1) return std::min(requested, 64u);
    // Measured on the 1M-packet benchmark: throughput peaks at 4 workers because
    // the reader and the ordered output stage are serial (see docs/BENCHMARKS.md).
    const unsigned hw = std::thread::hardware_concurrency();
    if (hw <= 2) return 1;
    return std::min(hw - 1, 4u);
}

CaptureStatistics AnalysisSession::statisticsSnapshot() const {
    std::lock_guard<std::mutex> lock(impl_->state_mutex);
    if (!impl_->sink) return {};
    return impl_->sink->statisticsSnapshot();
}

std::vector<FlowSummary> AnalysisSession::activeFlowsSnapshot(std::size_t max_flows) const {
    std::lock_guard<std::mutex> lock(impl_->state_mutex);
    std::vector<FlowSummary> out;
    if (!impl_->sink) return out;
    for (std::size_t w = 0; w < impl_->workers.size() && out.size() < max_flows; ++w) {
        auto part = impl_->workers[w]->snapshot(max_flows - out.size());
        for (auto& f : part) {
            f.id = impl_->sink->mapFlowId(static_cast<uint32_t>(w), f.id);
            out.push_back(std::move(f));
        }
    }
    std::sort(out.begin(), out.end(), [](const FlowSummary& a, const FlowSummary& b) { return a.id < b.id; });
    return out;
}

std::vector<PacketRecord> AnalysisSession::packetsSnapshot(std::size_t from_index, std::size_t max_count) const {
    std::lock_guard<std::mutex> lock(impl_->state_mutex);
    if (!impl_->sink) return {};
    return impl_->sink->packetsSnapshot(from_index, max_count);
}

std::size_t AnalysisSession::packetsIndexed() const {
    std::lock_guard<std::mutex> lock(impl_->state_mutex);
    return impl_->sink ? impl_->sink->packetsIndexed() : 0;
}

namespace {

struct PassOutcome {
    bool truncated = false;
    bool corrupt = false;
    std::string message;
    uint64_t packets_read = 0;
    uint64_t bytes_consumed = 0;
    bool cancelled = false;
};

}  // namespace

Decision explainDecision(const RuleSet& rules, const ParsedPacket& packet, const PacketRecord& record, const FlowSummary* flow) {
    RuleEngine engine(rules);
    Flow f;
    MatchContext ctx;
    ctx.packet = &packet;
    ctx.direction = record.direction;
    if (flow) {
        f.key = flow->key;
        f.transport = flow->transport;
        f.app_protocol = flow->app_protocol;
        f.classification = flow->classification;
        f.server_name = flow->server_name;
        f.dns_query = flow->dns_query;
        f.first_seen = flow->first_seen;
        f.last_seen = flow->last_seen;
        f.tcp_state = flow->tcp_state;
        ctx.flow = &f;
        ctx.flow_duration_s = secondsBetween(flow->first_seen, record.timestamp);
    }
    return engine.test(ctx);
}

Result<AnalysisResult> AnalysisSession::run() {
    AnalysisResult result;
    impl_->started = std::chrono::steady_clock::now();
    impl_->last_progress = impl_->started;
    const SignatureDatabase& signatures = impl_->signatures ? *impl_->signatures : impl_->empty_signatures;
    result.signatures_source = impl_->signatures ? impl_->signatures->sourcePath() : "(none)";
    result.rules_source = options_.rules.source_path;

    if (options_.input_path.empty()) return Error{ErrorCode::InvalidArgument, "no input capture file given"};
    if (Status st = options_.rules.validate(); !st.ok()) return st;

    // Probe the input once (format, link type) before starting any work.
    {
        auto probe = openCaptureFile(options_.input_path);
        if (!probe) return probe.error();
        result.file_info = probe.value()->info();
    }
    if (!options_.output_path.empty() && !options_.overwrite_output && fileExists(options_.output_path)) {
        return Error{ErrorCode::OutputExists, "output file already exists: " + options_.output_path + " (choose another name or allow overwriting)"};
    }

    const unsigned threads = resolveThreads(options_.threads);
    result.threads_used = threads;
    RuleEngine probe_engine(options_.rules);
    // The number of passes depends only on the rules, never on whether a file is written: statistics shown
    // by `analyze` and by the GUI must match what `filter` / the export would remove.
    bool two_pass = false;
    if (!probe_engine.empty()) {
        if (options_.filter_mode == FilterMode::TwoPass) two_pass = true;
        else if (options_.filter_mode == FilterMode::Auto) two_pass = probe_engine.hasFlowLevelConditions();
    }
    result.two_pass = two_pass;
    impl_->passes = two_pass ? 2 : 1;

    FinalTable final_table;
    PassOutcome outcome;

    auto runPass = [&](int pass, bool collect_only, FinalTable* final_in, FinalTable* final_out) -> Status {
        impl_->pass = pass;
        auto reader_result = openCaptureFile(options_.input_path);
        if (!reader_result) return reader_result.error();
        std::unique_ptr<CaptureReader> reader = std::move(reader_result.value());
        impl_->total_bytes = reader->info().file_size;

        {
            std::lock_guard<std::mutex> lock(impl_->state_mutex);
            impl_->workers.clear();
            for (unsigned w = 0; w < threads; ++w)
                impl_->workers.push_back(std::make_unique<Worker>(w, options_, signatures, options_.rules, final_in));
            impl_->sink = std::make_unique<OrderedSink>(options_, signatures, collect_only, final_out);
        }
        OrderedSink& sink = *impl_->sink;
        if (!collect_only) {
            Status st = sink.openWriter(reader->info());
            if (!st.ok()) return st;
        }

        PacketParser parser(PacketParserOptions{false});  // checksums are verified by the workers
        outcome = PassOutcome{};

        auto reportProgress = [&](bool force) {
            if (!impl_->progress) return;
            const auto now = std::chrono::steady_clock::now();
            if (!force && now - impl_->last_progress < std::chrono::milliseconds(impl_->progress_interval_ms)) return;
            impl_->last_progress = now;
            ProgressInfo p;
            p.packets = sink.packetsSeen();
            p.bytes_consumed = reader->bytesConsumed();
            p.total_bytes = impl_->total_bytes;
            p.retained = sink.retained();
            p.excluded = sink.excluded();
            uint64_t active = 0;
            for (const auto& w : impl_->workers) active += w->activeFlows();
            p.flows_active = active;
            p.elapsed_seconds = std::chrono::duration<double>(now - impl_->started).count();
            p.pass = pass;
            p.passes = impl_->passes;
            impl_->progress(p);
        };

        auto readJob = [&](Job& job) -> bool {
            if (cancel_.load()) { outcome.cancelled = true; return false; }
            if (options_.max_packets && outcome.packets_read >= options_.max_packets) return false;
            const ReadStatus st = reader->next(job.raw);
            if (st != ReadStatus::Ok) {
                if (st == ReadStatus::Truncated) { outcome.truncated = true; outcome.message = reader->lastError(); }
                else if (st == ReadStatus::Corrupt) { outcome.corrupt = true; outcome.message = reader->lastError(); }
                else if (st == ReadStatus::IoError) { outcome.corrupt = true; outcome.message = reader->lastError(); }
                return false;
            }
            ++outcome.packets_read;
            job.parsed = parser.parse(job.raw);
            FlowKey key;
            bool a = false;
            if (threads > 1) {
                if (FlowKey::fromPacket(job.parsed, key, a)) job.worker = static_cast<uint32_t>(key.hash() % threads);
                else job.worker = static_cast<uint32_t>(job.raw.index % threads);
            } else {
                job.worker = 0;
            }
            return true;
        };

        if (threads <= 1) {
            Worker& worker = *impl_->workers[0];
            Job job;
            PacketResult res;
            while (readJob(job)) {
                res = PacketResult{};
                worker.process(std::move(job), res);
                sink.consume(std::move(res));
                job = Job{};
                if ((outcome.packets_read & 1023) == 0) reportProgress(false);
            }
        } else {
            // Batched pipeline. The reader groups packets into "rounds" of up to
            // round_size packets: one job batch per worker plus an assignment list
            // (the worker id of every packet in capture order). Job batches of a
            // round are always pushed before the round's assignment list, so the
            // ordered sink never waits for work that has not been handed out.
            const std::size_t round_size = std::max<std::size_t>(64, options_.queue_capacity);
            const std::size_t queue_batches = 4;
            using JobBatch = std::vector<Job>;
            using ResultBatch = std::vector<PacketResult>;
            std::vector<std::unique_ptr<BoundedQueue<JobBatch>>> in_queues;
            std::vector<std::unique_ptr<BoundedQueue<ResultBatch>>> out_queues;
            for (unsigned w = 0; w < threads; ++w) {
                in_queues.push_back(std::make_unique<BoundedQueue<JobBatch>>(queue_batches));
                out_queues.push_back(std::make_unique<BoundedQueue<ResultBatch>>(queue_batches));
            }
            BoundedQueue<std::vector<uint8_t>> assignments(queue_batches * 2);

            std::vector<std::thread> worker_threads;
            for (unsigned w = 0; w < threads; ++w) {
                worker_threads.emplace_back([&, w] {
                    Worker& worker = *impl_->workers[w];
                    while (auto batch = in_queues[w]->pop()) {
                        ResultBatch results;
                        worker.processBatch(std::move(*batch), results);
                        out_queues[w]->push(std::move(results));
                    }
                    out_queues[w]->close();
                });
            }
            std::thread sink_thread([&] {
                std::vector<ResultBatch> current(threads);
                std::vector<std::size_t> cursor(threads, 0);
                while (auto list = assignments.pop()) {
                    for (uint8_t w : *list) {
                        if (cursor[w] >= current[w].size()) {
                            auto next = out_queues[w]->pop();
                            if (!next) return;  // cannot happen unless a worker died
                            current[w] = std::move(*next);
                            cursor[w] = 0;
                        }
                        sink.consume(std::move(current[w][cursor[w]++]));
                    }
                }
            });

            std::vector<JobBatch> open(threads);
            std::vector<uint8_t> order;
            order.reserve(round_size);
            auto flushRound = [&] {
                for (unsigned w = 0; w < threads; ++w) {
                    if (open[w].empty()) continue;
                    in_queues[w]->push(std::move(open[w]));
                    open[w] = JobBatch{};
                }
                if (!order.empty()) {
                    assignments.push(std::move(order));
                    order = std::vector<uint8_t>{};
                    order.reserve(round_size);
                }
            };
            Job job;
            while (readJob(job)) {
                const uint8_t w = static_cast<uint8_t>(job.worker);
                open[w].push_back(std::move(job));
                order.push_back(w);
                job = Job{};
                if (order.size() >= round_size) flushRound();
                if ((outcome.packets_read & 4095) == 0) reportProgress(false);
            }
            flushRound();
            for (auto& q : in_queues) q->close();
            assignments.close();
            for (auto& t : worker_threads) t.join();
            sink_thread.join();
        }

        // Flush flow tables in worker order (deterministic) and finalize.
        for (unsigned w = 0; w < threads; ++w) {
            std::vector<FlowSummary> remaining;
            impl_->workers[w]->finish(remaining);
            // Order by local id so the global ordering (by first packet) is preserved after mapping.
            std::sort(remaining.begin(), remaining.end(), [](const FlowSummary& x, const FlowSummary& y) { return x.id < y.id; });
            sink.addFinishedFlows(std::move(remaining), w);
        }
        sink.finalize();
        outcome.bytes_consumed = reader->bytesConsumed();
        reportProgress(true);
        if (!collect_only) {
            Status st = sink.closeWriter();
            if (!st.ok()) return st;
        }
        return okStatus();
    };

    if (two_pass) {
        Status st = runPass(1, true, nullptr, &final_table);
        if (!st.ok()) return st;
        if (outcome.cancelled) {
            result.cancelled = true;
            result.elapsed_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - impl_->started).count();
            return result;
        }
    }
    Status st = runPass(two_pass ? 2 : 1, false, two_pass ? &final_table : nullptr, nullptr);
    if (!st.ok()) return st;

    OrderedSink& sink = *impl_->sink;
    result.stats = std::move(sink.stats());
    result.flows = std::move(sink.flows());
    result.packets = std::move(sink.packets());
    result.packet_index_truncated = sink.packetIndexTruncated();
    result.output_packets = sink.outputPackets();
    result.output_path = options_.output_path;
    result.cancelled = outcome.cancelled;
    result.input_truncated = outcome.truncated;
    result.input_corrupt = outcome.corrupt;
    result.input_message = outcome.message;
    result.warnings = sink.takeWarnings();
    for (const auto& w : result.file_info.warnings) result.warnings.push_back(w);
    if (outcome.truncated) result.warnings.push_back("input capture is truncated: " + outcome.message);
    if (outcome.corrupt) result.warnings.push_back("input capture is corrupt after " + std::to_string(outcome.packets_read) + " packets: " + outcome.message);
    if (options_.max_packets && outcome.packets_read >= options_.max_packets) result.warnings.push_back("stopped after the configured limit of " + std::to_string(options_.max_packets) + " packets");

    // Merge filter statistics from all workers.
    {
        RuleEngine merged(options_.rules);
        for (const auto& w : impl_->workers) merged.merge(w->filterStats());
        result.filter_stats = merged.stats();
    }
    result.stats.flows_active = 0;
    for (const auto& f : result.flows)
        if (f.active) ++result.stats.flows_active;

    // Relabel the packet list with the final classification of each flow so that
    // every packet of a connection shows the same application.
    if (!result.packets.empty()) {
        std::unordered_map<uint64_t, const FlowSummary*> by_id;
        by_id.reserve(result.flows.size());
        for (const auto& f : result.flows) by_id[f.id] = &f;
        for (auto& p : result.packets) {
            if (!p.flow_id) continue;
            auto it = by_id.find(p.flow_id);
            if (it == by_id.end()) continue;
            p.application = it->second->classification.application;
            p.confidence = it->second->classification.confidence;
            if (p.protocol == Protocol::Tcp || p.protocol == Protocol::Udp) {
                if (it->second->app_protocol != Protocol::Unknown) p.protocol = it->second->app_protocol;
            }
        }
    }
    result.elapsed_seconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - impl_->started).count();
    return result;
}

}  // namespace apa
