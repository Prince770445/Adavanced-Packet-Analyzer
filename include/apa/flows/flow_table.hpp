// SPDX-License-Identifier: MIT
// Bounded flow table with LRU eviction and capture-time based expiry, plus the
// FlowTracker that applies packets to flows (direction, TCP state, counters).
#pragma once

#include <cstdint>
#include <functional>
#include <list>
#include <unordered_map>

#include "apa/flows/flow.hpp"
#include "apa/flows/tcp_reassembler.hpp"

namespace apa {

struct FlowTableLimits {
    std::size_t max_flows = 200000;          // per table (per worker)
    double tcp_established_timeout_s = 300;  // idle timeout for established TCP
    double tcp_handshake_timeout_s = 60;     // idle timeout before the handshake completed
    double tcp_closed_linger_s = 5;          // keep closed flows this long for late packets
    double udp_timeout_s = 120;
    double other_timeout_s = 60;
};

// Idle timeout that applies to a flow in the given state.
double flowTimeoutSeconds(const FlowTableLimits& limits, Protocol transport, TcpConnState state);

class FlowTable {
public:
    using EvictCallback = std::function<void(Flow&)>;  // called before a flow is removed

    explicit FlowTable(FlowTableLimits limits = {}, uint64_t first_id = 1, uint64_t id_stride = 1);

    // Returns the flow for `key`, creating it when absent. `created` reports creation.
    Flow& getOrCreate(const FlowKey& key, const Timestamp& now, bool& created);
    Flow* find(const FlowKey& key);
    // Marks a flow as most-recently used.
    void touch(Flow& flow);
    // Expires idle flows relative to the capture time `now`. Returns number removed.
    std::size_t expire(const Timestamp& now);
    // Removes every flow (invoking the callback for each).
    void flush();
    void setEvictCallback(EvictCallback cb) { on_evict_ = std::move(cb); }

    [[nodiscard]] std::size_t size() const noexcept { return index_.size(); }
    [[nodiscard]] uint64_t totalCreated() const noexcept { return created_; }
    [[nodiscard]] uint64_t totalEvicted() const noexcept { return evicted_; }
    template <class Fn>
    void forEach(Fn&& fn) const {
        for (const auto& f : lru_) fn(f);
    }
    template <class Fn>
    void forEach(Fn&& fn) {
        for (auto& f : lru_) fn(f);
    }
    [[nodiscard]] double timeoutFor(const Flow& f) const noexcept;

private:
    using List = std::list<Flow>;
    void evict(List::iterator it);

    FlowTableLimits limits_;
    List lru_;                                                   // front = most recently used
    std::unordered_map<FlowKey, List::iterator, FlowKeyHash> index_;
    EvictCallback on_evict_;
    uint64_t next_id_;
    uint64_t id_stride_;
    uint64_t created_ = 0;
    uint64_t evicted_ = 0;
};

// Applies packets to flows: direction detection, counters, TCP state machine,
// retransmission / out-of-order detection.
class FlowTracker {
public:
    struct Update {
        Flow* flow = nullptr;
        FlowDirection direction = FlowDirection::Forward;
        bool created = false;
        bool retransmission = false;
        bool out_of_order = false;
        bool keep_alive = false;
    };

    explicit FlowTracker(FlowTableLimits limits = {}, uint64_t first_id = 1, uint64_t id_stride = 1) : table_(limits, first_id, id_stride) {}

    // Returns false when the packet has no flow (no IP/transport header).
    bool track(const ParsedPacket& pkt, Update& out);

    FlowTable& table() noexcept { return table_; }
    const FlowTable& table() const noexcept { return table_; }

    // Periodic maintenance: expire idle flows based on the capture clock.
    void maintain(const Timestamp& now) {
        if (secondsBetween(last_maintenance_, now) >= 1.0 || last_maintenance_.isZero()) {
            table_.expire(now);
            last_maintenance_ = now;
        }
    }

private:
    static void updateTcp(Flow& flow, const ParsedPacket& pkt, FlowDirection dir, Update& out);
    FlowTable table_;
    Timestamp last_maintenance_;
};

}  // namespace apa
