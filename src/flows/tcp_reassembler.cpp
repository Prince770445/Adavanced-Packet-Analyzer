// SPDX-License-Identifier: MIT
#include "apa/flows/tcp_reassembler.hpp"

namespace apa {

// Internally all positions are offsets relative to the initial sequence number
// (base), which makes 32-bit wrap-around a non-issue as long as the window
// (stream + pending, bounded by the limits) stays far below 2^31 bytes.

TcpReassembler::Result TcpReassembler::add(uint32_t seq, ByteView payload) {
    if (!started_) start(seq);
    if (payload.empty()) return Result::Ignored;

    const uint32_t rel32 = seq - base_seq_;
    if (rel32 > 0x7FFFFFFFu) {
        // Segment lies before the base (old retransmission) or absurdly far ahead.
        const uint32_t before = base_seq_ - seq;
        if (before < payload.size()) {
            payload = payload.from(before).value_or(ByteView{});
            return add(base_seq_, payload);
        }
        return Result::Duplicate;
    }
    uint64_t rel = rel32;
    const uint64_t next_rel = consumed_ + stream_.size();

    if (rel < next_rel) {
        const uint64_t overlap = next_rel - rel;
        if (overlap >= payload.size()) return Result::Duplicate;
        payload = payload.from(static_cast<std::size_t>(overlap)).value_or(ByteView{});
        rel = next_rel;
    }

    if (rel == next_rel) {
        if (stream_.size() + payload.size() > limits_.max_stream_bytes) {
            overflowed_ = true;
            const std::size_t room = limits_.max_stream_bytes > stream_.size() ? limits_.max_stream_bytes - stream_.size() : 0;
            stream_.insert(stream_.end(), payload.data(), payload.data() + room);
            return Result::Overflow;
        }
        stream_.insert(stream_.end(), payload.data(), payload.data() + payload.size());
        drainPending();
        return Result::Appended;
    }

    // Gap ahead of the expected position: buffer the segment.
    const uint64_t gap = rel - next_rel;
    if (gap > limits_.max_pending_bytes || pending_.size() >= limits_.max_pending_segments ||
        pending_bytes_ + payload.size() > limits_.max_pending_bytes) {
        overflowed_ = true;
        return Result::Overflow;
    }
    auto [it, inserted] = pending_.try_emplace(static_cast<uint32_t>(rel), payload.toVector());
    if (!inserted) return Result::Duplicate;
    pending_bytes_ += payload.size();
    return Result::Buffered;
}

void TcpReassembler::drainPending() {
    while (!pending_.empty()) {
        auto it = pending_.begin();
        const uint64_t next_rel = consumed_ + stream_.size();
        const uint64_t rel = it->first;
        std::vector<uint8_t> data = std::move(it->second);
        pending_bytes_ -= data.size();
        pending_.erase(it);
        if (rel + data.size() <= next_rel) continue;  // fully duplicate
        const std::size_t skip = rel < next_rel ? static_cast<std::size_t>(next_rel - rel) : 0;
        if (rel > next_rel) {
            // Still a gap: put it back and stop.
            pending_bytes_ += data.size();
            pending_.emplace(static_cast<uint32_t>(rel), std::move(data));
            return;
        }
        const std::size_t room = limits_.max_stream_bytes > stream_.size() ? limits_.max_stream_bytes - stream_.size() : 0;
        const std::size_t take = std::min(data.size() - skip, room);
        if (take < data.size() - skip) overflowed_ = true;
        stream_.insert(stream_.end(), data.begin() + static_cast<std::ptrdiff_t>(skip), data.begin() + static_cast<std::ptrdiff_t>(skip + take));
        if (take == 0) return;
    }
}

void TcpReassembler::consume(std::size_t n) {
    if (n >= stream_.size()) {
        consumed_ += stream_.size();
        stream_.clear();
    } else {
        consumed_ += n;
        stream_.erase(stream_.begin(), stream_.begin() + static_cast<std::ptrdiff_t>(n));
    }
}

void TcpReassembler::clear() {
    consumed_ += stream_.size();
    stream_.clear();
    pending_.clear();
    pending_bytes_ = 0;
    overflowed_ = false;
}

}  // namespace apa
