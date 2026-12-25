// SPDX-License-Identifier: MIT
// Bounded single-direction TCP stream reassembler used to complete
// application-layer messages (e.g. a TLS Client Hello split over segments).
#pragma once

#include <algorithm>
#include <cstdint>
#include <map>
#include <vector>

#include "apa/core/byte_view.hpp"

namespace apa {

class TcpReassembler {
public:
    struct Limits {
        std::size_t max_stream_bytes = 64 * 1024;   // contiguous bytes retained
        std::size_t max_pending_bytes = 64 * 1024;  // out-of-order bytes buffered
        std::size_t max_pending_segments = 64;
    };

    enum class Result { Appended, Buffered, Duplicate, Overflow, Ignored };

    TcpReassembler() = default;
    explicit TcpReassembler(const Limits& limits) : limits_(limits) {}

    // Sets the first expected sequence number (first payload byte of the stream).
    void start(uint32_t initial_seq) {
        base_seq_ = initial_seq;
        started_ = true;
    }
    [[nodiscard]] bool started() const noexcept { return started_; }

    // Offers a segment. Returns how it was handled; contiguous() may grow.
    Result add(uint32_t seq, ByteView payload);

    [[nodiscard]] ByteView contiguous() const noexcept { return ByteView(stream_); }
    [[nodiscard]] uint32_t nextSeq() const noexcept { return base_seq_ + static_cast<uint32_t>(consumed_ + stream_.size()); }
    [[nodiscard]] std::size_t pendingBytes() const noexcept { return pending_bytes_; }
    [[nodiscard]] bool overflowed() const noexcept { return overflowed_; }

    // Drops the first n bytes of the contiguous stream (after a consumer parsed them).
    void consume(std::size_t n);
    void clear();

private:
    void drainPending();

    Limits limits_{};
    bool started_ = false;
    bool overflowed_ = false;
    uint32_t base_seq_ = 0;
    uint64_t consumed_ = 0;                              // bytes removed from the front of stream_
    std::vector<uint8_t> stream_;
    std::map<uint32_t, std::vector<uint8_t>> pending_;  // keyed by offset relative to base_seq_
    std::size_t pending_bytes_ = 0;
};

// Sequence arithmetic helpers (RFC 1982 style wrap-around comparison).
inline bool seqBefore(uint32_t a, uint32_t b) noexcept { return static_cast<int32_t>(a - b) < 0; }
inline bool seqAfter(uint32_t a, uint32_t b) noexcept { return static_cast<int32_t>(a - b) > 0; }

}  // namespace apa
