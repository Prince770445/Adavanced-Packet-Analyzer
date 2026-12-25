// SPDX-License-Identifier: MIT
// Capture timestamp with nanosecond resolution. Always derived from the capture
// (file or live driver), never from the wall clock of the analysing machine.
#pragma once

#include <cstdint>
#include <string>

namespace apa {

struct Timestamp {
    int64_t seconds = 0;   // seconds since Unix epoch (UTC)
    uint32_t nanos = 0;    // 0 .. 999 999 999

    static Timestamp fromMicros(int64_t sec, uint32_t usec) {
        return Timestamp{sec + static_cast<int64_t>(usec / 1000000u), (usec % 1000000u) * 1000u};
    }
    static Timestamp fromNanos(int64_t sec, uint32_t nsec) {
        return Timestamp{sec + static_cast<int64_t>(nsec / 1000000000u), nsec % 1000000000u};
    }
    static Timestamp fromTotalNanos(int64_t total_ns) {
        int64_t s = total_ns / 1000000000LL;
        int64_t n = total_ns % 1000000000LL;
        if (n < 0) { n += 1000000000LL; --s; }
        return Timestamp{s, static_cast<uint32_t>(n)};
    }
    [[nodiscard]] int64_t totalNanos() const noexcept { return seconds * 1000000000LL + static_cast<int64_t>(nanos); }
    [[nodiscard]] int64_t totalMicros() const noexcept { return seconds * 1000000LL + static_cast<int64_t>(nanos / 1000u); }
    [[nodiscard]] double toDouble() const noexcept { return static_cast<double>(seconds) + static_cast<double>(nanos) / 1e9; }
    [[nodiscard]] bool isZero() const noexcept { return seconds == 0 && nanos == 0; }

    // "2024-01-31 14:05:09.123456789" (UTC)
    [[nodiscard]] std::string toIsoString(bool utc = true) const;
    // Seconds with 6 decimals, e.g. "1700000000.337777"
    [[nodiscard]] std::string toEpochString() const;

    friend bool operator<(const Timestamp& a, const Timestamp& b) noexcept {
        return a.seconds != b.seconds ? a.seconds < b.seconds : a.nanos < b.nanos;
    }
    friend bool operator>(const Timestamp& a, const Timestamp& b) noexcept { return b < a; }
    friend bool operator<=(const Timestamp& a, const Timestamp& b) noexcept { return !(b < a); }
    friend bool operator>=(const Timestamp& a, const Timestamp& b) noexcept { return !(a < b); }
    friend bool operator==(const Timestamp& a, const Timestamp& b) noexcept { return a.seconds == b.seconds && a.nanos == b.nanos; }
    friend bool operator!=(const Timestamp& a, const Timestamp& b) noexcept { return !(a == b); }
};

// Signed difference b - a in seconds.
inline double secondsBetween(const Timestamp& a, const Timestamp& b) noexcept {
    return static_cast<double>(b.seconds - a.seconds) + (static_cast<double>(b.nanos) - static_cast<double>(a.nanos)) / 1e9;
}

std::string formatDuration(double seconds);
std::string formatBytes(uint64_t bytes);
std::string formatRate(double bytes_per_second);

}  // namespace apa
