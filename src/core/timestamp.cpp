// SPDX-License-Identifier: MIT
#include "apa/core/timestamp.hpp"

#include <cstdio>
#include <ctime>

namespace apa {

namespace {
bool toTm(int64_t seconds, bool utc, std::tm& out) {
    const std::time_t t = static_cast<std::time_t>(seconds);
#if defined(_WIN32)
    return (utc ? gmtime_s(&out, &t) : localtime_s(&out, &t)) == 0;
#else
    return (utc ? gmtime_r(&t, &out) : localtime_r(&t, &out)) != nullptr;
#endif
}
}  // namespace

std::string Timestamp::toIsoString(bool utc) const {
    std::tm tm{};
    if (!toTm(seconds, utc, tm)) return toEpochString();
    char buf[64];
    std::snprintf(buf, sizeof buf, "%04d-%02d-%02d %02d:%02d:%02d.%09u", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday,
                  tm.tm_hour, tm.tm_min, tm.tm_sec, nanos);
    return buf;
}

std::string Timestamp::toEpochString() const {
    char buf[48];
    std::snprintf(buf, sizeof buf, "%lld.%06u", static_cast<long long>(seconds), nanos / 1000u);
    return buf;
}

std::string formatDuration(double s) {
    char buf[64];
    if (s < 0) s = 0;
    if (s < 1.0) std::snprintf(buf, sizeof buf, "%.0f ms", s * 1000.0);
    else if (s < 60.0) std::snprintf(buf, sizeof buf, "%.3f s", s);
    else if (s < 3600.0) std::snprintf(buf, sizeof buf, "%d min %.1f s", static_cast<int>(s / 60), s - 60 * static_cast<int>(s / 60));
    else std::snprintf(buf, sizeof buf, "%d h %d min", static_cast<int>(s / 3600), static_cast<int>((s - 3600 * static_cast<int>(s / 3600)) / 60));
    return buf;
}

std::string formatBytes(uint64_t bytes) {
    static const char* units[] = {"B", "KiB", "MiB", "GiB", "TiB"};
    double v = static_cast<double>(bytes);
    int u = 0;
    while (v >= 1024.0 && u < 4) { v /= 1024.0; ++u; }
    char buf[48];
    if (u == 0) std::snprintf(buf, sizeof buf, "%llu B", static_cast<unsigned long long>(bytes));
    else std::snprintf(buf, sizeof buf, "%.2f %s", v, units[u]);
    return buf;
}

std::string formatRate(double bps) {
    static const char* units[] = {"B/s", "KB/s", "MB/s", "GB/s"};
    int u = 0;
    while (bps >= 1000.0 && u < 3) { bps /= 1000.0; ++u; }
    char buf[48];
    std::snprintf(buf, sizeof buf, "%.2f %s", bps, units[u]);
    return buf;
}

}  // namespace apa
