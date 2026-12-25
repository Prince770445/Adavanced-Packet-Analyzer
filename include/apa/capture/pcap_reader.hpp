// SPDX-License-Identifier: MIT
// Classic libpcap file reader: both byte orders, microsecond and nanosecond magics.
#pragma once

#include <cstdint>
#include <string>

#include "apa/capture/capture_reader.hpp"
#include "apa/core/file_util.hpp"

namespace apa {

class PcapReader final : public CaptureReader {
public:
    PcapReader() = default;
    ~PcapReader() override;

    Status open(const std::string& path) override;
    void close() override;
    ReadStatus next(RawPacket& out) override;
    ReadStatus readAt(uint64_t file_offset, RawPacket& out) override;

    [[nodiscard]] const CaptureFileInfo& info() const override { return info_; }
    [[nodiscard]] uint64_t bytesConsumed() const override { return offset_; }
    [[nodiscard]] const std::string& lastError() const override { return error_; }
    [[nodiscard]] uint64_t packetsRead() const override { return packets_; }

    static constexpr uint32_t kMagicMicro = 0xA1B2C3D4;
    static constexpr uint32_t kMagicNano = 0xA1B23C4D;

private:
    ReadStatus readRecord(uint64_t at, RawPacket& out, bool sequential);

    FilePtr file_;
    CaptureFileInfo info_;
    std::string error_;
    uint64_t offset_ = 0;
    uint64_t packets_ = 0;
    uint32_t effective_snaplen_ = kMaxPacketBytes;
    bool finished_ = false;
};

}  // namespace apa
