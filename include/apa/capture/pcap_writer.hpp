// SPDX-License-Identifier: MIT
// Writes classic PCAP files (little-endian, microsecond or nanosecond
// timestamps). Original timestamps, original lengths and the link type are
// preserved. Never overwrites an existing file unless explicitly allowed.
#pragma once

#include <cstdint>
#include <string>

#include "apa/capture/packet.hpp"
#include "apa/core/file_util.hpp"
#include "apa/core/result.hpp"

namespace apa {

struct PcapWriterOptions {
    LinkType link_type = LinkType::Ethernet;
    bool nanosecond_resolution = false;
    uint32_t snaplen = kMaxPacketBytes;
    bool allow_overwrite = false;
};

class PcapWriter {
public:
    PcapWriter() = default;
    ~PcapWriter();
    PcapWriter(const PcapWriter&) = delete;
    PcapWriter& operator=(const PcapWriter&) = delete;

    Status open(const std::string& path, const PcapWriterOptions& options);
    Status write(const RawPacket& packet);
    Status write(const Timestamp& ts, uint32_t original_length, const uint8_t* data, std::size_t length);
    Status close();

    [[nodiscard]] bool isOpen() const noexcept { return static_cast<bool>(file_); }
    [[nodiscard]] uint64_t packetsWritten() const noexcept { return packets_; }
    [[nodiscard]] uint64_t bytesWritten() const noexcept { return bytes_; }
    [[nodiscard]] const std::string& path() const noexcept { return path_; }

private:
    FilePtr file_;
    PcapWriterOptions options_;
    std::string path_;
    uint64_t packets_ = 0;
    uint64_t bytes_ = 0;
};

}  // namespace apa
