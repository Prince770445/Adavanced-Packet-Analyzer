// SPDX-License-Identifier: MIT
// PCAPNG reader: multiple sections (each with its own byte order), multiple
// interfaces with per-interface timestamp resolution and offset, Enhanced /
// Simple / legacy Packet Blocks. Unknown blocks are skipped.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "apa/capture/capture_reader.hpp"
#include "apa/core/file_util.hpp"

namespace apa {

class PcapNgReader final : public CaptureReader {
public:
    PcapNgReader() = default;
    ~PcapNgReader() override;

    Status open(const std::string& path) override;
    void close() override;
    ReadStatus next(RawPacket& out) override;
    ReadStatus readAt(uint64_t file_offset, RawPacket& out) override;

    [[nodiscard]] const CaptureFileInfo& info() const override { return info_; }
    [[nodiscard]] uint64_t bytesConsumed() const override { return offset_; }
    [[nodiscard]] const std::string& lastError() const override { return error_; }
    [[nodiscard]] uint64_t packetsRead() const override { return packets_; }

    static constexpr uint32_t kBlockSectionHeader = 0x0A0D0D0A;
    static constexpr uint32_t kBlockInterface = 0x00000001;
    static constexpr uint32_t kBlockPacketLegacy = 0x00000002;
    static constexpr uint32_t kBlockSimplePacket = 0x00000003;
    static constexpr uint32_t kBlockNameResolution = 0x00000004;
    static constexpr uint32_t kBlockInterfaceStats = 0x00000005;
    static constexpr uint32_t kBlockEnhancedPacket = 0x00000006;
    static constexpr uint32_t kByteOrderMagic = 0x1A2B3C4D;
    static constexpr uint32_t kMaxBlockBytes = 64u * 1024u * 1024u;

private:
    enum class BlockResult { Packet, Skip, EndOfStream, Truncated, Corrupt, IoError };

    // Reads the block at `at`. For packet blocks fills `out` and returns Packet.
    BlockResult readBlock(uint64_t at, RawPacket& out, uint64_t& consumed, bool sequential, bool allow_section_change);
    bool parseSectionHeader(const std::vector<uint8_t>& body, bool& big_endian);
    void parseInterfaceBlock(const std::vector<uint8_t>& body);
    const CaptureInterface* interfaceFor(uint32_t id) const;

    FilePtr file_;
    CaptureFileInfo info_;
    std::string error_;
    uint64_t offset_ = 0;
    uint64_t packets_ = 0;
    bool big_endian_ = false;
    bool finished_ = false;
    uint32_t section_interface_base_ = 0;  // interface ids are per-section; we make them global
    uint32_t section_interface_count_ = 0;
};

}  // namespace apa
