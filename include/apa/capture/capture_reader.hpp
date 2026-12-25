// SPDX-License-Identifier: MIT
// Uniform interface over capture-file formats (PCAP, PCAPNG). Files are read
// incrementally; nothing is loaded into memory as a whole.
#pragma once

#include <cstdint>
#include <memory>
#include <string>
#include <vector>

#include "apa/capture/packet.hpp"
#include "apa/core/result.hpp"

namespace apa {

enum class CaptureFormat { Unknown, Pcap, PcapNg };
const char* captureFormatName(CaptureFormat format);

enum class ReadStatus {
    Ok,           // a packet was produced
    EndOfStream,  // clean end of file
    Truncated,    // file ends in the middle of a record (packet not produced)
    Corrupt,      // invalid record (length/magic); reading cannot continue safely
    IoError,
};
const char* readStatusName(ReadStatus status);

struct CaptureInterface {
    uint32_t id = 0;
    std::string name;
    std::string description;
    LinkType link_type = LinkType::Ethernet;
    uint32_t snaplen = 0;
    uint64_t ticks_per_second = 1000000;  // timestamp resolution
    int64_t ts_offset_seconds = 0;
};

struct CaptureFileInfo {
    CaptureFormat format = CaptureFormat::Unknown;
    bool big_endian = false;
    bool nanosecond_resolution = false;
    uint16_t version_major = 0;
    uint16_t version_minor = 0;
    uint32_t snaplen = 0;
    LinkType link_type = LinkType::Ethernet;
    uint64_t file_size = 0;
    std::vector<CaptureInterface> interfaces;
    std::vector<std::string> warnings;  // non-fatal anomalies noticed while reading
    std::string hardware, os, application;  // pcapng SHB options when present
};

class CaptureReader {
public:
    virtual ~CaptureReader() = default;

    virtual Status open(const std::string& path) = 0;
    virtual void close() = 0;
    // Reads the next packet. On Truncated/Corrupt the reader stops producing packets.
    virtual ReadStatus next(RawPacket& out) = 0;
    // Random access: reads the record that starts at `file_offset` (as recorded
    // in RawPacket::file_offset). Used by the GUI inspector; does not disturb
    // sequential reading state.
    virtual ReadStatus readAt(uint64_t file_offset, RawPacket& out) = 0;

    [[nodiscard]] virtual const CaptureFileInfo& info() const = 0;
    [[nodiscard]] virtual uint64_t bytesConsumed() const = 0;
    [[nodiscard]] virtual const std::string& lastError() const = 0;
    [[nodiscard]] virtual uint64_t packetsRead() const = 0;
};

// Detects the format from the first bytes and returns an opened reader.
Result<std::unique_ptr<CaptureReader>> openCaptureFile(const std::string& path);
CaptureFormat detectCaptureFormat(const std::string& path);

}  // namespace apa
