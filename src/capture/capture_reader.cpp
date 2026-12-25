// SPDX-License-Identifier: MIT
#include "apa/capture/capture_reader.hpp"

#include "apa/capture/pcap_reader.hpp"
#include "apa/capture/pcapng_reader.hpp"
#include "apa/core/byte_view.hpp"
#include "apa/core/file_util.hpp"

namespace apa {

const char* captureFormatName(CaptureFormat format) {
    switch (format) {
        case CaptureFormat::Pcap: return "pcap";
        case CaptureFormat::PcapNg: return "pcapng";
        case CaptureFormat::Unknown: break;
    }
    return "unknown";
}

const char* readStatusName(ReadStatus status) {
    switch (status) {
        case ReadStatus::Ok: return "ok";
        case ReadStatus::EndOfStream: return "end-of-stream";
        case ReadStatus::Truncated: return "truncated";
        case ReadStatus::Corrupt: return "corrupt";
        case ReadStatus::IoError: return "io-error";
    }
    return "?";
}

const char* linkTypeName(LinkType type) {
    switch (type) {
        case LinkType::Null: return "BSD loopback";
        case LinkType::Ethernet: return "Ethernet";
        case LinkType::Ppp: return "PPP";
        case LinkType::Raw: return "Raw IP";
        case LinkType::Ieee80211: return "IEEE 802.11";
        case LinkType::Loop: return "OpenBSD loopback";
        case LinkType::LinuxSll: return "Linux cooked v1";
        case LinkType::Ieee80211Radiotap: return "802.11 radiotap";
        case LinkType::Ipv4: return "Raw IPv4";
        case LinkType::Ipv6: return "Raw IPv6";
        case LinkType::LinuxSll2: return "Linux cooked v2";
        case LinkType::Unknown: break;
    }
    return "unknown";
}

LinkType linkTypeFromValue(uint32_t value) {
    switch (value) {
        case 0: return LinkType::Null;
        case 1: return LinkType::Ethernet;
        case 9: return LinkType::Ppp;
        case 101: return LinkType::Raw;
        case 105: return LinkType::Ieee80211;
        case 108: return LinkType::Loop;
        case 113: return LinkType::LinuxSll;
        case 127: return LinkType::Ieee80211Radiotap;
        case 228: return LinkType::Ipv4;
        case 229: return LinkType::Ipv6;
        case 276: return LinkType::LinuxSll2;
        default: return LinkType::Unknown;
    }
}

CaptureFormat detectCaptureFormat(const std::string& path) {
    auto f = openFile(path, "rb");
    if (!f) return CaptureFormat::Unknown;
    uint8_t head[12];
    const std::size_t got = std::fread(head, 1, sizeof head, f.get());
    if (got < 4) return CaptureFormat::Unknown;
    ByteView v(head, got);
    const uint32_t le = *v.le32(0);
    const uint32_t be = *v.be32(0);
    if (le == PcapReader::kMagicMicro || le == PcapReader::kMagicNano || be == PcapReader::kMagicMicro || be == PcapReader::kMagicNano)
        return CaptureFormat::Pcap;
    if (le == PcapNgReader::kBlockSectionHeader) {
        if (got >= 12) {
            const uint32_t bom_le = *v.le32(8);
            const uint32_t bom_be = *v.be32(8);
            if (bom_le == PcapNgReader::kByteOrderMagic || bom_be == PcapNgReader::kByteOrderMagic) return CaptureFormat::PcapNg;
        }
        return CaptureFormat::PcapNg;
    }
    return CaptureFormat::Unknown;
}

Result<std::unique_ptr<CaptureReader>> openCaptureFile(const std::string& path) {
    if (!fileExists(path)) return Error{ErrorCode::FileNotFound, "file not found: " + path};
    if (isDirectory(path)) return Error{ErrorCode::InvalidArgument, "path is a directory: " + path};
    const int64_t size = fileSize(path);
    if (size == 0) return Error{ErrorCode::Truncated, "file is empty: " + path};
    const CaptureFormat format = detectCaptureFormat(path);
    std::unique_ptr<CaptureReader> reader;
    switch (format) {
        case CaptureFormat::Pcap: reader = std::make_unique<PcapReader>(); break;
        case CaptureFormat::PcapNg: reader = std::make_unique<PcapNgReader>(); break;
        case CaptureFormat::Unknown:
            return Error{ErrorCode::InvalidFormat, "not a pcap or pcapng file (unrecognised magic): " + path};
    }
    Status st = reader->open(path);
    if (!st.ok()) return st;
    return reader;
}

}  // namespace apa
