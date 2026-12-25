// SPDX-License-Identifier: MIT
#include "apa/capture/pcap_reader.hpp"

#include <cstring>

#include "apa/core/byte_view.hpp"

namespace apa {

namespace {

bool seekTo(std::FILE* f, uint64_t offset) {
#if defined(_WIN32)
    return _fseeki64(f, static_cast<long long>(offset), SEEK_SET) == 0;
#else
    return fseeko(f, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

}  // namespace

PcapReader::~PcapReader() { close(); }

void PcapReader::close() {
    file_.reset();
    finished_ = true;
}

Status PcapReader::open(const std::string& path) {
    close();
    info_ = CaptureFileInfo{};
    error_.clear();
    offset_ = 0;
    packets_ = 0;
    finished_ = false;

    if (!fileExists(path)) return failStatus(ErrorCode::FileNotFound, "file not found: " + path);
    file_ = openFile(path, "rb");
    if (!file_) return failStatus(ErrorCode::FileOpenFailed, "cannot open: " + path);
    const int64_t size = fileSize(path);
    info_.file_size = size > 0 ? static_cast<uint64_t>(size) : 0;
    info_.format = CaptureFormat::Pcap;

    uint8_t hdr[24];
    const std::size_t got = std::fread(hdr, 1, sizeof hdr, file_.get());
    if (got < sizeof hdr) {
        close();
        return failStatus(ErrorCode::Truncated, got == 0 ? "empty file (no pcap global header)" : "file shorter than the 24-byte pcap global header");
    }
    ByteView v(hdr, sizeof hdr);
    const uint32_t magic_le = *v.le32(0);
    bool big_endian = false;
    bool nanos = false;
    if (magic_le == kMagicMicro) { big_endian = false; nanos = false; }
    else if (magic_le == kMagicNano) { big_endian = false; nanos = true; }
    else if (*v.be32(0) == kMagicMicro) { big_endian = true; nanos = false; }
    else if (*v.be32(0) == kMagicNano) { big_endian = true; nanos = true; }
    else {
        close();
        char buf[64];
        std::snprintf(buf, sizeof buf, "not a pcap file (magic 0x%08x)", magic_le);
        return failStatus(ErrorCode::InvalidFormat, buf);
    }
    info_.big_endian = big_endian;
    info_.nanosecond_resolution = nanos;
    info_.version_major = *v.u16(4, big_endian);
    info_.version_minor = *v.u16(6, big_endian);
    info_.snaplen = *v.u32(16, big_endian);
    const uint32_t network = *v.u32(20, big_endian);
    // Upper bits of the link-type field may carry FCS information (libpcap >= 1.9).
    info_.link_type = linkTypeFromValue(network & 0x0FFFFFFFu);

    if (info_.version_major != 2 || info_.version_minor != 4) {
        info_.warnings.push_back("unusual pcap version " + std::to_string(info_.version_major) + "." + std::to_string(info_.version_minor));
    }
    if (info_.snaplen == 0 || info_.snaplen > kMaxPacketBytes) {
        info_.warnings.push_back("snaplen " + std::to_string(info_.snaplen) + " outside the usual range; packets limited to " + std::to_string(kMaxPacketBytes) + " bytes");
        effective_snaplen_ = kMaxPacketBytes;
    } else {
        // Some writers store a snaplen smaller than real frames (e.g. 65535 with jumbo
        // frames). Be tolerant: allow up to the hard maximum but note it.
        effective_snaplen_ = kMaxPacketBytes;
    }
    if (info_.link_type == LinkType::Unknown) {
        info_.warnings.push_back("unknown link-layer type " + std::to_string(network & 0x0FFFFFFFu) + "; packets will be shown as raw bytes");
    }

    CaptureInterface iface;
    iface.id = 0;
    iface.name = "pcap";
    iface.link_type = info_.link_type;
    iface.snaplen = info_.snaplen;
    iface.ticks_per_second = nanos ? 1000000000ull : 1000000ull;
    info_.interfaces.push_back(iface);

    offset_ = sizeof hdr;
    return okStatus();
}

ReadStatus PcapReader::readRecord(uint64_t at, RawPacket& out, bool sequential) {
    if (!file_) { error_ = "reader not open"; return ReadStatus::IoError; }
    if (!sequential && !seekTo(file_.get(), at)) { error_ = "seek failed"; return ReadStatus::IoError; }

    uint8_t hdr[16];
    const std::size_t got = std::fread(hdr, 1, sizeof hdr, file_.get());
    if (got == 0) {
        if (std::ferror(file_.get())) { error_ = "read error"; return ReadStatus::IoError; }
        return ReadStatus::EndOfStream;
    }
    if (got < sizeof hdr) {
        error_ = "file ends inside a packet header at offset " + std::to_string(at);
        return ReadStatus::Truncated;
    }
    ByteView v(hdr, sizeof hdr);
    const bool be = info_.big_endian;
    const uint32_t ts_sec = *v.u32(0, be);
    const uint32_t ts_frac = *v.u32(4, be);
    const uint32_t incl_len = *v.u32(8, be);
    const uint32_t orig_len = *v.u32(12, be);

    if (incl_len > effective_snaplen_) {
        error_ = "packet record at offset " + std::to_string(at) + " claims " + std::to_string(incl_len) + " captured bytes (limit " + std::to_string(effective_snaplen_) + ")";
        return ReadStatus::Corrupt;
    }
    if (info_.file_size && at + sizeof hdr + incl_len > info_.file_size) {
        error_ = "file ends inside packet data at offset " + std::to_string(at) + " (need " + std::to_string(incl_len) + " bytes)";
        return ReadStatus::Truncated;
    }
    out.data.resize(incl_len);
    if (incl_len > 0 && std::fread(out.data.data(), 1, incl_len, file_.get()) != incl_len) {
        error_ = "file ends inside packet data at offset " + std::to_string(at);
        return ReadStatus::Truncated;
    }
    const uint32_t frac_limit = info_.nanosecond_resolution ? 1000000000u : 1000000u;
    if (ts_frac >= frac_limit && info_.warnings.size() < 32) {
        info_.warnings.push_back("packet at offset " + std::to_string(at) + " has an out-of-range sub-second timestamp (" + std::to_string(ts_frac) + ")");
    }
    out.timestamp = info_.nanosecond_resolution ? Timestamp::fromNanos(ts_sec, ts_frac) : Timestamp::fromMicros(ts_sec, ts_frac);
    out.original_length = orig_len < incl_len ? incl_len : orig_len;  // orig < incl is nonsensical; keep the larger
    out.interface_id = 0;
    out.link_type = info_.link_type;
    out.file_offset = at;
    return ReadStatus::Ok;
}

ReadStatus PcapReader::next(RawPacket& out) {
    if (finished_) return ReadStatus::EndOfStream;
    const ReadStatus st = readRecord(offset_, out, true);
    if (st == ReadStatus::Ok) {
        offset_ += 16 + out.data.size();
        out.index = ++packets_;
    } else {
        finished_ = true;
    }
    return st;
}

ReadStatus PcapReader::readAt(uint64_t file_offset, RawPacket& out) {
    if (!file_) return ReadStatus::IoError;
    const ReadStatus st = readRecord(file_offset, out, false);
    // Restore the sequential position so interleaved next() calls keep working.
    seekTo(file_.get(), offset_);
    return st;
}

}  // namespace apa
