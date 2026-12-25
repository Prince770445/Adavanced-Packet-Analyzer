// SPDX-License-Identifier: MIT
#include "apa/capture/pcapng_reader.hpp"

#include <cmath>
#include <cstring>

#include "apa/core/byte_view.hpp"
#include "apa/core/sanitize.hpp"

namespace apa {

namespace {

bool seekTo(std::FILE* f, uint64_t offset) {
#if defined(_WIN32)
    return _fseeki64(f, static_cast<long long>(offset), SEEK_SET) == 0;
#else
    return fseeko(f, static_cast<off_t>(offset), SEEK_SET) == 0;
#endif
}

std::size_t pad4(std::size_t n) { return (n + 3u) & ~static_cast<std::size_t>(3u); }

// Iterates pcapng options; callback(code, value). Stops at opt_endofopt or malformed data.
template <class Fn>
void forEachOption(ByteView opts, bool be, Fn&& fn) {
    std::size_t pos = 0;
    while (opts.has(pos, 4)) {
        const uint16_t code = *opts.u16(pos, be);
        const uint16_t len = *opts.u16(pos + 2, be);
        pos += 4;
        if (code == 0) break;
        auto value = opts.sub(pos, len);
        if (!value) break;
        fn(code, *value);
        pos += pad4(len);
    }
}

}  // namespace

PcapNgReader::~PcapNgReader() { close(); }

void PcapNgReader::close() {
    file_.reset();
    finished_ = true;
}

Status PcapNgReader::open(const std::string& path) {
    close();
    info_ = CaptureFileInfo{};
    error_.clear();
    offset_ = 0;
    packets_ = 0;
    finished_ = false;
    section_interface_base_ = 0;
    section_interface_count_ = 0;

    if (!fileExists(path)) return failStatus(ErrorCode::FileNotFound, "file not found: " + path);
    file_ = openFile(path, "rb");
    if (!file_) return failStatus(ErrorCode::FileOpenFailed, "cannot open: " + path);
    const int64_t size = fileSize(path);
    info_.file_size = size > 0 ? static_cast<uint64_t>(size) : 0;
    info_.format = CaptureFormat::PcapNg;

    // The first block must be a Section Header Block.
    RawPacket dummy;
    uint64_t consumed = 0;
    const BlockResult r = readBlock(0, dummy, consumed, true, true);
    if (r == BlockResult::Truncated) { close(); return failStatus(ErrorCode::Truncated, error_.empty() ? "truncated section header block" : error_); }
    if (r == BlockResult::Corrupt || r == BlockResult::IoError) { close(); return failStatus(ErrorCode::InvalidFormat, error_.empty() ? "invalid pcapng section header" : error_); }
    if (r == BlockResult::EndOfStream) { close(); return failStatus(ErrorCode::Truncated, "empty file"); }
    if (r == BlockResult::Packet) { close(); return failStatus(ErrorCode::InvalidFormat, "pcapng file does not start with a section header block"); }
    offset_ = consumed;
    // Consume the interface description blocks that directly follow the section
    // header so that info() is meaningful right after open().
    while (true) {
        uint8_t head[8];
        if (!seekTo(file_.get(), offset_)) break;
        if (std::fread(head, 1, 8, file_.get()) != 8) break;
        const uint32_t type = *ByteView(head, 8).u32(0, big_endian_);
        if (type != kBlockInterface) break;
        if (!seekTo(file_.get(), offset_)) break;
        const BlockResult ir = readBlock(offset_, dummy, consumed, true, false);
        if (ir != BlockResult::Skip) break;
        offset_ += consumed;
    }
    if (!seekTo(file_.get(), offset_)) { close(); return failStatus(ErrorCode::IoError, "seek failed"); }
    return okStatus();
}

bool PcapNgReader::parseSectionHeader(const std::vector<uint8_t>& body, bool& big_endian) {
    ByteView v(body);
    const auto bom_le = v.le32(0);
    if (!bom_le) return false;
    if (*bom_le == kByteOrderMagic) big_endian = false;
    else if (*v.be32(0) == kByteOrderMagic) big_endian = true;
    else return false;
    info_.version_major = *v.u16(4, big_endian);
    info_.version_minor = *v.u16(6, big_endian);
    if (info_.version_major != 1) info_.warnings.push_back("unsupported pcapng major version " + std::to_string(info_.version_major));
    if (auto opts = v.from(16)) {
        forEachOption(*opts, big_endian, [this](uint16_t code, ByteView value) {
            const std::string s = sanitizeForDisplay(value.asStringView(), 200);
            if (code == 2) info_.hardware = s;
            else if (code == 3) info_.os = s;
            else if (code == 4) info_.application = s;
        });
    }
    return true;
}

void PcapNgReader::parseInterfaceBlock(const std::vector<uint8_t>& body) {
    ByteView v(body);
    CaptureInterface iface;
    iface.id = section_interface_base_ + section_interface_count_;
    iface.link_type = linkTypeFromValue(v.u16(0, big_endian_).value_or(0xFFFF));
    iface.snaplen = v.u32(4, big_endian_).value_or(0);
    iface.ticks_per_second = 1000000;
    if (auto opts = v.from(8)) {
        forEachOption(*opts, big_endian_, [&](uint16_t code, ByteView value) {
            switch (code) {
                case 2: iface.name = sanitizeForDisplay(value.asStringView(), 128); break;
                case 3: iface.description = sanitizeForDisplay(value.asStringView(), 256); break;
                case 9: {
                    const uint8_t r = value.u8(0).value_or(6);
                    const unsigned n = r & 0x7F;
                    if (r & 0x80) iface.ticks_per_second = n < 63 ? (1ull << n) : (1ull << 62);
                    else iface.ticks_per_second = n <= 18 ? static_cast<uint64_t>(std::llround(std::pow(10.0, n))) : 1000000000000000000ull;
                    break;
                }
                case 14: iface.ts_offset_seconds = static_cast<int64_t>(value.u64(0, big_endian_).value_or(0)); break;
                default: break;
            }
        });
    }
    if (iface.ticks_per_second >= 1000000000ull) info_.nanosecond_resolution = true;
    if (info_.interfaces.empty()) {
        info_.link_type = iface.link_type;
        info_.snaplen = iface.snaplen;
    }
    if (iface.link_type == LinkType::Unknown) info_.warnings.push_back("interface " + std::to_string(iface.id) + " has an unknown link-layer type");
    info_.interfaces.push_back(iface);
    ++section_interface_count_;
}

const CaptureInterface* PcapNgReader::interfaceFor(uint32_t id) const {
    for (const auto& i : info_.interfaces)
        if (i.id == id) return &i;
    return nullptr;
}

PcapNgReader::BlockResult PcapNgReader::readBlock(uint64_t at, RawPacket& out, uint64_t& consumed, bool sequential, bool allow_section_change) {
    consumed = 0;
    if (!file_) { error_ = "reader not open"; return BlockResult::IoError; }
    if (!sequential && !seekTo(file_.get(), at)) { error_ = "seek failed"; return BlockResult::IoError; }

    uint8_t head[12];
    const std::size_t got = std::fread(head, 1, 8, file_.get());
    if (got == 0) return std::ferror(file_.get()) ? BlockResult::IoError : BlockResult::EndOfStream;
    if (got < 8) { error_ = "file ends inside a block header at offset " + std::to_string(at); return BlockResult::Truncated; }
    ByteView hv(head, 8);
    const uint32_t type_le = *hv.le32(0);
    bool be = big_endian_;
    bool is_shb = (type_le == kBlockSectionHeader);
    if (is_shb) {
        if (!allow_section_change) { error_ = "unexpected section header"; return BlockResult::Corrupt; }
        if (std::fread(head + 8, 1, 4, file_.get()) != 4) { error_ = "truncated section header"; return BlockResult::Truncated; }
        ByteView bom(head + 8, 4);
        if (*bom.le32(0) == kByteOrderMagic) be = false;
        else if (*bom.be32(0) == kByteOrderMagic) be = true;
        else { error_ = "section header has an invalid byte-order magic"; return BlockResult::Corrupt; }
    } else if (info_.interfaces.empty() && packets_ == 0 && at == 0) {
        error_ = "file does not start with a section header block";
        return BlockResult::Corrupt;
    }
    const uint32_t type = *hv.u32(0, be);
    const uint32_t total_len = *hv.u32(4, be);
    if (total_len < 12 || (total_len % 4) != 0 || total_len > kMaxBlockBytes) {
        error_ = "block at offset " + std::to_string(at) + " has an invalid length " + std::to_string(total_len);
        return BlockResult::Corrupt;
    }
    if (info_.file_size && at + total_len > info_.file_size) {
        error_ = "file ends inside block at offset " + std::to_string(at) + " (block length " + std::to_string(total_len) + ")";
        return BlockResult::Truncated;
    }
    const std::size_t already = is_shb ? 4 : 0;
    std::vector<uint8_t> body(total_len - 12);
    if (already && body.size() >= already) std::memcpy(body.data(), head + 8, already);
    const std::size_t need = body.size() - already;
    if (need && std::fread(body.data() + already, 1, need, file_.get()) != need) {
        error_ = "file ends inside block at offset " + std::to_string(at);
        return BlockResult::Truncated;
    }
    uint8_t trailer[4];
    if (std::fread(trailer, 1, 4, file_.get()) != 4) { error_ = "file ends before block trailer at offset " + std::to_string(at); return BlockResult::Truncated; }
    if (*ByteView(trailer, 4).u32(0, be) != total_len) {
        error_ = "block at offset " + std::to_string(at) + " has mismatching leading/trailing lengths";
        return BlockResult::Corrupt;
    }
    consumed = total_len;

    if (is_shb) {
        big_endian_ = be;
        info_.big_endian = be;
        section_interface_base_ = static_cast<uint32_t>(info_.interfaces.size());
        section_interface_count_ = 0;
        if (!parseSectionHeader(body, be)) { error_ = "invalid section header block"; return BlockResult::Corrupt; }
        return BlockResult::Skip;
    }

    ByteView v(body);
    switch (type) {
        case kBlockInterface:
            if (sequential) parseInterfaceBlock(body);
            return BlockResult::Skip;
        case kBlockEnhancedPacket:
        case kBlockPacketLegacy: {
            uint32_t iface_local, ts_hi, ts_lo, cap_len, orig_len;
            std::size_t data_off;
            if (type == kBlockEnhancedPacket) {
                if (!v.has(0, 20)) { error_ = "enhanced packet block too short"; return BlockResult::Corrupt; }
                iface_local = *v.u32(0, be); ts_hi = *v.u32(4, be); ts_lo = *v.u32(8, be);
                cap_len = *v.u32(12, be); orig_len = *v.u32(16, be); data_off = 20;
            } else {
                if (!v.has(0, 20)) { error_ = "packet block too short"; return BlockResult::Corrupt; }
                iface_local = *v.u16(0, be); ts_hi = *v.u32(4, be); ts_lo = *v.u32(8, be);
                cap_len = *v.u32(12, be); orig_len = *v.u32(16, be); data_off = 20;
            }
            if (cap_len > kMaxPacketBytes || !v.has(data_off, cap_len)) {
                error_ = "packet block at offset " + std::to_string(at) + " has an invalid captured length " + std::to_string(cap_len);
                return BlockResult::Corrupt;
            }
            const uint32_t iface_id = section_interface_base_ + iface_local;
            const CaptureInterface* iface = interfaceFor(iface_id);
            if (!iface) {
                if (info_.warnings.size() < 32) info_.warnings.push_back("packet at offset " + std::to_string(at) + " references unknown interface " + std::to_string(iface_local));
            }
            const uint64_t ticks = (static_cast<uint64_t>(ts_hi) << 32) | ts_lo;
            const uint64_t tps = iface ? iface->ticks_per_second : 1000000ull;
            const int64_t ts_offset = iface ? iface->ts_offset_seconds : 0;
            int64_t secs = static_cast<int64_t>(ticks / tps) + ts_offset;
            uint64_t frac = ticks % tps;
            uint32_t nanos;
            if (tps == 1000000ull) nanos = static_cast<uint32_t>(frac * 1000ull);
            else if (tps == 1000000000ull) nanos = static_cast<uint32_t>(frac);
            else nanos = static_cast<uint32_t>(static_cast<long double>(frac) * 1e9L / static_cast<long double>(tps));
            out.timestamp = Timestamp{secs, nanos};
            out.original_length = orig_len < cap_len ? cap_len : orig_len;
            out.interface_id = iface_id;
            out.link_type = iface ? iface->link_type : info_.link_type;
            out.file_offset = at;
            out.data.assign(body.begin() + static_cast<std::ptrdiff_t>(data_off), body.begin() + static_cast<std::ptrdiff_t>(data_off + cap_len));
            return BlockResult::Packet;
        }
        case kBlockSimplePacket: {
            if (!v.has(0, 4)) { error_ = "simple packet block too short"; return BlockResult::Corrupt; }
            const uint32_t orig_len = *v.u32(0, be);
            const CaptureInterface* iface = interfaceFor(section_interface_base_);
            uint32_t cap_len = orig_len;
            if (iface && iface->snaplen && cap_len > iface->snaplen) cap_len = iface->snaplen;
            if (cap_len > v.size() - 4) cap_len = static_cast<uint32_t>(v.size() - 4);  // body is padded; take what exists
            if (cap_len > kMaxPacketBytes) { error_ = "simple packet block too large"; return BlockResult::Corrupt; }
            out.timestamp = Timestamp{};
            out.original_length = orig_len;
            out.interface_id = section_interface_base_;
            out.link_type = iface ? iface->link_type : info_.link_type;
            out.file_offset = at;
            out.data.assign(body.begin() + 4, body.begin() + 4 + static_cast<std::ptrdiff_t>(cap_len));
            if (info_.warnings.empty() || info_.warnings.back().find("Simple Packet Blocks") == std::string::npos)
                info_.warnings.push_back("file contains Simple Packet Blocks (no timestamps)");
            return BlockResult::Packet;
        }
        default:
            return BlockResult::Skip;
    }
}

ReadStatus PcapNgReader::next(RawPacket& out) {
    if (finished_) return ReadStatus::EndOfStream;
    while (true) {
        uint64_t consumed = 0;
        const BlockResult r = readBlock(offset_, out, consumed, true, true);
        switch (r) {
            case BlockResult::Packet:
                offset_ += consumed;
                out.index = ++packets_;
                return ReadStatus::Ok;
            case BlockResult::Skip:
                offset_ += consumed;
                continue;
            case BlockResult::EndOfStream: finished_ = true; return ReadStatus::EndOfStream;
            case BlockResult::Truncated: finished_ = true; return ReadStatus::Truncated;
            case BlockResult::Corrupt: finished_ = true; return ReadStatus::Corrupt;
            case BlockResult::IoError: finished_ = true; return ReadStatus::IoError;
        }
    }
}

ReadStatus PcapNgReader::readAt(uint64_t file_offset, RawPacket& out) {
    if (!file_) return ReadStatus::IoError;
    uint64_t consumed = 0;
    const bool saved_be = big_endian_;
    BlockResult r = readBlock(file_offset, out, consumed, false, false);
    if (r != BlockResult::Packet) {
        // Possibly a different section byte order: retry with the opposite endianness.
        big_endian_ = !saved_be;
        r = readBlock(file_offset, out, consumed, false, false);
        big_endian_ = saved_be;
    }
    seekTo(file_.get(), offset_);
    switch (r) {
        case BlockResult::Packet: return ReadStatus::Ok;
        case BlockResult::Truncated: return ReadStatus::Truncated;
        case BlockResult::IoError: return ReadStatus::IoError;
        default: return ReadStatus::Corrupt;
    }
}

}  // namespace apa
