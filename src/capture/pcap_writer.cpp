// SPDX-License-Identifier: MIT
#include "apa/capture/pcap_writer.hpp"

#include <cstring>

namespace apa {

namespace {
void putLe16(uint8_t* p, uint16_t v) { p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8); }
void putLe32(uint8_t* p, uint32_t v) {
    p[0] = static_cast<uint8_t>(v); p[1] = static_cast<uint8_t>(v >> 8);
    p[2] = static_cast<uint8_t>(v >> 16); p[3] = static_cast<uint8_t>(v >> 24);
}
}  // namespace

PcapWriter::~PcapWriter() { close(); }

Status PcapWriter::open(const std::string& path, const PcapWriterOptions& options) {
    close();
    if (fileExists(path) && !options.allow_overwrite) {
        return failStatus(ErrorCode::OutputExists, "output file already exists (use overwrite option to replace): " + path);
    }
    if (isDirectory(path)) return failStatus(ErrorCode::InvalidArgument, "output path is a directory: " + path);
    file_ = openFile(path, "wb");
    if (!file_) return failStatus(ErrorCode::FileOpenFailed, "cannot create output file: " + path);
    options_ = options;
    path_ = path;
    packets_ = 0;
    bytes_ = 0;

    uint8_t hdr[24];
    putLe32(hdr + 0, options.nanosecond_resolution ? 0xA1B23C4Du : 0xA1B2C3D4u);
    putLe16(hdr + 4, 2);
    putLe16(hdr + 6, 4);
    putLe32(hdr + 8, 0);   // thiszone
    putLe32(hdr + 12, 0);  // sigfigs
    putLe32(hdr + 16, options.snaplen ? options.snaplen : kMaxPacketBytes);
    putLe32(hdr + 20, static_cast<uint32_t>(options.link_type) & 0x0FFFFFFFu);
    if (std::fwrite(hdr, 1, sizeof hdr, file_.get()) != sizeof hdr) {
        file_.reset();
        return failStatus(ErrorCode::IoError, "failed to write pcap header: " + path);
    }
    bytes_ = sizeof hdr;
    return okStatus();
}

Status PcapWriter::write(const RawPacket& packet) {
    return write(packet.timestamp, packet.original_length, packet.data.data(), packet.data.size());
}

Status PcapWriter::write(const Timestamp& ts, uint32_t original_length, const uint8_t* data, std::size_t length) {
    if (!file_) return failStatus(ErrorCode::IoError, "writer not open");
    if (length > kMaxPacketBytes) return failStatus(ErrorCode::InvalidArgument, "packet exceeds maximum size");
    uint8_t hdr[16];
    const uint32_t frac = options_.nanosecond_resolution ? ts.nanos : ts.nanos / 1000u;
    putLe32(hdr + 0, static_cast<uint32_t>(ts.seconds));
    putLe32(hdr + 4, frac);
    putLe32(hdr + 8, static_cast<uint32_t>(length));
    putLe32(hdr + 12, original_length < length ? static_cast<uint32_t>(length) : original_length);
    if (std::fwrite(hdr, 1, sizeof hdr, file_.get()) != sizeof hdr) return failStatus(ErrorCode::IoError, "write failed: " + path_);
    if (length && std::fwrite(data, 1, length, file_.get()) != length) return failStatus(ErrorCode::IoError, "write failed: " + path_);
    ++packets_;
    bytes_ += sizeof hdr + length;
    return okStatus();
}

Status PcapWriter::close() {
    if (!file_) return okStatus();
    const bool ok = std::fflush(file_.get()) == 0;
    file_.reset();
    if (!ok) return failStatus(ErrorCode::IoError, "flush failed: " + path_);
    return okStatus();
}

}  // namespace apa
