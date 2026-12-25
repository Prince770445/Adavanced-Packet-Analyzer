// SPDX-License-Identifier: MIT
// ByteView: the only way packet bytes are read anywhere in the analyzer.
// Every accessor is bounds-checked and returns std::optional, so a malformed
// packet can never cause an out-of-bounds read. Multi-byte values are decoded
// explicitly (no reinterpret_cast, no alignment or endianness assumptions).
#pragma once

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace apa {

class ByteView {
public:
    ByteView() = default;
    ByteView(const uint8_t* data, std::size_t size) : data_(data), size_(data ? size : 0) {}
    explicit ByteView(std::span<const uint8_t> s) : data_(s.data()), size_(s.size()) {}
    explicit ByteView(const std::vector<uint8_t>& v) : data_(v.data()), size_(v.size()) {}

    [[nodiscard]] std::size_t size() const noexcept { return size_; }
    [[nodiscard]] bool empty() const noexcept { return size_ == 0; }
    [[nodiscard]] const uint8_t* data() const noexcept { return data_; }
    [[nodiscard]] std::span<const uint8_t> span() const noexcept { return {data_, size_}; }

    [[nodiscard]] bool has(std::size_t offset, std::size_t length) const noexcept {
        // Written to be overflow-safe: offset + length may wrap for hostile inputs.
        return offset <= size_ && length <= size_ - offset;
    }

    [[nodiscard]] std::optional<uint8_t> u8(std::size_t off) const noexcept {
        if (!has(off, 1)) return std::nullopt;
        return data_[off];
    }
    [[nodiscard]] std::optional<uint16_t> be16(std::size_t off) const noexcept {
        if (!has(off, 2)) return std::nullopt;
        return static_cast<uint16_t>((static_cast<uint16_t>(data_[off]) << 8) | data_[off + 1]);
    }
    [[nodiscard]] std::optional<uint32_t> be24(std::size_t off) const noexcept {
        if (!has(off, 3)) return std::nullopt;
        return (static_cast<uint32_t>(data_[off]) << 16) | (static_cast<uint32_t>(data_[off + 1]) << 8) |
               data_[off + 2];
    }
    [[nodiscard]] std::optional<uint32_t> be32(std::size_t off) const noexcept {
        if (!has(off, 4)) return std::nullopt;
        return (static_cast<uint32_t>(data_[off]) << 24) | (static_cast<uint32_t>(data_[off + 1]) << 16) |
               (static_cast<uint32_t>(data_[off + 2]) << 8) | data_[off + 3];
    }
    [[nodiscard]] std::optional<uint64_t> be64(std::size_t off) const noexcept {
        if (!has(off, 8)) return std::nullopt;
        uint64_t v = 0;
        for (std::size_t i = 0; i < 8; ++i) v = (v << 8) | data_[off + i];
        return v;
    }
    [[nodiscard]] std::optional<uint16_t> le16(std::size_t off) const noexcept {
        if (!has(off, 2)) return std::nullopt;
        return static_cast<uint16_t>(data_[off] | (static_cast<uint16_t>(data_[off + 1]) << 8));
    }
    [[nodiscard]] std::optional<uint32_t> le32(std::size_t off) const noexcept {
        if (!has(off, 4)) return std::nullopt;
        return data_[off] | (static_cast<uint32_t>(data_[off + 1]) << 8) |
               (static_cast<uint32_t>(data_[off + 2]) << 16) | (static_cast<uint32_t>(data_[off + 3]) << 24);
    }
    [[nodiscard]] std::optional<uint64_t> le64(std::size_t off) const noexcept {
        if (!has(off, 8)) return std::nullopt;
        uint64_t v = 0;
        for (std::size_t i = 0; i < 8; ++i) v |= static_cast<uint64_t>(data_[off + i]) << (8 * i);
        return v;
    }
    // Endianness-selectable helpers (used by the capture-file readers).
    [[nodiscard]] std::optional<uint16_t> u16(std::size_t off, bool big_endian) const noexcept {
        return big_endian ? be16(off) : le16(off);
    }
    [[nodiscard]] std::optional<uint32_t> u32(std::size_t off, bool big_endian) const noexcept {
        return big_endian ? be32(off) : le32(off);
    }
    [[nodiscard]] std::optional<uint64_t> u64(std::size_t off, bool big_endian) const noexcept {
        return big_endian ? be64(off) : le64(off);
    }

    // Sub-view [off, off+len). Returns nullopt when out of range.
    [[nodiscard]] std::optional<ByteView> sub(std::size_t off, std::size_t len) const noexcept {
        if (!has(off, len)) return std::nullopt;
        return ByteView(data_ + off, len);
    }
    // Everything from `off` to the end; empty view if off == size, nullopt if beyond.
    [[nodiscard]] std::optional<ByteView> from(std::size_t off) const noexcept {
        if (off > size_) return std::nullopt;
        return ByteView(data_ + off, size_ - off);
    }
    // Clamped prefix.
    [[nodiscard]] ByteView first(std::size_t len) const noexcept {
        return ByteView(data_, len < size_ ? len : size_);
    }
    [[nodiscard]] std::optional<std::string> str(std::size_t off, std::size_t len) const {
        if (!has(off, len)) return std::nullopt;
        return std::string(reinterpret_cast<const char*>(data_ + off), len);
    }
    [[nodiscard]] std::string_view asStringView() const noexcept {
        return {reinterpret_cast<const char*>(data_), size_};
    }
    [[nodiscard]] bool startsWith(std::string_view prefix) const noexcept {
        if (prefix.size() > size_) return false;
        for (std::size_t i = 0; i < prefix.size(); ++i)
            if (data_[i] != static_cast<uint8_t>(prefix[i])) return false;
        return true;
    }
    [[nodiscard]] std::vector<uint8_t> toVector() const { return {data_, data_ + size_}; }

private:
    const uint8_t* data_ = nullptr;
    std::size_t size_ = 0;
};

// Sequential cursor over a ByteView. Reads advance the position; a failed read
// sets the failed flag and leaves the position untouched.
class ByteCursor {
public:
    explicit ByteCursor(ByteView view, std::size_t pos = 0) : view_(view), pos_(pos) {}

    [[nodiscard]] std::size_t pos() const noexcept { return pos_; }
    [[nodiscard]] std::size_t remaining() const noexcept { return pos_ <= view_.size() ? view_.size() - pos_ : 0; }
    [[nodiscard]] bool failed() const noexcept { return failed_; }
    [[nodiscard]] bool ok() const noexcept { return !failed_; }

    std::optional<uint8_t> u8() { return take<uint8_t>(view_.u8(pos_), 1); }
    std::optional<uint16_t> be16() { return take<uint16_t>(view_.be16(pos_), 2); }
    std::optional<uint32_t> be24() { return take<uint32_t>(view_.be24(pos_), 3); }
    std::optional<uint32_t> be32() { return take<uint32_t>(view_.be32(pos_), 4); }
    std::optional<uint64_t> be64() { return take<uint64_t>(view_.be64(pos_), 8); }
    std::optional<uint16_t> le16() { return take<uint16_t>(view_.le16(pos_), 2); }
    std::optional<uint32_t> le32() { return take<uint32_t>(view_.le32(pos_), 4); }
    std::optional<uint64_t> le64() { return take<uint64_t>(view_.le64(pos_), 8); }

    std::optional<ByteView> bytes(std::size_t len) {
        auto v = view_.sub(pos_, len);
        if (!v) { failed_ = true; return std::nullopt; }
        pos_ += len;
        return v;
    }
    bool skip(std::size_t len) {
        if (!view_.has(pos_, len)) { failed_ = true; return false; }
        pos_ += len;
        return true;
    }
    bool seek(std::size_t pos) {
        if (pos > view_.size()) { failed_ = true; return false; }
        pos_ = pos;
        return true;
    }
    [[nodiscard]] ByteView rest() const noexcept { return view_.from(pos_).value_or(ByteView{}); }

private:
    template <class T>
    std::optional<T> take(std::optional<T> v, std::size_t n) {
        if (!v) { failed_ = true; return std::nullopt; }
        pos_ += n;
        return v;
    }
    ByteView view_;
    std::size_t pos_ = 0;
    bool failed_ = false;
};

}  // namespace apa
