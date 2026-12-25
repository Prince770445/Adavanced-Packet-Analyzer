// SPDX-License-Identifier: MIT
// IPv4/IPv6 address value type, CIDR ranges and MAC addresses.
#pragma once

#include <array>
#include <compare>
#include <cstdint>
#include <cstring>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace apa {

enum class IpFamily : uint8_t { None = 0, V4 = 4, V6 = 6 };

class IpAddress {
public:
    IpAddress() = default;

    static IpAddress v4(const uint8_t bytes[4]) {
        IpAddress a;
        a.family_ = IpFamily::V4;
        std::memcpy(a.bytes_.data(), bytes, 4);
        return a;
    }
    static IpAddress v4(uint32_t host_order) {
        uint8_t b[4] = {static_cast<uint8_t>(host_order >> 24), static_cast<uint8_t>(host_order >> 16),
                        static_cast<uint8_t>(host_order >> 8), static_cast<uint8_t>(host_order)};
        return v4(b);
    }
    static IpAddress v6(const uint8_t bytes[16]) {
        IpAddress a;
        a.family_ = IpFamily::V6;
        std::memcpy(a.bytes_.data(), bytes, 16);
        return a;
    }
    // Parses dotted-quad IPv4 or RFC 4291 IPv6 text (including "::" and IPv4-mapped forms).
    static std::optional<IpAddress> parse(std::string_view text);

    [[nodiscard]] IpFamily family() const noexcept { return family_; }
    [[nodiscard]] bool isV4() const noexcept { return family_ == IpFamily::V4; }
    [[nodiscard]] bool isV6() const noexcept { return family_ == IpFamily::V6; }
    [[nodiscard]] bool isValid() const noexcept { return family_ != IpFamily::None; }
    [[nodiscard]] std::size_t byteLength() const noexcept { return isV4() ? 4 : (isV6() ? 16 : 0); }
    [[nodiscard]] const std::array<uint8_t, 16>& bytes() const noexcept { return bytes_; }
    [[nodiscard]] uint32_t v4HostOrder() const noexcept {
        return (static_cast<uint32_t>(bytes_[0]) << 24) | (static_cast<uint32_t>(bytes_[1]) << 16) |
               (static_cast<uint32_t>(bytes_[2]) << 8) | bytes_[3];
    }
    [[nodiscard]] bool isMulticast() const noexcept;
    [[nodiscard]] bool isPrivate() const noexcept;   // RFC 1918 / ULA / link-local / loopback
    [[nodiscard]] std::string toString() const;

    friend bool operator==(const IpAddress& a, const IpAddress& b) noexcept {
        return a.family_ == b.family_ && std::memcmp(a.bytes_.data(), b.bytes_.data(), a.byteLength()) == 0;
    }
    friend bool operator!=(const IpAddress& a, const IpAddress& b) noexcept { return !(a == b); }
    friend bool operator<(const IpAddress& a, const IpAddress& b) noexcept {
        if (a.family_ != b.family_) return static_cast<uint8_t>(a.family_) < static_cast<uint8_t>(b.family_);
        return std::memcmp(a.bytes_.data(), b.bytes_.data(), a.byteLength()) < 0;
    }
    [[nodiscard]] std::size_t hash() const noexcept;

private:
    IpFamily family_ = IpFamily::None;
    std::array<uint8_t, 16> bytes_{};
};

struct IpAddressHash {
    std::size_t operator()(const IpAddress& a) const noexcept { return a.hash(); }
};

// CIDR range such as 192.168.0.0/16 or 2001:db8::/32. A bare address is a /32 or /128.
class CidrRange {
public:
    static std::optional<CidrRange> parse(std::string_view text);
    CidrRange() = default;
    CidrRange(IpAddress network, uint8_t prefix) : network_(network), prefix_(prefix) {}

    [[nodiscard]] bool contains(const IpAddress& addr) const noexcept;
    [[nodiscard]] const IpAddress& network() const noexcept { return network_; }
    [[nodiscard]] uint8_t prefixLength() const noexcept { return prefix_; }
    [[nodiscard]] std::string toString() const;

private:
    IpAddress network_;
    uint8_t prefix_ = 0;
};

struct MacAddress {
    std::array<uint8_t, 6> bytes{};
    [[nodiscard]] std::string toString() const;
    [[nodiscard]] bool isBroadcast() const noexcept;
    [[nodiscard]] bool isMulticast() const noexcept { return (bytes[0] & 0x01) != 0; }
    friend bool operator==(const MacAddress& a, const MacAddress& b) noexcept { return a.bytes == b.bytes; }
};

}  // namespace apa

template <>
struct std::hash<apa::IpAddress> {
    std::size_t operator()(const apa::IpAddress& a) const noexcept { return a.hash(); }
};
