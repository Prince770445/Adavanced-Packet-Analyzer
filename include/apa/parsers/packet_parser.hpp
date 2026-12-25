// SPDX-License-Identifier: MIT
// Header parser: link -> network -> transport. Pure function of the packet
// bytes (no state), safe for any input.
#pragma once

#include "apa/capture/packet.hpp"
#include "apa/parsers/layers.hpp"

namespace apa {

struct PacketParserOptions {
    bool validate_checksums = true;   // IPv4 header, TCP and UDP checksums
};

class PacketParser {
public:
    explicit PacketParser(PacketParserOptions options = {}) : options_(options) {}

    // Parses as far as possible; never throws. Unknown or malformed layers
    // produce warnings and stop parsing at that layer.
    [[nodiscard]] ParsedPacket parse(const RawPacket& packet) const;

    // Parses an IP packet (no link layer) starting at `offset` of packet.data
    // (used for Raw IP link types and for reassembled datagrams).
    void parseNetwork(ParsedPacket& out, std::size_t offset) const;

    // Validates IPv4/TCP/UDP checksums of an already parsed packet (used when the
    // packet was parsed with validate_checksums = false, e.g. by the reader
    // thread, and the heavier work is deferred to a worker thread).
    static void verifyChecksums(ParsedPacket& out);

private:
    void parseLink(ParsedPacket& out) const;
    void parseEthernet(ParsedPacket& out, std::size_t offset) const;
    void parseIPv4(ParsedPacket& out, std::size_t offset) const;
    void parseIPv6(ParsedPacket& out, std::size_t offset) const;
    void parseTransport(ParsedPacket& out, std::size_t offset, std::size_t end) const;
    void parseTcp(ParsedPacket& out, std::size_t offset, std::size_t end) const;
    void parseUdp(ParsedPacket& out, std::size_t offset, std::size_t end) const;
    void parseSctp(ParsedPacket& out, std::size_t offset, std::size_t end) const;
    void parseIcmp(ParsedPacket& out, std::size_t offset, std::size_t end, bool v6) const;
    void parseArp(ParsedPacket& out, std::size_t offset) const;
    void dispatchEtherType(ParsedPacket& out, uint16_t ethertype, std::size_t offset) const;

    PacketParserOptions options_;
};

// Internet checksum (RFC 1071) helpers.
uint16_t internetChecksum(const uint8_t* data, std::size_t length, uint32_t initial = 0);
// Transport checksum over pseudo-header + segment; returns true when valid.
bool verifyTransportChecksum(const NetworkLayer& net, const uint8_t* segment, std::size_t length);

}  // namespace apa
