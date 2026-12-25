// SPDX-License-Identifier: MIT
// TLS record / handshake parser. Extracts ClientHello SNI, ALPN, cipher suites,
// versions and ServerHello selections. Everything is bounds-checked; a
// malformed message yields "not TLS" or a partial result, never a crash.
#include <cstdio>

#include "apa/core/sanitize.hpp"
#include "apa/parsers/app_layer.hpp"

namespace apa::tls {

namespace {

constexpr uint8_t kContentHandshake = 22;
constexpr uint8_t kContentAlert = 21;
constexpr uint8_t kContentAppData = 23;
constexpr uint8_t kContentCcs = 20;
constexpr uint8_t kHandshakeClientHello = 1;
constexpr uint8_t kHandshakeServerHello = 2;
constexpr uint16_t kExtServerName = 0;
constexpr uint16_t kExtSupportedVersions = 43;
constexpr uint16_t kExtAlpn = 16;
constexpr uint16_t kExtSessionTicket = 35;
constexpr uint16_t kExtEch = 0xFE0D;
constexpr std::size_t kMaxHandshakeBytes = 65536;

bool validRecordVersion(uint16_t v) { return v >= 0x0300 && v <= 0x0304; }

void parseExtensions(ByteView ext, TlsInfo& info, bool client) {
    ByteCursor c(ext);
    while (c.remaining() >= 4) {
        const uint16_t type = *c.be16();
        const uint16_t len = *c.be16();
        auto body = c.bytes(len);
        if (!body) break;
        switch (type) {
            case kExtServerName: {
                if (!client) break;
                ByteCursor s(*body);
                auto list_len = s.be16();
                if (!list_len) break;
                while (s.remaining() >= 3) {
                    const uint8_t name_type = *s.u8();
                    const uint16_t name_len = *s.be16();
                    auto name = s.bytes(name_len);
                    if (!name) break;
                    if (name_type == 0 && info.server_name.empty()) {
                        std::string host(name->asStringView());
                        if (isPlausibleHostname(host)) info.server_name = toLowerAscii(host);
                        else info.server_name = sanitizeForDisplay(host, 253);
                    }
                }
                break;
            }
            case kExtAlpn: {
                ByteCursor a(*body);
                auto list_len = a.be16();
                if (!list_len) break;
                while (a.remaining() >= 1 && info.alpn.size() < 16) {
                    const uint8_t l = *a.u8();
                    auto proto = a.bytes(l);
                    if (!proto) break;
                    info.alpn.push_back(sanitizeForDisplay(proto->asStringView(), 32));
                }
                break;
            }
            case kExtSupportedVersions: {
                ByteCursor s(*body);
                if (client) {
                    auto l = s.u8();
                    if (!l) break;
                    uint16_t best = 0;
                    while (s.remaining() >= 2) {
                        const uint16_t v = *s.be16();
                        if ((v & 0x0A0A) == 0x0A0A) continue;  // GREASE
                        if (v > best && v <= 0x0304) best = v;
                    }
                    if (best) info.negotiated_version = best;  // highest offered
                } else {
                    auto v = s.be16();
                    if (v) info.negotiated_version = *v;
                }
                break;
            }
            case kExtSessionTicket: info.has_session_ticket = true; break;
            case kExtEch: info.has_ech = true; break;
            default: break;
        }
    }
}

// Parses a ClientHello/ServerHello body (after the 4-byte handshake header).
bool parseHello(ByteView body, TlsInfo& info, bool client) {
    ByteCursor c(body);
    auto version = c.be16();
    if (!version) return false;
    info.handshake_version = *version;
    if (!c.skip(32)) return false;  // random
    auto sid_len = c.u8();
    if (!sid_len || !c.skip(*sid_len)) return false;
    if (client) {
        auto cs_len = c.be16();
        if (!cs_len) return false;
        auto suites = c.bytes(*cs_len);
        if (!suites) return false;
        ByteCursor s(*suites);
        while (s.remaining() >= 2 && info.cipher_suites.size() < 64) {
            const uint16_t cs = *s.be16();
            if ((cs & 0x0A0A) == 0x0A0A) continue;  // GREASE
            info.cipher_suites.push_back(cs);
        }
        auto comp_len = c.u8();
        if (!comp_len || !c.skip(*comp_len)) return false;
    } else {
        auto cipher = c.be16();
        if (!cipher) return false;
        info.selected_cipher = *cipher;
        if (!c.skip(1)) return false;  // compression
    }
    if (c.remaining() < 2) return true;  // extensions are optional (SSLv3/TLS1.0 without extensions)
    const uint16_t ext_len = *c.be16();
    auto ext = c.bytes(ext_len);
    if (!ext) {
        // Extensions truncated: parse what is available.
        parseExtensions(c.rest(), info, client);
        return true;
    }
    parseExtensions(*ext, info, client);
    return true;
}

}  // namespace

bool looksLikeTls(ByteView data) {
    if (data.size() < 6) return false;
    const uint8_t type = *data.u8(0);
    if (type < kContentCcs || type > kContentAppData) return false;
    const uint16_t version = *data.be16(1);
    if (!validRecordVersion(version)) return false;
    const uint16_t length = *data.be16(3);
    if (length == 0 || length > 16384 + 2048) return false;
    if (type == kContentHandshake) {
        const uint8_t hs = *data.u8(5);
        if (hs != kHandshakeClientHello && hs != kHandshakeServerHello && hs != 11 && hs != 12 && hs != 14 && hs != 16 && hs != 4 && hs != 8) return false;
    }
    return true;
}

std::optional<TlsInfo> parse(ByteView data, bool* needs_more, std::size_t* bytes_needed) {
    if (needs_more) *needs_more = false;
    if (bytes_needed) *bytes_needed = 0;
    if (!looksLikeTls(data)) return std::nullopt;

    TlsInfo info;
    info.content_type = *data.u8(0);
    info.record_version = *data.be16(1);

    // Collect contiguous handshake record payloads (a handshake message may span records).
    std::vector<uint8_t> handshake;
    std::size_t pos = 0;
    bool truncated_record = false;
    while (data.has(pos, 5)) {
        const uint8_t type = *data.u8(pos);
        const uint16_t version = *data.be16(pos + 1);
        const uint16_t length = *data.be16(pos + 3);
        if (!validRecordVersion(version) || (type < kContentCcs || type > kContentAppData)) break;
        ++info.record_count;
        auto body = data.sub(pos + 5, length);
        if (!body) {
            // Record continues beyond the data we have.
            if (type == kContentHandshake && handshake.size() < kMaxHandshakeBytes) {
                auto partial = data.from(pos + 5).value_or(ByteView{});
                handshake.insert(handshake.end(), partial.data(), partial.data() + partial.size());
                truncated_record = true;
                if (needs_more) *needs_more = true;
                if (bytes_needed) *bytes_needed = pos + 5 + length;
            }
            break;
        }
        if (type == kContentHandshake) {
            if (handshake.size() + body->size() <= kMaxHandshakeBytes)
                handshake.insert(handshake.end(), body->data(), body->data() + body->size());
        } else if (type == kContentAlert) {
            if (info.handshake_type == 0) info.handshake_type = 0;
        }
        pos += 5 + length;
        if (type != kContentHandshake && !handshake.empty()) break;  // handshake flight ended
    }

    if (handshake.size() >= 4) {
        ByteView hv(handshake);
        info.handshake_type = *hv.u8(0);
        const uint32_t hs_len = *hv.be24(1);
        auto body = hv.sub(4, hs_len);
        if (body) {
            info.complete = true;
        } else {
            body = hv.from(4);
            if (needs_more && !truncated_record) {
                *needs_more = true;
                if (bytes_needed) *bytes_needed = pos + (4 + hs_len - handshake.size()) + 5;
            }
        }
        if (info.handshake_type == kHandshakeClientHello) parseHello(*body, info, true);
        else if (info.handshake_type == kHandshakeServerHello) parseHello(*body, info, false);
    } else if (info.content_type == kContentHandshake && !handshake.empty()) {
        if (needs_more) *needs_more = true;
    }
    return info;
}

const char* versionName(uint16_t version) {
    switch (version) {
        case 0x0300: return "SSL 3.0";
        case 0x0301: return "TLS 1.0";
        case 0x0302: return "TLS 1.1";
        case 0x0303: return "TLS 1.2";
        case 0x0304: return "TLS 1.3";
        default: return "TLS";
    }
}

const char* cipherSuiteName(uint16_t id) {
    switch (id) {
        case 0x1301: return "TLS_AES_128_GCM_SHA256";
        case 0x1302: return "TLS_AES_256_GCM_SHA384";
        case 0x1303: return "TLS_CHACHA20_POLY1305_SHA256";
        case 0xC02B: return "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256";
        case 0xC02C: return "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384";
        case 0xC02F: return "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256";
        case 0xC030: return "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384";
        case 0xCCA8: return "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256";
        case 0xCCA9: return "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256";
        case 0x009C: return "TLS_RSA_WITH_AES_128_GCM_SHA256";
        case 0x009D: return "TLS_RSA_WITH_AES_256_GCM_SHA384";
        case 0x002F: return "TLS_RSA_WITH_AES_128_CBC_SHA";
        case 0x0035: return "TLS_RSA_WITH_AES_256_CBC_SHA";
        case 0x000A: return "TLS_RSA_WITH_3DES_EDE_CBC_SHA";
        default: return "";
    }
}

}  // namespace apa::tls
