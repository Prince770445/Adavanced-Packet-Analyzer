// SPDX-License-Identifier: MIT
#include "apa/core/sanitize.hpp"

#include <cstdio>

namespace apa {

std::string sanitizeForDisplay(std::string_view input, std::size_t max_len) {
    std::string out;
    out.reserve(input.size() < max_len ? input.size() : max_len + 4);
    std::size_t consumed = 0;
    for (unsigned char c : input) {
        if (consumed >= max_len) {
            out += "...";
            break;
        }
        if (c >= 0x20 && c <= 0x7E) {
            out.push_back(static_cast<char>(c));
        } else {
            char buf[8];
            std::snprintf(buf, sizeof buf, "\\x%02X", c);
            out += buf;
        }
        ++consumed;
    }
    return out;
}

bool isPlausibleHostname(std::string_view host) {
    if (host.empty() || host.size() > 253) return false;
    std::size_t label_len = 0;
    for (std::size_t i = 0; i < host.size(); ++i) {
        const char c = host[i];
        if (c == '.') {
            if (label_len == 0) return false;
            label_len = 0;
            continue;
        }
        const bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-' || c == '_';
        if (!ok) return false;
        if (++label_len > 63) return false;
    }
    return label_len > 0;
}

std::string toLowerAscii(std::string_view s) {
    std::string out(s);
    for (auto& c : out)
        if (c >= 'A' && c <= 'Z') c = static_cast<char>(c - 'A' + 'a');
    return out;
}

std::string escapeHtml(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (char c : s) {
        switch (c) {
            case '<': out += "&lt;"; break;
            case '>': out += "&gt;"; break;
            case '&': out += "&amp;"; break;
            case '"': out += "&quot;"; break;
            case '\'': out += "&#39;"; break;
            default: out.push_back(c);
        }
    }
    return out;
}

std::string escapeCsv(std::string_view s) {
    std::string body(s);
    if (!body.empty() && (body[0] == '=' || body[0] == '+' || body[0] == '-' || body[0] == '@')) body.insert(body.begin(), '\'');
    bool needs_quote = false;
    for (char c : body)
        if (c == ',' || c == '"' || c == '\n' || c == '\r') { needs_quote = true; break; }
    if (!needs_quote) return body;
    std::string out = "\"";
    for (char c : body) {
        if (c == '"') out += "\"\"";
        else out.push_back(c);
    }
    out += '"';
    return out;
}

std::string escapeJson(std::string_view s) {
    std::string out;
    out.reserve(s.size() + 8);
    for (unsigned char c : s) {
        switch (c) {
            case '"': out += "\\\""; break;
            case '\\': out += "\\\\"; break;
            case '\n': out += "\\n"; break;
            case '\r': out += "\\r"; break;
            case '\t': out += "\\t"; break;
            default:
                if (c < 0x20 || c == 0x7F) {
                    char buf[8];
                    std::snprintf(buf, sizeof buf, "\\u%04X", c);
                    out += buf;
                } else {
                    out.push_back(static_cast<char>(c));
                }
        }
    }
    return out;
}

std::string toHex(std::span<const uint8_t> bytes, std::size_t max_bytes) {
    static const char digits[] = "0123456789abcdef";
    std::size_t n = (max_bytes && bytes.size() > max_bytes) ? max_bytes : bytes.size();
    std::string out;
    out.reserve(n * 2 + 3);
    for (std::size_t i = 0; i < n; ++i) {
        out.push_back(digits[bytes[i] >> 4]);
        out.push_back(digits[bytes[i] & 0x0F]);
    }
    if (n < bytes.size()) out += "...";
    return out;
}

std::string hexDump(std::span<const uint8_t> bytes, std::size_t per_line) {
    if (per_line == 0) per_line = 16;
    std::string out;
    char buf[16];
    for (std::size_t off = 0; off < bytes.size(); off += per_line) {
        std::snprintf(buf, sizeof buf, "%08zx  ", off);
        out += buf;
        for (std::size_t i = 0; i < per_line; ++i) {
            if (off + i < bytes.size()) {
                std::snprintf(buf, sizeof buf, "%02x ", bytes[off + i]);
                out += buf;
            } else {
                out += "   ";
            }
            if (i == 7) out += ' ';
        }
        out += " |";
        for (std::size_t i = 0; i < per_line && off + i < bytes.size(); ++i) {
            const uint8_t c = bytes[off + i];
            out.push_back((c >= 0x20 && c <= 0x7E) ? static_cast<char>(c) : '.');
        }
        out += "|\n";
    }
    return out;
}

}  // namespace apa
