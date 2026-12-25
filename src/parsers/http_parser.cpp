// SPDX-License-Identifier: MIT
// HTTP/1.x request & response header parser (bounded, tolerant of partial data).
#include <algorithm>
#include <string_view>

#include "apa/core/sanitize.hpp"
#include "apa/parsers/app_layer.hpp"

namespace apa::http {

namespace {

constexpr std::size_t kMaxHeaderBytes = 16384;
constexpr std::size_t kMaxHeaders = 64;

const std::string_view kMethods[] = {"GET", "POST", "PUT", "HEAD", "DELETE", "OPTIONS", "PATCH", "CONNECT", "TRACE", "PROPFIND", "REPORT", "MKCOL"};

std::string_view trim(std::string_view s) {
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.remove_prefix(1);
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t' || s.back() == '\r')) s.remove_suffix(1);
    return s;
}

bool iequals(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    for (std::size_t i = 0; i < a.size(); ++i) {
        char x = a[i], y = b[i];
        if (x >= 'A' && x <= 'Z') x = static_cast<char>(x - 'A' + 'a');
        if (y >= 'A' && y <= 'Z') y = static_cast<char>(y - 'A' + 'a');
        if (x != y) return false;
    }
    return true;
}

bool isToken(std::string_view s) {
    if (s.empty() || s.size() > 32) return false;
    for (char c : s)
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || c == '-' || c == '_')) return false;
    return true;
}

}  // namespace

bool looksLikeRequest(ByteView data) {
    const std::string_view s = data.first(12).asStringView();
    for (auto m : kMethods)
        if (s.size() > m.size() && s.substr(0, m.size()) == m && s[m.size()] == ' ') return true;
    return false;
}

bool looksLikeResponse(ByteView data) {
    const std::string_view s = data.first(12).asStringView();
    return s.size() >= 9 && (s.substr(0, 7) == "HTTP/1." || s.substr(0, 6) == "HTTP/2") && s[8] == ' ';
}

std::optional<HttpInfo> parse(ByteView data) {
    const bool req = looksLikeRequest(data);
    const bool resp = !req && looksLikeResponse(data);
    if (!req && !resp) return std::nullopt;
    HttpInfo info;
    info.is_request = req;
    info.is_response = resp;

    const std::string_view text = data.first(kMaxHeaderBytes).asStringView();
    std::size_t pos = 0;
    auto nextLine = [&](std::string_view& line) -> bool {
        if (pos >= text.size()) return false;
        std::size_t nl = text.find('\n', pos);
        if (nl == std::string_view::npos) {
            line = text.substr(pos);
            pos = text.size();
            return !line.empty();
        }
        line = text.substr(pos, nl - pos);
        pos = nl + 1;
        return true;
    };

    std::string_view line;
    if (!nextLine(line)) return std::nullopt;
    line = trim(line);
    // Start line
    std::size_t sp1 = line.find(' ');
    std::size_t sp2 = sp1 == std::string_view::npos ? std::string_view::npos : line.find(' ', sp1 + 1);
    if (req) {
        if (sp1 == std::string_view::npos) return std::nullopt;
        info.method = std::string(line.substr(0, sp1));
        if (!isToken(info.method)) return std::nullopt;
        std::string_view rest = line.substr(sp1 + 1);
        std::size_t sp = rest.rfind(' ');
        if (sp != std::string_view::npos && rest.substr(sp + 1).substr(0, 5) == "HTTP/") {
            info.target = sanitizeForDisplay(rest.substr(0, sp), 512);
            info.version = std::string(rest.substr(sp + 1));
        } else {
            info.target = sanitizeForDisplay(rest, 512);
        }
    } else {
        info.version = std::string(line.substr(0, sp1 == std::string_view::npos ? line.size() : sp1));
        if (sp1 != std::string_view::npos) {
            std::string_view code = line.substr(sp1 + 1, sp2 == std::string_view::npos ? 3 : sp2 - sp1 - 1);
            int value = 0;
            for (char c : code) {
                if (c < '0' || c > '9') { value = 0; break; }
                value = value * 10 + (c - '0');
            }
            if (value < 100 || value > 599) return std::nullopt;
            info.status_code = value;
            if (sp2 != std::string_view::npos) info.reason = sanitizeForDisplay(line.substr(sp2 + 1), 64);
        }
    }

    // Headers
    bool upgrade_ws = false, connection_upgrade = false;
    while (nextLine(line)) {
        std::string_view raw = line;
        if (!raw.empty() && raw.back() == '\r') raw.remove_suffix(1);
        if (raw.empty()) { info.headers_complete = true; break; }
        std::size_t colon = raw.find(':');
        if (colon == std::string_view::npos || colon == 0) continue;
        std::string_view name = trim(raw.substr(0, colon));
        std::string_view value = trim(raw.substr(colon + 1));
        if (info.headers.size() < kMaxHeaders)
            info.headers.push_back(HttpHeader{sanitizeForDisplay(name, 64), sanitizeForDisplay(value, 256)});
        if (iequals(name, "host")) {
            std::string host(value);
            if (auto p = host.rfind(':'); p != std::string::npos && host.find(']') == std::string::npos && host.find(':') == p) host.resize(p);
            info.host = isPlausibleHostname(host) ? toLowerAscii(host) : sanitizeForDisplay(host, 253);
        } else if (iequals(name, "user-agent")) {
            info.user_agent = sanitizeForDisplay(value, 256);
        } else if (iequals(name, "content-type")) {
            info.content_type = sanitizeForDisplay(value, 128);
        } else if (iequals(name, "content-length")) {
            uint64_t n = 0;
            bool ok = !value.empty();
            for (char c : value) {
                if (c < '0' || c > '9' || n > 1000000000000ull) { ok = false; break; }
                n = n * 10 + static_cast<uint64_t>(c - '0');
            }
            if (ok) info.content_length = n;
        } else if (iequals(name, "upgrade")) {
            upgrade_ws = iequals(value, "websocket");
        } else if (iequals(name, "connection")) {
            connection_upgrade = toLowerAscii(value).find("upgrade") != std::string::npos;
        }
    }
    info.websocket_upgrade = upgrade_ws && (connection_upgrade || info.status_code == 101);
    return info;
}

}  // namespace apa::http
