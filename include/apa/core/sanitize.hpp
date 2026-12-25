// SPDX-License-Identifier: MIT
// Helpers for safely presenting untrusted packet-derived strings (SNI, Host,
// DNS names, user agents ...) in consoles, GUIs and reports.
#pragma once

#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>

namespace apa {

// Keeps printable ASCII (0x20..0x7E); every other byte becomes '\xNN'. Truncates
// to max_len bytes (appending "...") so hostile input cannot bloat the output.
std::string sanitizeForDisplay(std::string_view input, std::size_t max_len = 256);

// Returns true if the string is a syntactically plausible DNS hostname
// (letters, digits, '-', '.', '_' ; labels 1..63 ; total <= 253).
bool isPlausibleHostname(std::string_view host);

// Lower-cases ASCII letters in place and returns the result.
std::string toLowerAscii(std::string_view s);

// HTML-escapes <, >, &, ", '.
std::string escapeHtml(std::string_view s);

// Escapes a CSV field (RFC 4180) and neutralises leading =,+,-,@ to prevent spreadsheet formula injection.
std::string escapeCsv(std::string_view s);

// JSON string escaping (without surrounding quotes).
std::string escapeJson(std::string_view s);

// Hex dump helpers used by the packet inspector and reports.
std::string toHex(std::span<const uint8_t> bytes, std::size_t max_bytes = 0);
std::string hexDump(std::span<const uint8_t> bytes, std::size_t bytes_per_line = 16);

}  // namespace apa
