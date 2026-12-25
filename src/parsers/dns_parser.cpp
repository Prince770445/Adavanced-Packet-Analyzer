// SPDX-License-Identifier: MIT
// DNS message parser with bounded name decompression.
#include <cstdio>

#include "apa/core/sanitize.hpp"
#include "apa/parsers/app_layer.hpp"

namespace apa::dns {

namespace {

constexpr std::size_t kMaxRecords = 64;
constexpr int kMaxPointerHops = 16;

// Reads a (possibly compressed) domain name starting at `pos`. On success the
// cursor is advanced past the name as it appears in the message.
bool readName(ByteView msg, std::size_t& pos, std::string& out) {
    std::size_t p = pos;
    bool jumped = false;
    std::size_t end_after = pos;
    int hops = 0;
    std::size_t labels = 0;
    out.clear();
    while (true) {
        auto len_opt = msg.u8(p);
        if (!len_opt) return false;
        const uint8_t len = *len_opt;
        if (len == 0) {
            ++p;
            if (!jumped) end_after = p;
            break;
        }
        if ((len & 0xC0) == 0xC0) {
            auto ptr = msg.be16(p);
            if (!ptr) return false;
            const std::size_t target = *ptr & 0x3FFF;
            if (!jumped) end_after = p + 2;
            if (target >= p || ++hops > kMaxPointerHops) return false;  // only backwards pointers, bounded hops
            p = target;
            jumped = true;
            continue;
        }
        if (len > 63) return false;
        auto label = msg.str(p + 1, len);
        if (!label) return false;
        if (++labels > 128 || out.size() + len + 1 > 253) return false;
        if (!out.empty()) out += '.';
        out += *label;
        p += 1 + len;
    }
    pos = end_after;
    out = toLowerAscii(sanitizeForDisplay(out, 253));
    return true;
}

bool readRecord(ByteView msg, std::size_t& pos, DnsRecord& rec) {
    if (!readName(msg, pos, rec.name)) return false;
    auto type = msg.be16(pos);
    auto ttl = msg.be32(pos + 4);
    auto rdlen = msg.be16(pos + 8);
    if (!type || !ttl || !rdlen) return false;
    rec.type = *type;
    rec.ttl = *ttl;
    const std::size_t rd = pos + 10;
    auto rdata = msg.sub(rd, *rdlen);
    if (!rdata) return false;
    switch (rec.type) {
        case 1:  // A
            if (rdata->size() == 4) { rec.address = IpAddress::v4(rdata->data()); rec.data = rec.address.toString(); }
            break;
        case 28:  // AAAA
            if (rdata->size() == 16) { rec.address = IpAddress::v6(rdata->data()); rec.data = rec.address.toString(); }
            break;
        case 5:   // CNAME
        case 2:   // NS
        case 12: {  // PTR
            std::size_t p = rd;
            std::string name;
            if (readName(msg, p, name)) rec.data = name;
            break;
        }
        case 15: {  // MX
            std::size_t p = rd + 2;
            std::string name;
            if (readName(msg, p, name)) rec.data = name;
            break;
        }
        case 33: {  // SRV
            std::size_t p = rd + 6;
            std::string name;
            if (readName(msg, p, name)) rec.data = name;
            break;
        }
        case 16: {  // TXT
            std::size_t p = 0;
            std::string txt;
            while (auto l = rdata->u8(p)) {
                auto s = rdata->str(p + 1, *l);
                if (!s) break;
                if (!txt.empty()) txt += ' ';
                txt += *s;
                p += 1 + *l;
                if (txt.size() > 200) break;
            }
            rec.data = sanitizeForDisplay(txt, 200);
            break;
        }
        default:
            rec.data = toHex(rdata->span(), 32);
            break;
    }
    pos = rd + *rdlen;
    return true;
}

}  // namespace

std::optional<DnsInfo> parse(ByteView data, bool tcp_framed) {
    if (tcp_framed) {
        auto len = data.be16(0);
        if (!len) return std::nullopt;
        auto body = data.sub(2, *len);
        if (!body) body = data.from(2);
        data = *body;
    }
    if (data.size() < 12) return std::nullopt;
    DnsInfo info;
    info.transaction_id = *data.be16(0);
    const uint16_t flags = *data.be16(2);
    info.is_response = (flags & 0x8000) != 0;
    info.opcode = static_cast<uint8_t>((flags >> 11) & 0x0F);
    info.authoritative = (flags & 0x0400) != 0;
    info.truncated = (flags & 0x0200) != 0;
    info.recursion_desired = (flags & 0x0100) != 0;
    info.rcode = static_cast<uint8_t>(flags & 0x000F);
    const uint16_t qd = *data.be16(4);
    info.answer_count = *data.be16(6);
    info.authority_count = *data.be16(8);
    info.additional_count = *data.be16(10);
    // Plausibility: opcode <= 5, reserved Z bits zero, sane counts.
    if (info.opcode > 5 || (flags & 0x0040) != 0) return std::nullopt;
    if (qd > 32 || (qd == 0 && info.answer_count == 0 && !info.is_response)) return std::nullopt;

    std::size_t pos = 12;
    for (uint16_t i = 0; i < qd; ++i) {
        DnsQuestion q;
        if (!readName(data, pos, q.name)) return info.questions.empty() ? std::nullopt : std::optional<DnsInfo>(info);
        auto t = data.be16(pos);
        auto c = data.be16(pos + 2);
        if (!t || !c) break;
        q.type = *t;
        q.cls = *c;
        pos += 4;
        info.questions.push_back(q);
    }
    const std::size_t total = static_cast<std::size_t>(info.answer_count) + info.authority_count + info.additional_count;
    for (std::size_t i = 0; i < total && info.answers.size() < kMaxRecords; ++i) {
        DnsRecord rec;
        if (!readRecord(data, pos, rec)) break;
        if (i < info.answer_count || rec.type == 1 || rec.type == 28 || rec.type == 5) info.answers.push_back(rec);
    }
    return info;
}

const char* recordTypeName(uint16_t type) {
    switch (type) {
        case 1: return "A";
        case 2: return "NS";
        case 5: return "CNAME";
        case 6: return "SOA";
        case 12: return "PTR";
        case 15: return "MX";
        case 16: return "TXT";
        case 28: return "AAAA";
        case 33: return "SRV";
        case 35: return "NAPTR";
        case 41: return "OPT";
        case 43: return "DS";
        case 46: return "RRSIG";
        case 47: return "NSEC";
        case 48: return "DNSKEY";
        case 64: return "SVCB";
        case 65: return "HTTPS";
        case 255: return "ANY";
        default: return "TYPE";
    }
}

const char* rcodeName(uint8_t rcode) {
    switch (rcode) {
        case 0: return "NoError";
        case 1: return "FormErr";
        case 2: return "ServFail";
        case 3: return "NXDomain";
        case 4: return "NotImp";
        case 5: return "Refused";
        default: return "Error";
    }
}

}  // namespace apa::dns
