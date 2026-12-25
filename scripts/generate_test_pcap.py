#!/usr/bin/env python3
"""Deterministic test-capture generator for Advanced Packet Analyzer.

Generates PCAP/PCAPNG fixtures with *valid* IPv4/TCP/UDP/ICMP checksums
(unless a case is intentionally malformed - those are documented in
docs/TESTING.md and in the `MALFORMED_CASES` table below).

Usage:
    python scripts/generate_test_pcap.py [output_dir]        # default: tests/fixtures
    python scripts/generate_test_pcap.py --samples samples   # curated demo captures only
    python scripts/generate_test_pcap.py --bench out.pcap --packets 1000000

Only the Python standard library is used. The random generator is seeded, so
re-running produces byte-identical files.
"""
from __future__ import annotations

import argparse
import os
import random
import struct
import sys
import zlib

SEED = 20240101
LINKTYPE_ETHERNET = 1
LINKTYPE_LINUX_SLL = 113
LINKTYPE_RAW = 101
LINKTYPE_NULL = 0

# ----------------------------------------------------------------------------
# Writers
# ----------------------------------------------------------------------------

class PcapWriter:
    """Classic PCAP writer. big_endian/nanos select the magic number."""

    def __init__(self, path: str, big_endian: bool = False, nanos: bool = False, snaplen: int = 262144, linktype: int = LINKTYPE_ETHERNET):
        self.f = open(path, "wb")
        self.end = ">" if big_endian else "<"
        self.nanos = nanos
        self.snaplen = snaplen
        magic = 0xA1B23C4D if nanos else 0xA1B2C3D4
        self.f.write(struct.pack(self.end + "IHHiIII", magic, 2, 4, 0, 0, snaplen, linktype))
        self.count = 0

    def write(self, data: bytes, ts: int, orig_len: int | None = None):
        ts_ns = int(ts)
        sec, frac_ns = divmod(ts_ns, 1_000_000_000)
        frac = frac_ns if self.nanos else frac_ns // 1000
        if orig_len is None:
            orig_len = len(data)
        captured = data[: self.snaplen]
        self.f.write(struct.pack(self.end + "IIII", sec, frac, len(captured), orig_len))
        self.f.write(captured)
        self.count += 1

    def write_raw_record(self, header: bytes, data: bytes):
        self.f.write(header + data)

    def close(self):
        self.f.close()


class PcapNgWriter:
    """Minimal PCAPNG writer: one section, several interfaces, EPB/SPB blocks."""

    def __init__(self, path: str, big_endian: bool = False):
        self.f = open(path, "wb")
        self.end = ">" if big_endian else "<"
        self.interfaces = []
        body = struct.pack(self.end + "IHHq", 0x1A2B3C4D, 1, 0, -1)
        body += self._option(2, b"Advanced Packet Analyzer test generator") + self._option(4, b"generate_test_pcap.py") + self._option(0, b"")
        self._block(0x0A0D0D0A, body)

    def _option(self, code: int, value: bytes) -> bytes:
        pad = (-len(value)) % 4
        return struct.pack(self.end + "HH", code, len(value)) + value + b"\0" * pad

    def _block(self, btype: int, body: bytes):
        total = 12 + len(body)
        self.f.write(struct.pack(self.end + "II", btype, total) + body + struct.pack(self.end + "I", total))

    def add_interface(self, linktype: int, snaplen: int = 262144, name: bytes = b"eth0", tsresol: int | None = None) -> int:
        body = struct.pack(self.end + "HHI", linktype, 0, snaplen)
        body += self._option(2, name)
        if tsresol is not None:
            body += self._option(9, bytes([tsresol]))
        body += self._option(0, b"")
        self._block(1, body)
        self.interfaces.append((linktype, snaplen, tsresol))
        return len(self.interfaces) - 1

    def write(self, data: bytes, ts: int, iface: int = 0, orig_len: int | None = None, comment: bytes | None = None):
        _, snaplen, tsresol = self.interfaces[iface]
        resol = tsresol if tsresol is not None else 6
        ticks = int(ts) // (10 ** (9 - resol))
        captured = data[:snaplen]
        if orig_len is None:
            orig_len = len(data)
        pad = (-len(captured)) % 4
        body = struct.pack(self.end + "IIIII", iface, ticks >> 32, ticks & 0xFFFFFFFF, len(captured), orig_len) + captured + b"\0" * pad
        if comment:
            body += self._option(1, comment) + self._option(0, b"")
        self._block(6, body)

    def write_simple(self, data: bytes):
        pad = (-len(data)) % 4
        self._block(3, struct.pack(self.end + "I", len(data)) + data + b"\0" * pad)

    def write_unknown_block(self):
        self._block(0x0BADF00D, b"custom block body that readers must skip\0\0\0\0")

    def close(self):
        self.f.close()


# ----------------------------------------------------------------------------
# Packet builders
# ----------------------------------------------------------------------------

def checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    s = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    return (~s) & 0xFFFF


def mac(s: str) -> bytes:
    return bytes.fromhex(s.replace(":", ""))


def ip4(s: str) -> bytes:
    return bytes(int(x) for x in s.split("."))


def ip6(s: str) -> bytes:
    import ipaddress
    return ipaddress.IPv6Address(s).packed


def ethernet(src: str, dst: str, ethertype: int, payload: bytes, vlans: list[int] | None = None) -> bytes:
    hdr = mac(dst) + mac(src)
    if vlans:
        for i, vid in enumerate(vlans):
            tpid = 0x88A8 if (len(vlans) == 2 and i == 0) else 0x8100
            hdr += struct.pack("!HH", tpid, vid & 0x0FFF)
    hdr += struct.pack("!H", ethertype)
    return hdr + payload


def ipv4(src: str, dst: str, proto: int, payload: bytes, ident: int = 0, ttl: int = 64, flags: int = 0x4000, frag_off: int = 0, bad_checksum: bool = False, total_len: int | None = None, ihl: int = 5) -> bytes:
    if total_len is None:
        total_len = 20 + len(payload)
    hdr = struct.pack("!BBHHHBBH4s4s", (4 << 4) | ihl, 0, total_len, ident, flags | (frag_off // 8), ttl, proto, 0, ip4(src), ip4(dst))
    csum = checksum(hdr)
    if bad_checksum:
        csum ^= 0x1234
    hdr = hdr[:10] + struct.pack("!H", csum) + hdr[12:]
    return hdr + payload


def ipv6(src: str, dst: str, next_header: int, payload: bytes, hop_limit: int = 64, ext_headers: bytes = b"", first_next: int | None = None) -> bytes:
    nh = first_next if first_next is not None else next_header
    return struct.pack("!IHBB16s16s", (6 << 28), len(ext_headers) + len(payload), nh, hop_limit, ip6(src), ip6(dst)) + ext_headers + payload


def transport_checksum(src: bytes, dst: bytes, proto: int, segment: bytes) -> int:
    if len(src) == 4:
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(segment))
    else:
        pseudo = src + dst + struct.pack("!IBBBB", len(segment), 0, 0, 0, proto)
    return checksum(pseudo + segment)


def tcp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"", window: int = 65535, options: bytes = b"", bad_checksum: bool = False, data_offset: int | None = None) -> bytes:
    if options and len(options) % 4:
        options += b"\0" * (4 - len(options) % 4)
    doff = data_offset if data_offset is not None else 5 + len(options) // 4
    hdr = struct.pack("!HHIIBBHHH", sport, dport, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, doff << 4, flags, window, 0, 0) + options
    csum = transport_checksum(src_ip, dst_ip, 6, hdr + payload)
    if bad_checksum:
        csum ^= 0x5555
    hdr = hdr[:16] + struct.pack("!H", csum) + hdr[18:]
    return hdr + payload


def udp(src_ip: bytes, dst_ip: bytes, sport: int, dport: int, payload: bytes, length: int | None = None) -> bytes:
    if length is None:
        length = 8 + len(payload)
    hdr = struct.pack("!HHHH", sport, dport, length, 0)
    csum = transport_checksum(src_ip, dst_ip, 17, hdr + payload)
    if csum == 0:
        csum = 0xFFFF
    return hdr[:6] + struct.pack("!H", csum) + payload


def icmp_echo(reply: bool, ident: int, seq: int, payload: bytes = b"abcdefgh") -> bytes:
    hdr = struct.pack("!BBHHH", 0 if reply else 8, 0, 0, ident, seq) + payload
    return hdr[:2] + struct.pack("!H", checksum(hdr)) + hdr[4:]


def icmpv6_echo(src: str, dst: str, reply: bool, ident: int, seq: int, payload: bytes = b"abcdefgh") -> bytes:
    body = struct.pack("!BBHHH", 129 if reply else 128, 0, 0, ident, seq) + payload
    csum = transport_checksum(ip6(src), ip6(dst), 58, body)
    return body[:2] + struct.pack("!H", csum) + body[4:]


def arp(request: bool, sender_mac: str, sender_ip: str, target_mac: str, target_ip: str) -> bytes:
    return struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1 if request else 2) + mac(sender_mac) + ip4(sender_ip) + mac(target_mac) + ip4(target_ip)


# ---- application layer -------------------------------------------------------

TLS_GREASE = 0x0A0A


def tls_client_hello(rng: random.Random, sni: str | None, alpn: list[str] | None = None, ech: bool = False, extra_padding: int = 0, legacy_version: int = 0x0303) -> bytes:
    exts = b""
    if sni is not None:
        name = sni.encode()
        entry = struct.pack("!BH", 0, len(name)) + name
        lst = struct.pack("!H", len(entry)) + entry
        exts += struct.pack("!HH", 0, len(lst)) + lst
    exts += struct.pack("!HHH", 0x000B, 2, 0x0100)  # ec_point_formats
    groups = struct.pack("!HHHH", 0x001D, 0x0017, 0x0018, 0x0019)
    exts += struct.pack("!HHH", 0x000A, len(groups) + 2, len(groups)) + groups
    if alpn:
        body = b"".join(struct.pack("!B", len(a)) + a.encode() for a in alpn)
        lst = struct.pack("!H", len(body)) + body
        exts += struct.pack("!HH", 16, len(lst)) + lst
    versions = struct.pack("!HHH", TLS_GREASE, 0x0304, 0x0303)
    exts += struct.pack("!HHB", 43, len(versions) + 1, len(versions)) + versions
    if ech:
        payload = bytes(rng.randrange(256) for _ in range(120))
        exts += struct.pack("!HH", 0xFE0D, len(payload)) + payload
    if extra_padding:
        exts += struct.pack("!HH", 21, extra_padding) + b"\0" * extra_padding
    suites = struct.pack("!HHHHHH", TLS_GREASE, 0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F)
    body = struct.pack("!H", legacy_version) + bytes(rng.randrange(256) for _ in range(32)) + b"\x20" + bytes(rng.randrange(256) for _ in range(32))
    body += struct.pack("!H", len(suites)) + suites + b"\x01\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x01" + struct.pack("!I", len(body))[1:] + body
    return b"\x16\x03\x01" + struct.pack("!H", len(hs)) + hs


def tls_server_hello(rng: random.Random, cipher: int = 0x1301, alpn: str | None = None) -> bytes:
    exts = struct.pack("!HHH", 43, 2, 0x0304)
    if alpn:
        body = struct.pack("!B", len(alpn)) + alpn.encode()
        lst = struct.pack("!H", len(body)) + body
        exts += struct.pack("!HH", 16, len(lst)) + lst
    body = b"\x03\x03" + bytes(rng.randrange(256) for _ in range(32)) + b"\x20" + bytes(rng.randrange(256) for _ in range(32))
    body += struct.pack("!H", cipher) + b"\x00" + struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + struct.pack("!I", len(body))[1:] + body
    rec = b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs
    rec += b"\x14\x03\x03\x00\x01\x01"  # change cipher spec
    app = bytes(rng.randrange(256) for _ in range(64))
    rec += b"\x17\x03\x03" + struct.pack("!H", len(app)) + app
    return rec


def tls_app_data(rng: random.Random, n: int) -> bytes:
    data = bytes(rng.randrange(256) for _ in range(n))
    return b"\x17\x03\x03" + struct.pack("!H", n) + data


def http_request(host: str, path: str = "/", ua: str = "APA-Test/2.0", extra: str = "") -> bytes:
    return f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {ua}\r\nAccept: */*\r\n{extra}\r\n".encode()


def http_response(code: int = 200, reason: str = "OK", body: bytes = b"<html>ok</html>", ctype: str = "text/html") -> bytes:
    return f"HTTP/1.1 {code} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {len(body)}\r\nServer: apa-test\r\n\r\n".encode() + body


def dns_name(name: str) -> bytes:
    out = b""
    for label in name.split("."):
        out += struct.pack("B", len(label)) + label.encode()
    return out + b"\0"


def dns_query(txid: int, name: str, qtype: int = 1) -> bytes:
    return struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0) + dns_name(name) + struct.pack("!HH", qtype, 1)


def dns_response(txid: int, name: str, answers: list[tuple[int, bytes]], cname: str | None = None, rcode: int = 0) -> bytes:
    msg = struct.pack("!HHHHHH", txid, 0x8180 | rcode, 1, len(answers) + (1 if cname else 0), 0, 0) + dns_name(name) + struct.pack("!HH", 1, 1)
    ptr = struct.pack("!H", 0xC00C)  # pointer to the question name
    if cname:
        cn = dns_name(cname)
        msg += ptr + struct.pack("!HHIH", 5, 1, 300, len(cn)) + cn
        owner = struct.pack("!H", 0xC000 | (12 + len(dns_name(name)) + 4 + 2 + 10))  # points at the CNAME rdata
    else:
        owner = ptr
    for rtype, rdata in answers:
        msg += owner + struct.pack("!HHIH", rtype, 1, 60, len(rdata)) + rdata
    return msg


def dhcp(op: int, msg_type: int, xid: int, client_mac: str, yiaddr: str = "0.0.0.0", siaddr: str = "0.0.0.0", hostname: str | None = None, requested: str | None = None) -> bytes:
    msg = struct.pack("!BBBBIHH4s4s4s4s", op, 1, 6, 0, xid, 0, 0x8000, ip4("0.0.0.0"), ip4(yiaddr), ip4(siaddr), ip4("0.0.0.0"))
    msg += mac(client_mac) + b"\0" * 10 + b"\0" * 64 + b"\0" * 128 + struct.pack("!I", 0x63825363)
    msg += bytes([53, 1, msg_type])
    if hostname:
        msg += bytes([12, len(hostname)]) + hostname.encode()
    if requested:
        msg += bytes([50, 4]) + ip4(requested)
    if op == 2:
        msg += bytes([54, 4]) + ip4(siaddr) + bytes([51, 4]) + struct.pack("!I", 86400)
    msg += b"\xff"
    return msg


def quic_initial(rng: random.Random, dcid: bytes, scid: bytes = b"", version: int = 1) -> bytes:
    first = 0xC0 | 0x03  # long header, fixed bit, type Initial, packet number length 4
    body = struct.pack("!I", version) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    token_len = b"\x00"
    payload = bytes(rng.randrange(256) for _ in range(1200 - 7 - len(dcid) - len(scid) - 3))
    length = struct.pack("!H", 0x4000 | (len(payload) + 4))  # 2-byte varint
    return bytes([first]) + body + token_len + length + b"\x00\x00\x00\x01" + payload


def ntp_client() -> bytes:
    return bytes([0x23]) + b"\0" * 47


def websocket_frame(fin: bool, opcode: int, payload: bytes, mask: bytes | None = None) -> bytes:
    b0 = (0x80 if fin else 0) | opcode
    length = len(payload)
    if mask:
        b1 = 0x80
    else:
        b1 = 0
    if length < 126:
        hdr = bytes([b0, b1 | length])
    elif length < 65536:
        hdr = bytes([b0, b1 | 126]) + struct.pack("!H", length)
    else:
        hdr = bytes([b0, b1 | 127]) + struct.pack("!Q", length)
    if mask:
        masked = bytes(c ^ mask[i % 4] for i, c in enumerate(payload))
        return hdr + mask + masked
    return hdr + payload


# ----------------------------------------------------------------------------
# Scenario helpers
# ----------------------------------------------------------------------------

class Clock:
    """Integer nanosecond clock: timestamps are exact in both us and ns files."""

    def __init__(self, start: float = 1700000000.0):
        self.t_ns = int(round(start * 1e9))

    def tick(self, dt: float = 0.001) -> int:
        self.t_ns += int(round(dt * 1e9))
        return self.t_ns


CLIENT_MAC = "00:11:22:33:44:55"
GATEWAY_MAC = "aa:bb:cc:dd:ee:ff"
CLIENT_IP = "192.168.1.100"
BLOCKED_IP = "192.168.1.50"
DNS_SERVER = "8.8.8.8"

TLS_SITES = [
    ("142.250.185.206", "www.google.com", ["h2", "http/1.1"]),
    ("142.250.185.110", "www.youtube.com", ["h2", "http/1.1"]),
    ("157.240.1.35", "www.facebook.com", ["h2"]),
    ("157.240.1.174", "www.instagram.com", ["h2"]),
    ("104.244.42.65", "x.com", ["h2"]),
    ("52.94.236.248", "www.amazon.com", ["h2"]),
    ("23.52.167.61", "www.netflix.com", ["h2"]),
    ("140.82.114.4", "github.com", ["h2"]),
    ("104.16.85.20", "discord.com", ["h2"]),
    ("35.186.224.25", "zoom.us", ["http/1.1"]),
    ("35.186.227.140", "web.telegram.org", ["h2"]),
    ("99.86.0.100", "www.tiktok.com", ["h2"]),
    ("35.186.224.47", "open.spotify.com", ["h2"]),
    ("192.0.78.24", "www.cloudflare.com", ["h2"]),
    ("13.107.42.14", "www.microsoft.com", ["h2"]),
    ("17.253.144.10", "www.apple.com", ["h2"]),
    ("157.240.22.54", "web.whatsapp.com", ["h2"]),
    ("203.0.113.77", "unknown-service.example.invalid", ["h2"]),  # not in signatures -> unknown application
]


class TcpConversation:
    """Generates a realistic bidirectional TCP conversation with valid checksums."""

    def __init__(self, writer, clock: Clock, rng: random.Random, client_ip: str, server_ip: str, sport: int, dport: int, v6: bool = False, client_mac: str = CLIENT_MAC, server_mac: str = GATEWAY_MAC, vlans=None):
        self.w, self.clock, self.rng = writer, clock, rng
        self.cip, self.sip, self.sport, self.dport, self.v6 = client_ip, server_ip, sport, dport, v6
        self.cmac, self.smac, self.vlans = client_mac, server_mac, vlans
        self.cseq = rng.randrange(1, 2**31)
        self.sseq = rng.randrange(1, 2**31)
        self.cbytes = (ip6 if v6 else ip4)(client_ip)
        self.sbytes = (ip6 if v6 else ip4)(server_ip)

    def _frame(self, from_client: bool, seg: bytes, ident: int) -> bytes:
        src, dst = (self.cip, self.sip) if from_client else (self.sip, self.cip)
        smac, dmac = (self.cmac, self.smac) if from_client else (self.smac, self.cmac)
        if self.v6:
            return ethernet(smac, dmac, 0x86DD, ipv6(src, dst, 6, seg), self.vlans)
        return ethernet(smac, dmac, 0x0800, ipv4(src, dst, 6, seg, ident=ident), self.vlans)

    def send(self, from_client: bool, flags: int, payload: bytes = b"", dt: float = 0.002, options: bytes = b"", seq_override: int | None = None, advance: bool = True, bad_checksum: bool = False) -> bytes:
        if from_client:
            seq, ack, sport, dport, sb, db = self.cseq, self.sseq, self.sport, self.dport, self.cbytes, self.sbytes
        else:
            seq, ack, sport, dport, sb, db = self.sseq, self.cseq, self.dport, self.sport, self.sbytes, self.cbytes
        if seq_override is not None:
            seq = seq_override
        seg = tcp(sb, db, sport, dport, seq, ack if flags & 0x10 else 0, flags, payload, options=options, bad_checksum=bad_checksum)
        frame = self._frame(from_client, seg, self.rng.randrange(1, 65535))
        self.w.write(frame, self.clock.tick(dt))
        if advance and seq_override is None:
            consumed = len(payload) + (1 if flags & 0x02 else 0) + (1 if flags & 0x01 else 0)
            if from_client:
                self.cseq += consumed
            else:
                self.sseq += consumed
        return frame

    def handshake(self):
        mss = struct.pack("!BBH", 2, 4, 1460) + b"\x01\x03\x03\x07\x04\x02"  # MSS, NOP, WS, SACK permitted
        self.send(True, 0x02, options=mss)
        self.send(False, 0x12, options=mss)
        self.send(True, 0x10)

    def close(self):
        self.send(True, 0x11)   # FIN, ACK
        self.send(False, 0x11)  # FIN, ACK
        self.send(True, 0x10)   # final ACK

    def data(self, from_client: bool, payload: bytes, dt: float = 0.002):
        self.send(from_client, 0x18, payload, dt)
        self.send(not from_client, 0x10, b"", 0.0005)


def tls_session(conv: TcpConversation, rng: random.Random, sni: str | None, alpn: list[str] | None, ech: bool = False, app_bytes: int = 600, close: bool = True, padding: int = 0):
    conv.handshake()
    conv.data(True, tls_client_hello(rng, sni, alpn, ech=ech, extra_padding=padding))
    conv.data(False, tls_server_hello(rng, alpn=alpn[0] if alpn else None))
    conv.data(True, tls_app_data(rng, 200))
    conv.data(False, tls_app_data(rng, app_bytes))
    if close:
        conv.close()


# ----------------------------------------------------------------------------
# Fixture scenarios
# ----------------------------------------------------------------------------

def scenario_basic(writer, rng: random.Random, clock: Clock, with_responses: bool = True):
    """Mixed realistic traffic: DNS, TLS to many services, HTTP, blocked host, unknown app."""
    expectations = {"tls_client_hellos": 0, "dns_queries": 0, "dns_responses": 0, "flows": 0}
    txid = 0x1000
    # DNS lookups with responses (A records) so that DNS correlation can be verified
    for ip, name, _ in TLS_SITES[:6]:
        sport = rng.randrange(49152, 65535)
        writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, DNS_SERVER, 17, udp(ip4(CLIENT_IP), ip4(DNS_SERVER), sport, 53, dns_query(txid, name)), ident=rng.randrange(65535))), clock.tick(0.01))
        expectations["dns_queries"] += 1
        if with_responses:
            writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(DNS_SERVER, CLIENT_IP, 17, udp(ip4(DNS_SERVER), ip4(CLIENT_IP), 53, sport, dns_response(txid, name, [(1, ip4(ip))], cname=None)), ident=rng.randrange(65535))), clock.tick(0.02))
            expectations["dns_responses"] += 1
        expectations["flows"] += 1
        txid += 1
    # CNAME chain response for netflix (query name differs from final owner)
    sport = rng.randrange(49152, 65535)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, DNS_SERVER, 17, udp(ip4(CLIENT_IP), ip4(DNS_SERVER), sport, 53, dns_query(txid, "www.netflix.com")))), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(DNS_SERVER, CLIENT_IP, 17, udp(ip4(DNS_SERVER), ip4(CLIENT_IP), 53, sport, dns_response(txid, "www.netflix.com", [(1, ip4("23.52.167.61"))], cname="www.dradis.netflix.com")))), clock.tick(0.02))
    expectations["dns_queries"] += 1
    expectations["dns_responses"] += 1
    expectations["flows"] += 1
    txid += 1
    # AAAA + NXDOMAIN
    sport = rng.randrange(49152, 65535)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, DNS_SERVER, 17, udp(ip4(CLIENT_IP), ip4(DNS_SERVER), sport, 53, dns_query(txid, "does-not-exist.example.net")))), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(DNS_SERVER, CLIENT_IP, 17, udp(ip4(DNS_SERVER), ip4(CLIENT_IP), 53, sport, dns_response(txid, "does-not-exist.example.net", [], rcode=3)))), clock.tick(0.02))
    expectations["dns_queries"] += 1
    expectations["dns_responses"] += 1
    expectations["flows"] += 1

    # TLS sessions
    for ip, sni, alpn in TLS_SITES:
        conv = TcpConversation(writer, clock, rng, CLIENT_IP, ip, rng.randrange(49152, 65535), 443)
        tls_session(conv, rng, sni, alpn, app_bytes=rng.choice([400, 900, 1300]))
        expectations["tls_client_hellos"] += 1
        expectations["flows"] += 1
    # ECH: SNI hidden; resolvable only through DNS correlation (facebook IP resolved above)
    conv = TcpConversation(writer, clock, rng, CLIENT_IP, "157.240.1.35", rng.randrange(49152, 65535), 443)
    tls_session(conv, rng, None, ["h2"], ech=True)
    expectations["tls_client_hellos"] += 1
    expectations["flows"] += 1
    # HTTP plain text
    for ip, host in [("93.184.216.34", "example.com"), ("185.199.108.153", "httpbin.org")]:
        conv = TcpConversation(writer, clock, rng, CLIENT_IP, ip, rng.randrange(49152, 65535), 80)
        conv.handshake()
        conv.data(True, http_request(host, "/index.html"))
        conv.data(False, http_response())
        conv.close()
        expectations["flows"] += 1
    # Blocked host: 5 SYNs to a Google address
    for _ in range(5):
        seg = tcp(ip4(BLOCKED_IP), ip4("172.217.0.100"), rng.randrange(49152, 65535), 443, rng.randrange(2**31), 0, 0x02)
        writer.write(ethernet("00:11:22:33:44:56", GATEWAY_MAC, 0x0800, ipv4(BLOCKED_IP, "172.217.0.100", 6, seg, ident=rng.randrange(65535))), clock.tick(0.05))
        expectations["flows"] += 1
    # ARP + ICMP for protocol variety
    writer.write(ethernet(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", 0x0806, arp(True, CLIENT_MAC, CLIENT_IP, "00:00:00:00:00:00", "192.168.1.1")), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0806, arp(False, GATEWAY_MAC, "192.168.1.1", CLIENT_MAC, CLIENT_IP)), clock.tick(0.001))
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "1.1.1.1", 1, icmp_echo(False, 0x1234, 1))), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4("1.1.1.1", CLIENT_IP, 1, icmp_echo(True, 0x1234, 1))), clock.tick(0.02))
    expectations["flows"] += 1  # ICMP echo pair
    return expectations


def scenario_ipv6(writer, rng, clock):
    c6, s6 = "2001:db8:1::100", "2a00:1450:4001:80b::200e"
    conv = TcpConversation(writer, clock, rng, c6, s6, 51000, 443, v6=True)
    tls_session(conv, rng, "www.google.com", ["h2"])
    # IPv6 UDP DNS with AAAA answer
    q = dns_query(0x2222, "www.google.com", 28)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ipv6(c6, "2001:4860:4860::8888", 17, udp(ip6(c6), ip6("2001:4860:4860::8888"), 52000, 53, q))), clock.tick(0.01))
    r = dns_response(0x2222, "www.google.com", [(28, ip6(s6))])
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x86DD, ipv6("2001:4860:4860::8888", c6, 17, udp(ip6("2001:4860:4860::8888"), ip6(c6), 53, 52000, r))), clock.tick(0.02))
    # ICMPv6 echo
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ipv6(c6, s6, 58, icmpv6_echo(c6, s6, False, 7, 1))), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x86DD, ipv6(s6, c6, 58, icmpv6_echo(s6, c6, True, 7, 1))), clock.tick(0.02))
    # Hop-by-hop extension header before UDP (next header chain 0 -> 17)
    hbh = bytes([17, 0, 1, 2, 0, 0, 0, 0])  # next=UDP, len=0 (8 bytes), PadN option
    payload = udp(ip6(c6), ip6(s6), 53001, 9999, b"hello-ext")
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ipv6(c6, s6, 17, payload, ext_headers=hbh, first_next=0)), clock.tick(0.01))
    # IPv6 fragments of one UDP datagram (2 fragments)
    whole = udp(ip6(c6), ip6(s6), 53002, 9998, b"F" * 1600)
    frag_id = 0xABCDEF01
    first = struct.pack("!BBHI", 17, 0, (0 << 3) | 1, frag_id)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ipv6(c6, s6, 17, whole[:1200], ext_headers=first, first_next=44)), clock.tick(0.001))
    second = struct.pack("!BBHI", 17, 0, (1200 >> 3) << 3, frag_id)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ipv6(c6, s6, 17, whole[1200:], ext_headers=second, first_next=44)), clock.tick(0.001))
    return {"packets": 14 + 10 + 2 - 1}


def scenario_fragments(writer, rng, clock):
    """IPv4 UDP datagram split in 3 fragments + a lone second fragment."""
    seg = udp(ip4(CLIENT_IP), ip4("10.0.0.9"), 40000, 9000, b"X" * 2000)
    ident = 0x4242
    for off in (0, 1000, 2000):
        chunk = seg[off:off + 1000]
        more = 0x2000 if off + 1000 < len(seg) else 0
        writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.0.0.9", 17, chunk, ident=ident, flags=more, frag_off=off)), clock.tick(0.001))
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.0.0.9", 17, b"Y" * 500, ident=0x4343, flags=0, frag_off=1480)), clock.tick(0.001))
    return {"packets": 4, "fragments": 4}


def scenario_tcp_anomalies(writer, rng, clock):
    """Retransmissions, out-of-order delivery, a Client Hello split across two segments, RST."""
    conv = TcpConversation(writer, clock, rng, CLIENT_IP, "142.250.185.110", 50100, 443)
    conv.handshake()
    hello = tls_client_hello(rng, "www.youtube.com", ["h2"], extra_padding=1400)  # ~1.9 KB -> two segments
    part1, part2 = hello[:1000], hello[1000:]
    conv.send(True, 0x10, part1)
    conv.send(True, 0x18, part2)
    conv.send(False, 0x10)
    # retransmission of part2 (same seq)
    conv.send(True, 0x18, part2, seq_override=conv.cseq - len(part2))
    conv.data(False, tls_server_hello(rng, alpn="h2"))
    # Out-of-order: send segment B before segment A
    a = tls_app_data(rng, 300)
    b = tls_app_data(rng, 300)
    base = conv.cseq
    conv.send(True, 0x18, b, seq_override=base + len(a))
    conv.send(True, 0x18, a, seq_override=base)
    conv.cseq = base + len(a) + len(b)
    conv.send(False, 0x10)
    # keep-alive probe (seq = next - 1, zero length)
    conv.send(True, 0x10, b"", seq_override=conv.cseq - 1)
    conv.send(False, 0x10)
    conv.send(False, 0x14)  # RST, ACK from server
    # A second connection that finishes normally with FIN
    conv2 = TcpConversation(writer, clock, rng, CLIENT_IP, "93.184.216.34", 50101, 80)
    conv2.handshake()
    conv2.data(True, http_request("example.com"))
    conv2.data(False, http_response())
    conv2.close()
    return {"retransmissions": 1, "out_of_order": 1}


MALFORMED_CASES = [
    "truncated Ethernet header (10 bytes)",
    "IPv4 header with IHL=3 (shorter than minimum)",
    "IPv4 total length larger than the frame",
    "IPv4 total length smaller than the header",
    "IPv4 bad header checksum",
    "IP version field = 7",
    "TCP data offset = 2 (header too short)",
    "TCP options truncated (data offset beyond segment)",
    "UDP length = 3",
    "UDP length larger than the IP payload",
    "TLS record length larger than the segment (needs reassembly / truncated)",
    "TLS Client Hello with session-id length beyond the message",
    "DNS message with a compression pointer loop",
    "DNS label length 70 (> 63)",
    "unknown EtherType 0x1234",
    "zero-length packet record",
    "VLAN tag truncated",
    "IPv6 extension header chain truncated",
    "ARP frame truncated",
    "HTTP request with a 20 KB header line",
    "TCP bad checksum",
    "giant declared original length (orig_len = 0xFFFFFFFF) with small captured data",
]


def scenario_malformed(writer, rng, clock):
    w = lambda frame, orig=None: writer.write(frame, clock.tick(0.001), orig_len=orig)
    cb, sb = ip4(CLIENT_IP), ip4("10.1.1.1")
    w(mac(GATEWAY_MAC) + mac(CLIENT_MAC)[:4])                                                         # 1 truncated ethernet
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02), ihl=3)))  # 2 IHL=3
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02), total_len=5000)))  # 3 total length > frame
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02), total_len=10)))    # 4 total length < header
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02), bad_checksum=True)))  # 5 bad ip checksum
    bad_ver = ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02))
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, bytes([0x75]) + bad_ver[1:]))                        # 6 version 7
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02, data_offset=2))))  # 7 doff=2
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02, data_offset=15))))  # 8 doff beyond
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 17, udp(cb, sb, 1, 2, b"abc", length=3))))          # 9 udp len 3
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 17, udp(cb, sb, 1, 2, b"abc", length=900))))        # 10 udp len > payload
    big_tls = b"\x16\x03\x01\x10\x00\x01\x00\x0f\xfc\x03\x03" + b"A" * 40
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 4000, 443, 1, 1, 0x18, big_tls))))   # 11 tls record too long
    bad_sid = b"\x16\x03\x01\x00\x30\x01\x00\x00\x2c\x03\x03" + b"\0" * 32 + b"\xff" + b"\0" * 10
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 4001, 443, 1, 1, 0x18, bad_sid))))   # 12 session id beyond
    loop = struct.pack("!HHHHHH", 1, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c" + struct.pack("!HH", 1, 1)                               # 13 pointer loop (points at itself)
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, DNS_SERVER, 17, udp(cb, ip4(DNS_SERVER), 4002, 53, loop))))
    badlabel = struct.pack("!HHHHHH", 2, 0x0100, 1, 0, 0, 0) + bytes([70]) + b"x" * 20 + struct.pack("!HH", 1, 1)               # 14 label 70
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, DNS_SERVER, 17, udp(cb, ip4(DNS_SERVER), 4003, 53, badlabel))))
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x1234, b"\x00" * 30))                                                                 # 15 unknown ethertype
    w(b"")                                                                                                                     # 16 zero-length record
    w(mac(GATEWAY_MAC) + mac(CLIENT_MAC) + b"\x81\x00\x00")                                                                    # 17 vlan truncated
    ext = ipv6("2001:db8::1", "2001:db8::2", 17, b"", ext_headers=bytes([17, 5]), first_next=0)                                # 18 ext header claims 48 bytes
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x86DD, ext))
    w(ethernet(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", 0x0806, struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1) + b"\0" * 5))               # 19 arp truncated
    huge = ("GET /" + "a" * 20000 + " HTTP/1.1\r\nHost: example.com\r\n\r\n").encode()
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "93.184.216.34", 6, tcp(cb, ip4("93.184.216.34"), 4004, 80, 1, 1, 0x18, huge))))  # 20 huge header
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02, bad_checksum=True))))  # 21 bad tcp checksum
    w(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "10.1.1.1", 6, tcp(cb, sb, 1, 2, 0, 0, 0x02))), orig=0xFFFFFFFF)   # 22 giant orig_len
    return {"packets": 22}


def scenario_misc_protocols(writer, rng, clock):
    # DHCP discover / offer
    writer.write(ethernet(CLIENT_MAC, "ff:ff:ff:ff:ff:ff", 0x0800, ipv4("0.0.0.0", "255.255.255.255", 17, udp(ip4("0.0.0.0"), ip4("255.255.255.255"), 68, 67, dhcp(1, 1, 0x3903F326, CLIENT_MAC, hostname="apa-client")))), clock.tick(0.01))
    writer.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4("192.168.1.1", "192.168.1.100", 17, udp(ip4("192.168.1.1"), ip4("192.168.1.100"), 67, 68, dhcp(2, 2, 0x3903F326, CLIENT_MAC, yiaddr="192.168.1.100", siaddr="192.168.1.1")))), clock.tick(0.01))
    # FTP control session
    ftp = TcpConversation(writer, clock, rng, CLIENT_IP, "198.51.100.21", 50200, 21)
    ftp.handshake()
    ftp.data(False, b"220 Welcome to the test FTP server\r\n")
    ftp.data(True, b"USER anonymous\r\n")
    ftp.data(False, b"331 Please specify the password.\r\n")
    ftp.data(True, b"PASS guest@example.com\r\n")
    ftp.data(False, b"230 Login successful.\r\n")
    ftp.data(True, b"PASV\r\n")
    ftp.data(False, b"227 Entering Passive Mode (198,51,100,21,195,80).\r\n")
    ftp.data(True, b"RETR README.txt\r\n")
    ftp.close()
    # SSH banners
    ssh = TcpConversation(writer, clock, rng, CLIENT_IP, "198.51.100.22", 50201, 22)
    ssh.handshake()
    ssh.data(False, b"SSH-2.0-OpenSSH_9.6\r\n")
    ssh.data(True, b"SSH-2.0-OpenSSH_9.3 Ubuntu-1\r\n")
    ssh.data(True, bytes(rng.randrange(256) for _ in range(120)))
    # SMTP
    smtp = TcpConversation(writer, clock, rng, CLIENT_IP, "198.51.100.25", 50202, 25)
    smtp.handshake()
    smtp.data(False, b"220 mail.example.net ESMTP ready\r\n")
    smtp.data(True, b"EHLO client.example.org\r\n")
    smtp.data(False, b"250-mail.example.net\r\n250 STARTTLS\r\n")
    smtp.data(True, b"MAIL FROM:<alice@example.org>\r\n")
    smtp.data(False, b"250 OK\r\n")
    smtp.close()
    # POP3
    pop = TcpConversation(writer, clock, rng, CLIENT_IP, "198.51.100.110", 50203, 110)
    pop.handshake()
    pop.data(False, b"+OK POP3 server ready\r\n")
    pop.data(True, b"USER bob\r\n")
    pop.data(False, b"+OK\r\n")
    pop.data(True, b"PASS secret\r\n")
    pop.data(False, b"+OK Logged in\r\n")
    pop.data(True, b"STAT\r\n")
    pop.close()
    # IMAP
    imap = TcpConversation(writer, clock, rng, CLIENT_IP, "198.51.100.143", 50204, 143)
    imap.handshake()
    imap.data(False, b"* OK IMAP4rev1 Service Ready\r\n")
    imap.data(True, b"a001 LOGIN carol pass\r\n")
    imap.data(False, b"a001 OK LOGIN completed\r\n")
    imap.data(True, b"a002 SELECT INBOX\r\n")
    imap.close()
    # QUIC initial (UDP 443)
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "142.250.185.206", 17, udp(ip4(CLIENT_IP), ip4("142.250.185.206"), 50300, 443, quic_initial(rng, bytes(rng.randrange(256) for _ in range(8)))))), clock.tick(0.01))
    # NTP
    writer.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "162.159.200.1", 17, udp(ip4(CLIENT_IP), ip4("162.159.200.1"), 50301, 123, ntp_client()))), clock.tick(0.01))
    # WebSocket upgrade + frames
    ws = TcpConversation(writer, clock, rng, CLIENT_IP, "203.0.113.10", 50205, 80)
    ws.handshake()
    ws.data(True, http_request("ws.example.org", "/chat", extra="Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n"))
    ws.data(False, b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n")
    ws.data(True, websocket_frame(True, 1, b"hello", mask=b"\x12\x34\x56\x78"))
    ws.data(False, websocket_frame(True, 1, b"world"))
    ws.data(True, websocket_frame(True, 8, b"\x03\xe8", mask=b"\x00\x01\x02\x03"))
    ws.close()
    # DNS over TCP
    dtcp = TcpConversation(writer, clock, rng, CLIENT_IP, DNS_SERVER, 50206, 53)
    dtcp.handshake()
    q = dns_query(0x7777, "www.wikipedia.org")
    dtcp.data(True, struct.pack("!H", len(q)) + q)
    r = dns_response(0x7777, "www.wikipedia.org", [(1, ip4("208.80.154.224"))])
    dtcp.data(False, struct.pack("!H", len(r)) + r)
    dtcp.close()
    # mDNS and SSDP
    writer.write(ethernet(CLIENT_MAC, "01:00:5e:00:00:fb", 0x0800, ipv4(CLIENT_IP, "224.0.0.251", 17, udp(ip4(CLIENT_IP), ip4("224.0.0.251"), 5353, 5353, dns_query(0, "_http._tcp.local", 12)))), clock.tick(0.01))
    ssdp = b"M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n"
    writer.write(ethernet(CLIENT_MAC, "01:00:5e:7f:ff:fa", 0x0800, ipv4(CLIENT_IP, "239.255.255.250", 17, udp(ip4(CLIENT_IP), ip4("239.255.255.250"), 50302, 1900, ssdp))), clock.tick(0.01))
    return {}


def scenario_vlan(writer, rng, clock):
    conv = TcpConversation(writer, clock, rng, CLIENT_IP, "142.250.185.206", 50400, 443, vlans=[100])
    tls_session(conv, rng, "www.google.com", ["h2"])
    conv2 = TcpConversation(writer, clock, rng, CLIENT_IP, "140.82.114.4", 50401, 443, vlans=[200, 300])  # QinQ
    tls_session(conv2, rng, "github.com", ["h2"])
    return {"flows": 2}


def scenario_linux_sll(writer, rng, clock):
    """Linux cooked capture (DLT 113): 16-byte pseudo header."""
    def sll(packet_type: int, payload: bytes, ethertype: int = 0x0800) -> bytes:
        return struct.pack("!HHH", packet_type, 1, 6) + mac(CLIENT_MAC) + b"\0\0" + struct.pack("!H", ethertype) + payload
    cb, sb = ip4(CLIENT_IP), ip4("93.184.216.34")
    seq = 1000
    writer.write(sll(4, ipv4(CLIENT_IP, "93.184.216.34", 6, tcp(cb, sb, 50500, 80, seq, 0, 0x02))), clock.tick(0.01))
    writer.write(sll(0, ipv4("93.184.216.34", CLIENT_IP, 6, tcp(sb, cb, 80, 50500, 5000, seq + 1, 0x12))), clock.tick(0.01))
    writer.write(sll(4, ipv4(CLIENT_IP, "93.184.216.34", 6, tcp(cb, sb, 50500, 80, seq + 1, 5001, 0x10))), clock.tick(0.01))
    writer.write(sll(4, ipv4(CLIENT_IP, "93.184.216.34", 6, tcp(cb, sb, 50500, 80, seq + 1, 5001, 0x18, http_request("example.com")))), clock.tick(0.01))
    return {"packets": 4}


def scenario_raw_ip(writer, rng, clock):
    cb, sb = ip4(CLIENT_IP), ip4(DNS_SERVER)
    writer.write(ipv4(CLIENT_IP, DNS_SERVER, 17, udp(cb, sb, 50600, 53, dns_query(0x0101, "www.apple.com"))), clock.tick(0.01))
    c6, s6 = "2001:db8::10", "2001:4860:4860::8888"
    writer.write(ipv6(c6, s6, 17, udp(ip6(c6), ip6(s6), 50601, 53, dns_query(0x0102, "www.apple.com", 28))), clock.tick(0.01))
    return {"packets": 2}


# ----------------------------------------------------------------------------
# Benchmark capture
# ----------------------------------------------------------------------------

def generate_benchmark(path: str, packets: int, seed: int = SEED):
    rng = random.Random(seed)
    clock = Clock()
    w = PcapWriter(path)
    sites = TLS_SITES
    count = 0
    flows = 0
    while count < packets:
        ip, sni, alpn = sites[flows % len(sites)]
        client = f"192.168.{(flows // 250) % 200 + 1}.{flows % 250 + 1}"
        conv = TcpConversation(w, clock, rng, client, ip, 10000 + (flows % 50000), 443)
        before = w.count
        if flows % 7 == 0:
            conv.handshake()
            conv.data(True, http_request("example.com", f"/item/{flows}"))
            conv.data(False, http_response(body=b"x" * 1200))
            conv.close()
        else:
            tls_session(conv, rng, sni, alpn, app_bytes=1300, padding=rng.choice([0, 0, 0, 1200]))
            for _ in range(rng.randrange(0, 6)):
                conv.data(False, tls_app_data(rng, 1400), 0.0005)
        if flows % 3 == 0:
            sport = rng.randrange(49152, 65535)
            w.write(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(client, DNS_SERVER, 17, udp(ip4(client), ip4(DNS_SERVER), sport, 53, dns_query(flows & 0xFFFF, sni)))), clock.tick(0.001))
            w.write(ethernet(GATEWAY_MAC, CLIENT_MAC, 0x0800, ipv4(DNS_SERVER, client, 17, udp(ip4(DNS_SERVER), ip4(client), 53, sport, dns_response(flows & 0xFFFF, sni, [(1, ip4(ip))])))), clock.tick(0.001))
        count += w.count - before
        flows += 1
    w.close()
    return w.count


# ----------------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------------

def write_fixture(path: str, scenario, rng_seed: int, **writer_kwargs):
    rng = random.Random(rng_seed)
    clock = Clock()
    w = PcapWriter(path, **writer_kwargs)
    expectations = scenario(w, rng, clock) or {}
    w.close()
    return w.count, expectations


def generate_fixtures(out_dir: str, verbose: bool = True):
    os.makedirs(out_dir, exist_ok=True)
    manifest = {}

    def note(name, count, exp):
        manifest[name] = {"packets": count, **exp}
        if verbose:
            print(f"  {name:28s} {count:6d} packets  {exp}")

    count, exp = write_fixture(os.path.join(out_dir, "basic_dpi.pcap"), scenario_basic, SEED)
    note("basic_dpi.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "basic_dpi_be.pcap"), scenario_basic, SEED, big_endian=True)
    note("basic_dpi_be.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "basic_dpi_ns.pcap"), scenario_basic, SEED, nanos=True)
    note("basic_dpi_ns.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "sliced_96.pcap"), scenario_basic, SEED, snaplen=96)
    note("sliced_96.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "ipv6_mixed.pcap"), scenario_ipv6, SEED + 1)
    note("ipv6_mixed.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "fragments.pcap"), scenario_fragments, SEED + 2)
    note("fragments.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "tcp_anomalies.pcap"), scenario_tcp_anomalies, SEED + 3)
    note("tcp_anomalies.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "malformed.pcap"), scenario_malformed, SEED + 4)
    note("malformed.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "misc_protocols.pcap"), scenario_misc_protocols, SEED + 5)
    note("misc_protocols.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "vlan.pcap"), scenario_vlan, SEED + 6)
    note("vlan.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "linux_sll.pcap"), scenario_linux_sll, SEED + 7, linktype=LINKTYPE_LINUX_SLL)
    note("linux_sll.pcap", count, exp)
    count, exp = write_fixture(os.path.join(out_dir, "raw_ip.pcap"), scenario_raw_ip, SEED + 8, linktype=LINKTYPE_RAW)
    note("raw_ip.pcap", count, exp)

    # PCAPNG with two interfaces (us and ns resolution), a comment, an unknown block and a simple packet block
    rng = random.Random(SEED)
    clock = Clock()
    ng = PcapNgWriter(os.path.join(out_dir, "basic_dpi.pcapng"))
    i0 = ng.add_interface(LINKTYPE_ETHERNET, name=b"eth0")
    i1 = ng.add_interface(LINKTYPE_ETHERNET, name=b"wlan0", tsresol=9)

    class Alternating:
        def __init__(self):
            self.n = 0
            self.count = 0
        def write(self, data, ts, orig_len=None):
            ng.write(data, ts, iface=self.n % 2, orig_len=orig_len, comment=b"first packet" if self.n == 0 else None)
            self.n += 1
            self.count += 1
    alt = Alternating()
    exp = scenario_basic(alt, rng, clock)
    ng.write_unknown_block()
    ng.write_simple(ethernet(CLIENT_MAC, GATEWAY_MAC, 0x0800, ipv4(CLIENT_IP, "1.1.1.1", 1, icmp_echo(False, 1, 2))))
    ng.close()
    note("basic_dpi.pcapng", alt.count + 1, exp)

    ngbe = PcapNgWriter(os.path.join(out_dir, "basic_dpi_be.pcapng"), big_endian=True)
    ngbe.add_interface(LINKTYPE_ETHERNET)
    rng = random.Random(SEED)
    clock = Clock()
    class Single:
        count = 0
        def write(self, data, ts, orig_len=None):
            ngbe.write(data, ts, orig_len=orig_len)
            self.count += 1
    s = Single()
    scenario_basic(s, rng, clock)
    ngbe.close()
    note("basic_dpi_be.pcapng", s.count, {})

    # Truncated, empty, garbage files
    basic = open(os.path.join(out_dir, "basic_dpi.pcap"), "rb").read()
    first_len = struct.unpack("<I", basic[24 + 8:24 + 12])[0]
    second_start = 24 + 16 + first_len
    with open(os.path.join(out_dir, "truncated.pcap"), "wb") as f:
        f.write(basic[: second_start + 16 + 30])  # cut inside the second packet's data
    note("truncated.pcap", 1, {"status": "truncated"})
    with open(os.path.join(out_dir, "truncated_header.pcap"), "wb") as f:
        f.write(basic[: second_start + 7])  # cut inside the second packet header
    note("truncated_header.pcap", 1, {"status": "truncated"})
    with open(os.path.join(out_dir, "empty.pcap"), "wb") as f:
        f.write(basic[:24])
    note("empty.pcap", 0, {})
    with open(os.path.join(out_dir, "zero_bytes.pcap"), "wb") as f:
        pass
    note("zero_bytes.pcap", 0, {"status": "invalid"})
    with open(os.path.join(out_dir, "garbage.pcap"), "wb") as f:
        f.write(random.Random(7).randbytes(4096))
    note("garbage.pcap", 0, {"status": "invalid"})
    with open(os.path.join(out_dir, "corrupt_length.pcap"), "wb") as f:
        f.write(basic[:second_start])
        f.write(struct.pack("<IIII", 1700000000, 0, 0x7FFFFFFF, 0x7FFFFFFF) + b"\0" * 64)  # absurd incl_len
    note("corrupt_length.pcap", 1, {"status": "corrupt"})
    with open(os.path.join(out_dir, "pcapng_truncated.pcapng"), "wb") as f:
        data = open(os.path.join(out_dir, "basic_dpi.pcapng"), "rb").read()
        f.write(data[: len(data) // 2])
    note("pcapng_truncated.pcapng", 0, {"status": "truncated"})

    import json
    with open(os.path.join(out_dir, "manifest.json"), "w") as f:
        json.dump({"seed": SEED, "fixtures": manifest, "malformed_cases": MALFORMED_CASES}, f, indent=2)
    return manifest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("output_dir", nargs="?", default="tests/fixtures")
    ap.add_argument("--samples", metavar="DIR", help="also write curated demo captures to DIR")
    ap.add_argument("--bench", metavar="FILE", help="write a large benchmark capture")
    ap.add_argument("--packets", type=int, default=1_000_000, help="approximate packet count for --bench")
    ap.add_argument("--quiet", action="store_true")
    args = ap.parse_args(argv)
    if args.bench:
        n = generate_benchmark(args.bench, args.packets)
        print(f"benchmark capture: {args.bench} ({n} packets)")
        return 0
    if not args.quiet:
        print(f"Generating fixtures in {args.output_dir} (seed {SEED})")
    generate_fixtures(args.output_dir, verbose=not args.quiet)
    if args.samples:
        os.makedirs(args.samples, exist_ok=True)
        for name in ("basic_dpi.pcap", "basic_dpi.pcapng", "ipv6_mixed.pcap", "tcp_anomalies.pcap", "misc_protocols.pcap", "malformed.pcap"):
            src = os.path.join(args.output_dir, name)
            dst = os.path.join(args.samples, name)
            with open(src, "rb") as fi, open(dst, "wb") as fo:
                fo.write(fi.read())
        if not args.quiet:
            print(f"Sample captures copied to {args.samples}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
