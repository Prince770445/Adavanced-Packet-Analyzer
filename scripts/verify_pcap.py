#!/usr/bin/env python3
"""Independent PCAP/PCAPNG structural validator and packet lister.

Used by the test-suite to cross-check the C++ reader/writer with a second,
independent implementation (and by `tshark` when it is installed).

    python scripts/verify_pcap.py file.pcap            # summary
    python scripts/verify_pcap.py file.pcap --list     # one line per packet
    python scripts/verify_pcap.py a.pcap --compare b.pcap   # same packets (bytes + timestamps)?
"""
from __future__ import annotations

import json
import shutil
import struct
import subprocess
import sys


def _inspect_pcap(data: bytes) -> dict:
    magic_le = struct.unpack("<I", data[:4])[0]
    if magic_le in (0xA1B2C3D4, 0xA1B23C4D):
        end, nanos = "<", magic_le == 0xA1B23C4D
    else:
        magic_be = struct.unpack(">I", data[:4])[0]
        if magic_be not in (0xA1B2C3D4, 0xA1B23C4D):
            return {"format": "unknown", "status": "invalid", "reason": "bad magic"}
        end, nanos = ">", magic_be == 0xA1B23C4D
    if len(data) < 24:
        return {"format": "pcap", "status": "truncated", "reason": "short global header"}
    vmaj, vmin, _tz, _sig, snaplen, linktype = struct.unpack(end + "HHiIII", data[4:24])
    off = 24
    packets = []
    status = "ok"
    reason = ""
    while off < len(data):
        if off + 16 > len(data):
            status, reason = "truncated", f"record header at {off}"
            break
        sec, frac, incl, orig = struct.unpack(end + "IIII", data[off:off + 16])
        off += 16
        if incl > 262144:
            status, reason = "corrupt", f"incl_len {incl} at {off - 16}"
            break
        if off + incl > len(data):
            status, reason = "truncated", f"record data at {off}"
            break
        ts = sec + frac / (1e9 if nanos else 1e6)
        packets.append((ts, orig, data[off:off + incl]))
        off += incl
    return {"format": "pcap", "status": status, "reason": reason, "version": f"{vmaj}.{vmin}", "snaplen": snaplen,
            "linktype": linktype & 0x0FFFFFFF, "nanos": nanos, "big_endian": end == ">", "packets": packets}


def _inspect_pcapng(data: bytes) -> dict:
    off = 0
    end = "<"
    interfaces = []
    packets = []
    status, reason = "ok", ""
    while off < len(data):
        if off + 8 > len(data):
            status, reason = "truncated", f"block header at {off}"
            break
        btype_le = struct.unpack("<I", data[off:off + 4])[0]
        if btype_le == 0x0A0D0D0A:
            bom = data[off + 8:off + 12]
            if struct.unpack("<I", bom)[0] == 0x1A2B3C4D:
                end = "<"
            elif struct.unpack(">I", bom)[0] == 0x1A2B3C4D:
                end = ">"
            else:
                return {"format": "pcapng", "status": "invalid", "reason": "bad byte-order magic"}
            interfaces = []
        btype, total = struct.unpack(end + "II", data[off:off + 8])
        if total < 12 or total % 4:
            status, reason = "corrupt", f"block length {total} at {off}"
            break
        if off + total > len(data):
            status, reason = "truncated", f"block at {off}"
            break
        if struct.unpack(end + "I", data[off + total - 4:off + total])[0] != total:
            status, reason = "corrupt", f"trailer mismatch at {off}"
            break
        body = data[off + 8:off + total - 4]
        if btype == 1:
            linktype, _res, snaplen = struct.unpack(end + "HHI", body[:8])
            tsres = 6
            p = 8
            while p + 4 <= len(body):
                code, ln = struct.unpack(end + "HH", body[p:p + 4])
                p += 4
                if code == 0:
                    break
                if code == 9 and ln >= 1:
                    tsres = body[p]
                p += (ln + 3) & ~3
            interfaces.append((linktype, snaplen, tsres))
        elif btype == 6:
            iface, hi, lo, cap, orig = struct.unpack(end + "IIIII", body[:20])
            if iface >= len(interfaces) or cap > 262144 or 20 + cap > len(body):
                status, reason = "corrupt", f"bad EPB at {off}"
                break
            tsres = interfaces[iface][2]
            units = 10 ** tsres if tsres < 128 else 2 ** (tsres & 0x7F)
            ts = ((hi << 32) | lo) / units
            packets.append((ts, orig, body[20:20 + cap]))
        elif btype == 3:
            (orig,) = struct.unpack(end + "I", body[:4])
            snaplen = interfaces[0][1] if interfaces else 262144
            cap = min(orig, snaplen, len(body) - 4)
            packets.append((0.0, orig, body[4:4 + cap]))
        off += total
    return {"format": "pcapng", "status": status, "reason": reason, "interfaces": interfaces, "packets": packets}


def inspect(path: str) -> dict:
    try:
        data = open(path, "rb").read()
    except OSError as e:
        return {"format": "unknown", "status": "invalid", "reason": str(e)}
    if len(data) == 0:
        return {"format": "unknown", "status": "invalid", "reason": "empty file"}
    if len(data) >= 4 and struct.unpack("<I", data[:4])[0] == 0x0A0D0D0A:
        return _inspect_pcapng(data)
    if len(data) < 24:
        return {"format": "unknown", "status": "invalid", "reason": "too short"}
    return _inspect_pcap(data)


def describe(pkt: bytes) -> str:
    if len(pkt) < 14:
        return "short frame"
    et = struct.unpack("!H", pkt[12:14])[0]
    off = 14
    while et in (0x8100, 0x88A8) and len(pkt) >= off + 4:
        et = struct.unpack("!H", pkt[off + 2:off + 4])[0]
        off += 4
    if et == 0x0800 and len(pkt) >= off + 20:
        ihl = (pkt[off] & 0x0F) * 4
        proto = pkt[off + 9]
        src = ".".join(map(str, pkt[off + 12:off + 16]))
        dst = ".".join(map(str, pkt[off + 16:off + 20]))
        t = off + ihl
        if proto in (6, 17) and len(pkt) >= t + 4:
            sp, dp = struct.unpack("!HH", pkt[t:t + 4])
            return f"{'TCP' if proto == 6 else 'UDP'} {src}:{sp} -> {dst}:{dp}"
        return f"IPv4 proto {proto} {src} -> {dst}"
    if et == 0x86DD:
        return "IPv6"
    if et == 0x0806:
        return "ARP"
    return f"ethertype 0x{et:04x}"


def tshark_count(path: str):
    exe = shutil.which("tshark")
    if not exe:
        return None
    try:
        out = subprocess.run([exe, "-r", path, "-T", "fields", "-e", "frame.number"], capture_output=True, text=True, timeout=120)
        if out.returncode != 0:
            return None
        return len([l for l in out.stdout.splitlines() if l.strip()])
    except Exception:
        return None


def main(argv=None):
    argv = sys.argv[1:] if argv is None else argv
    if not argv:
        print(__doc__)
        return 2
    path = argv[0]
    info = inspect(path)
    if "--compare" in argv:
        other = inspect(argv[argv.index("--compare") + 1])
        a = [(round(p[0], 6), p[1], p[2]) for p in info.get("packets", [])]
        b = [(round(p[0], 6), p[1], p[2]) for p in other.get("packets", [])]
        same = a == b
        print("IDENTICAL" if same else f"DIFFERENT ({len(a)} vs {len(b)} packets)")
        return 0 if same else 1
    pkts = info.get("packets", [])
    summary = {k: v for k, v in info.items() if k != "packets"}
    summary["packet_count"] = len(pkts)
    if pkts and any(p[0] for p in pkts):
        ts = [p[0] for p in pkts if p[0]]
        summary["timestamps_monotonic"] = ts == sorted(ts)
    ts_count = tshark_count(path)
    if ts_count is not None:
        summary["tshark_packet_count"] = ts_count
    print(json.dumps(summary, indent=2))
    if "--list" in argv:
        for i, (ts, orig, data) in enumerate(pkts, 1):
            print(f"{i:6d} {ts:17.6f} {len(data):5d}/{orig:<5d} {describe(data)}")
    return 0 if info["status"] == "ok" else 1


if __name__ == "__main__":
    sys.exit(main())
