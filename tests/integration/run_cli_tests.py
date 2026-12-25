#!/usr/bin/env python3
"""End-to-end tests of the packet_analyzer command-line interface.

    run_cli_tests.py <packet_analyzer.exe> <fixture_dir> <output_dir>

Every test actually executes the binary; outputs are validated with the
independent reader in scripts/verify_pcap.py.
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "..", "..", "scripts"))
import verify_pcap  # noqa: E402

EXE, FIX, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
os.makedirs(OUT, exist_ok=True)
failures = []
passed = 0


def run(*args, timeout=300):
    return subprocess.run([EXE, *args], capture_output=True, text=True, timeout=timeout)


def check(name, cond, detail=""):
    global passed
    if cond:
        passed += 1
        print(f"  ok   {name}")
    else:
        failures.append(name)
        print(f"  FAIL {name} {detail}")


def fx(name):
    return os.path.join(FIX, name)


def out(name):
    p = os.path.join(OUT, name)
    if os.path.exists(p):
        os.remove(p)
    return p


print("CLI integration tests")

r = run("version")
check("version exits 0", r.returncode == 0 and "Advanced Packet Analyzer" in r.stdout, r.stdout)
r = run("help")
check("help exits 0", r.returncode == 0 and "Usage" in r.stdout)
r = run("--bogus-option")
check("unknown option -> exit 2", r.returncode == 2)
r = run("analyze", fx("does-not-exist.pcap"))
check("missing file -> exit 3", r.returncode == 3, r.stderr)
r = run("analyze", fx("garbage.pcap"))
check("garbage file -> exit 3", r.returncode == 3, r.stderr)
r = run("analyze", fx("zero_bytes.pcap"))
check("empty file -> exit 3", r.returncode == 3, r.stderr)
r = run("analyze", fx("empty.pcap"), "-q")
check("header-only pcap -> exit 0", r.returncode == 0, r.stderr)
r = run("analyze", fx("basic_dpi.pcap"), "--threads", "0")
check("--threads 0 rejected", r.returncode == 2)

r = run("analyze", fx("basic_dpi.pcap"), "-t", "2")
check("analyze basic_dpi", r.returncode == 0 and "Packets:          311" in r.stdout and "YouTube" in r.stdout, r.stderr[-300:])
check("analyze reports two confidences", "Confirmed/Inferred" in r.stdout)

r = run("stats", fx("basic_dpi.pcap"), "-q")
check("stats prints protocol table", r.returncode == 0 and "Transport layer" in r.stdout)
r = run("apps", fx("basic_dpi.pcap"), "-q")
check("apps prints applications", r.returncode == 0 and "Netflix" in r.stdout and "Microsoft" in r.stdout)
r = run("flows", fx("basic_dpi.pcap"), "--count", "0", "-q")
check("flows lists 35 flows", r.returncode == 0 and "Flows (35)" in r.stdout)
r = run("packets", fx("basic_dpi.pcap"), "--count", "5", "-q")
check("packets lists first rows", r.returncode == 0 and "Packets (311)" in r.stdout and "Standard query" in r.stdout)

# Filtering (new syntax) with rules file
rules = os.path.join(OUT, "rules.json")
with open(rules, "w") as f:
    json.dump({"default_action": "allow", "rules": [
        {"id": "block-youtube", "name": "Block YouTube", "action": "deny", "priority": 100, "match": {"application": ["YouTube"]}},
        {"id": "block-host", "action": "deny", "match": {"src_ip": ["192.168.1.50"]}},
        {"id": "keep-dns", "action": "allow", "priority": 200, "match": {"protocol": ["DNS"]}},
    ]}, f)
r = run("rules", "check", rules)
check("rules check valid file", r.returncode == 0 and "OK: 3 rules" in r.stdout, r.stdout + r.stderr)
bad_rules = os.path.join(OUT, "bad_rules.json")
open(bad_rules, "w").write('{"rules": [{"action": "deny", "match": {"src_ip": "999.0.0.1"}}]}')
r = run("rules", "check", bad_rules)
check("rules check invalid file -> exit 5", r.returncode == 5 and "INVALID" in r.stderr)

o1 = out("filtered_t1.pcap")
r1 = run("filter", fx("basic_dpi.pcap"), o1, "--rules", rules, "--threads", "1", "-q")
o4 = out("filtered_t4.pcap")
r4 = run("filter", fx("basic_dpi.pcap"), o4, "--rules", rules, "--threads", "4", "-q")
check("filter runs (1 and 4 threads)", r1.returncode == 0 and r4.returncode == 0, r1.stderr + r4.stderr)
check("filtered outputs byte-identical", open(o1, "rb").read() == open(o4, "rb").read())
info = verify_pcap.inspect(o1)
src = verify_pcap.inspect(fx("basic_dpi.pcap"))
check("filtered output is a valid pcap", info["status"] == "ok")
# keep-dns has the highest priority so the YouTube DNS lookup is retained: 311 - 14 (TLS flow) - 5 (blocked host)
check("two-pass filter removed whole connections", len(info["packets"]) == 311 - 14 - 5, f"{len(info['packets'])}")
check("filtered packets preserve order and timestamps", [p[0] for p in info["packets"]] == sorted(p[0] for p in info["packets"]))
retained_bytes = {p[2] for p in info["packets"]}
check("filtered packets are a subset of the input", retained_bytes <= {p[2] for p in src["packets"]})
check("refuses to overwrite existing output", run("filter", fx("basic_dpi.pcap"), o1, "--rules", rules, "-q").returncode == 4)
check("--overwrite allows replacing", run("filter", fx("basic_dpi.pcap"), o1, "--rules", rules, "-q", "--overwrite").returncode == 0)
check("output equal to input path refused", run("filter", fx("basic_dpi.pcap"), fx("basic_dpi.pcap"), "--rules", rules, "-q").returncode == 4)
check("original fixture untouched", verify_pcap.inspect(fx("basic_dpi.pcap"))["packets"] == src["packets"])

# Legacy syntax
ol = out("legacy.pcap")
r = run(fx("basic_dpi.pcap"), ol, "--block-app", "YouTube", "--block-ip", "192.168.1.50", "--lbs", "2", "--fps", "2")
check("legacy syntax works", r.returncode == 0 and os.path.exists(ol), r.stderr[-300:])
li = verify_pcap.inspect(ol)
check("legacy block removed YouTube flow + DNS + blocked host", len(li["packets"]) == 311 - 14 - 2 - 5, str(len(li["packets"])))
r = run(fx("basic_dpi.pcap"), "3")
check("legacy packet printer form", r.returncode == 0 and "Packets (311)" in r.stdout)
r = run("filter", fx("basic_dpi.pcap"), out("x.pcap"), "--block-ip", "not-an-ip")
check("invalid --block-ip -> exit 5", r.returncode == 5)
r = run("filter", fx("basic_dpi.pcap"), out("y.pcap"), "--block-domain", "bad domain")
check("invalid --block-domain -> exit 5", r.returncode == 5)
od = out("domain.pcap")
r = run("filter", fx("basic_dpi.pcap"), od, "--block-domain", "*.tiktok.com", "-q")
di = verify_pcap.inspect(od)
check("domain rule removes the TikTok connection", r.returncode == 0 and len(di["packets"]) == 311 - 14, str(len(di["packets"])))
os_ = out("streaming.pcap")
r = run("filter", fx("basic_dpi.pcap"), os_, "--block-app", "YouTube", "--streaming", "-q")
si = verify_pcap.inspect(os_)
check("streaming mode keeps pre-classification packets", r.returncode == 0 and 311 - 14 - 2 < len(si["packets"]) < 311, str(len(si["packets"])))

# Reports
rj, rc, rh = out("report.json"), os.path.join(OUT, "report_csv"), out("report.html")
for n in ("_packets.csv", "_flows.csv", "_applications.csv", "_protocols.csv", "_endpoints.csv"):
    if os.path.exists(rc + n):
        os.remove(rc + n)
r = run("report", fx("basic_dpi.pcap"), "--json", rj, "--csv", rc, "--html", rh, "-q")
check("report command writes files", r.returncode == 0 and os.path.exists(rj) and os.path.exists(rh) and os.path.exists(rc + "_flows.csv"), r.stderr)
doc = json.load(open(rj))
check("json report has summary", doc["summary"]["packets"] == 311 and len(doc["flows"]) == 35)
check("json report lists limitations", "limitations" in doc and len(doc["limitations"]) >= 3)
html = open(rh, encoding="utf-8").read()
check("html report is self-contained", "<svg" in html and "<script" not in html and "Privacy notice" in html)
csv_flows = open(rc + "_flows.csv", encoding="utf-8").read().splitlines()
check("csv flows has header + 35 rows", len(csv_flows) == 36)
r = run("report", fx("basic_dpi.pcap"), "--json", rj, "-q")
check("report refuses to overwrite", r.returncode == 4)

# Every fixture must be processed without crashing
for name in sorted(os.listdir(FIX)):
    if not name.endswith((".pcap", ".pcapng")):
        continue
    r = run("analyze", fx(name), "-q", "--threads", "3")
    expected_fail = name in ("zero_bytes.pcap", "garbage.pcap")
    check(f"fixture {name} -> exit {'3' if expected_fail else '0'}", (r.returncode == 3) if expected_fail else (r.returncode == 0), r.stderr[-200:])

# Interfaces command must never crash even without Npcap
r = run("interfaces")
check("interfaces command returns 0 or 1", r.returncode in (0, 1))

print(f"\n{passed} passed, {len(failures)} failed")
if failures:
    print("FAILED:", ", ".join(failures))
sys.exit(1 if failures else 0)
