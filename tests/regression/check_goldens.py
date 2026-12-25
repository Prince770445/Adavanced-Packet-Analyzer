#!/usr/bin/env python3
"""Regression test: compares key analysis results of every fixture against the
golden values stored in expected.json. Run with --update to regenerate the
goldens after an intentional behaviour change (review the diff!).

    check_goldens.py <packet_analyzer.exe> <fixture_dir> <expected.json> [--update]
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile

EXE, FIX, EXPECTED = sys.argv[1], sys.argv[2], sys.argv[3]
UPDATE = "--update" in sys.argv

KEYS = ["packets", "bytes", "flows", "unique_addresses", "retransmissions", "out_of_order", "fragments",
        "dns_queries", "dns_responses", "tls_client_hellos", "tls_encrypted_client_hello", "packets_with_warnings", "truncated_packets"]


def snapshot(name: str) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "r.json")
        r = subprocess.run([EXE, "report", os.path.join(FIX, name), "--json", out, "-q", "--threads", "2"], capture_output=True, text=True, timeout=300)
        if r.returncode != 0:
            return {"exit_code": r.returncode}
        doc = json.load(open(out, encoding="utf-8"))
    snap = {"exit_code": 0}
    snap.update({k: doc["summary"][k] for k in KEYS})
    snap["applications"] = {a["name"]: {"packets": a["packets"], "flows": a["flows"], "confirmed": a["confirmed_flows"], "inferred": a["inferred_flows"]} for a in doc["applications"]}
    snap["protocols"] = {k: v["packets"] for k, v in doc["protocols"]["application"].items()}
    snap["flows_detail"] = [[f["initiator"], f["initiator_port"], f["responder"], f["responder_port"], f["protocol"], f["classification"]["application"], f["classification"]["confidence"], f["tcp_state"], f["packets_forward"], f["packets_reverse"]] for f in doc["flows"]]
    snap["warnings"] = doc["parser_warnings"]
    return snap


names = sorted(n for n in os.listdir(FIX) if n.endswith((".pcap", ".pcapng")))
actual = {n: snapshot(n) for n in names}

if UPDATE or not os.path.exists(EXPECTED):
    with open(EXPECTED, "w", encoding="utf-8") as f:
        json.dump(actual, f, indent=1, sort_keys=True)
    print(f"goldens written for {len(actual)} fixtures -> {EXPECTED}")
    sys.exit(0)

expected = json.load(open(EXPECTED, encoding="utf-8"))
failures = 0
for name in names:
    if name not in expected:
        print(f"  NEW   {name} (no golden; run with --update)")
        failures += 1
        continue
    if expected[name] != actual[name]:
        failures += 1
        print(f"  DIFF  {name}")
        for key in actual[name]:
            if expected[name].get(key) != actual[name].get(key):
                print(f"        {key}: expected {json.dumps(expected[name].get(key))[:200]}")
                print(f"        {key}: actual   {json.dumps(actual[name].get(key))[:200]}")
    else:
        print(f"  ok    {name}")
for name in expected:
    if name not in actual:
        print(f"  GONE  {name}")
        failures += 1
print(f"regression: {len(names) - failures} of {len(names)} fixtures match the goldens")
sys.exit(1 if failures else 0)
