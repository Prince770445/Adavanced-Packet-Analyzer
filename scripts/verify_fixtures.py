#!/usr/bin/env python3
"""Regenerates the fixtures into a temporary directory and checks that every
file is byte-identical to the committed fixtures (determinism test), then
validates each PCAP/PCAPNG structurally with an independent parser."""
import hashlib
import os
import sys
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__))))
import generate_test_pcap as gen  # noqa: E402
import verify_pcap  # noqa: E402


def main():
    fixtures = sys.argv[1] if len(sys.argv) > 1 else "tests/fixtures"
    with tempfile.TemporaryDirectory() as tmp:
        gen.generate_fixtures(tmp, verbose=False)
        failures = 0
        for name in sorted(os.listdir(tmp)):
            a = os.path.join(tmp, name)
            b = os.path.join(fixtures, name)
            if not os.path.exists(b):
                print(f"MISSING  {name}")
                failures += 1
                continue
            ha = hashlib.sha256(open(a, "rb").read()).hexdigest()
            hb = hashlib.sha256(open(b, "rb").read()).hexdigest()
            if ha != hb:
                print(f"DIFFERS  {name}")
                failures += 1
    # Structural validation of every capture
    for name in sorted(os.listdir(fixtures)):
        if not name.endswith((".pcap", ".pcapng")):
            continue
        path = os.path.join(fixtures, name)
        result = verify_pcap.inspect(path)
        status = result["status"]
        expected_bad = any(k in name for k in ("truncated", "garbage", "zero_bytes", "corrupt"))
        if status != "ok" and not expected_bad:
            print(f"INVALID  {name}: {result}")
            failures += 1
        elif status == "ok" and expected_bad:
            print(f"UNEXPECTEDLY VALID {name}")
            failures += 1
    print("fixtures: deterministic and structurally valid" if failures == 0 else f"{failures} problems")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
