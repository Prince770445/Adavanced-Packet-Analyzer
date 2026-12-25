# Advanced Packet Analyzer

Offline and live network packet analysis with deep packet inspection (DPI),
application classification, flow tracking, configurable filtering, reports and a
Qt 6 graphical interface. C++20, cross-platform (Windows first, Linux, macOS).

```
capture file / interface ──► parse ──► flows ──► DPI ──► rules ──► statistics ──► reports / filtered PCAP / GUI
```

## Features

| Area | What it does |
|---|---|
| Capture input | PCAP (both byte orders, µs and ns), PCAPNG (multiple interfaces and sections), truncation/corruption detection, large files processed incrementally; live capture through Npcap/libpcap loaded at run time (offline analysis never needs it) |
| Protocols | Ethernet, 802.1Q/QinQ, Linux cooked v1/v2, loopback, raw IP, ARP, IPv4 (+fragments), IPv6 (+extension headers), ICMP/ICMPv6, TCP (options, state machine, retransmissions, out-of-order, reassembly), UDP, SCTP, HTTP, TLS (SNI/ALPN/versions/ECH), DNS, DHCP, QUIC (header metadata), SSH, FTP, SMTP, POP3, IMAP, WebSocket, NTP, mDNS, SSDP, SNMP |
| DPI | Application classification from TLS SNI, HTTP Host, DNS names, ALPN, DNS correlation and (inferred only) ports; signatures in `config/app_signatures.json` with DNS-label-boundary matching; every result carries a **confidence** (confirmed / inferred / unknown) and the evidence that produced it |
| Flows | Bidirectional flow table keyed by normalised 5-tuple, upload/download accounting, TCP connection states, capture-time based expiry, bounded memory |
| Filtering | JSON rule engine (allow/deny, priorities, IP/CIDR v4+v6, ports, protocol, application, domain, size, duration, direction, time range) with per-rule statistics and match explanations; filtered output is written to a **new** PCAP, the original is never modified; two-pass mode removes complete connections |
| Performance | Batched worker pipeline with deterministic re-sequencing: identical results for any thread count; 1.7 M packets/s measured on a 1 M-packet capture (see `docs/BENCHMARKS.md`) |
| Reports | Console, JSON, CSV (packets, flows, applications, protocols, endpoints), self-contained HTML with charts |
| GUI | Dashboard, packet explorer with search/sort and a full packet inspector (layers, hex/ASCII, warnings), application monitor, flow explorer, analytics charts, rule manager, settings, dark/light themes, responsive during analysis |
| Safety | Every byte read through a bounds-checked view; malformed-input fixtures, fuzzing, bounds-checked container build; nothing is uploaded anywhere |

## Quick start (Windows package)

1. Unzip `AdvancedPacketAnalyzer-2.0.0-win64.zip` and double-click `packet_analyzer_gui.exe`, or
2. from a terminal:

```
packet_analyzer.exe analyze samples\basic_dpi.pcap
packet_analyzer.exe filter samples\basic_dpi.pcap out.pcap --rules config\example_rules.json
packet_analyzer.exe report samples\basic_dpi.pcap --html report.html --json report.json --csv report
packet_analyzer.exe samples\basic_dpi.pcap out.pcap --block-app YouTube --block-ip 192.168.1.50   (legacy syntax)
```

## Build from source

```
cmake --preset mingw-release      # Windows, MSYS2 UCRT64 (see docs/WINDOWS_SETUP.md)
cmake --build --preset mingw-release
ctest --preset mingw-release
```

Other presets: `msvc-release`, `linux-release`, `linux-debug-asan`, `macos-release`. Details in `docs/BUILD_GUIDE.md`.

## Repository layout

```
include/apa/   public headers (core, capture, parsers, flows, dpi, filtering, analytics, threading, reporting, engine)
src/           library implementation (apa_core)
apps/cli/      packet_analyzer command line
gui/           packet_analyzer_gui (Qt 6 Widgets + Charts)
config/        app_signatures.json, example_rules.json
tests/         unit (doctest), integration (CLI), regression (goldens), fuzz, fixtures (generated)
benchmarks/    apa_bench + measured results
scripts/       generate_test_pcap.py, verify_pcap.py, verify_fixtures.py, package_windows.py
samples/       demo captures
docs/          documentation set (architecture, build, user guide, protocol support, DPI, rules, security, testing, benchmarks, limitations, changelog, demo guide, final report)
third_party/   nlohmann/json (MIT), doctest (MIT)
```

## Documentation

`docs/ARCHITECTURE.md` · `docs/BUILD_GUIDE.md` · `docs/WINDOWS_SETUP.md` · `docs/USER_GUIDE.md` · `docs/PROTOCOL_SUPPORT.md` · `docs/DPI_ENGINE.md` · `docs/FILTERING_RULES.md` · `docs/SECURITY.md` · `docs/TESTING.md` · `docs/BENCHMARKS.md` · `docs/KNOWN_LIMITATIONS.md` · `docs/CHANGELOG.md` · `docs/DEMO_GUIDE.md` · `docs/FINAL_REPORT.md` · `docs/AUDIT_REPORT.md` (audit of the original) · `docs/PHASE1_PLAN.md`

## Third-party software

Qt 6 (LGPL v3, dynamically linked), nlohmann/json (MIT), doctest (MIT). Live capture uses the public libpcap API (Npcap on Windows) loaded at run time; Npcap is not bundled. See `third_party/` and `docs/SECURITY.md`.

## License

MIT - see `LICENSE`. Original project by Prince Goyal; rebuilt as version 2.0.
