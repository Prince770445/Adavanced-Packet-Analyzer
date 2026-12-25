# Changelog

## 2.0.1 - consistency fix (2026-12-25)

### Fixed
* Filtering statistics no longer depend on whether an output file is written: `analyze`, the GUI dashboard/packet list and `filter`/export now all use the same pass strategy (two passes when rules depend on flow evidence), so "excluded" counts match the exported file exactly (previously 13 vs 16 packets for *block YouTube* on the sample). Covered by a new unit-test check.
* Text report: the rule table no longer overflows with long rule names; the filtering line shows the mode even when no file is written.
* Windows package: Qt network modules/plugins are no longer deployed (the application has no network code); the offscreen platform plugin is included so `packet_analyzer_gui --self-test` runs headless from the package.

## 2.0.0 - complete rebuild (2026-12-18)

Ground-up reimplementation of the original "Advanced Packet Analyzer (DPI Engine)" prototype (see `AUDIT_REPORT.md` for the problems found in it and `FINAL_REPORT.md` for the comparison).

### Added
* Modular C++20 library (`apa_core`) with capture, parsers, flows, DPI, filtering, analytics, threading, reporting and engine modules; CMake presets for MinGW, MSVC, Linux and macOS.
* PCAPNG reading, nanosecond PCAP, big-endian PCAP, Linux cooked / loopback / raw-IP link types, VLAN/QinQ, IPv6 with extension headers, ICMP/ICMPv6, ARP, SCTP ports, fragments.
* TLS parser with SNI, ALPN, versions, cipher suites, ECH detection and multi-record/multi-segment handshakes; HTTP, DNS (compression-safe, responses), DHCP, QUIC metadata, SSH, FTP/SMTP/POP3/IMAP, WebSocket, NTP, mDNS, SSDP, SNMP.
* Bidirectional flow tracking with TCP state machine, retransmission/out-of-order/keep-alive detection, bounded reassembly, capture-time expiry, upload/download accounting.
* Signature database in JSON with DNS-label-boundary matching, confidence levels and evidence; DNS correlation; curated list of 40 applications.
* JSON rule engine (allow/deny, priorities, IPv4/IPv6 CIDR, ports, protocols, applications, domains, sizes, durations, direction, time ranges) with validation, per-rule statistics and explanations; two-pass offline filtering removing complete connections.
* Deterministic batched multithreaded pipeline (identical results for any thread count, ordered output, no sleeps, bounded memory).
* Reports: console, JSON, CSV (5 tables), self-contained HTML with SVG charts.
* Qt 6 GUI: dashboard, packet explorer with search/sort/inspector (layers, hex, warnings, rule explanation), flow explorer, application monitor, analytics charts, rule manager with validating editor, settings, dark/light themes, live capture controls, exports with overwrite confirmation and privacy notices, `--self-test` mode.
* Command-line tool with sub-commands and the legacy syntax, exit codes, progress display, Ctrl+C cancellation.
* Live capture through the libpcap API loaded at run time (Npcap/libpcap), interface listing, BPF filters, duration/packet limits, pause/resume, saving to PCAP.
* Test system: deterministic fixture generator with valid checksums and 22 documented malformed cases, 49 doctest cases (10 020 assertions), CLI integration tests, regression goldens, fuzz harness (libFuzzer-compatible + built-in driver), GUI smoke test, independent Python PCAP validator, optional TShark cross-check.
* Benchmarks with measured results; Windows packaging script producing a self-contained folder/zip.
* Documentation set (17 documents: the 13 requested guides plus the audit report, the phase-1 plan, the academic demonstration/viva guide and the final report).

### Fixed (compared with the original prototype)
* Netflix and Microsoft traffic no longer classified as "Twitter/X" (substring matching replaced by label-boundary matching).
* Multithreaded output is in capture order and never loses packets (sleep-based termination replaced by closed queues and drain-then-join).
* Non-TCP/UDP packets (ARP, ICMP, IPv6 …) are no longer silently dropped from filtered output.
* Blocking an application removes the whole connection (and optionally its DNS lookups) instead of only the packets after the Client Hello.
* Big-endian captures no longer produce corrupt output; original packet lengths are preserved.
* Division by zero with `--lbs 0`, crashes on malformed rule files, out-of-bounds read in the QUIC extractor, unvalidated IP strings.

### Removed
* The three divergent engine implementations (`main_working.cpp`, `dpi_mt.cpp`, `dpi_engine.cpp` family), hard-coded signatures in `types.cpp`, INI-style rule files, console box-drawing output.

## 1.0 - original prototype (2026-02 / 2026-06)
* PCAP reading, Ethernet/IPv4/TCP/UDP parsing, TLS SNI extraction, substring-based application mapping, source-IP/app/domain blocking, 2 LB × 2 FP thread design, console report.
