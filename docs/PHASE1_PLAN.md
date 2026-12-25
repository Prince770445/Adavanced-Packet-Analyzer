# Phase 1 — Proposed Architecture, Technology Choices and Roadmap

Companion to `AUDIT_REPORT.md`. Nothing below has been implemented yet; this is the plan
submitted for approval.

---

## 1. Technology choices

| Area | Choice | Why | Alternatives considered |
|---|---|---|---|
| Language | **C++20** | GCC 15.2 (present), MSVC 2022 and Clang ≥ 16 all support it; `std::span`, `std::string_view`, concepts, designated initialisers remove a lot of boilerplate and unsafe pointer code | C++17 (fallback if a target compiler lacks C++20 — the code will avoid C++20-only library features that MSVC/GCC implement differently, e.g. `std::format`) |
| Build | **CMake ≥ 3.21 + Ninja**, `CMakePresets.json` with `mingw-debug/release`, `msvc-debug/release`, `linux-*`, `macos-*` | Required by the brief; one process for all compilers | — |
| Toolchain on this PC | MSYS2 MinGW-w64 GCC 15.2 (already installed) | Already there; the final Windows executable is built with it. Runtime DLLs will be copied next to the exe (or linked statically with `-static-libstdc++ -static-libgcc`) so the exe runs on other PCs. | MSVC (not installed; 7 GB) |
| GUI | **Qt 6 (Widgets + Charts)**, dynamic linking under **LGPL v3** | Mature model/view (`QTableView` + custom model handles millions of packets without copying), `QtCharts` for all analytics charts, native look on Windows/Linux/macOS, dark/light themes via palettes/QSS, excellent threading support (queued signals), huge documentation base — appropriate for an academic viva. LGPL dynamic linking imposes no obligation on the project's own source. | Dear ImGui (MIT; very fast, but immediate-mode, no native widgets/accessibility, charts need ImPlot, looks like a game tool); wxWidgets (LGPL-like, weaker charting); FLTK (dated look); Electron/web (not C++, heavy) |
| Live capture | **libpcap API loaded at run time** (`LoadLibrary("wpcap.dll")` on Windows / `dlopen("libpcap.so.1")` on Linux / `libpcap.dylib` on macOS) | No compile-time dependency on the Npcap SDK; offline analysis works on machines without Npcap; if Npcap is present the same binary enables live capture. Only the public libpcap function signatures (BSD-licensed API) are declared in our header. | Linking against the Npcap SDK (would make the exe fail to start without Npcap) |
| JSON (rules, config, signatures, reports) | **nlohmann/json** single header, MIT | De-facto standard, robust parser with clear error messages for invalid config files (security requirement) | hand-written parser (risk of bugs in untrusted-input handling) |
| Unit tests | **doctest** single header, MIT, driven by **CTest** | Tiny, fast to compile, no install; integrates with `ctest` | Catch2 (bigger), GoogleTest (needs build) |
| Fuzzing | libFuzzer-compatible harnesses (`LLVMFuzzerTestOneInput`) + a built-in deterministic mutation driver so fuzzing also runs with GCC/MinGW | Clang/libFuzzer is not available here; the harnesses still work with Clang on Linux | — |
| Memory-safety checks | GCC `-fsanitize=address,undefined` on Linux (if available); on MinGW (no ASan support) use `_GLIBCXX_ASSERTIONS`/`_GLIBCXX_DEBUG` bounds-checked containers, `-fstack-protector-strong`, and the bounds-checked `ByteReader` abstraction used by every parser | Honest limitation: full ASan runs need MSVC (`/fsanitize=address`) or Clang; documented in TESTING.md |
| Test-capture generator | Python 3.13 standard library only, seeded PRNG, correct IP/TCP/UDP checksums | Deterministic fixtures; no scapy dependency | scapy (not installed) |
| Validation against Wireshark | Independent Python PCAP/PCAPNG reader in `scripts/`; `tshark` cross-check used automatically **if** it is found on PATH | TShark is not installed here | — |
| GPU | Not used | No benchmark justification for per-packet parsing workloads | — |

Nothing is uploaded anywhere; no telemetry, accounts or network access in the application.

---

## 2. Project layout

```
C:\Users\<user>\Dpi engine\Advanced-Packet-Analyzer\
├── CMakeLists.txt, CMakePresets.json, LICENSE, README.md
├── include/apa/                 public headers, one sub-folder per module
│   ├── core/        ByteReader (bounds-checked), IpAddress (v4/v6), Timestamp, Logger, Error/Result, Config
│   ├── capture/     PcapReader, PcapNgReader, CaptureReader (auto-detect), PcapWriter, LiveCapture, PcapLibrary (dynamic loader), InterfaceInfo
│   ├── parsers/     link (Ethernet, 802.1Q/QinQ, Linux SLL/SLL2, Null/Loopback, Raw IP), ARP,
│   │                IPv4 (+ options, fragment reassembly), IPv6 (+ extension headers), ICMP, ICMPv6,
│   │                TCP, UDP, HTTP, TLS (ClientHello/ServerHello, SNI, ALPN, versions, ciphers), DNS (query+response, compression),
│   │                DHCP, FTP, SSH, SMTP, POP3, IMAP, QUIC (long-header metadata, version, CIDs), WebSocket (upgrade + frames)
│   ├── flows/       FlowKey (bidirectional-normalised), FlowTable (bounded, LRU, time-based expiry), TcpState machine,
│   │                retransmission / out-of-order detection, TcpReassembler (per-direction bounded)
│   ├── dpi/         SignatureDatabase (JSON), DomainMatcher (label-boundary suffix trie), Classifier (evidence → app + confidence)
│   ├── filtering/   Rule, RuleSet (JSON), RuleEngine (priority, allow/deny, explain), FilterStats
│   ├── analytics/   StatisticsAggregator (protocol/app/endpoint/size/time-series), Throughput
│   ├── threading/   BoundedQueue (close()-aware), WorkerPool, Pipeline, Sequencer (ordered output)
│   ├── reporting/   CsvReport, JsonReport, HtmlReport, ReportModel
│   └── engine/      AnalysisSession (facade used by CLI and GUI), PacketRecord index, events
├── src/<same sub-folders>       implementations
├── apps/cli/                    packet_analyzer (CLI)
├── gui/                         packet_analyzer_gui (Qt 6)
├── config/                      app_signatures.json, default_rules.json, settings.json (defaults)
├── tests/{unit,integration,regression,fuzz,fixtures}
├── benchmarks/
├── scripts/                     generate_test_pcap.py, verify_pcap.py, bench.py, build helpers
├── docs/                        the documentation set required by §16 of the brief
├── samples/                     sample captures (generated, deterministic)
└── third_party/                 nlohmann/json.hpp, doctest.h (+ their LICENSE files)
```

Targets: `apa_core` (static library), `packet_analyzer` (CLI), `packet_analyzer_gui` (Qt, optional via `-DAPA_BUILD_GUI=ON`, auto-OFF if Qt not found), `apa_tests`, `apa_fuzz_*`, `apa_bench`.

---

## 3. Core design decisions (each maps to audit defects)

| Decision | Fixes |
|---|---|
| Every parser reads through `ByteReader` (explicit big-endian accessors, no `reinterpret_cast`, every read bounds-checked, returns `std::optional`/error) | 10, 12, 33, 36 |
| Packet data is owned once (one `std::vector<uint8_t>` per packet, moved along the pipeline); parsers produce *offsets* (`PacketLayers`), never copies | 26 |
| Capture reader auto-detects PCAP (both magics, µs and ns) and PCAPNG (SHB/IDB/EPB/SPB, per-interface tsresol, multiple interfaces, endianness per section); truncation/corruption reported as a distinct status with the byte offset | 5, 6, 7, 39 |
| Writer preserves original timestamps, `orig_len`, link type; writes host-order classic PCAP (ns if input was ns); never overwrites without the caller's confirmation flag | 6, 7 |
| Link-type dispatch (Ethernet, VLAN, SLL, Null, Raw IP); unknown link types and unparsed packets are still counted, indexed and **retained in filtered output** | 8, 9 |
| `FlowKey` normalises direction (lower endpoint first) so both directions map to one flow and one worker; direction stored per packet | 17, 18, 19 |
| Flow times derive from packet timestamps; expiry uses capture time; table bounded with O(1) LRU eviction | 20, 21, 35 |
| Pipeline: reader → `BoundedQueue` → N workers (flow-hash partition) → `Sequencer` (re-orders by packet number) → single writer/aggregator. Queues have `close()`; shutdown = close + drain + join, no sleeps. Output is byte-identical for any thread count (regression test enforces 1 vs N equality) | 22, 23, 24, 25, 27 |
| Signatures in `config/app_signatures.json` (app → domains, ALPN hints, ports, protocol signatures); matching on DNS-label boundaries (`x.com` matches `x.com`/`api.x.com`, never `netflix.com`) | 13, 14 |
| Classification result = `{app, confidence: Confirmed | Inferred | Unknown, evidence: SNI/Host/ALPN/DNS-correlation/Port/Signature}`; encrypted payload is never shown as decrypted; ECH/DoH/QUIC limits documented | 15 |
| Rules in JSON with explicit priority, `allow`/`deny`, match fields (src/dst IP, CIDR v4/v6, ports/ranges, protocol, app, domain, size, duration, direction, time range); engine reports per-rule hits, bytes, and an explanation string per matched packet/flow | 28–32 |
| All untrusted strings sanitised for display (printable ASCII/UTF-8 only, escapes stripped); console output ASCII-only | 16, 34 |
| CLI keeps the legacy form `input.pcap output.pcap --block-app X --block-ip Y --block-domain Z --lbs n --fps n` (threads = lbs×fps) plus new sub-commands; all numeric options validated | 27 |
| Seeded generator with valid checksums and documented malformed cases; regression goldens committed | 37, 38 |

---

## 4. Threading model (detail)

```
                 ┌──────────┐    bounded     ┌──────────┐
 file/live ────► │  Reader  │ ─────────────► │ Worker 0 │ ─┐
                 │ (1 thr)  │  partition by  ├──────────┤  │   ordered by     ┌───────────┐   ┌──────────┐
                 │ assigns  │  flow hash     │ Worker 1 │ ─┼──► Sequencer ──► │ Aggregator│──►│  Writer  │
                 │ seq no.  │                ├──────────┤  │   (seq no.)      │ (stats)   │   │ (pcap)   │
                 └──────────┘                │ Worker n │ ─┘                  └───────────┘   └──────────┘
                                             └──────────┘
 Worker: parse layers → flow lookup (own shard, no locks) → TCP state/reassembly → DPI → classify → rule match
```
* Each worker owns its shard of the flow table (no shared mutable state); statistics are merged at the end or on a timer through snapshot messages.
* Back-pressure: bounded queues block the reader; memory is bounded by `queue_capacity × max_packet_size` + flow-table limits.
* `threads = 1` runs the exact same code path in-line (used for the 1-vs-N equivalence test).

---

## 5. GUI (Qt 6) structure

`MainWindow` with a left navigation rail → stacked pages: Dashboard, Packet Explorer, Packet Inspector (docked under the explorer), Application Monitor, Flow Explorer, Analytics, Rule Manager, Settings. The `AnalysisSession` runs in a `QThread`; the UI receives throttled progress snapshots (≤ 10 Hz) and a final immutable result; the packet table is a `QAbstractTableModel` over the session's packet index (no copy of packet data per row). Charts (`QtCharts`): traffic over time, protocol pie, application bar, top sources/destinations, bandwidth, size histogram, filtered-vs-retained. Themes: light/dark palettes + style sheet, persisted in `settings.json`. Export dialogs always use "Save As" with overwrite confirmation and a privacy notice.

---

## 6. Roadmap

| Phase | Deliverables | Exit criteria |
|---|---|---|
| 1 Audit & plan (done) | `docs/AUDIT_REPORT.md`, this plan, backup | approvals below |
| 2 Core engine | core, capture (pcap/pcapng/writer), link/network/transport parsers, CLI `analyze`/`stats`, generator v2 with fixtures | unit tests for every parser incl. malformed cases; fixtures validated by independent Python reader |
| 3 DPI | TLS/HTTP/DNS/QUIC/… parsers, reassembly, flows, signature DB, classifier | classification tests (positive/negative/boundary), flow tests (bidirectional, retransmit, out-of-order) |
| 4 Filtering & threading | rule engine (JSON), pipeline, sequencer, PCAP export, legacy CLI compatibility, benchmarks | 1-thread vs N-thread byte-identical output; no packet loss; measured speed-up table |
| 5 GUI | all pages listed in §5, themes, settings | manual + automated smoke tests (QTest) of every page with the sample capture |
| 6 Testing & security | fuzz runs, malformed-file corpus, memory-safety build, performance tests | all tests executed and reported with real results |
| 7 Packaging & docs | Windows exe + runtime DLLs in `dist/`, full documentation set, viva guide, final report | clean-machine run instructions verified as far as possible here |

After each phase I will report: work completed, files, features, tests executed with actual results, known issues, remaining work, decisions needed.

---

## 7. Approvals required before Phase 2

1. **Install build tools and GUI library via MSYS2 (no administrator rights needed, ≈ 0.7 GB disk):**
   `pacman -S --needed mingw-w64-x86_64-cmake mingw-w64-x86_64-ninja mingw-w64-x86_64-qt6-base mingw-w64-x86_64-qt6-charts mingw-w64-x86_64-qt6-tools`
   (`qt6-tools` provides `windeployqt` for packaging). Disk currently free: 11.6 GB.
2. **Download two MIT-licensed single-header libraries** into `third_party/` with their licence files: `nlohmann/json.hpp` and `doctest.h` (no other third-party code).
3. **GUI framework: Qt 6** as recommended above (say so if you prefer another option).
4. **Rebuild location:** `C:\Users\<user>\Dpi engine\Advanced-Packet-Analyzer\`; original project untouched; backup already in `C:\Users\<user>\Dpi engine\_backup\`.
5. **C++20** as the language standard (C++17 fallback only if you need an older compiler).
6. **Live capture testing:** Npcap is not installed and its installer needs administrator rights, so I will not install it. Live capture will be implemented against the libpcap API and tested for the "library absent" path here; if you install Npcap yourself (with "WinPcap API-compatible mode" unchecked is fine) I can test real capture on your authorised interface.
7. Optional: install Wireshark/TShark yourself if you want the automated TShark cross-validation to run on this PC; otherwise validation uses the independent Python reader.
