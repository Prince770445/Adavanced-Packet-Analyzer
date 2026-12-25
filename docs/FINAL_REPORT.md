# Final report - improvements over the original implementation

Project: Advanced Packet Analyzer, version 2.0.1 (complete rebuild; 2.0.0 + consistency fix, see CHANGELOG.md)
Original: `Adavanced-Packet-Analyzer` prototype (Prince Goyal, Feb-Jun 2026), audited
in `AUDIT_REPORT.md`; plan in `PHASE1_PLAN.md`.
Date: 2026-12-18. Development/test platform: Windows 11, MSYS2 UCRT64 GCC 16.2,
CMake 4.5, Ninja, Qt 6.12.1, Python 3.13.

Every test result and measurement quoted here was executed on that machine;
nothing is estimated. Items that could **not** be verified are listed in §9.

---

## 1. Summary

The original project was a learning prototype: one console program that read
classic PCAP, parsed Ethernet/IPv4/TCP/UDP, extracted the TLS SNI of
single-segment Client Hellos, mapped names to applications by substring and
wrote a filtered PCAP from a multithreaded pipeline that reordered and could
lose packets. Its CMake file built a different program from the one documented,
it had no tests, and its own test capture was mislabelled (Netflix and
Microsoft reported as "Twitter/X").

Version 2.0 is a new code base (≈18 500 lines including tests, scripts and
documentation, versus ≈5 300 lines of C++ in the original, about half of
which was never built) organised
as a library (`apa_core`) with ten modules, a command-line tool, a Qt 6
graphical application, an automated test system (6 CTest suites, 49 unit test
cases / 10 020 assertions, 57 CLI checks, 21 regression goldens, fuzzing, GUI
self-test), measured benchmarks and 16 documents. All 39 defects recorded in
the audit are resolved or explicitly documented as limitations (§3).

## 2. At a glance

| Aspect | Original (1.0) | Rebuild (2.0) |
|---|---|---|
| Build | CMake builds only the packet printer; DPI engine built by hand-typed `g++` lines; macOS binary shipped by mistake | One CMake project, presets for MinGW/MSVC/Linux/macOS, Debug/Release, `-Wall -Wextra -Werror` clean, `ctest` |
| Code structure | 5 `main()` functions, 3 divergent engines, 4 copies of `parseIP()` | Library + CLI + GUI; headers in `include/apa/<module>/`; no duplicated parsing code |
| Capture input | PCAP µs only, Ethernet only; byte-swapped files corrupt the output | PCAP (LE/BE, µs/ns), PCAPNG (multi-interface, multi-section), 7 link types, truncation/corruption detection, incremental reading, random access for the GUI |
| Protocols | Ethernet, IPv4, TCP, UDP; SNI, HTTP Host, DNS query name | + VLAN/QinQ, ARP, IPv6 + extension headers, ICMP/ICMPv6, fragments, SCTP ports, TCP options/states/anomalies/reassembly, TLS (SNI, ALPN, versions, ciphers, ECH), HTTP, DNS (responses, compression), DHCP, QUIC metadata, SSH, FTP, SMTP, POP3, IMAP, WebSocket, NTP, mDNS, SSDP, SNMP |
| Classification | Hard-coded enum + substring match; Netflix/Microsoft → "Twitter/X"; `googlevideo.com` → Google | JSON signature file (40 apps, 335 domains), DNS-label-boundary longest match, confidence (confirmed/inferred/unknown) with evidence, DNS correlation, port hints only as *inferred* |
| Flows | Directional 5-tuple (two flows per connection), wall-clock timestamps, O(n) eviction | Normalised bidirectional key, capture-time expiry, LRU-bounded table, upload/download, TCP state machine |
| Filtering | Source IP / app / domain (substring); non-TCP/UDP packets dropped from output; "block YouTube" removed 1 packet of 14 | JSON rules: allow/deny, priorities, IPv4/IPv6 CIDR, ports, protocol, application (+min confidence), domain pattern, size, duration, direction, time range; per-rule statistics and explanations; two-pass mode removes complete connections; everything not matched is kept |
| Multithreading | 2 LB + 4 FP + writer threads, sleep-based stop (packet loss), unordered output, data races | Reader → batched workers → ordered sink; bounded queues, explicit end-of-stream, results identical for any thread count, 1.90× speed-up at 4 workers |
| Reports | Console box-drawing | Console, JSON, CSV (5 tables), self-contained HTML; privacy notice on exports |
| GUI | None | Qt 6: dashboard, packet explorer + inspector, flows, applications, analytics (8 charts), rule manager, settings, themes, live capture controls |
| Live capture | None (a note "npcap") | Interface discovery, BPF filter, duration/count limits, pause/resume, save to PCAP, through Npcap/libpcap loaded at run time (untested on a real interface - §9) |
| Tests | `test.cpp` = hello world | 6 CTest suites, deterministic fixtures with valid checksums, 22 malformed cases, fuzz harness, GUI self-test |
| Security | OOB read in QUIC extractor, `std::stoi` crash on rule files, unbounded tables | Bounds-checked `ByteView` everywhere, validated configs, bounded memory, sanitised strings, fuzzing, no network access |
| Docs | 517-byte README + manual compile notes | 16 documents incl. architecture, protocol support, DPI, rules, security, testing, benchmarks, limitations, demo/viva guide |

## 3. Resolution of the audit defects

Numbers refer to `AUDIT_REPORT.md` §4. "Verified by" names the executed test.

### Build system / structure

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 1 | CMake built only the packet printer, no threads, no tests | Root `CMakeLists.txt` + `src/`, `apps/`, `gui/`, `tests/`, `benchmarks/` targets; `Threads::Threads` linked; `enable_testing()` with 6 suites; `CMakePresets.json` | `cmake --preset mingw-release && cmake --build` (0 warnings with `-Werror`), `ctest` 6/6 |
| 2 | Three divergent engines, duplicated helpers | Single library; one `IpAddress::parse`, one packet parser, one engine (`AnalysisSession`) used by CLI, GUI, tests and benchmarks | code structure; unit tests on the shared classes |
| 3 | Shipped exes needed MinGW DLLs that were not shipped; macOS binary | Static libstdc++/libgcc/winpthread for the CLI; `scripts/package_windows.py` resolves every DLL from the PE import tables and runs both executables with a minimal `PATH` before zipping | packaging smoke tests (CLI + GUI self-test with `PATH=System32` only) |
| 4 | Hard-coded Ethernet offset 14 | Link-layer dispatcher per `link_type` (Ethernet, 802.1Q/QinQ, Linux SLL v1/v2, Null/loopback, raw IP, 802.11 identified) | `vlan.pcap`, `linux_sll.pcap`, `raw_ip.pcap` fixtures in unit, CLI and golden tests |

### Capture reading / writing

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 5 | `incl_len > 65535` aborted legitimate captures; EOF vs truncation indistinguishable | Records up to 262 144 bytes (Wireshark's default snaplen; larger declared lengths are reported as corrupt instead of allocated), pcapng blocks up to 64 MiB; `ReadStatus` {Ok, EndOfStream, Truncated, Corrupt, IoError} reported in the summary | `truncated.pcap`, `truncated_header.pcap`, `corrupt_length.pcap`, `pcapng_truncated.pcapng` fixtures (unit + CLI + goldens) |
| 6 | Big-endian input produced corrupt output | Reader decodes per file byte order into a host-independent `RawPacket`; writer always writes a consistent header; `basic_dpi_be.pcap` analysed identically to the LE file | unit test "three encodings agree"; CLI test exports from the BE file verified by `verify_pcap.py` |
| 7 | `orig_len` overwritten with `incl_len` | `RawPacket::original_length` preserved and written back; sliced packets counted | writer round-trip unit test (`original_length == 9000`), `sliced_96.pcap` |
| 8 | Link-layer type ignored | see #4 | see #4 |
| 9 | All non-IPv4-TCP/UDP packets dropped from filtered output | The rule engine evaluates *every* packet; the default action applies to packets without a flow; ARP/ICMP/IPv6 appear in the export | CLI tests: `filter` output packet counts = input − excluded, verified as an exact ordered subset by `verify_pcap.py` |

### Parsing and classification

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 10 | Unaligned `reinterpret_cast` reads | `ByteView`/`ByteCursor` read fields byte-wise with bounds checks; no pointer casts in parsers | code review; fuzzing |
| 11 | IPv4 string round-trips per packet; byte order bugs | `IpAddress` stores raw bytes (v4/v6), compares/hashes bytes, formats on demand | unit tests for parse/format/compare/CIDR (v4 and v6) |
| 12 | Fragments parsed as if they carried a transport header | Fragment offset checked; non-first fragments carry no transport parse and are counted as fragments | `fragments.pcap`, `ipv6_mixed.pcap` (2 IPv6 fragments) |
| 13 | Substring classification (Netflix/Microsoft → Twitter/X, `googlevideo.com` → Google) | `SignatureDatabase::matchDomain`: DNS-label-boundary match, longest match wins, one owner per domain | unit tests (`x.com` vs `netflix.com`, `yt3.ggpht.com` → YouTube); `apps` output on the sample |
| 14 | Signatures hard-coded | `config/app_signatures.json` with validation; no built-in list | unit tests for loading/validation errors; CLI `--signatures` |
| 15 | No confidence distinction | `Classification{application, confidence, evidence}`; confirmed never downgraded; ports → inferred only | unit tests on `Classifier`; `Confirmed/Inferred` column in reports |
| 16 | SNI/Host not validated | `sanitize` functions: printable ASCII only, length limits, HTML escaping in reports | unit tests on sanitising; HTML report contains escaped names |

### Flow tracking

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 17 | Directional 5-tuple key | `FlowKey` normalised (lower endpoint first) - both directions in one flow; the YouTube flow has 8 forward + 6 reverse packets | unit test "key symmetry"; engine tests (14-packet YouTube flow) |
| 18 | Two directions on different threads | Flow state lives only in the ordered sink; workers are stateless | design (`pipeline.hpp`); determinism tests |
| 19 | `is_outbound` always true | Direction relative to the initiator (SYN sender / ephemeral port); upload = initiator→responder | unit tests on initiator detection; flow CSV `upload_bytes`/`download_bytes` |
| 20 | Wall-clock timestamps and expiry | All times are capture timestamps; expiry (TCP 300 s, handshake 60 s, UDP 120 s, closed 5 s) evaluated deterministically at lookup | unit test "expiry determinism" |
| 21 | O(n) eviction | LRU list + hash map, O(1) eviction, bounded size | unit test "LRU eviction" |

### Multithreading

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 22 | Sleep-based termination lost queued packets | Explicit end-of-stream: queues are *closed*, workers drain then exit, the sink joins; no sleeps anywhere in the pipeline | unit tests on `BoundedQueue` close/drain; packet counts equal for all thread counts |
| 23 | Output order not preserved (267 inversions) | Ordered sink consumes batched rounds in reading order | `verify_pcap.py` checks monotonic order of every export; byte-identical exports for 1 vs 4 threads |
| 24 | `push()` after shutdown silently dropped items | `BoundedQueue::push` returns `false` after close and the producer stops; nothing is dropped silently | unit test |
| 25 | Data races on statistics / connection tables | Workers share nothing mutable; statistics are aggregated by the sink; GUI snapshots (`statisticsSnapshot`, `activeFlowsSnapshot`, `packetsSnapshot`) copy under a mutex; cancellation is an atomic flag | design; identical results across 1/2/4/8 threads on fixtures and the 1 M-packet file |
| 26 | Useless LB hop and double copies | Reader → workers → sink; packets move by `std::move` of the batch, zero per-packet locking | benchmark: 1.68 M packets/s |
| 27 | `--lbs 0` division by zero, `--fps abc` exception | All numeric options parsed with range checks; legacy `--lbs/--fps` mapped to worker threads with validation | CLI tests (usage errors → exit 2) |

### Rules / configuration

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 28 | `parseIP("999.1.1.1")` accepted | Strict `IpAddress::parse` / `CidrRange::parse` (v4 + v6) | unit tests with invalid inputs |
| 29 | Source IP only | src/dst/any IP + CIDR, ports, protocol, application, domain, size, duration, direction, time range, priorities, allow/deny | unit tests on every condition; CLI tests |
| 30 | Domain substring / case-inconsistent wildcard | `domainRuleMatches`: label-boundary, case-insensitive, `*.` prefix | unit tests |
| 31 | `std::stoi` crash on rule file | JSON schema validation with precise messages (`rules check` command, GUI editor validation); invalid file → exit 5 | CLI tests with invalid rule files |
| 32 | Per-packet console logging, no statistics | Per-rule packets/bytes, retained/excluded totals, `[EXCLUDED by <rule>]` in packet lists, explanations in the GUI inspector | CLI/GUI tests; demo guide |

### Security

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 33 | OOB read in QUIC extractor | New QUIC header parser on `ByteCursor` (no decryption attempt) | unit tests; fuzzing |
| 34 | Unescaped strings in console/HTML | sanitising + escaping (see #16); ASCII-only console output | unit tests |
| 35 | Unbounded tables | Bounded flow table, reassembly buffers, packet index limit, DNS cache limit, queue capacities | unit tests on limits; peak RSS 85-107 MiB on 1 M packets |
| 36 | No fuzz/malformed testing | `apa_fuzz_parsers` (20 000 inputs per CTest run; 3 × 1 000 000 in the debug build), 22 malformed cases, bounds-checked debug build | executed, no crash |

### Test data

| # | Defect | Resolution | Verified by |
|---|---|---|---|
| 37 | Unseeded generator | Fixed seed, integer-nanosecond clock, SHA-256 compared on every `ctest` run | `fixtures_are_deterministic` |
| 38 | Zero checksums, no responses/IPv6/anomalies | Valid IPv4/TCP/UDP/ICMP checksums; DNS responses; IPv6; fragments; retransmission/out-of-order/keep-alive; truncated/corrupt/empty files; 22 malformed packets | `verify_fixtures.py`; analyzer checksum validation reports 0 errors on the sample |
| 39 | Structurally valid PCAPs (no defect) | kept; every exported file is re-validated | `verify_pcap.py` in CLI tests |

## 4. Architecture

```
                       ┌──────────── apa_core (static library) ────────────┐
capture file ─► capture ─► parsers ─► threading pipeline ─► flows ─► dpi ─► filtering ─► analytics ─► reporting
(PCAP/PCAPNG/   (readers,  (link/net/  (reader, batched      (table,  (signatures, (rules,       (statistics,  (text/JSON/
 live)           writer)    transport,  workers, ordered       tracker, classifier, engine,       timeline,     CSV/HTML)
                            app)        sink)                  reasm)   DNS cache)  explain)      endpoints)
                       └──────────────── engine::AnalysisSession (façade, progress, cancel) ─────────┘
                                      ▲                         ▲                       ▲
                                apps/cli                     gui (Qt 6)              tests / benchmarks
```

Details, data-flow diagrams and module responsibilities: `ARCHITECTURE.md`.
The GUI and CLI contain no analysis logic; both call `AnalysisSession` and
render its `AnalysisResult`.

## 5. Verification evidence (executed)

| Check | Result |
|---|---|
| Release build (`mingw-release`, GCC 16.2, `-Wall -Wextra -Wpedantic -Wconversion ... -Werror`) | clean |
| Debug build with `_GLIBCXX_ASSERTIONS` (bounds-checked containers) | clean; `ctest` 5/5 (unit, fixtures, CLI, goldens, fuzz smoke; the GUI is not built in that configuration) |
| `ctest` (release) | 6/6 suites: `gui_smoke`, `unit_tests` (49 cases, 10 020 assertions), `fixtures_are_deterministic`, `cli_integration` (57 checks), `regression_goldens` (21 fixtures), `fuzz_parsers_smoke` |
| Fuzzing (debug build) | 3 × 1 000 000 mutated inputs through all parsers, flow tracker and classifier: no crash, no assertion |
| Malformed inputs | 22 malformed packets, truncated/corrupt/garbage/empty files: warnings or clean error exits (exit code 3), never a crash |
| Thread-count equivalence | fixtures: 1/2/4/8 threads identical (unit test); 1 M-packet file: JSON reports for 1/4/8 workers byte-identical except timing fields; filtered PCAP for 1 vs 4 threads byte-identical |
| Exported files | every export re-opened by the analyzer and validated by the independent `verify_pcap.py` (structure, order, exact subset of the input) |
| GUI | `--self-test`: 7 pages rendered offscreen, packet selection, search, JSON/HTML/CSV/PCAP exports (14 checks); interactive use during development on the sample and the 1 M-packet file |
| Packaging | `package_windows.py`: CLI and GUI run with `PATH` restricted to `System32` (no MSYS2) |
| Wireshark/TShark cross-check | **not executed** (TShark not installed; the hook runs automatically when it is) |

## 6. Performance (measured, `BENCHMARKS.md`)

1 000 006 packets, 330 MiB, full analysis (parse + checksums + flows + DPI + statistics):

| Configuration | Time | Packets/s |
|---|---|---|
| Original `dpi_mt_engine.exe` (2 LB × 2 FP) pass-through | 4.47 s | 224 k (output unordered) |
| 2.0, 1 worker (single-threaded) | 1.131 s | 884 k |
| 2.0, 4 workers | 0.595 s | 1 680 k (1.90×) |
| 2.0 filter + export, two passes, 4 workers | 1.862 s | 537 k |

Peak memory 85-107 MiB regardless of thread count. Scaling beyond 4 workers is
limited by the serial reader and ordered sink (Amdahl); the default is 4.

## 7. Deliverables (brief §19)

| # | Deliverable | Location |
|---|---|---|
| 1 | Rebuilt source code | `include/`, `src/`, `apps/`, `gui/`, `config/`, `cmake/`, `CMakeLists.txt`, `CMakePresets.json` |
| 2 | Packet analysis engine | `src/capture`, `src/parsers`, `src/engine` |
| 3 | Graphical interface | `gui/` → `packet_analyzer_gui.exe` |
| 4 | Command-line interface | `apps/cli/main.cpp` → `packet_analyzer.exe` |
| 5 | DPI and classification | `src/dpi`, `src/parsers/app_parsers`, `config/app_signatures.json` |
| 6 | Flow management | `src/flows` |
| 7 | Configurable filtering | `src/filtering`, `config/example_rules.json`, `docs/FILTERING_RULES.md` |
| 8 | Multithreaded processing | `src/threading`, `src/engine/pipeline.hpp` |
| 9 | Automated test suite | `tests/` (unit, integration, regression, fuzz, fixtures), `ctest` |
| 10 | Benchmark results | `benchmarks/results/*.csv`, `docs/BENCHMARKS.md` |
| 11 | Windows executable | `dist/AdvancedPacketAnalyzer-2.0.1-win64/` (79 files, 95 MB: both executables, Qt 6 runtime, config, samples, docs, licences) and `dist/AdvancedPacketAnalyzer-2.0.1-win64.zip` (≈38 MB), produced by `scripts/package_windows.py`; both executables verified to start with `PATH` limited to `System32` |
| 12 | Sample PCAP files | `samples/` (6 files) + `tests/fixtures/` (21 files) |
| 13 | Technical documentation | `docs/` (13 requested documents + audit, plan, demo guide, this report) |
| 14 | Installation / execution guide | `docs/WINDOWS_SETUP.md`, `docs/BUILD_GUIDE.md`, `docs/USER_GUIDE.md`, `RUN_ME_FIRST.txt` in the package |
| 15 | Demonstration and viva guide | `docs/DEMO_GUIDE.md` |
| 16 | Final report | this document |

## 8. Process compliance with the working instructions

* The original project was never modified; a hash-verified backup (folder + zip)
  was made before any work; the rebuild lives in a separate directory.
* No software was installed without approval: MSYS2 packages (CMake, Ninja,
  Qt 6) were installed after explicit approval; Npcap, TShark and MSVC were
  **not** installed (administrator rights / not approved) and the limitations
  that follow are documented.
* No administrator commands, no system or firewall changes, no uploads: the
  application has no network code apart from the optional capture library.
* No code was copied from another project; third-party components are limited
  to Qt 6 (LGPL v3, dynamic), nlohmann/json (MIT) and doctest (MIT), with
  licences shipped in `third_party/` and the package.
* No placeholder functionality: every menu item, button and chart in the GUI is
  wired to the engine; features that are not implemented (e.g. fragment
  reassembly) are listed in `KNOWN_LIMITATIONS.md` rather than stubbed.
* No test is reported as passed without having been run; the one check that
  could not run (TShark) is marked as such.
* Existing files are never overwritten by the application without confirmation
  (`--overwrite` on the CLI, Save-As + confirmation in the GUI).
* Offline exclusion is clearly distinguished from live blocking; no firewall,
  injection or interception code exists.

## 9. Open items and unverified areas

1. **Live capture on a real interface** - implemented against the libpcap API
   (`LiveCapture`, `PcapLibrary`), tested only for interface listing without
   Npcap ("library not available" path) and by code review. Needs Npcap
   installed (administrator) to test; the design loads `wpcap.dll` at run time,
   so offline features are unaffected.
2. **TShark cross-validation** - hook implemented in `verify_pcap.py`
   / `verify_fixtures.py`, not executed.
3. **Other toolchains** - MSVC, Linux (GCC/Clang + ASan/UBSan) and macOS
   presets exist; only the MSYS2 UCRT64 GCC configuration was built and tested.
4. **Documented functional limitations** - no IP fragment reassembly, no QUIC
   SNI (encrypted Initial), 802.11 not decoded, PCAP-only export, GUI English
   only (`KNOWN_LIMITATIONS.md`).
5. **Nice-to-have** - live dashboard during capture (currently counters only;
   analysis after stop), HTTP/2 frame decoding, PCAPNG export.

## 10. Third-party software and attribution

| Component | Use | Licence |
|---|---|---|
| Qt 6.12 (Widgets, Charts) | GUI | LGPL v3 (dynamically linked, DLLs replaceable) |
| nlohmann/json 3.x | JSON configuration and reports | MIT (`third_party/nlohmann/LICENSE.MIT`) |
| doctest 2.4 | unit tests | MIT (`third_party/doctest/LICENSE.txt`) |
| Npcap / libpcap API | optional live capture, loaded at run time | not bundled; users install Npcap under its own licence |
| MinGW-w64 / UCRT runtime | compiler runtime | GPL with runtime exception / MIT |

The original project's CLI syntax (`in.pcap out.pcap --block-app ... --block-ip
... --lbs N --fps N`) and its test scenario (the set of services in the sample
capture, the blocked host 192.168.1.50) were kept for continuity; no source
code from the original was reused.
