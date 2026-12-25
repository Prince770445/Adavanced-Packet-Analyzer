# Advanced Packet Analyzer

**A network packet analyzer with Deep Packet Inspection (DPI), written in C++20, with a command-line tool and a Qt 6 desktop application.**

It opens a capture file (PCAP/PCAPNG) or a live interface, decodes every packet layer by layer, groups packets into connections ("flows"), identifies the *application* behind encrypted traffic (YouTube, Netflix, WhatsApp, … 40 services) from the metadata that TLS, HTTP, DNS and QUIC expose, applies configurable filtering rules, and produces statistics, charts, reports and filtered capture files.

Version 2.0 is a complete rebuild of the original student prototype (kept in this repository as tag [`v1.0-original`](../../tree/v1.0-original)). Everything claimed on this page was measured or executed on the shipped code; the commands are given so you can reproduce each result.

![Dashboard after opening samples/basic_dpi.pcap](docs/images/page_1_dashboard.png)

---

## Contents

1. [What it does](#1-what-it-does)
2. [Try it in two minutes](#2-try-it-in-two-minutes)
3. [Proof 1 – application identification](#3-proof-1--application-identification)
4. [Proof 2 – filtering removes whole connections and writes a valid file](#4-proof-2--filtering-removes-whole-connections-and-writes-a-valid-file)
5. [Proof 3 – the original prototype's bugs, and the fix](#5-proof-3--the-original-prototypes-bugs-and-the-fix)
6. [Proof 4 – tests that actually run](#6-proof-4--tests-that-actually-run)
7. [Proof 5 – identical results with 1, 4 or 8 threads](#7-proof-5--identical-results-with-1-4-or-8-threads)
8. [Proof 6 – malicious or broken files cannot crash it](#8-proof-6--malicious-or-broken-files-cannot-crash-it)
9. [Proof 7 – measured performance](#9-proof-7--measured-performance)
10. [How it works](#10-how-it-works)
11. [The graphical application](#11-the-graphical-application)
12. [Build from source](#12-build-from-source)
13. [Repository layout and documentation](#13-repository-layout-and-documentation)
14. [Honest limitations](#14-honest-limitations)
15. [Licence and third-party software](#15-licence-and-third-party-software)

---

## 1. What it does

| Area | Capability |
|---|---|
| **Input** | PCAP (little/big-endian, µs and ns timestamps), PCAPNG (several interfaces/sections), truncated or corrupt files detected and reported, large files read incrementally. Live capture through Npcap/libpcap (loaded at run time – offline analysis never needs it). |
| **Protocols** | Ethernet, 802.1Q/QinQ VLAN, Linux cooked, loopback, raw IP · ARP · IPv4 (+fragments), IPv6 (+extension headers), ICMP/ICMPv6 · TCP (flags, seq/ack, connection states, retransmissions, out-of-order, keep-alive, stream reassembly), UDP, SCTP · TLS (SNI, ALPN, versions, cipher suites, Encrypted Client Hello detection), HTTP, DNS, DHCP, QUIC (header metadata), SSH, FTP, SMTP, POP3, IMAP, WebSocket, NTP, mDNS, SSDP, SNMP |
| **DPI / classification** | Application identified from TLS SNI, HTTP Host, DNS names, ALPN, DNS↔address correlation; signatures in an editable JSON file (40 applications, 335 domains); every result carries a **confidence** – *confirmed*, *inferred* or *unknown* – and the evidence that produced it. Nothing is decrypted. |
| **Flows** | Bidirectional connection table (one flow for both directions), upload/download bytes, duration, TCP state, expiry on capture time, bounded memory. |
| **Filtering** | JSON rules: allow/deny, priorities, source/destination IP and CIDR (v4+v6), ports, protocol, application (with minimum confidence), domain patterns, packet size, flow duration, direction, time range. Per-rule hit counts and a human-readable reason for every decision. The filtered result is written to a **new** PCAP – the original is never modified, and nothing is blocked on the live network. |
| **Performance** | Reader → worker pool → ordered sink pipeline; results are byte-identical for any thread count; 1.68 million packets/s measured on a 1-million-packet file. |
| **Output** | Console, JSON, CSV (packets, flows, applications, protocols, endpoints), self-contained HTML report, filtered PCAP. |
| **GUI** | Dashboard, packet explorer with search/sort and a Wireshark-style inspector (decoded layers, hex/ASCII, warnings, matched rule), flow explorer, application monitor, analytics charts, rule editor, settings, dark/light themes. |
| **Safety** | Every byte is read through a bounds-checked view; fuzzed; 22 documented malformed-packet cases; no telemetry, accounts or uploads. |

---

## 2. Try it in two minutes

**Option A – Windows package (no installation).** Download `AdvancedPacketAnalyzer-<version>-win64.zip` from the [Releases](../../releases) page, unzip, and:

```
packet_analyzer_gui.exe                          ← graphical application
packet_analyzer.exe analyze samples\basic_dpi.pcap
```

**Option B – build from source** (Windows/MSYS2, Linux, macOS; details in [§12](#12-build-from-source)):

```
cmake --preset mingw-release && cmake --build --preset mingw-release && ctest --preset mingw-release
```

The sample `samples/basic_dpi.pcap` (311 packets) is generated by `scripts/generate_test_pcap.py` and contains DNS lookups, 18 TLS sessions to known services, one session with Encrypted Client Hello, two plaintext HTTP sessions, ARP, ICMP and five connection attempts from a "bad" host. All checksums are valid, so Wireshark shows no errors.

---

## 3. Proof 1 – application identification

```
packet_analyzer.exe analyze samples\basic_dpi.pcap
```

Output (abridged; the full report also lists protocol distribution per layer, packet sizes, top server names and DNS names):

```
Format:           pcap, link type Ethernet, 50.18 KiB
Packets:          311 (45.30 KiB on the wire)
Capture time:     2023-11-14 22:13:20.010000000 .. 2023-11-14 22:13:20.983000000 UTC
Duration:         973 ms  (319.6 packets/s, 47.67 KB/s)
Flows:            35 total, 14 still open at end of capture
Unique addresses: 25
Applications:     18 identified
TLS Client Hello: 19 (1 with Encrypted Client Hello)
DNS:              8 queries, 8 responses
TCP anomalies:    0 retransmissions, 0 out-of-order segments, 0 IP fragments
Parser warnings:  0 packets, 0 sliced by the capture
Processing:       0.002 s with 4 worker threads
------------------------------------------------------------------------------
Applications (classification by SNI / Host / DNS / port evidence)
------------------------------------------------------------------------------
Application             Category                   Packets       Bytes   Flows  Confirmed/Inferred
Facebook                Social network                  30    4.69 KiB       3  1/2
(unknown)                                               33    2.87 KiB       8  0/0
Google                  Search / Web services           16    2.73 KiB       2  1/1
Instagram               Social network                  16    2.73 KiB       2  1/1
X (Twitter)             Social network                  16    2.69 KiB       2  1/1
Cloudflare              CDN / DNS infrastructure        14    2.56 KiB       1  1/0
Microsoft               Software / Cloud services       14    2.56 KiB       1  1/0
TikTok                  Short video                     14    2.56 KiB       1  1/0
Apple                   Software / Cloud services       14    2.56 KiB       1  1/0
Discord                 Messaging / Voice chat          14    2.55 KiB       1  1/0
Amazon                  Shopping                        16    2.33 KiB       2  1/1
Zoom                    Video conferencing              14    2.17 KiB       1  1/0
Spotify                 Music streaming                 14    2.17 KiB       1  1/0
Telegram                Messaging                       14    2.17 KiB       1  1/0
Netflix                 Video streaming                 16    1.88 KiB       2  1/1
YouTube                 Video streaming                 16    1.85 KiB       2  1/1
WhatsApp                Messaging                       14    1.68 KiB       1  1/0
GitHub                  Software development            14    1.67 KiB       1  1/0
Example / Test          Documentation examples          12       919 B       2  1/1
```

How to read it: a TLS connection whose Client Hello carried `www.netflix.com` is **confirmed** Netflix; the DNS lookup that preceded it is **inferred** Netflix (that is the `1/1`). Eight flows are honestly reported as **(unknown)** – the `unknown-service.example.invalid` TLS session, a plaintext HTTP session to `httpbin.org` (no signature for it), the five refused connection attempts and the ICMP ping (plus the two ARP packets, which form no flow) – instead of being guessed from an IP address or a port. The session with *Encrypted Client Hello* hides its name (`Client Hello (Encrypted Client Hello - SNI hidden)` in the packet list); it is labelled Facebook only as **inferred**, through the DNS answer that resolved its server address earlier in the capture.

---

## 4. Proof 2 – filtering removes whole connections and writes a valid file

```
packet_analyzer.exe filter samples\basic_dpi.pcap no_youtube.pcap --block-app YouTube
```

```
Filtering:        295 retained, 16 excluded (1.85 KiB) [two-pass: whole connections]
Output file:      no_youtube.pcap (295 packets)
Processing:       0.007 s with 4 worker threads, 2 passes
------------------------------------------------------------------------------
Filter rules (evaluated 311 packets; retained 295 / excluded 16)
------------------------------------------------------------------------------
Rule                                         Action     Packets       Bytes
deny-app-youtube (Block application YouTube) deny            16    1.85 KiB
(default action)                                            295
```

Which 16 packets? `packet_analyzer.exe packets samples\basic_dpi.pcap --count 0 --block-app YouTube` marks them in the packet list – the DNS query **and** response for `www.youtube.com`, then the complete TCP connection from SYN to the final ACK, not just the packet that carried the name:

```
  3  DNS  YouTube   75 [EXCLUDED by deny-app-youtube] Standard query 0x1001 A www.youtube.com
  4  DNS  YouTube   91 [EXCLUDED by deny-app-youtube] Standard query response 0x1001 A www.youtube.com A 142.250.185.110
 31  TLS  YouTube   66 [EXCLUDED by deny-app-youtube] 49617 -> 443 [SYN] Seq=73237551 Win=65535 Len=0 MSS=1460
 32  TLS  YouTube   66 [EXCLUDED by deny-app-youtube] 443 -> 49617 [ACK, SYN] Seq=1245392697 Ack=73237552 Win=65535 Len=0 MSS=1460
 33  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 49617 -> 443 [ACK] Seq=73237552 Ack=1245392698 Win=65535 Len=0
 34  TLS  YouTube  221 [EXCLUDED by deny-app-youtube] Client Hello (SNI: www.youtube.com) ALPN: h2,http/1.1
 35  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 443 -> 49617 [ACK] ...
 36  TLS  YouTube  225 [EXCLUDED by deny-app-youtube] Server Hello (TLS 1.3, TLS_AES_128_GCM_SHA256) [2 records]
 37  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 49617 -> 443 [ACK] ...
 38  TLS  YouTube  259 [EXCLUDED by deny-app-youtube] Application Data
 39  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 443 -> 49617 [ACK] ...
 40  TLS  YouTube  459 [EXCLUDED by deny-app-youtube] Application Data
 41  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 49617 -> 443 [ACK] ...
 42  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 49617 -> 443 [ACK, FIN] ...
 43  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 443 -> 49617 [ACK, FIN] ...
 44  TLS  YouTube   54 [EXCLUDED by deny-app-youtube] 49617 -> 443 [ACK] ...
```

The exported file is checked by an **independent** PCAP reader written in Python (`scripts/verify_pcap.py`, no shared code with the C++ implementation), and it opens in Wireshark:

```
python scripts\verify_pcap.py no_youtube.pcap
{ "format": "pcap", "status": "ok", "version": "2.4", "snaplen": 262144, "linktype": 1,
  "packet_count": 295, "timestamps_monotonic": true }
```

Rules are JSON (`config/example_rules.json`), with priorities and allow/deny – a priority-200 *allow DNS* rule keeps the lookups while the priority-100 *deny YouTube* rule removes the connection. See [`docs/FILTERING_RULES.md`](docs/FILTERING_RULES.md).

> "Blocking" here means *excluding packets from an exported file*. The program contains no firewall, injection or interception code, by design.

---

## 5. Proof 3 – the original prototype's bugs, and the fix

The original code (tag `v1.0-original`) classified applications by **substring search**, in a fixed order. This is `src/types.cpp` lines 108–119 of that version:

```cpp
    if (lower_sni.find("twitter") != std::string::npos ||
        lower_sni.find("twimg") != std::string::npos ||
        lower_sni.find("x.com") != std::string::npos ||
        lower_sni.find("t.co") != std::string::npos) {
        return AppType::TWITTER;
    }
    // Netflix
    if (lower_sni.find("netflix") != std::string::npos || ...
```

`www.netfli`**`x.com`** contains `x.com` and `www.microsof`**`t.co`**`m` contains `t.co`, so both were reported as *Twitter/X* – on the project's own test capture. `googlevideo.com` (YouTube's video servers) was labelled *Google*, so "block YouTube" would not have blocked YouTube video.

Version 2.0 matches names on **DNS label boundaries** with longest-match (`x.com` matches `api.x.com` but never `netflix.com`; `yt3.ggpht.com` → YouTube even though `ggpht.com` → Google), from a validated JSON signature file instead of a hard-coded `switch`. The table in [Proof 1](#3-proof-1--application-identification) shows Netflix and Microsoft correctly identified.

The complete audit found 39 defects ([`docs/AUDIT_REPORT.md`](docs/AUDIT_REPORT.md)); every one is mapped to its fix and the test that verifies it in [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md). The most visible ones:

| Original prototype (measured during the audit) | Version 2.0 |
|---|---|
| "Block YouTube" removed **1 packet** (the Client Hello) and forwarded the rest of the connection and the DNS lookup, because the two directions of a connection were tracked as two separate flows | Whole connection + its DNS lookups removed (16 packets, [Proof 2](#4-proof-2--filtering-removes-whole-connections-and-writes-a-valid-file)); one bidirectional flow per connection |
| Multithreaded output **not in capture order** (267 inversions in a 76-packet file) and a 500 ms *sleep* used as the end-of-stream signal, so queued packets could be lost | Ordered sink, explicit end-of-stream, byte-identical output for any thread count ([Proof 5](#7-proof-5--identical-results-with-1-4-or-8-threads)) |
| ARP, ICMP, IPv6 – anything not IPv4 TCP/UDP – silently **dropped** from the filtered file | Every packet is evaluated; unmatched packets are kept |
| Big-endian capture files produced a corrupt output file; nanosecond PCAP and PCAPNG unreadable | All PCAP variants and PCAPNG read; exports verified |
| Out-of-bounds read in the QUIC extractor; rule file parsed with `std::stoi` (crash on bad input); IP strings like `999.1.1.1` accepted | Bounds-checked parsing everywhere, validated JSON configuration with precise error messages, fuzzed ([Proof 6](#8-proof-6--malicious-or-broken-files-cannot-crash-it)) |
| CMake built only a packet printer; the DPI engine was compiled by hand; shipped `.exe` needed DLLs that were not shipped; no tests | One CMake project with presets, 6 automated test suites, self-contained Windows package verified with a minimal `PATH` |
| ≈5 300 lines in 3 divergent engine copies, 5 `main()` functions | ≈18 500 lines: one library + CLI + GUI + tests + docs |

---

## 6. Proof 4 – tests that actually run

`ctest --preset mingw-release` on the development machine (Windows 11, GCC 16.2):

```
Test project C:/.../Advanced-Packet-Analyzer/build/mingw-release
    Start 1: gui_smoke
1/6 Test #1: gui_smoke ........................   Passed    0.53 sec
    Start 2: unit_tests
2/6 Test #2: unit_tests .......................   Passed    0.15 sec
    Start 3: fixtures_are_deterministic
3/6 Test #3: fixtures_are_deterministic .......   Passed    0.81 sec
    Start 4: cli_integration
4/6 Test #4: cli_integration ..................   Passed    1.04 sec
    Start 5: regression_goldens
5/6 Test #5: regression_goldens ...............   Passed    0.78 sec
    Start 6: fuzz_parsers_smoke
6/6 Test #6: fuzz_parsers_smoke ...............   Passed    0.09 sec

100% tests passed out of 6
```

| Suite | What it proves |
|---|---|
| `unit_tests` – **49 test cases, 10 020 assertions** (doctest) | Parsers, checksums, flow key symmetry, TCP state machine, retransmission/out-of-order detection, reassembly (overlap, wrap-around, overflow), signature matching, rule evaluation, bounded queues, thread-count equivalence, two-pass filtering, limits, cancellation |
| `fixtures_are_deterministic` | The generator reproduces every fixture byte-for-byte (SHA-256) and each file is structurally valid |
| `cli_integration` – 57 checks | The real executable: exit codes, every sub-command, legacy syntax, overwrite protection, exported files re-validated |
| `regression_goldens` – 21 fixtures | Packet/flow/application/protocol counts and flow tables unchanged |
| `fuzz_parsers_smoke` | 20 000 mutated packets through every parser (3 × 1 000 000 in the debug build with bounds-checked containers – no crash) |
| `gui_smoke` | The GUI opens the sample headlessly, renders all 7 pages, selects a packet, searches, exports JSON/HTML/CSV/PCAP |

```
[doctest] test cases:    49 |    49 passed | 0 failed | 0 skipped
[doctest] assertions: 10020 | 10020 passed | 0 failed |
```

Details and how to add tests: [`docs/TESTING.md`](docs/TESTING.md).

---

## 7. Proof 5 – identical results with 1, 4 or 8 threads

```
packet_analyzer.exe report samples\basic_dpi.pcap --json t1.json -t 1
packet_analyzer.exe report samples\basic_dpi.pcap --json t4.json -t 4
packet_analyzer.exe report samples\basic_dpi.pcap --json t8.json -t 8
```

After removing the two timing fields (`elapsed_seconds`, `threads`) the three 1 821-line reports have the same SHA-256, `b19147c22263e128…`. The filtered PCAP from [Proof 2](#4-proof-2--filtering-removes-whole-connections-and-writes-a-valid-file) written with `-t 1` and with `-t 4` is byte-identical too (`f464c3b139946e79…`). The same check on the 1 000 006-packet benchmark file gave byte-identical JSON reports for 1, 4 and 8 workers.

Why this holds: workers only do stateless per-packet work (checksums, protocol parsing, evidence extraction); a single ordered sink consumes their results in capture order and owns all flow state, so there are no data races and no dependence on thread timing. Design in [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md).

---

## 8. Proof 6 – malicious or broken files cannot crash it

`samples/malformed.pcap` contains 22 intentionally invalid packets – truncated Ethernet/ARP/VLAN headers, IPv4 header length 3, total length larger than the frame, IP version 7, TCP data offset 2, UDP length 3, TLS record longer than the segment, DNS compression-pointer loop, 70-byte DNS label, a 20 KB HTTP request line, bad checksums, a record claiming an original length of 4 294 967 295 bytes, and more (full list in [`docs/TESTING.md`](docs/TESTING.md)).

```
packet_analyzer.exe analyze samples\malformed.pcap
Packets:          22 (4.00 GiB on the wire)
Flows:            9 total, 9 still open at end of capture
TCP anomalies:    5 retransmissions, 0 out-of-order segments, 0 IP fragments
Parser warnings:  17 packets, 1 sliced by the capture
```

Every packet is reported with a warning instead of a crash (the "4.00 GiB" is what the file *declares*, flagged as sliced – the analyzer does not trust it for allocation). A file of random bytes is rejected cleanly:

```
packet_analyzer.exe analyze tests\fixtures\garbage.pcap
error: InvalidFormat: not a pcap or pcapng file (unrecognised magic): tests/fixtures/garbage.pcap
(exit code 3)
```

Defences: a bounds-checked `ByteView` for every access (no raw pointer arithmetic), length fields validated against the bytes present, capped allocations (packet 256 KiB, pcapng block 64 MiB, reassembly 64 KiB per direction, bounded flow table and queues), sanitised strings in reports, a fuzz harness, and a debug build with `_GLIBCXX_ASSERTIONS`. More in [`docs/SECURITY.md`](docs/SECURITY.md).

---

## 9. Proof 7 – measured performance

Measured with `apa_bench` (best of 3 runs) on a 1 000 006-packet, 330 MiB capture generated by `scripts/generate_test_pcap.py --bench`; raw data in `benchmarks/results/*.csv`.

![Throughput and wall time vs worker threads](docs/images/benchmark_threads.png)

| Workers | Analysis time | Packets/s | Speed-up | Peak RSS |
|---|---|---|---|---|
| 1 (single-threaded) | 1.131 s | 883 864 | 1.00× | 85 MiB |
| 2 | 0.644 s | 1 552 790 | 1.76× | 100 MiB |
| **4 (default)** | **0.595 s** | **1 680 450** | **1.90×** | 102 MiB |
| 8 | 0.739 s | 1 353 990 | 1.53× | 104 MiB |
| 16 | 0.849 s | 1 178 540 | 1.33× | 107 MiB |

Filtering with export (two passes, 3 rules): 3.00 s single-threaded → 1.86 s with 4 workers. The original `dpi_mt_engine.exe` needed 4.47 s for the same file and produced unordered output.

Scaling stops near 4 workers because reading the file and the ordered sink are serial stages; with roughly 55 % of the work parallel, Amdahl's law gives a ceiling of about 2×, which is what was measured. An earlier per-packet queue design was *slower* than single-threaded – it was measured and replaced by batched rounds. Full discussion: [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md).

---

## 10. How it works

```
 capture file / interface
          │
          ▼
 ┌─────────────────┐   batches of 1024   ┌──────────────────────┐   in capture order   ┌──────────────────────────┐
 │ reader thread   │ ──────────────────► │ worker threads (N)   │ ───────────────────► │ ordered sink             │
 │ PCAP/PCAPNG,    │                     │ checksums, TCP/UDP,  │                      │ flow table, reassembly,  │
 │ link + IP parse │ ◄── backpressure ── │ TLS/HTTP/DNS/QUIC … │                      │ DNS correlation, rules,  │
 └─────────────────┘   (bounded queues)  │ evidence extraction  │                      │ statistics, PCAP writer  │
                                          └──────────────────────┘                      └──────────┬───────────────┘
                                                                                                   ▼
                                                                      console · JSON · CSV · HTML · filtered PCAP · GUI models
```

**Deep packet inspection without decryption.** Almost all traffic is encrypted, but the protocols expose some metadata by design: the TLS Client Hello carries the *Server Name Indication* in clear (so the server can pick a certificate), HTTP has a `Host` header, DNS answers tie names to addresses, QUIC long headers reveal version and connection ids. The classifier combines this evidence per flow:

| Evidence | Confidence |
|---|---|
| TLS SNI / HTTP Host matched a signature | **confirmed** |
| ALPN, User-Agent, DNS lookup flow, DNS correlation of the server address, port hint | **inferred** |
| nothing matched | **unknown** (the observed name is still recorded so a signature can be added) |

IP addresses alone never classify a flow (CDN addresses are shared by thousands of services); a confirmed result is never downgraded by weaker evidence; Encrypted Client Hello, DNS-over-HTTPS, VPNs and QUIC's encrypted handshake are reported as what they are. Details: [`docs/DPI_ENGINE.md`](docs/DPI_ENGINE.md), [`docs/PROTOCOL_SUPPORT.md`](docs/PROTOCOL_SUPPORT.md).

**Two-pass filtering.** The evidence that identifies a connection arrives *after* its first packets (the Client Hello is the 4th packet). When a rule depends on such flow-level facts, pass 1 classifies every flow and pass 2 applies the final decision, so a denied connection is removed from its SYN onward – the statistics shown by `analyze` and the GUI are exactly what the export removes.

---

## 11. The graphical application

| | |
|---|---|
| ![Packet explorer](docs/images/page_2_packets.png) | ![Network flows](docs/images/page_3_flows.png) |
| **Packet explorer** – search (`app:youtube`, `port:53`, `flow:12`, `excluded` …), sort on millions of rows, inspector with decoded layers, hex/ASCII, warnings and the matched rule | **Network flows** – initiator/responder, application with confidence colour, packets, bytes, upload/download, duration, TCP state, evidence |
| ![Applications](docs/images/page_4_applications.png) | ![Analytics](docs/images/page_5_analytics.png) |
| **Applications** – traffic per application, confirmed vs inferred flows | **Analytics** – traffic over time, bandwidth, protocol/application pies, top endpoints, size histogram, filtered vs retained |
| ![Rule manager](docs/images/page_6_rules.png) | ![Settings](docs/images/page_7_settings.png) |
| **Rule manager** – validating editor, priorities, test rules on the current capture, load/save JSON | **Settings** – interface, capture options, threads, memory limits, theme, signature database |

Every number on every page comes from the analysis engine's result object – the GUI has no logic of its own. Analysis runs in a worker thread, so the window stays responsive on million-packet files (progress, cancel). Exports use Save-As dialogs, never overwrite silently, and show a privacy notice because captures contain addresses and host names. Walk-through: [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md); demonstration script and viva questions: [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md).

Command-line summary (the original project's syntax `in.pcap out.pcap --block-app YouTube --block-ip 192.168.1.50` still works):

```
packet_analyzer analyze|filter|stats|apps|flows|packets|report|rules check|interfaces|capture|version|help
  -r rules.json  -o out.pcap  --overwrite  -t N  -n MAX  -s signatures.json  --streaming|--two-pass
  --block-app NAME  --block-ip IP|CIDR  --block-domain DOMAIN  --block-port P  --block-protocol NAME
  --json f  --csv base  --html f        exit codes: 0 ok · 2 usage · 3 input · 4 output · 5 configuration · 6 cancelled
```

---

## 12. Build from source

Requirements: CMake ≥ 3.21 (3.25 for presets), Ninja, a C++20 compiler (GCC 11+, Clang 14+, MSVC 2022), Qt 6 Widgets + Charts for the GUI (optional – without Qt the CLI, tests and benchmarks still build), Python 3 for the test scripts.

```
# Windows – MSYS2 UCRT64 (the configuration this release was built and tested with)
pacman -S mingw-w64-ucrt-x86_64-{gcc,cmake,ninja,qt6-base,qt6-charts,qt6-tools}
cmake --preset mingw-release
cmake --build --preset mingw-release
ctest  --preset mingw-release --output-on-failure
python scripts/package_windows.py --build build/mingw-release --out dist --zip   # self-contained folder + zip

# Linux / macOS
cmake --preset linux-release        # or linux-debug-asan, macos-release
cmake --build --preset linux-release && ctest --preset linux-release
```

Step-by-step Windows instructions: [`docs/WINDOWS_SETUP.md`](docs/WINDOWS_SETUP.md); all presets, options and troubleshooting: [`docs/BUILD_GUIDE.md`](docs/BUILD_GUIDE.md). Live capture additionally needs [Npcap](https://npcap.com) (Windows) or libpcap; it is loaded at run time and is **not** required for offline analysis.

---

## 13. Repository layout and documentation

```
include/apa/   public headers: core · capture · parsers · flows · dpi · filtering · analytics · threading · reporting · engine
src/           library implementation (apa_core)
apps/cli/      packet_analyzer (command line)
gui/           packet_analyzer_gui (Qt 6 Widgets + Charts)
config/        app_signatures.json (40 applications), example_rules.json
tests/         unit (doctest) · integration (CLI) · regression (goldens) · fuzz · fixtures (21 generated captures)
benchmarks/    apa_bench and measured results
scripts/       generate_test_pcap.py · verify_pcap.py · verify_fixtures.py · package_windows.py
samples/       demo captures
docs/          documentation (below) and screenshots
third_party/   nlohmann/json (MIT), doctest (MIT)
```

| Document | Content |
|---|---|
| [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) | Modules, data flow, threading design |
| [`docs/USER_GUIDE.md`](docs/USER_GUIDE.md) | CLI and GUI usage |
| [`docs/PROTOCOL_SUPPORT.md`](docs/PROTOCOL_SUPPORT.md) · [`docs/DPI_ENGINE.md`](docs/DPI_ENGINE.md) · [`docs/FILTERING_RULES.md`](docs/FILTERING_RULES.md) | What is decoded, how applications are identified, rule format |
| [`docs/TESTING.md`](docs/TESTING.md) · [`docs/BENCHMARKS.md`](docs/BENCHMARKS.md) · [`docs/SECURITY.md`](docs/SECURITY.md) | Test suites and fixtures, measurements, threat model |
| [`docs/BUILD_GUIDE.md`](docs/BUILD_GUIDE.md) · [`docs/WINDOWS_SETUP.md`](docs/WINDOWS_SETUP.md) | Building and packaging |
| [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md) · [`docs/CHANGELOG.md`](docs/CHANGELOG.md) | What it does not do; version history |
| [`docs/AUDIT_REPORT.md`](docs/AUDIT_REPORT.md) · [`docs/PHASE1_PLAN.md`](docs/PHASE1_PLAN.md) · [`docs/FINAL_REPORT.md`](docs/FINAL_REPORT.md) | Audit of the original, rebuild plan, defect-by-defect resolution with evidence |
| [`docs/DEMO_GUIDE.md`](docs/DEMO_GUIDE.md) | Academic demonstration script, working principles, viva questions |

---

## 14. Honest limitations

* Live capture is implemented against the libpcap/Npcap API but was **not tested on a real interface** (Npcap could not be installed on the development machine); offline analysis is unaffected.
* QUIC: header metadata only – the handshake is encrypted, so no SNI from HTTP/3; IP fragments are counted but not reassembled; 802.11 frames are not decoded; export is classic PCAP.
* Only the MSYS2 UCRT64 GCC configuration was built and tested; MSVC/Linux/macOS presets are provided but unverified. Cross-validation with TShark runs automatically when `tshark` is installed; it was not available here.
* Signatures cover 40 applications; anything else is *unknown* until its domains are added to `config/app_signatures.json`.

Complete list: [`docs/KNOWN_LIMITATIONS.md`](docs/KNOWN_LIMITATIONS.md).

---

## 15. Licence and third-party software

MIT – see [`LICENSE`](LICENSE). Original prototype by Prince Goyal (tag `v1.0-original`, branch `original-prototype`); version 2.0 is a ground-up rebuild in the same repository.

| Component | Use | Licence |
|---|---|---|
| Qt 6 (Widgets, Charts) | GUI | LGPL v3, dynamically linked |
| nlohmann/json | JSON configuration and reports | MIT |
| doctest | unit tests | MIT |
| Npcap / libpcap | optional live capture, loaded at run time, not bundled | their own licences |
