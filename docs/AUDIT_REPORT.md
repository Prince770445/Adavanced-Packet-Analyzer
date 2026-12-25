# Advanced Packet Analyzer — Phase 1 Audit Report

Date: 2026-12-18
Scope: read-only inspection of `C:\Users\<user>\OneDrive\Desktop\Adavanced-Packet-Analyzer`
(the project you referenced) and the older clone `C:\Users\<user>\Packet_analyzer`.
No file in either folder was modified. A full backup was created in
`C:\Users\<user>\Dpi engine\_backup\` (folder copy + zip, hashes verified).

---

## 1. Inventory

| Item | Finding |
|---|---|
| Git origin | `https://github.com/Prince770445/Adavanced-Packet-Analyzer.git`, single commit `bb6f232` (clone), author Prince Goyal |
| Source | 14 `.cpp` in `src/`, 11 `.h` in `include/` (~150 KB), C++17 |
| Build | `CMakeLists.txt` (566 bytes) builds **only** `packet_analyzer` from `main.cpp + pcap_reader.cpp + packet_parser.cpp`. No DPI engine target, no threads linked, no tests. |
| Docs | `Readme.md` (517-byte stub). `WINDOWS_SETUP.md` (manual `cl`/`g++` command lines, no CMake). The older clone has a 36 KB tutorial `README.md` that is absent from the OneDrive copy. |
| Binaries | `dpi_mt_engine.exe` and `packet_analyzer.exe`: x64 PE, built 2026-06-19 by **MinGW-w64 GCC 15.2 (MSYS2)**; `test.exe`: hello-world ("OK") toolchain check; `dpi_engine` (no extension): **macOS Mach-O 64-bit** binary — cannot run on Windows. |
| Captures | `test_dpi.pcap` (77 pkts, regenerated 2026-06-20), `output*.pcap` (5 files, produced 06-19/06-20) |
| Misc | `query` contains the text `npcap` (scratch note). `test.cpp` is `cout << "OK"`. |
| Old clone diff | Only two trivial differences (`#include <algorithm>` in `fast_path.cpp`; `per_fp_counts_(num_fps_)` in `load_balancer.cpp`). Old clone's `output.pcap` has 69 packets (older generator run). |

### Source ↔ executable correspondence
* `dpi_mt_engine.exe` ⇔ `src/dpi_mt.cpp` + `pcap_reader.cpp` + `packet_parser.cpp` + `sni_extractor.cpp` + `types.cpp` (usage strings "DPI Engine v2.0" match).
* `packet_analyzer.exe` ⇔ `src/main.cpp` + `pcap_reader.cpp` + `packet_parser.cpp`.
* `dpi_engine.cpp`, `fast_path.cpp`, `load_balancer.cpp`, `connection_tracker.cpp`, `rule_manager.cpp`, `main_dpi.cpp` (the "modular" engine) were **never built** by any shipped artifact. They do compile (`g++ -fsyntax-only`: 0 errors), so they are dead but valid code.
* Both `.exe` files dynamically depend on `libstdc++-6.dll`, `libgcc_s_seh-1.dll`, `libwinpthread-1.dll`. They are not shipped with the project; the programs run on this PC only because `C:\msys64\mingw64\bin` is on `PATH`, and would fail with "DLL not found" on any other machine.

### Missing source files
None of the shipped binaries requires a file that is absent. However the project has **five** `main()` functions (`main.cpp`, `main_dpi.cpp`, `main_simple.cpp`, `main_working.cpp`, `dpi_mt.cpp`) and three independent re-implementations of the same engine, so no single consistent build exists.

---

## 2. How the current program works

```
test_dpi.pcap ──► PcapReader ──► PacketParser (Eth/IPv4/TCP/UDP)
                                   │ skip anything that is not IPv4+TCP/UDP   ◄── packets lost here
                                   ▼
                      hash(5-tuple) % num_lbs ──► LB thread ──► hash % fps_per_lb ──► FP thread
                                                                                      │ flow table (directional 5-tuple)
                                                                                      │ SNI / Host extraction on 1st payload
                                                                                      │ substring app mapping
                                                                                      │ block rules (src-IP / app / domain)
                                                                                      ▼
                                                                   output queue ──► writer thread ──► output.pcap (unordered)
```
* Offline only (no live capture; `query` notes "npcap" as an intention).
* Reader (main thread), 2 LB threads, 4 FP threads, 1 writer = 8 threads for a 77-packet file.
* Completion is detected by `sleep_for(500 ms)` then `stop()`.

---

## 3. Feature status matrix

| Feature (per README/claims) | Status | Evidence |
|---|---|---|
| PCAP reading (little/big endian) | Partial | magic 0xa1b2c3d4 / 0xd4c3b2a1 only; **nanosecond pcap (0xa1b23c4d) and PCAPNG unsupported**; link type assumed Ethernet |
| Ethernet / IPv4 / TCP / UDP parsing | Partial | No VLAN, no IPv6, no ARP/ICMP fields, no IP fragments, no options, IP `total_length` ignored (Ethernet padding counted as payload) |
| TLS SNI extraction | Works (single segment only) | Correct on the test file; Client Hello split over 2+ TCP segments is rejected (`record_length > length-5`) |
| ALPN / TLS version / cipher info | Missing | `extractExtensions()` is an empty stub ("abbreviated for brevity") |
| HTTP Host extraction | Works | case-insensitive scan; strips port |
| DNS | Query name only | No responses, no compression pointers, no IP↔name correlation |
| QUIC SNI | **Broken/fake** | `QUICSNIExtractor::extract` computes `payload + i - 5` (pointer before buffer = OOB read) and searches plaintext for a Client Hello that is actually encrypted in QUIC Initial packets. Never called. |
| App classification | **Incorrect** | unanchored substring matching, see §4.3 |
| Blocking: IP / app / domain | Partial | source IP only, no CIDR/IPv6; domain rule is substring (`x.com` blocks `netflix.com`); `rule_manager` wildcard version unused |
| Multithreading | **Unsafe** | sleep-based termination can drop packets; output order not preserved; data races on stats (see §4.5) |
| Reports | Console only | box-drawing text; no CSV/JSON/HTML |
| GUI | None | — |
| Tests | None | `test.cpp` = hello world; no unit/integration tests |
| Rules file | INI-like text | `std::stoi` on untrusted lines → uncaught exception |

---

## 4. Defects found (numbered for traceability)

### 4.1 Build system / structure
1. `CMakeLists.txt` builds only the simple packet printer; the DPI engine has no target; `find_package(Threads)` missing; no Debug/Release presets; no tests.
2. Three divergent engines (`main_working.cpp`, `dpi_mt.cpp`, `dpi_engine.cpp` family) with four copies of `parseIP()` and three of `ipToString()`.
3. Shipped `.exe` depend on MinGW runtime DLLs that are not shipped; `dpi_engine` is a macOS binary.
4. Hard-coded Ethernet offset `14` repeated in `dpi_mt.cpp`, `dpi_engine.cpp`, `main_simple.cpp`, `main_working.cpp`.

### 4.2 Capture reading / writing
5. `incl_len > snaplen || incl_len > 65535` aborts the whole read for legitimate captures (Wireshark default snaplen is 262144; TSO/jumbo frames exceed 65535). Truncated file vs. clean EOF is indistinguishable (both return `false`).
6. Byte-swapped input: global header is copied verbatim (big-endian magic) but packet headers are written in host order → **corrupt output file** for big-endian captures.
7. `orig_len` is overwritten with `incl_len` (original length lost for sliced packets).
8. Link-layer type ignored: Linux cooked (113), raw IP (101/228), Null/loopback (0), 802.11 would be parsed as Ethernet → garbage.
9. **All non-IPv4-TCP/UDP packets are silently dropped from the output file** (ARP, ICMP, IPv6 …) even when no rule matches: `if (!parsed.has_ip || (!has_tcp && !has_udp)) continue;`. A "filter" must preserve what it does not match.

### 4.3 Parsing and classification
10. Unaligned `*reinterpret_cast<const uint16_t*>(data+12)` reads (undefined behaviour; works on x86 by luck).
11. IPv4 → string → re-parse to `uint32_t` on every packet (4 duplicated lambdas); `ipToString` prints bytes in little-endian order and is wrong on big-endian hosts despite `platform.h` having an endianness check.
12. IP fragments with offset ≠ 0 are parsed as if they carried a TCP header → bogus ports/flags/SNI attempts.
13. **Substring classification produces false positives on the project's own test capture**: with the matching order in `types.cpp`, `www.netflix.com` → *Twitter/X* (contains `x.com`), `www.microsoft.com` → *Twitter/X* (contains `t.co`). Also: `climbing.com` → Microsoft (`bing`), `laws.example.org` → Amazon (`aws`), `zoomcar.com` → Zoom, `notwhatsapp.evil` → WhatsApp. YouTube's real video CDN `googlevideo.com` → *Google*, so "block YouTube" would not block YouTube video traffic; `yt3.ggpht` is unreachable (Google rule precedes it).
14. Signatures hard-coded in `types.cpp` (enum + 3 switch statements) instead of a configurable rules file.
15. Any unrecognised SNI is reported as "HTTPS" with no confidence distinction; port-based guesses and confirmed SNI results are indistinguishable.
16. SNI / Host strings are not validated (non-printable bytes reach the console/reports).

### 4.4 Flow tracking
17. Flows are keyed by the *directional* 5-tuple: server→client packets form a separate flow that never inherits the classification. Verified: in `output_youtube_blocked.pcap` only packet #8 (the Client Hello) was removed; the SYN/SYN-ACK/ACK of the same connection and the `www.youtube.com` DNS query were forwarded.
18. Because the forward and reverse tuples hash differently, the two directions of one connection can be processed by **different FP threads**, so bidirectional tracking is impossible in the current pipeline design.
19. `is_outbound = true` for every packet → upload/download counters are meaningless.
20. `first_seen/last_seen` use `steady_clock::now()` (processing time) instead of packet timestamps; `cleanupStale(300 s)` is wall-clock based and meaningless for offline files.
21. `evictOldest()` is O(n) → O(n²) once the table is full.

### 4.5 Multithreading
22. **Termination is sleep-based**: `sleep_for(500 ms)` then `stop()`; `stop()` sets `running_ = false` and FP loops exit *without draining their queues* → packets still queued are silently lost (6 queues × 10 000 entries can be in flight). No end-of-stream protocol.
23. **Output order is not preserved**: measured 267 inversions among the 76 packets of `output_youtube_blocked.pcap`; timestamps are non-monotonic in all five output files. Single-threaded and multithreaded runs therefore produce different files.
24. `TSQueue::push()` after shutdown silently discards the item.
25. Data races: `per_fp_counts_` (written by LB thread, read by `getStats()`), `ConnectionTracker::connections_` (iterated by `GlobalConnectionTable::getGlobalStats()` while the FP thread mutates it), `getActiveCount()` unlocked.
26. The LB layer adds a thread hop, a lock and a copy per packet without doing any work; `handleOutput()` copies every packet a second time.
27. `--lbs 0` → `hash % 0` (division by zero); `--fps abc` → uncaught `std::invalid_argument`.

### 4.6 Rules / configuration
28. `parseIP("999.1.1.1")` / `parseIP("abc")` silently produce garbage addresses (octet overflow shifts into the next byte).
29. Blocking by source IP only; no destination IP, CIDR, IPv6, port range, size, time, direction.
30. Domain rules: substring match in the built engine; wildcard matcher in the unbuilt `rule_manager` is case-inconsistent (exact set is case-sensitive, patterns lower-cased).
31. Rules file parser: `std::stoi` on every `[BLOCKED_PORTS]` line → crash on malformed file; no schema, no error reporting.
32. Every blocked packet is logged to `stdout` (slow, noisy); no per-rule hit statistics.

### 4.7 Security
33. OOB read in `QUICSNIExtractor::extract` (pointer arithmetic before the buffer start).
34. Untrusted strings (SNI/Host) printed unescaped (terminal escape injection); UTF-8 box drawing corrupts non-UTF-8 Windows consoles.
35. No limits on flow table growth in `dpi_mt.cpp` (`flows_` and `detected_snis` unbounded).
36. No sanitiser/fuzz/malformed-input testing of parsers; bounds checks exist in the TLS parser but are ad-hoc and duplicated.

### 4.8 Test data and validation
37. `generate_test_pcap.py` is unseeded (`random`) → non-deterministic; `test_dpi.pcap` changed between 02-24 and 06-20, so the 06-19 output files are no longer comparable to the input.
38. All IP/TCP/UDP checksums are zero (Wireshark would flag every packet); timestamps advance 1 s per packet; no DNS responses, IPv6, fragments, retransmissions, out-of-order, truncated or malformed cases; no empty-file case.
39. PCAP files themselves are structurally valid (magic, version 2.4, snaplen 65535, linktype 1, no truncation), see §5.

---

## 5. Capture file validation (independent Python parser)

| File | Packets | Valid | Excluded vs. input | Order preserved |
|---|---|---|---|---|
| `test_dpi.pcap` | 77 | yes | — | — |
| `output.pcap` (06-19) | 77 | yes | none (older input) | no |
| `output_mt.pcap` (06-19) | 77 | yes | none (older input) | no |
| `output_ip_blocked.pcap` | 72 | yes | #73–77 (src 192.168.1.50) — correct | no |
| `output_tiktok_blocked.pcap` | 76 | yes | #48 (TikTok Client Hello only) | no |
| `output_youtube_blocked.pcap` | 76 | yes | #8 (YouTube Client Hello only); handshake + DNS forwarded | no (267 inversions) |

Conclusion: IP blocking works; application blocking removes only the single packet that carried the SNI, and the multithreaded writer scrambles packet order.

---

## 6. Environment found on this PC (read-only check)

| Tool | Status |
|---|---|
| GCC (MSYS2 MinGW-w64) 15.2.0, posix threads | present, on PATH (`C:\msys64\mingw64\bin`) |
| MinGW.org GCC 6.3 | present (`C:\MinGW`, obsolete, do not use) |
| CMake, Ninja, make | **not installed** |
| MSVC / Visual Studio | not installed |
| Qt 6 | not installed |
| Npcap (driver, `wpcap.dll`) / Npcap SDK | **not installed** |
| Wireshark / TShark | not installed (`C:\Program Files\Wireshark` is an uninstall remnant containing only `dumpcap.exe`) |
| Python | 3.13.7 (numpy, matplotlib; no scapy) |
| Git | present |
| Hardware | 16 logical CPUs, 7.7 GB RAM, 11.6 GB free on C: |

---

## 7. Summary verdict

The existing code is a learning prototype: it reads classic PCAP, parses IPv4/TCP/UDP, extracts SNI from single-segment Client Hellos and writes a filtered PCAP. It is not reliable (packet loss and reordering in the multithreaded path, wrong classification of Netflix/Microsoft, loss of all non-TCP/UDP packets in the output), not secure (OOB read, unchecked config input), not testable (no tests, non-deterministic fixtures) and not buildable as a whole (CMake builds a different program than the one documented). A ground-up rebuild on a modular architecture is justified; nothing in the existing code needs to be carried over verbatim, but its CLI syntax (`input.pcap output.pcap --block-app/--block-ip/--block-domain --lbs/--fps`) will be kept working for compatibility.
