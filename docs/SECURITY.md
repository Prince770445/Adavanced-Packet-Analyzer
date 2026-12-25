# Security and privacy

## Threat model

Capture files and live packets are **untrusted input**: they may be crafted to
crash the analyzer, make it allocate unbounded memory, read outside buffers or
inject misleading text into reports. Configuration files (rules, signatures,
settings) are also parsed defensively because they may come from other users.

The analyzer is a passive tool: it never transmits, injects, blocks or modifies
network traffic, never modifies the input capture, and performs no network
communication of its own.

## Mitigations

| Risk | Mitigation |
|---|---|
| Out-of-bounds reads / buffer overflows | all packet bytes are accessed through `ByteView` (bounds-checked, overflow-safe `has(offset,len)`, returns `std::optional`); no `reinterpret_cast` of packet memory; every length field is validated before use |
| Integer overflows | sizes are `std::size_t` with explicit checks (`offset <= size && len <= size - offset`); TCP sequence arithmetic uses modular comparisons; benchmark/limit arguments are range-checked |
| Invalid packet lengths | pcap `incl_len` > 262144 or beyond the file → *corrupt*, reading stops with the offset reported; pcapng block lengths must be ≥ 12, multiple of 4, ≤ 64 MiB and match their trailer |
| Malformed headers | per-layer validation (IHL, data offset, UDP length, IPv6 extension chain limited to 8, DNS pointers backwards-only with ≤ 16 hops, label ≤ 63, TLS lengths ≤ record, HTTP headers ≤ 16 KiB/64 headers, option lengths) → warnings, never crashes; covered by `tests/fixtures/malformed.pcap` (22 documented cases), the unit tests and the fuzz harness |
| Uncontrolled memory allocation | packet records capped at 256 KiB; flow tables bounded (LRU) and expiring; reassembly ≤ 64 KiB + 64 KiB pending per direction and only while needed; inspection budget 32 KiB per direction; DNS cache ≤ 100 000 entries; packet index and flow lists bounded by configurable limits (with warnings); statistics tables capped (5 000 named entries, ≤ 100 000 timeline buckets with automatic coarsening); bounded queues between threads |
| Resource exhaustion by a hostile file | incremental reading (never loads the file into memory), bounded in-flight packets (back-pressure), cancellation at any time |
| Race conditions | workers share nothing mutable; results are re-sequenced by one thread; snapshots for the GUI use per-worker mutexes; queues are mutex/condvar based with explicit close; the 1 M-packet determinism test (`report` with 1/4/8 threads byte-identical) guards the design |
| Deadlocks | no cycles in the queue graph (reader → workers → sink); every queue is closed exactly once; no sleeps or timeouts used for synchronisation |
| Terminal / report injection | every string taken from packets (SNI, Host, User-Agent, DNS names, banners) passes `sanitizeForDisplay` (printable ASCII, control characters escaped, length limited); HTML output is escaped, CSV fields are quoted and formula-prefixes neutralised, JSON is produced by the library |
| Credentials in clear-text protocols | FTP/POP3/IMAP/SMTP passwords are replaced by `<hidden>` in summaries and reports |
| Invalid configuration | JSON rules/signatures are schema-validated with field-level messages; invalid files are rejected and the previous configuration stays active; CLI numeric options are validated |
| Overwriting user data | output files are never overwritten without `--overwrite` or an explicit confirmation; the output path may not equal the input path |
| Supply chain | two vendored MIT single-header libraries with licences; Qt dynamically linked (LGPL); no package download at build time |

Build-time hardening: `-fstack-protector-strong`, `_FORTIFY_SOURCE=2` (release),
`_GLIBCXX_ASSERTIONS` (debug, bounds-checked containers), `/GS /guard:cf
/DYNAMICBASE /NXCOMPAT` (MSVC), warnings as errors option (the tree builds
cleanly with `-Wall -Wextra -Wpedantic -Wshadow ... -Werror`), ASan/UBSan presets
for Linux/macOS and MSVC. MinGW GCC has no sanitizers; the Windows memory-safety
evidence is the bounds-checked debug build + fuzzing (see `TESTING.md`).

## Privacy

* All processing is local. There is no telemetry, no account, no cloud, no update check, no DNS lookups of captured names.
* Live capture only runs on an interface chosen explicitly by the user, after a confirmation dialog, and writes the capture to a user-chosen folder.
* Exports (PCAP, CSV, JSON, HTML) contain addresses, host names and, for PCAP, raw payload bytes; the GUI and CLI print a privacy notice when exporting, and HTML/JSON reports carry the notice inside.
* Settings are stored in the user profile (`QSettings`, INI format); no system-wide changes are made.
* Encrypted payloads are never decrypted and the analyzer contains no TLS interception or key logging. ECH, encrypted DNS and QUIC limit what can be inferred; the reports say so.

## Responsible use

Capturing network traffic is subject to law and policy. Capture only networks and devices you own or are authorised to monitor, keep captures confidential, and delete them when no longer needed.

## Reporting a problem

Open an issue with the capture (if shareable) or the output of
`packet_analyzer analyze <file> -v`, the exit code, platform and version. A
fixture reproducing a parser crash can be added to `scripts/generate_test_pcap.py`
(`scenario_malformed`) so the regression stays covered.
