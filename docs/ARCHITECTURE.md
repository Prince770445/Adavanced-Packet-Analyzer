# Architecture

## 1. Overview

The analyzer is a single static library (`apa_core`) with two thin front ends
(`packet_analyzer` CLI and `packet_analyzer_gui`). Every number shown by any
front end is computed by the library; the front ends only render it.

```
                       ┌────────────────────────────────────────────────────────────────┐
                       │                          apa_core                               │
  pcap / pcapng ──────►│ capture ─► parsers ─► flows ─► dpi ─► filtering ─► analytics   │──► reports (text/JSON/CSV/HTML)
  live interface ─────►│    ▲                                        │          │       │──► filtered PCAP
  (Npcap/libpcap,      │    └────────── engine (AnalysisSession, pipeline) ◄────┘       │──► packet index / flow list (GUI)
   loaded at run time) └────────────────────────────────────────────────────────────────┘
                                   ▲                              ▲
                            apps/cli (CLI)                 gui (Qt 6 Widgets + Charts)
```

## 2. Modules

| Module (`include/apa/…`) | Responsibility | Key types |
|---|---|---|
| `core` | bounds-checked byte access, IP/CIDR/MAC values, timestamps, results/errors, logging, sanitising untrusted strings, portable file helpers | `ByteView`, `ByteCursor`, `IpAddress`, `CidrRange`, `Timestamp`, `Result<T>`, `Logger` |
| `capture` | reading PCAP/PCAPNG incrementally with random access, writing PCAP, live capture through the libpcap API | `CaptureReader`, `PcapReader`, `PcapNgReader`, `PcapWriter`, `PcapLibrary`, `LiveCapture` |
| `parsers` | link/network/transport header parsing, application-layer metadata extraction, packet summaries | `PacketParser`, `ParsedPacket`, `tls::parse`, `http::parse`, `dns::parse`, `detectApplicationLayer` |
| `flows` | bidirectional flow table, TCP state machine, retransmission/out-of-order detection, stream reassembly | `FlowKey`, `Flow`, `FlowTable`, `FlowTracker`, `TcpReassembler` |
| `dpi` | signature database (JSON), domain matching, classification with confidence and evidence, DNS cache | `SignatureDatabase`, `Classifier`, `DnsCache` |
| `filtering` | rule model, JSON (de)serialisation and validation, evaluation with statistics and explanations | `Rule`, `RuleSet`, `RuleEngine`, `Decision` |
| `analytics` | aggregated statistics (protocols, applications, endpoints, sizes, timeline, filter counters) | `CaptureStatistics`, `StatisticsAggregator` |
| `threading` | bounded close-aware queue, credits | `BoundedQueue<T>`, `Credits` |
| `engine` | orchestration: reader → workers → ordered sink, inline or threaded, one- or two-pass | `AnalysisSession`, `AnalysisOptions`, `AnalysisResult`, `PacketRecord` |
| `reporting` | console, JSON, CSV, HTML writers | `renderJsonReport`, `renderHtmlReport`, `writeCsvReportSet` |

Dependencies point downwards only: `engine` uses everything, `reporting` uses
`engine` results, the front ends use `engine` + `reporting`.

## 3. Data flow of one packet

```
RawPacket (bytes, timestamp, link type, file offset)
   │  PacketParser::parse (reader thread, no checksums)
   ▼
ParsedPacket (offsets + decoded fields for link / network / transport, warnings)
   │  FlowKey::fromPacket → hash → worker shard
   ▼
Worker (shard-local, no shared state)
   ├─ PacketParser::verifyChecksums
   ├─ FlowTracker::track   → Flow (direction, counters, TCP state, retransmission / out-of-order flags)
   ├─ inspect              → detectApplicationLayer on the payload (or on the reassembled stream)
   ├─ Classifier::apply    → app protocol, application + confidence + evidence, observed metadata
   ├─ RuleEngine::evaluate → retained / excluded, matched rule
   └─ PacketResult (record for the packet list, classification, DNS answers, finished flows)
   ▼
OrderedSink (single thread, capture order)
   ├─ global flow ids (assigned in first-packet order)
   ├─ DnsCache (populated in capture order) → DNS correlation for flows without a name
   ├─ StatisticsAggregator
   ├─ PcapWriter (retained packets only, original timestamps / lengths / link type)
   └─ PacketRecord index (bounded)
```

## 4. Threading model

```
            ┌───────── round (≤ N packets) ─────────┐
reader ──►  │ job batch W0 │ job batch W1 │ ...     │ ──► assignment list [w, w, w, ...]
            └───────────────────────────────────────┘
                    │              │
                    ▼              ▼
               worker 0       worker 1  ...        (each owns its flow-table shard, DNS answers go to the sink)
                    │              │
                    ▼              ▼
             result batch    result batch
                    └──────┬───────┘
                           ▼
                     ordered sink: walks the assignment list, takes the next result of the named worker
```

* **Partitioning**: packets of one flow (both directions) always go to the same
  worker because the flow key is direction-independent. Packets without a flow
  (ARP, unknown link types …) are spread round-robin.
* **Ordering**: the reader records which worker received each packet; the sink
  consumes results strictly in capture order, so statistics, flow ids, the packet
  index and the exported PCAP are identical for any number of workers (verified
  by tests on 311- and 1,000,006-packet captures).
* **Back-pressure**: all queues are bounded (`BoundedQueue::close()` signals end
  of stream; no sleeps, no lost items). Memory in flight ≤ workers × queue depth
  × round size.
* **Shutdown**: reader closes the job queues → workers drain and close their
  result queues → sink drains the assignment list → join. Cancellation only
  stops the reader; everything already read is processed.
* **Single-threaded mode** (`--threads 1`) runs the same worker and sink code
  inline without queues; it is the baseline for the benchmarks.

### Determinism rules

1. Flow expiry is decided at lookup time from capture timestamps (`idle ≥ timeout`), not from wall-clock maintenance.
2. DNS correlation uses a cache maintained by the ordered sink, never by workers.
3. "Active at end of capture" is decided by the sink from the global last timestamp.
4. Flow ids are assigned by the sink in first-packet order; worker-local ids are mapped.

## 5. Two-pass filtering

Rules that depend on flow-level knowledge (application, domain, duration) cannot
be decided for the first packets of a connection in a single streaming pass (the
TLS Client Hello is the 4th packet). For offline files the engine therefore runs:

1. pass 1 – full analysis, collecting the final classification of every flow in a table keyed by flow key and creation order;
2. pass 2 – re-reads the file, looks up each flow's final knowledge when it is created, evaluates the rules and writes the output.

Result: a denied application disappears completely (SYN … FIN). Streaming mode
(`--streaming`) is available for live-like behaviour and is what a live filter would do.

## 6. Memory bounds

| Component | Bound |
|---|---|
| packet in flight | `kMaxPacketBytes` (256 KiB) per record; absurd lengths are reported as corruption |
| flow table | `FlowTableLimits::max_flows` per worker (LRU eviction) + capture-time expiry |
| TCP reassembly | 64 KiB contiguous + 64 KiB / 64 segments pending per direction, only while the handshake/request is incomplete, and at most 32 KiB inspected per direction |
| DNS cache | 100 000 entries |
| packet index | `AnalysisOptions::max_indexed_packets` (default 2 000 000 ≈ 300 MB) |
| flow list | `max_completed_flows` (default 500 000) |
| statistics | timeline buckets coarsen automatically (≤ 100 000 buckets), named entries capped at 5 000 |

## 7. Front ends

* **CLI** (`apps/cli/main.cpp`): sub-commands plus the legacy positional form; exit codes 0–6.
* **GUI** (`gui/`): `AppContext` (settings, signatures, rules, current result),
  `AnalysisWorker` (runs `AnalysisSession` on a `QThread`, progress via queued
  signals, thread-safe snapshots for live dashboard/flow updates), table models
  that index into the result without copies, `PacketInspector` that re-reads
  the packet bytes through `CaptureReader::readAt` and decodes them on demand.
  A `--self-test` mode renders every page and exercises the exports (used by CTest).
