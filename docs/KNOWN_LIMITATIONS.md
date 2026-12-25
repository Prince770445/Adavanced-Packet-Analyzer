# Known limitations

Honest list of what the current version does **not** do, so that results are not over-interpreted.

## Classification

* Applications are identified from observable names (TLS SNI, HTTP Host, DNS, QUIC header metadata). Traffic without a name - Encrypted Client Hello, DNS over HTTPS/TLS, VPN tunnels, resumed TLS sessions without SNI, proprietary protocols - stays *unknown* or *inferred* (see `DPI_ENGINE.md` §5).
* QUIC Initial packets are not decrypted, so no SNI is extracted from HTTP/3 connections; they are classified only through DNS correlation.
* Port-based and User-Agent-based results are always *inferred*; shared CDN addresses are never used for classification.
* The signature database is a curated list (40 applications); unknown services need their domains added to `config/app_signatures.json`.
* DNS correlation uses the last answer seen for an address within the capture (bounded cache); a flow started before the DNS answer in the capture is still labelled (deliberate for offline analysis).

## Protocols

* 802.11 (Wi-Fi) frames and radiotap headers are identified but not decoded (no LLC/SNAP or decryption support).
* IP fragments are identified and counted but **not reassembled**; the transport header of a fragmented datagram is parsed only from the first fragment.
* HTTP/2 frames, SMB, RDP, RTP/RTCP, SIP, TLS certificates (handshake content after the hellos) and QUIC payloads are not decoded.
* Only the first 32 KiB of payload per direction is inspected; TCP reassembly buffers at most 64 KiB (+64 KiB pending) per direction.
* SCTP: ports only. IPsec ESP: encrypted, not decoded.
* Checksums are validated for IPv4/TCP/UDP only when the segment is complete (not for sliced packets or fragments).

## Capture and export

* Export is classic PCAP (not PCAPNG). For a multi-interface pcapng with different link types, only packets of the first interface's link type are written (a warning states how many were skipped).
* pcapng name-resolution and interface-statistics blocks are skipped (not used).
* Live capture requires Npcap (Windows) or libpcap (Linux/macOS) and sufficient privileges. It was implemented against the public libpcap API and tested for the "library absent" path only, because Npcap was not installed on the development PC (administrator rights required). Real-interface capture is therefore **untested** in this release.
* Live traffic is analysed after the capture stops (the capture is saved to a file first); there is no in-flight live dashboard of applications, only live packet/byte/drop counters.
* Capture timestamps are taken from the file/driver; files with non-monotonic timestamps are processed in file order and flow expiry may differ from a time-sorted run.

## Filtering

* "Blocking" means excluding packets from the offline export; no system firewall or active interference exists (by design).
* Streaming mode decides per packet, so the first packets of a connection (before its Client Hello) are retained; use the default two-pass mode for complete connections.
* Rules evaluate the flow's *final* classification in two-pass mode; a flow re-used by another application later (same 5-tuple) would be labelled by the last evidence.

## Scale

* The packet list kept in memory is limited (default 2 000 000 packets, ≈300 MB); statistics and exports always cover every packet. The flow list is limited to 500 000 flows.
* Throughput scales to about 2× with worker threads (serial reader/sink stages); see `BENCHMARKS.md`.
* The GUI packet table sorts by building an index of all rows; sorting 2 million rows by a string column takes a few seconds.

## Platform / tooling

* Windows builds use MinGW GCC (no AddressSanitizer); sanitizers are available with the Linux/macOS and MSVC presets.
* TShark cross-validation runs only when `tshark` is installed; it was not available on the development PC.
* The MSVC and Linux/macOS presets are provided and the code is written portably (C++20, no compiler-specific extensions), but only the MSYS2 UCRT64 GCC configuration was built and tested in this release.
* The GUI is not translated (English only) and has no accessibility review.
