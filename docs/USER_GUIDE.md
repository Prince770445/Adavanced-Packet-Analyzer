# User guide

## 1. Command line (`packet_analyzer`)

```
packet_analyzer analyze <capture> [options]        summary, protocols, applications, filter stats, first flows
packet_analyzer filter <capture> <out.pcap> [opts] apply rules and write the retained packets to a new file
packet_analyzer stats <capture>                    protocol distribution and packet sizes
packet_analyzer apps <capture>                     application statistics, top server names and DNS names
packet_analyzer flows <capture> [--count N]        flow table (0 = all)
packet_analyzer packets <capture> [--count N]      packet list with Info column
packet_analyzer report <capture> --json f --csv base --html f
packet_analyzer rules check <rules.json>           validate and print a rules file
packet_analyzer interfaces                         list capture interfaces (Npcap/libpcap)
packet_analyzer capture <iface|index> -o file.pcap [--duration S] [--max-packets N] [--bpf "expr"]
packet_analyzer version | help
```

Common options: `-r/--rules file.json`, `-o/--output file.pcap`, `--overwrite`, `-t/--threads N` (1 = single-threaded; default automatic),
`-n/--max-packets N`, `-s/--signatures file.json`, `--streaming` / `--two-pass`, `--no-checksums`, `--count N`, `-q`, `-v`,
and the shortcuts `--block-app NAME`, `--block-ip IP|CIDR` (source address), `--block-domain DOMAIN`, `--block-port P`, `--block-protocol NAME` (all repeatable).

Legacy forms of the original project keep working:

```
packet_analyzer input.pcap output.pcap --block-app YouTube --block-ip 192.168.1.50 --lbs 2 --fps 2
packet_analyzer input.pcap 10          (print the first 10 packets)
```

`--lbs`/`--fps` are mapped to worker threads (lbs × fps). Exit codes: 0 ok, 1 error, 2 usage, 3 input file, 4 output file, 5 configuration, 6 cancelled (Ctrl+C).

### Examples

```
# Which applications are in the capture, with confidence?
packet_analyzer apps capture.pcapng

# Remove every YouTube connection (including its DNS lookups) and keep the rest
packet_analyzer filter capture.pcap clean.pcap --block-app YouTube

# Apply a rules file and produce all reports in one go
packet_analyzer report capture.pcap --rules config/example_rules.json --json out.json --csv out --html out.html

# Only the first 100000 packets, 8 workers, no checksum validation
packet_analyzer analyze big.pcap -n 100000 -t 8 --no-checksums

# Packets of flow 12 only (GUI search syntax also works in reports): see the packet explorer
packet_analyzer packets capture.pcap --count 0 | findstr "flow"
```

Reading the output:

* **Confirmed / Inferred** in the applications table counts flows by classification confidence (see `DPI_ENGINE.md`).
* `(C)`/`(I)` after an application name in the flow table = confirmed / inferred.
* `[TCP Retransmission]`, `[TCP Out-Of-Order]`, `[TCP Keep-Alive]` prefixes in the Info column.
* `[EXCLUDED]` marks packets a deny rule removed from the export.
* Warnings (truncated input, corrupt record, list limits) are printed in the summary and included in reports.

## 2. Graphical interface (`packet_analyzer_gui`)

Left navigation: **Dashboard · Packet explorer · Network flows · Applications · Analytics · Rule manager · Settings**.

### Opening a capture
*File → Open capture* (or drag a file onto the window, or pass it on the command line). Analysis runs in the background; the status bar shows pass/packets/flows and the Dashboard updates live. *Analysis → Cancel* stops early and keeps the partial result.

### Dashboard
Cards: total packets, traffic, flows (active / total), detected applications, unique addresses, duration, packets/s, throughput, filtered (retained / excluded), parser warnings; protocol pie and packets-per-bucket timeline. The file format, link type and all warnings are listed under the title.

### Packet explorer
Table with No., time, source, destination, ports, protocol, application (with "(inferred)" when applicable), length and Info. Click a column header to sort (works on millions of rows). Search field:

| Query | Meaning |
|---|---|
| `youtube` | free text: matches address, application, protocol or Info |
| `ip:192.168.1.100` / `src:` / `dst:` | address |
| `port:443` | either port |
| `proto:tls` `app:netflix` `flow:12` `len:66` | exact field match |
| `excluded` / `retained` / `warnings` | filter decision / packets with parser warnings |

Terms combine with AND. Excluded packets are shown with a red background.
Selecting a packet fills the **Packet inspector**: *Decoded layers* (frame, Ethernet/VLAN, IP, TCP/UDP/ICMP/ARP, application layer, filter decision and matched rule), *Hex / ASCII* dump, *Parsing warnings*.

### Network flows
All flows with initiator/responder, protocol, application, confidence (colour coded), packets, bytes, upload/download, duration, TCP state and server name. Filter by text and scope (all / active / completed). The details pane shows timestamps, evidence, retransmissions and HTTP/TLS/DNS metadata. *Show packets of flow* jumps to the packet explorer with `flow:<id>`.

### Applications
Table (packets, bytes, share, flows, confirmed/inferred, upload/download) and a bar chart.

### Analytics
Traffic over time, bandwidth (Mbit/s), protocol pie, application pie, top sources, top destinations, packet size histogram, filtered vs retained. All charts come from the analysis statistics.

### Rule manager
Add / edit / remove / enable-disable rules, set the default action, load/save JSON. The editor validates every field (invalid CIDR, ports, protocol names, times are rejected with a message). *Test rules on current capture* re-runs the analysis and fills the per-rule statistics table (packets and bytes matched). Rules take effect on the next analysis (**F5**) and on exports. See `FILTERING_RULES.md`.

### Settings
Interface selection and capture options (BPF filter, duration, packet limit, promiscuous mode, output folder), worker threads, memory limits (packet list / flow list), checksum validation, offline filtering mode, theme (dark/light), default export folder, signature database path with reload and a read-only view of all applications/domains.

### Export
*File → Export*: filtered capture (PCAP), JSON report, CSV tables (five files), HTML report. Every export uses a Save-As dialog, never overwrites without confirmation, and shows a privacy notice because exports contain addresses and host names.

### Live capture
*Live capture → Start* (needs Npcap/libpcap and an interface selected in Settings) captures to `capture_<date>.pcap` in the configured folder, shows live packet/byte/drop counters on the dashboard, supports *Pause / resume*, and *Stop and analyze* opens the saved file in the analyzer. Rules are applied to the saved capture; nothing is ever injected into or blocked on the network.
