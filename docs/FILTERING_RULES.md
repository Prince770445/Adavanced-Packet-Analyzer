# Filtering rules

Rules decide, for every packet, whether it is **retained** (written to the
filtered export, counted as retained) or **excluded**. They never modify the
original capture and never interfere with live network traffic: "blocking"
in this project means *excluding packets from the offline output*. The
analyzer contains no firewall, injection or active interference code.

## 1. File format (`*.json`)

```json
{
  "version": 1,
  "default_action": "allow",
  "rules": [
    {
      "id": "block-youtube",
      "name": "Block YouTube",
      "description": "Exclude every connection classified as YouTube",
      "enabled": true,
      "priority": 100,
      "action": "deny",
      "match": { "application": ["YouTube"], "min_confidence": "inferred" }
    },
    {
      "id": "block-host",
      "action": "deny",
      "match": { "src_ip": ["192.168.1.50", "10.0.0.0/8", "2001:db8::/32"] }
    },
    {
      "id": "keep-dns",
      "action": "allow",
      "priority": 200,
      "match": { "protocol": ["DNS"] }
    }
  ]
}
```

| Field | Type | Default | Meaning |
|---|---|---|---|
| `id` | string | `rule-N` | unique identifier (shown in statistics and packet details) |
| `name`, `description` | string | id / empty | display |
| `enabled` | bool | true | disabled rules are kept in the file but skipped |
| `priority` | integer | 100 | higher values are evaluated first; equal priorities keep file order |
| `action` | `allow` \| `deny` (aliases permit/accept/forward, block/drop/exclude) | required | |
| `match` | object | `{}` | conditions, all of which must hold (AND). An empty match matches every packet |

`default_action` (allow/deny) applies when no enabled rule matches.

## 2. Match conditions

| Key | Value | Semantics |
|---|---|---|
| `src_ip`, `dst_ip`, `ip` | address or CIDR, string or list (IPv4 and IPv6) | packet source / destination / either |
| `src_port`, `dst_port`, `port` | integer, `"low-high"`, or list | TCP/UDP/SCTP ports |
| `protocol` | name or list: `Ethernet, VLAN, ARP, IPv4, IPv6, ICMP, ICMPv6, TCP, UDP, SCTP, HTTP, TLS (HTTPS), DNS, DHCP, FTP, SSH, SMTP, POP3, IMAP, QUIC, WebSocket, NTP, mDNS, SSDP, SNMP, Telnet` | matches any layer of the packet **or the identified protocol of its flow** (so `TLS` also matches the TCP handshake of a TLS connection) |
| `application` | name or list (case-insensitive, from the signature database) | flow classification; requires `min_confidence` (`inferred` by default, or `confirmed`) |
| `domain` | `example.com` or `*.example.com` (list allowed) | matches the flow's server name (SNI/Host) or DNS query name on label boundaries |
| `min_packet_size`, `max_packet_size` | bytes | original frame length |
| `min_duration`, `max_duration` | seconds | age of the flow at the time of the packet |
| `direction` | `any`, `outbound` (initiator→responder), `inbound` | relative to the flow initiator |
| `time_from`, `time_to` | `"YYYY-MM-DD HH:MM:SS"` (UTC) or epoch seconds | capture timestamp range |

Validation errors (unknown keys, invalid CIDR/port/protocol/time, duplicate ids,
inverted ranges) are reported with the rule number and field;
`packet_analyzer rules check file.json` prints the parsed rules in evaluation order.

## 3. Evaluation

```
for rule in enabled rules sorted by priority desc, file order:
    if every condition matches the packet (with its flow context): decision = rule.action; stop
otherwise decision = default_action
```

Per rule the engine counts matched packets and bytes; totals (evaluated,
retained, excluded, default-action hits) are reported by `analyze`, `filter`,
the reports and the GUI rule manager. The reason for a match (e.g.
`application YouTube (confirmed, tls-sni=www.youtube.com matches youtube.com); port 51234->443`)
is shown per packet in the GUI inspector ("Rule evaluation"); the CLI packet
list marks excluded packets with `[EXCLUDED by <rule-id>]`.

## 4. Streaming vs two-pass

A connection is classified when its first application message is seen (the
TLS Client Hello is typically the 4th packet). In a single streaming pass the
SYN/SYN-ACK/ACK would already have been retained. For files the engine
therefore uses **two passes** automatically whenever a rule references
`application`, `domain`, `protocol` or durations:

| Mode | Behaviour | When |
|---|---|---|
| two-pass (`--two-pass`, default for flow-level rules) | pass 1 learns the final classification of every flow, pass 2 applies the rules with that knowledge: the whole connection is removed | offline files |
| streaming (`--streaming`) | each packet is decided with what is known at that moment | live-like behaviour, large files where a second read is undesirable |

Both modes produce identical results for any thread count.

## 5. Shortcuts

`--block-app NAME`, `--block-ip IP|CIDR` (source address), `--block-domain DOMAIN`,
`--block-port N`, `--block-protocol NAME` create deny rules in memory; they can be
combined with `--rules`. The legacy syntax `input.pcap output.pcap --block-app X` is kept.

## 6. Output guarantees

* The output file is a valid PCAP with the input's link type and timestamp resolution; packets keep their original timestamps, original lengths and order.
* The input file is opened read-only and never changed.
* An existing output file is never overwritten unless `--overwrite` (CLI) or the confirmation dialog (GUI) says so.
* `packets_retained` / `packets_excluded` are recorded per flow; `verify_pcap.py --compare` and `tshark` (if installed) can cross-check the export.
