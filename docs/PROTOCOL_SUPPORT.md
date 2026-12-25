# Protocol support

Every parser reads packet bytes exclusively through `apa::ByteView`, whose
accessors are bounds-checked and return `std::optional`; a malformed header
therefore yields a *warning* on the packet, never a crash. Unknown or
unsupported layers stop decoding at that layer and keep the packet (it is still
counted, indexed and retained by filters unless a rule says otherwise).

## Capture formats

| Format | Supported | Details |
|---|---|---|
| PCAP | yes | magic `A1B2C3D4` (µs) and `A1B23C4D` (ns), both byte orders; per-record validation of `incl_len` (≤ 262144) and file bounds; truncated vs corrupt reported separately with the offset |
| PCAPNG | yes | multiple sections (byte order per section), IDBs with `if_tsresol` (10^-n and 2^-n) and `if_tsoffset`, EPB, obsolete PB, SPB (no timestamp), unknown/custom blocks skipped, block length/trailer validation |
| Export | PCAP | little-endian, µs or ns (follows the input), original timestamps, original lengths and link type preserved; packets of other link types in a multi-interface pcapng are skipped with a warning |
| Live | libpcap API | Npcap (Windows) / libpcap (Linux, macOS) loaded at run time |

## Link layer

| Protocol | Fields | Notes |
|---|---|---|
| Ethernet II | MACs, EtherType | 802.3 length frames (LLC) identified, not decoded |
| 802.1Q / 802.1ad (QinQ) | up to 2 VLAN ids | VLAN id is part of the flow key |
| Linux cooked v1 / v2 | packet type, ARPHRD, source MAC, protocol | |
| BSD/OpenBSD loopback | address family | host/network byte order detected |
| Raw IPv4 / IPv6 | - | DLT 101/228/229 |
| PPP | protocol | IPv4/IPv6 payloads |
| 802.11 (+radiotap) | identified only | frames are counted but not decoded (encryption/LLC-SNAP handling out of scope) |

## Network layer

| Protocol | Fields | Notes |
|---|---|---|
| ARP | opcode, sender/target MAC and IPv4 | |
| IPv4 | version, IHL, DSCP/ECN, total length, id, DF/MF, fragment offset, TTL, protocol, header checksum (validated) | total length used to strip Ethernet padding; non-first fragments carry no transport header; fragments are identified and counted but **not reassembled** |
| IPv6 | traffic class, flow label, payload length, next header, hop limit; extension headers Hop-by-Hop, Routing, Destination, Fragment, AH, Mobility, HIP, Shim6 (chain limited to 8) | ESP stops decoding (encrypted) |
| ICMP / ICMPv6 | type, code, identifier/sequence, description | echo pairs form a flow keyed by identifier |
| IGMP | identified | |

## Transport layer

| Protocol | Fields | Notes |
|---|---|---|
| TCP | ports, seq/ack, flags, window, urgent pointer, options (MSS, window scale, SACK permitted, SACK blocks, timestamps), checksum (validated when the segment is complete) | connection state machine (SYN_SENT, SYN_RECEIVED, ESTABLISHED, FIN_WAIT, CLOSING, CLOSED, RESET, MID_STREAM); retransmissions, out-of-order segments and keep-alives detected per direction; stream reassembly for the first 64 KiB per direction while an application message is incomplete |
| UDP | ports, length, checksum (validated, zero = none) | |
| SCTP | ports | chunks not decoded |

## Application layer

| Protocol | Detection | Extracted |
|---|---|---|
| TLS | record/handshake signature on any port | ClientHello: SNI, ALPN list, offered cipher suites (GREASE removed), legacy and supported versions, session ticket, **ECH presence**; ServerHello: negotiated version, selected cipher, ALPN; record count; handshake messages spanning several records or TCP segments (reassembly) |
| HTTP/1.x | request/response line | method, target, version, status, reason, Host (port stripped), User-Agent, Content-Type, Content-Length, up to 64 headers, WebSocket upgrade |
| DNS (UDP/TCP, mDNS, LLMNR) | header plausibility + ports 53/5353/5355 | id, flags, rcode, questions, answers (A, AAAA, CNAME, NS, PTR, MX, SRV, TXT; others as hex); compression pointers bounded (backwards only, ≤ 16 hops); TCP framing |
| DHCP | BOOTP header + magic cookie | op, message type, xid, client MAC, client/your/server/requested address, server id, host name, vendor class |
| DHCPv6 | ports 546/547 | message type |
| QUIC | long-header invariants + known versions | version, packet type (v1/v2 encoding), DCID/SCID, version negotiation; short headers on 443 labelled; **payload is encrypted and not decoded**, so no SNI from QUIC |
| SSH | identification string | banner, software |
| FTP / SMTP / POP3 / IMAP | command vocabulary / reply codes on standard ports or on flows already identified | command, argument (passwords and credentials replaced by `<hidden>`), reply code, first line |
| WebSocket | after a 101 upgrade on the flow | FIN, opcode, masked, payload length |
| NTP | port 123 + version/mode | version, mode |
| SSDP | port 1900 | request line |
| SNMP | ports 161/162 + ASN.1 sequence | identified |
| Telnet | port 23 + IAC | identified |

Port-based identification (`protocolFromPorts`) is used only as a fallback and is
reported as *inferred*. Payload signatures always win.

## Parser warnings (per packet)

`truncated-capture`, `truncated-header`, `bad-version`, `bad-header-length`, `bad-total-length`,
`bad-checksum`, `trailing-bytes`, `unknown-ethertype`, `unknown-link-type`, `unsupported-ip-protocol`,
`ip-fragment`, `extension-header-chain`, `invalid-option`, `malformed-payload`.
Counts per warning appear in `stats`, reports and the GUI dashboard.
