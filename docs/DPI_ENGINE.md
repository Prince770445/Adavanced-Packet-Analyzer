# Deep Packet Inspection engine

## 1. What DPI means here

Classical firewalls look at addresses and ports. Deep packet inspection looks
*inside* the payload for protocol structures. Because most traffic today is
encrypted, the analyzer extracts only the **plaintext metadata that the
protocols expose by design**:

| Source | Where it appears | What it tells |
|---|---|---|
| TLS Server Name Indication (SNI) | ClientHello extension 0 | the host name the client wants (e.g. `www.youtube.com`) |
| TLS ALPN | ClientHello / ServerHello extension 16 | the next protocol (`h2`, `http/1.1`, `h3`) |
| HTTP `Host` header | plaintext HTTP requests | the host name |
| DNS questions and answers | UDP/TCP 53 | which names resolve to which addresses |
| Protocol signatures | first bytes of a payload | which protocol is spoken, regardless of port |
| QUIC long headers | UDP, usually 443 | version and connection ids (the TLS handshake inside is encrypted) |

No decryption, no TLS interception and no key extraction is performed; the
payload after the TLS handshake is treated as opaque.

## 2. Pipeline

```
payload ──► detectApplicationLayer (signatures first, ports as hints)
                 │ AppLayerInfo (TLS/HTTP/DNS/DHCP/QUIC/SSH/... metadata, needs_more_data)
                 ▼
          TcpReassembler (only when a message is incomplete, ≤ 64 KiB per direction)
                 ▼
          Classifier::apply(flow, info)
                 ├─ SNI / Host / QUIC-SNI ──► SignatureDatabase::matchDomain ──► Confirmed
                 ├─ ALPN / User-Agent ──────────────────────────────────────► Inferred
                 ├─ DNS question (DNS flow itself) ─────────────────────────► Inferred (dns-query)
                 └─ DNS answers ──► DnsCache (ordered sink) ──► Classifier::applyDnsCorrelation ──► Inferred
          Classifier::applyPortFallback ──► protocol by port (Inferred), application by port hint (Inferred)
```

The inspection budget is 32 KiB of payload per direction; afterwards packets are
only labelled with the flow's protocol ("TLS continuation data").

## 3. Confidence and evidence

Every flow and every packet carries a `Classification`:

| Confidence | Produced by | Meaning |
|---|---|---|
| **confirmed** | TLS SNI, HTTP Host, QUIC SNI matched a signature | the name was observed in the connection itself |
| **inferred** | ALPN or User-Agent hint, DNS query flow, DNS correlation (the responder address was resolved from a known name earlier in the capture), port hint from the signature file | plausible but indirect; shown as "(inferred)" |
| **unknown** | nothing matched | the evidence field still records the observed name (`tls-sni=foo.example (no signature)`) so a signature can be added |

Rules for correctness:

* A confirmed result is never downgraded by weaker evidence.
* IP addresses alone never classify a flow (shared CDN/cloud addresses would mislabel traffic).
* Ports alone give an *inferred* protocol/application only.
* DNS correlation is computed in capture order by the ordered output stage, so results do not depend on thread timing.
* The DNS lookup flow for `www.youtube.com` is itself labelled "YouTube (inferred, dns-query)" so that a *deny YouTube* rule can also remove the lookups.

## 4. Signature database (`config/app_signatures.json`)

```json
{
  "version": 1,
  "applications": [
    {
      "name": "YouTube",
      "category": "Video streaming",
      "domains": ["youtube.com", "youtu.be", "ytimg.com", "googlevideo.com", "yt3.ggpht.com"],
      "user_agents": ["com.google.android.youtube"],
      "tcp_ports": [],
      "udp_ports": []
    }
  ]
}
```

* `domains` are matched on **DNS label boundaries**: `x.com` matches `x.com` and `api.x.com`, never `netflix.com`; `*.x.com` is accepted as an alias. Among all applications the **longest matching domain wins** (`yt3.ggpht.com` → YouTube although `ggpht.com` → Google).
* A domain may belong to only one application; names, categories and ports are validated when the file is loaded, and an invalid file is rejected with a precise message (the previous database stays active).
* `user_agents` are case-insensitive substrings of the HTTP `User-Agent` header and produce *inferred* results only.
* `tcp_ports` / `udp_ports` are hints for the responder port and produce *inferred* results only.
* The file is searched in `<exe>/config/`, `<exe>/../config/`, the working directory, or given with `--signatures`; without it every application is "unknown" (no hidden built-in list).

The shipped file covers Google, YouTube, Facebook, Instagram, WhatsApp, Telegram, Discord, Netflix, Spotify, Amazon (shopping, Prime Video and AWS infrastructure separated), GitHub, Microsoft, Apple, TikTok, Zoom, X (Twitter), Cloudflare, Reddit, LinkedIn, Twitch, Wikipedia, Snapchat, Pinterest, Dropbox, Slack, Steam, Mozilla, Yahoo, Signal, Ubuntu, Akamai, Fastly, Adobe, Disney+, JioHotstar, SoundCloud, NTP pool and the `example.com` test domains (40 applications, 335 domains).

## 5. Limitations - what encryption hides

| Situation | Effect | How the analyzer reports it |
|---|---|---|
| Encrypted Client Hello (ECH) | the real SNI is encrypted; only the outer public name (often the CDN) or nothing is visible | `tls_ech` counter, evidence "encrypted-client-hello (SNI hidden)", classification only through DNS correlation |
| DNS over HTTPS / TLS | no DNS correlation possible | flows stay unknown unless they carry SNI |
| QUIC / HTTP/3 | Initial packets are protected with keys derived from the connection id; the analyzer decodes headers only | protocol QUIC, application via DNS correlation only |
| VPN / tunnels | inner traffic invisible | classified as the tunnel protocol (unknown application) |
| TLS session resumption without SNI, raw IP traffic, custom protocols | no name | unknown with the port-based protocol guess |
| Shared CDN addresses | one address serves many applications | never used alone for classification |
| Capture started mid-connection | the handshake is missing | state `MID_STREAM`, continuation data only |

These limitations are listed in every report ("limitations" section) so results are never over-stated.

## 6. Flow management

* Key: {lower (address,port), higher (address,port), IP protocol, VLAN} - both directions map to one flow; the initiator is the SYN sender, otherwise the side with the ephemeral port.
* Per flow: packets/bytes per direction (upload = initiator→responder), first/last seen (capture time), TCP state, retransmissions, out-of-order segments, retained/excluded packets, application, confidence, evidence, server name, ALPN, TLS version, User-Agent, DNS query, first HTTP request line.
* Expiry (capture time): TCP established 300 s, handshake 60 s, closed 5 s linger, UDP 120 s, other 60 s; the table is bounded (default 200 000 flows per worker, LRU eviction). Expired flows are reported as completed with their final statistics.
