# Diagnosing Transparent DNS Interception on a Home Network

*A case study built around a custom pcapng analysis tool (`pcapng_toolkit.py`,
included in this repo) written specifically to support this investigation.*

A packet-level investigation into whether a home WiFi network was silently
overriding a manually-configured DNS resolver — built from raw `.pcapng`
analysis, a custom packet parser, and independent OS-level verification.

## TL;DR

I manually set my DNS resolver to Quad9 (9.9.9.9) and Cloudflare (1.1.1.1).
Pages loaded, lookups succeeded — but a packet capture showed every single
response carrying an identical, undecremented TTL of 64, regardless of
which provider supposedly answered. That's the fingerprint of something one
network hop away answering on the real resolver's behalf, not a genuine
multi-hop reply from across the internet. I chased that anomaly through four
independent tests — fake-domain resolution, TLS certificate inspection on
DNS-over-TLS, and a full traceroute — to find out whether my "chosen" DNS
server was real, faked, or something in between.

**Most likely explanation:** my home router runs a transparent local DNS
forwarding cache (common router firmware behavior, e.g. dnsmasq), which
intercepts all port-53 traffic on the LAN regardless of destination,
genuinely forwards it upstream, and answers locally. This fits every piece
of evidence collected (below) without requiring any single test to prove
it outright — but I did not get console access to the router itself, so
this is the best-supported explanation from outside the box, not a
confirmed fact. If it's correct, the answers were never malicious — but
"I configured my own DNS" still didn't mean my queries left the building
unmodified.

## Objective

Determine, using only packet evidence and standard OS tools, whether a
manually-configured DNS server was genuinely being used end-to-end on a
home network, or being silently intercepted/overridden by the local
network operator.

## Environment & Tools

- **Capture tool:** Wireshark, on a Windows host with a Kali Linux VM
  available for additional tooling
- **Analysis tool:** a custom Python pcapng parser
  (`pcapng_toolkit.py`, included in this repo). Standard tools like
  `tshark`/`scapy` weren't available in the analysis sandbox used for this
  writeup, so the parser reads the pcapng block structure directly per the
  format spec. It fully decodes Ethernet, IPv4, IPv6, TCP, and UDP headers,
  parses DNS query names directly from the wire format (RFC 1035,
  including compression-pointer handling), and reads the TLS record-layer
  header (type/version/length — unencrypted by design) to distinguish
  handshake from application-data traffic. It does not decrypt or parse
  TLS handshake contents or application payloads, does not walk IPv6
  extension header chains, and does not do TCP stream reassembly — see
  Limitations below for what that means in practice.
- **Verification tools:** `nslookup`, Windows `tracert`, PowerShell's
  `SslStream` (and the OpenSSL equivalent `openssl s_client`) for
  certificate-level TLS inspection

## Part 1 — Building a Baseline

Before chasing anomalies, I spent several capture sessions learning what
*normal* traffic looks like on this network, so any later deviation would
mean something:

| Session | What it showed |
|---|---|
| Baseline 1 | Windows Update (CTL/patch downloads) + Google service background sync. Clean TCP, no resets/retransmissions. |
| Baseline 2 | Certificate Trust List & CRL refresh traffic, plus Microsoft NCSI connectivity polling every ~30s. This pattern (fixed interval, small payload, repeated outbound packets) initially matched a textbook C2-beaconing signature — until checked against the known-legitimate domain and response content. Good reminder that interval + packet size alone is not sufficient evidence of compromise. |
| Baseline 3 (VPN active) | 97% of all traffic collapsed into one encrypted TCP/443 conversation. Zero visible DNS. Used a 5-second throughput-bucket analysis to infer two distinct active-use periods purely from traffic *shape* (ramp-up/taper bursts vs. a flat streaming-style rate), without ever touching the encrypted payload. Reverse-DNS'd the VPN server's IP to a generic hosting provider PTR record, concluding it was a self-managed VPN rather than a commercial provider (no provider branding in the PTR). |
| Baseline 4 | First appearance of heavy HTTP/3 (QUIC) traffic and DNS query type 65 (HTTPS resource records), used by modern browsers to discover Encrypted Client Hello (ECH) support — i.e., live evidence of the mechanism that closes the classic "SNI leaks the domain even under TLS" metadata gap. This session is also where the DNS anomaly below first surfaced. |

## Part 2 — The Investigation: Is My DNS Server Real?

### The anomaly

Across Baseline 4, every DNS response in the capture came from 9.9.9.9 or
1.1.1.1 — expected, since I'd configured those manually. But pulling the IP
TTL field on those response packets showed something off:

```
responses claiming to be from 1.1.1.1: TTL=64  count=43
responses claiming to be from 9.9.9.9: TTL=64  count=161
```

Identical TTL, zero variance, across two unrelated global providers. A
real round-trip to either provider's actual anycast infrastructure should
lose roughly 1 TTL per hop crossing real internet infrastructure — and the
two providers should not produce *identical* hop counts by coincidence. A
flat, undecremented 64 (Linux's default initial TTL) is the signature of
something one hop away — i.e. the home router — answering directly and
spoofing the source address.

### Test 1 — Fake-domain resolution

A dumb, ad-injecting captive-portal hijack typically can't tell a real
domain from a fake one, and resolves everything to its own page:

```
> nslookup thisisdefinitelyfake91827.invalid 9.9.9.9
Server:  dns9.quad9.net
Address:  9.9.9.9
*** dns9.quad9.net can't find thisisdefinitelyfake91827.invalid: Non-existent domain
```

Clean, correctly-formatted NXDOMAIN. This ruled out a naive hijack —
whatever's answering is RFC-compliant, not faking results.

### Test 2 — TLS certificate inspection on DNS-over-TLS (port 853)

Plain DNS (port 53) has no authentication — anything in the path can
answer on a provider's behalf. DNS-over-TLS can't be faked without the
real provider's private key, so this test bypasses the ambiguity entirely:

```powershell
$tcp = New-Object System.Net.Sockets.TcpClient("9.9.9.9", 853)
$ssl = New-Object System.Net.Security.SslStream($tcp.GetStream(), $false, ({$true}))
$ssl.AuthenticateAsClient("dns.quad9.net")
$cert = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.RemoteCertificate)
Write-Host "Subject: $($cert.Subject)"
Write-Host "Issuer:  $($cert.Issuer)"
```

```
Subject: CN=dns.quad9.net, O=Quad9, L=Zurich, S=Zurich, C=CH
Issuer:  CN=DigiCert Global G3 TLS ECC SHA384 2020 CA1, O=DigiCert Inc, C=US
Valid:   07/01/2025 03:00:00 to 07/28/2026 02:59:59
```

A genuine, currently-valid certificate correctly identifying Quad9. The
real server is definitely reachable. But port 853 and port 53 are
different protocols — a consumer router rule that intercepts port 53 has
no reason to also touch 853. This test proves Quad9 is reachable; it
doesn't prove plain port-53 traffic takes the same path.

### Test 3 — Traceroute

```
> tracert 9.9.9.9
  1     5 ms     9 ms     8 ms  [home gateway]
  2    16 ms    14 ms    80 ms  [ISP local hop]
  3    10 ms     9 ms    11 ms  [ISP aggregation]
  4    14 ms    19 ms    15 ms  [ISP public-internet hop]
  5-7  ...                       [ISP backbone / regional carrier]
  8    15 ms    86 ms   166 ms  pac1.qnbo1.rrdns.quad9.net
  9    10 ms    31 ms    14 ms  dns9.quad9.net [9.9.9.9]
Trace complete.
```

A real, multi-hop, legitimate route — including a regional Quad9 anycast
point-of-presence, explaining the consistently low (~10-15ms) latency.
But `tracert` on Windows uses ICMP, not UDP/53 — a port-53-specific
intercept rule has no reason to touch ICMP either. So this test confirms
the real network path exists; it still can't confirm DNS queries use it.

### Conclusion

No single test could fully confirm or deny interception on its own —
each protocol (UDP/53, TCP/853, ICMP) can take a different path through
the same network. Combining all four pieces of evidence (flat TTL,
correct NXDOMAIN, valid DoT certificate, legitimate traceroute) points to
the most consistent explanation: the home router runs a **transparent,
correctly-behaving local DNS forwarding cache**. It intercepts port-53
traffic regardless of configured destination, genuinely forwards queries
upstream, caches results, and answers from one hop away — which explains
every observed symptom without requiring any single test to "prove" the
whole picture alone.

## Key Findings

- A manually-configured DNS resolver is not a guarantee of an end-to-end
  connection to that resolver on a network you don't control — local
  forwarding/caching can sit in the path regardless of what you configure.
- TTL analysis is a lightweight, effective way to detect "something is
  answering closer than it claims to be," even without deep packet
  inspection tools.
- A single test rarely proves a network hypothesis on its own — UDP, TCP,
  and ICMP can each take different paths through middleboxes, so
  corroborating evidence across protocols matters more than any one result.
- Plaintext DNS offers no authentication; DNS-over-TLS/HTTPS (validated by
  certificate) is the only way to actually confirm you're talking to the
  resolver you intended.
- Pattern-matching alone (fixed-interval small packets = "beaconing") is
  insufficient without checking the destination's legitimacy — demonstrated
  twice in this project, once with Microsoft's NCSI service and once while
  evaluating the DNS forwarder itself.

## Skills Demonstrated

Wireshark traffic analysis · binary protocol parsing (pcapng/Ethernet/IP/
TCP/UDP/DNS/TLS from spec) · Python · DNS internals (TTL, record types,
DoT/DoH) · TLS certificate verification · network path diagnostics
(traceroute/ICMP vs. application-layer protocols) · evidence-based
investigative methodology

## Current Limitations

- IPv6 extension header chains (Hop-by-Hop Options, Fragment, Routing,
  etc.) aren't walked — a packet whose first "next header" is one of these
  gets counted but not handed off to TCP/UDP/DNS parsing, rather than risk
  guessing the wrong offset and silently mis-parsing what follows
- No TCP stream reassembly, which has a concrete, observed consequence:
  reading the first byte of each individual TCP segment to classify TLS
  record type means a segment that's a mid-stream *continuation* of an
  earlier record can coincidentally start with the handshake byte (`0x16`)
  and get misclassified. This actually happened during this investigation
  — an earlier pass flagged 6 "handshake" events in one capture that
  turned out, on closer inspection, to all have mismatched record-length
  fields, meaning they were false positives, not real handshakes. The
  released tool now checks the declared length field against the actual
  bytes present and flags that mismatch automatically instead of silently
  trusting the first byte.
- No IP fragmentation handling — a fragmented packet will be read as a
  truncated/malformed one rather than reassembled
- DNS parsing covers the question section (what was queried) and basic
  header flags; it does not parse answer/authority/additional records
- TLS parsing is limited to the unencrypted record-layer header
  (type/version/length) — it does not parse handshake message contents
  (e.g. SNI extraction) or decrypt application data, by design

## Next Steps

The limitations above aren't an exhaustive "this is broken" list so much
as a roadmap, roughly in priority order:

1. **TCP stream reassembly** — the single highest-value upgrade. It would
   eliminate the TLS record false-positive class entirely (no more
   guessing from a single segment's first byte) and unlock real HTTP/TLS
   payload reconstruction across multi-segment messages, the same thing
   Wireshark's "Follow TCP Stream" does under the hood.
2. **IPv6 extension header walking** — straightforward once reassembly
   exists to lean on for testing; mainly a matter of handling each
   extension header type's own next-header-and-length convention.
3. **Full DNS resource record parsing** (answer/authority/additional
   sections) — would allow checking what a resolver actually *returned*,
   not just what was asked, which is directly relevant to extending the
   DNS-interception methodology in this writeup (e.g., comparing returned
   IPs/TTLs against known-good values automatically instead of by hand).

## Repository Structure

```
.
├── README.md              this writeup
├── pcapng_toolkit.py       custom packet capture analysis tool
└── .gitignore              excludes __pycache__/ and raw .pcapng/.pcap files
```

## A Note on Privacy

Before publishing your own version of an investigation like this: redact
or generalize anything that reveals personally-identifying browsing
activity (specific personal project domains, account-linked services,
etc.) — the analysis technique stands on its own without exposing your
actual browsing history. Infrastructure-level details (public DNS
providers, well-known cloud/CDN ranges) are generally fine to leave in,
since they're not personal information.
