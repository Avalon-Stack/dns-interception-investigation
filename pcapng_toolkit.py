#!/usr/bin/env python3
"""
pcapng_toolkit.py

A lightweight PCAPNG analysis tool written in pure Python.

The toolkit parses PCAPNG captures directly without external packet
analysis libraries and extracts protocol, conversation, DNS, HTTP,
TLS-record, and throughput information from captured traffic.

Supported protocols:
- Ethernet / VLAN
- IPv4 / IPv6
- TCP / UDP
- DNS (question section parsing)
- HTTP request detection
- TLS record-layer identification
- QUIC traffic identification

See the README for current limitations.

Usage:
    python3 pcapng_toolkit.py capture.pcapng                  # full report
    python3 pcapng_toolkit.py capture.pcapng --ttl-check 9.9.9.9 1.1.1.1
    python3 pcapng_toolkit.py capture.pcapng --throughput 10.0.0.5 1.2.3.4

No third-party dependencies. Python 3.6+.
"""

import argparse
import socket
import struct
import sys
from collections import Counter, defaultdict


# ---------------------------------------------------------------------------
# PCAPNG block parsing
# ---------------------------------------------------------------------------

def read_blocks(path):
    """Yield (block_type, block_body) for every top-level block in the file."""
    with open(path, "rb") as f:
        data = f.read()
    pos = 0
    blocks = []
    while pos < len(data):
        if pos + 8 > len(data):
            break
        btype, blen = struct.unpack_from("<II", data, pos)
        if blen < 12 or pos + blen > len(data):
            break
        body = data[pos + 8:pos + blen - 4]
        blocks.append((btype, body))
        pos += blen
    return blocks


def parse_options(buf, start):
    opts = {}
    pos = start
    while pos + 4 <= len(buf):
        code, length = struct.unpack_from("<HH", buf, pos)
        pos += 4
        if code == 0 and length == 0:
            break
        opts[code] = buf[pos:pos + length]
        pad = (4 - length % 4) % 4
        pos += length + pad
    return opts


# ---------------------------------------------------------------------------
# Ethernet, IP, TCP, UDP, DNS and TLS parsing helpers
# ---------------------------------------------------------------------------

def parse_ethernet(pkt):
    if len(pkt) < 14:
        return None
    etype = struct.unpack_from("!H", pkt, 12)[0]
    off = 14
    if etype == 0x8100:  # 802.1Q VLAN tag
        if len(pkt) < 18:
            return None
        etype = struct.unpack_from("!H", pkt, 16)[0]
        off = 18
    return etype, off


def parse_ipv4(pkt, off):
    if len(pkt) < off + 20:
        return None
    ihl = (pkt[off] & 0x0F) * 4
    ttl = pkt[off + 8]
    proto = pkt[off + 9]
    src = socket.inet_ntoa(pkt[off + 12:off + 16])
    dst = socket.inet_ntoa(pkt[off + 16:off + 20])
    return {"proto": proto, "src": src, "dst": dst, "ttl": ttl,
            "payload_off": off + ihl}


# IPv6 extension-header types.
# Extension-header chains are detected but not traversed.
# Packets containing these headers are counted but not
# dispatched to TCP/UDP parsing.
IPV6_EXTENSION_HEADERS = {0, 43, 44, 50, 51, 60, 135, 139, 140}


def parse_ipv6(pkt, off):
    """Parse the fixed IPv6 header.
Extension-header chains are not currently traversed."""
    if len(pkt) < off + 40:
        return None
    next_header = pkt[off + 6]
    hop_limit = pkt[off + 7]
    src = socket.inet_ntop(socket.AF_INET6, pkt[off + 8:off + 24])
    dst = socket.inet_ntop(socket.AF_INET6, pkt[off + 24:off + 40])
    return {"proto": next_header, "src": src, "dst": dst, "ttl": hop_limit,
            "payload_off": off + 40}


def parse_tcp(pkt, off):
    if len(pkt) < off + 14:
        return None
    sport, dport = struct.unpack_from("!HH", pkt, off)
    data_off = (pkt[off + 12] >> 4) * 4
    flags = pkt[off + 13]
    return {"sport": sport, "dport": dport, "flags": flags,
            "payload_off": off + data_off}


def parse_udp(pkt, off):
    if len(pkt) < off + 8:
        return None
    sport, dport = struct.unpack_from("!HH", pkt, off)
    return {"sport": sport, "dport": dport, "payload_off": off + 8}


def flag_string(flags):
    names = []
    if flags & 0x02: names.append("SYN")
    if flags & 0x10: names.append("ACK")
    if flags & 0x08: names.append("PSH")
    if flags & 0x01: names.append("FIN")
    if flags & 0x04: names.append("RST")
    return ",".join(names) if names else "none"


def http_request_line(payload):
    if len(payload) < 4:
        return None
    if payload[:4] in (b"GET ", b"POST", b"HEAD", b"PUT ", b"HTTP"):
        end = payload.find(b"\r\n")
        line = payload[:end] if end != -1 else payload[:80]
        try:
            return line.decode("latin1")
        except Exception:
            return None
    return None


def parse_dns_name(pkt, pos):
    """Decode a DNS name, following compression pointers (RFC 1035 4.1.4)."""
    labels = []
    jumps = 0
    while pos < len(pkt):
        length = pkt[pos]
        if length == 0:
            break
        if length & 0xC0 == 0xC0:  # compression pointer
            if pos + 1 >= len(pkt):
                break
            pos = ((length & 0x3F) << 8) | pkt[pos + 1]
            jumps += 1
            if jumps > 20:  # guard against malformed/looping pointers
                break
            continue
        pos += 1
        labels.append(pkt[pos:pos + length].decode("latin1", errors="replace"))
        pos += length
    return ".".join(labels)


def parse_dns(payload):
    """Parse a DNS message header and question section. Returns None if it
    doesn't look like a well-formed DNS message."""
    if len(payload) < 12:
        return None
    txid, flags, qd, an, ns, ar = struct.unpack_from("!HHHHHH", payload, 0)
    is_response = bool((flags >> 15) & 1)
    rcode = flags & 0x0F
    pos = 12
    queries = []
    for _ in range(qd):
        name = parse_dns_name(payload, pos)
        p = pos
        # walk forward past the name (without following pointers) to find
        # where qtype/qclass start
        while p < len(payload) and payload[p] != 0 and not (payload[p] & 0xC0 == 0xC0):
            p += payload[p] + 1
        p += 2 if (p < len(payload) and payload[p] & 0xC0 == 0xC0) else 1
        if p + 4 > len(payload):
            break
        qtype, qclass = struct.unpack_from("!HH", payload, p)
        queries.append((name, qtype))
        pos = p + 4
    return {"is_response": is_response, "rcode": rcode, "ancount": an,
            "queries": queries}


# DNS RR type numbers worth naming explicitly when reporting
DNS_TYPE_NAMES = {1: "A", 28: "AAAA", 5: "CNAME", 65: "HTTPS", 15: "MX",
                  16: "TXT", 2: "NS", 6: "SOA", 12: "PTR"}


def tls_record_header(payload):
    """Parse the TLS record-layer header.

Only the 5-byte TLS record header is inspected.
TLS payloads are not decrypted or reassembled.

Without TCP stream reassembly, some mid-stream TCP segments
may resemble TLS record starts and produce false positives.
"""
    if len(payload) < 5:
        return None
    rec_type = payload[0]
    if rec_type not in (0x14, 0x15, 0x16, 0x17):  # not a valid TLS record type
        return None
    version = (payload[1], payload[2])
    declared_len = struct.unpack_from("!H", payload, 3)[0]
    actual_len = len(payload) - 5
    type_name = {0x14: "ChangeCipherSpec", 0x15: "Alert",
                 0x16: "Handshake", 0x17: "ApplicationData"}[rec_type]
    return {"type": type_name, "version": version, "declared_len": declared_len,
            "actual_len": actual_len, "length_consistent": declared_len == actual_len}


# ---------------------------------------------------------------------------
# Capture analysis and statistics collection
# ---------------------------------------------------------------------------

def analyze(path):
    interfaces = {}
    iface_id = 0
    first_ts = None

    proto_counter = Counter()
    flag_counter = Counter()
    convo = defaultdict(lambda: {"packets": 0, "bytes": 0})
    dns_queries = []
    http_lines = []
    tls_records = Counter()
    tls_suspect_false_positives = 0
    ttl_by_src = Counter()
    packets_raw = []  # (rel_t, src, dst, sport, dport, proto, ttl, length)

    def dispatch_l4(ip_proto, src, dst, ttl, payload_off, pkt, rel_t):
        """Handle TCP and UDP traffic for both IPv4 and IPv6 packets."""
        if ip_proto == 6:  # TCP
            proto_counter["TCP"] += 1
            tcp = parse_tcp(pkt, payload_off)
            if tcp is None:
                return
            flag_counter[flag_string(tcp["flags"])] += 1
            payload = pkt[tcp["payload_off"]:]
            packets_raw.append((rel_t, src, dst, tcp["sport"], tcp["dport"],
                                 "TCP", ttl, len(pkt)))
            if tcp["sport"] == 443 or tcp["dport"] == 443:
                proto_counter["TLS/443"] += 1
                rec = tls_record_header(payload)
                if rec:
                    tls_records[rec["type"]] += 1
                    if rec["type"] == "Handshake" and not rec["length_consistent"]:
                        nonlocal tls_suspect_false_positives
                        tls_suspect_false_positives += 1
            if tcp["sport"] == 80 or tcp["dport"] == 80:
                proto_counter["HTTP"] += 1
                line = http_request_line(payload)
                if line:
                    http_lines.append((rel_t, src, dst, line))
            ttl_by_src[src] = ttl

        elif ip_proto == 17:  # UDP
            proto_counter["UDP"] += 1
            udp = parse_udp(pkt, payload_off)
            if udp is None:
                return
            packets_raw.append((rel_t, src, dst, udp["sport"], udp["dport"],
                                 "UDP", ttl, len(pkt)))
            if udp["sport"] == 53 or udp["dport"] == 53:
                proto_counter["DNS"] += 1
                ttl_by_src[src] = ttl
                dns_payload = pkt[udp["payload_off"]:]
                dns = parse_dns(dns_payload)
                if dns and not dns["is_response"]:
                    for name, qtype in dns["queries"]:
                        type_name = DNS_TYPE_NAMES.get(qtype, f"type{qtype}")
                        dns_queries.append((rel_t, src, dst, name, type_name))
            elif udp["sport"] == 443 or udp["dport"] == 443:
                proto_counter["QUIC(443/udp)"] += 1
            else:
                proto_counter["UDP-other"] += 1
        else:
            proto_counter[f"ip-proto-{ip_proto}"] += 1

    for btype, body in read_blocks(path):
        if btype == 0x00000001:  # Interface Description Block
            if len(body) < 8:
                continue
            linktype, _, _ = struct.unpack_from("<HHI", body, 0)
            opts = parse_options(body, 8)
            tsresol = 1e-6
            if 9 in opts and opts[9]:
                v = opts[9][0]
                tsresol = (2 ** -(v & 0x7F)) if (v & 0x80) else (10 ** -v)
            interfaces[iface_id] = {"linktype": linktype, "tsresol": tsresol}
            iface_id += 1

        elif btype == 0x00000006:  # Enhanced Packet Block
            if len(body) < 20:
                continue
            ifid, ts_hi, ts_lo, caplen, _ = struct.unpack_from("<IIIII", body, 0)
            resol = interfaces.get(ifid, {}).get("tsresol", 1e-6)
            ts = ((ts_hi << 32) | ts_lo) * resol
            if first_ts is None:
                first_ts = ts
            rel_t = round(ts - first_ts, 3)
            pkt = body[20:20 + caplen]

            if interfaces.get(ifid, {}).get("linktype", 1) != 1:
                continue
            eth = parse_ethernet(pkt)
            if eth is None:
                continue
            etype, off = eth
            if etype == 0x0806:
                proto_counter["ARP"] += 1
                continue

            if etype == 0x0800:
                ip = parse_ipv4(pkt, off)
                if ip is None:
                    continue
                proto_counter["IPv4"] += 1
                key = tuple(sorted([ip["src"], ip["dst"]]))
                convo[key]["packets"] += 1
                convo[key]["bytes"] += len(pkt)
                dispatch_l4(ip["proto"], ip["src"], ip["dst"], ip["ttl"],
                            ip["payload_off"], pkt, rel_t)

            elif etype == 0x86DD:
                ip6 = parse_ipv6(pkt, off)
                if ip6 is None:
                    continue
                proto_counter["IPv6"] += 1
                key = tuple(sorted([ip6["src"], ip6["dst"]]))
                convo[key]["packets"] += 1
                convo[key]["bytes"] += len(pkt)
                if ip6["proto"] in IPV6_EXTENSION_HEADERS:
                    proto_counter[f"IPv6-ext-header-{ip6['proto']} (not parsed)"] += 1
                    continue
                dispatch_l4(ip6["proto"], ip6["src"], ip6["dst"], ip6["ttl"],
                            ip6["payload_off"], pkt, rel_t)

            else:
                proto_counter[f"other-ethertype-0x{etype:04x}"] += 1
                continue

    return {
        "proto_counter": proto_counter,
        "flag_counter": flag_counter,
        "convo": convo,
        "dns_queries": dns_queries,
        "http_lines": http_lines,
        "tls_records": tls_records,
        "tls_suspect_false_positives": tls_suspect_false_positives,
        "ttl_by_src": ttl_by_src,
        "packets_raw": packets_raw,
        "duration": (packets_raw[-1][0] if packets_raw else 0),
    }


# ---------------------------------------------------------------------------
# Reports
# ---------------------------------------------------------------------------

def print_full_report(results):
    print("=== PROTOCOL HIERARCHY ===")
    for proto, c in results["proto_counter"].most_common():
        print(f"  {proto:25s} {c}")

    print("\n=== TCP FLAG DISTRIBUTION ===")
    for f, c in results["flag_counter"].most_common():
        print(f"  {f:20s} {c}")

    print("\n=== TOP CONVERSATIONS ===")
    convo = sorted(results["convo"].items(), key=lambda x: -x[1]["packets"])
    for (a, b), stats in convo[:15]:
        print(f"  {a:16s} <-> {b:16s}  packets={stats['packets']:6d}  bytes={stats['bytes']}")

    print(f"\n=== HTTP REQUESTS ({len(results['http_lines'])}) ===")
    for rel_t, src, dst, line in results["http_lines"][:30]:
        print(f"  t={rel_t:8.3f}s  {src} -> {dst}  {line}")

    seen = set()
    print(f"\n=== DNS QUERIES ({len(results['dns_queries'])} total, unique shown) ===")
    for rel_t, src, dst, name, type_name in results["dns_queries"]:
        if name not in seen:
            seen.add(name)
            print(f"  t={rel_t:8.3f}s  {src} -> {dst}  {name} ({type_name})")

    print("\n=== TLS RECORD-LAYER HEADERS (type only, not decrypted) ===")
    for rtype, c in results["tls_records"].most_common():
        print(f"  {rtype:18s} {c}")
    if results["tls_suspect_false_positives"]:
        print(f"  NOTE: {results['tls_suspect_false_positives']} 'Handshake' hit(s) had a "
              f"length mismatch -- likely false positives from mid-stream segments, "
              f"not real handshakes. See toolkit docstring for why.")


def ttl_check(results, targets):
    """Display observed TTL/Hop-Limit values for selected IPs."""
    print(f"=== TTL CHECK for {targets} ===")
    for ip in targets:
        ttl = results["ttl_by_src"].get(ip)
        if ttl is None:
            print(f"  {ip}: no packets observed")
            continue
        note = ""
        if ttl >= 60:
            note = "  <- very high/undecremented TTL; consider checking for local interception"
        print(f"  {ip}: TTL={ttl}{note}")


def throughput_report(results, targets, bucket_seconds=5):
    print(f"=== THROUGHPUT (5s buckets) for {targets} ===")
    buckets = defaultdict(lambda: [0, 0])
    for rel_t, src, dst, sport, dport, proto, ttl, length in results["packets_raw"]:
        if src in targets or dst in targets:
            b = int(rel_t // bucket_seconds) * bucket_seconds
            buckets[b][0] += 1
            buckets[b][1] += length
    for b in sorted(buckets):
        pkts, byts = buckets[b]
        kbps = (byts * 8 / 1000) / bucket_seconds
        bar = "#" * int(kbps / 20)
        print(f"  t={b:4d}-{b + bucket_seconds:<4d}s  pkts={pkts:5d}  ~{kbps:7.1f} kbps  {bar}")


# ---------------------------------------------------------------------------

def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("pcapng_file")
    ap.add_argument("--ttl-check", nargs="+", metavar="IP",
                     help="Check TTL on responses from these IPs (interception detection)")
    ap.add_argument("--throughput", nargs="+", metavar="IP",
                     help="Show 5-second throughput buckets for conversations involving these IPs")
    args = ap.parse_args()

    results = analyze(args.pcapng_file)
    print_full_report(results)

    if args.ttl_check:
        print()
        ttl_check(results, args.ttl_check)
    if args.throughput:
        print()
        throughput_report(results, args.throughput)


if __name__ == "__main__":
    main()
