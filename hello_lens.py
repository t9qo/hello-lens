#!/usr/bin/env python3
"""hello-lens: explain TLS handshakes that break after post-quantum rollout.

Reads a capture offline and reports, per connection, how the ClientHello was
split across TCP segments, which segment completes the server name, which
key-exchange groups were offered and which one the server picked.
Standard library only. It never sends packets and never decrypts anything.
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
from collections import Counter
from dataclasses import asdict, dataclass, field
from ipaddress import ip_address

__version__ = "0.1.0"

GROUPS = {
    0x0017: "secp256r1", 0x0018: "secp384r1", 0x0019: "secp521r1",
    0x001D: "x25519", 0x001E: "x448",
    0x0100: "ffdhe2048", 0x0101: "ffdhe3072", 0x0102: "ffdhe4096",
    0x0200: "MLKEM512", 0x0201: "MLKEM768", 0x0202: "MLKEM1024",
    0x11EB: "SecP256r1MLKEM768", 0x11EC: "X25519MLKEM768", 0x11ED: "SecP384r1MLKEM1024",
    0x6399: "X25519Kyber768Draft00",
}
POST_QUANTUM = {0x0200, 0x0201, 0x0202, 0x11EB, 0x11EC, 0x11ED, 0x6399}
VERSIONS = {0x0301: "TLS1.0", 0x0302: "TLS1.1", 0x0303: "TLS1.2", 0x0304: "TLS1.3"}
EXT_SNI, EXT_GROUPS, EXT_ALPN, EXT_VERSIONS, EXT_KEY_SHARE, EXT_ECH = 0, 10, 16, 43, 51, 0xFE0D
# RFC 8446 section 4.1.3: a ServerHello with this random is a HelloRetryRequest.
HRR_RANDOM = bytes.fromhex("cf21ad74e59a6111be1d8c021e65b891c2a211167abb8c5e079e09e2c8a8339c")
MAX_HELLO = 1 << 17  # refuse to buffer more than this per direction


class CaptureError(ValueError):
    pass


# --------------------------------------------------------------------------
# Capture files
# --------------------------------------------------------------------------


def read_packets(data):
    """Yield (link type, frame) from pcap or pcapng bytes."""
    magic = data[:4]
    if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1"):
        yield from _pcap(data, "<")
    elif magic in (b"\xa1\xb2\xc3\xd4", b"\xa1\xb2\x3c\x4d"):
        yield from _pcap(data, ">")
    elif magic == b"\x0a\x0d\x0d\x0a":
        yield from _pcapng(data)
    else:
        raise CaptureError("not a pcap or pcapng file")


def _pcap(data, order):
    if len(data) < 24:
        raise CaptureError("truncated pcap header")
    link = struct.unpack_from(order + "I", data, 20)[0] & 0x0FFFFFFF
    pos = 24
    while pos + 16 <= len(data):
        size = struct.unpack_from(order + "I", data, pos + 8)[0]
        yield link, data[pos + 16:pos + 16 + size]
        pos += 16 + size


def _pcapng(data):
    pos, order, links = 0, "<", []
    while pos + 12 <= len(data):
        if data[pos:pos + 4] == b"\x0a\x0d\x0d\x0a":
            order = "<" if data[pos + 8:pos + 12] == b"\x4d\x3c\x2b\x1a" else ">"
            links = []
        kind, size = struct.unpack_from(order + "II", data, pos)
        if size < 12 or pos + size > len(data):
            return  # a capture cut short is normal; keep what was read
        body = data[pos + 8:pos + size - 4]
        if kind == 1 and len(body) >= 2:
            links.append(struct.unpack_from(order + "H", body)[0])
        elif kind == 6 and len(body) >= 20:
            iface, _, _, captured = struct.unpack_from(order + "IIII", body)
            if iface < len(links):
                yield links[iface], body[20:20 + captured]
        pos += size


# --------------------------------------------------------------------------
# Link, IP and TCP layers
# --------------------------------------------------------------------------


@dataclass
class Segment:
    src: str
    sport: int
    dst: str
    dport: int
    seq: int
    syn: bool
    payload: bytes
    mss: int | None = None  # only announced in SYN segments


def decode(link, frame):
    """Return the TCP segment in a frame, or None if there is none."""
    try:
        packet = _ip_packet(link, frame)
        return _tcp(*packet) if packet else None
    except (struct.error, IndexError):
        return None


def _ip_packet(link, frame):
    if link == 1:  # Ethernet, with any VLAN tags
        pos, kind = 14, struct.unpack_from("!H", frame, 12)[0]
        while kind in (0x8100, 0x88A8):
            kind = struct.unpack_from("!H", frame, pos + 2)[0]
            pos += 4
        if kind not in (0x0800, 0x86DD):
            return None
        frame = frame[pos:]
    elif link == 113:  # Linux cooked v1
        frame = frame[16:]
    elif link == 276:  # Linux cooked v2
        frame = frame[20:]
    elif link in (0, 108):  # BSD loopback
        frame = frame[4:]
    elif link not in (12, 101, 228, 229):  # raw IP
        return None
    if not frame:
        return None
    if frame[0] >> 4 == 4:
        header, total = (frame[0] & 15) * 4, struct.unpack_from("!H", frame, 2)[0]
        if frame[9] != 6 or struct.unpack_from("!H", frame, 6)[0] & 0x3FFF:
            return None  # not TCP, or an IP fragment
        end = total or len(frame)  # total is 0 when the NIC segments
        return frame[12:16], frame[16:20], frame[header:end]
    if frame[0] >> 4 == 6:
        size, following, pos = struct.unpack_from("!H", frame, 4)[0], frame[6], 40
        while following in (0, 43, 60):  # extension headers
            following, length = frame[pos], frame[pos + 1]
            pos += (length + 1) * 8
        if following != 6:
            return None
        return frame[8:24], frame[24:40], frame[pos:40 + size if size else len(frame)]
    return None


def _tcp(src, dst, data):
    sport, dport, seq = struct.unpack_from("!HHI", data)
    size, syn = (data[12] >> 4) * 4, bool(data[13] & 2)
    return Segment(str(ip_address(src)), sport, str(ip_address(dst)), dport, seq, syn,
                   data[size:], _mss(data[20:size]) if syn else None)


def _mss(options):
    pos = 0
    while pos < len(options) and options[pos] != 0:
        if options[pos] == 1:
            pos += 1
            continue
        if options[pos] == 2:
            return struct.unpack_from("!H", options, pos + 2)[0]
        pos += max(2, options[pos + 1])
    return None


@dataclass
class Stream:
    """One direction of a connection, reassembled only until its first hello."""

    base: int | None = None
    chunks: dict = field(default_factory=dict)  # stream offset -> bytes
    sizes: list = field(default_factory=list)  # (offset, length) in arrival order
    done: bool = False
    mss: int | None = None  # what this side said it can receive

    def add(self, seg):
        if seg.syn:
            self.__init__(base=(seg.seq + 1) & 0xFFFFFFFF, mss=seg.mss)
            return
        if self.done or not seg.payload:
            return
        if self.base is None:  # capture started after the handshake opened
            self.base = seg.seq
        offset = (seg.seq - self.base) & 0xFFFFFFFF
        if offset > MAX_HELLO:
            return  # before our start, or far past any hello
        if len(seg.payload) > len(self.chunks.get(offset, b"")):
            self.chunks[offset] = seg.payload
        self.sizes.append((offset, len(seg.payload)))

    def data(self):
        out = bytearray()
        for offset in sorted(self.chunks):
            if offset > len(out):
                break  # a gap: wait for the missing segment
            out += self.chunks[offset][len(out) - offset:] if offset + len(
                self.chunks[offset]) > len(out) else b""
        return bytes(out)


# --------------------------------------------------------------------------
# TLS
# --------------------------------------------------------------------------


def first_handshake(stream):
    """Return (type, body, map from body index to stream offset), or None.

    Handshake messages may span TLS records, so record headers are removed
    while remembering where each byte came from.
    """
    body, where, pos = bytearray(), [], 0
    while pos + 5 <= len(stream):
        kind, major, size = stream[pos], stream[pos + 1], struct.unpack_from("!H", stream, pos + 3)[0]
        if kind != 22 or major != 3:
            return None
        part = stream[pos + 5:pos + 5 + size]
        body += part
        where += range(pos + 5, pos + 5 + len(part))
        pos += 5 + size
        if len(body) >= 4:
            need = 4 + int.from_bytes(body[1:4], "big")
            if len(body) >= need:
                return body[0], bytes(body[:need]), where[:need]
    return None


def is_tls_start(stream):
    return len(stream) < 3 or (stream[0] == 22 and stream[1] == 3)


def _extensions(msg, pos):
    """Yield (type, start, end) with offsets into the handshake message."""
    if pos + 2 > len(msg):
        return
    end = min(len(msg), pos + 2 + struct.unpack_from("!H", msg, pos)[0])
    pos += 2
    while pos + 4 <= end:
        kind, size = struct.unpack_from("!HH", msg, pos)
        yield kind, pos + 4, min(end, pos + 4 + size)
        pos += 4 + size


def is_grease(value):
    return value & 0x0F0F == 0x0A0A and value >> 8 == value & 0xFF


def group_name(value):
    return GROUPS.get(value, f"0x{value:04x}")


def parse_client_hello(msg):
    pos = 4 + 2 + 32
    pos += 1 + msg[pos]
    pos += 2 + struct.unpack_from("!H", msg, pos)[0]
    pos += 1 + msg[pos]
    out = {"sni": None, "sni_end": None, "alpn": [], "versions": [], "groups": [],
           "key_shares": [], "ech": None}
    for kind, a, b in _extensions(msg, pos):
        ext = msg[a:b]
        if kind == EXT_SNI and len(ext) >= 5:
            size = struct.unpack_from("!H", ext, 3)[0]
            out["sni"] = ext[5:5 + size].decode("ascii", "replace")
            out["sni_end"] = a + 5 + size - 1
        elif kind == EXT_ALPN:
            p = 2
            while p < len(ext):
                out["alpn"].append(ext[p + 1:p + 1 + ext[p]].decode("ascii", "replace"))
                p += 1 + ext[p]
        elif kind == EXT_VERSIONS and ext:
            out["versions"] = [v for v in _u16s(ext[1:]) if not is_grease(v)]
        elif kind == EXT_GROUPS:
            out["groups"] = [g for g in _u16s(ext[2:]) if not is_grease(g)]
        elif kind == EXT_KEY_SHARE:
            p = 2
            while p + 4 <= len(ext):
                group, size = struct.unpack_from("!HH", ext, p)
                if not is_grease(group):
                    out["key_shares"].append(group)
                p += 4 + size
        elif kind == EXT_ECH and ext:
            out["ech"] = "outer" if ext[0] == 0 else "inner"
    return out


def parse_server_hello(msg):
    version = struct.unpack_from("!H", msg, 4)[0]
    retry = msg[6:38] == HRR_RANDOM
    pos = 38
    pos += 1 + msg[pos] + 2 + 1
    group = None
    for kind, a, b in _extensions(msg, pos):
        if kind == EXT_VERSIONS and b - a >= 2:
            version = struct.unpack_from("!H", msg, a)[0]
        elif kind == EXT_KEY_SHARE and b - a >= 2:
            group = struct.unpack_from("!H", msg, a)[0]
    return {"version": version, "group": group, "retry": retry}


def _u16s(data):
    return [v for (v,) in struct.iter_unpack("!H", data[:len(data) & ~1])]


# --------------------------------------------------------------------------
# Report
# --------------------------------------------------------------------------


@dataclass
class Handshake:
    client: str
    server: str
    sni: str | None
    hello_bytes: int
    hello_segments: int
    sni_segment: int | None  # 1-based segment that completes the name
    first_segment_sni: bool | None  # would a one-segment parser see it? None: unknown
    offload_suspected: bool  # frame larger than the wire allows: split is hidden
    ech_extension: bool
    pq_offered: bool
    key_shares: list
    groups: list
    versions: list
    alpn: list
    selected_group: str | None = None
    selected_version: str | None = None
    pq_negotiated: bool | None = None
    hello_retry: bool | None = None


def analyse(packets):
    streams, results, servers = {}, {}, {}
    for link, frame in packets:
        seg = decode(link, frame)
        if seg is None:
            continue
        key = (seg.src, seg.sport, seg.dst, seg.dport)
        stream = streams.setdefault(key, Stream())
        if seg.syn:
            # A reused port is a new connection: file the finished one away.
            if key in results:
                results[(*key, len(results))] = results.pop(key)
        stream.add(seg)
        if stream.done or not stream.chunks:
            continue
        data = stream.data()
        if not is_tls_start(data):
            stream.done, stream.chunks = True, {}
            continue
        message = first_handshake(data)
        if message is None:
            continue
        kind, body, where = message
        back = key[2:] + key[:2]
        try:
            if kind == 1:
                results[key] = _client(seg, stream, body, where, streams.get(back))
                if back in servers:
                    _server(results[key], servers.pop(back))
            elif kind == 2:
                hello = parse_server_hello(body)
                if back in results:
                    _server(results[back], hello)
                else:
                    servers[key] = hello
        except (struct.error, IndexError):
            pass  # malformed hello: nothing trustworthy to report
        stream.done, stream.chunks = True, {}
    return list(results.values())


def _client(seg, stream, body, where, peer):
    hello = parse_client_hello(body)
    starts = sorted({o for o, _ in stream.sizes if o <= where[-1]})
    # Retransmissions repeat an offset, so distinct offsets count segments.
    segment_of = lambda offset: sum(s <= offset for s in starts)  # noqa: E731
    sni_segment = segment_of(where[hello["sni_end"]]) if hello["sni_end"] else None
    announced = [s.mss for s in (stream, peer) if s and s.mss]
    limit = min(announced, default=1460)
    offload = any(size > limit for offset, size in stream.sizes if offset <= where[-1])
    in_first = None if sni_segment is None or offload else sni_segment == 1
    return Handshake(
        client=_endpoint(seg.src, seg.sport), server=_endpoint(seg.dst, seg.dport),
        sni=hello["sni"], hello_bytes=len(body), hello_segments=segment_of(where[-1]),
        sni_segment=sni_segment, first_segment_sni=in_first, offload_suspected=offload,
        ech_extension=hello["ech"] is not None,
        pq_offered=any(g in POST_QUANTUM for g in hello["key_shares"]),
        key_shares=[group_name(g) for g in hello["key_shares"]],
        groups=[group_name(g) for g in hello["groups"]],
        versions=[VERSIONS.get(v, f"0x{v:04x}") for v in hello["versions"]],
        alpn=hello["alpn"])


def _server(result, hello):
    result.selected_version = VERSIONS.get(hello["version"], f"0x{hello['version']:04x}")
    result.hello_retry = hello["retry"]
    if hello["group"] is not None:
        result.selected_group = group_name(hello["group"])
        result.pq_negotiated = hello["group"] in POST_QUANTUM
    elif hello["version"] < 0x0304:
        result.pq_negotiated = False


def _endpoint(host, port):
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def summary(rows):
    return {
        "handshakes": len(rows),
        "split_client_hello": sum(r.hello_segments > 1 for r in rows),
        "split_unknown_offload": sum(r.offload_suspected for r in rows),
        "sni_outside_first_segment": sum(r.first_segment_sni is False for r in rows),
        "pq_offered": sum(r.pq_offered for r in rows),
        "pq_negotiated": sum(bool(r.pq_negotiated) for r in rows),
        "no_server_hello": sum(r.selected_version is None for r in rows),
        "ech_extension": sum(r.ech_extension for r in rows),
        "selected_groups": dict(Counter(r.selected_group or "unknown" for r in rows)),
    }


def render(rows):
    lines = []
    for r in rows:
        lines.append(f"{r.client} -> {r.server}  {r.sni or '(no SNI)'}")
        lines.append(f"  ClientHello {r.hello_bytes} bytes in {r.hello_segments} segment(s)"
                     + (f"; name complete in segment {r.sni_segment}" if r.sni_segment else ""))
        lines.append(f"  offered  {', '.join(r.key_shares) or '(no key share)'}")
        if r.selected_version is None:
            lines.append("  selected no ServerHello in this capture")
        else:
            retry = " after HelloRetryRequest" if r.hello_retry else ""
            lines.append(f"  selected {r.selected_group or 'not visible'} ({r.selected_version}){retry}")
        if r.offload_suspected:
            lines.append("  ? frame exceeds the MSS: captured before segmentation offload, so the "
                         "real split is hidden")
        if r.first_segment_sni is False:
            lines.append("  ! a device that reads only the first segment will miss this name")
        if r.ech_extension:
            lines.append("  ~ ECH extension present: real or GREASE, the name above may be a public name")
    s = summary(rows)
    lines.append(f"\n{s['handshakes']} handshakes | {s['split_client_hello']} split | "
                 f"{s['sni_outside_first_segment']} with the name past segment 1 | "
                 f"{s['pq_offered']} offered PQ | {s['pq_negotiated']} negotiated PQ | "
                 f"{s['no_server_hello']} without ServerHello")
    return "\n".join(lines)


def main(argv=None):
    p = argparse.ArgumentParser(prog="hello-lens", description=__doc__.splitlines()[0])
    p.add_argument("capture", help="pcap or pcapng file")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.add_argument("--redact", action="store_true", help="hide names and addresses before sharing")
    p.add_argument("--version", action="version", version=__version__)
    args = p.parse_args(argv)
    try:
        with open(args.capture, "rb") as f:
            rows = analyse(read_packets(f.read()))
    except (OSError, CaptureError) as exc:
        print(f"hello-lens: {exc}", file=sys.stderr)
        return 2
    if args.redact:
        for i, r in enumerate(rows, 1):
            r.client, r.server = f"client-{i}", f"server-{i}"
            r.sni = "redacted" if r.sni else None
    if args.json:
        print(json.dumps({"summary": summary(rows), "handshakes": [asdict(r) for r in rows]}, indent=2))
    else:
        print(render(rows))
    return 0


if __name__ == "__main__":
    sys.exit(main())
