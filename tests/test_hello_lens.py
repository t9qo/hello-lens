import contextlib
import io
import json
import random
import struct
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
import hello_lens as hl  # noqa: E402


def ext(kind, body):
    return struct.pack("!HH", kind, len(body)) + body


def client_hello(name=b"late.example.test", name_first=False, ech=False, pq=True):
    share = struct.pack("!HH", 0x11EC, 1216) + bytes(1216) if pq else b""
    share = struct.pack("!HHB", 0x0A0A, 1, 0) + share + struct.pack("!HH", 0x1D, 32) + bytes(32)
    sni = ext(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name)
    rest = ext(51, struct.pack("!H", len(share)) + share) + ext(43, b"\x04\x0a\x0a\x03\x04")
    rest += ext(21, bytes(200))  # padding, to get past one segment like real clients
    if ech:
        rest += ext(0xFE0D, b"\x00" + bytes(40))
    exts = sni + rest if name_first else rest + sni
    body = b"\x03\x03" + bytes(32) + b"\x00" + b"\x00\x02\x13\x01" + b"\x01\x00"
    body += struct.pack("!H", len(exts)) + exts
    return b"\x01" + len(body).to_bytes(3, "big") + body


def records(msg, size=16384):
    return b"".join(b"\x16\x03\x01" + struct.pack("!H", len(msg[i:i + size])) + msg[i:i + size]
                    for i in range(0, len(msg), size))


def frame(payload, seq, syn=False, mss=None, v6=False, vlan=False):
    options = struct.pack("!BBH", 2, 4, mss) if mss else b""
    tcp = struct.pack("!HHIIBBHHH", 40000, 443, seq & 0xFFFFFFFF, 0, (20 + len(options)) << 2,
                      2 if syn else 16, 0, 0, 0) + options + payload
    if v6:
        ip = struct.pack("!IHBB", 6 << 28, len(tcp), 6, 64) + bytes(15) + b"\x01" + bytes(15) + b"\x02" + tcp
    else:
        ip = struct.pack("!BBHHHBBH", 0x45, 0, 20 + len(tcp), 0, 0, 64, 6, 0) + bytes([10, 0, 0, 1, 10, 0, 0, 2]) + tcp
    kind = b"\x86\xdd" if v6 else b"\x08\x00"
    return 1, bytes(12) + (b"\x81\x00\x00\x05" if vlan else b"") + kind + ip


def stream(data, size=1400, isn=1000, **kw):
    parts = [frame(data[i:i + size], isn + 1 + i, **kw) for i in range(0, len(data), size)]
    return [frame(b"", isn, syn=True, mss=size, **kw)] + parts


class Reassembly(unittest.TestCase):
    def one(self, packets):
        rows = hl.analyse(packets)
        self.assertEqual(len(rows), 1)
        return rows[0]

    def test_name_after_key_share_is_past_first_segment(self):
        row = self.one(stream(records(client_hello())))
        self.assertEqual((row.sni, row.hello_segments, row.sni_segment, row.first_segment_sni),
                         ("late.example.test", 2, 2, False))
        self.assertTrue(row.pq_offered)
        self.assertEqual(row.key_shares, ["X25519MLKEM768", "x25519"])
        self.assertEqual(row.versions, ["TLS1.3"])

    def test_split_hello_does_not_always_hide_the_name(self):
        row = self.one(stream(records(client_hello(name_first=True))))
        self.assertEqual((row.hello_segments, row.sni_segment, row.first_segment_sni), (2, 1, True))

    def test_name_cut_in_half(self):
        data = records(client_hello())
        cut = data.index(b"late.example") + 4
        row = self.one([frame(b"", 9, syn=True, mss=1460), frame(data[:cut], 10), frame(data[cut:], 10 + cut)])
        self.assertEqual((row.sni, row.sni_segment), ("late.example.test", 2))

    def test_order_retransmission_and_sequence_wrap(self):
        syn, *parts = stream(records(client_hello()), size=500, isn=0xFFFFFFFF - 700)
        row = self.one([syn, parts[2], parts[0], parts[0], parts[3], parts[1]] + parts[4:])
        self.assertEqual((row.sni, row.hello_segments), ("late.example.test", len(parts)))

    def test_hello_spread_over_several_tls_records(self):
        self.assertEqual(self.one(stream(records(client_hello(), size=300))).sni, "late.example.test")

    def test_ipv6_vlan_and_midstream_start(self):
        packets = stream(records(client_hello()), v6=True, vlan=True)[1:]
        row = self.one(packets)
        self.assertEqual((row.client, row.sni_segment), ("[::1]:40000", 2))

    def test_missing_segment_reports_nothing(self):
        self.assertEqual(hl.analyse(stream(records(client_hello()))[:2]), [])

    def test_offload_makes_the_split_unknown(self):
        data = records(client_hello())
        row = self.one([frame(b"", 9, syn=True, mss=1400), frame(data, 10)])
        self.assertTrue(row.offload_suspected)
        self.assertIsNone(row.first_segment_sni)

    def test_ech_is_flagged(self):
        self.assertTrue(self.one(stream(records(client_hello(ech=True)))).ech_extension)

    def test_port_reuse_keeps_both_connections(self):
        first = stream(records(client_hello(b"a.test", pq=False)))
        second = stream(records(client_hello(b"b.test", pq=False)), isn=77)
        self.assertEqual([r.sni for r in hl.analyse(first + second)], ["a.test", "b.test"])


class RealCapture(unittest.TestCase):
    """Go crypto/tls client and server, captured on loopback."""

    def rows(self, name):
        data = (HERE / "data" / name).read_bytes()
        return {r.sni.split(".")[0]: r for r in hl.analyse(hl.read_packets(data))}

    def test_negotiation(self):
        rows = self.rows("loopback.pcap")
        self.assertEqual(rows["hybrid"].selected_group, "X25519MLKEM768")
        self.assertTrue(rows["hybrid"].pq_negotiated)
        # Offering a hybrid group is not the same as getting one.
        self.assertTrue(rows["fallback"].pq_offered)
        self.assertFalse(rows["fallback"].pq_negotiated)
        self.assertTrue(rows["retry"].hello_retry)
        self.assertEqual(rows["legacy"].selected_version, "TLS1.2")
        self.assertEqual([rows[n].hello_segments for n in ("hybrid", "classical")], [2, 1])

    def test_offloaded_capture_is_not_called_unsplit(self):
        rows = self.rows("offload.pcap")
        self.assertTrue(rows["hybrid"].offload_suspected)
        self.assertFalse(rows["classical"].offload_suspected)


class Files(unittest.TestCase):
    def test_pcapng(self):
        def block(kind, body):
            body += bytes(-len(body) % 4)
            return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)

        data = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1)) + block(1, struct.pack("<HHI", 1, 0, 0))
        for _, raw in stream(records(client_hello())):
            data += block(6, struct.pack("<IIIII", 0, 0, 0, len(raw), len(raw)) + raw)
        self.assertEqual(hl.analyse(hl.read_packets(data))[0].sni, "late.example.test")

    def test_damaged_input_never_crashes(self):
        rng, good = random.Random(1), (HERE / "data" / "loopback.pcap").read_bytes()
        for _ in range(300):
            data = bytearray(good[:rng.randrange(24, len(good))])
            for _ in range(20):
                data[rng.randrange(24, len(data)) if len(data) > 24 else 0] = rng.randrange(256)
            with contextlib.suppress(hl.CaptureError):
                hl.analyse(hl.read_packets(bytes(data)))

    def test_cli_redacts_and_rejects_other_files(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            self.assertEqual(hl.main([str(HERE / "data" / "loopback.pcap"), "--json", "--redact"]), 0)
        self.assertNotIn("example.test", out.getvalue())
        self.assertNotIn("127.0.0.1", out.getvalue())
        self.assertEqual(json.loads(out.getvalue())["summary"]["pq_negotiated"], 1)
        with tempfile.NamedTemporaryFile() as f, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(hl.main([f.name]), 2)


if __name__ == "__main__":
    unittest.main()
