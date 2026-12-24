"""Tests of the packet rewriting. They run on any system: python3 poc/windows/test_rewrite.py"""

import socket
import struct
import unittest

import rewrite
from rewrite import ACK, FIN, ICMP, RST, SYN, TCP, UDP

A, B = "192.0.2.1", "192.0.2.2"
RELAY, DNS = 15000, 15353


def reference_checksum(data):
    """Computed differently from the code under test: the one's complement sum is the value mod 0xFFFF."""
    if len(data) % 2:
        data += b"\x00"
    value = int.from_bytes(data, "big")
    folded = value % 0xFFFF or (0xFFFF if value else 0)
    return 0xFFFF - folded


def build(proto, src, sport, dst, dport, payload=b"hello", flags=SYN, udp_checksum=True, fragment=0, options=b""):
    src, dst = socket.inet_aton(src), socket.inet_aton(dst)
    if proto == TCP:
        segment = bytearray(struct.pack("!HHIIBBHHH", sport, dport, 1, 0, 0x50, flags, 8192, 0, 0) + payload)
        offset = 16
    else:
        segment = bytearray(struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload)
        offset = 6
    if proto == TCP or udp_checksum:
        pseudo = src + dst + struct.pack("!BBH", 0, proto, len(segment))
        value = reference_checksum(pseudo + bytes(segment))
        struct.pack_into("!H", segment, offset, value or (0xFFFF if proto == UDP else 0))
    ihl = 20 + len(options)
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x40 | ihl // 4, 0, ihl + len(segment), 7, fragment, 64,
                                   proto, 0, src, dst) + options)
    struct.pack_into("!H", header, 10, reference_checksum(bytes(header)))
    return bytes(header + segment)


class Checked(unittest.TestCase):
    def assertValid(self, data):
        ihl = (data[0] & 15) * 4
        self.assertEqual(reference_checksum(data[:ihl]), 0, "IP checksum")
        body = data[ihl:]
        if data[9] == ICMP:
            self.assertEqual(reference_checksum(body), 0, "ICMP checksum")
            return
        if data[9] == UDP and body[6:8] == b"\x00\x00":
            return
        pseudo = data[12:20] + struct.pack("!BBH", 0, data[9], len(body))
        self.assertEqual(reference_checksum(pseudo + body), 0, "transport checksum")

    def assertEnds(self, data, src, sport, dst, dport):
        packet = rewrite.parse(data)
        self.assertEqual((socket.inet_ntoa(packet.src), packet.sport, socket.inet_ntoa(packet.dst), packet.dport),
                         (src, sport, dst, dport))


class ChecksumTests(Checked):
    def test_rfc1071_example(self):
        self.assertEqual(rewrite.checksum(bytes.fromhex("0001f203f4f5f6f7")), 0x220D)

    def test_odd_length(self):
        for data in (b"", b"\x01", b"\xff\xff\xff", bytes(range(255))):
            self.assertEqual(rewrite.checksum(data), reference_checksum(data))

    def test_rewrite_incremental_and_full_agree_with_reference(self):
        for proto in (TCP, UDP):
            for size in (0, 1, 2, 7, 1459):
                for options in (b"", b"\x01\x01\x01\x01"):
                    original = build(proto, A, 50000, "93.184.216.34", 443, b"\xfe" * size, options=options)
                    packet = rewrite.parse(original)
                    args = (socket.inet_aton(B), 20000, socket.inet_aton(A), RELAY)
                    quick = rewrite.rewrite(packet, *args)
                    self.assertValid(quick)
                    self.assertEqual(quick, rewrite.rewrite(packet, *args, full=True))
                    self.assertEnds(quick, B, 20000, A, RELAY)
                    self.assertEqual(quick[-size:] if size else b"", b"\xfe" * size)

    def test_every_port_keeps_checksums_valid(self):
        packet = rewrite.parse(build(UDP, A, 1234, "8.8.8.8", 53))
        for port in range(0, 65536, 97):
            self.assertValid(rewrite.rewrite(packet, socket.inet_aton(B), port, socket.inet_aton(A), DNS))

    def test_udp_without_checksum_stays_without(self):
        packet = rewrite.parse(build(UDP, A, 1234, "8.8.8.8", 53, udp_checksum=False))
        for full in (False, True):
            out = rewrite.rewrite(packet, socket.inet_aton(B), 2, socket.inet_aton(A), DNS, full)
            self.assertEqual(out[26:28], b"\x00\x00")
            self.assertValid(out)

    def test_checksums_valid(self):
        data = build(TCP, A, 1, B, 2)
        self.assertTrue(rewrite.checksums_valid(rewrite.parse(data)))
        bad = data[:-1] + bytes([data[-1] ^ 1])
        self.assertFalse(rewrite.checksums_valid(rewrite.parse(bad)))


class ParseTests(Checked):
    def test_rejects(self):
        good = build(TCP, A, 1, B, 2)
        self.assertIsNone(rewrite.parse(b""))
        self.assertIsNone(rewrite.parse(good[:30]))
        self.assertIsNone(rewrite.parse(b"\x60" + good[1:]))
        self.assertIsNone(rewrite.parse(build(UDP, A, 1, B, 2, fragment=0x2000)))
        self.assertIsNone(rewrite.parse(build(UDP, A, 1, B, 2, fragment=0x0010)))
        self.assertIsNotNone(rewrite.parse(build(UDP, A, 1, B, 2, fragment=0x4000)))  # don't fragment

    def test_trailing_bytes_are_cut(self):
        data = build(UDP, A, 1, B, 2)
        self.assertEqual(rewrite.parse(data + b"junk").data, data)


class TranslatorTests(Checked):
    def setUp(self):
        self.translator = rewrite.Translator(A, B, RELAY, DNS)

    def test_tcp_there_and_back(self):
        out = self.translator.translate(build(TCP, A, 50000, "93.184.216.34", 443), now=0)
        self.assertValid(out)
        tport = rewrite.parse(out).sport
        self.assertEnds(out, B, tport, A, RELAY)
        flow = self.translator.lookup(TCP, B, tport)
        self.assertEqual((socket.inet_ntoa(flow.dst), flow.dport, flow.sport), ("93.184.216.34", 443, 50000))
        back = self.translator.translate(build(TCP, A, RELAY, B, tport, flags=SYN | ACK), now=0)
        self.assertValid(back)
        self.assertEnds(back, "93.184.216.34", 443, A, 50000)

    def test_shared_source_port_gets_two_translated_ports(self):
        first = rewrite.parse(self.translator.translate(build(TCP, A, 50000, "203.0.113.1", 80), now=0))
        second = rewrite.parse(self.translator.translate(build(TCP, A, 50000, "203.0.113.2", 80), now=0))
        third = rewrite.parse(self.translator.translate(build(TCP, A, 50000, "203.0.113.1", 81), now=0))
        self.assertEqual(len({first.sport, second.sport, third.sport}), 3)
        flow = self.translator.lookup(TCP, B, second.sport)
        self.assertEqual(socket.inet_ntoa(flow.dst), "203.0.113.2")

    def test_port_53_goes_to_dns_wherever_it_was_sent(self):
        for proto in (TCP, UDP):
            for destination in (B, "8.8.8.8", "10.0.0.1"):
                out = self.translator.translate(build(proto, A, 40000, destination, 53), now=0)
                self.assertValid(out)
                packet = rewrite.parse(out)
                self.assertEnds(out, B, packet.sport, A, DNS)
                back = self.translator.translate(build(proto, A, DNS, B, packet.sport, flags=SYN | ACK), now=0)
                self.assertValid(back)
                self.assertEnds(back, destination, 53, A, 40000)

    def test_other_udp_gets_port_unreachable(self):
        data = build(UDP, A, 40000, "1.1.1.1", 443, b"q" * 1200)
        out = self.translator.translate(data, now=0)
        self.assertValid(out)
        self.assertEqual(out[9], ICMP)
        self.assertEqual((socket.inet_ntoa(out[12:16]), socket.inet_ntoa(out[16:20])), ("1.1.1.1", A))
        self.assertEqual(out[20:22], b"\x03\x03")
        self.assertEqual(out[28:], data[:28])
        self.assertEqual(len(self.translator.table), 0)

    def test_no_icmp_for_multicast_or_broadcast(self):
        for destination in ("224.0.0.251", "239.255.255.250", "255.255.255.255", "192.0.2.255"):
            self.assertIsNone(self.translator.translate(build(UDP, A, 5353, destination, 5353), now=0))

    def test_dropped(self):
        self.assertIsNone(self.translator.translate(build(TCP, "10.0.0.5", 1, "1.1.1.1", 80), now=0))
        self.assertIsNone(self.translator.translate(build(TCP, A, 1, "1.1.1.1", 80, flags=ACK), now=0))
        self.assertIsNone(self.translator.translate(build(TCP, A, RELAY, B, 20000, flags=SYN | ACK), now=0))
        self.assertEqual(len(self.translator.table), 0)

    def test_reply_must_come_from_the_flow_listener(self):
        out = self.translator.translate(build(TCP, A, 50000, "1.1.1.1", 80), now=0)
        tport = rewrite.parse(out).sport
        self.assertIsNone(self.translator.translate(build(TCP, A, DNS, B, tport, flags=ACK), now=0))

    def test_unknown_peer_has_no_destination(self):
        out = self.translator.translate(build(TCP, A, 50000, "1.1.1.1", 80), now=0)
        tport = rewrite.parse(out).sport
        self.assertIsNone(self.translator.lookup(TCP, "127.0.0.1", tport))
        self.assertIsNone(self.translator.lookup(TCP, A, tport))
        self.assertIsNone(self.translator.lookup(TCP, B, tport + 1))
        self.assertIsNone(self.translator.lookup(UDP, B, tport))


class ExpiryTests(unittest.TestCase):
    def setUp(self):
        self.translator = rewrite.Translator(A, B, RELAY, DNS, rewrite.NatTable(tcp_idle=100, udp_idle=10, linger=5))
        self.table = self.translator.table

    def open(self, proto=TCP, sport=50000):
        out = self.translator.translate(build(proto, A, sport, "1.1.1.1", 53 if proto == UDP else 80), now=0)
        return rewrite.parse(out).sport

    def close(self, tport, now):
        self.translator.translate(build(TCP, A, 50000, "1.1.1.1", 80, flags=FIN | ACK), now=now)
        self.translator.translate(build(TCP, A, RELAY, B, tport, flags=FIN | ACK), now=now)

    def test_closed_after_both_sides(self):
        tport = self.open()
        self.translator.translate(build(TCP, A, 50000, "1.1.1.1", 80, flags=FIN | ACK), now=1)
        self.assertEqual(self.table.expire(now=50), [])
        self.translator.translate(build(TCP, A, RELAY, B, tport, flags=FIN | ACK), now=50)
        self.assertEqual(self.table.expire(now=54), [])
        self.assertEqual(len(self.table.expire(now=55)), 1)
        self.assertIsNone(self.table.get(TCP, tport))

    def test_reset_closes(self):
        self.open()
        self.translator.translate(build(TCP, A, 50000, "1.1.1.1", 80, flags=RST), now=1)
        self.assertEqual(len(self.table.expire(now=6)), 1)

    def test_idle(self):
        self.open(TCP)
        self.open(UDP, 40000)
        self.assertEqual([flow.proto for flow in self.table.expire(now=11)], [UDP])
        self.assertEqual([flow.proto for flow in self.table.expire(now=101)], [TCP])

    def test_never_while_held(self):
        tport = self.open()
        self.close(tport, 1)
        self.assertEqual(self.table.expire({(TCP, tport)}, now=10_000), [])
        self.assertEqual(len(self.table.expire(now=10_000)), 1)

    def test_new_syn_reopens(self):
        tport = self.open()
        self.close(tport, 1)
        self.assertEqual(self.open(), tport)
        self.assertEqual(self.table.expire(now=50), [])

    def test_ports_are_unique_and_run_out(self):
        table = rewrite.NatTable(first=1000, last=1002)
        ports = [table.add(TCP, b"a", n, b"b", 1, RELAY, 0).tport for n in range(3)]
        self.assertEqual(sorted(ports), [1000, 1001, 1002])
        self.assertIsNone(table.add(TCP, b"a", 9, b"b", 1, RELAY, 0))
        self.assertIsNotNone(table.add(UDP, b"a", 9, b"b", 1, DNS, 0))


class DnsTests(unittest.TestCase):
    QUERY = struct.pack("!6H", 0x1234, 0x0100, 1, 0, 0, 0) + b"\x03Abc\x04test\x00\x00\x01\x00\x01"

    def test_question(self):
        self.assertEqual(rewrite.dns_question(self.QUERY)[:2], ("abc.test", 1))
        self.assertIsNone(rewrite.dns_question(self.QUERY[:14]))

    def test_answer(self):
        answer = rewrite.dns_answer(self.QUERY, "203.0.113.53")
        self.assertEqual(answer[:2], b"\x12\x34")
        self.assertEqual(struct.unpack("!5H", answer[2:12]), (0x8180, 1, 1, 0, 0))
        self.assertEqual(answer[-4:], socket.inet_aton("203.0.113.53"))

    def test_other_types_are_empty(self):
        query = self.QUERY[:-4] + b"\x00\x1c\x00\x01"
        self.assertEqual(struct.unpack("!5H", rewrite.dns_answer(query, "203.0.113.53")[2:12]), (0x8180, 1, 0, 0, 0))


if __name__ == "__main__":
    unittest.main()
