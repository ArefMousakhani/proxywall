"""Packet rewriting and NAT for the Wintun capture experiment. Pure code: no Windows imports.

The adapter holds address A and has an on-link peer B that does not exist. A packet an application sends
into the adapter, ``A:sport -> X:dport``, is written back as ``B:tport -> A:listener``, so the operating
system delivers it to an ordinary listening socket. The listener's reply ``A:listener -> B:tport`` comes out
of the adapter again and is written back as ``X:dport -> A:sport``.
"""

import socket
import struct
import time

ICMP, TCP, UDP = 1, 6, 17
FIN, SYN, RST, ACK = 0x01, 0x02, 0x04, 0x10
DNS_PORT = 53


def checksum(data):
    """Internet checksum (RFC 1071) of ``data``."""
    if len(data) % 2:
        data = bytes(data) + b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data) // 2), data))
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


def adjust_checksum(value, old, new):
    """Checksum after the even-length bytes ``old`` it covers became ``new`` (RFC 1624, equation 3)."""
    total = ~value & 0xFFFF
    for (word,) in struct.iter_unpack("!H", old):
        total += ~word & 0xFFFF
    for (word,) in struct.iter_unpack("!H", new):
        total += word
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return ~total & 0xFFFF


class Packet:
    __slots__ = ("data", "proto", "src", "dst", "sport", "dport", "ihl", "tcp_flags")


def parse(data):
    """An unfragmented IPv4 TCP, UDP or other packet, or None. Addresses are 4 bytes, ports are integers."""
    if len(data) < 20 or data[0] >> 4 != 4:
        return None
    ihl = (data[0] & 0x0F) * 4
    total = int.from_bytes(data[2:4], "big")
    if ihl < 20 or total < ihl or total > len(data):
        return None
    if int.from_bytes(data[6:8], "big") & 0x3FFF:  # more-fragments flag or a fragment offset
        return None
    packet = Packet()
    packet.data = bytes(data[:total])
    packet.proto = data[9]
    packet.src = bytes(data[12:16])
    packet.dst = bytes(data[16:20])
    packet.ihl = ihl
    packet.sport = packet.dport = packet.tcp_flags = 0
    if packet.proto in (TCP, UDP):
        if total < ihl + (20 if packet.proto == TCP else 8):
            return None
        packet.sport, packet.dport = struct.unpack_from("!HH", packet.data, ihl)
        if packet.proto == TCP:
            packet.tcp_flags = packet.data[ihl + 13]
    return packet


def _pseudo_header(data, ihl):
    return data[12:20] + struct.pack("!BBH", 0, data[9], len(data) - ihl)


def checksums_valid(packet):
    """Full verification of the IP and TCP/UDP checksums of a parsed packet."""
    data, ihl = packet.data, packet.ihl
    if checksum(data[:ihl]) != 0:
        return False
    if packet.proto == UDP and data[ihl + 6:ihl + 8] == b"\x00\x00":
        return True
    if packet.proto in (TCP, UDP):
        return checksum(_pseudo_header(data, ihl) + data[ihl:]) == 0
    return True


def rewrite(packet, src, sport, dst, dport, full=False):
    """The bytes of a TCP or UDP ``packet`` with new addresses and ports and correct checksums.

    The default updates the checksums incrementally, which needs them to be correct on input.
    ``full`` recomputes them from scratch.
    """
    out = bytearray(packet.data)
    ihl = packet.ihl
    old = bytes(out[12:20]) + bytes(out[ihl:ihl + 4])
    out[12:16] = src
    out[16:20] = dst
    struct.pack_into("!HH", out, ihl, sport, dport)
    new = bytes(out[12:20]) + bytes(out[ihl:ihl + 4])
    offset = ihl + (16 if packet.proto == TCP else 6)
    before = int.from_bytes(out[offset:offset + 2], "big")
    if full:
        out[10:12] = b"\x00\x00"
        struct.pack_into("!H", out, 10, checksum(out[:ihl]))
    else:
        struct.pack_into("!H", out, 10, adjust_checksum(int.from_bytes(out[10:12], "big"), old[:8], new[:8]))
    if packet.proto == UDP and before == 0:  # the sender computed none (RFC 768)
        return bytes(out)
    if full:
        out[offset:offset + 2] = b"\x00\x00"
        value = checksum(bytes(_pseudo_header(out, ihl)) + bytes(out[ihl:]))
    else:
        value = adjust_checksum(before, old, new)
    if packet.proto == UDP and value == 0:
        value = 0xFFFF
    struct.pack_into("!H", out, offset, value)
    return bytes(out)


def icmp_port_unreachable(packet):
    """ICMP destination-unreachable/port (type 3, code 3) answering ``packet``, or None.

    No error is produced for multicast or broadcast (RFC 1122 section 3.2.2).
    """
    if packet.dst[0] >= 224 or packet.dst[3] == 255:
        return None
    quoted = packet.data[:packet.ihl + 8]
    icmp = bytearray(struct.pack("!BBHI", 3, 3, 0, 0) + quoted)
    struct.pack_into("!H", icmp, 2, checksum(icmp))
    header = bytearray(struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(icmp), 0, 0, 64, ICMP, 0,
                                   packet.dst, packet.src))
    struct.pack_into("!H", header, 10, checksum(header))
    return bytes(header + icmp)


class Flow:
    __slots__ = ("proto", "src", "sport", "dst", "dport", "tport", "listener", "used", "fins", "closed_at")


class NatTable:
    """Flows keyed on (protocol, source, source port, destination, destination port).

    Only the packet thread writes it. Other threads may call :meth:`get`.
    """

    def __init__(self, first=20000, last=65000, tcp_idle=600.0, udp_idle=60.0, linger=30.0):
        self.first, self.last = first, last
        self.tcp_idle, self.udp_idle, self.linger = tcp_idle, udp_idle, linger
        self.flows = {}
        self.ports = {}
        self._next = first

    def __len__(self):
        return len(self.flows)

    def get(self, proto, tport):
        return self.ports.get((proto, tport))

    def find(self, proto, src, sport, dst, dport):
        return self.flows.get((proto, src, sport, dst, dport))

    def add(self, proto, src, sport, dst, dport, listener, now):
        """A new flow with its own translated port, or None when every port is taken."""
        for _ in range(self.last - self.first + 1):
            tport = self._next
            self._next = self.first if tport >= self.last else tport + 1
            if (proto, tport) not in self.ports:
                break
        else:
            return None
        flow = Flow()
        flow.proto, flow.src, flow.sport, flow.dst, flow.dport = proto, src, sport, dst, dport
        flow.tport, flow.listener, flow.used = tport, listener, now
        flow.fins, flow.closed_at = 0, None
        self.flows[(proto, src, sport, dst, dport)] = flow
        self.ports[(proto, tport)] = flow
        return flow

    def seen(self, flow, tcp_flags, from_listener, now):
        flow.used = now
        if tcp_flags & SYN and not tcp_flags & ACK:
            flow.fins, flow.closed_at = 0, None
        if tcp_flags & FIN:
            flow.fins |= 2 if from_listener else 1
        if tcp_flags & RST or flow.fins == 3:
            flow.closed_at = now

    def expire(self, held=frozenset(), now=None):
        """Drop closed and idle flows. A flow whose (protocol, translated port) is ``held`` stays."""
        now = time.monotonic() if now is None else now
        gone = []
        for key, flow in list(self.flows.items()):
            if (flow.proto, flow.tport) in held:
                continue
            idle = self.tcp_idle if flow.proto == TCP else self.udp_idle
            if (flow.closed_at is not None and now - flow.closed_at >= self.linger) or now - flow.used >= idle:
                del self.flows[key]
                del self.ports[(flow.proto, flow.tport)]
                gone.append(flow)
        return gone


class Translator:
    """Decides what is written back into the adapter for each packet read from it."""

    def __init__(self, a, b, relay_port, dns_port, table=None):
        self.a, self.b = socket.inet_aton(a), socket.inet_aton(b)
        self.relay_port, self.dns_port = relay_port, dns_port
        self.table = table if table is not None else NatTable()
        self.full_checksums = False
        self.counters = {"not-ipv4-or-fragment": 0, "other-source": 0, "other-protocol": 0, "no-flow": 0,
                         "rejected-udp": 0, "out": 0, "back": 0, "ports-exhausted": 0}

    def _drop(self, why):
        self.counters[why] += 1
        return None

    def translate(self, data, now=None):
        """The packet to write back, or None to drop."""
        now = time.monotonic() if now is None else now
        packet = parse(data)
        if packet is None:
            return self._drop("not-ipv4-or-fragment")
        if packet.src != self.a:
            return self._drop("other-source")
        if packet.proto not in (TCP, UDP):
            return self._drop("other-protocol")
        if packet.dst == self.b and packet.sport in (self.relay_port, self.dns_port):
            return self._reply(packet, now)
        if packet.dport == DNS_PORT:
            listener = self.dns_port
        elif packet.proto == TCP:
            listener = self.relay_port
        else:
            self.counters["rejected-udp"] += 1
            return icmp_port_unreachable(packet)
        flow = self.table.find(packet.proto, packet.src, packet.sport, packet.dst, packet.dport)
        if flow is None:
            # A TCP flow starts with a SYN only, so a leftover segment cannot create one.
            if packet.proto == TCP and packet.tcp_flags & (SYN | ACK | RST) != SYN:
                return self._drop("no-flow")
            flow = self.table.add(packet.proto, packet.src, packet.sport, packet.dst, packet.dport, listener, now)
            if flow is None:
                return self._drop("ports-exhausted")
        self.table.seen(flow, packet.tcp_flags, False, now)
        self.counters["out"] += 1
        return rewrite(packet, self.b, flow.tport, self.a, flow.listener, self.full_checksums)

    def _reply(self, packet, now):
        flow = self.table.get(packet.proto, packet.dport)
        if flow is None or flow.listener != packet.sport:
            return self._drop("no-flow")
        self.table.seen(flow, packet.tcp_flags, True, now)
        self.counters["back"] += 1
        return rewrite(packet, flow.dst, flow.dport, flow.src, flow.sport, self.full_checksums)

    def lookup(self, proto, peer_ip, peer_port):
        """The flow behind a peer of one of the listeners, or None for a peer that was not captured."""
        if socket.inet_aton(peer_ip) != self.b:
            return None
        return self.table.get(proto, peer_port)


# -- DNS -----------------------------------------------------------------------------------------------

def dns_question(query):
    """(lower-case name, type, end of the question) of a one-question DNS query, or None."""
    if len(query) < 17 or query[2] & 0x80 or query[4:6] != b"\x00\x01":
        return None
    labels, offset = [], 12
    while offset < len(query) and query[offset]:
        length = query[offset]
        if length > 63 or offset + 1 + length > len(query):
            return None
        labels.append(query[offset + 1:offset + 1 + length].decode("latin-1"))
        offset += 1 + length
    if offset + 5 > len(query):
        return None
    qtype = int.from_bytes(query[offset + 1:offset + 3], "big")
    return ".".join(labels).lower(), qtype, offset + 5


def dns_answer(query, address=None, truncated=False):
    """A response to ``query``: one A record holding ``address``, or an empty answer. None if unreadable."""
    question = dns_question(query)
    if question is None:
        return None
    _name, qtype, end = question
    record = b""
    if address is not None and qtype == 1:
        record = struct.pack("!HHHIH4s", 0xC00C, 1, 1, 1, 4, socket.inet_aton(address))
    flags = 0x8180 | (0x0200 if truncated else 0)
    return query[:2] + struct.pack("!HHHHH", flags, 1, 1 if record else 0, 0, 0) + query[12:end] + record
