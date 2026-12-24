"""The experiment's Windows service: packet loop, relay, DNS answerer, control pipe and helper children.

The service control manager starts it as ``python.exe service.py --results DIR --wintun wintun.dll``.
"""

import argparse
import asyncio
import json
import os
import socket
import struct
import sys
import threading
import time
import traceback

import cleanup
import rewrite
import winapi

A, B, NETMASK = "192.0.2.1", "192.0.2.2", "255.255.255.0"
ADAPTER = "ProxyWall"
RELAY_PORT, DNS_PORT, HELPER_PORT = 15000, 15353, 15100
GUARDED_PORTS = (RELAY_PORT, DNS_PORT) + tuple(range(HELPER_PORT, HELPER_PORT + 10))
PIPE = r"\\.\pipe\proxywall-poc"
LOCAL_NET = "203.0.113."                # answered by the relay itself, nothing is sent out
TEST_ZONE = ".proxywall.test"           # names the DNS answerer always answers itself
MARKER_ADDRESS = "203.0.113.53"
ROUTES = ("0.0.0.0/1", "128.0.0.0/1")
STALL_SECONDS = 2.0


def listed_child():
    """The program other than Python that the permit filter names."""
    return os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32", "curl.exe")


def listening_socket(kind, address, port):
    sock = socket.socket(socket.AF_INET, kind)
    try:
        sock.setsockopt(socket.SOL_SOCKET, winapi.SO_EXCLUSIVEADDRUSE, 1)
        sock.bind((address, port))
        if kind == socket.SOCK_STREAM:
            sock.listen(2048)
        sock.setblocking(False)
    except OSError:
        sock.close()
        raise
    return sock


class Datagrams(asyncio.DatagramProtocol):
    def __init__(self, received):
        self.received, self.transport = received, None

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, address):
        self.received(self.transport, data, address)

    def error_received(self, error):
        pass


class Service:
    def __init__(self, args, log):
        self.args, self.log = args, log
        self.translator = rewrite.Translator(A, B, RELAY_PORT, DNS_PORT)
        self.held = set()
        self.captured, self.queries, self.dial_errors = [], [], []
        self.tunnel = self.index = self.thread = None
        self.beat = time.monotonic()
        self.closing = self.stalled = False
        self.forward_dns = True
        self.servers, self.tasks = [], set()

    # -- packets (own thread, the only writer of the NAT table) ------------------------------------------

    def packet_loop(self):
        checked, rejected, expired, reported = 0, 0, time.monotonic(), 0.0
        try:
            while not self.closing:
                self.beat = now = time.monotonic()
                if self.stalled:
                    time.sleep(60)
                    continue
                if now - expired > 5:
                    expired = now
                    self.translator.table.expire(self.held)
                if now - reported > 30:
                    reported = now
                    self.log("packets: %s, flows %d" % (self.translator.counters, len(self.translator.table)))
                for _ in range(256):
                    data = self.tunnel.receive()
                    if data is None:
                        self.tunnel.wait(250)
                        break
                    if checked < 20:
                        packet = rewrite.parse(data)
                        if packet and packet.proto in (rewrite.TCP, rewrite.UDP):
                            checked += 1
                            if not rewrite.checksums_valid(packet) and not self.translator.full_checksums:
                                self.translator.full_checksums = True
                                self.log("adapter packet with incomplete checksum, recomputing: %s" % data.hex())
                    out = self.translator.translate(data)
                    if out is not None:
                        sent = self.tunnel.send(out)
                        if out[9] == rewrite.ICMP and rejected < 10:
                            rejected += 1
                            self.log("ICMP port unreachable written=%s for %s: %s" % (sent, data[:28].hex(), out.hex()))
        except BaseException:
            self.log("packet loop died, exiting\n%s" % traceback.format_exc())
            os._exit(4)

    def monitor(self):
        while not self.closing:
            time.sleep(0.25)
            if time.monotonic() - self.beat > STALL_SECONDS and not self.closing:
                self.log("packet loop stalled for %.0f s, exiting" % STALL_SECONDS)
                os._exit(3)

    # -- relay --------------------------------------------------------------------------------------------

    async def outbound(self, host, port, timeout=10, interface=True):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if interface and not host.startswith("127."):
                winapi.bind_to_interface(sock, self.physical["index"])
            sock.setblocking(False)
            await asyncio.wait_for(asyncio.get_running_loop().sock_connect(sock, (host, port)), timeout)
            return await asyncio.open_connection(sock=sock)
        except BaseException:
            sock.close()
            raise

    @staticmethod
    async def copy(reader, writer):
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
        writer.write_eof()

    async def relay(self, reader, writer):
        peer = writer.get_extra_info("peername")
        flow = self.translator.lookup(rewrite.TCP, peer[0], peer[1])
        if flow is None:
            self.log("relay: aborting unknown peer %s" % (peer,))
            writer.transport.abort()
            return
        destination, port = socket.inet_ntoa(flow.dst), flow.dport
        key = (rewrite.TCP, flow.tport)
        self.held.add(key)
        self.captured.append({"sport": flow.sport, "destination": destination, "port": port, "peer": list(peer)})
        upstream = None
        try:
            if destination.startswith(LOCAL_NET):
                await self.local_answer(reader, writer, "%s:%d %d\n" % (destination, port, flow.sport))
            else:
                try:
                    upstream_reader, upstream = await self.outbound(destination, port)
                except (OSError, asyncio.TimeoutError) as error:
                    self.dial_errors.append("%s:%d %r" % (destination, port, error))
                    self.log("relay: dial %s:%d failed: %r" % (destination, port, error))
                    writer.transport.abort()
                    return
                await asyncio.gather(self.copy(reader, upstream), self.copy(upstream_reader, writer))
        except OSError:
            writer.transport.abort()
        finally:
            self.held.discard(key)
            writer.close()
            if upstream is not None:
                upstream.close()

    async def local_answer(self, reader, writer, greeting):
        """Say what the relay saw, then either send the bytes asked for or wait for the close."""
        writer.write(greeting.encode())
        line = await reader.readline()
        if line.startswith(b"GET "):
            left, chunk = int(line[4:]), bytes(65536)
            while left > 0:
                writer.write(chunk[:left])
                await writer.drain()
                left -= len(chunk)
        else:
            while await reader.read(65536):
                pass

    async def helper(self, _reader, writer):
        writer.write(b"helper\n")
        writer.close()

    # -- DNS ----------------------------------------------------------------------------------------------

    async def resolve(self, query, flow, transport):
        question = rewrite.dns_question(query)
        if question is None:
            return None
        name, qtype, _end = question
        self.queries.append({"name": name, "type": qtype, "to": socket.inet_ntoa(flow.dst), "over": transport})
        if name.endswith(TEST_ZONE):
            return rewrite.dns_answer(query, MARKER_ADDRESS)
        if not (self.forward_dns and self.physical["dns"]):
            return rewrite.dns_answer(query)
        # Everything else goes to the network's own server, so that the runner stays reachable.
        loop = asyncio.get_running_loop()
        reply = loop.create_future()

        def received(_transport, data, _address):
            if not reply.done() and data[:2] == query[:2]:
                reply.set_result(data)

        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        winapi.bind_to_interface(sock, self.physical["index"])
        sock.bind(("0.0.0.0", 0))
        sock.setblocking(False)
        endpoint, _protocol = await loop.create_datagram_endpoint(lambda: Datagrams(received), sock=sock)
        try:
            endpoint.sendto(query, (self.physical["dns"][0], 53))
            data = await asyncio.wait_for(reply, 3)
            return data if len(data) <= 1400 else rewrite.dns_answer(query, truncated=True)
        except asyncio.TimeoutError:
            return None
        finally:
            endpoint.close()

    def dns_datagram(self, transport, data, address):
        flow = self.translator.lookup(rewrite.UDP, address[0], address[1])
        if flow is None:
            return

        async def answer():
            reply = await self.resolve(data, flow, "udp")
            if reply is not None:
                transport.sendto(reply, address)

        task = asyncio.ensure_future(answer())
        self.tasks.add(task)
        task.add_done_callback(self.tasks.discard)

    async def dns_stream(self, reader, writer):
        peer = writer.get_extra_info("peername")
        flow = self.translator.lookup(rewrite.TCP, peer[0], peer[1])
        if flow is None:
            writer.transport.abort()
            return
        key = (rewrite.TCP, flow.tport)
        self.held.add(key)
        try:
            while True:
                size = struct.unpack("!H", await reader.readexactly(2))[0]
                reply = await self.resolve(await reader.readexactly(size), flow, "tcp")
                if reply is None:
                    break
                writer.write(struct.pack("!H", len(reply)) + reply)
        except (OSError, asyncio.IncompleteReadError):
            pass
        finally:
            self.held.discard(key)
            writer.close()

    # -- setup --------------------------------------------------------------------------------------------

    def netsh(self, *args, check=True):
        code, output = cleanup.command(self.log, ["netsh", "interface", "ipv4"] + list(args))
        if check and code:
            raise OSError("netsh %s failed: %s %s" % (" ".join(args), code, output))

    def open_adapter(self):
        self.tunnel = winapi.Wintun(self.args.wintun, self.log)
        self.tunnel.create(ADAPTER)
        self.index = winapi.interface_index(self.tunnel.luid)
        self.log("adapter LUID 0x%016X interface index %d" % (self.tunnel.luid, self.index))
        self.beat = time.monotonic()
        self.thread = threading.Thread(target=self.packet_loop, daemon=True)
        self.thread.start()
        threading.Thread(target=self.monitor, daemon=True).start()
        name = "name=%d" % self.index
        self.netsh("set", "interface", "interface=%d" % self.index, "metric=1", "dadtransmits=0",
                   "routerdiscovery=disabled", check=False)
        self.netsh("set", "address", name, "source=static", "address=" + A, "mask=" + NETMASK)
        self.set_mtu(1500)

    def set_mtu(self, value):
        self.netsh("set", "subinterface", "interface=%d" % self.index, "mtu=%d" % value, "store=active", check=False)

    async def open_listeners(self):
        deadline = time.monotonic() + 30
        while True:
            try:
                relay = listening_socket(socket.SOCK_STREAM, A, RELAY_PORT)
                break
            except OSError as error:  # the address takes a moment to become usable
                if time.monotonic() > deadline:
                    raise
                self.log("waiting for %s: %r" % (A, error))
                await asyncio.sleep(0.5)
        self.servers.append(await asyncio.start_server(self.relay, sock=relay))
        self.servers.append(await asyncio.start_server(
            self.dns_stream, sock=listening_socket(socket.SOCK_STREAM, A, DNS_PORT)))
        loop = asyncio.get_running_loop()
        transport, _protocol = await loop.create_datagram_endpoint(
            lambda: Datagrams(self.dns_datagram), sock=listening_socket(socket.SOCK_DGRAM, A, DNS_PORT))
        self.servers.append(transport)
        self.servers.append(await asyncio.start_server(
            self.helper, sock=listening_socket(socket.SOCK_STREAM, "127.0.0.1", HELPER_PORT)))

    def add_routes(self):
        for prefix in ROUTES:
            self.netsh("add", "route", "prefix=" + prefix, "interface=%d" % self.index, "nexthop=" + B, "metric=1",
                       "store=active")
        self.netsh("set", "dnsservers", "name=%d" % self.index, "source=static", "address=" + B, "register=none",
                   "validate=no")
        cleanup.command(self.log, ["ipconfig", "/flushdns"])

    def delete_routes(self):
        if self.index is None:
            return
        for prefix in ROUTES:
            self.netsh("delete", "route", "prefix=" + prefix, "interface=%d" % self.index, "nexthop=" + B,
                       check=False)
        self.netsh("set", "dnsservers", "name=%d" % self.index, "source=static", "address=none", "validate=no",
                   check=False)
        cleanup.command(self.log, ["ipconfig", "/flushdns"])

    def policy(self, allow_lan, lan_extra):
        sid = winapi.service_sid(cleanup.SERVICE)
        return winapi.filter_policy([sys.executable, listed_child()], sid, self.tunnel.luid, A, GUARDED_PORTS,
                                    allow_lan, lan_extra)

    # -- control pipe -------------------------------------------------------------------------------------

    async def command(self, request):
        name = request["cmd"]
        if name == "ping":
            return {"luid": self.tunnel.luid, "index": self.index, "physical": self.physical,
                    "loop": type(asyncio.get_running_loop()).__name__, "pid": os.getpid()}
        if name == "up":  # order: filters, then routes and DNS (adapter and listeners exist already)
            added = []
            if request.get("filters"):
                policy = self.policy(request.get("allow_lan", True), request.get("lan_extra", []))
                added = await asyncio.to_thread(winapi.wfp_apply, policy, self.log)
            if request.get("routes"):
                await asyncio.to_thread(self.add_routes)
            return {"filters": added}
        if name == "down":
            await asyncio.to_thread(self.delete_routes)
            return {"removed": await asyncio.to_thread(winapi.wfp_remove)}
        if name == "status":
            return {"counters": self.translator.counters, "flows": len(self.translator.table),
                    "full_checksums": self.translator.full_checksums, "captured": len(self.captured),
                    "dial_errors": self.dial_errors[-10:]}
        if name == "seen":
            return {"entries": [c for c in self.captured if c["sport"] == request["sport"]]}
        if name == "queries":
            return {"queries": [q for q in self.queries if q["name"] == request["name"]]}
        if name == "dns_forward":
            self.forward_dns = request["on"]
            return {}
        if name == "mtu":
            await asyncio.to_thread(self.set_mtu, request["value"])
            return {}
        if name == "stall":
            asyncio.get_running_loop().call_later(0.3, setattr, self, "stalled", True)
            return {}
        if name == "dial":
            return await self.dial(request["host"], request["port"], request.get("interface", True))
        if name == "child":
            return await self.child(request["args"])
        raise ValueError("unknown command %r" % name)

    async def dial(self, host, port, interface):
        started = time.monotonic()
        try:
            reader, writer = await self.outbound(host, port, 6, interface)
            try:
                if not host.startswith("127."):
                    writer.write(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
                data = await asyncio.wait_for(reader.read(100), 6)
            finally:
                writer.close()
            return {"reached": bool(data), "data": data[:40].decode("latin-1"),
                    "seconds": time.monotonic() - started}
        except (OSError, asyncio.TimeoutError) as error:
            return {"reached": False, "data": repr(error), "seconds": time.monotonic() - started}

    async def child(self, args):
        process = await asyncio.create_subprocess_exec(
            *args, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT)
        try:
            output, _ = await asyncio.wait_for(process.communicate(), 20)
        except asyncio.TimeoutError:
            process.kill()
            output, _ = await process.communicate()
        return {"code": process.returncode, "output": output.decode("latin-1")[:400]}

    async def control(self, reader, writer):
        try:
            request = json.loads(await reader.readline())
            self.log("control: %s" % request)
            reply = dict(await self.command(request), ok=True)
        except Exception:
            reply = {"ok": False, "error": traceback.format_exc()}
            self.log(reply["error"])
        writer.write(json.dumps(reply).encode() + b"\n")
        writer.close()

    # -- lifecycle ----------------------------------------------------------------------------------------

    async def serve(self, report_running):
        loop = asyncio.get_running_loop()
        self.log("loop %s, python %s, prefix %s, venv %s" % (
            type(loop).__name__, sys.executable, sys.prefix, sys.prefix != sys.base_prefix))
        self.log("service SID %s" % winapi.service_sid(cleanup.SERVICE))
        cleanup.command(self.log, ["sc", "showsid", cleanup.SERVICE])
        self.physical = winapi.physical_interface()  # before the adapter routes exist
        self.log("physical interface %s" % self.physical)
        self.stopping = asyncio.Event()
        self.loop = loop
        await asyncio.to_thread(self.open_adapter)
        await self.open_listeners()

        def pipe_protocol():
            return asyncio.StreamReaderProtocol(asyncio.StreamReader(), self.control)

        pipes = await loop.start_serving_pipe(pipe_protocol, PIPE)
        report_running()
        self.log("running")
        await self.stopping.wait()
        self.log("stopping")
        # Remove: routes and adapter, filters, then listeners.
        await asyncio.to_thread(self.delete_routes)
        self.closing = True
        self.thread.join(5)
        self.tunnel.close()
        await asyncio.to_thread(winapi.wfp_remove)
        for server in self.servers + list(pipes):
            server.close()

    def stop(self):
        loop = getattr(self, "loop", None)
        if loop is not None:
            loop.call_soon_threadsafe(self.stopping.set)

    def main(self, report_running):
        try:
            asyncio.run(self.serve(report_running))
        except BaseException:
            self.log("service failed\n%s" % traceback.format_exc())
            raise


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--results", required=True)
    parser.add_argument("--wintun", required=True)
    args = parser.parse_args()
    log = cleanup.logger(os.path.join(args.results, "service.log"))
    # A service has no console; anything printed or raised must still reach the log.
    sys.stdout = None
    sys.stderr = open(os.path.join(args.results, "service.log"), "a", encoding="utf-8", errors="replace")
    service = Service(args, log)
    try:
        winapi.run_service(cleanup.SERVICE, service.main, service.stop)
    except BaseException:
        log("dispatcher failed\n%s" % traceback.format_exc())
        raise


if __name__ == "__main__":
    main()
