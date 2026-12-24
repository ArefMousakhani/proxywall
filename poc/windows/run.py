"""Run the proofs of the Windows experiment and write what happened.

python run.py group NAME --results DIR --wintun wintun.dll
python run.py summary --results DIR

Each group installs the service afresh and removes everything when it ends. A detached watchdog runs
cleanup.py after five minutes unless a later group has started its own. Every check that something is
blocked first shows the same action succeeding without the filters.
"""

import argparse
import contextlib
import json
import os
import platform
import re
import shutil
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import traceback

import cleanup
import service as svc
import winapi

HERE = os.path.dirname(os.path.abspath(__file__))
WATCHDOG_SECONDS = 300
STRETCH_SECONDS = 55          # a fully blocked stretch must stay under 60 s
FAST = 3.5                    # seconds within which blocked traffic has to fail
WEB = "1.1.1.1"               # answers plain HTTP on 80 and QUIC on 443
SPEED_HOST = "speed.cloudflare.com"
SPEED_BYTES = 25_000_000
IPV6_TARGET = "2606:4700:4700::1111"
CONTAINER_IMAGE = "mcr.microsoft.com/windows/nanoserver:ltsc2025"
TITLES = {
    "1": "TCP to an arbitrary address reaches the relay with its destination",
    "2": "OS resolver and 8.8.8.8:53 are answered by our code",
    "3": "relay dial reaches the internet and does not loop",
    "4": "only the service and its listed child get out",
    "5": "no DNS leak to the physical interface's own server with Allow LAN",
    "6": "service killed: blocked, filters survive, a second process restores",
    "7": "adapter recreated under old filters: captured or blocked",
    "8": "a connection opened before the filters is cut",
    "9": "blocked traffic fails in under 3.5 s",
    "10": "loopback guard on the helper port",
    "11": "one Proactor loop: accept, UDP, subprocess and named pipe together",
    "12": "1,000 connections at once, each with its destination",
    "13": "throughput",
    "14": "no IPv6 leak",
    "15": "forwarded (container) traffic is blocked",
    "16": "no port 53 on the physical interface during 2 and 5",
}


class Unproven(Exception):
    """The runner cannot show this either way."""


class Results:
    def __init__(self, directory):
        self.path = os.path.join(directory, "results.json")

    def load(self):
        try:
            with open(self.path, encoding="utf-8") as stream:
                return json.load(stream)
        except FileNotFoundError:
            return []

    def add(self, proof, status, evidence, seconds=0.0):
        entries = self.load()
        entries.append({"proof": proof, "title": TITLES.get(proof.split("-")[0], ""), "status": status,
                        "seconds": round(seconds, 2), "evidence": evidence})
        with open(self.path + ".tmp", "w", encoding="utf-8") as stream:
            json.dump(entries, stream, indent=1, default=str)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(self.path + ".tmp", self.path)


# -- ordinary-process actions (this process has no service SID) -----------------------------------------

def connect(host, port, interface=None, timeout=6, source_port=None):
    """(socket or None, description) of a TCP connection made the way any program would."""
    family = socket.AF_INET6 if ":" in host else socket.AF_INET
    sock = socket.socket(family, socket.SOCK_STREAM)
    started = time.monotonic()
    try:
        if interface is not None:
            winapi.bind_to_interface(sock, interface)
        if source_port is not None:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind(("0.0.0.0", source_port))
        sock.settimeout(timeout)
        sock.connect((host, port))
    except OSError as error:
        sock.close()
        return None, {"reached": False, "error": repr(error), "seconds": round(time.monotonic() - started, 2)}
    return sock, {"reached": True, "sport": sock.getsockname()[1], "seconds": round(time.monotonic() - started, 2)}


def probe(host=WEB, port=80, interface=None, timeout=6):
    """Connect, send an HTTP HEAD and wait for an answer."""
    started = time.monotonic()
    sock, result = connect(host, port, interface, timeout)
    if sock is None:
        return result
    with sock:
        try:
            sock.sendall(b"HEAD / HTTP/1.0\r\nHost: " + host.encode() + b"\r\n\r\n")
            data = sock.recv(100)
            result.update(reached=bool(data), data=data[:40].decode("latin-1"))
        except OSError as error:
            result.update(reached=False, error=repr(error))
    result["seconds"] = round(time.monotonic() - started, 2)
    return result


def udp(server, port, payload, interface=None, timeout=4):
    """One datagram on a connected socket and one recv(); what connect, send and recv each did, with timings.

    The recv() is a plain blocking one, not behind select(): an ICMP port unreachable surfaces there as
    WSAECONNRESET (10054).
    """
    started = time.monotonic()
    result = {"reached": False}

    def note(step, outcome):
        result[step] = "%s at %.2f s" % (outcome, time.monotonic() - started)

    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        step = "connect"
        try:
            if interface is not None:
                winapi.bind_to_interface(sock, interface)
            sock.connect((server, port))
            note(step, "ok")
            step = "send"
            note(step, "%d bytes accepted" % sock.send(payload))
            step, box = "recv", {}

            def receive():
                try:
                    box["data"] = sock.recv(4096)
                except OSError as error:
                    box["error"] = error

            thread = threading.Thread(target=receive, daemon=True)
            thread.start()
            thread.join(timeout)
            if "error" in box:
                raise box["error"]
            if "data" not in box:
                raise TimeoutError("timed out")
            note(step, "%d bytes" % len(box["data"]))
            result.update(reached=True, data=box["data"])
        except OSError as error:
            note(step, repr(error))
            result["error"] = repr(error)
        result["seconds"] = round(time.monotonic() - started, 2)
    return result


def dns(server, name, interface=None):
    """Send an A query; "address" is the last four bytes of an answer that has a record."""
    query = os.urandom(2) + struct.pack("!5H", 0x0100, 1, 0, 0, 0)
    query += b"".join(bytes([len(part)]) + part.encode() for part in name.split(".")) + b"\x00\x00\x01\x00\x01"
    result = udp(server, 53, query, interface)
    data = result.pop("data", None)
    if data is not None:
        result["answers"] = int.from_bytes(data[6:8], "big")
        result["address"] = socket.inet_ntoa(data[-4:]) if result["answers"] else None
    return result


def quic_probe(interface=None):
    """A QUIC packet of an unknown version: a server answers with version negotiation (RFC 9000 section 6)."""
    packet = b"\xc0\x1a\x2a\x3a\x4a\x08" + os.urandom(8) + b"\x08" + os.urandom(8)
    result = udp(WEB, 443, packet.ljust(1200, b"\x00"), interface)
    result.pop("data", None)
    return result


def resolve(name):
    """The OS resolver, with a limit."""
    found = {}

    def work():
        try:
            found["address"] = socket.getaddrinfo(name, 80, socket.AF_INET, socket.SOCK_STREAM)[0][4][0]
        except OSError as error:
            found["error"] = repr(error)

    thread = threading.Thread(target=work, daemon=True)
    thread.start()
    thread.join(20)
    return dict(found) or {"error": "no answer in 20 s"}


def read_line(sock):
    data = b""
    while not data.endswith(b"\n"):
        chunk = sock.recv(1)
        if not chunk:
            break
        data += chunk
    return data.decode("latin-1").strip()


def keepalive_request(sock):
    """One HTTP/1.1 request and its whole response on an open connection."""
    sock.sendall(b"GET / HTTP/1.1\r\nHost: one.one.one.one\r\nConnection: keep-alive\r\n\r\n")
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(4096)
        if not chunk:
            raise OSError("closed by the other side")
        data += chunk
    head, body = data.split(b"\r\n\r\n", 1)
    length = re.search(rb"(?i)\r\ncontent-length:\s*(\d+)", head)
    while length and len(body) < int(length.group(1)):
        chunk = sock.recv(4096)
        if not chunk:
            break
        body += chunk
    return head.decode("latin-1")


def rate(sock, seconds=8):
    """Read until the end or for ``seconds``."""
    total, started = 0, time.monotonic()
    sock.settimeout(seconds)
    while time.monotonic() - started < seconds:
        data = sock.recv(262144)
        if not data:
            break
        total += len(data)
    elapsed = max(time.monotonic() - started, 1e-3)
    return {"bytes": total, "seconds": round(elapsed, 2), "mbit_per_s": round(total * 8 / elapsed / 1e6, 1)}


# -- the context of one group -----------------------------------------------------------------------------

class Context:
    def __init__(self, args):
        self.directory, self.wintun = os.path.abspath(args.results), os.path.abspath(args.wintun)
        self.log = cleanup.logger(os.path.join(self.directory, "driver.log"))
        self.results = Results(self.directory)
        self.physical = winapi.physical_interface()  # before any adapter route exists
        self.index = self.physical["index"]
        self.protection = None
        self.capture = self.control5 = None
        self.log("physical interface %s" % self.physical)

    def call(self, command, /, timeout=40, **args):
        """One command over the service's control pipe."""
        box = {}

        def work():
            try:
                deadline = time.monotonic() + 5
                while True:
                    try:
                        pipe = open(svc.PIPE, "r+b", buffering=0)
                        break
                    except OSError:
                        if time.monotonic() > deadline:
                            raise
                        time.sleep(0.1)
                with pipe:
                    pipe.write(json.dumps(dict(args, cmd=command)).encode() + b"\n")
                    data = b""
                    while not data.endswith(b"\n"):
                        chunk = pipe.read(65536)
                        if not chunk:
                            break
                        data += chunk
                box["reply"] = json.loads(data)
            except Exception as error:
                box["error"] = error

        thread = threading.Thread(target=work, daemon=True)
        thread.start()
        thread.join(timeout)
        if "reply" not in box:
            raise OSError("control command %s: %r" % (command, box.get("error", "timed out")))
        if not box["reply"].get("ok"):
            raise OSError("control command %s failed: %s" % (command, box["reply"].get("error")))
        return box["reply"]

    def ensure_service(self):
        state = winapi.service_state(cleanup.SERVICE)
        if state is not None and state[0] == winapi.RUNNING:
            return
        self.protection = None
        if state is None:
            command = subprocess.list2cmdline([sys.executable, os.path.join(HERE, "service.py"),
                                               "--results", self.directory, "--wintun", self.wintun])
            winapi.service_install(cleanup.SERVICE, command)
            cleanup.command(self.log, ["netsh", "advfirewall", "firewall", "add", "rule",
                                       "name=" + cleanup.FIREWALL_RULE, "dir=in", "action=allow",
                                       "program=" + sys.executable, "enable=yes", "profile=any"])
            # The ICMP port unreachable the packet loop writes belongs to no program.
            cleanup.command(self.log, ["netsh", "advfirewall", "firewall", "add", "rule",
                                       "name=" + cleanup.FIREWALL_RULE, "dir=in", "action=allow",
                                       "protocol=icmpv4:3,3", "enable=yes", "profile=any"])
            cleanup.command(self.log, ["netsh", "advfirewall", "show", "allprofiles", "state"])
        cleanup.wait_stopped()
        winapi.service_start(cleanup.SERVICE)
        deadline = time.monotonic() + 90
        while True:
            try:
                self.log("service up: %s" % self.call("ping", timeout=10))
                return
            except OSError as error:
                state = winapi.service_state(cleanup.SERVICE)
                if state[0] == winapi.STOPPED or time.monotonic() > deadline:
                    raise OSError("the service did not come up: %s, state %s\n%s"
                                  % (error, state, self.service_log_tail()))
                time.sleep(1)

    def service_log_tail(self):
        try:
            with open(os.path.join(self.directory, "service.log"), encoding="utf-8", errors="replace") as stream:
                return stream.read()[-3000:]
        except OSError as error:
            return repr(error)

    def kill_service(self):
        state = winapi.service_state(cleanup.SERVICE)
        cleanup.command(self.log, ["taskkill", "/F", "/PID", str(state[1])])
        if not cleanup.wait_stopped():
            raise OSError("the service survived taskkill")
        self.protection = None

    def unprotect(self):
        self.ensure_service()
        self.call("down")
        self.protection = None

    def protect(self, filters=True, routes=True, **policy):
        wanted = (filters, routes, sorted(policy.items()))
        self.ensure_service()
        if self.protection == wanted:
            return
        self.unprotect()
        self.call("up", filters=filters, routes=routes, **policy)
        self.protection = wanted
        if routes:
            index, deadline = self.call("ping")["index"], time.monotonic() + 15
            while winapi.best_interface("8.8.8.8") != index:
                if time.monotonic() > deadline:
                    raise OSError("the adapter routes did not take effect")
                time.sleep(0.5)

    @contextlib.contextmanager
    def stretch(self, evidence):
        """Bound a stretch in which ordinary traffic is blocked: the filters are removed when time is up."""
        def expire():
            evidence["stretch_limit_hit"] = True
            self.log("blocked stretch too long, removing the filters")
            try:
                winapi.wfp_remove()
            except Exception:
                self.log(traceback.format_exc())

        timer = threading.Timer(STRETCH_SECONDS, expire)
        timer.daemon = True
        timer.start()
        try:
            yield
        finally:
            timer.cancel()


def verdict(checks, evidence):
    """pass when every named check holds; the failed ones are listed."""
    failed = [name for name, good in checks.items() if not good]
    evidence["failed_checks"] = failed
    return ("fail" if failed else "pass"), evidence


def require_control(evidence, *results):
    """Without the filters the action must work, or blocking it later proves nothing."""
    if not all(item.get("reached") for item in results):
        raise Unproven("the action fails even without the filters: %s" % evidence)


# -- proofs -------------------------------------------------------------------------------------------------

def proof1(ctx):
    ctx.protect()
    evidence = {}
    sock, evidence["test_net"] = connect("203.0.113.7", 4444)
    if sock is not None:
        with sock:
            evidence["relay_saw"] = read_line(sock)
    evidence["public"] = probe()
    seen = ctx.call("seen", sport=evidence["public"].get("sport", 0))["entries"]
    evidence["public_seen"], evidence["status"] = seen, ctx.call("status")
    return verdict({
        "test-net destination": evidence.get("relay_saw") == "203.0.113.7:4444 %s" % evidence["test_net"].get("sport"),
        "public destination": [(e["destination"], e["port"]) for e in seen] == [(WEB, 80)],
    }, evidence)


def proof3(ctx):
    ctx.protect()
    before = ctx.call("status")["captured"]
    evidence = {"answer": probe()}
    time.sleep(1)
    status = ctx.call("status")
    evidence["captured_delta"], evidence["status"] = status["captured"] - before, status
    evidence["seen"] = ctx.call("seen", sport=evidence["answer"].get("sport", 0))["entries"]
    return verdict({"answered by the internet": evidence["answer"]["reached"],
                    "captured once": len(evidence["seen"]) == 1, "no loop": evidence["captured_delta"] < 50}, evidence)


def proof11(ctx):
    ctx.protect()
    evidence = {"loop": ctx.call("ping")["loop"]}
    sock, evidence["accept"] = connect("203.0.113.11", 80)
    if sock is None:
        return "fail", evidence
    with sock:
        greeting = read_line(sock)
        name = "p11-%s%s" % (os.urandom(4).hex(), svc.TEST_ZONE)
        evidence["udp"] = dns("8.8.8.8", name)
        evidence["subprocess"] = ctx.call("child", args=["cmd", "/c", "echo", "hello"])
        evidence["pipe"] = ctx.call("status")
    return verdict({"proactor": evidence["loop"] == "ProactorEventLoop",
                    "peer address": greeting.startswith("203.0.113.11:80 "),
                    "udp": evidence["udp"].get("address") == svc.MARKER_ADDRESS,
                    "subprocess": evidence["subprocess"]["code"] == 0}, evidence)


def proof12(ctx, count=1000):
    ctx.protect()
    sockets, errors = [], []
    with socket.socket() as free:
        free.bind(("0.0.0.0", 0))
        shared = free.getsockname()[1]
    targets = [("203.0.113.10", 5000, shared), ("203.0.113.11", 5000, shared)]
    targets += [("203.0.113.%d" % (1 + i % 200), 6000 + i // 200, None) for i in range(count - 2)]
    deadline = time.monotonic() + 90
    try:
        for host, port, source in targets:
            sock, result = connect(host, port, timeout=10, source_port=source)
            if sock is None:
                errors.append("%s:%d %s" % (host, port, result["error"]))
                if len(errors) > 10 or time.monotonic() > deadline:
                    break
                continue
            sockets.append((sock, host, port, result["sport"]))
        right = 0
        for sock, host, port, sport in sockets:
            try:
                line = read_line(sock)
            except OSError as error:
                line = repr(error)
            if line == "%s:%d %d" % (host, port, sport):
                right += 1
            elif len(errors) <= 20:
                errors.append("%s:%d from %d got %r" % (host, port, sport, line))
        shared_count = sum(1 for _sock, _host, _port, sport in sockets if sport == shared)
        evidence = {"open_at_once": len(sockets), "right_destination": right, "sharing_a_source_port": shared_count,
                    "errors": errors[:20], "status": ctx.call("status")}
    finally:
        for sock, *_rest in sockets:
            sock.close()
    return verdict({"all open": len(sockets) == count, "all right": right == count,
                    "shared source port": shared_count == 2}, evidence)


def capture_start(ctx, label):
    """Capture port 53 on the network cards with pktmon; returns the path of the trace."""
    path = os.path.join(tempfile.gettempdir(), "proxywall-%s.etl" % label)
    cleanup.command(ctx.log, ["pktmon", "stop"])
    cleanup.command(ctx.log, ["pktmon", "filter", "remove"])
    for args in (["filter", "add", "dns", "-p", "53"],
                 ["start", "--capture", "--comp", "nics", "--pkt-size", "128", "--file-name", path]):
        code, output = cleanup.command(ctx.log, ["pktmon"] + args)
        if code:
            raise Unproven("pktmon %s: %s %s" % (args[0], code, output))
    return path


def capture_stop(ctx, path):
    """The port 53 packets that did not use the adapter's own addresses, and the number of text lines."""
    cleanup.command(ctx.log, ["pktmon", "stop"])
    text = path + ".txt"
    code, output = cleanup.command(ctx.log, ["pktmon", "etl2txt", path, "--out", text], timeout=60)
    if code:
        raise Unproven("pktmon etl2txt: %s %s" % (code, output))
    with open(text, "rb") as stream:
        raw = stream.read()
    encoding = "utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8"  # pktmon writes UTF-16
    lines = raw.decode(encoding, errors="replace").splitlines()
    pattern = re.compile(r"([0-9A-Fa-f:.]+)\.(\d+|domain) > ([0-9A-Fa-f:.]+)\.(\d+|domain)\b")
    found = []
    for line in lines:
        match = pattern.search(line)
        if match and ({match.group(2), match.group(4)} & {"53", "domain"}):
            if not (match.group(1).startswith("192.0.2.") or match.group(3).startswith("192.0.2.")):
                found.append(match.group(0))
    ctx.log("pktmon: %s, %d lines, %d port 53 outside the adapter" % (encoding, len(lines), len(found)))
    for line in lines[:40] + [line for line in lines[40:] if " > " in line][:20]:
        ctx.log("pktmon| " + line[:300])
    return found, len(lines)


def proof2(ctx):
    if not ctx.physical["dns"]:
        raise Unproven("the physical interface has no IPv4 DNS server")
    server = ctx.physical["dns"][0]
    ctx.unprotect()
    cleanup.command(ctx.log, ["ipconfig", "/flushdns"])
    evidence = {"control_resolver": resolve("example.com"), "control_8888": dns("8.8.8.8", "example.com")}
    ctx.control5 = dns(server, "example.com", ctx.index)  # for proof 5, before anything is captured
    if "address" not in evidence["control_resolver"] or not evidence["control_8888"]["reached"]:
        raise Unproven("name lookups fail even without the filters: %s" % evidence)
    ctx.protect(lan_extra=[server + "/32"])
    ctx.call("dns_forward", on=False)
    cleanup.command(ctx.log, ["ipconfig", "/flushdns"])
    try:
        ctx.capture = capture_start(ctx, "protected")
    except Unproven as error:
        ctx.log("no capture: %s" % error)
    first = "os-%s%s" % (os.urandom(4).hex(), svc.TEST_ZONE)
    second = "direct-%s%s" % (os.urandom(4).hex(), svc.TEST_ZONE)
    evidence["resolver"] = resolve(first)
    evidence["query_8888"] = dns("8.8.8.8", second)
    evidence["resolver_seen"] = ctx.call("queries", name=first)["queries"]
    evidence["8888_seen"] = ctx.call("queries", name=second)["queries"]
    return verdict({"resolver answered": evidence["resolver"].get("address") == svc.MARKER_ADDRESS,
                    "8.8.8.8 answered": evidence["query_8888"].get("address") == svc.MARKER_ADDRESS,
                    "seen as sent to 8.8.8.8": any(q["to"] == "8.8.8.8" for q in evidence["8888_seen"])}, evidence)


def proof5(ctx):
    if ctx.control5 is None:
        raise Unproven("no control query (see proof 2)")
    server = ctx.physical["dns"][0]
    evidence = {"server": server, "control": ctx.control5}
    require_control(evidence, ctx.control5)
    ctx.protect(lan_extra=[server + "/32"])  # the server counts as LAN, so only the port 53 block applies
    evidence["blocked"] = dns(server, "leak-check.example.com", ctx.index)
    evidence["lan_permit_port_80"] = probe(server, 80, ctx.index, timeout=4)  # information only
    return verdict({"query blocked": not evidence["blocked"]["reached"]}, evidence)


def proof16(ctx):
    if ctx.capture is None:
        raise Unproven("no capture was running during proof 2")
    path, ctx.capture = ctx.capture, None
    found, lines = capture_stop(ctx, path)
    ctx.call("dns_forward", on=True)
    ctx.unprotect()
    control_path = capture_start(ctx, "control")
    control = dns(ctx.physical["dns"][0], "example.com", ctx.index)
    time.sleep(1)
    control_found, control_lines = capture_stop(ctx, control_path)
    evidence = {"protected_port53": found[:20], "protected_lines": lines, "control_query": control,
                "control_port53": control_found[:5], "control_lines": control_lines}
    if found:
        return "fail", evidence
    if not control_found:
        raise Unproven("the capture does not see a query even without the filters: %s" % evidence)
    return "pass", evidence


def proof8(ctx):
    ctx.unprotect()
    evidence = {}
    sock, evidence["connect"] = connect(WEB, 80)
    require_control(evidence, evidence["connect"])
    with sock:
        heads = [keepalive_request(sock), keepalive_request(sock)]
        if any("connection: close" in head.lower() for head in heads):
            raise Unproven("the server does not keep the connection: %s" % heads[-1])
        with ctx.stretch(evidence):
            ctx.protect(routes=False)  # filters only, so that routing cannot be what cuts it
            try:
                evidence["after_filters"] = keepalive_request(sock)[:100]
            except OSError as error:
                evidence["after_filters_error"] = repr(error)
            cut = "after_filters_error" in evidence
            if not cut:
                fallback, status = {}, "fail"
                try:
                    winapi.reset_connection(sock.getsockname(), sock.getpeername())
                except OSError as error:
                    fallback["reset_failed"] = repr(error)
                else:
                    try:
                        keepalive_request(sock)
                    except OSError as error:
                        fallback["after_reset"], status = repr(error), "pass"
                ctx.results.add("8-fallback", status, fallback)
            ctx.unprotect()
    return verdict({"old connection cut": cut}, evidence)


def proof4(ctx):
    unlisted = os.path.join(tempfile.gettempdir(), "proxywall-unlisted-curl.exe")
    shutil.copyfile(svc.listed_child(), unlisted)
    address = ctx.physical["addresses"][0]

    def child(program):
        return ctx.call("child", args=[program, "-sS", "-o", "NUL", "-m", "6", "--interface", address,
                                       "http://%s/" % WEB])

    def everyone():
        return {"ordinary": probe(interface=ctx.index), "service": ctx.call("dial", host=WEB, port=80),
                "listed_child": child(svc.listed_child()), "unlisted_child": child(unlisted)}

    ctx.unprotect()
    control = everyone()
    evidence = {"control": control}
    require_control(evidence, control["ordinary"], control["service"])
    if control["listed_child"]["code"] or control["unlisted_child"]["code"]:
        raise Unproven("curl fails even without the filters: %s" % evidence)
    ctx.protect()
    blocked = everyone()
    blocked["ordinary_unbound_captured"] = probe()
    evidence["filtered"] = blocked
    return verdict({"ordinary blocked": not blocked["ordinary"]["reached"],
                    "service out": blocked["service"]["reached"],
                    "listed child out": blocked["listed_child"]["code"] == 0,
                    "unlisted child blocked": blocked["unlisted_child"]["code"] != 0}, evidence)


def proof10(ctx):
    def helper(host="127.0.0.1", port=svc.HELPER_PORT):
        sock, result = connect(host, port, timeout=4)
        if sock is not None:
            with sock:
                result["data"] = read_line(sock)
        return result

    ctx.unprotect()
    evidence = {"control": helper()}
    require_control(evidence, evidence["control"])
    ctx.protect()
    evidence["ordinary"] = helper()
    evidence["ordinary_relay_port"] = helper(svc.A, svc.RELAY_PORT)
    evidence["service"] = ctx.call("dial", host="127.0.0.1", port=svc.HELPER_PORT, interface=False)
    with socket.socket() as other:
        other.bind(("127.0.0.1", 0))
        other.listen()
        sock, evidence["other_port"] = connect("127.0.0.1", other.getsockname()[1], timeout=4)
        if sock is not None:
            sock.close()
    return verdict({"ordinary blocked": not evidence["ordinary"]["reached"],
                    "relay port blocked": not evidence["ordinary_relay_port"]["reached"],
                    "service in": evidence["service"]["reached"],
                    "other loopback works": evidence["other_port"]["reached"]}, evidence)


def icmp_statistics(ctx):
    """The system's ICMPv4 counters: whether the stack received a destination-unreachable at all."""
    _code, output = cleanup.command(ctx.log, ["netstat", "-s", "-p", "icmp"])
    return [" ".join(line.split()) for line in output.splitlines() if "Unreachable" in line or "Errors" in line]


def proof9(ctx):
    ctx.unprotect()
    evidence = {"control_tcp": probe(), "control_udp443": quic_probe()}
    require_control(evidence, evidence["control_tcp"])
    cases = {}
    with ctx.stretch(evidence):
        ctx.protect()
        before = ctx.call("status")["counters"]["rejected-udp"], icmp_statistics(ctx)
        cases["udp443_service_alive"] = quic_probe()
        evidence["udp443_alive_trace"] = {
            "rejected_udp_before_after": [before[0], ctx.call("status")["counters"]["rejected-udp"]],
            "icmp_before": before[1], "icmp_after": icmp_statistics(ctx)}
    with ctx.stretch(evidence):
        ctx.call("stall")
        time.sleep(0.6)
        cases["tcp_started_while_stalled"] = probe(timeout=30)
        evidence["stalled_service_exited"] = cleanup.wait_stopped(10)
        ctx.protection = None
        cases["tcp_after_stall_exit"] = probe(timeout=30)
        ctx.unprotect()  # restarts the service and removes the filters within the same stretch
    with ctx.stretch(evidence):
        ctx.protect()
        ctx.kill_service()
        cases["tcp_service_dead"] = probe(timeout=30)
        cases["udp443_service_dead"] = quic_probe()
        cases["tcp_bound_service_dead"] = probe(interface=ctx.index, timeout=30)
        winapi.wfp_remove()
    evidence["cases"] = cases
    checks = {}
    for name, case in cases.items():
        good = not case["reached"] and case["seconds"] < FAST
        checks[name + " fails fast"] = good
        ctx.results.add("9-" + name, "pass" if good else "fail", case, case["seconds"])  # one line each in the summary
    checks["stalled service exits"] = evidence["stalled_service_exited"]
    if not evidence["control_udp443"]["reached"]:
        evidence["note"] = "no QUIC answer without the filters, so the UDP cases rest on the error and time only"
    return verdict(checks, evidence)


def proof6(ctx):
    ctx.unprotect()
    evidence = {"control": probe(), "control_bound": probe(interface=ctx.index)}
    require_control(evidence, evidence["control"], evidence["control_bound"])
    with ctx.stretch(evidence):
        ctx.protect()
        ctx.kill_service()
        evidence["dead"] = probe()
        evidence["dead_bound"] = probe(interface=ctx.index)
        filters = winapi.wfp_filters()
        evidence["filters_left"] = len(filters)
        evidence["all_persistent"] = all(flags & winapi.FILTER_PERSISTENT for _id, flags, _name in filters)
        code, output = cleanup.command(ctx.log, [sys.executable, os.path.join(HERE, "cleanup.py"),
                                                 "--filters-only", "--results", ctx.directory], timeout=60)
        evidence["second_process"] = {"code": code, "output": output[-600:]}
    evidence["restored"] = probe()
    return verdict({"blocked": not evidence["dead"]["reached"], "blocked bound": not evidence["dead_bound"]["reached"],
                    "filters survive": evidence["filters_left"] > 0, "flagged persistent": evidence["all_persistent"],
                    "second process removes": code == 0, "network restored": evidence["restored"]["reached"]}, evidence)


def proof7(ctx):
    ctx.unprotect()
    evidence = {"control": probe()}
    require_control(evidence, evidence["control"])
    with ctx.stretch(evidence):
        ctx.protect()
        evidence["old_luid"] = ctx.call("ping")["luid"]
        ctx.kill_service()
        ctx.ensure_service()
        evidence["new_luid"] = ctx.call("ping")["luid"]
        ctx.call("up", filters=False, routes=True)
        time.sleep(2)
        evidence["old_filters"] = len(winapi.wfp_filters())
        outcomes = []
        for host, port in ((WEB, 80), ("8.8.8.8", 443), ("9.9.9.9", 443)):
            sock, result = connect(host, port)
            outcome = "blocked"
            if sock is not None:
                sock.close()
                time.sleep(0.5)
                outcome = "captured" if ctx.call("seen", sport=result["sport"])["entries"] else "DIRECT"
            outcomes.append({"to": "%s:%d" % (host, port), "outcome": outcome, "result": result})
        evidence["outcomes"] = outcomes
        evidence["bound"] = probe(interface=ctx.index)
        ctx.unprotect()
    return verdict({"old filters in place": evidence["old_filters"] > 0,
                    "never direct": all(item["outcome"] != "DIRECT" for item in outcomes),
                    "bound traffic blocked": not evidence["bound"]["reached"]}, evidence)


def proof13(ctx):
    ctx.unprotect()
    address = resolve(SPEED_HOST).get("address")

    def internet():
        sock, result = connect(address, 443, timeout=10)
        if sock is None:
            return result
        with ssl.create_default_context().wrap_socket(sock, server_hostname=SPEED_HOST) as tls:
            tls.sendall(b"GET /__down?bytes=%d HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                        % (SPEED_BYTES, SPEED_HOST.encode()))
            first = tls.recv(4096)
            return dict(rate(tls), status=first.split(b"\r\n")[0].decode("latin-1"))

    def local():
        sock, result = connect("203.0.113.9", 9000, timeout=10)
        if sock is None:
            return result
        with sock:
            read_line(sock)
            sock.sendall(b"GET %d\n" % 200_000_000)
            return rate(sock)

    def measured(function):
        try:
            return function()
        except OSError as error:
            return {"error": repr(error)}

    evidence = {"direct": measured(internet) if address else {"error": "cannot resolve " + SPEED_HOST}}
    ctx.protect()
    try:
        for mtu in (1500, 9000, 65535):
            ctx.call("mtu", value=mtu)
            time.sleep(1)
            evidence["mtu_%d" % mtu] = {"relay": measured(internet) if address else {}, "local": measured(local),
                                        "full_checksums": ctx.call("status")["full_checksums"]}
            ctx.log("throughput at MTU %d: %s" % (mtu, evidence["mtu_%d" % mtu]))
    finally:
        ctx.call("mtu", value=1500)
    figures = evidence["mtu_1500"]["local"].get("mbit_per_s")
    return verdict({"has a figure": bool(figures)}, evidence)


def proof14(ctx):
    ctx.unprotect()
    sock, control = connect(IPV6_TARGET, 443)
    if sock is None:
        raise Unproven("the runner has no IPv6: %s" % control)
    sock.close()
    ctx.protect()
    sock, result = connect(IPV6_TARGET, 443)
    if sock is not None:
        sock.close()
    return verdict({"IPv6 blocked": sock is None}, {"control": control, "filtered": result})


def proof15(ctx):
    code, output = cleanup.command(ctx.log, ["docker", "image", "inspect", "--format", "{{.Id}}", CONTAINER_IMAGE])
    if code:
        raise Unproven("no container runtime or image: %s %s" % (code, output))
    run = ["docker", "run", "--rm", CONTAINER_IMAGE, "curl.exe", "-sS", "-m", "8", "-o", "NUL", "http://%s/" % WEB]
    ctx.unprotect()
    code, output = cleanup.command(ctx.log, run, timeout=90)
    evidence = {"control": {"code": code, "output": output[-400:]}}
    if code:
        raise Unproven("the container cannot reach the internet without the filters: %s" % evidence)
    with ctx.stretch(evidence):
        ctx.protect()
        code, output = cleanup.command(ctx.log, run, timeout=45)
        evidence["filtered"] = {"code": code, "output": output[-400:]}
        evidence["status"] = ctx.call("status")
        ctx.unprotect()
    if code in (-1, 125, 126, 127):
        raise Unproven("the container did not run: %s" % evidence)
    return verdict({"container blocked": code != 0}, evidence)


GROUPS = {
    "capture": [("1", proof1), ("3", proof3), ("12", proof12), ("11", proof11)],
    "dns": [("2", proof2), ("5", proof5), ("16", proof16)],
    "killswitch": [("8", proof8), ("4", proof4), ("10", proof10)],
    "failure": [("9", proof9), ("6", proof6), ("7", proof7)],
    "throughput": [("13", proof13)],
    "attempts": [("14", proof14), ("15", proof15)],
}


# -- watchdog, groups, summary ------------------------------------------------------------------------------

def start_watchdog(ctx):
    generation = "%d-%d" % (os.getpid(), time.time())
    with open(os.path.join(ctx.directory, "generation.txt"), "w") as stream:
        stream.write(generation)
    args = [sys.executable, os.path.abspath(__file__), "watchdog", "--results", ctx.directory,
            "--generation", generation]
    flags = 0x00000008 | 0x00000200  # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP
    options = dict(stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, close_fds=True)
    try:
        process = subprocess.Popen(args, creationflags=flags | 0x01000000, **options)  # break away from the job
    except OSError as error:
        ctx.log("watchdog cannot break away from the job: %r" % error)
        process = subprocess.Popen(args, creationflags=flags, **options)
    time.sleep(1)
    if process.poll() is not None:
        raise OSError("the watchdog exited at once")
    ctx.log("watchdog %d started, generation %s" % (process.pid, generation))


def watchdog(args):
    log = cleanup.logger(os.path.join(args.results, "watchdog.log"))
    time.sleep(WATCHDOG_SECONDS)
    with open(os.path.join(args.results, "generation.txt")) as stream:
        current = stream.read()
    if current != args.generation:
        return 0
    log("watchdog: time is up, cleaning up")
    cleanup.command(log, [sys.executable, os.path.join(HERE, "cleanup.py"), "--results", args.results], timeout=90)
    return 0


def run_group(args):
    ctx = Context(args)
    proofs = GROUPS[args.name]
    ctx.log("=== group %s on %s, python %s" % (args.name, platform.platform(), platform.python_version()))
    failed = False
    try:
        cleanup.clean(ctx.log)  # leftovers of an earlier group
        start_watchdog(ctx)  # before the first filter
        ctx.ensure_service()
    except Exception:
        error = traceback.format_exc()
        ctx.log(error)
        for number, _function in proofs:
            ctx.results.add(number, "unproven", {"setup of the group failed": error})
        cleanup.clean(ctx.log)
        return 1
    try:
        for number, function in proofs:
            ctx.log("--- proof %s: %s" % (number, TITLES[number]))
            started = time.monotonic()
            try:
                status, evidence = function(ctx)
            except Unproven as error:
                status, evidence = "unproven", str(error)
            except Exception:
                status, evidence = "fail", traceback.format_exc()
                ctx.protection = None
                try:  # leave the next proof an open network
                    winapi.wfp_remove()
                except Exception:
                    ctx.log(traceback.format_exc())
            ctx.results.add(number, status, evidence, time.monotonic() - started)
            ctx.log("proof %s: %s %s" % (number, status.upper(), json.dumps(evidence, default=str)[:3000]))
            failed = failed or status == "fail"
    finally:
        if ctx.capture:
            cleanup.command(ctx.log, ["pktmon", "stop"])
        if not cleanup.clean(ctx.log):
            failed = True
    return 1 if failed else 0


def summary(args):
    results = Results(args.results)
    done = {entry["proof"] for entry in results.load()}
    for number in TITLES:
        if number not in done:
            results.add(number, "unproven", "not run")
    entries = sorted(results.load(), key=lambda e: (int(e["proof"].split("-")[0]), e["proof"]))
    document = {"commit": os.environ.get("GITHUB_SHA"), "run": os.environ.get("GITHUB_RUN_NUMBER"),
                "windows": platform.platform(), "python": platform.python_version(), "results": entries}
    with open(os.path.join(args.results, "summary.json"), "w", encoding="utf-8") as stream:
        json.dump(document, stream, indent=1, default=str)
    with open(os.path.join(args.results, "log.txt"), "w", encoding="utf-8") as out:
        for name in ("driver.log", "service.log", "cleanup.log", "watchdog.log"):
            out.write("\n===== %s =====\n" % name)
            try:
                with open(os.path.join(args.results, name), encoding="utf-8", errors="replace") as stream:
                    out.write(stream.read()[-1_000_000:])
            except FileNotFoundError:
                out.write("(none)\n")
    for entry in entries:
        print("%-10s %-8s %s" % (entry["proof"], entry["status"], entry["title"]))
    return 0


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=("group", "watchdog", "summary"))
    parser.add_argument("name", nargs="?", choices=tuple(GROUPS))
    parser.add_argument("--results", required=True)
    parser.add_argument("--wintun")
    parser.add_argument("--generation")
    args = parser.parse_args()
    os.makedirs(args.results, exist_ok=True)
    if args.action == "group":
        if not (args.name and args.wintun):
            parser.error("group needs a name and --wintun")
        return run_group(args)
    return watchdog(args) if args.action == "watchdog" else summary(args)


if __name__ == "__main__":
    sys.exit(main())
