"""Diagnostics: what each check concludes, and above all what it must not conclude."""
from __future__ import annotations

import base64
import itertools
import json
import random
import re
import select
import socket
import ssl
import struct
import subprocess
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_interface, ip_network
from shutil import which

import pytest

import certificates
from fakes import ETH, IP, FakeNet
from ruxnetmap.core import i18n
from ruxnetmap.core.errors import RuxError, ScopeError, StopScan, TargetDenied
from ruxnetmap.core.model import PortState
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import iso
from ruxnetmap.diagnostics import assistant, network, target
from ruxnetmap.diagnostics import bench as tools
from ruxnetmap.diagnostics.bench import Bench, split_target
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Diagnosis
from ruxnetmap.discovery.context import Line
from ruxnetmap.discovery.x509 import describe
from ruxnetmap.net import dhcpwire, dnswire
from ruxnetmap.net.base import Counters, Echo, Interface, Route
from ruxnetmap.net.sockets import source_for
from ruxnetmap.scope.plan import Scope, ScopeEntry
from ruxnetmap.storage.workspace import Workspaces
from scenario import Timeline

ROUTER, NAS, CAMERA = "48:8F:5A:00:00:01", "00:11:32:AA:BB:CC", "44:19:B6:00:00:30"
PROBE, PAGE = "connectivity-check.ubuntu.com", "203.0.113.10"
SILENT = TimeoutError("timed out")
WIFI = replace(ETH, name="wlan-test", label="Wi-Fi test", kind="wifi", speed_mbps=300)
TUNNEL = Interface(12, "tun-test", "VPN test", "tunnel", addresses=(ip_interface("10.8.0.2/24"),), mtu=1400)
MARKS = {OK: "+", NOTICE: "?", FAILED: "-", UNKNOWN: "."}


class Net(FakeNet):
    """FakeNet with routers on the way, limits of size, losses and counters."""

    def __init__(self, *interfaces):
        super().__init__(*interfaces)
        self.paths, self.sizes, self.counts, self.ways = {}, {}, [], []

    def echo(self, ip, timeout_ms, *, interface=None, ttl=64, size=32, dont_fragment=False):
        self.ways.append((str(ip), interface.name if interface else ""))
        routers = self.paths.get(str(ip), [])
        if ttl <= len(routers):
            return Echo("expired", IP(routers[ttl - 1]), 1.0) if routers[ttl - 1] else None
        limit, router, announced = self.sizes.get(str(ip), (65535, None, None))
        if size + (28 if ip.version == 4 else 48) > limit:
            return Echo("too-big", IP(router), 1.0, mtu=announced) if router else None
        value = self.echoes.get(str(ip))
        if isinstance(value, OSError):
            raise value
        if isinstance(value, list):
            self.calls.append(("icmp", str(ip)))
            value = value.pop(0) if value else None
            return Echo("reply", ip, value) if value else None
        return super().echo(ip, timeout_ms)

    def counters(self, interface):
        return self.counts.pop(0) if self.counts else super().counters(interface)


@contextmanager
def server(talk):
    """A TCP server on the loopback address. Each connection has the same conversation."""
    listener, over = socket.create_server(("127.0.0.1", 0)), threading.Event()
    listener.settimeout(0.02)

    def serve():
        while not over.is_set():
            try:
                client, _ = listener.accept()
            except TimeoutError:
                continue
            with client:
                client.settimeout(3)
                try:
                    talk(client)
                except OSError:
                    pass      # The client closed the connection first, as a port test does.
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        over.set()
        thread.join(5)
        listener.close()


class Names(threading.Thread):
    """Real DNS servers on the loopback address, one for each server of the test network.

    A zone gives addresses, a status, or None for a question that stays without answer.
    """

    def __init__(self):
        super().__init__(daemon=True)
        self.zones, self.delays, self.asked = {}, [], []      # the delays apply to the next questions
        self.sockets, self.over = {}, threading.Event()

    def port(self, address):
        if address not in self.sockets:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            sock.bind(("127.0.0.1", 0))
            self.sockets[address] = sock
        return self.sockets[address].getsockname()[1]

    def look(self, address, name):
        zone = self.zones.get(address)
        if zone is None:
            return None
        parent = name.partition(".")[2]
        return zone.get(name, zone.get(f"*.{parent}", zone.get("*", "NXDOMAIN")))

    def run(self):
        while not self.over.is_set():
            known = {sock: address for address, sock in list(self.sockets.items())}
            if not known:
                time.sleep(0.01)
                continue
            for sock in select.select(list(known), [], [], 0.02)[0]:
                data, source = sock.recvfrom(2048)
                (name, kind), = dnswire.decode(data).questions
                self.asked.append((known[sock], name))
                if self.delays:
                    time.sleep(self.delays.pop(0))
                found = self.look(known[sock], name.casefold())
                if found is not None:
                    sock.sendto(self.answer(data, kind, found), source)
        for sock in self.sockets.values():
            sock.close()

    @staticmethod
    def answer(question, kind, found):
        codes = {name: code for code, name in dnswire.RCODES.items()} | {"TRUNCATED": 0x0200}
        given = [IP(a).packed for a in found if (IP(a).version == 4) == (kind == dnswire.A)] \
            if isinstance(found, list) else []
        flags = 0x8180 | (codes[found] if isinstance(found, str) else 0)
        return question[:2] + struct.pack("!5H", flags, 1, len(given), 0, 0) + question[12:] + b"".join(
            b"\xc0\x0c" + struct.pack("!HHIH", kind, 1, 60, len(raw)) + raw for raw in given)


class Impatient(Cancel):
    """Never sleeps: the delays between two requests are not what these tests verify."""

    def wait(self, seconds):
        return self.is_set()


class World:
    """A network in memory. The TCP and DNS exchanges are real, on the loopback address."""

    def __init__(self):
        self.net, self.names = Net(), Names()
        self.net.macs, self.net.echoes = {"192.168.42.1": ROUTER}, {"192.168.42.1": 0.4}
        self.names.zones["192.168.42.1"] = {"nas.lab.test": ["192.168.42.9"], PROBE: [PAGE]}
        self.doors = {}        # (address, port): port on the loopback address or error. Absent: refused.
        self.system = {}       # answers of the system, when they differ from the ones of the first server
        self.contacted = []    # (address, port, interface)

    def bench(self, *networks, interface=..., **options):
        scope = Scope(tuple(ScopeEntry.parse(n) for n in networks or ("192.168.42.0/24",)))
        return Bench(self.net, self.net.nics[0] if interface is ... else interface, scope,
                     **{"timeout_ms": 500, "cancel": Impatient()} | options)

    def run(self, name, text="", *networks, ws=None, steps=None, **options):
        return assistant.run(name, self.bench(*networks, **options), ws, text, steps)

    def resolve(self, name, *_args, **_options):
        found = self.system.get(name)
        if found is None:
            first = next(iter(self.net.dns_servers()), None)
            found = self.names.look(str(first), name)
        if not isinstance(found, list) or not found:
            raise socket.gaierror(-2, "Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, 0)) for ip in found]

    def device(self, ip, mac=NAS):
        self.net.macs[ip], self.net.echoes[ip] = mac, 0.8


@pytest.fixture
def world(monkeypatch, tmp_path):
    found = World()

    @contextmanager
    def tcp(line, ip, port, timeout=None):
        line.permit(ip)
        found.contacted.append((str(ip), port, line.interface.name if line.interface else ""))
        door = found.doors.get((str(ip), port), ConnectionRefusedError(111, "Connection refused"))
        if isinstance(door, OSError):
            raise door
        with socket.socket() as sock:
            sock.settimeout(timeout or line.seconds)
            sock.connect(("127.0.0.1", door))
            yield sock

    @contextmanager
    def udp(line, ip, port, timeout=None):
        found.contacted.append((str(ip), port, line.interface.name if line.interface else ""))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout or line.seconds)
            sock.connect(("127.0.0.1", found.names.port(str(ip))))
            yield sock
    monkeypatch.setattr(Line, "tcp", tcp)
    monkeypatch.setattr(Line, "udp", udp)
    monkeypatch.setattr(socket, "getaddrinfo", found.resolve)
    monkeypatch.setattr(socket, "gethostname", lambda: "test-pc")
    monkeypatch.setattr(tools, "getproxies", dict)
    monkeypatch.setattr(tools, "HOSTS", tmp_path / "hosts")
    monkeypatch.setattr(target, "PATIENCE", 1.0)
    found.names.start()
    yield found
    found.names.over.set()
    found.names.join(5)


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path / "home").create("Site", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield found
    found.close()


def trail(found):
    """The steps of a diagnosis in one line: + works, ? to check, - problem, . undetermined."""
    return " ".join(s.id + MARKS[s.verdict] for s in found.steps)


def texts(step):
    return [str(e) for e in step.evidence]


def step(found, name):
    return next(s for s in found.steps if s.id == name)


# DHCP messages

def option(code, value):
    return bytes([code, len(value)]) + value


def dhcp(kind=2, ident=7, offered="192.168.42.50", *options, op=2, source="192.168.42.1", standard=True):
    header = struct.pack("!BBBBIHH", op, 1, 6, 0, ident, 0, 0x8000) + bytes(4) + IP(offered).packed + bytes(8)
    usual = (option(1, IP("255.255.255.0").packed) + option(3, IP("192.168.42.1").packed)
             + option(6, IP("192.168.42.1").packed) + option(51, struct.pack("!I", 7200))) if standard else b""
    first = (option(53, bytes([kind])) if kind else b"") + (option(54, IP(source).packed) if source else b"")
    return (header + bytes.fromhex("005056000020") + bytes(202) + dhcpwire.MAGIC + first + usual
            + b"".join(options) + b"\xff")


def test_an_offer_is_read_completely():
    found = dhcpwire.decode(dhcp(2, 0xDEADBEEF, "192.168.42.50", option(12, b"pc\x07\xe2\x80\xae-1")))
    assert (found.request, found.kind, found.ident, found.mac) == (False, "OFFER", 0xDEADBEEF, "00:50:56:00:00:20")
    assert (str(found.offered), found.server) == ("192.168.42.50", "192.168.42.1")
    assert found.options == {"server": ["192.168.42.1"], "mask": ["255.255.255.0"], "gateways": ["192.168.42.1"],
                             "dns": ["192.168.42.1"], "lease": 7200, "hostname": "pc-1"}


def test_the_question_reserves_nothing_and_names_nobody_else():
    data = dhcpwire.discover("00:50:56:00:00:20", 99)
    found = dhcpwire.decode(data)
    assert (found.request, found.kind, found.ident, found.mac) == (True, "DISCOVER", 99, "00:50:56:00:00:20")
    assert found.options == {"wanted": [1, 3, 6, 15, 42, 51]} and len(data) >= 300 and data[10] & 0x80
    assert 61 not in dhcpwire._options(data)      # A client identifier would look like another computer.


def test_long_and_unusual_dhcp_options():
    parts = [option(6, b"".join(IP(f"10.0.{n}.{i}").packed for i in range(8))) for n in range(3)]
    found = dhcpwire.decode(dhcp(13, 7, "0.0.0.0", *parts, option(3, b"12345"), option(51, b"123"), standard=False))
    assert found.kind == "TYPE13" and len(found.options["dns"]) == 16 and found.options["dns"][8] == "10.0.1.0"
    assert "gateways" not in found.options and "lease" not in found.options
    assert dhcpwire.decode(dhcp(0)).kind == "BOOTP"
    wide = bytearray(dhcp())
    wide[2] = 255
    assert len(dhcpwire.decode(bytes(wide)).mac) == 16 * 3 - 1


@pytest.mark.parametrize("data", [b"", b"\x02" * 239, dhcp(op=3), dhcp()[:236] + b"abcd" + dhcp()[240:]])
def test_what_is_not_dhcp_is_refused(data):
    with pytest.raises(dhcpwire.DhcpError):
        dhcpwire.decode(data)


def test_truncated_and_hostile_dhcp_never_escape_the_reader():
    valid, source = dhcp(2, 7, "192.168.42.50", option(12, b"name"), option(55, bytes(80))), random.Random(5)
    both = option(6, IP("192.168.42.1").packed + IP("192.168.42.2").packed)
    half = dhcp(2, 7, "0.0.0.0", both, standard=False)[:-5]
    assert "dns" not in dhcpwire.decode(half).options      # A half list is not a list.
    cases = [valid[:size] for size in range(len(valid))]
    for _ in range(3000):
        data = bytearray(valid + source.randbytes(source.randrange(40)))
        for _ in range(source.randrange(1, 8)):
            data[source.randrange(len(data))] = source.randrange(256)
        cases.append(bytes(data))
    for data in cases:
        try:
            found = dhcpwire.decode(data)
        except dhcpwire.DhcpError:
            continue
        assert all(IP(a) for name in ("dns", "server", "gateways") for a in found.options.get(name, ()))
        assert len(found.options.get("wanted", ())) <= 64 and len(found.options.get("hostname", "")) <= 253


class Air:
    """Replaces the UDP socket: every question receives the messages of the servers."""

    def __init__(self, *servers):
        self.servers, self.sent, self.queue = servers, [], []

    def __call__(self, *_args):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        pass

    def setsockopt(self, *_args):
        pass

    def bind(self, address):
        self.bound = address

    def sendto(self, data, destination):
        self.sent.append((dhcpwire.decode(data).kind, destination))
        self.queue += [(make(dhcpwire.decode(data).ident), (source, 67)) for source, make in self.servers]

    def recvfrom(self, _size):
        return self.queue.pop(0)


def on_air(monkeypatch, *servers):
    """The clock advances by half a second each time somebody looks at it."""
    air, ticks = Air(*servers), itertools.count(0, 0.5)
    monkeypatch.setattr(socket, "socket", air)
    monkeypatch.setattr(select, "select", lambda *_: ([air] if air.queue else [], [], []))
    monkeypatch.setattr(time, "monotonic", lambda: next(ticks))
    return air


def test_only_two_questions_are_sent_and_every_server_is_heard(monkeypatch):
    bench = World().bench()
    air = on_air(monkeypatch, ("192.168.42.1", lambda i: dhcp(2, i)),
                 ("192.168.42.7", lambda i: dhcp(2, i, "192.168.42.90", source="")),        # known by its address
                 ("192.168.42.8", lambda i: dhcp(2, i ^ 1, source="192.168.42.8")),          # answers somebody else
                 ("192.168.42.8", lambda i: dhcp(5, i, source="192.168.42.8")),
                 ("192.168.42.8", lambda i: b"noise"))
    found = bench.offers(6.0)
    assert {name: str(o.offered) for name, o in found.items()} == {"192.168.42.1": "192.168.42.50",
                                                                  "192.168.42.7": "192.168.42.90"}
    assert air.sent == [("DISCOVER", ("255.255.255.255", 67))] * 2 and air.bound[1] == 68
    bench.cancel.set()
    with pytest.raises(StopScan):
        bench.offers(6.0)


def test_datagrams_read_below_the_system():
    head = b"\x45\0\0\0" + bytes(5) + b"\x11\0\0" + IP("192.168.42.1").packed + b"\xff" * 4
    assert tools._datagram(head + b"\0\x43\0\x44" + bytes(4) + b"offer") == (b"offer", ("192.168.42.1", 67))
    for other in (b"", b"\x45", head, head + b"\0\x43\0\x45" + bytes(9), b"\x41" + head[1:] + bytes(40),
                  head[:9] + b"\x06" + head[10:] + b"\0\x43\0\x44" + bytes(9)):
        assert tools._datagram(other)[0] == b""


# What may be contacted, and by which way

def test_a_destination_must_be_named_and_inside_the_perimeter(world):
    bench = world.bench()
    for text in ("10.1.2.3", "8.8.8.8", "fd00::9"):
        with pytest.raises(ScopeError, match="outside the perimeter"):
            bench.target(IP(text))
    for text in ("192.168.42.0", "192.168.42.255", "255.255.255.255", "224.0.0.251", "0.0.0.0", "ff02::1"):
        with pytest.raises(ScopeError, match="one device"):
            bench.target(IP(text))
    routed = world.bench("192.168.60.0/24", "192.168.70.8/31")
    with pytest.raises(ScopeError, match="one device"):      # A router could send it to the whole network.
        routed.target(IP("192.168.60.255"))
    assert routed.target(IP("192.168.70.9")) and routed.target(IP("192.168.60.254"))
    with pytest.raises(TargetDenied):      # Inside the perimeter, but nobody named it.
        bench.ping(IP("192.168.42.9"))
    assert not world.net.calls and bench.target(IP("127.0.0.1")) and bench.target(IP("192.168.42.1"))
    bench.target(IP("192.168.42.9"))
    assert bench.ping(IP("192.168.42.9")).sent == 4
    assert world.bench(outside=True).target(IP("10.1.2.3")) == IP("10.1.2.3")


@pytest.mark.parametrize(("text", "expected"), [
    ("192.168.42.9", ("192.168.42.9", None)), (" nas.lab.test:8443 ", ("nas.lab.test", 8443)),
    ("[fd00::9]:443", ("fd00::9", 443)), ("fe80::1%eth0", ("fe80::1", None)), ("[fe80::1%3]:22", ("fe80::1", 22)),
    ("https://nas.lab.test/a?b", ("nas.lab.test", 443)), ("http://u:p@[fd00::9]:81/", ("fd00::9", 81)),
    ("bücher.example.ch", ("xn--bcher-kva.example.ch", None))])
def test_targets_as_people_write_them(text, expected):
    assert split_target(text) == expected


@pytest.mark.parametrize("text", ["", "a b", "host:99999", "192.168.1", "1234", "0x7f.1", "ssh://x", "-x", "http://",
                                  "a" * 300, "x;reboot", "00:11:32:AA:BB:CC"])
def test_unusable_targets(text):
    with pytest.raises(ScopeError):
        split_target(text)


def test_a_password_typed_in_a_web_address_is_neither_kept_nor_repeated(world, ws):
    world.device("192.168.42.9")
    found = world.run("device", "https://admin:S3cret@nas.lab.test/login?token=T0ken", ws=ws)
    assert found.target == "https://nas.lab.test" == ws.diagnostics(1)[0]["target"]
    assert not re.search("S3cret|T0ken|admin", json.dumps(ws.diagnostics(1)[0]))
    for text in ("https://admin:S3cret@nas lab/", "https://admin:S3/cret@nas.lab.test/", "admin:S3cret@nas"):
        with pytest.raises(ScopeError) as refused:
            split_target(text)
        assert "S3" not in str(refused.value) and "nas" in str(refused.value)
    started = time.monotonic()
    with pytest.raises(ScopeError):
        split_target("a:" * 200_000)
    assert time.monotonic() - started < 1


def test_a_router_can_answer_for_a_device(world, monkeypatch):
    """A scan gives one hop to the packets of the local network. A program does not, so a diagnostic neither."""
    seen = []

    @contextmanager
    def tcp(line, ip, port, timeout=None):
        seen.append((line.interface.network_of(ip), source_for(line.interface, ip), line.interface.index))
        yield None
    monkeypatch.setattr(Line, "tcp", tcp)
    world.net.nics = (replace(ETH, addresses=(ip_interface("192.168.60.7/24"), *ETH.addresses)),)
    bench = world.bench()
    assert bench.port(bench.target(IP("192.168.42.200")), 443)[0] is PortState.OPEN
    assert seen == [(None, IP("192.168.42.20"), ETH.index)]       # No network of its own: no limit of hops.


@pytest.mark.parametrize("name", ["nas", "nas.lan", "x.corp", "pc.home.arpa", "9.42.168.192.in-addr.arpa",
                                  "erp.example"])
def test_an_internal_name_never_reaches_a_public_server(world, monkeypatch, name):
    world.net.nics = (replace(ETH, dns=(IP("192.168.42.1"), IP("9.9.9.9"))),)
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: pytest.fail("the system would ask them"))
    bench = world.bench()
    bench.internal = frozenset({"erp.example"})        # known by the inventory
    found = network.resolution(bench, name)
    assert {address for address, _ in world.names.asked} == {"192.168.42.1"} and found.verdict is FAILED
    assert "9.9.9.9 is public and was not asked about this internal name." in texts(found)
    assert any("it would send this internal name to the public server 9.9.9.9" in t for t in texts(found))
    world.net.nics = (replace(ETH, dns=(IP("9.9.9.9"),)),)
    world.names.asked.clear()
    alone = network.resolution(world.bench(), "nas.lan")
    assert alone.verdict is UNKNOWN and not world.names.asked and alone.data["addresses"] == []


def test_the_names_of_the_inventory_are_internal(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "erp.example.ch"))
    world.net.nics = (replace(ETH, dns=(IP("9.9.9.9"),)),)
    world.names.zones["9.9.9.9"] = {"erp.example.ch": ["192.168.42.9"], "www.example.ch": ["203.0.113.80"]}
    found = world.run("names", "ERP.example.ch", ws=ws)
    assert ("9.9.9.9", "ERP.example.ch") not in world.names.asked and step(found, "resolution").verdict is UNKNOWN
    world.run("names", "www.example.ch", ws=ws)
    assert ("9.9.9.9", "www.example.ch") in world.names.asked


def test_the_way_of_the_system_is_followed(world):
    """With a VPN, a destination or a DNS server is not behind the network card of the diagnostic."""
    world.net.nics = (replace(ETH, dns=(IP("10.8.0.1"),)), TUNNEL)
    world.net.extra_routes = [Route(ip_network("10.20.0.0/16"), IP("10.8.0.1"), 12)]
    world.names.zones["10.8.0.1"] = {"erp.corp": ["10.20.0.5"], PROBE: [PAGE]}
    world.net.echoes |= {"10.20.0.5": 20.0, "10.8.0.1": 18.0}
    with server(lambda s: None) as port:
        world.doors["10.20.0.5", 443] = port
        found = world.run("device", "erp.corp:443", "10.20.0.0/16")
    assert trail(found) == "interface+ resolution+ route+ gateway+ echo+ port+" and found.verdict is OK
    assert str(step(found, "route").result) == "The traffic to 10.20.0.5 leaves by VPN test, a VPN or a tunnel."
    assert {way for _, _, way in world.contacted} == {"tun-test"} == {way for _, way in world.net.ways}


def test_the_hosts_file_and_the_proxy_are_read(world, monkeypatch):
    tools.HOSTS.write_text("127.0.0.1 localhost\n192.168.42.30\tNAS.lab.test nas # old\n#1.2.3.4 nas\nbad nas\n")
    assert Bench.hosts_file("nas.lab.test.") == ["192.168.42.30"] == Bench.hosts_file("nas")
    assert Bench.hosts_file("other") == [] and Bench.proxy() is None
    for value, expected in (("http://u:p@proxy.corp:3128/", ("proxy.corp", 3128)), ("10.0.0.8", ("10.0.0.8", 80)),
                            ("socks://", None)):
        monkeypatch.setattr(tools, "getproxies", lambda value=value: {"http": value, "https": "http://x:1"})
        assert Bench.proxy() == expected


def test_a_slow_system_answer_is_abandoned_and_can_be_stopped(world, monkeypatch):
    monkeypatch.setattr(socket, "getaddrinfo", lambda *_, **__: time.sleep(3) or [])
    assert world.bench().system_names("www.example.ch", 0.2) == ([], "timeout")
    bench, started = world.bench(), time.monotonic()
    threading.Timer(0.2, bench.cancel.set).start()
    with pytest.raises(StopScan):
        bench.system_names("www.example.ch", 4.0)
    assert time.monotonic() - started < 2


def drip(first=b""):
    """A service that never ends its answer."""
    def talk(s):
        s.sendall(first)
        while True:
            s.sendall(b"x")
            time.sleep(0.05)
    return talk


@pytest.mark.parametrize(("number", "work"), [(587, lambda b, ip: target.certificate(b, ip, 587, "nas.lab.test")),
                                              (80, lambda b, ip: target.service(b, ip, 80)),
                                              (22, lambda b, ip: target.service(b, ip, 22))])
def test_a_service_without_end_does_not_prevent_the_stop(world, number, work):
    bench, started = world.bench(cancel=Cancel()), time.monotonic()
    with server(drip()) as port:
        world.doors["192.168.42.9", number] = port
        threading.Timer(0.3, bench.cancel.set).start()
        with pytest.raises(StopScan):      # What was read before the stop proves nothing.
            work(bench, bench.target(IP("192.168.42.9")))
    assert time.monotonic() - started < 2


def test_a_conversation_without_end_is_cut(world, monkeypatch):
    monkeypatch.setattr(tools, "CONVERSATION_SECONDS", 0.4)
    started = time.monotonic()
    found, _ = ask(world, drip(b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\n\r\n"), 80)
    assert found.verdict is OK and time.monotonic() - started < 3
    assert any(t.startswith("The service did not end its answer.") for t in texts(found))      # The limit is told.
    mute = examine(world, drip(b"220"), 587)
    assert "does not offer encryption" in str(mute.result) and any("did not end" in t for t in texts(mute))


def test_an_answer_ends_where_it_says(world, monkeypatch):
    """Some devices ignore the request to close the connection."""
    monkeypatch.setattr(target, "PATIENCE", 6.0)
    for page in (HTTP.replace(b"\r\n\r\n", b"\r\nContent-Length: 23\r\n\r\n"), b"HTTP/1.1 204 No Content\r\n\r\n"):
        started = time.monotonic()
        found, _ = ask(world, lambda s, page=page: (s.recv(2000), s.sendall(page), s.recv(1)), 80)
        assert found.verdict is OK and time.monotonic() - started < 2


def test_a_neighbour_that_the_system_still_verifies_is_awaited(world):
    """Without the right to send ARP requests, the system needs up to eight seconds."""
    world.net.resolves_directly = False
    for last, expected in (("reachable", (NAS,)), ("failed", ())):
        states = iter(["incomplete", "delay", "probe", last])
        world.net.neighbors = lambda states=states: (world.net.learn("192.168.42.9", NAS, next(states)),
                                                     tuple(world.net.table[-1:]))[1]
        bench = world.bench()
        assert bench.owners(bench.target(IP("192.168.42.9"))) == expected


@pytest.mark.parametrize(("limit", "expected"), [
    ((1500, None, None), (1500, True)), ((1420, "192.168.42.1", 1420), (1420, True)),
    ((1420, "192.168.42.1", None), (1420, True)),              # An old router gives no value.
    ((1420, "192.168.42.1", 1500), (1420, True)),              # Windows gives the one of its own card.
    ((1400, None, None), (1400, False)), ((500, None, None), (None, False))])
def test_largest_packet(world, limit, expected):
    world.device("192.168.42.9")
    world.net.sizes["192.168.42.9"] = limit
    bench = world.bench()
    assert bench.path_mtu(bench.target(IP("192.168.42.9")), 1500) == expected


def test_lost_packets_are_not_a_limit_of_size(world):
    lost, real = [], world.net.echo

    def echo(ip, *rest, **options):
        return None if lost and lost.pop(0) else real(ip, *rest, **options)
    world.device("192.168.42.9")
    world.net.echo = echo
    bench = world.bench()
    ip = bench.target(IP("192.168.42.9"))
    for limit, expected in ((1500, (1500, True)), (1420, (1420, False))):
        world.net.sizes["192.168.42.9"] = (limit, None, None)
        for start in (0, 3, 6):       # Two losses in a row, at different moments.
            lost[:] = [False] * start + [True, True]
            assert bench.path_mtu(ip, 1500) == expected
            lost.clear()


# This computer

@pytest.mark.parametrize(("nic", "others", "verdict", "words"), [
    ({}, [], OK, "is active and has an address"),
    ({"up": False}, [], FAILED, "is down"),
    ({"addresses": (ip_interface("169.254.7.7/16"), ip_interface("fe80::7/64"))}, [], FAILED, "gave itself"),
    ({"addresses": (ip_interface("fe80::7/64"),)}, [], FAILED, "no usable address"),
    ({"addresses": (ip_interface("192.168.42.255/24"),)}, [], FAILED, "designates a whole network"),
    ({"addresses": (ip_interface("10.0.0.0/31"),)}, [], OK, "is active"),
    ({"addresses": (ip_interface("fd00::20/64"), ip_interface("fe80::7/64"))}, [], OK, "is active"),
    ({"addresses": (ip_interface("169.254.7.7/16"), ip_interface("fd00::20/64"))}, [], NOTICE, "IPv6 address"),
    ({}, [WIFI], NOTICE, "Ethernet test and Wi-Fi test are both connected to 192.168.42.0/24"),
    ({}, [replace(TUNNEL, addresses=(ip_interface("192.168.0.9/16"),))], NOTICE, "overlap"),
    ({}, [TUNNEL, replace(WIFI, index=8, up=False)], OK, "is active"),
    ({"speed_mbps": 100}, [], NOTICE, "100 Mbit/s only"),
    ({"speed_mbps": 100, "kind": "wifi"}, [], OK, "is active"),
])
def test_interface(world, nic, others, verdict, words):
    world.net.nics = (replace(ETH, **nic), *(replace(o, index=20 + n) for n, o in enumerate(others)))
    found = network.interface(world.bench())
    assert found.verdict is verdict and words in str(found.result)
    assert (found.hypothesis is None) == (verdict is OK)


def test_no_interface_at_all(world):
    world.net.nics = (replace(ETH, up=False),)
    found = world.run("internet", interface=None)
    assert trail(found) == "interface-" and texts(found.steps[0]) == ["Ethernet test is disabled or disconnected."]


def test_a_computer_without_address_asks_the_dhcp_servers(world, monkeypatch):
    world.net.nics = (replace(ETH, addresses=(ip_interface("169.254.7.7/16"),), gateways=()),)
    monkeypatch.setattr(Bench, "offers", lambda *_: {})
    assert trail(world.run("internet")) == "interface- dhcp-" == trail(world.run("device", "nas.lab.test"))
    monkeypatch.setattr(Bench, "offers", lambda *_: {"192.168.42.1": dhcpwire.decode(dhcp())})
    assert trail(world.run("dhcp")) == "interface- dhcp+"


def test_the_recorded_configuration_is_compared(world, ws):
    assert network.reference(world.bench(), ws) is None
    recorded = network.record_reference(world.bench(), ws)
    assert recorded["networks"] == ["192.168.42.0/24"] and recorded["interface"] == "eth-test" and recorded["at"]
    assert network.reference(world.bench(), ws).verdict is OK
    world.net.nics = (replace(ETH, dns=(IP("192.168.42.66"),), speed_mbps=100),)
    changed = network.reference(world.bench(), ws)
    assert changed.verdict is NOTICE and changed.data["changed"] == ["dns", "speed"]
    assert texts(changed) == ["DNS servers: 192.168.42.66, expected 192.168.42.1.", "Speed: 100, expected 1000."]
    world.net.nics = (WIFI,)
    other = network.reference(world.bench(), ws)
    assert other.verdict is UNKNOWN and "another interface, eth-test" in str(other.result)
    network.record_reference(world.bench(), ws)
    world.net.nics = (replace(WIFI, speed_mbps=54),)       # A radio link changes its speed all the time.
    assert network.reference(world.bench(), ws).verdict is OK
    world.net.nics = (replace(ETH, addresses=()),)
    with pytest.raises(RuxError, match="no configuration to record"):
        network.record_reference(world.bench(), ws)


@pytest.mark.parametrize(("nic", "before", "after", "verdict", "words"), [
    (ETH, (0, 0, 4, 0), (1000, 0, 4, 0), OK, "No new error"),
    (ETH, (0, 0, 4, 0), (1000, 0, 9, 1), FAILED, "New errors during the measurement: 6"),
    (WIFI, (0, 0, 4, 0), (1000, 0, 9, 1), NOTICE, "New errors"),
    (ETH, (0, 0, 0, 0), (12_000_000, 0, 0, 0), NOTICE, "almost full"),
    (ETH, (9_000_000, 9, 900, 0), (50, 9, 0, 0), OK, "No new error"),                  # counters set to zero
    (ETH, (10**9, 0, 5000, 0), (10**9, 0, 5000, 0), NOTICE, "many errors since its start: 5000"),
    (ETH, (10**12, 0, 5000, 0), (10**12, 0, 5000, 0), OK, "No new error")])
def test_errors_of_the_card(world, nic, before, after, verdict, words):
    world.net.nics = (nic,)
    world.net.counts = [Counters(*before, 0, 0), Counters(*after, 0, 0, {"collisions": 0, "rx_crc_errors": 3})]
    found = network.errors(world.bench())
    assert found.verdict is verdict and words in str(found.result) and found.data["rx_mbps"] >= 0
    assert "Counter rx_crc_errors: 3." in texts(found)


@pytest.mark.parametrize("after", [(1000, 0, 5000, 0), (1000, 0, 9000, 0)])
def test_the_cause_of_errors_depends_on_the_kind_of_link(world, after):
    for nic, words in ((ETH, "cable"), (WIFI, "radio"), (TUNNEL, "no cable of its own")):
        world.net.nics = (nic,)
        world.net.counts = [Counters(1000, 0, 5000, 0, 0, 0), Counters(*after, 0, 0)]
        found = network.errors(world.bench())
        assert words in str(found.hypothesis) and (nic is TUNNEL) == (found.fix is None)
        assert (nic is ETH) == ("cable" in str(found.fix))


def test_uniqueness_of_the_own_address(world):
    sources, ask = [], world.net.resolve
    world.net.resolve = lambda nic, *rest: (sources.append(str(nic.addresses[0].ip)), ask(nic, *rest))[1]
    assert network.own_address(world.bench()).verdict is OK
    world.net.macs["192.168.42.20"] = (ETH.mac, CAMERA)
    twin = network.own_address(world.bench())
    assert twin.verdict is FAILED and twin.data["macs"] == [CAMERA]
    # A twin ignores a request that seems to come from its own address.
    assert sources == ["0.0.0.0", "0.0.0.0"]
    world.net.nics = (replace(ETH, addresses=(*ETH.addresses, ip_interface("192.168.42.21/24"))),)
    world.net.macs = {"192.168.42.21": CAMERA}
    assert "also uses the address 192.168.42.21" in str(network.own_address(world.bench()).result)
    world.net.macs = {"192.168.42.20": (ETH.mac, CAMERA)}
    world.net.nics = (ETH, replace(WIFI, index=8, mac=CAMERA))
    assert network.own_address(world.bench()).verdict is OK       # Another card of this computer.
    world.net.platform = "windows"
    assert network.own_address(world.bench()).verdict is UNKNOWN
    world.net.nics = (replace(ETH, addresses=(ip_interface("fd00::20/64"),)),)
    assert "no IPv4 address" in str(network.own_address(world.bench()).result)
    world.net.nics, world.net.platform = (TUNNEL,), "test"
    tunnel = network.own_address(world.bench())       # Nobody can be asked, so nothing is proven.
    assert tunnel.verdict is UNKNOWN and "no hardware addresses" in str(tunnel.result)


# Gateway and neighbours

def gate(world, needed=False, **nic):
    world.net.nics = (replace(ETH, **nic),)
    return network.gateway(world.bench(), needed)


def test_a_gateway_that_ignores_echo_requests_works(world):
    world.net.echoes.clear()
    found = gate(world)
    assert found.verdict is OK and "is present, and does not answer echo requests" in str(found.result)
    world.net.echoes["192.168.42.1"] = PermissionError(1, "Operation not permitted")
    forbidden = gate(world)
    assert forbidden.verdict is OK and "no echo request could be sent" in texts(forbidden)[0]


def test_an_absent_gateway(world):
    world.net.echoes.clear()
    world.net.macs.clear()
    found = gate(world, needed=True)
    assert found.verdict is FAILED and "does not answer on the local network" in str(found.result)
    assert trail(world.run("internet")) == "interface+ gateway-"
    world.net.resolve = lambda *_: (_ for _ in ()).throw(OSError(19, "No such device"))
    assert gate(world).verdict is UNKNOWN      # Nobody could be asked, so nothing is proven.


def test_a_gateway_outside_the_network(world):
    outside = {"addresses": (ip_interface("192.168.42.130/25"),)}
    found = gate(world, **outside)
    assert found.verdict is NOTICE and "mask" in str(found.hypothesis)      # It answers: some networks accept it.
    world.net.echoes.clear()
    world.net.macs.clear()
    assert gate(world, **outside).verdict is FAILED
    world.net.echoes["192.168.42.1"] = 0.4
    assert gate(world, addresses=(ip_interface("203.0.113.7/32"),)).verdict is OK      # usual at a provider


def test_a_computer_without_gateway(world):
    assert gate(world, gateways=()).verdict is NOTICE and gate(world, True, gateways=()).verdict is FAILED
    world.net.extra_routes = [Route(ip_network("0.0.0.0/1"), None, 12), Route(ip_network("128.0.0.0/1"), None, 12)]
    world.net.nics = (replace(ETH, gateways=()), TUNNEL)
    found = network.gateway(world.bench(), needed=True)
    assert found.verdict is OK and str(found.result) == "The way out of this computer is VPN test."


def test_every_gateway_is_tested(world):
    both = {"gateways": (IP("192.168.42.1"), IP("fe80::1")),
            "addresses": (*ETH.addresses, ip_interface("fd00::20/64"), ip_interface("fe80::20/64"))}
    world.net.echoes = {"fe80::1": 0.5}
    world.net.macs.clear()
    found = gate(world, **both)
    assert found.verdict is NOTICE and "The gateway 192.168.42.1 does not answer" in str(found.result)
    assert any("fe80::1: 4 of 4" in t for t in texts(found))
    world.net.echoes = {"fe80::1": 0.5, "192.168.42.1": [0.4, None, 0.4, 0.4]}
    assert "25 % of the packets are lost" in str(gate(world, **both).result)


def test_a_silent_tunnel_proves_nothing(world):
    world.net.nics = (replace(TUNNEL, gateways=(IP("10.8.0.1"),)),)
    assert network.gateway(world.bench(), needed=True).verdict is UNKNOWN


def test_owner_of_an_address(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test"), t.host("192.168.42.30", CAMERA, "camera.lab.test"))

    def ask(ip="192.168.42.9", **options):
        bench = world.bench()
        return network.neighbour(bench, bench.target(IP(ip)), ws, **options)
    nobody = ask()
    assert nobody.verdict is FAILED and "Nobody answers" in str(nobody.result) and not nobody.data
    world.net.macs["192.168.42.9"] = NAS
    assert ask(unique=True).verdict is OK
    world.net.macs["192.168.42.9"] = CAMERA
    other = ask()
    assert other.verdict is NOTICE and "The inventory expects 00:11:32:AA:BB:CC." in texts(other)
    assert "In the inventory, 44:19:B6:00:00:30 belongs to camera.lab.test." in texts(other)
    world.net.macs["192.168.42.9"] = (NAS, CAMERA)
    twins = ask()
    assert twins.verdict is FAILED and str(twins.result).startswith("2 hardware addresses")
    world.net.macs["192.168.42.9"], world.net.platform = NAS, "windows"
    assert ask().verdict is OK and ask(unique=True).verdict is UNKNOWN      # Windows only shows one answer.
    for ip in ("10.0.0.9", "192.168.42.20"):       # Another network, then this computer.
        assert network.neighbour(world.bench(), IP(ip)) is None


def test_only_the_present_holder_of_an_address_is_expected(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", CAMERA, "camera.lab.test"))
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test"), t.host("192.168.42.30", CAMERA, "camera.lab.test"))

    def ask(ip, mac):
        world.net.macs[ip], bench = mac, world.bench()
        return network.neighbour(bench, bench.target(IP(ip)), ws)
    back = ask("192.168.42.9", CAMERA)       # The former holder took the address of the NAS.
    assert back.verdict is NOTICE and "The inventory expects 00:11:32:AA:BB:CC." in texts(back)
    t.run(t.host("192.168.42.10", NAS, "nas.lab.test"), t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    assert ask("192.168.42.9", "00:1B:21:00:00:01").verdict is OK      # The inventory expects nobody any more.


# Names

@pytest.mark.parametrize(("zones", "verdict", "words"), [
    ([{PROBE: [PAGE]}], OK, "The DNS servers answer"),
    ([None], FAILED, "No DNS server answers"),
    ([{PROBE: [PAGE]}, None], NOTICE, "No answer from 192.168.42.2"),
    ([{"*": "SERVFAIL"}], NOTICE, "refuses to answer"), ([{"*": "REFUSED"}], NOTICE, "refuses to answer"),
    ([{}], NOTICE, "does not know connectivity-check.ubuntu.com, a public name that exists"),
    ([{"*": [PAGE]}], NOTICE, "gives an address to a name that does not exist"),
])
def test_dns_servers(world, zones, verdict, words):
    servers = [f"192.168.42.{n}" for n in range(1, len(zones) + 1)]
    world.names.zones = dict(zip(servers, zones))
    world.net.nics = (replace(ETH, dns=tuple(map(IP, servers))),)
    found = network.dns_servers(world.bench(), PROBE)
    assert found.verdict is verdict and words in str(found.result)


def test_a_computer_without_dns_server(world):
    world.net.nics = (replace(ETH, dns=()),)
    world.net.dns_servers = lambda: ()
    assert network.dns_servers(world.bench(), PROBE).verdict is FAILED
    assert network.dns_servers(world.bench(), PROBE, needed=False).verdict is NOTICE


def test_the_place_of_a_silent_server_changes_its_effect(world):
    world.net.nics = (replace(ETH, dns=(IP("192.168.42.1"), IP("192.168.42.2"))),)
    for silent, words in (("192.168.42.1", "wait for this server before"), ("192.168.42.2", "only ask it when")):
        world.names.zones = {f"192.168.42.{n}": {PROBE: [PAGE], "nas.lab.test": ["192.168.42.9"]} for n in (1, 2)}
        world.names.zones[silent], world.system = None, {"nas.lab.test": ["192.168.42.9"], PROBE: [PAGE]}
        world.names.asked.clear()
        for found in (network.dns_servers(world.bench(), PROBE), network.resolution(world.bench(), "nas.lab.test")):
            assert found.verdict is NOTICE and str(found.result) == f"No answer from {silent}."
            assert words in str(found.hypothesis)
        assert [name for ip, name in world.names.asked if ip == silent] == [PROBE] * 2 + ["nas.lab.test"] * 2


def test_encrypted_dns_is_not_a_failure(world):
    world.names.zones["192.168.42.1"], world.system[PROBE] = None, [PAGE]
    found = network.dns_servers(world.bench(), PROBE)
    assert found.verdict is NOTICE and "names are resolved" in str(found.result)


def test_only_a_server_that_stays_slow_is_reported(world, monkeypatch):
    monkeypatch.setattr(network, "SLOW_DNS_MS", 150)
    world.names.delays = [0.2]
    assert network.dns_servers(world.bench(timeout_ms=2000), PROBE).verdict is OK      # It asked other servers.
    world.names.delays = [0.2, 0.2]
    assert "even the second time" in str(network.dns_servers(world.bench(timeout_ms=2000), PROBE).result)


def resolve(world, name, *zones, **options):
    servers = [f"192.168.42.{n}" for n in range(1, len(zones) + 1)]
    world.names.zones = dict(zip(servers, zones))
    world.net.nics = (replace(ETH, dns=tuple(map(IP, servers))),)
    return network.resolution(world.bench(), name, **options)


def test_a_name_that_designates_a_device(world):
    found = resolve(world, "nas.lab.test", {"nas.lab.test": ["192.168.42.9", "fd00::9"]})
    assert found.verdict is OK and found.data["addresses"] == ["192.168.42.9", "fd00::9"]
    assert str(found.result) == "nas.lab.test designates 192.168.42.9, fd00::9."
    alone = resolve(world, "nas.lab.test", {"nas.lab.test": ["fd00::9"]})
    assert alone.verdict is OK and "192.168.42.1: nas.lab.test gives no address in" in texts(alone)[0]


@pytest.mark.parametrize(("name", "zone", "words", "why"), [
    ("nope.lab.test", {}, "does not exist", "misspelled"),
    ("empty.lab.test", {"*": []}, "gives no address", "record"),
    ("printer.local", {}, "does not exist", "announce the names in .local themselves"),
    ("nas.lab.test", {"*": "REFUSED"}, "refuse to look for", "does not accept this computer"),
    ("nas.lab.test", None, "No DNS server answers", "port 53")])
def test_a_name_without_address(world, name, zone, words, why):
    found = resolve(world, name, zone)
    assert found.verdict is FAILED and words in str(found.result) and why in str(found.hypothesis)


def test_absences_that_accuse_the_server_or_nobody(world):
    public = resolve(world, PROBE, {}, exists=True)
    assert public.verdict is FAILED and "no access to the Internet" in str(public.hypothesis)
    assert "complete name" in str(resolve(world, "nas", {}).following)
    assert resolve(world, "long.lab.test", {"*": "TRUNCATED"}).verdict is UNKNOWN


def test_a_refusal_without_its_question_is_a_refusal(world, monkeypatch):
    """RFC 1035 lets a server answer with a header only when it refuses."""
    monkeypatch.setattr(Names, "answer", lambda _self, data, _kind, flags: data[:2] + struct.pack("!H8x", flags))
    refused = resolve(world, "nas.lab.test", {"*": 0x8105})
    assert refused.verdict is FAILED and "refuse to look for" in str(refused.result)
    assert "refuses to answer" in str(network.dns_servers(world.bench(), PROBE).result)
    empty = resolve(world, "nas.lab.test", {"*": 0x8180})       # Without its question, a success proves nothing.
    assert "No DNS server answers" in str(empty.result)


def test_a_malformed_address_is_not_an_address(world, monkeypatch):
    monkeypatch.setattr(Names, "answer", lambda _s, data, kind, _: (
        data[:2] + struct.pack("!5H", 0x8180, 1, 1, 0, 0) + data[12:] + b"\xc0\x0c"
        + struct.pack("!HHIH", kind, 1, 60, 3) + b"abc"))
    world.system["www.example.ch"] = ["8.8.8.8"]
    found = resolve(world, "www.example.ch", {"*": 0}, {"*": 0})
    assert found.data["addresses"] == ["8.8.8.8"] and "gives no address" in texts(found)[0]


def test_programs_that_do_not_obtain_a_known_name(world):
    """The servers are right, and the names are still not resolved on this computer."""
    world.system["nas.lab.test"] = []
    found = world.run("names", "nas.lab.test")
    assert trail(found) == "interface+ gateway+ resolution-" and found.verdict is FAILED
    assert "do not obtain the address of nas.lab.test" in str(found.conclusion)
    assert "DNS cache" in str(found.cause.fix) and found.cause.data["addresses"] == ["192.168.42.9"]


def test_a_name_without_any_dns_server(world):
    world.net.nics, world.net.dns_servers = (replace(ETH, dns=()),), lambda: ()
    found = world.run("device", "nas.lab.test")
    assert found.verdict is FAILED and str(found.conclusion).endswith("No DNS server is configured.")


def test_contradictory_servers(world):
    here, there = {"nas.lab.test": ["192.168.42.9"]}, {"nas.lab.test": ["192.168.42.8"]}
    for second in (there, {}):
        assert "different answers" in str(resolve(world, "nas.lab.test", here, second).result)
    assert resolve(world, "nas.lab.test", here, here).verdict is OK
    # A public site gives the address of its nearest computer, which is not a contradiction.
    spread = resolve(world, "www.example.ch", {"www.example.ch": ["8.8.4.4"]}, {"www.example.ch": ["8.8.8.8"]})
    assert spread.verdict is OK


def test_the_programs_use_another_address(world):
    zone = {"nas.lab.test": ["192.168.42.9"], "test-pc.lab.test": ["192.168.42.20"]}
    world.system["nas.lab.test"] = ["192.168.42.30"]
    found = resolve(world, "nas.lab.test", zone)
    assert found.verdict is NOTICE and "VPN" in str(found.hypothesis)
    assert found.data["addresses"] == ["192.168.42.30"]
    tools.HOSTS.write_text("192.168.42.30 nas.lab.test\n")
    assert "hosts file takes precedence" in str(resolve(world, "nas.lab.test", zone).hypothesis)
    world.system["test-pc.lab.test"] = ["127.0.1.1"]       # Usual for the own name of a computer.
    assert resolve(world, "test-pc.lab.test", zone).verdict is OK


def test_a_wildcard_zone_is_mentioned(world):
    found = resolve(world, "typo.lab.test", {"*.lab.test": ["192.168.42.9"]})
    assert found.verdict is OK and texts(found)[-1] == \
        "Every name of lab.test gives this address, even an invented one."


# DHCP servers

def offers(**changes):
    found = {}
    for number, (address, options) in enumerate(changes.items()):
        source = address.replace("_", ".")[1:]
        found[source] = dhcpwire.decode(dhcp(2, 7, options.get("offered", f"192.168.42.{60 + number}"), *(
            option(code, IP(value).packed) for code, value in ((1, options.get("mask", "255.255.255.0")),
                                                              (3, options.get("gateway", "192.168.42.1")),
                                                              (6, options.get("dns", "192.168.42.1")))),
            option(51, struct.pack("!I", options.get("lease", 7200))), source=source, standard=False))
    return found


@pytest.mark.parametrize(("found", "verdict", "words"), [
    ({}, UNKNOWN, "No DHCP server answered"),
    (offers(_192_168_42_1={}), OK, "One DHCP server answers: 192.168.42.1"),
    (offers(_192_168_42_1={}, _192_168_42_2={}), NOTICE, "Several DHCP servers answer"),
    (offers(_192_168_42_1={}, _192_168_42_7={"dns": "192.168.42.7"}), NOTICE, "different settings"),
    (offers(_192_168_1_1={"offered": "192.168.1.50"}), NOTICE, "addresses of another network"),
    (offers(_192_168_42_7={"gateway": "192.168.42.7"}), NOTICE, "another gateway"),
    (offers(_192_168_42_1={"mask": "255.255.0.0"}), NOTICE, "255.255.0.0, and this computer uses 255.255.255.0"),
    (offers(_192_168_42_1={"mask": "255.0.255.0"}), OK, "One DHCP server"),        # An absurd mask proves nothing.
])
def test_dhcp_servers(world, monkeypatch, found, verdict, words):
    monkeypatch.setattr(Bench, "offers", lambda *_: found)
    result = network.dhcp(world.bench())
    assert result.verdict is verdict and words in str(result.result)
    assert not re.search("malicious|rogue|attack|pirate", " ".join(map(str, (result.hypothesis, *result.evidence))))


def test_an_offer_is_described_with_what_is_known(world, ws, monkeypatch):
    t = Timeline(ws)
    t.run(t.host("192.168.42.7", NAS, "nas.lab.test"))
    monkeypatch.setattr(Bench, "offers", lambda *_: offers(_192_168_42_1={}, _192_168_42_7={
        "gateway": "192.168.42.7", "lease": dhcpwire.FOREVER}))
    assert texts(network.dhcp(world.bench(), ws)) == [
        "192.168.42.1, the gateway of this computer, offers 192.168.42.60, mask 255.255.255.0, "
        "gateway 192.168.42.1, DNS 192.168.42.1, lease 120 min.",
        "192.168.42.7 (nas.lab.test) offers 192.168.42.61, mask 255.255.255.0, "
        "gateway 192.168.42.7, DNS 192.168.42.1, lease unlimited."]


def test_a_network_with_ipv6_only_needs_no_dhcp_server(world, monkeypatch):
    world.net.nics = (replace(ETH, **V6),)
    monkeypatch.setattr(Bench, "offers", lambda *_: {})
    found = network.dhcp(world.bench())
    assert found.verdict is UNKNOWN and "only IPv6" in str(found.hypothesis)


def test_dhcp_without_the_right_to_ask(world, monkeypatch):
    def refused(*_):
        raise PermissionError(13, "Permission denied")
    monkeypatch.setattr(Bench, "offers", refused)
    found = network.dhcp(world.bench())
    assert found.verdict is UNKNOWN and "port 68" in str(found.hypothesis)
    assert texts(found) == ["Message of the system: Permission denied."]
    assert network.dhcp(world.bench(interface=TUNNEL)).verdict is UNKNOWN


# Route, echo, path and size

def test_routes(world):
    def ask(ip):
        return target.route(world.bench(), IP(ip))
    assert str(ask("192.168.42.9").result) == "192.168.42.9 is on the network of this computer."
    away = ask("192.168.60.9")
    assert away.data == {"gateway": "192.168.42.1"} and texts(away) == ["Route used: 0.0.0.0/0 by Ethernet test."]
    assert "an address of this computer" in str(ask("192.168.42.20").result)
    assert ask("fd00::9").verdict is FAILED and "no route" in str(ask("fd00::9").result)
    world.net.nics = (ETH, TUNNEL)
    world.net.extra_routes = [Route(ip_network("192.168.42.0/25"), None, 12)]
    caught = ask("192.168.42.9")
    assert caught.verdict is NOTICE and "but the traffic leaves by VPN test" in str(caught.result)


@pytest.mark.parametrize(("value", "verdict", "words"), [
    (0.8, OK, "answers in 0.8 ms"), (None, UNKNOWN, "does not answer echo requests"),
    ([1, None, 1, 1], NOTICE, "25 % of the packets are lost"),
    (Echo("unreachable", IP("192.168.42.1"), 1.0), FAILED, "192.168.42.1 reports that 192.168.42.9 cannot"),
    (Echo("unreachable", IP("192.168.42.9"), 1.0), FAILED, "An error message says that 192.168.42.9"),
    (Echo("expired", IP("192.168.42.1"), 1.0), FAILED, "turn in circles until 192.168.42.1 discards them"),
    (PermissionError(1, "Operation not permitted"), UNKNOWN, "cannot send echo requests")])
def test_echo(world, value, verdict, words):
    world.net.echoes["192.168.42.9"] = value
    bench = world.bench()
    found = target.echo(bench, bench.target(IP("192.168.42.9")))
    assert found.verdict is verdict and words in str(found.result)


@pytest.mark.parametrize(("times", "verdict", "words"), [
    ([1.0] * 20, OK, "regular"), ([1.0] * 19 + [None], NOTICE, "5 % of the packets"),
    ([1.0] * 16 + [None] * 4, FAILED, "20 % of the packets"), ([40.0] * 20, NOTICE, "40.0 ms on the local network"),
    ([1.0, 60.0] * 10, NOTICE, "on the local network"), ([None] * 20, UNKNOWN, "does not answer")])
def test_latency(world, times, verdict, words):
    world.net.echoes["192.168.42.9"], seen = list(times), []
    bench = world.bench()
    found = target.latency(bench, bench.target(IP("192.168.42.9")), 20, lambda n, value: seen.append(value))
    assert found.verdict is verdict and words in str(found.result) and seen == times == found.data["ping"]["times"]
    if times[1] == 60.0:       # The same answers are only irregular when the device is far away.
        world.net.echoes["192.168.60.9"] = list(times)
        away = world.bench("192.168.60.0/24")
        assert "irregular" in str(target.latency(away, away.target(IP("192.168.60.9"))).result)


def test_the_delay_of_a_tunnel_is_not_the_one_of_a_cable(world):
    world.net.echoes["10.8.0.5"] = 32.0
    for nics in ((TUNNEL,), (ETH, TUNNEL)):
        world.net.nics = nics
        bench = world.bench("10.8.0.0/24")
        found = target.latency(bench, bench.target(IP("10.8.0.5")))
        assert found.verdict is OK and "32.0 ms on average" in str(found.result)


def test_paths(world):
    bench = world.bench("192.168.60.0/24")
    ip = bench.target(IP("192.168.60.9"))
    world.net.paths["192.168.60.9"] = ["192.168.42.1", None]
    world.net.echoes["192.168.60.9"] = 2.0
    found = target.trace(bench, ip)
    assert found.verdict is OK
    assert texts(found) == ["1. 192.168.42.1, 1.0 ms", "2. no answer", "3. 192.168.60.9, 2.0 ms"]
    del world.net.echoes["192.168.60.9"]
    assert "The last router that answers is 192.168.42.1" in str(target.trace(bench, ip).result)
    world.net.paths["192.168.60.9"] = ["192.168.42.1", *["10.0.0.1", "10.0.0.2"] * 15]
    circle = target.trace(bench, ip)
    assert circle.verdict is FAILED and "in circles between 10.0.0.1, 10.0.0.2." in str(circle.result)
    world.net.paths["192.168.60.9"] = [f"10.0.{n}.1" for n in range(27)]
    long = target.trace(bench, ip)       # The limit of the search is not the end of the traffic.
    assert long.verdict is UNKNOWN and "stopped after 24 routers" in str(long.result)
    world.net.paths["192.168.60.9"] = ["192.168.42.1", None, "192.168.42.1", "10.0.0.1", "192.168.42.1"]
    assert "The last router that answers is 192.168.42.1" in str(target.trace(bench, ip).result)
    world.net.paths.clear()
    assert target.trace(bench, ip).verdict is UNKNOWN
    world.net.echoes["192.168.60.9"] = PermissionError(1, "Operation not permitted")
    assert target.trace(bench, ip).verdict is UNKNOWN is target.mtu(bench, ip).verdict


@pytest.mark.parametrize(("ip", "nic", "limit", "verdict", "words"), [
    ("192.168.60.9", {}, (1500, None, None), OK, "Packets of 1500 bytes"),
    ("192.168.60.9", {}, (1420, "192.168.42.1", 1420), OK, "announces it correctly"),
    ("192.168.60.9", {}, (1420, None, None), FAILED, "larger than 1420 bytes disappear"),
    ("192.168.60.9", {}, (1052, None, None), UNKNOWN, "only answers echo requests of 1052 bytes"),
    ("192.168.42.9", {"mtu": 9000}, (1500, None, None), FAILED, "larger than 1500 bytes"),
    ("192.168.42.9", {}, (100, None, None), UNKNOWN, "variable size")])
def test_packet_size(world, ip, nic, limit, verdict, words):
    world.net.nics = (replace(ETH, **nic),)
    world.device(ip)
    world.net.sizes[ip] = limit
    bench = world.bench("192.168.60.0/24", "192.168.42.0/24")
    found = target.mtu(bench, bench.target(IP(ip)))
    assert found.verdict is verdict and words in str(found.result)
    if nic:
        assert "Give the same MTU" in str(found.fix)


def test_a_narrow_ipv4_path_is_not_excluded(world):
    """IPv6 promises 1280 bytes on every path (RFC 8200). IPv4 only promises 68 (RFC 791)."""
    world.device("192.168.60.9")
    world.net.sizes["192.168.60.9"] = (1052, None, None)
    bench = world.bench("192.168.60.0/24")
    found = target.mtu(bench, bench.target(IP("192.168.60.9")))
    assert found.verdict is UNKNOWN and "or the path is really that narrow" in str(found.hypothesis)
    assert "Transfer a large file" in str(found.following)


def test_the_size_of_the_interface_is_the_real_one(world):
    world.net.nics = (replace(ETH, mtu=9000),)
    world.device("192.168.60.9")
    bench = world.bench("192.168.60.0/24")
    assert texts(target.mtu(bench, bench.target(IP("192.168.60.9")))) == [
        "Interface: 9000 bytes. Path: 1500 bytes.", "The sizes above 1500 bytes were not tested."]


# Ports and services

HTTP = b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n<title>Intranet</title>"


def web(page=HTTP):
    return lambda s: (s.recv(2000), s.sendall(page))


@pytest.mark.parametrize(("door", "ip", "state", "words", "why"), [
    (None, "192.168.42.9", "closed", "refuses the connection on the port 443", "Some firewalls also refuse"),
    (SILENT, "192.168.42.9", "filtered", "does not answer", "Nobody uses this address now, or a firewall"),
    (SILENT, "192.168.60.9", "filtered", "does not answer", "Nobody uses this address now, or a firewall"),
    (OSError(113, "No route to host"), "192.168.42.9", "filtered", "cannot be reached", "The firewall of the"),
    (OSError(113, "No route to host"), "192.168.60.9", "filtered", "cannot be reached", "A router or a firewall"),
    (PermissionError(13, "Permission denied"), "192.168.42.9", "unknown", "itself prevents", "Its firewall"),
    (OSError(99, "Cannot assign address"), "192.168.42.9", "unknown", "itself prevents", "has just changed"),
    (OSError(100, "Network is down"), "192.168.60.9", "unknown", "itself prevents", "has just changed")])
def test_a_port_that_does_not_open(world, door, ip, state, words, why):
    if door is not None:
        world.doors[ip, 443] = door
    bench = world.bench("192.168.42.0/24", "192.168.60.0/24")
    found = target.port(bench, bench.target(IP(ip)), 443)
    assert found.verdict is FAILED and found.data["state"] == state
    assert words in str(found.result) and why in str(found.hypothesis)


def test_a_device_that_gave_a_sign_of_life_is_not_said_to_be_off(world):
    for ip, last, why in (("192.168.42.9", "neighbour+ echo+ ports-", "The firewall of the device"),
                          ("192.168.60.9", "gateway+ echo+ ports- path+", "on the device or on the way")):
        world.device(ip)
        world.doors = {(ip, n): SILENT for n in assistant.USUAL_PORTS}
        found = world.run("device", ip, "192.168.42.0/24", "192.168.60.0/24")
        assert trail(found).endswith(last)
        assert str(found.cause.hypothesis) == "The device is there, so a firewall ignores this computer."
        one = world.run("device", f"{ip}:443", "192.168.42.0/24", "192.168.60.0/24")
        assert why in str(one.cause.hypothesis)


def test_connections_that_this_computer_forbids(world):
    world.device("192.168.42.9")
    world.doors = {("192.168.42.9", n): PermissionError(13, "Permission denied") for n in assistant.USUAL_PORTS}
    found = world.run("device", "192.168.42.9")
    assert "This computer itself prevents these connections." in str(found.conclusion)


def test_a_service_that_moved_to_another_port(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test", services=[
        t.tcp(443, "https", "nginx", "1.24.0"), t.tcp(7443, "https"), t.tcp(22, "ssh")]))
    world.device("192.168.42.9")
    with server(web()) as port:
        world.doors["192.168.42.9", 8443] = port
        found = world.run("application", "https://nas.lab.test/", ws=ws)
    assert trail(found) == "interface+ resolution+ memory+ route+ neighbour+ echo+ port- moved?"
    assert found.verdict is FAILED and found.cause.id == "moved"
    assert str(found.conclusion) == ("The device refuses the connection on the port 443. The device accepts "
                                     "connections on other ports: 8443.")
    assert texts(step(found, "moved")) == ["Ports tested: 7443, 8443, 9443, 4443, 80, 8080.",
                                           "Port 8443: http nginx 1.24.0."]
    assert "Inventory: nginx 1.24.0, last seen open on 2026-06-01." in texts(step(found, "port"))
    del world.doors["192.168.42.9", 8443]
    assert trail(world.run("application", "nas.lab.test", ws=ws)).endswith("port- moved.")


def test_a_site_without_encryption_is_found(world):
    """Nobody said that the application uses the port 443."""
    world.device("192.168.42.9")
    with server(web()) as port:
        world.doors["192.168.42.9", 80] = port
        found = world.run("application", "nas.lab.test")
    assert str(found.conclusion).endswith("The device accepts connections on other ports: 80.")


def test_services_of_a_device(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, services=[t.tcp(80, "http"), t.tcp(5000, "http")]))
    bench = world.bench()
    ip = bench.target(IP("192.168.42.9"))
    with server(web()) as port:
        world.doors["192.168.42.9", 80] = port
        lost = target.ports(bench, ip, [80, 5000], ws)
        assert lost.verdict is NOTICE and "closed or silent: 5000" in str(lost.result)
        assert target.ports(bench, ip, [80, 5000]).verdict is OK       # Nothing was expected on 5000.
    world.doors.clear()
    assert target.ports(bench, ip, [80, 5000], ws).verdict is FAILED
    assert target.ports(bench, ip, [22, 135]).verdict is NOTICE       # It answers, so it can be reached.
    world.doors = {("192.168.42.9", n): SILENT for n in (22, 135)}
    assert target.ports(bench, ip, [22, 135]).verdict is FAILED


def ask(world, talk, number, name=""):
    bench = world.bench()
    with server(talk) as port:
        world.doors["192.168.42.9", number] = port
        return target.service(bench, bench.target(IP("192.168.42.9")), number, name)


def test_what_a_service_says(world):
    found, fact = ask(world, web(), 8080)
    assert found.verdict is OK and fact.product == "nginx" and "HTTP status 200. Title: Intranet" in texts(found)
    failing, _ = ask(world, web(b"HTTP/1.1 503 Service Unavailable\r\n\r\n"), 80)
    assert failing.verdict is FAILED and "the error 503" in str(failing.result)
    for status, verdict in ((401, OK), (403, NOTICE), (404, NOTICE)):       # A login page is a normal answer.
        page, _ = ask(world, web(b"HTTP/1.1 %d Refused\r\n\r\n" % status), 80)
        assert page.verdict is verdict and (verdict is OK or f"the status {status}" in str(page.result))
    moved, _ = ask(world, web(b"HTTP/1.1 301 Moved\r\nLocation: https://nas.lab.test/\r\n\r\n"), 80)
    assert moved.verdict is OK and "Redirection to https://nas.lab.test/." in texts(moved)
    odd, _ = ask(world, web(), 8443)       # HTTP in clear on a port that usually uses TLS
    assert odd.verdict is OK and str(odd.result) == "The service answers as http."


def test_a_slow_application_is_not_a_silent_one(world, monkeypatch):
    monkeypatch.setattr(target, "PATIENCE", 6.0)
    found, _ = ask(world, lambda s: (s.recv(2000), time.sleep(2.2), s.sendall(HTTP)), 80)
    assert found.verdict is OK


def test_the_site_named_by_the_operator_is_the_one_tested(world):
    """One address can publish several sites. Asking for the address would test another one."""
    def sites(s):
        host = re.search(rb"Host: (\S+)", s.recv(2000))[1]
        s.sendall(HTTP if host == b"app.lab.test" else b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
    assert ask(world, sites, 80)[0].verdict is FAILED
    assert ask(world, sites, 80, "app.lab.test")[0].verdict is OK


def test_the_silence_of_a_service(world):
    blocked, _ = ask(world, lambda s: None, 80)
    assert blocked.verdict is FAILED and "stays silent" in str(blocked.result)
    unknown, fact = ask(world, lambda s: None, 5432)
    assert unknown.verdict is UNKNOWN and fact.score < 55
    assert texts(unknown) == ["This port is usually the one of postgresql."]
    speaking, _ = ask(world, lambda s: s.sendall(b"welcome to the \x07machine\r\n"), 4000)
    assert speaking.verdict is UNKNOWN and "Banner: welcome to the machine" in texts(speaking)
    camera, _ = ask(world, lambda s: None, 8000)       # Often the web, and as often a protocol of its own.
    assert camera.verdict is UNKNOWN and "wait for a request of their own protocol" in str(camera.hypothesis)


@pytest.mark.parametrize("number", [9100, 502])
def test_nothing_is_sent_to_a_port_that_acts_on_anything(world, number):
    """A printer prints whatever it receives. A diagnostic promises to change nothing."""
    received = []

    def listen(s):
        s.settimeout(0.5)
        received.append(s.recv(100))
    world.device("192.168.42.9")
    with server(listen) as port:
        world.doors["192.168.42.9", number] = port
        found = world.run("application", f"192.168.42.9:{number}")
        read = world.run("certificate", f"192.168.42.9:{number}")
    assert not any(received) and found.verdict is UNKNOWN is read.verdict
    assert "Nothing was sent to it on purpose" in str(found.conclusion) == str(read.conclusion)


# Certificates

def openssl(folder, *arguments):
    subprocess.run(["openssl", *arguments], cwd=folder, check=True, capture_output=True)


@pytest.fixture(scope="session")
def pki(tmp_path_factory):
    """A private authority as many companies have one: accepted by the systems, without the recent extensions."""
    if which("openssl") is None:
        pytest.skip("needs openssl to create keys")
    folder = tmp_path_factory.mktemp("pki")
    (folder / "ca.cnf").write_text("[req]\ndistinguished_name=dn\nprompt=no\n[dn]\nCN=Lab CA\n[v3]\n"
                                   "basicConstraints=CA:TRUE\n")
    openssl(folder, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", "ca.key", "-out", "ca.pem", "-days",
            "90", "-config", "ca.cnf", "-extensions", "v3")
    (folder / "leaf.ext").write_text("subjectAltName=DNS:nas.lab.test,DNS:*.apps.lab.test,IP:192.168.42.9\n")
    openssl(folder, "req", "-newkey", "rsa:2048", "-nodes", "-keyout", "leaf.key", "-out", "leaf.csr", "-subj",
            "/CN=nas.lab.test")
    openssl(folder, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey", "ca.key", "-out", "leaf.pem",
            "-days", "60", "-extfile", "leaf.ext")
    return folder


def secure(pki, talk=lambda s: s.recv(2000), before=None, **options):
    """A TLS conversation, after an optional exchange in clear."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(pki / "leaf.pem", pki / "leaf.key")
    for name, value in options.items():
        setattr(context, name, value)
    if "verify_mode" in options:
        context.load_verify_locations(pki / "ca.pem")

    def converse(raw):
        if before is None or before(raw):
            with context.wrap_socket(raw, server_side=True) as sock:
                talk(sock)
    return converse


def examine(world, talk, number=443, name="nas.lab.test", ip="192.168.42.9"):
    bench = world.bench()
    with server(talk) as port:
        world.doors[ip, number] = port
        return target.certificate(bench, bench.target(IP(ip)), number, name)


def test_a_valid_certificate_of_a_private_authority(world, pki, monkeypatch):
    refused = examine(world, secure(pki))
    assert refused.verdict is NOTICE and "does not trust the issuer" in str(refused.result)
    assert "the authority is internal" in str(refused.hypothesis)
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.pem"))
    for name in ("nas.lab.test", "erp.apps.lab.test", ""):       # The last one is the address, listed too.
        assert examine(world, secure(pki), name=name).verdict is OK
    for name in ("other.lab.test", "apps.lab.test", "a.b.apps.lab.test"):
        wrong = examine(world, secure(pki), name=name)
        assert wrong.verdict is FAILED and f"was not issued for {name}" in str(wrong.result)
    by_address = examine(world, secure(pki), name="", ip="192.168.42.8")
    assert by_address.verdict is NOTICE and "does not contain the address 192.168.42.8" in str(by_address.result)


def script(*turns):
    """What a service says in clear, each time after it recognised what the client sent."""
    def exchange(raw):
        for expected, reply in turns:
            if expected is not None and not re.search(expected, raw.recv(2000), re.S):
                return False
            raw.sendall(reply)
        return True
    return exchange


DIALOGUES = {
    25: script((None, b"220-hello\r\n220 mail ESMTP\r\n"),
               (rb"^EHLO ", b"250-mail\r\n250-SIZE\r\n250 STARTTLS\r\n"), (rb"^STARTTLS", b"220 ready\r\n")),
    21: script((None, b"220 ftp\r\n"), (rb"^AUTH TLS", b"234 go\r\n")),
    110: script((None, b"+OK pop\r\n"), (rb"^STLS", b"+OK go\r\n")),
    143: script((None, b"* OK imap\r\n"), (rb"^a STARTTLS", b"a OK go\r\n")),
    389: script((rb"^\x30\x1d\x02\x01\x01\x77\x18\x80\x161\.3\.6\.1\.4\.1\.1466\.20037$",
                 b"\x30\x0c\x02\x01\x01\x78\x07\x0a\x01\x00\x04\x00\x04\x00")),
    3389: script((rb"^\x03\x00\x00\x13\x0e\xe0.{5}\x01\x00\x08\x00\x03\x00\x00\x00$",
                  b"\x03\x00\x00\x13\x0e\xd0\x00\x00\x12\x34\x00\x02\x1f\x08\x00\x02\x00\x00\x00")),
    5432: script((rb"^\x00\x00\x00\x08\x04\xd2\x16\x2f$", b"S")),
}


@pytest.mark.parametrize("number", DIALOGUES)
def test_services_that_begin_in_clear(world, pki, monkeypatch, number):
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.pem"))
    found = examine(world, secure(pki, before=DIALOGUES[number]), number)
    assert found.verdict is OK and "Versions accepted: TLSv1.2, TLSv1.3." in texts(found)
    assert "starts the encryption on request" in texts(found)[0]


def test_what_is_not_a_certificate(world, pki):
    plain = examine(world, web())
    assert plain.verdict is FAILED and "does not speak TLS" in str(plain.result)
    refused = examine(world, lambda s: (s.sendall(b"220 mail\r\n"), s.recv(99), s.sendall(b"502 no\r\n")), 587)
    assert refused.verdict is NOTICE and "does not offer encryption" in str(refused.result)
    assert texts(refused)[-1] == "Answer of the service: 502 no"
    world.doors["192.168.42.9", 443] = ConnectionRefusedError(111, "Connection refused")
    bench = world.bench()
    assert "failed" in str(target.certificate(bench, bench.target(IP("192.168.42.9")), 443, "").result)


def test_a_handshake_without_answer_does_not_prove_that_nothing_is_encrypted(world, monkeypatch):
    def cut(s):
        s.recv(10)
        s.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))      # sends a reset
    closed = "closed as soon as the encryption starts"
    for talk, words in ((cut, closed), (lambda s: s.recv(2000), closed),
                        (lambda s: time.sleep(3.2), "does not answer the request for encryption")):
        found = examine(world, talk)
        assert found.verdict is FAILED and words in str(found.result) and found.hypothesis and found.fix


@pytest.mark.parametrize("version", [ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_3])
def test_a_service_that_wants_a_client_certificate_speaks_tls(world, pki, version):
    talk = secure(pki, verify_mode=ssl.CERT_REQUIRED, maximum_version=version)
    found = examine(world, talk)
    if version is ssl.TLSVersion.TLSv1_2:
        assert found.verdict is FAILED and "speaks TLS and refuses this connection" in str(found.result)
        service, _ = ask(world, talk, 443)
        assert service.verdict is UNKNOWN and "speaks TLS" in str(service.result)
    else:       # The certificate is readable, and the refusal comes later.
        assert "does not trust the issuer" in str(found.result)


def days(count):
    return iso(datetime.now(UTC) + timedelta(days=count))


CERTIFICATE = describe(base64.b64decode(certificates.RSA)) | {"not_before": days(-100), "not_after": days(200)}


@pytest.mark.parametrize(("changes", "facts", "name", "verdict", "words"), [
    ({}, {}, "web-01.lab.test", OK, "is valid for web-01.lab.test"), ({}, {}, "", OK, "is valid for 192.168.60.10"),
    ({"not_after": days(-1)}, {"trust": "certificate has expired"}, "web-01.lab.test", FAILED, "expired on"),
    ({"not_before": days(2)}, {}, "web-01.lab.test", FAILED, "not valid yet"),
    ({"not_after": days(5)}, {}, "web-01.lab.test", NOTICE, "expires on"),
    ({"not_after": days(5)}, {}, "nas.lab.test", FAILED, "was not issued for nas.lab.test"),
    ({"names": [], "common_name": "web-01.lab.test"}, {}, "web-01.lab.test", NOTICE, "only has a common name"),
    ({}, {"versions": ["TLSv1", "TLSv1.1"]}, "web-01.lab.test", FAILED, "obsolete versions of TLS"),
    ({"bits": 1024}, {}, "web-01.lab.test", NOTICE, "RSA 1024 bits"),
    ({"signature": "sha1WithRSAEncryption"}, {}, "web-01.lab.test", NOTICE, "obsolete algorithm"),
    ({}, {"trust": "self-signed certificate"}, "web-01.lab.test", NOTICE, "does not trust the issuer"),
    ({}, {"trust": "not verified"}, "web-01.lab.test", OK, "is valid"),
    ({}, {"trust": "unable to get local issuer certificate"}, "web-01.lab.test", NOTICE, "does not trust the"),
    ({}, {"trust": "unsuitable certificate purpose"}, "web-01.lab.test", NOTICE,
     "refuses the certificate: unsuitable certificate purpose."),
])
def test_problems_of_a_certificate(world, changes, facts, name, verdict, words):
    facts = {"certificate": CERTIFICATE | changes, "versions": ["TLSv1.2"], "trust": "trusted"} | facts
    found = target.certificate(world.bench(), IP("192.168.60.10"), 443, name, facts)
    assert found.verdict is verdict and words in str(found.result)


def test_every_problem_of_a_certificate_is_listed(world):
    facts = {"certificate": CERTIFICATE | {"not_after": days(5), "self_signed": False}, "versions": ["TLSv1.2"],
             "trust": "certificate has expired"}
    found = target.certificate(world.bench(), IP("192.168.60.10"), 443, "nas.lab.test", facts)
    assert found.verdict is FAILED and sum(t.startswith("Another problem: ") for t in texts(found)) == 2
    other = target.certificate(world.bench(), IP("192.168.60.10"), 443, "web-01.lab.test", facts)
    assert str(other.hypothesis) == "A certificate of the chain has expired."
    for changes, trust, count in (({"not_before": days(2)}, "certificate is not yet valid", 0),
                                  ({"not_after": days(-1)}, "certificate has expired", 0),
                                  ({"not_after": days(-1)}, "self-signed certificate", 1)):       # still true later
        dated = target.certificate(world.bench(), IP("192.168.60.10"), 443, "web-01.lab.test", {
            "certificate": CERTIFICATE | changes, "versions": ["TLSv1.2"], "trust": trust})
        assert dated.verdict is FAILED and sum("issuer of" in t for t in texts(dated)) == count
    assert target.certificate(world.bench(), IP("192.168.60.10"), 443, "", {"versions": []}).verdict is UNKNOWN


# Memory of the inventory

def test_a_device_that_changed_its_address(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    t.run(t.host("192.168.42.31", CAMERA, "camera.lab.test"))
    assert "no longer uses 192.168.42.30" in str(target.memory(ws, IP("192.168.42.30")).result)
    elsewhere = target.memory(ws, IP("192.168.42.99"), "camera.lab.test")
    assert elsewhere.verdict is NOTICE and "at another address" in str(elsewhere.result)
    assert target.memory(ws, IP("192.168.42.31")).verdict is OK
    assert target.memory(ws, IP("192.168.42.99")) is None is target.memory(None, IP("192.168.42.31"))
    world.net.learn("192.168.42.35", CAMERA, "stale")
    old = world.run("vanished", "192.168.42.30", ws=ws)
    assert trail(old) == "interface+ memory? route+ neighbour- elsewhere?" and old.verdict is FAILED
    assert "This computer recently saw the device at 192.168.42.35" in str(old.conclusion)
    world.net.macs["192.168.42.35"] = CAMERA
    sure = world.run("vanished", "192.168.42.30", ws=ws)
    assert str(sure.conclusion).endswith("The device now uses 192.168.42.35.")
    world.net.table.clear()
    assert trail(world.run("vanished", "192.168.42.30", ws=ws)).endswith("neighbour- elsewhere.")


def test_the_services_of_a_former_holder_are_not_expected(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", CAMERA, "camera.lab.test", services=[t.tcp(554, "rtsp")]))
    t.run(t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    world.device("192.168.42.9")
    with server(web()) as port:
        world.doors["192.168.42.9", 443] = port
        found = world.run("device", "192.168.42.9", ws=ws)
    assert "Open ports: 443." in str(step(found, "ports").result)
    assert "camera.lab.test no longer uses 192.168.42.9." in str(step(found, "memory").result)


def test_the_former_owner_of_an_address_is_not_the_present_one(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", CAMERA, "camera.lab.test", services=[t.tcp(554, "rtsp")]))
    t.run(t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    bench = world.bench()
    alone = target.port(bench, bench.target(IP("192.168.42.9")), 554, ws)
    assert not any("Inventory" in t for t in texts(alone))      # The camera left, with its services.
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test", services=[t.tcp(5000, "http")]),
          t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    assert [d.title for d in network.devices(ws, IP("192.168.42.9"))] == ["nas.lab.test", "camera.lab.test"]
    world.device("192.168.42.9")
    world.doors["192.168.42.9", 5000] = SILENT
    found = world.run("vanished", "192.168.42.9", ws=ws)
    assert step(found, "ports").data["ports"] == {"5000": "filtered"} and found.verdict is FAILED


@pytest.mark.parametrize(("a", "b", "same"), [
    ("nas.lab.test", "NAS.lab.test.", True), ("nas.local", "nas.lab.test", True), ("nas", "nas.lab.test", True),
    ("nas.lab.test", "nas.other.test", False), ("nas", "nas-2", False)])
def test_two_ways_to_write_one_name(a, b, same):
    assert network._same_name(a, b) is same is network._same_name(b, a)


# Complete sequences

def test_a_healthy_computer(world):
    found = world.run("computer")
    assert trail(found) == "interface+ gateway+ own-address+ dns+ errors+" and found.verdict is OK
    assert str(found.conclusion).startswith("No check shows a problem.")
    world.names.zones["192.168.42.1"] = {}
    world.net.nics = (replace(ETH, gateways=()),)       # A network isolated on purpose is not a failure.
    assert trail(world.run("computer")) == "interface+ gateway? own-address+ dns? errors+"


def test_the_internet_works(world):
    world.net.echoes[PAGE] = 9.0
    with server(web(b"HTTP/1.1 204 No Content\r\n\r\n")) as port:
        world.doors[PAGE, 80] = port
        found = world.run("internet")
    assert trail(found) == "interface+ gateway+ dns+ resolution+ internet+ mtu+"
    assert str(found.conclusion) == "The Internet is reachable. No check shows a problem."
    assert {address for address, _, _ in world.contacted} == {"192.168.42.1", PAGE}


def test_what_stops_the_way_to_the_internet(world):
    world.net.paths[PAGE] = ["192.168.42.1"]
    found = world.run("internet")
    assert trail(found) == "interface+ gateway+ dns+ resolution+ internet- path?"
    assert "Connection refused" in texts(step(found, "internet"))[0]
    portal = b"HTTP/1.1 302 Found\r\nLocation: http://login.hotel.example/\r\n\r\n"
    with server(web(portal)) as port:
        world.doors[PAGE, 80] = port
        found = world.run("internet")
    assert "Another page answers in place" in str(found.conclusion)
    assert "captive portal" in str(found.cause.hypothesis)
    world.names.zones["192.168.42.1"] = {}
    assert trail(world.run("internet")) == "interface+ gateway+ dns? resolution-"


def test_the_gateway_of_a_card_that_the_system_does_not_use(world):
    """A laptop on its dock: the diagnostic was started on the cable, and the Internet goes through the Wi-Fi."""
    wifi = replace(WIFI, index=8, mac=CAMERA, addresses=(ip_interface("10.0.0.20/24"),), gateways=(IP("10.0.0.1"),))
    world.net.nics = (wifi, ETH)
    world.net.macs, world.net.echoes = {"10.0.0.1": ROUTER}, {"10.0.0.1": 2.0, PAGE: 9.0}
    with server(web(b"HTTP/1.1 204 No Content\r\n\r\n")) as port:
        world.doors[PAGE, 80] = port
        found = world.run("internet", interface=ETH)
    assert trail(found) == "interface+ gateway+ dns+ resolution+ internet+ mtu+" and found.verdict is OK
    assert texts(step(found, "gateway"))[0] == "The way out of this computer is Wi-Fi test."
    assert ("10.0.0.1", "wlan-test") in world.net.ways
    world.net.nics = (replace(TUNNEL, gateways=(IP("10.8.0.1"),)), ETH)      # A VPN needs the gateway of the cable.
    assert "192.168.42.1 does not answer" in str(world.run("internet", interface=ETH).conclusion)


def test_a_distant_dns_server_that_does_not_answer(world):
    world.net.nics = (replace(ETH, dns=(IP("9.9.9.9"),)),)
    world.net.paths["9.9.9.9"] = ["192.168.42.1", "203.0.113.1"]
    for name in ("internet", "names"):
        found = world.run(name)
        assert trail(found) == "interface+ gateway+ dns- path?"
        assert "The last router that answers is 203.0.113.1" in str(step(found, "path").result)


V6 = {"addresses": (ip_interface("fd00::20/64"), ip_interface("fe80::20/64")), "gateways": (IP("fe80::1"),),
      "dns": (IP("fd00::1"),)}


def test_a_network_with_ipv6_only(world):
    world.net.nics = (replace(ETH, **V6),)
    world.net.extra_routes = [Route(ip_network("::/0"), IP("fe80::1"), 7)]
    world.net.echoes = {"fe80::1": 0.5, "2001:db8::10": 9.0, "fd00::9": 0.7}
    world.net.macs = {"fd00::9": NAS}
    world.names.zones = {"fd00::1": {PROBE: [PAGE, "2001:db8::10"], "nas.lab.test": ["192.168.42.9", "fd00::9"]}}
    with server(web(b"HTTP/1.1 204 No Content\r\n\r\n")) as port:
        world.doors["2001:db8::10", 80] = world.doors["fd00::9", 443] = port
        found = world.run("internet")
        assert trail(found) == "interface+ gateway+ dns+ resolution+ internet+ mtu+"      # IPv4 has no route here.
        nas = world.run("device", "nas.lab.test:443", "fd00::/64", "192.168.42.0/24")
    assert trail(nas) == "interface+ resolution+ route+ neighbour+ echo+ port+" and nas.verdict is OK
    assert "a second device is not excluded" in texts(step(nas, "neighbour"))[-1]
    assert ("fd00::9", 443, "eth-test") in world.contacted
    with pytest.raises(ScopeError, match="fd00:1::9 is outside the perimeter"):
        world.run("device", "[fd00:1::9]:443", "fd00::/64")


def test_one_version_of_ip_is_broken(world):
    world.net.nics = (replace(ETH, addresses=(*ETH.addresses, *V6["addresses"])),)
    world.net.extra_routes = [Route(ip_network("::/0"), IP("fe80::1"), 7)]
    world.names.zones["192.168.42.1"][PROBE] = [PAGE, "2001:db8::10"]
    with server(web(b"HTTP/1.1 204 No Content\r\n\r\n")) as port:
        world.doors = {(PAGE, 80): port, ("2001:db8::10", 80): SILENT}
        found = step(world.run("internet"), "internet")
    assert found.verdict is NOTICE and "one version of IP only" in str(found.result)


def test_the_programs_use_a_proxy(world, monkeypatch):
    """A direct access is refused on purpose, and the DNS servers do not know the public names."""
    monkeypatch.setattr(tools, "getproxies", lambda: {"http": "http://proxy.corp:3128"})
    world.names.zones["192.168.42.1"] = {"proxy.corp": ["192.168.42.8"]}
    world.device("192.168.42.8", CAMERA)
    asked = []

    def proxy(s):
        asked.append(s.recv(2000).split(b"\r\n")[0])
        s.sendall(b"HTTP/1.1 204 No Content\r\n\r\n")
    with server(proxy) as port:
        world.doors["192.168.42.8", 3128] = port
        found = world.run("internet")
    assert trail(found) == "interface+ resolution+ route+ neighbour+ echo+ internet+" and found.verdict is OK
    assert asked == [f"GET http://{PROBE}/ HTTP/1.1".encode()]
    with server(web(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")) as port:
        world.doors["192.168.42.8", 3128] = port
        assert world.run("internet").verdict is UNKNOWN
    with server(web(b"HTTP/1.1 503 Service Unavailable\r\n\r\n")) as port:      # It lost the Internet itself.
        world.doors["192.168.42.8", 3128] = port
        lost = world.run("internet")
    assert "The proxy answers with the error 503." in str(lost.conclusion)
    assert "portal" not in str(lost.cause.hypothesis)
    del world.doors["192.168.42.8", 3128]
    assert "The proxy 192.168.42.8 gives no page" in str(world.run("internet").conclusion)


def test_an_error_of_the_chosen_site_does_not_accuse_a_portal(world, ws):
    ws.set_setting("internet_probe", "www.example.ch")
    world.names.zones["192.168.42.1"] = {"www.example.ch": ["203.0.113.80"]}
    with server(web(b"HTTP/1.1 403 Forbidden\r\n\r\n")) as port:
        world.doors["203.0.113.80", 80] = port
        found = world.run("internet", ws=ws)
    assert found.verdict is UNKNOWN and "answers with an error, which proves nothing" in str(found.conclusion)


def test_the_site_chosen_for_the_workspace(world, ws):
    ws.set_setting("internet_probe", "www.example.ch")
    world.names.zones["192.168.42.1"] = {"www.example.ch": ["203.0.113.80"]}
    world.net.echoes["203.0.113.80"] = 5.0
    for location, verdict in (("https://www.example.ch/", OK), ("https://example.ch/x", OK), ("/fr", OK),
                              ("http://portal.example/", FAILED)):
        with server(web(f"HTTP/1.1 302 Found\r\nLocation: {location}\r\n\r\n".encode())) as port:
            world.doors["203.0.113.80", 80] = port
            assert step(world.run("internet", ws=ws), "internet").verdict is verdict


def test_one_echo_request_is_written_in_the_singular(world):
    bench = world.bench()
    lost = bench.ping(bench.target(IP("192.168.42.9")), 1)
    assert str(network.ping_text(lost)) == "192.168.42.9: no answer to one echo request."


def test_a_device_that_only_answers_address_resolution(world):
    world.net.macs["192.168.42.9"] = NAS
    world.doors = {("192.168.42.9", n): SILENT for n in assistant.USUAL_PORTS}
    found = world.run("device", "nas.lab.test")
    assert trail(found) == "interface+ resolution+ route+ neighbour+ echo. ports-"
    with server(web()) as port:
        world.doors["192.168.42.9", 443] = port
        found = world.run("device", "nas.lab.test")
    assert trail(found) == "interface+ resolution+ route+ neighbour+ echo. ports+"
    assert found.verdict is OK and "Open ports: 443" in str(found.conclusion)      # The echo proves nothing.


def test_a_device_at_the_end_of_a_tunnel(world):
    """A VPN has no hardware addresses: nobody can be asked, and the device can still be there."""
    world.net.nics, world.net.echoes["10.8.0.5"] = (replace(ETH, dns=()), TUNNEL), 22.0
    with server(lambda s: None) as port:
        world.doors["10.8.0.5", 443] = port
        found = world.run("device", "10.8.0.5:443", "10.8.0.0/24")
    assert trail(found) == "interface+ route+ neighbour. echo+ port+" and found.verdict is OK
    assert "VPN test has no hardware addresses" in str(step(found, "neighbour").result)


def test_an_open_port_outweighs_the_refusal_of_the_echo(world):
    """Many firewalls reject the echo requests with a message, and let the application pass."""
    world.net.echoes["192.168.60.10"] = Echo("unreachable", IP("192.168.42.1"), 1.0)
    with server(web()) as port:
        world.doors["192.168.60.10", 443] = port
        found = world.run("device", "192.168.60.10:443", "192.168.60.0/24")
        moved = world.run("device", "192.168.60.10:8443", "192.168.60.0/24")
    assert trail(found) == "interface+ route+ gateway+ echo- port+" and found.verdict is OK and found.cause is None
    assert str(found.conclusion) == "The port 443 accepts connections. Only the echo requests are refused."
    assert str(moved.conclusion).endswith("on the port 8443. The device accepts connections on other ports: 443.")
    for each in found.steps:       # An anonymous report keeps the texts and the verdicts, not the data.
        each.data = {}
    assert found.cause is None
    world.doors.clear()
    both = world.run("device", "192.168.60.10:443", "192.168.60.0/24")
    assert both.verdict is FAILED and "192.168.42.1 reports that" in str(both.conclusion)


def test_the_question_is_answered_before_the_remarks(world):
    world.net.nics = (replace(ETH, speed_mbps=100),)
    world.device("192.168.42.9")
    with server(web()) as port:
        world.doors["192.168.42.9", 443] = port
        found = world.run("device", "nas.lab.test:443")
    assert found.verdict is NOTICE and str(found.conclusion) == (
        "The port 443 accepts connections. To check: The cable link runs at 100 Mbit/s only.")


def test_nothing_else_is_tested_when_nobody_has_the_address(world):
    found = world.run("device", "192.168.42.99")
    assert trail(found) == "interface+ route+ neighbour-" and not world.contacted


def test_a_device_behind_a_router(world):
    world.names.zones["192.168.42.1"]["web.lab.test"] = ["192.168.60.10"]
    world.net.paths["192.168.60.10"] = ["192.168.42.1"]
    world.doors = {("192.168.60.10", 443): SILENT}
    world.net.echoes["192.168.60.10"] = 1.0
    found = world.run("device", "web.lab.test:443", "192.168.60.0/24")
    assert trail(found) == "interface+ resolution+ route+ gateway+ echo+ port- moved. path+"
    world.net.echoes["192.168.60.10"] = Echo("unreachable", IP("192.168.42.1"), 1.0)
    assert "192.168.42.1 reports that" in str(world.run("device", "web.lab.test:443", "192.168.60.0/24").conclusion)
    world.net.echoes.clear()
    world.net.macs.clear()
    assert trail(world.run("device", "192.168.60.10", "192.168.60.0/24")) == "interface+ route+ gateway-"


def test_the_inventory_replaces_a_missing_record(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.30", CAMERA, "camera.lab.test", services=[t.tcp(80, "http")]))
    ws.inventory.set_manual(t.only().id, "alias", "Entrance camera")
    world.device("192.168.42.30", CAMERA)
    with server(web()) as port:
        world.doors["192.168.42.30", 80] = port
        found = world.run("device", "camera.lab.test", ws=ws)
        assert trail(found) == "interface+ resolution- memory+ route+ neighbour+ echo+ ports+"
        assert "The inventory knows camera.lab.test at 192.168.42.30." in texts(step(found, "resolution"))
        world.names.asked.clear()
        for text in ("Entrance camera", CAMERA, CAMERA.replace(":", "-"), "4419.b600.0030"):
            assert trail(world.run("vanished", text, ws=ws)) == "interface+ memory+ route+ neighbour+ echo+ ports+"
        assert not world.names.asked
        ws.inventory.set_manual(t.only().id, "alias", "Entrance")       # One word looks like a name of the DNS.
        found = world.run("vanished", "entrance", ws=ws)
        assert trail(found).startswith("interface+ resolution. memory+") and found.verdict is OK
    with pytest.raises(ScopeError, match="Unknown camera"):
        world.run("vanished", "Unknown camera", ws=ws)
    with pytest.raises(ScopeError, match="No known device has the hardware address 44:19:B6:00:00:99"):
        world.run("vanished", "44-19-b6-00-00-99", ws=ws)


def test_several_devices_with_one_name(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "printer.a.test"), t.host("192.168.42.30", CAMERA, "printer.b.test"))
    world.device("192.168.42.9")
    found = step(world.run("vanished", "printer", ws=ws), "resolution")
    assert texts(found)[-2:] == ["The inventory knows printer at 192.168.42.9.",
                                 "Other devices also have this name: 192.168.42.30."]
    t.run(t.host("192.168.42.30", CAMERA, "printer.b.test"), probed=False)       # The one that was seen last.
    assert "at 192.168.42.30." in texts(step(world.run("vanished", "printer", ws=ws), "resolution"))[-2]
    ws.inventory.set_manual(ws.inventory.find("192.168.42.9").id, "alias", "printer")      # An alias is a decision.
    assert "at 192.168.42.9." in texts(step(world.run("vanished", "printer", ws=ws), "resolution"))[-2]
    for device in t.devices():
        ws.inventory.set_manual(device.id, "alias", "Front desk")
    with pytest.raises(ScopeError, match=r"are called Front desk: 192\.168\.42\.30, 192\.168\.42\.9\. Give"):
        world.run("vanished", "Front desk", ws=ws)


def test_an_address_left_out_is_mentioned(world):
    world.names.zones["192.168.42.1"]["nas.lab.test"] = ["10.1.2.3", "192.168.42.9"]
    world.device("192.168.42.9")
    found = step(world.run("device", "nas.lab.test"), "resolution")
    assert texts(found)[-1] == "Outside the perimeter, so not tested: 10.1.2.3."


def test_an_application_from_its_name_to_its_certificate(world, pki, monkeypatch):
    monkeypatch.setenv("SSL_CERT_FILE", str(pki / "ca.pem"))
    world.names.zones["192.168.42.1"]["nas.lab.test"] = ["192.168.42.9", "192.168.42.10"]
    world.device("192.168.42.9")
    with server(secure(pki, web())) as port:
        world.doors["192.168.42.9", 443] = port
        found = world.run("application", "nas.lab.test")
        assert trail(found) == ("interface+ resolution+ route+ neighbour+ echo+ port+ service+ certificate+ "
                                "addresses? latency+")
        assert "No port was given, so the port 443 was tested." in texts(step(found, "port"))
        assert "192.168.42.10, where the port 443 is not open" in str(found.conclusion)
        world.doors["192.168.42.10", 443] = port
        assert str(world.run("application", "nas.lab.test").conclusion) == (
            "The service answers as https. No check shows a problem.")
        world.names.zones["192.168.42.1"]["nas.lab.test"] = [f"192.168.42.{n}" for n in range(9, 21)]
        many = step(world.run("application", "nas.lab.test"), "addresses")
        assert texts(many)[-1] == "Only 8 of the 11 addresses were tested."


def test_a_service_that_only_its_own_device_reaches(world):
    world.device("192.168.42.9")
    found = world.run("remote", "nas.lab.test:8000")
    assert trail(found) == "interface+ resolution+ route+ neighbour+ echo+ port- moved."
    assert "only listens on the device itself" in str(found.cause.hypothesis)
    with server(lambda s: None) as port:
        world.doors["127.0.0.1", 8000] = port
        inside = world.run("remote", "192.168.42.20:8000")
        assert trail(inside) == "listening-" and "loopback address" in str(inside.cause.hypothesis)
        world.doors["192.168.42.20", 8000] = port
        assert world.run("remote", "127.0.0.1:8000", interface=None).verdict is OK      # even without network
        assert trail(world.run("device", "127.0.0.1:8000", interface=None)) == "port+"
    world.doors.clear()
    assert "Nothing listens on the port 8000" in str(world.run("remote", "192.168.42.20:8000").conclusion)


def test_the_other_sequences(world, pki, monkeypatch):
    monkeypatch.setattr(Bench, "offers", lambda *_: {})
    world.device("192.168.42.9")
    slow = world.run("slow", "nas.lab.test")
    assert trail(slow) == "interface+ errors+ latency+ dns+ resolution+ route+ latency+ mtu+" and slow.verdict is OK
    assert trail(world.run("slow")) == "interface+ errors+ latency+ dns+"
    assert trail(world.run("names", "nas.lab.test")) == "interface+ gateway+ resolution+"
    assert trail(world.run("names", "nope.lab.test")) == "interface+ gateway+ resolution- dns+"
    assert trail(world.run("names")) == "interface+ gateway+ dns+ resolution+"
    unique = world.run("duplicate", "192.168.42.9")
    assert trail(unique) == "interface+ neighbour+ dhcp." and unique.verdict is OK
    assert str(unique.conclusion) == "One device answers for 192.168.42.9. No check shows a problem."
    assert trail(world.run("duplicate")) == "interface+ own-address+ dhcp."
    far = world.run("duplicate", "192.168.60.9", "192.168.60.0/24")
    assert trail(far) == "interface+ neighbour. dhcp." and far.verdict is UNKNOWN
    nobody = world.run("dhcp")
    assert nobody.verdict is UNKNOWN and str(nobody.conclusion) == "No DHCP server answered."
    with server(secure(pki)) as port:
        world.doors["192.168.42.9", 443] = port
        found = world.run("certificate", "nas.lab.test")
    assert trail(found).endswith("port+ certificate?") and "does not trust" in str(found.conclusion)


# Refusals, stops and memory of the results

def test_what_cannot_be_asked(world):
    for name, text, words in (("nothing", "", "not a known symptom"), ("device", " ", "needs the name or the"),
                              ("remote", "nas.lab.test", "Give the port"), ("device", "a b", "neither an address"),
                              ("names", "192.168.42.9", "needs a name"), ("device", "10.1.2.3", "outside the")):
        with pytest.raises(ScopeError, match=words):
            world.run(name, text)
    assert not world.net.calls and not world.contacted      # Nothing left before the refusal.
    world.names.zones["192.168.42.1"]["evil.lab.test"] = ["10.1.2.3"]
    found = world.run("device", "evil.lab.test")
    assert trail(found) == "interface+ resolution+ stopped." and found.verdict is UNKNOWN
    assert "10.1.2.3 is outside the perimeter" in str(found.conclusion)
    world.net.nics = (replace(ETH, speed_mbps=100),)      # A remark does not hide the refusal.
    slow = world.run("device", "evil.lab.test")
    assert trail(slow) == "interface? resolution+ stopped." and str(slow.conclusion) == str(found.conclusion)
    world.net.nics = (ETH,)
    assert "10.1.2.3" not in {ip for ip, _, _ in world.contacted} | {ip for _, ip in world.net.calls}
    world.device("10.1.2.3")
    assert trail(world.run("device", "evil.lab.test", outside=True)).endswith("route+ gateway+ echo+ ports?")


def test_an_internet_check_does_not_open_the_perimeter(world):
    bench = world.bench()
    assistant.run("internet", bench, None)
    with pytest.raises(ScopeError):
        assistant.run("device", bench, None, "203.0.113.11")


def test_a_stop_keeps_what_was_found(world, ws):
    bench, seen = world.bench(), []

    def stop(found):
        seen.append(found.id)
        if found.id == "gateway":
            bench.cancel.set()
    found = assistant.run("computer", bench, ws, on_step=stop)
    assert trail(found) == "interface+ gateway+ stopped." and seen == ["interface", "gateway", "stopped"]
    assert str(found.conclusion) == "The diagnostic stopped before its end: Stopped by the operator."
    assert found.verdict is UNKNOWN and ws.diagnostics(1)[0]["verdict"] == "unknown"
    with pytest.raises(StopScan):
        assistant.run("computer", bench, ws)
    assert len(ws.diagnostics()) == 1


def test_an_error_of_the_system_keeps_what_was_found(world, ws):
    world.net.route_to = lambda *_: (_ for _ in ()).throw(OSError(5, "Input/output error"))
    found = world.run("device", "192.168.42.9", ws=ws)
    assert Diagnosis.load(ws.diagnostics(1)[0]) == found
    assert trail(found) == "interface+ system." and found.verdict is UNKNOWN
    assert texts(found.steps[-1]) == ["Message of the system: Input/output error."]
    assert str(found.conclusion) == "The diagnostic stopped before its end: The system refused a check."


def test_a_stop_during_a_measurement(world):
    cancel = Cancel()
    threading.Timer(0.15, cancel.set).start()
    started = time.monotonic()
    with pytest.raises(StopScan):
        network.errors(world.bench(cancel=cancel), 30)
    assert time.monotonic() - started < 5


def test_a_saved_diagnosis_is_read_again_in_any_language(world, ws, monkeypatch):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test", services=[t.tcp(n, "http") for n in range(8000, 8020)]))
    world.net.macs["192.168.42.9"] = (NAS, CAMERA)
    found = world.run("device", "nas.lab.test", ws=ws)
    assert texts(step(found, "ports"))[-1] == "Only 12 of the 20 known ports were tested."
    stored = Diagnosis.load(ws.diagnostics(1)[0])
    assert stored == found == Diagnosis.load(json.loads(json.dumps(found.dump())))
    assert stored.verdict is FAILED and stored.cause.id == "neighbour" and stored.target == "nas.lab.test"
    english = [str(s.result) for s in found.steps]
    shown = json.loads(json.dumps(found.dump(str)))
    assert [s["result"] for s in shown["steps"]] == english and shown["title"] == "A device cannot be reached"
    assert "tcp/8000" in shown["steps"][2]["evidence"][2]
    french = {"{count} hardware addresses answer for {ip}.": "{count} adresses matérielles répondent pour {ip}.",
              "A device cannot be reached": "Un appareil ne répond pas"}
    monkeypatch.setitem(i18n._state, "texts", french)
    assert str(stored.cause.result) == "2 adresses matérielles répondent pour 192.168.42.9."
    assert str(stored.title) == "Un appareil ne répond pas"
    # The form displayed at that time does not change afterwards.
    assert [str(s.result) for s in Diagnosis.load(shown).steps] == english


def test_every_address_was_named_or_belongs_to_the_configuration(world, ws):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas.lab.test"), t.host("192.168.42.30", CAMERA, "camera.lab.test"))
    world.net.learn("192.168.42.30", CAMERA)
    world.device("192.168.42.9")
    for name, scenario in assistant.SCENARIOS.items():
        if name not in ("internet", "dhcp", "duplicate"):
            world.run(name, {"": "", "device": "nas.lab.test", "service": "nas.lab.test:443"}[scenario.asks], ws=ws)
    contacted = {ip for ip, _, _ in world.contacted} | {ip for _, ip in world.net.calls}
    assert contacted == {"192.168.42.1", "192.168.42.9", "192.168.42.20"}


def test_the_descriptions_name_every_page_that_is_requested():
    traffic = assistant.SCENARIOS["internet"].traffic
    assert all(probe.host in traffic for probe in assistant.PROBES.values())
    assert "echo requests to its site" in traffic
    for scenario in assistant.SCENARIOS.values():
        assert scenario.asks in ("", "device", "service") and scenario.explains and scenario.traffic
        assert not re.search("[\u2013\u2014!]", scenario.title + scenario.explains + scenario.traffic)


def test_states_of_ports_have_a_word(world):
    bench = world.bench()
    ip = bench.target(IP("192.168.42.9"))
    world.doors = {("192.168.42.9", 1): SILENT, ("192.168.42.9", 2): PermissionError(13, "Permission denied")}
    assert bench.ports(ip, [1, 2, 3, 3]) == {1: PortState.FILTERED, 2: PortState.UNKNOWN, 3: PortState.CLOSED}
