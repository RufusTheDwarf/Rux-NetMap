"""Measurements used by the diagnostics. Each one is small, explicit and bounded."""
from __future__ import annotations

import errno
import logging
import os
import re
import secrets
import select
import socket
import sys
import threading
import time
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager, suppress
from copy import copy
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Interface, ip_address, ip_interface
from itertools import pairwise
from pathlib import Path
from typing import Any, TypeVar
from urllib.request import getproxies

from ruxnetmap.core.errors import ScopeError, TargetDenied
from ruxnetmap.core.journal import Issues
from ruxnetmap.core.model import IP, PortState
from ruxnetmap.core.tasks import Cancel, RateLimiter, bounded_map
from ruxnetmap.discovery.context import Line
from ruxnetmap.net import dhcpwire
from ruxnetmap.net.base import Interface, NetBackend, Route
from ruxnetmap.net.sockets import source_for
from ruxnetmap.scope.plan import Options, Scope, is_private

T = TypeVar("T")
NAME = re.compile(r"(?=.{1,253}\.?$)([a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?\.)*"
                  r"[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.?", re.I)
# Names that only exist on a private network (RFC 2606, 6762 and 8375, then common habits).
_INTERNAL = re.compile(r"(^[^.]+$|\.(local|localdomain|localhost|lan|home|internal|intranet|corp|private|test|"
                       r"home\.arpa|in-addr\.arpa|ip6\.arpa)$)", re.I)
_NUMERIC = re.compile(r"(^|\.)(\d+|0x[0-9a-f]*)\.?$", re.I)      # read as an incomplete address by the system
# Errors of this computer itself, when its cable was unplugged for example. The network can cause the other ones.
_LOCAL = {errno.EADDRNOTAVAIL, errno.EADDRINUSE, errno.ENETDOWN, errno.ENODEV, errno.EINVAL, errno.EMFILE,
          errno.ENFILE, errno.ENOBUFS, errno.ENOMEM}
HOSTS = Path(os.environ.get("SYSTEMROOT", r"C:\Windows"), "System32", "drivers", "etc", "hosts") \
    if sys.platform == "win32" else Path("/etc/hosts")
NEIGHBOUR_SECONDS = 8.0      # the system verifies an old neighbour in five seconds, then three attempts
MAX_SERVERS = 16
CONVERSATION_SECONDS = 15.0      # a strange service can answer for ever, one byte after the other


class Allowed:
    """A diagnostic only contacts what this computer already uses, and what the operator named."""

    def __init__(self, cancel: Cancel):
        self.cancel = cancel
        self.addresses: set[IP] = set()

    def check(self, ip: IP) -> None:
        self.cancel.check()
        if ip not in self.addresses:
            raise TargetDenied("{ip} is not part of this diagnostic.", ip=ip)


@dataclass(slots=True)
class Ping:
    ip: str
    sent: int = 0
    times: list[float | None] = field(default_factory=list)
    refused_by: str = ""        # router that reported the destination as unreachable
    expired_at: str = ""        # router that discarded a request after too many hops
    error: str = ""             # reason of the system when the requests cannot leave

    @property
    def received(self) -> list[float]:
        return [t for t in self.times if t is not None]

    @property
    def loss(self) -> float:
        return 100 * (1 - len(self.received) / self.sent) if self.sent else 100.0

    @property
    def average(self) -> float:
        return sum(self.received) / len(self.received) if self.received else 0.0

    @property
    def jitter(self) -> float:
        """Mean difference between two consecutive answers."""
        found = self.received
        return sum(abs(b - a) for a, b in pairwise(found)) / max(1, len(found) - 1)

    def data(self) -> dict[str, Any]:
        found = self.received
        return {"ip": self.ip, "sent": self.sent, "received": len(found), "times": self.times,
                "loss": round(self.loss, 1), "min": min(found, default=None), "max": max(found, default=None),
                "average": round(self.average, 2) if found else None, "jitter": round(self.jitter, 2)}


class Bench(Line):
    """The tools of a technician, on one interface of this computer."""

    __slots__ = ("allowed", "cut", "heard", "internal", "opening", "outside", "own", "scope")

    def __init__(self, net: NetBackend, interface: Interface | None, scope: Scope | None = None, *,
                 cancel: Cancel | None = None, logger: logging.Logger | None = None, timeout_ms: int = 1000,
                 outside: bool = False):
        cancel = cancel or Cancel()
        logger = logger or logging.getLogger("ruxnetmap")
        allowed = Allowed(cancel)
        super().__init__(interface, Options(timeout_ms=timeout_ms, tls=True), net, allowed, RateLimiter(50, cancel),
                         cancel, Issues(logger, "diagnostic"), logger)
        self.allowed, self.scope, self.outside = allowed, scope or Scope(), outside
        self.own = frozenset(ip for i in net.interfaces() for ip in i.own_addresses)
        self.heard: set[IP] = set()       # addresses that gave a sign of life since the start
        self.cut = threading.Event()      # a conversation reached its limit
        self.internal: frozenset[str] = frozenset()       # names of the inventory, whatever their domain
        self.opening: Callable[[socket.socket], None] | None = None     # what a new connection says first
        if interface is not None:
            allowed.addresses |= {*interface.own_addresses, *interface.gateways, *self.resolvers}

    @property
    def resolvers(self) -> list[IP]:
        found = self.interface.dns if self.interface is not None else ()
        return list(dict.fromkeys(found or self._system_resolvers()))

    def _system_resolvers(self) -> tuple[IP, ...]:
        try:
            return self.net.dns_servers()
        except OSError as exc:
            self.issues.error("DNS configuration", exc)
            return ()

    def is_local(self, ip: IP) -> bool:
        """An address of this computer, on any interface."""
        return ip in self.own or Line.is_local(self, ip)

    def permits(self, ip: IP) -> bool:
        return (self.outside or ip in self.allowed.addresses or ip.is_loopback or self.is_local(ip)
                or self.scope.permits(ip))

    def target(self, ip: IP) -> IP:
        """Add an address named by the operator, when the perimeter of the workspace allows it."""
        if ip not in self.allowed.addresses:
            entry = self.scope.entry_for(ip)
            nets = (self.interface.network_of(ip) if self.interface is not None else None,
                    entry.network if entry is not None else None)      # The last address of a routed network too.
            shared = ip.version == 4 and any(n is not None and n.prefixlen < 31 and ip in (
                n.network_address, n.broadcast_address) for n in nets)
            if shared or ip.is_multicast or ip.is_unspecified or (ip.version == 4 and int(ip) == 0xFFFFFFFF):
                raise ScopeError("{ip} does not designate one device.", ip=ip)
            if not self.permits(ip):
                raise ScopeError("{ip} is outside the perimeter of this workspace. Add its network to the "
                                 "perimeter, or confirm this destination for this diagnostic.", ip=ip)
            self.allowed.addresses.add(ip)
        return ip

    def towards(self, ip: IP) -> Bench:
        """The same tools on the interface that the system uses for this destination, a VPN for example."""
        if self.on_link(ip) or self.is_local(ip) or ip.is_loopback or ip.is_link_local:
            return self
        found = self.route(ip)
        if found is None or (self.interface is not None and found.interface == self.interface.index):
            return self
        used = next((i for i in self.net.interfaces() if i.index == found.interface and i.kind != "loopback"), None)
        if used is None:
            return self
        other = copy(self)
        other.interface = used
        self.allowed.addresses |= {*used.own_addresses, *used.gateways}
        return other

    def patient(self, seconds: float) -> Bench:
        """The same tools for a service that can take a long time to answer."""
        other = copy(self)
        other.options = replace(self.options, timeout_ms=int(seconds * 1000))
        return other

    def _ordinary(self, ip: IP) -> Bench:
        """The way of the other programs of this computer.

        A scan gives a single hop to the packets of the local network, so that they stay there. A program does not,
        and also reaches a device for which a router answers, such as a VPN client with a local address.
        """
        used = self.towards(ip)
        if used.interface is None or ip.is_link_local or not used.on_link(ip) \
                or (source := source_for(used.interface, ip)) is None:
            return used
        other = copy(used)
        other.interface = replace(used.interface, addresses=(ip_interface(source),))
        return other

    @contextmanager
    def tcp(self, ip: IP, port: int, timeout: float | None = None, *,
            silent: bool = False) -> Iterator[socket.socket]:
        """`silent` when nothing is said: the connection needs no limit, and its delay stays exact."""
        with Line.tcp(self._ordinary(ip), ip, port, timeout) as sock:
            if silent:
                yield sock
                return
            with _bounded(sock, self.cancel, self.cut):
                if self.opening is not None:
                    self.opening(sock)
                yield sock

    @contextmanager
    def udp(self, ip: IP, port: int, timeout: float | None = None) -> Iterator[socket.socket]:
        with Line.udp(self._ordinary(ip), ip, port, timeout) as sock:
            yield sock

    # Measurements

    def ping(self, ip: IP, count: int = 4, interval: float = 0.2,
             progress: Callable[[int, float | None], None] | None = None) -> Ping:
        found = Ping(str(ip))
        for number in range(count):
            self.permit(ip)
            started = time.monotonic()
            try:
                answer = self.net.echo(ip, self.options.timeout_ms, interface=self._way(ip))
            except OSError as exc:
                found.error = exc.strerror or str(exc)
                break
            found.sent += 1
            value = None
            if answer is not None:
                if answer.kind == "reply" and answer.ip == ip:
                    value = round(answer.rtt_ms, 2)
                    self.heard.add(ip)
                elif answer.kind == "unreachable":
                    found.refused_by = str(answer.ip)
                elif answer.kind == "expired":
                    found.expired_at = str(answer.ip)
            found.times.append(value)
            if progress:
                progress(number, value)
            if number + 1 < count and self.cancel.wait(max(0.0, interval - (time.monotonic() - started))):
                self.cancel.check()
        return found

    def _way(self, ip: IP) -> Interface | None:
        return None if self.is_local(ip) or ip.is_loopback else self.towards(ip).interface

    def port(self, ip: IP, port: int, attempts: int = 2) -> tuple[PortState, float | None, str]:
        """State of a TCP port. A refusal is an answer, silence or an ICMP message usually is a filter."""
        error = ""
        for _ in range(attempts):
            started = time.perf_counter()
            try:
                with self.tcp(ip, port, max(1.5, self.seconds), silent=True):
                    ms = round((time.perf_counter() - started) * 1000, 2)
                    self.heard.add(ip)
                    return PortState.OPEN, ms, ""
            except ConnectionRefusedError:
                return PortState.CLOSED, round((time.perf_counter() - started) * 1000, 2), ""
            except TimeoutError:
                error = ""
            except OSError as exc:
                error = exc.strerror or str(exc)
                # With IPv6, a router can also cause the error of a forbidden connection (RFC 4443).
                if exc.errno in _LOCAL or (isinstance(exc, PermissionError) and ip.version == 4):
                    return PortState.UNKNOWN, None, error
        return PortState.FILTERED, None, error

    def ports(self, ip: IP, numbers: Iterable[int]) -> dict[int, PortState]:
        """State of several ports, tested at the same time."""
        wanted = list(dict.fromkeys(numbers))
        found: dict[int, PortState] = {}
        for number, state, error in bounded_map(lambda n: self.port(ip, n, 1)[0], wanted, 6, self.cancel, "RUX"):
            if error is not None:
                raise error
            assert state is not None
            found[number] = state
        self.cancel.check()
        return {n: found[n] for n in wanted}

    def path_mtu(self, ip: IP, link: int) -> tuple[int | None, bool]:
        """Largest packet that crosses the path unfragmented, and whether the path announced its limit."""
        header, low, high = (28, 576, link) if ip.version == 4 else (48, 1280, link)
        told: dict[int, int] = {}      # size refused with a message, and the limit given by this message

        def passes(size: int) -> bool:
            for _ in range(2):
                self.permit(ip)
                answer = self.net.echo(ip, self.options.timeout_ms, interface=self._way(ip), size=size - header,
                                       dont_fragment=True)
                if answer is not None:
                    if answer.kind == "too-big":
                        told[size] = answer.mtu or 0
                    return answer.kind == "reply"
            return False
        for _ in range(4):      # each router on the way gives its own limit
            if passes(high):
                return high, True
            if not low < told.get(high, 0) < high:
                break
            high = told[high]
        if not passes(low):
            return None, False
        for _ in range(3):
            while high - low > 1:
                middle = (low + high) // 2
                if passes(middle):
                    low = middle
                else:
                    high = middle
            if high in told or not passes(high):
                break
            if passes(link):      # Some packets were lost, which looked like a limit.
                return link, True
            low, high = high, link
        return low, high in told

    def route(self, ip: IP) -> Route | None:
        return self.net.route_to(ip)

    @property
    def sees_twins(self) -> bool:
        """Whether two devices that answer for one address are both visible. Windows only gives one of them."""
        return self.net.resolves_directly and self.net.platform != "windows"

    def owners(self, ip: IP) -> tuple[str, ...]:
        """Hardware addresses that answer for an address of the local link."""
        assert self.interface is not None
        self.permit(ip)
        link = self.interface
        if ip in link.own_addresses:
            # A device that has the same address ignores a request that seems to come from itself (RFC 5227).
            link = replace(link, addresses=(IPv4Interface("0.0.0.0/0"),))
        found = self.net.resolve(link, ip, self.options.timeout_ms)
        if found:
            self.heard.add(ip)
        if found or (ip.version == 4 and self.net.resolves_directly):
            return found
        # The system verifies an old entry on its own schedule. Concluding earlier would report an absence.
        deadline = time.monotonic() + NEIGHBOUR_SECONDS
        while time.monotonic() < deadline:
            entry = next((n for n in self.net.neighbors() if n.ip == ip and n.interface == link.index), None)
            if entry is None or entry.state not in ("incomplete", "delay", "probe"):
                if entry is None or not entry.mac or entry.state != "reachable":
                    return ()
                self.heard.add(ip)
                return (entry.mac,)
            if self.cancel.wait(0.25):
                self.cancel.check()
        return ()

    def offers(self, seconds: float) -> dict[str, dhcpwire.DhcpMessage]:
        """The offer of each DHCP server. The slowest server is often the one that nobody knows."""
        link = self.interface
        assert link is not None and link.mac is not None
        found: dict[str, dhcpwire.DhcpMessage] = {}
        ident = secrets.randbelow(1 << 32)
        question = dhcpwire.discover(link.mac, ident)
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock, _packets(link) as raw:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
            local = next((str(a.ip) for a in link.addresses if a.version == 4), "")
            if sys.platform == "linux":
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, link.name.encode())
                local = ""      # A broadcast answer is not delivered to a socket bound to one address.
            sock.bind((local, 68))
            started, sent = time.monotonic(), 0
            while (passed := time.monotonic() - started) < seconds and len(found) < MAX_SERVERS:
                self.cancel.check()
                if sent < 2 and passed >= sent * 1.5:      # A broadcast can be lost on a radio link.
                    sock.sendto(question, ("255.255.255.255", 67))
                    sent += 1
                for ear in select.select([s for s in (sock, raw) if s is not None], [], [], 0.25)[0]:
                    data, source = ear.recvfrom(4096)
                    if ear is raw:
                        data, source = _datagram(data)
                    try:
                        message = dhcpwire.decode(data)
                    except dhcpwire.DhcpError:
                        continue
                    if message.kind == "OFFER" and message.ident == ident:
                        found.setdefault(message.server or source[0], message)
        return found

    # Names

    def may_ask(self, server: IP, name: str) -> bool:
        """The internal names are not disclosed to a public resolver."""
        plain = name.rstrip(".").casefold()
        return is_private(server) or not (_INTERNAL.search(plain) or plain in self.internal)

    def system_names(self, name: str, timeout: float = 5.0) -> tuple[list[str], str]:
        """What the other programs of this computer obtain for this name, and the error if any."""
        for server in (*self.resolvers, *self._system_resolvers()):
            if not self.may_ask(server, name):
                raise TargetDenied("The system was not asked about {name}: it would send this internal name to the "
                                   "public server {server}.", name=name, server=server)

        def work() -> tuple[list[str], str]:
            try:
                found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
            except (OSError, UnicodeError) as exc:
                return [], str(getattr(exc, "strerror", "") or exc)
            return list(dict.fromkeys(str(a[4][0]).partition("%")[0] for a in found)), ""
        nothing: tuple[list[str], str] = ([], "timeout")
        return within(work, timeout, nothing, self.cancel)

    @staticmethod
    def hosts_file(name: str) -> list[str]:
        """Addresses written in the hosts file of this computer, which takes precedence over the DNS servers."""
        try:
            lines = HOSTS.read_text("utf-8", "replace").splitlines()
        except OSError:
            return []      # Without this file, nothing takes precedence.
        wanted = name.rstrip(".").casefold()
        found = [line.partition("#")[0].casefold().split() for line in lines]
        return list(dict.fromkeys(str(ip) for parts in found if wanted in parts[1:]
                                  and (ip := address(parts[0])) is not None))

    @staticmethod
    def proxy() -> tuple[str, int] | None:
        """Web proxy of the settings of this computer. Its programs use it in place of a direct access."""
        found = getproxies()
        value = found.get("http") or found.get("all") or ""
        try:
            name, port = split_target(value if "://" in value else f"http://{value}")
        except ScopeError:
            return None      # No proxy, or a kind that this check cannot use.
        return name, port or 80


@contextmanager
def _bounded(sock: socket.socket, cancel: Cancel, cut: threading.Event) -> Iterator[None]:
    """End a conversation when the operator stops it, or when it lasts too long, which `cut` remembers."""
    over, end = threading.Event(), time.monotonic() + CONVERSATION_SECONDS
    twin = sock.dup()      # TLS takes the original away from its owner.

    def watch() -> None:
        while not over.wait(0.1):
            if (late := time.monotonic() > end) or cancel.is_set():
                if late:
                    cut.set()
                with suppress(OSError):      # The other side closed it at the same moment.
                    twin.shutdown(socket.SHUT_RDWR)
                return
    guard = threading.Thread(target=watch, name="RUX-limit", daemon=True)
    guard.start()
    try:
        yield
    finally:
        over.set()
        guard.join()
        twin.close()
        cancel.check()      # What a stopped service seems to say proves nothing.


@contextmanager
def _packets(link: Interface) -> Iterator[socket.socket | None]:
    """Without an address, Linux drops the DHCP offers before a normal socket (rp_filter). This one hears them."""
    if sys.platform != "linux" or any(a.version == 4 and not a.ip.is_link_local for a in link.addresses):
        yield None
        return
    try:
        raw = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(0x0800))
    except PermissionError:
        yield None      # Only the normal socket listens.
        return
    with raw:
        raw.bind((link.name, 0x0800))
        yield raw


def _datagram(packet: bytes) -> tuple[bytes, tuple[str, int]]:
    """Content and source of a UDP datagram sent to a DHCP client. Nothing for the other packets."""
    start = (packet[0] & 15) * 4 if packet else 0
    if start < 20 or len(packet) < start + 8 or packet[9] != 17 or packet[start + 2:start + 4] != b"\0\x44":
        return b"", ("", 0)
    return packet[start + 8:], (str(ip_address(packet[12:16])), 67)


def within(work: Callable[[], T], timeout: float, otherwise: T, cancel: Cancel | None = None) -> T:
    """Result of a blocking call of the system that offers no time limit."""
    result: list[T] = []
    thread = threading.Thread(target=lambda: result.append(work()), name="RUX-system", daemon=True)
    thread.start()
    deadline = time.monotonic() + timeout
    while thread.is_alive() and (left := deadline - time.monotonic()) > 0:
        thread.join(min(left, 0.1))
        if cancel is not None:
            cancel.check()
    return result[0] if result else otherwise


def address(text: str) -> IP | None:
    """An address without its brackets and its zone: the interface of the diagnostic replaces the zone."""
    match = re.fullmatch(r"\[?([0-9a-f.:]+)(?:%[\w.-]+)?\]?", text.strip(), re.I)
    try:
        return ip_address(match[1]) if match else None
    except ValueError:
        return None


def without_secrets(text: str) -> str:
    """What may be kept of a web address. Its account and its parameters can hold a password."""
    return re.sub(r"^(https?://)(?:[^/?#]*@)?([^/?#]*).*", r"\1\2", text.strip(), flags=re.I | re.S)


def split_target(text: str) -> tuple[str, int | None]:
    """`name`, `address`, `name:port`, `[address]:port` or the address of a web page."""
    value = text.strip()
    scheme = re.match(r"(https?)://([^/?#]+)", value, re.I)
    if scheme:
        value = scheme[2].rpartition("@")[2]
    match = None if address(value) else re.fullmatch(r"\[?([^\[\]]+?)\]?(?::(\d{1,5}))?", value)
    found, port = (match[1], int(match[2]) if match[2] else None) if match else (value, None)
    if ip := address(found):
        found = str(ip)
    elif not found.isascii():
        try:
            found = found.encode("idna").decode("ascii")      # form of an international name in the DNS
        except UnicodeError:
            pass      # Refused below, with the text of the operator.
    if scheme and port is None:
        port = 443 if scheme[1].lower() == "https" else 80
    if (ip is None and (not NAME.fullmatch(found) or _NUMERIC.search(found))) or \
            (port is not None and not 0 < port < 65536):
        _account, separator, rest = text.rpartition("@")      # What precedes this sign can be a password.
        shown = f"...@{rest}" if separator else without_secrets(text)
        raise ScopeError('"{target}" is neither an address nor a valid name.', target=shown.strip()[:120])
    return found, port
