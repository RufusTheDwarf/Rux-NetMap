"""Which addresses answer, and with which evidence."""
from __future__ import annotations

import errno
import platform
import selectors
import socket
import sys
import time
from collections.abc import Callable, Iterable

from ruxnetmap.core.errors import TargetDenied
from ruxnetmap.core.evidence import score
from ruxnetmap.core.mac import virtual_router
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.tasks import bounded_map
from ruxnetmap.discovery.context import Context
from ruxnetmap.net.sockets import attach, endpoint, family

# A refused connection proves a host as well as an accepted one. These ports are the most
# likely to be allowed through by a firewall that ignores ICMP.
PING_PORTS = (443, 80, 22, 445, 3389)
_REFUSED = {errno.ECONNREFUSED, 10061}
_UNREACHABLE = {errno.EHOSTUNREACH, errno.ENETUNREACH, 10065, 10051}


def discover(ctx: Context, targets: Iterable[IP], done: Callable[[IP, HostRecord | None], None]) -> None:
    """Probe every target with bounded concurrency and report each one as soon as it is known."""
    for ip, record, error in bounded_map(lambda x: probe(ctx, x), targets, ctx.options.workers, ctx.cancel,
                                         "RUX-host"):
        if isinstance(error, TargetDenied):
            ctx.issues.denied(error)
        elif isinstance(error, OSError):
            ctx.issues.error("Host discovery", error)
            done(ip, None)
        elif error is not None:
            raise error
        else:
            done(ip, record)


def probe(ctx: Context, ip: IP) -> HostRecord | None:
    """One address. Returns None when nothing was learned."""
    if ctx.is_local(ip):
        return local_host(ctx, ip)
    record = HostRecord(ip, state="down", reason="no-answer")
    on_link = ctx.on_link(ip)
    negative = ""
    if on_link and ctx.options.arp and ctx.issues.available("ARP" if ip.version == 4 else "NDP"):
        asked = _resolve(ctx, ip, record)
        if asked and record.state == "down" and ctx.net.resolves_directly:
            record.seen_at = ctx.now()
            return record   # Nothing can answer on this link without a link address.
    if ctx.options.icmp and ctx.issues.available("ICMP"):
        ctx.permit(ip)
        try:
            answer = ctx.net.echo(ip, ctx.options.timeout_ms, interface=ctx.interface, ttl=1 if on_link else 64)
        except OSError as exc:
            if exc.errno in _UNREACHABLE:
                negative = "host-unreachable"
            else:
                ctx.issues.error("ICMP", exc)
        else:
            if answer is not None and answer.kind == "reply":
                record.state, record.reason, record.latency_ms = "up", "echo-reply", answer.rtt_ms
                if answer.ttl:
                    record.add("ttl", answer.ttl, "icmp", "echo reply", 60, ctx.now())
                    if on_link and answer.ttl == 128:
                        record.add("os", "Windows", "icmp", "initial ttl", score("os", "icmp", "initial ttl"),
                                   ctx.now())
            elif answer is not None and answer.kind == "unreachable":
                negative = "host-unreachable"
    if record.state == "down" and ctx.options.tcp_ping and not on_link:
        _tcp_ping(ctx, ip, record)
    record.seen_at = ctx.now()
    if record.state == "down" and negative:
        record.reason = negative
    return record


def _resolve(ctx: Context, ip: IP, record: HostRecord) -> bool:
    """False when the question could not be asked: the silence then proves nothing."""
    method = "ARP" if ip.version == 4 else "NDP"
    assert ctx.interface is not None
    ctx.permit(ip)
    try:
        answers = ctx.net.resolve(ctx.interface, ip, ctx.options.timeout_ms)
    except OSError as exc:
        ctx.issues.error(method, exc)
        return False
    if not answers:
        return True
    record.mac = answers[0]
    if record.state == "down":
        record.state, record.reason = "up", "arp-reply" if ip.version == 4 else "ndp-reply"
    if len(answers) > 1:
        now = ctx.now()
        for mac in answers:
            record.add("arp.conflict", mac, method.lower(), "several answers", 95, now)
    if label := virtual_router(answers[0]):
        record.add("role", f"virtual router {label}", method.lower(), "address type", 100, ctx.now())
    return True


def _tcp_ping(ctx: Context, ip: IP, record: HostRecord) -> None:
    """Try the usual ports together. Any answer proves a presence, a refusal included."""
    ports = dict.fromkeys((*ctx.known_ports.get(ip, ())[:3], *PING_PORTS))
    sockets: list[socket.socket] = []
    waiting = selectors.DefaultSelector()
    try:
        for port in ports:
            ctx.permit(ip)
            sock = socket.socket(family(ip), socket.SOCK_STREAM)
            sockets.append(sock)
            sock.setblocking(False)
            attach(sock, ctx.interface, ip)
            sock.connect_ex(endpoint(ip, port, ctx.interface))
            waiting.register(sock, selectors.EVENT_WRITE, (port, time.perf_counter()))
        # Windows repeats a refused connection before it reports the refusal.
        deadline = time.perf_counter() + max(ctx.seconds, 2.2 if sys.platform == "win32" else 0.0)
        left = len(sockets)
        while left and (wait := deadline - time.perf_counter()) > 0:
            for key, _events in waiting.select(wait):
                port, started = key.data
                code = key.fileobj.getsockopt(socket.SOL_SOCKET, socket.SO_ERROR)   # type: ignore[union-attr]
                waiting.unregister(key.fileobj)
                left -= 1
                if code == 0 or code in _REFUSED:
                    record.state, record.reason = "up", f"tcp-{'refused' if code else 'open'}-{port}"
                    record.latency_ms = round((time.perf_counter() - started) * 1000, 2)
                    return
                if code in _UNREACHABLE:
                    record.reason = "host-unreachable"
    finally:
        waiting.close()
        for sock in sockets:
            sock.close()


def local_host(ctx: Context, ip: IP) -> HostRecord:
    """This computer. Its identity is read from the system, not guessed from the network."""
    assert ctx.interface is not None
    now = ctx.now()
    record = HostRecord(ip, ctx.interface.mac, "up", "local-address", 0.0, now)
    record.add("hostname", socket.gethostname(), "local system", "configuration", 100)
    record.add("os", system_name(), "local system", "configuration", 100)
    record.add("role", "this-computer", "local system", "configuration", 100)
    return record


def system_name() -> str:
    if sys.platform == "win32":
        release, version = platform.release(), platform.version()
        return f"Windows {release} ({version})"
    if sys.platform.startswith("linux"):
        try:
            return platform.freedesktop_os_release().get("PRETTY_NAME", "Linux")
        except OSError:
            return f"Linux {platform.release()}"
    return f"{platform.system()} {platform.release()}"


def settle(ctx: Context, records: dict[IP, HostRecord], seconds: float = 8.0) -> None:
    """Wait for the neighbour checks the system has not finished yet.

    Without raw sockets, the kernel verifies a stale entry on its own schedule: five seconds
    of delay, then up to three probes. Concluding earlier would report present hosts as absent.
    """
    if ctx.interface is None:
        return
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        waiting = False
        for entry in ctx.net.neighbors():
            record = records.get(entry.ip)
            if record is None or record.state == "up" or entry.interface != ctx.interface.index:
                continue
            if entry.state in ("delay", "probe"):
                waiting = True
            elif entry.state == "reachable" and entry.mac:
                record.state, record.mac = "up", entry.mac
                record.reason = "arp-reply" if entry.ip.version == 4 else "ndp-reply"
                record.seen_at = ctx.now()
        if not waiting:
            return
        if ctx.cancel.wait(0.25):
            ctx.cancel.check()


def ipv6_candidates(ctx: Context) -> list[IP]:
    """Neighbours to test in IPv6 subnets, which are far too large to enumerate."""
    found: set[IP] = set()
    if ctx.interface is None:
        return []
    try:
        ctx.limiter.acquire()
        found.update(ctx.net.multicast_echo(ctx.interface, max(1000, ctx.options.timeout_ms)))
    except OSError as exc:
        ctx.issues.error("ICMPv6 multicast", exc)
    try:
        found.update(n.ip for n in ctx.net.neighbors() if n.interface == ctx.interface.index and n.mac
                     and n.ip.version == 6 and not n.ip.is_multicast)
    except OSError as exc:
        ctx.issues.error("Neighbour table", exc)
    return sorted((ip for ip in found if ip in ctx.plan.targets), key=int)


def complete_from_neighbors(ctx: Context, records: dict[IP, HostRecord]) -> None:
    """Fill missing link addresses from the system table once the probes have refreshed it."""
    if ctx.interface is None:
        return
    try:
        table = ctx.net.neighbors()
    except OSError as exc:
        ctx.issues.error("Neighbour table", exc)
        return
    for entry in table:
        if entry.interface != ctx.interface.index or entry.mac is None or entry.ip not in ctx.plan.targets:
            continue
        record = records.get(entry.ip)
        if record is not None and record.state == "up" and record.mac is None:
            record.mac = entry.mac
        if record is not None and entry.router:
            record.add("role", "ndp-router", "ndp", "router flag", 95, ctx.now())
