"""Routes observed towards distant hosts, one echo request per hop."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from ipaddress import ip_network

from ruxnetmap.core.errors import TargetDenied
from ruxnetmap.core.evidence import score
from ruxnetmap.core.model import IP, Hop, HostRecord
from ruxnetmap.core.tasks import bounded_map
from ruxnetmap.discovery.context import Context, Line

MAX_HOPS = 24
MAX_SILENT = 4       # consecutive hops without answer before giving up
MAX_ROUTES = 64
INITIAL_TTL = {"32", "64", "128", "255"}


def trace(ctx: Line, ip: IP, *, attempts: int = 2, max_hops: int = MAX_HOPS) -> list[Hop]:
    """Routers that answered on the way. A silent hop is reported as unknown, never skipped."""
    hops: list[Hop] = []
    silent = 0
    for ttl in range(1, max_hops + 1):
        answer = None
        for _ in range(attempts):
            ctx.permit(ip)
            answer = ctx.net.echo(ip, ctx.options.timeout_ms, interface=ctx.interface, ttl=ttl)
            if answer is not None:
                break
        if answer is None:
            hops.append(Hop(ttl, None))
            silent += 1
            if silent >= MAX_SILENT:
                break
            continue
        silent = 0
        hops.append(Hop(ttl, str(answer.ip), answer.rtt_ms))
        if answer.kind != "expired":
            break
    while hops and hops[-1].ip is None:
        hops.pop()
    return hops


def observe(ctx: Context, records: Iterable[HostRecord]) -> None:
    """Find the other addresses of the gateways, then the path to each distant subnet."""
    distant = [r for r in records if r.ip is not None and r.state == "up" and not ctx.on_link(r.ip)
               and not ctx.is_local(r.ip) and not r.ip.is_loopback]
    # A reply that no router forwarded still carries an initial value.
    near = [r for r in distant if (r.first("ttl") or "64") in INITIAL_TTL]
    _each(ctx, near, _first_hop)
    chosen: dict[object, HostRecord] = {}
    for record in distant:
        if not record.hops and record.ip is not None:
            network = ip_network((record.ip, 24 if record.ip.version == 4 else 64), strict=False)
            chosen.setdefault(network, record)     # Its neighbours share the same path.
    if len(chosen) > MAX_ROUTES:
        ctx.issues.note("routes:limit", "Routes were observed towards {limit} of the {count} distant subnets.",
                        limit=MAX_ROUTES, count=len(chosen))
    _each(ctx, list(chosen.values())[:MAX_ROUTES], _path)


def _path(ctx: Context, record: HostRecord) -> None:
    assert record.ip is not None
    if hops := trace(ctx, record.ip):
        record.hops = hops


def _first_hop(ctx: Context, record: HostRecord) -> None:
    """A packet allowed to live for one hop can only be answered by the gateway itself."""
    ip = record.ip
    assert ip is not None
    ctx.permit(ip)
    answer = ctx.net.echo(ip, ctx.options.timeout_ms, interface=ctx.interface, ttl=1)
    if answer is None or answer.kind != "reply" or answer.ip != ip:
        return
    route = ctx.net.route_to(ip, ctx.interface)
    record.hops = [Hop(1, str(ip), answer.rtt_ms)]
    if route is not None and route.gateway is not None:
        record.add("gateway.address", route.gateway, "icmp", "first hop",
                   score("gateway.address", "icmp", "first hop"), ctx.now())


def _each(ctx: Context, records: list[HostRecord], work: Callable[[Context, HostRecord], None]) -> None:
    for _, _, error in bounded_map(lambda r: work(ctx, r), records, min(8, ctx.options.workers), ctx.cancel,
                                   "RUX-route"):
        if isinstance(error, TargetDenied):
            ctx.issues.denied(error)
        elif isinstance(error, OSError):
            ctx.issues.error("ICMP", error)
        elif error is not None:
            raise error
