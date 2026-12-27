"""What this computer already knows. Nothing here sends a packet."""
from __future__ import annotations

from ruxnetmap.core.evidence import score
from ruxnetmap.core.mac import from_eui64
from ruxnetmap.core.model import IP, HostRecord, LinkFact
from ruxnetmap.discovery.context import Context
from ruxnetmap.discovery.hosts import local_host

_USABLE = {"reachable", "stale", "delay", "probe", "permanent"}


def inventory(ctx: Context) -> dict[IP, HostRecord]:
    """Neighbour tables, local addresses and resolver cache, limited to the confirmed targets."""
    found: dict[IP, HostRecord] = {}
    now = ctx.now()
    if ctx.interface is not None:
        for ip in ctx.interface.own_addresses:
            if ip in ctx.plan.targets:
                found[ip] = local_host(ctx, ip)
    try:
        table = ctx.net.neighbors()
    except OSError as exc:
        ctx.issues.error("Neighbour table", exc)
        table = ()
    for entry in table:
        if (entry.ip not in ctx.plan.targets or entry.mac is None or entry.state not in _USABLE
                or (ctx.interface is not None and entry.interface != ctx.interface.index)):
            continue
        cache = "arp" if entry.ip.version == 4 else "ndp"
        fresh = entry.state == "reachable"
        record = HostRecord(entry.ip, entry.mac, "up" if fresh else "unknown", f"{cache}-cache-{entry.state}",
                            None, now)
        if entry.router:
            record.add("role", "ndp-router", "ndp", "router flag", 95)
        if entry.ip.version == 6 and (embedded := from_eui64(entry.ip)) and embedded != entry.mac:
            record.add("ipv6.identifier", embedded, "ndp", "EUI-64", 60)
        found[entry.ip] = record
    cached_names(ctx, found)
    return found


def cached_names(ctx: Context, records: dict[IP, HostRecord]) -> None:
    for ip, record in records.items():
        try:
            name = ctx.net.cached_name(ip)
        except OSError as exc:
            ctx.issues.error("DNS cache", exc)
            return
        if name:
            record.add("hostname", name, "resolver", "cache", score("hostname", "resolver", "cache"))


def roles(ctx: Context, records: dict[IP, HostRecord]) -> list[LinkFact]:
    """Gateways and resolvers configured on this computer, as facts and as links."""
    links: list[LinkFact] = []
    now = ctx.now()
    if ctx.interface is None:
        return links
    source = next((str(a.ip) for a in ctx.interface.addresses if a.version == 4), "")
    for gateway in ctx.interface.gateways:
        if record := records.get(gateway):
            record.add("role", "gateway", "local system", "routing table", 100, now)
        if source and gateway.version == 4:
            links.append(LinkFact("gateway", f"ip:{source}", f"ip:{gateway}", "local system", "routing table",
                                  100, now))
    for server in ctx.interface.dns:
        if record := records.get(server):
            record.add("role", "dns-server", "local system", "resolver configuration", 100, now)
    return links
