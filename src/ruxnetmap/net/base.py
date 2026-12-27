"""Records and contract shared by the platform adapters."""
from __future__ import annotations

from dataclasses import dataclass, field
from ipaddress import IPv4Interface, IPv4Network, IPv6Interface, IPv6Network
from typing import Protocol, runtime_checkable

from ruxnetmap.core.model import IP


@dataclass(frozen=True, slots=True)
class Interface:
    index: int
    name: str
    label: str = ""
    kind: str = "ethernet"   # ethernet, wifi, virtual, tunnel, loopback, other
    mac: str | None = None
    addresses: tuple[IPv4Interface | IPv6Interface, ...] = ()
    gateways: tuple[IP, ...] = ()
    dns: tuple[IP, ...] = ()
    mtu: int = 0
    speed_mbps: int | None = None
    up: bool = True
    guid: str = ""
    network_id: str = ""
    native: int = 0          # LUID on Windows

    @property
    def title(self) -> str:
        return self.label or self.name

    @property
    def identity(self) -> tuple:
        """What must stay constant during a run. Counters, DNS and speed may change."""
        return (self.index, self.name, self.guid, self.mac, self.addresses, self.network_id)

    @property
    def own_addresses(self) -> frozenset[IP]:
        return frozenset(a.ip for a in self.addresses)

    def networks(self, version: int | None = None) -> list[IPv4Network | IPv6Network]:
        return list(dict.fromkeys(a.network for a in self.addresses
                                  if version is None or a.version == version))

    def network_of(self, ip: IP) -> IPv4Network | IPv6Network | None:
        nets = [a.network for a in self.addresses if a.version == ip.version and ip in a.network]
        return max(nets, key=lambda n: n.prefixlen, default=None)


# Neighbour states that prove a layer 2 answer within the last seconds.
FRESH_STATES = frozenset({"reachable"})


@dataclass(frozen=True, slots=True)
class Neighbor:
    ip: IP
    mac: str | None
    interface: int
    state: str               # reachable, stale, delay, probe, incomplete, failed, permanent
    router: bool = False


@dataclass(frozen=True, slots=True)
class Route:
    network: IPv4Network | IPv6Network
    gateway: IP | None
    interface: int
    source: IP | None = None
    metric: int = 0


@dataclass(frozen=True, slots=True)
class Echo:
    """Result of one ICMP echo request, including the errors useful for path diagnostics."""
    kind: str                # reply, expired, unreachable, too-big
    ip: IP
    rtt_ms: float
    ttl: int | None = None
    mtu: int | None = None


@dataclass(frozen=True, slots=True)
class Counters:
    rx_bytes: int
    tx_bytes: int
    rx_errors: int
    tx_errors: int
    rx_dropped: int
    tx_dropped: int
    extra: dict[str, int] = field(default_factory=dict)


@runtime_checkable
class NetBackend(Protocol):
    platform: str

    def interfaces(self) -> tuple[Interface, ...]:
        """Interfaces that exist now, active ones first."""

    def neighbors(self) -> tuple[Neighbor, ...]:
        """ARP and NDP caches. Reading them sends nothing."""

    def routes(self) -> tuple[Route, ...]: ...

    def route_to(self, ip: IP, interface: Interface | None = None) -> Route | None:
        """Route used now for this destination, restricted to one interface when given."""

    def echo(self, ip: IP, timeout_ms: int, *, interface: Interface | None = None, ttl: int = 64,
             size: int = 32, dont_fragment: bool = False) -> Echo | None: ...

    @property
    def resolves_directly(self) -> bool:
        """True when `resolve` proves an absence. Otherwise the system may still be checking."""
        ...

    def multicast_echo(self, interface: Interface, timeout_ms: int) -> tuple[IP, ...]:
        """IPv6 neighbours that answer one echo request sent to all nodes of the link."""
        ...

    def resolve(self, interface: Interface, ip: IP, timeout_ms: int) -> tuple[str, ...]:
        """Ask the link who owns the address. Several answers mean a duplicate address."""

    def dns_servers(self) -> tuple[IP, ...]: ...

    def cached_name(self, ip: IP) -> str | None:
        """Name already known by the local resolver cache. Sends nothing."""

    def counters(self, interface: Interface) -> Counters | None: ...
