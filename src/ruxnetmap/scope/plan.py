"""Workspace scope, frozen scan plans, single-use consent and the per-packet guard."""
from __future__ import annotations

import time
from dataclasses import dataclass, field, replace
from ipaddress import IPv4Network, IPv6Network, ip_network
from threading import Lock
from typing import TYPE_CHECKING

from ruxnetmap import config
from ruxnetmap.core.errors import ConsentError, ScopeError, TargetDenied
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import IP
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.scope.targets import AddressSet, Targets

if TYPE_CHECKING:
    from ruxnetmap.discovery.snmp import SnmpAccess
    from ruxnetmap.net.base import Interface, NetBackend
    from ruxnetmap.scanners.nmap import NmapJob

# Address space that is not globally routed. Everything else needs an explicit acknowledgement.
_PRIVATE = AddressSet.of(
    "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "169.254.0.0/16", "127.0.0.0/8",
    "192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "198.18.0.0/15",
    "fc00::/7", "fe80::/10", "::1/128", "2001:db8::/32",
)


def is_private(ip: IP) -> bool:
    return ip in _PRIVATE


@dataclass(frozen=True, slots=True)
class ScopeEntry:
    """One network the operator declares to be authorised, or an exclusion inside it."""
    network: IPv4Network | IPv6Network
    label: str = ""
    excluded: bool = False
    vlan: int | None = None
    public_ack: bool = False

    @classmethod
    def parse(cls, text: str, **options) -> ScopeEntry:
        try:
            net = ip_network(text.strip(), strict=True)
        except ValueError:
            try:
                near = ip_network(text.strip(), strict=False)
            except ValueError:
                raise ScopeError("{text}: enter an exact network such as 192.168.1.0/24.", text=text) from None
            raise ScopeError("{text} is not an exact network. Did you mean {near}?", text=text, near=near) from None
        if net.is_multicast or net.is_unspecified:
            raise ScopeError("{text}: this block cannot be part of a scope.", text=text)
        entry = cls(net, **options)
        if not entry.excluded and not entry.is_private and not entry.public_ack:
            raise ScopeError("{net} contains public addresses. Confirm explicitly that you administer it.",
                             net=net)
        if entry.vlan is not None and not 1 <= entry.vlan <= 4094:
            raise ScopeError("A VLAN identifier is between 1 and 4094.")
        return entry

    @property
    def is_private(self) -> bool:
        return not AddressSet.of(self.network) - _PRIVATE


@dataclass(frozen=True, slots=True)
class Scope:
    """The authorised perimeter of a workspace."""
    entries: tuple[ScopeEntry, ...] = ()
    allowed: AddressSet = field(init=False, repr=False)

    def __post_init__(self) -> None:
        yes = AddressSet.of(*(e.network for e in self.entries if not e.excluded))
        no = AddressSet.of(*(e.network for e in self.entries if e.excluded))
        object.__setattr__(self, "allowed", yes - no)

    def permits(self, ip: IP) -> bool:
        return ip in self.allowed

    def entry_for(self, ip: IP) -> ScopeEntry | None:
        """Most specific authorised network containing the address."""
        matches = [e for e in self.entries if not e.excluded and e.network.version == ip.version
                   and ip in e.network]
        return max(matches, key=lambda e: e.network.prefixlen, default=None)


@dataclass(frozen=True, slots=True)
class Options:
    """What a plan may do. Every active method is a separate, visible switch."""
    icmp: bool = True
    arp: bool = True
    tcp_ping: bool = True          # routed targets that ignore ICMP
    dns: bool = True
    mdns: bool = True
    ssdp: bool = True
    netbios: bool = True
    identify: bool = False         # read banners, HTTP headers and SSH algorithms on open ports
    tls: bool = False
    upnp_description: bool = False
    snmp: bool = False             # tables of the equipment, only with the accesses frozen in the plan
    traceroute: bool = True        # routes towards the targets that are not on the local link
    tcp_ports: tuple[int, ...] = ()
    timeout_ms: int = config.DEFAULT_TIMEOUT_MS
    workers: int = config.DEFAULT_WORKERS
    rate: int = config.DEFAULT_RATE
    max_seconds: int = config.DEFAULT_SCAN_SECONDS

    def validated(self) -> Options:
        for value, low, high, problem in (
                (self.timeout_ms, config.MIN_TIMEOUT_MS, config.MAX_TIMEOUT_MS,
                 N_("The response time limit is between {low} and {high} ms.")),
                (self.workers, 1, config.MAX_WORKERS,
                 N_("The number of parallel tasks is between {low} and {high}.")),
                (self.rate, 1, config.MAX_RATE, N_("The rate is between {low} and {high} packets per second.")),
                (self.max_seconds, 5, config.MAX_SCAN_SECONDS,
                 N_("The global time limit is between {low} and {high} seconds."))):
            if not low <= value <= high:
                raise ScopeError(problem, low=low, high=high)
        if len(self.tcp_ports) > 65535 or any(not 1 <= p <= 65535 for p in self.tcp_ports):
            raise ScopeError("TCP ports are between 1 and 65535.")
        return replace(self, tcp_ports=tuple(sorted(set(self.tcp_ports))))


@dataclass(frozen=True, slots=True)
class ScanPlan:
    """Frozen description of one run. What the operator confirms is exactly what executes."""
    profile: str
    targets: AddressSet
    options: Options
    interface: Interface | None = None
    names: tuple[tuple[str, tuple[str, ...]], ...] = ()
    nmap: NmapJob | None = None
    disruptive: tuple[Message, ...] = ()
    max_targets: int = config.DEFAULT_MAX_TARGETS
    snmp: tuple[SnmpAccess, ...] = ()       # the accounts that can be presented, without their passwords

    @property
    def listed(self) -> AddressSet:
        """Addresses tested one by one. In larger IPv6 subnets, only the neighbours found are tested."""
        return self.targets.small(self.max_targets)

    @property
    def count(self) -> int:
        return self.listed.count


def make_plan(scope: Scope, targets: Targets | AddressSet, profile: str, options: Options,
              interface: Interface | None = None, *, max_targets: int = config.DEFAULT_MAX_TARGETS,
              names: dict[str, list[str]] | None = None, nmap: NmapJob | None = None,
              disruptive: tuple[Message, ...] = (), snmp: tuple[SnmpAccess, ...] = ()) -> ScanPlan:
    """Build a plan. Any target outside the scope refuses the whole plan instead of being dropped."""
    wanted = targets.effective if isinstance(targets, Targets) else targets
    if not wanted:
        raise ScopeError("The plan contains no target address.")
    refused = wanted - scope.allowed
    # Excluded addresses are silently removed: excluding them was the operator's decision.
    declared = AddressSet.of(*(e.network for e in scope.entries if not e.excluded))
    outside = wanted - declared
    if outside:
        raise ScopeError("Outside the authorised scope of this workspace: {outside}.", outside=outside)
    wanted = wanted - refused
    if not wanted:
        raise ScopeError("Every requested address is excluded from the scope.")
    limit = min(max_targets, config.MAX_TARGETS)
    count = wanted.small(limit).count
    if count > limit:
        raise ScopeError("The plan covers {count} addresses and the limit is {limit}. Choose a smaller range or "
                         "raise the limit for this workspace.", count=count, limit=limit)
    # An access that concerns no address of the plan has nothing to do in it.
    accounts = tuple(a.validated() for a in snmp if a.addresses & wanted) if options.snmp else ()
    return ScanPlan(profile, wanted, replace(options.validated(), snmp=bool(accounts)), interface,
                    tuple(sorted((k, tuple(v)) for k, v in (names or {}).items())),
                    nmap.validated() if nmap else None, disruptive, limit, accounts)


class Consent:
    """Agreement for one plan and one execution. Running again requires a new confirmation."""

    def __init__(self, plan: ScanPlan, *, accepted: bool, disruptive_accepted: bool = False):
        if accepted is not True:
            raise ConsentError("The operator must confirm the authorisation for this scan.")
        if plan.disruptive and disruptive_accepted is not True:
            raise ConsentError("This plan contains methods that can disturb fragile equipment. "
                               "They need a separate confirmation.")
        self._plan = plan
        self._used = False
        self._lock = Lock()

    def claim(self, scope: Scope) -> ScanPlan:
        with self._lock:
            if self._used:
                raise ConsentError("This confirmation was already used.")
            self._used = True
        plan = self._plan
        # The scope may have changed between the confirmation and the start.
        if plan.targets - scope.allowed:
            raise ScopeError("The scope of the workspace changed after the confirmation.")
        plan.options.validated()
        if plan.nmap is not None:
            plan.nmap.validated()
        return plan


class Guard:
    """Last check before a packet is sent. Shared by all probes of a run."""

    ROUTE_TTL = 5.0

    def __init__(self, plan: ScanPlan, backend: NetBackend, cancel: Cancel):
        self.plan, self.backend, self.cancel = plan, backend, cancel
        self._routes: dict[IP, tuple[float, Message | None]] = {}
        self._checked = 0.0
        self._lock = Lock()

    def interface(self) -> None:
        """Stop the run if the confirmed interface disappeared or changed address."""
        self.cancel.check()
        chosen = self.plan.interface
        if chosen is None:
            return
        now = time.monotonic()
        with self._lock:
            if now - self._checked < 1.0:
                return
            self._checked = now
        try:
            current = {i.index: i for i in self.backend.interfaces()}
        except OSError as exc:
            self.cancel.set("The network interfaces could not be read again ({error}).", error=exc, failed=True)
        else:
            found = current.get(chosen.index)
            if found is None or not found.up or found.identity != chosen.identity:
                self.cancel.set("The interface or its configuration changed. Confirm a new scan.", failed=True)
        self.cancel.check()

    def check(self, ip: IP) -> None:
        """Raise unless the address belongs to the confirmed plan and leaves by the right interface."""
        if ip not in self.plan.targets:
            raise TargetDenied("{ip} is outside the confirmed plan.", ip=ip)
        self.interface()
        refusal = self._route(ip)
        if refusal:
            raise TargetDenied(refusal)
        self.cancel.check()

    def _route(self, ip: IP) -> Message | None:
        chosen = self.plan.interface
        if chosen is None or ip in chosen.own_addresses or ip.is_link_local:
            return None
        now = time.monotonic()
        with self._lock:
            cached = self._routes.get(ip)
        if cached and now - cached[0] < self.ROUTE_TTL:
            return cached[1]
        refusal = None
        connected = chosen.network_of(ip) is not None
        try:
            route = self.backend.route_to(ip, chosen)
        except OSError as exc:
            refusal = Message.of("The route to {ip} could not be verified ({error}).", ip=ip, error=exc)
        else:
            if route is None:
                refusal = Message.of("There is no route to {ip} on {interface}.", ip=ip, interface=chosen.title)
            elif connected and (route.gateway is not None or not route.network.prefixlen
                                or ip not in route.network):
                # A more specific route, a VPN for example, would divert the traffic.
                refusal = Message.of("{ip} is not directly reachable on {interface}.", ip=ip,
                                     interface=chosen.title)
        with self._lock:
            self._routes[ip] = (now, refusal)
        return refusal
