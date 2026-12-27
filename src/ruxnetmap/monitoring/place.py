"""Where this computer is. Its own network is verified before the silence of a device means anything.

A laptop that wakes up at home finds a gateway that answers, and none of the devices of the
office. The watch therefore remembers by which way it reached each target at the first check,
and which hardware addresses it saw on its own networks.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable, Mapping
from copy import copy
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network

from ruxnetmap.core.i18n import Message
from ruxnetmap.core.model import IP
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import say
from ruxnetmap.monitoring.checks import HEARD
from ruxnetmap.monitoring.model import Kind, Monitor, Result
from ruxnetmap.net.base import Interface
from ruxnetmap.scope.targets import AddressSet

WITNESSES = 4        # known devices asked before the local link is declared dead


@dataclass(eq=False, slots=True)
class Place:
    """One network of this computer, and who was seen there."""
    networks: tuple[str, ...]
    link: Interface
    hosts: dict[IP, set[str]] = field(default_factory=dict)      # hardware addresses that answered
    answers: dict[IP, bool] = field(default_factory=dict)        # neighbours asked during this round
    doubt: bool = False      # after an interruption, the same addresses can belong to another network

    @property
    def routers(self) -> list[IP]:
        version = ip_network(self.networks[0]).version if self.networks else 4
        return [g for g in self.link.gateways if g.version == version and not g.is_unspecified][:1]

    def __str__(self) -> str:
        return ", ".join(self.networks) or self.link.title


Way = tuple[Place, IP | None]        # the next router, or nothing on the local link


class Surroundings:
    """The networks of this computer that the monitors use, compared with what they were at the start."""

    def __init__(self) -> None:
        self.asked = 0       # exchanges with the neighbours during this round
        self._places: dict[tuple[str, ...], Place] = {}
        self._first: dict[int, Way] = {}

    def interrupted(self) -> None:
        for place in self._places.values():
            place.doubt = True

    def forget(self, kept: Iterable[int]) -> None:
        """A monitor that is created again starts from the present network."""
        numbers = set(kept)
        self._first = {k: way for k, way in self._first.items() if k in numbers}

    def look(self, bench: Bench, monitors: Iterable[Monitor]) -> dict[int, Message]:
        """The monitors that cannot be measured from here, with the reason. Nothing is concluded about them."""
        links = {i.index: i for i in bench.net.interfaces()}
        blind: dict[int, Message] = {}
        checked: dict[Way, Message | None] = {}
        self.asked = 0
        for place in self._places.values():
            place.answers.clear()
        # The comparison with the inventory sends nothing: it comes last and uses what the others learned.
        for monitor in sorted(monitors, key=lambda m: m.kind is Kind.INVENTORY):
            ip = _reference(bench, monitor)
            if bench.is_local(ip) or ip.is_loopback:
                continue
            first, present = self._first.get(monitor.id), self._present(bench, links, ip)
            if present is None or (first is not None and present != first):
                blind[monitor.id] = _elsewhere(first, present, links)
                if first is not None:
                    first[0].doubt = True
                continue
            self._first[monitor.id] = present
            if present not in checked:
                check = self._silently if monitor.kind is Kind.INVENTORY else self._problem
                checked[present] = check(_on(bench, present[0]), *present)
            if (problem := checked[present]) is not None:
                blind[monitor.id] = problem
        return blind

    def _present(self, bench: Bench, links: Mapping[int, Interface], ip: IP) -> Way | None:
        """The way that the system would use now."""
        try:
            route = bench.route(ip)
        except OSError:
            return None      # Without a readable routing table, no way is known.
        link = links.get(route.interface) if route is not None else None
        if route is None or link is None or not link.up or link.kind == "loopback":
            return None
        # The network of the next router, so that another address of the interface changes nothing.
        near = ip if route.gateway is None or route.gateway.is_link_local else route.gateway
        own = link.network_of(near)
        networks = (str(own),) if own is not None else tuple(sorted(
            str(n) for n in link.networks(ip.version) if not n.is_link_local))
        place = self._places.setdefault(networks, Place(networks, link))
        place.link = link
        return place, route.gateway

    def _problem(self, near: Bench, place: Place, hop: IP | None) -> Message | None:
        """The router of the way first. On the local link, the gateway is only a witness."""
        heard = [ip for ip in ([hop] if hop is not None else place.routers) if self._asked(near, place, ip)]
        if hop is not None and not heard:
            place.doubt = True
            return say("The gateway {ip} does not answer.", ip=hop)
        if place.doubt:
            same, other = self._compared(near, place, _owners)
            if other is not None:
                return other
            if place.hosts and heard and not same:
                return say("Devices seen before and asked again on {network}: {count}. None answers. Start the "
                           "watch again if this change is expected.", network=str(place),
                           count=len(_witnesses(near, place)))
            place.doubt = bool(place.hosts) and not same      # Nothing was known, so there is nothing to compare.
        self._learn(near, place, heard)
        return None

    def _silently(self, near: Bench, place: Place, hop: IP | None) -> Message | None:
        """The same verification for a check that sends nothing, from the neighbour table only.

        An old entry of this table is enough to compare the inventory. It does not end the doubt of the others.
        """
        if hop is None and place.doubt and place.hosts:
            same, other = self._compared(near, place, _listed)
            return other if other is not None or same else say(
                "No device seen before was heard yet on {network}.", network=str(place))
        if hop is None:
            self._learn(near, place, place.routers)
        return None

    def _asked(self, near: Bench, place: Place, ip: IP) -> bool:
        """Whether a neighbour answers. Many routers ignore echo requests, so the address resolution also counts."""
        if ip not in place.answers:
            self.asked += 1
            near.allowed.addresses.add(ip)
            # A link without hardware addresses, a VPN for example, gives no other proof than the echo.
            place.answers[ip] = bool(near.ping(ip, 1).received or not place.link.mac or _owners(near, ip))
        return place.answers[ip]

    @staticmethod
    def _learn(near: Bench, place: Place, ips: Iterable[IP]) -> None:
        """Hardware addresses that the last exchanges have left in the table of the system."""
        wanted = set(ips) if not place.doubt else set()
        for n in near.net.neighbors():
            if n.ip in wanted and n.mac and n.interface == place.link.index:
                place.hosts.setdefault(n.ip, set()).add(n.mac)

    def _compared(self, near: Bench, place: Place,
                  owners: Callable[[Bench, IP], tuple[str, ...]]) -> tuple[bool, Message | None]:
        """Whether this is the network of before, which a single known device proves, or what shows another one."""
        stranger: tuple[IP, str] | None = None
        for ip in _witnesses(near, place):
            self.asked += 1
            macs = owners(near, ip)
            if place.hosts[ip] & set(macs):
                return True, None
            if macs and stranger is None:
                stranger = ip, macs[0]
        if stranger is None:
            return False, None
        return False, say("This computer is on another network that uses the same addresses: {ip} is now {mac}. "
                          "Start the watch again if this change is expected.", ip=stranger[0], mac=stranger[1])

    def evidence(self, monitor_id: int) -> tuple[Message, ...]:
        """What was observed at the same time as a failure: the router that answered."""
        place, hop = self._first.get(monitor_id, (None, None))
        routers = [hop] if hop is not None else place.routers if place is not None else []
        return tuple(say("The gateway {ip} answers.", ip=ip) for ip in routers if place and place.answers.get(ip))

    def doubtful(self, bench: Bench, results: Mapping[int, tuple[Monitor, Result]]) -> dict[int, Message]:
        """The silences on the local link that prove nothing, because nobody else answers there either."""
        silent: dict[Place, dict[int, IP]] = defaultdict(dict)
        filtered: dict[Place, dict[IP, None]] = defaultdict(dict)      # only silent on one port
        for number, (monitor, result) in results.items():
            way = self._first.get(number)
            if way is None or way[1] is not None or result.heard is None:
                continue
            place, ip = way[0], ip_address(monitor.target)
            if result.heard:
                place.answers[ip] = True
                self._learn(bench, place, [ip])
            else:
                silent[place][number] = ip
                if monitor.kind is not Kind.REACHABILITY:
                    filtered[place][ip] = None
        blind: dict[int, Message] = {}
        for place, numbers in silent.items():
            near, lost = _on(bench, place), set(numbers.values())
            witnesses = [*(ip for ip in _witnesses(near, place) if ip not in lost), *[*filtered[place]][:WITNESSES]]
            if any(place.answers.values()) or any(self._asked(near, place, ip) for ip in witnesses):
                continue
            # One device alone on its network has no witness, and then its silence is all that is known.
            if place.answers or len(lost) > 1:
                place.doubt = True
                blind |= dict.fromkeys(numbers, say("Nothing answers on {network}.", network=str(place)))
        return blind


def _reference(bench: Bench, monitor: Monitor) -> IP:
    """An address that shows the way to the target. The first one of a network can be this computer."""
    if monitor.kind is not Kind.INVENTORY:
        return ip_address(monitor.target)
    net = ip_network(monitor.target)
    return next((ip for ip in AddressSet.hosts(net) if not bench.is_local(ip)), net.network_address)


def _on(bench: Bench, place: Place) -> Bench:
    near = copy(bench)
    near.interface = place.link
    return near


def _witnesses(near: Bench, place: Place) -> list[IP]:
    """The gateway, then a few known devices that are still in the perimeter."""
    others = (ip for ip in place.hosts if ip not in place.routers and near.scope.permits(ip))
    return [*(ip for ip in place.routers if ip in place.hosts), *others][:WITNESSES]


def _owners(near: Bench, ip: IP) -> tuple[str, ...]:
    near.allowed.addresses.add(ip)
    try:
        return near.owners(ip)
    except OSError:
        return ()      # An interface that went down cannot ask, so nobody is heard.


def _listed(near: Bench, ip: IP) -> tuple[str, ...]:
    """The same answer without sending anything."""
    link = near.interface
    return tuple(n.mac for n in near.net.neighbors() if n.ip == ip and n.mac and n.state in HEARD
                 and link is not None and n.interface == link.index)


def _elsewhere(first: Way | None, present: Way | None, links: Mapping[int, Interface]) -> Message:
    if not any(i.up and i.kind != "loopback" and i.addresses for i in links.values()):
        return say("No network interface of this computer is active.")
    if first is None:      # The same sentence for every target: fifty devices behind one VPN are one problem.
        return say("This computer has no route to some targets. Connect the VPN or the interface that leads there.")
    if present is None:
        return say("This computer is no longer connected to {network}.", network=_named(first))
    return say("This computer now uses {network}, and no longer {before}. Start the watch again if this change is "
               "expected.", network=_named(present), before=_named(first))


def _named(way: Way) -> str | Message:
    place, hop = way
    return str(place) if hop is None else say("{network} by the gateway {ip}", network=str(place), ip=hop)
