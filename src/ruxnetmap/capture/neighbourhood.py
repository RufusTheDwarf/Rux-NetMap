"""What the devices of one link say to each other: who uses an address, who gives them, who routes, which switch.

Only this traffic proves that a card owns an address. The address of a distant device arrives with the card of the
router, so an ordinary packet proves it in few cases, listed in `sender`.
"""
from __future__ import annotations

from dataclasses import dataclass
from ipaddress import IPv4Address
from itertools import pairwise

from ruxnetmap.capture import dissect
from ruxnetmap.capture.dissect import address, hardware
from ruxnetmap.capture.files import SECOND
from ruxnetmap.capture.flows import Side
from ruxnetmap.capture.model import (
    Analysis,
    Arp,
    Claim,
    DhcpServer,
    Lease,
    Neighbour,
    Request,
    Router,
    SpanningTree,
)
from ruxnetmap.capture.tables import Limits, Table, date, local, unicast
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.net import dhcpwire

MAX_ADDRESSES = 50_000
MAX_CARDS = 20_000
MAX_WAITING = 20_000
MAX_NEIGHBOURS = 500
MAX_BEHIND = 100_000                # addresses seen behind the cards
FRESH = frozenset({64, 128, 255})   # usual lifetimes when a packet leaves. A router takes one away
_LINK_GROUPS = (b"\xe0\0\0", b"\xff\xff\xff\xff", b"\xff\x02", b"\xff\x01")       # never cross a router
_LINK_SOURCES = (b"\xfe\x80", b"\xa9\xfe")
_CHANGE = 35 * SECOND               # a change of topology is repeated in every announcement during this time


@dataclass(slots=True, eq=False)
class Use:
    """How one card uses one address."""
    first: int
    last: int
    replies: int = 0


class Neighbourhood:
    def __init__(self, limits: Limits) -> None:
        self.limits, table = limits, limits.table
        self.uses: Table[bytes, dict[bytes, Use]] = table(N_("addresses"), MAX_ADDRESSES)
        self.arp = Arp()
        self._together: set[bytes] = set()
        self._carried: Table[tuple[bytes, bytes], bool] = table(N_("addresses behind the cards"), MAX_BEHIND)
        # Cards whose incoming packets cross the capture point: an answer to them would have been seen.
        self._visible: Table[bytes, bool] = table(N_("network cards"), MAX_CARDS)
        self._asked: Table[tuple[bytes, bytes], list[int]] = table(N_("address requests"), MAX_WAITING)
        self._replied: Table[bytes, tuple[bytes, int]] = table(N_("addresses"), MAX_ADDRESSES)
        self._announced: Table[tuple[bytes, bytes], Request] = table(N_("announcements"))
        self._advertised: Table[bytes, list[str]] = table(N_("routers"))
        self._leases: Table[str, Lease] = table(N_("DHCP clients"), MAX_CARDS)
        self._lease_asked: dict[str, int] = {}
        self._dhcp: Table[str, DhcpServer] = table(N_("DHCP servers"))
        self._trees: Table[str, SpanningTree] = table(N_("spanning trees"))
        self._changed: dict[str, int] = {}
        self._neighbours: Table[tuple[str, str, str], Neighbour] = table(N_("announcements"), MAX_NEIGHBOURS)

    # Addresses and cards

    def sender(self, side: Side, receiver: bytes, time: int) -> None:
        """First packet of one direction of a conversation."""
        if receiver and not side.grouped:
            self._visible.entry(receiver, lambda: True)
        if not side.mac or not unicast(side.ip):
            return
        if side.ttl == 255 or side.peer.ip.startswith(_LINK_GROUPS) or side.ip.startswith(_LINK_SOURCES):
            self._use(side.ip, side.mac, time)      # No router was crossed.
        if side.grouped:
            return                                  # The program chooses the lifetime of these packets.
        key, fresh = (side.mac, side.ip), side.ttl in FRESH
        if self._carried.entry(key, lambda: fresh) and not fresh:
            self._carried[key] = False

    def _use(self, ip: bytes, mac: bytes, time: int, reply: bool = False) -> None:
        if not unicast(ip) or parse_mac(mac) is None:
            return
        cards = self.uses.entry(ip, dict)
        if cards is None or (mac not in cards and not self.limits.room(cards)):
            return
        use = cards.setdefault(mac, Use(time, time))
        use.last = max(use.last, time)
        use.replies += reply

    def resolution(self, time: int, data: bytes, offset: int) -> None:
        """ARP: requests, answers, and announcements that nobody asked."""
        operation, mac, ip, asked_mac, asked = dissect.arp(data, offset)
        if operation not in (1, 2):
            return
        self.arp.requests += operation == 1
        self.arp.replies += operation == 2
        self._use(ip, mac, time, operation == 2 and ip != asked)
        if ip == asked:
            self.arp.announcements += 1
            request = self._announced.entry((ip, mac), lambda: Request(address(ip), hardware(mac)))
            if request is not None:
                request.count += 1
        elif operation == 2:
            self._visible.entry(asked_mac, lambda: True)
            self._asked.pop((ip, asked_mac), None)
            other = self._replied.entry(ip, lambda: (mac, time))
            if other is not None:
                if other[0] != mac and time - other[1] < 2 * SECOND:
                    self._together.add(ip)
                self._replied[ip] = mac, time
        elif any(ip):                               # Without address, the card only checks that it is free.
            waiting = self._asked.entry((asked, mac), lambda: [0, 0])
            if waiting is not None:
                waiting[0] += 1
                waiting[1] = time

    def discovery(self, side: Side, time: int, told: dissect.Discovery) -> None:
        """The same questions in IPv6, and the announcements of the routers."""
        if told.mac:
            answer = told.kind == dissect.ANSWER
            self._use(told.target if answer else side.ip, told.mac, time, answer)
        if told.router and side.mac:
            prefixes = self._advertised.entry(side.mac, list)
            if prefixes is not None:
                for prefix in told.prefixes:
                    self.limits.add(prefixes, prefix)

    # DHCP

    def dhcp(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        message = dhcpwire.decode(data[start + 8:end])
        side.spoke = "DHCP"
        side.flow.client = side.flow.client or (side if message.request else side.peer)
        lease = self._leases.entry(message.mac, lambda: Lease(message.mac)) if message.mac else None
        if message.request:
            if lease is not None:
                self._request(lease, message, time)
        else:
            self._reply(lease, message, side, time)

    def _request(self, lease: Lease, message: dhcpwire.DhcpMessage, time: int) -> None:
        lease.name = message.options.get("hostname", "") or lease.name
        lease.vendor = message.options.get("vendor_class", "") or lease.vendor
        if message.kind == "DECLINE":
            for ip in message.options.get("requested", ()):
                self.limits.add(lease.declined, ip)
        elif message.kind in ("DISCOVER", "REQUEST", "INFORM", "BOOTP"):
            lease.requests += 1
            self._lease_asked[lease.mac] = time

    def _reply(self, lease: Lease | None, message: dhcpwire.DhcpMessage, side: Side, time: int) -> None:
        options, ip = message.options, message.server or address(side.ip)
        server = self._dhcp.entry(ip, lambda: DhcpServer(ip))
        if server is None:
            return
        server.relayed = server.relayed or any(message.relay.packed)
        server.mac = dissect.usable_mac(side.mac) or server.mac
        server.offers += message.kind == "OFFER"
        server.acks += message.kind == "ACK"
        server.naks += message.kind == "NAK"
        server.mask = next(iter(options.get("mask", ())), server.mask)
        server.gateways, server.dns = options.get("gateways", server.gateways), options.get("dns", server.dns)
        server.domain, server.lease = options.get("domain", server.domain), options.get("lease", server.lease)
        if lease is not None:
            self._lease_asked.pop(lease.mac, None)
            if message.kind == "ACK" and any(message.offered.packed):
                lease.ip, lease.server, lease.at = str(message.offered), ip, date(time)
                lease.prefix = int(IPv4Address(server.mask)).bit_count() if server.mask else 0

    # Switches

    def tree(self, told: dissect.Bpdu, time: int, vlans: tuple[int, ...]) -> None:
        vlan = ".".join(map(str, vlans))
        tree = self._trees.entry(vlan, lambda: SpanningTree(vlan))
        if tree is None:
            return
        tree.version = told.version
        if told.change:
            tree.changes += time - self._changed.get(vlan, time - 2 * _CHANGE) > _CHANGE
            self._changed[vlan] = time
        if told.root:
            tree.root, tree.priority = told.root, told.priority
            self.limits.add(tree.roots, told.root)
            self.limits.add(tree.bridges, told.bridge)

    def announcement(self, told: Neighbour, time: int) -> None:
        key = (told.protocol, told.chassis, told.port)
        known = self._neighbours.entry(key, lambda: told)
        if known is not None:
            told.count, told.seen_at = known.count + 1, date(time)
            self._neighbours[key] = told

    # Result

    def report(self, found: Analysis, last: int) -> None:
        found.arp, largest = self.arp, self.limits.largest
        self._silent(last)
        self.arp.announced = largest(N_("announcements"), self._announced.values(), lambda r: r.count)
        self.arp.claims = largest(N_("addresses used by several cards"), (
            self._claim(ip, cards) for ip, cards in self.uses.items() if len(cards) > 1),
            lambda c: 2 * c.together + c.answered)
        for mac, asked in self._lease_asked.items():
            # An answer sent to the client alone is only visible from its own port or from a mirror port.
            self._leases[mac].silent = (last - asked >= 3 * SECOND
                                        and bytes.fromhex(mac.replace(":", "")) in self._visible)
        found.leases = largest(N_("DHCP clients"), self._leases.values(), lambda x: x.requests)
        found.dhcp = list(self._dhcp.values())
        found.trees, found.neighbours = list(self._trees.values()), list(self._neighbours.values())

    def _claim(self, ip: bytes, cards: dict[bytes, Use]) -> Claim:
        uses = sorted(cards.values(), key=lambda u: u.first)
        crossed = any(b.first < a.last for a, b in pairwise(uses))
        return Claim(address(ip), [hardware(m) for m in cards], crossed or ip in self._together,
                     all(u.replies for u in uses))

    def _silent(self, last: int) -> None:
        silent = []
        for (ip, mac), (requests, asked) in self._asked.items():
            if ip in self.uses or last - asked < SECOND:
                continue
            if mac in self._visible:
                silent.append(Request(address(ip), hardware(mac), requests))
            else:
                self.arp.hidden += requests
        self.arp.silent = self.limits.largest(N_("addresses without answer"), silent, lambda r: r.count)

    def cards(self, found: Analysis) -> dict[bytes, list[bytes]]:
        """Cards of each address, and in the analysis the ones that carry the packets of others."""
        known = {ip: list(cards) for ip, cards in self.uses.items()}
        behind: dict[bytes, dict[bytes, bool]] = {mac: {} for mac in self._advertised}
        for (mac, ip), fresh in self._carried.items():
            behind.setdefault(mac, {})[ip] = fresh
        own: dict[bytes, set[bytes]] = {mac: set() for mac in behind}
        for ip, cards in known.items():
            for mac in cards:
                if mac in own:
                    own[mac].add(ip)
        for mac, seen in behind.items():
            mine = own[mac]
            foreign = [ip for ip, fresh in seen.items() if ip not in mine and not (fresh and local(ip))]
            sizes = [len(ip) for ip in foreign]
            if mac in self._advertised or any(not local(ip) for ip in foreign) or sizes.count(4) > 1 \
                    or sizes.count(16) > 1:
                found.routers.append(Router(hardware(mac), sorted(map(address, mine)), len(foreign),
                                            mac in self._advertised, sorted(self._advertised.get(mac, ()))))
                continue
            # Some firewalls leave the lifetime as it is, so it only convinces for the single address of a card.
            alone = [ip for ip in {*seen, *mine} if len(ip) == 4]
            if len(alone) == 1 and seen.get(alone[0]) and local(alone[0]) and parse_mac(mac):
                known.setdefault(alone[0], [mac])
        return known
