"""The network as a graph, where every relation says how it is known.

Nothing here guesses a cable. A device without evidence of its position is attached to its
segment and to nothing else, and the physical view lists it as unplaced.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_interface, ip_network
from itertools import pairwise
from typing import TYPE_CHECKING

from ruxnetmap.core.evidence import imported
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device, DeviceType, Presence
from ruxnetmap.core.model import IP, LinkFact
from ruxnetmap.storage.database import unpack

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

Net = IPv4Network | IPv6Network
WRITTEN = 4                       # networks named in the evidence of one route. The others are counted


class Layer(StrEnum):
    PHYSICAL = "physical"         # a cable or a radio link between two devices
    MEMBERSHIP = "membership"     # an address inside a segment
    GATEWAY = "gateway"           # the way out configured on a computer, or the default route of an equipment
    ROUTE = "route"               # a path seen by a traceroute or read from a router
    DECLARED = "declared"         # drawn by the operator

    @property
    def label(self) -> str:
        return {"physical": N_("Physical link"), "membership": N_("Segment member"), "gateway": N_("Gateway"),
                "route": N_("Observed route"), "declared": N_("Declared link")}[self.value]


class Certainty(StrEnum):
    CONFIRMED = "confirmed"       # announced or measured directly
    INFERRED = "inferred"         # deduced from an indirect observation
    DECLARED = "declared"         # stated by the operator, not verified

    @property
    def label(self) -> str:
        return {"confirmed": N_("Confirmed"), "inferred": N_("Inferred"),
                "declared": N_("Declared by the operator")}[self.value]


@dataclass(slots=True)
class Node:
    id: str
    kind: str                     # device, segment, endpoint, junction
    title: str
    subtitle: str = ""
    type: DeviceType = DeviceType.UNKNOWN
    presence: Presence = Presence.OBSERVED
    device: Device | None = None
    network: Net | None = None
    assumed: bool = False         # the limits of this segment are a convention, not an observation
    note: Message | None = None

    @property
    def device_id(self) -> str | None:
        return self.device.id if self.device else None


@dataclass(slots=True)
class Edge:
    a: str
    b: str
    layer: Layer
    certainty: Certainty
    a_port: str = ""
    b_port: str = ""
    evidence: list[Message] = field(default_factory=list)
    seen_at: str = ""
    link_id: int | None = None    # only for the ones drawn by the operator

    @property
    def key(self) -> tuple[str, str, str]:
        return (*sorted((self.a, self.b)), self.layer)      # type: ignore[return-value]


@dataclass(slots=True)
class Graph:
    nodes: dict[str, Node] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    notes: list[Message] = field(default_factory=list)

    def around(self, node_id: str) -> list[Edge]:
        return [e for e in self.edges if node_id in (e.a, e.b)]

    def segments(self) -> list[Node]:
        return [n for n in self.nodes.values() if n.kind == "segment"]

    def only(self, layers: set[Layer]) -> Graph:
        """The same nodes with fewer relations. Hiding a relation never hides a device."""
        kept = [e for e in self.edges if e.layer in layers]
        used = {x for e in kept for x in (e.a, e.b)}
        return Graph({k: n for k, n in self.nodes.items() if n.kind in ("device", "segment") or k in used},
                     kept, self.notes)


def segment_id(network: Net) -> str:
    return f"net:{network}"


class Builder:
    def __init__(self, ws: Workspace, *, include_absent: bool = True):
        self.ws = ws
        self.graph = Graph()
        self.devices = [d for d in ws.inventory.devices() if include_absent or d.presence is Presence.OBSERVED]
        self._by_ip: dict[str, str] = {}
        self._by_mac: dict[str, str] = {}
        self._by_name: dict[str, str | None] = {}
        for device in self.devices:
            for address in device.current:
                self._by_ip.setdefault(address.ip, device.id)
                if address.mac:
                    self._by_mac.setdefault(address.mac, device.id)
            for name in {device.get("hostname").rstrip(".").lower(), device.get("alias").lower()} - {""}:
                for form in {name, name.partition(".")[0]}:
                    # A name shared by two devices designates none of them.
                    self._by_name[form] = None if form in self._by_name else device.id
        self._prefixes = self._known_prefixes()

    def build(self) -> Graph:
        for device in self.devices:
            self.graph.nodes[device.id] = Node(device.id, "device", device.title, device.ip, device.type,
                                               device.presence, device)
        self._segments()
        self._links()
        self._routes()
        self._declared()
        self._merge()
        return self.graph

    # Segments

    def _known_prefixes(self) -> dict[Net, bool]:
        """Prefix lengths read on an interface or declared, with True for the first ones."""
        found: dict[Net, bool] = {}
        for entry in self.ws.scope().entries:
            if not entry.excluded and entry.network.prefixlen >= (22 if entry.network.version == 4 else 64):
                found[entry.network] = False
        for r in self.ws.db.rows("SELECT DISTINCT vantage FROM runs WHERE vantage <> ''"):
            try:
                found[ip_interface(r[0]).network] = True
            except ValueError:
                continue
        for device in self.devices:
            for evidence in (device.values["interface.address"].evidence
                             if "interface.address" in device.values else ()):
                try:
                    network = ip_interface(evidence["value"]).network
                except ValueError:
                    continue
                if network.prefixlen < network.max_prefixlen:
                    found[network] = True
        return found

    def _segment(self, ip: IP) -> Node:
        matches = [n for n in self._prefixes if ip.version == n.version and ip in n]
        network = max(matches, key=lambda n: (self._prefixes[n], n.prefixlen), default=None)
        assumed = network is None
        if network is None:
            if ip.is_link_local and ip.version == 6:
                network = ip_network("fe80::/64")
            else:
                network = ip_network(f"{ip}/{24 if ip.version == 4 else 64}", strict=False)
        key = segment_id(network)
        if key not in self.graph.nodes:
            entry = next((e for e in self.ws.scope().entries if e.network == network and not e.excluded), None)
            node = Node(key, "segment", str(network), network=network, assumed=assumed)
            details = [entry.label if entry else "", f"VLAN {entry.vlan}" if entry and entry.vlan else ""]
            node.subtitle = ", ".join(d for d in details if d)
            if assumed:
                node.note = Message.of("The real size of this subnet is unknown. {network} is a convention.",
                                       network=network)
            self.graph.nodes[key] = node
        return self.graph.nodes[key]

    def _segments(self) -> None:
        for device in self.devices:
            for address in device.current:
                if not address.ip:
                    continue
                ip = ip_address(address.ip)
                if ip.is_link_local and any(a.ip and ":" not in a.ip for a in device.current):
                    continue   # Every IPv6 interface has one. It adds nothing next to an IPv4 address.
                segment = self._segment(ip)
                if device.presence is Presence.UNVERIFIED:
                    certainty = Certainty.INFERRED
                    why = Message.of("{ip} is known from a file or a cache. Nothing answered yet.", ip=ip)
                elif address.mac:
                    certainty = Certainty.CONFIRMED
                    why = Message.of("{ip} answers on this link with the address {mac}.", ip=ip, mac=address.mac)
                elif "this-computer" in device.get("role"):
                    certainty, why = Certainty.CONFIRMED, Message.of("{ip} is an address of this computer.", ip=ip)
                elif device.get("gateway.address") and any(a.mac for a in device.current):
                    certainty = Certainty.CONFIRMED
                    why = Message.of("{ip} is answered by the gateway itself, at the first hop.", ip=ip)
                else:
                    certainty = Certainty.INFERRED
                    why = Message.of("{ip} belongs to this subnet. The link itself was not observed.", ip=ip)
                self._add(Edge(device.id, segment.id, Layer.MEMBERSHIP, certainty, address.ip, "", [why],
                               address.last_seen))

    # Links published by the devices

    def _links(self) -> None:
        latest: dict[tuple[str, str, str, bool], tuple[str, int]] = {}
        rows = self.ws.runs.links()
        for run_id, link in rows:
            # A reading replaces the previous reading of the same table on the same device. A file does not replace
            # what was observed here: its date is the one of its last copy.
            for filed in {True, imported(link.method)}:
                group = (link.local, link.kind, link.source, filed)
                latest[group] = max(latest.get(group, ("", 0)), (link.seen_at, run_id))
        ports: dict[tuple[str, str, bool], list[LinkFact]] = defaultdict(list)
        uplinks: set[tuple[str, str]] = set()
        for run_id, link in rows:
            filed = imported(link.method)
            if latest[link.local, link.kind, link.source, filed][1] != run_id:
                continue
            if link.kind == "forwarding":
                ports[link.local, link.local_port, filed].append(link)
            elif link.kind == "gateway":
                self._gateway(link)
            elif link.kind == "route":
                self._next_hop(link)
            elif link.kind == "physical":
                a, b = self._endpoint(link.local, link), self._endpoint(link.remote, link)
                if a != b:
                    uplinks.add((link.local, link.local_port))
                    self._said(link, Edge(a, b, Layer.PHYSICAL, Certainty.CONFIRMED, link.local_port,
                                          link.remote_port, [
                        Message.of("Announced by {source}.", source=link.source.upper())], link.seen_at))
        for (switch, port, _filed), learned in ports.items():
            if (switch, port) not in uplinks:
                self._behind(switch, port, learned)

    def _said(self, link: LinkFact, edge: Edge) -> None:
        """A relation published by a device. Read in a file, it is only likely: nobody verified this file."""
        if imported(link.method):
            edge.certainty = Certainty.INFERRED
            edge.evidence = [Message.of("{relation} Read in an imported file, not observed here.", relation=why)
                             for why in edge.evidence]
        self._add(edge)

    def _behind(self, switch: str, port: str, learned: list[LinkFact]) -> None:
        """Devices whose frames enter a switch by one port."""
        a = self._endpoint(switch, learned[0])
        devices = sorted({d for x in learned if (d := self._by_mac.get(x.remote.removeprefix("mac:"))) and d != a})
        if not devices:
            return
        others = len({x.remote for x in learned}) - len(devices)
        seen = max(x.seen_at for x in learned)
        if len(devices) == 1 and not others:
            why = Message.of("Only device seen by the switch behind port {port}. An unmanaged switch can exist "
                             "between them.", port=port)
            self._said(learned[0], Edge(a, devices[0], Layer.PHYSICAL, Certainty.INFERRED, port, "", [why], seen))
            return
        key = f"port:{a}:{port}"
        self.graph.nodes[key] = Node(key, "junction", port, note=Message.of(
            "{count} addresses are seen behind port {port}: another switch, an access point or a hypervisor.",
            count=len({x.remote for x in learned}), port=port))
        self._said(learned[0], Edge(a, key, Layer.PHYSICAL, Certainty.CONFIRMED, port, "", [
            Message.of("Port of the switch.")], seen))
        for device in devices:
            why = Message.of("Seen by the switch behind port {port}, with others. The path between them is "
                             "unknown.", port=port)
            self._said(learned[0], Edge(key, device, Layer.PHYSICAL, Certainty.INFERRED, "", "", [why], seen))

    def _gateway(self, link: LinkFact) -> None:
        a, b = self._known(link.local), self._known(link.remote)
        if a and b and a != b:
            self._add(Edge(a, b, Layer.GATEWAY, Certainty.CONFIRMED, "", "", [
                Message.of("Default gateway configured on this computer.")], link.seen_at))

    def _next_hop(self, link: LinkFact) -> None:
        """The router to which a device sends other networks. A device that only has a default route is not one."""
        detail = link.detail or {}
        networks = detail.get("networks", [])
        a, b = self._endpoint(link.local, link), self._hop(link.remote.removeprefix("ip:"))
        if a == b or not networks:
            return
        if all(network.endswith("/0") for network in networks):
            layer, why = Layer.GATEWAY, Message.of("Default route in the routing table of the device.")
        else:
            others = max(detail.get("count", 0), len(networks)) - WRITTEN
            layer, why = Layer.ROUTE, Message.of(
                "Its routing table sends {networks} this way.",
                networks=", ".join(networks[:WRITTEN]) + (f" (+{others})" if others > 0 else ""))
        self._said(link, Edge(a, b, layer, Certainty.CONFIRMED, "", "", [why], link.seen_at))

    def _known(self, reference: str) -> str | None:
        kind, _, value = reference.partition(":")
        if kind == "ip":
            return self._by_ip.get(value)
        if kind == "mac":
            return self._by_mac.get(value)
        if kind == "id":
            return value if value in self.graph.nodes else None
        name = value.rstrip(".").lower()
        return self._by_name.get(name) or self._by_name.get(name.partition(".")[0])

    def _endpoint(self, reference: str, link: LinkFact) -> str:
        """The device behind a reference, or a node that says what was announced."""
        if known := self._known(reference):
            return known
        detail = link.detail or {}
        for other in detail.get("also", ()) if reference == link.remote else ():
            if known := self._known(other):
                return known
        key = f"end:{reference}"
        if key not in self.graph.nodes:
            title = detail.get("name") or reference.partition(":")[2]
            note = Message.of("Announced by a neighbour and absent from the inventory. It can be outside the "
                              "scope.")
            self.graph.nodes[key] = Node(key, "endpoint", str(title), str(detail.get("platform", "")), note=note)
        return key

    # Routes

    def _routes(self) -> None:
        rows = self.ws.db.rows("SELECT ip, hops, seen_at FROM observations WHERE hops IS NOT NULL "
                               "AND ip IS NOT NULL ORDER BY seen_at")
        latest = {r["ip"]: (unpack(r["hops"]), r["seen_at"]) for r in rows}
        for target, (hops, seen) in latest.items():
            answered = [(ttl, ip) for ttl, ip, *_ in hops if ip]
            if not answered or answered[-1][1] != target:
                continue   # The destination was never reached: the end of the path is unknown.
            path = [(ttl, self._hop(ip)) for ttl, ip in answered[:-1]]
            for (ttl, here), (after, there) in pairwise(path):
                if here != there:
                    self._route(here, there, after - ttl - 1, seen)
            segment = self._segment(ip_address(target))
            if path and path[-1][1] != self._by_ip.get(target):
                self._route(path[-1][1], segment.id, answered[-1][0] - path[-1][0] - 1, seen)

    def _hop(self, ip: str) -> str:
        if known := self._by_ip.get(ip):
            return known
        key = f"end:ip:{ip}"
        if key not in self.graph.nodes:
            self.graph.nodes[key] = Node(key, "endpoint", ip, type=DeviceType.ROUTER, note=Message.of(
                "Router seen on a path or in a routing table. It is outside the inventory and was not tested."))
        return key

    def _route(self, a: str, b: str, silent: int, seen: str) -> None:
        why = [Message.of("Path observed by limiting the lifetime of packets.")]
        if silent:
            why.append(Message.of("{count} routers between them did not answer.", count=silent))
        self._add(Edge(a, b, Layer.ROUTE, Certainty.INFERRED if silent else Certainty.CONFIRMED, "", "", why, seen))

    # Links of the operator

    def _declared(self) -> None:
        for link in self.ws.inventory.manual_links():
            if link.a not in self.graph.nodes or link.b not in self.graph.nodes:
                continue
            why = Message.of("Declared by the operator: {note}", note=link.note) if link.note else \
                Message.of("Declared by the operator.")
            self._add(Edge(link.a, link.b, Layer.DECLARED, Certainty.DECLARED, link.a_port, link.b_port, [why],
                           link.at, link.id))

    # Assembly

    def _add(self, edge: Edge) -> None:
        self.graph.edges.append(edge)

    def _merge(self) -> None:
        """One edge per pair and layer, with the best certainty and all the evidence."""
        order = {Certainty.CONFIRMED: 2, Certainty.DECLARED: 1, Certainty.INFERRED: 0}
        found: dict[tuple, Edge] = {}
        cables: dict[tuple[str, ...], list[Edge]] = defaultdict(list)
        kept: list[Edge] = []
        inside = {tuple(sorted((e.a, e.b))): e for e in self.graph.edges if e.layer is Layer.MEMBERSHIP}
        for edge in self.graph.edges:
            known: Edge | None = None
            if edge.layer is Layer.ROUTE and (member := inside.get(tuple(sorted((edge.a, edge.b))))):
                # The router has an address there. The path only confirms what the drawing shows.
                member.evidence += [e for e in edge.evidence if e not in member.evidence]
                continue
            if edge.layer is Layer.PHYSICAL:
                pair = tuple(sorted((edge.a, edge.b)))
                known = next((k for k in cables[pair] if _same_cable(k, edge)), None)
                if known is None:
                    cables[pair].append(edge)
            elif edge.layer is not Layer.DECLARED:
                known = found.setdefault(edge.key, edge)
                known = None if known is edge else known
            if known is None:
                kept.append(edge)
                continue
            if edge.layer is Layer.PHYSICAL:
                ports = {edge.a: edge.a_port, edge.b: edge.b_port}
                known.a_port, known.b_port = known.a_port or ports[known.a], known.b_port or ports[known.b]
            elif edge.a_port and edge.a_port not in known.a_port.split(", "):
                known.a_port += f", {edge.a_port}"
            if order[edge.certainty] > order[known.certainty]:
                known.certainty, known.evidence = edge.certainty, edge.evidence + known.evidence
            else:
                known.evidence += [e for e in edge.evidence if e not in known.evidence]
            known.seen_at = max(known.seen_at, edge.seen_at)
        self.graph.edges = kept


def _same_cable(known: Edge, other: Edge) -> bool:
    """Two readings of one cable agree on the ports they name. Different ports are different cables."""
    mine = {known.a: known.a_port, known.b: known.b_port}
    ours = {other.a: other.a_port, other.b: other.b_port}
    return all(not mine[n] or not ours[n] or mine[n].lower() == ours[n].lower() for n in mine)


def build(ws: Workspace, *, include_absent: bool = True) -> Graph:
    return Builder(ws, include_absent=include_absent).build()


def unplaced(graph: Graph) -> list[Node]:
    """Devices whose physical position is unknown."""
    placed = {x for e in graph.edges if e.layer is Layer.PHYSICAL
              or (e.layer is Layer.DECLARED) for x in (e.a, e.b)}
    return [n for n in graph.nodes.values() if n.kind == "device" and n.id not in placed]
