"""Exports of the inventory: tables for a spreadsheet, the inventory document, the map, a list of targets.

Titles and codes stay in English in every language, so that a file can be read by a program. A value that was
concluded, and not observed directly, is always next to its level of confidence.
"""
from __future__ import annotations

import csv
import io
import json
import re
import unicodedata
from collections.abc import Callable, Iterable, Sequence
from dataclasses import replace
from functools import cached_property
from ipaddress import ip_address, ip_interface
from typing import IO, TYPE_CHECKING, Any

from ruxnetmap.audit.rules import evidence, message
from ruxnetmap.brand import LIGHT
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import CRITICALITIES, Address, Device, Service, sort_ip
from ruxnetmap.core.model import PortState
from ruxnetmap.core.query import parse
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import spreadsheet_safe, utc_now
from ruxnetmap.history import document
from ruxnetmap.topology import export as drawing
from ruxnetmap.topology.graph import Builder, Edge, Graph, Layer, segment_id
from ruxnetmap.topology.layout import Layout, logical

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace


def slug(name: str) -> str:
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    return re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:48].strip("-") or "device"


# Removed devices are only exported when the search asks for their state. "-status:removed" does not.
_REMOVED = re.compile(r"(?<!\S)(?:status|state|presence):\S*(?:removed|decommissioned)", re.I)


class Selection:
    """What an export is about: the whole inventory, or the devices found by a search."""

    def __init__(self, ws: Workspace, query: str = "", cancel: Cancel | None = None):
        self.ws, self.query, self.cancel = ws, parse(query), cancel or Cancel()
        self.removed = _REMOVED.search(query) is not None
        self.devices = self.query.devices(ws.inventory.devices(everything=self.removed))
        self.ids = {d.id for d in self.devices}

    @cached_property
    def whole(self) -> Graph:
        """The map of the workspace. A removed device that is asked for has its place in it."""
        builder = Builder(self.ws)
        builder.devices += [d for d in self.devices if d.presence.manual]
        return builder.build()

    @cached_property
    def relations(self) -> list[Edge]:
        """What is known between these devices and all the others, for a reader.

        The map draws a port with several devices as a point of its own. A text names the switch and its port.
        """
        ports = {e.b: e for e in self.whole.edges if self.whole.nodes[e.b].kind == "junction"}
        read = (replace(e, a=port.a, a_port=port.a_port) if (port := ports.get(e.a)) else e
                for e in self.whole.edges if e.b not in ports)
        return [e for e in read if not self.query or self.ids & {e.a, e.b}]

    @cached_property
    def graph(self) -> Graph:
        """The map of these devices, with the segments and the relations they belong to."""
        whole = self.whole
        if not self.query:
            return whole
        hidden = {key for key, node in whole.nodes.items() if node.kind == "device" and key not in self.ids}
        edges = [e for e in whole.edges if not hidden & {e.a, e.b} and self.ids & {e.a, e.b}]
        used = self.ids | {end for e in edges for end in (e.a, e.b)}
        return Graph({key: node for key, node in whole.nodes.items() if key in used}, edges, whole.notes)

    @cached_property
    def last_scan(self) -> Any:
        """The last run that observed the network from this computer or another."""
        return next((r for r in self.ws.runs.recent(500, finished=True) if r.vantage), None)


def shown(device: Device, name: str) -> str:
    """A value for a reader. The codes of the program become words of their language."""
    text = device.get(name)
    if name == "type" and text:
        return _(device.type.label)
    return _(CRITICALITIES.get(text, text)) if name == "criticality" else text


# Tables

def _table(out: IO[bytes], titles: Sequence[str], rows: Iterable[Sequence[Any]]) -> None:
    """Semicolons, UTF-8 with its mark, and no cell that a spreadsheet would run as a formula."""
    text = io.TextIOWrapper(out, "utf-8-sig", newline="")
    writer = csv.writer(text, delimiter=";")
    writer.writerow(titles)
    writer.writerows([spreadsheet_safe(cell) for cell in row] for row in rows)
    text.detach()


def opened(device: Device) -> list[Service]:
    """Open ports, with those that gave no answer over UDP and can be open."""
    return [s for s in device.services if s.state in (PortState.OPEN, PortState.OPEN_FILTERED)]


def _value(name: str) -> Callable[[Device], str]:
    return lambda d: d.get(name)


def _confidence(name: str) -> Callable[[Device], str]:
    def level(d: Device) -> str:
        found = d.values.get(name) if name != "name" else d.values.get("alias") or d.values.get("hostname")
        return str(found.level) if found else ""
    return level


def _placed(d: Device) -> list[Address]:
    """Addresses in use, in the order in which they are shown."""
    return sorted((a for a in d.current if a.ip), key=lambda a: sort_ip(a.ip))


def _cards(d: Device) -> str:
    """The card behind each address, in the same order, so that the pairs can be read back."""
    cards = [a.mac or "-" for a in _placed(d)]
    return ", ".join(cards if set(cards) - {"-"} else d.macs)


DEVICE: dict[str, Callable[[Device], Any]] = {
    "name": lambda d: d.name, "addresses": lambda d: ", ".join(a.ip for a in _placed(d)),
    "hardware_addresses": _cards, "network_card": _value("nic_vendor"),
    **{name: _value(name) for name in ("vendor", "model", "type", "os", "serial", "asset", "firmware", "location",
                                       "owner", "contact", "criticality", "vlan", "notes")},
    "tags": lambda d: ", ".join(d.tags), "presence": lambda d: str(d.presence),
    "first_seen": lambda d: d.first_seen,
    "last_seen": lambda d: d.answered_at,
    "latency_ms": lambda d: d.latency_ms,
    "open_ports": lambda d: ", ".join(f"{s.key} {s.name}".strip() for s in opened(d)),
    "findings": lambda d: sum(d.findings.values()), "risk": lambda d: d.risk,
    **{f"{name}_confidence": _confidence(name) for name in ("name", "vendor", "model", "type", "os")},
    "device_id": lambda d: d.id}

SERVICE: dict[str, Callable[[Device, Service], Any]] = {
    "device": lambda d, s: d.title, "addresses": lambda d, s: ", ".join(s.addresses) or d.ip,
    "protocol": lambda d, s: s.proto, "port": lambda d, s: s.port, "state": lambda d, s: str(s.state),
    "service": lambda d, s: s.name, "product": lambda d, s: s.product, "version": lambda d, s: s.version,
    "details": lambda d, s: s.extra, "encrypted": lambda d, s: "yes" if s.encrypted else "",
    "certificate_name": lambda d, s: _certificate(s).get("common_name"),
    "certificate_expires": lambda d, s: _certificate(s).get("not_after"),
    "score": lambda d, s: s.score, "source": lambda d, s: s.source, "method": lambda d, s: s.method,
    "first_seen": lambda d, s: s.first_seen, "last_seen": lambda d, s: s.last_seen,
    "device_id": lambda d, s: d.id}


def _certificate(service: Service) -> dict[str, Any]:
    return (service.tls or {}).get("certificate") or {}


def devices(chosen: Selection, out: IO[bytes]) -> None:
    _table(out, list(DEVICE), ([value(d) for value in DEVICE.values()] for d in chosen.devices))


def services(chosen: Selection, out: IO[bytes]) -> None:
    _table(out, list(SERVICE), ([value(d, s) for value in SERVICE.values()] for d in chosen.devices
                                for s in opened(d) if chosen.query.service(d, s)))


def findings(chosen: Selection, out: IO[bytes]) -> None:
    known = {d.id: d for d in chosen.devices}
    rows = []
    for f in chosen.ws.findings.select():
        if f.device_id not in known and (chosen.query or f.device_id is not None):
            continue
        d = known.get(f.device_id or "")
        rows.append([str(f.severity), str(f.status), message(f), d.title if d else "", d.ip if d else "", f.service,
                     f.kind, f.score, " ".join(evidence(f)), message(f, "fix"), f.note, f.first_seen, f.last_seen,
                     f.rule, f.device_id])
    _table(out, ("severity", "status", "finding", "device", "address", "service", "kind", "score", "evidence",
                 "recommendation", "note", "first_seen", "last_seen", "rule", "device_id"), rows)


def links(chosen: Selection, out: IO[bytes]) -> None:
    nodes = chosen.whole.nodes
    _table(out, ("from", "from_port", "to", "to_port", "kind", "certainty", "evidence", "observed"),
           ([nodes[e.a].title, e.a_port, nodes[e.b].title, e.b_port, str(e.layer), str(e.certainty),
             " ".join(map(str, e.evidence)), e.seen_at]
            for e in chosen.relations if e.layer is not Layer.MEMBERSHIP))


# Inventory document

def inventory(chosen: Selection, out: IO[bytes]) -> None:
    data = document.build(chosen.ws, removed=chosen.removed)
    places = {(d.id, s.key): list(s.addresses) for d in chosen.devices for s in d.services}
    for device in data["devices"]:
        for service in device["services"]:
            service["addresses"] = places.get((device["id"], f"{service['protocol']}/{service['port']}"), [])
    if chosen.query:
        data["devices"] = [d for d in data["devices"] if d["id"] in chosen.ids]
        data["findings"] = [f for f in data["findings"] if f["device"] in chosen.ids]
        data["links"] = [x for x in data["links"] if {x["a"], x["b"]} <= chosen.ids]
        data["search"] = chosen.query.text       # The devices that are missing did not disappear.
    text = io.TextIOWrapper(out, "utf-8", newline="\n")
    json.dump(data, text, ensure_ascii=False, indent=2)
    text.write("\n")
    text.detach()


# Map

def _layout(chosen: Selection, graph: Graph) -> Layout:
    """The arrangement kept by the operator, completed for the other devices."""
    scan = chosen.last_scan
    kept = {key: point for key, point in chosen.ws.inventory.positions("logical").items() if key in graph.nodes}
    home = ""
    if scan is not None:
        try:
            home = segment_id(ip_interface(scan.vantage).network)
        except ValueError:
            pass       # An imported run can describe its computer in another way.
    return logical(graph, kept, home=home)


def svg(chosen: Selection, out: IO[bytes]) -> None:
    """The view by segment, without the cables: a line from port to port would cross the devices between them."""
    scan, graph = chosen.last_scan, chosen.graph.only(set(Layer) - {Layer.PHYSICAL})
    vantage, date = (scan.vantage, f"{scan.started_at[:16].replace('T', ' ')} UTC") if scan else ("", "")
    networks = ", ".join(str(e.network) for e in chosen.ws.scope().entries if not e.excluded)
    if chosen.query:
        networks = _("Search {query} in {networks}", query=chosen.query.text, networks=networks)
    about = drawing.Cartouche(chosen.ws.name, vantage, date, networks)
    out.write(drawing.svg(graph, _layout(chosen, graph), LIGHT, about).encode())


def graphml(chosen: Selection, out: IO[bytes]) -> None:
    out.write(drawing.graphml(chosen.graph, _layout(chosen, chosen.graph)).encode())


def dot(chosen: Selection, out: IO[bytes]) -> None:
    out.write(drawing.dot(chosen.graph).encode())


# Targets

def targets(chosen: Selection, out: IO[bytes]) -> None:
    """A list made to be scanned never contains an address outside the perimeter, or excluded from it."""
    scope = chosen.ws.scope()
    known = sorted({ip_address(ip) for d in chosen.devices for ip in d.ips}, key=lambda ip: (ip.version, int(ip)))
    inside = [ip for ip in known if scope.permits(ip)]
    count = plural(len(inside), "{count} address", "{count} addresses")
    lines = [f"# {' '.join(chosen.ws.name.split())}, {count}, {utc_now()}"]
    if left := len(known) - len(inside):
        lines.append("# " + _("Left out because they are outside the perimeter or excluded from it: {count}",
                              count=left))
    for version, title in ((4, "IPv4"), (6, _("IPv6, with the option -6"))):
        if chosen_ips := [str(ip) for ip in inside if ip.version == version]:
            lines += [f"# {title}", *chosen_ips]
    out.write(("\n".join(lines) + "\n").encode())
