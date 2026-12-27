"""The maps of a report, and the inventory that accompanies its JSON format."""
from __future__ import annotations

import re
from collections.abc import Iterator
from ipaddress import ip_interface
from types import SimpleNamespace
from typing import Any
from xml.sax.saxutils import escape

from ruxnetmap import config
from ruxnetmap.brand import LIGHT
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.history import document
from ruxnetmap.reporting.collect import Records
from ruxnetmap.topology import export, layout
from ruxnetmap.topology.graph import Graph, Layer, segment_id

CROWD = 100             # devices on one drawing. With more, their names cannot be read on a sheet


def render(found: Records, fmt: str) -> bytes:
    """The whole map in one file."""
    place, about = _place(found, found.graph), _cartouche(found, found.graph)
    if fmt == "svg":
        return export.svg(found.graph, place, LIGHT, about).encode()
    # A graph has no title block: the standard gives this element to say what the file is.
    words = ", ".join(filter(None, (about.title, about.observed, f"{config.APP} {config.VERSION}")))
    return re.sub(r"(<graphml[^>]*>)", lambda m: f"{m[0]}\n<desc>{escape(words)}</desc>",
                  export.graphml(found.graph, place), count=1).encode()


def networks(found: Records) -> Iterator[tuple[str, str]]:
    """Networks and their devices, with a description. A large site takes several drawings."""
    graph = found.graph.only({Layer.MEMBERSHIP, Layer.GATEWAY, Layer.ROUTE})
    place = _place(found, graph)
    inside: dict[str, set[str]] = {frame: set() for frame in place.frames}
    for device, frame in place.inside.items():
        inside[frame].add(device)
    for edge in graph.edges:
        if edge.layer is Layer.MEMBERSHIP:
            inside[edge.b].add(edge.a)          # A router is drawn in each of its networks.
    sheets: list[set[str]] = []
    room = 0
    for frame, devices in inside.items():
        if not sheets or len(devices) > room:
            sheets.append(set())
            room = CROWD
        sheets[-1] |= {frame, *devices}
        room -= len(devices)
    for shown in sheets:
        part = _only(graph, shown)
        count = sum(node.kind == "device" for node in part.nodes.values())
        yield export.svg(part, _place(found, part), LIGHT, _cartouche(found, part)), _(
            "Map of {devices} on {networks}.", devices=plural(count, "{count} device", "{count} devices"),
            networks=plural(len(part.segments()), "{count} network", "{count} networks"))


def cables(found: Records) -> str:
    """Cables and radio links that a device published, or that the operator declared."""
    graph = found.graph.only({Layer.PHYSICAL, Layer.DECLARED})
    graph = _only(graph, {end for edge in graph.edges for end in (edge.a, edge.b)})
    return export.svg(graph, layout.physical(graph, found.placed.get("physical")), LIGHT, _cartouche(found, graph))


def _only(graph: Graph, shown: set[str]) -> Graph:
    return Graph({key: node for key, node in graph.nodes.items() if key in shown},
                 [edge for edge in graph.edges if edge.a in shown and edge.b in shown])


def _place(found: Records, graph: Graph) -> layout.Layout:
    """The arrangement of the operator when there is one. The network of this computer comes first."""
    home = ""
    for run in found.runs:
        try:
            home = segment_id(ip_interface(run.vantage).network)
            break
        except ValueError:
            continue      # An import has no point of view.
    return layout.logical(graph, found.placed.get("logical"), home=home)


def _cartouche(found: Records, graph: Graph) -> export.Cartouche:
    run = next((r for r in found.runs if r.vantage), None)
    seen = max(found.seen, default="")
    shown = [n.title for n in graph.segments()] or [str(e.network) for e in found.scope.entries if not e.excluded]
    return export.Cartouche(found.subject, run.vantage if run else "",
                            _("{date} UTC", date=seen[:16].replace("T", " ")) if seen else "", ", ".join(shown))


def inventory(found: Records) -> dict[str, Any]:
    """The same document as an export of the workspace, so that two reports can be compared."""
    def answer(value: Any) -> Any:
        return lambda *_args, **_options: value

    view: Any = SimpleNamespace(
        id=found.id, name=found.subject, description=found.description, scope=answer(found.scope),
        runs=SimpleNamespace(recent=answer(found.runs[:1])),
        inventory=SimpleNamespace(devices=answer(found.devices), manual_links=answer(found.links)),
        findings=SimpleNamespace(select=answer([f for f in found.findings if f.status.open])))
    return document.build(view)
