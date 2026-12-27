"""The map in words or as a drawing, and the cables that the operator declares."""
from __future__ import annotations

from argparse import Namespace
from pathlib import Path
from typing import Any

from ruxnetmap.brand import THEMES
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, CommandError, Handler, destination
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.devices import find
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import sort_ip
from ruxnetmap.core.text import atomic_output
from ruxnetmap.topology import export, layout
from ruxnetmap.topology.graph import Certainty, Edge, Graph, Layer, build, unplaced

FORMATS = {".svg": "svg", ".graphml": "graphml", ".dot": "dot", ".gv": "dot"}
VIEWS = ("logical", "physical")


def show(parser: Parser) -> Handler:
    parser.option("--output", metavar="FILE", help=_("write a drawing: .svg, .graphml or .dot"))
    parser.option("--force", action="store_true", help=_("replace the file if it exists"))
    parser.option("--view", metavar="NAME", type=one_of(VIEWS), default="logical",
                  help=_("drawing by segment (logical) or by cable (physical)"))
    parser.option("--theme", metavar="NAME", type=one_of(THEMES), default="light", help=_("light or dark drawing"))
    parser.option("--present", action="store_true", help=_("only the devices observed during the last scan"))
    parser.about(_("Shows the segments and their devices, the cables, the routes and the gateways. Each relation "
                   "says how it is known: confirmed, inferred or declared. A cable is never guessed."),
                 "", "--output map.svg", "--view physical --theme dark --output cables.svg")
    return _show


def _show(app: App, options: Namespace) -> Answer:
    graph = build(app.ws, include_absent=not options.present)
    data = _data(graph)
    if options.output:
        path = destination(options.output, force=options.force)
        with atomic_output(path) as file:
            file.write(_drawing(app, graph, path, options))
        app.console.out.line(str(path))
        return Answer(data | {"file": str(path)})
    if not graph.nodes:
        app.console.tell(_("The map is empty. To fill it: {command}", command=f"{PROGRAM} discover"))
        return Answer(data)
    _segments(app, graph)
    _links(app, graph, Layer.PHYSICAL, _("Cables"))
    _links(app, graph, Layer.DECLARED, _("Links declared by the operator"))
    _links(app, graph, Layer.GATEWAY, _("Gateways"))
    _links(app, graph, Layer.ROUTE, _("Routes observed"))
    lost = unplaced(graph)
    app.console.out.line()
    app.console.out.line(plural(len(lost), "The cable of {count} device is unknown.",
                                "The cables of {count} devices are unknown.") if lost else
                         _("The cable of every device is known."))
    if lost:
        app.console.tell(_("Only a managed switch, an LLDP announcement or your own declaration tells a cable."))
        app.console.tell(_("To declare one: {command}", command=f"{PROGRAM} topology link DEVICE OTHER"))
    for note in graph.notes:
        app.console.notice(note)
    return Answer(data)


def _drawing(app: App, graph: Graph, path: Path, options: Namespace) -> str:
    kind = FORMATS.get(path.suffix.lower())
    if kind is None:
        raise CommandError("The format of the drawing comes from the name of the file: {names}.",
                           names=", ".join(FORMATS))
    if kind == "dot":
        return export.dot(graph)
    saved = app.ws.inventory.positions(options.view)
    if options.view == "physical":
        graph = graph.only({Layer.PHYSICAL, Layer.DECLARED})
        place = layout.physical(graph, saved)
    else:
        place = layout.logical(graph, saved, home=_home(app, graph))
    if kind == "graphml":
        return export.graphml(graph, place)
    last = next(iter(app.ws.runs.recent(1, finished=True)), None)
    name = _("{name}, invented data", name=app.ws.name) if app.ws.synthetic else app.ws.name
    about = export.Cartouche(name, last.vantage if last else "", words.when(last.started_at if last else ""),
                             ", ".join(str(e.network) for e in app.ws.scope().entries if not e.excluded))
    return export.svg(graph, place, THEMES[options.theme], about)


def _home(app: App, graph: Graph) -> str:
    """The segment of the computer that made the last scan, drawn first."""
    runs = app.ws.runs.recent(1, finished=True)
    vantage = runs[0].vantage.partition("/")[0] if runs else ""
    return next((e.b for e in graph.edges if e.layer is Layer.MEMBERSHIP and vantage
                 and vantage in e.a_port.split(", ")), "")


def _certainty(value: Certainty) -> Cell:
    return Cell(_(value.label), "yellow" if value is Certainty.INFERRED else "")


def _segments(app: App, graph: Graph) -> None:
    """Every segment with its members, from the first address to the last."""
    out = app.console.out
    for segment in sorted(graph.segments(), key=lambda n: sort_ip(str(n.network.network_address)) if n.network
                          else (9, 0)):
        members = [(edge, graph.nodes[edge.a]) for edge in graph.edges
                   if edge.layer is Layer.MEMBERSHIP and edge.b == segment.id]
        out.heading(f"{segment.title}, {export.frame_detail(segment.subtitle, len(members), segment.assumed)}")
        if segment.note is not None:
            out.line(str(segment.note), 2)
        rows = sorted(((ip, node, edge) for edge, node in members for ip in edge.a_port.split(", ")),
                      key=lambda r: sort_ip(r[0]))
        out.table(
            (Column(_("Address")), Column(_("Device"), least=16), Column(_("Type"), rank=1),
             Column(_("Presence"), rank=2), Column(_("Certainty"))),
            [(ip, node.device.name if node.device else node.title, _(node.type.label),
              words.presence(node.presence), _certainty(edge.certainty)) for ip, node, edge in rows], 2)


def _links(app: App, graph: Graph, layer: Layer, title: str) -> None:
    found = [e for e in graph.edges if e.layer is layer]
    if not found:
        return
    app.console.out.heading(title)
    app.console.out.table(
        (Column(_("Number"), right=True, rank=3), Column(_("From")), Column(_("Port"), rank=1), Column(_("To")),
         Column(_("Port"), rank=1), Column(_("Certainty")), Column(_("Evidence"), least=30, rank=2, whole=True)),
        [(str(e.link_id or ""), graph.nodes[e.a].title, e.a_port, graph.nodes[e.b].title, e.b_port,
          _certainty(e.certainty), " ".join(str(m) for m in e.evidence)) for e in found], 2)


def _data(graph: Graph) -> dict[str, Any]:
    def edge(e: Edge) -> dict[str, Any]:
        return {"from": e.a, "to": e.b, "layer": str(e.layer), "certainty": str(e.certainty), "from_port": e.a_port,
                "to_port": e.b_port, "evidence": [str(m) for m in e.evidence], "seen_at": e.seen_at,
                "declaration": e.link_id}
    return {"nodes": [{"id": n.id, "kind": n.kind, "title": n.title, "detail": n.subtitle, "type": str(n.type),
                       "presence": str(n.presence) if n.device else None, "assumed": n.assumed,
                       "note": str(n.note) if n.note else None} for n in graph.nodes.values()],
            "links": [edge(e) for e in graph.edges], "notes": [str(n) for n in graph.notes],
            "cable_unknown": [n.id for n in unplaced(graph)]}


# Declarations

def link(parser: Parser) -> Handler:
    parser.argument("device", help=_("device at one end"))
    parser.argument("other", help=_("device at the other end"))
    parser.option("--port", metavar="NAME", default="", help=_("port on the first device"))
    parser.option("--other-port", metavar="NAME", default="", help=_("port on the other one"))
    parser.option("--note", metavar="TEXT", default="", help=_("label of the cable, patch panel or reason"))
    parser.about(_("Declares a cable between two devices. The map shows it as your declaration, which is never "
                   "confused with what was observed."),
                 '192.168.60.2 web-01 --port Gi1/0/3 --other-port eno1 --note "Panel A12"')
    return _link


def _link(app: App, options: Namespace) -> Answer:
    a, b = find(app, options.device), find(app, options.other)
    declared = app.ws.inventory.add_link(a.id, b.id, a_port=options.port, b_port=options.other_port,
                                         note=options.note)
    app.console.out.line(_("The link {number} between {first} and {second} is declared.", number=declared,
                           first=a.title, second=b.title))
    return Answer({"declaration": declared, "from": a.id, "to": b.id})


def unlink(parser: Parser) -> Handler:
    parser.argument("number", type=number(1, 1 << 31), help=_("number of the link, as the map displays it"))
    parser.about(_("Removes a link that you declared. What was observed is never removed."), "3")
    return _unlink


def _unlink(app: App, options: Namespace) -> Answer:
    if options.number not in {item.id for item in app.ws.inventory.manual_links()}:
        raise CommandError("There is no declared link number {number}.", number=options.number,
                           hint=_("To see them: {command}", command=f"{PROGRAM} topology"))
    app.ws.inventory.delete_link(options.number)
    app.console.out.line(_("The link {number} is removed.", number=options.number))
    return Answer({"removed": options.number})
