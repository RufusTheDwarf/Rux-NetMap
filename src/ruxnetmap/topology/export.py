"""The map as SVG, GraphML and Graphviz documents, without any graphical library."""
from __future__ import annotations

import textwrap
from dataclasses import dataclass
from xml.sax.saxutils import escape, quoteattr

from ruxnetmap import config
from ruxnetmap.brand import RELATIONS, SYMBOLS, Theme, bars
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.text import short_port
from ruxnetmap.topology.graph import Certainty, Graph, Layer, Node
from ruxnetmap.topology.layout import HALF, LIFT, Layout, port_labels, wire

DASHES = {Certainty.CONFIRMED: "", Certainty.INFERRED: "6 4", Certainty.DECLARED: "10 3 2 3"}
WIDTHS = {Layer.MEMBERSHIP: 1.2, Layer.PHYSICAL: 2.4, Layer.ROUTE: 1.8, Layer.GATEWAY: 1.4, Layer.DECLARED: 2.0}
SANS = "B612, 'DejaVu Sans', 'Segoe UI', sans-serif"
MONO = "'B612 Mono', 'DejaVu Sans Mono', Consolas, monospace"


@dataclass(frozen=True, slots=True)
class Cartouche:
    """The title block of the drawing: what is shown, seen from where and when."""
    title: str
    vantage: str = ""
    observed: str = ""
    scope: str = ""


def relation_colour(theme: Theme, layer: Layer) -> str:
    return theme.faint if layer is Layer.MEMBERSHIP else theme.series[RELATIONS[layer]]


def shorten(text: str, limit: int) -> str:
    return text if len(text) <= limit else text[:limit - 1] + "…"


def labels(node: Node) -> tuple[str, str]:
    """Name and address, without repeating the address when there is no name."""
    device = node.device
    if device is None:
        return node.title, node.subtitle
    name = device.name
    ips = device.ips
    address = device.ip + (f" +{len(ips) - 1}" if len(ips) > 1 else "")
    if name:
        host, _dot, domain = name.partition(".")
        return (host if domain and not host.isdigit() else name), address
    return address or device.title, device.get("vendor") or device.get("nic_vendor")


def svg(graph: Graph, layout: Layout, theme: Theme, cartouche: Cartouche | None = None) -> str:
    x0, y0, x1, y1 = layout.bounds()
    width = max(x1 - x0, CARTOUCHE_W if cartouche else 0.0)
    height = y1 - y0 + (CARTOUCHE_H if cartouche else 0.0)
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="{x0:.0f} {y0:.0f} {width:.0f} {height:.0f}" '
           f'width="{width:.0f}" height="{height:.0f}" font-family="{escape(SANS)}" role="img">',
           f"<title>{escape(cartouche.title if cartouche else config.APP)}</title>",
           f'<rect x="{x0:.0f}" y="{y0:.0f}" width="{width:.0f}" height="{height:.0f}" fill="{theme.window}"/>']
    for frame in layout.frames.values():
        dash = ' stroke-dasharray="6 4"' if frame.assumed else ""
        out.append(f'<rect x="{frame.x:.1f}" y="{frame.y:.1f}" width="{frame.w:.1f}" height="{frame.h:.1f}" '
                   f'fill="{theme.panel}" stroke="{theme.line}"{dash}/>')
        title = frame.title or frame_title(frame.id)
        out.append(f'<text x="{frame.x + 14:.1f}" y="{frame.y + 22:.1f}" font-size="13" font-weight="bold" '
                   f'fill="{theme.text}">{escape(title)}'
                   f'<tspan dx="10" font-weight="normal" font-size="11" fill="{theme.muted}">'
                   f'{escape(frame_detail(frame.subtitle, frame.count, frame.assumed))}</tspan></text>')
        if frame.bar is not None:
            low, high = frame.bar_span
            out.append(f'<path d="M{low:.1f} {frame.bar:.1f}H{high:.1f}" stroke="{theme.accent}" '
                       f'stroke-width="3"/>')
    for edge in sorted(graph.edges, key=lambda e: e.layer is not Layer.MEMBERSHIP):
        points = wire(edge, layout)
        if len(points) < 2:
            continue
        path = "M" + "L".join(f"{x:.1f} {y:.1f}" for x, y in points)
        dash = f' stroke-dasharray="{DASHES[edge.certainty]}"' if DASHES[edge.certainty] else ""
        out.append(f'<path d="{path}" fill="none" stroke="{relation_colour(theme, edge.layer)}" '
                   f'stroke-width="{WIDTHS[edge.layer]}"{dash}/>')
        for port, px, py, right in port_labels(edge, points, layout):
            anchor = "end" if right else "start"
            out.append(f'<text x="{px:.1f}" y="{py:.1f}" font-size="8" text-anchor="{anchor}" '
                       f'font-family="{escape(SANS)}" fill="{theme.muted}">{escape(shorten(short_port(port), 14))}'
                       "</text>")
    for key, (x, y) in layout.positions.items():
        out.append(_tile(graph.nodes[key], theme, x, y))
    if cartouche:
        out.append(_cartouche(graph, theme, cartouche, x0, y1, width))
    out.append("</svg>")
    return "\n".join(out)


def frame_title(key: str) -> str:
    return {"group:unplaced": _("Physical position unknown"),
            "group:elsewhere": _("Outside the known segments")}.get(key, key.partition(":")[2])


def frame_detail(subtitle: str, count: int, assumed: bool) -> str:
    parts = [subtitle, plural(count, "{count} device", "{count} devices"), _("assumed size") if assumed else ""]
    return ", ".join(p for p in parts if p)


def _tile(node: Node, theme: Theme, x: float, y: float) -> str:
    symbol = SYMBOLS["junction" if node.kind == "junction" else node.type]
    known = node.kind == "device"
    colour = theme.presence(node.presence) if known else theme.faint
    dash = "" if known and node.presence is Presence.OBSERVED else ' stroke-dasharray="4 3"'
    top = y - HALF - LIFT
    out = [f'<g><title>{escape(node.title)}</title>'
           f'<rect x="{x - HALF:.1f}" y="{top:.1f}" width="{2 * HALF}" height="{2 * HALF}" fill="{theme.raised}" '
           f'stroke="{colour}" stroke-width="1.4"{dash}/>'
           f'<path transform="translate({x - 13:.1f} {top + HALF - 13:.1f}) scale(1.0833)" d="{symbol}" '
           f'fill="none" stroke="{theme.text}" stroke-width="1.4"/>']
    risk = node.device.risk if node.device else ""
    for i in range(bars(risk)):
        out.append(f'<rect x="{x + HALF + 3:.1f}" y="{top + 2 * HALF - 5 - i * 6:.1f}" width="6" height="4" '
                   f'fill="{theme.severity(risk)}"/>')
    name, address = labels(node)
    out.append(f'<text x="{x:.1f}" y="{top + 2 * HALF + 14:.1f}" font-size="11" text-anchor="middle" '
               f'fill="{theme.text}">{escape(shorten(name, 20))}</text>')
    if address:
        out.append(f'<text x="{x:.1f}" y="{top + 2 * HALF + 27:.1f}" font-size="9.5" text-anchor="middle" '
                   f'font-family="{escape(SANS)}" fill="{theme.muted}">{escape(shorten(address, 21))}</text>')
    return "".join([*out, "</g>"])


def legend(graph: Graph, theme: Theme) -> list[tuple[str, str, str, float]]:
    """Text, colour, dashes and width of each line style present in this drawing."""
    lines = [(layer.label, relation_colour(theme, layer), "", WIDTHS[layer])
             for layer in Layer if any(e.layer is layer for e in graph.edges)]
    lines += [(kind.label, theme.text, DASHES[kind], 1.6)
              for kind in Certainty if any(e.certainty is kind for e in graph.edges)]
    return lines


CARTOUCHE_W, CARTOUCHE_H = 870.0, 112.0


def _cartouche(graph: Graph, theme: Theme, about: Cartouche, x: float, y: float, width: float) -> str:
    """Title block and legend, on the lower edge of the sheet."""
    devices = sum(n.kind == "device" for n in graph.nodes.values())
    top = y + 8
    out = [f'<rect x="{x + 16:.0f}" y="{top:.0f}" width="{width - 32:.0f}" height="88" fill="{theme.panel}" '
           f'stroke="{theme.line}"/>']
    scope = textwrap.wrap(about.scope, 44, break_long_words=False)
    if len(scope) > 2:
        scope = [scope[0], shorten(scope[1] + " …", 44)]
    left = x + 32
    for head, lines, span in (
            (about.title, [plural(devices, "{count} device", "{count} devices"), *scope], 300),
            (_("Seen from"), [about.vantage or _("Unknown"), about.observed], 200)):
        out.append(f'<text x="{left:.0f}" y="{top + 25:.0f}" font-size="13" font-weight="bold" '
                   f'fill="{theme.text}">{escape(shorten(head, 38))}</text>')
        for i, line in enumerate(x for x in lines if x):
            out.append(f'<text x="{left:.0f}" y="{top + 43 + 15 * i:.0f}" font-size="11" '
                       f'fill="{theme.muted}">{escape(line)}</text>')
        left += span
    for i, (text, colour, dash, thick) in enumerate(legend(graph, theme)):
        sx, sy = left + (i // 4) * 165, top + 21 + (i % 4) * 16
        pattern = f' stroke-dasharray="{dash}"' if dash else ""
        out.append(f'<path d="M{sx:.0f} {sy:.0f}h34" stroke="{colour}" stroke-width="{thick}"{pattern}/>'
                   f'<text x="{sx + 42:.0f}" y="{sy + 4:.0f}" font-size="11" fill="{theme.muted}">'
                   f"{escape(_(text))}</text>")
    return "".join(out)


# Exchange formats

_KEYS = (*((name, "node") for name in ("label", "kind", "type", "ip", "mac", "vendor", "os", "presence", "risk",
                                       "x", "y")),
         *((name, "edge") for name in ("layer", "certainty", "source_port", "target_port", "evidence", "observed")))


def _node_data(node: Node, layout: Layout | None) -> dict[str, str]:
    data = {"label": node.title, "kind": node.kind, "type": "" if node.kind == "segment" else str(node.type)}
    if device := node.device:
        data |= {"ip": " ".join(device.ips), "mac": " ".join(device.macs), "vendor": device.get("vendor"),
                 "os": device.get("os"), "presence": str(device.presence), "risk": device.risk}
    if layout is not None and node.id in layout.positions:
        x, y = layout.positions[node.id]
        data |= {"x": f"{x:.1f}", "y": f"{y:.1f}"}
    return data


def graphml(graph: Graph, layout: Layout | None = None) -> str:
    """GraphML 1.0, readable by Gephi, yEd and NetworkX."""
    out = ['<?xml version="1.0" encoding="UTF-8"?>', '<graphml xmlns="http://graphml.graphdrawing.org/xmlns">']
    out += [f'<key id="{name}" for="{target}" attr.name="{name}" '
            f'attr.type="{"double" if name in "xy" else "string"}"/>' for name, target in _KEYS]
    out.append('<graph id="network" edgedefault="undirected">')
    for node in graph.nodes.values():
        data = "".join(f'<data key="{k}">{escape(v)}</data>' for k, v in _node_data(node, layout).items() if v)
        out.append(f"<node id={quoteattr(node.id)}>{data}</node>")
    for i, edge in enumerate(graph.edges):
        data = "".join(f'<data key="{k}">{escape(v)}</data>' for k, v in (
            ("layer", edge.layer.value), ("certainty", edge.certainty.value), ("source_port", edge.a_port),
            ("target_port", edge.b_port), ("evidence", " ".join(m.english for m in edge.evidence)),
            ("observed", edge.seen_at)) if v)
        out.append(f'<edge id="e{i}" source={quoteattr(edge.a)} target={quoteattr(edge.b)}>{data}</edge>')
    out += ["</graph>", "</graphml>"]
    return "\n".join(out)


def dot(graph: Graph) -> str:
    """Graphviz source. Segments are drawn as boxes, inferred relations as dashed lines."""
    def quote(text: str) -> str:
        return '"' + text.replace("\\", "\\\\").replace('"', '\\"') + '"'

    out = ["graph network {", "  overlap=false;", '  node [fontname="sans-serif"];']
    for node in graph.nodes.values():
        name, address = labels(node)
        shape = {"segment": "box", "device": "ellipse"}.get(node.kind, "plaintext")
        text = quote(f"{name}\n{address}" if address else name).replace("\n", "\\n")
        out.append(f"  {quote(node.id)} [label={text}, shape={shape}];")
    styles = {Certainty.CONFIRMED: "solid", Certainty.INFERRED: "dashed", Certainty.DECLARED: "dotted"}
    for edge in graph.edges:
        ports = " - ".join(p for p in (edge.a_port, edge.b_port) if p) if edge.layer is not Layer.MEMBERSHIP else ""
        label = f", label={quote(ports)}" if ports else ""
        out.append(f"  {quote(edge.a)} -- {quote(edge.b)} [style={styles[edge.certainty]}, "
                   f"class={quote(edge.layer)}{label}];")
    out.append("}")
    return "\n".join(out)
