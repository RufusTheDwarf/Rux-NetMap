"""Deterministic placement of a graph, drawn like a wiring diagram.

Each segment is a horizontal bar. Its devices hang below on vertical risers and the
devices that lead elsewhere sit above it. The same inventory always gives the same map.
"""
from __future__ import annotations

import math
from collections import defaultdict, deque
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field

from ruxnetmap.core.inventory import DeviceType, sort_ip
from ruxnetmap.topology.graph import Certainty, Edge, Graph, Layer, Node

CELL_W, CELL_H = 136.0, 92.0
HALF = 19.0                     # half of a device symbol
LIFT = 14.0                     # the symbol sits above the centre of its cell, over its label
HEAD, PAD, GAP = 36.0, 18.0, 64.0
LANE, LANES = 7.0, 7
RISER = 6.0                     # distance between the edge of a cell and its vertical wire
Point = tuple[float, float]
Block = tuple[str, list[str], list[str]]     # identifier, devices above the bar, devices below


@dataclass(slots=True)
class Frame:
    """The area of a segment or of a group."""
    id: str
    title: str
    subtitle: str
    x: float
    y: float
    w: float
    h: float
    count: int = 0
    bar: float | None = None    # vertical position of the bar, for a segment
    assumed: bool = False

    @property
    def bar_span(self) -> tuple[float, float]:
        return self.x + PAD, self.x + self.w - PAD


@dataclass(slots=True)
class Layout:
    positions: dict[str, Point] = field(default_factory=dict)
    frames: dict[str, Frame] = field(default_factory=dict)
    inside: dict[str, str] = field(default_factory=dict)       # device to the frame that holds it
    lanes: dict[tuple[str, str], int] = field(default_factory=dict)
    tree: dict[str, str] = field(default_factory=dict)     # child to parent, in the physical view

    def bounds(self) -> tuple[float, float, float, float]:
        xs, ys = [], []
        for x, y in self.positions.values():
            xs += [x - CELL_W / 2, x + CELL_W / 2]
            ys += [y - CELL_H / 2, y + CELL_H / 2]
        for f in self.frames.values():
            xs += [f.x, f.x + f.w]
            ys += [f.y, f.y + f.h]
        if not xs:
            return (0.0, 0.0, 400.0, 300.0)
        side = GAP if self.lanes else GAP / 2
        return (min(xs) - side, min(ys) - side, max(xs) + side, max(ys) + GAP / 2)


def _order(node: Node) -> tuple:
    device = node.device
    return (node.type is DeviceType.UNKNOWN, node.type.value, sort_ip(device.ip) if device else (9, 0), node.id)


def _by_address(node: Node) -> tuple:
    return (sort_ip(node.device.ip) if node.device else (9, 0), node.title, node.id)


def _columns(count: int) -> int:
    return max(3, min(24, math.ceil(math.sqrt(count * 1.7))))


# Segments and groups

def logical(graph: Graph, saved: Mapping[str, Point] | None = None, *, home: str = "") -> Layout:
    """Segments with their members. `home` is the segment of this computer."""
    saved = saved or {}
    members: dict[str, list[str]] = defaultdict(list)
    belongs: dict[str, list[str]] = defaultdict(list)
    for edge in graph.edges:
        if edge.layer is Layer.MEMBERSHIP:
            members[edge.b].append(edge.a)
            belongs[edge.a].append(edge.b)
    leads: dict[str, set[str]] = defaultdict(set)     # device to the other segments it gives access to
    for edge in graph.edges:
        if edge.layer is Layer.ROUTE and edge.a in graph.nodes and graph.nodes[edge.a].kind == "device":
            leads[edge.a].add(edge.b)
    for device, segments in belongs.items():
        if len(segments) > 1:
            leads[device].update(segments)
    order = _walk(graph, members, belongs, leads, home)
    place: dict[str, str] = {}
    for segment in order:
        for device in members[segment]:
            place.setdefault(device, segment)
    layout = Layout()
    blocks: list[Block] = []
    for segment in order:
        mine = [d for d in dict.fromkeys(members[segment]) if place[d] == segment]
        above = sorted((d for d in mine if leads.get(d) or "gateway" in _role(graph.nodes[d])),
                       key=lambda d: _by_address(graph.nodes[d]))
        below = sorted(set(mine) - set(above), key=lambda d: _by_address(graph.nodes[d]))
        blocks.append((segment, above, below))
    others = [n.id for n in graph.nodes.values() if n.kind != "segment" and n.id not in place]
    if others:
        blocks.append(("group:elsewhere", [], sorted(others, key=lambda d: _by_address(graph.nodes[d]))))
    exits: dict[str, int] = defaultdict(int)
    for edge in graph.edges:
        source = place.get(edge.a)
        if source and edge.b in members and source != edge.b and graph.nodes[edge.a].kind == "device":
            layout.lanes[edge.a, edge.b] = exits[source]
            exits[source] += 1
    _flow(graph, layout, blocks, saved, exits=exits)
    for segment in order:
        layout.frames[segment].count = len(set(members[segment]))     # a router counts in each of its segments
    return layout


def grouped(graph: Graph, group: Callable[[Node], tuple[str, str]],
            saved: Mapping[str, Point] | None = None) -> Layout:
    """Devices gathered by any property. `group` returns a sortable key and a title."""
    found: dict[tuple[str, str], list[str]] = defaultdict(list)
    for node in graph.nodes.values():
        if node.kind == "device":
            found[group(node)].append(node.id)
    layout = Layout()
    blocks: list[Block] = [(f"group:{key}", [], sorted(ids, key=lambda d: _by_address(graph.nodes[d])))
                           for (key, _), ids in sorted(found.items())]
    _flow(graph, layout, blocks, saved or {}, {f"group:{key}": title for key, title in found})
    return layout


def _role(node: Node) -> str:
    return node.device.get("role") if node.device else ""


def _walk(graph: Graph, members: Mapping, belongs: Mapping, leads: Mapping, home: str) -> list[str]:
    """Segments in the order a packet would discover them from this computer."""
    segments = sorted((n for n in graph.nodes.values() if n.kind == "segment"),
                      key=lambda n: (n.network.version, int(n.network.network_address)) if n.network else (9, 0))
    start = [n.id for n in segments if n.id == home] or [n.id for n in segments[:1]]
    order, queue, rest = [], deque(start), deque(n.id for n in segments)
    seen: set[str] = set()
    while queue or rest:
        current = queue.popleft() if queue else rest.popleft()
        if current in seen:
            continue
        seen.add(current)
        order.append(current)
        near = {s for d in members[current] for s in leads.get(d, ()) if s in graph.nodes
                and graph.nodes[s].kind == "segment"}
        queue.extend(s.id for s in segments if s.id in near and s.id not in seen)
    return order


def _flow(graph: Graph, layout: Layout, blocks: list[Block], saved: Mapping[str, Point],
          titles: Mapping[str, str] | None = None, exits: Mapping[str, int] | None = None) -> None:
    """Place the blocks from left to right in rows of similar width."""
    sizes = []
    rails = {key: LANE * min(count, LANES) for key, count in (exits or {}).items()}
    for key, above, below in blocks:
        columns = _columns(len(below))
        across = max(min(columns, max(len(below), 2)), len(above))
        rows = math.ceil(len(below) / columns)
        height = HEAD + rails.get(key, 0) + (CELL_H if above else 0) + rows * CELL_H + 2 * PAD
        sizes.append((across * CELL_W + 2 * PAD, height, columns))
    area = sum((w + GAP) * (h + GAP) for w, h, _ in sizes)
    limit = max([w for w, _, _ in sizes] + [math.sqrt(area * 1.75)], default=0)
    x = y = tallest = 0.0
    for block, (w, h, columns) in zip(blocks, sizes, strict=True):
        key, above, below = block
        if x and x + w > limit:
            x, y, tallest = 0.0, y + tallest + GAP, 0.0
        left, top = saved.get(key, (x, y))
        node = graph.nodes.get(key)
        title = node.title if node else (titles or {}).get(key, "")
        frame = Frame(key, title, node.subtitle if node else "", left, top, w, h, len(above) + len(below),
                      assumed=bool(node and node.assumed))
        head = top + HEAD + rails.get(key, 0)
        line = head + (CELL_H if above else 0)
        if node is not None:
            frame.bar = line
        layout.frames[key] = frame
        for i, device in enumerate(above):
            layout.positions[device] = saved.get(device, (
                left + PAD + CELL_W * (i + 0.5), head + CELL_H * 0.42))
        for i, device in enumerate(below):
            layout.positions[device] = saved.get(device, (
                left + PAD + CELL_W * (i % columns + 0.5), line + PAD + CELL_H * (i // columns + 0.5)))
        layout.inside.update(dict.fromkeys((*above, *below), key))
        x += w + GAP
        tallest = max(tallest, h)


# Physical view

def physical(graph: Graph, saved: Mapping[str, Point] | None = None) -> Layout:
    """A tree of the known cables, then the devices whose position is unknown."""
    saved = saved or {}
    layout = Layout()
    near: dict[str, list[str]] = defaultdict(list)
    sure: dict[str, set[str]] = defaultdict(set)
    for edge in graph.edges:
        if edge.layer in (Layer.PHYSICAL, Layer.DECLARED):
            for a, b in ((edge.a, edge.b), (edge.b, edge.a)):
                near[a].append(b)
                if edge.certainty is not Certainty.INFERRED:
                    sure[a].add(b)
    # The root is the device with the most neighbours that announce themselves: the core of the site.
    todo = sorted(near, key=lambda n: (-len(sure[n]), -len(set(near[n])), _order(graph.nodes[n])))
    x = bottom = 0.0
    placed: set[str] = set()
    for root in todo:
        if root in placed:
            continue
        children: dict[str, list[str]] = defaultdict(list)
        queue = deque([root])
        placed.add(root)
        while queue:
            current = queue.popleft()
            for other in sorted(dict.fromkeys(near[current]), key=lambda n: _order(graph.nodes[n])):
                if other not in placed:
                    placed.add(other)
                    children[current].append(other)
                    layout.tree[other] = current
                    queue.append(other)
        width, height = _tree(layout, root, children, x, 0.0)
        x += width + GAP
        bottom = max(bottom, height)
    alone = [n.id for n in graph.nodes.values() if n.kind != "segment" and n.id not in placed]
    if alone:
        extra = Layout()
        _flow(graph, extra, [("group:unplaced", [], sorted(alone, key=lambda d: _by_address(graph.nodes[d])))], {})
        shift = bottom + GAP if placed else 0.0
        frame = extra.frames["group:unplaced"]
        frame.x, frame.y = saved.get(frame.id, (0.0, shift))
        layout.frames[frame.id] = frame
        layout.inside = extra.inside
        for key, (px, py) in extra.positions.items():
            layout.positions[key] = (px + frame.x, py + frame.y)
    for key in layout.positions:
        if key in saved:
            layout.positions[key] = saved[key]
    return layout


def _tree(layout: Layout, node: str, children: Mapping[str, list[str]], x: float, y: float) -> tuple[float, float]:
    """Place a subtree with its left corner at x, y. Returns its width and its lowest point."""
    branches = [c for c in children.get(node, ()) if children.get(c)]
    leaves = [c for c in children.get(node, ()) if not children.get(c)]
    top = y + CELL_H * 1.35
    cursor, low = x, y + CELL_H
    for branch in branches:
        width, bottom = _tree(layout, branch, children, cursor, top)
        cursor += width
        low = max(low, bottom)
    if leaves:
        columns = _columns(len(leaves)) if len(leaves) > 6 else len(leaves)
        for i, leaf in enumerate(leaves):
            layout.positions[leaf] = (cursor + CELL_W * (i % columns + 0.5),
                                      top + CELL_H * (i // columns + 0.5))
        cursor += CELL_W * min(columns, len(leaves))
        low = max(low, top + CELL_H * math.ceil(len(leaves) / columns))
    width = max(cursor - x, CELL_W)
    layout.positions[node] = (x + width / 2, y + CELL_H / 2)
    return width, low


# Wires

def wire(edge: Edge, layout: Layout) -> list[Point]:
    """The path of a relation, recomputed when a device is moved."""
    here = layout.positions.get(edge.a)
    if here is None:
        return []
    frame = layout.frames.get(edge.b)
    if frame is not None and frame.bar is not None:
        source = layout.frames.get(layout.inside.get(edge.a, ""))
        lane = layout.lanes.get((edge.a, edge.b))
        if lane is not None and source is not None:
            return _across(here, source, frame, lane % LANES, layout)
        x, y = here[0], here[1] - LIFT
        low, high = frame.bar_span
        riser = x - CELL_W / 2 + RISER
        if low - 1 <= riser <= high + 1:
            return [(riser, frame.bar), (riser, y), (x - HALF, y)]
        # A device moved away from its segment stays attached to the nearest end of the bar.
        end = low if x < low else high
        return [(x + (HALF if x < end else -HALF), y), (end, y), (end, frame.bar)]
    there = layout.positions.get(edge.b)
    if there is None:
        return []
    if edge.layer is Layer.GATEWAY and (shared := layout.frames.get(layout.inside.get(edge.a, ""))) is not None \
            and shared.bar is not None and layout.inside.get(edge.b) == shared.id:
        return _along(here, there, shared.bar)
    if layout.tree.get(edge.b) == edge.a and there[1] > here[1]:
        return _branch(here, there)
    if layout.tree.get(edge.a) == edge.b and here[1] > there[1]:
        return _branch(there, here)[::-1]
    return _trim((here[0], here[1] - LIFT), (there[0], there[1] - LIFT))


def port_labels(edge: Edge, points: list[Point], layout: Layout) -> list[tuple[str, float, float, bool]]:
    """Where to write the ports: text, position of its baseline, and True to align it on the right.

    Under a tree the port of the parent is written above the last segment, next to the device it
    serves, because every cable of a switch leaves its symbol at the same place.
    """
    if edge.layer not in (Layer.PHYSICAL, Layer.DECLARED) or len(points) < 2:
        return []
    if layout.tree.get(edge.b) == edge.a or layout.tree.get(edge.a) == edge.b:
        child_last = layout.tree.get(edge.b) == edge.a
        parent, own = (edge.a_port, edge.b_port) if child_last else (edge.b_port, edge.a_port)
        x, y = points[-1] if child_last else points[0]
        left = x + HALF - CELL_W / 2 + RISER + 3
        return [(text, left, y + dy, False) for text, dy in ((parent, -4.0), (own, 11.0)) if text]
    found = []
    for text, (x, y), (tx, ty) in ((edge.a_port, points[0], points[1]), (edge.b_port, points[-1], points[-2])):
        if text:
            found.append((text, x + (5 if tx >= x else -5), y + (11 if ty > y else -5), tx < x))
    return found


def _across(here: Point, source: Frame, target: Frame, lane: int, layout: Layout) -> list[Point]:
    """From a router to another segment, only through the space between the frames.

    The path leaves above the symbol, goes down beside its frame and reaches the right end
    of the other bar. It never crosses a title, a label or a device.
    """
    shift = LANE * (lane + 1)
    x = here[0] + (lane - 1) * 6
    rail = source.y + HEAD + shift - LANE - 2
    out = source.x + source.w + shift
    entry = target.x + target.w + shift
    assert target.bar is not None
    start = [(x, here[1] - LIFT - HALF), (x, rail), (out, rail)]
    end = [(entry, target.y - shift), (entry, target.bar), (target.bar_span[1], target.bar)]
    tops = sorted({f.y for f in layout.frames.values()})
    following = next((top for top in tops if top > source.y + 1), None)
    if following is None or target.y <= following + 1:
        return [*start, (out, target.y - shift), *end]
    # Frames stand between both rows: go around them on the left.
    margin = min(f.x for f in layout.frames.values()) - shift
    below = following - shift
    return [*start, (out, below), (margin, below), (margin, target.y - shift), *end]


def _along(here: Point, there: Point, bar: float) -> list[Point]:
    """From a computer to its gateway, beside the bar that carries this traffic."""
    side = CELL_W / 2 - RISER
    points = [(here[0] + HALF, here[1] - LIFT), (here[0] + side, here[1] - LIFT)]
    level = bar + (5 if here[1] > bar else -5)
    return [*points, (here[0] + side, level), (there[0] + side, level), (there[0] + side, there[1] - LIFT),
            (there[0] + HALF, there[1] - LIFT)]


def _branch(parent: Point, child: Point) -> list[Point]:
    """A cable of the tree: beside the label of the parent, along a rail, then beside the child."""
    (px, py), (cx, cy) = parent, child
    rail = py + CELL_H * 0.68
    return [(px - HALF, py - LIFT), (px - CELL_W / 2 + RISER, py - LIFT), (px - CELL_W / 2 + RISER, rail),
            (cx - CELL_W / 2 + RISER, rail), (cx - CELL_W / 2 + RISER, cy - LIFT), (cx - HALF, cy - LIFT)]


def _trim(a: Point, b: Point) -> list[Point]:
    """Straight line that stops at the edge of both symbols."""
    length = math.hypot(b[0] - a[0], b[1] - a[1])
    if length <= 2 * HALF:
        return []
    dx, dy = (b[0] - a[0]) / length * (HALF + 3), (b[1] - a[1]) / length * (HALF + 3)
    return [(a[0] + dx, a[1] + dy), (b[0] - dx, b[1] - dy)]
