"""Interactive map, drawn with the layout, the wires and the symbols of the exported drawing.

Nothing is hidden silently: devices left out by a search are dimmed, not removed, and an
uncertain relation keeps its dashes at every zoom level.
"""
from __future__ import annotations

import math
from collections import defaultdict
from collections.abc import Iterable, Mapping
from itertools import pairwise

from PySide6.QtCore import QEvent, QPoint, QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QFontMetrics, QPainter, QPen, QPixmap, QPolygonF
from PySide6.QtWidgets import QSizePolicy, QToolTip, QWidget

from ruxnetmap.brand import bars
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.text import short_port
from ruxnetmap.topology.export import DASHES, WIDTHS, frame_detail, frame_title, labels, legend, relation_colour
from ruxnetmap.topology.graph import Edge, Graph, Layer, Node
from ruxnetmap.topology.layout import CELL_H, CELL_W, HALF, HEAD, LIFT, Layout, Point, port_labels, wire
from ruxnetmap.ui import icons
from ruxnetmap.ui.session import local_time
from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import tip

LOWEST, HIGHEST = 0.04, 3.0
NAMES = 0.62          # below this scale the addresses and the ports would be unreadable
SHORT = 0.38          # down to this one, the names are kept at a readable size
SYMBOLS = 0.3         # below this one, a device is only a square in the colour of its state
BUCKET = 512.0


class MapView(QWidget):
    chosen = Signal(str)            # identifier of a device, or an empty text
    opened = Signal(str)            # double click on a node
    edge_chosen = Signal(object)    # Edge or None
    moved = Signal(dict)            # node or frame: new position
    menu = Signal(str, QPoint)      # node, global position

    def __init__(self) -> None:
        super().__init__()
        self.graph, self.layout_ = Graph(), Layout()
        self.scale, self.origin = 1.0, QPointF(0, 0)
        self.selected = ""
        self.edge: Edge | None = None
        self.matching: set[str] | None = None        # devices found by the search, None without search
        self.minimap = self.show_legend = True
        self._wires: list[tuple[Edge, list[Point], QRectF]] = []
        self._styles = Graph()
        self._cells: dict[tuple[int, int], list[str]] = defaultdict(list)
        self._picture: QPixmap | None = None
        self._small: QPixmap | None = None
        self._over: str | Edge | None = None
        self._drag: tuple[str, str, QPointF, dict[str, Point]] | None = None     # kind, target, start, positions
        self._press = QPointF()
        self._untouched = True        # no pan or zoom yet: the view follows the size of the window
        self.setMouseTracking(True)
        self.setFocusPolicy(Qt.FocusPolicy.StrongFocus)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.setMinimumSize(240, 200)
        self.setAccessibleName(_("Network map"))
        state.changed.connect(self._repaint)

    # Content

    def show_graph(self, graph: Graph, layout: Layout, *, fit: bool = False) -> None:
        self.graph, self.layout_ = graph, layout
        self.edge = next((e for e in graph.edges if self.edge is not None and e.key == self.edge.key), None)
        self._over = None
        self._index()
        if fit or self._untouched:
            self.fit()
        self.setAccessibleDescription(plural(sum(n.kind == "device" for n in graph.nodes.values()),
                                             "{count} device", "{count} devices"))
        self._repaint()

    def _index(self) -> None:
        self._cells.clear()
        for key, (x, y) in self.layout_.positions.items():
            self._cells[int(x // BUCKET), int(y // BUCKET)].append(key)
        self._wires = [w for e in self.graph.edges if (w := self._wired(e))]
        self._wires.sort(key=lambda w: w[0].layer is not Layer.MEMBERSHIP)
        # One example of each style is enough to write the legend.
        self._styles = Graph(edges=list({(w[0].layer, w[0].certainty): w[0] for w in self._wires}.values()))
        self._small = None

    def _wired(self, edge: Edge) -> tuple[Edge, list[Point], QRectF] | None:
        points = wire(edge, self.layout_)
        if len(points) < 2:
            return None
        xs, ys = [p[0] for p in points], [p[1] for p in points]
        return edge, points, QRectF(min(xs) - 4, min(ys) - 4, max(xs) - min(xs) + 8, max(ys) - min(ys) + 8)

    def set_matching(self, ids: Iterable[str] | None) -> None:
        self.matching = set(ids) if ids is not None else None
        self._repaint()

    def select(self, key: str, *, center: bool = False) -> None:
        self.selected = key
        if key:
            self.edge = None
        if center and key in self.layout_.positions:
            self.center(key)
        self._repaint()

    # Geometry

    def to_view(self, x: float, y: float) -> QPointF:
        return QPointF(x * self.scale + self.origin.x(), y * self.scale + self.origin.y())

    def to_map(self, point: QPointF) -> Point:
        return ((point.x() - self.origin.x()) / self.scale, (point.y() - self.origin.y()) / self.scale)

    def visible(self) -> QRectF:
        x, y = self.to_map(QPointF(0, 0))
        return QRectF(x, y, self.width() / self.scale, self.height() / self.scale)

    def fit(self) -> None:
        x0, y0, x1, y1 = self.layout_.bounds()
        self._untouched = True
        height = self.height()
        for _attempt in range(2):
            self.scale = max(LOWEST, min(1.25, (self.width() - 24) / max(1.0, x1 - x0),
                                         (height - 24) / max(1.0, y1 - y0)))
            self.origin = QPointF((self.width() - (x0 + x1) * self.scale) / 2,
                                  (height - (y0 + y1) * self.scale) / 2)
            covered = self._legend_area()
            if not self.show_legend or not any(
                covered.intersects(QRectF(self.to_view(f.x, f.y), self.to_view(f.x + f.w, f.y + f.h)))
                for f in self.layout_.frames.values()
            ):
                break
            height = self.height() - int(covered.height()) - 12      # Leave its place to the legend.
        self._repaint()

    def zoom(self, factor: float, around: QPointF | None = None) -> None:
        around = around or QPointF(self.width() / 2, self.height() / 2)
        x, y = self.to_map(around)
        self.scale = max(LOWEST, min(HIGHEST, self.scale * factor))
        self.origin = QPointF(around.x() - x * self.scale, around.y() - y * self.scale)
        self._untouched = False
        self._repaint()

    def center(self, key: str) -> None:
        x, y = self.layout_.positions[key]
        self.scale = max(self.scale, NAMES + 0.2)
        self.origin = QPointF(self.width() / 2 - x * self.scale, self.height() / 2 - y * self.scale)
        self._untouched = False
        self._repaint()

    def _near(self, area: QRectF) -> Iterable[str]:
        for column in range(int(area.left() // BUCKET), int(area.right() // BUCKET) + 1):
            for line in range(int(area.top() // BUCKET), int(area.bottom() // BUCKET) + 1):
                yield from self._cells.get((column, line), ())

    # Drawing

    def _repaint(self) -> None:
        self._picture = None
        self.update()

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if self._untouched:
            self.fit()
        self._repaint()

    def paintEvent(self, event) -> None:
        ratio = self.devicePixelRatioF()
        if self._picture is None:
            self._picture = QPixmap(round(self.width() * ratio), round(self.height() * ratio))
            self._picture.setDevicePixelRatio(ratio)
            self._picture.fill(color(theme().window))
            painter = QPainter(self._picture)
            self._scene(painter)
            painter.end()
        painter = QPainter(self)
        painter.drawPixmap(0, 0, self._picture)
        self._overlay(painter)

    def _scene(self, painter: QPainter) -> None:
        t, s = theme(), self.scale
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.translate(self.origin)
        painter.scale(s, s)
        seen = self.visible().adjusted(-CELL_W, -CELL_H, CELL_W, CELL_H)
        texts = s >= NAMES
        for frame in self.layout_.frames.values():
            area = QRectF(frame.x, frame.y, frame.w, frame.h)
            if not seen.intersects(area):
                continue
            style = Qt.PenStyle.DashLine if frame.assumed else Qt.PenStyle.SolidLine
            painter.setPen(QPen(color(t.line), 1 / min(1.0, s), style))
            painter.setBrush(color(t.panel))
            painter.drawRect(area)
            if s >= SYMBOLS:
                self._frame_title(painter, area, frame.title or frame_title(frame.id),
                                  frame_detail(frame.subtitle, frame.count, frame.assumed))
            if frame.bar is not None:
                low, high = frame.bar_span
                painter.setPen(QPen(color(t.accent), 3, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap))
                painter.drawLine(QPointF(low, frame.bar), QPointF(high, frame.bar))
        painter.setBrush(Qt.BrushStyle.NoBrush)
        pens: dict[tuple[str, str, bool], QPen] = {}
        for edge, points, bounds in self._wires:
            if not seen.intersects(bounds):
                continue
            faded = self.matching is not None and edge.a not in self.matching and edge.b not in self.matching
            look = edge.layer, edge.certainty, faded
            if look not in pens:
                pens[look] = self._pen(edge, 60 if faded else 255)
            painter.setPen(pens[look])
            painter.drawPolyline(QPolygonF([QPointF(*p) for p in points]))
            if texts and not faded:
                painter.setFont(self._font(8))
                painter.setPen(color(t.muted))
                for text, x, y, right in port_labels(edge, points, self.layout_):
                    text = short_port(text)[:14]
                    width = painter.fontMetrics().horizontalAdvance(text)
                    painter.drawText(QPointF(x - (width if right else 0), y), text)
        keys = [k for k in self._near(seen) if seen.contains(*self.layout_.positions[k])]
        if s < SYMBOLS:
            self._squares(painter, keys)
            self._plates(painter, seen)
        else:
            for key in keys:
                self._tile(painter, self.graph.nodes[key], *self.layout_.positions[key], texts)

    @staticmethod
    def _font(pixels: float, bold: bool = False):
        found = font(bold=bold)
        found.setPixelSize(max(1, round(pixels)))
        if pixels != round(pixels):
            found.setPointSizeF(pixels * 0.75)
        return found

    def _pen(self, edge: Edge, alpha: int = 255, extra: float = 0.0) -> QPen:
        width = WIDTHS[edge.layer] + extra
        pen = QPen(color(relation_colour(theme(), edge.layer), alpha), max(width, 0.8 / self.scale))
        if dashes := DASHES[edge.certainty]:
            pen.setDashPattern([float(v) / pen.widthF() for v in dashes.split()])
        pen.setCapStyle(Qt.PenCapStyle.FlatCap)
        pen.setJoinStyle(Qt.PenJoinStyle.MiterJoin)
        return pen

    def _frame_title(self, painter: QPainter, area: QRectF, title: str, detail: str) -> None:
        """At a low zoom the title of a segment stays readable: it is the only text left."""
        t, s = theme(), self.scale
        size = 13.0 if s >= NAMES else min(13.0 / s * 0.85, area.width() / 9, 44.0)
        painter.setFont(self._font(size, bold=True))
        painter.setPen(color(t.text))
        metrics = painter.fontMetrics()
        base = area.top() + (22 if s >= NAMES else size * 1.15)
        painter.drawText(QPointF(area.left() + 14, base), metrics.elidedText(
            title, Qt.TextElideMode.ElideRight, int(area.width() - 20)))
        if s >= SHORT:
            left = area.left() + 24 + metrics.horizontalAdvance(title)
            painter.setFont(self._font(11 if s >= NAMES else size * 0.8))
            painter.setPen(color(t.muted))
            painter.drawText(QPointF(left, base), painter.fontMetrics().elidedText(
                detail, Qt.TextElideMode.ElideRight, int(max(0.0, area.right() - 10 - left))))

    def _squares(self, painter: QPainter, keys: list[str]) -> None:
        """Thousands of devices at once: one rectangle each, grouped by colour."""
        t = theme()
        groups: dict[tuple[str, int], list[QRectF]] = defaultdict(list)
        size = max(2 * HALF, 5 / self.scale)
        for key in keys:
            node = self.graph.nodes[key]
            x, y = self.layout_.positions[key]
            risk = node.device.risk if node.device else ""
            ink = t.severity(risk) if risk in ("critical", "high") else t.presence(node.presence)
            alpha = 60 if self.matching is not None and key not in self.matching else 255
            groups[ink, alpha].append(QRectF(x - size / 2, y - LIFT - size / 2, size, size))
        painter.setPen(Qt.PenStyle.NoPen)
        for (ink, alpha), areas in groups.items():
            painter.setBrush(color(ink, alpha))
            painter.drawRects(areas)

    def _plates(self, painter: QPainter, seen: QRectF) -> None:
        """From far away, the name of each segment is written over it, always at a readable size."""
        t = theme()
        painter.save()
        painter.resetTransform()
        painter.setFont(font(-0.5, bold=True))
        metrics = painter.fontMetrics()
        for frame in self.layout_.frames.values():
            if not seen.intersects(QRectF(frame.x, frame.y, frame.w, frame.h)) or frame.w * self.scale < 54:
                continue
            title = metrics.elidedText(frame.title or frame_title(frame.id), Qt.TextElideMode.ElideRight,
                                       int(frame.w * self.scale) - 12)
            middle = self.to_view(frame.x + frame.w / 2, frame.y + frame.h / 2)
            plate = QRectF(0, 0, metrics.horizontalAdvance(title) + 14, metrics.height() + 4)
            plate.moveCenter(middle)
            painter.setPen(color(t.line))
            painter.setBrush(color(t.window, 235))
            painter.drawRect(plate)
            painter.setPen(color(t.text))
            painter.drawText(plate, int(Qt.AlignmentFlag.AlignCenter), title)
        painter.restore()

    def _tile(self, painter: QPainter, node: Node, x: float, y: float, texts: bool) -> None:
        t = theme()
        known = node.kind == "device"
        ink = t.presence(node.presence) if known else t.faint
        top = y - HALF - LIFT
        painter.setOpacity(0.28 if self.matching is not None and node.id not in self.matching else 1.0)
        solid = known and node.presence is Presence.OBSERVED
        pen = QPen(color(ink), 1.4)
        if not solid:
            pen.setDashPattern([3, 2.2])
        painter.setPen(pen)
        painter.setBrush(color(t.raised))
        painter.drawRect(QRectF(x - HALF, top, 2 * HALF, 2 * HALF))
        name = "junction" if node.kind == "junction" else str(node.type)
        icons.draw(painter, name, x - 13, top + HALF - 13, 26, t.text, width=1.3)
        risk = node.device.risk if node.device else ""
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(color(t.severity(risk)) if risk else Qt.BrushStyle.NoBrush)
        for rank in range(bars(risk)):
            painter.drawRect(QRectF(x + HALF + 3, top + 2 * HALF - 5 - rank * 6, 6, 4))
        lines: list[tuple[str, float, str, float]] = []
        if texts or self.scale >= SHORT:
            title, address = labels(node)
            size = 11.0 if texts else 8.5 / self.scale
            lines = [(title, size, t.text, 3.0 + size)] + ([(address, 9.5, t.muted, 27.0)] if texts else [])
        for text, size, shade, base in lines:
            painter.setFont(self._font(size))
            painter.setPen(color(shade))
            shown = painter.fontMetrics().elidedText(text, Qt.TextElideMode.ElideRight, int(CELL_W - 8))
            painter.drawText(QRectF(x - CELL_W / 2, top + 2 * HALF + base - size - 1, CELL_W, size + 6),
                             int(Qt.AlignmentFlag.AlignHCenter | Qt.AlignmentFlag.AlignTop), shown)
        painter.setOpacity(1.0)

    def _overlay(self, painter: QPainter) -> None:
        """What changes with the pointer, over the picture that does not."""
        t = theme()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        painter.save()
        painter.translate(self.origin)
        painter.scale(self.scale, self.scale)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        for edge, points, _bounds in self._wires:
            if edge is self.edge or edge is self._over:
                painter.setPen(self._pen(edge, extra=2.0))
                painter.drawPolyline(QPolygonF([QPointF(*p) for p in points]))
        for key, width in ((self._over, 1.5), (self.selected, 2.5)):
            if isinstance(key, str) and key in self.layout_.positions:
                x, y = self.layout_.positions[key]
                around = HALF + 5
                painter.setPen(
                    QPen(color(t.text if key == self.selected else t.muted), width / min(1.0, self.scale))
                )
                painter.drawRect(QRectF(x - around, y - LIFT - around, 2 * around, 2 * around))
        painter.restore()
        if self.show_legend:
            self._legend(painter)
        if self.minimap:
            self._minimap(painter)
        if self.hasFocus():
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(color(t.accent))
            painter.drawRect(0, 0, self.width() - 1, self.height() - 1)

    def _entries(self) -> list[tuple[str, str, str, float]]:
        """Only the styles that are really drawn."""
        return legend(self._styles, theme())

    def _legend_area(self) -> QRectF:
        entries = self._entries()
        if not entries:
            return QRectF()
        metrics = QFontMetrics(font(-1))
        height = len(entries) * 17 + 12
        return QRectF(12, self.height() - height - 12,
                      max(metrics.horizontalAdvance(_(e[0])) for e in entries) + 64, height)

    def _legend(self, painter: QPainter) -> None:
        t, entries, area = theme(), self._entries(), self._legend_area()
        if not entries:
            return
        painter.setFont(font(-1))
        metrics = painter.fontMetrics()
        painter.setPen(color(t.line))
        painter.setBrush(color(t.panel, 235))
        painter.drawRect(area)
        for number, (text, ink, dash, thick) in enumerate(entries):
            y = area.top() + 15 + number * 17
            pen = QPen(color(ink), thick)
            if dash:
                pen.setDashPattern([float(v) / thick for v in dash.split()])
            pen.setCapStyle(Qt.PenCapStyle.FlatCap)
            painter.setPen(pen)
            painter.drawLine(QPointF(area.left() + 10, y), QPointF(area.left() + 42, y))
            painter.setPen(color(t.muted))
            painter.drawText(QPointF(area.left() + 50, y + metrics.ascent() / 2 - 1), _(text))

    def _map_area(self) -> tuple[QRectF, float]:
        """Place of the overview and its scale. Empty when the whole map is already visible."""
        x0, y0, x1, y1 = self.layout_.bounds()
        seen = self.visible()
        if (seen.left() <= x0 and seen.right() >= x1 and seen.top() <= y0 and seen.bottom() >= y1) \
                or self.width() < 520:
            return QRectF(), 1.0
        scale = min(200 / (x1 - x0), 140 / (y1 - y0))
        width, height = (x1 - x0) * scale, (y1 - y0) * scale
        return QRectF(self.width() - width - 12, self.height() - height - 12, width, height), scale

    def _minimap(self, painter: QPainter) -> None:
        area, scale = self._map_area()
        if area.isEmpty():
            return
        t = theme()
        x0, y0, _x1, _y1 = self.layout_.bounds()
        if self._small is None:
            ratio = self.devicePixelRatioF()
            self._small = QPixmap(max(1, round(area.width() * ratio)), max(1, round(area.height() * ratio)))
            self._small.setDevicePixelRatio(ratio)
            self._small.fill(color(t.window))
            inner = QPainter(self._small)
            inner.setPen(Qt.PenStyle.NoPen)
            for frame in self.layout_.frames.values():
                inner.setBrush(color(t.raised))
                inner.drawRect(QRectF((frame.x - x0) * scale, (frame.y - y0) * scale, frame.w * scale,
                                      frame.h * scale))
            inner.setBrush(color(t.accent))
            size = max(1.5, 2 * HALF * scale)
            inner.drawRects([QRectF((x - x0) * scale - size / 2, (y - y0) * scale - size / 2, size, size)
                             for x, y in self.layout_.positions.values()])
            inner.end()
        painter.drawPixmap(area.topLeft(), self._small)
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.setPen(color(t.line))
        painter.drawRect(area)
        seen = self.visible()
        painter.setPen(QPen(color(t.text), 1.2))
        painter.setClipRect(area)
        painter.drawRect(QRectF(area.left() + (seen.left() - x0) * scale, area.top() + (seen.top() - y0) * scale,
                                seen.width() * scale, seen.height() * scale))
        painter.setClipping(False)

    # Pointer

    def node_at(self, point: QPointF) -> str:
        x, y = self.to_map(point)
        reach = max(HALF, 7 / self.scale)
        area = QRectF(x - CELL_W, y - CELL_H, 2 * CELL_W, 2 * CELL_H)
        found = [(math.hypot(px - x, py - LIFT - y), k) for k in self._near(area)
                 if abs((p := self.layout_.positions[k])[0] - x) <= max(reach, CELL_W / 2.4 if y > p[1] else 0)
                 and -reach <= y - (p[1] - LIFT) <= max(reach, HALF + 30 if self.scale >= NAMES else 0)
                 for px, py in [p]]
        return min(found)[1] if found else ""

    def edge_at(self, point: QPointF) -> Edge | None:
        x, y = self.to_map(point)
        reach = 5 / self.scale
        best: tuple[float, Edge | None] = (reach, None)
        for edge, points, bounds in self._wires:
            if bounds.adjusted(-reach, -reach, reach, reach).contains(x, y):
                for a, b in pairwise(points):
                    far = _distance(x, y, a, b)
                    if far < best[0]:
                        best = (far, edge)
        return best[1]

    def frame_at(self, point: QPointF) -> str:
        x, y = self.to_map(point)
        return next((f.id for f in self.layout_.frames.values()
                     if f.x <= x <= f.x + f.w and f.y <= y <= f.y + max(HEAD, 14 / self.scale)), "")

    def mousePressEvent(self, event) -> None:
        self._press = event.position()
        area, _scale = self._map_area() if self.minimap else (QRectF(), 1.0)
        if event.button() == Qt.MouseButton.LeftButton and area.contains(self._press):
            self._drag = ("overview", "", self._press, {})
            self._jump(self._press)
            return
        if event.button() == Qt.MouseButton.MiddleButton:
            self._drag = ("view", "", self.origin, {})
        elif event.button() == Qt.MouseButton.LeftButton:
            if key := self.node_at(self._press):
                self._drag = ("node", key, QPointF(), {key: self.layout_.positions[key]})
            elif key := self.frame_at(self._press):
                inside = {k: p for k, p in self.layout_.positions.items() if self.layout_.inside.get(k) == key}
                frame = self.layout_.frames[key]
                self._drag = ("frame", key, QPointF(), inside | {key: (frame.x, frame.y)})
            else:
                self._drag = ("view", "", self.origin, {})

    def mouseMoveEvent(self, event) -> None:
        here = event.position()
        if self._drag is None:
            self._point(here)
            return
        kind, _target, start, before = self._drag
        shift = here - self._press
        if kind == "overview":
            self._jump(here)
        elif shift.manhattanLength() < 4 and not getattr(self, "_moving", False):
            return
        elif kind == "view":
            self._moving = True
            self.origin = start + shift
            self._untouched = False
            self.setCursor(Qt.CursorShape.ClosedHandCursor)
            self._repaint()
        else:
            self._moving = True
            dx, dy = shift.x() / self.scale, shift.y() / self.scale
            self._place({k: (x + dx, y + dy) for k, (x, y) in before.items()})

    def _place(self, positions: Mapping[str, Point]) -> None:
        for key, (x, y) in positions.items():
            if (frame := self.layout_.frames.get(key)) is not None:
                if frame.bar is not None:
                    frame.bar += y - frame.y
                frame.x, frame.y = x, y
            else:
                self.layout_.positions[key] = (x, y)
        self._index()
        self._repaint()

    def mouseReleaseEvent(self, event) -> None:
        drag, self._drag = self._drag, None
        moving, self._moving = getattr(self, "_moving", False), False
        self.unsetCursor()
        if drag is None or drag[0] == "overview":
            return
        kind, target, _start, before = drag
        if moving:
            if kind in ("node", "frame"):
                layout = self.layout_
                self.moved.emit({k: ((f.x, f.y) if (f := layout.frames.get(k)) else layout.positions[k])
                                 for k in before})
            return
        if kind == "node":
            self.select(target)
            self.setFocus(Qt.FocusReason.MouseFocusReason)
            self.chosen.emit(self.graph.nodes[target].device_id or "")
            self.edge_chosen.emit(None)
        else:
            self.edge = self.edge_at(self._press)
            self.selected = ""
            self.chosen.emit("")
            self.edge_chosen.emit(self.edge)
            self._repaint()

    def mouseDoubleClickEvent(self, event) -> None:
        if key := self.node_at(event.position()):
            self.center(key)
            self.opened.emit(key)
        elif not self.frame_at(event.position()):
            self.zoom(1.5, event.position())

    def _point(self, here: QPointF) -> None:
        found: str | Edge | None = self.node_at(here) or self.edge_at(here)
        if found is not self._over and found != self._over:
            self._over = found
            self.setCursor(Qt.CursorShape.PointingHandCursor if found is not None else (
                Qt.CursorShape.SizeAllCursor if self.frame_at(here) else Qt.CursorShape.ArrowCursor))
            self.update()

    def event(self, event) -> bool:
        if event.type() == QEvent.Type.ToolTip:
            over = self._over
            text = self._about(self.graph.nodes[over]) if isinstance(over, str) and over in self.graph.nodes \
                else self.about(over) if isinstance(over, Edge) else ""
            if text:
                QToolTip.showText(event.globalPos(), tip(text), self)
            else:
                QToolTip.hideText()
            return True
        return super().event(event)

    @staticmethod
    def _about(node: Node) -> str:
        device = node.device
        if device is None:
            return "\n".join(str(p) for p in (node.title, node.subtitle, node.note) if p)
        lines = [device.title, _(device.type.label), ", ".join(device.ips), ", ".join(device.macs),
                 ", ".join(filter(None, (_(device.presence.label), local_time(device.answered_at))))]
        if count := len(device.open_services):
            lines.append(plural(count, "{count} open service", "{count} open services"))
        return "\n".join(p for p in lines if p)

    def about(self, edge: Edge) -> str:
        a, b = self.graph.nodes.get(edge.a), self.graph.nodes.get(edge.b)
        ends = [f"{node.title if node else '?'} {short_port(port)}".strip() for node, port in (
            (a, edge.a_port if edge.layer is not Layer.MEMBERSHIP else ""), (b, edge.b_port))]
        return "\n".join([" - ".join(ends), f"{_(edge.layer.label)}, {_(edge.certainty.label)}",
                          *(str(m) for m in edge.evidence[:4])])

    def leaveEvent(self, event) -> None:
        self._over = None
        self.update()

    def _jump(self, point: QPointF) -> None:
        area, scale = self._map_area()
        x0, y0, _x1, _y1 = self.layout_.bounds()
        x, y = (point.x() - area.left()) / scale + x0, (point.y() - area.top()) / scale + y0
        self.origin = QPointF(self.width() / 2 - x * self.scale, self.height() / 2 - y * self.scale)
        self._untouched = False
        self._repaint()

    def wheelEvent(self, event) -> None:
        pixels, angle = event.pixelDelta(), event.angleDelta()
        if not pixels.isNull() and not event.modifiers() & Qt.KeyboardModifier.ControlModifier:
            self.origin += QPointF(pixels)        # A touchpad moves the map, a wheel changes the scale.
            self._untouched = False
            self._repaint()
        elif angle.y():
            self.zoom(1.0015 ** angle.y(), event.position())

    def contextMenuEvent(self, event) -> None:
        if key := self.node_at(QPointF(event.pos())):
            self.select(key)
            self.chosen.emit(self.graph.nodes[key].device_id or "")
            self.menu.emit(key, event.globalPos())

    # Keyboard

    def keyPressEvent(self, event) -> None:
        key = event.key()
        directions = {Qt.Key.Key_Left: (-1, 0), Qt.Key.Key_Right: (1, 0), Qt.Key.Key_Up: (0, -1),
                      Qt.Key.Key_Down: (0, 1)}
        if key in directions:
            self._walk(*directions[Qt.Key(key)])
        elif key in (Qt.Key.Key_Plus, Qt.Key.Key_Equal):
            self.zoom(1.25)
        elif key == Qt.Key.Key_Minus:
            self.zoom(0.8)
        elif key == Qt.Key.Key_0:
            self.fit()
        elif key in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.selected:
            self.center(self.selected)
            self.opened.emit(self.selected)
        elif key == Qt.Key.Key_Escape:
            self.select("")
            self.chosen.emit("")
        else:
            super().keyPressEvent(event)

    def _walk(self, dx: int, dy: int) -> None:
        """Select the nearest device in a direction, so that the map can be used without a pointer."""
        places = self.layout_.positions
        if not places:
            return
        if self.selected not in places:
            found = min(places, key=lambda k: (places[k][1], places[k][0]))
        else:
            x, y = places[self.selected]
            options = [(along + 2.5 * abs((px - x) * dy + (py - y) * dx), k) for k, (px, py) in places.items()
                       if (along := (px - x) * dx + (py - y) * dy) > 1]
            if not options:
                return
            found = min(options)[1]
        self.select(found)
        spot = self.to_view(*places[found])
        if not QRectF(40, 40, self.width() - 80, self.height() - 80).contains(spot):
            self.origin += QPointF(self.width() / 2, self.height() / 2) - spot
            self._untouched = False
        self.chosen.emit(self.graph.nodes[found].device_id or "")
        self._repaint()


def _distance(x: float, y: float, a: Point, b: Point) -> float:
    dx, dy = b[0] - a[0], b[1] - a[1]
    length = dx * dx + dy * dy
    part = 0.0 if not length else max(0.0, min(1.0, ((x - a[0]) * dx + (y - a[1]) * dy) / length))
    return math.hypot(x - a[0] - part * dx, y - a[1] - part * dy)


