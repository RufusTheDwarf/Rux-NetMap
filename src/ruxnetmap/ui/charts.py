"""Small charts painted with the colours of the theme. Every value can be read, pointed at and copied."""
from __future__ import annotations

import math
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from PySide6.QtCore import QPointF, QRect, QRectF, QSize, Qt
from PySide6.QtGui import QFontMetrics, QPainter, QPainterPath, QPen
from PySide6.QtWidgets import QApplication, QMenu, QSizePolicy, QToolTip, QWidget

from ruxnetmap.core.i18n import _
from ruxnetmap.core.text import spreadsheet_safe
from ruxnetmap.ui import icons
from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import tip


def figure(value: float) -> str:
    """Grouped digits, one decimal when it means something, more for a small value."""
    if 0 < abs(value) < 1:
        return f"{value:.2g}"
    text = f"{value:,.0f}" if value == int(value) or abs(value) >= 100 else f"{value:,.1f}"
    return text.replace(",", "\u00a0")


def graduation(value: float, marks: Sequence[float]) -> str:
    """The same number of decimals on the whole axis, as many as its step needs."""
    step = marks[1] - marks[0] if len(marks) > 1 else 1.0
    places = next((n for n in range(5) if abs(round(step, n) - step) < step / 1000), 5)
    return f"{value:,.{places}f}".replace(",", "\u00a0") if value else "0"


def steps(high: float, count: int = 4) -> list[float]:
    """Round graduations from zero to at least `high`."""
    if high <= 0:
        return [0.0, 1.0]
    raw = high / count
    scale = 10 ** math.floor(math.log10(raw))
    size = next(m * scale for m in (1, 2, 2.5, 5, 10) if m * scale >= raw)
    if high >= 1 and size < 1 and high == int(high):
        size = 1.0
    return [size * n for n in range(math.ceil(high / size - 1e-9) + 1)]


class Chart(QWidget):
    """Common behaviour: theme, copy of the values as a table, description for screen readers."""

    def __init__(self, title: str):
        super().__init__()
        self.title = title
        self.setMouseTracking(True)
        self.setAccessibleName(title)
        state.changed.connect(self.update)

    def table(self) -> list[list[str]]:
        return []

    def _describe(self) -> None:
        self.setAccessibleDescription("; ".join(" ".join(r) for r in self.table()[1:30]))

    def contextMenuEvent(self, event) -> None:
        menu = QMenu(self)
        menu.addAction(icons.icon("copy", size=16), _("Copy the values"), lambda: QApplication.clipboard().setText(
            "\n".join("\t".join(str(spreadsheet_safe(c)) for c in r) for r in self.table())))
        menu.exec(event.globalPos())


@dataclass(frozen=True, slots=True)
class Bar:
    label: str
    value: float
    ink: str = ""                 # empty for the main series
    symbol: str = ""              # name of a pictogram
    severity: str = ""
    detail: str = ""
    action: Callable[[], Any] | None = None
    text: str = ""                # the value with its unit, when a number is not enough

    @property
    def shown(self) -> str:
        return self.text or figure(self.value)


class Bars(Chart):
    """Horizontal bars from zero, in the order given. A line leads somewhere when it has an action."""
    ROW = 25

    def __init__(self, title: str, *, label_width: int = 118):
        super().__init__(title)
        self.bars: list[Bar] = []
        self.label_width = label_width
        self._over = -1
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def show_bars(self, bars: Sequence[Bar]) -> None:
        self.bars = list(bars)
        self._over = -1
        self.setFixedHeight(max(1, len(self.bars)) * self.ROW)
        self._describe()
        self.update()

    def table(self) -> list[list[str]]:
        return [[self.title, _("Count")], *[[b.label, b.shown] for b in self.bars]]

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        high = max((b.value for b in self.bars), default=0) or 1
        face, digits = font(-0.5), font(-0.5)
        metrics, wide = QFontMetrics(face), QFontMetrics(digits)
        room = self.width() - self.label_width - max(
            (wide.horizontalAdvance(b.shown) for b in self.bars), default=0) - 16
        for number, bar in enumerate(self.bars):
            top = number * self.ROW
            if number == self._over and bar.action is not None:
                painter.fillRect(0, top, self.width(), self.ROW, color(t.raised, 140))
            left = 0
            if bar.symbol:
                icons.draw(painter, bar.symbol, 0, top + self.ROW / 2 - 8, 16, t.muted, width=1.3)
                left = 23
            elif bar.severity:
                left = int(icons.severity_bars(painter, 0, top + self.ROW / 2 - 5.5, bar.severity)) + 3
            painter.setFont(face)
            painter.setPen(color(t.text))
            area = QRect(left, top, self.label_width - left - 8, self.ROW)
            painter.drawText(area, int(Qt.AlignmentFlag.AlignVCenter),
                             metrics.elidedText(bar.label, Qt.TextElideMode.ElideRight, area.width()))
            length = max(2.0, room * bar.value / high) if bar.value else 0.0
            painter.setPen(Qt.PenStyle.NoPen)
            painter.setBrush(color(bar.ink or t.series[0]))
            if length:
                painter.drawPath(_bar(self.label_width, top + self.ROW / 2 - 4.5, length, 9))
            painter.setFont(digits)
            painter.setPen(color(t.muted))
            painter.drawText(QPointF(self.label_width + length + 7, top + self.ROW / 2 + wide.ascent() / 2 - 1),
                             bar.shown)

    def _at(self, y: float) -> int:
        number = int(y // self.ROW)
        return number if 0 <= number < len(self.bars) else -1

    def mouseMoveEvent(self, event) -> None:
        found = self._at(event.position().y())
        if found != self._over:
            self._over = found
            bar = self.bars[found] if found >= 0 else None
            self.setCursor(Qt.CursorShape.PointingHandCursor if bar and bar.action else Qt.CursorShape.ArrowCursor)
            self.setToolTip(tip(bar.detail or f"{bar.label}: {bar.shown}") if bar else "")
            self.update()

    def leaveEvent(self, event) -> None:
        self._over = -1
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        found = self._at(event.position().y())
        if event.button() == Qt.MouseButton.LeftButton and found >= 0 and (action := self.bars[found].action):
            action()


def _bar(x: float, y: float, w: float, h: float, r: float = 3.0) -> QPainterPath:
    """Square on the side of the axis, rounded at the end of the data."""
    r = min(r, w, h / 2)
    found = QPainterPath(QPointF(x, y))
    found.lineTo(x + w - r, y)
    found.quadTo(x + w, y, x + w, y + r)
    found.lineTo(x + w, y + h - r)
    found.quadTo(x + w, y + h, x + w - r, y + h)
    found.lineTo(x, y + h)
    found.closeSubpath()
    return found


@dataclass(frozen=True, slots=True)
class Series:
    name: str
    points: tuple[tuple[datetime, float | None], ...]      # None is an interruption: nothing was measured
    ink: str = ""


class Lines(Chart):
    """Values against time. The pointer reads every series at the nearest date."""

    def __init__(self, title: str, *, unit: str = "", height: int = 168):
        super().__init__(title)
        self.unit = unit
        self.series: list[Series] = []
        self._x = -1.0
        self.setMinimumHeight(height)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def sizeHint(self) -> QSize:
        return QSize(320, self.minimumHeight())

    def show_series(self, series: Sequence[Series]) -> None:
        self.series = list(series)
        self._describe()
        self.update()

    def table(self) -> list[list[str]]:
        dates = sorted({d for s in self.series for d, _v in s.points})
        values = [dict(s.points) for s in self.series]
        return [[_("Date"), *(s.name for s in self.series)], *[
            [f"{d.astimezone():%Y-%m-%d %H:%M:%S}", *("" if (v := found.get(d)) is None else figure(v)
                                                      for found in values)] for d in dates]]

    def _ink(self, number: int) -> str:
        t = theme()
        return self.series[number].ink or t.series[number % len(t.series)]

    def _plot(self) -> tuple[QRectF, list[float], list[datetime]]:
        values = [v for s in self.series for _d, v in s.points if v is not None]
        marks = steps(max(values, default=0))
        metrics = QFontMetrics(font(-1.5))
        left = max(metrics.horizontalAdvance(graduation(m, marks)) for m in marks) + 10
        top = 22 if len(self.series) > 1 or self.unit else 8
        area = QRectF(left, top, max(10, self.width() - left - 10), max(10, self.height() - top - 20))
        return area, marks, sorted({d for s in self.series for d, _v in s.points})

    @staticmethod
    def _place(moment: datetime, dates: list[datetime], area: QRectF) -> float:
        span = (dates[-1] - dates[0]).total_seconds()
        return area.left() + (
            area.width() * (moment - dates[0]).total_seconds() / span if span else area.width() / 2
        )

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        area, marks, dates = self._plot()
        small = font(-1.5)
        metrics = QFontMetrics(small)
        painter.setFont(small)
        for mark in marks:
            y = area.bottom() - area.height() * mark / marks[-1]
            painter.setPen(QPen(color(t.line, 160 if mark else 255), 1))
            painter.drawLine(QPointF(area.left(), round(y) + 0.5), QPointF(area.right(), round(y) + 0.5))
            painter.setPen(color(t.muted))
            painter.drawText(
                QRectF(0, y - 8, area.left() - 7, 16),
                int(Qt.AlignmentFlag.AlignRight | Qt.AlignmentFlag.AlignVCenter),
                graduation(mark, marks),
            )
        if self.unit:
            painter.drawText(QPointF(0, metrics.ascent()), self.unit)
        if not dates:
            return
        same_day = dates[0].astimezone().date() == dates[-1].astimezone().date()
        span = (dates[-1] - dates[0]).total_seconds()
        form = ("%H:%M:%S" if span < 300 else "%H:%M") if same_day else \
            "%Y-%m-%d %H:%M" if span < 3 * 86_400 else "%Y-%m-%d"
        ends = [(dates[0], Qt.AlignmentFlag.AlignLeft), (dates[-1], Qt.AlignmentFlag.AlignRight)] \
            if len(dates) > 1 else [(dates[0], Qt.AlignmentFlag.AlignHCenter)]
        for moment, side in ends:
            painter.drawText(QRectF(area.left(), area.bottom() + 5, area.width(), 14), int(side),
                             f"{moment.astimezone():{form}}")
        left = area.left() + (metrics.horizontalAdvance(self.unit) + 6 if self.unit else 0)
        near = self._nearest(dates, area)
        for number, series in enumerate(self.series):
            ink = color(self._ink(number))
            if len(self.series) > 1:
                painter.fillRect(QRectF(left, 7, 12, 3), ink)
                painter.setFont(font(-1))
                painter.setPen(color(t.muted))
                painter.drawText(QPointF(left + 17, 13), series.name)
                left += 17 + QFontMetrics(font(-1)).horizontalAdvance(series.name) + 16
            path, pen_down, spots = QPainterPath(), False, []
            for moment, value in series.points:
                if value is None:
                    pen_down = False
                    continue
                spot = QPointF(self._place(moment, dates, area), area.bottom() - area.height() * value / marks[-1])
                path.lineTo(spot) if pen_down else path.moveTo(spot)
                pen_down = True
                spots.append((moment, spot))
            painter.setBrush(Qt.BrushStyle.NoBrush)
            painter.setPen(QPen(ink, 2, Qt.PenStyle.SolidLine, Qt.PenCapStyle.RoundCap, Qt.PenJoinStyle.RoundJoin))
            painter.drawPath(path)
            painter.setPen(QPen(color(t.panel), 2))
            painter.setBrush(ink)
            dense = len(spots) > max(2, area.width() / 14)
            for moment, spot in spots:
                if not dense or moment == near:
                    painter.drawEllipse(spot, 4, 4)
        if near is not None:
            x = round(self._place(near, dates, area)) + 0.5
            painter.setPen(QPen(color(t.faint), 1, Qt.PenStyle.DotLine))
            painter.drawLine(QPointF(x, area.top()), QPointF(x, area.bottom()))

    def _nearest(self, dates: list[datetime], area: QRectF) -> datetime | None:
        if self._x < 0 or not dates:
            return None
        return min(dates, key=lambda d: abs(self._place(d, dates, area) - self._x))

    def mouseMoveEvent(self, event) -> None:
        area, _marks, dates = self._plot()
        self._x = event.position().x()
        near = self._nearest(dates, area)
        if near is not None:
            lines = [f"{near.astimezone():%Y-%m-%d %H:%M:%S}"]
            for series in self.series:
                value = dict(series.points).get(near)
                shown = "-" if value is None else f"{figure(value)} {self.unit}".strip()
                lines.append(f"{series.name}: {shown}" if series.name else shown)
            QToolTip.showText(event.globalPosition().toPoint(), tip("\n".join(lines)), self)
        self.update()

    def leaveEvent(self, event) -> None:
        self._x = -1.0
        QToolTip.hideText()
        self.update()
