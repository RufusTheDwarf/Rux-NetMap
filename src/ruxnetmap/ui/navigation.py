"""The two permanent landmarks of the window: the list of pages and the title block at the bottom."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass

from PySide6.QtCore import QRect, QSize, Qt, Signal
from PySide6.QtGui import QFontMetrics, QPainter
from PySide6.QtWidgets import QSizePolicy, QWidget

from ruxnetmap.core.i18n import _
from ruxnetmap.ui import icons
from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import tip

WIDE, NARROW, ROW = 176, 46, 34


class Navigation(QWidget):
    """Pages with their pictogram and, when it is useful, a number that needs attention."""
    chosen = Signal(str)

    def __init__(self, entries: Sequence[tuple[str, str, str]]):
        super().__init__()
        self.entries = list(entries)       # identifier, title, icon
        self.counts: dict[str, tuple[int, str]] = {}      # number and colour of its mark
        self.current = self.entries[0][0]
        self.wide = True
        self._hover = -1
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Fixed, QSizePolicy.Policy.Expanding)
        self.setAccessibleName(_("Pages"))
        state.changed.connect(self.update)

    def sizeHint(self) -> QSize:
        return QSize(WIDE if self.wide else NARROW, 320)

    def set_wide(self, wide: bool) -> None:
        if wide != self.wide:
            self.wide = wide
            self.updateGeometry()
            self.update()

    def set_counts(self, counts: dict[str, tuple[int, str]]) -> None:
        self.counts = counts
        self.update()

    def choose(self, page: str) -> None:
        self.current = page
        self.setAccessibleDescription(next((_(t) for i, t, _icon in self.entries if i == page), ""))
        self.update()

    def _area(self, number: int) -> QRect:
        last = number == len(self.entries) - 1
        top = self.height() - ROW - 8 if last else 8 + number * ROW     # Settings stay at the bottom.
        return QRect(0, top, self.width(), ROW)

    def paintEvent(self, event) -> None:
        t = theme()
        painter = QPainter(self)
        painter.fillRect(self.rect(), color(t.panel))
        painter.fillRect(self.width() - 1, 0, 1, self.height(), color(t.line))
        for number, (page, title, name) in enumerate(self.entries):
            area = self._area(number)
            active = page == self.current
            if active:
                painter.fillRect(area.adjusted(0, 1, -1, -1), color(t.selection))
                painter.fillRect(0, area.top() + 1, 3, area.height() - 2, color(t.accent))
            elif number == self._hover:
                painter.fillRect(area.adjusted(0, 1, -1, -1), color(t.raised))
            icons.draw(painter, name, 14, area.center().y() - 9, 19, t.text if active else t.muted)
            count, ink = self.counts.get(page, (0, ""))
            if self.wide:
                painter.setFont(font(0.5, bold=active))
                painter.setPen(color(t.text))
                painter.drawText(area.adjusted(44, 0, -40, 0), int(Qt.AlignmentFlag.AlignVCenter), _(title))
                if count:
                    painter.setFont(font(-0.5))
                    painter.setPen(color(ink or t.muted))
                    painter.drawText(area.adjusted(0, 0, -14, 0), int(Qt.AlignmentFlag.AlignVCenter
                                                                     | Qt.AlignmentFlag.AlignRight), f"{count}")
            elif count and ink:
                painter.fillRect(32, area.top() + 7, 5, 5, color(ink))
        if self.hasFocus():
            painter.setPen(color(t.accent))
            index = [e[0] for e in self.entries].index(self.current)
            painter.drawRect(self._area(index).adjusted(4, 2, -5, -3))

    def _at(self, y: float) -> int:
        return next((n for n in range(len(self.entries)) if self._area(n).contains(5, int(y))), -1)

    def mouseMoveEvent(self, event) -> None:
        found = self._at(event.position().y())
        if found != self._hover:
            self._hover = found
            self.setCursor(Qt.CursorShape.PointingHandCursor if found >= 0 else Qt.CursorShape.ArrowCursor)
            self.setToolTip(tip(_(self.entries[found][1])) if found >= 0 and not self.wide else "")
            self.update()

    def leaveEvent(self, event) -> None:
        self._hover = -1
        self.update()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and (found := self._at(event.position().y())) >= 0:
            self.chosen.emit(self.entries[found][0])

    def keyPressEvent(self, event) -> None:
        step = {Qt.Key.Key_Down: 1, Qt.Key.Key_Up: -1}.get(Qt.Key(event.key()), 0)
        if not step:
            super().keyPressEvent(event)
            return
        index = [e[0] for e in self.entries].index(self.current)
        self.chosen.emit(self.entries[(index + step) % len(self.entries)][0])


@dataclass(slots=True)
class Field:
    """One box of the title block."""
    key: str
    label: str
    value: str = "-"
    detail: str = ""             # tooltip
    tone: str = ""               # "", muted, warn, alert, accent
    stretch: int = 1
    part: float = -1.0           # progress drawn under the value


class TitleBlock(QWidget):
    """Where, from where and when: the information that gives its meaning to everything above it.

    It borrows the title block of technical drawings, also printed on the exported maps and reports.
    """
    clicked = Signal(str)

    def __init__(self, fields: Sequence[Field]):
        super().__init__()
        self.fields = list(fields)
        self._hover = ""
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._measure()
        state.changed.connect(self._measure)

    def _measure(self) -> None:
        self._small, self._large = QFontMetrics(font(-1.5)), QFontMetrics(font(-0.5))
        self.setFixedHeight(self._small.height() + self._large.height() + 11)
        self.update()

    def show_field(self, key: str, value: str, *, detail: str = "", tone: str = "", part: float = -1.0) -> None:
        found = next(f for f in self.fields if f.key == key)
        if (found.value, found.detail, found.tone, found.part) != (value, detail, tone, part):
            found.value, found.detail, found.tone, found.part = value, detail, tone, part
            self.setAccessibleDescription(". ".join(f"{_(f.label)}: {f.value}" for f in self.fields))
            self.update()

    def _areas(self) -> list[tuple[Field, QRect]]:
        total = sum(f.stretch for f in self.fields)
        found, left = [], 0
        for number, field in enumerate(self.fields):
            right = self.width() if number == len(self.fields) - 1 else left + self.width() * field.stretch // total
            found.append((field, QRect(left, 0, right - left, self.height())))
            left = right
        return found

    def paintEvent(self, event) -> None:
        t = theme()
        painter = QPainter(self)
        painter.fillRect(self.rect(), color(t.window))
        painter.fillRect(0, 0, self.width(), 1, color(t.line))
        tones = {"muted": t.muted, "warn": t.high, "alert": t.critical, "accent": t.accent}
        for field, area in self._areas():
            if field.key == self._hover:
                painter.fillRect(area.adjusted(0, 1, 0, 0), color(t.raised, 120))
            if area.left():
                painter.fillRect(area.left(), 0, 1, area.height(), color(t.line))
            inner = area.adjusted(10, 5, -8, -4)
            painter.setFont(font(-1.5))
            painter.setPen(color(t.muted))
            painter.drawText(inner.left(), inner.top() + self._small.ascent(),
                             self._small.elidedText(_(field.label), Qt.TextElideMode.ElideRight, inner.width()))
            face = font(-0.5)
            painter.setFont(face)
            painter.setPen(color(tones.get(field.tone, t.text)))
            shown = QFontMetrics(face).elidedText(field.value, Qt.TextElideMode.ElideRight, inner.width())
            painter.drawText(inner.left(), inner.bottom() - self._large.descent(), shown)
            if field.part >= 0:
                painter.fillRect(area.left() + 1, area.bottom() - 2, area.width() - 1, 3, color(t.raised))
                done = round((area.width() - 1) * min(1.0, field.part))
                painter.fillRect(area.left() + 1, area.bottom() - 2, done, 3, color(t.accent))

    def mouseMoveEvent(self, event) -> None:
        found = next((f for f, area in self._areas() if area.contains(event.position().toPoint())), None)
        key = found.key if found else ""
        if key != self._hover:
            self._hover = key
            self.setCursor(Qt.CursorShape.PointingHandCursor if key else Qt.CursorShape.ArrowCursor)
            self.setToolTip(tip(found.detail or found.value) if found else "")
            self.update()

    def leaveEvent(self, event) -> None:
        self._hover = ""
        self.update()

    def mousePressEvent(self, event) -> None:
        if event.button() == Qt.MouseButton.LeftButton and self._hover:
            self.clicked.emit(self._hover)
