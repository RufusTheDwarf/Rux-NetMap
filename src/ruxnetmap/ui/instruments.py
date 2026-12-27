"""Instruments of the summary pages: a strip of values, and the blocks below it."""
from __future__ import annotations

from collections.abc import Callable, Sequence
from typing import Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QFontMetrics, QPainter
from PySide6.QtWidgets import QGridLayout, QSizePolicy, QWidget

from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import Label, Pane, column, heading, line, row, tip


class Reading(QWidget):
    """One instrument of the strip: a value, what it measures, and what completes it."""

    def __init__(self, label: str, action: Callable[[], Any] | None = None):
        super().__init__()
        self.label, self._action = label, action
        self.value, self.detail, self.tone = "-", "", ""
        self._over = False
        if action is not None:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName(label)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self._measure()
        state.changed.connect(self._measure)

    def _measure(self) -> None:
        self._heights = [QFontMetrics(f).height() for f in (font(-0.5), font(8), font(-1))]
        self.setFixedHeight(sum(self._heights) + 26)
        self.update()

    def show_value(self, value: str, detail: str = "", tone: str = "") -> None:
        self.value, self.detail, self.tone = value, detail, tone
        self.setAccessibleDescription(f"{value} {detail}")
        self.setToolTip(tip(detail))
        self.update()

    def minimumSizeHint(self) -> QSize:
        return QSize(112, self.height())

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        if self._action is not None and (self._over or self.hasFocus()):
            painter.fillRect(self.rect(), color(t.raised, 130))
        left, room = 16, self.width() - 24
        y = 12
        painter.setFont(font(-0.5))
        painter.setPen(color(t.muted))
        painter.drawText(left, y + painter.fontMetrics().ascent(), painter.fontMetrics().elidedText(
            self.label, Qt.TextElideMode.ElideRight, room))
        y += self._heights[0]
        painter.setFont(font(8))
        painter.setPen(color({"alert": t.critical, "warn": t.high, "muted": t.muted}.get(self.tone, t.text)))
        painter.drawText(left, y + painter.fontMetrics().ascent(), self.value)
        y += self._heights[1]
        painter.setFont(font(-1))
        painter.setPen(color(t.muted))
        painter.drawText(left, y + painter.fontMetrics().ascent(), painter.fontMetrics().elidedText(
            self.detail, Qt.TextElideMode.ElideRight, room))

    def enterEvent(self, event) -> None:
        self._over = True
        self.update()

    def leaveEvent(self, event) -> None:
        self._over = False
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        if self._action is not None and event.button() == Qt.MouseButton.LeftButton:
            self._action()

    def keyPressEvent(self, event) -> None:
        if self._action is not None and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self._action()
        else:
            super().keyPressEvent(event)


def strip(readings: Sequence[Reading]) -> Pane:
    """The instruments side by side, separated by hairlines."""
    found = row(gap=0)
    for number, reading in enumerate(readings):
        if number:
            found.addWidget(line(vertical=True))
        found.addWidget(reading, 1)
    return Pane(found)


def block(title: str, *content: Any, note: str = "") -> Pane:
    head = row(heading(title, 0.5), None, Label(note, tone="muted", size=-1), gap=8)
    return Pane(column(head, 6, *content, None, margins=(16, 13, 16, 14), gap=0))


def board(*blocks: tuple[Pane, int]) -> QWidget:
    """Blocks on two columns, each one with the number of columns it uses, separated by hairlines."""
    grid = QGridLayout()
    grid.setContentsMargins(0, 0, 0, 0)
    grid.setSpacing(1)
    place = 0
    for found, width in blocks:
        place += place % 2 if width == 2 else 0
        grid.addWidget(found, place // 2, place % 2, 1, width)
        place += width
    grid.setColumnStretch(0, 1)
    grid.setColumnStretch(1, 1)
    area = QWidget()
    area.setProperty("rules", True)
    area.setLayout(grid)
    return area
