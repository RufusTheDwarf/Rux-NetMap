"""Building blocks shared by every page. Text from the network is always displayed as plain text."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from html import escape
from typing import Any

from PySide6.QtCore import QPoint, QRect, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QFontMetrics, QKeySequence, QPainter, QPaintEvent, QTextOption
from PySide6.QtWidgets import (
    QAbstractSpinBox,
    QBoxLayout,
    QButtonGroup,
    QComboBox,
    QFrame,
    QGridLayout,
    QHBoxLayout,
    QLabel,
    QLayout,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QScrollArea,
    QSizePolicy,
    QToolButton,
    QVBoxLayout,
    QWidget,
)

from ruxnetmap.core.i18n import _
from ruxnetmap.core.query import QueryError, complete, parse
from ruxnetmap.ui import icons
from ruxnetmap.ui.theme import color, font, state, theme


def tip(text: Any) -> str:
    """Tooltip text. It is escaped because Qt would interpret markup found in the name of a device."""
    lines = escape(str(text)).replace("\n", "<br>")
    return f"<qt>{lines}</qt>" if lines else ""


def column(*items: Any, margins: tuple[int, int, int, int] = (0, 0, 0, 0), gap: int = 6) -> QVBoxLayout:
    return _fill(QVBoxLayout(), items, margins, gap)


def row(*items: Any, margins: tuple[int, int, int, int] = (0, 0, 0, 0), gap: int = 6) -> QHBoxLayout:
    return _fill(QHBoxLayout(), items, margins, gap)


def _fill(layout: Any, items: Iterable[Any], margins: tuple[int, int, int, int], gap: int) -> Any:
    """Widgets, layouts, a number of pixels, or None for a flexible space."""
    layout.setContentsMargins(*margins)
    layout.setSpacing(gap)
    for item in items:
        if item is None:
            layout.addStretch(1)
        elif isinstance(item, int):
            layout.addSpacing(item)
        elif isinstance(item, QLayout):
            layout.addLayout(item)
        else:
            layout.addWidget(item)
    return layout


def clear(layout: QLayout) -> None:
    while (item := layout.takeAt(0)) is not None:
        if (widget := item.widget()) is not None:
            widget.hide()
            widget.deleteLater()
        elif (inner := item.layout()) is not None:
            clear(inner)


class Pane(QFrame):
    """A plain surface. Panes are separated by hairlines, never by shadows."""

    def __init__(self, layout: QBoxLayout | QGridLayout | None = None, parent: QWidget | None = None):
        super().__init__(parent)
        self.setProperty("pane", True)
        if layout is not None:
            self.setLayout(layout)


def line(vertical: bool = False) -> QFrame:
    found = QFrame()
    found.setProperty("line", True)
    if vertical:
        found.setFixedWidth(1)
    else:
        found.setFixedHeight(1)
    return found


class Label(QLabel):
    """Plain text only. `tone` is muted, accent, warn or alert."""

    def __init__(self, text: Any = "", *, tone: str = "", mono: bool = False, bold: bool = False, size: float = 0,
                 wrap: bool = False, select: bool = False):
        super().__init__()
        self.setTextFormat(Qt.TextFormat.PlainText)
        self._style = (size, mono, bold)
        self.setFont(font(size, mono=mono, bold=bold))
        self.setWordWrap(wrap)
        self.tone(tone)
        if select:
            self.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
            self.setCursor(Qt.CursorShape.IBeamCursor)
        self.setText(str(text))
        state.changed.connect(self._restyle)

    def tone(self, tone: str) -> None:
        self.setProperty("tone", tone)
        self.style().unpolish(self)
        self.style().polish(self)

    def _restyle(self) -> None:
        size, mono, bold = self._style
        self.setFont(font(size, mono=mono, bold=bold))


class Elided(Label):
    """One line that shortens itself and keeps the complete text in its tooltip."""

    def __init__(self, text: Any = "", *, middle: bool = False, natural: bool = False, **style: Any):
        """`natural` takes the width of the text when there is room, instead of all the room."""
        self._full, self._mode = "", Qt.TextElideMode.ElideMiddle if middle else Qt.TextElideMode.ElideRight
        super().__init__("", **style)
        policy = QSizePolicy.Policy.Maximum if natural else QSizePolicy.Policy.Ignored
        self.setSizePolicy(policy, QSizePolicy.Policy.Preferred)
        self.setText(str(text))

    def setText(self, text: str) -> None:
        self._full = text.replace("\n", " ")
        self.setToolTip("")
        super().setText(self._full)
        self.update()

    def text(self) -> str:
        return self._full

    def minimumSizeHint(self) -> QSize:
        return QSize(24, super().minimumSizeHint().height())

    def paintEvent(self, event: QPaintEvent) -> None:
        metrics = self.fontMetrics()
        area = self.contentsRect()
        shown = metrics.elidedText(self._full, self._mode, area.width())
        wanted = tip(self._full) if shown != self._full else ""
        if self.toolTip() != wanted:
            self.setToolTip(wanted)
        painter = QPainter(self)
        painter.setFont(self.font())
        tones = {"muted": theme().muted, "accent": theme().accent, "alert": theme().critical, "warn": theme().high}
        painter.setPen(color(tones.get(str(self.property("tone") or ""), theme().text)))
        painter.drawText(area, int(self.alignment() | Qt.AlignmentFlag.AlignVCenter), shown)


class Code(QPlainTextEdit):
    """Exact text of a command or of an answer: fixed font, any line can be cut, height of its content."""

    def __init__(self, text: str = "", *, lines: int = 12):
        super().__init__()
        self._lines = lines
        self.setReadOnly(True)
        self.setWordWrapMode(QTextOption.WrapMode.WrapAnywhere)
        self.setVerticalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAsNeeded)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        self.setTabChangesFocus(True)
        self._restyle()
        self.setPlainText(text)
        state.changed.connect(self._restyle)

    def _restyle(self) -> None:
        self.setFont(font(-1, mono=True))
        self._fit()

    def setPlainText(self, text: str) -> None:
        super().setPlainText(text)
        self._fit()

    def _fit(self) -> None:
        metrics = self.fontMetrics()
        room = max(60, self.viewport().width() - 8)
        rows = sum(max(1, -(-metrics.horizontalAdvance(part) // room)) for part in self.toPlainText().split("\n"))
        self.setFixedHeight(min(self._lines, rows) * metrics.lineSpacing() + 16)

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        if event.size().width() != event.oldSize().width():
            self._fit()


def heading(text: Any, size: float = 1.5) -> Label:
    return Label(text, bold=True, size=size)


class Button(QPushButton):
    """`kind` is primary, danger or link."""

    def __init__(self, text: str, action: Callable[[], Any] | None = None, *, icon: str = "", kind: str = "",
                 tooltip: str = "", checkable: bool = False):
        super().__init__()
        self._icon = icon
        self.setText(text)
        self.setProperty("kind", kind)
        self.setCheckable(checkable)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setAutoDefault(False)
        if tooltip:
            self.setToolTip(tip(tooltip))
        if action is not None:
            self.clicked.connect(lambda *_: action())
        self._paint()
        state.changed.connect(self._paint)

    def setText(self, text: str) -> None:
        """An ampersand is a character of the text, not the mark of a shortcut."""
        text = text.strip().replace("&", "&&")
        super().setText(f" {text}" if self._icon and text else text)

    def _paint(self) -> None:
        if self._icon:
            t = theme()
            inks = {"primary": t.on_accent, "danger": t.critical, "link": t.accent}
            self.setIcon(icons.icon(self._icon, inks.get(self.property("kind"), t.text), 16))
            self.setIconSize(QSize(16, 16))


class IconButton(QToolButton):
    def __init__(self, name: str, tooltip: str, action: Callable[..., Any] | None = None, *,
                 checkable: bool = False, shortcut: str = "", size: int = 18):
        super().__init__()
        self._name, self._size = name, size
        self.setProperty("flat", True)
        self.setCheckable(checkable)
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFocusPolicy(Qt.FocusPolicy.TabFocus)
        self.setAccessibleName(tooltip)
        if shortcut:
            self.setShortcut(QKeySequence(shortcut))
            tooltip += f"  ({QKeySequence(shortcut).toString(QKeySequence.SequenceFormat.NativeText)})"
        self.setToolTip(tip(tooltip))
        if action is not None:
            (self.toggled if checkable else self.clicked).connect(
                (lambda on: action(on)) if checkable else (lambda *_: action()))
        self._paint()
        state.changed.connect(self._paint)

    def _paint(self) -> None:
        self.setIcon(icons.icon(self._name, size=self._size))
        self.setIconSize(QSize(self._size, self._size))


class Notice(QFrame):
    """A message inside a page: what happened and, when possible, the button that solves it."""

    def __init__(self, text: Any, kind: str = "info", action: tuple[str, Callable[[], Any]] | None = None):
        super().__init__()
        self._kind = kind
        self.label = Label(text, wrap=True, select=True)
        self.label.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Preferred)
        policy = QSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Minimum)
        policy.setHeightForWidth(True)
        self.setSizePolicy(policy)
        items: list[Any] = [24, self.label]
        if action is not None:
            items.append(Button(action[0], action[1], kind="link"))
        self.setLayout(row(*items, margins=(10, 7, 10, 7), gap=8))

    def paintEvent(self, event: QPaintEvent) -> None:
        t = theme()
        ink = {"info": t.accent, "warn": t.high, "alert": t.critical, "ok": t.accent}[self._kind]
        painter = QPainter(self)
        painter.fillRect(self.rect(), color(ink, 22))
        painter.fillRect(QRect(0, 0, 3, self.height()), color(ink))
        name = {"warn": "warning", "alert": "warning", "ok": "check"}.get(self._kind, "info")
        icons.draw(painter, name, 12, self.height() / 2 - 9, 18, ink)


class Empty(QWidget):
    """What to do when there is nothing to show yet."""

    def __init__(self, title: str, text: str = "", *actions: Button, icon: str = ""):
        super().__init__()
        self._icon = icon
        label = Label(text, tone="muted", wrap=True)
        label.setMaximumWidth(460)
        buttons = row(*actions, None, gap=8)
        inner = column(44 if icon else 0, heading(title, 2.5), label, 8, buttons, gap=6)
        self.setLayout(row(None, column(None, inner, None, None), None, margins=(24, 24, 24, 24)))

    def paintEvent(self, event: QPaintEvent) -> None:
        if self._icon and self.layout() is not None:
            first = self.findChild(QLabel)
            if first is not None:
                where = first.mapTo(self, QPoint(0, 0))
                icons.draw(QPainter(self), self._icon, where.x(), where.y() - 44, 34, theme().faint, width=1.3)


class KeyValues(QWidget):
    """Aligned pairs. Values can be selected and copied."""

    def __init__(self, pairs: Iterable[tuple[str, Any]] = (), *, mono: Iterable[str] = (), width: int = 118):
        super().__init__()
        self._grid = QGridLayout(self)
        self._grid.setContentsMargins(0, 0, 0, 0)
        self._grid.setHorizontalSpacing(10)
        self._grid.setVerticalSpacing(4)
        self._grid.setColumnMinimumWidth(0, width)
        self._grid.setColumnStretch(1, 1)
        self.show_pairs(pairs, mono)

    def show_pairs(self, pairs: Iterable[tuple[str, Any]], mono: Iterable[str] = ()) -> None:
        clear(self._grid)
        fixed = set(mono)
        for number, (name, value) in enumerate(pairs):
            title = Label(name, tone="muted", wrap=True)
            level = isinstance(value, (QLineEdit, QComboBox, QAbstractSpinBox))
            title.setAlignment((Qt.AlignmentFlag.AlignVCenter if level else Qt.AlignmentFlag.AlignTop)
                               | Qt.AlignmentFlag.AlignLeft)
            self._grid.addWidget(title, number, 0)
            if not isinstance(value, QWidget):
                value = Label(value, mono=name in fixed, wrap=True, select=True)
            self._grid.addWidget(value, number, 1)


class Choices(QWidget):
    """Exclusive options side by side, or on several lines of a grid."""
    changed = Signal(str)

    def __init__(self, options: Iterable[tuple[str, str]], current: str = "", *, columns: int = 0):
        super().__init__()
        self._group = QButtonGroup(self)
        self._group.setExclusive(True)
        self._keys: list[str] = []
        self._buttons: dict[str, Button] = {}
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(0)
        for number, (key, text) in enumerate(options):
            button = Button(text, checkable=True)
            button.setProperty("segment", True)
            self._group.addButton(button, number)
            self._keys.append(key)
            self._buttons[key] = button
            grid.addWidget(button, number // columns if columns else 0, number % columns if columns else number)
        chosen = current if current in self._buttons else next(iter(self._buttons), "")
        if chosen:
            self._buttons[chosen].setChecked(True)
        self._group.idClicked.connect(lambda number: self.changed.emit(self._keys[number]))
        if not columns:
            self.setSizePolicy(QSizePolicy.Policy.Maximum, QSizePolicy.Policy.Fixed)

    @property
    def current(self) -> str:
        return self._keys[self._group.checkedId()] if self._keys else ""

    def choose(self, key: str) -> None:
        if key in self._buttons and key != self.current:
            self._buttons[key].setChecked(True)
            self.changed.emit(key)

    def rename(self, key: str, text: str) -> None:
        self._buttons[key].setText(text)


class SearchBox(QLineEdit):
    """Search language with completion. An invalid text is shown as such and changes nothing."""
    searched = Signal(object)      # Query

    def __init__(self, placeholder: str = "", *, devices: Callable[[], Iterable[Any]] = tuple):
        super().__init__()
        self._devices = devices
        self.setPlaceholderText(placeholder or _("Search, for example vendor:Synology port:443"))
        self.setClearButtonEnabled(True)
        self.setAccessibleName(_("Search"))
        self._mark = QAction(self)
        self.addAction(self._mark, QLineEdit.ActionPosition.LeadingPosition)
        self._delay = QTimer(self, singleShot=True, interval=160)
        self._delay.timeout.connect(self._search)
        self.textEdited.connect(self._edited)
        self.textChanged.connect(lambda text: None if text else self._search())
        self.returnPressed.connect(self._search)
        self._list = QListWidget(self)
        self._list.setWindowFlags(Qt.WindowType.ToolTip)
        self._list.setFocusPolicy(Qt.FocusPolicy.NoFocus)
        self._list.setFont(font(mono=True))
        self._list.itemClicked.connect(lambda item: self._accept(item.text()))
        self._list.hide()
        self._paint()
        state.changed.connect(self._paint)

    def _paint(self) -> None:
        self._mark.setIcon(icons.icon("search", theme().muted, 16))
        t = theme()
        self._list.setStyleSheet(f"QListWidget {{ border: 1px solid {t.line}; background: {t.panel}; }}")

    def set_query(self, text: str) -> None:
        self._list.hide()
        self.setText(text)
        self._search()

    def _edited(self) -> None:
        self._delay.start()
        self._suggest()

    def _search(self) -> None:
        self._delay.stop()
        try:
            query = parse(self.text())
        except QueryError as exc:
            self.setProperty("state", "error")
            self.setToolTip(tip(exc))
        else:
            self.setProperty("state", "")
            self.setToolTip("")
            self.searched.emit(query)
        self.style().unpolish(self)
        self.style().polish(self)

    def _suggest(self) -> None:
        text = self.text()
        found = complete(text, self._devices())[:9] if text and self.cursorPosition() == len(text) else []
        self._list.clear()
        if not found or (len(found) == 1 and text.endswith(found[0])):
            self._list.hide()
            return
        self._list.addItems(found)
        metrics = QFontMetrics(self._list.font())
        width = max(metrics.horizontalAdvance(t) for t in found) + 34
        self._list.setGeometry(QRect(self.mapToGlobal(QPoint(24, self.height() + 2)),
                                     QSize(max(180, width), len(found) * (metrics.height() + 7) + 6)))
        self._list.show()

    def _accept(self, value: str) -> None:
        text = self.text()
        cut = max(text.rfind(c) for c in " :,") + 1
        if value.endswith(":") and text[cut:cut + 1] == "-":
            cut += 1
        self.setText(text[:cut] + value + ("" if value.endswith(":") else " "))
        self._list.hide()
        self._edited()

    def keyPressEvent(self, event) -> None:
        if self._list.isVisible():
            key = event.key()
            if key in (Qt.Key.Key_Down, Qt.Key.Key_Up):
                step = 1 if key == Qt.Key.Key_Down else -1
                self._list.setCurrentRow((self._list.currentRow() + step) % self._list.count())
                return
            if key in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Tab) and self._list.currentRow() >= 0:
                self._accept(self._list.currentItem().text())
                return
            if key == Qt.Key.Key_Escape:
                self._list.hide()
                return
        elif event.key() == Qt.Key.Key_Escape and self.text():
            self.clear()
            return
        super().keyPressEvent(event)

    def focusOutEvent(self, event) -> None:
        self._list.hide()
        super().focusOutEvent(event)


def measured(content: QWidget, width: int = 780) -> QWidget:
    """A readable width for texts and forms, whatever the size of the window."""
    content.setMaximumWidth(width)
    layout = row(gap=0)
    layout.addWidget(content, 100)
    layout.addStretch(1)
    holder = QWidget()
    holder.setLayout(layout)
    return holder


def scroll(content: QWidget) -> QScrollArea:
    """A vertical scroll area that follows the width of its content."""
    found = QScrollArea()
    found.setWidgetResizable(True)
    found.setFrameShape(QFrame.Shape.NoFrame)
    found.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
    found.setWidget(content)
    found.viewport().setAutoFillBackground(False)
    content.setAutoFillBackground(False)
    return found
