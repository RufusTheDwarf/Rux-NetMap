"""Dense tables for thousands of rows. Only the visible cells are painted."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from typing import Any

from PySide6.QtCore import QAbstractTableModel, QModelIndex, QPersistentModelIndex, QRect, QSize, Qt, Signal
from PySide6.QtGui import QFontMetrics, QKeySequence, QPainter
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QHeaderView,
    QMenu,
    QStyle,
    QStyledItemDelegate,
    QStyleOptionViewItem,
    QTableView,
)

from ruxnetmap.core.i18n import _
from ruxnetmap.core.inventory import Device, DeviceType, Presence
from ruxnetmap.core.model import Level, Severity
from ruxnetmap.core.text import spreadsheet_safe
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.ui import icons
from ruxnetmap.ui.icons import MARKS
from ruxnetmap.ui.preferences import Preferences
from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import tip

Index = QModelIndex | QPersistentModelIndex
ROWS = {"compact": 25, "comfortable": 32}
PAD = 8


@dataclass(frozen=True, slots=True)
class Column:
    """`value` gives what the kind of cell understands: a text, a number, a device, a severity…"""
    key: str
    title: str
    value: Callable[[Any], Any]
    kind: str = "text"            # text, number, device, type, presence, severity, level, verdict, meter, raw
    width: int = 120
    sort: Callable[[Any], Any] | None = None
    tip: Callable[[Any], Any] | None = None
    hidden: bool = False
    muted: bool = False


def text_of(value: Any) -> str:
    """The same words in the cell, in the clipboard and for a screen reader."""
    if value is None:
        return ""
    if isinstance(value, Device):
        return value.title
    if isinstance(value, (Presence, DeviceType, Severity, Level, Verdict)):
        return _(value.label)
    if isinstance(value, float):
        return f"{value:.1f}"
    return str(value)


class TableModel(QAbstractTableModel):
    def __init__(self, columns: Sequence[Column], key: Callable[[Any], Any]):
        super().__init__()
        self.columns, self.key = list(columns), key
        self.rows: list[Any] = []

    def rowCount(self, parent: Index = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent: Index = QModelIndex()) -> int:  # noqa: B008
        return 0 if parent.isValid() else len(self.columns)

    def data(self, index: Index, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if not index.isValid() or not 0 <= index.row() < len(self.rows):
            return None
        item, column = self.rows[index.row()], self.columns[index.column()]
        if role in (Qt.ItemDataRole.DisplayRole, Qt.ItemDataRole.AccessibleTextRole):
            value = column.value(item)
            return text_of(value[1] if column.kind == "meter" and value else value)
        if role == Qt.ItemDataRole.ToolTipRole and column.tip is not None:
            return tip(column.tip(item) or "")
        if role == Qt.ItemDataRole.UserRole:
            return item
        return None

    def headerData(self, section: int, orientation: Qt.Orientation, role: int = Qt.ItemDataRole.DisplayRole) -> Any:
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                return _(self.columns[section].title)
            if role == Qt.ItemDataRole.TextAlignmentRole:
                side = Qt.AlignmentFlag.AlignRight if self.columns[section].kind == "number" \
                    else Qt.AlignmentFlag.AlignLeft
                return int(side | Qt.AlignmentFlag.AlignVCenter)
        return None


class Cells(QStyledItemDelegate):
    """Paints every kind of cell. The colour of a mark is always accompanied by a shape or a word."""

    def __init__(self, table: Table):
        super().__init__(table)
        self.table = table

    def sizeHint(self, option: QStyleOptionViewItem, index: Index) -> QSize:
        return QSize(self.table.model_.columns[index.column()].width, self.table.row_height)

    def paint(self, painter: QPainter, option: QStyleOptionViewItem, index: Index) -> None:
        t = theme()
        area: QRect = option.rect
        item = self.table.model_.rows[index.row()]
        column = self.table.model_.columns[index.column()]
        selected = bool(option.state & QStyle.StateFlag.State_Selected)
        if selected:
            painter.fillRect(area, color(t.selection))
        elif index.row() == self.table.hovered:
            painter.fillRect(area, color(t.raised, 150))
        painter.fillRect(area.left(), area.bottom(), area.width(), 1, color(t.line, 120))
        if selected and index.column() == self.table.first_column():
            painter.fillRect(area.left(), area.top(), 2, area.height(), color(t.accent))
        value = column.value(item)
        middle = area.center().y()
        left = area.left() + PAD
        right = area.right() - PAD + 1
        ink = t.muted if column.muted else t.text
        kind = column.kind
        if value is None or value == "":
            return
        if kind == "device":
            absent = value.presence is not Presence.OBSERVED
            icons.device_symbol(painter, value.type, left, middle - 8, 17, t.muted if absent else t.text)
            left += 25
            ink = t.muted if absent else t.text
        elif kind == "type":
            icons.device_symbol(painter, value, left, middle - 8, 17, t.muted)
            left += 25
        elif kind == "presence":
            icons.presence_mark(painter, left, middle - 4, value)
            left += 16
        elif kind == "severity":
            left += int(icons.severity_bars(painter, left, middle - 5, value)) + 4
        elif kind == "level":
            score = {Level.CONFIRMED: 4, Level.HIGH: 3, Level.PROBABLE: 2, Level.LOW: 1}.get(value, 0)
            for rank in range(4):
                painter.fillRect(left + rank * 6, middle + 1, 4, 3,
                                 color(t.level(value) if rank < score else t.line))
            left += 30
        elif kind == "verdict":
            name, tone = MARKS[value]
            icons.draw(painter, name, left - 2, middle - 8, 16, getattr(t, tone), width=1.8)
            left += 20
        elif kind == "meter":
            part, value = value
            width = max(30, min(90, area.width() - 70))
            painter.fillRect(left, middle - 1, width, 4, color(t.raised))
            painter.fillRect(left, middle - 1, round(width * max(0.0, min(1.0, part))), 4, color(t.accent))
            left += width + 8
        shown = text_of(value)
        # The digits of the interface font have one width, so addresses and dates are aligned without a fixed font.
        face, metrics = self.table.raw if kind == "raw" else self.table.sans
        painter.setFont(face)
        painter.setPen(color(ink))
        flags = Qt.AlignmentFlag.AlignVCenter | (Qt.AlignmentFlag.AlignRight if kind == "number"
                                                 else Qt.AlignmentFlag.AlignLeft)
        cell = QRect(left, area.top(), max(0, right - left), area.height() - 1)
        if metrics.horizontalAdvance(shown) > cell.width():
            shown = metrics.elidedText(shown, Qt.TextElideMode.ElideRight, cell.width())
        painter.drawText(cell, int(flags), shown)


class Table(QTableView):
    """Selection survives a refresh because rows are recognised by their key, not by their position."""
    chosen = Signal(object)         # the current row, or None
    opened = Signal(object)         # double click or Enter

    def __init__(self, name: str, columns: Sequence[Column], key: Callable[[Any], Any], prefs: Preferences, *,
                 sort: str = "", descending: bool = False, multiple: bool = True, empty: str = "",
                 menu: Callable[[list[Any], QMenu], None] | None = None):
        super().__init__()
        self.name, self.prefs, self.empty, self._menu = name, prefs, empty, menu
        self.model_ = TableModel(columns, key)
        self.hovered = -1
        self._restoring = False
        self.setModel(self.model_)
        self.setItemDelegate(Cells(self))
        self.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection if multiple
                              else QAbstractItemView.SelectionMode.SingleSelection)
        self.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.setShowGrid(False)
        self.setWordWrap(False)
        self.setMouseTracking(True)
        self.setTabKeyNavigation(False)
        self.setHorizontalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.setVerticalScrollMode(QAbstractItemView.ScrollMode.ScrollPerPixel)
        self.verticalHeader().hide()
        self.verticalHeader().setSectionResizeMode(QHeaderView.ResizeMode.Fixed)
        self.verticalHeader().setMinimumSectionSize(18)
        header = self.horizontalHeader()
        header.setHighlightSections(False)
        header.setSectionsMovable(True)
        header.setStretchLastSection(True)
        header.setSortIndicatorShown(True)
        header.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        header.customContextMenuRequested.connect(self._choose_columns)
        header.sectionClicked.connect(self._sort_by)
        header.sectionResized.connect(lambda *_: self._remember())
        saved = prefs["columns"].get(name, {})
        for number, column in enumerate(columns):
            width, hidden = saved.get(column.key, (column.width, column.hidden))
            header.resizeSection(number, int(width))
            self.setColumnHidden(number, bool(hidden))
        self._sort = (next((i for i, c in enumerate(columns) if c.key == sort), 0), descending)
        header.setSortIndicator(self._sort[0], Qt.SortOrder.DescendingOrder if descending
                                else Qt.SortOrder.AscendingOrder)
        self.entered.connect(self._hover)
        self.doubleClicked.connect(lambda index: self.opened.emit(self.model_.rows[index.row()]))
        self.selectionModel().selectionChanged.connect(self._selected)
        self._restyle()
        state.changed.connect(self._restyle)

    # Appearance

    def _restyle(self) -> None:
        self.sans, self.raw = ((f, QFontMetrics(f)) for f in (font(), font(mono=True)))
        self.row_height = max(ROWS.get(self.prefs["rows"], 25), self.sans[1].height() + 8)
        self.verticalHeader().setDefaultSectionSize(self.row_height)
        self.viewport().update()

    def first_column(self) -> int:
        header = self.horizontalHeader()
        return next((header.logicalIndex(i) for i in range(header.count())
                     if not header.isSectionHidden(header.logicalIndex(i))), 0)

    def _hover(self, index: QModelIndex) -> None:
        self._mark(index.row())

    def _mark(self, row: int) -> None:
        previous, self.hovered = self.hovered, row
        for number in {previous, row} - {-1}:
            self.viewport().update(0, self.rowViewportPosition(number), self.viewport().width(), self.row_height)

    def leaveEvent(self, event) -> None:
        self._mark(-1)
        super().leaveEvent(event)

    def paintEvent(self, event) -> None:
        super().paintEvent(event)
        if not self.model_.rows and self.empty:
            painter = QPainter(self.viewport())
            painter.setPen(color(theme().muted))
            painter.setFont(self.sans[0])
            painter.drawText(self.viewport().rect().adjusted(24, 24, -24, -24),
                             int(Qt.AlignmentFlag.AlignTop | Qt.AlignmentFlag.AlignLeft)
                             | int(Qt.TextFlag.TextWordWrap), _(self.empty))

    # Content

    @property
    def rows(self) -> list[Any]:
        return self.model_.rows

    def set_rows(self, rows: Iterable[Any]) -> None:
        kept = {self.model_.key(r) for r in self.selected()}
        current = self.current()
        here = self.model_.key(current) if current is not None else None
        offset = self.verticalScrollBar().value()
        self._restoring = True
        self.model_.beginResetModel()
        self.model_.rows = self._ordered(rows)
        self.model_.endResetModel()
        self.hovered = -1
        self._select(kept, here)
        self.verticalScrollBar().setValue(offset)
        self._restoring = False
        after = self.current()
        if (self.model_.key(after) if after is not None else None) != here:
            self.chosen.emit(after)

    def _ordered(self, rows: Iterable[Any]) -> list[Any]:
        number, descending = self._sort
        column = self.model_.columns[number]
        order = column.sort or (lambda r: text_of(column.value(r)).casefold())
        known: list[tuple[Any, Any]] = []
        unknown: list[tuple[Any, Any]] = []
        for item in rows:
            value = order(item)
            (unknown if value is None or value == "" else known).append((value, item))
        known.sort(key=lambda pair: pair[0], reverse=descending)
        return [item for _value, item in (*known, *unknown)]      # Missing values stay at the end.

    def _sort_by(self, number: int) -> None:
        self._sort = (number, not self._sort[1] if number == self._sort[0] else False)
        self.horizontalHeader().setSortIndicator(number, Qt.SortOrder.DescendingOrder if self._sort[1]
                                                 else Qt.SortOrder.AscendingOrder)
        self.set_rows(self.rows)

    # Selection

    def current(self) -> Any:
        index = self.currentIndex()
        chosen = self.selectionModel().selectedRows()
        if index.isValid() and any(i.row() == index.row() for i in chosen):
            return self.rows[index.row()]
        return self.rows[chosen[0].row()] if chosen else None

    def selected(self) -> list[Any]:
        return [self.rows[i.row()] for i in sorted(self.selectionModel().selectedRows(), key=lambda i: i.row())
                if i.row() < len(self.rows)]

    def select(self, key: Any) -> bool:
        """Choose one row by its key and show it."""
        self._restoring = True
        self.clearSelection()
        found = self._select({key}, key)
        self._restoring = False
        if found:
            self.scrollTo(self.currentIndex())
        return found

    def _select(self, keys: set[Any], current: Any) -> bool:
        from PySide6.QtCore import QItemSelection, QItemSelectionModel
        model, selection, here = self.model_, QItemSelection(), QModelIndex()
        for number, item in enumerate(model.rows):
            if (found := model.key(item)) in keys:
                index = model.index(number, 0)
                selection.select(index, model.index(number, len(model.columns) - 1))
                if found == current:
                    here = index
        flags = QItemSelectionModel.SelectionFlag
        if here.isValid():
            self.selectionModel().setCurrentIndex(here, flags.NoUpdate)
        self.selectionModel().select(selection, flags.ClearAndSelect)
        return bool(selection.count())

    def _selected(self, *_args: Any) -> None:
        if not self._restoring:
            self.chosen.emit(self.current())

    def keyPressEvent(self, event) -> None:
        if event.matches(QKeySequence.StandardKey.Copy):
            self.copy()
        elif event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter) and self.current() is not None:
            self.opened.emit(self.current())
        else:
            super().keyPressEvent(event)

    def copy(self) -> None:
        """Copy the visible columns of the selected rows, ready for a spreadsheet."""
        header = self.horizontalHeader()
        shown = [header.logicalIndex(i) for i in range(header.count())
                 if not header.isSectionHidden(header.logicalIndex(i))]
        columns = [self.model_.columns[i] for i in shown]
        lines = ["\t".join(_(c.title) for c in columns)]
        lines += ["\t".join(spreadsheet_safe(" ".join(text_of(self._cell(c, r)).split())) for c in columns)
                  for r in self.selected()]
        QApplication.clipboard().setText("\n".join(lines))

    @staticmethod
    def _cell(column: Column, item: Any) -> Any:
        value = column.value(item)
        return value[1] if column.kind == "meter" and value else value

    def contextMenuEvent(self, event) -> None:
        rows = self.selected()
        if not rows:
            return
        menu = QMenu(self)
        if self._menu is not None:
            self._menu(rows, menu)
        if menu.actions():
            menu.addSeparator()
        menu.addAction(icons.icon("copy"), _("Copy the selected rows"), self.copy)
        menu.exec(event.globalPos())

    # Columns

    def _choose_columns(self, position) -> None:
        menu = QMenu(self)
        for number, column in enumerate(self.model_.columns):
            action = menu.addAction(_(column.title))
            action.setCheckable(True)
            action.setChecked(not self.isColumnHidden(number))
            action.setEnabled(number != 0)
            action.toggled.connect(lambda on, n=number: self._show_column(n, on))
        menu.exec(self.horizontalHeader().mapToGlobal(position))

    def _show_column(self, number: int, on: bool) -> None:
        self.setColumnHidden(number, not on)
        self._remember()

    def _remember(self) -> None:
        header = self.horizontalHeader()
        saved = dict(self.prefs["columns"])
        saved[self.name] = {c.key: [header.sectionSize(i) if not self.isColumnHidden(i) else c.width,
                                    self.isColumnHidden(i)] for i, c in enumerate(self.model_.columns)}
        self.prefs.later("columns", saved)
