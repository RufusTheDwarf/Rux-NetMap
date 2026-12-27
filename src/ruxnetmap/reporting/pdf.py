"""A4 sheets drawn with Qt from the same content, each one with its title block.

The sheets are first composed as lists of simple orders, because every sheet shows their total
number. They are then painted in one pass. Nothing here runs an event loop, so a report can be
written from a worker thread of an interface as well as from a program without any window.
"""
from __future__ import annotations

import re
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from itertools import pairwise, takewhile

from PySide6.QtCore import QBuffer, QByteArray, QCoreApplication, QIODevice, QMarginsF
from PySide6.QtGui import QFontDatabase, QGuiApplication, QPageLayout, QPageSize, QPainter, QPdfWriter

from ruxnetmap import config
from ruxnetmap.brand import LIGHT, bars
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import _
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.reporting import outline, typeset
from ruxnetmap.reporting.html import INKS, MARKS
from ruxnetmap.reporting.model import (
    SEVERITIES,
    Block,
    Cell,
    Claim,
    Document,
    Facts,
    Figure,
    Heading,
    Matrix,
    Nature,
    Section,
    Span,
    Table,
    Text,
    number,
    plain,
    spans,
)
from ruxnetmap.reporting.outline import Entry, Link, Place
from ruxnetmap.reporting.typeset import Face, Line, Piece, Type, mark_width

Size = tuple[float, float]
PORTRAIT, LANDSCAPE = (595.0, 842.0), (842.0, 595.0)
LEFT, RIGHT, TOP, FOOT = 46.0, 40.0, 50.0, 22.0
GAP = 8.0                       # between two columns
READING = 470.0                 # longest line of a text
SLIM = 24.0                     # height of the reduced title block
WIDTH = PORTRAIT[0] - LEFT - RIGHT
FULL = PORTRAIT[1] - FOOT - SLIM - 12 - TOP      # height for the content of a sheet after the first one
CAPTION = 56.0                  # title and note of a drawing
INTRODUCTION = 160.0            # texts that stay with the table or the drawing that they announce
CASE, ROW = 116.0, 17.0         # one case of a matrix
BODY, CELL, NOTE, LABEL, TITLE = Face(8.6), Face(7.4), Face(7.4), Face(5.8), Face(9.4, True)


@dataclass(slots=True)
class Sheet:
    size: Size
    part: str = ""
    orders: list[Callable[[QPainter], None]] = field(default_factory=list)


def render(report: Document, fmt: str, cancel: Cancel) -> bytes:
    with _application():
        data = QByteArray()
        buffer = QBuffer(data)
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        writer = QPdfWriter(buffer)
        writer.setResolution(typeset.DPI)
        writer.setPageLayout(_layout(PORTRAIT))
        writer.setTitle(f"{report.title}, {report.subject}")
        writer.setCreator(f"{config.APP} {config.VERSION}")
        if report.author and hasattr(writer, "setAuthor"):      # Since Qt 6.9.
            writer.setAuthor(report.author)
        book = _Composer(report, writer, cancel)
        book.compose()
        _paint(book, writer, cancel)
        buffer.close()
        links = [Link(sheet, area, book.anchors[target[1:]] if target.startswith("#") else target)
                 for sheet, area, target in book.links]
        return outline.complete(bytes(data.data()), [s.size[1] for s in book.sheets], links, book.entries,
                                report.language)


@contextmanager
def _application() -> Iterator[None]:
    """Fonts need an application object. An existing one is used as it is, a temporary one leaves no trace."""
    known = QCoreApplication.instance()
    if known is not None and not isinstance(known, QGuiApplication):
        raise RuxError("This program runs without graphical functions, which the PDF format needs. Choose the HTML "
                       "format.")
    # Windows needs no display server, and only its own platform knows the fonts of the system.
    arguments = [config.APP] if sys.platform == "win32" else [config.APP, "-platform", "offscreen"]
    own = QGuiApplication(arguments) if known is None else None
    try:
        if "B612 Mono" not in QFontDatabase.families():
            for file in sorted((config.DATA / "fonts").glob("*.ttf")):
                QFontDatabase.addApplicationFont(str(file))
        yield
    finally:
        if own is not None:
            own.shutdown()      # This process can still create the application it needs later.


def _layout(size: Size) -> QPageLayout:
    side = QPageLayout.Orientation.Landscape if size[0] > size[1] else QPageLayout.Orientation.Portrait
    return QPageLayout(QPageSize(QPageSize.PageSizeId.A4), side, QMarginsF(0, 0, 0, 0))


def _paint(book: _Composer, writer: QPdfWriter, cancel: Cancel) -> None:
    painter = QPainter(writer)
    try:
        for index, sheet in enumerate(book.sheets):
            cancel.check()
            if index:
                writer.setPageLayout(_layout(sheet.size))
                writer.newPage()
            for order in (*sheet.orders, *book.surround(index)):
                order(painter)
    finally:
        painter.end()


class _Composer:
    """Turns the blocks into orders, sheet after sheet, from the top to the bottom."""

    def __init__(self, report: Document, device: QPdfWriter, cancel: Cancel):
        self.report, self.cancel, self.type = report, cancel, Type(device)
        self.known = report.anchors
        self.sheets: list[Sheet] = []
        self.anchors: dict[str, Place] = {}
        self.links: list[tuple[int, tuple[float, float, float, float], str]] = []
        self.entries: list[Entry] = []
        self.late: list[Figure] = []
        self.following: Block | None = None
        self.grids: tuple[Table, _Grid] | None = None
        self.part = ""
        self.y = TOP
        inner = WIDTH * 0.28 - 12
        facts = [(f.label, self.type.wrap(f.value, inner, CELL)[:3]) for f in report.about]
        # The complete title block of the first sheet: rows of three facts, each one with its height.
        self.block = [(facts[i:i + 3], max(len(lines) for _label, lines in facts[i:i + 3]) * 9.6 + 13.5)
                      for i in range(0, len(facts), 3)]
        self.sheet()

    # Sheets

    def sheet(self, size: Size = PORTRAIT) -> None:
        self.cancel.check()
        self.sheets.append(Sheet(size, self.part))
        self.y = TOP

    @property
    def width(self) -> float:
        return self.sheets[-1].size[0] - LEFT - RIGHT

    @property
    def bottom(self) -> float:
        block = sum(height for _row, height in self.block) if len(self.sheets) == 1 else SLIM
        return self.sheets[-1].size[1] - FOOT - block - 12

    def room(self, height: float) -> None:
        """Start a new sheet when this height does not fit."""
        if self.y + height > self.bottom and self.y > TOP:
            self.sheet()

    @property
    def here(self) -> Place:
        return Place(len(self.sheets) - 1, self.y)

    # Orders

    def order(self, stroke: Callable[..., None], **options: object) -> None:
        self.sheets[-1].orders.append(partial(stroke, **options))

    def line(self, x: float, y: float, x2: float, y2: float, ink: str = LIGHT.line, size: float = 0.5,
             dash: tuple[float, ...] = ()) -> None:
        self.order(typeset.line, x=x, y=y, x2=x2, y2=y2, ink=ink, size=size, dash=dash)

    def rule(self, width: float = 0.0, ink: str = LIGHT.line, size: float = 0.5) -> None:
        self.line(LEFT, self.y, LEFT + (width or self.width), self.y, ink, size)

    def fill(self, x: float, y: float, w: float, h: float, ink: str) -> None:
        self.order(typeset.fill, x=x, y=y, w=w, h=h, ink=ink)

    def frame(self, x: float, y: float, w: float, h: float, ink: str = LIGHT.text, size: float = 0.6) -> None:
        self.order(typeset.frame, x=x, y=y, w=w, h=h, ink=ink, size=size)

    def write(self, pieces: Line, x: float, y: float, right: float | None = None, *, ruled: bool = False) -> None:
        """One line of text. `y` is its baseline. It ends at `right` when this is given.

        A link is underlined, unless a rule already follows this text.
        """
        if right is not None and pieces:
            end = pieces[-1]
            x = right - end.x - mark_width(end.mark, end.face) - self.type.width(end.text.rstrip(" "), end.face)
        for p in pieces:
            left, text = x + p.x, p.text.rstrip(" ")
            if p.mark:
                self._mark(p.mark, left, y, p.face.size)
                left += mark_width(p.mark, p.face)
            if text:
                self.order(typeset.text, x=left, y=y, content=text, face=p.face, ink=p.ink, type=self.type)
            if p.link and (p.link[1:] in self.known if p.link.startswith("#") else
                           p.link.startswith(("https://", "http://"))):
                stop, size = left + self.type.width(text, p.face), p.face.size
                self.links.append((len(self.sheets) - 1, (left, y - size, stop, y + size * 0.3), p.link))
                if not ruled:
                    self.line(left, y + 1.4, stop, y + 1.4, LIGHT.accent, 0.35)

    def label(self, content: Cell, x: float, y: float, width: float, face: Face = CELL, ink: str = LIGHT.muted,
              right: float | None = None) -> None:
        """Only the first line: for the short texts of the program."""
        self.write(self.type.wrap(content, width, face, ink)[0], x, y, right)

    def _mark(self, name: str, x: float, y: float, size: float) -> None:
        if name in SEVERITIES:
            for rank in range(4):
                tall = size * 0.86 * (0.4 + 0.2 * rank)
                ink = LIGHT.severity(name) if rank < bars(name) else LIGHT.line
                self.fill(x + rank * size * 0.42, y - tall, size * 0.27, tall, ink)
            return
        scale = size * 0.075
        points = [(x + a * scale, y - size * 0.82 + b * scale) for a, b in MARKS[name]]
        for (a, b), (c, d) in pairwise(points):
            self.line(a, b, c, d, INKS[name], size * 0.13)

    def paragraph(self, content: Cell, face: Face = BODY, ink: str = LIGHT.text, *, x: float = 0.0,
                  width: float = 0.0, leading: float = 1.45) -> None:
        step = face.size * leading
        for pieces in self.type.wrap(content, width or min(self.width - x, READING), face, ink):
            self.room(step)
            self.y += step
            self.write(pieces, LEFT + x, self.y - face.size * 0.3)

    # The document

    def compose(self) -> None:
        r = self.report
        self.y += 10
        self.paragraph(r.title, Face(23, True), width=self.width, leading=1.2)
        self.paragraph(r.subject, Face(23), LIGHT.muted, width=self.width, leading=1.2)
        if r.notice:
            self.y += 5
            self.paragraph(r.notice, Face(BODY.size, True))
        self._contents()
        for section in r.sections:
            self.part = f"{section.number}  {section.title}"
            self.room(self._opening(section))
            if self.y > TOP:
                self.y += 24
            else:
                self.sheets[-1].part = ""       # The heading itself opens this sheet.
            self.anchors[section.anchor] = self.here
            self.entries.append(Entry(self.part, self.here))
            self.rule(ink=LIGHT.text, size=0.7)
            self.label(str(section.number), LEFT, self.y + 17, 40, Face(13.5))
            for pieces in self.type.wrap(section.title, self.width - 26, Face(13.5, True)):
                self.y += 17
                self.write(pieces, LEFT + 26, self.y)
            self.y += 9
            for block, self.following in zip(section.blocks, [*section.blocks[1:], None]):
                self.cancel.check()
                getattr(self, type(block).__name__.lower())(block)
            for figure in self.late:
                self._draw(figure)
            self.late.clear()

    def _opening(self, section: Section) -> float:
        """Room for the heading of a part with the beginning of its content, when one sheet can hold both."""
        height = 34.0 + 17 * len(self.type.wrap(section.title, self.width - 26, Face(13.5, True)))
        for block in section.blocks:
            if not isinstance(block, Text):
                whole = height + self._need(block)
                return whole if whole <= FULL else height + 60
            if plain(block.content):
                face = self._face(block)[0]
                height += len(self.type.wrap(block.content, READING, face)) * face.size * 1.45 + 4
            if height > INTRODUCTION:
                return INTRODUCTION         # A long text goes from one sheet to the next.
        return height

    def _need(self, block: Block | None) -> float:
        """Room without which this block starts on the next sheet. What announces it must follow it there."""
        if isinstance(block, Table):
            return self._grid(block).need
        if isinstance(block, Matrix):
            return 38 + self._heads(block)[1] + ROW * len(block.rows)
        if isinstance(block, Figure):
            sheet, ratio, _w, h = self._scale(block)
            return 30 + h * self._least(ratio) if sheet == PORTRAIT else 60.0
        if isinstance(block, Facts):
            return 4 + 16 * min(4, len(block.rows))
        return 60.0

    def _contents(self) -> None:
        """Parts in two columns, with the sheet on which each one starts."""
        self.y += 16
        sections = self.report.sections
        half, column, step = -(-len(sections) // 2), (self.width - 34) / 2, 13.6
        for i, section in enumerate(sections):
            x, y = LEFT + (i // half) * (column + 34), self.y + (i % half) * step + 9
            self.label(str(section.number), x, y, 30, BODY)
            self.label(Span(section.title, link=f"#{section.anchor}"), x + 20, y, column - 50, BODY)
            self.order(self._start, x=x + column, y=y, anchor=section.anchor)
        self.y += half * step + 4

    def _start(self, painter: QPainter, x: float, y: float, anchor: str) -> None:
        """The number is only known when every sheet is composed."""
        text = str(self.anchors[anchor].sheet + 1)
        typeset.text(painter, x - self.type.width(text, BODY), y, text, BODY, LIGHT.muted, self.type)

    # Blocks

    def heading(self, block: Heading) -> None:
        self.room(30 + self._need(self.following))
        self.y += 14 if self.y > TOP else 0
        place = Place(len(self.sheets) - 1, self.y - 4)
        if block.anchor:
            self.anchors[block.anchor] = place
        self.entries[-1].inside.append(Entry(plain(block.text), place))
        for i, pieces in enumerate(self.type.wrap(block.text, self.width - (120 if block.aside else 0), TITLE)):
            self.y += 12.5
            self.write(pieces, LEFT, self.y - 2.6)
            if block.aside and not i:
                self.label(block.aside, 0, self.y - 2.6, 160, Face(8.2), right=LEFT + self.width)
        self.y += 2

    def text(self, block: Text) -> None:
        if not plain(block.content):
            return
        if block.role == "quote":
            self.y += 4
            sheet, top = len(self.sheets), self.y
            self.y += 5
            self.paragraph(block.content, x=9)
            self.y += 6
            if len(self.sheets) == sheet:
                self.frame(LEFT, top, min(self.width, READING + 18), self.y - top, LIGHT.line, 0.5)
        else:
            self.paragraph(block.content, *self._face(block))
        self.y += 4

    @staticmethod
    def _face(block: Text) -> tuple[Face, str]:
        return (Face(11.5), LIGHT.text) if block.role == "lead" else \
            (NOTE, LIGHT.muted) if block.role == "note" else (BODY, LIGHT.text)

    def claim(self, block: Claim) -> None:
        face = Face(BODY.size, italic=block.nature is Nature.HYPOTHESIS)
        x, step = 84.0, face.size * 1.42
        lines = [p for line in block.lines for p in self.type.wrap(line, min(self.width - x - 10, 420), face)]
        self.room(min(len(lines), 4) * step + 4)
        self.y += 3
        self.label(block.label, LEFT, self.y + step - 2.9, x - 8, NOTE)
        if block.nature is Nature.ADVICE:
            self.frame(LEFT + x - 3.6, self.y + 2.6, 7.2, 7.2, size=0.8)
        top = self.y
        for pieces in lines:
            if self.y + step > self.bottom:
                self._side(block.nature, LEFT + x, top)
                self.sheet()
                top = self.y
            self.y += step
            self.write(pieces, LEFT + x + 10, self.y - 2.9)
        self._side(block.nature, LEFT + x, top)
        self.y += 3

    def _side(self, nature: Nature, x: float, top: float) -> None:
        """The line of the map: solid for what was observed, dashed for what is deduced."""
        if nature is Nature.OBSERVED:
            self.line(x, top, x, self.y, LIGHT.accent, 1.3)
        elif nature is Nature.HYPOTHESIS:
            self.line(x, top, x, self.y, LIGHT.faint, 1.3, (3.2, 2.2))

    def facts(self, block: Facts) -> None:
        self.y += 3
        self.rule(ink=LIGHT.text, size=0.6)
        x, step = 132.0, CELL.size * 1.4
        for fact in block.rows:
            names = self.type.wrap(fact.label, x - 8, CELL, LIGHT.muted)
            values = self.type.wrap(fact.value, self.width - x, CELL)
            count = max(len(names), len(values))
            self.room(min(count, 30) * step + 5)
            self.y += 2.4
            for i in range(count):
                self.room(step)
                self.y += step
                for lines, left in ((names, LEFT), (values, LEFT + x)):
                    if i < len(lines):
                        self.write(lines[i], left, self.y - 2.5)
            self.y += 2.4
            self.rule()
        self.y += 6

    def figure(self, block: Figure) -> None:
        """A drawing in its place, or after the texts and tables of the part when there is no room for it here."""
        if self.late or self._room_for(block) is None:
            self.late.append(block)
        else:
            self._draw(block)

    def _scale(self, block: Figure) -> tuple[Size, float, float, float]:
        """The sheet on which the texts of a drawing are the easiest to read, its scale and its dimensions."""
        size = re.search(r'width="(\d+)" height="(\d+)"', block.svg)
        w, h = (float(size[1]), float(size[2])) if size else (900.0, 600.0)
        upright, side = (min((sheet[0] - LEFT - RIGHT) / w, (sheet[1] - TOP - FOOT - SLIM - CAPTION) / h, 0.75)
                         for sheet in (PORTRAIT, LANDSCAPE))
        return (LANDSCAPE, side, w, h) if upright < 0.5 and side > upright * 1.1 else (PORTRAIT, upright, w, h)

    def _room_for(self, block: Figure) -> float | None:
        """The scale that fits on what is left of this sheet, a little smaller than the best one if needed."""
        sheet, ratio, _w, h = self._scale(block)
        left = (self.bottom - self.y - 30) / h
        return min(ratio, left) if left >= self._least(ratio) - 1e-6 and sheet == PORTRAIT else None

    @staticmethod
    def _least(ratio: float) -> float:
        """The smallest scale accepted to stay on the same sheet. Its texts must remain readable."""
        return min(ratio, max(0.42, ratio * 0.78))

    def _draw(self, block: Figure) -> None:
        sheet, ratio, w, h = self._scale(block)
        if (here := self._room_for(block)) is not None:
            ratio = here
        elif sheet == LANDSCAPE or self.y > TOP:
            self.sheet(sheet)
        self._caption(block.title)
        self.order(typeset.drawing, svg=block.svg, x=LEFT, y=self.y, w=w * ratio, h=h * ratio)
        if block.table is None:
            self.frame(LEFT, self.y, w * ratio, h * ratio, LIGHT.line, 0.5)
        self.y += h * ratio + 6
        if ratio < 0.4:
            self.paragraph(_("This drawing is reduced to {percent} % of its size. The SVG format shows it at any "
                             "size.", percent=round(ratio / 0.75 * 100)), NOTE, LIGHT.muted)
        if sheet == LANDSCAPE:
            self.y = self.bottom            # What follows goes back to an upright sheet.

    def _caption(self, title: str) -> None:
        if title:
            self.y += 22
            self.label(title, LEFT, self.y - 5, self.width, TITLE, LIGHT.text)

    # Tables

    def _grid(self, block: Table) -> _Grid:
        """The columns of a table are measured once, for the heading that announces it and for itself."""
        if self.grids is None or self.grids[0] is not block:
            self.grids = block, _Grid(self, block.view())
        return self.grids[1]

    def table(self, block: Table) -> None:
        grid = self._grid(block)
        block, group = grid.block, grid.block.group
        self.room(grid.need)
        self._caption(block.title)
        grid.head()
        last = None
        for count, row in enumerate(block.rows):
            if count % 200 == 199:
                self.cancel.check()
            title = plain(row.cells[group]) if group is not None else None
            fresh = title != last
            if self.y + grid.start(count, fresh) > self.bottom and self.y > TOP:
                self.sheet()
                grid.head()
                if group is not None and not fresh:
                    grid.group((*spans(row.cells[group]), Span(f" ({_('continued')})", "muted")))
            if row.anchor and row.anchor not in self.anchors:
                self.anchors[row.anchor] = Place(len(self.sheets) - 1, self.y + 7)
            if group is not None and fresh:
                grid.group(row.cells[group])
                last = title
            grid.draw(count)
        self.y += 6
        if block.note:
            self.paragraph(block.note, NOTE, LIGHT.muted, leading=1.35)
            self.y += 3

    def _heads(self, block: Matrix) -> tuple[list[list[Line]], float]:
        """Titles of the columns, and their height."""
        titles = [self.type.wrap(title, CASE - 10, CELL, LIGHT.muted) for title in block.columns]
        return titles, max(map(len, titles)) * CELL.size * 1.3

    def matrix(self, block: Matrix) -> None:
        wide, tall, x0, step = CASE, ROW, LEFT + 84, CELL.size * 1.3
        titles, head = self._heads(block)
        self.room(self._need(block))
        self._caption(block.title)
        self.y += head + 3
        self.label(block.corner, LEFT, self.y - 4.6, 80)
        for c, lines in enumerate(titles):
            for i, pieces in enumerate(lines):
                self.write(pieces, x0 + c * wide + 6, self.y - 4.6 - (len(lines) - i - 1) * step)
        top, areas = self.y, block.groups
        for r, (label, counts) in enumerate(block.rows):
            y = top + r * tall
            self.label(label, LEFT, y + 11, 80, ink=LIGHT.text)
            for c, count in enumerate(counts):
                self.frame(x0 + c * wide, y, wide, tall, LIGHT.line, 0.5)
                self.label(number(count), x0 + c * wide + 6, y + 11.2, 30, Face(8.6, True), LIGHT.text)
                self.label(block.names[areas[r][c]], x0 + c * wide + 30, y + 11, wide - 34)
        # The limits between two priorities, over the grid.
        for r in range(len(areas) + 1):
            for c in range(len(block.columns) + 1):
                x, y = x0 + c * wide, top + r * tall
                if c < len(block.columns) and _area(areas, r - 1, c) != _area(areas, r, c):
                    self.line(x, y, x + wide, y, LIGHT.text, 1.2)
                if r < len(areas) and _area(areas, r, c - 1) != _area(areas, r, c):
                    self.line(x, y, x, y + tall, LIGHT.text, 1.2)
        self.y = top + tall * len(areas) + 5
        if block.note:
            self.paragraph(block.note, NOTE, LIGHT.muted)
        self.y += 4

    # Title block, as on a technical drawing: complete on the first sheet, reduced on the others

    def surround(self, index: int) -> list[Callable[[QPainter], None]]:
        """What is around the content of a sheet, once their total number is known."""
        total, part, (w, h) = len(self.sheets), self.sheets[index].part, self.sheets[index].size
        self.sheets.append(scratch := Sheet((w, h)))
        width, block = w - LEFT - RIGHT, self.block if not index else self._reduced(w - LEFT - RIGHT)
        tall = sum(height for _row, height in block)
        top, edge = h - FOOT - tall, LEFT + width * 0.84
        if index:
            self.label(part, LEFT, 32, w - 200, NOTE)
        self.frame(LEFT, top, width, tall)
        self.line(edge, top, edge, top + tall)
        place = _("{number} of {total}", number=index + 1, total=total)
        size, drop = (9.5, 11.2) if index else (12.5, 19.0)
        size *= min(1.0, (LEFT + width - edge - 12) / self.type.width(place, Face(size, True)))
        self._cell(_("Sheet"), [[Piece(0.0, place, Face(size, True), LIGHT.text)]], edge, top, drop)
        y = top
        for row, height in block:
            if y > top:
                self.line(LEFT, y, edge, y)
            for i, (label, lines) in enumerate(row):
                x = LEFT + (edge - LEFT) * i / 3
                if i:
                    self.line(x, y, x, y + height)
                self._cell(label, lines, x, y)
            y += height
        self.sheets.pop()
        return scratch.orders

    def _reduced(self, width: float) -> list[tuple[list[tuple[str, list[Line]]], float]]:
        r, room = self.report, width * 0.28 - 12
        date = next((plain(f.value) for f in r.about if f.id in ("written", "done")), "")
        return [([(label, self.type.wrap(self.type.shorten(text, room, CELL), width, CELL)) for label, text in (
            (_("Document"), r.title), (_("Subject"), r.subject), (_("Date"), date))], SLIM)]

    def _cell(self, label: str, lines: list[Line], x: float, y: float, drop: float = 9.6) -> None:
        self.label(label, x + 6, y + 8.2, 120, LABEL)
        for i, pieces in enumerate(lines):
            self.write([Piece(p.x, p.text, p.face, p.ink, "", p.mark) for p in pieces], x + 6,
                       y + 8.2 + drop + i * 9.6)


def _area(groups: tuple[tuple[int, ...], ...], row: int, column: int) -> int:
    inside = 0 <= row < len(groups) and 0 <= column < len(groups[row])
    return groups[row][column] if inside else 0


class _Grid:
    """The columns of one table. The heading is repeated on each sheet."""

    STEP = CELL.size * 1.38
    PAD = 5.2

    def __init__(self, book: _Composer, block: Table):
        self.book, self.block, self.shown = book, block, block.shown
        self.roles = [block.columns[i].role for i in self.shown]
        self.widths = self._share(WIDTH)            # Only a drawing uses a sheet on its side.
        self.total = sum(self.widths) + GAP * (len(self.shown) - 1)
        self.titles = [book.type.wrap(block.columns[i].title, w, CELL, LIGHT.muted)
                       for i, w in zip(self.shown, self.widths)]
        self.ending = 6 + NOTE.size * 1.35 * len(book.type.wrap(block.note, READING, NOTE)) if block.note else 0.0
        # A short table stays whole. A long one starts with at least its first rows.
        self.made: dict[int, list[list[Line]]] = {}         # rows measured before they are drawn
        first = [self.height(n) for n in range(min(9, len(block.rows)))]
        whole = sum(first) + self.ending if len(block.rows) < 9 else 0.0
        self.need = (22 if block.title else 0) + 4 + CELL.size * 1.3 * max(map(len, self.titles)) + (
            20 if block.group is not None else 0) + (whole if 0 < whole < 220 else min(170, sum(first[:2])))
        if block.rows:
            self.need = max(self.need, self.need - min(170, sum(first[:2])) + self.start(0, True))

    def _share(self, width: float) -> list[float]:
        """Every column gets its longest word. The short ones then get all they need, the others share the rest."""
        natural, least, firm = [], [], []
        for i, role in zip(self.shown, self.roles):
            whole, word = self.book.type.extent(self.block.columns[i].title, CELL)
            whole = min(whole, word * 1.6)
            for row in self.block.rows:
                a, b = self.book.type.extent(row.cells[i], CELL)
                whole, word = max(whole, a), max(word, b)
            if role in ("bar", "box"):
                whole = word = 22.0 if role == "box" else max(word, 74.0)
            firm.append(role in ("id", "number", "bar", "box"))
            natural.append(whole + 0.6)
            least.append(min(whole, 130.0) + 0.6 if firm[-1] else
                         min(word, 64.0 if role in ("long", "code") else 118.0) + 0.6)
        free = width - GAP * (len(self.shown) - 1)
        if self.block.narrow:
            return [w + 14 for w in natural]
        if sum(natural) <= free:
            return [w * free / sum(natural) for w in natural]
        if sum(least) >= free:
            # The longest words give way first. An address is only cut when nothing else is left.
            for limit in range(118, 38, -2):
                least = [w if f else min(w, limit) for w, f in zip(least, firm)]
                if sum(least) <= free:
                    break
            return [w * free / sum(least) for w in least]
        widths = least
        for limit in range(40, int(width), 2):
            wider = [min(high, max(low, limit)) for high, low in zip(natural, least)]
            if sum(wider) > free:
                break
            widths = wider
        return [w * free / sum(widths) for w in widths]

    def start(self, count: int, fresh: bool) -> float:
        """Room without which a row starts on the next sheet.

        A group starts with several rows, or whole when it is short, and its last row never stands alone. A note
        stays with the last row of the table.
        """
        rows, group = self.block.rows, self.block.group

        def key(place: int) -> str | None:
            """The group of a row. A table without groups is a single one."""
            return None if place >= len(rows) else plain(rows[place].cells[group]) if group is not None else ""

        same = list(takewhile(lambda n: key(n) == key(count), range(count, count + 6)))
        need = 22.0 if fresh and group is not None else 0.0
        taken = same[:1]
        if fresh and group is not None:
            taken = same if len(same) < 6 else same[:3]
        elif len(same) == 2:
            taken = same
        need += min(300, sum(map(self.height, taken)))
        return need + (self.ending if taken[-1] + 1 == len(rows) else 0.0)

    def cells(self, place: int) -> list[list[Line]]:
        if place not in self.made:
            row = self.block.rows[place]
            self.made[place] = [self.book.type.wrap(
                Span(plain(row.cells[i]), "code") if role == "code" else row.cells[i], width, CELL)
                for i, role, width in zip(self.shown, self.roles, self.widths)]
        return self.made[place]

    def height(self, place: int) -> float:
        return max(map(len, self.cells(place))) * self.STEP + self.PAD

    def _places(self) -> Iterator[tuple[int, str, float, float]]:
        x = LEFT
        for n, (role, width) in enumerate(zip(self.roles, self.widths)):
            yield n, role, x, width
            x += width + GAP

    def head(self) -> None:
        book, step, tall = self.book, CELL.size * 1.3, max(map(len, self.titles))
        for n, role, x, width in self._places():
            for i, pieces in enumerate(self.titles[n]):
                y = book.y + (tall - len(self.titles[n]) + i + 1) * step
                book.write(pieces, x, y, right=x + width if role == "number" else None)
        book.y += tall * step + 3.4
        book.rule(self.total, LIGHT.text, 0.6)

    def group(self, content: Cell) -> None:
        book = self.book
        book.y += 7
        for pieces in book.type.wrap(content, WIDTH, Face(CELL.size, True)):
            book.y += CELL.size * 1.4
            book.write(pieces, LEFT, book.y - 2.4, ruled=True)
        book.y += 1
        book.rule(self.total, LIGHT.faint)

    def draw(self, place: int) -> None:
        """One row. When it is higher than a sheet, it continues on the next one."""
        book, row, cells, start = self.book, self.block.rows[place], self.cells(place), 0
        count = max(map(len, cells))
        del self.made[place]
        while start < count:
            stop = min(count, start + max(1, int((book.bottom - book.y - self.PAD) / self.STEP)))
            for n, role, x, width in self._places():
                if role == "box" and not start:
                    book.frame(x + 0.4, book.y + 4.4, 6.4, 6.4, size=0.8)
                for i, pieces in enumerate(cells[n][start:stop]):
                    y = book.y + 0.2 + (i + 1) * self.STEP
                    if role == "bar":
                        self._bar(row.cells[self.shown[n]], x, y)
                    else:
                        book.write(pieces, x, y, right=x + width if role == "number" else None)
            book.y += (stop - start) * self.STEP + self.PAD
            book.rule(self.total)
            start = stop
            if start < count:
                book.sheet()
                self.head()

    def _bar(self, content: Cell, x: float, y: float) -> None:
        for span in spans(content):
            self.book.label(span.text, x, y, 40, ink=LIGHT.text, right=x + 18)
            if span.share:
                self.book.fill(x + 23, y - 4.7, max(1.0, span.share * 48), 4.7, LIGHT.series[0])
