"""Fonts, line breaking and the few strokes a sheet needs, on a Qt paint device. All sizes are in points."""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass
from xml.sax.saxutils import escape

from PySide6.QtCore import QByteArray, QPointF, QRectF, Qt
from PySide6.QtGui import QColor, QFont, QFontMetricsF, QPainter, QPdfWriter, QPen
from PySide6.QtSvg import QSvgRenderer

from ruxnetmap.brand import LIGHT
from ruxnetmap.reporting.model import SEVERITIES, VERDICTS, Cell, Span, spans
from ruxnetmap.topology.export import MONO, SANS

DPI = 1200
UNIT = DPI / 72                 # device units in one point
_WORDS = re.compile(r"[^ ]+ *| +")
_PICTURES = re.compile("[\U0001f000-\U0001fbff][\ufe0f\U0001f000-\U0001fbff]*")
# Where a long word can be cut. Inside a version, a range or a date, only when there is nothing better.
_BREAKS = re.compile(r"[/,:;_=&?@]|[-.](?!\d)"), re.compile(r"[-.]")


@dataclass(frozen=True, slots=True)
class Face:
    size: float
    bold: bool = False
    italic: bool = False
    mono: bool = False


@dataclass(slots=True)
class Piece:
    """Words of one line that share their appearance."""
    x: float
    text: str
    face: Face
    ink: str
    link: str = ""
    mark: str = ""


Line = list[Piece]
Word = tuple[str, Face, str, str, str]      # text, face, ink, link and mark


def printable(text: str) -> str:
    """B612 has no narrow space, and the coloured font of the pictures cannot be written in a PDF file."""
    return _PICTURES.sub("\u2610", text.replace("\u202f", "\u00a0"))


def mark_width(role: str, face: Face) -> float:
    """Room for the sign drawn before a severity or a verdict."""
    return face.size * (2.1 if role in SEVERITIES else 1.45 if role else 0.0)


def _dress(span: Span, face: Face, ink: str) -> tuple[Face, str, str]:
    """Face, ink and sign of a span, from its role."""
    if span.role in SEVERITIES or span.role in VERDICTS:
        return face, ink, span.role
    if span.role == "strong":
        return Face(face.size, True, face.italic), ink, ""
    if span.role == "guess":
        return Face(face.size, face.bold, True), ink, ""
    if span.role == "code":
        return Face(face.size * 0.9, mono=True), ink, ""
    return face, LIGHT.muted if span.role == "muted" else LIGHT.accent if span.link else ink, ""


class Type:
    """Widths of words, measured once, and the lines they make."""

    def __init__(self, device: QPdfWriter):
        self.device = device
        self._fonts: dict[Face, tuple[QFont, QFontMetricsF]] = {}
        self._widths: dict[tuple[Face, str], float] = {}

    def _entry(self, face: Face) -> tuple[QFont, QFontMetricsF]:
        if face not in self._fonts:
            font = QFont("B612 Mono" if face.mono else "B612")
            font.setPointSizeF(face.size)
            font.setBold(face.bold)
            font.setItalic(face.italic)
            font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
            self._fonts[face] = font, QFontMetricsF(font, self.device)
        return self._fonts[face]

    def font(self, face: Face) -> QFont:
        return self._entry(face)[0]

    def width(self, text: str, face: Face) -> float:
        key = face, text
        if key not in self._widths:
            self._widths[key] = self._entry(face)[1].horizontalAdvance(text) / UNIT
        return self._widths[key]

    def _groups(self, content: Cell, face: Face, ink: str) -> Iterator[list[Word]]:
        """Words that stay together, because no space separates them. An empty group is a new line."""
        group: list[Word] = []
        for span in spans(content):
            style, colour, mark = _dress(span, face, ink)
            for count, part in enumerate(printable(span.text).split("\n")):
                if count:
                    if group:
                        yield group
                    group = []
                    yield group
                for word in _WORDS.findall(part):
                    group.append((word, style, colour, span.link, mark))
                    mark = ""
                    if word.endswith(" "):
                        yield group
                        group = []
        if group:
            yield group

    def _length(self, group: list[Word], face: Face) -> float:
        """Width of a group without the space that ends it."""
        *start, (last, style, _ink, _link, mark) = group
        return self.width(last.rstrip(" "), style) + mark_width(mark, face) + sum(
            self.width(word, own) + mark_width(sign, face) for word, own, _i, _l, sign in start)

    def wrap(self, content: Cell, width: float, face: Face, ink: str = LIGHT.text) -> list[Line]:
        """Lines that fit in the width. A word that is longer than a line starts where it stands, and is cut."""
        lines: list[Line] = [[]]
        x, limit = 0.0, width + 0.05
        for group in self._groups(content, face, ink):
            size = self._length(group, face) if x and group else 0.0
            if not group or (x + size > limit and (size <= limit or x > width * 0.6)):
                lines.append([])
                x = 0.0
            for word, style, colour, link, mark in group:
                shift = mark_width(mark, face)
                # One character more, such as a comma, goes over the end instead of starting a line.
                while len(word.rstrip(" ")) > 1 and x + shift + self.width(word.rstrip(" "), style) > limit:
                    cut = self._cut(word, width - x - shift, style)
                    lines[-1].append(Piece(x, word[:cut], style, colour, link, mark))
                    lines.append([])
                    word, x, shift, mark = word[cut:], 0.0, 0.0, ""
                last = lines[-1][-1] if lines[-1] else None
                if last is not None and not mark and (last.face, last.ink, last.link) == (style, colour, link):
                    last.text += word
                else:
                    lines[-1].append(Piece(x, word, style, colour, link, mark))
                x += shift + self.width(word, style)
        return lines

    def _cut(self, word: str, width: float, face: Face) -> int:
        """Where to cut a long word: after a separator when there is one near the end."""
        low, high = 1, len(word)
        while low < high:
            middle = (low + high + 1) // 2
            if self.width(word[:middle], face) <= width:
                low = middle
            else:
                high = middle - 1
        for place in _BREAKS:
            near = max((m.end() for m in place.finditer(word, 0, low)), default=0)
            if near > low * 0.6:
                return near
        return low

    def extent(self, content: Cell, face: Face) -> tuple[float, float]:
        """Width without any break, and width of the longest group of words."""
        whole = longest = line = 0.0
        for group in self._groups(content, face, ""):
            if not group:
                line = 0.0
                continue
            size = self._length(group, face)
            whole, longest = max(whole, line + size), max(longest, size)
            word, style = group[-1][:2]
            line += size + self.width(word, style) - self.width(word.rstrip(" "), style)
        return whole, longest

    def shorten(self, text: str, width: float, face: Face) -> str:
        """One line. The complete text is written elsewhere."""
        text = " ".join(text.split())
        if self.width(text, face) <= width:
            return text
        while text and self.width(text + "…", face) > width:
            text = text[:-1]
        return text.rstrip() + "…"


# Strokes. The callers count in points, the painter in device units.

def text(painter: QPainter, x: float, y: float, content: str, face: Face, ink: str, type: Type) -> None:
    painter.setFont(type.font(face))
    painter.setPen(QColor(ink))
    painter.drawText(QPointF(x * UNIT, y * UNIT), content)


def line(painter: QPainter, x: float, y: float, x2: float, y2: float, ink: str, size: float,
         dash: tuple[float, ...] = ()) -> None:
    pen = QPen(QColor(ink), size * UNIT, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap)
    if dash:
        pen.setDashPattern([d / size for d in dash])
    painter.setPen(pen)
    painter.drawLine(QPointF(x * UNIT, y * UNIT), QPointF(x2 * UNIT, y2 * UNIT))


def fill(painter: QPainter, x: float, y: float, w: float, h: float, ink: str) -> None:
    painter.fillRect(QRectF(x * UNIT, y * UNIT, w * UNIT, h * UNIT), QColor(ink))


def frame(painter: QPainter, x: float, y: float, w: float, h: float, ink: str, size: float) -> None:
    painter.setPen(QPen(QColor(ink), size * UNIT, Qt.PenStyle.SolidLine, Qt.PenCapStyle.FlatCap,
                        Qt.PenJoinStyle.MiterJoin))
    painter.setBrush(Qt.BrushStyle.NoBrush)
    painter.drawRect(QRectF(x * UNIT, y * UNIT, w * UNIT, h * UNIT))


def drawing(painter: QPainter, svg: str, x: float, y: float, w: float, h: float) -> None:
    """A map or a chart. QtSvg reads one font name instead of a list, and ignores the shift of a tspan."""
    svg = svg.replace(escape(SANS), "B612").replace(escape(MONO), "B612 Mono")
    svg = re.sub(r'<g class="second">.*?</g>', "", printable(svg))      # A pointer reads nothing on paper.
    svg = svg.replace("<svg ", '<svg xml:space="preserve" ', 1)
    svg = re.sub(r'<tspan dx="\d+"([^>]*)>', r"<tspan\1>   ", svg)
    renderer = QSvgRenderer(QByteArray(svg.encode()))
    painter.save()
    painter.setFont(QFont("B612"))      # It starts from the font of the painter, whatever its weight.
    renderer.render(painter, QRectF(x * UNIT, y * UNIT, w * UNIT, h * UNIT))
    painter.restore()
