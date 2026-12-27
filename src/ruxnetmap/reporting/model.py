"""The content of a report, without any decision about its appearance.

A builder fills these blocks once, then each format draws them. When a text has a better form
for a program, such as a date or a severity, the span keeps it in `value`.
"""
from __future__ import annotations

import re
from collections.abc import Iterator, Sequence
from dataclasses import dataclass, field, replace
from enum import StrEnum
from string import Formatter
from typing import Any

from ruxnetmap.core.i18n import _, grouped, plural

SEVERITIES = ("critical", "high", "medium", "low", "info")
VERDICTS = ("ok", "notice", "failed", "unknown")
# Controls and direction marks: they could forge a line, or show a name backwards.
_HIDDEN = re.compile("[\0-\t\v-\x1f\x7f-\x9f\u00ad\u061c\u200b-\u200f\u2028-\u202e\u2060-\u206f\ufeff\ufff9-\ufffb"
                     "\ud800-\udfff]")


class Nature(StrEnum):
    """What kind of statement this is. The reader always sees it, in words and in the drawing."""
    OBSERVED = "observed"
    HYPOTHESIS = "hypothesis"
    ADVICE = "advice"


@dataclass(frozen=True, slots=True)
class Span:
    text: str
    role: str = ""          # strong, code, guess, muted, bar, a severity or a verdict
    link: str = ""          # "#anchor" inside this document, or the address of a page
    value: Any = None
    share: float = 0.0      # length of a bar, from 0 to 1


Inline = str | Span | tuple["str | Span", ...]
Cell = Inline | int | float | None


@dataclass(frozen=True, slots=True)
class Heading:
    text: Inline
    anchor: str = ""
    aside: Inline = ""


@dataclass(frozen=True, slots=True)
class Text:
    content: Inline
    role: str = ""          # lead, note, quote


@dataclass(frozen=True, slots=True)
class Claim:
    """One statement whose nature matters: a fact, an interpretation or an advice."""
    nature: Nature
    label: str
    lines: tuple[Inline, ...]


@dataclass(frozen=True, slots=True)
class Fact:
    id: str
    label: str
    value: Cell


@dataclass(frozen=True, slots=True)
class Facts:
    id: str
    title: str
    rows: list[Fact]


@dataclass(frozen=True, slots=True)
class Column:
    id: str
    title: str
    # number: aligned on the right. id: never cut. long: cut anywhere. code: a literal command. bar: a length.
    # box: to tick on paper. group: one line above the rows that share the value.
    role: str = ""
    common: bool = False    # written once, below the table, when every row has the same value
    under: bool = False     # a second line in the previous column, for a person who reads


@dataclass(frozen=True, slots=True)
class Row:
    cells: tuple[Cell, ...]
    anchor: str = ""


@dataclass(frozen=True, slots=True)
class Table:
    id: str
    title: str
    columns: tuple[Column, ...]
    rows: list[Row]
    note: str = ""
    narrow: bool = False                # few short columns, which stay close to each other
    brief: list[Row] | None = None      # what a person reads when all the rows would fill many pages
    gathered: str = ""                  # why these rows are fewer, when they leave nothing out

    @property
    def group(self) -> int | None:
        return next((i for i, c in enumerate(self.columns) if c.role == "group"), None)

    @property
    def shown(self) -> list[int]:
        return [i for i, c in enumerate(self.columns) if c.role != "group"]

    def view(self) -> Table:
        """The table as a person reads it. The formats for programs keep every row and every column.

        An empty column says nothing, and a value shared by all the rows is written once.
        """
        rows = self.rows if self.brief is None else self.brief
        columns: list[Column] = []
        contents: list[list[Cell]] = []
        shared: list[str] = []
        base = False                    # the previous column is there to receive a second line
        for i, column in enumerate(self.columns):
            cells = [row.cells[i] for row in rows]
            texts = [plain(cell) for cell in cells]
            always = column.role in ("group", "box") or not rows
            if column.under and base and any(texts):
                columns[-1] = replace(columns[-1], title=f"{columns[-1].title}\n{column.title}")
                contents[-1] = [_second(a, b) if text else a for a, b, text in zip(contents[-1], cells, texts)]
                continue
            same = column.common and len(rows) > 2 and texts[0] and len(set(texts)) == 1
            if same:
                shared.append(f"{column.title}: {texts[0]}")
            base = always or (not same and any(texts))
            if base:
                columns.append(column)
                contents.append(cells)
        missing = len(self.rows) - len(rows)
        notes = (_("The same for every line. {facts}.", facts=", ".join(shared)) if shared else "", self.note,
                 (self.gathered or plural(missing, "{count} more line is in the JSON and CSV formats.",
                                          "{count} more lines are in the JSON and CSV formats."))
                 if missing > 0 else "")
        return Table(self.id, self.title, tuple(columns),
                     [Row(cells, row.anchor) for cells, row in zip(zip(*contents), rows)],
                     " ".join(filter(None, notes)), self.narrow)


@dataclass(frozen=True, slots=True)
class Matrix:
    """Numbers in two ordered dimensions. The cells of one group form an area with a border."""
    id: str
    title: str
    corner: str
    columns: tuple[str, ...]
    rows: tuple[tuple[Span, tuple[int, ...]], ...]
    groups: tuple[tuple[int, ...], ...]
    names: dict[int, str]
    note: str = ""


@dataclass(frozen=True, slots=True)
class Figure:
    id: str
    title: str
    svg: str
    description: str
    table: Table | None = None      # the values of a chart, for the readers and the formats that cannot see it


Block = Heading | Text | Claim | Facts | Table | Matrix | Figure


@dataclass(slots=True)
class Section:
    id: str
    title: str
    number: int
    blocks: list[Block] = field(default_factory=list)

    @property
    def anchor(self) -> str:
        return f"part-{self.id}"


@dataclass(slots=True)
class Document:
    kind: str
    title: str                       # what this document is
    subject: str                     # what it is about
    written_at: str
    about: list[Fact]                # the title block
    sections: list[Section]
    language: str = "en"
    author: str = ""
    anonymous: bool = False
    synthetic: bool = False          # a demonstration, where nothing is real
    inventory: dict[str, Any] | None = None

    @property
    def notice(self) -> str:
        """What a reader must know first. Every format writes it before the contents and at the end."""
        return _("Demonstration: every device and every result of this workspace is invented.") \
            if self.synthetic else ""

    @property
    def anchors(self) -> set[str]:
        """The places a link can lead to. A part left out by the operator has none."""
        found = {s.anchor for s in self.sections}
        for section in self.sections:
            for block in section.blocks:
                if isinstance(block, Heading) and block.anchor:
                    found.add(block.anchor)
                elif isinstance(block, Table):
                    found.update(r.anchor for r in block.rows if r.anchor)
        return found


def spans(content: Cell) -> Iterator[Span]:
    """The pieces of a content. Every format reads it this way, so nothing hidden reaches a document."""
    if content is None:
        return
    for item in content if isinstance(content, tuple) else (content,):
        span = item if isinstance(item, Span) else Span(number(item) if isinstance(item, (int, float)) else item)
        yield replace(span, text=_HIDDEN.sub("", span.text)) if _HIDDEN.search(span.text) else span


def _second(first: Cell, second: Cell) -> Cell:
    """Two values in one cell. The second one is quieter, unless it has its own role."""
    return (*spans(first), "\n", *(s if s.role or s.link else replace(s, role="muted") for s in spans(second)))


def plain(content: Cell) -> str:
    return "".join(s.text for s in spans(content))


def raw(content: Cell) -> Any:
    """The form for a program: a number, an identifier, a date, or the text."""
    if content is None or isinstance(content, (int, float)):
        return content
    values = [s.value for s in spans(content) if s.value is not None]
    return values[0] if len(values) == 1 else plain(content)


def number(value: float) -> str:
    """Grouped digits, as in the sentences of the program."""
    return grouped(value) if isinstance(value, int) else str(value)


def join(items: Sequence[str | Span], separator: str = ", ") -> tuple[str | Span, ...]:
    out: list[str | Span] = []
    for item in items:
        out += [separator, item] if out else [item]
    return tuple(out)


def rich(template: str, **values: Cell) -> tuple[str | Span, ...]:
    """A sentence already translated, whose values keep their role and their link."""
    out: list[str | Span] = []
    for text, name, *_rest in Formatter().parse(template):
        if text:
            out.append(text)
        if name is not None:
            out += spans(values[name])
    return tuple(out)
