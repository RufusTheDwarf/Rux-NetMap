"""Markdown for a wiki or a ticket. What comes from the network can neither format the page nor add a link."""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from typing import Any

from ruxnetmap.core.i18n import _
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.reporting.model import (
    Cell,
    Claim,
    Document,
    Facts,
    Figure,
    Heading,
    Matrix,
    Nature,
    Table,
    Text,
    number,
    plain,
    spans,
)

_SPECIAL = re.compile(r"([\\`*_\[\]<>|~&$#])")
_LINK = re.compile(r"\b((?:https?|ftp)(?=://)|www(?=\.))", re.I)         # what a forge turns into a link by itself
_BLOCK = re.compile(r"^([ \t]*(?:\d+(?=[.)]\s))?)([+=.)-])", re.M)      # what starts a list, a title or a rule


def render(report: Document, fmt: str, cancel: Cancel) -> bytes:
    return "\n".join(_parts(report, cancel)).encode("utf-8", "replace")


def _parts(report: Document, cancel: Cancel) -> Iterator[str]:
    notice = f"**{_text(report.notice)}**\n" if report.notice else ""
    yield f"# {_text(report.title)}\n"
    yield notice
    yield from _facts(Facts("about", report.subject, report.about))
    for section in report.sections:
        cancel.check()
        yield f"\n## {section.number}. {_text(section.title)}\n"
        for block in section.blocks:
            yield from _WRITERS[type(block)](block)
    yield notice


def _text(text: str) -> str:
    """The same text, without any meaning for Markdown."""
    return _LINK.sub(r"\1\\", _SPECIAL.sub(r"\\\1", text))


def _inline(content: Cell, line: str = "<br>") -> str:
    out = []
    for span in spans(content):
        text = _text(span.text).replace("\n", line)
        mark = {"strong": "**", "guess": "*"}.get(span.role, "")
        core = text.strip(" ")
        if mark and core:
            text = text.replace(core, f"{mark}{core}{mark}", 1)
        if span.link.startswith(("https://", "http://")):
            text = f"[{text}](<{re.sub(r'[<>]', '', span.link)}>)"
        out.append(text)
    return "".join(out)


def _paragraph(content: Cell) -> str:
    return _BLOCK.sub(r"\1\\\2", _inline(content, "  \n"))


def _heading(block: Heading) -> Iterator[str]:
    aside = f" ({_inline(block.aside)})" if block.aside else ""
    yield f"\n### {_inline(block.text)}{aside}\n"


def _prose(block: Text) -> Iterator[str]:
    if not plain(block.content):
        return
    if block.role == "quote":
        yield "\n".join("> " + line for line in _paragraph(block.content).split("\n")) + "\n"
    else:
        yield _paragraph(block.content) + "\n"


def _claim(block: Claim) -> Iterator[str]:
    """A fact is upright, a hypothesis is in italics and an advice has a box to tick."""
    yield f"**{_text(block.label)}**\n"
    for line in block.lines:
        text = _inline(line)
        if block.nature is Nature.HYPOTHESIS:
            text = f"*{text}*"
        yield ("- [ ] " if block.nature is Nature.ADVICE else "- ") + text
    yield ""


def _facts(block: Facts) -> Iterator[str]:
    yield f"| {_text(block.title) or ' '} | |\n| --- | --- |"
    for fact in block.rows:
        yield f"| {_text(fact.label)} | {_inline(fact.value)} |"
    yield ""


def _table(block: Table) -> Iterator[str]:
    block = block.view()
    group, shown = block.group, block.shown
    if block.title:
        yield f"**{_text(block.title)}**\n"
    yield "| " + " | ".join(_inline(block.columns[i].title) for i in shown) + " |"
    yield "| " + " | ".join("---:" if block.columns[i].role == "number" else "---" for i in shown) + " |"
    last = None
    for row in block.rows:
        if group is not None and plain(row.cells[group]) != last:
            last = plain(row.cells[group])
            yield f"| **{_text(last)}** |" + " |" * (len(shown) - 1)
        yield "| " + " | ".join("\\[ \\]" if block.columns[i].role == "box" else _inline(row.cells[i])
                                for i in shown) + " |"
    yield "" if not block.note else f"\n{_paragraph(block.note)}\n"


def _matrix(block: Matrix) -> Iterator[str]:
    yield f"**{_text(block.title)}**\n"
    yield f"| {_text(block.corner)} | " + " | ".join(map(_text, block.columns)) + " |"
    yield "| --- |" + " ---: |" * len(block.columns)
    for (label, counts), groups in zip(block.rows, block.groups):
        cells = (f"{number(n)} ({_text(block.names[g])})" for n, g in zip(counts, groups))
        yield f"| {_inline(label)} | " + " | ".join(cells) + " |"
    yield "" if not block.note else f"\n{_paragraph(block.note)}\n"


def _figure(block: Figure) -> Iterator[str]:
    if block.table:
        yield from _table(block.table)
        return
    yield f"**{_text(block.title)}**\n"
    yield _paragraph(f"{block.description} {_('This format cannot contain the drawing: write the map as SVG.')}\n")


_WRITERS: dict[type, Callable[[Any], Iterator[str]]] = {
    Heading: _heading, Text: _prose, Claim: _claim, Facts: _facts, Table: _table, Matrix: _matrix, Figure: _figure}
