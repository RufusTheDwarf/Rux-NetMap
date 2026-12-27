"""The content of a report for other programs: one JSON document, or one CSV file per table."""
from __future__ import annotations

import csv
import io
import json
import zipfile
from collections import Counter
from typing import Any

from ruxnetmap import config
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import parse_iso, spreadsheet_safe
from ruxnetmap.reporting.model import (
    Block,
    Cell,
    Claim,
    Document,
    Facts,
    Figure,
    Heading,
    Matrix,
    Table,
    Text,
    plain,
    raw,
)

FORMAT = "rux-netmap-report"
SCHEMA = 1


def render(report: Document, fmt: str, cancel: Cancel) -> bytes:
    return _archive(report, cancel) if fmt == "csv" else _document(report)


def _document(report: Document) -> bytes:
    content: dict[str, Any] = {
        "format": FORMAT, "schema_version": SCHEMA,
        "generator": {"name": config.APP, "version": config.VERSION},
        "written_at": report.written_at, "language": report.language, "kind": report.kind, "title": report.title,
        "subject": report.subject, "author": report.author, "anonymous": report.anonymous,
        "synthetic": report.synthetic,
        "about": {f.id: raw(f.value) for f in report.about},
        "sections": [{"id": s.id, "number": s.number, "title": s.title, "blocks": [_block(b) for b in s.blocks]}
                     for s in report.sections]}
    if report.inventory is not None:
        content["inventory"] = report.inventory
    return json.dumps(content, ensure_ascii=False, indent=1).encode("utf-8", "replace") + b"\n"


def _block(block: Block) -> dict[str, Any]:
    match block:
        case Heading():
            return {"type": "heading", "text": plain(block.text)}
        case Text():
            return {"type": "text", "role": block.role, "text": plain(block.content)}
        case Claim():
            return {"type": "claim", "nature": block.nature.value, "label": block.label,
                    "lines": [plain(line) for line in block.lines]}
        case Facts():
            return {"type": "facts", "id": block.id, "title": block.title,
                    "values": {f.id: raw(f.value) for f in block.rows}}
        case Table():
            return {"type": "table", "id": block.id, "title": block.title, "note": block.note,
                    "columns": [{"id": c.id, "title": c.title} for c in block.columns if c.role != "box"],
                    "rows": [{c.id: raw(v) for c, v in zip(block.columns, r.cells) if c.role != "box"}
                             for r in block.rows]}
        case Matrix():
            return {"type": "matrix", "id": block.id, "title": block.title, "columns": list(block.columns),
                    "rows": [{"row": raw(label), "counts": list(counts), "groups": list(groups)}
                             for (label, counts), groups in zip(block.rows, block.groups)]}
        case Figure():
            return {"type": "figure", "id": block.id, "title": block.title, "description": block.description} | (
                {"table": _block(block.table)} if block.table else {})


def _archive(report: Document, cancel: Cancel) -> bytes:
    """Semicolons and a byte order mark: spreadsheets then open the files with accents and columns in place."""
    out, names = io.BytesIO(), Counter[str]()
    date = parse_iso(report.written_at).timetuple()[:6]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        def add(name: str, rows: list[list[Any]]) -> None:
            names[name] += 1
            text = io.StringIO(newline="")
            csv.writer(text, delimiter=";").writerows([[spreadsheet_safe(v) for v in row] for row in rows])
            # A table of a demonstration can be separated from the others: its name says what it is.
            suffix = (f"-{names[name]}" if names[name] > 1 else "") + ("-invented" if report.synthetic else "")
            entry = zipfile.ZipInfo(f"{name}{suffix}.csv", date)
            entry.compress_type, entry.external_attr = zipfile.ZIP_DEFLATED, 0o644 << 16
            archive.writestr(entry, text.getvalue().encode("utf-8-sig"))

        add("00-about", [[report.title, report.subject], *([[report.notice]] if report.notice else []),
                         *([f.label, _value(f.value)] for f in report.about)])
        for section in report.sections:
            for block in section.blocks:
                cancel.check()
                if isinstance(block, Figure) and block.table:
                    block = block.table
                if isinstance(block, Facts):
                    add(f"{section.number:02}-{section.id}-{block.id}",
                        [[f.label, _value(f.value)] for f in block.rows])
                elif isinstance(block, Table):
                    kept = [i for i, c in enumerate(block.columns) if c.role != "box"]
                    add(f"{section.number:02}-{section.id}-{block.id}", [
                        [block.columns[i].title for i in kept],
                        *([_value(r.cells[i]) for i in kept] for r in block.rows)])
                elif isinstance(block, Matrix):
                    add(f"{section.number:02}-{section.id}-{block.id}", [
                        [block.corner, *block.columns], *([plain(label), *counts] for label, counts in block.rows)])
    return out.getvalue()


def _value(content: Cell) -> Any:
    """A number stays a number, everything else is the text that a person reads."""
    found = raw(content)
    return found if isinstance(found, (int, float)) else plain(content)
