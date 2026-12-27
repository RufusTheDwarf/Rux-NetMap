"""Reports for a person who was not there: what was seen, what it suggests and what to do.

The content is built once, then each format only draws it. A report never needs the network, and
an anonymous one is built from records in which nothing original is left.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from importlib import import_module
from pathlib import Path
from types import ModuleType
from typing import TYPE_CHECKING

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import atomic_output

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

__all__ = ["FORMATS", "KINDS", "SECTIONS", "Format", "Kind", "Options", "write"]


@dataclass(frozen=True, slots=True)
class Format:
    id: str
    title: str
    extension: str          # with its dot
    note: str


@dataclass(frozen=True, slots=True)
class Kind:
    id: str
    title: str
    note: str


FORMATS = {f.id: f for f in (
    Format("html", N_("HTML document"), ".html",
           N_("One file for any browser, readable without Internet access and ready to print.")),
    Format("pdf", N_("PDF document"), ".pdf", N_("A4 pages with an outline, to send or to keep.")),
    Format("md", N_("Markdown document"), ".md", N_("Plain text for a wiki or a ticket, without the drawing.")),
    Format("json", N_("JSON data"), ".json", N_("The content for a program, with the complete inventory.")),
    Format("csv", N_("CSV tables"), ".zip", N_("An archive with one file per table, for a spreadsheet.")),
    Format("svg", N_("SVG drawing"), ".svg", N_("The map alone, at any size.")),
    Format("graphml", N_("GraphML graph"), ".graphml", N_("The map for Gephi, yEd or NetworkX.")),
)}
MAPS = ("svg", "graphml")

KINDS = {k.id: k for k in (
    Kind("audit", N_("Network audit"),
         N_("The complete report: method, inventory, map, findings, evidence, priorities and limits.")),
    Kind("support", N_("Diagnostic report"),
         N_("One saved diagnostic, step by step, for the person who has to solve the problem.")),
)}

SECTIONS: dict[str, dict[str, str]] = {
    "audit": {
        "general": N_("General information"), "scope": N_("Scope"), "methodology": N_("Methodology"),
        "tools": N_("Tools"), "dates": N_("Dates"), "inventory": N_("Inventory"), "topology": N_("Topology"),
        "services": N_("Exposed services"), "findings": N_("Findings"),
        "vulnerabilities": N_("Potential vulnerabilities"), "configuration": N_("Configuration errors"),
        "evidence": N_("Evidence"), "recommendations": N_("Recommendations"), "priorities": N_("Priorities"),
        "limitations": N_("Limitations"), "annexes": N_("Annexes")},
    "support": {
        "summary": N_("Summary"), "steps": N_("Checks"), "network": N_("Network of this computer"),
        "versions": N_("Versions")},
}

_RENDERERS = {"html": "html", "pdf": "pdf", "md": "markdown", "json": "data", "csv": "data"}


@dataclass(frozen=True, slots=True)
class Options:
    """Choices of the operator for one report."""
    anonymous: bool = False                      # the author is then left out, a name cannot be hidden
    title: str = ""
    author: str = ""
    comment: str = ""
    diagnostic_id: int | None = None             # the most recent one when it is not given
    sections: tuple[str, ...] | list[str] | None = None      # every part when it is not given


def write(ws: Workspace, path: Path | str, *, kind: str = "audit", fmt: str = "html",
          options: Options = Options(), cancel: Cancel | None = None) -> Path:
    """Write one report and record it in the workspace. An existing file is replaced once the new one is ready.

    It takes a few seconds on a large network. An interface calls it from a worker thread.
    """
    _check(kind, fmt, options)
    path, cancel = Path(path), cancel or Cancel()
    content = _content(ws, kind, fmt, options, cancel)
    cancel.check()
    try:
        with atomic_output(path, binary=True) as file:
            file.write(content)
    except OSError as exc:
        raise RuxError("The report could not be written to {path} ({error}).", path=path,
                       error=exc.strerror or exc) from exc
    ws.log_report(kind, fmt, path.absolute(), hashlib.sha256(content).hexdigest())
    return path


def _content(ws: Workspace, kind: str, fmt: str, options: Options, cancel: Cancel) -> bytes:
    from ruxnetmap.reporting import drawing
    from ruxnetmap.reporting.collect import collect
    from ruxnetmap.reporting.privacy import anonymise
    renderer = _renderer(fmt) if fmt not in MAPS else None      # Refused before anything is read.
    found = collect(ws, kind, options, cancel)
    if options.anonymous:
        found, options = anonymise(found, options, cancel)
    cancel.check()
    if renderer is None:
        return drawing.render(found, fmt)
    report = import_module(f"ruxnetmap.reporting.{kind}").build(found, options, cancel)
    if fmt == "json" and kind == "audit":
        report.inventory = drawing.inventory(found)
    return renderer.render(report, fmt, cancel)


def _renderer(fmt: str) -> ModuleType:
    try:
        return import_module(f"ruxnetmap.reporting.{_RENDERERS[fmt]}")
    except ImportError as exc:
        if fmt != "pdf":
            raise
        raise RuxError('PDF reports need PySide6, the extra "{extra}" of this program. Install it with '
                       '"{command}", or choose the HTML format.', extra="gui",
                       command='pip install "rux-netmap[gui]"') from exc


def _check(kind: str, fmt: str, options: Options) -> None:
    """Refuse a request that has no meaning, before anything is read."""
    if kind not in KINDS:
        raise RuxError('"{name}" is not a kind of report. Choose one of: {options}.', name=kind,
                       options=", ".join(KINDS))
    if fmt not in FORMATS:
        raise RuxError('"{name}" is not a report format. Choose one of: {options}.', name=fmt,
                       options=", ".join(FORMATS))
    if fmt in MAPS and kind != "audit":
        raise RuxError("A diagnostic report has no map. Choose another format, or the complete report.")
    if kind != "support" and options.diagnostic_id is not None:
        raise RuxError("Only a diagnostic report describes one diagnostic.")
    if options.sections is None:
        return
    if fmt in MAPS:
        raise RuxError("The map is a single drawing. It has no parts to choose.")
    unknown = [s for s in options.sections if s not in SECTIONS[kind]]
    if unknown:
        raise RuxError("This report has no part called {names}. Choose among: {options}.",
                       names=", ".join(map(str, unknown)), options=", ".join(SECTIONS[kind]))
    if not options.sections:
        raise RuxError("Choose at least one part of the report.")
