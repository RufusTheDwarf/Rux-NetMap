"""Reports, imports and exports."""
from __future__ import annotations

from argparse import Namespace
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ruxnetmap import interop, reporting
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler, destination
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.query import parse
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.words import volume

if TYPE_CHECKING:
    from ruxnetmap.capture.observe import Kept


def _by_extension(app: App, name: str, formats: dict[str, Any], asked: str | None) -> str:
    """The format named by the operator, else the first one that writes this kind of file."""
    if asked:
        return asked
    found = [k for k, f in formats.items() if name.casefold().endswith(f.extension)]
    if not found:
        raise CommandError("The name of the file does not tell the format.",
                           hint=_("Add --format with one of: {options}.", options=", ".join(formats)))
    if len(found) > 1:
        app.console.tell(_("Format {name}. With --format, the same kind of file can be: {others}.", name=found[0],
                           others=", ".join(found[1:])))
    return found[0]


def report(parser: Parser) -> Handler:
    kinds, formats = reporting.KINDS, reporting.FORMATS
    parser.argument("kind", nargs="?", default="",
                    help=_("one of the reports below. {name} by default", name=next(iter(kinds))))
    parser.argument("file", nargs="?", default="", help=_("file to write. Its extension gives the format"))
    parser.option("-o", "--output", metavar="FILE", default="", help=_("the same file, named by an option"))
    parser.option("--format", metavar="NAME", type=one_of(formats),
                  help=_("format, when the extension does not tell"))
    parser.option("--force", action="store_true", help=_("replace the file if it exists"))
    parser.option("--title", metavar="TEXT", default="", help=_("title of the document"))
    parser.option("--author", metavar="TEXT", default="", help=_("name of the author"))
    parser.option("--comment", metavar="TEXT", default="", help=_("introduction written by you"))
    parser.option("--anonymous", action="store_true",
                  help=_("replace the names, the addresses and the serial numbers, to show it to a third party. "
                         "The author is left out"))
    parser.option("--diagnostic", metavar="NUMBER", type=number(1, 1 << 31),
                  help=_("diagnostic to describe, as listed by \"diagnostics results\""))
    parser.option("--sections", metavar="LIST",
                  help=_("only these parts, separated by commas. The list is below"))
    parser.about(_("Writes a report about the current workspace. Nothing is sent: the document is made on this "
                   "computer."),
                 "audit.html", "audit.pdf --author \"A. Keller\"", "public.html --anonymous",
                 "support case.html --diagnostic 3")
    parser.notes(_("Reports:"), ((k.id, f"{_(k.title)}. {_(k.note)}") for k in kinds.values()))
    parser.notes(_("Parts of each report:"), ((k, ", ".join(parts)) for k, parts in reporting.SECTIONS.items()))
    parser.notes(_("Formats:"), ((f.id, f"{_(f.title)} ({f.extension}). {_(f.note)}") for f in formats.values()))
    return _report


def _report(app: App, options: Namespace) -> Answer:
    kinds, formats = reporting.KINDS, reporting.FORMATS
    kind, file = options.kind.casefold(), options.file
    if kind not in kinds and not file:      # "report audit.html": the only word is the file.
        kind, file = "", options.kind
    if kind not in kinds and kind:
        raise CommandError('"{value}" is not accepted here. Use one of: {options}.', value=options.kind,
                           options=", ".join(kinds))
    if bool(file) is bool(options.output):
        raise CommandError("Name the file to write, once.", hint=_("For example: {command}",
                                                                   command=f"{PROGRAM} report audit.html"))
    kind, output = kind or next(iter(kinds)), file or options.output
    fmt = _by_extension(app, output, formats, options.format)
    path = destination(output, force=options.force)
    sections = [s.strip() for s in options.sections.split(",") if s.strip()] if options.sections else None
    choices = reporting.Options(anonymous=options.anonymous, title=options.title, author=options.author,
                                comment=options.comment, diagnostic_id=options.diagnostic, sections=sections)
    ws, cancel = app.ws, Cancel()
    app.console.waiting(_("Writing the report"))
    written = app.stoppable(lambda: reporting.write(ws, path, kind=kind, fmt=fmt, options=choices, cancel=cancel),
                            cancel)
    return _written(app, written, {"kind": kind, "format": fmt, "anonymous": options.anonymous})


def _written(app: App, path: Path, details: dict[str, Any]) -> Answer:
    size = path.stat().st_size
    app.console.out.line(str(path))
    app.console.tell(_("{size} written.", size=volume(size)))
    return Answer({"file": str(path.absolute()), "bytes": size} | details)


def save(parser: Parser) -> Handler:
    formats = interop.EXPORTS
    parser.argument("file", help=_("file to write. Its extension gives the format"))
    parser.option("--format", metavar="NAME", type=one_of(formats),
                  help=_("format, when the extension does not tell"))
    parser.option("--search", metavar="SEARCH", default="",
                  help=_("only the devices of this search, such as type:nas"))
    parser.option("--force", action="store_true", help=_("replace the file if it exists"))
    parser.about(_("Writes the inventory for another program."), "inventory.csv",
                 "printers.json --search type:printer")
    parser.notes(_("Formats:"), ((f.id, f"{_(f.title)} ({f.extension}). {_(f.note)}") for f in formats.values()))
    return _save


def _save(app: App, options: Namespace) -> Answer:
    fmt = _by_extension(app, options.file, interop.EXPORTS, options.format)
    parse(options.search)      # A mistake in the search is reported before the file is touched.
    path = destination(options.file, force=options.force)
    ws, cancel = app.ws, Cancel()
    app.console.waiting(_("Writing the inventory"))
    written = app.stoppable(lambda: interop.save(ws, path, fmt, query=options.search, cancel=cancel), cancel)
    return _written(app, written, {"format": fmt, "search": options.search})


def load(parser: Parser) -> Handler:
    kinds = interop.IMPORTS
    parser.argument("file", nargs="+", help=_("file to read"))
    parser.option("--kind", metavar="NAME", type=one_of(kinds), help=_("kind of file, when it is not recognised"))
    parser.option("--outside", action="store_true",
                  help=_("also keep the devices that are not in the perimeter. They are never contacted"))
    parser.about(_("Adds what other tools observed to the inventory. Each file becomes a run, that can be compared "
                   "and that keeps its origin."), "scan.xml", "devices.csv --kind netbox --outside")
    parser.notes(_("Kinds:"), ((k, f"{_(f.title)}. {_(f.note)}") for k, f in kinds.items()))
    return _load


def _load(app: App, options: Namespace) -> Answer:
    paths = [Path(name).expanduser() for name in options.file]
    for path in paths:
        path.stat()      # A missing file is reported before anything is imported.
    done = [_one(app, path, options) for path in paths]
    kept = [item for item in done if item["run"] is not None]
    if kept:
        app.console.tell()
        app.console.tell(_("What changed: {command}", command=f"{PROGRAM} history --run {kept[-1]['run']}"))
        if read := [item["run"] for item in kept if item["kind"] == "capture"]:
            app.console.tell(_("The analysis of the capture: {command}",
                               command=f"{PROGRAM} capture show {read[-1]}"))
    return Answer({"imports": done}, Code.OK if len(kept) == len(done) else Code.PARTIAL)


def _one(app: App, path: Path, options: Namespace) -> dict[str, Any]:
    ws, cancel = app.own_ws, Cancel()

    def work() -> interop.Imported:
        return interop.load(ws, path, kind=options.kind or "", outside=options.outside, cancel=cancel,
                            progress=lambda text, part: app.console.waiting(str(text), part or None))
    found = app.stoppable(work, cancel)
    title = _(interop.IMPORTS[found.kind].title)
    return {"file": str(path), "kind": found.kind, **brought(app, path.name, title, found, outside=options.outside)}


def brought(app: App, name: str, kind: str, found: interop.Imported | Kept, *,
            outside: bool = False) -> dict[str, Any]:
    """Say what a file added to the inventory, and what was left out."""
    for notice in found.notices:
        app.console.notice(notice)
    new = found.digest.summary.new if found.digest is not None else []
    if found.run_id is None:
        app.console.out.line(_("{file} ({kind}): nothing was kept.", file=name, kind=kind))
    else:
        app.console.out.line(_("{file} ({kind}): run {number}, {devices}, {new} new.", file=name, kind=kind,
                               number=found.run_id, new=len(new),
                               devices=plural(found.devices, "{count} device", "{count} devices")))
    if found.skipped and not found.notices:
        app.console.notice(plural(found.skipped, "{count} entry was left out.", "{count} entries were left out."))
    if found.skipped and not outside:
        app.console.tell(_("The devices outside the perimeter are only kept with --outside."))
    return {"run": found.run_id, "devices": found.devices, "new": new, "skipped": found.skipped,
            "notices": [str(n) for n in found.notices]}
