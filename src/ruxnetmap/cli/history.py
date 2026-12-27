"""What changed: the timeline, and the comparison of two inventories."""
from __future__ import annotations

from argparse import Namespace
from collections.abc import Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ruxnetmap.audit.rules import RULES, VULNERABILITY
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.devices import find
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.cli.workspaces import find_run
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.history import document
from ruxnetmap.history.changes import ALTERED, APPEARED, GONE, KINDS, nature
from ruxnetmap.history.compare import Comparison, DeviceDifference
from ruxnetmap.history.compare import compare as confront
from ruxnetmap.storage.workspace import SnapshotInfo

NATURES = {APPEARED: Cell(N_("Appeared"), "cyan"), GONE: Cell(N_("Gone"), "yellow"), ALTERED: Cell(N_("Changed"))}
STATUSES = {"new": N_("New devices"), "returned": N_("Devices observed again"),
            "missing": N_("Devices no longer observed"), "changed": N_("Devices that changed")}


# Timeline

def history(parser: Parser) -> Handler:
    parser.option("--device", metavar="DEVICE", help=_("only this device"))
    parser.option("--since", metavar="WHEN", help=_("only after a date such as 2026-12-01, or an age such as 7d"))
    parser.option("--run", metavar="NUMBER", help=_("only what this run changed. A number, or last"))
    parser.option("--kind", metavar="NAME", type=one_of(NATURES),
                  help=_("only what {names}", names=", ".join(NATURES)))
    parser.option("--limit", metavar="NUMBER", type=number(1, 1_000_000), default=50, help=_("50 by default"))
    parser.about(_("Shows what changed, the most recent first: devices, addresses, services, certificates, keys, "
                   "names, and your own decisions."), "", "--device nas-01 --since 30d", "--run last")
    return _history


def _history(app: App, options: Namespace) -> Answer:
    store = app.ws.inventory
    device = find(app, options.device) if options.device else None
    run = find_run(app, options.run).id if options.run else None
    kinds = [k for k, (n, _text) in KINDS.items() if n == options.kind] if options.kind else None
    if options.kind == ALTERED and kinds is not None:
        kinds += ["manual", "presence"]
    found = store.changes(device_id=device.id if device else None, run_id=run, kinds=kinds,
                          since=words.moment(options.since) if options.since else None, limit=options.limit + 1)
    more, found = len(found) > options.limit, found[:options.limit]
    names = {d.id: d for d in store.devices({c.device_id for c in found if c.device_id})}
    rows = []
    for item in found:
        owner = names.get(item.device_id or "")
        rows.append((words.when(item.at), owner.title if owner else "", _painted(NATURES[nature(item.kind)]),
                     words.change(item)))
    app.console.out.table((Column(_("Date")), Column(_("Device"), least=16), Column(_("Nature"), rank=1),
                           Column(_("Change"), least=24, whole=True)), rows)
    if not found:
        app.console.tell(_("No change was recorded."))
    elif more:
        app.console.tell()
        app.console.tell(_("There are older changes. To see them: --limit {count}", count=10 * options.limit))
    return Answer({"more": more, "changes": [
        {"id": c.id, "at": c.at, "run": c.run_id, "device": c.device_id,
         "name": names[c.device_id].title if c.device_id in names else None, "kind": c.kind,
         "nature": nature(c.kind), "subject": c.subject, "before": c.before, "after": c.after,
         "text": words.change(c)} for c in found]})


def _painted(cell: Cell) -> Cell:
    return Cell(_(cell.text), cell.style)


# Comparison

CONDITIONS = {"new": N_("a new device"), "missing": N_("a device that is no longer observed"),
              "change": N_("any difference")}


def compare(parser: Parser) -> Handler:
    parser.argument("before", nargs="?", default="previous", help=_("oldest side. The last but one run by default"))
    parser.argument("after", nargs="?", default="last", help=_("most recent side. The last run by default"))
    parser.option("--fail-on", metavar="WHAT", type=one_of(CONDITIONS), action="append", default=[],
                  help=_("return the exit code 1 for {names}", names=", ".join(CONDITIONS)))
    parser.about(_("Compares two inventories: devices, addresses, services, versions, certificates and "
                   "findings.\n\nA side is the number of a run, \"last\", \"previous\", \"now\" for the current "
                   "inventory, or an inventory exported in JSON, even by another computer."),
                 "", "3 5", "before.json now", "--fail-on new --quiet")
    return _compare


def _compare(app: App, options: Namespace) -> Answer:
    before, after = (_side(app, text) for text in (options.before, options.after))
    if (before["generated_at"], before.get("scan")) == (after["generated_at"], after.get("scan")):
        raise CommandError("Both sides are the same inventory, of {date}.", date=words.when(before["generated_at"]),
                           hint=_("The runs: {command}", command=f"{PROGRAM} runs"))
    result = confront(before, after)
    _display(app, result, _suggested(before, after))
    counts = {status: len(result.of(status)) for status in STATUSES}
    reached = [c for c in options.fail_on if (not result.empty if c == "change" else counts[c])]
    if reached:
        app.console.tell()
        app.console.tell(_("Exit code 1, because of --fail-on: {names}.",
                           names=", ".join(_(CONDITIONS[c]) for c in reached)))
    return Answer({"before": result.before, "after": result.after,
                   "counts": counts | {"unchanged": result.unchanged},
                   "devices": [_difference_data(d) for d in result.devices], "reached": reached},
                  Code.ATTENTION if reached else Code.OK)


def _difference_data(item: DeviceDifference) -> dict[str, Any]:
    return {"id": item.id, "name": item.title, "address": item.ip, "status": item.status, "presence": item.presence,
            "differences": [asdict(d) | {"nature": d.nature, "text": str(d)} for d in item.differences]}


def _side(app: App, text: str) -> dict[str, Any]:
    """One side of the comparison, as a document."""
    if text == "now":
        return document.build(app.ws)
    if text in ("last", "previous") or text.isdigit():
        copies = app.ws.snapshots.all()
        if text.isdigit():
            run = find_run(app, text)      # A run that does not exist is not a run without a copy.
            found = next((s for s in copies if s.run_id == run.id), None)
            if found is None:
                raise CommandError("The inventory of the run {number} was not kept.", number=text,
                                   hint=_("Kept: {numbers}", numbers=kept) if (kept := _kept(copies)) else "")
        else:
            place = 0 if text == "last" else 1
            if len(copies) <= place:
                raise CommandError("Two runs are needed, and this workspace has {count}.",
                                   count=len(copies), hint=_("To make one more: {command}",
                                                             command=f"{PROGRAM} discover"))
            found = copies[place]
        return app.ws.snapshots.load(found.id)
    return document.read(Path(text).expanduser())


def _kept(copies: Iterable[SnapshotInfo]) -> str:
    return ", ".join(str(s.run_id) for s in copies if s.run_id is not None)


def _suggested(*sides: dict[str, Any]) -> set[str]:
    """Titles of the possible vulnerabilities. They are counted, because one program can have hundreds of them."""
    return {rule.text("title", item.get("params") or {}) for side in sides for item in side["findings"]
            if (rule := RULES.get(str(item.get("rule")))) is not None and rule.kind == VULNERABILITY}


def _display(app: App, result: Comparison, possible: set[str]) -> None:
    out = app.console.out
    out.fields([(label, ", ".join(x for x in (
        words.when(side["at"], seconds=True), plural(side["devices"], "{count} device", "{count} devices"),
        side["profile"], side["workspace"]) if x))
        for label, side in ((_("Before"), result.before), (_("After"), result.after))])
    for notice in result.notices:
        app.console.notice(notice)
    for status, title in STATUSES.items():
        found = result.of(status)
        if not found:
            continue
        out.heading(f"{_(title)} ({len(found)})")
        for item in found:
            out.line(Cell(f"{item.title}, {item.ip}" if item.ip and item.ip != item.title else item.title,
                          "cyan" if status == "new" else "yellow" if status == "missing" else ""), 2)
            for d in item.differences:
                if (d.after or d.before) not in possible:
                    service = d.subject if d.kind.startswith("finding.") else ""
                    out.line(f"{d} ({service})" if service else str(d), 4)
            if new := sum(d.after in possible for d in item.differences):
                out.line(plural(new, "{count} new possible vulnerability",
                                "{count} new possible vulnerabilities"), 4)
            if gone := sum(d.before in possible for d in item.differences):
                out.line(plural(gone, "{count} possible vulnerability no longer applies",
                                "{count} possible vulnerabilities no longer apply"), 4)
    out.line()
    if result.empty:
        out.line(_("No difference."))
    else:
        out.line(plural(result.unchanged, "{count} device did not change.", "{count} devices did not change."))
