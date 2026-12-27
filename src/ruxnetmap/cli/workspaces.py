"""Workspaces, their perimeter and their settings, and the runs they contain."""
from __future__ import annotations

import re
import sqlite3
from argparse import Namespace
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

from ruxnetmap import config
from ruxnetmap.audit.rules import RULES
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, CommandError, Handler, destination
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser, number
from ruxnetmap.core.errors import ScopeError
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.text import clean, parse_iso
from ruxnetmap.core.words import duration, volume
from ruxnetmap.diagnostics.bench import NAME
from ruxnetmap.engine.profiles import PROFILES
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.runs import Run
from ruxnetmap.storage.workspace import DATABASE, DEFAULTS, Workspace, WorkspaceInfo

# Workspaces

def listing(parser: Parser) -> Handler:
    parser.about(_("Lists the workspaces. Each one has its own database: two sites or two customers never "
                   "mix.\n\nThe commands work in the current one, unless --workspace names another one."), "")
    return _listing


def _listing(app: App, _options: Namespace) -> Answer:
    found, chosen = app.stores.all(), app.options.workspace
    current = app.folder(chosen).name if chosen else next((w.id for w in found if not w.error), "")
    invented = {w.id for w in found if _synthetic(w)}
    app.console.out.table(
        (Column(_("Name"), least=12), Column(_("Current"), rank=1), Column(_("Identifier")),
         Column(_("Perimeter"), least=18, listed=True), Column(_("Devices"), right=True),
         Column(_("Last used"), rank=2)),
        [(f"{w.name} ({_('invented')})" if w.id in invented else w.name,
          _("yes") if w.id == current else "", w.id, Cell(_("Damaged: {error}", error=w.error), "red")
          if w.error else ", ".join(w.networks), str(w.devices), words.when(w.last_used)) for w in found])
    if not found:
        app.console.tell(_("There is no workspace yet."))
    return Answer({"workspaces": [_info(w) | {"current": w.id == current, "synthetic": w.id in invented}
                                  for w in found]})


def _info(w: WorkspaceInfo) -> dict[str, Any]:
    return {"id": w.id, "name": w.name, "description": w.description, "path": str(w.path),
            "networks": list(w.networks), "devices": w.devices, "last_used": w.last_used or None,
            "error": w.error or None}


def _entry(text: str, **options: Any) -> ScopeEntry:
    try:
        return ScopeEntry.parse(text, **options)
    except ScopeError as exc:
        hint = _("If you administer them, add --public.") if "public" in exc.message.text else ""
        raise CommandError(exc.message, hint=hint) from exc


def create(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the site, of the customer or of the network"))
    parser.option("--scope", metavar="NETWORK", action="append", default=[],
                  help=_("network that you may scan, such as 192.168.1.0/24. Repeat it for several networks"))
    parser.option("--description", metavar="TEXT", default="", help=_("free text"))
    parser.option("--public", action="store_true",
                  help=_("confirm that you administer the public addresses of these networks"))
    parser.about(_("Creates a workspace and makes it the current one. The perimeter is the list of the networks "
                   "that you may contact: nothing is ever sent outside of it."),
                 "Office --scope 192.168.50.0/24 --scope 192.168.60.0/24")
    return _create


def _create(app: App, options: Namespace) -> Answer:
    entries = [_entry(text, public_ack=options.public) for text in options.scope]
    if any(w.name.casefold() == options.name.strip().casefold() for w in app.stores.all()):
        raise CommandError("A workspace is already called {name}.", name=options.name)
    ws = app.adopt(app.stores.create(options.name, options.description, entries))
    app.console.out.line(_("The workspace {name} is ready. It is now the current one.", name=ws.name))
    if entries:
        app.console.tell(_("To find the devices: {command}", command=f"{PROGRAM} discover --profile quick"))
    else:
        app.console.tell(_("Its perimeter is empty. To add a network: {command}",
                           command=f"{PROGRAM} workspace scope add 192.168.1.0/24"))
    return Answer(_contents(app))


def use(parser: Parser) -> Handler:
    parser.argument("name", help=_("name or identifier of the workspace"))
    parser.about(_("Makes a workspace the current one, for the command line and for the graphical interface."),
                 "Office")
    return _use


def _use(app: App, options: Namespace) -> Answer:
    ws = app.adopt(app.stores.open(app.folder(options.name).name))
    app.console.out.line(_("The current workspace is {name}.", name=ws.name))
    return Answer(_contents(app))


def demo(parser: Parser) -> Handler:
    parser.about(_("Opens the demonstration, a workspace with invented devices and their history, to discover the "
                   "program without a network. It always says that it is invented, and nothing can be scanned "
                   "from it."), "")
    return _demo


def _demo(app: App, _options: Namespace) -> Answer:
    from ruxnetmap.engine.demo import create as invent
    usable = [w for w in app.stores.all() if not w.error]
    known = next((w.id for w in usable if _synthetic(w)), "")
    app.console.waiting(_("Preparing the demonstration"))
    ws = app.adopt(app.stores.open(known) if known else invent(app.stores))
    app.console.out.line(_("The current workspace is {name}.", name=ws.name))
    app.console.tell(_("Its devices: {command}", command=f"{PROGRAM} inventory"))
    if other := next((w for w in usable if not _synthetic(w)), None):
        app.console.tell(_("To come back to {name}: {command}", name=other.name,
                           command=f"{PROGRAM} workspace use {other.id}"))
    return Answer(_contents(app))


def _synthetic(info: WorkspaceInfo) -> bool:
    """Whether this workspace is the demonstration, read without opening it."""
    try:
        db = sqlite3.connect(f"file:{(info.path / DATABASE).as_posix()}?mode=ro", uri=True, timeout=2)
        try:
            return bool(db.execute("SELECT count(*) FROM meta WHERE key = 'synthetic' AND value = 'true'")
                        .fetchone()[0])
        finally:
            db.close()
    except sqlite3.Error:
        return False      # A damaged one is listed with its error.


def show(parser: Parser) -> Handler:
    parser.argument("name", nargs="?", default="", help=_("name or identifier. The current one if it is left out"))
    parser.about(_("Shows the perimeter, the contents and the location of a workspace."), "", "Office")
    return _show


def _show(app: App, options: Namespace) -> Answer:
    app.options.workspace = options.name or app.options.workspace
    ws, out = app.ws, app.console.out
    data = _contents(app)
    out.line(Cell(ws.name, "bold"))
    if ws.description:
        out.line(ws.description)
    out.line()
    last = data["last_run"]
    out.fields((
        (_("Identifier"), ws.id), (_("Folder"), str(ws.directory)),
        (_("Database"), str(volume(data["database_bytes"]))),
        (_("Devices"), str(data["devices"])),
        (_("Open findings"), str(data["open_findings"])),
        (_("Possible vulnerabilities"), str(data["vulnerabilities"] or "")),
        (_("Last run"), _("number {number}, {profile}, {date}", number=last["id"], profile=last["profile"],
                          date=words.when(last["started_at"])) if last else _("none")),
        (_("Copies kept to compare"), str(data["snapshots"]))))
    out.heading(_("Perimeter"))
    _scope_table(app, ws)
    return Answer(data)


def _contents(app: App) -> dict[str, Any]:
    ws, opened = app.ws, app.open_findings()
    runs = ws.runs.recent(1, finished=True)
    return {"id": ws.id, "name": ws.name, "description": ws.description, "synthetic": ws.synthetic,
            "path": str(ws.directory), "database_bytes": (ws.directory / DATABASE).stat().st_size,
            "devices": sum(n for p, n in ws.inventory.count().items() if not Presence(p).manual),
            "open_findings": len(opened["findings"]), "vulnerabilities": len(opened["vulnerabilities"]),
            "snapshots": len(ws.snapshots.all()), "last_run": run_data(runs[0]) if runs else None,
            "scope": _scope_data(ws), "settings": {k: ws.setting(k) for k in DEFAULTS}}


# Perimeter

def _scope_data(ws: Workspace) -> list[dict[str, Any]]:
    return [{"network": str(e.network), "excluded": e.excluded, "label": e.label, "vlan": e.vlan,
             "public": not e.is_private} for e in ws.scope().entries]


def _scope_table(app: App, ws: Workspace) -> None:
    entries = ws.scope().entries
    if not entries:
        app.console.out.line(_("Empty: nothing can be scanned."))
        return
    app.console.out.table(
        (Column(_("Network")), Column(_("Rule")), Column(_("Addresses"), right=True, rank=2),
         Column(_("VLAN"), rank=3), Column(_("Label"), least=12, rank=1)),
        [(str(e.network), Cell(_("Excluded"), "yellow") if e.excluded else _("Authorised"),
          words.figure(e.network.num_addresses), str(e.vlan or ""), e.label) for e in entries])


def scope_list(parser: Parser) -> Handler:
    parser.about(_("Lists the networks that you may contact from this workspace, and the exclusions."), "")

    def run(app: App, _options: Namespace) -> Answer:
        _scope_table(app, app.ws)
        return Answer({"scope": _scope_data(app.ws)})
    return run


def scope_add(parser: Parser) -> Handler:
    parser.argument("network", nargs="+", help=_("network such as 192.168.1.0/24, or one address"))
    parser.option("--label", metavar="TEXT", default="", help=_("name of the segment"))
    parser.option("--vlan", metavar="NUMBER", type=number(1, 4094), help=_("VLAN of the segment"))
    parser.option("--exclude", action="store_true", help=_("never contact these addresses, even inside a network"))
    parser.option("--public", action="store_true", help=_("confirm that you administer these public addresses"))
    parser.about(_("Authorises a network. Add only what you administer, or what you were asked to examine."),
                 "192.168.60.0/24 --label Servers --vlan 60", "192.168.60.128/28 --exclude")
    return _scope_add


def _scope_add(app: App, options: Namespace) -> Answer:
    entries = [_entry(text, label=options.label, vlan=options.vlan, excluded=options.exclude,
                      public_ack=options.public) for text in options.network]
    for entry in entries:
        app.ws.add_scope(entry)
    _scope_table(app, app.ws)
    return Answer({"scope": _scope_data(app.ws)})


def scope_remove(parser: Parser) -> Handler:
    parser.argument("network", nargs="+", help=_("network to remove, as it is listed"))
    parser.about(_("Removes networks or exclusions from the perimeter. The devices already found stay in the "
                   "inventory."), "192.168.60.0/24")
    return _scope_remove


def _scope_remove(app: App, options: Namespace) -> Answer:
    known = {str(e.network): e for e in app.ws.scope().entries}
    for text in options.network:
        network = text if text in known else f"{text}/32"
        if network not in known:
            raise CommandError("{network} is not in the perimeter.", network=text,
                               hint=_("The perimeter: {command}", command=f"{PROGRAM} workspace scope"))
        app.ws.remove_scope(network, excluded=known[network].excluded)
    _scope_table(app, app.ws)
    return Answer({"scope": _scope_data(app.ws)})


# Settings

def _whole(low: int, high: int) -> Callable[[App, str], int]:
    def read(_app: App, text: str) -> int:
        if not text.isascii() or not text.isdigit() or not low <= int(text) <= high:
            raise CommandError('"{value}" is not a number between {low} and {high}.', value=text,
                               low=low, high=high)
        return int(text)
    return read


def _profile(_app: App, text: str) -> str:
    if text not in PROFILES:
        raise CommandError("{name} is not a scan profile. Use one of: {options}.", name=text,
                           options=", ".join(PROFILES))
    return text


def _rules(_app: App, text: str) -> list[str]:
    chosen = sorted({r for r in text.replace(" ", ",").split(",") if r and r != "none"})
    if unknown := [r for r in chosen if r not in RULES]:
        raise CommandError("{name} is not a rule of the audit. Use one of: {options}.", name=unknown[0],
                           options=", ".join(RULES))
    return chosen


def _probe(_app: App, text: str) -> str:
    if text != "auto" and not NAME.fullmatch(text):
        raise CommandError('"{text}" is not a host name.', text=text)
    return "" if text == "auto" else text


SETTINGS: dict[str, tuple[Callable[[App, str], Any], str]] = {
    "interface": (lambda app, text: "" if text == "auto" else app.named_interface(text).name,
                  N_("interface used by the discoveries, or auto")),
    "profile": (_profile, N_("profile of a discovery that names none")),
    "max_targets": (_whole(1, config.MAX_TARGETS), N_("addresses accepted in one discovery")),
    "rate": (_whole(1, config.MAX_RATE), N_("packets per second")),
    "workers": (_whole(1, config.MAX_WORKERS), N_("simultaneous tasks")),
    "timeout_ms": (_whole(config.MIN_TIMEOUT_MS, config.MAX_TIMEOUT_MS), N_("milliseconds to wait for an answer")),
    "certificate_days": (_whole(1, 3650), N_("days before the end of a certificate that raise a finding")),
    "audit_disabled": (_rules, N_("audit rules that are not applied, separated by commas, or none")),
    "internet_probe": (_probe, N_("site used to check the Internet access, or auto")),
    "keep_days": (_whole(0, 36_500), N_("days during which the runs are kept, 0 for ever")),
    "keep_samples_days": (_whole(0, 36_500), N_("days during which the measurements are kept, 0 for ever")),
    "keep_snapshots": (_whole(1, 10_000), N_("copies of the inventory kept to compare two dates")),
    "keep_captures_days": (_whole(0, 36_500), N_("days during which the captures are kept, 0 for ever")),
    "captures_mb": (_whole(1, 10_000_000), N_("megabytes that all the captures can use")),
}


def settings(parser: Parser) -> Handler:
    parser.argument("change", nargs="*", metavar="KEY=VALUE",
                    help=_("setting to change. Without it, they are listed"))
    parser.about(_("Reads or changes the settings of a workspace. A discovery can replace them with its options. "
                   "The name and the description are changed in the same way."),
                 "", "profile=quick rate=100", 'name="Head office"')
    parser.notes(_("Settings:"), ((key, _(text)) for key, (_read, text) in SETTINGS.items()))
    return _settings


def _settings(app: App, options: Namespace) -> Answer:
    ws = app.ws
    changes: dict[str, Any] = {}
    for item in options.change:
        key, equal, text = item.partition("=")
        key = key.strip().replace("-", "_")
        if not equal:
            raise CommandError("Write {key} as a setting and its value.", key=item,
                               hint=_("For example: {command}", command=f"{PROGRAM} workspace set rate=100"))
        if key in ("name", "description"):
            changes[key] = clean(text, 500)
        elif key in SETTINGS:
            changes[key] = SETTINGS[key][0](app, text.strip())
        else:
            raise CommandError("{key} is not a setting. Use one of: {options}.", key=key,
                               options=", ".join(("name", "description", *SETTINGS)))
    if "name" in changes or "description" in changes:
        ws.rename(changes.pop("name", ws.name), changes.pop("description", None))
    for key, value in changes.items():
        ws.set_setting(key, value)
    if {"certificate_days", "audit_disabled"} & changes.keys():
        app.reassess()
    values = {k: ws.setting(k) for k in SETTINGS if not options.change or k in changes}
    app.console.out.table(
        (Column(_("Setting")), Column(_("Value"), least=10, whole=True),
         Column(_("Meaning"), least=20, rank=1, whole=True)),
        [(k, (", ".join(v) or "none") if isinstance(v, list) else str(v) if v != "" else "auto",
          _(SETTINGS[k][1])) for k, v in values.items()])
    return Answer({"name": ws.name, "description": ws.description,
                   "settings": {k: ws.setting(k) for k in SETTINGS}})


# Copies

def _output(parser: Parser, text: str) -> None:
    parser.option("--force", action="store_true", help=_("replace the file if it exists"))
    parser.argument("file", metavar="FILE", help=text)


def backup(parser: Parser) -> Handler:
    parser.argument("file", metavar="FILE", nargs="?",
                    help=_("where to write it. In the workspace if it is left out"))
    parser.option("--force", action="store_true", help=_("replace the file if it exists"))
    parser.about(_("Copies the database of the workspace. The copy is complete and verified, even while a scan is "
                   "running."), "", "/srv/backup/office.sqlite3")
    return _backup


def _backup(app: App, options: Namespace) -> Answer:
    path = app.ws.backup(destination(options.file, force=options.force) if options.file else None)
    app.console.out.line(str(path))
    return Answer({"file": str(path), "bytes": path.stat().st_size})


def export(parser: Parser) -> Handler:
    _output(parser, _("archive to write"))
    parser.about(_("Writes the whole workspace in one archive, to open it on another computer with \"workspace "
                   "restore\". Captures and secrets are never included. To write the inventory for another "
                   "program, use \"export\"."), "office.rux.zip")
    return _export


def _export(app: App, options: Namespace) -> Answer:
    path = app.stores.export(app.ws, destination(options.file, force=options.force))
    app.console.out.line(str(path))
    return Answer({"file": str(path), "bytes": path.stat().st_size})


def restore(parser: Parser) -> Handler:
    parser.argument("file", metavar="FILE", help=_("archive or backup to read"))
    parser.option("--name", metavar="TEXT", default="", help=_("name of the new workspace"))
    parser.about(_("Creates a workspace from an archive or from a backup and makes it the current one. The "
                   "existing workspaces are never replaced."), "office.rux.zip --name \"Office, last month\"")
    return _restore


def _restore(app: App, options: Namespace) -> Answer:
    ws = app.adopt(app.stores.restore(Path(options.file).expanduser()))
    if options.name:
        ws.rename(options.name)
    app.console.out.line(_("The workspace {name} was restored. It is now the current one.", name=ws.name))
    return Answer(_contents(app))


def delete(parser: Parser) -> Handler:
    parser.argument("name", help=_("name or identifier of the workspace"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Moves a workspace to the trash folder. Its data is only erased when you empty this folder."),
                 "Office")
    return _delete


def _delete(app: App, options: Namespace) -> Answer:
    path = app.folder(options.name)
    info = next(w for w in app.stores.all() if w.path == path)
    app.confirm(_("Move {name}, with {count} devices, to the trash folder?", name=info.name, count=info.devices),
                yes=options.yes)
    trash = app.stores.discard(info.id)
    app.console.out.line(_("{name} is now in {path}.", name=info.name, path=trash))
    app.console.tell(_("To bring it back: {command}", command=f"{PROGRAM} workspace restore {trash / DATABASE}"))
    return Answer({"id": info.id, "name": info.name, "trash": str(trash)})


# Runs

def run_data(run: Run, *, complete: bool = False) -> dict[str, Any]:
    found = {"id": run.id, "kind": run.kind, "profile": run.profile or run.kind, "status": run.status,
             "label": run.label, "started_at": run.started_at, "finished_at": run.finished_at,
             "seconds": _seconds(run), "interface": run.interface, "vantage": run.vantage,
             "targets": run.targets.dump(), "addresses_tested": run.probed.count, "hosts": run.hosts_up}
    if complete:
        found |= {"tools": run.tools, "options": run.options, "commands": run.coverage.get("commands", []),
                  "notices": [str(n) for n in run.notices]}
    return found


def _seconds(run: Run) -> float | None:
    if not run.finished_at:
        return None
    return round((parse_iso(run.finished_at) - parse_iso(run.started_at)).total_seconds(), 1)


def runs_list(parser: Parser) -> Handler:
    parser.option("--limit", metavar="NUMBER", type=number(1, 100_000), default=20, help=_("20 by default"))
    parser.about(_("Lists the scans and the imports, the most recent first. The number of a run is used by \"runs "
                   "show\", \"history --run\" and \"compare\"."), "", "--limit 100")
    return _runs_list


def _runs_list(app: App, options: Namespace) -> Answer:
    found = app.ws.runs.recent(options.limit)
    app.console.out.table(
        (Column(_("Run"), right=True), Column(_("Started")), Column(_("Profile")), Column(_("Status")),
         Column(_("Duration"), right=True, rank=2), Column(_("Answered"), right=True),
         Column(_("Targets"), least=18, rank=3, listed=True), Column(_("Name"), least=12, rank=1)),
        [(str(r.id), words.when(r.started_at), r.profile or r.kind, words.status(r.status),
          str(duration(s)) if (s := _seconds(r)) is not None else "", str(r.hosts_up), str(r.targets), r.label)
         for r in found])
    if not found:
        app.console.tell(_("Nothing was scanned or imported yet."))
    return Answer({"runs": [run_data(r) for r in found]})


def find_run(app: App, text: str) -> Run:
    """The run that this text designates: its number, or the last one that ended."""
    if text == "last":
        if found := app.ws.runs.recent(1, finished=True):
            return found[0]
        raise CommandError("Nothing was scanned or imported yet.")
    if not re.fullmatch(r"[0-9]{1,9}", text):
        raise CommandError('"{text}" is not the number of a run.', text=text,
                           hint=_("The runs: {command}", command=f"{PROGRAM} runs"))
    return app.ws.runs.get(int(text))


def runs_show(parser: Parser) -> Handler:
    parser.argument("run", help=_("number of the run, or last"))
    parser.about(_("Shows what a run was asked to do, what it really tested, with which tools, and its notices."),
                 "3", "last")
    return _runs_show


def _runs_show(app: App, options: Namespace) -> Answer:
    run, out = find_run(app, options.run), app.console.out
    data = run_data(run, complete=True)
    profile = PROFILES.get(run.profile)
    out.line(Cell(_("Run {number}", number=run.id) + (f", {run.label}" if run.label else ""), "bold"))
    out.line()
    seconds = data["seconds"]
    ended = words.status(run.status)
    out.fields((
        (_("Profile"), _(profile.name) if profile else run.profile or run.kind),
        (_("Status"), ended),
        (_("Started"), words.when(run.started_at, seconds=True)),
        (_("Duration"), str(duration(seconds)) if seconds is not None else ""),
        (_("Interface"), ", ".join(x for x in (run.interface, run.vantage) if x)),
        (_("Targets"), str(run.targets)),
        (_("Tested"), plural(run.probed.count, "{count} address", "{count} addresses") if run.probed else ""),
        (_("Answered"), plural(run.hosts_up, "{count} address", "{count} addresses")),
        (_("Tools"), ", ".join(f"{k} {v}" for k, v in run.tools.items()))))
    _several(app, _("Commands"), map(words.command, data["commands"]))
    _several(app, _("Notices"), data["notices"])
    app.console.tell()
    app.console.tell(_("What it changed: {command}", command=f"{PROGRAM} history --run {run.id}"))
    return Answer({"run": data})


def _several(app: App, title: str, lines: Iterable[str]) -> None:
    lines = list(lines)
    if lines:
        app.console.out.heading(title)
        for text in lines:
            app.console.out.line(text, 2)


def runs_rename(parser: Parser) -> Handler:
    parser.argument("run", help=_("number of the run, or last"))
    parser.argument("name", help=_("new name, empty to remove it"))
    parser.about(_("Names a run, to recognise it in the lists, the comparisons and the reports."),
                 '3 "Before the new firewall"')
    return _runs_rename


def _runs_rename(app: App, options: Namespace) -> Answer:
    chosen = find_run(app, options.run).id
    app.ws.runs.rename(chosen, clean(options.name, 120))
    run = app.ws.runs.get(chosen)
    app.console.out.line(_("Run {number}: {name}", number=run.id, name=run.title))
    return Answer({"run": run_data(run)})

