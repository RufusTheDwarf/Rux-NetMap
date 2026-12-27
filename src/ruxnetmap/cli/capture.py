"""Captures: what a file shows, a recording with an end, and the switch at the other end of the cable."""
from __future__ import annotations

from argparse import Namespace
from collections.abc import Callable, Iterable
from dataclasses import asdict
from pathlib import Path
from typing import Any

from ruxnetmap.capture import live
from ruxnetmap.capture.analysis import analyse as read
from ruxnetmap.capture.live import CapturePlan, CaptureTool, Stored
from ruxnetmap.capture.model import Analysis, Neighbour, Weight, by_device
from ruxnetmap.capture.observe import ARTIFACT, Kept, import_capture, keep_neighbours, stored_analysis
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.diagnostics import explain, real_site
from ruxnetmap.cli.exchange import brought
from ruxnetmap.cli.parser import Parser, number
from ruxnetmap.cli.workspaces import find_run
from ruxnetmap.core.errors import ToolError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.words import duration, milliseconds, throughput, volume

SHOWN = 15              # conversations in the text, the largest ones
STATES = {"open": N_("Opened"), "refused": N_("Refused"), "silent": N_("No answer"), "undecided": N_("Undecided"),
          "one-way": N_("One direction seen"), "running": N_("Already open")}


# What a capture shows

def _limit(parser: Parser) -> None:
    parser.option("--limit", metavar="NUMBER", type=number(1, 10_000), default=SHOWN,
                  help=_("conversations displayed, the largest first. {number} by default", number=SHOWN))


def analyse(parser: Parser) -> Handler:
    parser.argument("file", help=_("capture in the pcap or pcapng format, or the name of a capture kept here"))
    parser.option("--no-import", action="store_true",
                  help=_("only look at it. Otherwise, what it proves is added to the inventory"))
    parser.option("--outside", action="store_true",
                  help=_("also add the private addresses that are not in the perimeter. They are never contacted"))
    _limit(parser)
    parser.about(_("Reads a capture and says what it contains: exchanges, delays, errors, and what deserves "
                   "attention. The devices that spoke inside the perimeter are added to the inventory, and the "
                   "analysis is kept with them. Nothing is contacted, and the content of the exchanges is neither "
                   "displayed nor kept.\n\nA capture proves that a device was present, never that another one was "
                   "absent. Without a workspace, or in the demonstration, it is only read."),
                 "office.pcapng", "office.pcapng --no-import --limit 50", "last --json")
    return _analyse


def _analyse(app: App, options: Namespace) -> Answer:
    if options.outside and options.no_import:
        raise CommandError("--outside chooses what is added, and --no-import adds nothing.")
    path = Path(options.file).expanduser()
    stored = None if path.exists() else _stored(app, options.file)
    ws = None if options.no_import else real_site(app)
    if ws is None:
        found = _read(app, stored.files if stored else [path])
        if stored is not None:
            found.file = stored.name
        _display(app, found, options.limit)
        app.console.tell()
        app.console.tell(_("Nothing was added to an inventory."))
        return Answer(_data(found) | {"run": None})
    cancel = Cancel()
    kept: Kept = app.stoppable(lambda: import_capture(
        ws, stored.files[0] if stored else path, outside=options.outside, cancel=cancel, progress=_progress(app)),
        cancel)
    _display(app, kept.analysis, options.limit)
    app.console.out.line()
    details = brought(app, kept.analysis.file, _("Packet capture"), kept, outside=options.outside)
    return Answer(_data(kept.analysis) | details, Code.OK if kept.run_id is not None else Code.PARTIAL)


def _progress(app: App) -> Callable[[Message, float], None]:
    return lambda text, part: app.console.waiting(str(text), part or None)


def _read(app: App, files: Iterable[Path]) -> Analysis:
    cancel = Cancel()
    return app.stoppable(lambda: read(files, cancel=cancel, progress=_progress(app)), cancel)


def _display(app: App, a: Analysis, limit: int) -> None:
    """The figures, what they suggest, then the largest exchanges."""
    out = app.console.out
    for notice in a.notices:
        app.console.notice(notice)
    out.line(Cell(a.file or _("Capture"), "bold"))
    out.line(", ".join(filter(None, (a.format, ", ".join(a.interfaces[:3]), a.program,
                                     str(volume(a.size)) if a.size else ""))))
    out.line()
    out.fields(_figures(a))
    out.heading(_("Observations"))
    left = max(len(_(w.label)) for w in Weight) + 2
    for item in a.observations:
        explain(out, Cell(_(item.weight.label), "yellow" if item.weight is Weight.CHECK else ""), left,
                str(item.result), item.evidence, item.hypothesis, item.following)
    if not a.observations:
        out.line(_("Nothing unusual was measured in this capture."))
    _conversations(app, a, limit)


def _figures(a: Analysis) -> list[tuple[str, str | Cell]]:
    seconds, tcp = a.seconds, a.tcp
    exchanges = sum(a.conversation_count.values())
    unanswered = [plural(tcp.refused, "{count} refused", "{count} refused") if tcp.refused else "",
                  plural(tcp.silent, "{count} without answer", "{count} without answer") if tcp.silent else ""]
    opening = _("opening in {ms} (median)", ms=milliseconds(tcp.handshake.median)) if tcp.handshake.count else ""
    share = 100 * tcp.resent / tcp.segments if tcp.segments else 0.0

    def joined(*parts: object) -> str:
        return ", ".join(str(p) for p in parts if p)
    return [
        (_("Duration"), joined(duration(seconds), a.started and _("from {date}", date=words.when(
            a.started, seconds=True)))),
        (_("Packets"), joined(words.figure(a.packets), seconds and _("{count} per second",
                                                                    count=round(a.packets / seconds)))),
        (_("Volume"), joined(volume(a.bytes), seconds and _("{rate} on average",
                                                           rate=throughput(a.bytes * 8 / seconds)))),
        (_("Addresses"), joined(words.figure(a.endpoint_count), plural(exchanges, "{count} conversation",
                                                                       "{count} conversations"))),
        (_("TCP connections"), Cell(joined(words.figure(tcp.connections), *unanswered, opening),
                                    "yellow" if any(unanswered) else "") if tcp.connections else ""),
        (_("Sent again"), Cell(f"{share:.1f} %, " + _("{resent} of {total} TCP segments", resent=tcp.resent,
                                                      total=tcp.segments), "yellow" if share >= 1 else "")
         if tcp.segments else "")]


def _service(name: str, proto: str, port: int, guessed: bool) -> str:
    """A question mark follows a name that is only the usual use of the port."""
    text = f"{proto}/{port}" if port else proto
    return f"{text} {name}{' ?' if guessed else ''}" if name and name != proto else text


def _conversations(app: App, a: Analysis, limit: int) -> None:
    out, total = app.console.out, sum(a.conversation_count.values())
    if not a.conversations:
        return
    shown = sorted(a.conversations, key=lambda c: -c.bytes)[:limit]
    out.heading(_("Largest conversations"))
    out.table(
        (Column(_("Client")), Column(_("Server")), Column(_("Service"), least=12),
         Column(_("Name asked"), least=16, rank=3), Column(_("State"), rank=2),
         Column(_("Packets"), right=True, rank=6), Column(_("Volume"), right=True),
         Column(_("Duration"), right=True, rank=5), Column(_("Opening"), right=True, rank=7),
         Column(_("Sent again"), right=True, rank=4)),
        [(c.a, c.b, _service(c.service, c.proto, c.b_port, c.guessed), c.name,
          Cell(_(STATES.get(c.state, "")), "yellow" if c.state in ("refused", "silent", "one-way") else ""),
          words.figure(c.packets), str(volume(c.bytes)), str(duration(c.seconds)),
          milliseconds(c.handshake_ms) if c.handshake_ms is not None else "", str(c.resent or "")) for c in shown])
    if total > len(shown):
        out.line(_("The {shown} largest of {count}.", shown=len(shown), count=total) + (
            " " + _("To see more of them: {command}", command=f"--limit {min(total, len(a.conversations))}")
            if len(a.conversations) > len(shown) else ""))
    if any(c.guessed for c in shown):
        app.console.tell(_("A question mark follows the usual use of a port, when the content did not confirm it."))


def _data(a: Analysis) -> dict[str, Any]:
    """The analysis as it is stored with a run, and its observations as sentences."""
    def text(value: Message | None) -> str | None:
        return None if value is None else str(value)
    return {"analysis": a.dump(), "observations": [
        {"id": o.id, "weight": str(o.weight), "result": str(o.result), "evidence": [str(e) for e in o.evidence],
         "hypothesis": text(o.hypothesis), "next": text(o.following), "addresses": o.addresses}
        for o in a.observations]}


# What is kept

def _stored(app: App, text: str) -> Stored:
    """A capture kept in the workspace, from its name. "last" is the most recent one."""
    if app.ws_if_any is not None and (found := live.captures(app.ws)):
        if text == "last":
            return found[0]
        if (named := next((s for s in found if s.name == text), None)) is not None:
            return named
    if text == "last":
        raise CommandError("No capture is kept in this workspace.",
                           hint=_("To make one: {command}", command=f"{PROGRAM} capture record --help"))
    raise CommandError("There is no file and no capture called {name}.", name=text,
                       hint=_("The captures kept here: {command}", command=f"{PROGRAM} capture"))


def _kept(s: Stored) -> dict[str, Any]:
    return {"name": s.name, "at": s.at, "interface": s.interface, "mac": s.mac or None, "addresses": s.addresses,
            "filter": s.filter, "whole": s.whole, "seconds": s.seconds, "packets": s.packets, "lost": s.lost,
            "ended": [str(n) for n in s.notices], "bytes": s.size, "files": [str(p) for p in s.files],
            "until": s.until or None}


def _content(whole: bool) -> str:
    return _("Complete packets") if whole else _("Headers")


def listing(parser: Parser) -> Handler:
    parser.about(_("Lists the captures recorded on this computer for this workspace, and the analyses that were "
                   "added to the inventory. An analysis stays readable when its capture is deleted."), "")
    return _listing


def _listing(app: App, _options: Namespace) -> Answer:
    ws, out = app.ws, app.console.out
    found = live.captures(ws)
    runs = [r for r in ws.runs.recent(100_000) if r.options.get("format") == ARTIFACT]
    if found:
        out.heading(_("Captures"))
    out.table(
        (Column(_("Name")), Column(_("Date"), rank=5), Column(_("Interface"), rank=4),
         Column(_("Filter"), least=12, rank=2), Column(_("Content"), rank=3),
         Column(_("Packets"), right=True, rank=1), Column(_("Size"), right=True), Column(_("Deleted on"), rank=1)),
        [(s.name, words.when(s.at), s.interface, s.filter, Cell(_content(s.whole), "yellow" if s.whole else ""),
          words.figure(s.packets) if s.packets is not None else "", str(volume(s.size)),
          words.when(s.until)[:10] or _("Never")) for s in found])
    if runs:
        out.heading(_("Analyses in the inventory"))
    out.table(
        (Column(_("Run"), right=True), Column(_("Captured")), Column(_("File"), least=20),
         Column(_("Interface"), rank=1), Column(_("Devices"), right=True)),
        [(str(r.id), words.when(r.started_at), r.label, r.interface, str(r.hosts_up)) for r in runs])
    if not found and not runs:
        app.console.tell(_("No capture is kept in this workspace."))
        app.console.tell(_("To make one: {command}", command=f"{PROGRAM} capture record --help"))
    used, allowed = sum(s.size for s in found), int(ws.setting("captures_mb")) * 1_000_000
    if found:
        app.console.tell()
        app.console.tell(_("{used} of the {allowed} that the captures can use.", used=volume(used),
                           allowed=volume(allowed)))
        app.console.tell(_("To read one of them again: {command}", command=f"{PROGRAM} capture show NAME"))
    return Answer({"captures": [_kept(s) for s in found], "bytes": used, "limit_bytes": allowed, "runs": [
        {"id": r.id, "started_at": r.started_at, "file": r.label, "interface": r.interface, "devices": r.hosts_up}
        for r in runs]})


def show(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of a capture kept here, number of a run, or last"))
    _limit(parser)
    parser.about(_("Shows an analysis again: the one stored with a run, or the one of a capture kept in the "
                   "workspace. \"last\" is the most recent capture."), "last", "5")
    return _show


def _show(app: App, options: Namespace) -> Answer:
    if options.name.isdigit():
        run = find_run(app, options.name)
        found = stored_analysis(app.ws, run.id)
        if found is None:
            raise CommandError("The run {number} is not the analysis of a capture.", number=run.id,
                               hint=_("The analyses: {command}", command=f"{PROGRAM} capture"))
        _display(app, found, options.limit)
        return Answer(_data(found) | {"run": run.id})
    if Path(options.name).expanduser().is_file():
        raise CommandError("{name} is a file, and not a capture kept here.", name=options.name,
                           hint=_("To read it: {command}", command=f"{PROGRAM} capture analyse {options.name}"))
    stored = _stored(app, options.name)
    found = _read(app, stored.files)
    found.file = stored.name
    _display(app, found, options.limit)
    return Answer(_data(found) | {"run": None})


def delete(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the capture, as it is listed"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Erases a capture of this workspace. The analysis added to the inventory stays readable."),
                 "20261227T101500-eth0")
    return _delete


def _delete(app: App, options: Namespace) -> Answer:
    ws = app.ws
    stored = next((s for s in live.captures(ws) if s.name == options.name), None)
    if stored is None:
        raise CommandError("There is no capture called {name}.", name=options.name,
                           hint=_("The captures kept here: {command}", command=f"{PROGRAM} capture"))
    app.confirm(_("Erase {name}, {size}?", name=stored.name, size=volume(stored.size)), yes=options.yes)
    live.delete(ws, stored.name)
    app.console.out.line(_("{name} is erased.", name=stored.name))
    return Answer({"deleted": stored.name, "bytes": stored.size})


# Recording

def record(parser: Parser) -> Handler:
    parser.option("--interface", metavar="NAME", required=True,
                  help=_("interface to listen to, as \"interfaces\" lists it. Always required"))
    parser.option("--duration", metavar="DELAY", type=words.seconds_of, required=True,
                  help=_("end after this delay, such as 60s or 10min. Always required"))
    parser.option("--size", metavar="MB", type=number(1, live.MAX_MEGABYTES), required=True,
                  help=_("megabytes that the capture can use, {limit} at most. Always required",
                         limit=live.MAX_MEGABYTES))
    parser.option("--filter", metavar="TEXT", default="",
                  help=_("record only these packets, for example \"host 192.168.1.10 and port 53\""))
    parser.option("--whole", action="store_true",
                  help=_("keep the complete packets, with their content. Only the headers otherwise"))
    parser.option("--files", metavar="NUMBER", type=number(1, live.MAX_FILES), default=1,
                  help=_("divide the capture in this number of files. When the size is reached, the end replaces "
                         "the beginning until the delay is over"))
    parser.option("-y", "--yes", action="store_true", help=_("start without asking, for a scheduled task"))
    parser.about(_("Records the traffic of one interface with dumpcap, tshark or tcpdump. A capture always has an "
                   "end: its duration, its size, or Ctrl+C, which keeps what was recorded.\n\nThe file stays on "
                   "this computer, readable by you alone, and is deleted after the delay of the setting "
                   "keep_captures_days. The exit code is 4 when the capture is shorter than its duration."),
                 "--interface eth0 --duration 60s --size 50",
                 "--interface eth0 --duration 8h --size 500 --files 10 --filter \"port 53\" --yes")
    return _record


def _record(app: App, options: Namespace) -> Answer:
    ws, tool = app.own_ws, _tool()
    plan = CapturePlan(app.named_interface(options.interface), options.duration, options.size, options.filter,
                       options.whole, options.files).validated()
    live.check_filter(tool, plan)
    if not app.console.quiet or app.console.interactive:
        _announce(app, tool, plan, ws.folder(live.FOLDER))
    app.confirm(_("Start this capture?"), yes=options.yes)
    cancel, whole = Cancel(), plan.megabytes * 1_000_000

    def progress(seconds: float, size: int) -> None:
        # The files of a rotating capture replace each other, so only the time tells how far it is.
        part = max(seconds / plan.seconds, size / whole if plan.files == 1 else 0.0)
        app.console.waiting(_("{interface}, {duration} of {limit}, {volume}", interface=plan.interface.title,
                              duration=duration(round(seconds)), limit=duration(plan.seconds), volume=volume(size)),
                            min(part, 1.0))
    found = app.stoppable(lambda: live.record(ws, plan, tool=tool, cancel=cancel, progress=progress), cancel)
    _recorded(app, found)
    return Answer({"capture": _kept(found)}, Code.PARTIAL if cancel.is_set() or found.notices else Code.OK)


def _tool() -> CaptureTool:
    """The capture program of this computer, when this user can really capture with it."""
    tool = live.detect()
    if tool.problem is not None:
        raise ToolError(tool.problem)
    return tool


def _announce(app: App, tool: CaptureTool, plan: CapturePlan, folder: Path) -> None:
    """What will be recorded, and the exact command. Only the date of its start is missing in the name."""
    err, link = app.console.err, plan.interface
    err.line(Cell(_("Capture on {interface}", interface=link.title), "bold"))
    err.line()
    err.fields((
        (_("Addresses"), ", ".join(map(str, link.addresses))),
        (_("Duration"), _("{limit} at most", limit=duration(plan.seconds))),
        (_("Size"), _("{limit} at most", limit=volume(plan.megabytes * 1_000_000)) + (
            ", " + _("in {count} files that replace each other", count=plan.files) if plan.files > 1 else "")),
        (_("Filter"), plan.filter or _("none")), (_("Content"), _content(plan.whole))))
    err.heading(_("Command"))
    err.lines(["  " + words.typed(live.command(tool, plan, folder / "DATE.pcapng"))])
    err.line()
    for notice in plan.notices:
        app.console.notice(notice)
    err.line()


def _recorded(app: App, s: Stored) -> None:
    out = app.console.out
    out.line(Cell(s.name, "bold"))
    out.fields((
        (_("Packets"), "" if s.packets is None else words.figure(s.packets)),
        (_("Lost"), Cell(words.figure(s.lost), "yellow") if s.lost else ""),
        (_("Duration"), str(duration(s.seconds))), (_("Size"), str(volume(s.size))),
        (_("Deleted on"), words.when(s.until)[:10] or _("Never")),
        (_("Files"), "\n".join(map(str, s.files)))), 2)
    for notice in s.notices:
        app.console.notice(notice)
    if s.lost:
        app.console.notice(_("This computer was too slow for this traffic. A filter gives a complete capture."))
    if s.packets == 0:
        app.console.notice(_("Nothing was recorded: no packet crossed the interface, or the filter left them out."))
    app.console.tell()
    app.console.tell(_("To read it: {command}", command=f"{PROGRAM} capture analyse {s.name}"))


# The switch

def switch(parser: Parser) -> Handler:
    parser.option("--interface", metavar="NAME", default="",
                  help=_("interface whose cable is followed. The main one if it is left out"))
    parser.option("--duration", metavar="DELAY", type=words.seconds_of, default=live.CDP_SECONDS,
                  help=_("wait this delay at most, from 5s to 5min. {delay} by default, one interval of CDP",
                         delay=f"{live.CDP_SECONDS}s"))
    parser.option("--no-import", action="store_true",
                  help=_("do not add the switch and the cable of this computer to the inventory"))
    parser.about(_("Says to which port of which switch this computer is connected. The switch announces it itself "
                   "over LLDP or CDP, from every thirty seconds to every minute. Nothing is sent, and the cable "
                   "is added to the map.\n\nThe exit code is 1 when no device announces itself, or when several "
                   "do: the port is then not certain."), "", "--interface eth0 --no-import")
    return _switch


def _switch(app: App, options: Namespace) -> Answer:
    if not 5 <= options.duration <= 300:
        raise CommandError("The wait lasts from 5 seconds to 5 minutes.")
    ws, link = None if options.no_import else real_site(app), app.interface(options.interface)
    if link is None:
        raise CommandError("No network interface is active.",
                           hint=_("To see why: {command}", command=f"{PROGRAM} doctor"))
    cancel, tool, out = Cancel(), _tool(), app.console.out
    app.console.tell(_("Listening to the announcements of the switch on {interface}, {duration} at most. Nothing "
                       "is sent.", interface=link.title, duration=duration(options.duration)))
    app.console.waiting(_("Waiting for LLDP or CDP"))
    heard = app.stoppable(lambda: live.listen_neighbours(link, seconds=options.duration, tool=tool, cancel=cancel),
                          cancel)
    groups = by_device(heard.neighbours)
    for group in groups:
        _neighbour(app, group)
    for notice in heard.notices:
        app.console.notice(notice)
    data: dict[str, Any] = {
        "interface": link.name, "seconds": heard.seconds, "certain": heard.switch is not None,
        "neighbours": [asdict(n) for n in heard.neighbours], "run": None}
    if ws is not None and heard.neighbours:
        title, kept = _("Announcements of the switch"), keep_neighbours(ws, heard)
        if kept.run_id is not None:
            ws.runs.rename(kept.run_id, f"{title}, {link.title}")
        data |= brought(app, link.title, title, kept)
    if cancel.is_set() and heard.switch is None:
        return Answer(data, Code.PARTIAL)
    if heard.switch is None:
        out.line(_("The port of this computer is not known.") if not groups else
                 _("The port of this computer is not certain."))
    return Answer(data, Code.OK if heard.switch is not None else Code.ATTENTION)


def _neighbour(app: App, told: list[Neighbour]) -> None:
    """One device. LLDP and CDP often complete each other."""
    def first(name: str) -> str:
        return next((str(value) for n in told if (value := getattr(n, name))), "")
    out, main = app.console.out, told[0]
    out.line(Cell(_("{device}, port {port}", device=main.title, port=main.port_title or "-"), "bold"))
    out.fields((
        (_("Announced by"), ", ".join(n.protocol for n in told)), (_("Port"), first("port")),
        (_("Description of the port"), first("port_name") if first("port_name") != first("port") else ""),
        (_("System"), first("system")), (_("Platform"), first("platform") or first("model")),
        (_("Addresses"), ", ".join(dict.fromkeys(ip for n in told for ip in n.addresses))),
        (_("VLAN"), first("vlan")), (_("Voice VLAN"), first("voice_vlan")),
        (_("Functions"), ", ".join(dict.fromkeys(c for n in told for c in n.capabilities))),
        (_("Hardware address"), main.mac)), 2)
