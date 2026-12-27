"""The discovery: a plan that is shown completely, an explicit agreement, then the scan and what it found."""
from __future__ import annotations

import re
from argparse import Namespace
from collections.abc import Iterable
from dataclasses import asdict, replace
from pathlib import Path
from typing import Any

from ruxnetmap import config
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler, samples
from ruxnetmap.cli.console import Cell, Column, Sheet
from ruxnetmap.cli.devices import table
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.cli.snmp import ask_passwords
from ruxnetmap.cli.workspaces import run_data
from ruxnetmap.core.errors import ScopeError
from ruxnetmap.core.i18n import Message, _, plural
from ruxnetmap.core.model import IP
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.core.text import clean
from ruxnetmap.core.words import duration
from ruxnetmap.discovery import snmp
from ruxnetmap.engine import prepare as engine
from ruxnetmap.engine.prepare import Prepared
from ruxnetmap.engine.profiles import PROFILES, Custom
from ruxnetmap.engine.scan import Outcome, Progress, Scan
from ruxnetmap.net.base import Interface
from ruxnetmap.scanners import nmap, scripts
from ruxnetmap.scanners.nmap import NmapInfo
from ruxnetmap.scope.plan import Consent, Scope
from ruxnetmap.scope.targets import AddressSet, parse_targets

MAX_LIST = 16 << 20                     # bytes of a file of targets


def discover(parser: Parser) -> Handler:
    parser.argument("target", nargs="*",
                    help=_("address, range, network, host name, @file with one target per line, or \"scope\" for "
                           "the whole perimeter, which is also the default"))
    parser.option("--profile", metavar="NAME", type=one_of(PROFILES), help=_("what to do. The list is below"))
    parser.option("--exclude", metavar="TARGET", action="append", default=[],
                  help=_("address, range or network to leave out. Repeat it if needed"))
    parser.option("--interface", metavar="NAME", default="",
                  help=_("interface to use. Chosen by the routes otherwise"))
    parser.option("--dry-run", action="store_true", help=_("show the plan and stop"))
    parser.option("-y", "--yes", action="store_true", help=_("start without asking, for a scheduled task"))
    parser.option("--label", metavar="TEXT", default="", help=_("name of this run"))
    parser.option("--rate", metavar="NUMBER", type=number(1, config.MAX_RATE), help=_("packets per second"))
    parser.option("--workers", metavar="NUMBER", type=number(1, config.MAX_WORKERS), help=_("simultaneous tasks"))
    parser.option("--timeout", metavar="MS", type=number(config.MIN_TIMEOUT_MS, config.MAX_TIMEOUT_MS),
                  help=_("milliseconds to wait for an answer"))
    parser.option("--time-limit", metavar="DELAY", type=words.seconds_of, default=config.DEFAULT_SCAN_SECONDS,
                  help=_("stop after this delay, such as 30min or 2h. What was found is kept"))
    parser.option("--max-targets", metavar="NUMBER", type=number(1, config.MAX_TARGETS),
                  help=_("accept more addresses than the setting of the workspace"))
    parser.option("--no-nmap", action="store_true", help=_("only use the functions of Rux-NetMap"))
    parser.option("--elevate", action="store_true",
                  help=_("ask the system for administrator rights, for Nmap only"))
    parser.option("--tcp", metavar="PORTS", help=_("lab profile: ports such as 22,80,8000-8100, top:1000 or all"))
    parser.option("--udp", metavar="PORTS", help=_("lab profile: UDP ports"))
    parser.option("--script", metavar="NAME", action="append", default=[],
                  help=_("lab profile: reviewed Nmap script. Repeat it for several scripts"))
    parser.option("--os", action="store_true", help=_("lab profile: identify the systems"))
    parser.option("--no-versions", action="store_true", help=_("lab profile: do not identify the versions"))
    parser.option("--no-trace", action="store_true", help=_("do not observe the routes"))
    parser.option("--accept-disruptive", action="store_true",
                  help=_("accept the methods of the plan that can disturb fragile equipment"))
    parser.option("--list-scripts", action="store_true", help=_("list the reviewed Nmap scripts and stop"))
    parser.about(_("Finds the devices of the perimeter, then their services when the profile includes them.\n\nThe "
                   "complete plan is shown first, and nothing is sent before you agree. Ctrl+C stops the scan and "
                   "keeps what it found. A second one leaves at once."),
                 "--profile quick", "192.168.50.0/24 --profile services --exclude 192.168.50.30",
                 "@servers.txt --profile standard --yes --json",
                 "192.168.50.10 --profile lab --tcp 1-1024 --dry-run")
    parser.notes(_("Profiles:"), ((p.id, _(p.purpose)) for p in PROFILES.values()))
    return _discover


def _discover(app: App, options: Namespace) -> Answer:
    if options.list_scripts:
        return _scripts(app)
    prepared, info = prepare(app, options)
    plan = prepared.plan
    data = {"plan": plan_data(prepared)}
    if options.dry_run:
        show(app.console.out, app, prepared, complete=True)
        return Answer(data)
    if not app.console.quiet or app.console.interactive:
        show(app.console.err, app, prepared, complete=False)
    if plan.disruptive and not options.accept_disruptive:
        raise CommandError("This plan contains methods that can disturb fragile equipment.", code=Code.REFUSED,
                           hint=_("If you accept them, add --accept-disruptive."))
    app.confirm(_("Start this discovery?"), yes=options.yes)
    before = app.open_findings()
    # What the plan already said on this screen is not repeated. A document has everything.
    told = {n.english for n in prepared.notices if not app.console.machine}

    def notice(text: Message) -> None:
        if text != scan.cancel.reason and text.english not in told:
            app.console.notice(text)
    scan = Scan(app.ws, Consent(plan, accepted=True, disruptive_accepted=options.accept_disruptive), app.net,
                nmap=info, logger=app.logger, notices=prepared.notices,
                on_progress=lambda p: _progress(app, p), on_notice=notice)
    outcome = app.stoppable(scan.run, scan.cancel)
    if options.label:
        app.ws.runs.rename(outcome.run_id, clean(options.label, 120))
    for text in outcome.notices:
        notice(text)
    return _finished(app, outcome, data | app.since(before))


# The plan

def prepare(app: App, options: Namespace) -> tuple[Prepared, NmapInfo | None]:
    """Everything that the operator has to agree with. Nothing is sent to the targets here."""
    ws = app.own_ws
    scope, profile = ws.scope(), options.profile or ws.setting("profile")
    if not scope.allowed:
        raise CommandError("The perimeter of the workspace {name} is empty.", code=Code.REFUSED, name=ws.name,
                           hint=_("To add a network: {command}",
                                  command=f"{PROGRAM} workspace scope add 192.168.1.0/24"))
    _check_choices(options, profile)
    text, exclude = _targets(options), "\n".join(options.exclude)
    usual = engine.options_of(ws)
    base = replace(usual, rate=options.rate or usual.rate, workers=options.workers or usual.workers,
                   timeout_ms=options.timeout or usual.timeout_ms, max_seconds=options.time_limit,
                   traceroute=not options.no_trace)
    try:      # What is wrong at this point was typed wrong. What the plan refuses next is a decision.
        parse_targets(text, exclude)
        base.validated()
    except ScopeError as exc:
        raise CommandError(exc.message) from exc
    info = None if options.no_nmap or profile in ("passive", "quick") else nmap.detect()
    if options.elevate and (info is None or info.elevate is None) and not (info and info.raw):
        raise CommandError("This session cannot ask for administrator rights for Nmap only.", code=Code.UNAVAILABLE,
                           hint=_("Why, and what to do: {command}", command=f"{PROGRAM} doctor"))
    if (options.udp or options.script or options.os) and (info is None or not info.usable):
        raise CommandError("UDP ports, scripts and system identification need Nmap.", code=Code.UNAVAILABLE,
                           hint=_("Why, and what to do: {command}", command=f"{PROGRAM} doctor"))
    try:
        found = engine.prepare(
            ws, text, profile, exclude=exclude, base=base, custom=_custom(options), nmap=info,
            elevated=options.elevate, max_targets=options.max_targets or 0,
            interface=lambda addresses: _interface(app, options, addresses),
            resolver=lambda name: _resolved(app, name, scope))
    except ScopeError as exc:
        raise CommandError(exc.message, code=Code.REFUSED, hint=_outside(exc.message)) from exc
    if options.no_nmap and found.plan.options.tcp_ports:
        ours = Message.of("Nmap is not used, as requested. Rux-NetMap tests {count} TCP ports itself.",
                          count=len(found.plan.options.tcp_ports))
        found = replace(found, recipe=replace(found.recipe, notices=(ours,)))
    if app.console.interactive and not (options.yes or options.dry_run):
        ask_passwords(app, found.plan.snmp)
        found = replace(found, equipment=tuple(snmp.announce(ws, found.plan)))
    return found, info


def _custom(options: Namespace) -> Custom:
    tcp = "1-65535" if options.tcp == "all" else options.tcp or ("" if options.udp else "top:1000")
    return Custom(tcp=tcp, udp=options.udp or "", versions=not options.no_versions, os=options.os,
                  scripts=tuple(options.script), traceroute=not options.no_trace)


def _outside(problem: Message) -> str:
    """How to authorise what the perimeter does not contain, or how to accept more addresses."""
    if "limit" in problem.values:
        return _("To accept them for this run: --max-targets {count}", count=problem.values["count"])
    found = [t for t in str(problem.values.get("outside", "")).split(", ") if t and "-" not in t]
    if not found:
        return ""
    return _("If you administer it, add it to the perimeter: {command}",
             command=f"{PROGRAM} workspace scope add {' '.join(found[:6])}")


def _check_choices(options: Namespace, profile: str) -> None:
    """The choice of the ports and of the scripts belongs to one profile, the one that says so."""
    chosen = [name for name, value in (("--tcp", options.tcp), ("--udp", options.udp), ("--script", options.script),
                                       ("--os", options.os), ("--no-versions", options.no_versions)) if value]
    if chosen and profile != "lab":
        raise CommandError("{names} belongs to the lab profile.", names=", ".join(chosen),
                           hint=_("Add --profile lab."))
    if unknown := [name for name in options.script if name not in scripts.REVIEWED]:
        raise CommandError("{name} is not in the reviewed list of scripts.", name=unknown[0],
                           hint=_("The list: {command}", command=f"{PROGRAM} discover --list-scripts"))
    for text in ("" if options.tcp == "all" else options.tcp, options.udp):
        if text and (top := re.fullmatch(r"top:(\d{1,9})", text)):
            if not 1 <= int(top[1]) <= 65535:
                raise CommandError("Choose between 1 and 65535 ports.")
        elif text:
            try:
                parse_ports(text)
            except ScopeError as exc:
                raise CommandError(exc.message) from exc


def _targets(options: Namespace) -> str:
    """The targets as one text, with the contents of the files. Without any, the whole perimeter is meant."""
    text = "\n".join(_read(word[1:]) if word.startswith("@") else word for word in options.target)
    if options.target and not any(line.partition("#")[0].strip() for line in text.splitlines()):
        raise CommandError("The list of targets is empty.", hint=_(
            "To scan the whole perimeter: {command}", command=f"{PROGRAM} discover {engine.EVERYTHING}"))
    return text


def _resolved(app: App, name: str, scope: Scope) -> list[IP]:
    """The addresses of a name. One that gives none, or none of the perimeter, refuses the whole plan."""
    app.console.waiting(_("Resolving the names"))
    found = engine.system_resolver(name)
    if not found:
        raise CommandError("The name {name} gives no address.", name=name,
                           hint=_("To find out why: {command}", command=f"{PROGRAM} diagnostics name {name}"))
    if not any(map(scope.permits, found)):
        outside = Message.of("{name} designates {outside}, outside the perimeter of this workspace.", name=name,
                             outside=str(AddressSet.of(*found)))
        raise CommandError(outside, code=Code.REFUSED, hint=_outside(outside))
    return found


def _read(name: str) -> str:
    path = Path(name).expanduser()
    if path.stat().st_size > MAX_LIST:
        raise CommandError("{path} is too large for a list of targets.", path=path)
    try:
        return path.read_text("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise CommandError("{path} is not a text file.", path=path) from exc


def _interface(app: App, options: Namespace, addresses: AddressSet) -> Interface:
    """One plan leaves by one interface: the one the operator chose, or the one of the routes."""
    chosen = options.interface or app.ws.setting("interface")
    if chosen:
        link = app.named_interface(chosen)
        if not link.up:
            raise CommandError("The interface {name} is not connected.", name=link.title)
        return link
    links, lost = app.ways(samples(addresses))
    if lost:
        raise CommandError("This computer has no route to {ip}.", ip=lost[0],
                           hint=_("To see its interfaces: {command}", command=f"{PROGRAM} interfaces"))
    if len(links) > 1:
        raise CommandError("These targets leave by several interfaces: {names}.",
                           names=", ".join(i.title for i in links),
                           hint=_("Make one discovery for each of them, or choose one with --interface."))
    main = links[0] if links else app.interface()      # Without any address, the plan explains the refusal.
    if main is None:
        raise CommandError("No network interface is active.",
                           hint=_("To see why: {command}", command=f"{PROGRAM} doctor"))
    return main


def plan_data(prepared: Prepared) -> dict[str, Any]:
    plan, link, options = prepared.plan, prepared.plan.interface, prepared.plan.options
    return {"profile": plan.profile, "targets": plan.targets.dump(), "addresses": plan.count,
            "excluded": prepared.excluded.dump(), "names": {k: list(v) for k, v in plan.names},
            "interface": link.name if link else None, "source": [str(a) for a in link.addresses] if link else [],
            "methods": [name for name, value in asdict(options).items() if value is True],
            "native_tcp_ports": list(options.tcp_ports), "rate": options.rate, "workers": options.workers,
            "timeout_ms": options.timeout_ms, "seconds_for_discovery": round(prepared.seconds, 1),
            "seconds_at_most": options.max_seconds, "commands": [" ".join(c) for c in prepared.commands],
            "snmp": [a.name for a in plan.snmp], "equipment": [str(m) for m in prepared.equipment],
            "disruptive": [str(m) for m in plan.disruptive],
            "restrictions": [str(m) for m in (*prepared.recipe.notices, *prepared.refused)]}


def show(sheet: Sheet, app: App, prepared: Prepared, *, complete: bool) -> None:
    """The plan. `complete` also writes every port of the commands."""
    plan, profile, link = prepared.plan, prepared.recipe.profile, prepared.plan.interface
    options = plan.options
    sheet.line(Cell(f"{_(profile.name)} ({profile.id})", "bold"))
    sheet.line(_(profile.purpose))
    sheet.line()
    names = [f"{name} ({', '.join(found)})" for name, found in plan.names]
    sheet.fields((
        (_("Workspace"), app.ws.name),
        (_("Interface"), ", ".join([link.title, *map(str, link.addresses)]) if link else ""),
        (_("Targets"), _amount(plan.targets, plan.count)),
        ("", "" if plan.targets == plan.listed else
         _("In the large IPv6 subnets, only the neighbours that are found are tested.")),
        (_("Names"), "\n".join([*names, *map(str, prepared.refused)])),
        (_("Excluded"), _amount(prepared.excluded, prepared.excluded.count) if prepared.excluded else ""),
        (_("Tools"), _(profile.tools)), (_("Equipment"), "\n".join(map(str, prepared.equipment))),
        (_("Permissions"), _(profile.permissions)),
        (_("Traffic"), _(profile.traffic)),
        (_("Pace"), "" if profile.passive else _(
            "{rate} packets per second and {workers} simultaneous tasks at most, {timeout} ms for each answer",
            rate=options.rate, workers=options.workers, timeout=options.timeout_ms)),
        (_("Duration"), _duration(prepared)),
        (_("Limits"), _(profile.limits)), (_("Risks"), _(profile.risks))))
    if prepared.commands:
        sheet.heading(_("Nmap commands") if len(prepared.commands) > 1 else _("Nmap command"))
        for text in map(" ".join, prepared.commands):
            sheet.lines([f"  {text if complete else words.command(text)}"])
    if prepared.recipe.notices:
        sheet.heading(_("On this computer"))
        for notice in prepared.recipe.notices:
            sheet.line(str(notice), 2)
    if plan.disruptive:
        sheet.heading(_("Can disturb fragile equipment"))
        for reason in plan.disruptive:
            sheet.line(Cell(str(reason), "yellow"), 2)
    sheet.line()


def _amount(addresses: AddressSet, count: int) -> str:
    return f"{addresses}, " + plural(count, "{count} address", "{count} addresses")


def _duration(prepared: Prepared) -> str:
    plan = prepared.plan
    limit = _("Everything stops after {limit}.", limit=duration(plan.options.max_seconds))
    if not prepared.seconds:
        return _("Immediate.")
    time = duration(max(1, round(prepared.seconds)))
    if plan.nmap is None and not plan.options.tcp_ports:
        return _("Up to {time} to test every address, then the names. {limit}", time=time, limit=limit)
    return _("Up to {time} to test every address, then the ports of the devices found. {limit}", time=time,
             limit=limit)


def _scripts(app: App) -> Answer:
    app.console.out.table(
        (Column(_("Script")), Column(_("Purpose"), least=30, whole=True), Column(_("Agreement"), rank=1)),
        [(s.name, _(s.purpose), Cell(_("Needs --accept-disruptive"), "yellow") if s.sensitive else _("Ordinary"))
         for s in scripts.REVIEWED.values()])
    return Answer({"scripts": [{"name": s.name, "purpose": _(s.purpose), "disruptive": _(s.sensitive) or None}
                               for s in scripts.REVIEWED.values()]})


# The scan

def _progress(app: App, state: Progress) -> None:
    detail = [plural(state.hosts, "{count} device", "{count} devices")] if state.hosts else []
    app.console.progress(str(state.phase), ", ".join([*detail, *([state.detail] if state.detail else [])]),
                         state.fraction)


def _finished(app: App, outcome: Outcome, data: dict[str, Any]) -> Answer:
    out, summary = app.console.out, outcome.summary
    run = app.ws.runs.get(outcome.run_id)
    seen = app.ws.inventory.devices(summary.seen) if summary else []
    new, missing = (summary.new, summary.missing) if summary else ([], [])
    table(app, seen, new=new)
    out.line()
    ended = words.status(outcome.status)
    details = run_data(run, complete=True)
    out.line(Cell(_("Run {number}: {status}, {time}.", number=run.id, status=ended.text.lower(),
                    time=duration(details["seconds"] or 0)), ended.style))
    if outcome.reason is not None and outcome.status != "cancelled":
        out.line(str(outcome.reason))
    _sentences(app, [
        plural(len(seen), "{count} device observed", "{count} devices observed"),
        plural(len(new), "{count} new", "{count} new") if new else "",
        plural(len(missing), "{count} no longer observed", "{count} no longer observed") if missing else ""])
    findings, possible = data["findings"], data["vulnerabilities"]
    if findings["open"]:
        _sentences(app, [plural(findings["open"], "{count} open finding", "{count} open findings"),
                         plural(findings["new"], "{count} new", "{count} new") if findings["new"] else ""])
    if possible["open"]:
        _sentences(app, [plural(possible["open"], "{count} possible vulnerability",
                                "{count} possible vulnerabilities"),
                         plural(possible["new"], "{count} new", "{count} new") if possible["new"] else ""])
    removed = app.ws.prune()
    if removed["runs"]:
        app.console.tell(plural(removed["runs"], "{count} old run was removed, as the settings ask.",
                                "{count} old runs were removed, as the settings ask."))
    _next(app, bool(seen), bool(findings["open"] or possible["open"]), bool(missing))
    data |= {"run": details | {"reason": str(outcome.reason) if outcome.reason else None},
             "devices": [words.brief(d) for d in seen], "new": new, "missing": missing,
             "changes": summary.changes if summary else 0}
    return Answer(data, Code.OK if outcome.status == "completed" else Code.PARTIAL)


def _sentences(app: App, parts: Iterable[str]) -> None:
    app.console.out.line(", ".join(p for p in parts if p) + ".")


def _next(app: App, seen: bool, findings: bool, missing: bool) -> None:
    """Where to go from here, for somebody who reads the screen."""
    if not app.console.err.terminal:
        return
    app.console.tell()
    if seen:
        app.console.tell(_("Everything about a device: {command}", command=f"{PROGRAM} device ADDRESS"))
    if findings:
        app.console.tell(_("What to correct: {command}", command=f"{PROGRAM} findings"))
    if missing:
        app.console.tell(_("What changed: {command}", command=f"{PROGRAM} compare"))
