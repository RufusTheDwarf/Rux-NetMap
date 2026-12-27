"""Throughput with iPerf3: a plan that is read and accepted, then one short test, from one side or the other."""
from __future__ import annotations

from argparse import Namespace
from typing import Any

from ruxnetmap.cli import diagnostics, words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.errors import ConsentError, ScopeError
from ruxnetmap.core.i18n import _
from ruxnetmap.core.model import IP
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.words import duration
from ruxnetmap.diagnostics import throughput as engine
from ruxnetmap.diagnostics.assistant import Case
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import Diagnosis
from ruxnetmap.diagnostics.throughput import Direction, Plan

WAYS = {"send": (Direction.SEND,), "receive": (Direction.RECEIVE,), "both": (Direction.SEND, Direction.RECEIVE)}


def _common(parser: Parser) -> None:
    parser.option("--port", metavar="NUMBER", type=number(1, 65535), default=engine.PORT,
                  help=_("port of the server, {number} by default", number=engine.PORT))
    parser.option("--interface", metavar="NAME", default="", help=_("interface to use"))
    parser.option("--no-save", action="store_true", help=_("do not keep the result in the workspace"))
    parser.option("-y", "--yes", action="store_true", help=_("start without asking"))


def client(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name of a device of the perimeter, where iPerf3 is started"))
    parser.option("--direction", metavar="NAME", type=one_of(WAYS), default="send",
                  help=_("send from this computer, which is the default, receive, or both one after the other"))
    parser.option("--seconds", metavar="NUMBER", type=number(1, engine.MAX_SECONDS), default=10,
                  help=_("length of each test, 10 by default and {limit} at most", limit=engine.MAX_SECONDS))
    parser.option("--streams", metavar="NUMBER", type=number(1, engine.MAX_STREAMS), default=1,
                  help=_("simultaneous connections, 1 by default"))
    parser.option("--udp", action="store_true",
                  help=_("measure the losses and the jitter of UDP at a chosen bitrate"))
    parser.option("--rate", metavar="MBPS", type=_bitrate, default=0.0,
                  help=_("bitrate in Mbit/s for all the streams. Without it, TCP takes what is available and UDP "
                         "uses {rate}", rate=f"{engine.UDP_MBPS:g}"))
    parser.option("--public", action="store_true",
                  help=_("accept a public address of the perimeter: the test fills the Internet access of both "
                         "sides"))
    _common(parser)
    parser.about(_("Measures the throughput towards a device with iPerf3, which must be installed on both sides. "
                   "The test fills the links that it crosses, so its plan is shown first: what it takes from the "
                   "others, the exact commands, and what to type on the device. Nothing starts before you "
                   "agree.\n\nWithout a terminal to ask, add --yes."),
                 "192.168.50.10", "nas-01 --direction both --seconds 5", "192.168.60.10 --udp --rate 50")
    return _client


def _bitrate(text: str) -> float:
    try:
        found = float(text)
    except ValueError:
        found = -1.0
    if not 0 < found <= engine.MAX_MBPS:
        raise CommandError('"{value}" is not a bitrate in Mbit/s.', value=text)
    return found


def _client(app: App, options: Namespace) -> Answer:
    cancel = Cancel()
    bench = diagnostics.open_bench(app, options, options.target, cancel)
    app.console.waiting(_("Preparing the test"))
    try:
        plan = app.stoppable(lambda: _planned(app, bench, options), cancel)
    except ConsentError as exc:
        raise CommandError(exc.message, code=Code.REFUSED,
                           hint=_("If both sides accept it, add --public.")) from exc
    except ScopeError as exc:
        ip = exc.message.values.get("ip")
        if ip is None or "perimeter" not in exc.message.text:
            raise
        action = "scope add" if app.site is not None else "create Office --scope"
        raise CommandError("{ip} is outside the perimeter of this workspace. A throughput test is only made with a "
                           "device of the perimeter.", ip=ip, code=Code.REFUSED, hint=_(
                               "To authorise it: {command}", command=f"{PROGRAM} workspace {action} {ip}")) from exc
    _announce(app, plan)
    app.confirm(_("Start this test?"), yes=options.yes)
    return _measured(app, options, bench, plan, cancel)


def _planned(app: App, bench: Bench, options: Namespace) -> Plan:
    case = Case(bench, app.site, options.target)
    steps = list(case.locate())
    if case.ip is None:
        raise CommandError("{reason}", reason=str(steps[-1].result), hint=_(
            "To find out why: {command}", command=f"{PROGRAM} diagnostics name {options.target}"))
    ip: IP = case.ip
    return engine.prepare(bench, engine.detect(), ip, port=options.port, udp=options.udp,
                          directions=WAYS[options.direction], seconds=options.seconds, streams=options.streams,
                          mbps=options.rate, public=options.public)


def serve(parser: Parser) -> Handler:
    parser.option("--wait", metavar="DELAY", type=words.seconds_of, default=300,
                  help=_("close the server after this delay when nobody comes, from 10s to 1h. 5min by default"))
    _common(parser)
    parser.about(_("Opens an iPerf3 server for one single test, that another computer starts towards this one. It "
                   "closes itself after this test, or when nobody comes. Every computer that reaches this address "
                   "can use it in the meantime, so the plan is shown first."), "", "--wait 10min --interface eth0")
    return _serve


def _serve(app: App, options: Namespace) -> Answer:
    cancel = Cancel()
    bench = diagnostics.open_bench(app, options, "", cancel)
    plan = engine.prepare_server(bench, engine.detect(), port=options.port, wait=options.wait)
    _announce(app, plan)
    app.confirm(_("Open this server?"), yes=options.yes)
    app.console.tell(_("Waiting for the other computer, {duration} at most.", duration=duration(plan.seconds)))
    return _measured(app, options, bench, plan, cancel)


def _announce(app: App, plan: Plan) -> None:
    """Everything that the operator accepts, and what to do on the other side."""
    err = app.console.err
    if app.console.quiet and not app.console.interactive:
        return
    err.line(Cell(str(plan.summary), "bold"))
    err.line()
    for notice in plan.notices:
        app.console.notice(notice)
    err.heading(_("What this computer runs"))
    for command in plan.commands:
        err.lines(["  " + words.typed(command)])
    err.heading(_("Start this on the device first") if plan.directions else _("Then start this on the other side"))
    err.lines(["  " + plan.counterpart])
    err.line()


def _measured(app: App, options: Namespace, bench: Bench, plan: Plan, cancel: Cancel) -> Answer:
    ws, times = app.site, 0

    def second(mbps: float) -> None:
        nonlocal times
        times += 1
        app.console.waiting(_("{second} s, {rate} Mbit/s", second=times, rate=f"{mbps:.0f}"),
                            min(1.0, times / (plan.seconds * len(plan.directions))) if plan.directions else None)
    report = diagnostics.Report(app)
    app.console.waiting(_("Measuring"))

    def work() -> Diagnosis:
        if plan.directions:
            return engine.measure(bench, plan, ws, accepted=True, on_step=report, on_second=second,
                                  save=not options.no_save)
        found = engine.serve(bench, plan, ws, accepted=True, on_second=second, save=not options.no_save)
        for step in found.steps:
            report(step)
        return found
    found = app.stoppable(work, cancel)
    diagnostics.conclude(app, found.conclusion)
    kept = ws.diagnostics(1, "throughput")[0]["id"] if ws is not None and not options.no_save and found.target \
        else None
    if kept:
        app.console.tell(_("Kept under the number {number}. To read it again: {command}", number=kept,
                           command=f"{PROGRAM} diagnostics results {kept}"))
    return Answer({"diagnostic": kept, "target": found.target or None, "plan": _data(plan),
                   "verdict": str(found.verdict), "conclusion": str(found.conclusion),
                   "steps": [diagnostics.step_data(s) for s in found.steps]},
                  Code.PARTIAL if cancel.is_set() else diagnostics.outcome(found.verdict))


def _data(plan: Plan) -> dict[str, Any]:
    return {"summary": str(plan.summary), "commands": [words.typed(c) for c in plan.commands],
            "counterpart": plan.counterpart, "notices": [str(n) for n in plan.notices], "port": plan.port,
            "udp": plan.udp, "directions": [str(d) for d in plan.directions], "seconds": plan.seconds,
            "streams": plan.streams, "mbps": plan.mbps or None,
            "interface": plan.link.name if plan.link is not None else None}
