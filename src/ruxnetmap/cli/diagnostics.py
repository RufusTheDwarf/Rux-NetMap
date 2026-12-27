"""Diagnostics: from a symptom to its cause, or one measurement at a time."""
from __future__ import annotations

from argparse import Namespace
from collections.abc import Callable, Iterable, Iterator, Sequence
from contextlib import contextmanager
from dataclasses import dataclass, field
from functools import partial
from typing import TYPE_CHECKING, Any

from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column, Sheet
from ruxnetmap.cli.parser import Parser, number
from ruxnetmap.core.errors import ScopeError, StopScan
from ruxnetmap.core.i18n import N_, Message, _
from ruxnetmap.core.model import IP
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.diagnostics import assistant, network, target
from ruxnetmap.diagnostics.assistant import SCENARIOS, Scenario
from ruxnetmap.diagnostics.bench import Bench, Ping, address, split_target, without_secrets
from ruxnetmap.diagnostics.model import Diagnosis, Step, Verdict, say
from ruxnetmap.net.base import Interface

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

VERDICTS = {Verdict.OK: "green", Verdict.NOTICE: "yellow", Verdict.FAILED: "red", Verdict.UNKNOWN: ""}
MEASURES = {"ping": N_("answers, loss and regularity of an address"), "trace": N_("routers on the way"),
            "port": N_("state of TCP ports"), "name": N_("answers of each DNS server"),
            "certificate": N_("dates, names, chain and versions of TLS"),
            "mtu": N_("largest packet that crosses the path"), "dhcp": N_("servers that offer an address")}
_EXAMPLES = {"device": "192.168.50.10", "service": "nas-01.lan:443"}


def verdict(value: Verdict) -> Cell:
    return Cell(_(value.label), VERDICTS[value])


def listing(parser: Parser) -> Handler:
    parser.about(_("Lists the symptoms that can be examined and the single measurements. Nothing is sent."), "")
    return _listing


def _listing(app: App, _options: Namespace) -> Answer:
    out = app.console.out
    known = list(SCENARIOS.values())
    out.heading(_("Start from a symptom"))
    out.table((Column(_("Command")), Column(_("Symptom"), least=24, whole=True),
               Column(_("What is checked"), least=30, rank=1, whole=True)),
              [(_usage(s), _(s.title), _(s.explains)) for s in known], 2)
    out.heading(_("Make one measurement"))
    out.table((Column(_("Command")), Column(_("Result"), least=24, whole=True)),
              [(name if name == "dhcp" else f"{name} TARGET", _(text)) for name, text in MEASURES.items()], 2)
    app.console.tell()
    app.console.tell(_("For example: {command}", command=f"{PROGRAM} diagnostics device 192.168.1.10"))
    return Answer({"symptoms": [{"id": s.id, "title": _(s.title), "target": s.asks or None, "optional": s.optional,
                                 "explains": _(s.explains), "traffic": _(s.traffic)} for s in known],
                   "measurements": [{"id": k, "title": _(v)} for k, v in MEASURES.items()]})


def _usage(scenario: Scenario) -> str:
    word = {"": "", "device": "TARGET", "service": "TARGET:PORT"}[scenario.asks]
    return " ".join([scenario.id, f"[{word}]" if scenario.optional and word else word]).strip()


# The bench, with what limits it

@dataclass(slots=True)
class Report:
    """Displays each step as soon as it is known, and remembers them for the JSON document."""
    app: App
    steps: list[Step] = field(default_factory=list)

    def __call__(self, step: Step) -> None:
        self.steps.append(step)
        display(self.app, step)
        self.app.console.waiting(_("Next check"))


def display(app: App, step: Step) -> None:
    explain(app.console.out, verdict(step.verdict), max(len(_(v.label)) for v in Verdict) + 2,
            f"{step.title}. {step.result}", step.evidence, step.hypothesis, step.following, step.fix)


def explain(out: Sheet, mark: Cell, left: int, text: str, evidence: Iterable[object],
            hypothesis: object = None, following: object = None, fix: object = None) -> None:
    """What was measured, what supports it, then what it suggests, which is always presented as such."""
    out.item(mark, left, text)
    for line in evidence:
        out.line(str(line), left + 2)
    out.fields(((label, str(value)) for label, value in (
        (_("Hypothesis"), hypothesis), (_("To do next"), following), (_("Correction"), fix)) if value is not None),
        left)


def _common(parser: Parser) -> None:
    parser.option("--interface", metavar="NAME", default="", help=_("interface to use"))
    parser.option("--outside", action="store_true",
                  help=_("accept a destination that is not in the perimeter, for this command only"))


def _bench(app: App, options: Namespace, text: str, cancel: Cancel) -> Bench:
    found = open_bench(app, options, text, cancel)
    if (ip := _address(text)) is not None:
        with _advised(app):
            found.target(ip)
    return found


def open_bench(app: App, options: Namespace, text: str, cancel: Cancel) -> Bench:
    """The measurements leave by the interface that the system uses for this destination."""
    ip = _address(text)
    link: Interface | None = None
    if ip is not None and not options.interface:
        links, _lost = app.ways([ip])
        link = next((i for i in links if i.kind != "loopback"), None)
    ws = real_site(app)
    bench = Bench(app.net, link or app.interface(options.interface), ws.scope() if ws is not None else None,
                  cancel=cancel, logger=app.logger, outside=getattr(options, "outside", False))
    network.learn_names(bench, ws)      # No public DNS server receives the names of the inventory.
    return bench


def _address(text: str) -> IP | None:
    name = _parts(text)[0]
    return address(name) if name else None


def real_site(app: App) -> Workspace | None:
    """A measurement is always real, so the demonstration has no part in it."""
    if app.site is None and app.opened is not None:
        app.console.notice(_("This measurement is real: it ignores the demonstration and keeps nothing in it."))
    return app.site


@contextmanager
def _advised(app: App) -> Iterator[None]:
    """Say how to authorise a destination outside of the perimeter. The other refusals explain themselves."""
    try:
        yield
    except ScopeError as exc:
        ip = exc.message.values.get("ip")
        if ip is None or "perimeter" not in exc.message.text:
            raise
        text = exc.message if app.site is not None else Message.of(
            "{ip} is not in the network configuration of this computer, and no workspace authorises it.", ip=ip)
        action = "scope add" if app.site is not None else "create Office --scope"
        raise CommandError(text, code=Code.REFUSED, hint=_(
            "If you may contact it, add --outside. To authorise its network for good: {command}",
            command=f"{PROGRAM} workspace {action} {ip}")) from exc


def _parts(text: str) -> tuple[str, int | None]:
    """Name or address, and port. What is neither can still be an alias of the inventory, which the engine reads."""
    try:
        return split_target(text)
    except ScopeError:
        return "", None


def outcome(value: Verdict) -> Code:
    return Code.OK if value in (Verdict.OK, Verdict.NOTICE) else Code.ATTENTION


# Symptoms

def _scenario(name: str) -> Callable[[Parser], Handler]:
    scenario = SCENARIOS[name]

    def declare(parser: Parser) -> Handler:
        example = _EXAMPLES.get(scenario.asks, "")
        if scenario.asks:
            parser.argument("target", nargs="?" if scenario.optional else None,
                            help=_("address or name of the device") if scenario.asks == "device" else
                            _("name or address and port, such as nas-01.lan:443, or the address of a web page"))
        _common(parser)
        parser.option("--no-save", action="store_true", help=_("do not keep the result in the workspace"))
        parser.about(f"{_(scenario.title)}. {_(scenario.explains)}\n\n"
                     + _("Traffic: {text}", text=_(scenario.traffic)) + "\n\n"
                     + _("The exit code is 1 when a check failed, or when nothing can be concluded."),
                     *(["", example] if scenario.optional else [example]))
        return partial(_run, scenario=scenario)
    return declare


computer, internet, device, names = (_scenario(n) for n in ("computer", "internet", "device", "names"))
slow, vanished, application, remote = (_scenario(n) for n in ("slow", "vanished", "application", "remote"))
certificate, duplicate, dhcp = (_scenario(n) for n in ("certificate", "duplicate", "dhcp"))


def _run(app: App, options: Namespace, scenario: Scenario) -> Answer:
    text, cancel = getattr(options, "target", None) or "", Cancel()
    bench, report = _bench(app, options, text, cancel), Report(app)
    app.console.tell(_("{title}, by the interface {name}.", title=_(scenario.title),
                       name=bench.interface.title if bench.interface else "-"))
    app.console.tell(_("Traffic: {text}", text=_(scenario.traffic)))
    app.console.tell()
    app.console.waiting(_("First check"))
    ws = app.site
    with _advised(app):
        found = app.stoppable(
            lambda: assistant.run(scenario.id, bench, ws, text, report, save=not options.no_save), cancel)
    kept = ws.diagnostics(1)[0]["id"] if ws is not None and not options.no_save else None
    answer = Answer({"diagnostic": kept, "symptom": scenario.id, "target": found.target,
                     "verdict": str(found.verdict), "conclusion": str(found.conclusion),
                     "steps": [step_data(s) for s in found.steps]}, outcome(found.verdict))
    last = found.steps[-1]
    if last.id == "stopped" and not cancel.is_set():
        # The name led outside the perimeter: the rest of the diagnostic was refused, it did not fail.
        answer.code = Code.REFUSED
        answer.problem = CommandError(last.result, code=Code.REFUSED,
                                      hint=_("If you may contact it, add --outside."))
    else:
        if last.id in ("stopped", "system"):
            answer.code = Code.PARTIAL
        conclude(app, found.conclusion)
    if kept:
        app.console.tell(_("Kept under the number {number}. To write a report: {command}", number=kept,
                           command=f"{PROGRAM} report support --diagnostic {kept} --output diagnostic.html"))
    return answer


def conclude(app: App, conclusion: Message | None) -> None:
    if conclusion is not None:
        app.console.out.line()
        app.console.out.line(Cell(f"{_('Conclusion')}: {conclusion}", "bold"))


def step_data(step: Step) -> dict[str, Any]:
    def text(value: Message | None) -> str | None:
        return None if value is None else str(value)
    return {"id": step.id, "title": str(step.title), "verdict": str(step.verdict), "result": str(step.result),
            "evidence": [str(e) for e in step.evidence], "hypothesis": text(step.hypothesis),
            "next": text(step.following), "fix": text(step.fix), "data": step.data}


# Single measurements

def _measured(app: App, options: Namespace, text: str, work: Callable[[Bench, IP], Iterable[Step]]) -> Answer:
    """One or several steps about a destination, that can be a name. An interruption keeps the ones already done."""
    cancel = Cancel()
    bench, report = _bench(app, options, text, cancel), Report(app)
    case = assistant.Case(bench, app.site, text)

    def run() -> None:
        with _advised(app):
            case.read()
            for step in case.locate():
                if case.ip is None:
                    report(step)
        if case.ip is None:
            return
        if _address(text) is None:
            app.console.tell(_("{name} designates {ip}.", name=case.name or text, ip=case.ip))
        for step in work(bench, case.ip):
            report(step)
    app.console.waiting(_("Measuring"))
    try:
        app.stoppable(run, cancel)
    except StopScan:
        if not report.steps:
            raise
    answer = _steps(text, report.steps)
    if cancel.is_set():
        answer.code = Code.PARTIAL
    return answer


def _steps(text: str, steps: Sequence[Step]) -> Answer:
    worst = next((v for v in (Verdict.FAILED, Verdict.NOTICE, Verdict.OK) if any(s.verdict is v for s in steps)),
                 Verdict.UNKNOWN)
    return Answer({"target": without_secrets(text), "verdict": str(worst),
                   "steps": [step_data(s) for s in steps]}, outcome(worst))


def ping(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name"))
    parser.option("--count", metavar="NUMBER", type=number(1, 10_000), default=5, help=_("requests, 5 by default"))
    parser.option("--interval", metavar="MS", type=number(200, 60_000), default=1000,
                  help=_("milliseconds between two requests, 1000 by default"))
    _common(parser)
    parser.about(_("Sends echo requests and measures the answers, their loss and their regularity. The exit code "
                   "is 1 when nothing answers."), "192.168.50.1", "nas-01.lan --count 60 --interval 200")
    return _ping


def _ping(app: App, options: Namespace) -> Answer:
    times: list[float | None] = []

    def one(_number: int, value: float | None) -> None:
        times.append(value)
        app.console.out.line(_("{number}. {ms} ms", number=len(times), ms=value) if value is not None else
                             Cell(_("{number}. no answer", number=len(times)), "yellow"))

    def work(bench: Bench, ip: IP) -> Iterable[Step]:
        try:
            yield _summary(bench.ping(ip, options.count, options.interval / 1000, one))
        except StopScan:
            if not times:
                raise
            yield _summary(Ping(str(ip), len(times), times))      # As every ping does when it is interrupted.
    return _measured(app, options, options.target, work)


def _summary(found: Ping) -> Step:
    if not found.sent:
        raise CommandError("This computer cannot send echo requests: {error}.", code=Code.UNAVAILABLE,
                           error=found.error, hint=_("Why, and what to do: {command}", command=f"{PROGRAM} doctor"))
    text = say("{received} of {sent} answers, {loss} % lost.", received=len(found.received), sent=found.sent,
               loss=round(found.loss))
    evidence = [say("Minimum {low} ms, average {average} ms, maximum {high} ms, jitter {jitter} ms.",
                    low=round(min(found.received), 2), average=round(found.average, 2),
                    high=round(max(found.received), 2), jitter=round(found.jitter, 2))] if found.received else []
    if found.refused_by:
        evidence.append(say("{router} reports that this address cannot be reached.", router=found.refused_by))
    if found.expired_at:
        evidence.append(say("{router} discards the requests after too many routers: they turn in circles.",
                            router=found.expired_at))
    if found.error:
        evidence.append(network.system_says(found.error))
    state = Verdict.FAILED if not found.received else Verdict.NOTICE if found.loss else Verdict.OK
    return Step("ping", say("Echo of {ip}", ip=found.ip), state, text, evidence, data=found.data())


def trace(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name"))
    _common(parser)
    parser.about(_("Lists the routers that answer on the way to a destination, with one echo request for each."),
                 "192.168.60.10")
    return lambda app, options: _measured(app, options, options.target, lambda b, ip: [target.trace(b, ip)])


def port(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name, with the port after a colon if there is only one"))
    parser.argument("ports", nargs="?", default="", help=_("ports such as 22,80,8000-8010. At most 64"))
    _common(parser)
    parser.about(_("Opens a connection to TCP ports and closes it at once. An open port, a refusal and a silence "
                   "are three different answers. The exit code is 1 when a port is not open."),
                 "192.168.50.10:443", "192.168.50.10 22,80,443")
    return _port


def _port(app: App, options: Namespace) -> Answer:
    _name, single = _parts(options.target)
    try:
        wanted = [*([single] if single else []), *parse_ports(options.ports)]
    except ScopeError as exc:
        raise CommandError(exc.message) from exc
    if not wanted:
        raise CommandError("Give the port to test, for example {target}:443.", target=options.target)
    if len(wanted) > 64:
        raise CommandError("This measurement tests 64 ports at most.",
                           hint=_("To test more of them: {command}",
                                  command=f"{PROGRAM} discover {options.target} --profile lab --tcp PORTS"))
    return _measured(app, options, options.target,
                     lambda b, ip: (target.port(b, ip, n, app.site) for n in dict.fromkeys(wanted)))


def name(parser: Parser) -> Handler:
    parser.argument("target", metavar="NAME", help=_("name to resolve"))
    parser.option("--interface", metavar="NAME", default="", help=_("interface to use"))
    parser.about(_("Asks each DNS server of this computer separately, then compares with what its programs obtain. "
                   "An internal name is never sent to a public server."), "nas-01.lan")
    return _name


def _name(app: App, options: Namespace) -> Answer:
    text, _port = split_target(options.target)
    if address(text) is not None:
        raise CommandError("{text} is an address. This measurement needs a name.", text=text)
    cancel = Cancel()
    bench, report = _bench(app, options, "", cancel), Report(app)
    app.console.waiting(_("Measuring"))
    app.stoppable(lambda: report(network.resolution(bench, text)), cancel)
    return _steps(text, report.steps)


def mtu(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name"))
    _common(parser)
    parser.about(_("Finds the largest packet that reaches a destination without being cut. A smaller path that "
                   "does not announce itself explains transfers that stay blocked."), "192.168.60.10")
    return lambda app, options: _measured(app, options, options.target, lambda b, ip: [target.mtu(b, ip)])


# What was kept

def results(parser: Parser) -> Handler:
    parser.argument("number", nargs="?", type=number(1, 1 << 31),
                    help=_("number of a diagnostic, to read it again"))
    parser.about(_("Lists the diagnostics kept in the workspace, or displays one of them again."), "", "3")
    return _results


def _results(app: App, options: Namespace) -> Answer:
    found = app.ws.diagnostics(limit=1 << 31 if options.number else 200)
    if options.number:
        item = next((d for d in found if d["id"] == options.number), None)
        if item is None:
            raise CommandError("There is no diagnostic number {number}.", number=options.number,
                               hint=_("The list: {command}", command=f"{PROGRAM} diagnostics results"))
        kept = Diagnosis.load({"scenario": "", **item})      # A measurement of the interface has no symptom.
        about = (str(kept.title), kept.target, words.when(item["at"]))
        app.console.out.line(Cell(", ".join(x for x in about if x), "bold"))
        app.console.out.line()
        for step in kept.steps:
            display(app, step)
        conclude(app, kept.conclusion)
        return Answer({"diagnostic": item["id"], "at": item["at"], "symptom": kept.scenario or None,
                       "target": kept.target,
                       "verdict": str(kept.verdict), "conclusion": str(kept.conclusion or "") or None,
                       "steps": [step_data(s) for s in kept.steps]})
    app.console.out.table(
        (Column(_("Number"), right=True), Column(_("Date")), Column(_("Symptom"), least=24), Column(_("Target")),
         Column(_("Result"))),
        [(str(d["id"]), words.when(d["at"]), _(d["title"]), d["target"], verdict(Verdict(d["verdict"])))
         for d in found])
    if not found:
        app.console.tell(_("No diagnostic was kept."))
    return Answer({"diagnostics": [{"id": d["id"], "at": d["at"], "symptom": d.get("scenario"),
                                    "target": d["target"], "verdict": d["verdict"]} for d in found]})


def reference(parser: Parser) -> Handler:
    parser.option("--interface", metavar="NAME", default="", help=_("interface to use"))
    parser.option("--forget", action="store_true", help=_("remove the recorded settings"))
    parser.about(_("Records the networks, the gateway, the DNS servers, the MTU and the speed of this computer "
                   "while everything works. The diagnostics then say what is different."), "", "--forget")
    return _reference


def _reference(app: App, options: Namespace) -> Answer:
    if options.forget:
        app.ws.set_setting("network_reference", {})
        app.console.out.line(_("The recorded settings were removed."))
        return Answer({"reference": None})
    ws, link = app.own_ws, app.interface(options.interface)
    found = network.record_reference(Bench(app.net, link, ws.scope(), logger=app.logger), ws)
    app.console.out.line(_("The settings of {name} are recorded as the expected ones.",
                           name=link.title if link is not None else "-"))
    app.console.out.fields((
        (_("Networks"), ", ".join(found["networks"])), (_("Gateways"), ", ".join(found["gateways"])),
        (_("DNS servers"), ", ".join(found["dns"])), (_("MTU"), str(found["mtu"] or "")),
        (_("Speed"), _("{speed} Mbit/s", speed=found["speed"]) if found["speed"] else "")), 2)
    return Answer({"reference": found})

