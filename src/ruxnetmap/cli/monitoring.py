"""Monitoring: what is watched, the watch in this terminal or in a scheduled task, its alerts and its trends."""
from __future__ import annotations

import time
from argparse import Namespace
from collections.abc import Iterable, Iterator
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from datetime import UTC, datetime, timedelta
from typing import Any

from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.devices import find
from ruxnetmap.cli.diagnostics import explain, verdict
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.errors import ScopeError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import iso, parse_iso, utc_now
from ruxnetmap.core.words import duration, milliseconds
from ruxnetmap.diagnostics.bench import address, split_target
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.monitoring.maintenance import DAYS, Window
from ruxnetmap.monitoring.model import KINDS, Alert, Kind, Monitor, Result
from ruxnetmap.monitoring.store import Monitors
from ruxnetmap.monitoring.trends import trend as measure
from ruxnetmap.monitoring.watch import AGAIN, Watch
from ruxnetmap.storage.workspace import Workspace

# The most serious state first.
ORDER = (Verdict.FAILED, Verdict.NOTICE, Verdict.UNKNOWN, Verdict.OK)
PRESENT = (Kind.REACHABILITY, Kind.SERVICE)      # The other checks do not measure an availability.
SPARE = 60               # seconds for one pass, in addition to the confirmations
NUMBER = number(1, 1 << 31)


def _names(ws: Workspace) -> dict[str, str]:
    """The device behind each address, as the inventory calls it."""
    return {ip: d.title for d in ws.inventory.devices() for ip in d.ips if d.title != ip}


def _state(m: Monitor) -> Cell:
    return verdict(m.state) if m.enabled else Cell(_("Paused"), "yellow")


def _data(m: Monitor) -> dict[str, Any]:
    return {"id": m.id, "kind": str(m.kind), "target": m.target, "port": m.port or None, "name": m.name,
            "period": m.period, "limits": asdict(m.limits), "enabled": m.enabled, "state": str(m.state),
            "since": m.since or None, "checked_at": m.checked_at or None, "worked_at": m.worked_at or None,
            "last": str(m.last) if m.last is not None else None}


# The monitors

def listing(parser: Parser) -> Handler:
    parser.about(_("Lists the monitors with their state, which is the one that enough checks confirmed. Nothing is "
                   "measured before you start the watch."), "")
    return _listing


def _listing(app: App, _options: Namespace) -> Answer:
    store, now = Monitors(app.ws), datetime.now(UTC)
    found = store.all()
    day = {m.id: measure(store, m, now - timedelta(days=1), now, 1).available for m in found if m.kind in PRESENT}
    _table(app, found, day)
    if not found:
        app.console.tell(_("Nothing is monitored. To add a device: {command}",
                           command=f"{PROGRAM} monitor add 192.168.1.10"))
    if unread := len(store.alerts(1000, unseen=True)):
        app.console.tell()
        app.console.tell(plural(unread, "{count} alert was not read.", "{count} alerts were not read.") + " " + _(
            "To read them: {command}", command=f"{PROGRAM} monitor alerts --new"))
    return Answer({"monitors": [_data(m) | {"available_24h": day.get(m.id)} for m in found], "unread": unread})


def _table(app: App, found: Iterable[Monitor], day: dict[int, float | None] | None = None) -> None:
    names = _names(app.ws)
    app.console.out.table(
        (Column(_("Number"), right=True), Column(_("State")), Column(_("Target")),
         Column(_("Device"), least=14, rank=3), Column(_("Check"), rank=4), Column(_("Since"), rank=2),
         Column(_("Last result"), least=20, rank=1, whole=True), Column(_("Last check"), rank=6),
         Column(_("Availability, 24 h"), right=True, rank=5), Column(_("Period"), right=True, rank=7)),
        [(str(m.id), _state(m), m.title, names.get(m.target, ""), _(KINDS[m.kind].label), words.when(m.since),
          str(m.last or _("Not checked yet")), words.when(m.checked_at, seconds=True),
          words.percent((day or {}).get(m.id)), str(duration(m.period))) for m in found])


def _limits(parser: Parser) -> None:
    parser.option("--every", metavar="DELAY", type=words.seconds_of,
                  help=_("delay between two checks, from 30s to 7d"))
    parser.option("--failures", metavar="NUMBER", type=number(1, 20),
                  help=_("consecutive failures before an alert"))
    parser.option("--successes", metavar="NUMBER", type=number(1, 20),
                  help=_("consecutive successes before the return to normal"))
    parser.option("--latency", metavar="MS", type=number(0, 60_000),
                  help=_("longest latency in milliseconds, 0 to judge none. For reachability and service"))
    parser.option("--loss", metavar="PERCENT", type=number(0, 100),
                  help=_("share of lost echo requests that raises an alert, 0 to judge none. For reachability"))
    parser.option("--days", metavar="NUMBER", type=number(1, 3650),
                  help=_("days before the end of a certificate that raise an alert"))


def _chosen(options: Namespace) -> dict[str, Any]:
    """The limits that were named, as the engine calls them."""
    return {name: value for name, value in (
        ("period", options.every), ("failures", options.failures), ("returns", options.successes),
        ("latency_ms", options.latency), ("loss", options.loss), ("days", options.days)) if value is not None}


def add(parser: Parser) -> Handler:
    parser.argument("target", help=_("address or name of a device, followed by a colon and a port for a service, "
                                     "or a network to compare with the inventory"))
    parser.option("--kind", metavar="NAME", type=one_of(Kind),
                  help=_("one of the checks below. Without it: reachability for an address, service with a port, "
                         "inventory for a network"))
    parser.option("--name", metavar="NAME", default="",
                  help=_("name asked to a TLS service, when one address has several certificates"))
    _limits(parser)
    parser.option("--paused", action="store_true", help=_("record it without checking it for now"))
    parser.about(_("Adds a monitor. It sends nothing before you start the watch with \"monitor run\", or one pass "
                   "with \"monitor check\". The target must be inside the perimeter."),
                 "192.168.50.10", "192.168.60.10:443 --latency 200 --failures 2",
                 "nas-01:5001 --kind certificate --days 21", "192.168.50.0/24 --every 10min")
    parser.notes(_("Checks:"), ((kind, _("{explains} Sends: {traffic} Every {period}, {failures} before an alert.",
                                         explains=_(about.explains), traffic=_(about.sends),
                                         period=duration(about.period), failures=plural(
                                             about.limits.failures, "{count} failure", "{count} failures")))
                                for kind, about in KINDS.items()))
    return _add


def _add(app: App, options: Namespace) -> Answer:
    store = Monitors(app.own_ws)
    target, port = _target(app, options.target)
    kind = Kind(options.kind) if options.kind else Kind.INVENTORY if "/" in target else \
        Kind.SERVICE if port else Kind.REACHABILITY
    if port and kind not in (Kind.SERVICE, Kind.CERTIFICATE):
        raise CommandError("This check does not use a port. Leave it out, or choose service or certificate.")
    monitor = Monitor.propose(kind, target, port, options.name, **_chosen(options))
    monitor.enabled = not options.paused
    with _inside():
        kept = store.add(monitor)
    _said(app, kept)
    app.console.tell(_("Sends: {traffic}", traffic=_(KINDS[kind].sends)))
    app.console.tell()
    app.console.tell(_("To start the watch: {command}", command=f"{PROGRAM} monitor run"))
    app.console.tell(_("For a scheduled task: {command}", command=f"{PROGRAM} monitor check"))
    return Answer({"monitor": _data(kept)})


@contextmanager
def _inside() -> Iterator[None]:
    """A target outside of the perimeter is refused, and the operator learns how to authorise it."""
    try:
        yield
    except ScopeError as exc:
        if "perimeter" not in exc.message.text:
            raise
        network = exc.message.values.get("ip") or exc.message.values.get("net")
        raise CommandError(exc.message, code=Code.REFUSED, hint=_(
            "To authorise it: {command}", command=f"{PROGRAM} workspace scope add {network}")) from exc


def _said(app: App, m: Monitor) -> None:
    app.console.out.line(_("Monitor {number}: {target}, {check}, every {period}.", number=m.id, target=m.title,
                           check=_(KINDS[m.kind].label), period=duration(m.period)) + (
        "" if m.enabled else " " + _("Paused") + "."))


def _target(app: App, text: str) -> tuple[str, int]:
    """An address and a port. A name is the one of the inventory: a monitor always follows an address."""
    if "/" in text:
        return text, 0
    try:
        name, port = split_target(text)
    except ScopeError:
        name, port = text, None      # An alias with spaces, for example.
    if address(name) is None:
        device = find(app, name)
        if not device.ip:
            raise CommandError("{name} has no known address, and a monitor follows an address.", name=device.title)
        name = device.ip
    return name, port or 0


def change(parser: Parser) -> Handler:
    parser.argument("number", type=NUMBER, help=_("number of the monitor"))
    _limits(parser)
    parser.about(_("Changes how often a monitor checks its target, and from which limits it alerts. Its target "
                   "never changes, because its measurements belong to it."),
                 "1 --every 5min --latency 100", "3 --days 14")
    return _change


def _change(app: App, options: Namespace) -> Answer:
    store, chosen = Monitors(app.ws), _chosen(options)
    if not chosen:
        raise CommandError("Say what changes.", hint=_("The options: {command}",
                                                       command=f"{PROGRAM} monitor change --help"))
    known = store.get(options.number)
    period = chosen.pop("period", known.period)
    with _inside():
        kept = store.change(replace(known, period=period, limits=replace(known.limits, **chosen)))
    _said(app, kept)
    return Answer({"monitor": _data(kept)})


def _switched(app: App, numbers: Iterable[int], *, enabled: bool) -> Answer:
    store = Monitors(app.ws)
    known = [store.get(n) for n in dict.fromkeys(numbers)]      # A wrong number is said before any change.
    with _inside(), app.ws.db.transaction():
        kept = [store.change(replace(m, enabled=enabled)) for m in known]
    for m in kept:
        app.console.out.line(_("{target} is checked again.", target=m.title) if enabled else
                             _("{target} is paused.", target=m.title))
    return Answer({"monitors": [_data(m) for m in kept]})


def pause(parser: Parser) -> Handler:
    parser.argument("number", nargs="+", type=NUMBER, help=_("numbers of the monitors"))
    parser.about(_("Suspends monitors. They send nothing, and keep their measurements and their alerts."), "1 2")
    return lambda app, options: _switched(app, options.number, enabled=False)


def resume(parser: Parser) -> Handler:
    parser.argument("number", nargs="+", type=NUMBER, help=_("numbers of the monitors"))
    parser.about(_("Checks again the monitors that were paused."), "1 2")
    return lambda app, options: _switched(app, options.number, enabled=True)


def forget(parser: Parser) -> Handler:
    parser.argument("number", nargs="+", type=NUMBER, help=_("numbers of the monitors"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Removes monitors, with their measurements and their alerts. To keep them, use \"monitor "
                   "pause\"."), "3")
    return _forget


def _forget(app: App, options: Namespace) -> Answer:
    store = Monitors(app.ws)
    known = [store.get(n) for n in dict.fromkeys(options.number)]
    app.confirm(_("Remove {names}, with the measurements and the alerts?", names=", ".join(m.title for m in known)),
                yes=options.yes)
    with app.ws.db.transaction():
        for m in known:
            store.delete(m.id)
    app.console.out.line(plural(len(known), "{count} monitor is removed.", "{count} monitors are removed."))
    return Answer({"removed": [m.id for m in known]})


# The watch

@dataclass(slots=True)
class _Lines:
    """What the watch reports, one line per change of state. Called from its thread."""
    app: App
    ws: Workspace
    shown: bool = True
    states: dict[int, Verdict] = field(default_factory=dict)      # the last one displayed for each monitor
    alerts: list[Alert] = field(default_factory=list)
    changes: list[dict[str, Any]] = field(default_factory=list)
    names: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        self.names = _names(self.ws)

    def alert(self, found: Alert) -> None:
        self.alerts.append(found)
        monitor = None
        if found.monitor_id is not None:
            monitor = Monitors(self.ws).get(found.monitor_id)
            self.states[monitor.id] = found.state
        self._line(found.state, found.since, monitor, found.text, found.details)

    def result(self, monitor: Monitor, found: Result) -> None:
        """The first result of each monitor, then the changes for which no alert was raised."""
        confirmed, text = found.state is monitor.state, found.text
        if monitor.id in self.states:
            if not confirmed or self.states[monitor.id] is monitor.state:
                return
        elif not confirmed and found.heard is not None:
            text = Message.of("{text} It is checked again before any conclusion.", text=text)
        state = self.states[monitor.id] = monitor.state if confirmed else Verdict.UNKNOWN
        self._line(state, monitor.checked_at or utc_now(), monitor, text, found.details)

    def trouble(self, found: tuple[Message, ...]) -> None:
        for text in found:
            self.app.console.notice(text)

    def _line(self, state: Verdict, at: str, monitor: Monitor | None, text: Message,
              details: Iterable[Message]) -> None:
        self.changes.append({"at": at, "monitor": monitor.id if monitor else None, "state": str(state),
                             "text": str(text), "details": [str(d) for d in details]})
        if self.shown:
            explain(self.app.console.out, verdict(state), _left(),
                    f"{words.when(at, seconds=True)}, {_about(monitor, self.names)}{text}", details)


def _about(monitor: Monitor | None, names: dict[str, str]) -> str:
    """The text of a result only gives an address, so the name of the device comes before it."""
    if monitor is None:
        return f"{_('This computer')}: "
    return f"{name}: " if (name := names.get(monitor.target)) else ""


def _left() -> int:
    return max(len(_(v.label)) for v in Verdict) + 2


def _active(app: App) -> list[Monitor]:
    found = [m for m in Monitors(app.own_ws).all() if m.enabled]
    if not found:
        raise CommandError("There is no active monitor.", hint=_("To add one: {command}",
                                                                 command=f"{PROGRAM} monitor add --help"))
    return found


def run(parser: Parser) -> Handler:
    parser.about(_("Watches in this terminal until Ctrl+C, with one line per change of state. A change is "
                   "confirmed by several checks, and told once. When the network of this computer itself does not "
                   "work, no device is declared lost.\n\nThe exit code is 0 when you end the watch."), "")
    return _run


def _run(app: App, _options: Namespace) -> Answer:
    active, ws, cancel = _active(app), app.own_ws, Cancel()
    lines, started = _Lines(app, ws), utc_now()
    watch = Watch(ws, app.net, logger=app.logger, on_result=lines.result, on_alert=lines.alert,
                  on_trouble=lines.trouble)

    def work() -> None:
        watch.start()
        app.console.tell(plural(len(active), "The watch is running, with {count} monitor. Ctrl+C ends it.",
                                "The watch is running, with {count} monitors. Ctrl+C ends it."))
        try:
            while watch.running and not cancel.wait(0.2):
                pass
        finally:
            watch.stop()
    app.stoppable(work, cancel)
    app.console.tell(_("The watch is over. Nothing is measured any more."))
    return Answer({"started_at": started, "finished_at": utc_now(), "changes": lines.changes,
                   "monitors": [_data(m) for m in Monitors(ws).all()]})


def check(parser: Parser) -> Handler:
    parser.about(_("Checks every active monitor once, whatever its period, then ends: this is the form for a "
                   "scheduled task. A change is still confirmed before it is told, so a pass that finds one lasts "
                   "about {delay} more for each confirmation.\n\nThe exit code is 1 when a monitor needs attention "
                   "or cannot be measured. A planned maintenance does not count. Give the monitors the period of "
                   "the task with --every, so that the trends know how long a measurement is valid.",
                   delay=duration(AGAIN)), "", "--quiet --json")
    return _check


def _check(app: App, _options: Namespace) -> Answer:
    active, ws, cancel = _active(app), app.own_ws, Cancel()
    lines, waiting = _Lines(app, ws, shown=False), {m.id: m.limits.failures + m.limits.returns for m in active}
    last: dict[int, Result] = {}

    def result(monitor: Monitor, found: Result) -> None:
        """A monitor is settled when its result is its state, when it cannot be measured, or after enough tries."""
        lines.result(monitor, found)
        last[monitor.id] = found
        left = waiting.pop(monitor.id, 1) - 1
        if left > 0 and found.state is not monitor.state and found.text not in watch.troubles:
            waiting[monitor.id] = left
    watch = Watch(ws, app.net, logger=app.logger, on_result=result, on_alert=lines.alert, on_trouble=lines.trouble)
    # A disk that is full makes the watch start its checks again for ever. A pass always ends.
    deadline = time.monotonic() + SPARE + AGAIN * max(waiting.values())

    def work() -> None:
        watch.start()
        try:
            while waiting and watch.running and time.monotonic() < deadline and not cancel.wait(0.1):
                app.console.waiting(plural(len(waiting), "{count} monitor to check or to confirm",
                                           "{count} monitors to check or to confirm"),
                                    1 - len(waiting) / len(active))
        finally:
            watch.stop()
    app.stoppable(work, cancel)
    return _checked(app, {m.id for m in active}, last, lines, stopped=cancel.is_set())


def _checked(app: App, wanted: set[int], last: dict[int, Result], lines: _Lines, *, stopped: bool) -> Answer:
    store, now = Monitors(app.own_ws), datetime.now(UTC)
    windows = [w for w in store.windows() if w.active(now)]
    found = [m for m in store.all() if m.id in wanted]
    for m in found:
        # The state that is known is not the one of this pass when nothing was measured or confirmed.
        result = last.get(m.id)
        if result is None or result.state is not m.state:
            m.state = Verdict.UNKNOWN
            m.last = result.text if result is not None else Message(N_("Not measured during this pass."))
    found.sort(key=lambda m: (ORDER.index(m.state), m.id))
    planned = {m.id for m in found if any(w.covers(m.target) for w in windows)}
    wrong = [m.id for m in found if m.state is not Verdict.OK and m.id not in planned]
    _table(app, found)
    if lines.alerts:
        app.console.out.heading(_("New alerts"))
        for alert in lines.alerts:
            _alert(app, alert, lines.names, {m.id: m for m in found}, mark=False)
    app.console.tell()
    if planned:
        app.console.tell(plural(len(planned), "{count} monitor is in a planned maintenance.",
                                "{count} monitors are in a planned maintenance."))
    app.console.tell(plural(len(wrong), "{count} monitor needs attention.", "{count} monitors need attention.")
                     if wrong else _("Every monitor works."))
    return Answer({"monitors": [_data(m) | {"planned": m.id in planned} for m in found], "attention": wrong,
                   "alerts": [_alert_data(a) for a in lines.alerts]},
                  Code.PARTIAL if stopped else Code.ATTENTION if wrong else Code.OK)


# Alerts

def alerts(parser: Parser) -> Handler:
    parser.argument("number", nargs="*", type=NUMBER, help=_("numbers of the alerts to mark as read"))
    parser.option("--read", action="store_true", help=_("mark these alerts as read, or all of them"))
    parser.option("--new", action="store_true", help=_("only the ones that were not read"))
    parser.option("--monitor", metavar="NUMBER", type=NUMBER, help=_("only the ones of this monitor"))
    parser.option("--limit", metavar="NUMBER", type=number(1, 100_000), default=50, help=_("50 by default"))
    parser.about(_("Lists the changes of state that were told, the most recent first. Each one is told once, with "
                   "the date when it began."), "", "--new", "12 13 --read", "--read")
    return _alerts


def _alerts(app: App, options: Namespace) -> Answer:
    store = Monitors(app.ws)
    if options.read:
        return _acknowledged(app, store, options.number)
    if options.number:
        raise CommandError("The numbers name the alerts to mark as read. Add --read.")
    monitors = {m.id: m for m in store.all()}
    if options.monitor is not None:
        store.get(options.monitor)      # A number that does not exist is not a monitor without alert.
    found = store.alerts(options.limit + 1, unseen=options.new, monitor_id=options.monitor)
    more, found, names = len(found) > options.limit, found[:options.limit], _names(app.ws)
    for item in found:
        _alert(app, item, names, monitors)
    if not found:
        app.console.tell(_("No alert to read.") if options.new else _("No change of state was reported."))
    elif more:
        app.console.tell()
        app.console.tell(_("There are older alerts. To see them: --limit {count}", count=10 * options.limit))
    return Answer({"more": more, "alerts": [_alert_data(a) for a in found]})


def _alert(app: App, item: Alert, names: dict[str, str], monitors: dict[int, Monitor], *,
           mark: bool = True) -> None:
    who = _about(monitors.get(item.monitor_id or 0), names)
    new = f" ({_('new')})" if mark and not item.seen else ""
    explain(app.console.out, verdict(item.state), _left(),
            f"{item.id}. {words.when(item.since, seconds=True)}{new}, {who}{item.text}", item.details)


def _alert_data(a: Alert) -> dict[str, Any]:
    return {"id": a.id, "monitor": a.monitor_id, "at": a.at, "since": a.since, "state": str(a.state),
            "text": str(a.text), "details": [str(d) for d in a.details], "read": a.seen}


def _acknowledged(app: App, store: Monitors, numbers: list[int]) -> Answer:
    unread = {a.id for a in store.alerts(1 << 31, unseen=True)}
    if numbers and (wrong := set(numbers) - {a.id for a in store.alerts(1 << 31)}):
        raise CommandError("There is no alert number {number}.", number=min(wrong),
                           hint=_("The alerts: {command}", command=f"{PROGRAM} monitor alerts"))
    store.acknowledge(numbers or None)
    done = sorted(unread & set(numbers) if numbers else unread)
    app.console.out.line(plural(len(done), "{count} alert is marked as read.",
                                "{count} alerts are marked as read."))
    return Answer({"read": done})


# Maintenance

def windows(parser: Parser) -> Handler:
    parser.about(_("Lists the maintenance windows. The measurements continue during a window, and a change of "
                   "state raises no alert. What is still wrong when it ends is told then."), "")
    return _windows


def _windows(app: App, _options: Namespace) -> Answer:
    found, now = Monitors(app.ws).windows(), datetime.now(UTC)
    app.console.out.table(
        (Column(_("Number"), right=True), Column(_("Period"), least=30, whole=True), Column(_("Concerns")),
         Column(_("State")), Column(_("Note"), least=12, rank=1)),
        [(str(w.id), str(w), w.target or _("every monitor"), _window_state(w, now), w.note) for w in found])
    if not found:
        app.console.tell(_("No maintenance is planned."))
    return Answer({"windows": [_window_data(w, now) for w in found]})


def _window_state(w: Window, now: datetime) -> Cell:
    if w.active(now):
        return Cell(_("In progress"), "cyan")
    return Cell(_("Planned") if w.following(now) is not None else _("Over"))


def _window_data(w: Window, now: datetime) -> dict[str, Any]:
    coming = w.following(now)
    return {"id": w.id, "start": w.start, "end": w.end, "days": list(w.days), "target": w.target or None,
            "note": w.note, "active": w.active(now),
            "next": [iso(coming[0]), iso(coming[1])] if coming is not None else None}


def window_add(parser: Parser) -> Handler:
    parser.option("--from", metavar="WHEN", dest="start", default="",
                  help=_("start: a date and a time, or only a time with --days. Now if it is left out"))
    parser.option("--to", metavar="WHEN", dest="end", default="", help=_("end, written like the start"))
    parser.option("--for", metavar="DELAY", dest="length", type=words.seconds_of,
                  help=_("length, such as 30min or 2h, in place of the end"))
    parser.option("--days", metavar="LIST", default="",
                  help=_("every week, on these days separated by commas: {names}, or 1 for Monday to 7",
                         names=", ".join(d[:3].lower() for d in DAYS)))
    parser.option("--target", metavar="TARGET", default="",
                  help=_("address or network concerned. Every monitor if it is left out"))
    parser.option("--note", metavar="TEXT", default="", help=_("reason, displayed with the window"))
    parser.about(_("Plans a period during which nothing is reported, once or every week. The times are the ones of "
                   "this computer. A weekly end that is not after the start belongs to the next day."),
                 "--for 2h --target 192.168.50.10 --note \"New disk\"",
                 "--from \"2026-12-31 22:00\" --to \"2027-01-01 02:00\"", "--days sat,sun --from 22:00 --to 02:00")
    return _window_add


def _window_add(app: App, options: Namespace) -> Answer:
    if bool(options.end) is (options.length is not None):
        raise CommandError("Give the end with --to, or the length with --for.")
    target = _target(app, options.target)[0] if options.target else ""
    if options.days:
        if not options.start or not options.end:
            raise CommandError("A weekly window needs --from and --to, such as 22:00 and 02:00.")
        found = Window.weekly(_days(options.days), options.start, options.end, target, options.note)
    else:
        start = _moment(options.start) if options.start else datetime.now(UTC)
        end = _moment(options.end) if options.end else start + timedelta(seconds=options.length)
        found = Window.once(start, end, target, options.note)
        if parse_iso(found.end) <= datetime.now(UTC):
            raise CommandError("This period is already over.")
    kept = Monitors(app.own_ws).add_window(found)
    app.console.out.line(_("Maintenance {number}: {period}.", number=kept.id, period=str(kept)))
    return Answer({"window": _window_data(kept, datetime.now(UTC))})


def _moment(text: str) -> datetime:
    try:
        return datetime.fromisoformat(text.strip())
    except ValueError:
        raise CommandError('"{text}" is not a date with a time. Example: 2026-12-31 22:00.', text=text) from None


def _days(text: str) -> list[int]:
    """Numbers from 1, or the first letters of the names in English or in the language of the operator."""
    found = []
    for part in filter(None, (p.strip().casefold() for p in text.split(","))):
        day = int(part) if part in "1234567" and len(part) == 1 else next(
            (n for n, name in enumerate(DAYS, 1) if len(part) >= 2 and any(
                x.casefold().startswith(part) for x in (name, _(name)))), None)
        if day is None:
            raise CommandError('"{text}" is not a day of the week. Use: {options}.', text=part,
                               options=", ".join(d[:3].lower() for d in DAYS))
        found.append(day)
    return found


def window_remove(parser: Parser) -> Handler:
    parser.argument("number", type=NUMBER, help=_("number of the window"))
    parser.about(_("Removes a maintenance window. The alerts start again at once if it was in progress."), "2")
    return _window_remove


def _window_remove(app: App, options: Namespace) -> Answer:
    store = Monitors(app.ws)
    known = next((w for w in store.windows() if w.id == options.number), None)
    if known is None:
        raise CommandError("There is no maintenance window number {number}.", number=options.number,
                           hint=_("To see them: {command}", command=f"{PROGRAM} monitor maintenance"))
    store.delete_window(known.id)
    app.console.out.line(_("The maintenance window {number} is removed.", number=known.id))
    return Answer({"removed": known.id})


# One monitor over time

def trend(parser: Parser) -> Handler:
    parser.argument("number", type=NUMBER, help=_("number of the monitor"))
    parser.option("--since", metavar="WHEN", default="24h",
                  help=_("start of the period: a date such as 2026-12-01, or an age such as 7d. 24h by default"))
    parser.option("--until", metavar="WHEN", default="", help=_("end of the period, now if it is left out"))
    parser.about(_("Says how a monitor behaved during a period: availability, latency and interruptions. The time "
                   "without any measurement is neither good nor bad, and it is given apart."),
                 "1", "1 --since 30d", "2 --since 2026-12-01 --until 2026-12-15")
    return _trend


def _trend(app: App, options: Namespace) -> Answer:
    store, out = Monitors(app.ws), app.console.out
    m = store.get(options.number)
    start, end = (parse_iso(words.moment(x)) if x else datetime.now(UTC) for x in (options.since, options.until))
    if start >= end:
        raise CommandError("The end of the period comes after its start.")
    found = measure(store, m, start, end)
    out.line(Cell(f"{_names(app.ws).get(m.target, m.title)}, {_(KINDS[m.kind].label)}", "bold"))
    out.line(_("From {start} to {end}", start=words.when(iso(start)), end=words.when(iso(end))))
    out.line()
    judged = m.kind in PRESENT
    fields: list[tuple[str, str | Cell]] = [(_("State"), _state(m)), (_("Last result"), str(m.last or _(
        "Not checked yet")))]
    if judged:
        fields += [(_("Availability"), words.percent(found.available) or _("Not measured")),
                   (_("Time covered"), _("{part} of this period was measured", part=words.percent(found.measured)))]
        if found.planned:
            fields.append((_("Maintenance"), _("{part} of this period was planned",
                                               part=words.percent(found.planned))))
    fields.append((_("Checks"), plural(found.checks, "{count} check", "{count} checks") + ", " + plural(
        found.failures, "{count} failure", "{count} failures")))
    if found.low is not None and found.average is not None and found.high is not None:
        fields.append((_("Latency"), _("{low} to {high}, {average} on average", low=milliseconds(found.low),
                                       high=milliseconds(found.high), average=milliseconds(found.average))))
    out.fields(fields)
    if judged and found.outages:
        out.heading(_("Interruptions"))
        out.table((Column(_("Start")), Column(_("Duration")), Column(_("Note"))), [
            (words.when(iso(o.start), seconds=True),
             str(duration((o.end - o.start).total_seconds())) if o.end is not None else
             Cell(_("Still present at the last check"), "red"), _("planned maintenance") if o.planned else "")
            for o in reversed(found.outages)])
        if found.outage_count > len(found.outages):
            out.line(_("The last {shown} of {count}.", shown=len(found.outages), count=found.outage_count))
    def short(value: float | None) -> float | None:
        return None if value is None else round(value, 3)
    return Answer({"monitor": _data(m), "start": iso(start), "end": iso(end), "available": short(found.available),
                   "measured": short(found.measured), "planned": short(found.planned), "checks": found.checks,
                   "failures": found.failures, "latency_ms": {
                       "low": short(found.low), "average": short(found.average), "high": short(found.high)},
                   "outage_count": found.outage_count, "outages": [
                       {"start": iso(o.start), "end": iso(o.end) if o.end is not None else None,
                        "planned": o.planned} for o in found.outages],
                   "points": [[iso(at), value] for at, value in found.points]})
