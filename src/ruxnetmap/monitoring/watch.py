"""The watch: runs the monitors that are due, keeps their results and reports each change of state once."""
from __future__ import annotations

import logging
import sys
import threading
import time
from collections.abc import Callable, Iterable
from contextlib import suppress
from copy import deepcopy
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import IO, Any

from ruxnetmap.core.errors import RuxError, StopScan
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.tasks import Cancel, bounded_map
from ruxnetmap.core.text import iso
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Verdict, say
from ruxnetmap.monitoring import checks
from ruxnetmap.monitoring.model import Alert, Kind, Limits, Monitor, Result
from ruxnetmap.monitoring.place import Surroundings
from ruxnetmap.monitoring.store import Monitors, Sample
from ruxnetmap.net.base import Interface, NetBackend
from ruxnetmap.storage.workspace import Workspace

TICK = 5.0            # seconds between two looks at the clock and at the monitors, which can change at any time
AGAIN = 30            # period used to confirm a change, whatever the period of the monitor
RETRY = 10            # while the network of this computer does not work: only its router is asked
PATIENCE = 30.0       # an interruption of this computer that is shorter is not reported
ASLEEP = 30.0         # delay between two turns that only a sleep, or a suspended process, explains
ENDLESS = 25.0        # no exchange lasts so long, unless this computer slept in the middle
WORKERS = 32          # a site that is lost with all its devices is still checked within the shortest period
KNOWN = 1000          # past differences remembered for one network, in addition to the present ones
NAMED = 12            # monitors named in one alert
SCALE = {OK: 0, NOTICE: 1, FAILED: 2}


def elapsed() -> float:
    """Seconds that a change of the date does not disturb, and that also count the sleep of the computer."""
    if sys.platform.startswith("linux"):
        return time.clock_gettime(time.CLOCK_BOOTTIME)
    return time.monotonic()


def settle(state: Verdict, trail: list[tuple[str, Verdict]], found: Verdict, at: str,
           limits: Limits) -> tuple[Verdict, str] | None:
    """The new state and its date, once enough consecutive results agree.

    `trail` holds the last results that differ from the known state, all in the same sense. Its first date
    is the one of the change: the confirmation comes later and says nothing about the device.
    """
    def sense(verdict: Verdict) -> str:
        if verdict is state:
            return "same"
        if verdict is UNKNOWN:
            return "unknown"       # neither better nor worse
        return "worse" if SCALE[verdict] > SCALE.get(state, 0) else "better"
    way = sense(found)
    if trail and sense(trail[-1][1]) != way:
        trail.clear()
    if way == "same":
        return None
    trail.append((at, found))
    # A success is conclusive for a target whose state is not known.
    needed = limits.failures if way != "better" else 1 if state is UNKNOWN else limits.returns
    if len(trail) < needed:
        return None
    since = trail[0][0]
    if way == "unknown":
        trail.clear()
        return UNKNOWN, since
    # Several results can be worse than the known state in different ways. The mildest one is confirmed by all.
    last = [verdict for _at, verdict in trail[-needed:]]
    new = min(last, key=SCALE.__getitem__) if way == "worse" else max(last, key=SCALE.__getitem__)
    beyond: list[tuple[str, Verdict]] = []
    for item in reversed(trail):
        if SCALE[item[1]] <= SCALE[new] if way == "worse" else SCALE[item[1]] >= SCALE[new]:
            break
        beyond.insert(0, item)
    trail[:] = beyond
    return new, since


class Watch:
    """Started by the operator, stopped by the operator. It reports through callbacks, called from its thread."""

    def __init__(self, ws: Workspace, net: NetBackend, *, logger: logging.Logger | None = None,
                 on_result: Callable[[Monitor, Result], Any] | None = None,
                 on_alert: Callable[[Alert], Any] | None = None,
                 on_trouble: Callable[[tuple[Message, ...]], Any] | None = None,
                 clock: Callable[[], float] = elapsed, now: Callable[[], datetime] = lambda: datetime.now(UTC)):
        self.ws, self.net, self.monitors = ws, net, Monitors(ws)
        self.logger = logger or logging.getLogger("ruxnetmap.watch")
        self.troubles: tuple[Message, ...] = ()       # why some monitors cannot be measured from this computer
        self._on_result, self._on_alert, self._on_trouble = on_result, on_alert, on_trouble
        self._clock, self._now = clock, now
        self._thread: threading.Thread | None = None
        self._reset()

    def _reset(self) -> None:
        self._cancel = Cancel()
        self._wake = threading.Event()
        self._place = Surroundings()
        self._next: dict[int, float] = {}
        self._trails: dict[int, list[tuple[str, Verdict]]] = {}
        self._last: tuple[float, datetime] | None = None   # end of the previous turn
        self._urgent: set[int] = set()
        self._blind: dict[int, Message] = {}
        self._dark: dict[str, tuple[float, str]] = {}      # beginning of each trouble of this computer
        self._told: set[str] = set()
        self._prune = 0.0
        self._refusal = ""

    # Life cycle

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        """The network where the computer is now becomes the reference: only call this for the operator."""
        if self.running and not self._cancel.is_set():
            return
        if self.running:
            raise RuxError("The previous watch is not finished yet. Try again in a moment.")
        if not any(m.enabled for m in self.monitors.all()):
            raise RuxError("There is no active monitor. Create one, then start the watch.")
        self._reset()
        lock = _claim(self.ws.directory / "watch.lock")
        self._thread = threading.Thread(target=self._run, args=(lock,), name="RUX-watch", daemon=True)
        self._thread.start()

    def stop(self, seconds: float = 2.0) -> bool:
        """Nothing is sent or stored after this call. False when a call of the system still holds a thread."""
        self._cancel.set()
        self._wake.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(seconds)
        return not self.running

    def check_now(self, monitor_id: int | None = None) -> None:
        """Do not wait for the period of one monitor, or of all of them."""
        self._urgent |= {monitor_id} if monitor_id is not None else set(self._next)
        self._wake.set()

    def _run(self, lock: IO[bytes]) -> None:
        self.logger.info("The watch starts")
        try:
            while not self._cancel.is_set():
                delay = TICK
                try:
                    delay = min(delay, self.turn())
                except StopScan:
                    break
                except (RuxError, OSError) as exc:
                    self._refused(exc)
                except Exception as exc:
                    self._refused(exc, defect=True)
                self._wake.wait(max(0.05, delay))
                self._wake.clear()
        finally:
            with suppress(RuxError):      # The workspace can be closed before its watch.
                self.ws.db.connection().close()
            self.troubles = ()
            _release(lock)
            self.logger.info("The watch is stopped")

    def _refused(self, exc: Exception, defect: bool = False) -> None:
        """A full disk or a locked database can pass. The same problem is only written once in the log."""
        if (text := f"{type(exc).__name__}: {exc}") != self._refusal:
            self.logger.log(logging.ERROR, "The watch could not finish a turn. %s", text, exc_info=defect)
        self._refusal = text
        soon = self._clock() + AGAIN
        self._next = {number: min(at, soon) for number, at in self._next.items()}
        self._show((say("The last checks could not be finished or kept: {error}",
                        error=exc.message if isinstance(exc, RuxError) else str(exc)),))

    def _show(self, troubles: tuple[Message, ...]) -> None:
        if troubles != self.troubles:
            self.troubles = troubles
            self._tell(self._on_trouble, troubles)

    def _show_blind(self) -> None:
        self._show(tuple({m.english: m for m in self._blind.values()}.values()))

    # One turn

    def turn(self) -> float:
        """Run what is due and return the delay before the next monitor. Usable without `start`, for one pass."""
        started = self._clock()
        if self._last is not None and self._since(self._last) > ASLEEP:
            self._slept(self._last[1])
        monitors = [m for m in self.monitors.all() if m.enabled]
        self._keep({m.id for m in monitors})
        urgent, self._urgent = self._urgent, set()
        for monitor in monitors:      # A period that was shortened applies at once.
            self._next[monitor.id] = min(self._next.get(monitor.id, 0.0), started + monitor.period)
        due = [m for m in monitors if m.id in urgent or self._next[m.id] <= started]
        if due:
            for monitor in due:      # Set first: a monitor that raises an error also waits for its period.
                self._next[monitor.id] = started + monitor.period
            self._round(due)
        if started >= self._prune:
            self.ws.prune_samples(self._now())
            self._prune = started + 3600
        self._last, self._refusal = self._mark(), ""
        return max(0.0, min(self._next.values(), default=started + TICK) - self._last[0])

    def _mark(self) -> tuple[float, datetime]:
        return self._clock(), self._now()

    def _since(self, mark: tuple[float, datetime]) -> float:
        """By the clock or by the date, whichever moved more: not every system counts its sleep in its clock."""
        return max(self._clock() - mark[0], (self._now() - mark[1]).total_seconds())

    def _keep(self, numbers: set[int]) -> None:
        gone = self._blind.keys() - numbers
        for memory in (self._next, self._trails, self._blind):
            for number in memory.keys() - numbers:
                del memory[number]       # type: ignore[attr-defined]
        self._place.forget(numbers)
        if gone:
            self._show_blind()

    def _slept(self, since: datetime) -> None:
        """An information for the history, already seen: a computer that sleeps is not a problem."""
        self._trails.clear()
        self._place.interrupted()
        start, at = iso(since), iso(self._now())
        self.logger.info("Nothing was measured from %s to %s: the computer slept or its date changed", start, at)
        text = say("Nothing was measured during this time: this computer was asleep or suspended, or its date was "
                   "changed.")
        self.monitors.alert(None, UNKNOWN, text, at=at, since=start, seen=True)

    def _bench(self) -> Bench:
        """Built for each round, because the perimeter and the interfaces can change during the watch."""
        links = [i for i in self.net.interfaces() if i.up and i.addresses and i.kind != "loopback"]
        wanted = self.ws.setting("interface")
        link: Interface | None = next((i for i in links if i.name == wanted), None) or next(
            (i for i in links if i.gateways), None) or next(iter(links), None)
        return Bench(self.net, link, self.ws.scope(), cancel=self._cancel, logger=self.logger)

    def _round(self, due: list[Monitor]) -> None:
        bench, began = self._bench(), self._mark()
        blind = self._place.look(bench, due)
        asleep = self._since(began) > ENDLESS * (1 + self._place.asked)
        hardware = self.monitors.hardware() if any(m.kind is Kind.INVENTORY for m in due) else ({}, {})

        def check(monitor: Monitor) -> tuple[str, Result, bool]:
            mark = self._mark()
            if monitor.kind is Kind.INVENTORY:
                result = checks.inventory(bench, monitor, hardware)
            elif bench.scope.permits(ip_address(monitor.target)):
                result = checks.CHECKS[monitor.kind](bench, monitor)
            else:      # A bench also accepts the gateway and the DNS servers. A monitor needs the perimeter.
                result = Result(UNKNOWN, say("{ip} is no longer in the perimeter of this workspace, so it is not "
                                             "contacted.", ip=monitor.target))
            return iso(mark[1]), result, self._since(mark) > ENDLESS

        results: dict[int, tuple[Monitor, Result]] = {}
        dates: dict[int, str] = {}
        for monitor, found, error in bounded_map(check, [m for m in due if m.id not in blind], WORKERS,
                                                 self._cancel, "RUX-watch"):
            if found is None:
                found = iso(self._now()), self._impossible(monitor, error), False
            dates[monitor.id], results[monitor.id] = found[0], (monitor, found[1])
            asleep = asleep or found[2]
        self._cancel.check()
        if asleep:
            self._slept(began[1])
            blind |= {number: say("The check was interrupted. It is done again.")
                      for number, (_monitor, result) in results.items() if result.state in (FAILED, UNKNOWN)}
        blind |= self._place.doubtful(bench, results)
        self._cancel.check()
        self._conclude(due, results, dates, blind)

    def _impossible(self, monitor: Monitor, error: Exception | None) -> Result:
        """A target that the bench refuses, a refusal of the system, or a defect."""
        if isinstance(error, RuxError):
            return Result(UNKNOWN, error.message)
        if not isinstance(error, OSError):
            self.logger.error("The check of %s failed", monitor.title, exc_info=error)
        return Result(UNKNOWN, say("{target} could not be checked: {error}.", target=monitor.title,
                                   error=getattr(error, "strerror", None) or error))

    def _conclude(self, due: Iterable[Monitor], results: dict[int, tuple[Monitor, Result]], dates: dict[int, str],
                  blind: dict[int, Message]) -> None:
        """Store everything in one transaction, then tell it: a listener never waits inside a transaction."""
        clock, now = self._clock(), self._now()
        windows = [w for w in self.monitors.windows() if w.active(now)]
        alerts: list[Alert] = []
        shown: list[tuple[Monitor, Result]] = []
        memory = deepcopy((self._trails, self._blind, self._dark, self._told))
        try:
            with self.ws.db.transaction():
                stored = {m.id: m for m in self.monitors.all()}
                planned = {n for n, m in stored.items() if any(w.covers(m.target) for w in windows)}
                for monitor in due:
                    self._blind.pop(monitor.id, None)
                    if monitor.id in blind:
                        self._blind[monitor.id] = blind[monitor.id]
                        self._trails.pop(monitor.id, None)      # The results are not consecutive any more.
                        self._next[monitor.id] = clock + (AGAIN if monitor.id in results else RETRY)
                        shown.append((monitor, Result(UNKNOWN, blind[monitor.id])))
                    elif monitor.id in results and monitor.id in stored:
                        result = results[monitor.id][1]
                        alert = self._judge(monitor, result, dates[monitor.id], now, monitor.id in planned)
                        alerts += [alert] if alert else []
                        shown.append((monitor, result))
                alerts += self._own_network(stored, planned, clock, iso(now))
        except BaseException:      # What was not written never happened: the next turn finds and tells it again.
            self._trails, self._blind, self._dark, self._told = memory
            raise
        self._show_blind()
        for alert in alerts:
            self._tell(self._on_alert, alert)
        for monitor, result in shown:
            self._tell(self._on_result, monitor, result)

    def _judge(self, monitor: Monitor, result: Result, at: str, now: datetime, planned: bool) -> Alert | None:
        """Update the state, store the measurement and say the change that nobody announced."""
        trail = self._trails.setdefault(monitor.id, [])
        if (change := settle(monitor.state, trail, result.state, at, monitor.limits)) is not None:
            monitor.state, monitor.since = change
        elif not monitor.since and result.state is monitor.state:
            monitor.since = at
        if trail:
            self._next[monitor.id] = min(self._next[monitor.id], self._clock() + AGAIN)
        monitor.checked_at, monitor.last = at, result.text
        alert = None
        if result.state is monitor.state and not planned:
            alert = (self._compare if monitor.kind is Kind.INVENTORY and result.state is not UNKNOWN
                     else self._announce)(monitor, result, iso(now))
        if result.state in (OK, NOTICE):
            monitor.worked_at = at
        self.monitors.note(monitor, None if result.state is UNKNOWN else Sample(
            at, result.state is not FAILED, result.latency, result.jitter, result.loss, planned))
        return alert

    def _announce(self, monitor: Monitor, result: Result, at: str) -> Alert | None:
        """One alert per change."""
        state, before = result.state, monitor.told
        if state == before or (not before and state in (OK, UNKNOWN)):
            monitor.told = before or (state if state is OK else "")
            return None
        monitor.told = state
        text, details = result.text, result.details
        if state is OK:
            text = say("Back to normal. {text}", text=text)
        elif state is UNKNOWN:
            text = say("The state is no longer known. {text}", text=text)
        elif state is FAILED:
            details += self._place.evidence(monitor.id)
        return self.monitors.alert(monitor.id, state, text, at=at, since=monitor.since, details=details)

    def _compare(self, monitor: Monitor, result: Result, at: str) -> Alert | None:
        """One alert for the differences that were never reported: the silence of a device ends nothing."""
        known = monitor.known
        fresh = [message for subject, message in result.subjects.items() if subject not in known]
        # Beside an older difference, a new one began with this check and not with the state.
        since = monitor.checked_at if monitor.told == NOTICE else monitor.since
        monitor.told = result.state
        monitor.known = (*[k for k in known if k not in result.subjects][-KNOWN:], *result.subjects)
        if not fresh:
            return None
        text, details = checks.summary(monitor.target, fresh, others=bool(known))
        return self.monitors.alert(monitor.id, result.state, text, at=at, since=since, details=details)

    def _own_network(self, stored: dict[int, Monitor], planned: set[int], clock: float, at: str) -> list[Alert]:
        """One alert when this computer loses a network, one when every monitor is checked again. The last known
        state of the devices stays."""
        self._dark = {m.english: self._dark.get(m.english, (clock, at)) for m in self._blind.values()}
        fresh = {m.english: m for n, m in self._blind.items() if n not in planned and m.english not in self._told
                 and clock - self._dark[m.english][0] >= PATIENCE}
        if fresh:
            self._told |= fresh.keys()
            names = [stored[n].title for n, m in self._blind.items() if n in stored and m.english in fresh]
            waiting = say("Monitors that wait: {count} ({names}).", count=len(names),
                          names=", ".join(names[:NAMED]) + (", …" if len(names) > NAMED else ""))
            return [self.monitors.alert(
                None, NOTICE, say("This computer does not reach a part of the monitored network. The monitors that "
                                  "depend on it wait, and no device is declared lost."),
                at=at, since=min(self._dark[k][1] for k in fresh), details=[*fresh.values(), waiting])]
        if self._told and not self._blind and any(m.enabled and n not in planned for n, m in stored.items()):
            self._told.clear()
            return [self.monitors.alert(None, OK, say("The network of this computer works, and the monitors that "
                                                      "waited are checked."), at=at, since=at)]
        return []

    def _tell(self, listener: Callable[..., Any] | None, *values: Any) -> None:
        if listener is None:
            return
        try:
            listener(*values)
        except Exception:
            self.logger.exception("A listener of the watch failed")      # Its defect must not stop the watch.


def _claim(path: Path) -> IO[bytes]:
    """One watch per workspace, also between two programs. The system frees the file when its process ends."""
    try:
        file = path.open("ab")
    except OSError as exc:
        raise RuxError("{path} is not writable ({error}).", path=path, error=exc.strerror or exc) from exc
    try:
        if sys.platform == "win32":
            import msvcrt
            msvcrt.locking(file.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl
            fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (BlockingIOError, PermissionError) as exc:      # the answers of Linux and of Windows for a taken file
        file.close()
        raise RuxError("The watch of this workspace already runs in another window or in a terminal, or its last "
                       "check is not finished yet.") from exc
    except OSError as exc:
        file.close()
        raise RuxError("{path} cannot be locked ({error}). Keep the workspace on a local disk.", path=path,
                       error=exc.strerror or exc) from exc
    return file


def _release(file: IO[bytes]) -> None:
    with file:
        if sys.platform == "win32":      # Windows can keep for a moment what was not unlocked before the closing.
            import msvcrt
            msvcrt.locking(file.fileno(), msvcrt.LK_UNLCK, 1)
