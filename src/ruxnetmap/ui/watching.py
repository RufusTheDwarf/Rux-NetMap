"""The watch of the open workspace: started and stopped by the operator, read again when something was measured."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal, Slot

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message, _
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.monitoring.model import Alert, Monitor
from ruxnetmap.monitoring.store import Monitors
from ruxnetmap.monitoring.trends import Trend, trend
from ruxnetmap.monitoring.watch import Watch
from ruxnetmap.storage.workspace import Workspace

if TYPE_CHECKING:
    from ruxnetmap.ui.session import Session

PAUSE = 1200       # milliseconds: the results of one turn arrive together and need one reading only


@dataclass(frozen=True, slots=True)
class Watched:
    monitors: list[Monitor] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)          # the most recent first
    trends: dict[int, Trend] = field(default_factory=dict)     # last 24 hours of each monitor

    @property
    def unseen(self) -> int:
        return sum(not a.seen for a in self.alerts)

    def monitor(self, number: int | None) -> Monitor | None:
        return next((m for m in self.monitors if m.id == number), None)


def read(ws: Workspace) -> Watched:
    store, now = Monitors(ws), datetime.now(UTC)
    monitors = store.all()
    return Watched(monitors, store.alerts(), {m.id: trend(store, m, now - timedelta(days=1), now, 120)
                                              for m in monitors})


class Watcher(QObject):
    changed = Signal()                  # the monitors, their results or the state of the watch
    alerted = Signal(object)            # Alert
    _told = Signal(str, object)         # crosses the threads: the watch has its own

    def __init__(self, session: Session):
        super().__init__(session)
        self.session = session
        self.data = Watched()
        self.troubles: tuple[Message, ...] = ()
        self._watch: Watch | None = None
        self._again = QTimer(self, interval=PAUSE, singleShot=True)
        self._again.timeout.connect(self.refresh)
        self._told.connect(self._received, Qt.ConnectionType.QueuedConnection)

    @property
    def running(self) -> bool:
        return self._watch is not None and self._watch.running

    def start(self) -> None:
        ws, net = self.session.ws, self.session.net
        if self.running or ws is None:
            return
        if net is None:
            self.session.message.emit("alert", self.session.net_problem)
            return
        if ws.synthetic:
            self.session.message.emit("warn", _("The demonstration cannot measure anything."))
            return
        watch = Watch(ws, net, logger=self.session.logger,
                      on_result=lambda _monitor, _result: self._told.emit("result", None),
                      on_alert=lambda alert: self._told.emit("alert", alert),
                      on_trouble=lambda troubles: self._told.emit("trouble", troubles))
        try:
            watch.start()
        except (RuxError, OSError) as exc:
            self.session.message.emit("alert", exc.message if isinstance(exc, RuxError) else str(exc))
            return
        self._watch, self.troubles = watch, ()
        self.changed.emit()

    def stop(self) -> None:
        """Nothing is sent or stored after this call, even when a function of the system still holds the thread."""
        if self._watch is not None:
            self._watch.stop()
            self._watch, self.troubles = None, ()
            self.changed.emit()

    def check_now(self, number: int | None = None) -> None:
        if self._watch is not None:
            self._watch.check_now(number)

    def edit(self, action: Any) -> bool:
        """Apply a change of the operator to the monitors, the windows or the alerts."""
        ws = self.session.ws
        if ws is None:
            return False
        try:
            action(Monitors(ws))
        except RuxError as exc:
            self.session.message.emit("alert", exc.message)
            return False
        self.refresh()
        return True

    def refresh(self) -> None:
        ws = self.session.ws
        if ws is None:
            self.data = Watched()
            self.changed.emit()
            return

        def done(found: Watched) -> None:
            if self.session.ws is ws:
                self.data = found
                self.changed.emit()
        self.session.start(_("Reading the measurements"), lambda _job: read(ws), done=done, quiet=True)

    @Slot(str, object)
    def _received(self, kind: str, value: Any) -> None:
        if self._watch is None:
            return                      # The watch was stopped while this message was on its way.
        if kind == "alert":
            self.alerted.emit(value)
        elif kind == "trouble":
            self.troubles = tuple(value)
            self.changed.emit()
        if not self._again.isActive():
            self._again.start()


def worst(data: Watched) -> Verdict | None:
    """The most serious state among the active monitors."""
    states = {m.state for m in data.monitors if m.enabled}
    return next((v for v in (Verdict.FAILED, Verdict.NOTICE, Verdict.UNKNOWN, Verdict.OK) if v in states), None)
