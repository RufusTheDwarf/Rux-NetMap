"""State shared by the whole window: the open workspace, its data in memory, the scan and the background work."""
from __future__ import annotations

import logging
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from PySide6.QtCore import QObject, Qt, QTimer, Signal, Slot

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message, _
from ruxnetmap.core.inventory import Device
from ruxnetmap.core.query import Query, parse
from ruxnetmap.core.text import parse_iso, utc_now
from ruxnetmap.engine.demo import create
from ruxnetmap.engine.digest import Digest, digest
from ruxnetmap.engine.scan import Outcome, Progress, Scan, recover
from ruxnetmap.net import native_backend
from ruxnetmap.net.base import Interface, NetBackend
from ruxnetmap.scanners.nmap import NmapInfo, detect
from ruxnetmap.scope.plan import Consent, ScanPlan
from ruxnetmap.storage.findings import Finding
from ruxnetmap.storage.inventory import Change
from ruxnetmap.storage.runs import Run
from ruxnetmap.storage.workspace import Workspace, Workspaces
from ruxnetmap.topology.graph import Graph, build
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.preferences import Preferences
from ruxnetmap.ui.watching import Watcher
from ruxnetmap.vuln.database import VulnDB
from ruxnetmap.vuln.feeds import refresh, update


@dataclass(frozen=True, slots=True)
class Data:
    """One consistent reading of the workspace. Pages never query the database while they paint."""
    devices: list[Device] = field(default_factory=list)
    by_id: dict[str, Device] = field(default_factory=dict)
    findings: list[Finding] = field(default_factory=list)       # every state, the most severe first
    runs: list[Run] = field(default_factory=list)               # the most recent first
    changes: list[Change] = field(default_factory=list)
    suggestions: list[tuple[str, str, str, str]] = field(default_factory=list)
    graph: Graph = field(default_factory=Graph)
    vulnerabilities: tuple[str, int | None] = ("", None)        # date of the public data and its age in days
    loaded_at: str = ""

    @property
    def last_run(self) -> Run | None:
        return next((r for r in self.runs if r.finished_at and r.kind == "scan"), None) \
            or next((r for r in self.runs if r.finished_at), None)

    @property
    def latest(self) -> str:
        """The start of the last scan as a search value. Empty when there is nothing to compare it with."""
        if len([r for r in self.runs if r.finished_at]) < 2 or (last := self.last_run) is None:
            return ""
        return datetime.fromisoformat(last.started_at).astimezone().strftime("%Y-%m-%dT%H:%M:%S")

    def open_findings(self) -> list[Finding]:
        return [f for f in self.findings if f.status.open]


def read(ws: Workspace) -> Data:
    devices = ws.inventory.devices(everything=True)
    try:
        vulns = VulnDB.existing()
    except RuxError:
        vulns = None
    age: tuple[str, int | None] = ("", None)
    if vulns is not None:
        age = (vulns.date, vulns.age_days())
        vulns.close()
    return Data([d for d in devices if not d.presence.manual], {d.id: d for d in devices}, ws.findings.select(),
                ws.runs.recent(), ws.inventory.changes(limit=3000), ws.inventory.suggestions(), build(ws), age,
                utc_now())


class Session(QObject):
    workspace_changed = Signal()
    data_changed = Signal()
    selection_changed = Signal()
    search_changed = Signal()
    jobs_changed = Signal()
    tools_changed = Signal()
    scan_started = Signal()
    scan_progress = Signal(object)        # Progress
    scan_host = Signal(object)            # HostRecord
    scan_notice = Signal(object)          # Message
    scan_finished = Signal(object)        # Outcome
    message = Signal(str, object)         # info, warn or alert, then the text
    go = Signal(str, object)              # page, argument for this page
    ask_perimeter = Signal()              # open the window that declares the networks
    _from_scan = Signal(str, object)      # crosses the threads, then becomes one of the scan signals

    def __init__(self, prefs: Preferences, logger: logging.Logger, parent: QObject | None = None):
        super().__init__(parent)
        self.prefs, self.logger = prefs, logger
        self.stores = Workspaces()
        self.ws: Workspace | None = None
        self.data = Data()
        self.selected = ""
        self.query: Query = parse("")
        self.jobs: list[Job] = []
        self.nmap: NmapInfo | None = None
        self.nmap_known = False
        self.scan: Scan | None = None
        self.progress: Progress | None = None
        self.interfaces: tuple[Interface, ...] = ()
        self.net: NetBackend | None = None
        self.net_problem = ""
        self._reading: Job | None = None
        self._updating: Job | None = None
        self._again = False
        try:
            self.net = native_backend()
            self.interfaces = self.net.interfaces()
        except OSError as exc:
            self.net_problem = str(exc)
        self.watcher = Watcher(self)
        self._from_scan.connect(self._relay, Qt.ConnectionType.QueuedConnection)
        # What changes with time only (ages, expiry) is displayed again from time to time.
        self._clock = QTimer(self, interval=60_000)
        self._clock.timeout.connect(self.tools_changed)
        self._clock.start()
        self._schedule = QTimer(self, interval=3_600_000)
        self._schedule.timeout.connect(self.update_lists)
        self._schedule.start()
        QTimer.singleShot(60_000, self, self.update_lists)

    # Background work

    def start(self, title: str, work: Callable[[Job], Any], *, done: Callable[[Any], Any] | None = None,
              failed: Callable[[Message], Any] | None = None, quiet: bool = False) -> Job:
        """Run `work` outside the interface thread. A failure without handler is displayed as a message."""
        job = Job(title, work, self, quiet=quiet)
        if done is not None:
            job.done.connect(done)
        job.failed.connect(failed or self._failed)
        job.finished.connect(self._finished)
        self.jobs.append(job)
        self.jobs_changed.emit()
        return job.start()

    @Slot(object)
    def _failed(self, problem: Message) -> None:
        self.message.emit("alert", problem)

    @Slot()
    def _finished(self) -> None:
        self.jobs = [j for j in self.jobs if j.running]
        self.jobs_changed.emit()

    @property
    def busy(self) -> list[Job]:
        return [j for j in self.jobs if not j.quiet]

    # Workspace

    def open(self, ws: Workspace) -> None:
        self.watcher.stop()
        if self.ws is not None and self.ws is not ws:
            self.ws.close()
        self.ws, self.selected, self.query = ws, "", parse("")
        self.data = Data()
        self.workspace_changed.emit()
        self.selection_changed.emit()

        def restore(_job: Job) -> int:
            return len(recover(ws, self.logger))
        self.start(_("Checking the workspace"), restore, done=lambda count: self._opened(ws, count), quiet=True)

    def _opened(self, ws: Workspace, recovered: int) -> None:
        if recovered and self.ws is ws:
            self.message.emit("warn", Message.of("A scan was interrupted during the last session. What it had "
                                                 "stored was kept."))
        self.refresh()
        self.watcher.refresh()

    def demonstrate(self) -> None:
        """Open the synthetic network, or build it the first time."""
        for info in self.stores.all():
            if not info.error:
                try:
                    ws = self.stores.open(info.id)
                except (RuxError, OSError):
                    continue
                if ws.synthetic:
                    self.open(ws)
                    return
                ws.close()
        self.start(_("Demonstration"), lambda _job: create(self.stores), done=self.open)

    def discard(self) -> None:
        """Move the open workspace to the trash, then open another one."""
        if self.ws is None or self.scan is not None:
            return
        self.watcher.stop()
        old, self.ws, self.selected = self.ws, None, ""
        self.data = Data()
        old.close()
        try:
            self.stores.discard(old.id)
        except (RuxError, OSError) as exc:
            self.message.emit("alert", str(exc))
        if (other := self.stores.last()) is not None:
            self.open(other)
        else:
            self.workspace_changed.emit()
            self.selection_changed.emit()

    def close(self) -> None:
        self.watcher.stop()
        for job in self.jobs:
            job.stop()
        deadline = time.monotonic() + 4
        for job in self.jobs:
            job.wait(deadline - time.monotonic())
        if self.ws is not None:
            self.ws.close()
            self.ws = None

    def refresh(self) -> None:
        """Read the workspace again. Requests made during a reading are grouped into one more reading."""
        ws = self.ws
        if ws is None:
            return
        if self._reading is not None:
            self._again = True
            return
        self._reading = self.start(_("Reading the inventory"), lambda _job: (ws, read(ws)), done=self._read,
                                   failed=self._unread, quiet=True)

    @Slot(object)
    def _read(self, result: tuple[Workspace, Data]) -> None:
        self._reading = None
        ws, data = result
        if ws is self.ws:
            self.data = data
            if self.selected not in data.by_id:
                self.selected = ""
            self.data_changed.emit()
            self.selection_changed.emit()
        if self._again:
            self._again = False
            self.refresh()

    @Slot(object)
    def _unread(self, problem: Message) -> None:
        self._reading = None
        self.message.emit("alert", problem)

    def change(self, action: Callable[[Workspace], Any], *, evaluate: bool = False) -> bool:
        """Apply a decision of the operator at once. `evaluate` also updates the findings."""
        ws = self.ws
        if ws is None:
            return False
        try:
            action(ws)
        except RuxError as exc:
            self.message.emit("alert", exc.message)
            return False
        if evaluate:
            from ruxnetmap.audit.engine import evaluate as audit
            self.start(_("Updating the findings"), lambda _job: audit(ws), done=lambda _result: self.refresh(),
                       quiet=True)
        else:
            self.refresh()
        return True

    def update_lists(self) -> None:
        """Refresh the public lists already imported, only when the operator chose a frequency."""
        days = int(self.prefs["vulnerability_updates"])
        if not days or self._updating is not None:
            return

        def work(job: Job) -> bool:
            vulns = VulnDB.existing()
            if vulns is None:
                return False
            try:
                last = max((f.imported for f in vulns.feeds()), default="")
                if not last or datetime.now(UTC) - parse_iso(last) < timedelta(days=days):
                    return False
                results = update(vulns, refresh(vulns), mirror=bool(self.prefs["mirror"]), cancel=job.cancel,
                                 progress=job.report)
                return any(count for _source, count, _error in results)
            finally:
                vulns.close()

        def over(changed: Any) -> None:
            self._updating = None
            if changed is True:
                self.change(lambda _ws: None, evaluate=True)
        self._updating = self.start(_("Public lists"), work, done=over, failed=lambda _problem: over(False))

    # Selection and search

    def device(self, device_id: str = "") -> Device | None:
        return self.data.by_id.get(device_id or self.selected)

    def select(self, device_id: str) -> None:
        if device_id != self.selected:
            self.selected = device_id
            self.selection_changed.emit()

    def search(self, query: Query) -> None:
        if query.text != self.query.text:
            self.query = query
            self.search_changed.emit()

    def matching(self, devices: Iterable[Device] | None = None) -> list[Device]:
        return self.query.devices(self.data.devices if devices is None else devices)

    # Local tools and interface

    def detect_tools(self) -> None:
        self.start(_("Looking for Nmap"), lambda _job: detect(), done=self._tools,
                   failed=lambda _problem: self._tools(None), quiet=True)

    def _tools(self, found: NmapInfo | None) -> None:
        self.nmap, self.nmap_known = found, True
        self.tools_changed.emit()

    def read_interfaces(self) -> None:
        if self.net is not None:
            try:
                self.interfaces = self.net.interfaces()
            except OSError as exc:
                self.net_problem = str(exc)
            self.tools_changed.emit()

    @property
    def interface(self) -> Interface | None:
        """The interface chosen for this workspace, or the first active one."""
        wanted = self.ws.setting("interface") if self.ws is not None else ""
        usable = [i for i in self.interfaces if i.up and i.kind != "loopback" and i.addresses]
        return next((i for i in usable if i.name == wanted), None) or next(
            (i for i in usable if i.gateways), None) or next(iter(usable), None)

    # Scan

    def scan_with(self, plan: ScanPlan, consent: Consent, notices: tuple[Message, ...] = ()) -> None:
        ws, net = self.ws, self.net
        if ws is None or net is None or self.scan is not None:
            return
        scan = Scan(ws, consent, net, nmap=self.nmap, notices=notices, logger=self.logger,
                    on_progress=lambda p: self._from_scan.emit("progress", p),
                    on_host=lambda h: self._from_scan.emit("host", h),
                    on_notice=lambda n: self._from_scan.emit("notice", n))
        self.scan, self.progress = scan, None

        def work(job: Job) -> Outcome:
            job.cancel = scan.cancel
            return scan.run()
        job = self.start(_("Scan"), work, done=self._scanned, failed=self._unscanned)
        job.cancel = scan.cancel
        self.scan_started.emit()

    @Slot(str, object)
    def _relay(self, kind: str, value: Any) -> None:
        if kind == "progress":
            self.progress = value
            self.scan_progress.emit(value)
        elif kind == "host":
            self.scan_host.emit(value)
        else:
            self.scan_notice.emit(value)

    @Slot(object)
    def _scanned(self, outcome: Outcome) -> None:
        self.scan = self.progress = None
        self.scan_finished.emit(outcome)
        self.refresh()

    @Slot(object)
    def _unscanned(self, problem: Message) -> None:
        self.scan = self.progress = None
        self.message.emit("alert", problem)
        self.scan_finished.emit(None)
        self.refresh()

    def stop_scan(self) -> None:
        if self.scan is not None:
            self.scan.cancel.set()

    def digest(self, run_id: int) -> Digest | None:
        return digest(self.ws, run_id) if self.ws is not None else None


def local_time(stamp: str | None, *, seconds: bool = False) -> str:
    """A stored date, shown in the time zone of this computer."""
    if not stamp:
        return ""
    moment = datetime.fromisoformat(stamp.replace("Z", "+00:00")).astimezone()
    return moment.strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")
