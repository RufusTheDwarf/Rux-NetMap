"""Prepare a scan, read exactly what it will do, start it, then watch the devices appear."""
from __future__ import annotations

import time
from dataclasses import replace
from typing import Any

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import (
    QButtonGroup,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QLineEdit,
    QPlainTextEdit,
    QProgressBar,
    QRadioButton,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QWidget,
)

from ruxnetmap.core import words
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.inventory import sort_ip
from ruxnetmap.core.model import HostRecord, PortState
from ruxnetmap.engine.prepare import Prepared, options_of, prepare, read_targets
from ruxnetmap.engine.profiles import PROFILES, Custom
from ruxnetmap.engine.scan import Outcome, Progress
from ruxnetmap.intel.oui import maker
from ruxnetmap.scanners.scripts import REVIEWED
from ruxnetmap.scope.plan import Consent
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.theme import font
from ruxnetmap.ui.widgets import (
    Button,
    Code,
    Empty,
    KeyValues,
    Label,
    Notice,
    Pane,
    clear,
    column,
    heading,
    line,
    row,
    scroll,
    tip,
)

NICE = {"timeout_ms": (100, 5000, " ms"), "rate": (1, 2000, ""), "workers": (1, 128, "")}


def _made_by(record: HostRecord) -> str:
    found = maker(record.mac)
    return (found.name or found.organisation) if found else ""


def _ports(record: HostRecord) -> str:
    opened = sorted((s for s in record.services if s.state is PortState.OPEN), key=lambda s: (s.proto, s.port))
    return ", ".join(f"{s.port} {s.name}".strip() for s in opened[:14]) + ("…" if len(opened) > 14 else "")


HOSTS = [
    Column(
        "ip", N_("Address"), lambda r: str(r.ip or ""), "text", 130, lambda r: sort_ip(str(r.ip)) if r.ip else None
    ),
    Column("name", N_("Name"), lambda r: r.first("hostname") or "", "text", 190),
    Column("mac", N_("Hardware address"), lambda r: r.mac or "", "text", 144),
    Column("vendor", N_("Network card"), _made_by, "text", 150, muted=True),
    Column(
        "latency",
        N_("Latency"),
        lambda r: words.milliseconds(r.latency_ms) if r.latency_ms is not None else "",
        "number",
        80,
        lambda r: r.latency_ms,
    ),
    Column("ports", N_("Open ports"), _ports, "text", 420),
]


class Discovery(Page):
    id, title, icon = "discovery", N_("Discovery"), "discovery"
    with_panel = False

    def __init__(self, session: Session):
        super().__init__(session)
        self.prepared: Prepared | None = None
        self._job: Job | None = None
        self._records: dict[str, HostRecord] = {}
        self._started = 0.0
        self.stack = QStackedWidget()
        self.stack.addWidget(self._form())
        self.stack.addWidget(self._live())
        self.empty = Empty(_("Declare your network first"), _(
            "Rux-NetMap only contacts the networks you declare in the workspace."),
            Button(_("Declare a network"), session.ask_perimeter.emit, icon="add",
                   kind="primary"), icon="network")
        self.setLayout(column(self.stack, self.empty, gap=0))
        self._delay = QTimer(self, singleShot=True, interval=280)
        self._delay.timeout.connect(self._prepare)
        self._clock = QTimer(self, interval=1000)
        self._clock.timeout.connect(self._tick)
        session.tools_changed.connect(self._tools)
        session.scan_started.connect(self._scan_started)
        session.scan_progress.connect(self._progressed)
        session.scan_host.connect(self._host)
        session.scan_notice.connect(self._noticed)
        session.scan_finished.connect(self._scan_finished)

    # What to scan, and how

    def _form(self) -> QWidget:
        self.targets = QPlainTextEdit()
        self.targets.setPlaceholderText(_("The whole perimeter. Or: 192.168.1.0/24, 192.168.1.10-40, nas.lan"))
        self.targets.setFixedHeight(58)
        self.targets.setTabChangesFocus(True)
        self.targets.textChanged.connect(self._changed)
        self.exclude = QLineEdit()
        self.exclude.setPlaceholderText(_("Addresses to leave out of this scan"))
        self.exclude.textChanged.connect(self._changed)
        self.interface = QComboBox()
        self.interface.activated.connect(self._choose_interface)
        self.profiles = QButtonGroup(self)
        choices = column(gap=1)
        self._names = list(PROFILES)
        for number, profile in enumerate(PROFILES.values()):
            button = QRadioButton(_(profile.name))
            button.setFont(font(0.5))
            self.profiles.addButton(button, number)
            purpose = Label(_(profile.purpose), tone="muted", size=-1, wrap=True)
            choices.addLayout(column(button, row(21, purpose, gap=0), margins=(0, 4, 0, 4), gap=1))
        self.profiles.idToggled.connect(lambda _n, on: self._changed() if on else None)
        self.custom = QWidget()
        self.tcp = QLineEdit("top:1000")
        self.udp = QLineEdit()
        self.udp.setPlaceholderText(_("None. For example 53,67,123,161"))
        self.versions = QCheckBox(_("Identify the versions of the services"))
        self.versions.setChecked(True)
        self.system = QCheckBox(_("Compare the behaviour of the system"))
        self.scripts = QLineEdit()
        self.scripts.setPlaceholderText(_("Reviewed scripts, separated by commas"))
        self.scripts.setToolTip(tip("\n".join(sorted(REVIEWED))))
        for box in (self.tcp, self.udp, self.scripts):
            box.textChanged.connect(self._changed)
        for check in (self.versions, self.system):
            check.toggled.connect(self._changed)
        self.custom.setLayout(column(
            KeyValues([(_("TCP ports"), self.tcp), (_("UDP ports"), self.udp), (_("Scripts"), self.scripts)]),
            self.versions, self.system, margins=(21, 2, 0, 6)))
        self.custom.hide()
        self.limits: dict[str, QSpinBox] = {}
        for name, text in (("rate", _("Packets per second")), ("workers", _("Simultaneous tasks")),
                           ("timeout_ms", _("Wait for an answer"))):
            low, high, suffix = NICE[name]
            spin = QSpinBox()
            spin.setRange(low, high)
            spin.setSuffix(suffix)
            spin.setAccessibleName(text)
            spin.valueChanged.connect(self._changed)
            self.limits[name] = spin
        self.routes = QCheckBox(_("Observe the routes to distant networks"))
        self.routes.setChecked(True)
        self.names = QCheckBox(_("Ask for names: DNS, mDNS, SSDP, NetBIOS"))
        self.names.setChecked(True)
        self.elevated = QCheckBox(_("Run Nmap with administrator rights"))
        self.elevated.hide()
        for check in (self.routes, self.names, self.elevated):
            check.toggled.connect(self._changed)
        listed = Button(_("From a file…"), self._from_file, kind="link",
                        tooltip=_("A text file, one target per line"))
        form = QWidget()
        form.setLayout(column(
            row(heading(_("What to scan"), 0.5), None, listed, gap=8),
            self.targets, self.exclude, 12,
            heading(_("How"), 0.5), choices, self.custom, 12,
            heading(_("Limits"), 0.5), 2,
            KeyValues([(_("Interface"), self.interface), (_("Packets per second"), self.limits["rate"]),
                       (_("Simultaneous tasks"), self.limits["workers"]),
                       (_("Wait for an answer"), self.limits["timeout_ms"])], width=140),
            self.names, self.routes, self.elevated, None, margins=(16, 14, 16, 16), gap=6))
        left = Pane(column(scroll(form)))
        left.setMinimumWidth(330)
        self.summary = column(gap=0)
        about = QWidget()
        about.setLayout(self.summary)
        self.accept_disruptive = QCheckBox(_("I accept the methods that can disturb fragile equipment"))
        self.accept_disruptive.toggled.connect(self._allowed)
        self.start_button = Button(_("Start this scan"), self._start, icon="play", kind="primary")
        self.start_button.setEnabled(False)
        foot = Pane(row(self.accept_disruptive, None, self.start_button, margins=(20, 10, 16, 10), gap=12))
        right = Pane(column(scroll(about), line(), foot, gap=0))
        found = QSplitter(Qt.Orientation.Horizontal)
        found.setHandleWidth(1)
        found.setChildrenCollapsible(False)
        found.addWidget(left)
        found.addWidget(right)
        found.setSizes([400, 700])
        found.setStretchFactor(1, 1)
        return found

    def _from_file(self) -> None:
        kinds = f"{_('Lists')} (*.txt *.csv *.list);;{_('All files')} (*)"
        name, _kind = QFileDialog.getOpenFileName(self, _("Targets"), "", kinds)
        if name:
            self.load_targets(name)

    def load_targets(self, name: str) -> None:
        try:
            self.targets.setPlainText(read_targets(name).strip())
        except RuxError as exc:
            self.session.message.emit("warn", exc.message)

    def refresh(self) -> None:
        ws = self.session.ws
        ready = ws is not None and any(not e.excluded for e in ws.scope().entries)
        self.stack.setVisible(ready)
        self.empty.setVisible(not ready)
        if ws is None or not ready:
            return
        base = options_of(ws)
        for name, spin in self.limits.items():
            if not spin.hasFocus():
                spin.setValue(getattr(base, name))
        if self.profiles.checkedId() < 0:
            wanted = ws.setting("profile") if self.session.data.runs else "quick"
            button = self.profiles.button(self._names.index(wanted) if wanted in self._names else 1)
            button.setChecked(True)
        self._tools()

    def _tools(self) -> None:
        links = [i for i in self.session.interfaces if i.up and i.addresses]
        chosen = self.session.interface
        self.interface.blockSignals(True)
        self.interface.clear()
        for link in links:
            addresses = ", ".join(str(a) for a in link.addresses if not a.ip.is_link_local)
            self.interface.addItem(f"{link.title}  {addresses}", link.name)
        if chosen is not None:
            self.interface.setCurrentIndex(self.interface.findData(chosen.name))
        self.interface.blockSignals(False)
        nmap = self.session.nmap
        self.elevated.setVisible(nmap is not None and not nmap.raw and nmap.elevate is not None)
        self._changed()

    def _choose_interface(self) -> None:
        if self.session.ws is not None:
            self.session.ws.set_setting("interface", self.interface.currentData() or "")
            self.session.tools_changed.emit()

    def receive(self, argument: Any) -> None:
        if self.session.scan is None:
            self.stack.setCurrentIndex(0)
            self.targets.setPlainText(str(argument))
            self.targets.setFocus()

    @property
    def profile(self) -> str:
        return self._names[max(0, self.profiles.checkedId())]

    def _changed(self, *_args: Any) -> None:
        self.custom.setVisible(self.profile == "lab")
        self.start_button.setEnabled(False)
        self._delay.start()

    # The plan

    def _prepare(self) -> None:
        """Names are resolved outside the interface thread. Only the most recent request counts."""
        ws, session = self.session.ws, self.session
        if ws is None or session.scan is not None or not session.nmap_known or not self.stack.isVisibleTo(self):
            return
        options = replace(options_of(ws), rate=self.limits["rate"].value(), workers=self.limits["workers"].value(),
                          timeout_ms=self.limits["timeout_ms"].value(),
                          traceroute=self.routes.isChecked())
        if not self.names.isChecked():
            options = replace(options, dns=False, mdns=False, ssdp=False, netbios=False)
        custom = (
            Custom(
                self.tcp.text().strip(),
                self.udp.text().strip(),
                self.versions.isChecked(),
                self.system.isChecked(),
                tuple(s.strip() for s in self.scripts.text().split(",") if s.strip()),
                self.routes.isChecked(),
            )
            if self.profile == "lab"
            else None
        )
        text, exclude, profile = self.targets.toPlainText(), self.exclude.text(), self.profile
        elevated, link, nmap = self.elevated.isChecked() and self.elevated.isVisibleTo(self), session.interface, \
            session.nmap

        def work(_job: Job) -> Prepared:
            return prepare(
                ws,
                text,
                profile,
                exclude=exclude,
                base=options,
                custom=custom,
                interface=link,
                nmap=nmap,
                elevated=elevated,
            )
        if self._job is not None:
            self._job.stop()
        job = self._job = session.start(_("Preparation of the plan"), work,
                                        done=lambda found: self._show(job, found, None),
                                        failed=lambda problem: self._show(job, None, problem), quiet=True)

    def _show(self, job: Job, found: Prepared | None, problem: Message | None) -> None:
        if job is not self._job:
            return
        self._job, self.prepared = None, found
        clear(self.summary)
        self.summary.setContentsMargins(20, 16, 20, 16)
        add = self.summary.addWidget
        if found is None:
            add(heading(_("This plan cannot be executed"), 2))
            self.summary.addSpacing(8)
            add(Notice(problem or "", "warn", (_("Change the perimeter"), self.session.ask_perimeter.emit)))
            self.summary.addStretch(1)
            self._allowed()
            return
        plan, profile = found.plan, found.recipe.profile
        add(heading(plural(plan.count, "{count} address to scan", "{count} addresses to scan"), 5))
        add(Label(_(profile.name) + ". " + _(profile.purpose), wrap=True))
        self.summary.addSpacing(10)
        for notice in found.notices:
            add(Notice(notice, "info"))
            self.summary.addSpacing(4)
        for reason in plan.disruptive:
            add(Notice(reason, "warn"))
            self.summary.addSpacing(4)
        link = plan.interface
        pairs: list[tuple[str, Any]] = [
            (_("Targets"), str(plan.targets)), (_("Interface"), link.title if link else _("Chosen by the system")),
            (_("Discovery"), _("about {time} at most", time=_duration(found.seconds)) if found.seconds
             else _("no packet is sent"))]
        if found.duplicates:
            pairs.append((_("Repeated targets"), _("{count} ignored", count=found.duplicates)))
        pairs += [(_("Tools"), _(profile.tools)), (_("Rights"), _(profile.permissions)),
                  (_("Traffic"), _(profile.traffic)), (_("Limits"), _(profile.limits)),
                  (_("Risks"), _(profile.risks))]
        self.summary.addSpacing(6)
        add(KeyValues(pairs, width=110))
        if found.commands:
            self.summary.addSpacing(14)
            add(heading(_("What Nmap will execute"), 0.5))
            self.summary.addSpacing(4)
            for argv in found.commands:
                add(Code(" ".join(argv)))
                self.summary.addSpacing(6)
            add(
                Label(
                    _("The addresses are given by the standard input. Nothing goes through a shell."),
                    tone="muted",
                    size=-1,
                    wrap=True,
                )
            )
        self.summary.addStretch(1)
        self.accept_disruptive.setChecked(False)
        self._allowed()

    def _allowed(self, *_args: Any) -> None:
        found = self.prepared
        self.accept_disruptive.setVisible(found is not None and bool(found.plan.disruptive))
        self.start_button.setEnabled(found is not None and self.session.scan is None and (
            not found.plan.disruptive or self.accept_disruptive.isChecked()))
        if found is not None:
            self.start_button.setText(
                " " + plural(found.plan.count, "Scan {count} address", "Scan {count} addresses")
            )

    def _start(self) -> None:
        found, ws = self.prepared, self.session.ws
        if found is None or ws is None:
            return
        self.prepared = None         # One confirmation, one scan.
        self.start_button.setEnabled(False)
        ws.set_setting("profile", found.plan.profile)
        self.session.scan_with(found.plan, Consent(found.plan, accepted=True,
                                                   disruptive_accepted=self.accept_disruptive.isChecked()),
                               found.notices)

    # The scan

    def _live(self) -> QWidget:
        self.phase = heading("", 2.5)
        self.detail = Label("", tone="muted")
        self.bar = QProgressBar()
        self.bar.setRange(0, 1000)
        self.bar.setTextVisible(False)
        self.numbers = Label("", tone="muted")
        self.stop = Button(_("Stop"), self.session.stop_scan, icon="stop", kind="danger")
        self.again = Button(_("Prepare another scan"), self._back, icon="play")
        self.see_devices = Button(
            _("See the devices"), lambda: self.session.go.emit("devices", None), kind="primary"
        )
        self.see_changes = Button(_("See the changes"), lambda: self.session.go.emit("history", None))
        head = Pane(
            column(
                row(
                    column(self.phase, self.detail, gap=2),
                    None,
                    self.stop,
                    self.see_devices,
                    self.see_changes,
                    self.again,
                    gap=8,
                ),
                6,
                self.bar,
                2,
                self.numbers,
                margins=(16, 14, 16, 12),
                gap=2,
            )
        )
        self.hosts = Table("discovery", HOSTS, lambda r: r.key, self.session.prefs, sort="ip",
                           empty=N_("The devices appear here as soon as they answer."))
        self.log = column(gap=4)
        self.log.setContentsMargins(16, 8, 16, 8)
        self.log_area = Pane(self.log)
        self._flush = QTimer(self, singleShot=True, interval=250)
        self._flush.timeout.connect(lambda: self.hosts.set_rows(self._records.values()))
        found = QWidget()
        found.setLayout(column(head, line(), self.log_area, self.hosts, gap=0))
        return found

    def _back(self) -> None:
        self.stack.setCurrentIndex(0)
        self._changed()

    def _scan_started(self) -> None:
        self._records.clear()
        self.hosts.set_rows([])
        clear(self.log)
        self.log_area.hide()
        self._started = time.monotonic()
        self.phase.setText(_("Starting"))
        self.detail.setText("")
        self.bar.setValue(0)
        for button in (self.again, self.see_devices, self.see_changes):
            button.hide()
        self.stop.show()
        self.stack.setCurrentIndex(1)
        self._clock.start()
        self._tick()

    def _progressed(self, progress: Progress) -> None:
        self.phase.setText(str(progress.phase))
        done = f"{progress.done} / {progress.total}" if progress.total else ""
        self.detail.setText("  ".join(p for p in (done, progress.detail) if p))
        self.bar.setValue(round(progress.fraction * 1000))

    def _host(self, record: HostRecord) -> None:
        if record.state != "down":
            self._records[record.key] = record
            if not self._flush.isActive():
                self._flush.start()

    def _noticed(self, notice: Message) -> None:
        self.log.addWidget(Notice(notice, "info"))
        self.log_area.show()

    def _tick(self) -> None:
        self.numbers.setText(plural(len(self._records), "{count} address answered", "{count} addresses answered")
                             + ", " + _duration(time.monotonic() - self._started))

    def _scan_finished(self, outcome: Outcome | None) -> None:
        self._clock.stop()
        self._tick()
        self._flush.stop()
        self.hosts.set_rows(self._records.values())
        self.stop.hide()
        self.again.show()
        if outcome is None:
            self.phase.setText(_("The scan could not be carried out"))
            return
        complete = outcome.status == "completed"
        self.phase.setText(_("Scan finished") if complete else _("Scan interrupted, results kept"))
        self.bar.setValue(1000 if complete else self.bar.value())
        parts = [plural(outcome.hosts, "{count} address answered", "{count} addresses answered")]
        if outcome.summary is not None:
            s = outcome.summary
            parts += [plural(len(s.new), "{count} new device", "{count} new devices"),
                      plural(len(s.missing), "{count} missing", "{count} missing"),
                      plural(s.changes, "{count} change", "{count} changes")]
        if new := outcome.findings.get("new"):
            parts.append(plural(int(new), "{count} new finding", "{count} new findings"))
        self.detail.setText(", ".join(parts))
        self.see_devices.show()
        self.see_changes.show()


def _duration(seconds: float) -> str:
    seconds = round(seconds)
    if seconds < 60:
        return _("{seconds} s", seconds=max(1, seconds))
    if seconds < 3600:
        return _("{minutes} min {seconds} s", minutes=seconds // 60, seconds=seconds % 60)
    return _("{hours} h {minutes} min", hours=seconds // 3600, minutes=seconds % 3600 // 60)
