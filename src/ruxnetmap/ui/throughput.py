"""Throughput screen: a plan to read and to accept, then the measurement second by second."""
from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from PySide6.QtWidgets import QCheckBox, QComboBox, QDoubleSpinBox, QLineEdit, QSpinBox, QWidget

from ruxnetmap.core.errors import ConsentError, RuxError
from ruxnetmap.core.i18n import N_, Message, _
from ruxnetmap.diagnostics import throughput
from ruxnetmap.diagnostics.assistant import Case
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import Diagnosis, Step, Verdict
from ruxnetmap.diagnostics.throughput import Direction, Plan
from ruxnetmap.ui.charts import Lines, Series
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.session import Session
from ruxnetmap.ui.steps import StepView
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
    Code,
    KeyValues,
    Label,
    Notice,
    clear,
    column,
    heading,
    line,
    measured,
    row,
    scroll,
)

MODES = (("client", N_("Towards a device")), ("server", N_("From another computer")))
WAYS = (("send", N_("From this computer"), (Direction.SEND,)),
        ("receive", N_("To this computer"), (Direction.RECEIVE,)),
        ("both", N_("Both, one after the other"), (Direction.SEND, Direction.RECEIVE)))


def curve(step: Step) -> Lines | None:
    """The throughput of each second, for the steps that measured one."""
    each = step.data.get("each")
    if not isinstance(each, list) or len(each) < 2:
        return None
    start = datetime.now(UTC).replace(microsecond=0) - timedelta(seconds=len(each))
    found = Lines(_("Throughput"), unit=_("Mbit/s"), height=170)
    found.show_series([Series(_("Throughput"), tuple(
        (start + timedelta(seconds=n), float(value)) for n, value in enumerate(each)))])
    return found


class ThroughputView(QWidget):
    def __init__(self, session: Session, bench: Callable[[Job, bool], Bench]):
        super().__init__()
        self.session, self._bench = session, bench
        self.plan: Plan | None = None
        self._job: Job | None = None
        self._public = False
        self.mode = Choices([(key, _(title)) for key, title in MODES], "client")
        self.mode.changed.connect(lambda _key: self._shape())
        self.target = QLineEdit()
        self.target.setPlaceholderText(_("Name or address of a device of the perimeter"))
        self.target.returnPressed.connect(self._prepare)
        self.protocol = QComboBox()
        self.protocol.addItem("TCP", False)
        self.protocol.addItem("UDP", True)
        self.protocol.currentIndexChanged.connect(lambda _number: self._shape())
        self.way = QComboBox()
        for key, title, _ways in WAYS:
            self.way.addItem(_(title), key)
        self.seconds, self.streams, self.port, self.wait = QSpinBox(), QSpinBox(), QSpinBox(), QSpinBox()
        for box, low, high, value in ((self.seconds, 1, throughput.MAX_SECONDS, 10),
                                      (self.streams, 1, throughput.MAX_STREAMS, 1),
                                      (self.port, 1, 65535, throughput.PORT), (self.wait, 1, 60, 5)):
            box.setRange(low, high)
            box.setValue(value)
        self.seconds.setSuffix(" s")
        self.wait.setSuffix(" min")
        self.rate = QDoubleSpinBox()
        self.rate.setRange(0, throughput.MAX_MBPS)
        self.rate.setDecimals(1)
        self.rate.setSuffix(" " + _("Mbit/s"))
        self.rate.setGroupSeparatorShown(True)
        self.form = KeyValues(width=150)
        self.ready = Button(_("Prepare the test"), self._prepare, icon="check", kind="primary")
        self.notes, self.offer, self.steps = column(gap=0), column(gap=8), column(gap=0)
        self.live = Lines(_("Throughput"), unit=_("Mbit/s"), height=200)
        self.stop = Button(_("Stop"), self._stop, icon="stop", kind="danger")
        self.stop.hide()
        self.live.hide()
        content = QWidget()
        content.setLayout(column(
            column(Label(_("iPerf3 fills the links between two computers and measures what passes. It must be "
                           "installed on both, and nothing starts before you accept the plan."), tone="muted",
                         wrap=True), 4, self.mode, 6, self.form, 4, row(self.ready, self.stop, None, gap=8),
                   margins=(20, 14, 20, 12), gap=4),
            line(), self.notes, column(self.offer, margins=(20, 0, 20, 0)),
            column(self.live, margins=(16, 8, 16, 0)), self.steps, None, gap=0))
        self.setLayout(column(scroll(measured(content, 900)), gap=0))
        self._shape()

    def _shape(self) -> None:
        """Only the fields of this kind of test. A change makes the prepared plan obsolete."""
        client, udp = self.mode.current == "client", bool(self.protocol.currentData())
        self.rate.setSpecialValueText(_("10 Mbit/s") if udp else _("Not limited"))
        for box in (self.target, self.protocol, self.way, self.seconds, self.streams, self.rate, self.port,
                    self.wait):
            box.setParent(None)
        fields: list[tuple[str, QWidget]] = [
            (_("Device"), self.target), (_("Protocol"), self.protocol), (_("Direction"), self.way),
            (_("Duration"), self.seconds), (_("Streams"), self.streams),
            (_("Bitrate"), self.rate), (_("Port"), self.port)] if client else [
            (_("Wait for"), self.wait), (_("Port"), self.port)]
        self.form.show_pairs(fields)
        for _title, widget in fields:
            widget.show()
        self._forget()

    def _forget(self) -> None:
        self.plan, self._public = None, False
        clear(self.offer)
        clear(self.notes)

    # Plan

    def aim(self, target: str) -> None:
        self.mode.choose("client")
        self.target.setText(target)
        self.target.setFocus()

    def _prepare(self) -> None:
        if self._job is not None:
            return
        public, self._public = self._public, False
        clear(self.offer)
        clear(self.notes)
        clear(self.steps)
        self.live.hide()
        ws, client, text = self.session.ws, self.mode.current == "client", self.target.text().strip()
        port, wait = self.port.value(), self.wait.value() * 60
        ways = next(found for key, _title, found in WAYS if key == self.way.currentData())
        udp, seconds, streams, mbps = (bool(self.protocol.currentData()), self.seconds.value(),
                                       self.streams.value(), self.rate.value())
        self.session.read_interfaces()

        def work(job: Job) -> Plan | Message:
            bench, tool = self._bench(job, False), throughput.detect()
            if not client:
                return throughput.prepare_server(bench, tool, port=port, wait=wait)
            if not text:
                raise RuxError("Enter the name or the address of the device.")
            case = Case(bench, ws, text)
            list(case.locate())
            if case.ip is None:
                raise RuxError("No address was found for {name}.", name=text)
            try:
                return throughput.prepare(bench, tool, case.ip, port=port, udp=udp, directions=ways,
                                          seconds=seconds, streams=streams, mbps=mbps, public=public)
            except ConsentError as exc:
                return exc.message
        self._follow(self.session.start(_("Preparing the test"), work, done=self._offer, failed=self._refused))

    def _refused(self, problem: Message) -> None:
        self.notes.addWidget(Notice(problem, "warn"))

    def _confirmed(self) -> None:
        self._public = True
        self._prepare()

    def _offer(self, plan: Plan | Message) -> None:
        if isinstance(plan, Message):       # a public address of the perimeter
            self.notes.addWidget(Notice(plan, "warn", (_("I confirm, prepare the test"), self._confirmed)))
            return
        self.plan = plan
        for notice in plan.notices:
            self.notes.addWidget(Notice(notice, "warn"))
        agreed = QCheckBox(_("This device is mine, or its owner accepts this test") if plan.directions
                           else _("The network of this computer is mine, or its owner accepts this test"))
        begin = Button(_("Start the test") if plan.directions else _("Open the server"), self._begin, icon="play",
                       kind="primary")
        begin.setEnabled(False)
        agreed.toggled.connect(begin.setEnabled)
        for item in (4, heading(plan.summary, 0.5),
                     Label(_("Start this on the device first:") if plan.directions
                           else _("Then start this on the other computer:"), tone="muted"),
                     Code(plan.counterpart, lines=1),
                     Label(_("What this computer runs:"), tone="muted"),
                     Code("\n".join(" ".join(c) for c in plan.commands), lines=len(plan.commands)), agreed,
                     row(begin, None), 8):
            if isinstance(item, int):
                self.offer.addSpacing(item)
            elif isinstance(item, QWidget):
                self.offer.addWidget(item)
            else:
                self.offer.addLayout(item)

    # Measurement

    def _begin(self) -> None:
        plan, ws = self.plan, self.session.ws
        if plan is None or self._job is not None:
            return
        self._forget()
        clear(self.steps)
        times: list[tuple[datetime, float | None]] = []
        self.live.show_series([])

        def work(job: Job) -> Diagnosis:
            bench = self._bench(job, False)
            if plan.directions:
                return throughput.measure(bench, plan, ws, accepted=True, on_step=job.give, on_second=job.give)
            found = throughput.serve(bench, plan, ws, accepted=True, on_second=job.give)
            for step in found.steps:
                job.give(step)
            return found

        def received(item: Any) -> None:
            if isinstance(item, Step):
                self.live.hide()
                times.clear()
                self._show(item)
            else:
                times.append((datetime.now(UTC), float(item)))
                self.live.show()
                self.live.show_series([Series(_("Throughput"), tuple(times))])
        job = self.session.start(_("Throughput test"), work, done=self._concluded, failed=self._refused)
        job.step.connect(received)
        self._follow(job)

    def _show(self, step: Step) -> None:
        self.steps.addWidget(StepView(step))
        if (chart := curve(step)) is not None:
            holder = QWidget()
            holder.setLayout(column(chart, margins=(40, 6, 16, 10)))
            self.steps.addWidget(holder)

    def _concluded(self, found: Diagnosis) -> None:
        self.live.hide()
        if found.conclusion is not None:
            kind = {Verdict.FAILED: "alert", Verdict.NOTICE: "warn", Verdict.UNKNOWN: "info"}.get(
                found.verdict, "ok"
            )
            self.notes.addWidget(Notice(found.conclusion, kind))

    def _follow(self, job: Job) -> None:
        self._job = job
        self.ready.hide()
        self.stop.show()
        job.finished.connect(self._over)

    def _over(self) -> None:
        self._job = None
        self.stop.hide()
        self.ready.show()

    def _stop(self) -> None:
        if self._job is not None:
            self._job.stop()
