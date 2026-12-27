"""From a symptom to its cause: guided checks, single measurements and the results kept in the workspace."""
from __future__ import annotations

from typing import Any

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QWidget,
)

from ruxnetmap.capture.live import Heard, listen_neighbours
from ruxnetmap.capture.observe import keep_neighbours
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message, _
from ruxnetmap.core.text import parse_iso, utc_now
from ruxnetmap.diagnostics import network, target
from ruxnetmap.diagnostics.assistant import SCENARIOS, Case, run
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import Diagnosis, Step, Verdict, say
from ruxnetmap.storage.workspace import Workspace
from ruxnetmap.ui.charts import Lines, Series
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.monitoring import MonitoringView
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.steps import StepView
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.throughput import ThroughputView, curve
from ruxnetmap.ui.widgets import (
    Button,
    Label,
    Notice,
    Pane,
    clear,
    column,
    heading,
    line,
    row,
    scroll,
)

MEASURES = (("ping", N_("Latency"), True), ("trace", N_("Path"), True), ("port", N_("TCP port"), True),
            ("names", N_("Name resolution"), True), ("certificate", N_("Certificate"), True),
            ("mtu", N_("Packet size"), True), ("neighbour", N_("Owner of an address"), True),
            ("dhcp", N_("DHCP servers"), False), ("switch", N_("Port of the switch"), False),
            ("errors", N_("Errors of the network card"), False))


class Diagnostics(Page):
    id, title, icon = "diagnostics", N_("Diagnostics"), "diagnostics"
    with_panel = False

    def __init__(self, session: Session):
        super().__init__(session)
        self._job: Job | None = None
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._assistant(), _("Assistant"))
        self.tabs.addTab(self._tools(), _("Single measurements"))
        self.tabs.addTab(self._kept(), _("Kept results"))
        self.monitoring = MonitoringView(session)
        self.tabs.addTab(self.monitoring, _("Monitoring"))
        self.throughput = ThroughputView(session, self._bench)
        self.tabs.addTab(self.throughput, _("Throughput"))
        session.watcher.changed.connect(self._watched)
        self.setLayout(column(Pane(column(self.tabs)), gap=0))

    def _watched(self) -> None:
        unseen = self.session.watcher.data.unseen
        self.tabs.setTabText(3, f"{_('Monitoring')} {unseen}" if unseen else _("Monitoring"))

    # Assistant

    def _assistant(self) -> QWidget:
        self.symptoms = QListWidget()
        self.symptoms.setProperty("menu", True)
        for scenario in SCENARIOS.values():
            item = QListWidgetItem(_(scenario.title))
            item.setData(Qt.ItemDataRole.UserRole, scenario.id)
            self.symptoms.addItem(item)
        self.symptoms.currentRowChanged.connect(self._symptom)
        self.symptoms.itemActivated.connect(lambda _item: self._diagnose())
        left = Pane(column(column(heading(_("What is happening?"), 0.5), margins=(16, 14, 16, 8)), self.symptoms,
                           gap=0))
        left.setMinimumWidth(290)
        self.about = heading("", 2.5)
        self.explains = Label("", wrap=True)
        self.traffic = Label("", tone="muted", wrap=True)
        self.target = QLineEdit()
        self.target.returnPressed.connect(self._diagnose)
        self.outside = QCheckBox(_("Allow this destination outside the perimeter"))
        self.start = Button(_("Start the checks"), self._diagnose, icon="play", kind="primary")
        self.stop = Button(_("Stop"), self._stop, icon="stop", kind="danger")
        self.stop.hide()
        head = Pane(column(self.about, self.explains, self.traffic, 6,
                           row(self.target, self.start, self.stop, gap=8), self.outside,
                           margins=(20, 14, 20, 12), gap=4))
        self.steps = column(gap=0)
        self.steps.addStretch(1)
        area = QWidget()
        area.setLayout(self.steps)
        self.view = scroll(area)
        right = Pane(column(head, line(), self.view, gap=0))
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setHandleWidth(1)
        split.setChildrenCollapsible(False)
        split.addWidget(left)
        split.addWidget(right)
        split.setSizes([320, 800])
        split.setStretchFactor(1, 1)
        self.symptoms.setCurrentRow(0)
        return split

    @property
    def scenario(self) -> Any:
        return list(SCENARIOS.values())[max(0, self.symptoms.currentRow())]

    def _symptom(self, _number: int) -> None:
        scenario = self.scenario
        self.about.setText(_(scenario.title))
        self.explains.setText(_(scenario.explains))
        self.traffic.setText(_("Sends: {traffic}", traffic=_(scenario.traffic)))
        self.target.setVisible(bool(scenario.asks))
        self.outside.setVisible(bool(scenario.asks))
        examples = {"device": _("Name or address of the device"), "service": _("Address and port, or web address")}
        self.target.setPlaceholderText(examples.get(scenario.asks, "") + (
            f" ({_('optional')})" if scenario.optional else ""))

    def _bench(self, job: Job, outside: bool) -> Bench:
        net = self.session.net
        if net is None:
            raise RuxError("The network functions are not available on this system: {error}",
                           error=self.session.net_problem)
        ws = self.session.ws
        bench = Bench(net, self.session.interface, ws.scope() if ws is not None else None, cancel=job.cancel,
                      logger=self.session.logger, outside=outside)
        network.learn_names(bench, ws)
        return bench

    def _diagnose(self) -> None:
        if self._job is not None:
            return
        scenario, text, outside, ws = self.scenario, self.target.text(), self.outside.isChecked(), self.session.ws
        self.session.read_interfaces()
        self._empty()

        def work(job: Job) -> Diagnosis:
            return run(scenario.id, self._bench(job, outside), ws, text if scenario.asks else "", job.give)
        self._follow(self.session.start(_(scenario.title), work, done=self._concluded, failed=self._refused))

    def _follow(self, job: Job) -> None:
        self._job = job
        self.start.hide()
        self.stop.show()
        job.step.connect(self._step)
        job.finished.connect(self._over)

    def _stop(self) -> None:
        if self._job is not None:
            self._job.stop()

    def _over(self) -> None:
        self._job = None
        self.stop.hide()
        self.start.show()

    def _empty(self) -> None:
        clear(self.steps)
        self.steps.addStretch(1)

    def _step(self, step: Step) -> None:
        self.steps.insertWidget(self.steps.count() - 1, StepView(step))
        bar = self.view.verticalScrollBar()
        bar.rangeChanged.connect(lambda _low, high: bar.setValue(high), Qt.ConnectionType.SingleShotConnection)

    def _refused(self, problem: Message) -> None:
        self.steps.insertWidget(0, Notice(problem, "warn"))

    def _concluded(self, found: Diagnosis) -> None:
        self._conclusion(found)
        self._results()
        self.view.verticalScrollBar().setValue(0)

    def _conclusion(self, found: Diagnosis) -> None:
        if found.conclusion is not None:
            kind = {Verdict.FAILED: "alert", Verdict.NOTICE: "warn", Verdict.UNKNOWN: "info"}.get(
                found.verdict, "ok"
            )
            self.steps.insertWidget(0, Notice(found.conclusion, kind))

    # Single measurements

    def _tools(self) -> QWidget:
        self.measure = QComboBox()
        for key, title, _asks in MEASURES:
            self.measure.addItem(_(title), key)
        self.measure.currentIndexChanged.connect(self._measure_changed)
        self.host = QLineEdit()
        self.host.setPlaceholderText(_("Name or address, with :port for a service"))
        self.host.returnPressed.connect(self._measure)
        self.count = QSpinBox()
        self.count.setRange(1, 1000)
        self.count.setValue(20)
        self.count.setSuffix(" " + _("requests"))
        self.beyond = QCheckBox(_("Outside the perimeter"))
        self.go = Button(_("Measure"), self._measure, icon="play", kind="primary")
        self.halt = Button(_("Stop"), self._stop, icon="stop", kind="danger")
        self.halt.hide()
        self.latency = Lines(_("Latency"), unit="ms", height=220)
        self.latency.hide()
        self.result = column(gap=0)
        self.result.addStretch(1)
        area = QWidget()
        area.setLayout(self.result)
        found = QWidget()
        found.setLayout(
            column(
                row(
                    self.measure,
                    self.host,
                    self.count,
                    self.beyond,
                    self.go,
                    self.halt,
                    margins=(16, 12, 16, 12),
                    gap=8,
                ),
                line(),
                column(self.latency, margins=(16, 10, 16, 0)),
                scroll(area),
                gap=0,
            )
        )
        return found

    def _measure_changed(self, number: int) -> None:
        self.host.setVisible(MEASURES[number][2])
        self.beyond.setVisible(MEASURES[number][2])
        self.count.setVisible(MEASURES[number][0] == "ping")
        self.latency.setVisible(MEASURES[number][0] == "ping" and bool(self.latency.series))

    def _measure(self) -> None:
        if self._job is not None:
            return
        kind, text, outside, count = (
            self.measure.currentData(),
            self.host.text().strip(),
            self.beyond.isChecked(),
            self.count.value(),
        )
        ws = self.session.ws
        self.session.read_interfaces()
        clear(self.result)
        self.result.addStretch(1)
        times: list[tuple[Any, float | None]] = []
        self.latency.setVisible(kind == "ping")
        self.latency.show_series([])

        def work(job: Job) -> None:
            bench = self._bench(job, outside)
            if kind == "switch":
                self._listen(job, bench, ws)
                return
            if kind in ("dhcp", "errors"):
                job.give(network.dhcp(bench, ws) if kind == "dhcp" else network.errors(bench))
                return
            case = Case(bench, ws, text)
            for step in case.locate():
                job.give(step)
            if case.ip is None or kind == "names":
                return
            if kind == "ping":
                job.give(target.latency(bench, case.ip, count, lambda _number, value: job.give(
                    (parse_iso(utc_now()), value))))
            elif kind == "neighbour":
                job.give(network.neighbour(bench, case.ip, ws) or Step(
                    "neighbour", Message.of("Owner of the address {ip}", ip=case.ip), Verdict.UNKNOWN,
                    Message.of("{ip} is not on the network of this computer.", ip=case.ip)))
            else:
                job.give({"trace": lambda: target.trace(bench, case.ip), "mtu": lambda: target.mtu(bench, case.ip),
                          "port": lambda: target.port(bench, case.ip, case.port or 443, ws),
                          "certificate": lambda: target.certificate(bench, case.ip, case.port or 443, case.name),
                          }[kind]())

        def received(item: Any) -> None:
            if isinstance(item, Step):
                self.result.insertWidget(self.result.count() - 1, StepView(item))
                if ws is not None and item.id != "resolution":
                    ws.save_diagnostic("measure", item.title.english, text, {"steps": [item.dump()],
                                                                             "verdict": str(item.verdict)})
            else:
                times.append(item)
                self.latency.show_series([Series(text, tuple(times))])

        def over() -> None:
            self._job = None
            self.go.show()
            self.halt.hide()
            self._results()

        job = self._job = self.session.start(
            _("Measurement"), work, failed=lambda problem: self.result.insertWidget(0, Notice(problem, "warn"))
        )
        job.step.connect(received)
        job.finished.connect(over)
        self.go.hide()
        self.halt.show()

    @staticmethod
    def _listen(job: Job, bench: Bench, ws: Workspace | None) -> None:
        """Nothing is sent: a managed switch announces itself, within about a minute."""
        if bench.interface is None:
            raise RuxError("This computer has no active interface.")
        job.report(_("Waiting for the switch to announce itself, 65 seconds at most"))
        heard = listen_neighbours(bench.interface, cancel=job.cancel)
        if ws is not None and heard.neighbours:
            keep_neighbours(ws, heard)
        job.give(uplink(heard))

    # Kept results

    def _kept(self) -> QWidget:
        self.results = Table("diagnostics", [
            Column("at", N_("Date"), lambda r: local_time(r["at"]), "text", 130, lambda r: r["at"]),
            Column("title", N_("Diagnostic"), lambda r: _(r["title"]), "text", 260),
            Column("target", N_("Target"), lambda r: r["target"], "text", 200),
            Column("verdict", N_("Result"), lambda r: _(Verdict(r.get("verdict", "unknown")).label), "text", 116),
            Column("conclusion", N_("Conclusion"), _conclusion_of, "text", 460)],
            lambda r: r["id"], self.session.prefs, sort="at", descending=True, multiple=False,
            empty=N_("The results of the assistant and of the measurements are kept here."))
        self.results.chosen.connect(self._show_kept)
        self.past = column(gap=0)
        area = QWidget()
        area.setLayout(self.past)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(1)
        split.addWidget(self.results)
        split.addWidget(scroll(area))
        split.setSizes([300, 400])
        return split

    def _show_kept(self, item: dict[str, Any] | None) -> None:
        clear(self.past)
        for data in (item or {}).get("steps", ()):
            step = Step.load(data)
            self.past.addWidget(StepView(step))
            if (chart := curve(step)) is not None:
                self.past.addWidget(chart)
        self.past.addStretch(1)

    def _results(self) -> None:
        if self.session.ws is not None:
            self.results.set_rows(self.session.ws.diagnostics())

    def refresh(self) -> None:
        self._results()

    def receive(self, argument: Any) -> None:
        if argument == "monitoring":
            self.tabs.setCurrentIndex(3)
        elif argument == "throughput":
            self.tabs.setCurrentIndex(4)
        elif isinstance(argument, tuple) and argument[0] == "throughput":
            self.tabs.setCurrentIndex(4)
            self.throughput.aim(str(argument[1]))
        elif isinstance(argument, tuple) and argument[0] == "monitor":
            self.tabs.setCurrentIndex(3)
            self.monitoring.add(*argument[1:])
        elif isinstance(argument, tuple):
            name, text = argument
            self.tabs.setCurrentIndex(0)
            self.symptoms.setCurrentRow(list(SCENARIOS).index(name))
            self.target.setText(str(text))
            self.target.setFocus()
        else:
            self.tabs.setCurrentIndex(1 if argument == "tools" else 0)


def _conclusion_of(item: dict[str, Any]) -> str:
    if item.get("conclusion"):
        return str(Message.load(item["conclusion"]))
    steps = item.get("steps") or []
    return str(Message.load(steps[-1]["result"])) if steps else ""


def uplink(heard: Heard) -> Step:
    """The switch and the port behind the cable of this computer, as one step like the others."""
    title, switch = say("Port of the switch"), heard.switch
    if switch is None:
        first, *others = heard.notices or [say("No device announced itself.")]
        return Step(
            "switch",
            title,
            Verdict.UNKNOWN if not heard.neighbours else Verdict.NOTICE,
            first,
            [
                *others,
                *(say("{name}, port {port}", name=n.title, port=n.port_title or "-") for n in heard.neighbours),
            ],
        )
    evidence = [say("Announced over {protocol} during {seconds} seconds.", protocol=switch.protocol,
                    seconds=round(heard.seconds))]
    if about := ", ".join(filter(None, (switch.platform, switch.system))):
        evidence.append(say("{text}", text=about))
    if switch.vlan:
        evidence.append(say("VLAN of the untagged frames: {vlan}", vlan=switch.vlan))
    if switch.addresses:
        evidence.append(say("Managed at: {addresses}", addresses=", ".join(switch.addresses)))
    return Step("switch", title, Verdict.OK, say("This computer is connected to {name}, port {port}.",
                                                 name=switch.title, port=switch.port_title or "-"), evidence)
