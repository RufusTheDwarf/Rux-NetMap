"""Monitoring screen: what is watched, how it behaves over time, and what changed."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

from PySide6.QtCore import QDateTime, Qt, QTime
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDateTimeEdit,
    QDoubleSpinBox,
    QGridLayout,
    QLineEdit,
    QMenu,
    QSpinBox,
    QSplitter,
    QTimeEdit,
    QWidget,
)

from ruxnetmap.core import words
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.monitoring.maintenance import DAYS, Window
from ruxnetmap.monitoring.model import KINDS, Kind, Monitor
from ruxnetmap.monitoring.store import Monitors
from ruxnetmap.monitoring.trends import Trend, trend
from ruxnetmap.ui import icons
from ruxnetmap.ui.charts import Lines, Series
from ruxnetmap.ui.dialogs import Dialog
from ruxnetmap.ui.icons import MARKS
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.steps import Fact
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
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
)

PERIODS = (30, 60, 300, 900, 3600, 43_200, 86_400)
SPANS = {"hour": (N_("1 hour"), timedelta(hours=1)), "day": (N_("24 hours"), timedelta(days=1)),
         "week": (N_("7 days"), timedelta(days=7)), "month": (N_("30 days"), timedelta(days=30))}
SHOWN_ALERTS = 60
MEASURED = (Kind.REACHABILITY, Kind.SERVICE)       # the other kinds have no availability


def percent(value: float | None) -> str:
    """99.95 % and 100 % are different promises, so the last digits stay."""
    if value is None:
        return ""
    return "100 %" if value > 99.9999 else f"{min(value, 99.99):.2f} %"


class MonitoringView(QWidget):
    def __init__(self, session: Session):
        super().__init__()
        self.session, self.watcher = session, session.watcher
        self._drawn: tuple[int, str, str] | None = None
        self.state = Label("", tone="muted")
        self.start = Button(_("Start the watch"), self.watcher.start, icon="play", kind="primary")
        self.stop = Button(_("Stop the watch"), self.watcher.stop, icon="stop", kind="danger")
        bar = row(self.start, self.stop, self.state, None,
                  Button(_("Maintenance…"), lambda: MaintenanceDialog(session, self.window()).exec()),
                  Button(_("Add a monitor…"), self.add, icon="add"), margins=(16, 9, 12, 9), gap=10)
        self.troubles = column(gap=0)
        self.table = Table(
            "monitors",
            [
                Column(
                    "state",
                    N_("State"),
                    lambda m: m.state if m.enabled else None,
                    "verdict",
                    130,
                    lambda m: list(MARKS).index(m.state),
                ),
                Column(
                    "target", N_("Target"), lambda m: m.title, "text", 170, tip=lambda m: self._device(m.target)
                ),
                Column("device", N_("Device"), lambda m: self._device(m.target), "text", 190),
                Column("kind", N_("Check"), lambda m: _(KINDS[m.kind].label), "text", 170),
                Column("since", N_("Since"), lambda m: local_time(m.since), "text", 134, lambda m: m.since),
                Column(
                    "last",
                    N_("Last result"),
                    lambda m: str(m.last or "") if m.enabled else _("Suspended"),
                    "text",
                    330,
                ),
                Column(
                    "checked",
                    N_("Last check"),
                    lambda m: local_time(m.checked_at, seconds=True),
                    "text",
                    152,
                    lambda m: m.checked_at,
                    muted=True,
                ),
                Column(
                    "available",
                    N_("Availability, 24 h"),
                    lambda m: percent(self._trend(m).available) if m.kind in MEASURED else "",
                    "number",
                    124,
                    lambda m: self._trend(m).available or 0.0,
                ),
                Column(
                    "latency",
                    N_("Average latency"),
                    lambda m: words.milliseconds(v) if (v := self._trend(m).average) is not None else "",
                    "number",
                    116,
                    lambda m: self._trend(m).average or 0.0,
                ),
                Column(
                    "period",
                    N_("Period"),
                    lambda m: str(words.duration(m.period)),
                    "number",
                    80,
                    lambda m: m.period,
                    hidden=True,
                ),
            ],
            lambda m: m.id,
            session.prefs,
            sort="state",
            descending=True,
            multiple=False,
            menu=self._menu,
            empty=N_("Nothing is monitored. Add a device, a service or a certificate that must not be forgotten."),
        )
        self.table.chosen.connect(self._chosen)
        self.table.opened.connect(self.edit)
        self.span = Choices([(key, _(title)) for key, (title, _length) in SPANS.items()], "day")
        self.span.changed.connect(lambda _key: self._draw())
        self.title = heading("", 1.5)
        self.latency = Lines(_("Latency"), unit="ms", height=190)
        self.figures = KeyValues(width=150)
        self.outages = column(gap=0)
        detail = QWidget()
        detail.setLayout(column(row(self.title, None, self.span, gap=10), 6, self.latency, 6, self.figures, 6,
                                self.outages, None, margins=(16, 12, 16, 12), gap=2))
        self.seen = Button(_("Mark all as read"), lambda: self.watcher.edit(lambda m: m.acknowledge()), kind="link")
        self.alerts = column(gap=0)
        self.alerts.addStretch(1)
        area = QWidget()
        area.setLayout(self.alerts)
        right = Pane(column(row(heading(_("Alerts"), 0.5), None, self.seen, margins=(16, 10, 12, 6)), line(),
                            scroll(area), gap=0))
        low = QSplitter(Qt.Orientation.Horizontal)
        low.setHandleWidth(1)
        low.setChildrenCollapsible(False)
        low.addWidget(scroll(detail))
        low.addWidget(right)
        low.setSizes([620, 420])
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(1)
        split.setChildrenCollapsible(False)
        split.addWidget(self.table)
        split.addWidget(low)
        split.setSizes([260, 420])
        self.setLayout(column(bar, line(), self.troubles, split, gap=0))
        self.watcher.changed.connect(self.show_data)
        self.show_data()

    def _device(self, target: str) -> str:
        return next((d.title for d in self.session.data.devices if target in d.ips and d.title != target), "")

    def _trend(self, monitor: Monitor) -> Trend:
        return self.watcher.data.trends.get(monitor.id) or Trend()

    def show_data(self) -> None:
        data, running = self.watcher.data, self.watcher.running
        self.start.setVisible(not running)
        self.stop.setVisible(running)
        active = sum(m.enabled for m in data.monitors)
        self.start.setEnabled(bool(active))
        count = plural(active, "{count} active monitor", "{count} active monitors")
        self.state.setText(_("Watching, {count}", count=count) if running
                           else _("Stopped. Nothing is measured, {count}", count=count))
        clear(self.troubles)
        for problem in self.watcher.troubles:
            self.troubles.addWidget(Notice(problem, "warn"))
        self.table.set_rows(data.monitors)
        if data.monitors and self.table.current() is None:
            self.table.select(data.monitors[0].id)
        self._draw()
        self._alerts()

    def _chosen(self, monitor: Monitor | None) -> None:
        self._draw()
        if monitor is not None:
            device = next((d for d in self.session.data.devices if monitor.target in d.ips), None)
            if device is not None:
                self.session.select(device.id)

    # One monitor over time

    def _draw(self) -> None:
        monitor, ws = self.table.current(), self.session.ws
        key = self.span.current
        if monitor is None or ws is None:
            self.title.setText(_("No monitor selected"))
            self.latency.hide()
            self.span.hide()
            self.figures.show_pairs([])
            clear(self.outages)
            self._drawn = None
            return
        wanted = monitor.id, key, monitor.checked_at
        if wanted == self._drawn:
            return
        self._drawn = wanted
        self.span.show()
        self.title.setText(
            f"{self._device(monitor.target) or monitor.title}, {_(KINDS[monitor.kind].label).lower()}"
        )
        now = datetime.now(UTC)

        def done(found: Trend) -> None:
            if self._drawn == wanted:
                self._figures(monitor, found)
        self.session.start(_("Reading the measurements"), lambda _job: trend(
            Monitors(ws), monitor, now - SPANS[key][1], now), done=done, quiet=True)

    def _figures(self, monitor: Monitor, found: Trend) -> None:
        self.latency.setVisible(found.average is not None)
        self.latency.show_series([Series(monitor.title, tuple(found.points))])
        pairs: list[tuple[str, Any]] = [(_("Last result"), str(monitor.last or _("Not checked yet")))]
        if monitor.kind in MEASURED and found.checks:
            pairs += [(_("Availability"), percent(found.available) or _("Not measured")),
                      (_("Time covered"), _("{part} of this period was measured", part=percent(found.measured))),
                      (_("Checks"), plural(found.failures, "{count} failure", "{count} failures") + ", "
                       + plural(found.checks, "{count} check", "{count} checks"))]
        if found.average is not None and found.low is not None and found.high is not None:
            pairs.append(
                (
                    _("Latency"),
                    _(
                        "{low} to {high}, {average} on average",
                        low=words.milliseconds(found.low),
                        high=words.milliseconds(found.high),
                        average=words.milliseconds(found.average),
                    ),
                )
            )
        self.figures.show_pairs(pairs)
        clear(self.outages)
        if found.outages:
            self.outages.addWidget(heading(_("Interruptions"), 0.5))
        for outage in reversed(found.outages[-12:]):
            start = f"{outage.start.astimezone():%Y-%m-%d %H:%M:%S}"
            length = _("still present at the last check") if outage.end is None else str(
                words.duration((outage.end - outage.start).total_seconds()))
            planned = ", " + _("planned maintenance") if outage.planned else ""
            self.outages.addWidget(Label(f"{start}, {length}{planned}", select=True))

    # Alerts

    def _alerts(self) -> None:
        clear(self.alerts)
        data = self.watcher.data
        self.seen.setVisible(bool(data.unseen))
        for alert in data.alerts[:SHOWN_ALERTS]:
            monitor = data.monitor(alert.monitor_id)
            where = _("This computer") if alert.monitor_id is None else monitor.title if monitor else ""
            self.alerts.addWidget(
                Fact(
                    alert.text,
                    MARKS[alert.state],
                    state=("" if alert.seen else _("Unread"), "warn"),
                    result=", ".join(filter(None, (where, local_time(alert.since, seconds=True)))),
                    evidence=alert.details,
                )
            )
        if not data.alerts:
            self.alerts.addWidget(Label(_("No change of state was reported."), tone="muted", wrap=True))
            self.alerts.setContentsMargins(16, 12, 16, 0)
        else:
            self.alerts.setContentsMargins(0, 0, 0, 0)
        self.alerts.addStretch(1)

    # Actions

    def add(self, target: str = "", port: int = 0) -> None:
        kind = Kind.SERVICE if port else Kind.REACHABILITY
        dialog = MonitorDialog(self.session, Monitor.propose(kind, target, port), self.window())
        if dialog.exec():
            self.watcher.refresh()

    def edit(self, monitor: Monitor) -> None:
        if MonitorDialog(self.session, monitor, self.window()).exec():
            self.watcher.refresh()

    def _menu(self, rows: list[Any], menu: QMenu) -> None:
        monitor: Monitor = rows[0]
        if self.watcher.running:
            menu.addAction(icons.icon("refresh", size=16), _("Check now"),
                           lambda: self.watcher.check_now(monitor.id))
        menu.addAction(icons.icon("edit", size=16), _("Change…"), lambda: self.edit(monitor))

        def switch() -> None:
            monitor.enabled = not monitor.enabled
            self.watcher.edit(lambda store: store.change(monitor))
        menu.addAction(_("Suspend") if monitor.enabled else _("Resume"), switch)
        menu.addSeparator()
        menu.addAction(icons.icon("delete", size=16), _("Remove with its measurements"),
                       lambda: self.watcher.edit(lambda store: store.delete(monitor.id)))


class MonitorDialog(Dialog):
    """Create or change a monitor. What it sends is written before it exists."""

    def __init__(self, session: Session, monitor: Monitor, parent: QWidget | None = None):
        super().__init__(_("Monitor"), parent, _("Save") if monitor.id else _("Add"), width=600)
        self.session, self.monitor = session, monitor
        self.kind = QComboBox()
        for kind, about in KINDS.items():
            self.kind.addItem(_(about.label), kind)
        self.kind.setCurrentIndex(list(KINDS).index(monitor.kind))
        self.explains = Label("", tone="muted", wrap=True)
        self.target = QLineEdit(monitor.target)
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(monitor.port or 443)
        self.name = QLineEdit(monitor.name)
        self.name.setPlaceholderText(_("Only when one address serves several names"))
        self.period = QComboBox()
        for seconds in sorted({*PERIODS, monitor.period}):
            self.period.addItem(str(words.duration(seconds)), seconds)
        self.failures, self.returns, self.days, self.loss = QSpinBox(), QSpinBox(), QSpinBox(), QSpinBox()
        for box, low, high, value in ((self.failures, 1, 20, monitor.limits.failures),
                                      (self.returns, 1, 20, monitor.limits.returns),
                                      (self.days, 1, 3650, monitor.limits.days),
                                      (self.loss, 0, 100, monitor.limits.loss)):
            box.setRange(low, high)
            box.setValue(value)
        self.loss.setSuffix(" %")
        self.loss.setSpecialValueText(_("Not judged"))
        self.days.setSuffix(" " + _("days"))
        self.latency = QDoubleSpinBox()
        self.latency.setRange(0, 60_000)
        self.latency.setDecimals(0)
        self.latency.setSuffix(" ms")
        self.latency.setSpecialValueText(_("Not judged"))
        self.latency.setValue(monitor.limits.latency_ms)
        self.enabled = QCheckBox(_("Active"))
        self.enabled.setChecked(monitor.enabled)
        self.form = KeyValues(width=190)
        # The measurements already kept belong to this target. Another one needs its own monitor.
        for field in (self.kind, self.target, self.port, self.name):
            field.setEnabled(not monitor.id)
        for item in (self.form, self.enabled, self.explains):
            self.body.addWidget(item)
        self.kind.currentIndexChanged.connect(self._shape)
        self._shape(fresh=False)

    def _shape(self, *_args: Any, fresh: bool = True) -> None:
        kind = Kind(self.kind.currentData())
        about = KINDS[kind]
        if fresh:
            self.period.setCurrentIndex(max(0, self.period.findData(about.period)))
            self.failures.setValue(about.limits.failures)
            self.returns.setValue(about.limits.returns)
        else:
            self.period.setCurrentIndex(self.period.findData(self.monitor.period))
        self.explains.setText(f"{_(about.explains)}\n{_('Sends: {traffic}', traffic=_(about.sends))}")
        self.target.setPlaceholderText("192.168.1.0/24" if kind is Kind.INVENTORY else "192.168.1.10")
        titles = {
            self.kind: _("Check"),
            self.target: _("Network") if kind is Kind.INVENTORY else _("Address"),
            self.port: _("Port"),
            self.name: _("Name"),
            self.period: _("Every"),
            self.failures: _("Failures before an alert"),
            self.returns: _("Successes before the return"),
            self.latency: _("Longest latency"),
            self.loss: _("Largest loss"),
            self.days: _("Notice before expiry"),
        }
        used = {Kind.REACHABILITY: (self.latency, self.loss), Kind.SERVICE: (self.latency,),
                Kind.CERTIFICATE: (self.days,), Kind.INVENTORY: ()}[kind]
        fields: list[QWidget] = [self.kind, self.target]
        fields += [self.port] if kind in (Kind.SERVICE, Kind.CERTIFICATE) else []
        fields += [self.name] if kind is Kind.CERTIFICATE else []
        fields += [self.period, *used]
        fields += [self.failures, self.returns] if kind is not Kind.INVENTORY else []
        for widget in titles:
            widget.setParent(None)
        self.form.show_pairs([(titles[w], w) for w in fields])
        for widget in fields:
            widget.show()

    def accept(self) -> None:
        ws = self.session.ws
        if ws is None:
            return
        monitor = Monitor.propose(self.kind.currentData(), self.target.text().strip(), self.port.value(),
                                  self.name.text().strip(), period=self.period.currentData(),
                                  failures=self.failures.value(), returns=self.returns.value(),
                                  latency_ms=self.latency.value(), loss=self.loss.value(), days=self.days.value())
        monitor.enabled, monitor.id = self.enabled.isChecked(), self.monitor.id
        store = Monitors(ws)
        try:
            if monitor.id:
                store.change(monitor)
            else:
                store.add(monitor)
        except RuxError as exc:
            self.fail(exc.message)
            return
        super().accept()


class MaintenanceDialog(Dialog):
    """Planned periods. The measurements continue and nothing is reported."""

    def __init__(self, session: Session, parent: QWidget | None = None):
        super().__init__(_("Maintenance windows"), parent, width=640)
        self.session = session
        self.windows = column(gap=2)
        self.kind = Choices([("once", _("Once")), ("weekly", _("Every week"))], "once")
        self.kind.changed.connect(lambda _key: self._shape())
        now = QDateTime.currentDateTime()
        self.start, self.end = QDateTimeEdit(now), QDateTimeEdit(now.addSecs(7200))
        for box in (self.start, self.end):
            box.setDisplayFormat("yyyy-MM-dd HH:mm")
            box.setCalendarPopup(True)
        self.opens, self.closes = QTimeEdit(QTime(22, 0)), QTimeEdit(QTime(2, 0))
        for clock in (self.opens, self.closes):
            clock.setDisplayFormat("HH:mm")
        self.days = [QCheckBox(_(day)) for day in DAYS]
        self.target, self.note = QLineEdit(), QLineEdit()
        self.target.setPlaceholderText(_("Every monitor, or one address or network"))
        self.note.setPlaceholderText(_("Update of the servers"))
        self.week = QWidget()
        week = QGridLayout(self.week)
        week.setContentsMargins(0, 4, 0, 4)
        for number, day in enumerate(self.days):
            day.setMinimumHeight(20)
            week.addWidget(day, number // 4, number % 4)
        self.form = KeyValues(width=110)
        for item in (
            Label(_("Measurements continue during a maintenance window, and no alert is raised."), wrap=True),
            heading(_("Declared windows"), 0.5),
        ):
            self.body.addWidget(item)
        self.body.addLayout(self.windows)
        self.body.addSpacing(8)
        self.body.addWidget(heading(_("New window"), 0.5))
        self.body.addWidget(self.kind)
        self.body.addWidget(self.form)
        self.body.addLayout(row(Button(_("Add this window"), self._add, icon="add"), None))
        self._shape()
        self._list()

    def _shape(self) -> None:
        once = self.kind.current == "once"
        fields: list[tuple[str, QWidget]] = [(_("From"), self.start), (_("To"), self.end)] if once else [
            (_("Days"), self.week), (_("From"), self.opens), (_("To"), self.closes)]
        fields += [(_("Concerns"), self.target), (_("Note"), self.note)]
        for widget in (self.start, self.end, self.week, self.opens, self.closes, self.target, self.note):
            widget.setParent(None)
        self.form.show_pairs(fields)
        for _title, widget in fields:
            widget.show()

    def _list(self) -> None:
        clear(self.windows)
        ws = self.session.ws
        found = Monitors(ws).windows() if ws is not None else []
        now = datetime.now(UTC)
        for window in found:
            present = window.active(now)
            text = ", ".join(filter(None, (str(window), window.target, window.note)))
            self.windows.addLayout(row(Label(text, wrap=True, bold=present), None,
                                       Label(_("In progress") if present else "", tone="accent"),
                                       Button(_("Remove"), lambda w=window: self._remove(w), kind="link"), gap=8))
        if not found:
            self.windows.addWidget(Label(_("None"), tone="muted"))

    def _remove(self, window: Window) -> None:
        if self.session.watcher.edit(lambda store: store.delete_window(window.id)):
            self._list()

    def _add(self) -> None:
        try:
            if self.kind.current == "once":
                found = Window.once(self.start.dateTime().toPython(), self.end.dateTime().toPython(),  # type: ignore[arg-type]
                                    self.target.text().strip(), self.note.text())
            else:
                found = Window.weekly([n + 1 for n, box in enumerate(self.days) if box.isChecked()],
                                      self.opens.time().toString("HH:mm"), self.closes.time().toString("HH:mm"),
                                      self.target.text().strip(), self.note.text())
        except (RuxError, ValueError) as exc:
            self.fail(exc.message if isinstance(exc, RuxError) else exc)
            return
        self.problem.hide()
        if self.session.watcher.edit(lambda store: store.add_window(found)):
            self._list()
