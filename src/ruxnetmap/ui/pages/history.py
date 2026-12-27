"""What changed: the timeline, the comparison of two moments, and the scans that observed them."""
from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import Path
from typing import Any

from PySide6.QtCore import QRectF, Qt, Signal
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import (
    QComboBox,
    QFileDialog,
    QInputDialog,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSplitter,
    QTabWidget,
    QToolTip,
    QWidget,
)

from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.text import parse_iso
from ruxnetmap.engine.profiles import PROFILES
from ruxnetmap.history.changes import ALTERED, APPEARED, GONE, describe, nature
from ruxnetmap.history.compare import Comparison, compare
from ruxnetmap.history.document import build, read
from ruxnetmap.storage.inventory import Change
from ruxnetmap.storage.runs import Run
from ruxnetmap.ui import icons
from ruxnetmap.ui.charts import Chart, figure, steps
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.panel import Entry
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.theme import color, font, theme
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
    Code,
    Empty,
    Label,
    Notice,
    Pane,
    clear,
    column,
    line,
    row,
    scroll,
    tip,
)

NATURES = ((APPEARED, N_("Appeared"), 0), (GONE, N_("Gone"), 1), (ALTERED, N_("Modified"), 2))
ENTERED = "entered"


def origin_of(change: Change) -> str:
    """What the operator typed is listed apart: it says nothing about the network."""
    return ENTERED if change.kind == "manual" else nature(change.kind)


class Days(Chart):
    """Changes per day, by nature. A click keeps one day in the list."""
    picked = Signal(str)

    def __init__(self) -> None:
        super().__init__(_("Changes over time"))
        self.days: list[tuple[str, Counter[str]]] = []
        self.current = ""
        self._over = -1
        self.setFixedHeight(124)
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)

    def show_changes(self, changes: list[Change]) -> None:
        found: dict[str, Counter[str]] = defaultdict(Counter)
        for change in changes:
            if (kind := origin_of(change)) != ENTERED:
                found[local_time(change.at)[:10]][kind] += 1
        self.days = sorted(found.items())[-90:]
        self._describe()
        self.update()

    def table(self) -> list[list[str]]:
        return [[_("Date"), *(_(n[1]) for n in NATURES)], *[
            [day, *(str(counts[k]) for k, _t, _s in NATURES)] for day, counts in self.days]]

    def _slot(self) -> tuple[float, float]:
        """Left edge and width of the place of one day."""
        left = 34.0
        return left, min(46.0, (self.width() - left - 6) / max(1, len(self.days)))

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
        marks = steps(max((sum(c.values()) for _d, c in self.days), default=0), 3)
        top, bottom = 24.0, float(self.height() - 20)
        painter.setFont(font(-1.5))
        for mark in marks:
            y = float(round(bottom - (bottom - top) * mark / marks[-1]))
            painter.fillRect(QRectF(34, y, self.width() - 40, 1), color(t.line, 160 if mark else 255))
            painter.setPen(color(t.muted))
            painter.drawText(QRectF(0, y - 8, 27, 16), int(Qt.AlignmentFlag.AlignRight
                                                           | Qt.AlignmentFlag.AlignVCenter), figure(mark))
        x = 34.0
        painter.setFont(font(-1))
        for _key, text, slot in NATURES:
            painter.fillRect(QRectF(x, 5, 10, 10), color(t.series[slot]))
            painter.setPen(color(t.muted))
            painter.drawText(QRectF(x + 15, 0, 160, 19), int(Qt.AlignmentFlag.AlignVCenter), _(text))
            x += 32 + painter.fontMetrics().horizontalAdvance(_(text))
        left, width = self._slot()
        for number, (day, counts) in enumerate(self.days):
            x, y = left + number * width, bottom
            if number == self._over or day == self.current:
                painter.fillRect(QRectF(x, top, width, bottom - top), color(t.raised, 160))
            for key, _text, slot in NATURES:
                tall = (bottom - top) * counts[key] / marks[-1]
                if tall:
                    painter.fillRect(QRectF(x + width * 0.18, y - tall, max(2.0, width * 0.64), max(1.0, tall - 2)),
                                     color(t.series[slot], 255 if not self.current or day == self.current else 90))
                y -= tall
        painter.setFont(font(-1.5))
        painter.setPen(color(t.muted))
        if self.days:
            painter.drawText(QRectF(left, bottom + 3, 90, 15), int(Qt.AlignmentFlag.AlignLeft), self.days[0][0])
            if len(self.days) > 3:
                painter.drawText(QRectF(left + len(self.days) * width - 90, bottom + 3, 90, 15),
                                 int(Qt.AlignmentFlag.AlignRight), self.days[-1][0])

    def _at(self, x: float) -> int:
        left, width = self._slot()
        number = int((x - left) // width)
        return number if 0 <= number < len(self.days) else -1

    def mouseMoveEvent(self, event) -> None:
        self._over = self._at(event.position().x())
        if self._over >= 0:
            day, counts = self.days[self._over]
            QToolTip.showText(event.globalPosition().toPoint(), tip("\n".join(
                [day, *(f"{_(text)}: {counts[key]}" for key, text, _s in NATURES if counts[key])])), self)
        self.setCursor(Qt.CursorShape.PointingHandCursor if self._over >= 0 else Qt.CursorShape.ArrowCursor)
        self.update()

    def leaveEvent(self, event) -> None:
        self._over = -1
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        if (found := self._at(event.position().x())) >= 0:
            day = self.days[found][0]
            self.current = "" if day == self.current else day
            self.picked.emit(self.current)
            self.update()


class History(Page):
    id, title, icon = "history", N_("History"), "history"

    def __init__(self, session: Session):
        super().__init__(session)
        self.nature = "all"
        tabs = QTabWidget()
        tabs.addTab(self._timeline(), _("Timeline"))
        tabs.addTab(self._comparison(), _("Comparison"))
        tabs.addTab(self._scans(), _("Scans"))
        tabs.setDocumentMode(True)
        self.tabs = tabs
        self.empty = Empty(
            _("No history yet"),
            _("Each scan keeps a copy of the inventory. The changes appear here from the second one."),
            Button(_("Prepare a scan"), lambda: session.go.emit("discovery", None), icon="play", kind="primary"),
            icon="history",
        )
        self.setLayout(column(Pane(column(tabs)), self.empty, gap=0))

    # Timeline

    def _timeline(self) -> QWidget:
        self.days = Days()
        self.days.picked.connect(lambda _day: self._list())
        self.natures = Choices([("all", _("Network")), *((k, _(t)) for k, t, _s in NATURES),
                                (ENTERED, _("Entered by hand"))])
        self.natures.changed.connect(self._choose)
        self.count = Label("", tone="muted")
        data = self.session
        self.changes = Table("changes", [
            Column("at", N_("Date"), lambda c: local_time(c.at, seconds=True), "text", 150, lambda c: (c.at, c.id)),
            Column("device", N_("Device"), lambda c: data.data.by_id.get(c.device_id or ""), "device", 220),
            Column("what", N_("Change"), lambda c: describe(c.kind, c.subject, c.before, c.after), "text", 460),
            Column("scan", N_("Scan"), lambda c: f"#{c.run_id}" if c.run_id else _("Operator"), "text", 90,
                   muted=True)],
            lambda c: c.id, self.session.prefs, sort="at", descending=True,
            empty=N_("No change matches these choices."))
        self.changes.chosen.connect(lambda c: self.session.select(c.device_id or "") if c is not None else None)
        found = QWidget()
        found.setLayout(column(column(self.days, margins=(16, 10, 16, 4)),
                               row(self.natures, self.count, None, margins=(16, 2, 16, 8), gap=10), line(),
                               self.changes, gap=0))
        return found

    def _choose(self, kind: str) -> None:
        self.nature = kind
        self._list()

    def _list(self) -> None:
        rows = [c for c in self.session.data.changes
                if (origin_of(c) == self.nature or (self.nature == "all" and origin_of(c) != ENTERED))
                and (not self.days.current or local_time(c.at).startswith(self.days.current))]
        self.changes.set_rows(rows)
        self.count.setText(plural(len(rows), "{count} change", "{count} changes")
                           + (f", {self.days.current}" if self.days.current else ""))

    # Comparison

    def _comparison(self) -> QWidget:
        self.before, self.after = QComboBox(), QComboBox()
        for box in (self.before, self.after):
            box.setMinimumWidth(230)
            box.activated.connect(self._compare)
        self.difference = Label("", tone="muted")
        self.devices = Table("comparison", [
            Column("title", N_("Device"), lambda d: d.title, "text", 220),
            Column("ip", N_("Address"), lambda d: d.ip, "text", 126),
            Column("status", N_("Difference"), lambda d: _STATUS.get(d.status, lambda: d.status)(), "text", 120),
            Column("count", N_("Changes"), lambda d: len(d.differences) or None, "number", 86,
                   lambda d: len(d.differences))],
            lambda d: d.id, self.session.prefs, sort="status", empty=N_("No difference between these two moments."),
            multiple=False)
        self.devices.chosen.connect(self._show_difference)
        self.details = column(margins=(16, 10, 16, 16), gap=0)
        area = QWidget()
        area.setLayout(self.details)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setHandleWidth(1)
        split.addWidget(self.devices)
        split.addWidget(scroll(area))
        split.setSizes([560, 380])
        found = QWidget()
        found.setLayout(column(row(Label(_("From")), self.before, Label(_("to")), self.after,
                                   Button(_("Open a file…"), self._open, icon="open"), self.difference, None,
                                   margins=(16, 10, 16, 10), gap=8), line(), split, gap=0))
        return found

    def _snapshots(self) -> None:
        ws = self.session.ws
        if ws is None:
            return
        chosen = (self.before.currentData(), self.after.currentData())
        entries = [
            (f"{local_time(s.at)}  {s.label or plural(s.devices, '{count} device', '{count} devices')}", s.id)
            for s in ws.snapshots.all()
        ]
        for box in (self.before, self.after):
            box.clear()
            box.addItem(_("The present inventory"), "now")
            for text, number in entries:
                box.addItem(text, number)
        # By default, the last scan against the previous one.
        self.after.setCurrentIndex(max(0, self.after.findData(chosen[1])) if chosen[1] else 0)
        self.before.setCurrentIndex(max(0, self.before.findData(chosen[0])) if chosen[0] else min(2, len(entries)))
        self._compare()

    def _document(self, chosen: Any) -> dict[str, Any]:
        ws = self.session.ws
        assert ws is not None
        if isinstance(chosen, Path):
            return read(chosen)
        return build(ws) if chosen == "now" else ws.snapshots.load(int(chosen))

    def _compare(self, *_args: Any) -> None:
        old, new = self.before.currentData(), self.after.currentData()
        if self.session.ws is not None and old is not None and new is not None:
            self.session.start(_("Comparison"), lambda _job: compare(self._document(old), self._document(new)),
                               done=self._compared, quiet=True)

    def _compared(self, found: Comparison) -> None:
        self.devices.set_rows(found.devices)
        parts = [f"{_STATUS[s]()} {n}" for s in _STATUS if (n := len(found.of(s)))]
        parts.append(plural(found.unchanged, "{count} unchanged", "{count} unchanged"))
        self.difference.setText(", ".join(parts))
        self._show_difference(self.devices.current())

    def _show_difference(self, device: Any) -> None:
        clear(self.details)
        if device is None:
            self.details.addWidget(Label(_("Choose a device to see what is different."), tone="muted", wrap=True))
        else:
            for difference in device.differences:
                text = describe(difference.kind, difference.subject, difference.before, difference.after)
                self.details.addWidget(Entry(column(Label(text, wrap=True, select=True))))
            if not device.differences:
                self.details.addWidget(Label(_STATUS.get(device.status, lambda: device.status)(), wrap=True))
        self.details.addStretch(1)

    def _open(self) -> None:
        name, _kind = QFileDialog.getOpenFileName(self, _("Compare with a file"), "",
                                                  _("Rux-NetMap inventory") + " (*.json)")
        if name:
            path = Path(name)
            self.before.addItem(path.name, path)
            self.before.setCurrentIndex(self.before.count() - 1)
            self._compare()

    # Scans

    def _scans(self) -> QWidget:
        self.runs = Table("runs", [
            Column("id", N_("Number"), lambda r: r.id, "number", 74, lambda r: r.id),
            Column("start", N_("Start"), lambda r: local_time(r.started_at), "text", 130, lambda r: r.started_at),
            Column("title", N_("Name"), _name, "text", 210),
            Column("status", N_("Result"), lambda r: _(_RESULTS.get(r.status, r.status)), "text", 116),
            Column("time", N_("Duration"), _length, "number", 86, lambda r: _seconds(r)),
            Column("hosts", N_("Answers"), lambda r: r.hosts_up or None, "number", 80, lambda r: r.hosts_up),
            Column("targets", N_("Targets"), lambda r: str(r.targets), "text", 240),
            Column("vantage", N_("Seen from"), lambda r: f"{r.vantage} {r.interface}".strip(), "text", 170,
                   muted=True)],
            lambda r: r.id, self.session.prefs, sort="id", descending=True, multiple=False, menu=self._run_menu)
        self.runs.chosen.connect(self._show_run)
        self.about = column(margins=(16, 10, 16, 16), gap=6)
        area = QWidget()
        area.setLayout(self.about)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(1)
        split.addWidget(self.runs)
        split.addWidget(scroll(area))
        split.setSizes([420, 200])
        return split

    def _show_run(self, run: Run | None) -> None:
        clear(self.about)
        if run is None:
            self.about.addStretch(1)
            return
        tools = ", ".join(f"{k} {v}" for k, v in run.tools.items())
        self.about.addWidget(Label(_("Tools: {tools}", tools=tools or "-"), tone="muted", wrap=True, select=True))
        for text in run.coverage.get("commands", ())[:6]:
            self.about.addWidget(Code(str(text)))
        for notice in run.notices:
            self.about.addWidget(Notice(notice, "info"))
        self.about.addStretch(1)

    def _run_menu(self, rows: list[Any], menu: QMenu) -> None:
        run = rows[0]
        menu.addAction(icons.icon("edit", size=16), _("Rename…"), lambda: self._rename(run))
        menu.addAction(icons.icon("note", size=16), _("Keep this copy of the inventory…"), lambda: self._keep(run))
        menu.addAction(
            icons.icon("delete", theme().critical, 16), _("Delete this scan…"), lambda: self._delete(run)
        )

    def _rename(self, run: Run) -> None:
        text, ok = QInputDialog.getText(self, _("Rename"), _("Name of this scan"), text=run.label)
        if ok:
            self.session.change(lambda ws: ws.runs.rename(run.id, text.strip()))

    def _keep(self, run: Run) -> None:
        ws = self.session.ws
        found = next((s for s in ws.snapshots.all() if s.run_id == run.id), None) if ws is not None else None
        if found is None:
            self.session.message.emit("warn", _("No copy of the inventory was kept for this scan."))
            return
        text, ok = QInputDialog.getText(self, _("Keep this copy"), _("Name of this copy"), text=found.label)
        if ok:
            self.session.change(lambda ws: ws.snapshots.keep(found.id, text.strip() or run.title))

    def _delete(self, run: Run) -> None:
        answer = QMessageBox.question(self, _("Delete this scan"), _(
            "Delete the scan {number} and its original observations? What was deduced from them stays in the "
            "inventory until it is calculated again.", number=run.id))
        if answer == QMessageBox.StandardButton.Yes:
            self.session.change(lambda ws: ws.runs.delete(run.id))

    def refresh(self) -> None:
        known = bool(self.session.data.runs)
        self.tabs.parentWidget().setVisible(known)       # type: ignore[union-attr]
        self.empty.setVisible(not known)
        if not known:
            return
        self.days.show_changes(self.session.data.changes)
        self._list()
        self.runs.set_rows(self.session.data.runs)
        self._show_run(self.runs.current())
        self._snapshots()

    def receive(self, argument: Any) -> None:
        self.tabs.setCurrentIndex({"timeline": 0, "comparison": 1, "scans": 2}.get(str(argument), 0))


# Functions, so that the texts follow the language of the interface.
_STATUS = {"new": lambda: _("New"), "returned": lambda: _("Observed again"), "missing": lambda: _("Missing"),
           "changed": lambda: _("Modified")}
_RESULTS = {"completed": N_("Complete"), "cancelled": N_("Stopped"),
            "interrupted": N_("Interrupted"), "failed": N_("Failed"), "running": N_("Running")}


def _name(run: Run) -> str:
    if run.label:
        return run.label
    return _(PROFILES[run.profile].name) if run.profile in PROFILES else (_("Import") if run.kind == "import"
                                                                          else run.title)


def _seconds(run: Run) -> float | None:
    end: datetime | None = parse_iso(run.finished_at) if run.finished_at else None
    return (end - parse_iso(run.started_at)).total_seconds() if end is not None else None


def _length(run: Run) -> str:
    seconds = _seconds(run)
    if seconds is None:
        return ""
    return f"{seconds:.0f} s" if seconds < 60 else f"{seconds // 60:.0f} min {seconds % 60:02.0f}"
