"""Everything about the selected device, with the origin of each information."""
from __future__ import annotations

from collections.abc import Callable
from functools import partial
from typing import Any

from PySide6.QtCore import QRect, QSize, Qt
from PySide6.QtGui import QPainter
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFrame,
    QInputDialog,
    QLineEdit,
    QMenu,
    QMessageBox,
    QPlainTextEdit,
    QVBoxLayout,
    QWidget,
)

from ruxnetmap.audit.rules import message as finding_text
from ruxnetmap.core import words
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import CRITICALITIES, MANUAL_FIELDS, Device, DeviceType, Presence, Service, Value
from ruxnetmap.core.model import Level, PortState
from ruxnetmap.history.changes import describe
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.topology.graph import Certainty
from ruxnetmap.ui import icons
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.theme import color, font, state, theme
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
    Elided,
    Empty,
    IconButton,
    KeyValues,
    Label,
    Pane,
    clear,
    column,
    heading,
    line,
    row,
    scroll,
)

SECTIONS = (("summary", N_("Summary")), ("identity", N_("Identity")), ("services", N_("Services")),
            ("relations", N_("Relations")), ("history", N_("History")), ("findings", N_("Findings")),
            ("notes", N_("Notes")), ("sources", N_("Sources")))


class Mark(QWidget):
    """A small drawing beside a text: confidence, severity, presence or type."""

    def __init__(self, kind: str, value: Any, size: QSize):
        super().__init__()
        self.kind, self.value = kind, value
        self.setFixedSize(size)
        state.changed.connect(self.update)

    def paintEvent(self, event) -> None:
        painter, t = QPainter(self), theme()
        middle = self.height() / 2
        if self.kind == "severity":
            icons.severity_bars(painter, 0, round(middle - 5.5), self.value)
        elif self.kind == "presence":
            icons.presence_mark(painter, 0, middle - 4.5, self.value)
        elif self.kind == "type":
            size = min(self.width(), self.height())
            icons.device_symbol(painter, self.value, 0, middle - size / 2, size, t.text)
        elif self.kind == "level":
            score = {Level.CONFIRMED: 4, Level.HIGH: 3, Level.PROBABLE: 2, Level.LOW: 1}.get(self.value, 0)
            for rank in range(4):
                ink = t.level(self.value) if rank < score else t.line
                painter.fillRect(rank * 6, round(middle) - 1, 4, 3, color(ink))


def level_mark(level: Level) -> QWidget:
    found = QWidget()
    found.setLayout(row(Mark("level", level, QSize(23, 12)),
                        Label(_(level.label), tone="warn" if level is Level.CONFLICT else "muted", size=-1), gap=4))
    return found


class Entry(QFrame):
    """One line of a list. It becomes a button when it leads somewhere."""

    def __init__(self, content: QVBoxLayout, action: Callable[[], Any] | None = None):
        super().__init__()
        self._action, self._over = action, False
        content.setContentsMargins(0, 7, 0, 7)
        self.setLayout(content)
        if action is not None:
            self.setCursor(Qt.CursorShape.PointingHandCursor)
            self.setFocusPolicy(Qt.FocusPolicy.TabFocus)

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        if self._over or self.hasFocus():
            painter.fillRect(self.rect(), color(t.raised, 130))
        painter.fillRect(QRect(0, self.height() - 1, self.width(), 1), color(t.line, 130))

    def enterEvent(self, event) -> None:
        self._over = self._action is not None
        self.update()

    def leaveEvent(self, event) -> None:
        self._over = False
        self.update()

    def mouseReleaseEvent(self, event) -> None:
        if self._action is not None and event.button() == Qt.MouseButton.LeftButton:
            self._action()

    def keyPressEvent(self, event) -> None:
        if self._action is not None and event.key() in (Qt.Key.Key_Return, Qt.Key.Key_Enter, Qt.Key.Key_Space):
            self._action()
        else:
            super().keyPressEvent(event)


class DevicePanel(Pane):
    def __init__(self, session: Session):
        super().__init__()
        self.session = session
        self.section = "summary"
        self.setMinimumWidth(330)
        self.setMaximumWidth(620)
        self._content = QWidget()
        self._list = column(margins=(16, 10, 14, 16), gap=0)
        self._content.setLayout(self._list)
        self._area = scroll(self._content)
        self._head = QWidget()
        self._head_row = row(margins=(16, 12, 10, 8), gap=10)
        self._head.setLayout(self._head_row)
        self._choices = Choices([(k, _(t)) for k, t in SECTIONS], columns=4)
        self._choices.changed.connect(self._choose)
        self._tabs = QWidget()
        self._tabs.setLayout(column(self._choices, margins=(16, 0, 14, 10)))
        self._empty = Empty(
            _("No device selected"),
            _("Choose a device in a list or on the map to see what is known about it, and how."),
            icon="devices",
        )
        self._rule = line()
        self.setLayout(column(self._head, self._tabs, self._rule, self._area, self._empty, gap=0))
        session.selection_changed.connect(self.refresh)
        session.data_changed.connect(self.refresh)
        self.refresh()

    def _choose(self, section: str) -> None:
        self.section = section
        self.refresh()
        self._area.verticalScrollBar().setValue(0)

    def refresh(self) -> None:
        device = self.session.device()
        for widget in (self._head, self._tabs, self._rule, self._area):
            widget.setVisible(device is not None)
        self._empty.setVisible(device is None)
        if device is None:
            return
        if any(isinstance(w, QPlainTextEdit) and w.hasFocus() for w in self._content.findChildren(QPlainTextEdit)):
            return      # Never replace a text that is being written.
        self._header(device)
        self._counts(device)
        clear(self._list)
        for item in getattr(self, f"_{self.section}")(device):
            if isinstance(item, int):
                self._list.addSpacing(item)
            else:
                self._list.addWidget(item)
        self._list.addStretch(1)

    def _header(self, device: Device) -> None:
        clear(self._head_row)
        name = Elided(device.title, bold=True, size=3)
        since = local_time(device.answered_at)
        if not since:
            since = _("known since {date}", date=local_time(device.first_seen))
        elif device.presence is not Presence.OBSERVED:
            since = _("last seen {date}", date=since)
        status = row(Mark("presence", device.presence, QSize(11, 14)), Label(_(device.presence.label), size=-0.5),
                     Label(since, tone="muted", size=-0.5), None, gap=6)
        menu = IconButton("more", _("Actions on this device"), lambda: self._actions(device, menu))
        for item in (Mark("type", device.type, QSize(30, 38)), column(name, status, gap=2), menu):
            if isinstance(item, QWidget):
                self._head_row.addWidget(item, 0, Qt.AlignmentFlag.AlignTop)
            else:
                self._head_row.addLayout(item, 1)

    def _counts(self, device: Device) -> None:
        numbers = {"services": len(device.open_services), "findings": sum(device.findings.values()),
                   "relations": len(self.session.data.graph.around(device.id))}
        for key, title in SECTIONS:
            count = numbers.get(key, 0)
            self._choices.rename(key, f"{_(title)} {count}" if count else _(title))

    # Sections

    def _summary(self, device: Device) -> list[Any]:
        items: list[Any] = []
        for a, b, reason, _at in self.session.data.suggestions:
            if device.id in (a, b) and (other := self.session.device(b if device.id == a else a)) is not None:
                items += [self._suggestion(device, other, reason), 10]
        kind = device.values.get("type")
        pairs: list[tuple[str, Any]] = [(_("Type"), self._with_level(_(device.type.label), kind))]
        for name in ("vendor", "model", "os", "firmware", "serial"):
            if (value := device.values.get(name)) is not None:
                pairs.append((words.attribute(name), self._with_level(value.value, value)))
        pairs.append((_("Addresses"), Label("\n".join(a.ip for a in device.current if a.ip) or "-",
                                            select=True)))
        card = device.values.get("nic_vendor")
        hardware = [m + (f"\n{card.value}" if card and n == 0 else "") for n, m in enumerate(device.macs)]
        pairs.append((_("Hardware address"), Label("\n".join(hardware) or _("Unknown: seen through a router"),
                                                   wrap=True, select=True)))
        for name in ("role", "vlan", "location", "owner", "criticality"):
            if text := device.get(name):
                shown = _(CRITICALITIES.get(text, text)) if name == "criticality" else text
                pairs.append((words.attribute(name), shown))
        if device.tags:
            pairs.append((_("Tags"), ", ".join(device.tags)))
        if device.latency_ms is not None:
            pairs.append((_("Latency"), words.milliseconds(device.latency_ms)))
        if device.answered_at:
            pairs += [(_("First seen"), local_time(device.first_seen)),
                      (_("Last seen"), local_time(device.answered_at))]
        else:
            pairs.append((_("Known since"), local_time(device.first_seen)))
        items.append(KeyValues(pairs))
        if device.open_services:
            items += [16, heading(_("Open services"), 0.5), 4]
            items += [self._service(device, s, short=True) for s in device.open_services[:8]]
            if len(device.open_services) > 8:
                items.append(
                    Button(_("Show all the services"), lambda: self._choices.choose("services"), kind="link")
                )
        found = self._of(device)
        if found:
            items += [16, heading(_("Findings"), 0.5), 4, *[self._finding(f) for f in found[:5]]]
            if len(found) > 5:
                items.append(
                    Button(_("Show all the findings"), lambda: self._choices.choose("findings"), kind="link")
                )
        if device.vulnerabilities:
            items += [10, self._to_check(device)]
        return items

    @staticmethod
    def _with_level(text: str, value: Value | None) -> QWidget:
        found = QWidget()
        label = Label(text, wrap=True, select=True)
        found.setLayout(column(label, level_mark(value.level if value else Level.UNKNOWN), gap=1))
        return found

    def _suggestion(self, device: Device, other: Device, reason: str) -> QWidget:
        found = Pane(column(
            Label(_("This could be the same machine as {name}.", name=other.title), wrap=True, bold=True),
            Label(_(reason), tone="muted", wrap=True),
            row(Button(_("Merge"), lambda: self._merge(device, other)),
                Button(_("Keep apart"), lambda: self.session.change(
                    lambda ws: ws.inventory.dismiss_suggestion(device.id, other.id))),
                Button(_("Show the other one"), lambda: self.session.select(other.id), kind="link"), None),
            margins=(10, 8, 10, 8)))
        found.setStyleSheet(f"QFrame[pane=\"true\"] {{ border: 1px solid {theme().line}; }}")
        return found

    def _identity(self, device: Device) -> list[Any]:
        items: list[Any] = [Label(_("Each value keeps every source that supports or contradicts it."), tone="muted",
                                  wrap=True), 6]
        order = [k for k in words.ATTRIBUTES if k in device.values] + sorted(
            k for k in device.values if k not in words.ATTRIBUTES)
        plain = [k for k in order if k not in words.TECHNICAL and k not in ("notes", "criticality", "approved")]
        for name in plain:
            items.append(self._value(device, name, device.values[name]))
        technical = [k for k in order if k in words.TECHNICAL]
        if technical:
            items += [16, heading(_("Technical details"), 0.5), 4]
            items += [self._value(device, name, device.values[name]) for name in technical]
        return items

    def _value(self, device: Device, name: str, value: Value) -> QWidget:
        shown = (
            _(DeviceType(value.value).label) if name == "type" and value.value in set(DeviceType) else value.value
        )
        head = row(Label(words.attribute(name), tone="muted"), None, level_mark(value.level), gap=6)
        if name in MANUAL_FIELDS and name != "approved":
            if value.manual:
                head.addWidget(IconButton("close", _("Return to the automatic value"), lambda: self.session.change(
                    lambda ws: ws.inventory.set_manual(device.id, name, None), evaluate=True), size=14))
            else:
                head.addWidget(
                    IconButton("edit", _("Correct this value"), lambda: self._correct(device, name), size=14)
                )
        content = column(head, Label(shown, wrap=True, select=True), gap=2)
        for claim in value.evidence[:12]:
            if "rule" in claim:
                kind = _(DeviceType(claim["type"]).label)
                text = f"{kind} {claim['weight']}: {_(claim['why'])} ({claim['matched']})"
            else:
                same = str(claim.get("value", "")) == value.value
                text = f"{words.origin(claim.get('source', ''), claim.get('method', ''))}, " \
                       f"{local_time(claim.get('seen_at'))}" + ("" if same else f": {claim.get('value')}")
            content.addWidget(Label(text, tone="muted", size=-1, wrap=True, select=True))
        return Entry(content)

    def _services(self, device: Device) -> list[Any]:
        services = sorted(device.services, key=lambda s: (s.state is not PortState.OPEN, s.proto, s.port))
        if not services:
            return [
                Label(
                    _(
                        "No service was observed. Quick discovery only tests a few ports: use Standard Inventory "
                        "to test the usual ones."
                    ),
                    tone="muted",
                    wrap=True,
                )
            ]
        return [self._service(device, s) for s in services]

    def _service(self, device: Device, service: Service, short: bool = False) -> QWidget:
        name = Label(service.key)
        name.setMinimumWidth(76)
        opened = service.state is PortState.OPEN
        what = Elided(" ".join(p for p in (service.name, service.software) if p) or _("Not identified"),
                      tone="" if opened else "muted")
        head = row(name, what, gap=8)
        head.setStretch(1, 1)
        if not opened:
            head.addWidget(Label(_(service.state.label), tone="muted"))
        content = column(head, gap=3)
        if short:
            return Entry(content)
        lines = [
            f"{words.origin(service.source, service.method)}, {_('first seen')} {local_time(service.first_seen)}, "
            f"{_('last seen')} {local_time(service.last_seen)}"
        ]
        details = service.details
        for key, title in (("http_title", _("Page")), ("banner", _("Banner"))):
            if details.get(key):
                lines.append(f"{title}: {details[key]}")
        if tls := service.tls:
            cert = tls.get("certificate") or {}
            versions = ", ".join(tls.get("versions") or ())
            if versions:
                lines.append(_("Encryption: {versions}", versions=versions))
            if cert:
                lines.append(
                    _(
                        "Certificate of {name}, valid until {date}, {trust}",
                        name=cert.get("common_name") or "-",
                        date=str(cert.get("not_after", ""))[:10],
                        trust=tls.get("trust") or "-",
                    )
                )
        for text in lines:
            content.addWidget(Label(text, tone="muted", size=-1, wrap=True, select=True))
        return Entry(content)

    def _relations(self, device: Device) -> list[Any]:
        graph = self.session.data.graph
        items: list[Any] = []
        for edge in graph.around(device.id):
            there, port, their = (edge.b, edge.a_port, edge.b_port) if edge.a == device.id \
                else (edge.a, edge.b_port, edge.a_port)
            node = graph.nodes.get(there)
            if node is None:
                continue
            known = Label(
                _(edge.certainty.label), tone="accent" if edge.certainty is Certainty.CONFIRMED else "warn", size=-1
            )
            text = _("Port {here} to {there}", here=port or "?", there=their or "?") if port and their else port
            content = column(
                row(Elided(node.title), known, gap=8),
                Label(_(edge.layer.label) + (f", {text}" if text else ""), tone="muted", size=-1),
                gap=2,
            )
            for proof in edge.evidence[:3]:
                content.addWidget(Label(proof, tone="muted", size=-1, wrap=True))
            other = node.device_id
            items.append(Entry(content, partial(self.session.select, other) if other else None))
        if not items:
            items.append(
                Label(
                    _(
                        "No relation is known. An observed address is not enough to conclude how a device is "
                        "connected."
                    ),
                    tone="muted",
                    wrap=True,
                )
            )
        items += [
            10,
            Button(_("Show on the map"), lambda: self.session.go.emit("topology", device.id), icon="topology"),
        ]
        return items

    def _history(self, device: Device) -> list[Any]:
        ws = self.session.ws
        changes = ws.inventory.changes(device_id=device.id, limit=200) if ws is not None else []
        if not changes:
            return [Label(_("Nothing changed since the first observation."), tone="muted", wrap=True)]
        return [Entry(column(Label(local_time(c.at), tone="muted", size=-1),
                             Label(describe(c.kind, c.subject, c.before, c.after), wrap=True, select=True), gap=1))
                for c in changes]

    def _to_check(self, device: Device) -> Button:
        text = plural(device.vulnerabilities, "{count} published vulnerability to check",
                      "{count} published vulnerabilities to check")
        first = next((f.id for f in self.session.data.findings if f.device_id == device.id
                      and f.kind == "vulnerability" and f.status.open), "")
        return Button(text, lambda: self.session.go.emit("security", first), kind="link")

    def _of(self, device: Device) -> list[Any]:
        return [f for f in self.session.data.findings if f.device_id == device.id and f.status.open
                and f.kind != "vulnerability"]

    def _findings(self, device: Device) -> list[Any]:
        found: list[Any] = [self._finding(f) for f in self._of(device)] or [
            Label(_("No open finding for this device."), tone="muted", wrap=True)]
        if device.vulnerabilities:
            found += [10, heading(_("Possible vulnerabilities"), 0.5), Label(_(
                "Deduced from the announced versions. Nothing was tested."), tone="muted", wrap=True),
                self._to_check(device)]
        return found

    def _finding(self, finding: Any) -> QWidget:
        title = Label(finding_text(finding), wrap=True)
        head = row(
            Mark("severity", finding.severity, QSize(20, 14)),
            Label(_(finding.severity.label), size=-1),
            None,
            Label(finding.service, tone="muted", size=-1),
            gap=5,
        )
        return Entry(column(head, title, gap=2), lambda: self.session.go.emit("security", finding.id))

    def _notes(self, device: Device) -> list[Any]:
        items: list[Any] = [Label(_("Your notes and corrections never mix with the observations."), tone="muted",
                                  wrap=True), 8]
        fields: dict[str, QLineEdit] = {}
        pairs: list[tuple[str, Any]] = []
        for name in ("alias", "location", "owner"):
            box = QLineEdit(device.get(name) if name != "alias" or "alias" in device.values else "")
            box.setMaxLength(120)
            box.editingFinished.connect(lambda n=name, b=box: self._save(device, n, b.text()))
            fields[name] = box
            pairs.append((words.attribute(name), box))
        level = QComboBox()
        level.addItem(_("Not defined"), "")
        for value, label in CRITICALITIES.items():
            level.addItem(_(label), value)
        level.setCurrentIndex(max(0, level.findData(device.get("criticality"))))
        level.activated.connect(lambda _i: self._save(device, "criticality", level.currentData()))
        pairs.append((words.attribute("criticality"), level))
        tags = QLineEdit(", ".join(device.tags))
        tags.setPlaceholderText(_("Separated by commas"))
        tags.editingFinished.connect(lambda: self._tags(device, tags.text()))
        pairs.append((_("Tags"), tags))
        approved = QCheckBox(_("Known and expected on this network"))
        approved.setChecked(device.get("approved") == "yes")
        approved.toggled.connect(lambda on: self._save(device, "approved", "yes" if on else ""))
        text = QPlainTextEdit(device.get("notes"))
        text.setPlaceholderText(_("Notes about this device"))
        text.setMinimumHeight(140)
        save = Button(_("Save the notes"), lambda: self._save_notes(device, text))
        items += [KeyValues(pairs), 8, approved, 12, text, 6, _left(save)]
        return items

    def _sources(self, device: Device) -> list[Any]:
        ws = self.session.ws
        if ws is None:
            return []
        items: list[Any] = [Label(_("Original observations, never modified."), tone="muted", wrap=True), 6]
        runs = {r.id: r for r in self.session.data.runs}
        for run_id, record, _device in ws.runs.device_records(device.id, limit=30):
            run = runs.get(run_id)
            names = sorted({words.source(f.source) for f in record.facts} | {words.source(s.source)
                                                                             for s in record.services if s.source})
            text = plural(len(record.facts) + len(record.services), "{count} observation", "{count} observations")
            head = row(Label(run.title if run else f"#{run_id}"), None,
                       Label(local_time(record.seen_at), tone="muted", size=-1), gap=6)
            where = f"{record.ip or ''}  {record.mac or ''}".strip()
            items.append(
                Entry(
                    column(
                        head,
                        Label(where, size=-0.5, select=True),
                        Label(f"{text}: {', '.join(names)}", tone="muted", size=-1, wrap=True),
                        gap=2,
                    )
                )
            )
        return items

    # Actions

    def _save(self, device: Device, name: str, value: str) -> None:
        current = device.get(name) if name != "alias" or "alias" in device.values else ""
        if value.strip() != current:
            self.session.change(lambda ws: ws.inventory.set_manual(device.id, name, value), evaluate=name in (
                "criticality", "approved"))

    def _save_notes(self, device: Device, box: QPlainTextEdit) -> None:
        box.clearFocus()
        self._save(device, "notes", box.toPlainText())

    def _tags(self, device: Device, text: str) -> None:
        tags = [t.strip() for t in text.split(",") if t.strip()]
        if sorted(tags) != sorted(device.tags):
            self.session.change(lambda ws: ws.inventory.set_tags(device.id, tags), evaluate=True)

    def _correct(self, device: Device, name: str) -> None:
        title = words.attribute(name)
        if name == "type":
            choices = {_(t.label): t.value for t in DeviceType}
            labels = sorted(choices)
            text, ok = QInputDialog.getItem(self, title, _("Type of {name}", name=device.title), labels,
                                            labels.index(_(device.type.label)), False)
            value = choices.get(text, "")
        else:
            value, ok = QInputDialog.getText(self, title, _("New value for {name}", name=device.title),
                                             text=device.get(name))
        if ok and value.strip():
            self.session.change(lambda ws: ws.inventory.set_manual(device.id, name, value), evaluate=True)

    def _merge(self, device: Device, other: Device) -> None:
        self.session.change(lambda ws: Correlator(ws).merge(device.id, other.id), evaluate=True)

    def _actions(self, device: Device, button: QWidget) -> None:
        menu = QMenu(self)
        session = self.session
        menu.addAction(icons.icon("edit", size=16), _("Rename…"), lambda: self._correct(device, "alias"))
        menu.addAction(_("Change the type…"), lambda: self._correct(device, "type"))
        menu.addSeparator()
        if device.ip:
            menu.addAction(icons.icon("discovery", size=16), _("Scan again…"),
                           lambda: session.go.emit("discovery", " ".join(device.ips)))
            menu.addAction(icons.icon("diagnostics", size=16), _("Diagnose…"),
                           lambda: session.go.emit("diagnostics", ("device", device.ip)))
            menu.addAction(icons.icon("watch", size=16), _("Monitor…"),
                           lambda: session.go.emit("diagnostics", ("monitor", device.ip)))
        menu.addAction(icons.icon("topology", size=16), _("Show on the map"),
                       lambda: session.go.emit("topology", device.id))
        menu.addSeparator()
        if len({a.ip for a in device.current if a.ip}) > 1:
            split = menu.addMenu(_("Move an address to its own device"))
            for ip in device.ips:
                split.addAction(ip, lambda i=ip: session.change(lambda ws: Correlator(ws).split(device.id, i),
                                                                evaluate=True))
        if device.presence.manual:
            menu.addAction(_("Return to the inventory"), lambda: session.change(
                lambda ws: ws.inventory.set_presence(device.id, Presence.UNVERIFIED), evaluate=True))
        else:
            for presence, text in ((Presence.REMOVED, _("Remove from the inventory…")),
                                   (Presence.DECOMMISSIONED, _("Declare decommissioned…"))):
                menu.addAction(text, lambda p=presence: self._presence(device, p))
        menu.addAction(icons.icon("delete", theme().critical, 16), _("Erase this device…"),
                       lambda: self._forget(device))
        menu.exec(button.mapToGlobal(button.rect().bottomLeft()))

    def _presence(self, device: Device, presence: Presence) -> None:
        note, ok = QInputDialog.getText(
            self, _(presence.label), _("Reason for {name} (optional)", name=device.title)
        )
        if ok:
            self.session.change(lambda ws: ws.inventory.set_presence(device.id, presence, note), evaluate=True)

    def _forget(self, device: Device) -> None:
        answer = QMessageBox.question(
            self,
            _("Erase this device"),
            _(
                "Erase {name} with its notes, its history and its findings? The original observations stay in the "
                "scans, so a new calculation of the inventory can bring it back.",
                name=device.title,
            ),
        )
        if answer == QMessageBox.StandardButton.Yes:
            self.session.select("")
            self.session.change(lambda ws: ws.inventory.forget(device.id), evaluate=True)


def _left(widget: QWidget) -> QWidget:
    found = QWidget()
    found.setLayout(row(widget, None))
    return found


__all__ = ["DevicePanel", "Entry", "Mark", "font", "level_mark"]
