"""The inventory as a table: search, sort, choose columns, act on several devices."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from typing import Any

from PySide6.QtWidgets import QInputDialog, QMenu

from ruxnetmap.core import words
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Device, DeviceType, Presence, sort_ip
from ruxnetmap.core.model import Level, Severity
from ruxnetmap.core.query import parse
from ruxnetmap.ui import icons
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import Button, Empty, Label, Pane, column, line, row


def origin(name: str) -> Callable[[Device], str]:
    """Tooltip of a value: how sure it is and where it comes from."""
    def text(device: Device) -> str:
        value = device.values.get(name)
        if value is None:
            return ""
        shown = _(DeviceType(value.value).label) if name == "type" else value.value
        return f"{shown}\n{_(value.level.label)}: {words.origin(value.source, value.method)}\n" \
               f"{local_time(value.seen_at)}"
    return text


def of(name: str) -> Callable[[Device], str]:
    return lambda device: device.get(name)


COLUMNS = [
    Column("name", N_("Device"), lambda d: d, "device", 230, lambda d: d.title.casefold(), origin("hostname")),
    Column("ip", N_("Address"), lambda d: d.ip, "text", 118, lambda d: sort_ip(d.ip) if d.ip else None,
           lambda d: "\n".join(d.ips)),
    Column("presence", N_("State"), lambda d: d.presence, "presence", 122,
           tip=lambda d: d.presence_note or _("Since {date}", date=local_time(d.presence_since))),
    Column("type", N_("Type"), lambda d: _(d.type.label) if d.type is not DeviceType.UNKNOWN else "", "text", 134,
           tip=origin("type")),
    Column("vendor", N_("Vendor"), of("vendor"), "text", 120, tip=origin("vendor")),
    Column("model", N_("Model"), of("model"), "text", 120, tip=origin("model")),
    Column("os", N_("System"), of("os"), "text", 150, tip=origin("os")),
    Column("services", N_("Services"), lambda d: len(d.open_services) or None, "number", 76,
           lambda d: len(d.open_services) or None,
           lambda d: "\n".join(f"{s.key}  {s.label}" for s in d.open_services[:20])),
    Column("risk", N_("Worst finding"), lambda d: Severity(d.risk) if d.risk else None, "severity", 124,
           lambda d: Severity(d.risk).rank if d.risk else None),
    Column("vulnerabilities", N_("CVE to check"), lambda d: d.vulnerabilities or None, "number", 100,
           lambda d: d.vulnerabilities or None, hidden=True),
    Column("level", N_("Identification"), lambda d: d.values["type"].level if "type" in d.values else Level.UNKNOWN,
           "level", 134, lambda d: d.values["type"].score if "type" in d.values else 0, origin("type")),
    Column("mac", N_("Hardware address"), lambda d: next(iter(d.macs), ""), "text", 142),
    Column("nic", N_("Network card"), of("nic_vendor"), "text", 150, hidden=True, muted=True),
    Column("latency", N_("Latency"), lambda d: words.milliseconds(d.latency_ms) if d.latency_ms is not None else "",
           "number", 80, lambda d: d.latency_ms, hidden=True),
    Column("vlan", N_("VLAN"), of("vlan"), "text", 60, hidden=True),
    Column("location", N_("Location"), of("location"), "text", 120, hidden=True),
    Column("owner", N_("Owner"), of("owner"), "text", 120, hidden=True),
    Column("tags", N_("Tags"), lambda d: ", ".join(d.tags), "text", 120, muted=True),
    Column("first", N_("First seen"), lambda d: local_time(d.first_seen), "text", 134, lambda d: d.first_seen,
           hidden=True, muted=True),
    Column("last", N_("Last seen"), lambda d: local_time(d.answered_at), "text", 134, lambda d: d.answered_at,
           muted=True),
]


class Devices(Page):
    id, title, icon = "devices", N_("Devices"), "devices"
    with_search = True

    def __init__(self, session: Session):
        super().__init__(session)
        self.table = Table("devices", COLUMNS, lambda d: d.id, session.prefs, sort="ip", menu=self._actions,
                           empty=N_("No device matches this search."))
        self.table.chosen.connect(lambda d: session.select(d.id if d is not None else ""))
        self.table.opened.connect(lambda d: session.go.emit("topology", d.id))
        self.count = Label("", tone="muted")
        self.filters = row(gap=2)
        bar = Pane(row(self.count, 10, self.filters, None, margins=(16, 5, 12, 5)))
        self.empty = Empty(
            _("No device yet"),
            _(
                "A quick discovery lists the devices of your network in a few seconds. It sends a small number of "
                "ordinary packets, only inside the perimeter of this workspace."
            ),
            Button(
                _("Prepare a discovery"), lambda: session.go.emit("discovery", None), icon="play", kind="primary"
            ),
            Button(_("Import a file"), lambda: session.go.emit("reports", "import"), icon="import"),
            icon="devices",
        )
        self.body = Pane(column(bar, line(), self.table, gap=0))
        self.setLayout(column(self.body, self.empty, gap=0))
        session.search_changed.connect(self._filter)
        session.selection_changed.connect(self._selection)
        self._shortcuts: list[Button] = []

    def refresh(self) -> None:
        known = bool(self.session.data.devices)
        self.body.setVisible(known)
        self.empty.setVisible(not known)
        self._filter()

    def _filter(self) -> None:
        devices = self.session.data.devices
        shown = self.session.matching()
        self.table.set_rows(shown)
        self.count.setText(plural(len(devices), "{count} device", "{count} devices") if len(shown) == len(devices)
                           else _("{shown} of {total} devices", shown=len(shown), total=len(devices)))
        self._groups(devices)
        self._selection()

    def _groups(self, devices: list[Device]) -> None:
        """One click searches, built from what the inventory really holds."""
        for button in self._shortcuts:
            button.deleteLater()
        self._shortcuts = []
        presence = Counter(d.presence for d in devices)
        kinds = Counter(d.type for d in devices if d.type is not DeviceType.UNKNOWN)
        entries: list[tuple[str, int, str]] = []
        for state, query in ((Presence.NOT_OBSERVED, "status:not-observed"),
                             (Presence.UNREACHABLE, "status:unreachable")):
            if presence[state]:
                entries.append((_(state.label), presence[state], query))
        if latest := self.session.data.latest:
            since = parse(f"first:{latest}")
            if new := sum(map(since.device, devices)):
                entries.append((_("New at the last scan"), new, since.text))
        if unknown := sum(d.type is DeviceType.UNKNOWN for d in devices):
            entries.append((_("Not identified"), unknown, "type:unknown"))
        entries += [(_(kind.label), count, f"type:{kind.value}") for kind, count in kinds.most_common(5)]
        for text, count, query in entries:
            active = self.session.query.text == query
            button = Button(f"{text} {count}", lambda q=query, a=active: self.session.search(parse("" if a else q)),
                            kind="link", tooltip=query)
            button.setCheckable(True)
            button.setChecked(active)
            self.filters.addWidget(button)
            self._shortcuts.append(button)

    def _selection(self) -> None:
        current = self.table.current()
        if (current.id if current is not None else "") != self.session.selected:
            if self.session.selected:
                self.table.select(self.session.selected)
            else:
                self.table.clearSelection()

    def _actions(self, rows: list[Any], menu: QMenu) -> None:
        session = self.session
        ids = [d.id for d in rows]
        addresses = " ".join(ip for d in rows for ip in d.ips)
        menu.addAction(
            icons.icon("discovery", size=16), _("Scan again…"), lambda: session.go.emit("discovery", addresses)
        )
        if len(rows) == 1:
            menu.addAction(icons.icon("diagnostics", size=16), _("Diagnose…"),
                           lambda: session.go.emit("diagnostics", ("device", rows[0].ip)))
            menu.addAction(icons.icon("topology", size=16), _("Show on the map"),
                           lambda: session.go.emit("topology", ids[0]))
        menu.addSeparator()
        menu.addAction(icons.icon("tag", size=16), _("Add tags…"), lambda: self._tag(rows))
        menu.addAction(_("Declare known and expected"), lambda: session.change(
            lambda ws: [ws.inventory.set_manual(i, "approved", "yes") for i in ids], evaluate=True))
        menu.addAction(_("Remove from the inventory"), lambda: session.change(
            lambda ws: [ws.inventory.set_presence(i, Presence.REMOVED) for i in ids], evaluate=True))

    def _tag(self, rows: list[Device]) -> None:
        text, ok = QInputDialog.getText(self, _("Add tags"), _("Separated by commas"))
        tags = [t.strip() for t in text.split(",") if t.strip()]
        if ok and tags:
            self.session.change(lambda ws: [ws.inventory.set_tags(d.id, [*d.tags, *tags]) for d in rows],
                                evaluate=True)

    def receive(self, argument: Any) -> None:
        self.session.search(parse(str(argument)))
