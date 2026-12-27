"""Every service of the network in one table: who offers SSH, what is encrypted, what is new."""
from __future__ import annotations

from typing import Any, NamedTuple

from PySide6.QtWidgets import QMenu

from ruxnetmap.core import words
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Device, Service, sort_ip
from ruxnetmap.core.model import PortState, level_for
from ruxnetmap.core.query import Query, parse
from ruxnetmap.ui import icons
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import Button, Empty, Label, Pane, column, line, row


class Entry(NamedTuple):
    device: Device
    service: Service


def _encryption(entry: Entry) -> str:
    versions = (entry.service.tls or {}).get("versions") or ()
    return ", ".join(versions) if versions else (_("Yes") if entry.service.encrypted else "")


def _until(entry: Entry) -> str:
    certificate = (entry.service.tls or {}).get("certificate") or {}
    return str(certificate.get("not_after") or "")[:10]


def _details(entry: Entry) -> str:
    service = entry.service
    lines = [f"{service.key} {service.name} {service.software}".strip(),
             str(words.origin(service.source, service.method))]
    lines += [str(service.details[k]) for k in ("http_title", "banner") if service.details.get(k)]
    return "\n".join(lines)


COLUMNS = [
    Column("port", N_("Port"), lambda e: e.service.key, "text", 90, lambda e: (e.service.port, e.service.proto)),
    Column("name", N_("Service"), lambda e: e.service.name, "text", 120, tip=_details),
    Column("software", N_("Software"), lambda e: e.service.software, "text", 210, tip=_details),
    Column("device", N_("Device"), lambda e: e.device, "device", 200, lambda e: e.device.title.casefold()),
    Column("ip", N_("Address"), lambda e: next(iter(e.service.addresses), e.device.ip), "text", 118,
           lambda e: sort_ip(next(iter(e.service.addresses), e.device.ip) or "0.0.0.0")),   # noqa: S104
    Column("state", N_("State"), lambda e: _(e.service.state.label), "text", 90),
    Column("tls", N_("Encryption"), _encryption, "text", 130),
    Column("certificate", N_("Certificate until"), _until, "text", 118),
    Column("level", N_("Identification"), lambda e: level_for(e.service.score), "level", 130,
           lambda e: e.service.score),
    Column("first", N_("First seen"), lambda e: local_time(e.service.first_seen), "text", 134,
           lambda e: e.service.first_seen, muted=True),
    Column("last", N_("Last seen"), lambda e: local_time(e.service.last_seen), "text", 134,
           lambda e: e.service.last_seen, hidden=True, muted=True),
]


class Services(Page):
    id, title, icon = "services", N_("Services"), "services"
    with_search = True

    def __init__(self, session: Session):
        super().__init__(session)
        self.table = Table("services", COLUMNS, lambda e: (e.device.id, e.service.key), session.prefs, sort="port",
                           empty=N_("No service matches this search."), menu=self._actions)
        self.table.chosen.connect(lambda e: session.select(e.device.id) if e is not None else None)
        self.count = Label("", tone="muted")
        self.filters = row(gap=2)
        self._shortcuts: list[Button] = []
        self.closed = Button(_("Closed ones too"), self._filter, kind="link", checkable=True)
        bar = Pane(row(self.count, 10, self.filters, None, self.closed, margins=(16, 5, 12, 5)))
        self.empty = Empty(_("No service yet"), _(
            "Standard Inventory tests the usual ports of each device found and reads what the services announce."),
            Button(_("Prepare a scan"), lambda: session.go.emit("discovery", None), icon="play", kind="primary"),
            icon="services")
        self.body = Pane(column(bar, line(), self.table, gap=0))
        self.setLayout(column(self.body, self.empty, gap=0))
        session.search_changed.connect(self._filter)

    def refresh(self) -> None:
        known = any(d.services for d in self.session.data.devices)
        self.body.setVisible(known)
        self.empty.setVisible(not known)
        if known:
            self._filter()

    def _groups(self) -> list[tuple[str, str]]:
        """Questions an administrator asks often. Each one is a search that can be refined."""
        found = [("SSH", "service:ssh"), (_("Web"), "service:http*"), (_("Encrypted"), "service:tls"),
                 (_("File sharing"), "port:139,445,548,2049"), (_("Unknown version"), "version:unknown")]
        if latest := self.session.data.latest:
            found.append((_("New at the last scan"), f"opened:{latest}"))
        return found

    def _filter(self, *_args: Any) -> None:
        query = self.session.query
        states = {PortState.OPEN} | ({PortState.CLOSED, PortState.FILTERED, PortState.OPEN_FILTERED,
                                      PortState.UNKNOWN} if self.closed.isChecked() else set())
        everything = [Entry(d, s) for d in self.session.data.devices for s in d.services if s.state in states]
        shown = self._shown(everything, query)
        self.table.set_rows(shown)
        self.count.setText(plural(len(everything), "{count} service", "{count} services")
                           if len(shown) == len(everything)
                           else _("{shown} of {total} services", shown=len(shown), total=len(everything)))
        for button in self._shortcuts:
            button.deleteLater()
        self._shortcuts = []
        for text, search in self._groups():
            question = parse(search)
            count = sum(question.service(e.device, e.service) for e in everything)
            if not count:
                continue
            active = query.text == search
            button = Button(
                f"{text} {count}",
                lambda q=search, a=active: self.session.search(parse("" if a else q)),
                kind="link",
                tooltip=search,
                checkable=True,
            )
            button.setChecked(active)
            self.filters.addWidget(button)
            self._shortcuts.append(button)

    def _shown(self, entries: list[Entry], query: Query) -> list[Entry]:
        return [e for e in entries if query.service(e.device, e.service)] if query.text else entries

    def _actions(self, rows: list[Any], menu: QMenu) -> None:
        device, service = rows[0]
        go = self.session.go.emit
        address = next(iter(service.addresses), device.ip)
        if len(rows) == 1:
            menu.addAction(icons.icon("diagnostics", size=16), _("Test this service…"),
                           lambda: go("diagnostics", ("application", f"{address}:{service.port}")))
            menu.addAction(icons.icon("devices", size=16), _("Show the device"), lambda: go("devices", device.ip))
            menu.addAction(icons.icon("search", size=16), _("Search the same service"),
                           lambda: self.session.search(parse(f"service:{service.name or 'unknown'}")))

    def receive(self, argument: Any) -> None:
        self.session.search(parse(str(argument)))
