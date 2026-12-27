"""Preferences of this user and settings of this workspace, each one applied as soon as it is changed."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QFileDialog,
    QListWidget,
    QMessageBox,
    QSpinBox,
    QSplitter,
    QStackedWidget,
    QWidget,
)

from ruxnetmap import config
from ruxnetmap.audit.rules import RULES
from ruxnetmap.core.i18n import LANGUAGES, N_, _
from ruxnetmap.core.process import find_tool
from ruxnetmap.scanners.nmap import DOWNLOAD
from ruxnetmap.ui import access
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session
from ruxnetmap.ui.theme import apply
from ruxnetmap.ui.widgets import (
    Button,
    KeyValues,
    Label,
    Notice,
    Pane,
    clear,
    column,
    heading,
    measured,
    row,
    scroll,
)

SECTIONS = (("appearance", N_("Appearance")), ("network", N_("Network and scans")),
            ("access", N_("Equipment access")), ("tools", N_("External tools")), ("audit", N_("Audit")),
            ("data", N_("Data and retention")), ("privacy", N_("Privacy")))


class Settings(Page):
    id, title, icon = "settings", N_("Settings"), "settings"
    with_panel = False

    def __init__(self, session: Session):
        super().__init__(session)
        self.sections = QListWidget()
        for _key, text in SECTIONS:
            self.sections.addItem(_(text))
        self.sections.setMinimumWidth(190)
        self.sections.setProperty("menu", True)
        self.stack = QStackedWidget()
        self.bodies: dict[str, Any] = {}
        for key, _text in SECTIONS:
            body = column(margins=(24, 18, 24, 24), gap=8)
            area = QWidget()
            area.setLayout(body)
            self.bodies[key] = body
            self.stack.addWidget(scroll(measured(area)))
        self.sections.currentRowChanged.connect(self.stack.setCurrentIndex)
        self.sections.setCurrentRow(0)
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setHandleWidth(1)
        split.addWidget(Pane(column(self.sections, margins=(0, 10, 0, 0))))
        split.addWidget(Pane(column(self.stack)))
        split.setSizes([210, 900])
        split.setStretchFactor(1, 1)
        self.setLayout(column(split, gap=0))
        session.tools_changed.connect(self._changed)

    def refresh(self) -> None:
        for key, _text in SECTIONS:
            body = self.bodies[key]
            clear(body)
            for item in getattr(self, f"_{key}")():
                if isinstance(item, int):
                    body.addSpacing(item)
                elif isinstance(item, QWidget):
                    body.addWidget(item)
                else:
                    body.addLayout(item)
            body.addStretch(1)

    def receive(self, argument: Any) -> None:
        names = [k for k, _t in SECTIONS]
        if argument in names:
            self.sections.setCurrentRow(names.index(argument))

    # Appearance

    def _appearance(self) -> list[Any]:
        prefs = self.session.prefs
        look = _choice((("system", _("As the system")), ("dark", _("Dark")), ("light", _("Light"))), prefs["theme"],
                       lambda key: self._look(theme=key))
        size = QSpinBox()
        size.setRange(7, 16)
        size.setSuffix(" pt")
        size.setValue(prefs["font_points"])
        size.valueChanged.connect(lambda value: self._look(font_points=value))
        rows = _choice((("compact", _("Compact")), ("comfortable", _("Comfortable"))), prefs["rows"],
                       lambda key: self._look(rows=key))
        language = _choice((("", _("As the system")), *LANGUAGES.items()), prefs["language"], self._language)
        return [heading(_("Appearance"), 2.5), 4, KeyValues([
            (_("Theme"), look), (_("Size of the texts"), size), (_("Lines of the tables"), rows),
            (_("Language"), language)], width=170)]

    def _look(self, **values: Any) -> None:
        for key, value in values.items():
            self.session.prefs[key] = value
        app = QApplication.instance()
        if isinstance(app, QApplication):
            apply(app, self.session.prefs["theme"], self.session.prefs["font_points"])

    def _language(self, key: str) -> None:
        self.session.prefs["language"] = key
        self.session.message.emit("info", _("The language changes at the next start."))

    # Network

    def _network(self) -> list[Any]:
        session, ws = self.session, self.session.ws
        items: list[Any] = [heading(_("Network and scans"), 2.5)]
        if ws is None:
            return [*items, Label(_("Open a workspace first."), tone="muted")]
        links = _choice([("", _("Chosen automatically")), *((i.name, f"{i.title}  " + ", ".join(
            str(a) for a in i.addresses if not a.ip.is_link_local)) for i in session.interfaces if i.up)],
            ws.setting("interface"), self._interface)
        fields: list[tuple[str, Any]] = [(_("Interface"), links)]
        for key, title, low, high, suffix in (
                ("rate", _("Packets per second"), 1, config.MAX_RATE, ""),
                ("workers", _("Simultaneous tasks"), 1, config.MAX_WORKERS, ""),
                ("timeout_ms", _("Wait for an answer"), config.MIN_TIMEOUT_MS, config.MAX_TIMEOUT_MS, " ms"),
                ("max_targets", _("Most addresses in one scan"), 1, config.MAX_TARGETS, "")):
            fields.append((title, self._number(key, low, high, suffix)))
        items += [Label(_("These limits belong to the workspace {name}. A scan can lower them, never exceed them.",
                          name=ws.name), tone="muted", wrap=True), 4, KeyValues(fields, width=200), 12,
                  heading(_("Perimeter"), 0.5),
                  Label("\n".join(f"{e.network}  {e.label}" + (f"  ({_('excluded')})" if e.excluded else "")
                                  for e in ws.scope().entries) or _("No network declared"), select=True),
                  row(Button(_("Change the perimeter…"), session.ask_perimeter.emit, icon="edit"), None)]
        if session.interface is not None and session.net is not None:
            items += [12, heading(_("Reference configuration"), 0.5), Label(_(
                "Record the network configuration of this computer when everything works. The assistant then "
                "reports any difference."), tone="muted", wrap=True),
                row(Button(_("Record the present configuration"), self._reference), Label(
                    _("Recorded on {date}", date=str(ws.setting("network_reference").get("at", ""))[:10])
                    if ws.setting("network_reference") else "", tone="muted"), None, gap=10)]
        return items

    def _interface(self, name: str) -> None:
        if self.session.ws is not None:
            self.session.ws.set_setting("interface", name)
            self.session.tools_changed.emit()

    def _number(self, key: str, low: int, high: int, suffix: str = "") -> QSpinBox:
        ws = self.session.ws
        found = QSpinBox()
        found.setRange(low, high)
        found.setSuffix(suffix)
        found.setGroupSeparatorShown(True)
        found.setValue(int(ws.setting(key)) if ws is not None else low)
        found.setKeyboardTracking(False)
        found.valueChanged.connect(lambda value: ws.set_setting(key, value) if ws is not None else None)
        return found

    def _reference(self) -> None:
        from ruxnetmap.diagnostics.bench import Bench
        from ruxnetmap.diagnostics.network import record_reference
        session = self.session
        if session.ws is not None and session.net is not None:
            record_reference(Bench(session.net, session.interface), session.ws)
            self.refresh()

    # Equipment

    def _access(self) -> list[Any]:
        ws = self.session.ws
        if ws is None:
            return [heading(_("Equipment access"), 2.5), Label(_("Open a workspace first."), tone="muted")]
        return access.section(ws, self.window(), self.refresh)

    # Tools

    def _tools(self) -> list[Any]:
        session = self.session
        nmap = session.nmap
        items: list[Any] = [heading(_("External tools"), 2.5), Label(_(
            "Rux-NetMap works without them and never installs them. It starts the versions already present on this "
            "computer."), tone="muted", wrap=True), 6]
        if nmap is None:
            items += [heading("Nmap", 0.5), Notice(_(
                "Not found. Without Nmap, versions and systems are less precise."), "info",
                (_("Official site"), lambda: QDesktopServices.openUrl(QUrl(DOWNLOAD))))]
        else:
            items += [
                heading("Nmap", 0.5),
                KeyValues(
                    [
                        (_("Version"), nmap.version),
                        (_("Program"), str(nmap.path)),
                        (_("Packet driver"), nmap.driver or "-"),
                        (
                            _("Raw packets"),
                            _("Available") if nmap.raw else _("Not available with the present rights"),
                        ),
                        (_("IPv6"), _("Available") if nmap.ipv6 else _("Not available")),
                    ],
                    width=170,
                ),
            ]
            if nmap.problem is not None:
                items.append(Notice(nmap.problem, "warn"))
        for name, title, use in (("dumpcap", "dumpcap", _("Captures of the traffic")),
                                 ("tshark", "TShark", _("Captures of the traffic, when dumpcap is missing")),
                                 ("iperf3", "iPerf3", _("Throughput between two computers you control"))):
            path = find_tool(name)
            items += [10, heading(title, 0.5), Label(f"{use}. " + (str(path) if path else _("Not installed")),
                                                     tone="" if path else "muted", wrap=True, select=True)]
        items += [12, row(Button(_("Look again"), self._look_again, icon="refresh"), None)]
        return items

    def _look_again(self) -> None:
        self.session.read_interfaces()
        self.session.detect_tools()

    # Audit

    def _audit(self) -> list[Any]:
        ws = self.session.ws
        items: list[Any] = [heading(_("Audit"), 2.5)]
        if ws is None:
            return [*items, Label(_("Open a workspace first."), tone="muted")]
        items += [KeyValues([(_("Warn before the end of a certificate"), self._number(
            "certificate_days", 1, 365, " " + _("days")))], width=260), 12,
            heading(_("Rules evaluated in this workspace"), 0.5), Label(_(
                "A rule that is not relevant for this site can be left out. Its findings are then resolved."),
                tone="muted", wrap=True)]
        disabled = set(ws.setting("audit_disabled"))
        for rule in sorted(RULES.values(), key=lambda r: (r.kind, -r.severity.rank, r.id)):
            box = QCheckBox(_(rule.title).replace("{", "").replace("}", ""))
            box.setChecked(rule.id not in disabled)
            box.setToolTip(rule.id)
            box.toggled.connect(lambda on, name=rule.id: self._rule(name, on))
            items.append(box)
        return items

    def _rule(self, name: str, on: bool) -> None:
        ws = self.session.ws
        if ws is not None:
            disabled = set(ws.setting("audit_disabled")) - {name} | (set() if on else {name})
            self.session.change(lambda w: w.set_setting("audit_disabled", sorted(disabled)), evaluate=True)

    # Data

    def _data(self) -> list[Any]:
        ws = self.session.ws
        items: list[Any] = [heading(_("Data and retention"), 2.5), KeyValues([
            (_("Folder"), str(config.data_dir()))], width=170),
            row(Button(_("Open the folder"), lambda: QDesktopServices.openUrl(
                QUrl.fromLocalFile(str(config.data_dir()))), icon="external"), None)]
        if ws is None:
            return items
        items += [12, heading(_("Workspace {name}", name=ws.name), 0.5), Label(_(
            "Nothing is deleted before the limits you choose. Zero keeps everything."), tone="muted", wrap=True),
            KeyValues([(_("Keep the scans"), self._number("keep_days", 0, 3650, " " + _("days"))),
                       (_("Keep the measurements and alerts"), self._number("keep_samples_days", 0, 3650,
                                                                            " " + _("days"))),
                       (_("Keep the captures"), self._number("keep_captures_days", 0, 3650, " " + _("days"))),
                       (_("Copies of the inventory"), self._number("keep_snapshots", 2, 1000))], width=200), 8,
            row(Button(_("Export the workspace…"), self._export, icon="export"),
                Button(_("Move it to the trash…"), self._discard, icon="delete", kind="danger"), None, gap=8)]
        return items

    def _export(self) -> None:
        ws, stores = self.session.ws, self.session.stores
        if ws is None:
            return
        name, _kind = QFileDialog.getSaveFileName(self, _("Export the workspace"), f"{ws.name}.zip",
                                                  _("Archive") + " (*.zip)")
        if name:
            self.session.start(_("Export"), lambda _job: stores.export(ws, Path(name)), done=lambda path:
                               self.session.message.emit("ok", _("Workspace exported: {path}", path=path)))

    def _discard(self) -> None:
        ws, session = self.session.ws, self.session
        if ws is None:
            return
        answer = QMessageBox.question(self, _("Move the workspace to the trash"), _(
            "Move {name} to the trash folder of Rux-NetMap? Its files stay on this computer until you erase them "
            "yourself.", name=ws.name))
        if answer == QMessageBox.StandardButton.Yes:
            session.discard()

    # Privacy

    def _privacy(self) -> list[Any]:
        texts = (
            _("Everything is stored on this computer. There is no account, no telemetry, no automatic update."),
            _(
                "Rux-NetMap contacts the networks of your perimeter when you confirm a scan or a diagnostic, and "
                "the publishers of public vulnerability lists when you ask for a download."
            ),
            _("Private names and addresses are never sent to a public DNS server."),
            _(
                "The passwords of the equipment go to the credential store of the system, or stay in memory. They "
                "are never written in the database, the logs or the exports."
            ),
        )
        return [heading(_("Privacy"), 2.5), *(Label(text, wrap=True) for text in texts)]


def _choice(options: Any, current: str, action: Callable[[str], Any]) -> QComboBox:
    found = QComboBox()
    for key, text in options:
        found.addItem(text, key)
    found.setCurrentIndex(max(0, found.findData(current)))
    found.activated.connect(lambda _i: action(found.currentData()))
    return found
