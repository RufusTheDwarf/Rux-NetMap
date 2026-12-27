"""Main window: menus, search, pages, device panel and title block."""
from __future__ import annotations

import base64
from typing import Any

from PySide6.QtCore import QByteArray, QSize, Qt, QTimer, QUrl
from PySide6.QtGui import QAction, QActionGroup, QDesktopServices, QKeySequence
from PySide6.QtWidgets import (
    QApplication,
    QHBoxLayout,
    QMainWindow,
    QMenu,
    QMessageBox,
    QSizePolicy,
    QSplitter,
    QStackedWidget,
    QWidget,
)

from ruxnetmap import config
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.monitoring.model import Alert
from ruxnetmap.ui import icons
from ruxnetmap.ui.dialogs import About, Shortcuts, WorkspaceDialog, choose_workspace
from ruxnetmap.ui.navigation import Field, Navigation, TitleBlock
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.pages import PAGES
from ruxnetmap.ui.panel import DevicePanel
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.theme import apply, theme
from ruxnetmap.ui.widgets import Button, Elided, IconButton, Notice, Pane, SearchBox, clear, column, line, row


class Window(QMainWindow):
    def __init__(self, session: Session):
        super().__init__()
        self.session = session
        self.prefs = session.prefs
        self.setWindowTitle(config.APP)
        self.setMinimumSize(860, 560)
        self.pages: dict[str, Page] = {}
        self._closing = self._forced = False
        self.stack = QStackedWidget()
        self.navigation = Navigation([(p.id, p.title, p.icon) for p in PAGES])
        self.navigation.chosen.connect(self.show_page)
        self.panel = DevicePanel(session)
        self.title = Elided("", bold=True, size=3)
        self.search = SearchBox(devices=lambda: session.data.devices)
        self.search.setMinimumWidth(240)
        self.search.setMaximumWidth(560)
        self.search.searched.connect(self._searched)
        self.scan_button = Button(_("New scan"), lambda: self.show_page("discovery"), icon="play", kind="primary")
        self.stop_button = Button(_("Stop"), session.stop_scan, icon="stop", kind="danger")
        self.panel_button = IconButton("panel", _("Show the panel of the device"), self._show_panel,
                                       checkable=True, shortcut="F4")
        bar = Pane(row(self.title, self.search, self.scan_button, self.stop_button, self.panel_button,
                       margins=(16, 7, 10, 7), gap=8))
        bar.setSizePolicy(QSizePolicy.Policy.Preferred, QSizePolicy.Policy.Fixed)
        layout = bar.layout()
        assert isinstance(layout, QHBoxLayout)
        layout.setStretch(0, 3)
        layout.setStretch(1, 5)
        self.notices = column(gap=0)
        self.synthetic = Notice(_("Demonstration: every device and every result of this workspace is invented."),
                                "warn", (_("New workspace…"), self.new_workspace))
        self.synthetic.hide()
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setHandleWidth(1)
        self.splitter.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Expanding)
        self.splitter.setChildrenCollapsible(False)
        self.splitter.addWidget(self.stack)
        self.splitter.addWidget(self.panel)
        self.splitter.setStretchFactor(0, 1)
        self.splitter.setStretchFactor(1, 0)
        self.block = TitleBlock([
            Field("workspace", N_("Workspace"), stretch=4), Field("scope", N_("Perimeter"), stretch=5),
            Field("vantage", N_("Seen from"), stretch=5),
            Field("last", N_("Last observation"), stretch=5), Field("task", N_("Activity"), stretch=6),
            Field("tools", "Nmap", stretch=3)])
        self.block.clicked.connect(self._block_clicked)
        center = QWidget()
        center.setLayout(
            column(
                row(
                    self.navigation, column(bar, line(), self.synthetic, self.notices, self.splitter, gap=0), gap=0
                ),
                self.block,
                gap=0,
            )
        )
        self.setCentralWidget(center)
        self._menus()
        session.workspace_changed.connect(self._workspace)
        session.data_changed.connect(self._data)
        session.search_changed.connect(lambda: self._show_query(session.query.text))
        session.jobs_changed.connect(self._activity)
        session.tools_changed.connect(self._status)
        session.scan_started.connect(self._activity)
        session.scan_progress.connect(lambda _progress: self._activity())
        session.scan_finished.connect(self._scan_finished)
        session.message.connect(self.notify)
        session.go.connect(self.open_page)
        session.ask_perimeter.connect(self.edit_workspace)
        session.watcher.changed.connect(self._counts)
        session.watcher.alerted.connect(self._alerted)
        self.panel_button.setChecked(self.prefs["panel"])
        self._restore()
        self._workspace()
        self.show_page(self.prefs["last_page"])

    # Menus. Every command of the window is reachable from here, with its shortcut.

    def _menus(self) -> None:
        def add(menu: QMenu, text: str, action: Any, keys: str = "", icon: str = "", tip: str = "") -> QAction:
            found = menu.addAction(text)
            if keys:
                found.setShortcut(QKeySequence(keys))
            if icon:
                found.setIcon(icons.icon(icon, size=16))
            if tip:
                found.setStatusTip(tip)
            found.triggered.connect(lambda *_: action())
            return found
        bar = self.menuBar()
        menu = bar.addMenu(_("&Workspace"))
        add(menu, _("New workspace…"), self.new_workspace, "Ctrl+N", "add")
        add(menu, _("Open a workspace…"), self.open_workspace, "Ctrl+O", "open")
        add(menu, _("Name, networks and perimeter…"), self.edit_workspace, "Ctrl+E", "edit")
        add(menu, _("Open the demonstration"), self.session.demonstrate)
        menu.addSeparator()
        add(menu, _("Import…"), lambda: self.open_page("reports", "import"), "Ctrl+I", "import")
        add(menu, _("Export…"), lambda: self.open_page("reports", "export"), "Ctrl+Shift+E", "export")
        add(menu, _("Report…"), lambda: self.open_page("reports", "report"), "Ctrl+P", "reports")
        menu.addSeparator()
        add(menu, _("Back up this workspace"), self._backup)
        add(menu, _("Open the data folder"), lambda: QDesktopServices.openUrl(
            QUrl.fromLocalFile(str(config.data_dir()))), icon="external")
        menu.addSeparator()
        add(menu, _("Quit"), self.close, "Ctrl+Q")

        menu = bar.addMenu(_("&Scan"))
        add(menu, _("Prepare a scan"), lambda: self.show_page("discovery"), "F5", "play")
        self.stop_action = add(menu, _("Stop the scan"), self.session.stop_scan, "Shift+F5", "stop")
        menu.addSeparator()
        add(menu, _("Scan the selected device again…"), self._rescan)

        menu = bar.addMenu(_("&Tools"))
        add(menu, _("Troubleshooting assistant"), lambda: self.open_page("diagnostics", "assistant"), "Ctrl+D",
            "diagnostics")
        add(menu, _("Single measurements"), lambda: self.open_page("diagnostics", "tools"))
        add(menu, _("Monitoring"), lambda: self.open_page("diagnostics", "monitoring"), icon="watch")
        add(menu, _("Measure a throughput…"), lambda: self.open_page("diagnostics", "throughput"), icon="gauge")
        menu.addSeparator()
        add(menu, _("Open a capture…"), lambda: self.open_page("traffic", "open"), icon="traffic")
        add(menu, _("Record a capture…"), lambda: self.open_page("traffic", "record"))
        menu.addSeparator()
        add(menu, _("Evaluate the findings again"), self._evaluate, "Ctrl+Shift+R", "security")
        add(menu, _("Policies"), lambda: self.open_page("security", "policies"))
        add(menu, _("Vulnerability data"), lambda: self.open_page("security", "data"))

        menu = bar.addMenu(_("&View"))
        for number, page in enumerate(PAGES):
            keys = "Ctrl+," if page.id == "settings" else f"Ctrl+{(number + 1) % 10}"
            add(menu, _(page.title), lambda p=page.id: self.show_page(p), keys, page.icon)
        menu.addSeparator()
        add(menu, _("Search"), self._focus_search, "Ctrl+F", "search")
        panel = add(menu, _("Device panel"), self.panel_button.toggle)
        panel.setText(_("Device panel") + "\tF4")
        self.full = add(menu, _("Full screen"), self.toggle_full_screen, "F11")
        menu.addSeparator()
        appearance = menu.addMenu(_("Appearance"))
        group = QActionGroup(self)
        for key, text in (("system", _("As the system")), ("dark", _("Dark")), ("light", _("Light"))):
            choice = appearance.addAction(text)
            choice.setCheckable(True)
            choice.setChecked(self.prefs["theme"] == key)
            choice.triggered.connect(lambda _on, k=key: self.set_theme(k))
            group.addAction(choice)

        menu = bar.addMenu(_("&Help"))
        add(menu, _("Keyboard shortcuts"), lambda: Shortcuts(self).exec(), "F1")
        add(menu, _("Documentation"), lambda: QDesktopServices.openUrl(QUrl(config.PROJECT_URL + "#readme")),
            icon="external")
        add(menu, _("Open the log"), lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(
            str(config.data_dir() / "logs"))))
        menu.addSeparator()
        add(menu, _("About Rux-NetMap"), lambda: About(self).exec(), icon="info")

    # Pages

    def show_page(self, page_id: str) -> None:
        kind = next((p for p in PAGES if p.id == page_id), PAGES[0])
        if kind.id not in self.pages:
            self.pages[kind.id] = kind(self.session)
            self.stack.addWidget(self.pages[kind.id])
        self.stack.setCurrentWidget(self.pages[kind.id])
        self.navigation.choose(kind.id)
        self.title.setText(_(kind.title))
        self.prefs.later("last_page", kind.id)
        self.search.setVisible(kind.with_search)
        self.scan_button.setVisible(kind.id != "discovery")       # This page has its own.
        self._fit_panel()

    def open_page(self, page_id: str, argument: Any = None) -> None:
        if page_id == "new":
            self.new_workspace()
            return
        self.show_page(page_id)
        if argument is not None:
            self.pages[page_id].receive(argument)

    # Search

    def _searched(self, query: Any) -> None:
        self.session.search(query)
        if query.text and self.navigation.current in ("dashboard", "security"):
            self.show_page("devices")
            self.search.setFocus()

    def _show_query(self, text: str) -> None:
        if self.search.text() != text:
            self.search.set_query(text)

    def _focus_search(self) -> None:
        if not self.search.isVisible():
            self.show_page("devices")
        self.search.setFocus()
        self.search.selectAll()

    # Device panel

    def _show_panel(self, on: bool) -> None:
        self.prefs["panel"] = on
        self._fit_panel()

    def _fit_panel(self) -> None:
        """The panel leaves the place to the pages that do not need it, and to narrow windows."""
        page = self.pages.get(self.navigation.current)
        wanted = page is not None and page.with_panel
        self.panel_button.setVisible(wanted)
        self.panel.setVisible(wanted and self.prefs["panel"] and self.width() >= 1020)

    def _rescan(self) -> None:
        device = self.session.device()
        if device is None or not device.ips:
            self.notify("info", _("Select a device first."))
            return
        self.open_page("discovery", " ".join(device.ips))

    # Workspace

    def new_workspace(self) -> None:
        dialog = WorkspaceDialog(self.session, None, self)
        if dialog.exec() and dialog.result_ is not None:
            self.session.open(dialog.result_)

    def edit_workspace(self) -> None:
        if self.session.ws is not None and WorkspaceDialog(self.session, self.session.ws, self).exec():
            self.session.workspace_changed.emit()
            self.session.refresh()

    def open_workspace(self) -> None:
        if (found := choose_workspace(self.session, self)) is not None:
            self.session.open(found)

    def _backup(self) -> None:
        ws = self.session.ws
        if ws is not None:
            self.session.start(_("Backup"), lambda _job: ws.backup(), done=lambda path: self.notify(
                "ok", _("Backup written: {path}", path=path)))

    def _evaluate(self) -> None:
        self.session.change(lambda _ws: None, evaluate=True)

    def _workspace(self) -> None:
        ws = self.session.ws
        self.setWindowTitle(f"{ws.name} - {config.APP}" if ws is not None else config.APP)
        self.synthetic.setVisible(ws is not None and ws.synthetic)
        self._data()

    def _data(self) -> None:
        self._counts()
        self._status()

    def _counts(self) -> None:
        data, t = self.session.data, theme()
        opened = [f for f in data.open_findings() if f.kind != "vulnerability"]
        worst = {str(f.severity) for f in opened}
        ink = next((getattr(t, s) for s in ("critical", "high") if s in worst), "")
        self.navigation.set_counts({"devices": (len(data.devices), ""), "security": (len(opened), ink),
                                    "diagnostics": (self.session.watcher.data.unseen, t.high)})

    def _alerted(self, alert: Alert) -> None:
        """Shown here, and on the taskbar when another program is in front. No sound is needed to notice it."""
        self.notify("ok" if alert.state is Verdict.OK else "alert", alert.text)
        QApplication.alert(self)

    # Title block

    def _status(self) -> None:
        session, block = self.session, self.block
        ws, data = session.ws, session.data
        if ws is None:
            for field in ("workspace", "scope", "vantage", "last"):
                block.show_field(field, "-")
        else:
            block.show_field("workspace", ws.name, detail=ws.description or ws.name)
            networks = [e for e in ws.scope().entries if not e.excluded]
            names = ", ".join(str(e.network) for e in networks)
            block.show_field("scope", names if len(networks) < 3 else plural(
                len(networks), "{count} network", "{count} networks"), detail=names,
                tone="" if networks else "warn")
            if not networks:
                block.show_field("scope", _("No network declared"), tone="warn")
            last = data.last_run
            block.show_field("last", local_time(last.finished_at) if last else _("No scan yet"),
                             detail=last.title if last else "", tone="" if last else "muted")
            link = session.interface
            address = next((str(a) for a in link.addresses if a.version == 4), str(link.addresses[0])) \
                if link and link.addresses else ""
            block.show_field("vantage", f"{address}  {link.name}" if link else _("No active interface"),
                             detail=link.title if link else session.net_problem, tone="" if link else "warn")
        nmap = session.nmap
        if not session.nmap_known:
            block.show_field("tools", "…", tone="muted")
        elif nmap is None:
            block.show_field("tools", _("Not installed"), tone="muted",
                             detail=_("Rux-NetMap uses its own probes. Nmap adds versions, systems and scripts."))
        else:
            block.show_field("tools", nmap.version, detail=str(nmap.path) + (f"\n{nmap.problem}" if nmap.problem
                                                                            else ""),
                             tone="warn" if nmap.problem else "")
        self._activity()

    def _activity(self) -> None:
        session = self.session
        scanning = session.scan is not None
        self.stop_button.setVisible(scanning)
        self.scan_button.setVisible(not scanning)
        self.stop_action.setEnabled(scanning)
        if scanning and session.progress is not None:
            p = session.progress
            done = f" {p.done}/{p.total}" if p.total else ""
            self.block.show_field("task", f"{p.phase}{done}", detail=p.detail, tone="accent", part=p.fraction)
            return
        busy = session.busy
        if not busy:
            self.block.show_field("task", _("Ready"), tone="muted")
            return
        job = busy[-1]
        text = f"{job.title}: {job.text}" if job.text else job.title
        more = plural(len(busy) - 1, "{count} other task", "{count} other tasks") if len(busy) > 1 else ""
        self.block.show_field("task", text + (f" (+{len(busy) - 1})" if more else ""), detail=f"{text}\n{more}",
                              tone="accent", part=max(0.0, job.part))
        if not getattr(job, "watched", False):
            job.watched = True          # type: ignore[attr-defined]
            job.progress.connect(lambda *_: self._activity())

    def _block_clicked(self, field: str) -> None:
        if field in ("workspace", "scope"):
            self.edit_workspace()
        elif field == "vantage":
            self.open_page("settings", "network")
        elif field == "last":
            self.show_page("history")
        elif field == "tools":
            self.open_page("settings", "tools")
        elif field == "task":
            self.show_page("discovery") if self.session.scan is not None else self._jobs_menu()

    def _jobs_menu(self) -> None:
        if not self.session.busy:
            return
        menu = QMenu(self)
        for job in self.session.busy:
            menu.addAction(icons.icon("stop", size=16), _("Stop: {task}", task=job.title), job.stop)
        menu.exec(self.cursor().pos())

    def _force(self) -> None:
        """A tool that does not stop must not prevent the window from closing."""
        self._forced = True
        self.close()

    def _scan_finished(self, outcome: Any) -> None:
        self._activity()
        if self._closing:
            QTimer.singleShot(0, self.close)
        if outcome is None:
            return
        if outcome.reason is not None:
            self.notify("warn", outcome.reason)
        QApplication.alert(self)

    # Messages

    def notify(self, kind: str, text: str | Message) -> None:
        """Displayed under the search bar. Confirmations disappear by themselves, problems stay."""
        if self.notices.count() > 2:
            item = self.notices.takeAt(0)
            if item is not None and (old := item.widget()) is not None:
                old.deleteLater()
        found = Notice(text, kind, (_("Close"), lambda: self._dismiss(found)))
        self.notices.addWidget(found)
        if kind in ("ok", "info"):
            QTimer.singleShot(6000, found, lambda: self._dismiss(found))

    def _dismiss(self, notice: Notice) -> None:
        self.notices.removeWidget(notice)
        notice.hide()
        notice.deleteLater()

    # Window

    def set_theme(self, choice: str) -> None:
        self.prefs["theme"] = choice
        app = QApplication.instance()
        assert isinstance(app, QApplication)
        apply(app, choice)

    def toggle_full_screen(self) -> None:
        self.showNormal() if self.isFullScreen() else self.showFullScreen()

    def _restore(self) -> None:
        saved = self.prefs["geometry"]
        if not saved or not self.restoreGeometry(QByteArray(base64.b64decode(saved))):
            screen = self.screen()          # None when a remote session was cut
            free = screen.availableGeometry().size() if screen is not None else QSize(1600, 1000)
            self.resize(min(1440, round(free.width() * 0.9)), min(900, round(free.height() * 0.9)))
        sizes = self.prefs["splitters"].get("main")
        self.splitter.setSizes(sizes if sizes and len(sizes) == 2 else [1000, 380])

    def resizeEvent(self, event) -> None:
        super().resizeEvent(event)
        wide = self.width() >= 1120
        self.navigation.set_wide(wide)
        self._fit_panel()

    def closeEvent(self, event) -> None:
        if self.session.scan is not None and not self._forced:
            event.ignore()
            if not self._closing:
                answer = QMessageBox.question(self, config.APP, _(
                    "A scan is running. Stop it and quit? What was already found is kept."))
                if answer == QMessageBox.StandardButton.Yes:
                    self._closing = True
                    self.session.stop_scan()
                    self.notify("info", _("The scan is stopping. The window closes when its results are saved."))
                    QTimer.singleShot(20_000, self._force)
            return
        self.prefs.later("geometry", base64.b64encode(self.saveGeometry().data()).decode("ascii"))
        self.prefs.later("splitters", {**self.prefs["splitters"], "main": self.splitter.sizes()})
        self.prefs.save()
        clear(self.notices)
        self.session.close()
        super().closeEvent(event)
