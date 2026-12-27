"""Live captures: what is recorded is chosen and read before it starts, and always has an end."""
from __future__ import annotations

from collections.abc import Callable
from pathlib import Path
from typing import Any

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QCheckBox, QComboBox, QLineEdit, QMenu, QWidget

from ruxnetmap.capture import live
from ruxnetmap.capture.live import CapturePlan, CaptureTool, Stored
from ruxnetmap.core import words
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, _
from ruxnetmap.net.base import Interface
from ruxnetmap.storage.workspace import Workspace
from ruxnetmap.ui import icons
from ruxnetmap.ui.dialogs import Dialog
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import Button, KeyValues, Label, Notice, clear, column, row

DURATIONS = (30, 60, 300, 900, 3600, 6 * 3600)
SIZES = (10, 50, 200, 1000)          # megabytes
PARTS = 4                            # files of a capture that keeps only its end


class RecordDialog(Dialog):
    def __init__(self, session: Session, tool: CaptureTool, parent: QWidget | None = None):
        super().__init__(_("Record a capture"), parent, _("Start the capture"), width=640)
        self.tool = tool
        self.plan: CapturePlan | None = None
        self.links = [i for i in session.interfaces if i.up]
        self.link = QComboBox()
        for link in self.links:
            addresses = ", ".join(str(a) for a in link.addresses if not a.ip.is_link_local)
            self.link.addItem(f"{link.title}  {addresses}".strip(), link)
        if (chosen := session.interface) is not None:
            self.link.setCurrentIndex(
                max(0, next((n for n, i in enumerate(self.links) if i.name == chosen.name), 0))
            )
        self.seconds, self.largest, self.full = QComboBox(), QComboBox(), QComboBox()
        for seconds in DURATIONS:
            self.seconds.addItem(str(words.duration(seconds)), seconds)
        self.seconds.setCurrentIndex(1)
        for size in SIZES:
            self.largest.addItem(str(words.volume(size * 1_000_000)), size)
        self.largest.setCurrentIndex(1)
        self.full.addItem(_("End the capture"), 1)
        self.full.addItem(_("Replace the beginning with the end"), PARTS)
        self.filter = QLineEdit()
        self.filter.setPlaceholderText("host 192.168.1.10 and port 53")
        self.whole = QCheckBox(_("Keep the complete packets, with their content"))
        self.whole.toggled.connect(lambda _on: self._shape())
        self.notes = column(gap=6)
        self.body.addWidget(KeyValues([
            (_("Interface"), self.link), (_("Longest duration"), self.seconds), (_("Largest size"), self.largest),
            (_("When it is full"), self.full), (_("Filter"), self.filter), (_("Content"), self.whole),
            (_("Program"), f"{tool.name}, {tool.path}")], width=150))
        self.body.addLayout(self.notes)
        self.main.setEnabled(tool.usable)
        self._shape()

    def _planned(self) -> CapturePlan:
        link = self.link.currentData()
        if not isinstance(link, Interface):
            raise RuxError("This computer has no active interface.")
        return CapturePlan(link, self.seconds.currentData(), self.largest.currentData(), self.filter.text(),
                           self.whole.isChecked(), self.full.currentData())

    def _shape(self) -> None:
        clear(self.notes)
        if self.tool.problem is not None:
            self.notes.addWidget(Notice(self.tool.problem, "alert"))
            return
        try:
            notices = self._planned().notices
        except RuxError as exc:
            self.fail(exc.message)
            return
        for notice in notices:
            self.notes.addWidget(Notice(notice, "warn" if self.whole.isChecked() else "info"))
        self.problem.hide()

    def accept(self) -> None:
        try:
            plan = self._planned().validated()
            live.check_filter(self.tool, plan)
        except (RuxError, OSError) as exc:
            self.fail(exc.message if isinstance(exc, RuxError) else exc)
            return
        self.plan = plan
        super().accept()


class CapturesDialog(Dialog):
    """The files recorded by this computer for this workspace, with the date of their deletion."""

    def __init__(self, ws: Workspace, session: Session, analyse: Callable[[Path], Any],
                 parent: QWidget | None = None):
        super().__init__(_("Recorded captures"), parent, width=820)
        self.ws, self._analyse = ws, analyse
        self.table = Table(
            "captures",
            [
                Column("at", N_("Date"), lambda s: local_time(s.at), "text", 134, lambda s: s.at),
                Column("interface", N_("Interface"), lambda s: s.interface, "text", 110),
                Column("filter", N_("Filter"), lambda s: s.filter, "text", 170),
                Column(
                    "whole",
                    N_("Content"),
                    lambda s: _("Complete packets") if s.whole else _("Headers"),
                    "text",
                    120,
                ),
                Column("size", N_("Size"), lambda s: str(words.volume(s.size)), "number", 80, lambda s: s.size),
                Column(
                    "until",
                    N_("Deleted on"),
                    lambda s: local_time(s.until)[:10] or _("Never"),
                    "text",
                    110,
                    lambda s: s.until,
                ),
            ],
            lambda s: s.name,
            session.prefs,
            sort="at",
            descending=True,
            multiple=False,
            menu=self._menu,
            empty=N_("No capture was recorded by this computer in this workspace."),
        )
        self.table.setMinimumHeight(260)
        self.table.opened.connect(self._chosen)
        self.body.addWidget(Label(_(
            "Only your account can read these files. Their analysis stays in the workspace when they are deleted."),
            tone="muted", wrap=True))
        self.body.addWidget(self.table, 1)
        self.body.addLayout(row(Button(_("Analyse"), lambda: self._chosen(self.table.current()), icon="traffic"),
                                Button(_("Delete"), lambda: self._delete(self.table.current()), icon="delete"),
                                None, Button(_("Open the folder"), self._folder, icon="external"), gap=8))
        self._list()

    def _list(self) -> None:
        self.table.set_rows(live.captures(self.ws))

    def _chosen(self, stored: Stored | None) -> None:
        if stored is not None and stored.files:
            super().accept()
            self._analyse(stored.files[0])

    def _delete(self, stored: Stored | None) -> None:
        if stored is None:
            return
        try:
            live.delete(self.ws, stored.name)
        except (RuxError, OSError) as exc:
            self.fail(exc.message if isinstance(exc, RuxError) else exc)
        self._list()

    def _folder(self) -> None:
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(self.ws.folder(live.FOLDER))))

    def _menu(self, rows: list[Any], menu: QMenu) -> None:
        menu.addAction(icons.icon("traffic", size=16), _("Analyse"), lambda: self._chosen(rows[0]))
        menu.addAction(icons.icon("delete", size=16), _("Delete"), lambda: self._delete(rows[0]))
