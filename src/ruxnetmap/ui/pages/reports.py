"""What leaves the workspace and what enters it: reports, exports and imports."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices, QDragEnterEvent, QDropEvent
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QLineEdit,
    QListWidget,
    QMenu,
    QPlainTextEdit,
    QSplitter,
    QTabWidget,
    QWidget,
)

from ruxnetmap import interop, reporting
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.text import utc_now
from ruxnetmap.ui import icons
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import (
    Button,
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


def file_name(*parts: str) -> str:
    """A name that every file system accepts."""
    return " - ".join(re.sub(r'[\\/:*?"<>|\x00-\x1f]', "_", p).strip(" .") for p in parts if p)


class Reports(Page):
    id, title, icon = "reports", N_("Reports"), "reports"
    with_panel = False

    def __init__(self, session: Session):
        super().__init__(session)
        self.setAcceptDrops(True)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        self.tabs.addTab(self._report(), _("Report"))
        self.tabs.addTab(self._exports(), _("Export"))
        self.tabs.addTab(self._imports(), _("Import"))
        self.setLayout(column(Pane(column(self.tabs)), gap=0))

    # Reports

    def _report(self) -> QWidget:
        self.kind = QComboBox()
        for kind in reporting.KINDS.values():
            self.kind.addItem(_(kind.title), kind.id)
        self.format = QComboBox()
        for fmt in reporting.FORMATS.values():
            self.format.addItem(_(fmt.title), fmt.id)
        self.about = Label("", tone="muted", wrap=True)
        self.diagnostic = QComboBox()
        self.name, self.author = QLineEdit(), QLineEdit()
        for box in (self.name, self.author):
            box.setMaxLength(160)
        self.name.setPlaceholderText(_("The name of the workspace"))
        self.author.setPlaceholderText(_("Not mentioned"))
        self.comment = QPlainTextEdit()
        self.comment.setPlaceholderText(_("Context of this report, printed on its first page"))
        self.comment.setFixedHeight(72)
        self.comment.setTabChangesFocus(True)
        self.anonymous = QCheckBox(_("Replace names, addresses and notes with pseudonyms"))
        self.form = KeyValues(width=130)
        self.kind.currentIndexChanged.connect(self._shape)
        self.format.currentIndexChanged.connect(self._shape)
        make = Button(_("Write the report…"), self._write, icon="reports", kind="primary")
        left = QWidget()
        left.setLayout(column(heading(_("New report"), 2.5), self.about, 6, self.form, 4, self.anonymous, 10,
                              row(make, None), None, margins=(20, 16, 20, 16), gap=5))
        self.files = Table("reports", [
            Column("at", N_("Date"), lambda r: local_time(r["at"]), "text", 130, lambda r: r["at"]),
            Column("kind", N_("Report"), lambda r: _(reporting.KINDS[r["kind"]].title)
                   if r["kind"] in reporting.KINDS else r["kind"], "text", 140),
            Column("format", N_("Format"), lambda r: r["format"].upper(), "text", 84),
            Column("path", N_("File"), lambda r: r["path"], "text", 380),
            Column("sha256", "SHA-256", lambda r: r["sha256"], "raw", 200, hidden=True, muted=True)],
            lambda r: r["id"], self.session.prefs, sort="at", descending=True, multiple=False,
            menu=self._file_menu, empty=N_("The reports you write are listed here with their fingerprint."))
        self.files.opened.connect(self._open)
        right = Pane(column(column(heading(_("Reports already written"), 0.5), margins=(16, 16, 16, 8)), line(),
                            self.files, gap=0))
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setHandleWidth(1)
        split.setChildrenCollapsible(False)
        split.addWidget(scroll(left))
        split.addWidget(right)
        split.setSizes([470, 640])
        self._shape()
        return split

    def _shape(self, *_args: Any) -> None:
        """Only the fields that this kind of report uses."""
        kind, fmt = self.kind.currentData(), self.format.currentData()
        self.about.setText(f"{_(reporting.KINDS[kind].note)}\n{_(reporting.FORMATS[fmt].note)}")
        widgets = (self.kind, self.format, self.diagnostic, self.name, self.author, self.comment)
        for widget in widgets:
            widget.setParent(None)
        pairs: list[tuple[str, Any]] = [(_("Report"), self.kind), (_("Format"), self.format)]
        if kind == "support":
            pairs.append((_("Diagnostic"), self.diagnostic))
        pairs += [(_("Title"), self.name), (_("Author"), self.author), (_("Comment"), self.comment)]
        self.form.show_pairs(pairs)
        for _title, widget in pairs:
            widget.show()

    def _write(self) -> None:
        ws = self.session.ws
        if ws is None:
            self.session.message.emit("info", _("Open a workspace first."))
            return
        kind, fmt = self.kind.currentData(), reporting.FORMATS[self.format.currentData()]
        options = reporting.Options(
            anonymous=self.anonymous.isChecked(), title=self.name.text().strip(), author=self.author.text().strip(),
            comment=self.comment.toPlainText().strip(),
            diagnostic_id=self.diagnostic.currentData() if kind == "support" else None)
        title = _("anonymous") if options.anonymous else ws.name
        path = self._destination(_("Write the report"), file_name(title, _(reporting.KINDS[kind].title),
                                                                  utc_now()[:10]) + fmt.extension, fmt)
        if path is None:
            return
        self.session.start(_("Report"), lambda job: reporting.write(
            ws, path, kind=kind, fmt=fmt.id, options=options, cancel=job.cancel), done=self._written)

    def _destination(self, title: str, name: str, fmt: Any) -> Path | None:
        found, _kind = QFileDialog.getSaveFileName(self, title, name, f"{_(fmt.title)} (*{fmt.extension})")
        if not found:
            return None
        path = Path(found)
        return path if path.suffix.lower() == fmt.extension else path.with_name(path.name + fmt.extension)

    def _written(self, path: Path) -> None:
        self.session.message.emit("ok", Message.of("File written: {path}", path=path))
        self._history()

    def _history(self) -> None:
        ws = self.session.ws
        self.files.set_rows(ws.reports() if ws is not None else ())

    def _open(self, item: dict[str, Any]) -> None:
        if not Path(item["path"]).exists():
            self.session.message.emit("warn", _("This file was moved or deleted."))
            return
        QDesktopServices.openUrl(QUrl.fromLocalFile(item["path"]))

    def _file_menu(self, rows: list[Any], menu: QMenu) -> None:
        item = rows[0]
        path = Path(item["path"])
        menu.addAction(icons.icon("open", size=16), _("Open the file"), lambda: self._open(item))
        menu.addAction(_("Open the folder"), lambda: QDesktopServices.openUrl(QUrl.fromLocalFile(str(path.parent))))
        menu.addAction(
            icons.icon("check", size=16), _("Check that it was not modified"), lambda: self._verify(item)
        )

    def _verify(self, item: dict[str, Any]) -> None:
        path = Path(item["path"])

        def work(_job: Job) -> bool:
            digest = hashlib.sha256()
            with path.open("rb") as file:
                while part := file.read(1 << 20):
                    digest.update(part)
            return digest.hexdigest() == item["sha256"]
        self.session.start(_("Verification"), work, done=lambda same: self.session.message.emit(
            "ok" if same else "alert", _("The file is the one that was written.") if same
            else _("The file was modified since it was written.")))

    # Exports

    def _exports(self) -> QWidget:
        self.targets = QListWidget()
        self.targets.setProperty("menu", True)
        for fmt in interop.EXPORTS.values():
            self.targets.addItem(_(fmt.title))
        self.export_about = Label("", wrap=True)
        self.export_title = heading("", 2.5)
        self.query = QLineEdit()
        self.query.setPlaceholderText(_("All the devices, or a search such as type:server"))
        self.targets.currentRowChanged.connect(self._export_chosen)
        body = QWidget()
        body.setLayout(column(self.export_title, self.export_about, 10,
                              KeyValues([(_("Devices"), self.query)], width=100), 10,
                              row(Button(_("Export…"), self._export, icon="export", kind="primary"), None), None,
                              margins=(24, 18, 24, 18), gap=5))
        split = QSplitter(Qt.Orientation.Horizontal)
        split.setHandleWidth(1)
        split.addWidget(self.targets)
        split.addWidget(body)
        split.setSizes([300, 800])
        split.setStretchFactor(1, 1)
        self.targets.setCurrentRow(0)
        return split

    @property
    def _target(self) -> interop.ExportFormat:
        return list(interop.EXPORTS.values())[max(0, self.targets.currentRow())]

    def _export_chosen(self, _number: int) -> None:
        self.export_title.setText(_(self._target.title))
        self.export_about.setText(_(self._target.note))

    def _export(self) -> None:
        ws, fmt, query = self.session.ws, self._target, self.query.text().strip()
        if ws is None:
            return
        path = self._destination(_("Export"), file_name(ws.name, _(fmt.title)) + fmt.extension, fmt)
        if path is not None:
            self.session.start(
                _("Export"),
                lambda job: interop.save(ws, path, fmt.id, query=query, cancel=job.cancel),
                done=lambda found: self.session.message.emit("ok", Message.of("File written: {path}", path=found)),
            )

    # Imports

    def _imports(self) -> QWidget:
        self.outside = QCheckBox(_("Also keep the addresses outside the perimeter"))
        self.result = column(gap=8)
        known = [(_(f.title), f"{_(f.note)} ({' '.join(f.extensions)})") for f in interop.IMPORTS.values()]
        body = QWidget()
        body.setLayout(
            column(
                heading(_("Import a file"), 2.5),
                Label(
                    _(
                        "The format is recognised from the content. An import contacts nothing, executes nothing "
                        "and never replaces what you entered by hand. Files can also be dropped on this page."
                    ),
                    wrap=True,
                ),
                6,
                row(
                    Button(_("Choose files…"), self._choose, icon="import", kind="primary"),
                    self.outside,
                    None,
                    gap=14,
                ),
                6,
                self.result,
                12,
                heading(_("Accepted files"), 0.5),
                KeyValues(known, width=170),
                None,
                margins=(24, 18, 24, 18),
                gap=6,
            )
        )
        return scroll(body)

    def _choose(self) -> None:
        extensions = " ".join(sorted({f"*{e}" for f in interop.IMPORTS.values() for e in f.extensions}))
        names, _kind = QFileDialog.getOpenFileNames(self, _("Import"), "", f"{_('Accepted files')} ({extensions});;"
                                                                           f"{_('All files')} (*)")
        self._load([Path(n) for n in names])

    def _load(self, paths: list[Path]) -> None:
        ws, outside = self.session.ws, self.outside.isChecked()
        if ws is None or not paths:
            return
        clear(self.result)

        def work(job: Job) -> None:
            for path in paths:
                job.cancel.check()
                try:
                    job.give(
                        (path, interop.load(ws, path, outside=outside, cancel=job.cancel, progress=job.report))
                    )
                except interop.ImportRejected as exc:
                    job.give((path, exc.message))
        job = self.session.start(_("Import"), work, done=lambda _r: self.session.refresh())
        job.step.connect(self._loaded)

    def _loaded(self, item: tuple[Path, Any]) -> None:
        path, found = item
        if isinstance(found, Message):
            self.result.addWidget(Notice(f"{path.name}: {found}", "warn"))
            return
        parts = [plural(found.devices, "{count} device read", "{count} devices read")]
        if found.digest is not None:
            parts.append(plural(len(found.digest.summary.new), "{count} new", "{count} new"))
        if found.skipped:
            parts.append(plural(found.skipped, "{count} left out", "{count} left out"))
        title = _(interop.IMPORTS[found.kind].title)
        look = (_("See the analysis"), lambda: self.session.go.emit("traffic", found.run_id)) \
            if found.kind == "capture" and found.run_id else None
        self.result.addWidget(Notice(f"{path.name}, {title}: {', '.join(parts)}", "ok", look))
        for notice in found.notices[:12]:
            self.result.addWidget(Notice(notice, "info"))

    def dragEnterEvent(self, event: QDragEnterEvent) -> None:
        if event.mimeData().hasUrls() and all(u.isLocalFile() for u in event.mimeData().urls()):
            event.acceptProposedAction()

    def dropEvent(self, event: QDropEvent) -> None:
        event.acceptProposedAction()
        self.tabs.setCurrentIndex(2)
        self._load([Path(u.toLocalFile()) for u in event.mimeData().urls()])

    # Page

    def refresh(self) -> None:
        self._history()
        self.diagnostic.clear()
        ws = self.session.ws
        for item in ws.diagnostics() if ws is not None else ():
            text = f"{local_time(item['at'])}  {_(item['title'])} {item['target']}".strip()
            self.diagnostic.addItem(text, item["id"])

    def receive(self, argument: Any) -> None:
        self.tabs.setCurrentIndex({"report": 0, "export": 1, "import": 2}.get(str(argument), 0))
