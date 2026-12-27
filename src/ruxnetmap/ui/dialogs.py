"""Windows that ask one thing: a workspace and its perimeter, a workspace to open, or that only inform."""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import replace
from typing import TYPE_CHECKING, Any

from PySide6.QtCore import QSize, Qt
from PySide6.QtGui import QIcon
from PySide6.QtWidgets import (
    QCheckBox,
    QDialog,
    QDialogButtonBox,
    QFileDialog,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QPlainTextEdit,
    QWidget,
)

from ruxnetmap import config
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.net.base import Interface
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspace
from ruxnetmap.ui.widgets import Button, KeyValues, Label, column, heading, line, row

if TYPE_CHECKING:
    from ruxnetmap.ui.session import Session


class Dialog(QDialog):
    """Title, content, message, then the buttons. The first one is the usual answer."""

    def __init__(self, title: str, parent: QWidget | None, accept: str = "", *, width: int = 560):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(width)
        self.body = column(margins=(20, 18, 20, 12), gap=8)
        self.problem = Label("", tone="alert", wrap=True)
        self.problem.hide()
        self.buttons = QDialogButtonBox()
        if accept:
            main = Button(accept, self.accept, kind="primary")
            main.setDefault(True)
            self.buttons.addButton(main, QDialogButtonBox.ButtonRole.ActionRole)
            self.main = main
        self.buttons.addButton(Button(_("Cancel") if accept else _("Close"), self.reject),
                               QDialogButtonBox.ButtonRole.ActionRole)
        foot = row(self.problem, self.buttons, margins=(20, 10, 20, 14), gap=12)
        foot.setStretch(0, 1)
        self.setLayout(column(self.body, None, line(), foot, gap=0))

    def fail(self, text: Any) -> None:
        self.problem.setText(str(text))
        self.problem.show()


def suggested(interfaces: Iterable[Interface]) -> list[tuple[str, str]]:
    """Private networks of the active interfaces, with a label."""
    found: dict[str, str] = {}
    for link in interfaces:
        if link.up and link.kind != "loopback":
            for address in link.addresses:
                if not address.ip.is_link_local and address.is_private and address.network.num_addresses > 2 \
                        and (address.version == 4 or address.network.prefixlen >= 64):
                    found.setdefault(str(address.network), link.title)
    return list(found.items())


class WorkspaceDialog(Dialog):
    """Create a workspace, or change its name and its perimeter."""

    def __init__(self, session: Session, ws: Workspace | None, parent: QWidget | None = None):
        super().__init__(_("Workspace") if ws else _("New workspace"), parent,
                         _("Save") if ws else _("Create the workspace"), width=620)
        self.session, self.ws = session, ws
        self.result_: Workspace | None = None
        self.name = QLineEdit(ws.name if ws else "")
        self.name.setPlaceholderText(_("Head office, homelab, name of a customer…"))
        self.name.setMaxLength(80)
        self.description = QLineEdit(ws.description if ws else "")
        self.description.setMaxLength(300)
        entries = ws.scope().entries if ws else ()
        self.networks = QPlainTextEdit("\n".join(_written(e) for e in entries if not e.excluded))
        self.networks.setPlaceholderText("192.168.1.0/24   " + _("offices") + "\n10.20.0.0/16   vlan 20")
        self.excluded = QPlainTextEdit("\n".join(_written(e) for e in entries if e.excluded))
        self.excluded.setPlaceholderText(_("Addresses that must never be contacted, one per line"))
        for box, height in ((self.networks, 104), (self.excluded, 64)):
            box.setTabChangesFocus(True)
            box.setFixedHeight(height)
        self.networks.textChanged.connect(self._check)
        self.excluded.textChanged.connect(self._check)
        self.agreed = QCheckBox(_("I am authorised to scan these networks"))
        self.public = QCheckBox(_("Some of these addresses are public, and I have a written authorisation"))
        self.public.hide()
        self.agreed.setChecked(ws is not None and bool(entries))
        self.public.setChecked(any(e.public_ack for e in entries))
        self.count = Label("", tone="muted", wrap=True)
        shortcuts: QHBoxLayout = row(gap=4)
        for network, title in suggested(session.interfaces)[:4]:
            shortcuts.addWidget(
                Button(
                    _("Add {network}", network=network),
                    lambda n=network, t=title: self._add(n, t),
                    icon="add",
                    kind="link",
                    tooltip=title,
                )
            )
        shortcuts.addStretch(1)
        self.body.addWidget(KeyValues([(_("Name"), self.name), (_("Description"), self.description)]))
        for item in (
            8,
            heading(_("Perimeter"), 0.5),
            Label(
                _(
                    "Nothing outside these networks is ever contacted. One network, range or address per line, "
                    "followed by a name if you want."
                ),
                tone="muted",
                wrap=True,
            ),
            self.networks,
            shortcuts,
            self.count,
            4,
            Label(_("Exclusions"), tone="muted"),
            self.excluded,
            4,
            self.agreed,
            self.public,
        ):
            if isinstance(item, int):
                self.body.addSpacing(item)
            elif isinstance(item, QWidget):
                self.body.addWidget(item)
            else:
                self.body.addLayout(item)
        self._check()

    def _add(self, network: str, title: str) -> None:
        text = self.networks.toPlainText().strip()
        if network not in text.split():
            self.networks.setPlainText((text + "\n" if text else "") + f"{network}   {title}")

    def _entries(self) -> list[ScopeEntry]:
        """Public networks are read as if they were authorised. The box that confirms it is checked apart."""
        found = []
        for box, excluded in ((self.networks, False), (self.excluded, True)):
            for text in box.toPlainText().splitlines():
                if text.strip():
                    found.append(_read(text, excluded))
        return found

    def _check(self) -> None:
        self.problem.hide()
        try:
            entries = self._entries()
        except (RuxError, ValueError) as exc:
            self.count.setText(str(exc))
            self.count.tone("warn")
            return
        allowed = [e for e in entries if not e.excluded]
        self.public.setVisible(any(not e.is_private for e in allowed))
        total = sum(e.network.num_addresses for e in allowed if e.network.version == 4)
        self.count.tone("muted")
        self.count.setText(plural(total, "{count} IPv4 address in the perimeter.",
                                  "{count} IPv4 addresses in the perimeter.") if allowed else "")

    def accept(self) -> None:
        name = self.name.text().strip()
        try:
            entries = self._entries()
            if not name:
                self.name.setFocus()
                self.fail(_("Give a name to this workspace."))
                return
            if any(not e.excluded for e in entries) and not self.agreed.isChecked():
                self.fail(_("Confirm that you are authorised to scan these networks."))
                return
            if any(not e.is_private and not e.excluded for e in entries) and not self.public.isChecked():
                self.fail(_("Confirm the authorisation for the public addresses."))
                return
            entries = [replace(e, public_ack=not e.is_private) for e in entries]
            if self.ws is None:
                self.result_ = self.session.stores.create(name, self.description.text().strip(), entries)
            else:
                self.ws.rename(name, self.description.text().strip())
                for old in self.ws.scope().entries:
                    self.ws.remove_scope(str(old.network), excluded=old.excluded)
                for entry in entries:
                    self.ws.add_scope(entry)
                self.result_ = self.ws
        except (RuxError, ValueError, OSError) as exc:
            self.fail(exc)
            return
        super().accept()


def _written(entry: ScopeEntry) -> str:
    vlan = f"vlan {entry.vlan}" if entry.vlan is not None else ""
    return "   ".join(p for p in (str(entry.network), vlan, entry.label) if p)


def _read(text: str, excluded: bool) -> ScopeEntry:
    """`network [vlan NUMBER] [label]`, the notation written by this dialog."""
    words = text.split()
    network, rest, vlan = words[0], words[1:], None
    if len(rest) > 1 and rest[0].casefold() == "vlan" and rest[1].isdigit():
        vlan, rest = int(rest[1]), rest[2:]
    return ScopeEntry.parse(network, label=" ".join(rest)[:80], excluded=excluded, vlan=vlan,
                            public_ack=True)


def choose_workspace(session: Session, parent: QWidget | None) -> Workspace | None:
    dialog = Dialog(_("Open a workspace"), parent, _("Open this workspace"), width=600)
    chooser = QListWidget()
    chooser.setMinimumHeight(260)
    chooser.setIconSize(QSize(0, 0))
    for info in session.stores.all():
        networks = ", ".join(info.networks[:3]) + ("…" if len(info.networks) > 3 else "")
        state = info.error or plural(info.devices, "{count} device", "{count} devices")
        item = QListWidgetItem(f"{info.name}\n{state}   {networks}   {info.last_used[:10]}")
        item.setData(Qt.ItemDataRole.UserRole, info.id)
        if info.error:
            item.setFlags(item.flags() & ~Qt.ItemFlag.ItemIsEnabled)
        chooser.addItem(item)
    chooser.itemDoubleClicked.connect(lambda _item: dialog.accept())
    if chooser.count():
        chooser.setCurrentRow(0)
    dialog.body.addWidget(chooser)
    dialog.body.addLayout(row(Button(_("Restore a backup or an archive…"), lambda: restore(), icon="import",
                                     kind="link"), None))
    found: list[Workspace] = []

    def restore() -> None:
        name, _kind = QFileDialog.getOpenFileName(dialog, _("Restore"), "", _("Workspace archives") +
                                                  " (*.zip *.sqlite3 *.db *.ruxws);;" + _("All files") + " (*)")
        if name:
            from pathlib import Path
            try:
                found.append(session.stores.restore(Path(name)))
            except (RuxError, OSError) as exc:
                dialog.fail(exc)
            else:
                dialog.accept()
    if not dialog.exec():
        return None
    if found:
        return found[0]
    item = chooser.currentItem()
    if item is None:
        return None
    try:
        return session.stores.open(item.data(Qt.ItemDataRole.UserRole))
    except (RuxError, OSError) as exc:
        QMessageBox.warning(parent, config.APP, str(exc))
        return None


class Shortcuts(Dialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(_("Keyboard shortcuts"), parent, width=520)
        self.body.addWidget(KeyValues([
            ("Ctrl+1 … Ctrl+0", _("Open a page")), ("Ctrl+,", _("Settings")),
            ("Ctrl+F", _("Search")), ("F5", _("Prepare a scan")),
            ("Shift+F5", _("Stop the scan")), ("F4", _("Show or hide the panel of the device")),
            ("F11", _("Full screen")), ("Ctrl+N, Ctrl+O, Ctrl+E", _("New workspace, open, change")),
            ("Ctrl+D", _("Troubleshooting assistant")), ("Ctrl+P", _("Report")),
            ("Ctrl+C", _("Copy the selected rows")), ("+  -  0", _("Zoom the map, show everything")),
            ("Arrows", _("Move the selection on the map or in a list"))], width=170))


class About(Dialog):
    def __init__(self, parent: QWidget | None = None):
        super().__init__(_("About Rux-NetMap"), parent, width=520)
        mark = Label()
        # An icon file holds several pictures. A pixmap would take the first one, which is the smallest.
        mark.setPixmap(QIcon(str(config.DATA / "rux.ico")).pixmap(48, 48))
        title = column(heading(config.APP, 4), Label(_("Version {version}", version=config.VERSION), tone="muted"),
                       gap=2)
        self.body.addLayout(row(mark, title, None, gap=14))
        for text in (
            _("Discovers, identifies, maps and audits the networks you are authorised to scan."),
            _("Everything stays on this computer. No account, no telemetry."),
            _(
                "Published under the MIT licence by {author}. The notices of the components are delivered with "
                "the program.",
                author=config.AUTHOR,
            ),
        ):
            self.body.addWidget(Label(text, wrap=True))
        self.body.addWidget(Label(config.PROJECT_URL, tone="muted", select=True))
