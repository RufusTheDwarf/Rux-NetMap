"""Accounts used to read the network equipment, without ever showing a password again."""
from __future__ import annotations

from collections.abc import Callable
from typing import Any

from PySide6.QtWidgets import QCheckBox, QComboBox, QLineEdit, QMessageBox, QSpinBox, QWidget

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import _
from ruxnetmap.core.secrets import SecretStore
from ruxnetmap.discovery import snmp
from ruxnetmap.discovery.snmp import AUTHENTICATIONS, ENCRYPTIONS, SnmpAccess
from ruxnetmap.storage.workspace import Workspace
from ruxnetmap.ui.dialogs import Dialog
from ruxnetmap.ui.widgets import Button, KeyValues, Label, Notice, column, heading, row


def section(ws: Workspace, parent: QWidget, changed: Callable[[], Any]) -> list[Any]:
    """What the settings page shows: the accesses, their weaknesses and the place of their passwords."""
    store, found = SecretStore(ws.id), snmp.accesses(ws)
    items: list[Any] = [heading(_("Equipment access"), 2.5), Label(_(
        "An SNMP account lets the inventory read the ports, the neighbours and the learned addresses of the "
        "switches and routers. It is only presented to the addresses you write here, during a scan you confirmed, "
        "and nothing is ever written on the equipment."), tone="muted", wrap=True), 4]
    if store.notice is not None:
        items.append(Notice(store.notice, "warn"))
    else:
        items.append(Label(_("The passwords are kept by: {place}", place=store.place), tone="muted", wrap=True))
    items.append(6)
    for access in found:
        lines: list[tuple[str, Any]] = [
            (_("Addresses"), ", ".join(map(str, access.networks))),
            (_("Account"), f"SNMPv3 {access.user}, {access.auth}{f', {access.priv}' if access.priv else ''}"
             if access.version == "3" else "SNMPv2c")]
        buttons = row(Button(_("Change…"), lambda a=access: _edit(ws, a, parent, changed), icon="edit"),
                      Button(_("Remove"), lambda a=access: _remove(ws, a, parent, changed), icon="delete"), None)
        items += [heading(access.name, 0.5), KeyValues(lines, width=120)]
        if snmp.missing(ws, access):
            items.append(Notice(_("Its password is not known in this session. Enter it again to use this access."),
                                "warn", (_("Enter it"), lambda a=access: _edit(ws, a, parent, changed))))
        if access.weakness is not None:
            items.append(Notice(access.weakness, "warn"))
        items += [buttons, 10]
    if not found:
        items += [Label(_("No access declared. The physical links then come from your own declarations."),
                        tone="muted", wrap=True), 4]
    items.append(row(Button(_("Add an access…"), lambda: _edit(ws, None, parent, changed), icon="add"), None))
    return items


def _edit(ws: Workspace, access: SnmpAccess | None, parent: QWidget, changed: Callable[[], Any]) -> None:
    if AccessDialog(ws, access, parent).exec():
        changed()


def _remove(ws: Workspace, access: SnmpAccess, parent: QWidget, changed: Callable[[], Any]) -> None:
    answer = QMessageBox.question(parent, _("Remove the access"), _(
        "Remove the access {name} and erase its passwords?", name=access.name))
    if answer != QMessageBox.StandardButton.Yes:
        return
    try:
        snmp.remove(ws, access.id)
    except RuxError as exc:
        QMessageBox.warning(parent, _("Remove the access"), str(exc.message))
    changed()


class AccessDialog(Dialog):
    """One account and the only addresses that can receive it."""

    def __init__(self, ws: Workspace, access: SnmpAccess | None, parent: QWidget | None = None):
        super().__init__(_("SNMP access"), parent, _("Save"), width=620)
        self.ws, self.access = ws, access
        self.name = QLineEdit(access.name if access else "")
        self.name.setPlaceholderText(_("Switches of the office"))
        self.addresses = QLineEdit(", ".join(map(str, access.networks)) if access else "")
        self.addresses.setPlaceholderText("192.168.1.2, 192.168.10.0/28")
        self.version = QComboBox()
        self.version.addItem(_("SNMPv3, recommended"), "3")
        self.version.addItem(_("SNMPv2c, for old equipment"), "2c")
        self.version.setCurrentIndex(self.version.findData(access.version if access else "3"))
        self.user = QLineEdit(access.user if access else "")
        self.auth, self.priv = QComboBox(), QComboBox()
        for name in AUTHENTICATIONS:
            self.auth.addItem(name, name)
        for name in ENCRYPTIONS:
            self.priv.addItem(name, name)
        self.priv.addItem(_("No encryption"), "")
        self.auth.setCurrentIndex(self.auth.findData(access.auth if access else "SHA-256"))
        self.priv.setCurrentIndex(self.priv.findData(access.priv if access else "AES-128"))
        self.context = QLineEdit(access.context if access else "")
        self.context.setPlaceholderText(_("Usually empty"))
        self.port = QSpinBox()
        self.port.setRange(1, 65535)
        self.port.setValue(access.port if access else snmp.PORT)
        known = () if access is None else tuple(k for k in access.secrets if k not in snmp.missing(ws, access))
        self.secrets: dict[str, QLineEdit] = {}
        for kind in ("auth", "priv", "community"):
            box = QLineEdit()
            box.setEchoMode(QLineEdit.EchoMode.Password)
            box.setPlaceholderText(_("Unchanged") if kind in known else "")
            self.secrets[kind] = box
        self.weakness = Notice("", "warn")
        self.weak = QCheckBox(_("I accept this weakness for this equipment"))
        self.weak.setChecked(access.weak if access else False)
        self.form = KeyValues(width=170)
        self.body.addWidget(self.form)
        self.body.addLayout(column(self.weakness, self.weak, gap=6))
        for combo in (self.version, self.auth, self.priv):
            combo.currentIndexChanged.connect(self._shape)
        self._shape()

    def _shape(self, *_args: Any) -> None:
        recent, private = self.version.currentData() == "3", bool(self.priv.currentData())
        fields: list[tuple[str, QWidget]] = [
            (_("Name"), self.name), (_("Addresses"), self.addresses), (_("Version"), self.version)]
        if recent:
            fields += [(_("User"), self.user), (_("Authentication"), self.auth),
                       (_("Authentication password"), self.secrets["auth"]), (_("Encryption"), self.priv)]
            fields += [(_("Encryption password"), self.secrets["priv"])] if private else []
            fields.append((_("Context"), self.context))
        else:
            fields.append((_("Community"), self.secrets["community"]))
        fields.append((_("Port"), self.port))
        for widget in (self.name, self.addresses, self.version, self.user, self.auth, self.priv, self.context,
                       self.port, *self.secrets.values()):
            widget.setParent(None)
        self.form.show_pairs(fields)
        for _title, widget in fields:
            widget.show()
        problem = self._described().weakness
        self.weakness.setVisible(problem is not None)
        self.weak.setVisible(problem is not None)
        self.weakness.label.setText(str(problem or ""))

    def _described(self) -> SnmpAccess:
        return SnmpAccess("", (), str(self.version.currentData()), auth=str(self.auth.currentData()),
                          priv=str(self.priv.currentData()))

    def accept(self) -> None:
        recent = self.version.currentData() == "3"
        try:
            access = SnmpAccess.parse(
                self.name.text(), self.addresses.text(), version=self.version.currentData(),
                user=self.user.text().strip() if recent else "", auth=self.auth.currentData(),
                priv=self.priv.currentData(), context=self.context.text().strip() if recent else "",
                port=self.port.value(), weak=self.weak.isChecked() and self._described().weakness is not None,
                id=self.access.id if self.access else "")
            snmp.save(self.ws, access, **{kind: box.text() for kind, box in self.secrets.items()})
        except RuxError as exc:
            self.fail(exc.message)
            return
        for box in self.secrets.values():
            box.clear()
        super().accept()
