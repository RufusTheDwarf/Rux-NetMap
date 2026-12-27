"""Accounts that read the network equipment over SNMP. A password is typed, never written in a command."""
from __future__ import annotations

import sys
from argparse import Namespace
from collections.abc import Iterable
from dataclasses import replace
from typing import Any

from ruxnetmap.cli.app import PROGRAM, Answer, App, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.i18n import N_, _
from ruxnetmap.core.secrets import SecretStore
from ruxnetmap.discovery.snmp import AUTHENTICATIONS, ENCRYPTIONS, PORT, SnmpAccess, accesses, missing, remove, save

QUESTIONS = {"auth": N_("Authentication password of {name}"), "priv": N_("Encryption password of {name}"),
             "community": N_("Community of {name}")}
_NAMES = {name.casefold(): name for name in (*AUTHENTICATIONS, *ENCRYPTIONS)} | {"none": ""}
_PASSWORDS = N_("The passwords are asked, or read from the standard input, one per line: authentication, then "
                "encryption. They are neither options nor variables, because the other users, the history and the "
                "logs of a computer can show both. The credential store of the system keeps them. Without one, "
                "each discovery asks for them.")


def listing(parser: Parser) -> Handler:
    parser.about(_("Lists the accounts that read the network equipment, and where their passwords are kept. The "
                   "profiles from standard to lab present them to the devices found at these addresses, to read "
                   "names, interfaces, neighbours and what the switches learned. Nothing is written to a device."),
                 "")
    return lambda app, _options: _shown(app)


def _shown(app: App) -> Answer:
    found, store = accesses(app.ws), SecretStore(app.ws.id)
    ready = {a.id: not missing(app.ws, a) for a in found}
    app.console.out.table(
        (Column(_("Name")), Column(_("Addresses"), least=16, listed=True), Column(_("Version"), rank=2),
         Column(_("User"), rank=1), Column(_("Protection")), Column(_("Password"), least=16, whole=True)),
        [(a.name, str(a.addresses), a.version, a.user,
          Cell(_("None"), "yellow") if a.version == "2c" else ", ".join(x for x in (a.auth, a.priv) if x),
          str(store.place) if ready[a.id] else _("Asked by each discovery")) for a in found])
    for access in found:
        _weakness(app, access)
    if len(app.ws.setting("snmp")) > len(found):
        app.console.notice(_("An SNMP access of this workspace is damaged and is not used. Enter it again."))
    if not found:
        app.console.tell(_("There is no SNMP access. To add one: {command}", command=f"{PROGRAM} snmp add --help"))
    return Answer({"accesses": [_data(a) | {"ready": ready[a.id]} for a in found]})


def _weakness(app: App, access: SnmpAccess) -> None:
    if access.weakness is not None:
        app.console.notice(_("SNMP access {name}: {weakness}", name=access.name, weakness=access.weakness))


def _data(access: SnmpAccess) -> dict[str, Any]:
    without = {"auth": "", "priv": ""} if access.version == "2c" else {}
    return access.dump() | without | {"weakness": str(access.weakness) if access.weakness is not None else None}


def _known(app: App, name: str) -> SnmpAccess:
    known = next((a for a in accesses(app.ws) if a.name.casefold() == name.casefold()), None)
    if known is None:
        raise CommandError("There is no SNMP access called {name}.", name=name,
                           hint=_("To see them: {command}", command=f"{PROGRAM} snmp"))
    return known


def _choices(parser: Parser, *, changing: bool = False) -> None:
    """The options of an account. The usual values are only proposed when it is created."""
    def usual(text: str, value: object) -> str:
        return text if changing else _("{text}. {value} by default", text=text, value=value)
    parser.option("--user", metavar="NAME", default=None if changing else "",
                  help=_("SNMPv3 user, with the right to read only"))
    parser.option("--auth", metavar="NAME", type=one_of(map(str.casefold, AUTHENTICATIONS)),
                  default=None if changing else "sha-256",
                  help=usual(_("authentication: {names}", names=", ".join(AUTHENTICATIONS)), "SHA-256"))
    parser.option("--priv", metavar="NAME", type=one_of((*map(str.casefold, ENCRYPTIONS), "none")),
                  default=None if changing else "aes-128",
                  help=usual(_("encryption: {names} or none", names=", ".join(ENCRYPTIONS)), "AES-128"))
    parser.option("--context", metavar="NAME", default=None if changing else "",
                  help=_("SNMPv3 context, when the device uses one"))
    parser.option("--port", metavar="NUMBER", type=number(1, 65535), default=None if changing else PORT,
                  help=usual(_("port of the agent"), PORT))
    parser.option("--accept-weak", action="store_true",
                  help=_("accept what can be read or broken on the way: SNMPv2c, no encryption, MD5 or DES"))


def add(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of this access"))
    parser.argument("address", nargs="+", help=_("devices that accept it: addresses, or networks"))
    _choices(parser)
    parser.option("--v2c", action="store_true", help=_("SNMPv2c, for a device that knows nothing better"))
    parser.about(_("Records an account that the administrator of the equipment created for reading. It is only "
                   "presented to these addresses, inside the perimeter.") + "\n\n" + _(_PASSWORDS),
                 "Core 192.168.60.2 --user reader", "Switches 192.168.10.0/28 --user reader --priv AES-256",
                 "Core 192.168.60.2 --user reader < passwords.txt", "Old 192.168.60.9 --v2c --accept-weak")
    return _add


def _add(app: App, options: Namespace) -> Answer:
    if any(a.name.casefold() == options.name.casefold() for a in accesses(app.own_ws)):
        raise CommandError("An SNMP access is already called {name}.", name=options.name, hint=_(
            "To change it: {command}", command=f"{PROGRAM} snmp change {options.name}"))
    access = SnmpAccess.parse(
        options.name, " ".join(options.address), version="2c" if options.v2c else "3", user=options.user,
        auth=_NAMES[options.auth], priv=_NAMES[options.priv], context=options.context, port=options.port,
        weak=options.accept_weak)
    return _recorded(app, access, access.secrets)


def change(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the access"))
    parser.option("--rename", metavar="NAME", default="", help=_("new name"))
    parser.option("--address", metavar="ADDRESS", action="append", default=[],
                  help=_("devices that accept it, in place of the present ones. Repeat it if needed"))
    _choices(parser, changing=True)
    parser.option("--passwords", action="store_true", help=_("enter its passwords again"))
    parser.about(_("Changes an SNMP access. What is not named stays as it is, the passwords included. A password "
                   "that is missing is asked.") + "\n\n" + _(_PASSWORDS),
                 "Core --address 192.168.60.2 --address 192.168.60.3", "Core --priv AES-256 --passwords")
    return _change


def _change(app: App, options: Namespace) -> Answer:
    known = _known(app, options.name)
    chosen: dict[str, Any] = {name: value for name in ("user", "context", "port")
                              if (value := getattr(options, name)) is not None}
    chosen |= {name: _NAMES[value] for name in ("auth", "priv") if (value := getattr(options, name)) is not None}
    if options.rename:
        chosen["name"] = options.rename
    if known.version == "2c" and (wrong := chosen.keys() & {"user", "auth", "priv", "context"}):
        raise CommandError("{name} uses SNMPv2c, which has no {names}. Remove it, then add it again with SNMPv3.",
                           name=known.name, names=", ".join(f"--{w}" for w in sorted(wrong)))
    if options.address:
        chosen["networks"] = SnmpAccess.parse(known.name, " ".join(options.address), version="2c",
                                              weak=True).networks
    if not chosen and not options.passwords:
        raise CommandError("Say what changes.", hint=_("The options: {command}",
                                                       command=f"{PROGRAM} snmp change --help"))
    access = replace(known, **chosen, weak=known.weak or options.accept_weak).validated()
    if access.weakness is None:      # Another weakness will need another agreement.
        access = replace(access, weak=False)
    return _recorded(app, access, access.secrets if options.passwords else missing(app.ws, access))


def _recorded(app: App, access: SnmpAccess, asked: Iterable[str]) -> Answer:
    """Store the access with the passwords that were just typed, and say where they are."""
    given = _typed(app, access, asked)
    store = save(app.ws, access, **given)
    out = app.console.out
    out.line(_("The SNMP access {name} is recorded for {addresses}.", name=access.name, addresses=access.addresses))
    if store.notice is not None:
        app.console.notice(f"{store.notice} " + _("Each discovery asks for them again."))
    elif given:
        out.line(_("Its passwords are kept by: {store}.", store=store.place))
    _weakness(app, access)
    if outside := access.addresses - app.ws.scope().allowed:
        app.console.notice(_("Outside the perimeter, and never contacted: {addresses}.", addresses=outside))
    app.console.tell(_("To read its tables: {command}", command=f"{PROGRAM} discover --profile standard"))
    return Answer({"access": _data(access), "permanent": store.permanent, "store": str(store.place)})


def _typed(app: App, access: SnmpAccess, kinds: Iterable[str]) -> dict[str, str]:
    """The passwords, from the keyboard without displaying them, or from the program that gives them."""
    if app.console.interactive:
        return {kind: app.console.secret(_(QUESTIONS[kind], name=access.name)) for kind in kinds}
    return {kind: (sys.stdin.readline() if sys.stdin is not None else "").rstrip("\r\n") for kind in kinds}


def ask_passwords(app: App, chosen: Iterable[SnmpAccess]) -> None:
    """Ask for the passwords that nobody kept. An empty answer leaves the devices of this access unread."""
    for access in chosen:
        given = _typed(app, access, missing(app.ws, access))
        if given and all(given.values()):
            save(app.ws, access, **given)


def forget(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the access"))
    parser.about(_("Removes an SNMP access and erases its passwords from this computer."), "Core")
    return _forget


def _forget(app: App, options: Namespace) -> Answer:
    known = _known(app, options.name)
    remove(app.ws, known.id)
    app.console.out.line(_("The SNMP access {name} is removed.", name=known.name))
    return Answer({"removed": known.name})
