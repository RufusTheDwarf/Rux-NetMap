"""The inventory: lists, searches, the evidence behind one device and the corrections of the operator."""
from __future__ import annotations

import difflib
from argparse import Namespace
from collections.abc import Callable, Collection, Iterable
from dataclasses import replace
from typing import Any

from ruxnetmap.audit.rules import VULNERABILITY, message
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, CommandError, Handler
from ruxnetmap.cli.audit import to_verify
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import (
    CRITICALITIES,
    MANUAL_FIELDS,
    Device,
    DeviceType,
    Presence,
    Service,
    Value,
    sort_ip,
)
from ruxnetmap.core.model import PortState, Severity, level_for
from ruxnetmap.core.query import FIELDS, parse
from ruxnetmap.core.words import ATTRIBUTES, TECHNICAL, attribute, milliseconds, origin
from ruxnetmap.history import document
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.intel.oui import maker

URGENT = 10             # possible vulnerabilities displayed with a device
_REMOVED = ("removed", "decommissioned")


def _risk(device: Device) -> int:
    return -Severity(device.risk).rank if device.risk else 1


def _confidence(value: Value | None) -> Cell:
    return words.level(value.level) if value is not None else Cell("")


# Columns of the list: how each one is displayed, and read from a device.
COLUMNS: dict[str, tuple[Column, Callable[[Device], str | Cell]]] = {
    "address": (Column(N_("Address")), words.address),
    "name": (Column(N_("Name"), least=16), lambda d: d.name),
    "type": (Column(N_("Type"), rank=1), lambda d: _(d.type.label)),
    "confidence": (Column(N_("Confidence"), rank=6), lambda d: _confidence(d.values.get("type"))),
    "vendor": (Column(N_("Maker"), least=14, rank=4), words.maker),
    "model": (Column(N_("Model"), least=14, rank=7), lambda d: d.get("model")),
    "system": (Column(N_("System"), least=16, rank=5), lambda d: d.get("os")),
    "ports": (Column(N_("Open ports"), least=16, rank=3, listed=True), words.ports),
    "presence": (Column(N_("Presence")), lambda d: words.presence(d.presence)),
    "risk": (Column(N_("Risk"), rank=2), lambda d: words.severity(d.risk)),
    "vulnerabilities": (Column(N_("Possible CVEs"), right=True, rank=7), lambda d: str(d.vulnerabilities or "")),
    "seen": (Column(N_("Last seen"), rank=8), lambda d: words.when(d.answered_at)),
    "first": (Column(N_("First seen"), rank=9), lambda d: words.when(d.first_seen)),
    "mac": (Column(N_("Hardware address"), rank=9), lambda d: ", ".join(d.macs)),
    "latency": (Column(N_("Response"), right=True, rank=9),
                lambda d: milliseconds(d.latency_ms) if d.latency_ms is not None else ""),
    "serial": (Column(N_("Serial number"), rank=9), lambda d: d.get("serial")),
    "location": (Column(N_("Location"), least=12, rank=9), lambda d: d.get("location")),
    "owner": (Column(N_("Owner"), least=12, rank=9), lambda d: d.get("owner")),
    "tags": (Column(N_("Tags"), least=12, rank=9, listed=True), lambda d: ", ".join(d.tags)),
    "id": (Column(N_("Identifier"), rank=9), lambda d: d.id),
}
USUAL = ("address", "name", "type", "confidence", "vendor", "system", "ports", "presence", "risk",
         "vulnerabilities")
SORTS: dict[str, Callable[[Device], Any]] = {
    "address": lambda d: sort_ip(d.ip), "name": lambda d: (not d.name, d.name.casefold()),
    "type": lambda d: str(d.type), "vendor": lambda d: (not words.maker(d), words.maker(d).casefold()),
    "risk": _risk, "vulnerabilities": lambda d: -d.vulnerabilities, "seen": lambda d: d.answered_at,
    "first": lambda d: d.first_seen,
    "latency": lambda d: (d.latency_ms is None, d.latency_ms or 0.0)}


def table(app: App, devices: Iterable[Device], columns: Collection[str] = USUAL, *,
          new: Collection[str] | None = None) -> None:
    """The devices, one per line. `new` replaces the presence by what this run discovered."""
    chosen = [(replace(c, title=_(c.title)), read) for name in columns for c, read in [COLUMNS[name]]
              if new is None or name != "presence"]
    if new is not None:
        chosen.append((Column(_("Known")), lambda d: Cell(_("New"), "cyan") if d.id in new else _("Before")))
    app.console.out.table([c for c, _read in chosen], [[read(d) for _c, read in chosen] for d in devices])
    app.console.narrow()


def inventory(parser: Parser) -> Handler:
    parser.argument("search", nargs="*", help=_("conditions that a device must satisfy. Without it, every device"))
    parser.option("--services", action="store_true", help=_("list the services, one per line"))
    parser.option("--all", action="store_true",
                  help=_("also the removed devices, or the ports that are not open with --services"))
    parser.option("--sort", metavar="KEY", type=one_of(SORTS), default="address",
                  help=_("order: {names}", names=", ".join(SORTS)))
    parser.option("--reverse", action="store_true", help=_("reverse the order"))
    parser.option("--limit", metavar="NUMBER", type=number(1, 1_000_000), help=_("only the first ones"))
    parser.option("--columns", metavar="LIST", help=_("columns, separated by commas: {names}",
                                                      names=", ".join(COLUMNS)))
    parser.about(_("Lists the devices of the workspace, and searches among them.\n\nA space between two conditions "
                   "means and, a comma between two values means or, a leading minus excludes. A word alone is "
                   "searched in the names, the addresses, the makers, the models and the systems."),
                 "", "type:server port:443", "vendor:HP,Dell -status:offline", "--services service:ssh",
                 '"seen:>30d" --columns address,name,mac,seen')
    parser.notes(_("Fields of a search:"), ((f"{f.name}:", _(f.help)) for f in FIELDS.values()))
    return _inventory


def _inventory(app: App, options: Namespace) -> Answer:
    text = " ".join(options.search).strip()
    query = parse(text)
    everything = options.all or any(word in text.casefold() for word in _REMOVED)
    known = app.ws.inventory.devices(everything=everything)
    found = sorted(query.devices(known), key=SORTS[options.sort], reverse=options.reverse)
    columns = [c.strip().casefold() for c in options.columns.split(",")] if options.columns else USUAL
    if unknown := [c for c in columns if c not in COLUMNS]:
        raise CommandError("{name} is not a column. Use: {options}.", name=unknown[0],
                           options=", ".join(COLUMNS))
    if options.services:
        services = [(d, s) for d in found for s in d.services
                    if (options.all or s.state is PortState.OPEN) and query.service(d, s)][:options.limit]
        _services(app, services, every=options.all)
        return Answer({"search": text, "total": len(services), "services": [
            {"device": d.id, "address": d.ip, "name": d.name, **service_data(s),
             "last_seen": s.last_seen if d.answered_at else None} for d, s in services]})
    shown = found[:options.limit]
    if options.columns:
        # What was asked by name is always displayed, even on a narrow terminal.
        app.console.out.table([replace(COLUMNS[n][0], title=_(COLUMNS[n][0].title), rank=0) for n in columns],
                              [[COLUMNS[n][1](d) for n in columns] for d in shown])
    else:
        table(app, shown)
    if not known:
        app.console.tell(_("The inventory is empty. To fill it: {command}", command=f"{PROGRAM} discover"))
    elif not found:
        app.console.tell(_("No device matches this search, among {count}.", count=len(known)))
    else:
        app.console.tell()
        app.console.tell(plural(len(known), "{count} device.", "{count} devices.") if len(shown) == len(known) else
                         _("{shown} of {total} devices.", shown=len(shown), total=len(known)))
    return Answer({"search": text, "total": len(found), "devices": [words.brief(d) for d in shown]})


def _services(app: App, found: list[tuple[Device, Service]], *, every: bool) -> None:
    """One line per service. The state is only useful when the closed ones are listed too."""
    app.console.out.table(
        (Column(_("Address")), Column(_("Device"), least=16, rank=1), Column(_("Port")),
         *([Column(_("State"))] if every else []), Column(_("Service")), Column(_("Software"), least=16, rank=2),
         Column(_("Confidence"), rank=3), Column(_("Last seen"), rank=4)),
        [(s.addresses[0] if s.addresses else d.ip, d.name, s.key, *([_state(s)] if every else []), _(s.label),
          s.software, words.level(level_for(s.score)), words.when(s.last_seen if d.answered_at else ""))
         for d, s in found])
    if not found:
        app.console.tell(_("No service matches this search."))


def _state(service: Service) -> str:
    return _(service.state.label)


def service_data(s: Service) -> dict[str, Any]:
    return {"port": s.port, "protocol": s.proto, "state": str(s.state), "service": s.name, "software": s.software,
            "product": s.product, "version": s.version, "encrypted": s.encrypted, "score": s.score,
            "level": str(level_for(s.score)), "source": s.source, "method": s.method, "first_seen": s.first_seen,
            "last_seen": s.last_seen}


# One device

def find(app: App, text: str) -> Device:
    """The device that this text designates. The short form of a full name is enough when only one has it."""
    try:
        return app.ws.inventory.find(text)
    except StorageError as exc:
        wanted = text.strip().casefold()
        known = {d.id: d.name.casefold() for d in app.ws.inventory.devices(everything=True) if d.name}
        found = [i for i, name in known.items() if name.partition(".")[0] == wanted]
        if len(found) == 1:
            return app.ws.inventory.device(found[0])
        close = difflib.get_close_matches(wanted, {x for name in known.values() for x in (
            name, name.partition(".")[0])}, 1)
        raise CommandError(exc.message, hint=_("Did you mean {name}?", name=close[0]) if close else
                           _("The devices: {command}", command=f"{PROGRAM} inventory")) from exc


def _device(parser: Parser, *, several: bool = False) -> None:
    parser.argument("device", **({"nargs": "+"} if several else {}),
                    help=_("address, name, hardware address or identifier"))


def show(parser: Parser) -> Handler:
    _device(parser)
    parser.option("--evidence", action="store_true",
                  help=_("every observation, including the ones that were not retained"))
    parser.about(_("Shows everything known about one device. Each value has its confidence, its source and its "
                   "date.\n\n\"{program} device ADDRESS\" does the same.", program=PROGRAM),
                 "192.168.50.10", "nas-01 --evidence")
    return _show


def _show(app: App, options: Namespace) -> Answer:
    device, out = find(app, options.device), app.console.out
    findings = app.ws.findings.select(device_id=device.id, open_only=True)
    changes = app.ws.inventory.changes(device_id=device.id, limit=5)
    data = document.device(device) | {
        "evidence": {name: v.evidence for name, v in sorted(device.values.items())},
        "findings": [{"id": f.id, "rule": f.rule, "severity": str(f.severity), "title": message(f),
                      "service": f.service} for f in findings]}
    out.line(Cell(device.title, "bold"))
    kind = device.values.get("type")
    if kind is not None:
        out.line(f"{_(device.type.label)}, {_(kind.level.label).lower()}")
    out.line()
    note = f". {device.presence_note}" if device.presence_note else ""
    # What is only known from a file was never seen: nothing answered yet.
    answered = bool(device.answered_at)
    out.fields((
        (_("Presence"), Cell(f"{_(device.presence.label)}{note}", words.presence(device.presence).style)),
        (_("Last seen"), words.when(device.answered_at)),
        (_("First seen") if answered else _("Known since"), words.when(device.first_seen)),
        (_("Response"), milliseconds(device.latency_ms) if device.latency_ms is not None else ""),
        (_("Tags"), ", ".join(device.tags)), (_("Identifier"), device.id)))
    out.heading(_("Addresses"))
    out.table(
        (Column(_("Address")), Column(_("Hardware address")),
         Column(_("Network card"), least=16, rank=2, whole=True),
         Column(_("State"), rank=1), Column(_("Last seen") if answered else _("Known since"), rank=3)),
        [(a.ip, a.mac, m.organisation if (m := maker(a.mac)) else "", _("Current") if a.current else _("Former"),
          words.when(a.last_seen if answered else a.first_seen))
         for a in sorted(device.addresses, key=lambda a: (not a.current, sort_ip(a.ip)))])
    _values(app, device)
    if options.evidence:
        _evidence(app, device)
    if device.services:
        out.heading(_("Services"))
        out.table(
            (Column(_("Port")), Column(_("State")), Column(_("Service")),
             Column(_("Software"), least=16, whole=True), Column(_("Confidence"), rank=1),
             Column(_("Source"), least=12, rank=2, whole=True),
             Column(_("Last seen") if answered else _("Known since"), rank=3)),
            [(s.key, _state(s), _(s.label), s.software, words.level(level_for(s.score)),
              str(origin(s.source, s.method)), words.when(s.last_seen if answered else s.first_seen))
             for s in device.services])
    _certificates(app, device)
    if proven := [f for f in findings if f.kind != VULNERABILITY]:
        out.heading(_("Open findings"))
        out.table((Column(_("Severity")), Column(_("Finding"), least=30, whole=True), Column(_("Service"), rank=2),
                   Column(_("Identifier"), rank=1)),
                  [(words.severity(f.severity), message(f), f.service, f.id[:8]) for f in proven])
    to_verify(app, [f for f in findings if f.kind == VULNERABILITY], None, URGENT,
              f"{PROGRAM} findings --kind vulnerability --search ip:{device.ip}")
    if changes:
        out.heading(_("Last changes"))
        out.table((Column(_("Date")), Column(_("Change"), least=30, whole=True)),
                  [(words.when(c.at), words.change(c)) for c in changes])
    return Answer({"device": data})


def _shown(name: str, value: str) -> str:
    return _(DeviceType(value).label) if name == "type" and value in set(DeviceType) else value


def _values(app: App, device: Device) -> None:
    """Every value: what describes the device, then the details that only help to understand a conclusion."""
    ordered = [a for a in dict.fromkeys(("alias", "hostname", *ATTRIBUTES, *sorted(device.values)))
               if a in device.values]
    for title, technical in ((_("Values"), False), (_("Technical details"), True)):
        rows = [(attribute(a), _shown(a, v.value).replace("\n", " "), words.level(v.level),
                 str(origin(v.source, "" if a == "type" else v.method)), words.when(v.seen_at))
                for a in ordered if (a in TECHNICAL) is technical for v in [device.values[a]]]
        if rows:
            app.console.out.heading(title)
            app.console.out.table(
                (Column(_("Attribute"), least=14, whole=True), Column(_("Value"), least=20, whole=True),
                 Column(_("Confidence")), Column(_("Source"), least=14, rank=1, whole=True),
                 Column(_("Observed"), rank=2)), rows)


def _evidence(app: App, device: Device) -> None:
    """Why each value was retained: every claim, or the rules that decided the type."""
    out = app.console.out
    for name, value in sorted(device.values.items()):
        if not value.evidence:
            continue
        out.heading(_("Evidence: {name}", name=attribute(name)))
        if name == "type":
            out.table((Column(_("Suggests")), Column(_("Weight"), right=True),
                       Column(_("Because"), least=24, whole=True), Column(_("Observation"), least=20, whole=True)),
                      [(_shown("type", str(e.get("type", ""))), str(e.get("weight", "")), _(str(e.get("why", ""))),
                        str(e.get("matched", ""))) for e in value.evidence])
        else:
            out.table((Column(_("Observation"), least=20, whole=True), Column(_("Confidence")),
                       Column(_("Score"), right=True, rank=2), Column(_("Source"), least=14, whole=True),
                       Column(_("Observed"), rank=1)),
                      [(str(e["value"]), words.level(level_for(e["score"])), str(e["score"]),
                        str(origin(e["source"], e["method"])), words.when(e["seen_at"], seconds=True))
                       for e in value.evidence])


def _certificates(app: App, device: Device) -> None:
    found = [(s, c, s.tls) for s in device.services if s.tls and (c := s.tls.get("certificate"))]
    if not found:
        return
    app.console.out.heading(_("Certificates"))
    app.console.out.table(
        (Column(_("Port")), Column(_("Issued to"), least=20, whole=True),
         Column(_("Issuer"), least=16, rank=2, whole=True), Column(_("Valid until")),
         Column(_("Trust"), least=16, rank=1, whole=True), Column(_("TLS versions"), rank=3)),
        [(s.key, ", ".join(c.get("names") or [str(c.get("common_name") or "")]), str(c.get("issuer") or ""),
          str(c.get("not_after") or "")[:10], str(tls.get("trust") or ""), ", ".join(tls.get("versions") or ()))
         for s, c, tls in found])


# Decisions of the operator

def _decided(app: App, device_id: str, text: str) -> Answer:
    """Say what was recorded, and apply the rules again: they depend on it."""
    app.console.out.line(text)
    counts = app.reassess()
    return Answer({"device": words.brief(app.ws.inventory.device(device_id)), **counts})


def assign(parser: Parser) -> Handler:
    _device(parser)
    parser.argument("change", nargs="+", metavar="FIELD=VALUE", help=_("value to record. An empty one is removed"))
    parser.about(_("Records values that you know. They always win over the automatic ones, which stay visible next "
                   "to them."),
                 "192.168.50.10 alias=\"Main storage\" location=\"Rack 2\" criticality=high", "nas-01 type=nas",
                 "nas-01 location=")
    accepted = {"type": ", ".join(DeviceType), "criticality": ", ".join(CRITICALITIES), "approved": "yes, no"}
    parser.notes(_("Fields:"), ((name, f"{_(label)}: {accepted[name]}" if name in accepted else _(label))
                                for name, label in MANUAL_FIELDS.items()))
    return _assign


def _assign(app: App, options: Namespace) -> Answer:
    device = find(app, options.device)
    changes = []
    for item in options.change:
        name, equal, value = item.partition("=")
        name = {"name": "alias", "hostname": "alias"}.get(name.strip().casefold(), name.strip().casefold())
        if not equal or name not in MANUAL_FIELDS:
            raise CommandError("{item} is not a field and its value. Fields: {options}.", item=item,
                               options=", ".join(MANUAL_FIELDS))
        if name == "approved" and value not in ("", "yes", "no"):
            raise CommandError("Write approved=yes or approved=no.")
        changes.append((name, "" if (name, value) == ("approved", "no") else value.strip()))
    with app.ws.db.transaction():
        for name, value in changes:
            app.ws.inventory.set_manual(device.id, name, value)
    shown = "; ".join(f"{_(MANUAL_FIELDS[n])}: {_shown(n, v) or _('automatic')}" for n, v in changes)
    return _decided(app, device.id, f"{device.title}. {shown}.")


def tag(parser: Parser) -> Handler:
    _device(parser)
    parser.argument("tag", nargs="+", help=_("tags to add"))
    parser.about(_("Adds tags. A search such as tag:backup finds them, and a policy can use them."),
                 "192.168.50.10 backup critical")

    def run(app: App, options: Namespace) -> Answer:
        device = find(app, options.device)
        return _tagged(app, device, {*device.tags, *options.tag})
    return run


def untag(parser: Parser) -> Handler:
    _device(parser)
    parser.argument("tag", nargs="+", help=_("tags to remove"))
    parser.about(_("Removes tags from a device."), "192.168.50.10 backup")

    def run(app: App, options: Namespace) -> Answer:
        device = find(app, options.device)
        return _tagged(app, device, {*device.tags} - {t.casefold() for t in options.tag})
    return run


def _tagged(app: App, device: Device, tags: set[str]) -> Answer:
    app.ws.inventory.set_tags(device.id, tags)
    now = app.ws.inventory.device(device.id)
    return _decided(app, device.id, _("Tags of {name}: {tags}.", name=now.title, tags=", ".join(now.tags) or "-"))


def approve(parser: Parser) -> Handler:
    parser.argument("device", nargs="*", help=_("address, name, hardware address or identifier"))
    parser.option("--all", action="store_true", help=_("every device of the inventory"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Declares that devices are known and expected. From then on, the audit reports the devices that "
                   "nobody approved and the services that appear on an approved one."),
                 "192.168.50.10 printer-2f", "--all")
    return _approve


def _approve(app: App, options: Namespace) -> Answer:
    store = app.ws.inventory
    if bool(options.device) is options.all:
        raise CommandError("Name the devices to approve, or add --all.")
    chosen = store.devices() if options.all else [find(app, text) for text in options.device]
    if options.all:
        app.confirm(plural(len(chosen), "Approve the only device of the inventory?",
                           "Approve the {count} devices of the inventory?"), yes=options.yes)
    with app.ws.db.transaction():
        for device in chosen:
            store.set_manual(device.id, "approved", "yes")
    app.console.out.line(plural(len(chosen), "{count} device is approved.", "{count} devices are approved."))
    return Answer({"approved": [d.id for d in chosen], **app.reassess()})


STATES = {"removed": (Presence.REMOVED, N_("no longer wanted in the inventory")),
          "decommissioned": (Presence.DECOMMISSIONED, N_("switched off for good")),
          "restored": (Presence.UNVERIFIED, N_("back in the inventory, until a discovery finds it"))}


def presence(parser: Parser) -> Handler:
    _device(parser)
    parser.argument("state", type=one_of(STATES), help=_("one of the states below"))
    parser.option("--note", metavar="TEXT", default="", help=_("reason, kept with the device"))
    parser.about(_("Declares what a scan cannot know. A device that does not answer is never removed by itself: "
                   "only you decide. Its history is kept, and it comes back if it answers again."),
                 "192.168.50.30 decommissioned --note \"Replaced in June\"")
    parser.notes(_("States:"), ((name, _(text)) for name, (_value, text) in STATES.items()))
    return _presence


def _presence(app: App, options: Namespace) -> Answer:
    device = find(app, options.device)
    app.ws.inventory.set_presence(device.id, STATES[options.state][0], options.note)
    now = app.ws.inventory.device(device.id)
    return _decided(app, device.id, f"{now.title}: {_(now.presence.label).lower()}.")


def merge(parser: Parser) -> Handler:
    parser.argument("device", help=_("device that stays"))
    parser.argument("other", help=_("entry to merge into it, which disappears"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Declares that two entries of the inventory are one device, for example a server with two "
                   "network cards. Their observations are gathered, and the next scans follow this decision."),
                 "192.168.50.10 192.168.60.11")

    def run(app: App, options: Namespace) -> Answer:
        return _merged(app, options.device, options.other, yes=options.yes)
    return run


def _merged(app: App, first: str, second: str, *, yes: bool) -> Answer:
    keep, other = find(app, first), find(app, second)
    if keep.id == other.id:
        raise CommandError("{first} and {second} are already the same device.", first=first,
                           second=second)
    app.confirm(_("Merge {other} ({ip}) into {keep} ({main})?", other=other.title, ip=other.ip or "-",
                  keep=keep.title, main=keep.ip or "-"), yes=yes)
    Correlator(app.ws).merge(keep.id, other.id)
    now = app.ws.inventory.device(keep.id)
    return _decided(app, keep.id, _("{name} now has the addresses {addresses}.", name=now.title,
                                    addresses=", ".join(now.ips) or "-"))


def split(parser: Parser) -> Handler:
    _device(parser)
    parser.argument("address", help=_("address that belongs to another device"))
    parser.about(_("Detaches one address, and the observations made on it, into a device of its own."),
                 "192.168.50.10 192.168.50.77")
    return _split


def _split(app: App, options: Namespace) -> Answer:
    device = find(app, options.device)
    fresh = Correlator(app.ws).split(device.id, options.address)
    answer = _decided(app, fresh, _("{address} is now a separate device: {id}.", address=options.address, id=fresh))
    answer.data["detached_from"] = device.id
    return answer


def suggestions(parser: Parser) -> Handler:
    parser.about(_("Lists the entries that could be one device. Nothing is ever merged without your decision."), "")
    return _suggestions


def _suggestions(app: App, _options: Namespace) -> Answer:
    known = {d.id: d for d in app.ws.inventory.devices(everything=True)}
    found = [(known[a], known[b], reason, at) for a, b, reason, at in app.ws.inventory.suggestions()
             if a in known and b in known]
    app.console.out.table(
        (Column(_("Device")), Column(_("Address")), Column(_("Could be")), Column(_("Address")),
         Column(_("Reason"), least=30, rank=1), Column(_("Date"), rank=2)),
        [(a.title, a.ip, b.title, b.ip, _(reason), words.when(at)) for a, b, reason, at in found])
    if found:
        app.console.tell()
        app.console.tell(_("If they are one device: {command}", command=f"{PROGRAM} device accept DEVICE OTHER"))
        app.console.tell(_("If they are not: {command}", command=f"{PROGRAM} device dismiss DEVICE OTHER"))
    else:
        app.console.tell(_("No entry looks like another one."))
    return Answer({"suggestions": [{"a": words.brief(a), "b": words.brief(b), "reason": reason, "at": at}
                                   for a, b, reason, at in found]})


def _suggested(app: App, first: str, second: str) -> tuple[Device, Device]:
    a, b = find(app, first), find(app, second)
    if tuple(sorted((a.id, b.id))) not in {(x, y) for x, y, *_rest in app.ws.inventory.suggestions()}:
        raise CommandError("There is no suggestion about {first} and {second}.", first=a.title,
                           second=b.title, hint=_("The suggestions: {command}",
                                                  command=f"{PROGRAM} device suggestions"))
    return a, b


def accept(parser: Parser) -> Handler:
    parser.argument("device", help=_("device that stays"))
    parser.argument("other", help=_("entry to merge into it, which disappears"))
    parser.option("-y", "--yes", action="store_true", help=_("do not ask for a confirmation"))
    parser.about(_("Accepts a suggestion: both entries become one device."), "192.168.50.10 192.168.60.11")

    def run(app: App, options: Namespace) -> Answer:
        a, b = _suggested(app, options.device, options.other)
        return _merged(app, a.id, b.id, yes=options.yes)
    return run


def dismiss(parser: Parser) -> Handler:
    parser.argument("device", help=_("one of the two entries"))
    parser.argument("other", help=_("the other one"))
    parser.about(_("Dismisses a suggestion: these entries are two devices. It is not made again."),
                 "192.168.50.10 192.168.60.11")

    def run(app: App, options: Namespace) -> Answer:
        a, b = _suggested(app, options.device, options.other)
        app.ws.inventory.dismiss_suggestion(a.id, b.id)
        app.console.out.line(_("{first} and {second} stay two devices.", first=a.title, second=b.title))
        return Answer({"dismissed": [a.id, b.id]})
    return run
