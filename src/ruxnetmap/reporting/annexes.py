"""What the report cannot tell, then everything it is based on."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Iterator
from typing import TYPE_CHECKING

from ruxnetmap import config
from ruxnetmap.audit.rules import RULES
from ruxnetmap.core import words
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Device, Presence, Service, sort_ip
from ruxnetmap.core.model import PortState
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.interop.export import shown
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.collect import Records
from ruxnetmap.reporting.conduct import RUNS
from ruxnetmap.reporting.model import Block, Column, Heading, Row, Span, Table, Text
from ruxnetmap.storage.runs import Run
from ruxnetmap.vuln.database import STALE_DAYS

if TYPE_CHECKING:
    from ruxnetmap.reporting.audit import Audit

Limit = tuple[str, str]


# Limitations

def limitations(a: Audit) -> list[Block]:
    found: list[Limit] = []
    if a.options.anonymous:
        found.append((_("Anonymous copy"), _(
            "Names, hardware addresses, places, people and free texts are replaced. The addresses are numbered "
            "again: devices of one network stay together, and the numbers are not the real ones. The makers, the "
            "programs and their versions stay, as the devices announce them. The title and the comment were typed "
            "for this report: only the values known by the workspace are replaced there.")))
    found += [*_scans(a.f), *_ports(a.f), *_devices(a.f), *_data(a.f), *_notices(a.f.runs[:RUNS])]
    return [Text(_("What this report cannot tell. The absence of a device, of a service or of a finding only means "
                   "something inside these limits.")),
            Table("limits", _("Known limits"), (Column("subject", _("Subject")), Column("limit", _("Limit"))),
                  [Row(pair) for pair in found])]


def _scans(f: Records) -> Iterator[Limit]:
    scans = [r for r in f.runs if r.kind == "scan"]
    if f.synthetic:
        yield _("Demonstration"), _("Every device and every result of this workspace is invented.")
    if not scans:
        yield _("Scans"), _("No scan was carried out. Everything here comes from the operator or from imports.")
    for run in f.runs[:RUNS]:
        if run.status != "completed":
            yield _("Scan {number}", number=run.id), _(
                "{result} before its end, after {count} of {total} addresses.",
                result=_(t.STATUSES.get(run.status, run.status)), count=run.probed.count,
                total=run.targets.small(config.MAX_TARGETS).count)
    for c in f.coverage:
        if c.size > c.tested:
            yield str(c.entry.network), _(
                "{count} of {total} addresses were never tested. A device can exist there.",
                count=c.size - c.tested, total=c.size)
        elif not c.size and not c.entry.excluded:
            yield str(c.entry.network), _("This network is too large to test each address. Only the devices "
                                          "already seen by this computer or by the routers can be found.")
    seen = {r.vantage for r in scans if r.vantage}
    if len(seen) == 1:
        yield _("Point of view"), _("Everything was seen from {address}. A firewall can hide a device or a service "
                                    "from there, and show it elsewhere.", address=seen.pop())


def _ports(f: Records) -> Iterator[Limit]:
    tested = {p: {n for r in f.ports.values() for n in parse_ports(r.get(p, ""))} for p in ("tcp", "udp")}
    if 0 < len(tested["tcp"]) < 65_535:
        yield _("TCP ports"), _("{count} of {total} ports were tested. A service on another port is not seen.",
                                count=len(tested["tcp"]), total=65_535)
    if f.runs and not tested["udp"]:
        yield _("UDP ports"), _("No UDP port was tested. Services such as SNMP, TFTP or NTP can be missing.")
    if f.blind:
        yield _("Unknown ports"), plural(
            len(f.blind), "The ports of {count} device were never tested. Nothing can be said about its services.",
            "The ports of {count} devices were never tested. Nothing can be said about their services.")
    states = Counter(s.state for d in f.devices for s in d.services)
    if count := states[PortState.OPEN_FILTERED]:
        yield _("Silent ports"), plural(
            count, "{count} UDP port gave no answer: it is open, or a firewall dropped the request.",
            "{count} UDP ports gave no answer: they are open, or a firewall dropped the requests.")
    if count := sum(s.score < 55 for d in f.devices for s in d.open_services):
        yield _("Unidentified services"), plural(
            count, "{count} open port is only named after the usual service of its number.",
            "{count} open ports are only named after the usual service of their number.")


def _devices(f: Records) -> Iterator[Limit]:
    if absent := sum(d.presence in (Presence.NOT_OBSERVED, Presence.UNREACHABLE) for d in f.devices):
        yield _("Absent devices"), plural(
            absent, "{count} device did not answer. What is written about it can be out of date.",
            "{count} devices did not answer. What is written about them can be out of date.")
    if unseen := t.unseen(f.devices):
        yield _("Devices never seen"), unseen
    if f.doubles:
        yield _("Identity"), plural(
            f.doubles, "{count} pair of entries could be one device. The operator has not decided yet.",
            "{count} pairs of entries could be one device. The operator has not decided yet.")


def _data(f: Records) -> Iterator[Limit]:
    kinds = {x.kind for x in f.feeds}
    problem = str(f.problem) if f.problem is not None else ""
    if not problem and not f.data_date:
        problem = _("None was available. The absence of a vulnerability in this report proves nothing.")
    elif not problem and (f.age or 0) > STALE_DAYS:
        problem = _("They are {count} days old. Vulnerabilities published since are missing.", count=f.age)
    for text in filter(None, (problem, t.outdated(f.outdated))):
        yield _("Vulnerability data"), text
    for kind, text in (("kev", _("The list of exploited vulnerabilities (KEV) was not imported. The order is less "
                                 "precise.")),
                       ("epss", _("The probability of exploitation (EPSS) was not imported. The order is less "
                                  "precise."))):
        if f.data_date and kind not in kinds:
            yield _("Order of the vulnerabilities"), text
    if names := [_(RULES[r].title) for r in f.disabled if r in RULES]:
        yield _("Disabled checks"), _("The operator switched off: {names}.", names="; ".join(names))


def _notices(runs: list[Run]) -> Iterator[Limit]:
    """What the scans could not do, as they reported it: a method without permission, a silent server."""
    said: dict[str, list[Run]] = defaultdict(list)
    for run in runs:
        for notice in run.notices:
            said[str(notice)].append(run)
    for text, concerned in said.items():
        yield _("Notice of a scan") if any(r.kind == "scan" for r in concerned) else _("Notice of an import"), \
            f"{text} ({t.runs(concerned)})"


# Annexes

def annexes(a: Audit) -> list[Block]:
    """An empty annex is left out, and the next one takes its letter."""
    parts = ((_("Everything known about each device"), _attributes(a)),
             (_("Ports that are not closed"), _services(a)),
             (_("Ports tested and commands executed"), _executed(a.f)),
             (_("Words used in this report"), _glossary()))
    blocks: list[Block] = []
    for letter, (title, table) in zip("ABCD", (part for part in parts if part[1].rows)):
        blocks += [Heading(_("Annex {letter}. {title}", letter=letter, title=title)), table]
    return blocks


def _attributes(a: Audit) -> Table:
    rows: list[Row] = []
    for device in a.f.devices:
        a.cancel.check()
        rows += _attribute_rows(device, f"device-{a.numbers[device.id]}")
    return Table("attributes", "", (
        Column("device", _("Device"), "group"), Column("attribute", _("Attribute")),
        Column("value", _("Value"), "long"), Column("confidence", _("Confidence"), "id"),
        Column("source", _("Source")), Column("seen", _("Date"), "id", True)), rows)


def _attribute_rows(d: Device, anchor: str) -> Iterator[Row]:
    for item in sorted(d.addresses, key=lambda x: (not x.current, sort_ip(x.ip), x.mac)):
        both = f"{item.ip} ({item.mac})" if item.ip and item.mac else item.ip or item.mac
        yield Row((d.title, _("Address") if item.current else _("Former address"), both, "", "",
                   t.when(item.last_seen if d.answered_at else "")), anchor)
    for name, value in sorted(d.values.items()):
        if name not in words.TECHNICAL:
            yield Row((d.title, words.attribute(name), _("Yes") if name == "approved" else shown(d, name),
                       t.level(value.level), str(words.origin(value.source, value.method)), t.when(value.seen_at)),
                      anchor)
    if d.tags:
        yield Row((d.title, _("Tags"), ", ".join(d.tags), "", "", ""), anchor)
    yield Row((d.title, _("State"), t.presence(d.presence), "", "", t.when(d.answered_at)), anchor)
    yield Row((d.title, _("First seen") if d.answered_at else _("Known since"), t.when(d.first_seen), "", "", ""),
              anchor)


def _services(a: Audit) -> Table:
    rows = [Row((Span(d.title, link=f"#device-{a.numbers[d.id]}"), s.key,
                 Span(_(s.state.label), value=s.state.value), t.program(s, brief=True),
                 " ".join(filter(None, (s.software, f"({s.extra})" if s.extra else ""))), t.encryption(s),
                 _announced(s), t.level(s.score), str(words.origin(s.source, s.method)),
                 t.when(s.last_seen if d.answered_at and s.source != "import" else "")))
            for d in a.f.devices for s in d.services if s.state not in (PortState.CLOSED, PortState.UNKNOWN)]
    return Table("ports", "", (
        Column("device", _("Device"), "group"), Column("port", _("Port"), "id"),
        Column("state", _("State"), "id", True), Column("service", _("Service")), Column("software", _("Program")),
        Column("encrypted", _("Encrypted"), "id"), Column("announced", _("What it announces"), "long"),
        Column("confidence", _("Confidence"), "id", True), Column("source", _("Source"), "", True, under=True),
        Column("seen", _("Observed"), "id", True)), rows)


def _announced(service: Service) -> str:
    details, certificate = service.details, (service.tls or {}).get("certificate") or {}
    parts = [str(details.get("banner") or ""), str(details.get("http_title") or ""),
             _("realm {name}", name=details["http_realm"]) if details.get("http_realm") else "",
             _("certificate of {name}", name=certificate["subject"]) if certificate.get("subject") else ""]
    return "\n".join(p for p in parts if p)


def _executed(f: Records) -> Table:
    """The exact lists and commands, once for all the runs that share them."""
    said: dict[tuple[str, str], list[Run]] = defaultdict(list)
    repeated: dict[tuple[str, str], bool] = {}            # whether each run has a command that names these ports
    for run in f.runs[:RUNS]:
        commands = [str(command) for command in run.coverage.get("commands", ())]
        for proto in ("tcp", "udp"):
            if ports := f.ports.get(run.id, {}).get(proto):
                line = _("{protocol} ports tested", protocol=proto.upper()), ports.replace(",", ", ")
                said[line].append(run)
                names = re.compile(rf"(?<![\d,-]){re.escape(ports)}(?![\d,-])")
                repeated[line] = repeated.get(line, True) and any(map(names.search, commands))
        for command in commands:
            said[_("Command executed"), command].append(run)
    rows = {key: Row((t.runs(runs), *key)) for key, runs in said.items()}
    return Table("executed", "", (
        Column("runs", _("Scans"), "id"), Column("subject", _("Subject")), Column("detail", _("Detail"), "code")),
        list(rows.values()), brief=[row for key, row in rows.items() if not repeated.get(key)],
        gathered=_("The ports tested by Nmap are the ones that its command names."))


def _glossary() -> Table:
    return Table("glossary", "", (
        Column("domain", _("Domain"), "group"), Column("term", _("Term")), Column("meaning", _("Meaning"))),
        [Row((_(domain), Span(_(term), "strong"), _(meaning)))
         for domain, terms in t.GLOSSARY for term, meaning in terms])
