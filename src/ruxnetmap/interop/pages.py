"""Pages for a wiki or a documentation tool: an index, and one Markdown page per device.

Separate pages can be linked, and each file keeps its name as long as the device keeps its own, so a new export
replaces the pages of the previous one. What comes from the network can neither format a page nor add a link.
"""
from __future__ import annotations

import re
import zipfile
from collections import defaultdict
from collections.abc import Iterable, Iterator, Sequence
from typing import IO

from ruxnetmap import config
from ruxnetmap.audit.rules import message
from ruxnetmap.core import words
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Device, Presence, sort_ip
from ruxnetmap.core.text import utc_now
from ruxnetmap.interop.export import Selection, opened, shown, slug
from ruxnetmap.storage.findings import Finding
from ruxnetmap.topology.graph import Edge, Layer

_SPECIAL = re.compile(r"([\\`*_{}\[\]<>|~&$#@])")
_LINK = re.compile(r"\b(?:https?|ftp)(?=://)|\bwww(?=\.)", re.I)      # turned into a link by many tools
_BLOCK = re.compile(r"^(\d*)([-+=.)])")                               # starts a list, a title or a rule
IDENTITY = ("type", "hostname", "alias", "vendor", "model", "serial", "asset", "os", "firmware", "nic_vendor",
            "domain", "workgroup", "role", "location", "owner", "contact", "criticality", "vlan")


def text(value: object) -> str:
    """The same words, without any meaning for Markdown or HTML."""
    return _LINK.sub(r"\g<0>\\", _SPECIAL.sub(r"\\\1", str(value)))


def page_of(device: Device) -> str:
    """Name of the page. The end of the identifier separates two devices with the same name."""
    return f"{slug(device.title)}-{re.sub(r'[^a-z0-9]', '', device.id)[-8:]}.md"


def _table(titles: Sequence[str], rows: Iterable[Sequence[str]]) -> list[str]:
    lines = ["| " + " | ".join(cell or " " for cell in row) + " |" for row in rows]
    return ["| " + " | ".join(titles) + " |", "|" + " --- |" * len(titles), *lines, ""] if lines else []


def _day(stamp: str) -> str:
    return stamp[:10]


def write(chosen: Selection, out: IO[bytes]) -> None:
    found: dict[str, list[Finding]] = defaultdict(list)
    for finding in chosen.ws.findings.select(open_only=True):
        found[finding.device_id or ""].append(finding)
    around: dict[str, list[Edge]] = defaultdict(list)
    for edge in chosen.relations:
        for end in (edge.a, edge.b):
            around[end].append(edge)
    made = _("Written by {name} {version} on {date} UTC. The next export replaces this page: keep your own text in "
             "another one.", name=config.APP, version=config.VERSION, date=utc_now()[:16].replace("T", " "))
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("index.md", _document([*_index(chosen, around), f"*{made}*"]))
        for device in chosen.devices:
            chosen.cancel.check()
            archive.writestr(f"devices/{page_of(device)}", _document(
                [*_page(chosen, device, found[device.id], around[device.id]), f"*{made}*"]))


def _document(lines: Iterable[str]) -> bytes:
    return ("\n".join(lines) + "\n").encode()


def _index(chosen: Selection, around: dict[str, list[Edge]]) -> Iterator[str]:
    ws, scan = chosen.ws, chosen.last_scan
    yield f"# {text(ws.name)}\n"
    if ws.description:
        yield f"{text(ws.description)}\n"
    yield plural(len(chosen.devices), "{count} device", "{count} devices") + "\n"
    if chosen.query:
        yield _("Only the devices of this search: {query}", query=text(chosen.query.text)) + "\n"
    if scan is not None:
        yield _("Last scan: {date} UTC, seen from {vantage}.", date=scan.started_at[:16].replace("T", " "),
                vantage=f"`{scan.vantage}`") + "\n"
    home: dict[str, list[Device]] = defaultdict(list)
    for device in chosen.devices:
        segments = [e.b for e in around[device.id] if e.layer is Layer.MEMBERSHIP and e.a == device.id]
        for key in segments or [""]:
            home[key].append(device)
    nodes = chosen.whole.nodes
    for key in sorted(home, key=lambda k: (not k, k)):
        if key:
            node = nodes[key]
            aside = ", ".join(p for p in (node.subtitle, _("assumed size") if node.assumed else "") if p)
            yield f"## {text(node.title)}" + (f" ({text(aside)})" if aside else "") + "\n"
        else:
            yield f"## {_('Without IP address')}\n"
        yield from _table(
            (_("Name"), _("Addresses"), _("Type"), _("Operating system"), _("Location"), _("State")),
            ((f"[{text(d.title)}](devices/{page_of(d)})", ", ".join(f"`{ip}`" for ip in d.ips), shown(d, "type"),
              text(d.get("os")), text(d.get("location")), _(d.presence.label)) for d in home[key]))
    if not chosen.query:
        yield _('Replace the whole folder "devices" at each export: the page of a device that was renamed has a '
                "new name.") + "\n"


def _page(chosen: Selection, device: Device, findings: list[Finding], around: list[Edge]) -> Iterator[str]:
    yield f"# {text(device.title)}\n"
    yield f"[{_('All devices')}](../index.md)\n"
    unverified = device.presence is Presence.UNVERIFIED       # The dates are those of a file.
    if unverified:
        yield _("Known from a file or a cache since {date}. Nothing has answered yet.",
                date=_day(device.first_seen)) + "\n"
    else:
        yield _("{state} since {date}. First seen on {first}, last seen on {last}.", state=_(device.presence.label),
                date=_day(device.presence_since), first=_day(device.first_seen), last=_day(device.last_seen)) + "\n"
    yield f"## {_('Identity')}\n"
    yield from _table((_("Attribute"), _("Value"), _("Confidence"), _("Source")), (
        (words.attribute(name), text(shown(device, name)), _(value.level.label),
         text(words.origin(value.source, "" if name == "type" else value.method)))
        for name in IDENTITY if (value := device.values.get(name))))
    if device.tags:
        yield f"{_('Tags')}: {', '.join(map(text, device.tags))}\n"
    if notes := device.get("notes"):
        yield f"## {_('Notes')}\n"
        lines = (_BLOCK.sub(r"\1\\\2", text(line.strip())) for line in notes.splitlines())
        yield "  \n".join(lines) + "\n"
    yield f"## {_('Addresses')}\n"
    addresses = sorted(device.addresses, key=lambda a: (not a.current, sort_ip(a.ip)))
    yield from _table((_("Address"), _("Hardware address"), _("First seen"), _("Last seen"), _("State")), (
        (f"`{a.ip}`" if a.ip else "", f"`{a.mac}`" if a.mac else "", _day(a.first_seen),
         "" if unverified else _day(a.last_seen), _("In use") if a.current else _("Previous")) for a in addresses))
    if services := opened(device):
        yield f"## {_('Services')}\n"
        yield from _table((_("Port"), _("Service"), _("Software"), _("Encrypted"), _("Source"), _("Last seen")), (
            (f"`{s.key}`", text(s.name), text(s.software), _("Yes") if s.encrypted else "",
             text(words.origin(s.source, s.method)), _day(s.last_seen)) for s in services))
    if findings:
        yield f"## {_('Findings')}\n"
        yield from _table((_("Severity"), _("Finding"), _("Service"), _("Status"), _("Since")), (
            (_(f.severity.label), text(message(f)), f"`{f.service}`" if f.service else "", _(f.status.label),
             _day(f.first_seen)) for f in findings))
    relations = [e for e in around if e.layer is not Layer.MEMBERSHIP]
    if relations:
        yield f"## {_('Links')}\n"
        yield from _table((_("Kind"), _("With"), _("Port here"), _("Port there"), _("Certainty")), (
            _relation(chosen, device.id, edge) for edge in relations))


def _relation(chosen: Selection, here: str, edge: Edge) -> tuple[str, ...]:
    there, ports = (edge.b, (edge.a_port, edge.b_port)) if edge.a == here else (edge.a, (edge.b_port, edge.a_port))
    node = chosen.whole.nodes[there]
    title = text(node.title)
    if node.device is not None and there in chosen.ids:        # The others have no page in this export.
        title = f"[{title}]({page_of(node.device)})"
    kind = _("Gateway of") if edge.layer is Layer.GATEWAY and edge.b == here else _(edge.layer.label)
    return kind, title, text(ports[0]), text(ports[1]), _(edge.certainty.label)
