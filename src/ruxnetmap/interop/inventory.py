"""Inventories exported in JSON by Rux-NetMap, from another workspace or another computer.

The document holds conclusions, not observations. Each value keeps its source and its date, with a limited
score, and the type of a device is concluded again from them. What an operator entered by hand stays a
decision here, unless this workspace already has its own.
"""
from __future__ import annotations

import re
from collections import defaultdict
from ipaddress import ip_address, ip_interface
from itertools import islice
from typing import Any

from ruxnetmap import config
from ruxnetmap.core.evidence import IMPORTED
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import CRITICALITIES, MANUAL_FIELDS, DeviceType, Presence
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, Fact, HostRecord, Level, PortState, ServiceFact
from ruxnetmap.core.text import clean, clean_block
from ruxnetmap.history import document
from ruxnetmap.intel.classify import classify
from ruxnetmap.intel.correlate import mac_facts
from ruxnetmap.intel.resolve import MULTIPLE, Claim
from ruxnetmap.interop import Imported
from ruxnetmap.interop.intake import Entry, Intake, Link, counted, marked, moment
from ruxnetmap.interop.source import Source

_NAME = re.compile(r"[a-z0-9][a-z0-9_.-]{0,39}")
# Concluded again here, or only true seen from the computer that made the file.
_LEFT_OUT = frozenset({"type", "approved", "maker.type", "nic.role", "nic.platform", "nic.remote", "ttl",
                       "distance"})
# Attributes with several values whose texts can contain a comma: they are not separated again.
_PROSE = frozenset({"http.title", "http.server", "http.realm", "nmap.osmatch", "nmap.script", "alias.hostname"})
_CONFLICT = 50           # a value that another one contradicted, when only the first was exported
_OPEN = (PortState.OPEN, PortState.OPEN_FILTERED)


def matches(source: Source) -> bool:
    return source.is_json and isinstance(source.json, dict) and source.json.get("format") == document.FORMAT


def load(intake: Intake) -> Imported:
    data = document.check(intake.source.json, intake.source.name)
    entries: list[Entry] = []
    removed = approved = closed = 0
    for number, item in enumerate(data["devices"]):
        if number % 200 == 0:
            intake.step(number / len(data["devices"]))
        if item.get("presence") in (Presence.REMOVED, Presence.DECOMMISSIONED):
            removed += 1
            continue
        if entry := _entry(intake, item):
            entries.append(entry)
            approved += document.value(item, "approved") == "yes"
            closed += sum(service.get("state", "open") not in _OPEN for service in item["services"])
        else:
            intake.problem(Message.of("Device {name}", name=clean(document.title(item), 80)),
                           Message(N_("no IP address and no hardware address.")))
    if removed:
        intake.skipped += removed
        intake.notices.append(counted(
            removed, N_("One device was removed or decommissioned in the other workspace. It was left out."),
            N_("{count} devices were removed or decommissioned in the other workspace. They were left out.")))
    if approved:
        intake.notices.append(counted(
            approved, N_("One device was approved in the other workspace. Approve it here after your own review."),
            N_("{count} devices were approved in the other workspace. Approve them here after your own review.")))
    if closed:
        intake.notices.append(counted(
            closed, N_("One port that is not open any more in the other workspace was left out."),
            N_("{count} ports that are not open any more in the other workspace were left out.")))
    scan = data["scan"] if isinstance(data.get("scan"), dict) else {}
    generator = data["generator"] if isinstance(data.get("generator"), dict) else {}
    # The devices were observed by its last scan, however long the export was made after it.
    started = intake.date(scan.get("started_at"), intake.date(data["generated_at"]))
    return intake.store(
        entries, started=started, finished=intake.date(scan.get("finished_at"), started),
        tools={config.APP: clean(generator.get("version"), 40)},
        interface=clean(scan.get("interface"), 80), vantage=_vantage(scan.get("vantage")),
        drawn=[Link(str(x.get("a")), str(x.get("b")), clean(x.get("a_port"), 60), clean(x.get("b_port"), 60),
                    "logical" if x.get("kind") == "logical" else "physical", clean(x.get("note"), 300))
               for x in data["links"]])


def _entry(intake: Intake, item: dict[str, Any]) -> Entry | None:
    seen = intake.date(item.get("last_seen"))
    first = {"": intake.date(item.get("first_seen"), "")}
    records = []
    for address in [a for a in item["addresses"] if a.get("current", True)] or item["addresses"]:
        ip, mac = _ip(address.get("ip")), parse_mac(address.get("mac"))
        if ip is None and mac is None:
            continue
        date = intake.date(address.get("last_seen"), seen)
        records.append(HostRecord(ip, mac, "unknown", "inventory", None, date))
        if ip is not None:
            first[str(ip)] = intake.date(address.get("first_seen"), "")
    if not records:
        return None
    # The claims go with the address that identifies the device best, among those that will be kept.
    records.sort(key=lambda r: (r.ip is not None and not intake.permits(r.ip), r.mac is None,
                                r.ip is None or r.ip.version == 6))
    main = records[0]
    manual = _claims(intake, item, records)
    for service in item["services"]:
        fact = _service(intake, service, seen)
        if fact is None or fact.state not in _OPEN:       # The document does not say when a port was closed.
            continue
        places = service.get("addresses")
        # The addresses where it was seen, unless the device has changed since.
        for record in [r for r in records if isinstance(places, list) and str(r.ip) in places] or [main]:
            record.services.append(fact)
        first[fact.key] = intake.date(service.get("first_seen"), "")
    kind = item["values"].get("type", {"value": ""})
    if kind.get("manual") is not True and kind["value"] in set(DeviceType) and kind["value"] != _type(main):
        intake.declare(main, "imported.type", kind["value"], score=_score(kind.get("score")))
    return Entry(records, item["id"], [t for t in item["tags"] if isinstance(t, str)], manual,
                 {key: date for key, date in first.items() if date})


def _claims(intake: Intake, item: dict[str, Any], records: list[HostRecord]) -> dict[str, str]:
    """Add the values to the records, and return the ones that were entered by hand."""
    manual: dict[str, str] = {}
    for name, value in item["values"].items():
        text = clean_block(value["value"], 20_000) if name == "notes" else clean(value["value"], 1000)
        if value.get("manual") is True:
            if _acceptable(name, text):
                manual[name] = text if name == "notes" else clean(text, 200)
            continue
        if name in _LEFT_OUT or value.get("source") == "ieee" or not _NAME.fullmatch(name):
            continue
        source, method = clean(value.get("source"), 40) or "import", clean(value.get("method"), 120)
        method = method if source == "import" and method else marked(method or "inventory")
        score = min(_score(value.get("score")), _CONFLICT if value.get("level") == Level.CONFLICT else 100)
        parts = [text]
        if name in MULTIPLE - _PROSE:
            parts = text.split(", ")
            if len(text) >= 1000:
                parts.pop()          # The export cuts a long list, and its last value with it.
        # The addresses answered by a gateway at the first hop are how its interfaces were recognised.
        holders = [r for r in records if r.mac is None] if name == "gateway.address" else records[:1]
        for record in holders or records[:1]:
            date = intake.date(value.get("seen_at"), record.seen_at)
            record.facts += [Fact(name, part, source, method, score, date) for part in parts
                             if part and (name, part) != ("role", "this-computer")]
    return manual


def _acceptable(name: str, text: str) -> bool:
    """What the inventory accepts as a manual value. A damaged one is left out."""
    if name == "type":
        return text in set(DeviceType)
    if name == "criticality":
        return text in CRITICALITIES
    if name == "vlan":
        return re.fullmatch(r"[0-9]{1,4}", text) is not None and 1 <= int(text) <= 4094
    return name in MANUAL_FIELDS and name != "approved" and bool(text)


def _type(record: HostRecord) -> str:
    """What the rules conclude from these claims alone."""
    claims: dict[str, list[Claim]] = defaultdict(list)
    for fact in (*record.facts, *(mac_facts(record.mac, record.seen_at) if record.mac else ())):
        claims[fact.attribute].append(Claim.of(fact))
    claims["tls.subject"] = [Claim(str(subject), "tls", "certificate", 70, record.seen_at) for s in record.services
                             if (subject := ((s.tls or {}).get("certificate") or {}).get("subject"))]
    found = classify(claims, record.services, record.seen_at)
    return found.value if found else ""


def _service(intake: Intake, item: dict[str, Any], seen: str) -> ServiceFact | None:
    proto, port = item.get("protocol", "tcp"), item["port"]
    if proto not in ("tcp", "udp", "sctp") or type(port) is not int or not 0 < port < 65536:
        return None
    names = _texts(item["cpe"]) if isinstance(item.get("cpe"), list) else []
    return ServiceFact(
        proto, port, PortState.parse(str(item.get("state", "open"))),
        source=clean(item.get("source"), 40) or "import",
        method=marked(clean(item.get("method"), 120) or "inventory"), score=_score(item.get("score")),
        seen_at=intake.date(item.get("last_seen"), seen), name=clean(item.get("name"), 60),
        product=clean(item.get("product"), 160), version=clean(item.get("version"), 80),
        extra=clean(item.get("extra"), 200), tunnel=clean(item.get("tunnel"), 20),
        cpe=tuple(n for n in names if n.startswith("cpe:/")), tls=_details(item.get("tls")) or None,
        details=_details(item.get("details")))


# The audit reads these details. A value of another type would stop every later evaluation, so each name has its
# type here and the others are left out.
_FLAGS = frozenset({"self_signed", "authority", "hsts", "starttls", "dns_recursion", "ftp_anonymous", "open_access",
                    "closed_silently", "unrecognised"})
_NUMBERS = frozenset({"bits", "cipher_bits", "http_status"})
_DATES = frozenset({"not_before", "not_after", "identified_at"})
_LISTS = frozenset({"names", "versions", "untested", "weak_ciphers", "ssh_weak", "rdp_layers", "vnc_security"})
_TEXTS = frozenset({"source", "negotiated", "cipher", "trust", "subject", "issuer", "common_name", "serial", "key",
                    "signature", "sha256", "banner", "http_title", "http_server", "http_realm", "http_auth",
                    "http_redirect", "ssh_protocol", "other_identification"})


def _details(data: Any, *, inner: bool = False) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, value in data.items() if isinstance(data, dict) else ():
        if name in _TEXTS and isinstance(value, str):
            out[name] = clean(value, 400)
        elif name in _FLAGS and isinstance(value, bool):
            out[name] = value
        elif name in _NUMBERS and isinstance(value, int) and 0 <= value < 1 << 20:
            out[name] = int(value)
        elif name in _DATES and (date := moment(value)):
            out[name] = date
        elif name in _LISTS and isinstance(value, list):
            out[name] = _texts(value)
        elif name == "certificate" and not inner:
            out[name] = _details(value, inner=True)
        elif name == "ssh_algorithms" and isinstance(value, dict):
            out[name] = {clean(k, 40): _texts(v) for k, v in islice(value.items(), 10) if isinstance(v, list)}
        elif name == "scripts" and isinstance(value, dict):
            out[name] = {clean(k, 60): clean_block(v, 4000) for k, v in islice(value.items(), 60)
                         if isinstance(v, str)}
    return out


def _texts(values: list[Any]) -> list[str]:
    return [clean(v, 200) for v in values[:100] if isinstance(v, str)]


def _score(value: Any) -> int:
    return max(0, min(int(value), IMPORTED)) if isinstance(value, int) else 20


def _ip(value: Any) -> IP | None:
    try:
        return ip_address(value.partition("%")[0]) if isinstance(value, str) else None
    except ValueError:
        return None


def _vantage(value: Any) -> str:
    try:
        return str(ip_interface(value)) if isinstance(value, str) else ""
    except ValueError:
        return ""
