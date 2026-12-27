"""What Rux 1.x left behind: the JSON and CSV reports of its scans, and its memory of network cards.

A report describes one scan of a local network, so it is replayed as a scan with its own date. The memory,
inventory.sqlite3, only holds the first and the last date of each card: it gives the inventory its past.
"""
from __future__ import annotations

import re
import sqlite3
from collections.abc import Iterable, Iterator, Mapping
from contextlib import closing
from ipaddress import ip_interface, ip_network
from typing import Any

from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.evidence import score
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import HostRecord, PortState, ServiceFact
from ruxnetmap.core.ports import format_ports
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.services import usual_name
from ruxnetmap.interop import Imported
from ruxnetmap.interop.intake import Entry, Intake, counted
from ruxnetmap.interop.source import Source
from ruxnetmap.interop.table import Table, address_of, words
from ruxnetmap.scope.targets import AddressSet

_SQLITE = b"SQLite format 3\0"
_COLUMNS = {"network", "mac", "first_seen", "last_seen"}
_TITLES = words({
    "kind": "record type", "status": "status", "interface": "interface", "cidr": "cidr", "started": "started",
    "ended": "ended", "target_count": "target count", "checked": "checked", "ip": "ip", "mac": "mac",
    "hostname": "hostname", "method": "method", "latency_ms": "latency ms", "first_seen": "first seen",
    "last_seen": "last seen", "ports": "ports", "": "scan id, observed, requested ports, vendor"})
_REASONS = {"ARP": "arp-response", "ICMP": "echo-reply", "local": "local-address"}
_STATUS = {"completed": "completed", "cancelled": "cancelled", "failed": "failed"}
_STATES = {"open": PortState.OPEN, "refused": PortState.CLOSED, "indeterminate": PortState.FILTERED}


def matches(source: Source) -> bool:
    if source.head.startswith(_SQLITE):
        return _is_memory(source)
    if source.is_json:
        return _is_report(source.json)
    return _table(source) is not None


def load(intake: Intake) -> Imported:
    source = intake.source
    if source.head.startswith(_SQLITE) and _is_memory(source):
        return _memory(intake)
    if source.is_json and _is_report(source.json):
        report = source.json
        return _scan(intake, report["scan"], enumerate(report["devices"], 1), N_("Device {number}"),
                     clean(report["application"].get("version"), 20))
    if (table := _table(source)) is not None:
        lines = [(line, {name: texts[0] for name, texts in (cells or {}).items()}) for line, cells in table.rows()]
        scan = next((cells for _, cells in lines if cells.get("kind") == "scan"), {})
        return _scan(intake, scan, (x for x in lines if x[1].get("kind") != "scan"), N_("Line {number}"), "")
    raise ImportRejected('"{name}" is neither a report nor the memory of Rux 1.x.', name=source.name)


# Reports

def _is_report(data: Any) -> bool:
    return (isinstance(data, dict) and data.get("schema_version") == 1 and isinstance(data.get("application"), dict)
            and data["application"].get("name") == "RUX" and isinstance(data.get("scan"), dict)
            and isinstance(data.get("devices"), list))


def _table(source: Source) -> Table | None:
    table = Table.find(source, _TITLES)
    return table if table and {"kind", "ip", "ports", "first_seen"} <= table.columns.keys() else None


def _scan(intake: Intake, scan: Mapping[str, Any], devices: Iterable[tuple[int, Any]], label: str,
          version: str) -> Imported:
    ended = intake.date(scan.get("ended"))
    entries = []
    for number, device in devices:
        where = Message.of(label, number=number)
        record = _record(intake, device, ended) if isinstance(device, Mapping) else None
        if record is None:
            intake.problem(where, Message(N_("no valid IP address.")))
            continue
        oldest = intake.date(device.get("first_seen"), "")
        entries.append(Entry([record], first={"": oldest} if oldest else {}))
    return intake.store(
        entries, started=intake.date(scan.get("started"), ended), finished=ended,
        status=_STATUS.get(str(scan.get("status")), "interrupted"), tools={"Rux": version} if version else {},
        interface=clean(scan.get("interface"), 80), vantage=_vantage(scan), coverage=_coverage(scan))


def _record(intake: Intake, device: Mapping[str, Any], ended: str) -> HostRecord | None:
    ip = address_of(str(device.get("ip", "")))
    if isinstance(ip, Message):
        return None
    method = clean(device.get("method"), 20)
    record = HostRecord(ip, parse_mac(device.get("mac")), "up", _REASONS.get(method, method.lower()),
                        _number(device.get("latency_ms")), intake.date(device.get("last_seen"), ended))
    record.add("hostname", device.get("hostname"), "dns", "ptr", score("hostname", "dns", "ptr"))
    states: dict[PortState, set[int]] = {}
    for port, name in _ports(device.get("ports")):
        if (state := _STATES.get(name)) is not None and 0 < port < 65536:
            states.setdefault(state, set()).add(port)
    for port in sorted(states.get(PortState.OPEN, ())):
        record.services.append(ServiceFact("tcp", port, PortState.OPEN, "tcp", "connect", 25, record.seen_at,
                                           "syn-ack", usual_name(port)))
    if states:
        record.ports = {"tcp": format_ports(set().union(*states.values())),
                        **{f"tcp.{state}": format_ports(ports) for state, ports in states.items()}}
    return intake.observed(record)


def _ports(value: Any) -> Iterator[tuple[int, str]]:
    """Ports with their state, written "80=open, 443=refused" in the CSV reports."""
    if isinstance(value, str):
        for port, state in re.findall(r"(\d{1,5})=(\w+)", value[:4000]):
            yield int(port), state
    for item in value if isinstance(value, list) else ():
        if isinstance(item, dict) and type(port := item.get("port")) is int:      # True is not a port.
            yield port, str(item.get("state"))


def _coverage(scan: Mapping[str, Any]) -> dict[str, Any]:
    """A complete scan tested every address of its network. A partial one does not say which it tested."""
    try:
        network = AddressSet.hosts(ip_network(str(scan.get("cidr"))))
        complete = scan.get("status") == "completed" and int(scan["checked"]) == int(scan["target_count"]) \
            == network.count
    except (KeyError, TypeError, ValueError, OverflowError):
        return {}
    return {"probed": network.dump()} if complete else {}


def _vantage(scan: Mapping[str, Any]) -> str:
    try:
        return str(ip_interface(f"{scan['source_ip']}/{ip_network(str(scan['interface_cidr'])).prefixlen}"))
    except (KeyError, ValueError):
        return ""


def _number(value: Any) -> float | None:
    try:
        found = float(value)
    except (TypeError, ValueError, OverflowError):
        return None
    return found if 0 <= found < 60_000 else None


# Memory

def _open(source: Source) -> sqlite3.Connection:
    """The database is only read, and nothing it contains can run."""
    source.limit()
    path = source.path.resolve()
    # In WAL mode, SQLite writes two files next to a database even to read it. A closed one can do without them.
    closed = source.head[18:19] == b"\x02" and not path.with_name(f"{path.name}-wal").exists()
    connection = sqlite3.connect(f"{path.as_uri()}?mode=ro{'&immutable=1' if closed else ''}", uri=True, timeout=2)
    connection.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 1 << 16)
    connection.text_factory = lambda data: data.decode("utf-8", "replace")
    connection.execute("PRAGMA trusted_schema = OFF")
    connection.execute("PRAGMA query_only = ON")
    return connection


def _is_memory(source: Source) -> bool:
    try:
        with closing(_open(source)) as db:
            # A view or a virtual table with this name could run code while it is read.
            made = db.execute("SELECT type, sql FROM sqlite_schema WHERE name = 'devices'").fetchall()
            return (len(made) == 1 and made[0][0] == "table" and re.match(r"CREATE TABLE\b", made[0][1]) is not None
                    and {r[1] for r in db.execute("PRAGMA table_info(devices)")} == _COLUMNS)
    except sqlite3.Error:
        return False


def _memory(intake: Intake) -> Imported:
    cards: dict[str, tuple[str, str]] = {}
    outside = wrong = 0
    try:
        with closing(_open(intake.source)) as db:
            db.set_progress_handler(intake.cancel.is_set, 10_000)
            for network, text, first, last in db.execute("SELECT network, mac, first_seen, last_seen FROM devices"):
                if (mac := parse_mac(text)) is None:
                    wrong += 1
                elif not _near(intake, str(network)):
                    outside += 1
                else:
                    seen = intake.date(last)
                    known = cards.get(mac, (seen, seen))
                    cards[mac] = min(known[0], intake.date(first, seen)), max(known[1], seen)
    except sqlite3.Error as exc:
        intake.cancel.check()
        raise ImportRejected('"{name}" is damaged ({error}).', name=intake.source.name,
                             error=clean(exc, 120)) from exc
    intake.skipped += outside + wrong
    if outside:
        intake.notices.append(counted(
            outside, N_("One card was seen on a network outside the perimeter of this workspace. It was left out."),
            N_("{count} cards were seen on networks outside the perimeter of this workspace. They were left out.")))
    if wrong:
        intake.notices.append(counted(wrong, N_("One entry has no valid hardware address and was left out."),
                                      N_("{count} entries have no valid hardware address and were left out.")))
    dates = [last for _, last in cards.values()]
    return intake.store(
        [Entry([HostRecord(None, mac, "unknown", "memory", None, last)], first={"": first})
         for mac, (first, last) in cards.items()],
        started=min(dates, default=""), finished=max(dates, default=""), tools={"Rux": "1.x"})


def _near(intake: Intake, network: str) -> bool:
    """The memory names the network after the identifiers of the interface: "{...}|{...}|192.168.1.0/24"."""
    try:
        return intake.outside or bool(AddressSet.of(ip_network(network.rpartition("|")[2])) & intake.scope.allowed)
    except ValueError:
        return False
