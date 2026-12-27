"""Values turned into words, with the colour that repeats them."""
from __future__ import annotations

import re
import shlex
import subprocess
import sys
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from ruxnetmap.cli.app import CommandError
from ruxnetmap.cli.console import Cell
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Device, Presence
from ruxnetmap.core.model import Level, Severity
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.core.text import iso, parse_iso
from ruxnetmap.history.changes import describe
from ruxnetmap.storage.inventory import Change

SEVERITIES = {Severity.CRITICAL: "red bold", Severity.HIGH: "red", Severity.MEDIUM: "yellow", Severity.LOW: "cyan"}
PRESENCES = {Presence.OBSERVED: "green", Presence.UNREACHABLE: "red", Presence.NOT_OBSERVED: "yellow"}
STATUSES = {"running": Cell(N_("Running"), "cyan"), "completed": Cell(N_("Completed"), "green"),
            "cancelled": Cell(N_("Stopped by the operator"), "yellow"),
            "interrupted": Cell(N_("Interrupted"), "yellow"), "failed": Cell(N_("Failed"), "red")}
_UNITS = {"s": 1, "m": 60, "min": 60, "h": 3600, "d": 86_400, "w": 604_800}


def severity(value: Severity | str) -> Cell:
    return Cell(_(Severity(value).label), SEVERITIES.get(Severity(value), "")) if value else Cell("")


def presence(value: Presence | str) -> Cell:
    return Cell(_(Presence(value).label), PRESENCES.get(Presence(value), "")) if value else Cell("")


def level(value: Level | str) -> Cell:
    return Cell(_(Level(value).label), "yellow" if value == Level.CONFLICT else "")


def status(value: str) -> Cell:
    """How a run ended."""
    found = STATUSES.get(value, Cell(value))
    return Cell(_(found.text), found.style)


def when(stamp: str | None, *, seconds: bool = False) -> str:
    """A stored date, in the time zone of this computer."""
    if not stamp:
        return ""
    return parse_iso(stamp).astimezone().strftime("%Y-%m-%d %H:%M:%S" if seconds else "%Y-%m-%d %H:%M")


def probability(epss: float | None) -> str:
    return "" if epss is None else _("{percent} % of exploitation within 30 days (EPSS)",
                                     percent=f"{100 * epss:.1f}")


def percent(value: float | None) -> str:
    """99.95 % and 100 % are different promises, so the last digits stay."""
    if value is None:
        return ""
    return "100 %" if value == 100 else f"{min(value, 99.99):.2f} %"


def figure(count: int) -> str:
    """Grouped digits. An IPv6 network is written with a power of ten."""
    return f"{count:,}".replace(",", "\u00a0") if count < 10 ** 12 else f"{count:.1e}"


def seconds_of(text: str) -> int:
    """A delay such as 90s, 30min, 2h or 7d."""
    match = re.fullmatch(r"(\d{1,6})\s*(s|m|min|h|d|w)", text.strip().casefold())
    if match is None:
        raise CommandError('"{text}" is not a duration. Examples: 90s, 30min, 2h, 7d.', text=text)
    return int(match[1]) * _UNITS[match[2]]


def moment(text: str) -> str:
    """A date typed by the operator, or an age such as 7d, as it is stored."""
    try:
        found = datetime.fromisoformat(text.strip())
    except ValueError:
        try:
            return iso(datetime.now(UTC) - timedelta(seconds=seconds_of(text)))
        except CommandError:
            raise CommandError('"{text}" is neither a date nor an age. Examples: 2026-12-01, 24h, 7d.',
                               text=text) from None
    return iso(found.astimezone())


def typed(argv: Sequence[str]) -> str:
    """An argument vector as it would be typed here. Programs are never started from this text."""
    return subprocess.list2cmdline(argv) if sys.platform == "win32" else shlex.join(argv)


_LONG_PORTS = re.compile(r"(?<=-p )([TU]:)([\d,-]{80,})")


def command(text: str) -> str:
    """A command of Nmap without its long lists of ports: their size says more than a page of numbers."""
    return _LONG_PORTS.sub(lambda m: m[1] + "[" + plural(len(parse_ports(m[2])), "{count} port", "{count} ports")
                           + "]", text)


# Devices

def address(device: Device) -> str:
    """The main address, and how many others the device has."""
    others = len(device.ips) - 1
    return f"{device.ip} +{others}" if others > 0 else device.ip


def maker(device: Device) -> str:
    return device.get("vendor") or device.get("nic_vendor")


def ports(device: Device) -> str:
    """Open ports. TCP is not written, since nearly all of them use it."""
    return ", ".join(str(s.port) if s.proto == "tcp" else s.key for s in device.open_services)


def brief(device: Device) -> dict[str, Any]:
    """A device in a list of the JSON document. The export and "device show" give every detail."""
    kind = device.values.get("type")
    return {"id": device.id, "name": device.name, "address": device.ip, "addresses": device.ips,
            "macs": device.macs, "type": str(device.type), "type_level": str(kind.level) if kind else "unknown",
            "vendor": device.get("vendor"), "card_vendor": device.get("nic_vendor"), "model": device.get("model"),
            "system": device.get("os"), "presence": str(device.presence), "first_seen": device.first_seen,
            "last_seen": device.answered_at or None, "latency_ms": device.latency_ms,
            "open_ports": [s.key for s in device.open_services], "tags": list(device.tags),
            "approved": device.get("approved") == "yes", "risk": device.risk or None, "findings": device.findings,
            "vulnerabilities": device.vulnerabilities}


def change(item: Change) -> str:
    return describe(item.kind, item.subject, item.before, item.after)
