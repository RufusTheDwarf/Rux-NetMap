"""Values of the engine turned into the words and the marks of a report."""
from __future__ import annotations

from collections import Counter
from collections.abc import Iterable

from ruxnetmap import config
from ruxnetmap.audit.rules import KIND_LABELS
from ruxnetmap.core import words
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Device, Presence, Service, Value
from ruxnetmap.core.model import Level, PortState, Severity, level_for
from ruxnetmap.core.text import parse_iso
from ruxnetmap.reporting.model import Cell, Span, number
from ruxnetmap.storage.findings import Status
from ruxnetmap.storage.runs import Run
from ruxnetmap.topology.graph import Certainty
from ruxnetmap.vuln.assess import State

STATUSES = {"completed": N_("Completed"), "cancelled": N_("Cancelled"), "failed": N_("Failed"),
            "interrupted": N_("Interrupted")}
_SURE = (Level.CONFIRMED, Level.HIGH)


def when(stamp: str | None, *, day: bool = False) -> Span:
    """Dates are written in UTC, because the reader can be anywhere. The report says so once."""
    if not stamp:
        return Span("")
    return Span(stamp[:10] if day else stamp[:16].replace("T", " "), value=stamp)


def lasting(start: str, end: str | None) -> Span:
    if not end:
        return Span("")
    seconds = round((parse_iso(end) - parse_iso(start)).total_seconds())
    hours, minutes = divmod(seconds // 60, 60)
    text = _("{hours} h {minutes} min", hours=hours, minutes=minutes) if hours else \
        _("{minutes} min {seconds} s", minutes=minutes, seconds=seconds % 60) if minutes else \
        _("{seconds} s", seconds=seconds)
    return Span(text, value=seconds)


def severity(value: Severity) -> Span:
    return Span(_(value.label), value.value, value=value.value)


def level(value: Level | int) -> Span:
    found = level_for(value) if isinstance(value, int) else value
    return Span(_(found.label), "" if found in _SURE else "guess", value=found.value)


def presence(value: Presence) -> Span:
    return Span(_(value.label), "" if value is Presence.OBSERVED else "strong", value=value.value)


def status(value: Status) -> Span:
    return Span(_(value.label), value=value.value)


def kind(value: str) -> Span:
    return Span(_(KIND_LABELS.get(value, value)), value=value)


def source(name: str) -> str:
    """Findings also come from the engine itself."""
    return _(SOURCES[name]) if name in SOURCES else words.source(name)


def deduced(value: Value | None, text: str = "", code: str | None = None) -> Cell:
    """A value the engine concluded. Below a high confidence it is written as a guess. `code` is for programs."""
    if value is None:
        return ""
    text = text or value.value
    if value.level in _SURE:
        return Span(text, value=code)
    doubt = {Level.PROBABLE: _("probable"), Level.LOW: _("uncertain"),
             Level.CONFLICT: _("conflicting sources")}.get(value.level, _("unknown"))
    return (Span(text, "guess", value=code or text), Span(f" ({doubt})", "muted"))


def bar(value: int, high: int) -> Span:
    return Span(number(value), "bar", value=value, share=value / high if high else 0.0)


def others(count: int) -> tuple[str, ...]:
    """The end of a list that was cut. Nothing is left out without saying it."""
    return (" " + plural(count, "and {count} other", "and {count} others"),) if count > 0 else ()


def shortened(items: list[str], limit: int = 4) -> str:
    return ", ".join(items[:limit]) + "".join(others(len(items) - limit))


def shares(counts: Counter[str]) -> str:
    """One word when every device agrees, otherwise the number of each."""
    if len(counts) == 1:
        return next(iter(counts))
    return "\n".join(f"{name}: {number(total)}" for name, total in counts.most_common())


def runs(items: list[Run], limit: int = 12) -> str:
    listed = ", ".join(str(n) for n in sorted(r.id for r in items)[-limit:])
    scans = sum(r.kind == "scan" for r in items)
    if 0 < scans < len(items):
        text = _("scans and imports {numbers}", numbers=listed)
    elif scans:
        text = _("scan {numbers}", numbers=listed) if scans == 1 else _("scans {numbers}", numbers=listed)
    else:
        text = _("import {numbers}", numbers=listed) if len(items) == 1 else _("imports {numbers}", numbers=listed)
    return text + "".join(others(len(items) - limit))


def encryption(service: Service) -> str:
    if service.encrypted:
        return _("Yes")
    return _("No") if service.score >= 55 else _("Not known")


def program(service: Service, *, brief: bool = False) -> Cell:
    """What answers on this port. Without an exchange, only the usual service of the number is known."""
    if service.score >= 55:
        return service.label
    guess = Span(service.label, "guess", value=service.label)
    return guess if brief else (guess, Span(f" ({_('usual port')})", "muted"))


def unseen(devices: Iterable[Device]) -> str:
    """The devices that a file describes and that nothing observed. Empty when there is none."""
    count = sum(not d.answered_at for d in devices)
    return plural(
        count, "{count} device is only known from a file or a cache. Nothing has answered yet.",
        "{count} devices are only known from a file or a cache. Nothing has answered yet.") if count else ""


def outdated(count: int) -> str:
    """Why the list of vulnerabilities is not the one of the public data. Empty when it is."""
    return plural(
        count,
        "This workspace was not evaluated with the present public data: a new evaluation would add or remove "
        "{count} vulnerability. Evaluate it again, then write this report again.",
        "This workspace was not evaluated with the present public data: a new evaluation would add or remove "
        "{count} vulnerabilities. Evaluate it again, then write this report again.") if count else ""


GLOSSARY: tuple[tuple[str, tuple[tuple[str, str], ...]], ...] = (
    (N_("State of a device"), tuple((Presence(k).label, v) for k, v in (
        ("observed", N_("It answered during the last scan that covered its address.")),
        ("not-observed", N_("The last scan covered its address and received no answer. It can be off, moved or "
                            "hidden by a firewall.")),
        ("unreachable", N_("The last scan covered its address, and the network reported that it cannot be "
                           "reached.")),
        ("unverified", N_("Known from an import or from the memory of a system. It never answered directly.")),
        ("removed", N_("Taken out of the list by the operator.")),
        ("decommissioned", N_("Declared out of service by the operator."))))),
    (N_("Confidence"), tuple((Level(k).label, v) for k, v in (
        ("confirmed", N_("Stated by the equipment itself through a reliable protocol, or by the operator.")),
        ("high", N_("A reliable source, or several sources that agree.")),
        ("probable", N_("One ordinary source, which can be wrong.")),
        ("low", N_("A clue, such as the usual service of a port number.")),
        ("unknown", N_("Nothing supports a value.")),
        ("conflict", N_("Two reliable sources disagree. Both are kept."))))),
    (N_("State of a port"), tuple((PortState(k).label, v) for k, v in (
        ("open", N_("A program accepted the connection.")),
        ("closed", N_("The device answered that nothing listens there.")),
        ("filtered", N_("No answer, or a refusal sent by a firewall.")),
        ("open|filtered", N_("A UDP request stayed without answer: the port is open, or a firewall dropped the "
                             "request.")),
        ("unknown", N_("The state could not be established."))))),
    (N_("Severity"), tuple((Severity(k).label, v) for k, v in (
        ("critical", N_("Whoever reaches the service can read its data or control it.")),
        ("high", N_("A serious consequence that is easy to cause, or already exploited elsewhere.")),
        ("medium", N_("A real weakness that needs a condition, such as an access to the local network.")),
        ("low", N_("A limited consequence, or a good practice that is not followed.")),
        ("info", N_("Useful to know. Nothing has to be corrected for this reason alone."))))),
    (N_("Treatment of a finding"), tuple((Status(k).label, v) for k, v in (
        ("new", N_("Nobody examined it yet.")), ("review", N_("The operator is examining it.")),
        ("confirmed", N_("The operator verified it.")),
        ("false-positive", N_("The operator examined it and found it wrong.")),
        ("accepted", N_("The operator knows it and keeps it by decision.")),
        ("planned", N_("The correction is planned.")),
        ("resolved", N_("A later scan no longer observed it, or the operator closed it."))))),
    (N_("State of a vulnerability"), tuple((State(k).label, v) for k, v in (
        ("confirmed", N_("An administrator or an authoritative source established it.")),
        ("potential", N_("The public data names the announced version. The flaw itself was not tested.")),
        ("patched", N_("The package contains the correction published by its distribution.")),
        ("not-affected", N_("The distribution states that its package is not concerned.")),
        ("insufficient", N_("The announced version does not tell whether the correction is installed."))))),
    (N_("Certainty of a link"), tuple((Certainty(k).label, v) for k, v in (
        ("confirmed", N_("Announced by a device or measured directly. Drawn with a solid line.")),
        ("inferred", N_("Deduced from an indirect observation. Drawn with a dashed line.")),
        ("declared", N_("Drawn by the operator and not verified. Drawn with a line of dashes and dots."))))),
)

SOURCES = {"inventory": N_("Inventory"), "vulnerability data": N_("Public data")}
FEEDS = {"nvd": N_("Vulnerabilities, NVD"), "kev": N_("Exploited vulnerabilities, CISA KEV"),
         "epss": N_("Probability of exploitation, EPSS"), "osv": N_("Corrections of the distributions, OSV")}
TOOLS = {config.APP: N_("Discovery, reading of the services, inventory and audit"),
         "Nmap": N_("State of the ports, versions and reviewed scripts")}
