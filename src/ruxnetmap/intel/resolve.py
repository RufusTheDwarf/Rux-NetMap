"""Choose one value among several claims without hiding a contradiction.

Claims that agree reinforce each other when they come from different sources. A
close contradiction is reported as such instead of being settled silently.
"""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import datetime
from typing import Any

from ruxnetmap.core.inventory import Value
from ruxnetmap.core.model import Fact, Level, level_for
from ruxnetmap.core.text import parse_iso
from ruxnetmap.intel import osnames
from ruxnetmap.intel.oui import short_name
from ruxnetmap.storage.database import pack

# Attributes for which every distinct value is kept, because several can be true at once.
MULTIPLE = frozenset({
    "mdns.service", "role", "ssh.hostkey", "upnp.type", "http.title", "http.server", "http.realm",
    "nmap.devicetype", "nmap.osmatch", "arp.conflict", "alias.hostname", "os.cpe", "hardware.cpe", "nmap.script",
    "snmp.capability", "lldp.capability", "cdp.capability", "interface", "interface.address", "interface.mac",
    "vlan.name", "gateway.address",
})
# Read completely each time: what is no longer in the table of a source is no longer true.
TABLES = frozenset({"interface", "interface.address", "interface.mac", "vlan.name"})
CONFLICT_MARGIN = 10
_GENERIC = re.compile(r"(^|[^a-z])(dhcp|dyn|dynamic|pool|client|host|ip|unknown|localhost)([^a-z]|$)|"
                      r"(\d{1,3}[-.x]){3}\d{1,3}|^\d+$", re.I)


@dataclass(slots=True)
class Claim:
    value: str
    source: str
    method: str
    score: int
    seen_at: str
    detail: dict[str, Any] | None = None

    @classmethod
    def of(cls, fact: Fact) -> Claim:
        return cls(fact.value, fact.source, fact.method, fact.score, fact.seen_at, fact.detail)

    def dump(self) -> dict[str, Any]:
        out: dict[str, Any] = {"value": self.value, "source": self.source, "method": self.method,
                               "score": self.score, "seen_at": self.seen_at}
        if self.detail:
            out["detail"] = self.detail
        return out


def first_label(name: str) -> str:
    return name.strip().rstrip(".").lower().split(".", 1)[0].rstrip("$")


def generic_name(name: str) -> bool:
    """Names a DHCP or DNS server generates from the address. They describe a slot, not a device."""
    return bool(_GENERIC.search(first_label(name))) or bool(_GENERIC.search(name))


def _same(attribute: str, a: str, b: str) -> bool:
    if a.casefold() == b.casefold():
        return True
    if attribute in ("hostname", "name"):
        # NetBIOS names are cut at 15 characters.
        x, y = first_label(a), first_label(b)
        return x == y or (len(min(x, y, key=len)) == 15 and (x.startswith(y) or y.startswith(x)))
    if attribute == "os":
        return osnames.compatible(a, b)
    if attribute in ("vendor", "nic_vendor"):
        x, y = short_name(a).casefold(), short_name(b).casefold()
        return x == y or x.split()[:1] == y.split()[:1]
    if attribute in ("model", "firmware"):
        x, y = (re.sub(r"[^a-z0-9]", "", v.casefold()) for v in (a, b))
        return x in y or y in x
    return False


def merge_claims(stored: Iterable[Claim], new: Iterable[Claim], multiple: bool) -> list[Claim]:
    """Keep the most recent claim of each source and method."""
    kept: dict[tuple, Claim] = {}
    for claim in (*stored, *new):
        key = (claim.source, claim.method, claim.value) if multiple else (claim.source, claim.method)
        known = kept.get(key)
        if known is None or claim.seen_at > known.seen_at or (
                claim.seen_at == known.seen_at and claim.score >= known.score):
            kept[key] = claim
    return sorted(kept.values(), key=lambda c: (-c.score, c.source, c.method, c.value))


def _aged(claim: Claim, newest: datetime) -> int:
    """An old claim weighs less than a recent one, but never disappears by itself."""
    days = (newest - parse_iso(claim.seen_at)).days
    return max(5, claim.score - (30 if days > 365 else 15 if days > 90 else 0))


def resolve(attribute: str, claims: list[Claim]) -> Value | None:
    claims = [c for c in claims if c.value]
    if not claims:
        return None
    evidence = pack([c.dump() for c in claims])
    newest = max(parse_iso(c.seen_at) for c in claims)
    if attribute in MULTIPLE:
        best = max(claims, key=lambda c: c.score)
        shown = ", ".join(dict.fromkeys(c.value for c in claims))
        return Value(shown[:1000], level_for(best.score), best.score, best.source, best.method,
                     max(c.seen_at for c in claims), evidence)

    groups: list[list[tuple[int, Claim]]] = []
    for weight, claim in sorted(((_aged(c, newest), c) for c in claims), key=lambda x: -x[0]):
        for group in groups:
            if _same(attribute, group[0][1].value, claim.value):
                group.append((weight, claim))
                break
        else:
            groups.append([(weight, claim)])

    def total(group: list[tuple[int, Claim]]) -> int:
        best: dict[str, int] = {}
        for weight, claim in group:
            best[claim.source] = max(best.get(claim.source, 0), weight)
        if 100 in best.values():
            return 100
        doubt = 1.0
        for weight in best.values():
            doubt *= 1 - weight / 100
        # Agreement between sources never replaces an authoritative one.
        return min(99, round((1 - doubt) * 100))

    ranked = sorted(((total(g), g) for g in groups), key=lambda x: -x[0])
    score, winners = ranked[0]
    chosen = _representative(attribute, winners)
    level = level_for(score)
    if len(ranked) > 1 and ranked[1][0] >= 55 and score - ranked[1][0] < CONFLICT_MARGIN:
        level = Level.CONFLICT
    return Value(chosen.value, level, score, chosen.source, chosen.method, chosen.seen_at, evidence)


def _representative(attribute: str, group: list[tuple[int, Claim]]) -> Claim:
    if attribute == "os":
        # Among compatible claims, the precise one is more useful than the generic one.
        usable = [(w, c) for w, c in group if w >= 45] or group
        return max(usable, key=lambda x: (osnames.specificity(x[1].value), x[0]))[1]
    if attribute in ("model", "firmware"):
        usable = [(w, c) for w, c in group if w >= group[0][0] - 20]
        return max(usable, key=lambda x: (len(x[1].value), x[0]))[1]
    return group[0][1]
