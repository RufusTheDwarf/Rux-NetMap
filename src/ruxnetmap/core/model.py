"""Observations: what one source reported, when, how, and how much it can be trusted.

Everything the application displays about a device is derived from these records.
They are stored unchanged, so derived results can always be recomputed.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import IPv4Address, IPv6Address
from typing import Any

from ruxnetmap.core.i18n import N_
from ruxnetmap.core.ports import format_ports, parse_ports
from ruxnetmap.core.text import clean

IP = IPv4Address | IPv6Address


class Level(StrEnum):
    CONFIRMED = "confirmed"
    HIGH = "high"
    PROBABLE = "probable"
    LOW = "low"
    UNKNOWN = "unknown"
    CONFLICT = "conflict"

    @property
    def label(self) -> str:
        return _LEVEL_LABELS[self]


_LEVEL_LABELS = {
    Level.CONFIRMED: N_("Confirmed"), Level.HIGH: N_("High confidence"), Level.PROBABLE: N_("Probable"),
    Level.LOW: N_("Low confidence"), Level.UNKNOWN: N_("Unknown"), Level.CONFLICT: N_("Conflicting evidence"),
}


def level_for(score: int) -> Level:
    """Map a 0-100 score to a level. 100 is reserved for authoritative sources."""
    if score >= 100:
        return Level.CONFIRMED
    if score >= 85:
        return Level.HIGH
    if score >= 55:
        return Level.PROBABLE
    if score >= 20:
        return Level.LOW
    return Level.UNKNOWN


class PortState(StrEnum):
    OPEN = "open"
    CLOSED = "closed"
    FILTERED = "filtered"
    OPEN_FILTERED = "open|filtered"
    UNKNOWN = "unknown"

    @classmethod
    def parse(cls, text: str) -> PortState:
        try:
            return cls(text)
        except ValueError:
            # unfiltered and closed|filtered: reachable or not, the state is not established.
            return cls.UNKNOWN

    @property
    def label(self) -> str:
        return {"open": "Open", "closed": "Closed", "filtered": "Filtered", "open|filtered": "Open or filtered",
                "unknown": "Unknown"}[self.value]


class Severity(StrEnum):
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"

    @property
    def rank(self) -> int:
        return ("info", "low", "medium", "high", "critical").index(self.value)

    @property
    def label(self) -> str:
        return {"critical": "Critical", "high": "High", "medium": "Medium", "low": "Low",
                "info": "Informational"}[self.value]


@dataclass(frozen=True, slots=True)
class Fact:
    """One claim about a host, with its provenance."""
    attribute: str
    value: str
    source: str
    method: str
    score: int
    seen_at: str
    detail: dict[str, Any] | None = None

    @property
    def level(self) -> Level:
        return level_for(self.score)


@dataclass(slots=True)
class ServiceFact:
    proto: str
    port: int
    state: PortState
    source: str
    method: str
    score: int
    seen_at: str
    reason: str = ""
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    tunnel: str = ""
    cpe: tuple[str, ...] = ()
    tls: dict[str, Any] | None = None
    details: dict[str, Any] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.proto}/{self.port}"


@dataclass(frozen=True, slots=True)
class Hop:
    ttl: int
    ip: str | None
    rtt_ms: float | None = None
    name: str = ""


@dataclass(frozen=True, slots=True)
class LinkFact:
    """Evidence of a relation between two endpoints, as published by one of them."""
    kind: str            # physical, forwarding, gateway, route, declared
    local: str           # endpoint reference: "mac:…", "ip:…", "name:…"
    remote: str
    source: str
    method: str
    score: int
    seen_at: str
    local_port: str = ""
    remote_port: str = ""
    detail: dict[str, Any] | None = None


@dataclass(slots=True)
class HostRecord:
    """Everything one run learned about one address."""
    ip: IP | None
    mac: str | None = None
    state: str = "up"    # up, down, unknown
    reason: str = ""
    latency_ms: float | None = None
    seen_at: str = ""
    facts: list[Fact] = field(default_factory=list)
    services: list[ServiceFact] = field(default_factory=list)
    hops: list[Hop] = field(default_factory=list)
    # Ports whose state was tested on this host, and the state of the ones not listed in `services`:
    # {"tcp": "1-1024", "tcp.rest": "closed", "tcp.filtered": "25,445"}. Without it, a missing
    # service proves nothing.
    ports: dict[str, str] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"ip:{self.ip}" if self.ip is not None else f"mac:{self.mac}"

    def unlisted(self, proto: str) -> dict[int, PortState]:
        """State of each tested port that is not reported as a service."""
        rest = PortState.parse(self.ports.get(f"{proto}.rest", "unknown"))
        found = dict.fromkeys(parse_ports(self.ports.get(proto, "")), rest)
        for state in PortState:
            found.update(dict.fromkeys(parse_ports(self.ports.get(f"{proto}.{state}", "")), state))
        return found

    def add(self, attribute: str, value: Any, source: str, method: str, score: int,
            seen_at: str | None = None, detail: dict[str, Any] | None = None) -> None:
        text = clean(value)
        if text:
            self.facts.append(Fact(attribute, text, source, method, score, seen_at or self.seen_at, detail))

    def first(self, attribute: str) -> str | None:
        best = max((f for f in self.facts if f.attribute == attribute), key=lambda f: f.score, default=None)
        return best.value if best else None

    def merge(self, other: HostRecord) -> None:
        """Fold another record about the same address into this one, keeping every claim."""
        self.mac = self.mac or other.mac
        if self.state != "up" and other.state == "up":
            self.state, self.reason = other.state, other.reason
        if self.latency_ms is None:
            self.latency_ms = other.latency_ms
        self.seen_at = max(self.seen_at, other.seen_at)
        known = {(f.attribute, f.value, f.source, f.method) for f in self.facts}
        self.facts.extend(f for f in other.facts if (f.attribute, f.value, f.source, f.method) not in known)
        for service in other.services:
            mine = next((s for s in self.services if (s.key, s.source) == (service.key, service.source)), None)
            if mine is None:
                self.services.append(service)
            elif service.seen_at >= mine.seen_at:
                merge_service(mine, service)
        if other.hops and len(other.hops) >= len(self.hops):
            self.hops = other.hops
        for proto in ("tcp", "udp"):
            if other.ports.get(proto):
                both = (*parse_ports(self.ports.get(proto, "")), *parse_ports(other.ports[proto]))
                self.ports[proto] = format_ports(both)
                for key, value in other.ports.items():
                    if key.startswith(f"{proto}."):
                        self.ports[key] = value


def merge_service(mine: ServiceFact, newer: ServiceFact) -> None:
    """Update a service with a later observation from the same source, without losing details."""
    mine.state, mine.reason, mine.seen_at = newer.state, newer.reason or mine.reason, newer.seen_at
    if newer.score >= mine.score or not mine.name:
        mine.name, mine.method, mine.score = newer.name or mine.name, newer.method, newer.score
    for name in ("product", "version", "extra", "tunnel", "cpe", "tls"):
        if value := getattr(newer, name):
            setattr(mine, name, value)
    mine.details.update(newer.details)
