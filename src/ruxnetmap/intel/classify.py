"""Device type from documented rules. Local, deterministic, and explained."""
from __future__ import annotations

import re
import tomllib
from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

from ruxnetmap.core.inventory import DeviceType, Value
from ruxnetmap.core.model import Level, PortState, level_for
from ruxnetmap.intel.resolve import CONFLICT_MARGIN, Claim
from ruxnetmap.storage.database import pack

MIN_SCORE = 20
# Below this score a service name comes from the port number only.
IDENTIFIED = 55
# One box often fills several of these roles, so they do not contradict each other.
_GEAR = frozenset({"router", "switch", "firewall", "access-point"})
_COMPUTER = frozenset({"desktop", "laptop", "server", "virtual-machine", "hypervisor", "container-host",
                       "kubernetes-node", "nas", "cloud-instance"})


@dataclass(frozen=True, slots=True)
class Condition:
    attribute: str = ""
    match: re.Pattern[str] | None = None
    service: re.Pattern[str] | None = None
    any_service: bool = False
    port: str = ""

    @property
    def trigger(self) -> str:
        return self.attribute or ("service" if self.service or self.any_service else self.port)


@dataclass(frozen=True, slots=True)
class Rule:
    id: str
    type: str
    family: str
    weight: int
    why: str
    any: tuple[Condition, ...]
    all: tuple[Condition, ...]
    none: tuple[Condition, ...]


def _condition(data: Mapping[str, str]) -> Condition:
    match = re.compile(data["match"], re.I) if "match" in data else None
    name = data.get("service")
    return Condition(data.get("attribute", ""), match, re.compile(name, re.I) if name else None,
                     name == "", data.get("port", ""))


def load(text: str) -> tuple[list[Rule], dict[str, int]]:
    data = tomllib.loads(text)
    rules = [Rule(r["id"], r["type"], r["family"], r["weight"], r["why"],
                  *(tuple(_condition(c) for c in r.get(k, ())) for k in ("any", "all", "none")))
             for r in data["rule"]]
    known = {t.value for t in DeviceType} | {"*"}
    seen: set[str] = set()
    for rule in rules:
        if rule.type not in known or rule.id in seen or not (rule.any or rule.all):
            raise ValueError(f"Invalid classification rule: {rule.id}")
        seen.add(rule.id)
    return rules, data["family_caps"]


@cache
def _default() -> tuple[list[Rule], dict[str, int]]:
    return load(resources.files("ruxnetmap.intel").joinpath("rules.toml").read_text("utf-8"))


def _test(condition: Condition, claims: Mapping[str, list[Claim]], services: list, ports: set[str],
          ) -> tuple[int, str] | None:
    """Trust in the matched evidence and the text that matched."""
    if condition.port:
        return (100, condition.port) if condition.port in ports else None
    if condition.service is not None or condition.any_service:
        for service in services:
            if service.score < IDENTIFIED:
                continue
            if condition.service is not None and not condition.service.fullmatch(service.name):
                continue
            text = " ".join(p for p in (service.product, service.version, service.extra) if p)
            if condition.match is not None and not condition.match.search(text):
                continue
            return service.score, f"{service.key} {service.name} {text}".strip()
        return None
    best: tuple[int, str] | None = None
    for claim in claims.get(condition.attribute, ()):
        if (condition.match is None or condition.match.search(claim.value)) and (
                best is None or claim.score > best[0]):
            best = claim.score, claim.value
    return best


def classify(claims: Mapping[str, list[Claim]], services: Iterable[Any], seen_at: str,
             ruleset: tuple[list[Rule], dict[str, int]] | None = None) -> Value | None:
    """Most probable type with every rule that contributed, including to the other types."""
    rules, caps = ruleset or _default()
    usable = [s for s in services if s.state is PortState.OPEN]
    ports = {s.key for s in usable}
    present = {name for name, values in claims.items() if values} | ports | ({"service"} if usable else set())
    # (type, family) -> strongest contribution
    found: dict[tuple[str, str], dict[str, Any]] = {}
    for rule in rules:
        if rule.all and not all(c.trigger in present for c in rule.all):
            continue
        if rule.any and not any(c.trigger in present for c in rule.any):
            continue
        matched = [_test(c, claims, usable, ports) for c in rule.all]
        if any(m is None for m in matched):
            continue
        if rule.any:
            options = [m for c in rule.any if (m := _test(c, claims, usable, ports))]
            if not options:
                continue
            matched.append(max(options))
        if any(_test(c, claims, usable, ports) for c in rule.none):
            continue
        trust = min(m[0] for m in matched if m)
        kind, weight = rule.type, rule.weight
        if kind == "*":       # The claim names the type, and sometimes the weight that replaces its own score.
            kind, _, given = claims[rule.any[0].attribute][0].value.partition(":")
            if given:
                weight, trust = int(given), 100
        weight = min(round(weight * trust / 100), caps.get(rule.family, 100))
        entry: dict[str, Any] = {
            "type": kind, "rule": rule.id, "family": rule.family, "weight": weight, "why": rule.why,
            "matched": " + ".join(m[1] for m in matched if m)[:200]}
        key = (kind, rule.family)
        if key not in found or weight > found[key]["weight"]:
            found[key] = entry
    totals: dict[str, float] = {}
    for (kind, _), entry in found.items():
        totals[kind] = 1 - (1 - totals.get(kind, 0.0)) * (1 - entry["weight"] / 100)
    if not totals:
        return None
    ranked = sorted(((min(99, round(v * 100)), k) for k, v in totals.items()), key=lambda x: (-x[0], x[1]))
    score, kind = ranked[0]
    if score < MIN_SCORE:
        return None
    level = level_for(score)
    if len(ranked) > 1:
        other, rival = ranked[1]
        related = {kind, rival} <= _GEAR or {kind, rival} <= _COMPUTER
        if other >= IDENTIFIED and score - other < CONFLICT_MARGIN and not related:
            level = Level.CONFLICT
    evidence = sorted(found.values(), key=lambda e: (e["type"] != kind, -e["weight"], e["rule"]))
    main = evidence[0]
    return Value(kind, level, score, "rules", main["rule"], seen_at, pack(evidence))
