"""Evaluate the whole inventory and keep the findings up to date."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable, Iterator
from datetime import UTC, datetime, timedelta
from ipaddress import ip_interface
from typing import TYPE_CHECKING, Any

from ruxnetmap.audit.checks import Site, check
from ruxnetmap.audit.policy import Policy
from ruxnetmap.audit.rules import CHANGE, RULES, VULNERABILITY
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Device
from ruxnetmap.core.text import iso
from ruxnetmap.storage.findings import Finding
from ruxnetmap.vuln.correlate import correlate
from ruxnetmap.vuln.database import VulnDB

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

CHANGES_KEPT = timedelta(days=60)      # how long a change can still raise a finding


def site_of(ws: Workspace, devices: Iterable[Device], now: datetime) -> Site:
    vantages: dict[int, str] = {}
    links: dict[Any, None] = {}
    for r in ws.db.rows("SELECT id, vantage FROM runs WHERE vantage <> ''"):
        vantages[r[0]] = r[1]
        try:
            links[ip_interface(r[1]).network] = None
        except ValueError:
            continue
    changes: dict[str, list[Any]] = defaultdict(list)
    for change in ws.inventory.changes(since=iso(now - CHANGES_KEPT), kinds=("hostkey.changed", "service.opened"),
                                       limit=20_000):
        if change.device_id:
            changes[change.device_id].append(change)
    return Site(now, vantages, list(links), expiring_days=int(ws.setting("certificate_days")),
                baseline=any(d.get("approved") == "yes" for d in devices), changes=changes)


def policies(ws: Workspace) -> tuple[list[Policy], list[Message]]:
    """The enabled policies. A damaged definition is reported and does not stop the others."""
    found, problems = [], []
    for _, name, definition, enabled in ws.policies():
        if not enabled:
            continue
        try:
            found.append(Policy.load(name, definition))
        except RuxError as exc:
            problems.append(Message.of('The policy "{name}" was skipped: {reason}', name=name, reason=str(exc)))
    return found, problems


def produce(devices: Iterable[Device], site: Site, rules: Iterable[Policy] = (),
            disabled: Iterable[str] = ()) -> Iterator[Finding]:
    skip = set(disabled)
    chosen = list(rules)
    for device in devices:
        for finding in check(device, site):
            if finding.rule not in skip:
                yield finding
        for policy in chosen:
            yield from policy.check(device, site)


def evaluate(ws: Workspace, run_id: int | None = None, *, now: datetime | None = None,
             vulns: VulnDB | None = None) -> dict[str, Any]:
    """Apply every rule, every policy and the vulnerability data to the current inventory."""
    moment = now or datetime.now(UTC)
    devices = ws.inventory.devices()
    chosen, problems = policies(ws)
    site = site_of(ws, devices, moment)
    disabled = {r for r in ws.setting("audit_disabled") if r in RULES}
    found = list(produce(devices, site, chosen, disabled))
    local = vulns or VulnDB.existing()
    # Without public data nothing can be said about the vulnerabilities found earlier.
    present = local is not None and bool(local.date)
    if local is not None:
        try:
            found += [f for f in correlate(local, devices) if f.rule not in disabled]
        finally:
            if local is not vulns:
                local.close()
    counts: dict[str, Any] = ws.findings.sync(
        found, run_id=run_id, at=iso(moment),
        covers=lambda f: f.kind != CHANGE and (present or f.kind != VULNERABILITY))
    counts["notices"] = problems
    return counts
