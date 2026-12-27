"""Which findings to handle first. The order comes from three visible facts, never from a computed score.

Severity and confidence give the priority, in a table that the report prints. Inside one priority,
what answers from further comes first.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass

from ruxnetmap.audit.rules import RULES, VULNERABILITY
from ruxnetmap.core.i18n import N_, _
from ruxnetmap.core.model import Severity
from ruxnetmap.reporting.collect import Records
from ruxnetmap.storage.findings import Finding

PRIORITIES = {1: N_("Priority 1, handle first"), 2: N_("Priority 2, handle next"), 3: N_("Priority 3, plan"),
              4: N_("Priority 4, keep in mind")}
CONFIDENCES = (N_("High or confirmed"), N_("Probable"), N_("Low"))
# Priority for each severity, by confidence: high or confirmed, probable, low.
TABLE: dict[Severity, tuple[int, int, int]] = {
    Severity.CRITICAL: (1, 1, 2), Severity.HIGH: (1, 2, 2), Severity.MEDIUM: (2, 3, 3), Severity.LOW: (3, 3, 4),
    Severity.INFO: (4, 4, 4)}
REACHES = {"public": N_("Public address"), "routed": N_("Another network"), "local": N_("Its own network"),
           "itself": N_("This computer only"), "": N_("Not known")}
_FAR = {"public": 3, "routed": 2, "local": 1}


def column(score: int) -> int:
    return 0 if score >= 85 else 1 if score >= 55 else 2


def exploited(finding: Finding) -> bool:
    """The public list of exploited vulnerabilities names it."""
    return bool(finding.params.get("kev") or finding.params.get("exploited"))


def priority(finding: Finding) -> int:
    found = TABLE[finding.severity][column(finding.score)]
    return max(1, found - 1) if exploited(finding) else found


@dataclass(slots=True)
class Topic:
    """The findings that say the same thing, about one or several devices."""
    title: str
    findings: list[Finding]       # the first one decides the place of the topic
    reach: str
    number: int = 0

    @property
    def lead(self) -> Finding:
        return self.findings[0]

    @property
    def kind(self) -> str:
        return self.lead.kind

    @property
    def priority(self) -> int:
        return priority(self.lead)

    @property
    def devices(self) -> list[str]:
        return list(dict.fromkeys(f.device_id for f in self.findings if f.device_id))

    @property
    def anchor(self) -> str:
        return f"finding-{self.number}"


def topics(found: Records) -> list[Topic]:
    """The open findings, gathered by what they say, in the order in which to handle them."""
    def reach(finding: Finding) -> str:
        return found.reach.get((finding.device_id or "", finding.service), "")

    def order(finding: Finding) -> tuple[int, int, int, int]:
        return (priority(finding), -finding.severity.rank, -_FAR.get(reach(finding), 0), -finding.score)

    rank = {device.id: number for number, device in enumerate(found.devices)}

    gathered: dict[tuple[str, str], list[Finding]] = defaultdict(list)
    for finding in found.findings:
        if finding.status.open:
            gathered[finding.rule, _title(finding)].append(finding)
    out = []
    for (_rule, title), findings in gathered.items():
        findings.sort(key=lambda f: (*order(f), rank.get(f.device_id or "", -1), f.service, f.subject))
        out.append(Topic(title, findings, max((reach(f) for f in findings), key=lambda r: _FAR.get(r, 0))))
    out.sort(key=lambda t: (*order(t.lead), -len(t.devices), t.title))
    for number, topic in enumerate(out, 1):
        topic.number = number
    return out


def _title(finding: Finding) -> str:
    """One title for every device. The vulnerabilities of one program are handled by one update."""
    if finding.kind == VULNERABILITY and finding.rule == "cve":
        return _("Published vulnerabilities of {product}", product=finding.params.get("product", ""))
    rule = RULES.get(finding.rule)
    return rule.text("title", finding.params) if rule else finding.rule
