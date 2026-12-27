"""The complete report: what was done, what was seen, what it means and what to do about it."""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Callable, Iterable

from ruxnetmap import config
from ruxnetmap.audit.rules import VULNERABILITY
from ruxnetmap.core.i18n import _, language
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean
from ruxnetmap.reporting import KINDS, SECTIONS, Options, annexes, conduct, observed, review
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.collect import Records
from ruxnetmap.reporting.model import Block, Cell, Document, Fact, Section, Span, join, rich
from ruxnetmap.reporting.ranking import Topic, topics
from ruxnetmap.storage.findings import Finding
from ruxnetmap.topology.export import shorten
from ruxnetmap.topology.graph import Layer

FEW = 6             # devices named in a cell before the others are only counted
NAME = 64           # characters of a name outside of the inventory


class Audit:
    """What the parts share: the records, the numbers of the findings and the places to link to."""

    def __init__(self, found: Records, options: Options, cancel: Cancel):
        self.f, self.options, self.cancel = found, options, cancel
        chosen = [name for name in SECTIONS["audit"] if options.sections is None or name in options.sections]
        self.parts = {name: number for number, name in enumerate(chosen, 1)}
        self.topics = topics(found)
        self.numbers = {d.id: n for n, d in enumerate(found.devices, 1)}
        self.known = {d.id: d for d in found.devices}
        # Published vulnerabilities to check on each device. A program that answers on two ports counts once.
        self.cves: dict[str | None, set[str]] = defaultdict(set)
        for finding in self.open_findings:
            if finding.kind == VULNERABILITY:
                self.cves[finding.device_id].update(finding.params.get("cves") or [finding.subject])

    @property
    def open_findings(self) -> list[Finding]:
        return [finding for topic in self.topics for finding in topic.findings]

    @property
    def segments(self) -> set[str]:
        return {e.b for e in self.f.graph.edges if e.layer is Layer.MEMBERSHIP}

    def part(self, name: str) -> Span:
        return Span(_("part {number}", number=self.parts[name]), link=f"#part-{name}")

    def topic(self, topic: Topic) -> Span:
        return Span(topic.title, link=f"#{topic.anchor}")

    def device(self, device_id: str | None, *, whole: bool = False) -> Span:
        """The name of a device. A very long one is only complete in the inventory and in the annexes."""
        device = self.known.get(device_id or "")
        if device is None:
            return Span("")
        name = device.title if whole else shorten(device.title, NAME)
        return Span(name, link=f"#device-{self.numbers[device.id]}",
                    value=device.title if name != device.title else None)

    def devices(self, ids: Iterable[str], limit: int = FEW) -> tuple[str | Span, ...]:
        chosen = list(dict.fromkeys(ids))
        return join([self.device(i) for i in chosen[:limit]]) + t.others(len(chosen) - limit)

    def places(self, findings: list[Finding], limit: int = FEW) -> tuple[str | Span, ...]:
        """Where something was seen: the devices, each one with its ports."""
        found: dict[str, set[str]] = defaultdict(set)
        for finding in findings:
            found[finding.device_id or ""].add(finding.service)
        items: list[str | Span] = []
        for device_id, services in list(found.items())[:limit]:
            ports = ", ".join(sorted(services - {""}, key=lambda s: (s.partition("/")[0], len(s), s)))
            items += [", "] if items else []
            items += [self.device(device_id), f" ({ports})" if ports else ""]
        return tuple(items) + t.others(len(found) - limit)

    def seen(self, device_id: str | None, key: str) -> str:
        """Date of the observation. A finding only keeps the date of its evaluation, and a file observes nothing."""
        device = self.known.get(device_id or "")
        if device is None or not device.answered_at:
            return ""
        service = device.service(key) if key else None
        return service.last_seen if service else device.last_seen

    def about(self) -> list[Fact]:
        """The six cells of the title block."""
        f = self.f
        networks = [str(e.network) for e in f.scope.entries if not e.excluded]
        vantages = sorted({r.vantage for r in f.runs if r.vantage})
        dates = sorted(r.started_at for r in f.runs if r.kind == "scan" or r.hosts_up)      # Not the lists.
        period: Cell = _("Never")
        if dates:
            first, last = t.when(dates[0], day=True), t.when(dates[-1], day=True)
            period = first if first.text == last.text else rich(_("{start} to {end}"), start=first, end=last)
        return [Fact("networks", _("Networks"), t.shortened(networks) or "-"),
                Fact("period", _("Observed"), period),
                Fact("vantage", _("Seen from"), t.shortened(vantages) or "-"),
                Fact("written", _("Written"), rich(_("{date} UTC"), date=t.when(f.at))),
                Fact("copy", _("Copy"), _("Anonymous")) if self.options.anonymous else
                Fact("author", _("Prepared by"), clean(self.options.author, 120) or "-"),
                Fact("software", _("Software"), f"{config.APP} {config.VERSION}")]


PARTS: dict[str, Callable[[Audit], list[Block]]] = {
    "general": conduct.general, "scope": conduct.scope, "methodology": conduct.methodology, "tools": conduct.tools,
    "dates": conduct.dates, "inventory": observed.inventory, "topology": observed.topology,
    "services": observed.services, "findings": review.findings, "vulnerabilities": review.vulnerabilities,
    "configuration": review.configuration, "evidence": review.evidence, "recommendations": review.recommendations,
    "priorities": review.priorities, "limitations": annexes.limitations, "annexes": annexes.annexes}


def build(found: Records, options: Options, cancel: Cancel) -> Document:
    audit = Audit(found, options, cancel)
    sections = []
    for name, number in audit.parts.items():
        cancel.check()
        sections.append(Section(name, _(SECTIONS["audit"][name]), number, PARTS[name](audit)))
    return Document("audit", clean(options.title, 160) or _(KINDS["audit"].title), found.subject, found.at,
                    audit.about(), sections, language(), clean(options.author, 120), options.anonymous,
                    found.synthetic)
