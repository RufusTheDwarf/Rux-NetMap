"""A short report about one saved diagnostic, for the person who has to solve the problem."""
from __future__ import annotations

import platform
from typing import Any

from ruxnetmap import config
from ruxnetmap.core import words
from ruxnetmap.core.i18n import _, language
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean, clean_block
from ruxnetmap.diagnostics.model import FAILED, NOTICE, Step, Verdict
from ruxnetmap.discovery.hosts import system_name
from ruxnetmap.reporting import KINDS, SECTIONS, Options, chart
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.collect import Records
from ruxnetmap.reporting.model import (
    Block,
    Cell,
    Claim,
    Column,
    Document,
    Fact,
    Facts,
    Figure,
    Heading,
    Nature,
    Row,
    Section,
    Span,
    Table,
    Text,
    number,
    rich,
)


def build(found: Records, options: Options, cancel: Cancel) -> Document:
    support = Support(found, options)
    titles = SECTIONS["support"]
    chosen = [name for name in titles if options.sections is None or name in options.sections]
    sections = [Section(name, _(titles[name]), place, getattr(support, name)())
                for place, name in enumerate(chosen, 1)]
    return Document("support", clean(options.title, 160) or _(KINDS["support"].title),
                    found.about(str(support.d.title)), found.at, support.about(), sections, language(),
                    clean(options.author, 120), options.anonymous, found.synthetic)


class Support:
    """One method per part of the report, named after its identifier."""

    def __init__(self, found: Records, options: Options):
        assert found.diagnostic is not None
        self.f, self.options, self.d = found, options, found.diagnostic
        self.checks = self.d.steps

    def about(self) -> list[Fact]:
        return [Fact("target", _("Target"), self.d.target or _("This computer")),
                Fact("verdict", _("Result"), _verdict(self.d.verdict)),
                Fact("done", _("Carried out"), rich(_("{date} UTC"), date=t.when(self.f.diagnosed_at))),
                Fact("workspace", _("Workspace"), self.f.name),
                Fact("copy", _("Copy"), _("Anonymous")) if self.options.anonymous else
                Fact("author", _("Prepared by"), clean(self.options.author, 120) or "-"),
                Fact("software", _("Software"), f"{config.APP} {config.VERSION}")]

    def summary(self) -> list[Block]:
        blocks: list[Block] = [Text(str(self.d.conclusion) if self.d.conclusion else _(
            "This diagnostic stopped before a conclusion."), "lead")]
        if self.options.comment:
            blocks.append(Text(clean_block(self.options.comment, 8000), "quote"))
        # A diagnostic that was stopped can also have a remark, which does not explain the stop.
        if self.d.verdict in (FAILED, NOTICE) and self.d.cause is not None:
            blocks += _interpretation(self.d.cause)
        tests = [step for step in self.checks if step.id == "throughput" and step.data.get("mbps") is not None]
        if tests:
            blocks += _measurements([step.data for step in tests])
        blocks.append(Table("overview", _("Checks carried out"), (
            Column("number", _("No."), "number"), Column("check", _("Check")),
            Column("verdict", _("Result"), "id"), Column("seen", _("What was seen"), "long")), [
                Row((n, Span(str(s.title), link=f"#check-{n}"), _verdict(s.verdict), str(s.result)))
                for n, s in enumerate(self.checks, 1)]))
        blocks.append(Text(_(
            "A throughput test loads the links that it crosses, so the operator accepted it first. No setting was "
            "changed and nothing was exploited.") if self.d.scenario == "throughput" else _(
            "These checks only read and measure. No setting was changed and nothing was exploited."), "note"))
        return blocks

    def steps(self) -> list[Block]:
        blocks: list[Block] = []
        for place, step in enumerate(self.checks, 1):
            blocks += [Heading(f"{place}. {step.title}", f"check-{place}", _verdict(step.verdict)),
                       Claim(Nature.OBSERVED, _("Observed"), (
                           str(step.result), *(Span(str(e), "muted") for e in step.evidence))),
                       *_interpretation(step)]
        return blocks

    def network(self) -> list[Block]:
        """The configuration of the computer when the diagnostic ran, not the present one."""
        step = next((s for s in self.checks if s.id == "interface"), None)
        known = {k: v for s in self.checks if s is step or s.id == "throughput" for e in s.evidence
                 for k, v in e.values.items()}
        labels = {"interface": _("Interface"), "addresses": _("Addresses"), "mac": _("Hardware address"),
                  "mtu": "MTU", "speed": _("Speed in Mbit/s"), "gateways": _("Gateway"), "dns": _("DNS servers")}
        if step is None and "interface" not in known:
            return [Text(_("This diagnostic did not record the configuration of the computer."))]
        read = Text(rich(_("As read on {date} UTC, at the time of the diagnostic."),
                         date=t.when(self.f.diagnosed_at)))
        if step is not None and "addresses" not in known:       # No interface was active: only disabled ones.
            return [read, Text(str(step.result))]
        # A throughput test only names the interface that it used.
        return [read, Facts("network", _("Configuration"), [
            Fact(k, label, v if isinstance(v := known.get(k, "-"), int) else str(v))
            for k, label in labels.items() if step is not None or k in known])]

    def versions(self) -> list[Block]:
        # The exact build of a system is almost a signature.
        system = [system_name(), *([] if self.options.anonymous else [platform.release()]), platform.machine()]
        return [Text(_("The computer that writes this report can be another one than the computer that carried out "
                       "the checks.")),
                Facts("versions", _("Versions"), [
                    Fact("software", config.APP, config.VERSION),
                    Fact("system", _("System"), ", ".join(system)),
                    Fact("python", "Python", platform.python_version())])]


def _measurements(tests: list[dict[str, Any]]) -> list[Block]:
    """What each direction of a throughput test gave, then its course when there is one."""
    ways = {"send": _("From this computer"), "receive": _("To this computer")}
    rows = []
    for test in tests:
        each, way = test.get("each") or [], test.get("direction", "")
        rows.append(Row((
            Span(ways.get(way, way), value=way), _rate(test["mbps"]), _rate(min(each)) if each else None,
            _rate(max(each)) if each else None, _measure(test.get("resent_percent"), "%"),
            _measure(test.get("loss"), "%"), _measure(test.get("jitter"), "ms"),
            Span(str(words.volume(volume)), value=volume) if (volume := test.get("volume")) else None,
            Span(str(words.duration(lasted)), value=lasted) if (lasted := test.get("seconds")) else None,
            "UDP" if test.get("udp") else "TCP", test.get("streams"))))
    blocks: list[Block] = [Table("measurements", _("Measurements"), (
        Column("direction", _("Direction")), Column("mbps", _("Throughput"), "number"),
        Column("low", _("Slowest second"), "number"), Column("high", _("Fastest second"), "number"),
        Column("resent", _("Sent again"), "number"), Column("loss", _("Lost"), "number"),
        Column("jitter", _("Jitter"), "number"), Column("volume", _("Volume"), "number"),
        Column("seconds", _("Duration"), "number"), Column("protocol", _("Protocol"), "id"),
        Column("streams", _("Streams"), "number")), rows)]
    drawn = [x for x in tests if len(x.get("each") or ()) > 1]
    if not drawn:
        return blocks
    known = [v for x in drawn for v in x["each"]]
    courses = {x.get("direction", ""): x["each"] for x in drawn}
    values = Table("seconds", _("Mbit/s of each second"), (
        Column("second", _("Second"), "number"), *(Column(w, ways.get(w, w), "number") for w in courses)), [
            Row((n + 1, *(Span(number(round(c[n])) if c[n] >= 100 else f"{c[n]:.1f}", value=c[n])
                          if n < len(c) else None for c in courses.values())))
            for n in range(max(map(len, courses.values())))], narrow=True)
    svg = chart.draw([chart.Curve(ways.get(w := x.get("direction", ""), w), x["mbps"], x["each"]) for x in drawn])
    return [*blocks, Figure("course", _("Throughput of each second"), svg, _(
        "Throughput of each second, between {low} and {high}.", low=words.throughput(min(known) * 1e6),
        high=words.throughput(max(known) * 1e6)), values)]


def _rate(mbps: float) -> Span:
    return Span(str(words.throughput(mbps * 1e6)), value=mbps)


def _measure(value: float | None, unit: str) -> Cell:
    """Three significant digits, as in the sentences of the test."""
    if value is None:
        return None
    return Span(f"{round(value, 0 if value >= 100 else 1 if value >= 10 else 2):g} {unit}", value=value)


def _verdict(value: Verdict) -> Span:
    return Span(_(value.label), value.value, value=value.value)


def _interpretation(step: Step) -> list[Block]:
    """What the check suggests, and what to do. Never mixed with what was measured."""
    found: list[Block] = []
    for nature, label, text in ((Nature.HYPOTHESIS, _("Hypothesis"), step.hypothesis),
                                (Nature.ADVICE, _("Next check"), step.following),
                                (Nature.ADVICE, _("Possible fix"), step.fix)):
        if text is not None:
            found.append(Claim(nature, label, (str(text),)))
    return found
