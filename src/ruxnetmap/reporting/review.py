"""What the observations mean and what to do: findings, vulnerabilities, corrections and priorities."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from typing import TYPE_CHECKING

from ruxnetmap.audit.policy import KINDS as POLICIES
from ruxnetmap.audit.rules import CHANGE, CONFIGURATION, INVENTORY, KIND_LABELS, RULES, VULNERABILITY, message
from ruxnetmap.audit.rules import evidence as sentences
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.model import Severity
from ruxnetmap.core.text import clean
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.model import (
    Block,
    Claim,
    Column,
    Heading,
    Inline,
    Matrix,
    Nature,
    Row,
    Span,
    Table,
    Text,
    join,
    plain,
    rich,
)
from ruxnetmap.reporting.ranking import (
    CONFIDENCES,
    PRIORITIES,
    REACHES,
    TABLE,
    Topic,
    column,
    exploited,
    priority,
)
from ruxnetmap.storage.findings import Finding, Status
from ruxnetmap.vuln.assess import State

if TYPE_CHECKING:
    from ruxnetmap.reporting.audit import Audit

LINES = 12          # different observations written under one finding
PROOFS = 40         # devices named next to one proof
NAMED = 8           # vulnerabilities named by one proof
LISTED, LEAST = 40, 5       # vulnerabilities on paper: in total, and for each program


# Findings

def findings(a: Audit) -> list[Block]:
    blocks: list[Block] = []
    if a.topics:
        blocks += [_natures(a.topics), _summary(a)]
        others = [x for x in a.topics if x.kind not in (CONFIGURATION, VULNERABILITY)]
        blocks += [b for x in others for b in _detail(a, x)]
    else:
        blocks.append(Text(rich(_("No finding is open. Read the limits of this result in {part}."),
                                part=a.part("limitations")) if "limitations" in a.parts else
                           _("No finding is open.")))
    if solved := sum(x.status is Status.RESOLVED for x in a.f.findings):
        blocks.append(Text(plural(solved, "{count} older finding is resolved.",
                                  "{count} older findings are resolved.")))
    aside = [x for x in a.f.findings if x.status in (Status.ACCEPTED, Status.FALSE_POSITIVE)]
    if aside:
        blocks.append(Table("aside", _("Set aside by the operator"), (
            Column("finding", _("Finding")), Column("severity", _("Severity"), "id"), Column("where", _("Where")),
            Column("status", _("Decision")), Column("note", _("Reason given"), "long")), [
                Row((message(x), t.severity(x.severity), a.places([x]), t.status(x.status), x.note))
                for x in aside]))
    if a.f.policies:
        broken = Counter(x.params.get("policy") for x in a.open_findings)
        blocks.append(Table("policies", _("Rules declared by the operator"), (
            Column("name", _("Rule")), Column("kind", _("What it expects")), Column("state", _("State")),
            Column("findings", _("Open findings"), "number")), [
                Row((name, _(POLICIES[kind]) if kind in POLICIES else kind,
                     _("Checked") if enabled else _("Disabled"), broken[name] if enabled else None))
                for name, kind, enabled in a.f.policies]))
    return blocks


def _natures(found: list[Topic]) -> Table:
    counts = Counter((x.lead.severity, x.kind) for x in found)
    kinds = [k for k in KIND_LABELS if any(x.kind == k for x in found)]
    return Table("natures", _("Findings by severity and nature"), (
        Column("severity", _("Severity"), "id"), *(Column(k, _(KIND_LABELS[k]), "number") for k in kinds),
        Column("total", _("Total"), "number")), [
            Row((t.severity(s), *(counts[s, k] or None for k in kinds), sum(counts[s, k] for k in kinds)))
            for s in Severity], narrow=True)


def _summary(a: Audit) -> Table:
    where = {VULNERABILITY: "vulnerabilities", CONFIGURATION: "configuration"}
    detailed = [_("{nature} findings are detailed in part {number}.", nature=_(KIND_LABELS[kind]),
                  number=a.parts[name]) for kind, name in where.items()
                if name in a.parts and any(x.kind == kind for x in a.topics)]
    return Table("findings", _("What was found"), (
        Column("number", _("No."), "number"), Column("finding", _("Finding")),
        Column("severity", _("Severity"), "id"), Column("confidence", _("Confidence"), "id"),
        Column("nature", _("Nature"), "id"), Column("devices", _("Devices"), "number")), [
            Row((x.number, a.topic(x), t.severity(x.lead.severity), t.level(x.lead.score), t.kind(x.kind),
                 len(x.devices))) for x in a.topics], note=" ".join(detailed))


def _detail(a: Audit, topic: Topic) -> list[Block]:
    """The facts, then what could follow. The advice is in its own part, under the same number."""
    said: dict[str, list[Finding]] = defaultdict(list)
    for finding in topic.findings:
        said[message(finding, "meaning")].append(finding)
    lines: list[Inline]
    if len(said) == 1:
        lines = [next(iter(said)), rich(_("Seen on: {places}."), places=a.places(topic.findings, LINES))]
    else:
        lines = [(*a.places(found), ": ", text) for text, found in list(said.items())[:LINES]]
        if len(said) > LINES:
            lines.append(plural(len(said) - LINES, "{count} other case.", "{count} other cases."))
    blocks: list[Block] = [
        Heading(f"{topic.number}. {topic.title}", topic.anchor, t.severity(topic.lead.severity)),
        Claim(Nature.OBSERVED, _("Observed"), tuple(lines))]
    if impact := message(topic.lead, "impact"):
        blocks.append(Claim(Nature.HYPOTHESIS, _("Consequence"), (impact,)))
    return blocks


# Potential vulnerabilities

def vulnerabilities(a: Audit) -> list[Block]:
    f = a.f
    blocks: list[Block] = [Claim(Nature.HYPOTHESIS, _("Reminder"), (
        _("A version match is not a proof. These lines compare the version that a service announces with public "
          "data. The flaws were not tested, and a distribution can correct its package without changing the "
          "version."),))]
    if f.problem is not None:
        blocks.append(Text(str(f.problem)))
    elif f.data_date:
        age = plural(f.age or 0, "{count} day old", "{count} days old")
        blocks.append(Text(rich(_("Public data of {date}, {age} when this report was written."),
                                date=t.when(f.data_date, day=True), age=age)))
        blocks.append(Text(Span(t.outdated(f.outdated), "strong")))
    else:
        blocks.append(Text(_("No public vulnerability data is available on this computer. An empty list proves "
                             "nothing: import the data, then evaluate the workspace again.")))
    concerned = [x for x in a.topics if x.kind == VULNERABILITY]
    if not concerned:
        if f.data_date and not f.outdated:
            blocks.append(Text(_("No version announced on the network matches these data.")))
        return blocks
    blocks.append(Table("programs", _("Programs concerned"), (
        Column("program", _("Program and version")), Column("where", _("Where")), Column("state", _("State")),
        Column("count", _("Published"), "number"), Column("confirmed", _("Confirmed by the operator"), "number"),
        Column("exploited", _("Known to be exploited"), "number"),
        Column("severity", _("Highest severity"), "id")), [_program(a, x) for x in concerned]))
    listed = [sorted(_distinct(x).values(), key=_weight) for x in concerned if x.lead.rule == "cve"]
    rows = [_cve(x) for found in listed for x in found]
    if rows:
        limit = max(LEAST, LISTED // len(listed))
        brief = [_cve(x) for found in listed for n, x in enumerate(found) if n < limit or exploited(x)]
        blocks.append(Table("cves", _("Published vulnerabilities"), (
            Column("program", _("Program"), "group"), Column("cve", _("Identifier"), "id"),
            Column("kev", _("Exploited since"), "id", under=True), Column("severity", _("Severity"), "id"),
            Column("confidence", _("Confidence"), "id", under=True), Column("cvss", "CVSS", "number"),
            Column("version", _("Version"), "id", under=True), Column("epss", "EPSS", "number"),
            Column("fixed", _("Corrected in"), "id"), Column("summary", _("Published description"))), rows,
            note=_scales(a, any(plain(r.cells[2]) for r in rows)), brief=brief))
    return blocks


def _distinct(topic: Topic) -> dict[str, Finding]:
    """One finding for each vulnerability of a program, whatever the number of devices."""
    return {x.subject: x for x in reversed(topic.findings)}


def _program(a: Audit, topic: Topic) -> Row:
    lead, cves = topic.lead, _distinct(topic)
    product, where = str(lead.params.get("product", "")), a.places(topic.findings)
    if lead.rule == "cve-packaged":
        known = {c for x in topic.findings for c in x.params.get("exploited") or ()}
        return Row((product, where, _state(State.INSUFFICIENT), lead.params.get("count"), None, len(known) or None,
                    ""), topic.anchor)
    confirmed = sum(x.status is Status.CONFIRMED for x in cves.values())
    # The first finding of the topic is the most urgent one, which is not always the most severe one.
    worst = max((x.severity for x in cves.values()), key=lambda s: s.rank)
    return Row((product, where, _state(State.POTENTIAL), len(cves), confirmed or None,
                sum(map(exploited, cves.values())) or None, t.severity(worst)), topic.anchor)


def _state(state: State) -> Span:
    return Span(_(state.label), "guess", value=state.value)


def _weight(finding: Finding) -> tuple[bool, int, float, float, str]:
    """Vulnerabilities of one program: the exploited ones, then by severity, probability and score."""
    params = finding.params
    return (not exploited(finding), -finding.severity.rank, -(params.get("epss") or 0),
            -(params.get("cvss") or 0), finding.subject)


def _cve(finding: Finding) -> Row:
    p, name = finding.params, finding.subject
    page = f"https://nvd.nist.gov/vuln/detail/{name}" if re.fullmatch(r"CVE-\d{4}-\d{4,}", name) else ""
    score, chance, since = p.get("cvss"), p.get("epss"), t.when(p.get("kev"), day=True)
    return Row((
        str(p.get("product", "")), Span(name, link=page),
        (since, " ", Span(_("(ransomware)"), value=True)) if since.text and p.get("ransomware") else since,
        t.severity(finding.severity), t.level(finding.score), Span(f"{score:.1f}", value=score) if score else None,
        str(p.get("cvss_version") or ""), Span(f"{chance:.1%}", value=chance) if chance is not None else None,
        str(p.get("fixed") or ""), clean(p.get("description"), 220)))


def _scales(a: Audit, listed: bool) -> str:
    """What the two public measures mean, or why they are missing."""
    dates = {k: max((x.published for x in a.f.feeds if x.kind == k), default="")[:10] for k in ("epss", "kev")}
    chance = _("EPSS is the probability of an exploitation within 30 days.") if dates["epss"] else \
        _("The probability of exploitation (EPSS) was not imported.")
    if listed:
        use = _("The date of exploitation comes from the KEV list of the CISA.")
    elif dates["kev"]:
        use = _("None of these vulnerabilities is in the list of the exploited ones published by the CISA (KEV) "
                "on {date}.", date=dates["kev"])
    else:
        use = _("The list of exploited vulnerabilities (KEV) was not imported.")
    return f"{chance} {use}"


# Configuration errors

def configuration(a: Audit) -> list[Block]:
    concerned = [x for x in a.topics if x.kind == CONFIGURATION]
    if not concerned:
        return [Text(_("No configuration error is open."))]
    blocks: list[Block] = []
    if "recommendations" in a.parts:
        blocks.append(Text(rich(_("Each correction is in {part}, under the same number."),
                                part=a.part("recommendations")), "note"))
    return [*blocks, *(b for x in concerned for b in _detail(a, x))]


# Evidence

def evidence(a: Audit) -> list[Block]:
    rows, brief = [], []
    for topic in a.topics:
        a.cancel.check()
        rows += [_proof(a, topic, [x]) for x in topic.findings]
        # One announced version is the proof of all its vulnerabilities, and many devices answer the same.
        places: dict[tuple[str | None, str, str], list[Finding]] = defaultdict(list)
        for x in topic.findings:
            places[x.device_id, x.service, "" if x.rule == "cve" else x.id].append(x)
        same: dict[tuple[str, ...], list[list[Finding]]] = defaultdict(list)
        for found in places.values():
            same[found[0].service, *_read(found), *_names(found)].append(found)
        brief += [_proof(a, topic, found[0], [x[0].device_id for x in found]) for found in same.values()]
    if not rows:
        return [Text(_("No finding is open, so there is no evidence to present."))]
    return [Text(_("What was read for each finding, where and when.")),
            Table("evidence", _("Evidence by finding"), (
                Column("finding", _("Finding"), "group"), Column("device", _("Device")),
                Column("port", _("Port"), "id", under=True), Column("evidence", _("What was read"), "long"),
                Column("confidence", _("Confidence"), "id", True),
                Column("source", _("Source"), "", True, under=True), Column("seen", _("Observed"), "id", True)),
                rows, brief=brief, gathered=_("Devices with the same evidence share one line. The JSON and CSV "
                                              "formats have one line for each finding of each device."))]


def _names(found: list[Finding]) -> list[str]:
    """The vulnerabilities that one announced version proves, the most urgent first."""
    return [x.subject for x in sorted(found, key=_weight)] if found[0].rule == "cve" else []


def _read(found: list[Finding]) -> tuple[str, str]:
    """What the findings of one service share: the proof with their names, and the confidence if it is one."""
    said = [sentences(x) for x in found]
    lines = [line for line in said[0] if all(line in other for other in said)]
    if names := _names(found):
        lines.append(", ".join(names[:NAMED]) + "".join(t.others(len(names) - NAMED)))
    levels = {t.level(x.score).text for x in found}
    return "\n".join(lines), levels.pop() if len(levels) == 1 else ""


def _proof(a: Audit, topic: Topic, found: list[Finding], devices: list[str | None] | None = None) -> Row:
    first, (text, level) = found[0], _read(found)
    devices = devices or [first.device_id]
    seen = min(filter(None, (a.seen(device, first.service) for device in devices)), default="")
    return Row((Span(f"{topic.number}. {topic.title}", link=f"#{topic.anchor}"),
                a.devices(filter(None, devices), PROOFS), first.service, text,
                t.level(first.score) if level else _("Varies"), t.source(first.source), t.when(seen)))


# Recommendations

def recommendations(a: Audit) -> list[Block]:
    gathered: dict[tuple[int, str], list[Topic]] = defaultdict(list)
    for topic in a.topics:
        gathered[topic.priority, message(topic.lead, "fix")].append(topic)
    if not gathered:
        return [Text(_("No finding is open, so there is nothing to correct."))]
    rows = []
    for (rank, advice), same in sorted(gathered.items(), key=lambda x: (x[0][0], x[1][0].number)):
        rule = RULES.get(same[0].lead.rule)
        links = [Span(_page(url), link=url) for url in (rule.references if rule else ())]
        rows.append(Row((Span(_(PRIORITIES[rank]), value=rank), None,
                         join([Span(str(x.number), link=f"#{x.anchor}") for x in same]), advice,
                         a.places([f for x in same for f in x.findings]), join(links, "\n"))))
    return [Text(_("One line per action. The numbers are those of the findings.")),
            Table("actions", _("Actions"), (
                Column("priority", _("Priority"), "group"), Column("done", _("Done"), "box"),
                Column("findings", _("Findings")), Column("action", _("What to do")), Column("where", _("Where")),
                Column("references", _("References"))), rows)]


def _page(url: str) -> str:
    """A short name for a reference: the number of a standard, or the site that publishes it."""
    if match := re.search(r"rfc-editor\.org/rfc/rfc(\d+)(?:#section-([\d.]+))?", url):
        name = f"RFC {match[1]}"
        return _("{document}, section {number}", document=name, number=match[2]) if match[2] else name
    return re.sub(r"^https?://(www\.)?", "", url).partition("/")[0]


# Priorities

def priorities(a: Audit) -> list[Block]:
    leads = [x.lead for x in a.topics]
    counts = Counter((x.severity, column(x.score)) for x in leads)
    raised = sum(priority(x) != TABLE[x.severity][column(x.score)] for x in leads)
    note = plural(raised, "{count} finding names a vulnerability known to be exploited. It moves one priority up.",
                  "{count} findings name a vulnerability known to be exploited. They move one priority up.")
    blocks: list[Block] = [
        Text(_("The order comes from three facts that this report shows, and from no computed score. The severity "
               "says how bad the consequence would be. The confidence says how sure the observation is. Together "
               "they give the priority. Inside one priority, what accepts connections from further comes first.")),
        Matrix("priorities", _("Number of findings, and priority of each case"), _("Severity"),
               tuple(_("{level} confidence", level=_(c)) for c in CONFIDENCES),
               tuple((t.severity(s), tuple(counts[s, i] for i in range(3))) for s in Severity),
               tuple(TABLE[s] for s in Severity), {k: _("Priority {number}", number=k) for k in PRIORITIES},
               note if raised else "")]
    if a.topics:
        blocks.append(Table("order", _("Order of the work"), (
            Column("priority", _("Priority"), "group"), Column("number", _("No."), "number"),
            Column("finding", _("Finding")), Column("severity", _("Severity"), "id"),
            Column("confidence", _("Confidence"), "id"), Column("reach", _("Exposure"), "id"),
            Column("devices", _("Devices"), "number"), Column("start", _("Start with"))), [
                Row((Span(_(PRIORITIES[x.priority]), value=x.priority), x.number, a.topic(x),
                     t.severity(x.lead.severity), t.level(x.lead.score),
                     Span(_(REACHES[x.reach]) if x.reach else "-", value=x.reach), len(x.devices), _start(x)))
                for x in a.topics]))
    return blocks


def _start(topic: Topic) -> str:
    """The first step depends on how sure the finding is, and on what it is about."""
    if topic.kind == VULNERABILITY:
        return _("Compare the installed version")
    if topic.lead.score < 55:
        return _("Verify on the device")
    if topic.kind == CHANGE:
        return _("Check that it is expected")
    return _("Identify the device") if topic.kind == INVENTORY else _("Apply the correction")
