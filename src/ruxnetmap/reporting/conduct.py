"""How the work was carried out: summary, scope, method, tools and dates."""
from __future__ import annotations

import json
from collections import defaultdict
from typing import TYPE_CHECKING, Any

from ruxnetmap import config
from ruxnetmap.audit.rules import VULNERABILITY
from ruxnetmap.audit.support import SITE, Support
from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.model import Severity
from ruxnetmap.core.ports import parse_ports
from ruxnetmap.core.text import clean_block
from ruxnetmap.engine.profiles import PROFILES
from ruxnetmap.interop import IMPORTS
from ruxnetmap.reporting import SECTIONS
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.model import (
    Block,
    Claim,
    Column,
    Fact,
    Facts,
    Heading,
    Inline,
    Nature,
    Row,
    Span,
    Table,
    Text,
    join,
)
from ruxnetmap.reporting.ranking import Topic
from ruxnetmap.storage.runs import Run

if TYPE_CHECKING:
    from ruxnetmap.reporting.audit import Audit

RUNS = 40           # scans listed one by one, the most recent first


# General information

def general(a: Audit) -> list[Block]:
    f = a.f
    blocks: list[Block] = [Text(_summary(a), "lead")]
    if f.description:
        blocks.append(Text(f.description))
    if not f.synthetic:
        blocks.append(Text(_harmless(f.runs)))
    if a.options.comment:
        blocks.append(Text(clean_block(a.options.comment, 8000), "quote"))
    blocks.append(Text(Span(t.outdated(f.outdated), "strong")))
    if a.topics:
        blocks.append(_severities(a))
        blocks.append(Table("first", _("What to handle first"), (
            Column("finding", _("Finding")), Column("severity", _("Severity"), "id"),
            Column("confidence", _("Confidence"), "id"), Column("devices", _("Devices"))), [
                Row((a.topic(x), t.severity(x.lead.severity), t.level(x.lead.score), a.devices(x.devices, 3)))
                for x in a.topics[:5]]))
    elif f.devices:
        blocks.append(Text(_("No finding is open.")))
    blocks += [
        Heading(_("How to read this document")),
        Claim(Nature.OBSERVED, _("Observed"), (
            _("A fact: what a device answered or announced, with a source and a date."),)),
        Claim(Nature.HYPOTHESIS, _("Hypothesis"), (
            _("What the facts suggest, or what could follow. It can be wrong: check it before a decision."),)),
        Claim(Nature.ADVICE, _("Recommendation"), (_("What to do. The box can be ticked on paper."),))]
    left = [_(title) for name, title in SECTIONS["audit"].items() if name not in a.parts]
    if left:
        blocks.append(Text(_("Parts left out by the author: {names}.", names=", ".join(left)), "note"))
    return blocks


def _summary(a: Audit) -> str:
    devices = a.f.devices
    if not devices:
        return _("No device is known in this workspace yet. Run a scan or import a file, then write this report "
                 "again.")
    text = _("{devices} on {networks}, with {ports}.",
             devices=plural(len(devices), "{count} device", "{count} devices"),
             networks=plural(len(a.segments), "{count} network", "{count} networks"),
             ports=plural(sum(len(d.open_services) for d in devices), "{count} open port", "{count} open ports"))
    if absent := sum(d.presence in (Presence.NOT_OBSERVED, Presence.UNREACHABLE) for d in devices):
        text += " " + plural(absent, "{count} did not answer the last scan that covered it.",
                             "{count} did not answer the last scan that covered them.")
    return " ".join(filter(None, (text, t.unseen(devices))))


def _harmless(runs: list[Run]) -> Inline:
    """The promise is limited to what this software sent, and names its only exception."""
    said: list[str | Span] = [_("No scan was carried out yet.")]
    if any(r.kind == "scan" for r in runs):
        said = [Span(_("Nothing was exploited."), "strong"),
                _("The scans read what devices answer to anyone who connects. No vulnerability was tested, and no "
                  "account or password was tried.")]
    if any("ftp-anon" in (r.options.get("nmap") or {}).get("scripts", ()) for r in runs):
        said.append(_("One script opened an anonymous FTP session, after a separate agreement of the operator."))
    if any(r.kind != "scan" for r in runs):
        said.append(_("Imported results come from other tools, whose actions are not known here."))
    return join(said, " ")


def _severities(a: Audit) -> Table:
    """The findings as they are numbered. What a version suggests is counted apart: it is not established."""
    numbered: dict[Severity, list[Topic]] = defaultdict(list)
    programs: dict[Severity, int] = defaultdict(int)
    versions: dict[Severity, set[tuple[str, str]]] = defaultdict(set)
    for topic in a.topics:
        if topic.kind != VULNERABILITY:
            numbered[topic.lead.severity].append(topic)
            continue
        programs[topic.lead.severity] += 1
        for x in topic.findings if topic.lead.rule == "cve" else ():
            versions[x.severity].add((topic.title, x.subject))
    high = max(map(len, numbered.values()), default=0)
    notes = [_("To check: the programs whose announced version has published vulnerabilities (CVE). A version "
               "match is not a proof.")] if programs else []
    if unsure := sum(x.lead.params.get("count") or 0 for x in a.topics if x.lead.rule == "cve-packaged"):
        notes.append(plural(
            unsure, "{count} other CVE is not counted: the version of its package does not tell whether it is "
                    "corrected.", "{count} other CVE are not counted: the version of their package does not tell "
                                  "whether they are corrected."))
    return Table("severities", _("Open findings"), (
        Column("severity", _("Severity"), "id"), Column("findings", _("Findings"), "bar"),
        Column("devices", _("Devices concerned"), "number"), Column("programs", _("Programs to check"), "number"),
        Column("cves", _("CVE to check"), "number")), [
            Row((t.severity(s), t.bar(len(numbered[s]), high), len({d for x in numbered[s] for d in x.devices}),
                 *((programs[s], len(versions[s])) if programs else (None, None)))) for s in Severity],
        " ".join(notes), narrow=True)


# Scope

def scope(a: Audit) -> list[Block]:
    entries = a.f.scope.entries
    if not entries:
        return [Text(_("No network is declared in this workspace. The software refuses to scan before one is."))]
    rows = []
    for c in a.f.coverage:
        figures: tuple[Any, ...] = c.size, c.tested, max(0, c.size - c.tested)
        if c.entry.excluded:
            figures = None, None, None
        elif not c.size:
            figures = _("too many"), c.tested, _("too many")
        rows.append(Row((str(c.entry.network), c.entry.label, c.entry.vlan,
                         _("Excluded") if c.entry.excluded else _("Authorised"), *figures, len(c.devices))))
    inside = set().union(*(c.devices for c in a.f.coverage))
    outside = len(a.f.devices) - len(inside)
    notes = [_("A device counts in each network that contains one of its addresses.")] \
        if sum(len(c.devices) for c in a.f.coverage) > len(inside) else []
    if outside:
        notes.append(plural(outside, "{count} known device has no address in these networks.",
                            "{count} known devices have no address in these networks."))
    blocks: list[Block] = [
        Text(_("The operator declared these networks. The software refuses to contact any other address.")),
        Table("networks", _("Networks of the workspace"), (
            Column("network", _("Network"), "id"), Column("label", _("Description")),
            Column("vlan", _("VLAN"), "number"), Column("state", _("State")),
            Column("addresses", _("Addresses"), "number"), Column("tested", _("Tested"), "number"),
            Column("untested", _("Never tested"), "number"), Column("devices", _("Devices"), "number")), rows,
            " ".join(notes))]
    if any(e.public_ack and not e.is_private and not e.excluded for e in entries):
        blocks.append(Text(_("This list contains public addresses. The operator declared to be in charge of them."),
                           "note"))
    return blocks


# Methodology

def methodology(a: Audit) -> list[Block]:
    blocks: list[Block] = [Text(_(
        "A scan only carries out a plan that the operator has read and confirmed. Before each packet the software "
        "checks again that the address belongs to the plan and leaves by the right interface."))]
    if not a.f.runs:
        return [*blocks, Text(_("No scan was carried out yet."))]
    if any(r.kind == "scan" for r in a.f.runs):
        blocks.append(Text((Span(_("What was never done:"), "strong"), " ", _(
            "exploit a vulnerability, guess a password, try a default community string, or hide from a detection "
            "system."))))
    gathered: dict[str, list[Run]] = defaultdict(list)
    imported: dict[str, list[Run]] = defaultdict(list)
    for run in a.f.runs:
        if run.kind == "scan":
            gathered[json.dumps([run.profile, _settings(run)], sort_keys=True)].append(run)
        else:
            imported[str(run.options.get("format", ""))].append(run)
    for runs in gathered.values():
        run, profile = runs[0], PROFILES.get(runs[0].profile)
        name = _(profile.name) if profile else _("Scan")
        blocks += [Heading(name, aside=t.runs(runs)),
                   Facts("method", name, _method(run, a.f.ports.get(run.id, {})))]
    if imported:
        name = _("Imported files")
        blocks += [Heading(name, aside=t.runs([r for runs in imported.values() for r in runs])), Facts(
            "imports", name, [_files(kind, runs) for kind, runs in imported.items()])]
    return blocks


def _files(kind: str, runs: list[Run]) -> Fact:
    """The files of one kind, with the tools that wrote them when they say it."""
    names = t.shortened(list(dict.fromkeys(r.label for r in reversed(runs) if r.label)), 8)
    tools = t.shortened(list(dict.fromkeys(f"{k} {v}".strip() for r in runs for k, v in r.tools.items())))
    return Fact(kind or "file", _(IMPORTS[kind].title) if kind in IMPORTS else _("File"),
                f"{names} ({tools})" if tools else names or "-")


def _settings(run: Run) -> dict[str, Any]:
    """The options that change what a run does. The targets differ and stay out."""
    options = {k: v for k, v in run.options.items() if k not in ("names", "max_seconds")}
    return options | {"tools": sorted(run.tools), "commands": bool(run.coverage.get("commands"))}


def _method(run: Run, ports: dict[str, str]) -> list[Fact]:
    """What one run did, read from its own record and not from the description of its profile."""
    options, nmap = run.options, run.options.get("nmap") or {}
    profile = PROFILES.get(run.profile)
    found = [Fact("purpose", _("Purpose"), _(profile.purpose))] if profile else []
    search = [label for key, label in (("arp", "ARP"), ("icmp", "ICMP"), ("tcp_ping", _("TCP connection")))
              if options.get(key)]
    names = [label for key, label in (("dns", "DNS"), ("mdns", "mDNS"), ("ssdp", "SSDP"), ("netbios", "NetBIOS"),
                                      ("snmp", "SNMPv3")) if options.get(key)]
    if not search:
        return [*found, Fact("search", _("Traffic"), _("No packet was sent."))]
    found += [Fact("search", _("Search for devices"), ", ".join(search)),
              Fact("names", _("Names and announcements"), ", ".join(names) or _("Not requested"))]
    by = "Nmap" if run.coverage.get("commands") else config.APP
    for proto in ("tcp", "udp"):
        count = len(parse_ports(ports.get(proto, "")))
        text = _("{ports}, tested by {tool}", ports=plural(count, "{count} port", "{count} ports"), tool=by)
        found.append(Fact(proto, _("{protocol} ports", protocol=proto.upper()), text if count else _("Not tested")))
    reading = [text for wanted, text in (
        (options.get("identify"), _("banners, web pages, SSH and TLS parameters")),
        (nmap.get("versions"), _("versions recognised by Nmap")),
        (nmap.get("os"), _("comparison of the network behaviour with known systems"))) if wanted]
    found.append(Fact("reading", _("Reading of the services"), ", ".join(reading) or _("Not requested")))
    if nmap.get("scripts"):
        found.append(Fact("scripts", _("Reviewed scripts"), Span(", ".join(nmap["scripts"]), "code")))
    found += [Fact("routes", _("Observation of routes"), _("Yes") if options.get("traceroute") else _("No")),
              Fact("pace", _("Limits of the traffic"), _(
                  "{rate} packets per second, {workers} tasks at once, {delay} ms to answer",
                  rate=options.get("rate", "-"), workers=options.get("workers", "-"),
                  delay=options.get("timeout_ms", "-")))]
    if profile:
        found.append(Fact("limits", _("What it cannot tell"), _(profile.limits)))
    return found


# Tools

def tools(a: Audit) -> list[Block]:
    used: dict[tuple[str, str], list[Run]] = defaultdict(list)
    for run in a.f.runs:
        for name, version in run.tools.items():
            used[name, str(version)].append(run)
    rows = [Row((name, version, _(t.TOOLS[name]) if name in t.TOOLS else "", t.runs(runs)))
            for (name, version), runs in sorted(used.items())]
    rows.append(Row((config.APP, config.VERSION, _("Writing of this report"), "")))
    data = [Row((_("End of support dates"), t.when(Support().checked, day=True), None, SITE))]
    for kind, label in t.FEEDS.items():
        if feeds := [x for x in a.f.feeds if x.kind == kind]:
            files = [x.source.rpartition("/")[2] or x.source for x in feeds[-3:]]
            data.append(Row((_(label), t.when(max(x.published for x in feeds)), sum(x.records for x in feeds),
                             ", ".join(dict.fromkeys(files)))))
    return [Table("programs", _("Programs"), (
                Column("name", _("Program")), Column("version", _("Version"), "id"), Column("role", _("Used for")),
                Column("runs", _("Scans"))), rows),
            Table("data", _("Public data"), (
                Column("name", _("Data")), Column("date", _("Published"), "id"),
                Column("records", _("Records"), "number"), Column("source", _("Latest files"))), data)]


# Dates

def dates(a: Audit) -> list[Block]:
    f = a.f
    first = min((d.first_seen for d in f.devices if d.answered_at), default="")
    last = max(f.seen, default="")
    blocks: list[Block] = [
        Text(_("Every date is in Coordinated Universal Time (UTC).")),
        Facts("dates", _("Reference dates"), [
            Fact("written", _("This report"), t.when(f.at)),
            Fact("first", _("First observation"), t.when(first) if first else "-"),
            Fact("last", _("Last observation"), t.when(last) if last else "-"),
            Fact("data", _("Vulnerability data"), t.when(f.data_date) if f.data_date else _("None")),
            Fact("support", _("End of support dates"), t.when(Support().checked, day=True))])]
    if f.runs:
        older = len(f.runs) - RUNS
        blocks.append(Table("runs", _("Scans and imports"), (
            Column("run", _("No."), "number"), Column("work", _("Work")), Column("started", _("Started"), "id"),
            Column("duration", _("Duration"), "id"), Column("result", _("Result")),
            Column("tested", _("Addresses tested"), "number"), Column("answers", _("Answers"), "number"),
            Column("vantage", _("Seen from"), "id", True)), [_line(run) for run in f.runs[:RUNS]],
            note=_("The {count} previous scans are not listed.", count=older) if older > 0 else ""))
    return blocks


def _line(run: Run) -> Row:
    profile = PROFILES.get(run.profile)
    name = _(profile.name) if profile and run.kind == "scan" else _("Import")
    result = Span(_(t.STATUSES.get(run.status, run.status)), "" if run.status == "completed" else "strong",
                  value=run.status)
    return Row((run.id, f"{name}, {run.label}" if run.label else name, t.when(run.started_at),
                t.lasting(run.started_at, run.finished_at), result, run.probed.count, run.hosts_up, run.vantage))
