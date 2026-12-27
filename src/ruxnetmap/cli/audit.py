"""Findings with their treatment, and the policies written by the operator."""
from __future__ import annotations

import re
from argparse import Namespace
from collections.abc import Iterable
from typing import Any

from ruxnetmap.audit.policy import KINDS, Policy
from ruxnetmap.audit.rules import KIND_LABELS, RULES, VULNERABILITY, evidence, message
from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser, number, one_of
from ruxnetmap.core.errors import RuxError, StorageError
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import Device, sort_ip
from ruxnetmap.core.model import Severity
from ruxnetmap.core.query import parse
from ruxnetmap.storage.findings import Finding, Status

SHOWN = 30              # possible vulnerabilities in a list: one old program can have hundreds


# Findings

def findings(parser: Parser) -> Handler:
    parser.argument("id", nargs="*", metavar="IDENTIFIER",
                    help=_("a finding or a CVE, to read it completely or to record a decision"))
    parser.option("--severity", metavar="LEVEL", type=one_of(Severity),
                  help=_("only this severity and the ones above: {names}", names=", ".join(Severity)))
    parser.option("--kind", metavar="NAME", type=one_of(KIND_LABELS), action="append",
                  help=_("only this kind: {names}. Repeat it if needed", names=", ".join(KIND_LABELS)))
    parser.option("--search", metavar="SEARCH", default="",
                  help=_("only the devices of this search, such as type:nas"))
    parser.option("--all", action="store_true",
                  help=_("also the ones that are closed: resolved, accepted or false positive"))
    parser.option("--limit", metavar="NUMBER", type=number(1, 100_000), default=SHOWN,
                  help=_("possible vulnerabilities displayed, the most urgent first. {number} by default",
                         number=SHOWN))
    parser.option("--refresh", action="store_true", help=_("apply the rules again first. Dates may have passed"))
    parser.option("--fail-on", metavar="LEVEL", type=one_of(Severity),
                  help=_("return the exit code 1 when an open finding reaches this severity. The possible "
                         "vulnerabilities only count with --kind vulnerability"))
    parser.option("--set", metavar="STATUS", type=one_of(Status), dest="status",
                  help=_("record your decision on the findings named: {names}", names=", ".join(Status)))
    parser.option("--note", metavar="TEXT", default="", help=_("reason of this decision"))
    parser.about(_("Lists what should be corrected, the most severe first, with the devices concerned. The "
                   "severity says how bad it would be, the confidence how sure the observation is. The possible "
                   "vulnerabilities come after, because an announced version never proves a flaw.\n\nWith an "
                   "identifier, explains the finding: evidence, impact, correction and references."),
                 "", "--severity high --fail-on high --quiet", "241df829",
                 "241df829 --set accepted --note \"Test bench\"", "--kind vulnerability --search type:server",
                 "CVE-2024-6387 --set false-positive --note \"Corrected by the distribution\"")
    return _findings


def _findings(app: App, options: Namespace) -> Answer:
    if options.note and not options.status:
        raise CommandError("A note explains a decision. Add the decision with --set.")
    if options.refresh:
        app.reassess()
    if options.id:
        chosen = [f for text in options.id for f in _designated(app, text, bool(options.status))]
        return _treated(app, chosen, options) if options.status else _explained(app, chosen)
    if options.status:
        raise CommandError("Name the findings that this decision concerns.",
                           hint=_("Their identifiers: {command}", command=f"{PROGRAM} findings"))
    query = parse(options.search)
    devices = {d.id: d for d in app.ws.inventory.devices(everything=options.all)}
    limit = Severity(options.severity or Severity.INFO).rank
    found = [f for f in app.ws.findings.select(open_only=not options.all, kinds=options.kind)
             if f.severity.rank >= limit and (not query or (f.device_id in devices
                                                            and query.device(devices[f.device_id])))]
    display(app, found, devices, options.limit)
    possible = [f for f in found if f.kind == VULNERABILITY]
    proven = [f for f in found if f.kind != VULNERABILITY]
    reached = _reached(found if VULNERABILITY in (options.kind or ()) else proven, options.fail_on)
    if found:
        app.console.tell()
        app.console.tell(", ".join(filter(None, (
            plural(len(proven), "{count} finding", "{count} findings") if proven else "",
            plural(len(possible), "{count} possible vulnerability", "{count} possible vulnerabilities")
            if possible else ""))) + ".")
        app.console.tell(_("To understand one of them: {command}", command=f"{PROGRAM} findings IDENTIFIER"))
    else:
        app.console.tell(_("No finding matches.") if options.search or options.severity or options.kind else
                         _("No open finding."))
    counts = {str(s): sum(f.severity is s for f in proven) for s in Severity}
    return Answer({"total": len(found), "counts": counts, "vulnerabilities": len(possible),
                   "reached": len(reached),
                   "findings": [finding_data(f, devices.get(f.device_id or "")) for f in found]},
                  Code.ATTENTION if reached else Code.OK)


def about(app: App, cve: str) -> tuple[list[Finding], list[Finding]]:
    """The devices that a CVE potentially affects, then the ones whose version does not tell it.

    A distribution corrects its packages without changing their version, so they are in one finding per program.
    """
    found = [f for f in app.ws.findings.select(kinds=(VULNERABILITY,)) if f.status is not Status.RESOLVED]
    return [f for f in found if f.subject == cve], [f for f in found if cve in f.params.get("cves", ())]


def _designated(app: App, text: str, deciding: bool) -> list[Finding]:
    """One finding from the start of its identifier, or a CVE on every device that it could concern."""
    if re.fullmatch(r"cve-\d{4}-\d{4,}", text.casefold()):
        cve = text.upper()
        potential, grouped = about(app, cve)
        if found := potential if deciding else [*potential, *grouped]:
            return found
        if grouped:
            raise CommandError("{cve} is grouped with the other ones of a program, whose version does not tell "
                               "whether it is corrected. Name the finding of the program: {ids}.", cve=cve,
                               ids=", ".join(f.id[:8] for f in grouped))
        raise CommandError("No device of this workspace seems concerned by {cve}.", cve=cve,
                           hint=_("What the local data says about it: {command}",
                                  command=f"{PROGRAM} vulnerabilities show {cve}"))
    try:
        return [app.ws.findings.get(text.casefold())]
    except StorageError as exc:
        hint = _("Did you mean {name}?", name=f"{PROGRAM} findings --severity {text}") if text in set(Severity) \
            else _("Their identifiers: {command}", command=f"{PROGRAM} findings")
        raise CommandError(exc.message, hint=hint) from exc


def _reached(found: Iterable[Finding], limit: str | None) -> list[Finding]:
    return [f for f in found if limit and f.status.open and f.severity.rank >= Severity(limit).rank]


def finding_data(f: Finding, device: Device | None) -> dict[str, Any]:
    return {"id": f.id, "rule": f.rule, "kind": f.kind, "severity": str(f.severity), "score": f.score,
            "level": str(f.level), "status": str(f.status), "title": message(f),
            "device": {"id": device.id, "name": device.name, "address": device.ip} if device else None,
            "service": f.service, "subject": f.subject, "values": f.params, "evidence": evidence(f), "note": f.note,
            "first_seen": f.first_seen, "last_seen": f.last_seen}


def display(app: App, found: list[Finding], devices: dict[str, Device], limit: int = SHOWN) -> None:
    """One title, then the devices concerned: the same weakness is corrected in the same way everywhere."""
    def order(item: tuple[str, Finding]) -> tuple[Any, ...]:
        title, f = item
        device = devices.get(f.device_id or "")
        protocol, _slash, port = f.service.partition("/")
        return (-f.severity.rank, title, sort_ip(device.ip) if device else (9, 0), protocol,
                int(port) if port.isdigit() else 0, f.id)
    out = app.console.out
    others = sorted(((message(f), f) for f in found if f.kind != VULNERABILITY), key=order)
    titles, previous = {}, None
    for row, (title, f) in enumerate(others):
        if (f.severity, title) != previous:
            previous = f.severity, title
            titles[row] = words.severity(f.severity), title
    out.table(
        (Column(_("Device"), least=20), Column(_("Address")), Column(_("Service"), rank=1),
         Column(_("Confidence"), rank=2), Column(_("Status"), rank=3), Column(_("Identifier"))),
        [(d.title if d else "", d.ip if d else "", f.service, words.level(f.level), _(f.status.label), f.id[:8])
         for _title, f in others for d in [devices.get(f.device_id or "")]], 2, titles)
    possible = [f for f in found if f.kind == VULNERABILITY]
    to_verify(app, possible, devices, limit, f"--limit {len(possible)}")


def _urgency(f: Finding) -> tuple:
    """Exploitation observed first, then its probability, then the theoretical score."""
    return bool(f.params.get("kev")), f.params.get("epss") or 0, f.params.get("cvss") or 0, f.severity.rank


def to_verify(app: App, found: list[Finding], devices: dict[str, Device] | None, limit: int, others: str) -> None:
    """The possible vulnerabilities, the most urgent first. `others` tells how to see the ones left out.

    Without `devices`, all of them concern the device that is being displayed.
    """
    def names(f: Finding) -> list[str]:
        return [] if devices is None else [d.title if (d := devices.get(f.device_id or "")) else ""]
    out, indent = app.console.out, 0 if devices is None else 2
    named = [] if devices is None else [Column(_("Device"), least=16)]
    known = sorted((f for f in found if f.rule == "cve"), key=_urgency, reverse=True)
    if known:
        out.heading(_("Possible vulnerabilities. A version announced on the network never proves a flaw"))
        out.table(
            (Column(_("CVE")), Column(_("Severity")), Column(_("CVSS"), right=True, rank=2),
             Column(_("Exploitation"), rank=1), Column(_("Software"), least=16), *named,
             Column(_("Service"), rank=3), Column(_("Identifier"))),
            [(f.subject, words.severity(f.severity), str(f.params.get("cvss") or ""), _exploited(f),
              str(f.params.get("product", "")), *names(f), f.service, f.id[:8]) for f in known[:limit]], indent)
        if len(known) > limit:
            out.line(_("The {shown} most urgent of {count}. To see the others: {command}", shown=limit,
                       count=len(known), command=others), indent)
    packaged = [f for f in found if f.rule != "cve"]
    if packaged:
        out.heading(_("Versions that prove nothing, because the distribution corrects its packages"))
        out.table((Column(_("Software"), least=16), Column(_("Distribution")), *named, Column(_("Service"), rank=1),
                   Column(_("CVEs"), right=True), Column(_("Identifier"))),
                  [(str(f.params.get("product", "")), str(f.params.get("distribution", "")), *names(f), f.service,
                    str(f.params.get("count", "")), f.id[:8]) for f in packaged], indent)


def _exploited(f: Finding) -> str | Cell:
    if f.params.get("kev"):
        return Cell(_("Observed"), "red")
    probability = f.params.get("epss")
    return _("{percent} % in 30 days", percent=f"{100 * probability:.1f}") if probability is not None else ""


def _explained(app: App, found: list[Finding]) -> Answer:
    known = {d.id: d for d in app.ws.inventory.devices({f.device_id for f in found if f.device_id})}
    data: list[dict[str, Any]] = []
    for item in found:
        if data:
            app.console.out.line()
        device, events = known.get(item.device_id or ""), app.ws.findings.events(item.id)
        _explain(app, item, device)
        if events:
            app.console.out.heading(_("Decisions and changes"))
            app.console.out.table(
                (Column(_("Date")), Column(_("Status")), Column(_("By")), Column(_("Note"), least=20, whole=True)),
                [(words.when(e.at), _(Status(e.after).label),
                  _("operator") if e.actor == "operator" else _("audit"), _(e.note)) for e in events])
        rule = RULES.get(item.rule)
        data.append(finding_data(item, device) | {
            "meaning": message(item, "meaning"), "impact": message(item, "impact"), "fix": message(item, "fix"),
            "references": _references(item, rule.references if rule else ()),
            "events": [{"at": e.at, "status": e.after, "by": e.actor, "note": e.note} for e in events]})
    return Answer({"findings": data})


def _explain(app: App, item: Finding, device: Device | None) -> None:
    out, rule, values = app.console.out, RULES.get(item.rule), item.params
    out.line(Cell(message(item), "bold"))
    out.line()
    severity = words.severity(item.severity)
    out.fields((
        (_("Severity"), severity), (_("Confidence"), words.level(item.level)), (_("Status"), _(item.status.label)),
        (_("Kind"), _(KIND_LABELS.get(item.kind, item.kind))),
        (_("Device"), f"{device.title}, {device.ip}" if device else ""), (_("Service"), item.service),
        (_("Exploitation observed"), _("since {date}, according to the CISA", date=values["kev"])
         if values.get("kev") else ""),
        (_("Probability"), words.probability(values.get("epss"))),
        (_("CVSS"), f"{values['cvss']} ({values.get('cvss_version') or '-'})" if values.get("cvss") else ""),
        (_("Corrected in"), str(values.get("fixed") or "")),
        (_("Seen"), _("from {first} to {last}", first=words.when(item.first_seen),
                      last=words.when(item.last_seen))),
        (_("Note"), item.note), (_("Identifier"), item.id)))
    for title, lines in ((_("What it means"), [message(item, "meaning")]), (_("Evidence"), evidence(item)),
                         (_("Impact"), [message(item, "impact")]), (_("What to do"), [message(item, "fix")]),
                         (_("References"), _references(item, rule.references if rule else ()))):
        if any(lines):
            out.heading(title)
            for text in lines:
                out.line(text)


def _references(item: Finding, links: tuple[str, ...]) -> list[str]:
    return [*links, *([str(item.params["reference"])] if item.params.get("reference") else [])]


def _treated(app: App, chosen: list[Finding], options: Namespace) -> Answer:
    status = Status(options.status)
    for item in chosen:
        app.ws.findings.set_status(item.id, status, options.note)
    known = {d.id: d for d in app.ws.inventory.devices({f.device_id for f in chosen if f.device_id})}
    for item in chosen:
        device = known.get(item.device_id or "")
        app.console.out.line(f"{message(item)}, {device.title if device else '-'}: {_(status.label).lower()}.")
    return Answer({"findings": [finding_data(app.ws.findings.get(f.id), known.get(f.device_id or ""))
                                for f in chosen]})


# Policies

EXAMPLES = {
    "access": N_("needs --services and --network"), "ports": N_("needs --port"),
    "forbidden": N_("needs --services"), "segment": N_("needs --network"),
    "version": N_("needs --product and --minimum")}


def policy_list(parser: Parser) -> Handler:
    parser.about(_("Lists the policies, and how many devices do not respect them."), "")
    return _policy_list


def _policy_list(app: App, _options: Namespace) -> Answer:
    broken: dict[str, int] = {}
    for item in app.ws.findings.select(open_only=True):
        if name := item.params.get("policy"):
            broken[name] = broken.get(name, 0) + 1
    rows, data = [], []
    for _number, name, definition, enabled in app.ws.policies():
        try:
            text, severity = _sentence(Policy.load(name, definition)), str(definition.get("severity", "medium"))
        except RuxError as exc:
            text, severity = str(exc), ""
        count = broken.get(name, 0)
        rows.append((name, text, words.severity(severity),
                     _("Enabled") if enabled else Cell(_("Disabled"), "yellow"),
                     Cell(str(count), "red" if count else "")))
        data.append({"name": name, "enabled": enabled, "definition": definition, "findings": count})
    app.console.out.table((Column(_("Policy"), least=14), Column(_("Expectation"), least=24, whole=True),
                           Column(_("Severity"), rank=1),
                           Column(_("State")), Column(_("Findings"), right=True)), rows)
    if not rows:
        app.console.tell(_("There is no policy. To add one: {command}", command=f"{PROGRAM} policy add --help"))
    return Answer({"policies": data})


def _sentence(policy: Policy) -> str:
    """The expectation in one sentence, as it is evaluated."""
    who = policy.devices or _("Every device")
    if policy.kind == "access":
        return _("{devices}: {services} only from {networks}", devices=who, services=policy.services,
                 networks=", ".join(policy.networks))
    if policy.kind == "ports":
        return _("{devices}: only the ports {ports}", devices=who, ports=", ".join(policy.ports))
    if policy.kind == "forbidden":
        return _("{devices}: no {services}", devices=who, services=policy.services)
    if policy.kind == "segment":
        return _("{devices}: only in {networks}", devices=who, networks=", ".join(policy.networks))
    return _("{devices}: {product} {minimum} or later", devices=who, product=policy.product, minimum=policy.minimum)


def policy_add(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the policy. An existing one is replaced"))
    parser.option("--kind", metavar="KIND", required=True, type=one_of(KINDS), help=_("one of the kinds below"))
    parser.option("--devices", metavar="SEARCH", default="", help=_("devices concerned, every device by default"))
    parser.option("--services", metavar="SEARCH", default="", help=_("services concerned, such as service:mysql"))
    parser.option("--network", metavar="NETWORK", action="append", default=[], help=_("authorised network"))
    parser.option("--port", metavar="PORT", action="append", default=[],
                  help=_("authorised port, such as tcp/443 or tcp/8000-8100"))
    parser.option("--product", metavar="NAME", default="", help=_("product, as it is written in the inventory"))
    parser.option("--minimum", metavar="VERSION", default="", help=_("oldest version that is accepted"))
    parser.option("--severity", metavar="LEVEL", type=one_of(Severity), default="medium",
                  help=_("severity of the findings, medium by default"))
    parser.option("--disabled", action="store_true", help=_("record it without applying it"))
    parser.about(_("Records what you expect. Each device that does not respect it becomes a finding, now and after "
                   "each scan. --network and --port can be repeated."),
                 '"Databases" --kind access --services service:mysql,redis --network 192.168.60.0/24',
                 '"Printers" --kind ports --devices type:printer --port tcp/631 --port tcp/9100',
                 '"No Telnet" --kind forbidden --services service:telnet --severity high')
    parser.notes(_("Kinds:"), ((name, f"{_(text)} ({_(EXAMPLES[name])})") for name, text in KINDS.items()))
    return _policy_add


def _policy_add(app: App, options: Namespace) -> Answer:
    policy = Policy(options.name, options.kind, options.devices.strip(), options.services.strip(), options.network,
                    options.port, options.product, options.minimum, Severity(options.severity))
    app.ws.save_policy(policy.name, policy.dump(), enabled=not options.disabled)
    app.console.out.line(_("The policy {name} is recorded.", name=policy.name) + f" {_sentence(policy)}.")
    return _policy_result(app, [policy.name])


def _policy_result(app: App, names: Iterable[str], limit: str | None = None) -> Answer:
    """Apply the policies to the current inventory, then show what does not respect them."""
    app.reassess()
    wanted = set(names)
    found = [f for f in app.ws.findings.select(open_only=True) if f.params.get("policy") in wanted]
    devices = {d.id: d for d in app.ws.inventory.devices()}
    display(app, found, devices)
    if not found:
        app.console.tell(_("Every device respects it.") if len(wanted) == 1 else
                         _("Every device respects these policies."))
    reached = _reached(found, limit)
    return Answer({"policies": sorted(wanted), "total": len(found), "reached": len(reached),
                   "findings": [finding_data(f, devices.get(f.device_id or "")) for f in found]},
                  Code.ATTENTION if reached else Code.OK)


def _known(app: App, name: str) -> tuple[str, dict[str, Any]]:
    for _number, known, definition, _enabled in app.ws.policies():
        if known.casefold() == name.casefold():
            return known, definition
    raise CommandError("There is no policy called {name}.", name=name,
                       hint=_("The policies: {command}", command=f"{PROGRAM} policy"))


def _switch(app: App, name: str, *, enabled: bool) -> Answer:
    known, definition = _known(app, name)
    app.ws.save_policy(known, definition, enabled=enabled)
    app.console.out.line(_("{name} is enabled.", name=known) if enabled else _("{name} is disabled.", name=known))
    if enabled:
        return _policy_result(app, [known])
    return Answer({"policies": [known], **app.reassess()})


def policy_enable(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the policy"))
    parser.about(_("Applies a policy again, now and after each scan."), '"No Telnet"')
    return lambda app, options: _switch(app, options.name, enabled=True)


def policy_disable(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the policy"))
    parser.about(_("Keeps a policy without applying it. Its findings are closed."), '"No Telnet"')
    return lambda app, options: _switch(app, options.name, enabled=False)


def policy_remove(parser: Parser) -> Handler:
    parser.argument("name", help=_("name of the policy"))
    parser.about(_("Deletes a policy. Its findings are closed."), '"No Telnet"')

    def run(app: App, options: Namespace) -> Answer:
        known, _definition = _known(app, options.name)
        app.ws.delete_policy(known)
        app.console.out.line(_("{name} is deleted.", name=known))
        return Answer({"policies": [known], **app.reassess()})
    return run


def policy_check(parser: Parser) -> Handler:
    parser.argument("name", nargs="*", help=_("only these policies. Every enabled one by default"))
    parser.option("--fail-on", metavar="LEVEL", type=one_of(Severity),
                  help=_("return the exit code 1 when a finding reaches this severity"))
    parser.about(_("Compares the current inventory with the policies, without any scan."), "",
                 '"No Telnet" --fail-on medium')

    def run(app: App, options: Namespace) -> Answer:
        names = [_known(app, n)[0] for n in options.name] or [n for _id, n, _d, enabled in app.ws.policies()
                                                              if enabled]
        if not names:
            raise CommandError("There is no enabled policy.",
                               hint=_("To add one: {command}", command=f"{PROGRAM} policy add --help"))
        return _policy_result(app, names, options.fail_on)
    return run
