"""The local copy of the public vulnerability data. Nothing about the inventory leaves this computer."""
from __future__ import annotations

from argparse import Namespace
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from ruxnetmap.cli import words
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.audit import about, finding_data
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser, number
from ruxnetmap.core.i18n import Message, _, plural
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import iso
from ruxnetmap.core.words import volume
from ruxnetmap.vuln.assess import State
from ruxnetmap.vuln.database import STALE_DAYS, VulnDB
from ruxnetmap.vuln.feeds import FIRST_YEAR, Source, import_file, sources
from ruxnetmap.vuln.feeds import update as download

COVERED = timedelta(days=7)      # the NVD publishes the changes of the last eight days in one small file


def _existing(app: App) -> VulnDB:
    found = VulnDB.existing()
    if found is None or not found.feeds():
        raise CommandError("The vulnerability data was not downloaded yet.",
                           hint=_("To download it: {command}", command=f"{PROGRAM} vulnerabilities update"))
    return found


def status(parser: Parser) -> Handler:
    parser.about(_("Shows where the local vulnerability data comes from, its date and its size."), "")
    return _status


def _status(app: App, _options: Namespace) -> Answer:
    vulns = VulnDB.existing()
    feeds = vulns.feeds() if vulns else []
    if not feeds or vulns is None:
        app.console.out.line(_("The vulnerability data was not downloaded yet. The versions found are not compared "
                               "with the known vulnerabilities."))
        app.console.tell(_("To download it: {command}", command=f"{PROGRAM} vulnerabilities update"))
        return Answer({"published": None, "age_days": None, "feeds": []})
    names = {s.name: _(s.title) for s in sources()}
    yearly = [f for f in feeds if f.name.startswith("nvd-") and f.name[4:].isdigit()]
    rows = [(names.get(f.name, f.name), words.when(f.published)[:10], words.when(f.imported),
             words.figure(f.records)) for f in feeds if f not in yearly]
    if yearly:
        rows.insert(0, (_("NVD, {first} to {last}", first=yearly[0].name[4:], last=yearly[-1].name[4:]),
                        words.when(max(f.published for f in yearly))[:10],
                        words.when(max(f.imported for f in yearly)), words.figure(sum(f.records for f in yearly))))
    app.console.out.table((Column(_("Data"), least=24), Column(_("Published")), Column(_("Imported"), rank=1),
                           Column(_("Records"), right=True)), rows)
    age = vulns.age_days()
    app.console.out.line()
    app.console.out.line(_("{size} on this computer.", size=volume(vulns.path.stat().st_size)))
    if age is not None and age > STALE_DAYS:
        app.console.notice(_("This data is {count} days old. To refresh it: {command}", count=age,
                             command=f"{PROGRAM} vulnerabilities update"))
    return Answer({"published": vulns.date or None, "age_days": age, "path": str(vulns.path), "feeds": [
        {"name": f.name, "kind": f.kind, "published": f.published, "imported": f.imported, "source": f.source,
         "records": f.records} for f in feeds]})


def update(parser: Parser) -> Handler:
    parser.option("--since", metavar="YEAR", type=number(FIRST_YEAR, 2100), default=FIRST_YEAR,
                  help=_("first year of the NVD, {year} by default. A later one is smaller and misses old software",
                         year=FIRST_YEAR))
    parser.option("--with", metavar="NAME", action="append", default=[], dest="extra",
                  help=_("also download debian (95 MB) or ubuntu (1 GB), which say whether a package is corrected"))
    parser.option("--all-years", action="store_true", help=_("read every year again, not only the last changes"))
    parser.option("--mirror", action="store_true",
                  help=_("use the copies on GitHub when the publishers are blocked"))
    parser.about(_("Downloads the public data of the NVD, of the CISA and of FIRST, then compares the inventory "
                   "with it. Only whole public files are requested: no product, version or address of your "
                   "networks is sent.\n\nThe first time, each year of the NVD weighs from 2 to 25 MB and the "
                   "import takes several minutes. The next ones only read what changed."),
                 "", "--with debian", "--mirror --since 2015")
    return _update


def due(vulns: VulnDB, chosen: Iterable[Source], *, every: bool = False,
        now: datetime | None = None) -> list[Source]:
    """The sources worth a request. A year already imported is kept up to date by the file of the changes."""
    limit = iso((now or datetime.now(UTC)) - COVERED)
    imported = {f.name: f.imported for f in vulns.feeds()}
    changes = imported.get("nvd-modified", "")

    def fresh(source: Source) -> bool:
        return source.name[4:].isdigit() and source.name in imported \
            and max(imported[source.name], changes) >= limit
    return [s for s in chosen if every or not fresh(s)]


def _update(app: App, options: Namespace) -> Answer:
    known = {s.name: s for s in sources(options.since)}
    optional = {n for n, s in known.items() if s.optional}
    if unknown := [n for n in options.extra if n not in optional]:
        raise CommandError('"{value}" is not accepted here. Use one of: {options}.', value=unknown[0],
                           options=", ".join(sorted(optional)))
    vulns, cancel = VulnDB(), Cancel()
    # What was downloaded once stays up to date without asking for it again.
    already = {f.name for f in vulns.feeds()}
    wanted = [s for s in known.values() if not s.optional or s.name in options.extra or s.name in already]
    chosen = due(vulns, wanted, every=options.all_years)
    hosts = sorted({str(urlsplit(s.mirror if options.mirror and s.mirror else s.url).hostname) for s in chosen})
    app.console.tell(plural(len(chosen), "{count} file to verify or download.",
                            "{count} files to verify or download."))
    app.console.tell(_("From {hosts}.", hosts=", ".join(hosts)))
    results = app.stoppable(lambda: download(vulns, chosen, mirror=options.mirror, cancel=cancel,
                                             progress=lambda text, part: _progress(app, text, part)), cancel)
    for source, _count, problem in results:
        if problem:
            app.console.notice(f"{_(source.title)}: {problem}")
    failed = [s for s, count, _problem in results if count is None]
    records = sum(count or 0 for _source, count, _problem in results)
    app.console.out.line(plural(records, "{count} record was updated.", "{count} records were updated.")
                         if records else _("Nothing new was published."))
    if failed:
        app.console.tell(_("If a publisher is blocked on this network, add --mirror."))
    data = _evaluated(app)
    return Answer(data | {"files": [{"name": s.name, "records": count, "error": problem or None}
                                    for s, count, problem in results]},
                  Code.OK if not failed else Code.PARTIAL if len(failed) < len(results) else Code.UNAVAILABLE)


def _progress(app: App, text: Message, part: float) -> None:
    app.console.progress(str(text), fraction=part or None)


def _evaluated(app: App) -> dict[str, Any]:
    """Compare the current workspace with the new data."""
    if app.ws_if_any is None:
        return {"findings": None, "vulnerabilities": None}
    app.console.waiting(_("Comparing the inventory with the new data"))
    counts = app.reassess()
    app.console.out.line(_("In the workspace {name}: {text}", name=app.ws.name, text=plural(
        counts["vulnerabilities"]["open"], "{count} possible vulnerability.", "{count} possible vulnerabilities.")))
    return counts


def load(parser: Parser) -> Handler:
    parser.argument("file", nargs="+", help=_("file of the NVD (JSON 2.0), of the CISA (KEV), of FIRST (EPSS) or "
                                              "of OSV, compressed or not"))
    parser.about(_("Imports public files that were downloaded on another computer. Their type is recognised by "
                   "their content."), "nvdcve-2.0-2026.json.gz known_exploited_vulnerabilities.json")
    return _load


def _load(app: App, options: Namespace) -> Answer:
    paths = [Path(name).expanduser() for name in options.file]
    for path in paths:
        path.stat()      # A missing file is reported before the first import, which can be long.
    vulns, cancel = VulnDB(), Cancel()
    counts = {}
    for path in paths:
        counts[str(path)] = app.stoppable(lambda p=path: import_file(  # type: ignore[misc]
            vulns, p, cancel=cancel, progress=lambda text, part: _progress(app, text, part)), cancel)
        app.console.out.line(plural(counts[str(path)], "{count} record", "{count} records") + f", {path.name}")
    return Answer({"files": [{"name": name, "records": count} for name, count in counts.items()]} | _evaluated(app))


def show(parser: Parser) -> Handler:
    parser.argument("cve", help=_("identifier such as CVE-2024-6387"))
    parser.about(_("Describes one vulnerability from the local data, and lists the devices of the workspace on "
                   "which it should be verified."), "CVE-2024-6387")
    return _show


def _show(app: App, options: Namespace) -> Answer:
    vulns, out = _existing(app), app.console.out
    found = vulns.cve(options.cve)
    if found is None:
        raise CommandError("{cve} is not in the local data.", cve=options.cve.upper(),
                           hint=_("Its date and its content: {command}", command=f"{PROGRAM} vulnerabilities"))
    out.line(Cell(found.id, "bold"))
    out.line(found.summary)
    out.line()
    kev = found.kev or {}
    out.fields((
        (_("Severity"), words.severity(found.severity)),
        (_("CVSS"), f"{found.score} ({found.cvss}), {found.vector}" if found.score else ""),
        (_("Probability"), words.probability(found.epss)),
        (_("Exploitation observed"), Cell(_("since {date}, according to the CISA", date=kev["added"]), "red")
         if kev else ""),
        (_("Action required"), kev.get("action", "")),
        (_("Published"), found.published[:10]), (_("Modified"), found.modified[:10])))
    out.heading(_("References"))
    for url in [found.url, *(u for u, _tag in found.references if u != found.url)][:8]:
        out.line(url)
    potential, grouped = about(app, found.id) if app.ws_if_any is not None else ([], [])
    concerned = [*potential, *grouped]
    devices = {d.id: d for d in app.ws.inventory.devices({f.device_id for f in concerned if f.device_id})} \
        if concerned else {}
    if app.ws_if_any is not None:
        out.heading(_("Devices to verify in the workspace {name}", name=app.ws.name))
        out.table((Column(_("Device"), least=16), Column(_("Address")), Column(_("Service"), rank=1),
                   Column(_("Software"), least=16), Column(_("Answer")), Column(_("Confidence"), rank=3),
                   Column(_("Status"), rank=2)),
                  [(d.title, d.ip, f.service, str(f.params.get("product", "")),
                    _((State.POTENTIAL if f in potential else State.INSUFFICIENT).label), words.level(f.level),
                    _(f.status.label)) for f in concerned if (d := devices.get(f.device_id or ""))])
        if not concerned:
            out.line(_("None, according to the versions observed."))
    return Answer({"cve": {
        "id": found.id, "summary": found.summary, "severity": str(found.severity), "cvss": found.score,
        "cvss_version": found.cvss, "vector": found.vector, "epss": found.epss, "percentile": found.percentile,
        "exploited": found.kev, "published": found.published, "modified": found.modified, "url": found.url,
        "references": [{"url": u, "tag": t} for u, t in found.references]},
        "findings": [finding_data(f, devices.get(f.device_id or "")) for f in concerned]})
