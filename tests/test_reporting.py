"""Reports: what they say, what they refuse, and what an anonymous copy never contains."""
from __future__ import annotations

import csv
import hashlib
import io
import json
import os
import random
import re
import subprocess
import sys
import textwrap
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
import zlib
from collections import defaultdict
from dataclasses import fields, is_dataclass, replace
from datetime import UTC, datetime, timedelta
from enum import Enum
from html import unescape
from html.parser import HTMLParser
from ipaddress import ip_address, ip_network
from pathlib import Path
from types import SimpleNamespace

import pytest

from fakes import ETH, FakeNet
from ruxnetmap import config, reporting
from ruxnetmap.audit.engine import evaluate
from ruxnetmap.core import i18n
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Address, Device, Presence, Service, Value
from ruxnetmap.core.model import Level, LinkFact, PortState, Severity
from ruxnetmap.core.process import ToolResult
from ruxnetmap.core.tasks import Cancel, StopScan
from ruxnetmap.core.text import iso
from ruxnetmap.diagnostics import network, throughput
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Diagnosis, Step
from ruxnetmap.history import document
from ruxnetmap.interop import load
from ruxnetmap.reporting import Options, audit, chart, data, drawing, html, markdown, privacy, ranking, support
from ruxnetmap.reporting.collect import Records, collect
from ruxnetmap.reporting.model import (
    Claim,
    Column,
    Document,
    Facts,
    Figure,
    Heading,
    Matrix,
    Nature,
    Row,
    Section,
    Table,
    Text,
    plain,
)
from ruxnetmap.reporting.renumber import Plan
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.findings import Status
from ruxnetmap.storage.runs import Run
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.vuln import feeds
from ruxnetmap.vuln.database import VulnDB
from scenario import START, Timeline

ROUTER, NAS, PRINTER = "48:8F:5A:AB:CD:01", "00:11:32:AB:CD:10", "00:80:77:AB:CD:20"
AUDIT, MAPS = ("html", "pdf", "md", "json", "csv"), ("svg", "graphml")
say = Message.of


# A site where every text that somebody chose or that a device announced contains "zz"

@pytest.fixture
def t(tmp_path):
    ws = Workspaces(tmp_path / "home").create("zzcompany head office", "zzdescription", [
        ScopeEntry.parse("192.168.42.0/24", label="zzoffices", vlan=10),
        ScopeEntry.parse("10.9.0.0/24", label="zzservers"),
        ScopeEntry.parse("10.9.0.128/25", label="zzforbidden", excluded=True)])
    yield Timeline(ws)
    ws.close()


def certificate(name, days=300, **more):
    return {"source": "tls", "versions": ["TLSv1.2"], "trust": "self-signed certificate", "certificate": {
        "subject": f"CN={name}, O=zzorganisation", "issuer": "CN=zzauthority", "common_name": name,
        "names": [name, "zzintranet"], "serial": "zz01", "sha256": "ab" * 32, "key": "RSA", "bits": 2048,
        "not_before": "2026-01-01T07:13:42.000Z", "not_after": iso(START + timedelta(days=days)),
        "self_signed": True, **more}}


@pytest.fixture
def site(t, private_home):
    """Two networks, a history, public data, findings of each nature and decisions of the operator."""
    ws = t.ws
    vulnerable(private_home)
    ws.save_policy("zzaccounting rule", {"kind": "forbidden", "services": "port:6379"})
    printer = t.host("192.168.42.20", PRINTER, "zzprinter.zzcompany.example", tested="1-1000", http__server=[
        "ZZCompany-Portal/2.1 (zzcompany.example)", "Embedded/1.0 zzgate-ups"], services=[
        t.tcp(80, "http", details={"http_status": 401, "http_auth": ["basic"], "http_realm": "zzrealm",
                                   "http_title": "zztitle of 192.168.42.20"}), t.tcp(9100, "jetdirect", score=25)])
    gone = t.host("192.168.42.30", None, "zzforgotten.zzcompany.example")
    old = t.host("192.168.42.40", None, "zzold.zzcompany.example")
    t.run(printer, gone, old, vantage="192.168.42.5/24")
    router = t.host("192.168.42.1", ROUTER, "zzgate.zzcompany.example", tested="1-1000", role="gateway",
                    interface__address=["192.168.42.1/24", "10.9.0.1/24"], os="MikroTik RouterOS 6.49")
    nas = t.host(
        "192.168.42.10", NAS, "zznas.zzcompany.example", tested="1-1000", workgroup="ZZGROUP", serial="ZZ123",
        firmware="10.12.91.2", os="Synology DSM 192.168.42.10", domain="zzcompany.example", contact="zzcontact",
        zzinvented__attribute="zzunknown", asset="zzasset", alias__hostname="zznas (DS920+)", services=[
            t.tcp(22, "ssh", "OpenSSH", "9.2p1", details={"banner": "SSH-2.0-OpenSSH_9.2p1 zzbanner"}),
            t.tcp(21, "ftp", extra="zzextra"), t.tcp(443, "https", tls=certificate("zznas.zzcompany.example", 12))])
    server = t.host("10.9.0.7", None, "zzdatabase.zzcompany.example", tested="1-1000", services=[
        t.tcp(23, "telnet"), t.tcp(6379, "redis", "Redis key-value store", "7.0.4")])
    last = t.run(router, nas, printer, server, vantage="192.168.42.5/24").run_id
    ws.runs.save_links(last, [LinkFact(
        "physical", "ip:192.168.42.1", "name:zzneighbour", "lldp", "neighbour table", 95, t.now,
        "GigabitEthernet1/0/24", "zzuplink room", {"name": "zzneighbour", "platform": "Cisco C9300"})])
    ws.runs.finish(last, "completed", finished_at=t.now, tools={config.APP: "2.0", "Nmap": "7.94SVN"}, coverage={
        "probed": t.network.dump(), "commands": [
            r"C:\Users\zzoperator\OneDrive - ZZCompany SA\nmap\nmap.exe --datadir C:\Users\zzoperator\OneDrive - "
            r"ZZCompany SA\nmap -Pn -p 1-1000 -oX C:\Users\zzJane Doe\zzscan.xml 192.168.42.10 zznas"]},
        notices=[say("{name} did not answer.", name="zzslow.zzcompany.example"),
                 say("{method}: {error}", method="arp", error="unknown host 'zzmissing' at 192.168.42.77"),
                 say("zzgate stopped: cannot open C:\\Users\\zzJane Doe\\OneDrive - ZZCompany SA\\plan.xml"),
                 say("The file 'zzold plan' of zzcompany and the card 001132ABCD10 are ignored.")])
    ids = {d.title.partition(".")[0]: d.id for d in ws.inventory.devices(everything=True)}
    inventory = ws.inventory
    for attribute, value in {
            "alias": "zzmain storage", "owner": "zzJane Doe", "location": "zzbasement",
            "notes": "zznotes, see http://zzwiki.example/page", "criticality": "high"}.items():
        inventory.set_manual(ids["zznas"], attribute, value)
    inventory.set_tags(ids["zznas"], ["zztag"])
    inventory.set_presence(ids["zzforgotten"], Presence.REMOVED, "zzremoved in June")
    inventory.set_presence(ids["zzold"], Presence.DECOMMISSIONED)
    inventory.set_presence(ids["zzold"], Presence.UNVERIFIED, "zzback again")
    inventory.add_link(ids["zznas"], ids["zzprinter"], a_port="LAN 1", b_port="zzwall socket", note="zzcable")
    evaluate(ws)
    ws.findings.set_status(next(f.id for f in ws.findings.select() if f.rule == "http-login"), Status.ACCEPTED,
                           "zzaccepted by the owner")
    evaluate(ws)
    t.ids = ids
    return t


def vulnerable(home):
    """Public data about one version, where the reports look for them."""
    def cve(number, before, score, version="3.1"):
        return {"cve": {
            "id": number, "published": "2026-04-01T10:00:00.000", "lastModified": "2026-05-01T10:00:00.000",
            "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": f"Description of {number}."}],
            "metrics": {f"cvssMetricV{version.replace('.', '')}": [{"type": "Primary", "cvssData": {
                "version": version, "baseScore": score, "vectorString": "x"}}]}, "references": [],
            "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [{
                "vulnerable": True, "criteria": "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*",
                "versionEndExcluding": before}]}]}]}}
    home.mkdir(parents=True, exist_ok=True)
    data = VulnDB()
    path = home / "nvdcve-2.0-2026.json"
    known = [cve("CVE-2026-0101", "9.8", 5.4), cve("CVE-2026-0102", "9.6", 9.8),
             cve("CVE-2026-0103", "9.9", 7.1, "4.0")]
    path.write_text(json.dumps({"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-05-20T03:00:00.000",
                                "vulnerabilities": known}))
    feeds.import_file(data, path)
    path = home / "kev.json"
    path.write_text(json.dumps({
        "catalogVersion": "2026.05.20", "dateReleased": "2026-05-20T17:00:00.000Z", "vulnerabilities": [{
            "cveID": "CVE-2026-0101", "vulnerabilityName": "x", "dateAdded": "2026-05-10", "dueDate": "2026-05-22",
            "requiredAction": "x", "knownRansomwareCampaignUse": "Known"}]}))
    feeds.import_file(data, path)
    data.close()


def diagnose(ws):
    """The saved result of a diagnostic, with every kind of sentence."""
    found = Diagnosis("application", say("An application does not answer"), "zzshop:443", [
        Step("interface", say("Network interface of this computer"), OK,
             say("The interface {interface} is active and has an address.", interface="eth0"),
             [say("{interface}: {addresses}.", interface="eth0", addresses="192.168.42.5/24"),
              say("Hardware address {mac}, MTU {mtu}.", mac=NAS, mtu=1500),
              say("Gateway: {gateways}. DNS: {dns}.", gateways="192.168.42.1", dns="192.168.42.1, 203.0.113.53")]),
        Step("resolution", say("Resolution of {name}", name="zzshop"), NOTICE, say(
            "{name} is unknown to the DNS servers.", name="zzshop"), [say(
                "{server}: {error}", server="192.168.42.1", error="no address for zzshop in zzcompany.example")]),
        Step("port", say("TCP port {port} of {ip}", port=443, ip="192.168.42.77"), FAILED,
             say("The port {port} refuses connections.", port=443),
             [say("Banner: {text}", text="zzbanner of a shop")], say("The service is stopped."),
             say("Look at the journal of the service."), say("Start the service."))],
        say("{step}: {result}", step=say("TCP port {port} of {ip}", port=443, ip="192.168.42.77"),
            result=say("The port {port} refuses connections.", port=443)), FAILED)
    return ws.save_diagnostic("assistant", found.title.english, found.target, found.dump())


def write(ws, fmt="html", kind="audit", **options):
    path = ws.directory.parent.parent / f"{kind}.{fmt}"
    return reporting.write(ws, path, kind=kind, fmt=fmt, options=Options(**options))


def content(ws, **options):
    """The neutral document, before any format."""
    chosen = Options(**options)
    found = collect(ws, "audit", chosen, Cancel())
    if chosen.anonymous:
        found, chosen = privacy.anonymise(found, chosen)
    return audit.build(found, chosen, Cancel())


def part(report, name):
    return next(s for s in report.sections if s.id == name)


def table(report, name, table_id):
    return next(b for b in part(report, name).blocks if isinstance(b, Table) and b.id == table_id)


def column(found, name):
    index = next(i for i, c in enumerate(found.columns) if c.id == name)
    return [plain(r.cells[index]) for r in found.rows]


# Reading the files

def pdf_objects(data):
    return {int(m[1]): m[2] for m in re.finditer(rb"(?:^|\n)(\d+) 0 obj\s*(.*?)\s*endobj", data, re.S)}


def pdf_stream(item):
    found = re.search(rb"stream\r?\n(.*)\nendstream", item, re.S)
    if found is None:
        return b""
    return zlib.decompress(found[1]) if b"/FlateDecode" in item[:found.start()] else found[1]


def pdf_texts(data):
    """The words drawn on each page, decoded with the fonts of the file as a search or a copy does."""
    objects, maps, pages = pdf_objects(data), {}, []
    for number, item in objects.items():
        if found := re.search(rb"/ToUnicode (\d+)", item):
            codes = re.search(rb"<0001> <\w+> \[(.*?)\]", pdf_stream(objects[int(found[1])]), re.S)
            maps[number] = {i: bytes.fromhex(c.decode()).decode("utf-16-be")
                            for i, c in enumerate(re.findall(rb"<(\w+)>", codes[1]), 1)}
    for item in objects.values():
        if re.match(rb"<<\s*/Type /Page\b", item):
            drawn = pdf_stream(objects[int(re.search(rb"/Contents (\d+)", item)[1])])
            pages.append([
                "".join(maps[int(run[1])].get(int(code, 16), "?") for code in re.findall(rb"<(\w+)> Tj", run[2]))
                for run in re.finditer(rb"BT\n/F(\d+) (.*?)ET", drawn, re.S)])
    return pages


def text_of(path):
    """Everything that a file contains and that somebody can read, whatever its format."""
    data = path.read_bytes()
    if path.suffix == ".pdf":
        # The outlines of the characters are left out: they contain any sequence of letters.
        plain_objects = b"\n".join(pdf_stream(i) or i for i in pdf_objects(data).values() if b"/Length1" not in i)
        titles = [bytes.fromhex(t.decode()).decode("utf-16-be") for t in re.findall(rb"/Title <(\w+)>", data)]
        drawn = [line for page in pdf_texts(data) for line in page]
        return "\n".join([*drawn, *titles, plain_objects.decode("utf-16-be", "replace"),
                          plain_objects.decode("latin-1").replace("\0", "")])
    if path.suffix == ".csv":        # A zip archive: the tests name the file after the format.
        with zipfile.ZipFile(path) as archive:
            names = archive.namelist()
            return "\n".join([*names, *(archive.read(n).decode("utf-8-sig") for n in names)])
    text = data.decode()
    return unescape(re.sub(r"url\(data:font/woff;base64,[^)]*\)", "", text)) if path.suffix == ".html" else text


def tables_of(path):
    with zipfile.ZipFile(path) as archive:
        return {name: list(csv.reader(io.StringIO(archive.read(name).decode("utf-8-sig")), delimiter=";"))
                for name in archive.namelist()}


# Requests

@pytest.mark.parametrize(("kind", "fmt"), [("audit", f) for f in (*AUDIT, *MAPS)] + [("support", f) for f in AUDIT])
def test_a_report_is_written_and_recorded_with_its_fingerprint(site, kind, fmt):
    diagnose(site.ws)
    path = write(site.ws, fmt, kind)
    assert path.stat().st_size > 400
    line = site.ws.reports()[0]
    assert (line["kind"], line["format"], line["path"]) == (kind, fmt, str(path.absolute()))
    assert line["sha256"] == hashlib.sha256(path.read_bytes()).hexdigest()
    assert not list(path.parent.glob(".rux-*"))


def test_the_front_ends_find_every_format_and_kind():
    assert list(reporting.FORMATS) == ["html", "pdf", "md", "json", "csv", "svg", "graphml"]
    assert list(reporting.KINDS) == ["audit", "support"]
    assert all(k == f.id and f.extension.startswith(".") and f.note for k, f in reporting.FORMATS.items())
    assert len(reporting.SECTIONS["audit"]) == 16


@pytest.mark.parametrize(("kind", "fmt", "options", "words"), [
    ("invoice", "html", {}, "is not a kind of report"),
    ("audit", "docx", {}, "is not a report format"),
    ("support", "svg", {}, "has no map"),
    ("audit", "html", {"diagnostic_id": 1}, "Only a diagnostic report"),
    ("audit", "graphml", {"sections": ["scope"]}, "no parts to choose"),
    ("audit", "html", {"sections": ["scope", "weather"]}, "no part called weather"),
    ("audit", "html", {"sections": []}, "at least one part"),
    ("support", "html", {}, "No diagnostic is saved"),
])
def test_an_impossible_request_is_refused(t, tmp_path, kind, fmt, options, words):
    with pytest.raises(RuxError, match=words):
        reporting.write(t.ws, tmp_path / "x", kind=kind, fmt=fmt, options=Options(**options))
    assert not (tmp_path / "x").exists() and not t.ws.reports()


def test_a_stop_or_a_failure_keeps_the_previous_file(site, tmp_path):
    path = tmp_path / "report.html"
    path.write_text("previous")
    cancel = Cancel()
    cancel.set()
    with pytest.raises(StopScan):
        reporting.write(site.ws, path, cancel=cancel)
    assert path.read_text() == "previous" and not site.ws.reports()
    with pytest.raises(RuxError, match="could not be written"):
        reporting.write(site.ws, tmp_path / "missing" / "report.html")


class Late(Cancel):
    """A stop asked by the operator after some time."""

    def __init__(self, checks):
        super().__init__()
        self.left = checks

    def check(self):
        self.left -= 1
        if self.left < 0:
            self.set()
        super().check()


@pytest.mark.parametrize("fmt", [*AUDIT, *MAPS])
def test_a_stop_at_any_moment_leaves_nothing_behind(site, tmp_path, fmt):
    path, stopped, checks = tmp_path / f"report.{fmt}", 0, 0
    while True:
        path.write_text("previous")
        try:
            reporting.write(site.ws, path, fmt=fmt, options=Options(anonymous=checks % 2 == 1), cancel=Late(checks))
        except StopScan:
            assert path.read_text() == "previous" and not site.ws.reports()
            stopped, checks = stopped + 1, checks * 2 + 1
        else:
            break
    assert stopped > 2 and path.stat().st_size > 400 and len(site.ws.reports()) == 1
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == [path.name]


@pytest.mark.parametrize("anonymous", [False, True])
def test_a_scan_that_ends_meanwhile_does_not_mix_two_states(site, monkeypatch, anonymous):
    """The program writes a report in one thread and can finish a scan in another one."""
    from ruxnetmap.topology import graph
    build, before = graph.build, len(site.ws.inventory.devices())

    def late(ws):
        other = threading.Thread(target=lambda: site.run(site.host("192.168.42.99", None, "zznew.example")))
        other.start()
        other.join()
        return build(ws)
    monkeypatch.setattr(graph, "build", late)
    data = json.loads(write(site.ws, "json", anonymous=anonymous).read_bytes())
    figures = [b["description"] for s in data["sections"] for b in s["blocks"] if b["type"] == "figure"]
    assert len(data["inventory"]["devices"]) == before and f"Map of {before} devices" in figures[0]
    assert len(site.ws.inventory.devices()) == before + 1 and len(site.ws.reports()) == 1


def test_a_full_disk_keeps_the_previous_file(site, tmp_path, monkeypatch):
    path = tmp_path / "report.html"
    path.write_text("previous")

    def full(_descriptor):
        raise OSError(28, "No space left on device")
    monkeypatch.setattr(os, "fsync", full)
    with pytest.raises(RuxError, match="No space left on device"):
        reporting.write(site.ws, path)
    assert path.read_text() == "previous" and not site.ws.reports()
    assert [p.name for p in tmp_path.iterdir() if p.is_file()] == [path.name]


@pytest.mark.parametrize("fmt", ["html", "pdf"])
def test_missing_font_files_do_not_prevent_a_report(site, tmp_path, monkeypatch, fmt):
    """The page then uses the fonts of its reader, and the sheets the ones of the system."""
    html._fonts.cache_clear()
    monkeypatch.setattr(config, "DATA", tmp_path / "damaged")
    monkeypatch.setattr("ruxnetmap.reporting.html.config.DATA", tmp_path / "damaged")
    try:
        text = text_of(write(site.ws, fmt, sections=["general", "scope"]))
    finally:
        html._fonts.cache_clear()
    assert "Nothing was exploited." in text and "@font-face" not in text


# Content

def test_the_sixteen_parts_and_the_promise(site):
    report = content(site.ws, comment="Before the move.", author="A. Keller")
    assert [s.title for s in report.sections] == [
        "General information", "Scope", "Methodology", "Tools", "Dates", "Inventory", "Topology",
        "Exposed services", "Findings", "Potential vulnerabilities", "Configuration errors", "Evidence",
        "Recommendations", "Priorities", "Limitations", "Annexes"]
    said = " ".join(plain(b.content) for b in part(report, "general").blocks if hasattr(b, "content"))
    assert "5 devices on 2 networks, with 7 open ports." in said
    assert "Nothing was exploited." in said and "no account or password was tried" in said
    assert "zzdescription" in said
    assert "Before the move." in said and report.author == "A. Keller"
    assert column(table(report, "scope", "networks"), "state") == ["Authorised", "Authorised", "Excluded"]
    assert column(table(report, "tools", "programs"), "version")[:2] == ["7.94SVN", "2.0"]


def test_an_empty_workspace_gives_an_honest_report_in_every_format(t):
    text = {fmt: text_of(write(t.ws, fmt)) for fmt in (*AUDIT, *MAPS)}
    for words in ("No device is known in this workspace yet.", "No scan was carried out yet.",
                  "No open port was observed.", "An empty list proves nothing"):
        assert words in text["html"] and words in text["md"] and words in text["json"]
    assert "Annex A. Words used in this report" in text["html"]
    assert "No network is declared" not in text["html"]
    empty = Workspaces(t.ws.directory.parent.parent / "other").create("Nothing")
    assert "No network is declared in this workspace." in text_of(write(empty))
    empty.close()


def test_only_the_chosen_parts_are_written_and_no_link_leads_nowhere(site):
    report = content(site.ws, sections=["inventory", "general", "findings"])
    assert [(s.number, s.id) for s in report.sections] == [(1, "general"), (2, "inventory"), (3, "findings")]
    left = plain(part(report, "general").blocks[-1].content)
    assert left.startswith("Parts left out by the author: Scope, Methodology") and "Inventory" not in left
    for fmt in ("html", "pdf"):
        path = write(site.ws, fmt, sections=("inventory", "general", "findings"))
        if fmt == "html":
            page = path.read_text("utf-8")
            assert set(re.findall(r'href="#([^"]+)"', page)) <= set(re.findall(r'\bid="([^"]+)"', page))


def test_a_fact_a_hypothesis_and_an_advice_never_look_the_same(site):
    report = content(site.ws)
    natures = {name: {b.nature for b in part(report, name).blocks if isinstance(b, Claim)}
               for name in ("configuration", "vulnerabilities")}
    assert natures["configuration"] == {Nature.OBSERVED, Nature.HYPOTHESIS}
    assert natures["vulnerabilities"] == {Nature.HYPOTHESIS}
    page, notes = write(site.ws).read_text("utf-8"), write(site.ws, "md").read_text("utf-8")
    assert 'class="claim observed"' in page and 'class="claim hypothesis"' in page
    assert "**Consequence**\n\n- *Anyone able to read the traffic" in notes
    assert "\\[ \\]" in notes and 'aria-label="Not done"' in page       # A recommendation is something to tick.


def test_vulnerabilities_show_their_measures_and_never_claim_a_proof(site):
    report = content(site.ws)
    found = table(report, "vulnerabilities", "cves")
    # The exploited one comes first, whatever its score.
    assert column(found, "cve") == ["CVE-2026-0101", "CVE-2026-0102", "CVE-2026-0103"]
    assert column(found, "cvss") == ["5.4", "9.8", "7.1"] and column(found, "version") == ["3.1", "3.1", "4.0"]
    assert column(found, "kev") == ["2026-05-10 (ransomware)", "", ""]
    assert column(found, "fixed") == ["9.8", "9.6", "9.9"] and set(column(found, "epss")) == {""}
    assert "The probability of exploitation (EPSS) was not imported." in found.note
    said = "\n".join(plain(line) for b in part(report, "vulnerabilities").blocks
                     for line in (b.lines if isinstance(b, Claim) else [getattr(b, "content", "")]))
    assert "A version match is not a proof." in said and "Public data of 2026-05-20" in said
    program, = table(report, "vulnerabilities", "programs").rows
    assert [plain(c) for c in program.cells] == [
        "OpenSSH 9.2p1", "zzmain storage (tcp/22)", "Potentially affected", "3", "", "1", "Critical"]


def said(report):
    """Every sentence of a report, without its tables."""
    return "\n".join(plain(line) for s in report.sections for b in s.blocks if isinstance(b, (Claim, Text))
                     for line in (b.lines if isinstance(b, Claim) else [b.content]))


def test_a_comparison_that_was_not_made_is_never_a_clean_result(t, private_home):
    """The public data were imported after the scan, or for another workspace: nothing was compared here."""
    t.run(t.host("192.168.42.10", None, "zzserver", tested="1-1000", services=[
        t.tcp(22, "ssh", "OpenSSH", "9.2p1")]))
    evaluate(t.ws)
    vulnerable(private_home)
    clean, warning = "No version announced on the network matches", "would add or remove 3 vulnerabilities"
    report = content(t.ws)
    assert warning in said(report) and clean not in said(report)
    assert warning in " ".join(column(table(report, "limitations", "limits"), "limit"))
    assert any(warning in plain(b.content) for b in part(report, "general").blocks if isinstance(b, Text))
    assert warning in said(content(t.ws, anonymous=True))
    evaluate(t.ws)
    assert warning not in said(content(t.ws)) and len(table(content(t.ws), "vulnerabilities", "cves").rows) == 3
    # One of them was withdrawn since, and the evaluation is old again.
    data = VulnDB()
    data.db.execute("DELETE FROM affected WHERE cve_id = 'CVE-2026-0102'")
    data.close()
    assert "would add or remove 1 vulnerability" in said(content(t.ws))


def test_a_comparison_without_any_match_says_so(t, private_home):
    vulnerable(private_home)
    t.run(t.host("192.168.42.10", None, "zzserver", tested="1-1000", services=[t.tcp(80, "http", "zz", "1.0")]))
    evaluate(t.ws)
    assert "No version announced on the network matches these data." in said(content(t.ws))


def test_the_findings_are_counted_as_they_are_numbered_and_the_vulnerabilities_apart(site):
    report = content(site.ws)
    numbered = column(table(report, "findings", "findings"), "number")
    assert numbered == [str(n) for n in range(1, 8)]
    summary, natures = table(report, "general", "severities"), table(report, "findings", "natures")
    assert column(summary, "findings") == ["0", "2", "4", "0", "0"] and column(summary, "cves")[:2] == ["1", "2"]
    assert column(natures, "total") == ["1", "2", "4", "0", "0"]                    # The seven numbered ones.
    # The first page and the part of the findings agree: what is established and what is to check add up.
    both = [int(a) + int(b or 0) for a, b in zip(column(summary, "findings"), column(summary, "programs"))]
    assert [str(n) for n in both] == column(natures, "total") and column(summary, "programs")[0] == "1"
    matrix = next(b for b in part(report, "priorities").blocks if isinstance(b, Matrix))
    assert sum(sum(counts) for _label, counts in matrix.rows) == 7 and not matrix.note
    devices = table(report, "inventory", "devices")
    nas = column(devices, "name").index("zzmain storage")
    assert (column(devices, "risk")[nas], column(devices, "cves")[nas]) == ("Medium", "3")
    assert "they are not established" in devices.note


def test_a_vulnerability_counts_once_for_a_program_with_two_ports_and_nothing_is_left_out_in_silence(site):
    found = collect(site.ws, "audit", Options(), Cancel())
    one = next(f for f in found.findings if f.rule == "cve")
    package = {"product": "nginx 1.24.0", "distribution": "Ubuntu", "count": 2, "exploited": [],
               "cves": ["CVE-2023-44487", "CVE-2025-23419"]}
    found.findings += [replace(one, rule="cve-packaged", severity=Severity.INFO, service=port, subject="nginx",
                               params=package) for port in ("tcp/80", "tcp/443")]
    report = audit.build(found, Options(), Cancel())
    devices, summary = table(report, "inventory", "devices"), table(report, "general", "severities")
    assert column(devices, "cves")[column(devices, "name").index("zzmain storage")] == "5"
    assert sum(map(int, column(summary, "cves"))) == 3 and "2 other CVE are not counted" in summary.note


def test_the_most_urgent_vulnerability_does_not_hide_the_most_severe_one(site):
    found = collect(site.ws, "audit", Options(), Cancel())
    found.findings = [replace(f, score=30) if f.rule == "cve" else f for f in found.findings]
    report = audit.build(found, Options(), Cancel())
    _telnet, line, *_others = table(report, "findings", "findings").rows
    assert [plain(c) for c in line.cells[1:4]] == ["Published vulnerabilities of OpenSSH 9.2p1", "High",
                                                   "Low confidence"]       # Because it is exploited.
    assert column(table(report, "vulnerabilities", "programs"), "severity") == ["Critical"]
    matrix = next(b for b in part(report, "priorities").blocks if isinstance(b, Matrix))
    assert matrix.note.startswith("1 finding names a vulnerability known to be exploited.")


def test_a_proof_names_a_few_vulnerabilities_for_a_person_and_all_of_them_for_a_program(site, monkeypatch):
    monkeypatch.setattr("ruxnetmap.reporting.review.NAMED", 1)
    found = table(content(site.ws), "evidence", "evidence")
    first = plain(found.view().rows[0].cells[2])
    assert first.endswith("\nCVE-2026-0101 and 2 others")
    assert sum("openbsd openssh" in x for x in column(found, "evidence")) == 3


def test_a_command_is_written_exactly_as_it_was_executed(site):
    command = site.ws.runs.recent(1)[0].coverage["commands"][0]
    assert command in column(table(content(site.ws), "annexes", "executed"), "detail")
    data = json.loads(write(site.ws, "json").read_bytes())
    assert command in [r["detail"] for s in data["sections"] for b in s["blocks"] if b.get("id") == "executed"
                       for r in b["rows"]]


def test_the_ports_of_a_command_are_not_written_twice(t):
    def executed(ports):
        t.ws.runs.finish(1, "completed", finished_at=t.now, coverage={
            "probed": t.network.dump(), "commands": [f"nmap -sS -p T:{ports} -oX - 192.168.42.10"]})
        found = table(content(t.ws), "annexes", "executed")
        assert column(found, "subject") == ["TCP ports tested", "Command executed"]      # All of it for a program.
        view = found.view()
        return [plain(r.cells[0]) + ": " + plain(r.cells[1]) for r in view.rows], view.note
    host = t.host("192.168.42.10", None, "nas", tested="22,80-443")
    t.run(host)
    assert executed("22,80-443") == (["scan 1: Command executed"],
                                     "The ports tested by Nmap are the ones that its command names.")
    for other in ("22,80-4430", "7,22,80-443", "22"):
        assert executed(other) == (["scan 1: TCP ports tested", "scan 1: Command executed"], "")
    t.run(host)                # The same ports, without any command to read them in.
    assert executed("22,80-443")[0] == ["scans 1, 2: TCP ports tested", "scan 1: Command executed"]


def test_the_codes_of_the_program_are_words_for_a_reader(site):
    site.ws.inventory.set_manual(site.ids["zznas"], "approved", "yes")
    attributes = table(content(site.ws), "annexes", "attributes")
    known = {plain(r.cells[1]): plain(r.cells[2]) for r in attributes.rows if plain(r.cells[0]) == "zzmain storage"}
    assert (known["Approved"], known["Criticality"], known["Type"]) == ("Yes", "High", "NAS")


def test_the_programs_of_a_port_are_separated_and_the_last_ones_counted(t):
    t.run(*(t.host(f"192.168.42.{n}", None, f"pc-{n}", services=[t.tcp(22, "ssh", "OpenSSH", f"9.{n}")])
            for n in range(1, 7)))
    assert column(table(content(t.ws), "services", "services"), "software") == [
        "OpenSSH 9.1, OpenSSH 9.2, OpenSSH 9.3, OpenSSH 9.4 and 2 others"]


def test_a_long_list_of_vulnerabilities_is_shortened_for_a_person_and_complete_for_a_program(site, monkeypatch):
    monkeypatch.setattr("ruxnetmap.reporting.review.LISTED", 2)
    monkeypatch.setattr("ruxnetmap.reporting.review.LEAST", 2)
    found = table(content(site.ws), "vulnerabilities", "cves")
    assert len(found.rows) == 3 and column(found.view(), "cve") == [
        "CVE-2026-0101\n2026-05-10 (ransomware)", "CVE-2026-0102"]
    assert found.view().note.endswith("1 more line is in the JSON and CSV formats.")
    assert "CVE-2026-0103" in text_of(write(site.ws, "csv")) and "CVE-2026-0103" in text_of(write(site.ws, "md"))


def test_evidence_has_the_date_of_the_observation_and_not_of_the_evaluation(site):
    found = table(content(site.ws), "evidence", "evidence")
    seen = dict(zip(column(found, "device"), column(found, "seen")))
    assert seen["zzdatabase.zzcompany.example"] == "2026-06-02 08:00"
    assert "tcp/23 is open and was identified as telnet." in column(found, "evidence")


def test_a_proof_shared_by_many_devices_is_written_once_for_a_person(t):
    t.run(*(t.host(f"192.168.42.{n}", None, f"switch-{n}", services=[t.tcp(23, "telnet")]) for n in range(10, 60)))
    evaluate(t.ws)
    found = table(content(t.ws), "evidence", "evidence")
    line, = (r for r in found.view().rows if any("identified as telnet" in plain(c) for c in r.cells))
    assert sum("identified as telnet" in x for x in column(found, "evidence")) == 50
    devices = plain(line.cells[1])
    assert devices.startswith("switch-10, switch-11, ") and "switch-49 and 10 others" in devices
    # Nothing was left out, so nothing says that lines are missing.
    assert "Devices with the same evidence share one line." in found.view().note
    assert "more line" not in found.view().note


def test_the_limits_are_listed(site):
    ws = site.ws
    run = ws.runs.start("scan", profile="standard", targets=site.network, started_at=site.now)
    ws.runs.finish(run, "cancelled", finished_at=site.now, coverage={"probed": []})
    found = table(content(ws), "limitations", "limits")
    limits = {plain(r.cells[0]): plain(r.cells[1]) for r in found.rows}
    assert limits["Scan 3"] == "Cancelled before its end, after 0 of 256 addresses."
    assert limits["10.9.0.0/24"].startswith("127 of 127 addresses were never tested.")
    assert limits["TCP ports"].startswith("1000 of 65\u00a0535 ports were tested.")
    assert "No UDP port was tested." in limits["UDP ports"]
    assert limits["Unknown ports"].startswith("The ports of 1 device were never tested.")
    assert limits["Point of view"].startswith("Everything was seen from 192.168.42.5/24.")
    assert limits["Vulnerability data"].startswith("They are ") and "(EPSS)" not in limits["Vulnerability data"]
    assert any("zzslow.zzcompany.example did not answer. (scan 2)" in x for x in column(found, "limit"))


@pytest.fixture
def described(t, tmp_path):
    """One device that answered, then a file written later that describes another one."""
    t.run(t.host("192.168.42.10", NAS, "nas.example", tested="1-1000", services=[t.tcp(23, "telnet")]),
          vantage="192.168.42.5/24")
    path = tmp_path / "list.csv"
    path.write_text("Name;IP;MAC;Owner\ndesk.example;192.168.42.60;00:80:77:00:00:60;Alice\n")
    os.utime(path, ((START + timedelta(days=20)).timestamp(),) * 2)
    load(t.ws, path)
    evaluate(t.ws)
    return t


def test_a_device_known_from_a_file_is_never_presented_as_observed(described):
    report = content(described.ws)
    attributes = table(report, "annexes", "attributes")
    known = {plain(r.cells[1]): (plain(r.cells[2]), plain(r.cells[5])) for r in attributes.rows
             if plain(r.cells[0]) == "desk.example"}
    assert known["State"] == ("Not verified", "") and known["Known since"] == ("2026-06-21 08:00", "")
    assert known["Address"][1] == "" and "First seen" not in known
    seen = {plain(r.cells[1]): (plain(r.cells[2]), plain(r.cells[5])) for r in attributes.rows
            if plain(r.cells[0]) == "nas.example"}
    assert seen["State"] == ("Observed", "2026-06-01 08:00") and seen["First seen"][0] == "2026-06-01 08:00"
    # The date of a file is neither the last observation nor the end of the period of the scans.
    dates = {f.id: plain(f.value) for b in part(report, "dates").blocks if isinstance(b, Facts) for f in b.rows}
    assert (dates["first"], dates["last"]) == ("2026-06-01 08:00", "2026-06-01 08:00")
    assert next(plain(f.value) for f in report.about if f.id == "period") == "2026-06-01"
    figure = next(b for b in part(report, "topology").blocks if isinstance(b, Figure))
    assert "2026-06-01 08:00 UTC" in figure.svg and "2026-06-21" not in figure.svg
    limits = {plain(r.cells[0]): plain(r.cells[1]) for r in table(report, "limitations", "limits").rows}
    assert "Absent devices" not in limits
    assert limits["Devices never seen"].startswith("1 device is only known from a file")
    assert "1 device is only known from a file" in said(report)


def test_a_file_is_not_called_a_scan(described, tmp_path):
    path = tmp_path / "second list.csv"
    path.write_text("Name;IP\nscale.example;192.168.42.61\n")
    load(described.ws, path)
    for run in described.ws.runs.recent():
        described.ws.db.execute("UPDATE runs SET notices = ? WHERE id = ?",
                                (json.dumps([f"Notice {run.kind}."]), run.id))
    report = content(described.ws)
    blocks = part(report, "methodology").blocks
    heads = {plain(b.text): plain(b.aside) for b in blocks if isinstance(b, Heading)}
    assert heads == {"Standard Inventory": "scan 1", "Imported files": "imports 2, 3"}
    imported = blocks[-1]
    assert [(f.label, plain(f.value)) for f in imported.rows] == [("List of devices", "list.csv, second list.csv")]
    limits = [(plain(r.cells[0]), plain(r.cells[1])) for r in table(report, "limitations", "limits").rows]
    assert ("Notice of a scan", "Notice scan. (scan 1)") in limits
    assert ("Notice of an import", "Notice import. (imports 2, 3)") in limits
    hidden, = part(content(described.ws, anonymous=True), "methodology").blocks[-1].rows
    assert hidden.label == "List of devices" and set(plain(hidden.value).split(", ")) == {"file-01", "file-02"}


def test_the_evidence_about_a_device_that_never_answered_has_no_date(described):
    found = collect(described.ws, "audit", Options(), Cancel())
    pattern = found.findings[0]
    found.findings = [replace(pattern, device_id=d.id, service="", evidence=["The same."]) for d in found.devices]
    proofs = table(audit.build(found, Options(), Cancel()), "evidence", "evidence")
    assert dict(zip(column(proofs, "device"), column(proofs, "seen"))) == {
        "nas.example": "2026-06-01 08:00", "desk.example": ""}
    line, = proofs.view().rows          # Both devices share one line, with the date of the one that answered.
    assert "2026-06-01 08:00" in [plain(cell) for cell in line.cells]


def test_a_workspace_made_of_files_does_not_promise_what_other_tools_did(t, tmp_path):
    path = tmp_path / "list.csv"
    path.write_text("Name;IP\ndesk.example;192.168.42.60\n")
    load(t.ws, path)
    report = content(t.ws)
    text = said(report)
    assert "Nothing was exploited" not in text and "The scans read" not in text
    assert "No scan was carried out" in text and "whose actions are not known here" in text
    assert next(plain(f.value) for f in report.about if f.id == "period") == "Never"


def test_a_device_counts_once_in_each_of_its_networks_and_the_report_explains_the_sum(t):
    def networks():
        found = table(content(t.ws), "scope", "networks")
        return dict(zip(column(found, "network"), column(found, "devices"))), found.note
    far, nas = t.host("172.20.0.9", None, "far"), [t.host(f"192.168.42.{n}", NAS, "nas") for n in (8, 9)]
    t.run(*nas, far)
    counts, note = networks()
    assert len(t.devices()) == 2 and counts["192.168.42.0/24"] == "1"           # It has two addresses there.
    assert note == "1 known device has no address in these networks."
    t.run(*nas, t.host("192.168.42.1", ROUTER, "gw"), t.host("10.9.0.1", ROUTER, "gw"))
    counts, note = networks()
    assert (counts["192.168.42.0/24"], counts["10.9.0.0/24"]) == ("2", "1") and len(t.devices()) == 3
    assert note.startswith("A device counts in each network that contains one of its addresses.")


def test_priorities_follow_the_table_and_an_exploited_vulnerability_moves_up(site):
    found = site.ws.findings.select()
    known = next(f for f in found if f.subject == "CVE-2026-0101")
    ordinary = replace(known, params={k: v for k, v in known.params.items() if k != "kev"})
    assert ranking.exploited(known) and not ranking.exploited(ordinary)
    assert ranking.priority(known) == ranking.priority(ordinary) - 1
    for severity, row in ranking.TABLE.items():
        assert list(row) == sorted(row)                              # Less confidence never gives more urgency.
        for score, expected in zip((95, 70, 30), row):
            assert ranking.priority(replace(ordinary, severity=severity, score=score)) == expected
    numbers = [x.priority for x in ranking.topics(collect(site.ws, "audit", Options(), Cancel()))]
    assert numbers == sorted(numbers)


def test_the_maps_of_a_large_site_stay_readable(t):
    for third in range(4):
        t.ws.add_scope(ScopeEntry.parse(f"10.20.{third}.0/24", label=f"Floor {third}"))
    t.run(*(t.host(f"10.20.{n % 4}.{n + 1}", None, f"pc-{n}") for n in range(200)))
    maps = [b for b in part(content(t.ws), "topology").blocks if isinstance(b, Figure)]
    assert [m.title for m in maps] == ["Networks and their devices, 1 of 2", "Networks and their devices, 2 of 2"]
    assert {m.description for m in maps} == {"Map of 100 devices on 2 networks."}
    drawn = [set(re.findall(r">(pc-\d+)<", m.svg)) for m in maps]
    assert len(drawn[0] | drawn[1]) == 200 and not drawn[0] & drawn[1]


INVENTED = "Demonstration: every device and every result of this workspace is invented."


@pytest.mark.parametrize("kind", ["audit", "support"])
def test_a_demonstration_says_so_at_the_beginning_and_at_the_end_of_every_format(site, kind):
    """Even with a long name: the end of a text is cut in a footer or in a drawing."""
    ws = site.ws
    diagnose(ws)
    ws.db.set_meta("synthetic", True)
    ws.db.set_meta("name", "zzcompany " * 20)
    ws.save_diagnostic("measure", "x", "zzshop", {"verdict": "ok", "steps": [
        Step("echo", say("zzcompany " * 20), OK, say("zz answers.")).dump()]})
    page = write(ws, "html", kind).read_text("utf-8")
    header, footer = page.partition("<nav")[0], page.rpartition("<footer>")[2]
    assert "Invented data: zzcompany" in header and INVENTED in header and INVENTED in footer
    margin = re.sub(r"\\([0-9a-f]+) ", lambda m: chr(int(m[1], 16)),
                    re.search(r'@bottom-left \{ content: "(.*?)"', page)[1])
    assert ", Invented data: zzcompany" in margin and len(margin) < 130
    notes = write(ws, "md", kind).read_text("utf-8").replace("\\", "").strip().split("\n")
    assert INVENTED in notes[2] and "Invented data: zzcompany" in notes[4] and INVENTED in notes[-1]
    sheets = pdf_texts(write(ws, "pdf", kind).read_bytes())
    assert len(sheets) > 1 and all(any("Invented data" in line for line in sheet) for sheet in sheets)
    assert any(INVENTED.startswith(line) and len(line) > 30 for line in sheets[0])
    data = json.loads(write(ws, "json", kind).read_bytes())
    assert data["synthetic"] is True and data["subject"].startswith("Invented data: ")
    tables = tables_of(write(ws, "csv", kind))
    assert all(name.endswith("-invented.csv") for name in tables)
    assert tables["00-about-invented.csv"][0][1].startswith("Invented data: ")
    assert tables["00-about-invented.csv"][1] == [INVENTED]
    if kind == "support":
        return
    assert data["inventory"]["workspace"]["name"].startswith("Invented data: ")
    assert "Nothing was exploited" not in text_of(write(ws, "md"))
    for fmt in MAPS:
        root = ET.fromstring(write(ws, fmt).read_bytes())
        assert any((e.text or "").startswith("Invented data: ") for e in root.iter()), fmt


def test_a_real_workspace_is_never_called_a_demonstration(site):
    diagnose(site.ws)
    for kind, formats in (("audit", (*AUDIT, *MAPS)), ("support", AUDIT)):
        for fmt in formats:
            text = text_of(write(site.ws, fmt, kind))
            assert "nvented data" not in text and "Demonstration" not in text, (kind, fmt)


def test_a_table_hides_what_says_nothing():
    found = Table("x", "X", (
        Column("name", "Name"), Column("port", "Port", "id", under=True), Column("empty", "Empty"),
        Column("state", "State", common=True), Column("done", "Done", "box")), [
            Row(("a", "1", "", "open", None)), Row(("b", None, "", "open", None)),
            Row(("c", "3", "", "open", None))],
        "A note.", brief=[Row((x, "1", "", "open", None)) for x in "abc"][:2] * 2)
    shown = replace(found, brief=None).view()
    assert [c.title for c in shown.columns] == ["Name\nPort", "Done"]
    assert [plain(r.cells[0]) for r in shown.rows] == ["a\n1", "b", "c\n3"]
    assert shown.note == "The same for every line. State: open. A note."
    assert len(found.view().rows) == 4 and "more line" not in found.view().note


# Formats

HOSTILE = ("<script>alert(1)</script>", "<img src=x onerror=alert(1)>", '"><svg/onload=alert(1)>', "=1+1",
           "@SUM(A1)", "-2+3", "](javascript:alert(1))|x", "a|b `c` *d* _e_ [f](http://zz.example)", "http://zz.example/",
           "\u202egpj.exe", "x" * 240, "very-long-" * 20, "日本語プリンター", "$(reboot)", "# title", "&lt;b&gt;")


@pytest.fixture
def hostile(tmp_path):
    ws = Workspaces(tmp_path / "home").create(HOSTILE[0], scope=[
        ScopeEntry.parse("192.168.42.0/24", label=HOSTILE[2])])
    t = Timeline(ws)
    t.run(*(t.host(f"192.168.42.{n}", None, name, tested="1-1000", vendor=name, model=name, os=name, notes=name,
                   services=[t.tcp(80, "http", name, name, details={"http_title": name, "banner": name}),
                             t.tcp(443, "https", tls=certificate(name, -3)), t.tcp(23, "telnet")])
            for n, name in enumerate(HOSTILE, 10)))
    evaluate(ws)
    yield ws
    ws.close()


class Page(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.tags, self.links, self.text = set(), set(), []
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        self.tags.add(tag)
        assert not [name for name, _ in attrs if name.startswith("on") or name in ("src", "srcset", "formaction")]
        self.links |= {value for name, value in attrs if name == "href"}

    def handle_data(self, data):
        self.text.append(data)


def test_the_html_page_is_complete_and_harmless(hostile):
    text = write(hostile, comment=HOSTILE[0], title=HOSTILE[1], author=HOSTILE[2]).read_text("utf-8")
    page = Page(text)
    assert not page.tags & {"script", "img", "iframe", "object", "link", "form", "base"}
    assert all(link.startswith(("#", "https://")) for link in page.links)
    assert not re.search(r"url\((?!data:font)|@import", text) and "default-src 'none'" in text
    assert HOSTILE[0] in "".join(page.text) and HOSTILE[2] in "".join(page.text)
    assert "\u202e" not in text and text.count("data:font/woff") == 4 and "@page" in text


def test_an_identifier_is_never_cut_after_a_hyphen(site):
    diagnose(site.ws)
    page = write(site.ws, "html", "support").read_text("utf-8")
    assert re.search(r'<h3 id="check-2"><b>2\. Resolution of zzshop</b><span>', page)
    page = write(site.ws).read_text("utf-8")
    assert "<span>CVE-2026-0101</span></a>" in page and "<span>2026-05-10</span>" in page
    endless = html._text("a" * 90)
    assert endless.count("<wbr>") == 4 and endless.replace("<wbr>", "") == "a" * 90
    assert html._text("x-1 & <b-2>") == "<span>x-1</span> &amp; &lt;<span>b-2</span>&gt;"


def test_a_page_keeps_short_texts_whole_and_commands_exact(site):
    page = write(site.ws).read_text("utf-8")
    assert re.search(r'<td class="short">OpenSSH 9\.2p1</td>', page)
    cells = [unescape(re.sub(r"<[^>]+>", "", c)) for c in re.findall(r'<td class="code">(.*?)</td>', page)]
    assert site.ws.runs.recent(1)[0].coverage["commands"][0] in cells
    # For a browser both rules have the same weight, so the limit between two priorities must come last.
    assert page.index(".matrix td:last-child {") < page.index(".matrix td.right {")


def test_markdown_keeps_hostile_names_as_plain_text(hostile):
    text = write(hostile, "md", comment="First line\n===\n- item\n1. one\n<b>").read_text("utf-8")
    for line in text.splitlines():
        free = re.sub(r"\\.", "", line.replace("<br>", ""))                # Without what is escaped.
        assert "<" not in re.sub(r"\]\(<https://[^<>]+>\)", "", free), line
        assert not re.search(r"\]\((?!<https://)", free) and "http://" not in free, line
        if line.startswith("|"):
            assert free.count("|") >= 3
    assert "> \\===  \n> \\- item  \n> 1\\. one  \n> \\<b\\>" in text
    widths = [{re.sub(r"\\.", "", row).count("|") for row in block.split("\n")}
              for block in re.findall(r"(?:^\|.*\|$\n?)+", text, re.M) for block in [block.strip()]]
    assert all(len(w) == 1 for w in widths)                                 # No cell was split by a name.


def test_a_spreadsheet_opens_the_tables_without_running_anything(hostile):
    path = write(hostile, "csv")
    with zipfile.ZipFile(path) as archive:
        assert archive.testzip() is None
        assert all(archive.read(name).startswith(b"\xef\xbb\xbf") for name in archive.namelist())
    tables = tables_of(path)
    cells = [c for rows in tables.values() for row in rows for c in row]
    assert not [c for c in cells if c.lstrip()[:1] in "=+-@" and c.strip(" -") and not re.fullmatch(r"-?[\d.]+", c)]
    devices = tables["06-inventory-devices.csv"]
    assert devices[0] == ["Device", "Type", "Address", "Hardware address", "Maker and model", "System",
                          "Open ports", "State", "Highest severity", "CVE to check"]
    assert {len(row) for row in devices} == {10} and {row[6] for row in devices[1:]} == {"3"}
    assert "'=1+1" in {row[0] for row in devices} and HOSTILE[10] in {row[0] for row in devices}


def test_drawings_stay_valid_documents_with_hostile_names(hostile):
    for fmt in MAPS:
        root = ET.fromstring(write(hostile, fmt).read_bytes())
        assert not [e for e in root.iter() if e.tag.endswith(("script", "foreignObject", "image"))]
        assert HOSTILE[0] in "".join(root.itertext())


def test_the_json_document_contains_an_inventory_that_can_be_compared(site):
    data = json.loads(write(site.ws, "json").read_bytes())
    assert (data["format"], data["schema_version"], data["kind"]) == ("rux-netmap-report", 1, "audit")
    mine, exported = document.check(data["inventory"]), document.build(site.ws)
    assert mine | {"generated_at": ""} == json.loads(json.dumps(exported)) | {"generated_at": ""}
    devices = next(b for s in data["sections"] for b in s["blocks"] if b.get("id") == "devices")
    first = next(r for r in devices["rows"] if r["address"] == "192.168.42.1")
    assert first["ports"] == 0 and first["type"] == "router" and first["state"] == "observed"
    severities = next(b for s in data["sections"] for b in s["blocks"] if b.get("id") == "severities")
    assert [r["severity"] for r in severities["rows"]] == ["critical", "high", "medium", "low", "info"]


# PDF

def test_a_pdf_can_be_searched_and_browsed(site):
    data = write(site.ws, "pdf", title="Audit of June", author="A. Keller").read_bytes()
    pages, objects = pdf_texts(data), pdf_objects(data)
    text = "\n".join(" ".join(page) for page in pages)
    assert "Nothing was exploited." in text and "zzdatabase.zzcompany.example" in text and "\t" not in text
    for number, page in enumerate(pages, 1):
        assert f"{number} of {len(pages)}" in page                          # Each sheet has its number.
    assert "Audit of June".encode("utf-16-be") in data and "A. Keller".encode("utf-16-be") in data
    fonts = {m.decode() for i in objects.values() for m in re.findall(rb"/FontName /\w+\+([\w-]+)", i)}
    assert fonts == {"B612-Regular", "B612-Bold", "B612-Italic", "B612Mono-Regular"}
    assert all(b"/FontFile2" in i for i in objects.values() if b"/FontName" in i)
    root = objects[int(re.findall(rb"/Root (\d+)", data)[-1])]
    assert b"/Lang (en)" in root and b"/PageMode /UseOutlines" in root
    titles = [bytes.fromhex(t.decode()).decode("utf-16") for t in re.findall(rb"/Title <(\w+)>", data)]
    assert "1  General information" in titles and "16  Annexes" in titles
    links = [i for i in objects.values() if b"/Subtype /Link" in i]
    assert sum(b"/Dest [" in i for i in links) > 30
    assert any(b"(https://nvd.nist.gov/vuln/detail/CVE-2026-0101)" in i for i in links)


def test_the_cross_references_of_a_pdf_lead_to_their_objects(site):
    data = write(site.ws, "pdf").read_bytes()
    position = int(data.rstrip().rpartition(b"startxref")[2].split()[0])
    checked = 0
    while position:
        assert data[position:].startswith(b"xref")
        trailer = data.index(b"trailer", position)
        lines = data[position:trailer].split(b"\n")[1:]
        number = 0
        for line in lines:
            if len(found := line.split()) == 2:
                number = int(found[0])
            elif len(found) == 3:
                if found[2] == b"n":
                    assert data[int(found[0]):].startswith(b"%d 0 obj" % number)
                    checked += 1
                number += 1
        previous = re.search(rb"/Prev (\d+)", data[trailer:trailer + 400])
        position = int(previous[1]) if previous and position != int(previous[1]) else 0
    assert checked > 100


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="The time zone of a process cannot be changed here.")
def test_a_pdf_does_not_reveal_the_time_zone_of_its_author(site, monkeypatch):
    """Every date of a report is in universal time, those of the file included."""
    monkeypatch.setenv("TZ", "Asia/Kolkata")
    time.tzset()
    try:
        data = write(site.ws, "pdf", anonymous=True).read_bytes()
    finally:
        monkeypatch.undo()
        time.tzset()
    now = datetime.now(UTC)
    stamps = re.findall(rb"/(?:Creation|Mod)Date \(D:(\d{14})([^)]*)\)", data)
    assert len(stamps) == 2 and {zone for _date, zone in stamps} <= {b"Z", b"+00'00'"}
    assert all(abs((datetime.strptime(d.decode() + "+0000", "%Y%m%d%H%M%S%z") - now).total_seconds()) < 120
               for d, _zone in stamps)
    zones = re.findall(rb"xmp:\w+Date=\"[^\"]*?([+-]\d\d:\d\d|Z)\"", data)
    assert zones and set(zones) <= {b"Z", b"+00:00"} and b"+05" not in data


@pytest.fixture
def sheets(monkeypatch):
    """Checks each sheet of the next PDF document, and gives back the texts that it shows on each one."""
    from ruxnetmap.reporting import pdf, typeset
    seen = SimpleNamespace(book=None, texts=defaultdict(list))
    surround = pdf._Composer.surround

    def checked(book, index):
        seen.book = book
        width, height = book.sheets[index].size
        limit = height - pdf.FOOT - (sum(h for _r, h in book.block) if not index else pdf.SLIM)
        for order in book.sheets[index].orders:
            if order.func is typeset.text:
                o = order.keywords
                right = o["x"] + o["type"].width(o["content"], o["face"])
                assert o["x"] >= pdf.LEFT - 0.1 and right <= width - pdf.RIGHT + pdf.GAP, o["content"]
                assert pdf.TOP <= o["y"] <= limit, o["content"]
                seen.texts[index].append(o["content"])
        return surround(book, index)
    monkeypatch.setattr(pdf._Composer, "surround", checked)
    return seen


def test_nothing_leaves_the_sheet_or_covers_the_title_block(hostile, sheets, monkeypatch):
    """With the longest names and texts half as long again, as a translation can be."""
    class Longer(dict):
        def get(self, text, default=None):
            return f"{text} {'wider ' * (len(text) // 12)}".strip()
    monkeypatch.setitem(i18n._state, "texts", Longer())
    write(hostile, "pdf", comment="word " * 900)
    assert sum(map(len, sheets.texts.values())) > 2000


def test_a_drawing_on_its_side_does_not_change_the_next_sheets(t, sheets):
    switch = t.host("192.168.42.2", ROUTER, "switch", services=[t.tcp(22, "ssh", "OpenSSH", "9.2p1")])
    others = [t.host(f"192.168.42.{n}", None, f"workstation-{n}.building.zzcompany.example", services=[
        t.tcp(22, "ssh", "OpenSSH", f"9.{n}p1"), t.tcp(80, "http", "nginx", "1.24.0")]) for n in range(10, 40)]
    run = t.run(switch, *others).run_id
    t.ws.runs.save_links(run, [LinkFact(
        "physical", "ip:192.168.42.2", f"ip:192.168.42.{n}", "lldp", "neighbour table", 95, t.now, f"Gi1/0/{n}",
        "eth0") for n in range(10, 40)])
    write(t.ws, "pdf")
    *_others, side = (n for n, sheet in enumerate(sheets.book.sheets) if sheet.size[0] > sheet.size[1])
    assert "Known cables and radio links" in sheets.texts[side] and "Open ports" in sheets.texts[side + 1]


def test_a_part_starts_on_the_same_sheet_as_its_drawing_or_its_table(site, sheets):
    write(site.ws, "pdf")
    for name, content_title in {"scope": "Networks of the workspace", "topology": "Networks and their devices",
                                "services": "Open ports", "evidence": "Evidence by finding", "limitations":
                                "Known limits", "recommendations": "Actions"}.items():
        assert content_title in sheets.texts[sheets.book.anchors[f"part-{name}"].sheet], name


def test_a_long_introduction_starts_on_the_first_sheet(site, sheets):
    write(site.ws, "pdf", comment="The introduction of the author, on many lines.\n" * 34)
    assert "General information" in sheets.texts[0]
    assert sum("introduction of the author" in x for x in sheets.texts[0]) > 5
    assert any("introduction of the author" in x for x in sheets.texts[1])


def test_a_picture_in_a_name_leaves_a_visible_mark_on_paper(t, sheets):
    """The font of the pictures cannot be written in a PDF file: they would be holes in the names."""
    t.run(t.host("192.168.42.10", None, "Phone \U0001f4f1\ufe0f\U0001f468 Paul"))
    write(t.ws, "pdf")
    assert any("Phone \u2610 Paul" in x for texts in sheets.texts.values() for x in texts)
    assert "\U0001f4f1" in text_of(write(t.ws, "html"))


def test_the_note_of_a_table_stays_with_its_last_row(t, sheets):
    """Whatever the number of rows, so whatever the place where the table ends."""
    from ruxnetmap.reporting import pdf
    cancel = Cancel()
    for count in range(30, 62):
        found = Table("x", "Long table", (Column("a", "First"), Column("b", "Second")), [
            Row((f"row {n}", "text")) for n in range(count)], "The note of this table.")
        report = Document("audit", "Title", "Subject", iso(START), [], [Section("x", "Part", 1, [found])])
        sheets.texts.clear()
        pdf.render(report, "pdf", cancel)
        assert any(f"row {count - 1}" in texts and "The note of this table." in texts
                   for texts in sheets.texts.values()), count


def test_the_title_of_a_table_never_stands_alone_at_the_foot_of_a_sheet(t, sheets):
    """Whatever the height of the first row, the presence of groups and the place where the table begins."""
    from ruxnetmap.reporting import pdf
    for tall in (1, 4, 16, 26, 45):
        for grouped in (False, True):
            for before in range(2, 50, 3):
                columns = (Column("a", "Column A"), Column("b", "Column B", "group" if grouped else ""))
                rows = [Row(("\n".join(["first row", *["more"] * (tall - 1)]), "The group")),
                        Row(("second", "The group"))]
                filler = [Text(f"Filler {n}.") for n in range(before)]
                report = Document("audit", "Title", "Subject", iso(START), [], [
                    Section("x", "Part", 1, [*filler, Table("x", "Title of the table", columns, rows)])])
                sheets.texts.clear()
                pdf.render(report, "pdf", Cancel())
                place = next(n for n, texts in sheets.texts.items() if "Title of the table" in texts)
                assert "first row" in sheets.texts[place], (tall, grouped, before)
                assert sum("Column A" in texts for texts in sheets.texts.values()) == sum(
                    bool({"first row", "more", "second"} & set(texts)) for texts in sheets.texts.values())


def test_the_last_row_of_a_group_does_not_start_a_sheet(t, sheets):
    from ruxnetmap.reporting import pdf
    rows = [Row((f"group {g}", f"row {g}.{n}")) for g in range(30) for n in range(6)]
    found = Table("x", "Long table", (Column("a", "Group", "group"), Column("b", "Row")), rows)
    for before in range(8):
        blocks = [*(Text(f"Filler {n}.") for n in range(before)), found]
        sheets.texts.clear()
        pdf.render(Document("audit", "Title", "Subject", iso(START), [], [Section("x", "Part", 1, blocks)]), "pdf",
                   Cancel())
        for texts in list(sheets.texts.values())[1:]:
            assert not next(x for x in texts if x.startswith("row ")).endswith(".5"), before


def test_a_long_word_is_cut_where_it_can_still_be_read():
    from PySide6.QtCore import QBuffer, QIODevice
    from PySide6.QtGui import QPdfWriter

    from ruxnetmap.reporting import pdf, typeset
    with pdf._application():
        buffer = QBuffer()
        buffer.open(QIODevice.OpenModeFlag.WriteOnly)
        writer = QPdfWriter(buffer)
        writer.setResolution(typeset.DPI)
        measure = typeset.Type(writer)
        for word, width, expected in (
                ("SSH-2.0-OpenSSH_9.6p1", 74, ["SSH-2.0-OpenSSH_", "9.6p1"]),
                ("server-of-the-office.example.test", 90, ["server-of-the-office.", "example.test"]),
                ("192.168.100.200/24", 46, ["192.168.", "100.200/24"]),
                ("443,1021-1100,7777-7778,9000", 76, ["443,1021-1100,", "7777-7778,9000"])):
            assert [line[0].text for line in measure.wrap(word, width, pdf.CELL)] == expected


LOOP = """
import os, sys, threading, time
os.environ["QT_QPA_PLATFORM"] = "offscreen"
from pathlib import Path
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication
from ruxnetmap.reporting import write
from ruxnetmap.storage.workspace import Workspaces
home, out = Path(sys.argv[1]), Path(sys.argv[2])
def make(name):
    ws = Workspaces(home).last()
    write(ws, out / name, fmt="pdf")
    ws.close()
make("before.pdf")                  # Without any application.
make("again.pdf")
app = QApplication([])              # The program can still create its own afterwards.
make("inside.pdf")
beats, failures = [], []
timer = QTimer(interval=5)
timer.timeout.connect(lambda: beats.append(time.monotonic()))
timer.start()
def work():
    try:
        make("worker.pdf")
    except BaseException as exc:
        failures.append(exc)
thread = threading.Thread(target=work)
thread.start()
watch = QTimer(interval=20)
watch.timeout.connect(lambda: thread.is_alive() or app.quit())
watch.start()
app.exec()
assert not failures, failures
assert QApplication.instance() is app and len(beats) > 5
print("done", len(beats))
"""


def test_a_pdf_is_written_with_or_without_an_application_and_beside_a_running_loop(site, tmp_path):
    home = site.ws.directory.parent.parent
    site.ws.close()
    done = subprocess.run([sys.executable, "-c", textwrap.dedent(LOOP), str(home), str(tmp_path)],
                          capture_output=True, text=True, timeout=100)
    assert done.stdout.startswith("done"), done.stderr
    files = [(tmp_path / f"{n}.pdf").read_bytes() for n in ("before", "again", "inside", "worker")]
    assert len({len(pdf_texts(data)) for data in files}) == 1
    site.ws = Workspaces(home).last()


def test_without_pyside_the_message_names_the_missing_extra(site, monkeypatch):
    for name in [n for n in sys.modules if n.startswith("PySide6") or n in (
            "ruxnetmap.reporting.pdf", "ruxnetmap.reporting.typeset")]:
        monkeypatch.delitem(sys.modules, name)
    monkeypatch.setitem(sys.modules, "PySide6", None)
    with pytest.raises(RuxError, match='the extra "gui" of this program'):
        write(site.ws, "pdf")
    assert write(site.ws, "html").exists()


# The report of a diagnostic

def test_a_diagnostic_report_gives_the_problem_then_each_check(site):
    first, last = diagnose(site.ws), diagnose(site.ws)
    text = write(site.ws, "md", "support", diagnostic_id=first, comment="Since Monday.").read_text("utf-8")
    assert "| An application does not answer | |" in text and "| Target | zzshop:443 |" in text
    assert "| Result | Problem |" in text and "TCP port 443 of 192.168.42.77: The port 443 refuses" in text
    assert "**Hypothesis**\n\n- *The service is stopped.*" in text
    assert "**Next check**\n\n- [ ] Look at the journal of the service." in text
    assert "**Possible fix**\n\n- [ ] Start the service." in text
    assert "### 2. Resolution of zzshop (To check)" in text and "> Since Monday." in text
    assert "| Gateway | 192.168.42.1 |" in text and "| DNS servers | 192.168.42.1, 203.0.113.53 |" in text
    assert f"| {config.APP} | {config.VERSION} |" in text.replace("\\", "")
    data = json.loads(write(site.ws, "json", "support").read_bytes())      # The most recent one by default.
    assert last > first and [s["id"] for s in data["sections"]] == ["summary", "steps", "network", "versions"]
    with pytest.raises(RuxError, match="no diagnostic number 99"):
        write(site.ws, "md", "support", diagnostic_id=99)


def test_the_summary_only_explains_a_problem(site):
    """The verdict and the cause are the ones of the diagnostic. They are not computed again from the steps."""
    def report(verdict, conclusion, *steps):
        found = Diagnosis("device", say("A device cannot be reached"), "zzshop", list(steps), say(conclusion),
                          verdict)
        site.ws.save_diagnostic("assistant", found.title.english, found.target, found.dump())
        text = write(site.ws, "md", "support").read_text("utf-8")
        return text, text.partition("**Checks carried out**")[0]
    def step(name, verdict, why=None):
        return Step(name, say(f"Step {name}"), verdict, say(f"Result of {name}."), hypothesis=why and say(why))
    # A search found where the service went: it explains more than the first failure.
    text, summary = report(FAILED, "The port moved.", step("echo", OK), step("port", FAILED, "It is stopped."),
                           step("moved", NOTICE, "It uses another port now."))
    assert "It uses another port now." in summary and "It is stopped." not in summary
    # An unusual setting is a cause too.
    text, summary = report(NOTICE, "The configuration changed.", step("interface", OK),
                           step("reference", NOTICE, "Somebody changed it."))
    assert "| Result | To check |" in text and "Somebody changed it." in summary
    # The diagnostic was stopped. A remark made before is not the explanation, and some steps do work.
    text, summary = report(UNKNOWN, "The diagnostic stopped before its end: refused.", step("interface", OK),
                           step("dns", NOTICE, "A server is slow."), step("stopped", UNKNOWN))
    assert "| Result | Undetermined |" in text and "A server is slow." in text
    assert "stopped before its end" in summary and "A server is slow." not in summary


def test_the_network_of_the_computer_comes_from_the_real_check(t):
    def report(net, link):
        step = network.interface(Bench(net, link, t.ws.scope()))
        found = Diagnosis("computer", say("Check the connection of this computer"), "", [step], step.result,
                          step.verdict)
        t.ws.save_diagnostic("assistant", found.title.english, "", found.dump())
        return write(t.ws, "md", "support").read_text("utf-8").replace("\\", "")
    text = report(FakeNet(), ETH)
    for line in ("Interface | Ethernet test", "Addresses | 192.168.42.20/24", "MTU | 1500",
                 "Hardware address | 00:50:56:00:00:20", "Speed in Mbit/s | 1000", "Gateway | 192.168.42.1",
                 "DNS servers | 192.168.42.1"):
        assert f"| {line} |" in text
    text = report(FakeNet(replace(ETH, up=False)), None)
    assert "Ethernet test is disabled or disconnected." in text
    assert "No active network interface was found." in text.partition("Network of this computer")[2]
    assert "| Interface |" not in text


def test_a_single_measurement_also_has_its_report(site):
    step = Step("echo", say("Echo of {name}", name="zzfridge"), OK,
                say("{name} answers in {ms} ms.", name="zzfridge", ms=2))
    site.ws.save_diagnostic("measure", step.title.english, "zzfridge", {"steps": [step.dump()], "verdict": "ok"})
    text = text_of(write(site.ws, "md", "support"))
    assert "zzfridge answers in 2 ms." in text and "did not record the configuration" in text
    assert "zz" not in text_of(write(site.ws, "md", "support", anonymous=True))


# The report of a throughput test

def iperf(rates, *, reverse=False, loss=None, jitter=0.2, error=""):
    """What iPerf3 writes about one direction, from its Mbit/s second by second."""
    lost = {} if loss is None else {"lost_packets": 10 * loss, "packets": 1000, "jitter_ms": jitter}
    total = {"bits_per_second": sum(rates) * 1e6 / len(rates) if rates else 0, "bytes": sum(rates) * 125_000}
    end = {"sum_sent": total | {"retransmits": 9}, "sum_received": total,
           "cpu_utilization_percent": {"host_total": 12.0, "remote_total": 20.0}}
    if loss is not None:
        end["sum"] = total | {"lost_percent": loss, "jitter_ms": jitter}
        end["sum_received"] = {k: v * (1 - loss / 100) for k, v in total.items()}
    return json.dumps({
        "start": {"version": "iperf 3.16", "timestamp": {"timesecs": 1}, "tcp_mss_default": 1448, "test_start": {
            "protocol": "TCP" if loss is None else "UDP", "num_streams": 1, "reverse": int(reverse)}},
        "intervals": [{"sum": {"start": n, "end": n + 1, "seconds": 1.0, "bytes": rate * 125_000} | lost}
                      for n, rate in enumerate(rates)],
        "end": {} if error else end} | ({"error": error} if error else {})).encode()


@pytest.fixture
def speed(site, monkeypatch):
    """A test made by the real engine, with prepared answers of iPerf3."""
    def test(*answers, ways=("send", "receive"), stopped=False, **options):
        waiting = list(answers)

        def run(command, *, timeout, cancel, on_stdout):
            on_stdout(waiting.pop(0))
            return ToolResult(0, b"", "", 3.0, False, stopped)
        monkeypatch.setattr(throughput, "run_tool", run)
        monkeypatch.setattr(throughput, "OBSERVED", 0.001)
        link = replace(ETH, name="zzuplink", addresses=ETH.addresses)
        tools = Bench(FakeNet(link), link, site.ws.scope())
        monkeypatch.setattr(tools.cancel, "wait", lambda seconds: False)
        program = throughput.Iperf3(Path("/opt/iperf3" if os.name != "nt" else "C:/iperf3.exe"), (3, 16))
        plan = throughput.prepare(tools, program, ip_address("192.168.42.10"), directions=ways, **options)
        return throughput.measure(tools, plan, site.ws, accepted=True)
    return test


def measures(ws, **options):
    """The neutral content of the last diagnostic."""
    chosen = Options(**options)
    found = collect(ws, "support", chosen, Cancel())
    if chosen.anonymous:
        found, chosen = privacy.anonymise(found, chosen)
    return support.build(found, chosen, Cancel())


def test_a_throughput_test_shows_each_direction_and_its_course(site, speed):
    speed(iperf([900, 940, 400, 940]), iperf([600, 610, 620, 610], reverse=True))
    report = measures(site.ws)
    found = table(report, "summary", "measurements")
    assert [plain(r.cells[0]) for r in found.rows] == ["From this computer", "To this computer"]
    assert column(found, "mbps") == ["795 Mbit/s", "610 Mbit/s"]
    assert column(found, "low") == ["400 Mbit/s", "600 Mbit/s"]
    assert column(found, "high") == ["940 Mbit/s", "620 Mbit/s"]
    assert [c.title for c in found.view().columns if "Lost" in c.title or "Jitter" in c.title] == []      # Not UDP.
    figure, = (b for b in part(report, "summary").blocks if isinstance(b, Figure))
    root = ET.fromstring(figure.svg)
    assert len([e for e in root.iter() if e.get("fill") == "none"]) == 2       # One curve for each direction.
    texts = [e.text for e in root.iter() if e.text]
    assert {"From this computer", "To this computer", "1000 Mbit/s"} <= set(texts)
    assert "between 400 Mbit/s and 940 Mbit/s" in figure.description
    assert column(figure.table, "second") == ["1", "2", "3", "4"]
    assert column(figure.table, "send") == ["900", "940", "400", "940"]
    assert "loads the links" in said(report) and "only read and measure" not in said(report)
    known = {f.id: plain(f.value) for b in part(report, "network").blocks if isinstance(b, Facts) for f in b.rows}
    assert known == {"interface": "Ethernet test", "speed": "1000"}


def test_the_values_of_a_chart_are_in_every_format(site, speed):
    speed(iperf([900, 940, 405]), ways=("send",))
    page = write(site.ws, "html", "support").read_text("utf-8")
    assert '<figure class="chart"' in page and "<details>" in page and '<td class="number">405</td>' in page
    assert "<title>Second 3: 405 Mbit/s</title>" in page and "<script" not in page
    assert "| 3 | 405 |" in write(site.ws, "md", "support").read_text("utf-8")
    assert "write the map as SVG" not in write(site.ws, "md", "support").read_text("utf-8")
    data = json.loads(write(site.ws, "json", "support").read_bytes())
    figure = next(b for b in data["sections"][0]["blocks"] if b["type"] == "figure")
    assert [r["send"] for r in figure["table"]["rows"]] == [900.0, 940.0, 405.0]
    line, = next(b for b in data["sections"][0]["blocks"] if b.get("id") == "measurements")["rows"]
    assert (line["direction"], line["mbps"], line["low"], line["volume"]) == ("send", 748.333, 405.0, 280625000.0)
    tables = tables_of(write(site.ws, "csv", "support"))
    assert tables["01-summary-seconds.csv"][3] == ["3", "405.0"]
    text = text_of(write(site.ws, "pdf", "support"))
    assert "From this computer" in text and "Second 3" not in text


def test_the_losses_and_the_jitter_of_udp_are_shown(site, speed):
    speed(iperf([50, 50, 50], loss=4.0, jitter=1.53), udp=True, mbps=50, ways=("send",))
    found = table(measures(site.ws), "summary", "measurements")
    assert [column(found, name) for name in ("loss", "jitter", "protocol")] == [["4 %"], ["1.53 ms"], ["UDP"]]
    assert "Sent again" not in [c.title for c in found.view().columns]


def test_a_test_without_enough_measurements_has_no_chart(site, speed):
    speed(iperf([500], error="the server has terminated"), ways=("send",))
    report = measures(site.ws)
    assert column(table(report, "summary", "measurements"), "mbps") == ["500 Mbit/s"]
    assert not [b for b in part(report, "summary").blocks if isinstance(b, Figure)]
    speed(iperf([], error="unable to connect to server: Connection refused"), ways=("send",))
    report = measures(site.ws)
    assert not [b for b in part(report, "summary").blocks if isinstance(b, Table) and b.id == "measurements"]
    assert "No iPerf3 server listens" in said(report)
    for fmt in AUDIT:
        assert write(site.ws, fmt, "support").exists()


def test_an_anonymous_throughput_report_keeps_its_figures_only(site, speed):
    speed(iperf([900, 940, 405]), ways=("send",))
    found = collect(site.ws, "support", Options(), Cancel())
    found.diagnostic.steps[0].data |= {"peer": "zzhost", "direction": "send", "each": [900.0, "zz", 405.0]}
    copy, _ = privacy.anonymise(found, Options())
    assert copy.diagnostic.steps[0].data["direction"] == "send" and "zz" not in repr(copy.diagnostic)
    speed(iperf([900, 940, 405]), ways=("send",))
    report = measures(site.ws, anonymous=True)
    assert column(table(report, "summary", "measurements"), "mbps") == ["748 Mbit/s"]
    figure, = (b for b in part(report, "summary").blocks if isinstance(b, Figure))
    assert column(figure.table, "send") == ["900", "940", "405"]
    for fmt in AUDIT:
        assert not ORIGINALS.search(text_of(write(site.ws, fmt, "support", anonymous=True))), fmt


@pytest.mark.parametrize(("high", "count", "expected"), [
    (940, 3, [0, 500, 1000]), (26.2, 3, [0, 10, 20, 30]), (60, 3, [0, 20, 40, 60]), (0.31, 3, [0, 0.2, 0.4]),
    (0, 3, [0, 0.5, 1]), (1000, 3, [0, 500, 1000]), (3, 3, [0, 1, 2, 3])])
def test_the_graduations_of_a_chart_are_round_and_cover_its_values(high, count, expected):
    assert chart.graduations(high, count) == pytest.approx(expected)


# Anonymous copies

ORIGINALS = re.compile(r"zz[a-z0-9]|192\.168\.42|10\.9\.0\.|203\.0\.113|AB:?CD|abababab|07:13:42|\bDoe\b", re.I)


@pytest.mark.parametrize("fmt", [*AUDIT, *MAPS])
def test_no_original_value_remains_in_an_anonymous_copy(site, fmt):
    diagnose(site.ws)
    options = {"title": "Audit of zzcompany head office", "author": "zzJane Doe",
               "comment": "For zzJane Doe: look at zznas (192.168.42.10) and at 203.0.113.9. Mrs Doe agrees."}
    assert len(ORIGINALS.findall(text_of(write(site.ws, fmt, **(options if fmt in AUDIT else {}))))) > 8
    text = text_of(write(site.ws, fmt, anonymous=True, **(options if fmt in AUDIT else {})))
    assert not (found := ORIGINALS.search(text)), text[max(0, found.start() - 80):found.end() + 40]
    assert "Anonymous network" in text or fmt == "graphml"
    if fmt in AUDIT:
        assert "device-0" in text
        assert not ORIGINALS.search(text_of(write(site.ws, fmt, "support", anonymous=True)))


def test_an_anonymous_copy_stays_useful(site):
    report = content(site.ws, anonymous=True)
    text = text_of(write(site.ws, "md", anonymous=True)).replace("\\", "")
    devices = table(report, "inventory", "devices")
    names = column(devices, "name")
    assert names == [f"device-{n:02}" for n in range(1, 6)] and len(set(column(devices, "address"))) == 5
    # Makers, products and versions stay, even a version that looks like an address.
    for kept in ("Synology", "OpenSSH 9.2p1", "MikroTik RouterOS 6.49", "CVE-2026-0102", "10.12.91.2", "7.94SVN"):
        assert kept in text, kept
    system = next(s for s in column(devices, "system") if s.startswith("Synology"))
    nas = next(r for r in devices.rows if "Synology" in plain(r.cells[5]))
    assert system.startswith(f"Synology DSM {plain(nas.cells[2])}")         # One address, wherever it is written.
    hardware = {h[:8] for h in column(devices, "hardware") if h}
    assert hardware == {ROUTER[:8], NAS[:8], PRINTER[:8]}                   # The prefix of the maker stays.
    assert "Anonymous copy" in column(table(report, "limitations", "limits"), "subject")
    assert "nmap -Pn -p 1-1000" in text


def named(name, ip, **values):
    now = iso(START)
    found = {"hostname": name, **{k.replace("__", "."): v for k, v in values.items()}}
    return Device(f"id-{ip}", now, now, addresses=[Address(ip, "", now, now)], values={
        k: Value(v, Level.HIGH, 85, "dns", "ptr", now) for k, v in found.items()})


def test_an_ordinary_word_is_not_the_name_of_a_device():
    devices = [named("10.0.0.5", "10.0.0.5", os="Windows 10 22H2"), named("gateway", "10.0.0.1", role="gateway"),
               named("nas.lab.test", "10.0.0.7", os="pfSense 2.7.2"), named("pfsense", "10.0.0.8"),
               named("acme-gate", "10.0.0.9"), named("server-01", "10.0.0.10")]
    mask = privacy.Mask(Records("", "HTTP office of UBX", "", iso(START), devices=devices))
    copies = [{k: v.value for k, v in mask.device(d).values.items()} for d in devices]
    assert [c["hostname"] for c in copies] == [f"device-{n:02}" for n in range(1, 7)]
    assert copies[0]["os"] == "Windows 10 22H2" and copies[1]["role"] == "gateway"
    assert copies[2]["os"] == "pfSense 2.7.2"
    for text, expected in {
            "The gateway does not answer.": "The gateway does not answer.",
            "acme-gate does not answer.": "device-05 does not answer.",
            "Server-01-backup on Office 365, HTTP 1.1": "device-06-backup on Office 365, HTTP 1.1",
            "UBX-Portal/1.0": "site-01-Portal/1.0", "nas.other.example": "name-01", "nas.local": "device-03",
            "Mask 255.255.254.0": "Mask 255.255.254.0",
            "id 550e8400-e29b-41d4-a716-446655440000": "id identifier-01"}.items():
        assert mask.rewrite(text, "place") == expected
    # A number that nobody knows is the version of a program, even when another one was read before.
    assert [mask.rewrite(x, "version") for x in ("9.8.7.6", "9.8.7.5")] == ["9.8.7.6", "9.8.7.5"]
    assert [mask.rewrite(x, "keep") for x in ("9.8.7.6", "9.8.7.5")] == ["number-01", "number-02"]
    assert mask.typed('The "blue" room, UBX') == 'The "blue" room, site-01'
    assert mask.rewrite('unknown host "blue"', "place") == 'unknown host "name-02"'


def test_the_sentences_of_a_diagnostic_stay_useful_in_an_anonymous_copy():
    mask = privacy.Mask(Records("", "x", "", iso(START), devices=[named("gw.lan", "10.0.0.1")]))
    for text, values, expected in (
            ("{server} gives the mask {mask}, and this computer uses {own}.", {
                "server": "10.0.0.1", "mask": "255.255.0.0", "own": "255.255.255.0"},
             "10.0.1.1 gives the mask 255.255.0.0, and this computer uses 255.255.255.0."),
            ("The packets turn in circles between {routers}.", {"routers": "10.0.0.1, 10.0.0.2"},
             "The packets turn in circles between 10.0.1.1, 10.0.1.2."),
            ("{setting}: {after}, expected {before}.", {"setting": "DNS", "after": "10.0.0.1", "before": "10.0.0.9"},
             "DNS: 10.0.1.1, expected 10.0.1.3.")):
        assert str(mask.message(say(text, **values))) == expected


def test_the_words_of_a_person_or_a_place_are_hidden_wherever_they_are_written():
    """A model, a header or a message of the system can repeat them, often without accents or glued together."""
    devices = [named("nas-01.fiduciaire.example", "10.0.0.5", owner="Jean-Pierre Müller",
                     location="Rue du Lac, Sion", model="DS920+ de Jean-Pierre",
                     http__server="Linux/3.10 JeanPierre/1.0 (jpmueller, MULLER)"),
               named("phone", "10.0.0.6", alias="iPhone of Sandra", os="iPhone OS 17.2", contact="ops@example.net")]
    devices[0].tags = ("compta",)
    devices[0].values["nic_vendor"] = Value("Rochat Systems", Level.CONFIRMED, 100, "ieee", "registry", iso(START))
    devices[1].services = [Service("tcp", 443, PortState.OPEN, "https", tls={"certificate": {
        "subject": "CN=portal, OU=IT, O=Étude Rochat", "names": ["portal"]}})]
    found = Records("", "Audit 2026", "Office of Fribourg, second visit", iso(START), devices=devices,
                    runs=[Run(1, "", "scan", "", "completed", iso(START), None, notices=[
                        say("{name} did not answer.", name="srv-wiki.fiduciaire.example"),
                        say("The computer srv-wiki of Müller in Fribourg stopped, as srv-compta did.")])])
    mask = privacy.Mask(found)
    copy = mask.records(found)
    first, second = ({k: v.value for k, v in d.values.items()} for d in copy.devices)
    assert first["model"] == "DS920+ de person-01"
    assert first["http.server"] == "Linux/3.10 person-01/1.0 (person-01, person-01)"
    assert (second["os"], first["nic_vendor"]) == ("iPhone OS 17.2", "Rochat Systems")      # Public names.
    text = str(copy.runs[0].notices[1])
    assert not re.search("wiki|ller|ribourg|compta", text) and text.startswith("The computer name-0")
    for text, hidden in {"Nginx of Sandra": "Sandra", "Portal Etude Rochat": "Etude", "lac-gw/1.0 Sion": "Sion",
                         "mueller.local": "mueller", "Müller-App/2": "ller"}.items():
        assert hidden not in mask.rewrite(text, "keep"), text
    # Ordinary words stay, even when they are close to a name.
    for text in ("Apache/2.4 (Debian)", "Microsoft Office", "The second visit of the office", "IT team", "OS X"):
        assert mask.rewrite(text, "place") == text


def test_the_arguments_of_nmap_only_keep_public_words():
    mask = privacy.Mask(Records("", "x", "", iso(START)))
    folder = r"C:\Users\jdoe\OneDrive - Acme SA\Tools\nmap"
    assert mask.command(rf"{folder}\nmap.exe --datadir {folder} --privileged -sS -p T:22,80 -n -iL - -oX -") == (
        "nmap --privileged -sS -p T:22,80 -n -iL - -oX -")
    assert mask.command("/opt/acme/nmap -sSV -T4 -p- --script=ssl-cert,acme-check --script default,ssh-hostkey "
                        f"--top-ports=100 -oN {folder}\\of acme.txt 192.168.9.0/24 www.acme.example") == (
        "nmap -sSV -T4 -p- --script=text-01 --script default,ssh-hostkey --top-ports=100 -oN text-02 - text-03 "
        "10.0.0.0/24 text-04")
    assert mask.command("nmap acme.example") == "nmap"


def test_a_pseudonym_is_the_same_in_every_part_and_in_every_format(site):
    pages = {fmt: text_of(write(site.ws, fmt, anonymous=True)) for fmt in ("json", "html", "graphml")}
    data = json.loads(pages["json"])
    devices = {d["id"]: d for d in data["inventory"]["devices"]}
    nas = next(d for d in devices.values() if any(a["mac"].startswith(NAS[:8]) for a in d["addresses"]))
    address = nas["addresses"][0]["ip"]
    assert nas["id"] == nas["name"] and address in pages["html"] and address in pages["graphml"]
    found = next(f for f in data["inventory"]["findings"] if f["service"] == "tcp/443")
    assert found["device"] == nas["id"]
    subject = next(s["tls"]["certificate"]["subject"] for s in nas["services"] if s["tls"])
    assert re.fullmatch(r"subject-\d+", subject) and subject in pages["html"]


# Fields that can keep a text which nobody knows. The others only show pseudonyms.
DATES = re.compile(r"(^|_)at$|_seen$|_since$|^(not_after|not_before|published|modified|imported|date|kev)$")
OWN_WORDS = {      # Written by the program itself. A sentence is a template, its values are other fields.
    "values/*/source", "values/*/method", "values/maker.type/value", "values/nic.role/value", "values/role/value",
    "values/type/value", "values/criticality/value", "services/source", "services/method", "services/proto",
    "services/tls/source", "services/tls/trust", "services/details/http_auth", "text", "kind", "profile", "status",
    "scenario", "id", "rule", "service", "source", "method", "ports", "reach", "policies", "evidence", "vantage",
    "ip", "mac", "server", "addresses", "gateways", "dns", "error"}
PUBLIC = {         # Protocols, products, makers and public data.
    "values/vendor/value", "values/nic_vendor/value", "values/os/value", "values/firmware/value", "services/name",
    "services/product", "services/version", "services/tls/versions", "services/tls/certificate/key",
    "values/http.server/value", "subtitle", "product", "software", "version", "protocol", "cve", "cvss_version",
    "condition", "description", "fixed", "ransomware", "reference", "subject"}


def marked(value, wanted, path="", seen=None, text="qxqx 7"):
    """The same records, where every text of the chosen fields is replaced, even when it is empty."""
    if isinstance(value, str) and not isinstance(value, Enum):
        if seen is not None:
            seen.add(path)
        return text if path in wanted else value
    if isinstance(value, dict):
        by_number = path in ("graph/nodes", "reach", "ports")       # Their keys are identifiers, not fields.
        return {k: marked(v, wanted, path if by_number else f"{path}/{k}", seen, text) for k, v in value.items()}
    if isinstance(value, (list, tuple, set)):
        return type(value)(marked(v, wanted, path, seen, text) for v in value)
    if is_dataclass(value) and not isinstance(value, AddressSet):
        return replace(value, **{f.name: marked(getattr(value, f.name), wanted, f"{path}/{f.name}".strip("/"), seen,
                                                text) for f in fields(value) if f.init})
    return value


def test_a_text_is_hidden_in_every_field_that_is_not_known_to_be_harmless(site):
    diagnose(site.ws)
    found = collect(site.ws, "audit", Options(), Cancel())
    found.diagnostic = collect(site.ws, "support", Options(), Cancel()).diagnostic
    seen = set()
    marked(found, (), seen=seen)
    # Identifiers and addresses hold the records together, and the claims of a value never leave it. The devices
    # of the graph are the ones of the inventory.
    held = re.compile(r"/raw_evidence$|^(devices|gone)/(id|addresses/ip)$|^graph/(edges/[ab]|nodes/device/.*)$|"
                      r"^(blind|coverage/devices|runs/coverage/probed)$")
    seen = {path for path in seen if not held.search(path)}
    kept = {p for p in seen if "qxqx" in repr(privacy.anonymise(marked(found, {p}), Options())[0])}
    unexpected = set()
    for path in kept:
        *_start, name = path.split("/")
        short = re.sub(r"^(devices|gone)/", "", path)
        general = re.sub(r"^values/[^/]+/(source|method)$", r"values/*/\1", short)
        if not DATES.search(name) and not {name if short == path else "", short, general} & (OWN_WORDS | PUBLIC):
            unexpected.add(path)
    assert not unexpected
    assert len(seen) > 200
    for path in ("devices/values/serial/value", "devices/values/zzinvented.attribute/value",
                 "devices/services/extra", "devices/tags", "runs/label", "findings/note", "diagnostic/target",
                 "links/note"):
        assert path in seen - kept


def test_no_field_can_change_the_structure_of_a_document(site):
    """The same hostile text everywhere, except in the few fields that hold the records together."""
    diagnose(site.ws)
    text = "=cmd|x'\"><img src=x onerror=alert(1)></title></style><script>1</script>](javascript:x)|`*\n# zztitle"
    held = re.compile(r"(^|/)(at|started_at|finished_at|raw_evidence|probed|id|ip|ports|reach|blind|a|b)$|"
                      r"^coverage/devices$|^graph/nodes/kind$")
    for kind, builder in (("audit", audit), ("support", support)):
        found, seen = collect(site.ws, kind, Options(), Cancel()), set()
        marked(found, (), seen=seen)
        changed = marked(found, {p for p in seen if not held.search(p)}, text=text)
        report = builder.build(changed, Options(title=text, author=text, comment=text), Cancel())
        source = html.render(report, "html", Cancel()).decode()
        page = Page(source)
        assert not page.tags & {"script", "img", "iframe", "object", "link", "form", "base", "embed"}, kind
        assert all(link.startswith(("#", "https://")) for link in page.links)
        assert source.count("</title>") == source.count("<title>") and source.count("</style>") == 1
        assert sum("zztitle" in x for x in page.text) > 30
        for line in markdown.render(report, "md", Cancel()).decode().split("\n"):
            free = re.sub(r"\\.", "", line.replace("<br>", ""))
            assert not re.match(r"#+ zztitle", free) and not re.search(r"\]\((?!<https://)", free), line
            assert "<" not in re.sub(r"\]\(<https://[^<>]+>\)", "", free), line
        path = site.ws.directory / "fields.csv"
        path.write_bytes(data.render(report, "csv", Cancel()))
        cells = [c for rows in tables_of(path).values() for row in rows for c in row]
        assert not [c for c in cells if c.lstrip()[:1] in "=+@" and c.strip()]
        json.loads(data.render(report, "json", Cancel()))
        if kind == "audit":
            for fmt in MAPS:
                root = ET.fromstring(drawing.render(changed, fmt))
                assert not [e for e in root.iter() if e.tag.endswith(("script", "image", "foreignObject"))]


def test_a_new_field_of_an_imported_service_is_hidden(site):
    found = collect(site.ws, "audit", Options(), Cancel())
    nas = next(d for d in found.devices if d.title == "zzmain storage")
    service = next(s for s in nas.services if s.port == 443)
    texts = {"extra": "qxqx", "tunnel": "qxqx", "source": "import", "method": "qxqx.json", "name": "qxqx",
             "details": {"banner": "qxqx", "http_title": "qxqx", "new": "qxqx"}, "cpe": ("cpe:/a:qxqx",),
             "tls": {"certificate": {"subject": "qxqx", "names": ["qxqx"], "new": "qxqx"}, "new": "qxqx"}}
    changed = replace(nas, services=[replace(service, **texts)], tags=("qxqx",), presence_note="qxqx")
    copy, _ = privacy.anonymise(replace(found, devices=[changed if d is nas else d for d in found.devices]),
                                Options())
    device = next(d for d in copy.devices if d.tags)
    assert "qxqx" not in repr(device)


def test_the_anonymisation_can_be_stopped(site):
    found = collect(site.ws, "audit", Options(), Cancel())
    with pytest.raises(StopScan):
        privacy.anonymise(found, Options(), Late(2))


def test_what_a_file_brought_is_trusted_less_than_an_observation():
    assert privacy._origin("import", "zzinventory.csv") == ("import", "")
    assert privacy._origin("zzscanner", "zzmethod, imported") == ("import", "inventory, imported")
    assert privacy._origin("dns", "ptr, imported") == ("dns", "ptr, imported")
    assert privacy._origin("nmap", "smb-os-discovery") == ("nmap", "smb-os-discovery")


def test_the_new_addresses_keep_the_structure_and_nothing_else():
    chance = random.Random(5)
    for _round in range(60):
        networks = {ip_network((chance.randint(1 << 24, 126 << 24), chance.randint(12, 29)), strict=False)
                    for _ in range(6)}
        networks |= {next(n.subnets(new_prefix=30)) for n in list(networks)[:2]}
        addresses = {n[chance.randrange(1, min(n.num_addresses, 4000))] for n in networks for _ in range(4)}
        plan = Plan(networks, addresses)
        new = {a: plan.address(a) for a in addresses}
        assert len(set(new.values())) == len(addresses) and not set(new.values()) & addresses
        for a, b in new.items():
            for n in networks:
                assert (a in n) == (b in plan.network(n)) and plan.network(n).prefixlen == n.prefixlen
    plan = Plan([ip_network("10.0.0.0/8"), ip_network("10.1.0.0/16")], [ip_address("10.1.2.3")])
    assert plan.network(ip_network("10.1.0.0/16")).subnet_of(plan.network(ip_network("10.0.0.0/8")))
    assert str(plan.address(ip_address("127.0.0.1"))) == "127.0.0.1"
    assert ip_address(str(plan.address(ip_address("8.8.8.8")))) in ip_network("198.18.0.0/15")
    assert plan.address(ip_address("fe80::1234:5678")).is_link_local
    assert plan.address(ip_address("2a02:1205::5")) in ip_network("2001:db8::/32")


def test_the_addresses_of_a_network_met_late_stay_together():
    plan = Plan([], [])
    late = [plan.address(ip_address(f"192.168.42.{n}")) for n in (11, 12, 13)]
    assert len(set(late)) == 3 and len({ip_network(f"{a}/24", strict=False) for a in late}) == 1
    assert plan.address(ip_address("192.168.43.11")) not in ip_network(f"{late[0]}/24", strict=False)
    inside = plan.network(ip_network("192.168.42.0/24"))
    assert late[0] in inside and plan.address(ip_address("192.168.42.0")) == inside.network_address
    assert plan.address(ip_address("192.168.42.255")) == inside.broadcast_address
    plan = Plan([], [], [ip_address("10.0.0.5"), ip_address("10.0.1.5")])       # Both first blocks are real.
    assert plan.network(ip_network("10.0.0.0/24")) == ip_network("10.0.2.0/24")
    # Masks are not addresses of anybody.
    for mask in ("255.255.255.0", "255.255.254.0", "0.0.0.255", "0.0.0.0", "255.255.255.255"):
        assert str(plan.address(ip_address(mask))) == mask


def test_a_diagnostic_report_and_its_headings_stay_in_the_chosen_language(site, monkeypatch):
    diagnose(site.ws)
    monkeypatch.setitem(i18n._state, "texts", {"Diagnostic report": "Rapport de diagnostic", "Problem": "Problème",
                                               "The service is stopped.": "Le service est arrêté."})
    monkeypatch.setitem(i18n._state, "language", "fr")
    page = write(site.ws, "html", "support").read_text("utf-8")
    assert '<html lang="fr">' in page and "<h1>Rapport de diagnostic</h1>" in page
    assert "Problème" in page and "Le service est arrêté." in page


def test_a_very_long_name_is_complete_once_and_shortened_elsewhere(t):
    name = "segment." * 30 + "example"
    t.run(t.host("192.168.42.10", None, name, tested="1-1000", services=[t.tcp(23, "telnet")]))
    evaluate(t.ws)
    report = content(t.ws)
    assert column(table(report, "inventory", "devices"), "name") == [name]
    for part_id, table_id, where in (("general", "first", "devices"), ("services", "services", "where"),
                                     ("evidence", "evidence", "device"), ("recommendations", "actions", "where")):
        shown = column(table(report, part_id, table_id), where)[0]
        assert shown.startswith("segment.segment.") and "…" in shown and len(shown) < 75, part_id
    found = table(report, "annexes", "attributes")
    assert {plain(r.cells[0]) for r in found.rows} == {name}
    line = json.loads(write(t.ws, "json").read_bytes())["inventory"]["devices"][0]
    assert line["name"] == name


def test_headings_have_unique_anchors(site):
    report = content(site.ws)
    anchors = [b.anchor for s in report.sections for b in s.blocks if isinstance(b, Heading) and b.anchor]
    assert len(anchors) == len(set(anchors)) and set(anchors) <= report.anchors
