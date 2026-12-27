"""Files that enter and leave a workspace: genuine, damaged and hostile ones."""
from __future__ import annotations

import csv
import io
import json
import os
import random
import re
import socket
import sqlite3
import subprocess
import sys
import time
import xml.etree.ElementTree as ET
import zipfile
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_interface
from pathlib import Path
from types import SimpleNamespace
from xml.sax.saxutils import quoteattr
from zoneinfo import ZoneInfo

import pytest

from ruxnetmap import config, interop
from ruxnetmap.audit.engine import evaluate
from ruxnetmap.core import i18n
from ruxnetmap.core.errors import ImportRejected, RuxError, StopScan
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.model import HostRecord, Level, LinkFact, PortState
from ruxnetmap.core.query import QueryError
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import iso
from ruxnetmap.history.compare import compare
from ruxnetmap.history.document import build
from ruxnetmap.interop import EXPORTS, IMPORTS, load, recognise, save
from ruxnetmap.interop.intake import Entry, Intake
from ruxnetmap.interop.source import Source
from ruxnetmap.interop.table import type_of
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces
from scenario import START, Timeline

FIXTURES = Path(__file__).with_name("fixtures")
NAS, PRINTER, CAMERA, SWITCH = ("00:11:32:AA:BB:CC", "3C:D9:2B:00:00:30", "44:19:B6:00:00:31", "48:8F:5A:00:00:01")
FILES = {
    "nmap-lab-tcp.xml": "nmap", "rux1-report.json": "rux1", "rux1-report.csv": "rux1",
    "netbox-devices.csv": "netbox", "netbox-devices.json": "netbox", "netbox-addresses-fr.csv": "netbox",
    "netbox-addresses.json": "netbox", "devices-fr.csv": "csv"}
HOSTILE = '=A1|<script>alert(1)</script>[x](http://evil.test)`*_"\\'


@pytest.fixture
def make(tmp_path):
    """Workspaces that know 192.168.42.0/24 unless told otherwise."""
    found = []

    def create(*networks):
        ws = Workspaces(tmp_path / f"home-{len(found)}").create(
            "Site", scope=[ScopeEntry.parse(n) for n in networks or ("192.168.42.0/24",)])
        found.append(ws)
        return ws
    yield create
    for ws in found:
        ws.close()


@pytest.fixture
def ws(make):
    return make()


@pytest.fixture
def put(tmp_path):
    """Files written twenty days after the first scan of a `Timeline`."""
    def write(name, content):
        path = tmp_path / name
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
        os.utime(path, (START.timestamp() + 20 * 86_400,) * 2)
        return path
    return write


def said(result):
    return [str(n) for n in result.notices]


def by_name(ws):
    return {d.title: d for d in ws.inventory.devices()}


def facts(device, source="import"):
    return {name: value.value for name, value in device.values.items() if value.source == source}


def summary(device):
    """What a round trip must keep."""
    return (device.title, device.type, tuple(device.ips), tuple(device.macs),
            tuple((s.key, s.state, s.name, s.product, s.version) for s in device.services))


# Recognition

@pytest.mark.parametrize("name, kind", FILES.items())
def test_a_format_is_recognised_from_its_content(put, name, kind):
    content = (FIXTURES / name).read_bytes()
    for misleading in ("file", "file.csv", "file.json", "file.xml"):
        assert recognise(put(misleading, content)) == kind


@pytest.mark.parametrize("content, advice", [
    (b"", "is empty"), (b"PK\x03\x04" + b"\0" * 60, "Save the sheet as CSV"), (b"\x1f\x8b\x08\0\0\0", "Extract it"),
    (b"<html><body>192.168.42.1</body></html>", "was not recognised"), (b'{"hosts": []}', "was not recognised"),
    (b"[1, 2]", "was not recognised"), (b"The address of the printer changed.\n", "was not recognised"),
    (b'{"format": ', "is not valid JSON at line 1"),
    (b"SQLite format 3\0" + b"\0" * 200, "is not a database of Rux"),
    (b"\x89PNG\r\n\x1a\n\0\0", "was not recognised"),
    (b"Name;IP\nnas\0;192.168.42.9\n", "was not recognised")])
def test_an_unknown_file_is_refused_with_advice(put, content, advice):
    with pytest.raises(ImportRejected, match=re.escape(advice)):
        recognise(put("file", content))


def test_what_is_not_a_readable_file_is_refused(tmp_path, ws):
    with pytest.raises(ImportRejected, match="cannot be read"):
        recognise(tmp_path / "missing.xml")
    with pytest.raises(ImportRejected, match="is not a file"):
        recognise(tmp_path)
    with pytest.raises(ImportRejected, match="is not an import format"):
        load(ws, tmp_path, kind="excel")


def test_a_declared_size_is_checked_before_the_content(tmp_path, ws):
    path = tmp_path / "huge"
    with path.open("wb") as file:
        file.write(b'{"format": "rux-netmap-inventory", ')
        file.truncate(config.MAX_IMPORT_BYTES + 1)
    with pytest.raises(ImportRejected, match="larger than the accepted limit"):
        load(ws, path, kind="inventory")
    with path.open("r+b") as file:
        file.truncate(config.MAX_XML_BYTES + 1)
    with pytest.raises(ImportRejected, match="larger than the accepted limit"):
        load(ws, path, kind="nmap")


@pytest.mark.parametrize("stamp", [0, 1, 315_532_800], ids=["none", "1970", "1980"])
def test_the_absurd_date_of_a_file_is_not_the_date_of_a_device(ws, put, stamp):
    """Archives and images made to be reproducible give such a date to every file."""
    path = put("list.csv", "Name;IP\nnas;192.168.42.9\n")
    os.utime(path, (stamp, stamp))
    load(ws, path)
    device, = ws.inventory.devices()
    assert device.first_seen > "2026" and device.last_seen <= iso(datetime.now(UTC))


@pytest.mark.parametrize("name", ["nmap-lab-tcp.xml", "devices-fr.csv", "netbox-devices.json"])
def test_a_disk_that_fails_is_a_clear_error(make, put, monkeypatch, name):
    """The first reading works, then the share or the stick disappears."""
    path, opened, calls = put(name, (FIXTURES / name).read_bytes()), Path.open, []

    def failing(self, *args, **options):
        if self != path:
            return opened(self, *args, **options)
        calls.append(self)
        if len(calls) > allowed:
            raise OSError(5, "Input/output error")
        return opened(self, *args, **options)
    monkeypatch.setattr(Path, "open", failing)
    monkeypatch.setattr(Path, "read_bytes", lambda self: self.open("rb").read())
    for allowed in range(1, 4):
        calls.clear()
        ws = make("192.168.42.0/23", "192.168.60.0/24")
        try:
            load(ws, path)
        except ImportRejected as exc:
            assert str(exc) == f'"{name}" cannot be read (Input/output error).' and not ws.runs.recent()
        else:
            assert len(calls) <= allowed
            break
    assert calls


def test_a_file_that_changes_while_it_is_read_is_refused(ws, put):
    source = Source(put("list.csv", "Name;IP\nnas;192.168.42.9\n"))
    assert source.encoding == "utf-8-sig"
    with source.path.open("ab") as file:
        file.write(b"caf\xe9;192.168.42.10\n")
    with pytest.raises(ImportRejected, match="changed while it was read"):
        list(source.rows(";"))


def test_a_table_that_cannot_be_read_is_not_called_unknown(put, monkeypatch):
    rows = b"Name;IP\n" + b"nas;192.168.42.9\n" * 5000
    with pytest.raises(ImportRejected, match="contains binary data"):
        recognise(put("list.csv", rows + b"\0"))
    with pytest.raises(ImportRejected, match="The encoding of"):
        recognise(put("list.csv", rows + b"\x81"))
    monkeypatch.setattr(Source.limit, "__defaults__", (1000,))
    with pytest.raises(ImportRejected, match="larger than the accepted limit"):
        recognise(put("list.csv", rows))


def test_another_module_adds_a_format_with_one_entry(monkeypatch, put, ws):
    def read(intake):
        record = HostRecord(ip_address("192.168.42.1"), SWITCH, "up", "snmp", seen_at="2026-06-02T08:00:00.000Z")
        record.add("hostname", "sw-01", "snmp", "sysName", 90)
        links = [LinkFact("physical", end, "name:nas-01", "lldp", "neighbour table", 95, record.seen_at)
                 for end in (f"mac:{SWITCH}", "ip:10.9.9.9")]
        return intake.store([Entry([intake.observed(record)])], links=links)
    module = SimpleNamespace(matches=lambda source: source.head.startswith(b"WALK"), load=read)
    monkeypatch.setitem(sys.modules, "walks", module)
    monkeypatch.setitem(IMPORTS, "walk", interop.ImportFormat("walk", "Walk", (".txt",), "", "walks"))
    path = put("answers", b"WALK 1.3.6.1.2.1.1.5.0 = sw-01")
    assert recognise(path) == "walk" and load(ws, path).kind == "walk"
    switch, = ws.inventory.devices()
    assert switch.title == "sw-01" and switch.values["hostname"].score == 75
    (_, link), = ws.runs.links()
    assert (link.remote, link.method, link.score) == ("name:nas-01", "neighbour table, imported", 75)


# Nmap

def report(*hosts, day=0, ports="1-1000", args="nmap -sS 192.168.42.0/24"):
    end = '<runstats><finished time="{end}" exit="success"/></runstats></nmaprun>'
    start = int(START.timestamp()) + day * 86_400
    body = "\n".join((*hosts, end)).replace("{at}", str(start + 60)).replace("{end}", str(start + 90))
    return (f'<?xml version="1.0"?>\n<!DOCTYPE nmaprun>\n<nmaprun scanner="nmap" args="{args}" start="{start}" '
            f'version="7.95">\n<scaninfo type="syn" protocol="tcp" services="{ports}"/>\n{body}')


def host(ip, *services, mac="", state="up", reason="arp-response", rest="closed", name=""):
    ports = "".join(f'<port protocol="tcp" portid="{port}"><state state="open" reason="syn-ack"/><service '
                    f'name="{what}" product="{product}" version="{version}" method="probed" conf="10"/></port>'
                    for port, what, product, version in services)
    card = f'<address addr="{mac}" addrtype="mac"/>' if mac else ""
    names = f'<hostnames><hostname name="{name}" type="PTR"/></hostnames>' if name else ""
    tested = f'<ports><extraports state="{rest}" count="998"/>{ports}</ports>' if state == "up" else ""
    return (f'<host starttime="{{at}}" endtime="{{at}}"><status state="{state}" reason="{reason}"/>'
            f'<address addr="{ip}" addrtype="ipv4"/>{card}{names}{tested}</host>')


SSH, WEB = (22, "ssh", "OpenSSH", "9.2p1"), (443, "https", "nginx", "1.24")


def test_a_report_is_replayed_with_its_dates_version_and_coverage(ws, put):
    done = load(ws, put("scan.xml", report(host("192.168.42.9", SSH, WEB, mac=NAS, name="nas-01.lan"))))
    run = ws.runs.get(done.run_id)
    assert (run.kind, run.status, run.label, run.tools) == ("import", "completed", "scan.xml", {"Nmap": "7.95"})
    assert run.started_at == iso(START) and run.finished_at == "2026-06-01T08:01:30.000Z"
    assert run.coverage["commands"] == ["nmap -sS 192.168.42.0/24"] and run.probed.count == 1
    assert len(run.options["sha256"]) == 64 and run.hosts_up == 1
    device, = ws.inventory.devices()
    assert device.presence is Presence.OBSERVED and device.last_seen == "2026-06-01T08:01:00.000Z"
    assert summary(device)[3:] == ((NAS,), (("tcp/22", PortState.OPEN, "ssh", "OpenSSH", "9.2p1"),
                                            ("tcp/443", PortState.OPEN, "https", "nginx", "1.24")))
    name, service = device.values["hostname"], device.services[0]
    assert (name.source, name.method) == ("dns", "ptr, imported")
    assert (service.source, service.method, service.score) == ("nmap", "probed, imported", 75)
    assert done.digest.snapshot and done.devices == 1 and not done.skipped and not done.notices


def test_a_report_of_masscan_is_not_attributed_to_nmap(ws, put):
    """Same format, with one element for each port and no list of the tested ones (src/out-xml.c of masscan)."""
    def found(ip, port, service=""):
        return (f'<host endtime="{{at}}"><address addr="{ip}" addrtype="ipv4"/><ports><port protocol="tcp" '
                f'portid="{port}"><state state="open" reason="syn-ack" reason_ttl="64"/>{service}</port></ports>'
                f"</host>\r\n")
    text = report(found("192.168.42.9", 443), found("192.168.42.1", 22), found("192.168.42.9", 22),
                  found("192.168.42.9", 22, '<service name="ssh" banner="SSH-2.0-OpenSSH_9.2p1"></service>'))
    text = re.sub(r"<nmaprun[^>]*>\n<scaninfo[^>]*>",
                  f'<!-- masscan v1.0 scan -->\n<nmaprun scanner="masscan" start="{int(START.timestamp())}" '
                  'version="1.0-BETA"  xmloutputversion="1.03">\n<scaninfo type="syn" protocol="tcp" />', text)
    done = load(ws, put("scan.xml", text))
    assert ws.runs.get(done.run_id).tools == {"masscan": "1.0-BETA"} and not done.notices
    assert {d.ip: [(s.key, s.source) for s in d.services] for d in ws.inventory.devices()} == {
        "192.168.42.1": [("tcp/22", "masscan")], "192.168.42.9": [("tcp/22", "masscan"), ("tcp/443", "masscan")]}


def test_closed_ports_are_only_concluded_when_the_file_proves_they_were_tested(ws, put):
    load(ws, put("a.xml", report(host("192.168.42.9", SSH, WEB, mac=NAS))))
    load(ws, put("b.xml", report(host("192.168.42.9", mac=NAS), day=1, ports="1-100")))
    states = {s.key: s.state for s in ws.inventory.devices()[0].services}
    assert states == {"tcp/22": PortState.CLOSED, "tcp/443": PortState.OPEN}


@pytest.mark.parametrize("ports", ["abc", "1-99999999", "1-1000;DROP"])
def test_a_coverage_that_cannot_be_read_proves_nothing(ws, put, ports):
    load(ws, put("a.xml", report(host("192.168.42.9", SSH, mac=NAS))))
    load(ws, put("b.xml", report(host("192.168.42.9", mac=NAS), day=1, ports=ports)))
    assert ws.inventory.devices()[0].services[0].state is PortState.OPEN


def test_an_absence_needs_a_test_of_presence_in_a_newer_file(ws, put):
    load(ws, put("a.xml", report(host("192.168.42.9", mac=NAS), host("192.168.42.30", mac=PRINTER), day=10)))

    def presence():
        return {d.ip: d.presence for d in ws.inventory.devices()}["192.168.42.9"]
    silent = host("192.168.42.9", state="down", reason="no-response")
    load(ws, put("older.xml", report(host("192.168.42.30", mac=PRINTER), silent, day=5)))
    assert presence() is Presence.OBSERVED
    assumed = host("192.168.42.9", reason="user-set", rest="filtered")       # nmap -Pn
    done = load(ws, put("assumed.xml", report(host("192.168.42.30", mac=PRINTER), assumed, day=11)))
    assert presence() is Presence.OBSERVED
    assert said(done) == ["One tested address gave no sign of life and was not added."]
    load(ws, put("newer.xml", report(host("192.168.42.30", mac=PRINTER), silent, day=12)))
    assert presence() is Presence.NOT_OBSERVED
    refused = host("192.168.42.9", state="down", reason="host-unreach")
    load(ws, put("newest.xml", report(host("192.168.42.30", mac=PRINTER), refused, day=13)))
    assert presence() is Presence.UNREACHABLE and len(ws.inventory.devices()) == 2


def test_an_interrupted_report_keeps_the_complete_devices(ws, put):
    whole = report(host("192.168.42.9", SSH, mac=NAS), host("192.168.42.30", mac=PRINTER))
    done = load(ws, put("cut.xml", whole[:whole.index("192.168.42.30")]))
    assert done.devices == 1 and "stops before its end" in said(done)[0]
    assert ws.runs.get(done.run_id).status == "interrupted"
    assert "stops before its end" in str(ws.runs.get(done.run_id).notices[0])


@pytest.mark.parametrize("change, message", [
    (lambda text: text.replace("</host>\n<runstats>", "</host>\n<\x01></runstats>"), "is damaged at line 6"),
    (lambda text: text + "\n" + text, "contains several reports"),
    (lambda text: text.replace("<runstats>", "<!--").replace("</runstats>", "-->"), "has no end"),
    (lambda text: text.replace('exit="success"', 'exit="error" errormsg="Out of memory"'), "Out of memory")])
def test_what_is_wrong_in_a_report_is_said(ws, put, change, message):
    done = load(ws, put("scan.xml", change(report(host("192.168.42.9", mac=NAS)))))
    assert done.devices == 1 and message in said(done)[0]
    assert ws.runs.get(done.run_id).status == ("completed" if "several" in message else "interrupted")


@pytest.mark.parametrize("content", [
    b"<nmaprun><host></nmaprun>", b"<nmaprun", b"<nmaprun>&x;</nmaprun>",
    b'<?xml version="1.0" encoding="unheard-of"?><nmaprun/>',
    b'<?xml version="1.0" encoding="shift_jis"?><nmaprun/>',
    b'<!DOCTYPE n [<!ENTITY a "aaaaaaaaaa">' + b"".join(
        b'<!ENTITY %c "&%c;&%c;">' % (c, c - 1, c - 1) for c in b"bcdefghij") + b"]><nmaprun args='&j;'/>",
    b"<nmaprun><host>" + b"<a>" * 5000 + b"</a>" * 5000 + b"</host></nmaprun>"])
def test_dangerous_reports_leave_nothing(ws, put, content):
    with pytest.raises(ImportRejected):
        load(ws, put("scan.xml", content))
    assert not ws.runs.recent() and not ws.inventory.devices()


@pytest.mark.parametrize("number", ["inf", "-inf", "nan", "1e999", "1e300", "-1", "", "x"])
def test_an_absurd_number_in_a_report_is_not_a_number(ws, put, number):
    up = '<state state="open" reason="syn-ack"/>'
    odd = (f'<port protocol="tcp" portid="{number}">{up}</port><port protocol="tcp" portid="22">{up}'
           f'<service name="ssh" method="probed" conf="{number}"/></port>'
           f'<extraports state="closed" count="{number}"/></ports><os><portused state="open" proto="tcp"/>'
           f'<osmatch name="Linux" accuracy="{number}"/></os><distance value="{number}"/><trace>'
           f'<hop ttl="{number}" ipaddr="192.168.42.1" rtt="{number}"/></trace><times srtt="{number}"/>')
    text = report(host("192.168.42.9", mac=NAS)).replace("</ports>", odd)
    assert load(ws, put("scan.xml", text)).devices == 1
    device, = ws.inventory.devices()
    assert [s.key for s in device.services] == ["tcp/22"] and build(ws)


def test_a_hostile_document_after_a_valid_device_is_refused_entirely(ws, put):
    text = report(host("192.168.42.9", mac=NAS), "<host>" + "<a>" * 40 + "</a>" * 40 + "</host>")
    with pytest.raises(ImportRejected, match="nested too deeply"):
        load(ws, put("scan.xml", text))
    assert not ws.runs.recent()


def test_a_report_where_nothing_answered_leaves_no_run(ws, put):
    silent = host("192.168.42.9", state="down", reason="no-response")
    for content in (report(silent), '<!DOCTYPE nmaprun SYSTEM "http://evil.test/x"><nmaprun>&x;</nmaprun>'):
        done = load(ws, put("scan.xml", content))
        assert done.run_id is None and "No device answered in this report." in said(done)
    assert not ws.runs.recent()


def stored(ws):
    """Everything this workspace wrote, with the journal of its database, and what it can show."""
    return b"".join(p.read_bytes() for p in ws.directory.rglob("*") if p.is_file()) + json.dumps(build(ws)).encode()


@pytest.mark.parametrize("given, kept", [
    (r"--script-args smbpass=Hunter2 192.168.42.9", "--script-args (hidden) 192.168.42.9"),
    (r"-script-args smbpass=Hunter2 192.168.42.9", "-script-args (hidden) 192.168.42.9"),      # accepted by Nmap
    (r"-proxies=http://admin:Hunter2@192.168.42.1:80 -v", "-proxies=(hidden) -v"),
    (r'--script-args="user=admin,pass=Hunter2 Hunter2" -v', "--script-args=(hidden) -v"),
    (r'--script-args "user=admin,pass=\"Hunter2 Hunter2\"" -v', "--script-args (hidden) -v"),
    (r'--script-args "pass=Hunter2 Hunter2 and the rest was cut\\'[:-1], "--script-args (hidden)"),
    (r"--proxies http://admin:Hunter2@192.168.42.1:80 -v", "--proxies (hidden) -v"),
    (r"--script-args-file accounts.txt", "--script-args-file accounts.txt")])
def test_an_account_given_to_nmap_is_not_kept(ws, put, given, kept):
    done = load(ws, put("scan.xml", report(host("192.168.42.9"), args="nmap " + given.replace('"', "&quot;"))))
    assert ws.runs.get(done.run_id).coverage["commands"] == [f"nmap {kept}"] and b"Hunter2" not in stored(ws)


def test_the_accounts_found_by_scripts_are_not_kept(ws, put):
    def script(name, output):
        return f'<script id="{name}" output="{output}"/>'
    scripts = "".join((script("ftp-brute", "&#xa; Accounts:&#xa; admin:Hunter2 - Valid credentials"),
                       script("site-check", "Admin credentials found -&gt; admin:Hunter2"),
                       script("ftp-syst", "STAT: vsFTPd 3.0.5"), script("dns-brute", "www.example.test"),
                       script("other-check", "No credentials found")))
    found = f"<hostscript>{script('smb-brute', 'admin:Hunter2 =&gt; Valid')}</hostscript></host>"
    text = report(host("192.168.42.9", (21, "ftp", "vsftpd", "3.0.5")))
    done = load(ws, put("scan.xml", text.replace("</port>", f"{scripts}</port>").replace("</host>", found)))
    assert said(done) == ["The results of these scripts show accounts or passwords and were not kept: ftp-brute, "
                          "site-check, smb-brute."]
    service, = ws.inventory.devices()[0].services
    assert sorted(service.details["scripts"]) == ["dns-brute", "ftp-syst", "other-check"]
    assert b"Hunter2" not in stored(ws)


# Results shown in the documentation of these scripts of Nmap.
@pytest.mark.parametrize("name, output, kept", [
    ("netbus-info", "SETUP\n  TCP-port: 12345\n  Password: Hunter2", False),
    ("ldap-novell-getpass", "Account: CN=patrik,O=cqure\n  Password: Hunter2", False),
    ("http-barracuda-dir-traversal", "Device: Firewall\nMTA SASL LDAP Password: Hunter2", False),
    ("http-coldfusion-subzero", "version: 9\nencrypted=true\npassword=Hunter2", False),
    ("http-huawei-hg5xx-vuln", "PPPoE Username:admin\nPPPoE Password:Hunter2", False),
    ("http-majordomo2-dir-traversal", "/etc/passwd was found:\nroot:$1$Hunter2:0:0:root:/root:/bin/bash", False),
    ("snmp-ios-config", "enable secret 5 $1$Hunter2\nusername admin password 0 Hunter2", False),
    ("supermicro-ipmi-conf", "ADMIN...........Hunter2", False),
    ("http-vuln-cve2010-2861", "Salt: 1329446896585\nHash: 5BAA61E4C9B93F3F0682250B6CF8331B7EE68FD8", False),
    ("http-git", "Remotes:\n  https://deploy:Hunter2@git.example.net/site", False),
    ("ms-sql-empty-password", "sa:<empty> => Login Success", False),
    ("mysql-empty-password", "root account has empty password", False),
    ("afp-serverinfo", "Password Saving Prohibited: true\nPassword Changing: false", True),
    ("allseeingeye-info", "passworded: 0\nPassword Required: No\npassword: no", True),
    ("dns-service-discovery", "80/tcp http\n  Password=0", True),
    ("http-git", "Remotes:\n  https://git.example.net/site", True),
    ("http-cisco-anyconnect", "config-hash: 7328433471719", True),
    ("smb-enum-domains", "Passwords: min length: n/a; min age: 5 days", True),
    ("ssh-auth-methods", "Supported authentication methods:\n  publickey\n  password", True),
    ("mysql-audit", "4.7: Verify Secure Password Hashes => PASS\n4.10: No blank passwords => PASS", True)])
def test_a_password_shown_by_a_script_is_not_kept(ws, put, name, output, kept):
    script = f'<script id="{name}" output={quoteattr(output, {chr(10): "&#xa;"})}/>'
    done = load(ws, put("scan.xml", report(host("192.168.42.9", WEB)).replace("</port>", f"{script}</port>")))
    service, = ws.inventory.devices()[0].services
    assert (name in service.details.get("scripts", {})) is kept and b"Hunter2" not in stored(ws)
    assert said(done) == ([] if kept else [
        f"The results of these scripts show accounts or passwords and were not kept: {name}."])


def test_impossible_dates_do_not_reach_the_inventory(ws, put):
    done = load(ws, put("scan.xml", report(host("192.168.42.9", mac=NAS), day=200_000)))
    device, = ws.inventory.devices()
    assert device.last_seen <= iso(datetime.now(UTC)) and done.devices == 1


# Perimeter and repetition

def test_the_perimeter_applies_unless_the_operator_says_otherwise(ws, put):
    path = put("scan.xml", report(host("192.168.42.9", mac=NAS), host("10.9.9.9"), host("10.9.9.10")))
    done = load(ws, path)
    assert (done.devices, done.skipped) == (1, 2)
    assert said(done) == ["2 addresses are outside the perimeter of this workspace and were not imported."]
    assert ws.runs.get(done.run_id).probed.count == 1
    assert load(ws, path, outside=True).devices == 3


def test_a_workspace_without_perimeter_keeps_nothing_and_says_why(tmp_path, put):
    ws = Workspaces(tmp_path / "bare").create("Bare")
    done = load(ws, put("scan.xml", report(host("192.168.42.9"))))
    assert (done.run_id, done.devices, done.skipped, done.digest) == (None, 0, 1, None)
    assert "has no perimeter yet" in said(done)[1] and not ws.runs.recent()
    ws.close()


def test_a_file_about_another_network_brings_none_of_its_devices(make, put):
    ws, path = make("10.1.1.0/24"), FIXTURES / "devices-fr.csv"
    done = load(ws, path)
    assert (done.run_id, done.devices, done.skipped) == (None, 0, 5) and not ws.inventory.devices()
    assert said(done)[1:] == [
        "4 addresses are outside the perimeter of this workspace and were not imported.",
        "One device without IP address was left out with them: nothing shows that it is on this network."]
    assert load(ws, path, outside=True).devices == 4
    # The card of a device whose addresses are elsewhere is elsewhere too.
    ws = make()
    load(ws, put("site.json", json.dumps(document(item(1, ("10.9.9.9", NAS), ("", CAMERA), name="far"),
                                                  item(2, ("192.168.42.9", ""), name="near")))))
    assert [d.title for d in ws.inventory.devices()] == ["near"]


@pytest.mark.parametrize("name", ["nmap-lab-tcp.xml", "rux1-report.json", "rux1-report.csv", "netbox-devices.csv",
                                  "netbox-addresses-fr.csv", "netbox-addresses.json", "devices-fr.csv"])
def test_the_same_file_twice_changes_nothing(make, name):
    ws = make("192.168.42.0/23", "192.168.60.0/24")
    first = load(ws, FIXTURES / name)
    before = [summary(d) for d in ws.inventory.devices()], len(ws.inventory.changes())
    second = load(ws, FIXTURES / name)
    assert second.devices == first.devices > 0 and not second.digest.summary.new
    assert ([summary(d) for d in ws.inventory.devices()], len(ws.inventory.changes())) == before


# Inventory document

@pytest.fixture
def site(ws):
    """An inventory with most of what a document can hold."""
    t = Timeline(ws)
    certificate = {"source": "tls", "versions": ["TLSv1.2"], "certificate": {
        "subject": "CN=nas-01", "names": ["nas-01"], "sha256": "ab" * 32, "bits": 1024, "key": "RSA",
        "not_before": "2026-01-01T00:00:00.000Z", "not_after": "2027-01-01T00:00:00.000Z"}}
    t.run(t.host("192.168.42.1", SWITCH, "gw.lan", role="gateway", services=[t.tcp(22, "ssh")]),
          t.host("192.168.42.9", NAS, "nas-01.lan", model="DS920+", os="Synology DSM 7.2", services=[
              t.tcp(443, "https", "nginx", "1.24", tls=certificate), t.tcp(23, "telnet")]),
          t.host("192.168.42.77", None, "badge.lan"), vantage="192.168.42.20/24")
    t.run(t.host("192.168.42.1", SWITCH, "gw.lan"), t.host("192.168.42.9", NAS, "nas-01.lan"),
          t.host("192.168.42.77", None, "badge.lan"),
          t.host("192.168.42.30", PRINTER, "prn.lan", services=[t.tcp(9100, "jetdirect", "HP LaserJet")]))
    known = by_name(ws)
    ws.inventory.set_manual(known["badge.lan"].id, "type", "iot")
    ws.inventory.set_manual(known["badge.lan"].id, "alias", "Badge reader")
    ws.inventory.set_manual(known["nas-01.lan"].id, "location", "Server room")
    ws.inventory.set_manual(known["nas-01.lan"].id, "approved", "yes")
    ws.inventory.set_tags(known["nas-01.lan"].id, ["backup"])
    ws.inventory.add_link(known["gw.lan"].id, known["nas-01.lan"].id, a_port="Gi1", note="Blue cable")
    return t


def test_an_exported_inventory_gives_the_same_devices_elsewhere(site, make, tmp_path):
    path = save(site.ws, tmp_path / "site.json", "json")
    other = make()
    done = load(other, path)
    assert done.kind == "inventory" and done.devices == 4 and not done.skipped
    assert sorted(map(summary, other.inventory.devices())) == sorted(map(summary, site.ws.inventory.devices()))
    here, there = by_name(site.ws)["nas-01.lan"], by_name(other)["nas-01.lan"]
    assert (there.first_seen, there.tags, there.get("location")) == (here.first_seen, ("backup",), "Server room")
    assert there.services[1].first_seen == here.services[1].first_seen
    assert there.presence is Presence.UNVERIFIED and there.values["os"].source == "test"
    link, = other.inventory.manual_links()
    assert (link.a, link.b, link.a_port, link.note) == (by_name(other)["gw.lan"].id, there.id, "Gi1", "Blue cable")
    evaluate(site.ws)
    known = [{(f.rule, f.service) for f in w.findings.select(open_only=True)} for w in (site.ws, other)]
    assert known[0] - {("unapproved", "")} == known[1] and ("tls-weak-key", "tcp/443") in known[1]
    assert {d.status for d in compare(build(site.ws), build(other)).devices} == {"changed"}
    again = load(other, path)
    assert not again.digest.summary.new and len(other.inventory.manual_links()) == 1
    assert [c.kind for c in other.inventory.changes(kinds=("device.new", "device.merged"))] == ["device.new"] * 4


def test_nobody_verified_an_imported_value(site, make, tmp_path):
    other = make()
    load(other, save(site.ws, tmp_path / "site.json", "json"))
    for device in other.inventory.devices():
        observed = [v for name, v in device.values.items() if v.source not in ("ieee", "rules", "operator")]
        assert observed and all(v.score <= 75 and v.level is Level.PROBABLE for v in observed)
        assert all(v.method.endswith(", imported") for v in observed)
        assert all(s.score <= 75 for s in device.services)


def test_an_imported_inventory_keeps_the_date_of_its_last_scan(site, make, tmp_path):
    """The date of the export is not the date of an observation."""
    ws, other = site.ws, make()
    done = load(other, save(ws, tmp_path / "site.json", "json"))
    scan, run = ws.runs.recent()[0], other.runs.get(done.run_id)
    assert (run.started_at, run.finished_at) == (scan.started_at, scan.finished_at) != ("", "")
    site.run(site.host("192.168.42.1", SWITCH, "gw.lan"), vantage="192.168.42.20/24")
    other = make()
    load(other, save(ws, tmp_path / "site.json", "json"))
    for w in (ws, other):
        index = archive(save(w, tmp_path / "p.zip", "markdown"))["index.md"]
        assert "Last scan: 2026-06-03 08:00 UTC, seen from `192.168.42.20/24`." in index
        assert "2026-06-03 08:00 UTC" in save(w, tmp_path / "m.svg", "svg").read_text()


def test_a_service_stays_on_the_address_where_it_was_seen(make, tmp_path):
    ws = make()
    t = Timeline(ws)
    # A router with a card on two networks, whose administration only answers on the second one.
    t.run(t.host("192.168.42.1", SWITCH, "gw.lan", services=[t.tcp(22, "ssh")]),
          t.host("192.168.42.65", SWITCH, "gw.lan", services=[t.tcp(22, "ssh"), t.tcp(8443, "https")]))

    def places(ws):
        device, = ws.inventory.devices()
        return {s.key: s.addresses for s in device.services}
    known = {"tcp/22": ("192.168.42.1", "192.168.42.65"), "tcp/8443": ("192.168.42.65",)}
    assert places(ws) == known
    path = save(ws, tmp_path / "site.json", "json")
    other = make()
    load(other, path)
    assert places(other) == known
    # What was seen on an address that is left out is left out with it.
    near = make("192.168.42.0/26")
    load(near, path)
    assert places(near) == {"tcp/22": ("192.168.42.1",)}


def test_a_device_that_changed_address_keeps_its_services(ws, make, tmp_path):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas", services=[t.tcp(443, "https")]))
    t.run(t.host("192.168.42.50", NAS, "nas"))
    other = make()
    load(other, save(ws, tmp_path / "site.json", "json"))
    device, = other.inventory.devices()
    assert device.ips == ["192.168.42.50"] and [s.key for s in device.services] == ["tcp/443"]


def test_the_closed_ports_of_an_inventory_are_left_out(ws, put):
    """The document does not say when they were closed, so it closes nothing here."""
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", None, services=[t.tcp(80, "http")]))
    services = [{"port": port, "state": state, "name": "x", "last_seen": "2026-06-11T08:00:00.000Z"}
                for port, state in ((22, "open"), (80, "closed"), (81, "filtered"), (161, "open|filtered"))]
    done = load(ws, put("site.json", json.dumps(document(item(1, ("192.168.42.9", ""), services=services)))))
    assert [(s.key, s.state) for s in ws.inventory.devices()[0].services] == [
        ("tcp/22", PortState.OPEN), ("tcp/80", PortState.OPEN), ("tcp/161", PortState.OPEN_FILTERED)]
    assert not ws.inventory.changes(kinds=("service.closed",))
    assert said(done) == ["2 ports that are not open any more in the other workspace were left out."]


def test_the_new_findings_of_an_import_are_counted_once(site, make, tmp_path):
    other = make()
    done = load(other, save(site.ws, tmp_path / "site.json", "json"))
    found = other.findings.select(open_only=True)
    assert done.digest.findings["new"] == done.digest.findings["open"] == len(found) == 3
    assert load(other, tmp_path / "site.json").digest.findings["new"] == 0


def test_a_contradicted_value_stays_doubtful(site, make, put):
    data = build(site.ws)
    data["devices"][1]["values"]["os"]["level"] = "conflict"
    other = make()
    load(other, put("site.json", json.dumps(data)))
    assert by_name(other)["nas-01.lan"].values["os"].level is Level.LOW


def test_values_entered_by_hand_here_are_kept_and_reported(site, make, tmp_path):
    other = make()
    t = Timeline(other)
    t.run(t.host("192.168.42.77", None, "badge.lan"), t.host("192.168.42.9", NAS, "nas-01.lan"))
    ids = {title: d.id for title, d in by_name(other).items()}
    other.inventory.set_manual(ids["badge.lan"], "alias", "Reception badge")
    done = load(other, save(site.ws, tmp_path / "site.json", "json"))
    badge, nas = (other.inventory.device(ids[n]) for n in ("badge.lan", "nas-01.lan"))
    assert badge.title == "Reception badge" and badge.type is DeviceType.IOT
    assert nas.values["location"].manual and nas.get("approved") == ""
    assert said(done) == [
        "One device was approved in the other workspace. Approve it here after your own review.",
        "2 values entered by hand in the other workspace were added.",
        "One value entered by hand here differs from the file. It was kept."]
    assert [str(n) for n in other.runs.get(done.run_id).notices] == said(done)


def test_a_type_entered_by_hand_here_is_compared_with_the_file(ws, put):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"))
    device, = ws.inventory.devices()
    ws.inventory.set_manual(device.id, "type", "nas")
    ws.inventory.set_manual(device.id, "location", "Room A")
    done = load(ws, put("list.csv", "Name;IP;Type;Location\nnas-01;192.168.42.9;Printer;Room B\n"))
    device, = ws.inventory.devices()
    assert (device.type, device.get("location")) == (DeviceType.NAS, "Room A")
    assert said(done) == ["2 values entered by hand here differ from the file. They were kept."]


def test_a_removed_device_does_not_come_back_with_a_list(ws, put):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"), t.host("192.168.42.30", PRINTER, "prn.lan"))
    ids = {d.title: d.id for d in ws.inventory.devices()}
    ws.inventory.set_presence(ids["nas-01.lan"], Presence.DECOMMISSIONED)
    done = load(ws, put("list.csv", "Name;IP\nnas;192.168.42.9\nprinter;192.168.42.30\n"))
    assert ws.inventory.device(ids["nas-01.lan"]).presence is Presence.DECOMMISSIONED
    assert done.devices == 2 and said(done) == [
        "One device of the file was removed or decommissioned here. It was not brought back."]


def document(*devices, **more):
    return {"format": "rux-netmap-inventory", "schema_version": 2, "generated_at": "2026-11-01T10:00:00.000Z",
            "devices": list(devices), **more}


def item(number, *addresses, name="", **more):
    values = {"hostname": {"value": name, "score": 80, "source": "mdns", "method": "host record"}} if name else {}
    return {"id": f"id-{number}", "addresses": [{"ip": ip, "mac": mac, "last_seen": "2026-10-30T10:00:00.000Z"}
                                                for ip, mac in addresses], "values": values, **more}


def test_the_addresses_of_one_device_stay_together(ws, put):
    server = item(1, ("192.168.42.40", PRINTER), ("192.168.42.41", CAMERA), ("192.168.42.42", ""), name="srv")
    path = put("site.json", json.dumps(document(server, item(2, ("192.168.42.50", ""), ("192.168.42.51", "")))))
    for _ in range(2):
        assert load(ws, path).devices == 2
    one, two = ws.inventory.devices()
    assert one.ips == ["192.168.42.40", "192.168.42.41", "192.168.42.42"] and one.macs == [PRINTER, CAMERA]
    assert two.ips == ["192.168.42.50", "192.168.42.51"]
    assert [c.kind for c in ws.inventory.changes()] == ["device.new"] * 2
    # The second card now belongs to the device, whatever its address.
    t = Timeline(ws)
    t.day = 160
    t.run(t.host("192.168.42.99", CAMERA))
    assert len(ws.inventory.devices()) == 2


def test_limits_for_one_device_are_said_once(ws, put, monkeypatch):
    monkeypatch.setattr("ruxnetmap.interop.intake.MAX_ADDRESSES", 2)
    monkeypatch.setattr("ruxnetmap.interop.intake.MAX_TAGS", 3)
    crowd = [item(n, *((f"192.168.42.{n + k}", "") for k in range(5)), tags=list("abcde")) for n in (10, 20, 30)]
    done = load(ws, put("site.json", json.dumps(document(*crowd))))
    assert (done.devices, done.skipped) == (3, 9)
    assert {(len(d.ips), d.tags) for d in ws.inventory.devices()} == {(2, ("a", "b", "c"))}
    assert said(done) == ["A device has more than 2 addresses in the file. Addresses left out: 9.",
                          "A device has more than 3 tags in the file. Tags left out: 6."]


def test_an_address_described_twice_with_the_same_card_is_one_line(ws, put):
    done = load(ws, put("site.json", json.dumps(document(
        item(1, ("192.168.42.9", NAS), name="nas"), item(2, ("192.168.42.9", NAS), name="other"),
        item(3, ("192.168.42.9", CAMERA), name="camera")))))
    assert {d.title: [(a.ip, a.mac) for a in d.addresses] for d in ws.inventory.devices()} == {
        "nas": [("192.168.42.9", NAS)], "camera": [("", CAMERA)]}
    assert done.skipped == 2 and said(done) == [
        "2 addresses are described twice in the file. The first description was kept."]


def test_two_known_devices_are_only_joined_by_the_operator(ws, put):
    t = Timeline(ws)
    t.run(t.host("192.168.42.40", PRINTER), t.host("192.168.42.41", CAMERA))
    load(ws, put("site.json", json.dumps(document(item(1, ("192.168.42.40", PRINTER), ("192.168.42.41", CAMERA))))))
    assert len(ws.inventory.devices()) == 2
    (_, _, reason, _), = ws.inventory.suggestions()
    assert reason == "An imported file describes them as one device."


def test_a_type_that_these_rules_do_not_find_is_kept(ws, put):
    kind = {"value": "camera", "score": 90, "source": "rules", "method": "a-later-rule"}
    device = item(1, ("192.168.42.31", ""), name="entrance")
    device["values"]["type"] = kind
    load(ws, put("site.json", json.dumps(document(device))))
    found, = ws.inventory.devices()
    assert found.type is DeviceType.CAMERA and found.values["type"].score == 75
    assert found.values["type"].evidence[0]["rule"] == "imported-type"


def test_what_does_not_concern_this_workspace_is_left_out(ws, put):
    gone = item(1, ("192.168.42.40", ""), presence="removed")
    other = item(2, ("192.168.42.41", ""), name="pc")
    other["values"]["role"] = {"value": "dns-server, this-computer", "score": 100, "source": "local system"}
    nowhere = item(3, name="shelf")
    done = load(ws, put("site.json", json.dumps(document(gone, other, nowhere))))
    device, = ws.inventory.devices()
    assert device.get("role") == "dns-server" and done.skipped == 2
    assert said(done) == ["One device was removed or decommissioned in the other workspace. It was left out.",
                          "Device shelf was left out: no IP address and no hardware address."]


WRONG = [None, True, -1, 1 << 70, 1e308, "x" * 100_000, "\ud800\u202e\0", [], {}, [[]], {"a": {"b": []}}]


@pytest.mark.parametrize("wrong", WRONG, ids=lambda value: type(value).__name__)
def test_wrong_types_never_reach_the_evaluation(ws, put, wrong):
    certificate = dict.fromkeys(("subject", "names", "sha256", "bits", "key", "signature", "not_before",
                                 "not_after", "self_signed", "certificate"), wrong)
    details = dict.fromkeys(("http_status", "http_auth", "ssh_weak", "ssh_algorithms", "rdp_layers", "vnc_security",
                             "open_access", "scripts", "banner", "identified_at", "other"), wrong)
    service = {"port": 443, "protocol": "tcp", "state": "open", "name": "https", "score": 90, "tls": {
        "versions": wrong, "weak_ciphers": wrong, "trust": wrong, "certificate": certificate}, "details": details}
    bare = dict.fromkeys(("state", "name", "product", "version", "score", "tls", "details", "cpe", "source",
                          "method", "last_seen", "first_seen", "tunnel"), wrong)
    values = {name: {"value": "v"} | dict.fromkeys(("score", "source", "method", "seen_at", "level"), wrong)
              for name in ("hostname", "os", "maker.type", "role", "http.title", "arp.conflict",
                           "interface.address")}
    device = {"id": "a", "first_seen": wrong, "last_seen": wrong, "presence": wrong, "tags": [wrong], "services": [
        service, {"port": 22, **bare}], "values": values, "addresses": [
            {"ip": "192.168.42.9", "mac": NAS, "last_seen": wrong}, {"ip": wrong, "mac": wrong, "current": wrong}]}
    data = document(device, scan=wrong, generator=wrong, links=[{"a": wrong, "b": wrong, "note": wrong}])
    done = load(ws, put("site.json", json.dumps(data)))
    assert done.devices == 1 and evaluate(ws)["open"] >= 0
    found, = ws.inventory.devices()
    assert found.last_seen <= iso(datetime.now(UTC)) and "\0" not in found.title
    for fmt in EXPORTS:
        save(ws, put("out", b""), fmt)


@pytest.mark.parametrize("content, message", [
    (b'{"format":' * 200_000, "nested too deeply|not valid JSON"),
    (b"[" * 100_000 + b"]" * 100_000, "nested too deeply"),
    (b'{"format": NaN}', "not a JSON value"), (b'{"format": 1' + b"0" * 10_000 + b"}", "not valid JSON"),
    (b'{"format": "\xff\xfe"}', "not valid JSON"),
    (json.dumps(document() | {"schema_version": 9}).encode(), "newer version"),
    (json.dumps(document() | {"devices": [{"id": "a", "values": {"os": 3}}]}).encode(), "is not an inventory")])
def test_damaged_and_hostile_documents_are_refused(ws, put, content, message):
    with pytest.raises(ImportRejected, match=message):
        load(ws, put("site.json", content))
    assert not ws.runs.recent()


def test_a_document_with_too_many_values_is_refused_before_it_is_read(monkeypatch, ws, put):
    monkeypatch.setattr("ruxnetmap.interop.source.MAX_VALUES", 1000)
    with pytest.raises(ImportRejected, match="more values than the accepted limit"):
        load(ws, put("site.json", b'{"format": [' + b"[]," * 1000 + b"0]}"))


# Tables

def test_a_french_spreadsheet_of_excel(ws):
    done = load(ws, FIXTURES / "devices-fr.csv")
    found = by_name(ws)
    assert sorted(found) == ["Imprimante du hall", "nas-01", "pc-direction", "srv-web"]
    assert facts(found["nas-01"]) == {
        "hostname": "nas-01", "model": "DS920+", "serial": "SN0001", "imported.type": "nas", "os": "DSM 7.2",
        "location": "Salle serveurs", "owner": "Éloïse Rochat", "criticality": "critical",
        "vlan": "10", "notes": "Copie chaque nuit\nRestauration testée en mai"}
    assert found["nas-01"].tags == ("prod", "sauvegarde") and found["nas-01"].macs == [NAS]
    printer = found["Imprimante du hall"]
    assert (printer.type, printer.get("criticality"), printer.get("vlan")) == (DeviceType.PRINTER, "low", "20")
    assert found["pc-direction"].type is DeviceType.LAPTOP and found["pc-direction"].ips == []
    assert found["srv-web"].ips == ["192.168.42.40", "192.168.42.41"]
    assert {d.presence for d in found.values()} == {Presence.UNVERIFIED}
    owner = found["nas-01"].values["owner"]
    assert (owner.source, owner.method, owner.score) == ("import", "devices-fr.csv", 60)
    assert said(done) == [
        "The file is not in UTF-8. It was read as Windows-1252: check the accented letters."] and not done.skipped


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
@pytest.mark.parametrize("delimiter", [";", ",", "\t", "|"])
@pytest.mark.parametrize("end", ["\n", "\r\n", "\r"])
def test_separators_encodings_and_line_ends(ws, put, encoding, delimiter, end):
    rows = [["Name", "IP address", "Location"], ["nas", "192.168.42.9", "Étage 2"]]
    done = load(ws, put("list.txt", end.join(delimiter.join(r) for r in rows).encode(encoding)))
    assert done.devices == 1 and ws.inventory.devices()[0].get("location") == "Étage 2"


def test_every_line_that_is_left_out_is_explained(ws, put):
    done = load(ws, put("list.csv", "\n".join((
        "Name;IP;MAC;Type;Criticality;VLAN;Price", "a;192.168.42.300;;;;;", "b;;;;;;", "c;192.168.42.0/24;;;;;",
        "d;192.168.42.9;;Coffee machine;urgent;5000;12", "e;192.168.42.9;;;;;", "f;192.168.42.10;zz;;;;;;more;",
        "g;192.168.42.11;00:00:00:00:00:00;;;;", '"h', 'two lines";224.0.0.1;;;;;'))))
    assert (done.devices, done.skipped) == (2, 6)
    assert said(done) == [
        "These columns have no equivalent and were left out: Price.",
        'Line 2 was left out: "192.168.42.300" is not an IP address.',
        "Line 3 was left out: no IP address and no hardware address.",
        'Line 4 was left out: "192.168.42.0/24" is not the address of a device.',
        'Line 5: "Coffee machine" is not a known type of device.',
        'Line 5: "urgent" is not a criticality: low, normal, high or critical.',
        'Line 5: "5000" is not a VLAN identifier, between 1 and 4094.',
        "Line 6 was left out: the address 192.168.42.9 is already in line 5.",
        "Line 7 was left out: it has more cells than titles. A text that contains the separator needs quotation "
        "marks.",
        'Line 8: "00:00:00:00:00:00" is not the hardware address of a device.',
        'Line 9 was left out: "224.0.0.1" is not the address of a device.']


def test_a_long_list_of_problems_is_shortened(ws, put):
    done = load(ws, put("list.csv", "Name;IP\nok;192.168.42.9\n" + "bad;x\n" * 500))
    assert done.skipped == 500 and len(done.notices) == 21
    assert said(done)[-1] == "480 other problems are not listed."


def test_what_concerns_the_whole_file_comes_before_its_lines(ws, put):
    """A front end can show the first notices only."""
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas"))
    ws.inventory.set_manual(ws.inventory.devices()[0].id, "location", "Room A")
    done = load(ws, put("list.csv", "Name;IP;Location;Price\n" + "bad;x;;\n" * 30 +
                        "far;10.1.1.1;;\nnas;192.168.42.9;Room B;\n"))
    assert said(done)[:4] == [
        "These columns have no equivalent and were left out: Price.",
        "One address is outside the perimeter of this workspace and was not imported.",
        "One value entered by hand here differs from the file. It was kept.",
        'Line 2 was left out: "x" is not an IP address.']
    assert said(done)[-1] == "10 other problems are not listed." and len(done.notices) == 24
    assert [str(n) for n in ws.runs.get(done.run_id).notices] == said(done)


def test_the_lines_before_a_missing_quotation_mark_are_kept(ws, put):
    done = load(ws, put("list.csv", 'Name;IP;Notes\na;192.168.42.9;\nb;192.168.42.10;"open' + "\nx;y;z" * 50_000))
    assert done.devices == 1 and "Line 3: a cell is longer" in said(done)[0]
    assert said(done)[1] == "The rest of the file was not read."


def test_a_line_without_end_is_refused(ws, put, monkeypatch):
    monkeypatch.setattr("ruxnetmap.interop.source.LONGEST", 1000)
    done = load(ws, put("list.csv", b"Name;IP\na;192.168.42.9\nb;192.168.42.10" + b";" * 5000))
    assert done.devices == 1 and "Line 3 is longer than the accepted limit" in said(done)[0]


def test_every_name_is_kept_as_what_it_is(ws, put):
    load(ws, put("list.csv", "\n".join((
        "Nom;Hostname;IP 1;IP2;Désignation", "Imprimante du 2e;prn-2;192.168.42.1;;Copieur couleur",
        "Réception;;192.168.42.2;192.168.42.3;", "192.168.42.4;;192.168.42.4;;", "4021;;192.168.42.5;;",
        "srv;srv.lan;192.168.42.6;;"))))
    found = {d.ip: d for d in ws.inventory.devices()}
    assert [(d.title, d.get("hostname")) for d in found.values()] == [
        ("Imprimante du 2e", "prn-2"), ("Réception", ""), ("192.168.42.4", ""), ("4021", ""), ("srv", "srv")]
    assert found["192.168.42.6"].get("alias.hostname") == "srv.lan"
    assert found["192.168.42.1"].get("notes") == "Copieur couleur"
    assert found["192.168.42.2"].ips == ["192.168.42.2", "192.168.42.3"]


def test_dates_written_by_a_person(ws, put):
    done = load(ws, put("list.csv", "\n".join((
        "Nom;IP;Première observation;Dernière observation", "a;192.168.42.1;1.02.2026;03.06.2026 14:30",
        "b;192.168.42.2;2026-02-01;", "c;192.168.42.3;06/01/2026;", "d;192.168.42.4;;01.01.2999"))))
    written = "2026-06-21T08:00:00.000Z"          # the date of the file
    assert {d.title: (d.first_seen, d.last_seen) for d in ws.inventory.devices()} == {
        "a": ("2026-02-01T00:00:00.000Z", "2026-06-03T14:30:00.000Z"), "b": ("2026-02-01T00:00:00.000Z", written),
        "c": (written, written), "d": (written, written)}
    assert said(done) == ['Line 4: "06/01/2026" is not a past date such as 2026-06-01.',
                          'Line 5: "01.01.2999" is not a past date such as 2026-06-01.']


@pytest.mark.skipif(not hasattr(time, "tzset"), reason="this system cannot change the time zone of a process")
def test_a_person_writes_the_time_of_their_own_clock(ws, put, monkeypatch):
    monkeypatch.setenv("TZ", "Europe/Zurich")
    time.tzset()
    try:
        recent = datetime.now().replace(microsecond=0) - timedelta(minutes=20)
        done = load(ws, put("list.csv", "\n".join((
            "Nom;IP;Dernière observation", f"a;192.168.42.1;{recent:%d.%m.%Y %H:%M:%S}",
            "b;192.168.42.2;01.06.2026 14:30", "c;192.168.42.3;01.06.2026",
            "d;192.168.42.4;2026-06-01T14:30:00Z"))))
    finally:
        monkeypatch.undo()
        time.tzset()
    assert {d.title: d.last_seen for d in ws.inventory.devices()} == {
        "a": iso(recent.replace(tzinfo=ZoneInfo("Europe/Zurich"))), "b": "2026-06-01T12:30:00.000Z",
        "c": "2026-06-01T00:00:00.000Z", "d": "2026-06-01T14:30:00.000Z"} and not done.notices


def test_what_a_scanner_writes_for_nothing_is_not_a_name(ws, put):
    """The columns and the words of Angry IP Scanner."""
    done = load(ws, put("list.csv", "Scanned 192.168.42.0 - 192.168.42.255\n\nIP,Ping,Hostname,Ports\n"
                                    '192.168.42.1,1 ms,gw.lan,"22,80"\n192.168.42.9,[n/a],[n/a],[n/s]\n'))
    assert [d.title for d in ws.inventory.devices()] == ["gw.lan", "192.168.42.9"]
    assert said(done) == ["These columns have no equivalent and were left out: Ping, Ports."]


@pytest.mark.parametrize("card", [
    "00 11 32 AA BB CC", "00-11-32-aa-bb-cc", "0011.32aa.bbcc", "001132AABBCC", " 00:11:32:AA:BB:CC "])
def test_every_way_to_write_a_card(ws, put, card):
    done = load(ws, put("list.csv", f"Name;IP;MAC\nnas;192.168.42.9;{card}\n"))
    assert ws.inventory.devices()[0].macs == [NAS] and not done.notices


def test_the_login_of_a_device_is_not_its_owner(ws, put):
    done = load(ws, put("list.csv", "Nom;IP;Utilisateur;Mot de passe\nsw-01;192.168.42.1;admin;Hunter2\n"))
    device, = ws.inventory.devices()
    assert device.get("owner") == "" and b"Hunter2" not in stored(ws)
    assert said(done) == ["These columns have no equivalent and were left out: Mot de passe, Utilisateur."]
    load(ws, put("list.csv", "Nom;IP;Utilisateur\npc-01;192.168.42.2;Alice\n"))
    assert by_name(ws)["pc-01"].get("owner") == "Alice"


def test_a_text_that_is_cut_is_said(ws, put):
    done = load(ws, put("list.csv", f"Name;IP;Location;Notes\nnas;192.168.42.9;{'l' * 300};{'n' * 19_000}\n"
                                    f"pc;192.168.42.10;{'l' * 300};{'n' * 30_000}\n"))
    nas, other = ws.inventory.devices()
    assert (len(nas.get("location")), len(nas.get("notes")), len(other.get("notes"))) == (200, 19_000, 20_000)
    assert said(done) == ["3 texts are longer than the accepted limit. Their end was left out."]


def test_cards_go_with_their_addresses(ws, put):
    load(ws, put("list.csv", "\n".join((
        "Name;IP;MAC", f"pair;192.168.42.9 192.168.42.10;{NAS} {CAMERA}",
        f"one;192.168.42.11, 192.168.42.12;{PRINTER}", f"gap;192.168.42.13 192.168.42.14;- {SWITCH}"))))
    found = {d.title: {a.ip: a.mac for a in d.addresses} for d in ws.inventory.devices()}
    assert found == {"pair": {"192.168.42.9": NAS, "192.168.42.10": CAMERA},
                     "one": {"192.168.42.11": PRINTER, "192.168.42.12": ""},
                     "gap": {"192.168.42.13": "", "192.168.42.14": SWITCH}}


def test_documentation_does_not_replace_what_was_observed(ws, put):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan", os="Synology DSM 7.2"))
    done = load(ws, put("list.csv", f"Name;IP;MAC;OS\nold-server;192.168.42.9;;Windows Server 2016\n"
                                    f"moved;192.168.42.9;{CAMERA};\n"))
    found = by_name(ws)
    nas = found["nas-01.lan"]
    assert nas.get("os") == "Synology DSM 7.2" and nas.presence is Presence.OBSERVED and nas.addresses[0].current
    assert "old-server" in {c["value"] for c in nas.values["hostname"].evidence}
    assert found["moved"].ips == [] and found["moved"].get("interface.address") == "192.168.42.9"
    assert "Line 3: the address 192.168.42.9 is already in line 2." in said(done)


def test_an_export_completed_by_hand_adds_what_was_written_and_nothing_else(site, put, tmp_path):
    ws = site.ws
    before = {d.id: {n: (v.value, v.score) for n, v in d.values.items()} for d in ws.inventory.devices()}
    rows = list(csv.reader(io.StringIO(save(ws, tmp_path / "devices.csv", "csv-devices").read_text("utf-8-sig")),
                           delimiter=";"))
    column = {title: i for i, title in enumerate(rows[0])}
    for row in rows[1:]:
        row[column["owner"]] = "Facilities"
    text = io.StringIO()
    csv.writer(text, delimiter=";").writerows(rows)
    done = load(ws, put("completed.csv", text.getvalue()))
    assert done.kind == "csv" and done.devices == 4 and not done.digest.summary.new and not done.skipped
    after = {d.id: {n: (v.value, v.score) for n, v in d.values.items()} for d in ws.inventory.devices()}
    assert after == {i: {**values, "owner": ("Facilities", 60)} for i, values in before.items()}


def test_our_lists_of_services_and_findings_are_not_lists_of_devices(site, make, tmp_path):
    for fmt, message in (("csv-services", "not devices"), ("csv-findings", "not devices"),
                         ("csv-links", "was not recognised")):
        with pytest.raises(ImportRejected, match=message):
            load(make(), save(site.ws, tmp_path / "list.csv", fmt))


@pytest.mark.parametrize("text, kind", [
    ("NAS", "nas"), ("Imprimante laser", "printer"), ("PC portable", "laptop"),
    ("Point d'accès Wi-Fi", "access-point"),
    ("pare-feu", "firewall"), ("Switch L3 / routeur", "switch"), ("Serveur virtuel", "virtual-machine"),
    ("Téléphone portable", "smartphone"), ("Natel", "smartphone"), ("portable", "laptop"), ("AP", "access-point"),
    ("Caméra IP", "camera"), ("Automate programmable", "industrial"), ("Hyperviseur ESXi", "hypervisor"),
    ("access-point", "access-point"), ("IoT device", "iot"), ("Poste de travail", "desktop"),
    ("Hôte VM", "hypervisor"), ("VM host", "hypervisor"), ("Serveur de virtualisation", "hypervisor"),
    ("VM", "virtual-machine"), ("Wi-Fi AP", "access-point"),
    ("Tablette", "tablet"),
    ("Onduleur", None), ("Contrôleur Wi-Fi", None), ("Téléphone", None), ("", None), ("Capture", None)])
def test_types_in_the_words_of_a_person(text, kind):
    assert type_of(text) == (DeviceType(kind) if kind else None)


# Rux 1.x

@pytest.mark.parametrize("name", ["rux1-report.json", "rux1-report.csv"])
def test_a_report_of_the_previous_version(ws, name):
    done = load(ws, FIXTURES / name)
    run = ws.runs.get(done.run_id)
    assert (run.status, run.started_at) == ("completed", "2026-03-14T09:00:00.000Z") and run.probed.count == 30
    assert run.vantage == ("192.168.42.20/24" if name.endswith("json") else "")
    found = by_name(ws)
    assert sorted(found) == ["192.168.42.20", "nas-école.lan", "passerelle.lan"] and not done.notices
    nas = found["nas-école.lan"]
    assert (nas.first_seen, nas.last_seen) == ("2025-12-24T07:00:00.000Z", "2026-03-14T09:00:05.000Z")
    assert nas.presence is Presence.OBSERVED and [s.key for s in nas.services] == ["tcp/443"]
    record = next(r for _, r, _ in ws.runs.records(done.run_id) if str(r.ip) == "192.168.42.9")
    assert record.unlisted("tcp")[80] is PortState.CLOSED
    silent = next(r for _, r, _ in ws.runs.records(done.run_id) if str(r.ip) == "192.168.42.20")
    assert silent.unlisted("tcp")[443] is PortState.FILTERED


@pytest.fixture
def memory(tmp_path):
    def create(*rows, sql="CREATE TABLE devices (network TEXT NOT NULL, mac TEXT NOT NULL, first_seen TEXT "
                          "NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY (network, mac))"):
        path = tmp_path / "inventory.sqlite3"
        path.unlink(missing_ok=True)
        db = sqlite3.connect(path)
        db.executescript(sql)
        if rows:
            db.executemany("INSERT INTO devices VALUES (?, ?, ?, ?)", rows)
        db.commit()
        db.close()
        return path
    return create


HOME = "{4a11}|{77b2}|192.168.42.0/24"


def test_the_memory_of_the_previous_version_gives_the_first_dates(ws, memory):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"))
    path = memory((HOME, NAS, "2024-02-03T10:00:00.000Z", "2026-02-01T10:00:00.000Z"),
                  ("{x}|{y}|192.168.42.0/25", NAS, "2023-05-01T10:00:00.000Z", "2024-01-01T10:00:00.000Z"),
                  (HOME, PRINTER, "2025-01-01T10:00:00.000Z", "2025-06-01T10:00:00.000Z"),
                  ("{4a11}|{77b2}|10.0.0.0/24", CAMERA, "2025-01-01", "2025-06-01"), (HOME, "junk", "x", "y"))
    done = load(ws, path)
    assert done.kind == "rux1" and done.devices == 2 and done.skipped == 2
    nas, printer = by_name(ws)["nas-01.lan"], by_name(ws)[PRINTER]
    assert nas.first_seen == "2023-05-01T10:00:00.000Z" and nas.presence is Presence.OBSERVED
    assert [(a.ip, a.mac) for a in nas.addresses] == [("192.168.42.9", NAS)]
    assert (printer.first_seen, printer.last_seen) == ("2025-01-01T10:00:00.000Z", "2025-06-01T10:00:00.000Z")
    assert printer.presence is Presence.UNVERIFIED
    assert "networks outside the perimeter" in said(done)[0].replace("a network", "networks")


@pytest.mark.parametrize("sql", [
    "CREATE TABLE other (a)", "CREATE TABLE devices (network, mac)",
    "CREATE VIEW devices AS SELECT 1 AS network, 2 AS mac, 3 AS first_seen, 4 AS last_seen",
    "CREATE TABLE devices (network, mac, first_seen, last_seen AS (network || mac))"])
def test_a_database_that_could_run_code_is_refused(ws, memory, sql):
    path = memory(sql=sql)
    with pytest.raises(ImportRejected, match="is not a database of Rux 1"):
        load(ws, path)
    with pytest.raises(ImportRejected):
        load(ws, path, kind="rux1")


def test_a_database_with_an_enormous_value_or_a_missing_part_is_refused(ws, memory):
    path = memory((HOME, NAS, "2025-01-01", "2025-06-01"))
    db = sqlite3.connect(path)
    db.execute("INSERT INTO devices VALUES ('n', zeroblob(1000000), 'a', 'b')")
    db.commit()
    db.close()
    with pytest.raises(ImportRejected, match="is damaged"):
        load(ws, path)
    with path.open("r+b") as file:
        file.truncate(5000)
    with pytest.raises(ImportRejected):
        load(ws, path)
    assert not ws.runs.recent()


@pytest.mark.parametrize("sql", ["", "CREATE TABLE other (a)"])
def test_reading_a_database_leaves_its_folder_as_it_was(ws, memory, sql):
    path = memory(sql=sql) if sql else memory((HOME, NAS, "2025-01-01", "2025-06-01"))
    db = sqlite3.connect(path)
    db.execute("PRAGMA journal_mode = WAL")
    db.close()
    before, content = sorted(path.parent.iterdir()), path.read_bytes()
    if sql:
        with pytest.raises(ImportRejected):
            load(ws, path)
    else:
        assert load(ws, path).devices == 1
    assert sorted(path.parent.iterdir()) == before and path.read_bytes() == content


def test_a_workspace_is_restored_and_not_imported(ws):
    ws.db.compact()
    with pytest.raises(ImportRejected, match="is restored, not imported"):
        recognise(ws.directory / "workspace.sqlite3")


# NetBox

def test_devices_exported_by_netbox(ws):
    done = load(ws, FIXTURES / "netbox-devices.csv")
    found = by_name(ws)
    assert sorted(found) == ["nas-01", "prn-lobby", "sw-core-01", "ups-01"]
    switch = found["sw-core-01"]
    assert switch.type is DeviceType.SWITCH and switch.tags == ("core", "prod")
    assert facts(switch) == {
        "hostname": "sw-core-01", "vendor": "Cisco", "model": "C9300-24T", "serial": "FOC0000X0AB",
        "os": "Cisco IOS XE", "location": "Lausanne, Server room, R1", "owner": "Informatique",
        "notes": "Two units in one stack", "netbox.status": "Active", "imported.type": "switch"}
    assert found["ups-01"].type is DeviceType.UNKNOWN and done.skipped == 1
    assert said(done) == [
        "One device has no primary address in NetBox. Nothing would identify it on the network, so it was left "
        "out.",
        "These roles have no equivalent among the types of device: UPS."]


def test_devices_read_from_the_api_of_netbox(ws):
    done = load(ws, FIXTURES / "netbox-devices.json")
    server = by_name(ws)["srv-files"]
    assert server.ips == ["192.168.42.40", "192.168.42.41"] and server.type is DeviceType.SERVER
    assert facts(server) == {
        "hostname": "srv-files", "vendor": "Dell", "model": "PowerEdge R650", "serial": "7XK00Z3",
        "asset": "INV-0042", "os": "Windows Server 2022", "location": "Lausanne, Server room, R2, U12",
        "owner": "Infrastructure", "notes": "File server\nReplaced in 2025.", "netbox.status": "Active",
        "imported.type": "server"}
    assert said(done)[0] == (
        "This answer of NetBox holds 3 objects out of 7. Import the other pages too: a page holds 1000 objects at "
        'most, and the field "next" gives the address of the following one.')


def test_addresses_complete_the_devices_of_netbox(make):
    ws = make("192.168.42.0/23")
    load(ws, FIXTURES / "netbox-devices.csv")
    done = load(ws, FIXTURES / "netbox-addresses-fr.csv")
    switch = by_name(ws)["sw-core-01"]
    assert switch.ips == ["192.168.42.2", "192.168.43.2"] and switch.type is DeviceType.SWITCH
    assert "badge.example.net" in by_name(ws) and done.skipped == 1
    load(ws, FIXTURES / "netbox-addresses.json")
    machine = by_name(ws)["vm-git"]
    assert machine.type is DeviceType.VIRTUAL_MACHINE and machine.ips == ["192.168.42.60", "192.168.42.61"]


@pytest.mark.parametrize("item", [
    {"device_type": None, "site": None}, {"device_type": [], "site": 3, "primary_ip4": {"address": ["x"]}},
    {"device_type": {}, "site": {}, "primary_ip4": {"address": "192.168.42.9/24"}, "tags": [3, {}], "name": {}},
    {"address": None, "assigned_object_type": 4}, {"address": "x", "assigned_object_type": "", "status": "active"},
    {"address": "192.168.42.9/24", "assigned_object_type": None, "assigned_object": [], "tags": "x", "status": {}}])
def test_wrong_types_in_an_answer_of_the_api(ws, put, item):
    done = load(ws, put("answer.json", json.dumps({"count": "x", "results": [item]})))
    assert done.kind == "netbox" and done.devices + done.skipped == 1


def archive(path):
    with zipfile.ZipFile(path) as found:
        assert found.testzip() is None
        return {name: found.read(name).decode("utf-8-sig") for name in found.namelist()}


def sheet(files, name):
    text = next(text for file, text in files.items() if file.endswith(f"-{name}.csv"))
    return list(csv.DictReader(io.StringIO(text, newline="")))


def test_files_for_netbox_refer_to_each_other(site, tmp_path):
    ws = site.ws
    t = site
    t.run(t.host("192.168.42.61", CAMERA, "nas-01.lan", kind="twin"), t.host("192.168.42.62", None, "x" * 90))
    files = archive(save(ws, tmp_path / "netbox.zip", "netbox"))
    assert list(files) == ["README.txt", *sorted(files.keys() - {"README.txt"})]
    devices, interfaces = sheet(files, "devices"), sheet(files, "interfaces")
    names = {d["name"] for d in devices}
    assert len(names) == len(devices) == 6 and all(len(n) <= 64 for n in names)
    known = {key: {row[key2] for row in sheet(files, name)} for key, name, key2 in (
        ("role", "device-roles", "name"), ("manufacturer", "manufacturers", "name"), ("site", "sites", "name"),
        ("platform", "platforms", "name"), ("tags", "tags", "slug"))}
    for device in devices:
        assert all(device[column] in values or (column in ("platform", "tags") and not device[column])
                   for column, values in known.items())
        assert (device["manufacturer"], device["device_type"]) in {
            (x["manufacturer"], x["model"]) for x in sheet(files, "device-types")}
    ports = {(i["device"], i["name"]) for i in interfaces}
    assert len(ports) == len(interfaces)
    addresses = sheet(files, "ip-addresses")
    for row in (*addresses, *sheet(files, "mac-addresses")):
        assert (row["device"], row["interface"]) in ports
    assert all(ip_interface(a["address"]).network.prefixlen == 24 for a in addresses)
    assert {s["parent"] for s in sheet(files, "services")} <= names
    nas = next(d for d in devices if d["name"] == "nas-01.lan")
    assert (nas["role"], nas["device_type"], nas["status"], nas["tags"]) == ("NAS", "DS920+", "offline", "backup")
    assert nas["comments"] == "Location: Server room"
    assert "Every device goes to the site Site." in files["README.txt"]


def test_a_guess_is_only_a_comment_in_netbox(ws, tmp_path):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", None, "pc-04.lan"), t.host("10.1.1.1", None, "far"), probed=False)
    files = archive(save(ws, tmp_path / "netbox.zip", "netbox"))
    device = next(d for d in sheet(files, "devices") if d["name"] == "pc-04.lan")
    assert ws.inventory.find("pc-04.lan").type is DeviceType.DESKTOP
    assert device["role"] == "Unknown" and device["comments"] == "Type not certain: Desktop"
    assert {a["address"] for a in sheet(files, "ip-addresses")} == {"192.168.42.9/24", "10.1.1.1/32"}
    assert [p["prefix"] for p in sheet(files, "prefixes")] == ["192.168.42.0/24"]


def test_no_export_says_that_a_described_device_was_seen(ws, tmp_path):
    load(ws, FIXTURES / "devices-fr.csv")
    assert {row["last_seen"] for row in table(save(ws, tmp_path / "d.csv", "csv-devices"))} == {""}
    assert {d["description"] for d in sheet(archive(save(ws, tmp_path / "n.zip", "netbox")), "devices")} == {
        "Known from a file or a cache, nothing has answered yet"}
    pages = archive(save(ws, tmp_path / "p.zip", "markdown"))
    assert not any("last seen on" in text for text in pages.values())
    assert all("Nothing has answered yet." in text for name, text in pages.items() if name != "index.md")


def test_our_own_files_for_netbox_can_be_read_back(site, make, put, tmp_path):
    files = archive(save(site.ws, tmp_path / "netbox.zip", "netbox"))
    ws = make()
    for name in ("devices", "ip-addresses"):
        text = next(text for file, text in files.items() if file.endswith(f"-{name}.csv"))
        path = put(f"{name}.csv", text)
        assert recognise(path) == "netbox"
    assert load(ws, path).devices == 4 and "nas-01.lan" in by_name(ws)


# Exports

def table(path):
    data = path.read_bytes()
    assert data.startswith(b"\xef\xbb\xbf") and b";" in data
    return list(csv.DictReader(io.StringIO(data.decode("utf-8-sig"), newline=""), delimiter=";"))


def test_tables_for_a_spreadsheet(site, tmp_path):
    ws = site.ws
    devices = {row["name"]: row for row in table(save(ws, tmp_path / "d.csv", "csv-devices"))}
    nas = devices["nas-01.lan"]
    assert (nas["addresses"], nas["hardware_addresses"], nas["type"], nas["location"], nas["tags"]) == (
        "192.168.42.9", NAS, "nas", "Server room", "backup")
    assert nas["open_ports"] == "tcp/23 telnet, tcp/443 https" and nas["type_confidence"] in set(Level)
    services = table(save(ws, tmp_path / "s.csv", "csv-services"))
    assert {(s["device"], s["port"]) for s in services} == {
        ("gw.lan", "22"), ("nas-01.lan", "23"), ("nas-01.lan", "443"), ("prn.lan", "9100")}
    assert next(s for s in services if s["port"] == "443")["certificate_expires"].startswith("2027-01-01")
    evaluate(ws)
    found = {(f["device"], f["rule"]): f for f in table(save(ws, tmp_path / "f.csv", "csv-findings"))}
    telnet = found["nas-01.lan", "cleartext-login"]
    assert telnet["finding"] == "Telnet carries credentials in clear" and telnet["status"] == "new"
    assert "Disable the service" in telnet["recommendation"] and "tcp/23 is open" in telnet["evidence"]
    links = table(save(ws, tmp_path / "l.csv", "csv-links"))
    assert [(x["from"], x["from_port"], x["to"], x["kind"], x["certainty"]) for x in links] == [
        ("gw.lan", "Gi1", "nas-01.lan", "declared", "declared")]


def test_a_search_limits_every_export(site, tmp_path):
    ws, query = site.ws, "type:nas,printer"
    assert {r["name"] for r in table(save(ws, tmp_path / "d.csv", "csv-devices", query=query))} == {
        "nas-01.lan", "prn.lan"}
    assert [r["port"] for r in table(save(ws, tmp_path / "s.csv", "csv-services", query="port:443"))] == ["443"]
    data = json.loads(save(ws, tmp_path / "d.json", "json", query=query).read_text())
    assert len(data["devices"]) == 2 and not data["links"] and data["search"] == query
    assert "search" not in json.loads(save(ws, tmp_path / "d.json", "json").read_text())
    drawing = save(ws, tmp_path / "m.svg", "svg", query=query).read_text()
    assert "Search type:nas,printer in 192.168.42.0/24" in drawing
    assert {f["device"] for f in data["findings"]} <= {d["id"] for d in data["devices"]}
    graph = ET.parse(save(ws, tmp_path / "g.graphml", "graphml", query=query)).getroot()
    assert len(graph.findall(".//{*}node")) == 3 and len(graph.findall(".//{*}edge")) == 2
    assert not table(save(ws, tmp_path / "l.csv", "csv-links", query="type:printer"))
    pages = archive(save(ws, tmp_path / "p.zip", "markdown", query=query))
    assert len(pages) == 3 and "Only the devices of this search: type:nas,printer" in pages["index.md"]
    assert save(ws, tmp_path / "t.txt", "nmap-targets", query=query).read_text().splitlines()[1:] == [
        "# IPv4", "192.168.42.9", "192.168.42.30"]
    with pytest.raises(QueryError):
        save(ws, tmp_path / "x.csv", "csv-devices", query="colour:blue")


def test_removed_devices_are_only_exported_when_asked(site, tmp_path):
    ws = site.ws
    ws.inventory.set_presence(by_name(ws)["prn.lan"].id, Presence.DECOMMISSIONED)
    assert len(table(save(ws, tmp_path / "d.csv", "csv-devices"))) == 3
    old, = table(save(ws, tmp_path / "d.csv", "csv-devices", query="status:decommissioned"))
    assert old["name"] == "prn.lan"
    data = json.loads(save(ws, tmp_path / "d.json", "json", query="status:decommissioned").read_text())
    assert [d["name"] for d in data["devices"]] == ["prn.lan"]
    ws.inventory.set_presence(by_name(ws)["Badge reader"].id, Presence.REMOVED)
    for query in ("-status:decommissioned", "-state:removed", "-presence:removed,decommissioned"):
        assert {r["name"] for r in table(save(ws, tmp_path / "d.csv", "csv-devices", query=query))} == {
            "gw.lan", "nas-01.lan"}


def test_every_export_shows_a_removed_device_for_what_it_is(site, tmp_path):
    ws, query = site.ws, "status:decommissioned"
    ws.inventory.set_presence(by_name(ws)["nas-01.lan"].id, Presence.DECOMMISSIONED)
    index = archive(save(ws, tmp_path / "p.zip", "markdown", query=query))["index.md"]
    assert "## 192.168.42.0/24" in index and "Without IP address" not in index
    for fmt in ("svg", "graphml", "dot"):
        assert "nas-01" in save(ws, tmp_path / "m", fmt, query=query).read_text()
    files = archive(save(ws, tmp_path / "n.zip", "netbox", query=query))
    (device,), (address,) = sheet(files, "devices"), sheet(files, "ip-addresses")
    assert device["status"] == "decommissioning"
    assert (address["address"], address["status"]) == ("192.168.42.9/24", "deprecated")
    assert "Decommissioning for those that were removed or decommissioned here" in files["README.txt"]


@pytest.fixture
def wired(ws):
    """Two switches with several devices behind a port that has the same name on both."""
    t = Timeline(ws)
    cards = {n: f"3C:D9:2B:00:00:{n}" for n in (11, 12, 21, 22)}
    t.run(t.host("192.168.42.1", SWITCH, "sw-a.lan"), t.host("192.168.42.2", CAMERA, "sw-b.lan"),
          *(t.host(f"192.168.42.{n}", card, f"pc-{n}.lan") for n, card in cards.items()))
    ws.runs.save_links(t.last, [
        LinkFact("forwarding", f"mac:{switch}", f"mac:{cards[n]}", "snmp", "forwarding table", 85, iso(START),
                 "Gi1/0/5")
        for switch, behind in ((SWITCH, (11, 12)), (CAMERA, (21, 22))) for n in behind])
    return ws


def test_a_shared_port_is_named_with_its_switch(wired, tmp_path):
    rows = table(save(wired, tmp_path / "l.csv", "csv-links"))
    assert sorted((r["from"], r["from_port"], r["to"], r["certainty"]) for r in rows) == [
        ("sw-a.lan", "Gi1/0/5", "pc-11.lan", "inferred"), ("sw-a.lan", "Gi1/0/5", "pc-12.lan", "inferred"),
        ("sw-b.lan", "Gi1/0/5", "pc-21.lan", "inferred"), ("sw-b.lan", "Gi1/0/5", "pc-22.lan", "inferred")]
    pages = archive(save(wired, tmp_path / "p.zip", "markdown"))
    page = next(text for name, text in pages.items() if name.startswith("devices/pc-21"))
    assert re.search(r"\| Physical link \| \[sw-b\.lan]\(sw-b-lan-\w+\.md\) \|   \| Gi1/0/5 \| Inferred \|", page)


def test_a_search_keeps_the_links_of_its_devices(wired, tmp_path):
    """A page replaces the previous one, so a cable cannot disappear because the switch was not searched."""
    row, = table(save(wired, tmp_path / "l.csv", "csv-links", query="name:pc-11"))
    assert (row["from"], row["from_port"], row["to"]) == ("sw-a.lan", "Gi1/0/5", "pc-11.lan")
    pages = archive(save(wired, tmp_path / "p.zip", "markdown", query="name:pc-11"))
    page = next(text for name, text in pages.items() if name.startswith("devices/pc-11"))
    assert len(pages) == 2 and "| Physical link | sw-a.lan |   | Gi1/0/5 | Inferred |" in page     # no dead link


def test_the_map_by_segment_leaves_the_cables_to_the_list_of_links(wired, tmp_path):
    """Like the same view of the interface: a straight line from port to port would cross the other devices."""
    drawing = save(wired, tmp_path / "m.svg", "svg").read_text()
    assert "Segment member" in drawing and "Physical link" not in drawing and "Gi1/0/5" not in drawing
    assert "physical" in save(wired, tmp_path / "m.graphml", "graphml").read_text()


def test_the_page_of_a_renamed_device_has_a_new_name(site, tmp_path):
    ws, advice = site.ws, 'Replace the whole folder "devices" at each export'
    first = archive(save(ws, tmp_path / "p.zip", "markdown"))
    ws.inventory.set_manual(by_name(ws)["prn.lan"].id, "alias", "Hall printer")
    second = archive(save(ws, tmp_path / "p.zip", "markdown"))
    assert len(second.keys() - first.keys()) == 1 and advice in second["index.md"]
    assert advice not in archive(save(ws, tmp_path / "p.zip", "markdown", query="type:nas"))["index.md"]


def test_the_codes_of_the_program_are_translated_for_a_reader(ws, tmp_path, monkeypatch):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"))
    device, = ws.inventory.devices()
    ws.inventory.set_manual(device.id, "criticality", "critical")
    monkeypatch.setitem(i18n._state, "texts", {"Critical": "Critique", "Printer": "Imprimante", "NAS": "Stockage"})
    pages = archive(save(ws, tmp_path / "p.zip", "markdown"))
    page = next(text for name, text in pages.items() if name != "index.md")
    assert "| Criticality | Critique |" in page and "| Type | Stockage |" in page
    device, = sheet(archive(save(ws, tmp_path / "n.zip", "netbox")), "devices")
    assert device["comments"] == "Criticality: Critique"
    assert table(save(ws, tmp_path / "d.csv", "csv-devices"))[0]["criticality"] == "critical"


def test_targets_never_leave_the_perimeter(make, tmp_path):
    ws = make("192.168.42.0/24", "fd00::/64")
    ws.add_scope(ScopeEntry.parse("192.168.42.64/28", excluded=True))
    t = Timeline(ws)
    t.run(*(t.host(ip) for ip in ("192.168.42.9", "192.168.42.66", "10.0.0.1", "fd00::5")), probed=False)
    lines = save(ws, tmp_path / "t.txt", "nmap-targets").read_text().splitlines()
    one = save(ws, tmp_path / "t.txt", "nmap-targets", query="ip:192.168.42.9").read_text()
    assert one.startswith("# Site, 1 address, ")
    assert lines[0].startswith("# Site, 2 addresses, ") and lines[1:] == [
        "# Left out because they are outside the perimeter or excluded from it: 2", "# IPv4", "192.168.42.9",
        "# IPv6, with the option -6", "fd00::5"]


@pytest.fixture
def poisoned(ws):
    """A network that tries to write in every document."""
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, HOSTILE, model=HOSTILE, os=f"Linux {HOSTILE}", services=[
        t.tcp(80, HOSTILE, HOSTILE, HOSTILE), t.tcp(23, "telnet", HOSTILE)]),
          t.host("192.168.42.10", CAMERA, "../../etc/passwd"))
    device = ws.inventory.find("192.168.42.9")
    ws.inventory.set_manual(device.id, "notes", f"# Title\n- list\n1. one\n{HOSTILE}\n---")
    ws.inventory.set_tags(device.id, ["=1+1", "@x"])
    ws.inventory.add_link(device.id, ws.inventory.find("192.168.42.10").id, a_port="=A1", note=HOSTILE)
    ws.rename(HOSTILE)
    evaluate(ws)
    return ws


def test_no_cell_is_a_formula(poisoned, tmp_path):
    for fmt in ("csv-devices", "csv-services", "csv-findings", "csv-links"):
        rows = table(save(poisoned, tmp_path / "x.csv", fmt))
        cells = [cell for row in rows for cell in row.values()]
        assert rows and not any(cell.startswith(("=", "+", "-", "@", "\t")) for cell in cells)
        assert any(cell.startswith("'=") for cell in cells) or fmt == "csv-findings"
    for name, text in archive(save(poisoned, tmp_path / "x.zip", "netbox")).items():
        if name.endswith(".csv"):
            cells = [cell for row in csv.reader(io.StringIO(text)) for cell in row]
            assert not any(cell.startswith(("=", "+", "-", "@")) for cell in cells)


def test_no_page_is_formatted_by_the_network(poisoned, tmp_path):
    files = archive(save(poisoned, tmp_path / "x.zip", "markdown"))
    assert all(re.fullmatch(r"index\.md|devices/[a-z0-9-]+\.md", name) for name in files)
    for text in files.values():
        bare = re.sub(r"\\[!-/:-@\[-`{-~]", "", text)            # without what is escaped
        assert "<" not in bare and "http://" not in text and "`*" not in bare and "[x]" not in bare
        for line in text.splitlines():
            if line.startswith("|"):
                assert len(re.findall(r"(?<!\\)\|", line)) in (3, 5, 6, 7)
    page = next(text for name, text in files.items() if "\n## Notes\n" in text)
    notes = page.split("## Notes\n\n")[1].split("\n\n")[0].splitlines()
    assert [line.strip()[:3] for line in notes] == ["\\# ", "\\- ", "1\\.", "\\=A", "\\--"]


def test_the_map_is_valid_whatever_the_names(poisoned, tmp_path):
    for fmt in ("svg", "graphml"):
        root = ET.parse(save(poisoned, tmp_path / "x", fmt)).getroot()
        assert not [e for e in root.iter() if e.tag.endswith("script")]
    lines = save(poisoned, tmp_path / "x", "dot").read_text().splitlines()
    assert lines[0] == "graph network {" and lines[-1] == "}"
    assert all(len(re.findall(r'(?<!\\)(?:\\\\)*"', line)) % 2 == 0 for line in lines)


def test_an_export_survives_the_round_trip_of_hostile_names(poisoned, make, tmp_path):
    other = make()
    load(other, save(poisoned, tmp_path / "x.json", "json"))
    assert sorted(map(summary, other.inventory.devices())) == sorted(map(summary, poisoned.inventory.devices()))


def test_an_empty_workspace_can_be_exported(ws, tmp_path):
    for fmt in EXPORTS:
        assert save(ws, tmp_path / f"empty-{fmt}", fmt).stat().st_size


def test_a_failure_keeps_the_previous_file(site, tmp_path, monkeypatch):
    path = tmp_path / "devices.csv"
    path.write_text("previous")

    def fail(chosen, out):
        out.write(b"half")
        raise OSError(28, "No space left on device")
    monkeypatch.setattr("ruxnetmap.interop.export.devices", fail)
    with pytest.raises(RuxError, match="could not be written"):
        save(site.ws, path, "csv-devices")
    cancel = Cancel()
    cancel.set()
    with pytest.raises(StopScan):
        save(site.ws, path, "markdown", cancel=cancel)
    assert path.read_text() == "previous" and os.listdir(tmp_path).count("devices.csv") == 1
    assert not [name for name in os.listdir(tmp_path) if name.startswith(".rux-")]
    with pytest.raises(RuxError, match="could not be written"):
        save(site.ws, tmp_path / "missing" / "x.csv", "json")
    with pytest.raises(RuxError, match="is not an export format"):
        save(site.ws, path, "xlsx")


# Life of an import

def test_a_cancelled_import_leaves_nothing(ws, put):
    path = put("list.csv", "Name;IP\n" + "".join(f"h{i};192.168.42.{i}\n" for i in range(1, 200)))
    early, late = Cancel(), Cancel()
    early.set()
    with pytest.raises(StopScan):
        load(ws, path, cancel=early)
    with pytest.raises(StopScan):
        load(ws, path, cancel=late, progress=lambda text, part: late.set())
    assert late.is_set() and not ws.runs.recent() and not ws.inventory.devices()


def test_an_import_that_fails_before_the_inventory_leaves_nothing(ws, put, monkeypatch):
    def broken(ws, run_id):
        raise RuntimeError("defect")
    monkeypatch.setattr("ruxnetmap.interop.intake.digest", broken)
    with pytest.raises(RuntimeError):
        load(ws, put("scan.xml", report(host("192.168.42.9"))))
    assert not ws.runs.recent() and not ws.inventory.devices()


def test_an_import_contacts_nobody_and_runs_nothing(make, monkeypatch):
    def refused(*_, **__):
        raise AssertionError("an import only reads a file")
    monkeypatch.setattr(socket, "socket", refused)
    monkeypatch.setattr(socket, "getaddrinfo", refused)
    monkeypatch.setattr(subprocess, "Popen", refused)
    for name in FILES:
        assert load(make("192.168.42.0/23", "192.168.60.0/24"), FIXTURES / name).devices > 0


@pytest.mark.parametrize("name", FILES)
def test_a_file_converted_to_utf_16_says_the_same(make, put, name):
    """In PowerShell 5, "nmap -oX - > scan.xml" writes UTF-16 under a line that still announces UTF-8."""
    raw = (FIXTURES / name).read_bytes()
    text = raw.decode("cp1252" if name == "devices-fr.csv" else "utf-8-sig")
    here, there = (make("192.168.42.0/23", "192.168.60.0/24") for _ in range(2))
    load(here, put("file", raw))
    load(there, put("file", b"\xff\xfe" + text.encode("utf-16-le")))
    assert [summary(d) for d in there.inventory.devices()] == [summary(d) for d in here.inventory.devices()] != []


def damaged(rnd, raw):
    """The same file with values of another type, or with bytes changed, added and removed."""
    if raw[:1] in (b"{", b"[") and rnd.random() < 0.7:
        part = rnd.choice((0.01, 0.1, 0.5))
        wrong = ("null", "true", "-1", "1e999", "9" * 400, "[]", "{}", "[[1]]", '"x"', '{"value": 3}')
        return re.sub(r'"[^"]*"(?!\s*:)|-?\b\d[\d.]*|true|false|null',
                      lambda m: rnd.choice(wrong) if rnd.random() < part else m[0], raw.decode()).encode()
    data = bytearray(raw)
    for _ in range(rnd.choice((1, 3, 30))):
        at = rnd.randrange(len(data) + 1)
        data[at:at + rnd.choice((0, 1, 1, 200))] = rnd.choice(
            (b"", b"\0", b"\xff", b";", b'"', b"\n", b"<", b"&x;", b"-", b"9" * 30))
    return bytes(data)


@pytest.mark.parametrize("name", FILES)
def test_a_damaged_file_is_read_in_part_or_refused(make, put, name):
    ws, rnd, raw = make("192.168.42.0/23", "192.168.60.0/24"), random.Random(name), (FIXTURES / name).read_bytes()
    for _ in range(60):
        runs = ws.db.value("SELECT count(*) FROM runs")
        path = put("file", damaged(rnd, raw))
        try:
            done = load(ws, path)
        except ImportRejected:
            done = None
        kept = done is not None and done.run_id is not None
        assert ws.db.value("SELECT count(*) FROM runs") == runs + kept and (not kept or done.devices)
    assert ws.db.value("SELECT max(score) FROM facts WHERE source <> 'ieee'") <= 75


def test_a_hundred_thousand_lines_are_read(ws, put):
    lines = (f"h{i};10.{i >> 16}.{i >> 8 & 255}.{i & 255};{'x' * (i % 40)}" for i in range(257, 100_257))
    done = load(ws, put("list.csv", "Name;IP;Notes\n" + "\n".join(lines)))
    assert (done.kind, done.devices, done.skipped) == ("csv", 0, 100_000)
    assert said(done) == ["100\N{NO-BREAK SPACE}000 addresses are outside the perimeter of this workspace and were "
                          "not imported."]


def test_progress_goes_forward(ws):
    seen = []
    load(ws, FIXTURES / "devices-fr.csv", progress=lambda text, part: seen.append((str(text), part)))
    parts = [part for _, part in seen]
    assert parts == sorted(parts) and parts[-1] == 1.0 and seen[-1][0] == "Updating the inventory"


def test_two_cards_for_one_address_are_both_kept(ws, put):
    intake = Intake(ws, Source(put("x", b"x")), "test")
    records = [HostRecord(ip_address("192.168.42.9"), mac, "unknown", seen_at=iso(START))
               for mac in (NAS, CAMERA, None)]
    done = intake.store([Entry([record]) for record in records])
    assert done.devices == 2 and done.skipped == 2
    assert {(d.ip, d.macs[0], d.get("interface.address")) for d in ws.inventory.devices()} == {
        ("192.168.42.9", NAS, ""), ("", CAMERA, "192.168.42.9")}
