"""Findings: raised with evidence, never from an open port alone, and closed when the cause is gone."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

import pytest

from ruxnetmap.audit import rules
from ruxnetmap.audit.engine import evaluate
from ruxnetmap.audit.policy import Policy, PolicyError
from ruxnetmap.audit.support import Support
from ruxnetmap.core.model import Severity
from ruxnetmap.core.text import iso
from ruxnetmap.intel.osnames import from_ssh
from ruxnetmap.storage.findings import Status
from ruxnetmap.storage.workspace import Workspaces
from scenario import START, Timeline

MAC, OTHER = "00:50:B6:00:00:10", "00:80:77:00:00:20"


@pytest.fixture
def t(tmp_path):
    ws = Workspaces(tmp_path / "home").create("Site")
    yield Timeline(ws)
    ws.close()


def audit(t, **options):
    return evaluate(t.ws, t.last, now=START + timedelta(days=t.day), **options)


def found(t, open_only=True):
    return {f.rule: f for f in t.ws.findings.select(open_only=open_only)}


def certificate(**changes):
    values = {"subject": "CN=nas", "common_name": "nas", "names": ["nas.corp.example"], "sha256": "ab" * 32,
              "not_before": iso(START - timedelta(days=100)), "not_after": iso(START + timedelta(days=400)),
              "key": "RSA", "bits": 2048, "signature": "sha256WithRSAEncryption", "self_signed": False}
    return values | changes


def tls(t, port=443, versions=("TLSv1.2", "TLSv1.3"), trust="trusted", weak=(), **changes):
    data = {"source": "tls", "certificate": certificate(**changes), "versions": list(versions), "trust": trust}
    if weak:
        data["weak_ciphers"] = list(weak)
    return t.tcp(port, "https", tunnel="ssl", tls=data)


def test_a_clean_device_raises_nothing(t):
    t.run(t.host("192.168.42.10", MAC, "nas.corp.example", type="nas", services=[
        tls(t), t.tcp(22, "ssh", "OpenSSH", "9.6p1", details={"ssh_protocol": "2.0"})]))
    audit(t)
    assert not found(t)


def test_telnet_has_the_confidence_of_its_identification(t):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(23, "telnet")]),
          t.host("192.168.42.20", OTHER, services=[t.tcp(23, "telnet", score=25)]))
    audit(t)
    by_score = sorted(t.ws.findings.select(), key=lambda f: f.score)
    assert [f.rule for f in by_score] == ["cleartext-login"] * 2 and [f.score for f in by_score] == [25, 95]
    assert {f.severity for f in by_score} == {Severity.HIGH}
    assert "not verified" in rules.evidence(by_score[0])[0] and "Telnet" in rules.message(by_score[1])


def test_an_unusual_port_known_by_number_only_raises_nothing(t):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(2323, "telnet", score=25), t.tcp(3306, "mysql", score=25)]))
    audit(t)
    assert not found(t)


def test_certificates(t):
    t.run(t.host("192.168.42.10", MAC, "nas.corp.example", services=[
        tls(t, 443, not_after=iso(START - timedelta(days=3)), sha256="01" * 32),
        tls(t, 8443, not_after=iso(START + timedelta(days=5)), sha256="02" * 32),
        tls(t, 9443, bits=1024, signature="sha1WithRSAEncryption", sha256="03" * 32),
        tls(t, 10443, self_signed=True, signature="sha1WithRSAEncryption", trust="self-signed certificate",
            sha256="04" * 32),
        tls(t, 11443, versions=("SSLv3", "TLSv1", "TLSv1.2"), weak=("TLS_RSA_WITH_RC4_128_SHA",), sha256="05" * 32),
        tls(t, 12443, names=["old.corp.example"], sha256="06" * 32)]))
    audit(t)
    by_port = {}
    for f in t.ws.findings.select():
        by_port.setdefault(f.service, set()).add(f.rule)
    assert by_port == {"tcp/443": {"tls-expired"}, "tcp/8443": {"tls-expiring"},
                       "tcp/9443": {"tls-weak-key", "tls-weak-signature"}, "tcp/10443": {"tls-untrusted"},
                       "tcp/11443": {"tls-old-version", "tls-weak-cipher"}, "tcp/12443": {"tls-name"}}
    everything = {f.service: f for f in t.ws.findings.select() if f.rule in ("tls-expiring", "tls-old-version",
                                                                             "tls-weak-key")}
    assert everything["tcp/8443"].severity is Severity.MEDIUM and everything["tcp/9443"].severity is Severity.HIGH
    assert everything["tcp/11443"].severity is Severity.HIGH


def test_a_finding_closes_when_the_cause_is_gone_and_reopens(t):
    old, new = tls(t, not_after=iso(START - timedelta(days=3))), tls(t, sha256="cd" * 32)
    t.run(t.host("192.168.42.10", MAC, services=[old]))
    assert audit(t)["new"] == 1
    t.run(t.host("192.168.42.10", MAC, services=[new]))
    assert audit(t)["resolved"] == 1 and not found(t)
    t.run(t.host("192.168.42.10", MAC, services=[old]))
    assert audit(t)["reopened"] == 1 and found(t)["tls-expired"].status is Status.NEW


def test_the_decision_of_the_operator_survives_the_next_evaluation(t):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(23, "telnet")]))
    audit(t)
    t.ws.findings.set_status(found(t)["cleartext-login"].id, Status.ACCEPTED, "Console of an old PBX")
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(23, "telnet")]))
    audit(t)
    kept = found(t, open_only=False)["cleartext-login"]
    assert kept.status is Status.ACCEPTED and kept.note == "Console of an old PBX"
    assert not t.devices()[0].findings


def test_services_and_their_settings(t):
    t.run(t.host("192.168.42.10", MAC, type="router", smb__dialects="NT LM 0.12 (SMBv1), 2.0.2",
                 smb__signing="not required", role="domain-controller", services=[
        t.tcp(80, "http", details={"http_status": 200, "http_title": "Login"}),
        t.tcp(81, "http", details={"http_status": 200, "http_redirect": "https://nas/"}),
        t.tcp(82, "http", details={"http_status": 401, "http_auth": "basic", "http_realm": "Printer"}),
        t.tcp(22, "ssh", details={"ssh_protocol": "1.99", "ssh_weak": ["diffie-hellman-group1-sha1"]}),
        t.tcp(445, "microsoft-ds"),
        t.tcp(3389, "ms-wbt-server", details={"rdp_layers": ["CredSSP (NLA)", "Native RDP"]}),
        t.tcp(5900, "vnc", details={"vnc_security": ["None"]}),
        t.tcp(6379, "redis", details={"open_access": True}),
        t.tcp(21, "ftp", details={"ftp_anonymous": True}),
        t.tcp(2375, "docker"), t.tcp(502, "modbus")]))
    audit(t)
    seen = {f.rule: str(f.severity) for f in t.ws.findings.select()}
    assert seen == {"http-admin": "low", "http-login": "medium", "ssh-v1": "medium", "ssh-weak": "low",
                    "smb1": "high", "smb-signing": "high", "rdp-nla": "medium", "vnc-open": "critical",
                    "open-access": "critical", "ftp-anonymous": "medium", "cleartext-possible": "medium",
                    "control-interface": "critical", "industrial": "medium"}


def test_a_database_matters_when_reached_from_another_segment(t):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(5432, "postgresql")]),
          t.host("10.9.0.7", services=[t.tcp(3306, "mysql", "MySQL", "8.4.1")]), vantage="192.168.42.100/24")
    audit(t)
    finding, = t.ws.findings.select()
    assert finding.rule == "database-routed" and finding.params["vantage"] == "192.168.42.100"
    assert "192.168.42.100" in rules.message(finding, "meaning")


def test_network_problems(t):
    record = t.host("192.168.42.10", MAC, arp__conflict=OTHER)
    record.add("hostname", "old-name.corp.example", "dns", "ptr", 75, detail={"consistent": False})
    t.run(record)
    audit(t)
    seen = found(t)
    assert set(seen) == {"duplicate-ip", "dns-mismatch"}
    assert MAC in rules.message(seen["duplicate-ip"], "meaning") and OTHER in seen["duplicate-ip"].params["macs"]


def test_unreviewed_devices_matter_once_a_baseline_exists(t):
    t.run(t.host("192.168.42.10", MAC), t.host("192.168.42.20", OTHER))
    audit(t)
    assert not found(t)
    first, second = t.devices()
    t.ws.inventory.set_manual(first.id, "approved", "yes")
    audit(t)
    finding, = t.ws.findings.select()
    assert finding.rule == "unapproved" and finding.device_id == second.id


def test_a_changed_host_key_stays_until_someone_looks(t):
    t.run(t.host("192.168.42.10", MAC, ssh__hostkey="ssh-ed25519 SHA256:aaa"))
    t.run(t.host("192.168.42.10", MAC, ssh__hostkey="ssh-ed25519 SHA256:bbb"))
    audit(t)
    finding = found(t)["hostkey-changed"]
    assert finding.kind == "change" and "aaa" in rules.message(finding, "meaning")
    t.day += 200
    audit(t)
    assert "hostkey-changed" in found(t)


# Support dates

@pytest.mark.parametrize(("name", "ended"), [
    ("Windows Server 2012 R2", True), ("Windows Server 2022", False),
    ("Windows 7 / Server 2008 R2 (build 7601)", True),
    ("Windows 10 1809 / Server 2019 (build 17763)", False), ("Windows 10", True), ("Windows 11", False),
    ("Windows 8.1 / Server 2012 R2 (build 9600)", True), ("Windows XP", True), ("Windows", None),
    ("Windows Server 23H2 (build 25398)", True), ("Windows 11 23H2 (build 22631)", True),
    ("Windows 11 25H2 (build 26200)", False), ("Windows 11 26H1 (build 28000)", False),
    ("Windows 11 26H2 (build 26300)", False), ("Windows 10 2004 / Server 2004 (build 19041)", True),
    ("Windows 10 1909 / Server 1909 (build 18363)", True), ("Windows (build 29999)", None),
    ("Ubuntu 18.04", True), ("Ubuntu 24.04", False), ("Debian 10", True), ("Debian GNU/Linux 12 (bookworm)", False),
    ("CentOS Linux 7", True), ("Red Hat Enterprise Linux Server 6", True), ("FreeBSD 12.4", True),
    ("Linux 5.4", None), ("Synology DSM 7.2", None), ("macOS 10.13", True),
])
def test_support_of_systems(name, ended):
    entry = Support().system(name)
    limit = datetime(2026, 12, 1, tzinfo=UTC).date()
    assert (entry is None) if ended is None else (entry is not None and (entry.end < limit) is ended)


@pytest.mark.parametrize(("product", "version", "expected"), [
    ("MySQL", "5.7.33", "MySQL 5.7"), ("PostgreSQL DB", "9.6.0 or later", None), ("Apache httpd", "2.2.15", "2.2"),
    ("Apache httpd", "2.4.57", None), ("MySQL", "5.7.33-0ubuntu0.18.04.1", None), ("MariaDB", "10.3.39", "10.3"),
    ("Microsoft IIS httpd", "7.5", "IIS 7.5"), ("Samba smbd", "4.6.2", None), ("nginx", "1.14.0", None),
])
def test_support_of_products(product, version, expected):
    entry = Support().product(product, version)
    assert (entry is None) if expected is None else (entry is not None and expected in entry.name)


def test_an_obsolete_system_is_reported_with_its_source(t):
    t.run(t.host("192.168.42.10", MAC, os="Ubuntu 18.04"))
    t.day = 200
    audit(t)
    finding = found(t)["end-of-support"]
    assert "Ubuntu 18.04" in rules.message(finding) and "endoflife.date" in " ".join(rules.evidence(finding))


@pytest.mark.parametrize(("banner", "system"), [
    ("SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3", "Debian 12"),
    ("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.10", "Ubuntu 22.04"),
    ("SSH-2.0-OpenSSH_8.4p1 Raspbian-5+deb11u1", "Raspberry Pi OS 11"),
    ("SSH-2.0-OpenSSH_9.9 FreeBSD-20250219", "FreeBSD"),
    ("SSH-2.0-OpenSSH_9.8", ""), ("SSH-2.0-dropbear_2022.83", ""), ("SSH-2.0-OpenSSH_5.5p1 Ubuntu-1", "Ubuntu"),
])
def test_the_release_of_a_distribution_is_read_from_its_ssh_banner(banner, system):
    assert from_ssh(banner) == system


# Policies

def policy(**settings):
    return Policy.load("Site rule", settings).dump()


def test_policies(t):
    t.ws.save_policy("Databases", policy(kind="access", services="service:mysql", networks=["10.0.0.0/8"],
                                         severity="high"))
    t.ws.save_policy("Printers", policy(kind="ports", devices="type:printer", ports=["tcp/9100", "tcp/80-443"]))
    t.ws.save_policy("No telnet", policy(kind="forbidden", services="service:telnet", severity="critical"))
    t.ws.save_policy("Cameras", policy(kind="segment", devices="type:camera", networks=["192.168.90.0/24"]))
    t.ws.save_policy("OpenSSH", policy(kind="version", product="OpenSSH", minimum="9.0"))
    t.ws.save_policy("Broken", {"kind": "nothing"})
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(3306, "mysql"), t.tcp(22, "ssh", "OpenSSH", "8.4p1")]),
          t.host("192.168.42.20", OTHER, type="printer", services=[t.tcp(9100, "jetdirect"), t.tcp(23, "telnet")]),
          t.host("192.168.42.30", "3C:EF:8C:00:00:30", type="camera"), vantage="192.168.42.100/24")
    result = audit(t)
    seen = {(f.rule, f.service) for f in t.ws.findings.select() if f.rule.startswith("policy-")}
    assert seen == {("policy-access", "tcp/3306"), ("policy-port", "tcp/23"), ("policy-forbidden", "tcp/23"),
                    ("policy-segment", ""), ("policy-version", "tcp/22")}
    assert len(result["notices"]) == 1 and "Broken" in str(result["notices"][0])
    t.ws.delete_policy("Databases")
    assert audit(t)["resolved"] == 1


def test_a_family_of_versions_does_not_break_a_minimum(t):
    """"4" and "4.6.2 or later" can be the version 4.21 as well."""
    t.ws.save_policy("Samba", policy(kind="version", product="Samba smbd", minimum="4.10"))
    t.run(t.host("192.168.42.10", MAC, services=[
        t.tcp(port, "netbios-ssn", "Samba smbd", version) for port, version in (
            (445, "4"), (1445, "4.6.2 or later"), (2445, "3.X - 4.X"), (3445, "4.9.5"), (4445, "4.21.0"))]))
    audit(t)
    assert [f.service for f in t.ws.findings.select() if f.rule == "policy-version"] == ["tcp/3445"]


@pytest.mark.parametrize("settings", [
    {}, {"kind": "access", "services": "service:mysql"}, {"kind": "ports"}, {"kind": "ports", "ports": ["443"]},
    {"kind": "forbidden"}, {"kind": "access", "services": "service:x", "networks": ["zz"]},
    {"kind": "version", "product": "OpenSSH"}, {"kind": "segment", "networks": ["10.0.0.0/8"], "script": "rm"},
    {"kind": "forbidden", "services": "colour:red"}, {"kind": "ports", "ports": ["tcp/1"], "severity": "awful"},
])
def test_a_wrong_policy_is_refused(settings):
    from ruxnetmap.core.errors import RuxError
    with pytest.raises(RuxError) as error:
        Policy.load("Test", settings)
    assert str(error.value) and issubclass(PolicyError, RuxError)


def test_every_rule_text_can_be_formatted(t):
    class Everything(dict):
        def __missing__(self, key):
            return f"<{key}>"
    for rule in rules.RULES.values():
        for part in ("title", "meaning", "impact", "fix"):
            assert getattr(rule, part).format_map(Everything())
            assert "—" not in getattr(rule, part)
