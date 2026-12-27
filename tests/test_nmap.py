"""The Nmap adapter, with genuine reports recorded in the isolated lab and hostile ones."""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

from fakes import IP
from ruxnetmap.core.errors import ImportRejected, RuxError
from ruxnetmap.core.model import PortState
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.engine.profiles import PROFILES, Custom, recipe
from ruxnetmap.scanners import nmap, scripts
from ruxnetmap.scanners.nmap import NmapInfo, NmapJob, NmapReport, command, detect, execute, passes

FIXTURES = Path(__file__).with_name("fixtures")


def read(name, chunk=1 << 16):
    report, found, data = NmapReport(), [], (FIXTURES / name).read_bytes()
    for start in range(0, len(data), chunk):
        found += report.feed(data[start:start + chunk])
    report.close()
    return report, {str(r.ip): r for r in found}


def document(body, services="22,80", attributes=""):
    return (f'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun scanner="nmap" args="nmap" start="1790000000" '
            f'version="7.95"{attributes}><scaninfo type="syn" protocol="tcp" numservices="2" '
            f'services="{services}"/>'
            f'{body}<runstats><finished time="1790000009" exit="success"/></runstats></nmaprun>').encode()


def state(record, proto, port):
    listed = service(record, proto, port)
    return listed.state if listed else record.unlisted(proto).get(port)


def service(record, proto, port):
    return next((s for s in record.services if (s.proto, s.port) == (proto, port)), None)


def one(body, **options):
    record, = NmapReport().feed(document(body, **options))
    return record


# Reports

@pytest.mark.parametrize("chunk", [7, 4096, 1 << 20])
def test_genuine_report_whatever_the_reading_blocks(chunk):
    report, found = read("nmap-lab-tcp.xml", chunk)
    assert report.finished and report.version == "7.94SVN" and report.started.startswith("2026-12-23T16:17:43")
    assert sorted(found) == ["192.168.60.1", "192.168.60.10", "192.168.60.2", "192.168.60.20"]
    web = found["192.168.60.10"]
    ssh, http, https = sorted(web.services, key=lambda s: s.port)
    assert (ssh.product, ssh.version, ssh.score) == ("OpenSSH", "9.6p1 Ubuntu 3ubuntu13.20", 95)
    assert ssh.cpe == ("cpe:/a:openbsd:openssh:9.6p1",) and ssh.details["ssh_weak"] == []
    assert http.product == "nginx" and https.tunnel == "ssl"
    assert https.tls["certificate"]["common_name"] == "web-01.lab.test"
    assert web.ports["tcp.rest"] == "closed" and state(web, "tcp", 25) is PortState.CLOSED


def test_filtered_ports_are_not_reported_as_closed():
    _, found = read("nmap-lab-tcp.xml")
    database = found["192.168.60.20"]
    assert state(database, "tcp", 3306) is PortState.FILTERED
    assert service(database, "tcp", 6379).details["open_access"] is True


def test_ambiguous_udp_states_are_kept():
    _, found = read("nmap-lab-udp.xml")
    switch = found["192.168.60.2"]
    assert service(switch, "udp", 161).state is PortState.OPEN
    assert any(f.attribute == "snmp.engine" for f in switch.facts)
    states = {s.state for r in found.values() for s in r.services}
    assert states <= {PortState.OPEN, PortState.OPEN_FILTERED, PortState.CLOSED, PortState.FILTERED}


def test_a_host_that_never_answered_is_not_declared_present():
    """With -Pn, Nmap writes state="up" for every target."""
    silent = one('<host starttime="1790000001"><status state="up" reason="user-set"/><address addr="10.0.0.9" '
                 'addrtype="ipv4"/><ports><extraports state="filtered" count="2"><extrareasons '
                 'reason="no-response" count="2" proto="tcp" ports="22,80"/></extraports></ports></host>')
    assert silent.state == "unknown" and state(silent, "tcp", 22) is PortState.FILTERED
    refused = one('<host><status state="up" reason="user-set"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
                  '<port protocol="tcp" portid="22"><state state="closed" reason="reset"/></port></ports></host>')
    assert refused.state == "up"


def test_a_host_abandoned_by_nmap_proves_nothing_about_its_ports():
    report = NmapReport()
    record, = report.feed(document(
        '<host timedout="true"><status state="up" reason="echo-reply"/><address addr="10.0.0.9" addrtype="ipv4"/>'
        '<ports></ports></host>'))
    assert report.timed_out == ["10.0.0.9"] and record.ports == {}


def system(accuracy, *families, ports=("open", "closed")):
    used = "".join(f'<portused state="{s}" proto="tcp" portid="{i + 1}"/>' for i, s in enumerate(ports))
    match = "".join(f'<osmatch name="{f} 5.X" accuracy="{accuracy}"><osclass type="general purpose" vendor="{f}" '
                    f'osfamily="{f}" accuracy="{accuracy}"/></osmatch>' for f in families)
    record = one(f'<host><status state="up" reason="echo-reply"/><address addr="10.0.0.9" addrtype="ipv4"/>'
                 f'<os>{used}{match}</os></host>')
    return next((f.score for f in record.facts if f.attribute == "os"), None)


def test_system_detection_confidence_follows_its_conditions():
    assert system(100, "Linux") == 85
    assert system(92, "Linux") == 60 and system(80, "Linux") is None
    assert system(100, "Linux", ports=("open",)) == 45       # Nmap calls this unreliable.
    assert system(100, "Linux", "FreeBSD") == 60             # Two systems match equally well.


def test_a_closed_connection_identifies_nothing():
    record = one('<host><status state="up" reason="echo-reply"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
                 '<port protocol="tcp" portid="139"><state state="open" reason="syn-ack"/><service '
                 'name="tcpwrapped" method="probed" conf="8"/></port></ports></host>')
    found, = record.services
    assert (found.name, found.method, found.score) == ("netbios-ssn", "table", 25)


@pytest.mark.parametrize(("product", "version", "cpe", "expected"), [
    ("Samba smbd", "4.6.2", "samba:samba:4.6.2", "Samba smbd 4.6.2 or later samba:samba"),        # Nmap 7.94
    ("Samba smbd", "4", "samba:samba:4", "Samba smbd 4 samba:samba:4"),                           # Nmap 7.991
    ("MySQL", "5.5.5-10.3.39-MariaDB-0ubuntu0.20.04.2", "mariadb:mariadb:5.5.5-10.3.39-mariadb-0ubuntu0.20.04.2",
     "MariaDB 10.3.39-MariaDB-0ubuntu0.20.04.2 mariadb:mariadb:10.3.39-mariadb-0ubuntu0.20.04.2"),
    ("MariaDB", "5.5.5-10.11.6", "mariadb:mariadb:5.5.5-10.11.6", "MariaDB 10.11.6 mariadb:mariadb:10.11.6"),
    ("MariaDB", "11.8.2", "mariadb:mariadb:11.8.2", "MariaDB 11.8.2 mariadb:mariadb:11.8.2"),
    ("MySQL", "5.5.5-m3", "mysql:mysql:5.5.5-m3", "MySQL 5.5.5-m3 mysql:mysql:5.5.5-m3"),
])
def test_the_real_version_behind_a_misleading_one(product, version, cpe, expected):
    record = one('<host><status state="up" reason="syn-ack"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
                 '<port protocol="tcp" portid="3306"><state state="open" reason="syn-ack"/><service name="x" '
                 f'product="{product}" version="{version}" method="probed" conf="10"><cpe>cpe:/a:{cpe}</cpe>'
                 '</service></port></ports></host>')
    found, = record.services
    assert f"{found.product} {found.version} {found.cpe[0].removeprefix('cpe:/a:')}" == expected


@pytest.mark.parametrize(("version", "name"), [
    ("10.0.28000", "Windows 11 26H1"), ("10.0.26300", "Windows 11 26H2"), ("10.0.26200", "Windows 11 25H2"),
    ("10.0.26100", "Windows 11 24H2 / Server 2025"), ("10.0.25398", "Windows Server 23H2"),
    ("10.0.22631", "Windows 11 23H2"), ("10.0.19045", "Windows 10 22H2"),
    ("10.0.18363", "Windows 10 1909 / Server 1909"), ("10.0.17134", "Windows 10 1803 / Server 1803"),
    ("10.0.17763", "Windows 10 1809 / Server 2019"), ("6.1.7601", "Windows 7 / Server 2008 R2"),
    ("10.0.29999", "Windows"), ("10.0.26101", "Windows"),
])
def test_a_build_of_windows_is_named_only_when_it_is_known(version, name):
    """An unknown build used to receive the name of the previous one: 25H2 was reported as 24H2."""
    record = one('<host><status state="up" reason="syn-ack"/><address addr="10.0.0.9" addrtype="ipv4"/><ports>'
                 '<port protocol="tcp" portid="3389"><state state="open" reason="syn-ack"/>'
                 f'<script id="rdp-ntlm-info" output="x"><elem key="Product_Version">{version}</elem></script>'
                 '</port></ports></host>')
    found = next(f.value for f in record.facts if f.attribute == "os")
    assert found == f"{name} (build {version.rpartition('.')[2]})"


def test_an_interrupted_report_keeps_the_hosts_already_closed():
    data = (FIXTURES / "nmap-lab-tcp.xml").read_bytes()
    report = NmapReport()
    assert len(report.feed(data[:len(data) * 2 // 3])) >= 1
    assert not report.finished
    with pytest.raises(ImportRejected):
        report.close()


@pytest.mark.parametrize("data", [
    b"<report/>", b"<nmaprun><host></nmaprun>", b"not xml", b'<!DOCTYPE x SYSTEM "http://h/x"><nmaprun/>x',
    b'<!DOCTYPE n [<!ENTITY a "aaaa"><!ENTITY b "&a;&a;">]><nmaprun args="&b;"/>'])
def test_foreign_and_dangerous_documents_are_refused(data):
    report = NmapReport()
    with pytest.raises(ImportRejected):
        report.feed(data)
        report.close()


def test_damaged_values_are_ignored():
    body = ('<host starttime="x"><status state="up" reason="echo-reply"/><address addr="nope" addrtype="ipv4"/>'
            '</host><host><status/></host><host starttime="99999999999999"><status state="weird"/><address '
            'addr="10.0.0.1" addrtype="ipv4"/><address addr="zz" addrtype="mac"/><ports><port protocol="tcp" '
            'portid="70000"><state '
            'state="open"/></port><port protocol="tcp" portid="22"><state state="strange"/></port><port/></ports>'
            '<times srtt="abc"/><trace><hop ttl="x" ipaddr=""/></trace></host>')
    record, = NmapReport().feed(document(body))
    assert str(record.ip) == "10.0.0.1" and record.mac is None and record.state == "unknown"
    assert [(s.port, s.state) for s in record.services] == [(22, PortState.UNKNOWN)]


# Job and arguments

@pytest.mark.parametrize("job", [
    NmapJob(), NmapJob(tcp="80; reboot"), NmapJob(tcp="top:0"), NmapJob(tcp="top:70000"), NmapJob(tcp="--script=x"),
    NmapJob(udp="53"), NmapJob(tcp="80", os=True), NmapJob(tcp="80", host_minutes=0),
    NmapJob(tcp="80", scripts=("http-shellshock",)), NmapJob(tcp="80", scripts=("ssl-cert,vuln",))])
def test_invalid_jobs_are_refused(job):
    with pytest.raises((RuxError, ValueError)):
        job.validated()


def test_arguments_are_structured_and_targets_stay_on_standard_input():
    job = NmapJob(tcp="80,443,8000-8002", udp="53,161", versions=True, os=True, scripts=("ssl-cert",), raw=True)
    tcp, udp = passes(job, rate=150)
    assert tcp[:3] == ("-sS", "-p", "T:80,443,8000-8002") and "-O" in tcp and "-Pn" in tcp
    assert udp[:3] == ("-sU", "-p", "U:53,161") and "-O" not in udp
    assert tcp[tcp.index("--max-rate") + 1] == "150"
    argv = command(NmapInfo(Path("/x/nmap"), "7.95", Path("/x/data")), tcp, ipv6=True, elevated=False)
    assert argv[:4] == ["/x/nmap", "--datadir", "/x/data", "-6"] and argv[-4:] == ["-iL", "-", "-oX", "-"]
    connect, = passes(NmapJob(tcp="top:200"), rate=10)
    assert connect[:4] == ("-sT", "--unprivileged", "--top-ports", "200")


def test_elevation_only_wraps_nmap():
    info = NmapInfo(Path("/x/nmap"), "7.95", None, elevate=Path("/usr/bin/pkexec"))
    assert command(info, ("-sS",), ipv6=False, elevated=True)[:3] == ["/usr/bin/pkexec", "/x/nmap", "-sS"]
    assert command(info, ("-sT",), ipv6=False, elevated=False)[:2] == ["/x/nmap", "-sT"]


def test_script_categories_of_the_installed_version_decide():
    catalogue = {"ssl-cert": frozenset({"safe"}), "nbstat": frozenset({"safe", "vuln"}),
                 "http-title": frozenset({"intrusive"}), "ftp-anon": frozenset({"auth", "safe"})}
    accepted, refused = scripts.verify(["ssl-cert", "nbstat", "http-title", "ftp-anon", "rpcinfo", "evil"],
                                       catalogue)
    assert accepted == ["ssl-cert", "ftp-anon"]
    assert [str(m).split()[2] for m in refused] == ["nbstat", "http-title", "rpcinfo", "evil"]
    assert not any(scripts.REVIEWED[n].sensitive for n in (*scripts.AUDIT, *scripts.IDENTIFY))
    assert NmapJob(tcp="21", scripts=("ftp-anon",)).sensitive and not NmapJob(tcp="21").sensitive


# A stand-in program, to control every behaviour of the process

@pytest.fixture
def tool(tmp_path):
    if sys.platform == "win32":
        pytest.skip("needs an executable script")

    def build(body):
        path = tmp_path / "nmap"
        path.write_text(f"#!{sys.executable}\nimport sys, time\n{body}\n")
        path.chmod(0o755)
        return path
    return build


def run(path, *targets, cancel=None, **options):
    hosts = []
    info = NmapInfo(path, "7.95")
    results = list(execute(info, ("-sT",), [IP(t) for t in targets], cancel=cancel or Cancel(),
                           on_host=hosts.append, **options))
    return results, hosts


def test_detection(tool):
    good = detect(tool("print('Nmap version 7.95 ( https://nmap.org )\\nCompiled with: libpcap-1.10.4 ipv6')"))
    assert good.usable and good.version == "7.95" and good.driver == "libpcap 1.10.4" and good.ipv6
    old = detect(tool("print('Nmap version 7.60 ( https://nmap.org )\\nCompiled without: ipv6')"))
    assert not old.usable and "too old" in str(old.problem) and not old.ipv6
    assert not detect(tool("print('something else')")).usable
    assert not detect(tool("sys.exit(3)")).usable


HOST = ('<host><status state="up" reason="syn-ack"/><address addr="{}" addrtype="ipv4"/><ports><port '
        'protocol="tcp" portid="22"><state state="open" reason="syn-ack"/></port></ports></host>')


def test_only_requested_hosts_are_accepted_from_the_tool(tool):
    data = document(HOST.format("10.0.0.5") + HOST.format("10.0.0.6")).decode()
    (result,), hosts = run(tool(f"assert sys.stdin.read() == '10.0.0.5\\n'\nprint({data!r})"), "10.0.0.5")
    assert result.complete and result.error is None and [str(h.ip) for h in hosts] == ["10.0.0.5"]


def test_families_run_apart(tool):
    data = document("").decode()
    results, _ = run(tool(f"sys.stdin.read()\nprint({data!r})"), "10.0.0.5", "fd00::5")
    assert ["-6" in r.argv for r in results] == [False, True]


def test_a_crash_keeps_the_partial_results(tool):
    data = document(HOST.format("10.0.0.5")).decode().partition("<runstats>")[0]
    (result,), hosts = run(tool(f"print({data!r})\nprint('boom', file=sys.stderr)\nsys.exit(1)"), "10.0.0.5")
    assert not result.complete and "boom" in str(result.error) and len(hosts) == 1


def test_cancellation_stops_the_tool(tool):
    cancel = Cancel()
    data = document(HOST.format("10.0.0.5")).decode().partition("<runstats>")[0]
    path = tool(f"print({data!r}, flush=True)\ntime.sleep(60)")
    hosts = []
    for result in execute(NmapInfo(path, "7.95"), ("-sT",), [IP("10.0.0.5")], cancel=cancel,
                          on_host=lambda h: (hosts.append(h), cancel.set("stop"))):
        assert not result.complete and result.seconds < 20
    assert len(hosts) == 1


# Profiles

RAW = NmapInfo(Path("/x/nmap"), "7.95", None, raw=True)


@pytest.fixture
def no_run(monkeypatch):
    names = {n: frozenset({"safe"}) for n in scripts.REVIEWED}
    monkeypatch.setattr("ruxnetmap.engine.profiles.catalogue", lambda _: names)
    monkeypatch.setattr("ruxnetmap.engine.profiles.top_ports", lambda _, n: tuple(range(1, n + 1)))
    return names


def test_every_profile_is_described():
    assert list(PROFILES) == ["passive", "quick", "standard", "services", "os", "audit", "lab"]
    assert all(all((p.purpose, p.tools, p.permissions, p.traffic, p.limits, p.risks)) for p in PROFILES.values())


def test_profiles_become_the_announced_methods(no_run):
    quick = recipe("quick", RAW)
    assert quick.nmap is None and quick.options.tcp_ports == ()
    passive = recipe("passive", RAW).options
    assert not any((passive.icmp, passive.arp, passive.dns, passive.mdns, passive.ssdp, passive.netbios))
    standard = recipe("standard", RAW).nmap
    assert not standard.versions and "6379" in standard.tcp and standard.scripts == ()
    system = recipe("os", RAW).nmap
    assert system.os and system.versions
    audit = recipe("audit", RAW)
    assert audit.nmap.udp and set(audit.nmap.scripts) == set(scripts.AUDIT) and not audit.disruptive


def test_missing_rights_and_tools_reduce_the_profile_and_say_so(no_run):
    limited = recipe("audit", NmapInfo(Path("/x/nmap"), "7.95"))
    assert not limited.nmap.udp and any("UDP ports are not tested" in str(n) for n in limited.notices)
    without = recipe("services", None)
    assert without.nmap is None and without.options.tcp_ports and "not installed" in str(without.notices[0])
    broken = recipe("services", NmapInfo(Path("/x/nmap"), "", problem=nmap.Message("Broken.")))
    assert "Broken." in str(broken.notices[0])


def test_sensitive_choices_need_their_own_confirmation(no_run):
    lab = recipe("lab", RAW, custom=Custom(tcp="21", scripts=("ftp-anon", "ssl-enum-ciphers")))
    assert len(lab.disruptive) == 2
    refused = recipe("lab", RAW, custom=Custom(tcp="21", scripts=("smb-brute",)))
    assert refused.nmap.scripts == () and "smb-brute" in str(refused.notices[0])
