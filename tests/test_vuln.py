"""Vulnerability data: imported as a stream, matched with caution, never presented as a proof."""
from __future__ import annotations

import gzip
import json
import lzma
import re
import zipfile
from datetime import timedelta

import pytest

from ruxnetmap.audit import rules
from ruxnetmap.audit.engine import evaluate
from ruxnetmap.core.errors import ImportRejected, ToolError
from ruxnetmap.core.inventory import Device, Service, Value
from ruxnetmap.core.model import Level, PortState, Severity
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.versions import compare, compare_packages
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.vuln import feeds
from ruxnetmap.vuln.assess import State, assess_device, concerns
from ruxnetmap.vuln.cpe import parse, split_version
from ruxnetmap.vuln.database import VulnDB
from scenario import START, Timeline

MAC = "00:50:B6:00:00:10"


def match(criteria, **bounds):
    return {"vulnerable": True, "criteria": criteria, **bounds}


def cve(number, matches=(), *, score=8.1, status="Analyzed", platform=(), modified="2026-05-01T10:00:00.000",
        **more):
    nodes = [{"operator": "OR", "negate": False, "cpeMatch": list(matches)}]
    configuration = {"nodes": nodes}
    if platform:
        nodes.append({"operator": "OR", "negate": False,
                      "cpeMatch": [{"vulnerable": False, "criteria": p} for p in platform]})
        configuration["operator"] = "AND"
    return {"id": number, "published": "2026-04-01T10:00:00.000", "lastModified": modified, "vulnStatus": status,
            "descriptions": [{"lang": "es", "value": "No"}, {"lang": "en", "value": f"Description of {number}."}],
            "metrics": {"cvssMetricV31": [
                {"type": kind, "cvssData": {"version": "3.1", "baseScore": value, "vectorString": kind}}
                for kind, value in (("Secondary", 2.0), ("Primary", score))]},
            "references": [{"url": "https://example.org/other", "tags": ["Exploit"]},
                           {"url": "javascript:alert(1)", "tags": ["Vendor Advisory"]},
                           {"url": "https://example.org/advisory", "tags": ["Vendor Advisory"]}],
            "configurations": [configuration] if matches else [], **more}


def cna(vendor, product, *versions, cpe=""):
    """What the publisher wrote. The NVD keeps it, and it is all there is before its own analysis."""
    return [{"source": "x", "affectedData": [{"vendor": vendor, "product": product, "cpes": [cpe] if cpe else [],
                                              "versions": [{"status": "affected"} | v for v in versions]}]}]


SSH = "cpe:2.3:a:openbsd:openssh:{}:*:*:*:*:*:*"
RECORDS = [
    cve("CVE-2024-6387", [match(SSH.format("*:*"), versionStartIncluding="8.6", versionEndExcluding="9.8"),
                          match(SSH.format("8.5:p1")), match(SSH.format("*:*"), versionEndExcluding="4.4")]),
    cve("CVE-2023-38408", [match(SSH.format("*:*"), versionEndExcluding="9.3"), match(SSH.format("9.3:p1"))],
        score=9.8),
    cve("CVE-2026-0001", [match(SSH.format("*:*"), versionEndIncluding="9.9")], score=5.0,
        platform=["cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*"]),
    cve("CVE-2026-0002", [match("cpe:2.3:a:f5:nginx:*:*:*:*:open_source:*:*:*", versionStartIncluding="1.3.0",
                                versionEndExcluding="1.25.4")], score=7.5),
    cve("CVE-2026-0003", [match("cpe:2.3:o:mikrotik:routeros:*:*:*:*:*:*:*:*", versionEndExcluding="6.49.7")]),
    cve("CVE-2026-0004", status="Rejected"),
    cve("CVE-2026-0005", status="Deferred", affected=[{"source": "x", "affectedData": [
        {"vendor": "Lighttpd", "product": "lighttpd", "versions": [
            {"version": "1.4.0", "lessThan": "1.4.60", "status": "affected"},
            {"version": "1.4.70", "status": "unaffected"}]}]}]),
]


def nvd(records=RECORDS, wrap=True):
    items = [{"cve": r} for r in records] if wrap else records
    return json.dumps({"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-20T03:00:00.000",
                       "vulnerabilities" if wrap else "cve_items": items}).encode()


def osv(path, notices):
    with zipfile.ZipFile(path, "w") as archive:
        for name, ecosystem, package, fixed, urgency in notices:
            events = [{"introduced": "0"}] + ([{"fixed": fixed}] if fixed else [])
            archive.writestr(f"{name}.json", json.dumps({
                "id": name, "modified": "2026-12-21T00:00:00Z", "related": ["CVE-1999-0001"], "affected": [{
                    "package": {"name": package, "ecosystem": ecosystem},
                    "ranges": [{"type": "ECOSYSTEM", "events": events}],
                    "ecosystem_specific": {"urgency": urgency}}, {"ranges": []}]}))
    return path


@pytest.fixture
def vulns(tmp_path):
    db = VulnDB(tmp_path / "vulns.sqlite3")
    (tmp_path / "nvdcve-2.0-2026.json.gz").write_bytes(gzip.compress(nvd()))
    assert feeds.import_file(db, tmp_path / "nvdcve-2.0-2026.json.gz") == len(RECORDS)
    yield db
    db.close()


@pytest.fixture
def t(tmp_path):
    ws = Workspaces(tmp_path / "home").create("Site")
    yield Timeline(ws)
    ws.close()


def kev(tmp_path, number="CVE-2024-6387"):
    path = tmp_path / "kev.json"
    path.write_text(json.dumps({"catalogVersion": "2026.12.22", "dateReleased": "2026-12-22T17:00:00.000Z",
                                "vulnerabilities": [{"cveID": number, "vulnerabilityName": "Race condition",
                                                     "dateAdded": "2026-06-01", "dueDate": "2026-06-22",
                                                     "requiredAction": "Update.",
                                                     "knownRansomwareCampaignUse": "Known"}]}))
    return path


def states(vulns, device):
    return {a.cve: a for _, _, found in assess_device(vulns, device) for a in found}


# Import

def test_import_reads_both_layouts_and_forgets_rejected_records(tmp_path, vulns):
    record = vulns.cve("cve-2024-6387")
    assert record.severity is Severity.HIGH and record.score == 8.1
    assert record.summary == "Description of CVE-2024-6387."
    assert record.references[0] == ("https://example.org/advisory", "Vendor Advisory")
    assert all(u.startswith("https://") for u, _ in record.references)
    assert vulns.cve("CVE-2026-0004") is None and vulns.date.startswith("2026-12-20")
    path = tmp_path / "CVE-2024.json.xz"
    path.write_bytes(lzma.compress(nvd([cve("CVE-2024-6387", status="Rejected", modified="2026-07-01T00:00:00")],
                                       wrap=False)))
    feeds.import_file(vulns, path)
    assert vulns.cve("CVE-2024-6387") is None
    assert {f.name for f in vulns.feeds()} == {"nvd-2026", "nvd-2024"}


def test_an_identifier_has_4_to_19_digits(tmp_path, vulns):
    """Its record format allows it, and the numbers of 2026 already have six."""
    longest, path = "CVE-2026-1234567890123456789", tmp_path / "long.json"
    path.write_bytes(nvd([cve(longest), cve(longest + "0"), cve("CVE-2026-123")]))
    assert feeds.import_file(vulns, path) == 1 and vulns.cve(longest).id == longest


def test_an_older_file_does_not_undo_a_newer_record(tmp_path, vulns):
    path = tmp_path / "old.json"
    path.write_bytes(nvd([cve("CVE-2024-6387", score=1.0, modified="2025-01-01T00:00:00")]))
    feeds.import_file(vulns, path)
    assert vulns.cve("CVE-2024-6387").score == 8.1 and list(vulns.affected([("a", "openbsd", "openssh")]))


def test_exploitation_figures(tmp_path, vulns):
    epss = tmp_path / "epss.csv.gz"
    epss.write_bytes(gzip.compress(b"#model_version:v2026.03.14,score_date:2026-12-22T00:00:00+0000\n"
                                   b"cve,epss,percentile\nCVE-2024-6387,0.41,0.97\nbad,1,2\nCVE-2024-1,9,9\n"))
    assert feeds.import_file(vulns, epss) == 1 and feeds.import_file(vulns, kev(tmp_path)) == 1
    record = vulns.cve("CVE-2024-6387")
    assert record.epss == 0.41 and record.kev["added"] == "2026-06-01" and record.kev["ransomware"]
    assert {f.name: f.published[:10] for f in vulns.feeds()} == {
        "nvd-2026": "2026-12-20", "epss": "2026-12-22", "kev": "2026-12-22"}


@pytest.mark.parametrize("content", [
    b"", b"hello", b'{"vulnerabilities": []}', nvd()[:-400], gzip.compress(nvd())[:-30], b"PK\x03\x04 not a zip",
    b'{"format":"NVD_CVE","vulnerabilities":[{"cve":{"id":"CVE-2024-1111"', b'{"resultsPerPage": 3}',
])
def test_a_damaged_file_changes_nothing(tmp_path, vulns, content):
    path = tmp_path / "damaged"
    path.write_bytes(content)
    before = vulns.db.value("SELECT count(*) FROM cves")
    with pytest.raises(ImportRejected):
        feeds.import_file(vulns, path)
    assert vulns.db.value("SELECT count(*) FROM cves") == before and len(vulns.feeds()) == 1


def test_a_decompression_bomb_is_stopped(tmp_path, vulns, monkeypatch):
    monkeypatch.setattr("ruxnetmap.config.MAX_FEED_BYTES", 1 << 20)
    path = tmp_path / "bomb.json.gz"
    path.write_bytes(gzip.compress(nvd()[:-2] + b" " * (8 << 20)))
    with pytest.raises(ImportRejected):
        feeds.import_file(vulns, path)


def test_import_can_be_cancelled(tmp_path, vulns):
    cancel = Cancel()
    cancel.set("Stopped.")
    path = tmp_path / "a.json"
    path.write_bytes(nvd())
    with pytest.raises(Exception, match="Stopped"):
        feeds.import_file(vulns, path, cancel=cancel)


def test_only_known_publishers_can_be_contacted(tmp_path):
    for url in ("http://nvd.nist.gov/x", "https://example.org/x", "file:///etc/passwd", "https://nvd.nist.gov:8443/x"):
        with pytest.raises(ToolError):
            feeds.download(url, tmp_path / "x")
    assert all(s.url.startswith("https://") for s in feeds.sources())
    for source in feeds.sources():
        feeds._allowed(source.url)
        if source.mirror:
            feeds._allowed(source.mirror)


def test_the_oldest_years_come_from_both_origins(vulns, monkeypatch):
    """The NVD puts everything older than 2002 in its file of 2002. Its copy has one file for each year."""
    asked, broken = [], set()

    def download(url, destination, **_options):
        year = re.search(r"(?:CVE|2\.0)-(\d{4})", url)[1]
        asked.append(year)
        if year in broken:
            raise ToolError("{url} answered {code}.", url=url, code=404)
        destination.write_bytes(lzma.compress(nvd([cve(f"CVE-{year}-0001")])))
        return ""
    monkeypatch.setattr(feeds, "download", download)
    first, second, *_ = feeds.sources()
    assert [count for _, count, _ in feeds.update(vulns, [first, second], mirror=True)] == [4, 1]
    assert asked == ["2002", "1999", "2000", "2001", "2003"] and vulns.cve("CVE-1999-0001")
    assert {"nvd-1999", "nvd-2002"} <= {f.name for f in vulns.feeds()}
    asked.clear()
    assert [count for _, count, _ in feeds.update(vulns, [first])] == [1] and asked == ["2002"]
    # One missing file is reported, and does not prevent the next ones.
    broken.add("2000")
    (_, count, error), (_, other, _) = feeds.update(vulns, [first, second], mirror=True)
    assert count is None and "CVE-2000" in error and other == 1
    assert all(not s.older for s in feeds.sources(2003))


def test_reading_an_inventory_never_creates_the_database(tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path / "none"))
    assert VulnDB.existing() is None and not (tmp_path / "none" / "vulnerabilities.sqlite3").exists()


# Names and versions

def test_product_names():
    assert parse(r"cpe:2.3:o:cisco:ios:15.2\(4\)e10:*:*:*:*:*:*:*").version == "15.2(4)e10"
    assert parse("cpe:/a:openbsd:openssh:8.2p1").name == ("a", "openbsd", "openssh")
    assert parse("cpe:2.3:a:x") is None and parse("nothing") is None
    assert split_version("8.2p1") == ("8.2", "p1") and split_version("9.2p1 Debian 2") == ("9.2", "p1")
    assert split_version("5.7.33-0ubuntu0.18.04.1") == ("5.7.33", "") and split_version("1.0.2k") == ("1.0.2k", "")
    # The public data writes these updates apart from the version, as "h18", "r3-s5" and "d110".
    assert split_version("11.1.2-h18") == ("11.1.2", "h18") and split_version("14.1-RELEASE-p5") == ("14.1", "p5")
    assert split_version("21.4R3-S5.4") == ("21.4", "r3-s5") and split_version("12.3R12.4") == ("12.3", "r12")
    assert split_version("15.1X49-D110.4") == ("15.1x49", "d110") and split_version("1.24.0-r6") == ("1.24.0", "")


@pytest.mark.parametrize(("a", "b", "result"), [
    ("8.4p1", "9.0", -1), ("9.0", "9.0.0", 0), ("1.0.2k", "1.0.2", 1), ("2.4.10", "2.4.9", 1),
    ("5.0-rc1", "5.0", -1), ("7.4", "7.4", 0), ("10.0p1", "9.9p2", 1), ("1.0.2k", "1.0.2u", -1),
    ("2022.83", "2022.82", 1), ("1.0.2a", "1.0.2", 1), ("3.12.0a1", "3.12.0", -1),
    ("1.0.2za", "1.0.2z", 1), ("15.2(4)e10", "15.2(4)e9", 1),
])
def test_versions_are_compared_part_by_part(a, b, result):
    assert compare(a, b) == result and compare(b, a) == -result


@pytest.mark.parametrize(("a", "b", "result"), [
    ("1:9.2p1-2+deb12u3", "1:9.2p1-2+deb12u2", 1), ("1:9.2p1-2", "1:9.2p1-2+deb12u1", -1), ("1:1.0", "2.0", 1),
    ("1.0~rc1-1", "1.0-1", -1), ("1:8.9p1-3ubuntu0.10", "1:8.9p1-3ubuntu0.7", 1), ("1.0-1", "1.0-1", 0),
])
def test_package_versions_follow_the_debian_policy(a, b, result):
    assert compare_packages(a, b) == result and compare_packages(b, a) == -result


def test_intervals():
    window = ["8.6", "", "9.8", "open"]
    assert concerns(window, "9.2", "p1") and not concerns(window, "9.8", "p1")
    assert concerns(["", "", "9.8", ""], "9.8", "p1") and concerns(["=", "8.5", "p1"], "8.5", "p1")
    assert not concerns(["=", "8.5", "p1"], "8.5", "p2") and not concerns(["=", "8.5", "-"], "8.5", "p1")
    assert not concerns(["4.4", "open", "", ""], "4.4", "") and concerns(["*"], "1", "")
    # A lower limit can also carry an update.
    portable = ["8.5p1", "", "9.8p1", "open"]
    assert [concerns(portable, *v) for v in (("8.4", "p1"), ("8.5", ""), ("8.5", "p1"), ("9.8", "p1"))] == [
        False, False, True, False]


def until(limit, *changes, start="0", **more):
    """A range of the CVE record format. A correction is written "2.5.2", the return of the flaw "!2.6.0"."""
    return {"version": start, "lessThan": limit, "changes": [
        {"at": c.lstrip("!"), "status": "affected" if c[0] == "!" else "unaffected"} for c in changes]} | more


@pytest.mark.parametrize(("published", "affected", "corrected"), [
    # The two examples of the CVE Program: one correction, then a version that brings the flaw back.
    (until("2.*", "2.5.2", start="2.0.0"), "2.0.0 2.5.1", "1.9 2.5.2 2.5.9 2.9 3.0"),
    (until("2.*", "2.6.3", "2.5.2", "!2.6.0", start="2.0.0"), "2.5.1 2.6.0 2.6.2", "2.5.2 2.5.9 2.6.3 2.9 3.0"),
    # Several corrections in a row: each one is made for its own branch.
    (until("11.1.6-h1", "11.1.6-h1", "11.1.2-h18", start="11.1.0"),
     "11.1.0 11.1.2-h17 11.1.3 11.1.4-h5 11.1.6", "11.0.9 11.1.2-h18 11.1.2-h20 11.1.6-h1 11.1.7"),
    (until("*", "26.2.5.13", "27.3.4.1", "28.0.1", start="17.0", versionType="otp"),
     "17.0 26.2.5.12 27.0 27.3.4 28.0", "16.4 26.2.5.13 26.2.5.20 27.3.4.1 28.0.1 29.0"),
    (until("10-12-01", "10-12-01", "10-11-02", "10-08-05", start="10-00"),
     "10-08-04 10-09-01 10-11-01 10-12", "10-08-05 10-08-06 10-11-02 10-12-01"),
    # "Versions 1.17.0 up to 2.0.4 are vulnerable. This is fixed in 2.1.0 and 1.21.19."
    (until("2.1.0", "1.21.19", start="1.17.0"), "1.17.0 1.21.18 2.0.0 2.0.4", "1.16.9 1.21.19 1.22.1 2.1.0"),
    # A correction made before the range belongs to an older branch.
    (until("2.1.0", "1.21.19", start="2.0.0"), "2.0.0 2.0.9", "1.21.18 2.1.0"),
    # A star is an infinity.
    (until("7.4.*", start="7.4.0"), "7.4.0 7.4.11", "7.3 7.5 8.0"),
    (until("*", start="4.0.0"), "4.0.0 4.21.3 9.0", "3.6.25"),
    (until("", lessThanOrEqual="3.*"), "0.1 3.99", "4.0"),
    (until("*", "!1.2", "1.4", status="unaffected"), "1.2 1.3.9", "1.1 1.4 2.0"),
    # The last affected version is not a correction, but a correction can stand at the same place.
    (until("", "1.5", lessThanOrEqual="2.0"), "1.0 1.4", "1.5 1.6 2.0"),
    (until("", "2.0", lessThanOrEqual="2.0"), "1.0 1.9", "2.0"),
    # At the beginning of a range, it is the beginning of the branch.
    (until("8.1.28", start="8.1.*"), "8.1.0 8.1.27", "8.0.30 8.1.28 8.2.0"),
    # The identifier of a commit is not a version, even when it starts with a digit. A number with a dot is one.
    (until("578d4001", start="1da177e4", versionType="git"), "", "1.0 26.2 400"),
    (until("*", "4e3bf867", versionType="git"), "", "1.0 26.2"),
    ({"version": "9806c239", "versionType": "git"}, "", "9806"),
    (until("2.18.9", "4e3bf867", start="2.18.0", versionType="git"), "2.18.0 2.18.8", "2.17 2.18.9"),
    # One version, with the habits of GitHub, Oracle and Cisco.
    ({"version": "< 2.11.5"}, "0.9 2.11.4", "2.11.5 2.12"),
    ({"version": ">= 3.3.0.1, <= v7.6"}, "3.3.0.1 7.6", "3.3.0.0 7.7"),
    ({"version": "> 1.0, < 1.4"}, "1.0.1 1.3.9", "1.0 1.4"),
    ({"version": "= 1.2.0"}, "1.2.0", "1.2.1"),
    ({"version": "8.4.0-8.4.13"}, "8.4.0 8.4.13", "8.3.9 8.4.14"),
    ({"version": "15.2(4)E10"}, "15.2(4)e10", "15.2(4)e9 15.2"),
    ({"version": "9.2\\(3\\)"}, "9.2(3)", "9.2(4)"),
    ({"version": "All versions"}, "0.1 9.9", ""),
    ({"version": "prior to 2.0"}, "", "1.0 2.0"), ({"version": "n/a"}, "", "1.0"),
])
def test_the_ranges_of_the_publishers_are_read_as_their_format_says(published, affected, corrected):
    record = cve("CVE-2026-2001", affected=cna("x", "y", published))
    entries = feeds._cve(record)[1].get((("a", "x", "y"), "cna", ""), [])
    named = f"{affected} {corrected}".split()
    assert [v for v in named if any(concerns(e, *split_version(v)) for e in entries)] == affected.split()


def test_a_long_list_of_versions_is_kept(vulns, tmp_path):
    """Cisco names each concerned version of IOS: 943 of them in a record of 2026."""
    path = tmp_path / "long.json"
    path.write_bytes(nvd([cve("CVE-2026-2201", affected=cna("Cisco", "IOS", *(
        {"version": f"15.2({n // 26})E{n % 26}"} for n in range(943))))]))
    feeds.import_file(vulns, path)
    statement, = vulns.affected([("a", "cisco", "ios")])
    assert len(statement.versions) == 943


PUBLIC_NAMES = {
    "f5:nginx": "nginx 1.29.1", "f5:nginx_open_source": "nginx 1.29.1", "python:cpython": "Python 3.11.2",
    "python_software_foundation:cpython": "Python 3.11.2", "nodejs:node": "Node.js 22.1.0",
    "isc:bind_9": "ISC BIND 9.18.1", "mongodb:mongodb_server": "MongoDB 7.0.1", "php_group:php": "PHP 8.1.2",
    "apache_software_foundation:apache_http_server": "Apache httpd 2.4.62",
    "eclipse_foundation:eclipse_mosquitto": "Mosquitto 2.0.11", "eclipse_foundation:eclipse_jetty": "Jetty 9.4.40",
    "proftpd_project:proftpd": "ProFTPD 1.3.8", "mariadb:mariadb_server": "MariaDB 10.11.6",
    "oracle_corporation:mysql_server": "MySQL 8.4.1", "openssl_projects:openssl_library": "OpenSSL 3.0.2",
    "juniper:junos": "Junos 21.4R3-S4.9", "juniper_networks:junos_os": "Junos 21.4R3-S4.9",
    "palo_alto_networks:pan-os": "PAN-OS 11.1.2-h17", "hpe:arubaos-cx": "ArubaOS-CX FL.10.13.1000",
    "pfsense:pfsense": "pfSense 2.7.2-RELEASE", "netgate:pfsense_ce": "pfSense 2.7.2-RELEASE",
    "synology:diskstation_manager_dsm": "DSM 7.2.1-69057", "cisco:cisco_nx-os_software": "Cisco NX-OS 9.3(5)",
    "cisco:cisco_ios_xe_software": "Cisco IOS XE 17.9.4",
    "proxmox_server_solutions_gmbh:proxmox_virtual_environment_ve": "Proxmox VE 8.1.4"}


def test_a_program_is_compared_under_each_of_its_public_names(vulns, tmp_path):
    """The public name of a program changes with the years: the NVD calls nginx otherwise since 2025."""
    path = tmp_path / "names.json"
    path.write_bytes(nvd([cve(f"CVE-2026-{3000 + n}", affected=cna(*name.split(":"), {"version": "< 99"}))
                          for n, name in enumerate(PUBLIC_NAMES)]))
    feeds.import_file(vulns, path)
    missing = []
    for n, text in enumerate(PUBLIC_NAMES.values()):
        product, _, version = text.rpartition(" ")
        device = Device("x", "", "", services=[Service("tcp", 1, PortState.OPEN, "x", product, version, score=95)])
        device.values["os"] = Value(text, Level.CONFIRMED, 90, "test", "given", "")
        if f"CVE-2026-{3000 + n}" not in states(vulns, device):
            missing.append(text)
    assert missing == []


def test_an_open_range_announces_no_correction(t, vulns, tmp_path):
    path, name = tmp_path / "open.json", "cpe:2.3:o:fortinet:fortios:7.4.1:*:*:*:*:*:*:*"
    ranges = {"CVE-2026-2101": until("7.4.*", start="7.4.0"), "CVE-2026-2102": until("*"),
              "CVE-2026-2103": until("7.4.12", start="7.4.0")}
    path.write_bytes(nvd([cve(k, affected=cna("Fortinet", "FortiOS", v, cpe=name)) for k, v in ranges.items()]))
    feeds.import_file(vulns, path)
    t.run(t.host("192.168.42.10", MAC, os="FortiOS 7.4.11"))
    found = states(vulns, t.only())
    assert {k: (a.fixed, a.score) for k, a in found.items()} == {
        "CVE-2026-2101": ("", 50), "CVE-2026-2102": ("", 25), "CVE-2026-2103": ("7.4.12", 50)}


# Assessment

def test_upstream_version_is_a_possibility(t, vulns):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(22, "ssh", "OpenSSH", "9.2p1")]))
    found = states(vulns, t.only())
    assert set(found) == {"CVE-2024-6387", "CVE-2023-38408", "CVE-2026-0001"}
    assert all(a.state is State.POTENTIAL for a in found.values())
    assert found["CVE-2024-6387"].score == 65 and found["CVE-2024-6387"].fixed == "9.8"
    # The flaw that needs another product is kept, with a low confidence and its condition.
    assert found["CVE-2026-0001"].score == 35 and "apple macos" in found["CVE-2026-0001"].condition


def test_a_distribution_package_is_undecided_without_its_own_data(t, vulns):
    t.run(t.host("192.168.42.10", MAC, services=[
        t.tcp(80, "http", "nginx", "1.18.0", details={"http_server": "nginx/1.18.0 (Ubuntu)"})]))
    found = states(vulns, t.only())
    assert found["CVE-2026-0002"].state is State.INSUFFICIENT and found["CVE-2026-0002"].score == 30


def test_a_corrected_package_is_recognised(t, vulns, tmp_path):
    feeds.import_file(vulns, osv(tmp_path / "all.zip", [
        ("DEBIAN-CVE-2024-6387", "Debian:12", "openssh", "1:9.2p1-2+deb12u3", "not yet assigned"),
        ("DEBIAN-CVE-2026-7777", "Debian:12", "openssh", "1:9.2p1-2+deb12u9", "not yet assigned"),
        ("DEBIAN-CVE-2026-8888", "Debian:12", "openssh", "", "unimportant"),
        ("DEBIAN-CVE-2026-9999", "Debian:12", "openssh", "", "not yet assigned"),
        ("DEBIAN-CVE-2026-1111", "Debian:12", "kernel", "", "high")]))
    banner = "SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3"
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(22, "ssh", "OpenSSH", "9.2p1", details={"banner": banner})]))
    found = {k: a.state for k, a in states(vulns, t.only()).items()}
    assert found == {"CVE-2024-6387": State.PATCHED, "CVE-2026-7777": State.POTENTIAL,
                     "CVE-2026-8888": State.NOT_AFFECTED, "CVE-2026-9999": State.POTENTIAL,
                     "CVE-2023-38408": State.NOT_AFFECTED, "CVE-2026-0001": State.NOT_AFFECTED}
    assert states(vulns, t.only())["CVE-2026-7777"].score == 85


@pytest.mark.parametrize(("version", "banner"), [
    ("10.3.39-MariaDB-0ubuntu0.20.04.2", ""),                          # read by Nmap
    ("10.3.39", "Y 5.5.5-10.3.39-MariaDB-0ubuntu0.20.04.2 abc"),       # read by the native check
])
def test_the_package_of_mariadb_is_recognised(t, vulns, tmp_path, version, banner):
    feeds.import_file(vulns, osv(tmp_path / "all.zip", [
        ("UBUNTU-CVE-2026-7001", "Ubuntu:20.04:LTS", "mariadb-10.3", "1:10.3.39-0ubuntu0.20.04.1", ""),
        ("UBUNTU-CVE-2026-7002", "Ubuntu:20.04:LTS", "mariadb-10.3", "1:10.3.39-0ubuntu0.20.04.3", "")]))
    t.run(t.host("192.168.42.10", MAC, services=[
        t.tcp(3306, "mysql", "MariaDB", version, details={"banner": banner})]))
    assert {k: a.state for k, a in states(vulns, t.only()).items()} == {
        "CVE-2026-7001": State.PATCHED, "CVE-2026-7002": State.POTENTIAL}


def test_a_statement_without_versions_stays_a_weak_hint(t, vulns, tmp_path):
    path = tmp_path / "more.json"
    path.write_bytes(nvd([cve("CVE-2008-0001", [match("cpe:2.3:a:lighttpd:lighttpd:*:*:*:*:*:*:*:*")])]))
    feeds.import_file(vulns, path)
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(80, "http", "lighttpd", "1.4.99")]))
    assert states(vulns, t.only())["CVE-2008-0001"].score == 25


def test_a_family_of_versions_is_not_compared_as_one_version(t, vulns, tmp_path):
    """Nmap 7.991 names every recent Samba "4". Read as 4.0.0, it would have the flaws of each version since."""
    cpe = "cpe:2.3:a:{}:{}:*:*:*:*:*:*:*".format
    path = tmp_path / "families.json"
    path.write_bytes(nvd([
        cve("CVE-2026-1001", [match(cpe("samba:samba", "*"), versionStartIncluding="4.0.0",
                                    versionEndExcluding="4.13.17")]),
        cve("CVE-2026-1002", [match(cpe("apache:http_server", "*"), versionEndExcluding="2.4.50")]),
        cve("CVE-2026-1003", [match(cpe("mariadb:mariadb", "*"), versionEndExcluding="10.3.30")]),
        cve("CVE-2026-1004", [match(cpe("exim:exim", "*"), versionEndExcluding="4.92.3")]),
        cve("CVE-2026-1005", [match(cpe("python:python", "*"), versionEndExcluding="3.11.4")]),
        cve("CVE-2026-1006", [match(cpe("tenable:nessus", "*"), versionEndExcluding="8.0")]),
        cve("CVE-2026-1007", [match(cpe("microsoft:lync", "2010"))]),
        cve("CVE-2026-1008", [match(cpe("eclipse:jetty", "*"), versionEndExcluding="9.4.41")])]))
    feeds.import_file(vulns, path)
    named = {
        "Samba smbd": {"4": "", "3.X - 4.X": "", "4.6.2 or later": "", "4.13.2": "CVE-2026-1001"},
        "Apache httpd": {"2": "", "2.4": "", "2.0.X": "", "2.4.49": "CVE-2026-1002"},
        "MariaDB": {"10.3": "", "10.3.23 or earlier": "", "10.3.24 or later": "", "10.3.29": "CVE-2026-1003"},
        "Exim smtpd": {"4.X": "", "4.92": "CVE-2026-1004", "4.92.3": ""},      # 4.92 is complete
        "Jetty": {"9.4.z-SNAPSHOT": "", "9.4.40.v20210413": "CVE-2026-1008"},
        "NessusWWW": {"4": "", "4.2": "CVE-2026-1006"},
        "Microsoft Lync SIP": {"2010": "CVE-2026-1007"}}                       # a year is the name of an edition
    cpes = {"NessusWWW": ("cpe:/a:tenable:nessus",), "Microsoft Lync SIP": ("cpe:/a:microsoft:lync:2010",)}
    servers = {"Python/3.11 aiohttp/3.9.1": "", "SimpleHTTP/0.6 Python/3.11.2": "CVE-2026-1005"}
    services = [t.tcp(port, "x", product, version, cpe=cpes.get(product, ()))
                for port, (product, version) in enumerate(((p, v) for p, vs in named.items() for v in vs), 1000)]
    services += [t.tcp(port, "http", details={"http_server": text}) for port, text in enumerate(servers, 2000)]
    t.run(t.host("192.168.42.10", MAC, services=services))
    found = {}
    for _, service, assessments in assess_device(vulns, t.only()):
        found.setdefault(service.port, []).extend(a.cve for a in assessments)
    expected = [cve_id for versions in (*named.values(), servers) for cve_id in versions.values()]
    assert [" ".join(found.get(s.port, ())) for s in services] == expected


@pytest.mark.parametrize(("system", "expected"), [
    ("MikroTik RouterOS 6.36 - 6.48 (Linux 3.3.5)", set()), ("MikroTik RouterOS 6.X", set()),
    ("MikroTik RouterOS 6", set()), ("MikroTik RouterOS 6.36", {"CVE-2026-0003"}),
    ("Fortinet FortiOS 7.4", set()), ("Fortinet FortiOS 7.4.2", {"CVE-2026-1101"}),
])
def test_a_system_known_by_an_interval_is_not_compared(t, vulns, tmp_path, system, expected):
    path = tmp_path / "more.json"
    path.write_bytes(nvd([cve("CVE-2026-1101", [match("cpe:2.3:o:fortinet:fortios:*:*:*:*:*:*:*:*",
                                                      versionStartIncluding="7.4.0",
                                                      versionEndExcluding="7.4.5")])]))
    feeds.import_file(vulns, path)
    t.run(t.host("192.168.42.10", MAC, os=system))
    assert set(states(vulns, t.only())) == expected


@pytest.mark.parametrize(("system", "expected"), [
    ("Junos 21.4R3-S4.9", {"CVE-2026-1301", "CVE-2026-1302"}), ("Junos 21.4R3-S5.4", {"CVE-2026-1301"}),
    ("Junos 22.4R1.10", set()), ("PAN-OS 11.1.2-h17", {"CVE-2026-1303", "CVE-2026-1304"}),
    ("PAN-OS 11.1.2-h18", {"CVE-2026-1303"}), ("PAN-OS 11.1.2", {"CVE-2026-1304"}),
    ("VMware ESXi 8.0.2", {"CVE-2026-1305"}), ("VMware ESXi 8.0.3", set()), ("VMware ESXi 8.0.0", set()),
    ("VMware ESXi 9.0.1", {"CVE-2026-1305"}), ("VMware ESXi 9.0.3", set()),
    ("DSM 7.2-64570", {"CVE-2026-1306"}), ("DSM 7.2.1-69057", {"CVE-2026-1306"}), ("DSM 7.2.2-72806", set()),
])
def test_the_hotfix_of_a_firmware_is_compared(t, vulns, tmp_path, system, expected):
    junos, panos = "cpe:2.3:o:juniper:junos:{}:*:*:*:*:*:*", "cpe:2.3:o:paloaltonetworks:pan-os:{}:*:*:*:*:*:*"
    path = tmp_path / "firmware.json"
    path.write_bytes(nvd([
        cve("CVE-2026-1301", [match(junos.format(v)) for v in ("21.4:r3-s4", "21.4:r3-s5", "21.4:-")]),
        cve("CVE-2026-1302", affected=cna(
            "Juniper Networks", "Junos OS", until("21.4R3-S5", start="21.4"), until("22.4R1", start="22.4"),
            cpe=junos.format("21.4:r3"))),
        cve("CVE-2026-1303", [match(panos.format("11.1.2:h17")), match(panos.format("11.1.2:h18"))]),
        cve("CVE-2026-1304", affected=cna(
            "Palo Alto Networks", "PAN-OS", until("11.1.6-h1", "11.1.6-h1", "11.1.2-h18", start="11.1.0"),
            cpe=panos.format("11.1.2:h1"))),
        # The third number of ESXi 8.0.2 is an update for the NVD, but ESXi 9 has complete versions.
        cve("CVE-2026-1305", [match("cpe:2.3:o:vmware:esxi:8.0:update_2:*:*:*:*:*:*"),
                              match("cpe:2.3:o:vmware:esxi:*:*:*:*:*:*:*:*", versionStartIncluding="9.0.0",
                                    versionEndExcluding="9.0.2.0100")]),
        cve("CVE-2026-1306", [match("cpe:2.3:o:synology:diskstation_manager:*:*:*:*:*:*:*:*",
                                    versionStartIncluding="7.0", versionEndExcluding="7.2.1-69057-2")])]))
    feeds.import_file(vulns, path)
    t.run(t.host("192.168.42.10", MAC, os=system))
    assert set(states(vulns, t.only())) == expected


def test_the_patch_level_of_freebsd_is_compared(t, vulns, tmp_path):
    release, path = "cpe:2.3:o:freebsd:freebsd:14.1:{}:*:*:*:*:*:*".format, tmp_path / "freebsd.json"
    path.write_bytes(nvd([cve("CVE-2026-1201", [match(release("-")), match(release("p1"))]),
                          cve("CVE-2026-1202", [match(release(level)) for level in ("-", "p1", "p5")])]))
    feeds.import_file(vulns, path)
    for level, expected in (("", {"CVE-2026-1201", "CVE-2026-1202"}), ("-p5", {"CVE-2026-1202"}), ("-p6", set())):
        t.run(t.host("192.168.42.10", MAC, os=f"FreeBSD 14.1-RELEASE{level}"))
        assert set(states(vulns, t.only())) == expected


def test_the_confidence_comes_from_the_text_that_names_the_version(t, vulns):
    record = t.host("192.168.42.10", MAC, firmware="RouterOS 6.36")
    record.add("os", "Linux 5.4", "nmap", "os detection", 45)
    t.run(record)
    assert states(vulns, t.only())["CVE-2026-0003"].score == 65


def test_publisher_data_and_firmware(t, vulns):
    t.run(t.host("192.168.42.10", MAC, os="MikroTik RouterOS 6.48.6",
                 services=[t.tcp(80, "http", "lighttpd", "1.4.55")]))
    found = states(vulns, t.only())
    assert set(found) == {"CVE-2026-0003", "CVE-2026-0005"} and found["CVE-2026-0005"].score == 50


def test_findings_carry_the_figures_and_follow_the_data(t, vulns, tmp_path):
    feeds.import_file(vulns, kev(tmp_path))
    ssh = t.tcp(22, "ssh", "OpenSSH", "9.2p1")
    t.run(t.host("192.168.42.10", MAC, services=[ssh]))
    evaluate(t.ws, t.last, now=START, vulns=vulns)
    found = {f.subject: f for f in t.ws.findings.select() if f.rule == "cve"}
    exploited = found["CVE-2024-6387"]
    assert exploited.severity is Severity.HIGH and exploited.params["kev"] == "2026-06-01"
    assert "potentially affects OpenSSH 9.2p1" in rules.message(exploited)
    assert any("CISA" in line for line in rules.evidence(exploited))
    assert found["CVE-2023-38408"].severity is Severity.CRITICAL
    assert "CVE-2024-6387" in t.only().marks
    # The update of the program closes the findings.
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(22, "ssh", "OpenSSH", "10.2p1")]))
    evaluate(t.ws, t.last, now=START + timedelta(days=1), vulns=vulns)
    assert not [f for f in t.ws.findings.select(open_only=True) if f.rule == "cve"]


def test_without_data_the_known_findings_are_kept(t, vulns, tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path / "none"))
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(22, "ssh", "OpenSSH", "9.2p1")]))
    evaluate(t.ws, t.last, now=START, vulns=vulns)
    before = len(t.ws.findings.select(open_only=True))
    evaluate(t.ws, t.last, now=START)
    assert before and len(t.ws.findings.select(open_only=True)) == before


def test_an_open_port_alone_is_never_a_vulnerability(t, vulns):
    t.run(t.host("192.168.42.10", MAC, services=[t.tcp(22, "ssh"), t.tcp(80, "http", "nginx")]))
    assert not states(vulns, t.only())



def test_the_list_of_changes_is_not_enough_after_a_long_absence(tmp_path):
    vulns = VulnDB(tmp_path / "copy.sqlite3")
    add = ("INSERT INTO feeds (name, kind, published, imported, source, sha256, records) "
           "VALUES (?, ?, ?, ?, '', '', 1)")
    for source in feeds.sources():
        if source.name.startswith("nvd-") and source.name != "nvd-modified":
            vulns.db.execute(add, (source.name, "nvd", "2026-06-01T08:00:00.000Z", "2026-06-01T08:00:00.000Z"))
    soon = {s.name for s in feeds.refresh(vulns, START + timedelta(days=6))}
    late = {s.name for s in feeds.refresh(vulns, START + timedelta(days=12))}
    assert soon == {"nvd-modified", "kev", "epss"}
    assert "nvd-modified" not in late and {"nvd-2002", "nvd-2026", "kev", "epss"} <= late
    vulns.db.execute(add, ("debian", "osv", "2026-06-01T08:00:00.000Z", "2026-06-01T08:00:00.000Z"))
    assert "debian" in {s.name for s in feeds.refresh(vulns, START + timedelta(days=6))}
    vulns.close()
