"""Text hygiene, processes, cancellation, XML hardening and the journal."""
import os
import sys
import threading
import time
from pathlib import Path

import pytest

from ruxnetmap.core import text
from ruxnetmap.core.errors import ImportRejected, StopScan, ToolError
from ruxnetmap.core.journal import Issues, close_journal, open_journal
from ruxnetmap.core.mac import from_eui64, is_local, parse_mac, virtual_router
from ruxnetmap.core.model import HostRecord, Level, PortState, ServiceFact, Severity, level_for
from ruxnetmap.core.process import find_tool, run_tool, safe_env
from ruxnetmap.core.safexml import SafeXML
from ruxnetmap.core.tasks import Cancel, RateLimiter, bounded_map

PYTHON = Path(sys.executable)


def test_remote_text_cannot_forge_a_line_or_a_direction():
    assert text.clean("a\x1b[31m\nb\u202ec\0d", 50) == "a[31m bcd"
    assert text.clean(b"\xff\xfeprinter") == "��printer"
    assert text.clean("x" * 5000, 10) == "x" * 9 + "…"
    assert text.clean(None) == ""
    assert text.clean_block("one\r\ntwo\rthree\n") == "one\ntwo\nthree"


@pytest.mark.parametrize("value", ["=1+1", "+cmd", "-2", "@SUM", " =A1", "\tx"])
def test_spreadsheet_formulas_are_neutralised(value):
    assert text.spreadsheet_safe(value).startswith("'")


def test_atomic_output_keeps_the_previous_file_on_failure(tmp_path):
    target = tmp_path / "report.txt"
    target.write_text("old")
    with pytest.raises(RuntimeError), text.atomic_output(target) as file:
        file.write("new")
        raise RuntimeError
    assert target.read_text() == "old" and len(list(tmp_path.iterdir())) == 1
    with text.atomic_output(target) as file:
        file.write("new")
    assert target.read_text() == "new"


@pytest.mark.parametrize(("raw", "expected"), [
    ("00-50-56-aa-bb-cc", "00:50:56:AA:BB:CC"), ("0050.56aa.bbcc", "00:50:56:AA:BB:CC"),
    (b"\0\x50\x56\xaa\xbb\xcc", "00:50:56:AA:BB:CC"), ("01:00:5e:00:00:01", None),
    ("ff:ff:ff:ff:ff:ff", None), ("00:00:00:00:00:00", None), ("nonsense", None), (None, None)])
def test_mac_parsing(raw, expected):
    assert parse_mac(raw) == expected


def test_mac_properties():
    from ipaddress import ip_address
    assert is_local("DA:A1:19:00:00:01") and not is_local("00:50:56:00:00:01")
    assert virtual_router("00:00:5E:00:01:0A") == "VRRP IPv4"
    assert virtual_router("00:50:56:00:00:01") is None
    assert from_eui64(ip_address("fe80::250:56ff:feaa:bbcc")) == "00:50:56:AA:BB:CC"
    assert from_eui64(ip_address("fe80::1")) is None


def test_levels_and_states():
    assert [level_for(s) for s in (100, 90, 60, 30, 5)] == [
        Level.CONFIRMED, Level.HIGH, Level.PROBABLE, Level.LOW, Level.UNKNOWN]
    assert PortState.parse("open|filtered") is PortState.OPEN_FILTERED
    assert PortState.parse("unfiltered") is PortState.UNKNOWN
    assert Severity.CRITICAL.rank > Severity.HIGH.rank > Severity.INFO.rank


def test_records_merge_without_losing_claims():
    a, b = HostRecord(None, "00:50:56:00:00:01", seen_at="1"), HostRecord(None, seen_at="2", latency_ms=4)
    a.add("hostname", "nas", "dns", "ptr", 65)
    b.add("hostname", "nas", "dns", "ptr", 65)
    b.add("hostname", "NAS-01", "mdns", "announcement", 80)
    a.services.append(ServiceFact("tcp", 22, PortState.OPEN, "nmap", "connect", 60, "1", name="ssh"))
    b.services.append(ServiceFact("tcp", 22, PortState.OPEN, "nmap", "version", 100, "2", product="OpenSSH"))
    a.merge(b)
    assert (a.first("hostname"), len(a.facts), a.latency_ms, a.seen_at) == ("NAS-01", 2, 4, "2")
    assert (a.services[0].name, a.services[0].product, a.services[0].score) == ("ssh", "OpenSSH", 100)


def test_tools_run_without_a_shell_and_report_their_output():
    result = run_tool([PYTHON, "-c", "import sys; print(sys.argv[1]); sys.stderr.write('note')", "$(id);`id`"],
                      timeout=20)
    assert result.ok and result.stdout.strip() == b"$(id);`id`" and result.stderr == "note"
    assert run_tool([PYTHON, "-c", "print(input())"], timeout=20, stdin=b"hello").stdout.strip() == b"hello"
    assert not run_tool([PYTHON, "-c", "raise SystemExit(3)"], timeout=20).ok


def test_tool_limits():
    with pytest.raises(ToolError, match="absolute"):
        run_tool(["python"], timeout=1)
    with pytest.raises(ToolError, match="could not be started"):
        run_tool([Path(sys.executable).parent / "does-not-exist"], timeout=1)
    with pytest.raises(ToolError, match="more output"):
        run_tool([PYTHON, "-c", "print('x' * 100000)"], timeout=20, max_output=1000)
    started = time.monotonic()
    slow = run_tool([PYTHON, "-c", "import time; time.sleep(60)"], timeout=0.3)
    assert slow.timed_out and not slow.ok and time.monotonic() - started < 10


def test_tool_is_killed_with_its_children_on_cancel(tmp_path):
    cancel = threading.Event()
    marker = tmp_path / "alive"
    child = f"import time, pathlib; time.sleep(2); pathlib.Path({str(marker)!r}).touch()"
    script = f"import subprocess, sys; subprocess.run([sys.executable, '-c', {child!r}])"
    threading.Timer(0.5, cancel.set).start()
    result = run_tool([PYTHON, "-c", script], timeout=30, cancel=cancel)
    assert result.cancelled
    if os.name == "posix":
        time.sleep(2.5)
        assert not marker.exists()


def test_tools_are_never_taken_from_the_current_directory(tmp_path, monkeypatch):
    fake = tmp_path / ("nmap.exe" if os.name == "nt" else "nmap")
    fake.write_text("#!/bin/sh\n")
    fake.chmod(0o755)
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", os.pathsep.join(["", ".", str(tmp_path / "empty")]))
    assert find_tool("nmap") is None
    assert find_tool("nmap", [tmp_path]) == fake


def test_tool_environment_drops_script_redirections(monkeypatch):
    monkeypatch.setenv("NMAPDIR", "/tmp/evil")
    monkeypatch.setenv("LUA_PATH", "/tmp/evil")
    assert not {"NMAPDIR", "LUA_PATH"} & set(safe_env())


def test_cancel_keeps_its_first_reason_and_honours_the_deadline():
    cancel = Cancel()
    cancel.set("first")
    cancel.set("second", failed=True)
    assert (str(cancel.reason), cancel.failed) == ("first", False)
    expired = Cancel(0.01)
    time.sleep(0.02)
    with pytest.raises(StopScan, match="time limit"):
        expired.check()


def test_rate_limiter_paces_and_stops():
    cancel = Cancel()
    limiter = RateLimiter(100, cancel, burst=1)
    started = time.monotonic()
    for _ in range(21):
        limiter.acquire()
    assert 0.15 < time.monotonic() - started < 1.0
    cancel.set()
    with pytest.raises(StopScan):
        limiter.acquire()


def test_bounded_map_never_exceeds_the_limit_and_keeps_errors():
    active, peak, lock = 0, 0, threading.Lock()

    def work(item):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        time.sleep(0.005)
        with lock:
            active -= 1
        if item == 7:
            raise ValueError("seven")
        return item * 2

    results = {i: (r, e) for i, r, e in bounded_map(work, range(40), 5, Cancel())}
    assert len(results) == 40 and peak <= 5
    assert results[3] == (6, None) and isinstance(results[7][1], ValueError)


def test_bounded_map_stops_submitting_after_cancel():
    cancel, seen = Cancel(), []
    for item, _, _ in bounded_map(lambda i: i, range(10_000), 4, cancel):
        seen.append(item)
        if len(seen) == 10:
            cancel.set()
    assert 10 <= len(seen) < 40


def parse(document, **limits):
    found = []
    reader = SafeXML(found.append, **{"max_bytes": 1 << 20, **limits})
    reader.feed(document)
    reader.close()
    return reader, found


def test_xml_streams_children():
    reader, found = parse(b'<?xml version="1.0"?><!DOCTYPE nmaprun><nmaprun a="1">'
                          b'<host><p x="2">t</p></host><x/></nmaprun>')
    assert (reader.root_tag, reader.root, [e.tag for e in found]) == ("nmaprun", {"a": "1"}, ["host", "x"])
    assert found[0].find("p").get("x") == "2" and reader.complete


@pytest.mark.parametrize("document", [
    b'<!DOCTYPE r [<!ENTITY a "x">]><r>&a;</r>',
    b'<!DOCTYPE r [<!ENTITY a SYSTEM "file:///etc/passwd">]><r>&a;</r>',
    b'<!DOCTYPE r [<!ENTITY % p SYSTEM "http://127.0.0.1/x"> %p;]><r/>',
    b"<r>&undefined;</r>", b"<r><a></r>", b"", b"not xml"])
def test_xml_attacks_and_damage_are_refused(document):
    with pytest.raises(ImportRejected):
        parse(document)


def test_xml_limits():
    with pytest.raises(ImportRejected, match="larger"):
        parse(b"<r>" + b" " * 5000 + b"</r>", max_bytes=1000)
    with pytest.raises(ImportRejected, match="deeply"):
        parse(b"<r>" + b"<a>" * 50 + b"</a>" * 50 + b"</r>")
    with pytest.raises(ImportRejected, match="too many"):
        parse(b"<r><h>" + b"<a/>" * 100 + b"</h></r>", max_nodes=50)
    with pytest.raises(ImportRejected, match="too much text"):
        parse(b"<r><h>" + b"a" * 100 + b"</h></r>", max_text=50)


def test_journal_is_local_and_flattens_remote_text(tmp_path):
    lines = []
    logger = open_journal(tmp_path, lines.append)
    logger.info("host %s", "evil\nINFO forged")
    close_journal(logger)
    assert len(lines) == 1 and "evil INFO forged" in lines[0]
    assert "evil INFO forged" in (tmp_path / "rux.log").read_text(encoding="utf-8")


def test_issues_report_once_and_disable_a_forbidden_method(tmp_path):
    notices = []
    issues = Issues(open_journal(None), "run", notices.append)
    issues.error("ICMP", PermissionError(1, "no"))
    issues.error("ICMP", PermissionError(1, "no"))
    issues.error("DNS", OSError(101, "unreachable"))
    assert not issues.available("ICMP") and issues.available("DNS")
    assert notices == list(issues.messages()) and len(notices) == 2
