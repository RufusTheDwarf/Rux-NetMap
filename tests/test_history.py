"""The exported document, and the comparison of two inventories."""
from __future__ import annotations

import copy
import json
from datetime import timedelta

import pytest

from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.text import iso
from ruxnetmap.engine.digest import digest
from ruxnetmap.history.changes import KINDS, describe
from ruxnetmap.history.compare import compare
from ruxnetmap.history.document import build, check
from ruxnetmap.storage.workspace import Workspaces
from scenario import START, Timeline

A, B, C = "00:50:B6:00:00:10", "00:80:77:00:00:20", "3C:EF:8C:00:00:30"


@pytest.fixture
def t(tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path / "none"))
    ws = Workspaces(tmp_path / "home").create("Site")
    yield Timeline(ws)
    ws.close()


def certificate(sha):
    return {"source": "tls", "certificate": {"subject": "CN=nas", "sha256": sha,
                                             "not_after": iso(START + timedelta(days=400))}}


def lines(result, status):
    return {d.title: [str(x) for x in d.differences] for d in result.of(status)}


def test_two_dates(t):
    t.run(t.host("192.168.42.10", A, "nas.example", os="Synology DSM 7.1", services=[
              t.tcp(22, "ssh", "OpenSSH", "8.2p1"), t.tcp(443, "https", tls=certificate("aa" * 32)),
              t.tcp(23, "telnet")]),
          t.host("192.168.42.20", B, "printer.example"))
    before = build(t.ws)
    t.run(t.host("192.168.42.11", A, "nas.example", os="Synology DSM 7.2", tested="1-9000", services=[
              t.tcp(22, "ssh", "OpenSSH", "9.2p1"), t.tcp(443, "https", tls=certificate("bb" * 32)),
              t.tcp(8080, "http")]),
          t.host("192.168.42.30", C, "camera.example", services=[t.tcp(554, "rtsp")]))
    result = compare(before, build(t.ws))
    assert lines(result, "new") == {"camera.example": ["tcp/554 is open, rtsp"]}
    assert lines(result, "missing") == {"printer.example": []}
    assert lines(result, "changed")["nas.example"] == [
        "Operating system: Synology DSM 7.2, previously Synology DSM 7.1",
        "New address 192.168.42.11", "No longer uses the address 192.168.42.10",
        "tcp/22 now announces ssh OpenSSH 9.2p1, previously ssh OpenSSH 8.2p1",
        "tcp/443 presents another certificate", "tcp/8080 is open, http", "tcp/23 is no longer open"]
    assert result.of("missing")[0].presence == Presence.NOT_OBSERVED and result.unchanged == 0
    t.run(t.host("192.168.42.20", B, "printer.example"))
    later = compare(build(t.ws), build(t.ws))
    assert later.empty and later.unchanged == 3


def test_same_inventory_from_another_computer(t):
    t.run(t.host("192.168.42.10", A, "nas.example"), t.host("192.168.42.20", None, "printer.example"),
          t.host("192.168.42.30"))
    mine = build(t.ws)
    other = json.loads(json.dumps(mine))
    for i, item in enumerate(other["devices"]):
        item["id"] = f"other-{i}"
    assert compare(mine, check(other)).empty
    # Two devices with the same name cannot be associated by this name.
    twins = copy.deepcopy(other)
    for item in twins["devices"]:
        item["values"] = {"hostname": {"value": "same"}}
        item["addresses"] = []
    assert len(compare(twins, copy.deepcopy(twins)).devices) == 0
    renamed = copy.deepcopy(twins)
    for i, item in enumerate(renamed["devices"]):
        item["id"] = f"again-{i}"
    assert {d.status for d in compare(twins, renamed).devices} == {"new", "missing"}


def test_findings_are_compared(t):
    run = t.ws.runs.start("scan", profile="standard", targets=t.network, started_at=t.now)
    t.ws.runs.save(run, [t.host("192.168.42.10", A, services=[t.tcp(23, "telnet")])])
    t.ws.runs.finish(run, "completed", finished_at=t.now)
    first = digest(t.ws, run)
    t.day += 1
    run = t.ws.runs.start("scan", profile="standard", targets=t.network, started_at=t.now)
    t.ws.runs.save(run, [t.host("192.168.42.10", A, tested="1-1000")])
    t.ws.runs.finish(run, "completed", finished_at=t.now)
    second = digest(t.ws, run)
    snapshots = t.ws.snapshots
    result = compare(snapshots.load(first.snapshot), snapshots.load(second.snapshot))
    assert result.count("finding.resolved") == 1
    assert "Resolved finding: Telnet carries credentials in clear" in lines(result, "changed")["192.168.42.10"]


def test_snapshots_are_pruned_except_the_kept_ones(t):
    t.ws.set_setting("keep_snapshots", 2)
    first = None
    for _ in range(4):
        summary = t.run(t.host("192.168.42.10", A))
        number = digest(t.ws, summary.run_id).snapshot
        if first is None:
            first = number
            t.ws.snapshots.keep(first, "Reference")
    assert len(t.ws.snapshots.all()) == 3 and first in {s.id for s in t.ws.snapshots.all()}


@pytest.mark.parametrize("data", [
    None, [], {}, {"format": "other"}, {"format": "rux-netmap-inventory", "schema_version": 99},
    {"format": "rux-netmap-inventory", "schema_version": 2, "generated_at": "x", "devices": [{"id": 3}]},
    {"format": "rux-netmap-inventory", "schema_version": 2, "generated_at": "x",
     "devices": [{"id": "a", "values": {"os": "Linux"}}]},
    {"format": "rux-netmap-inventory", "schema_version": 2, "generated_at": "x",
     "devices": [{"id": "a", "services": [{"port": "22"}]}]},
])
def test_a_foreign_document_is_refused(data):
    with pytest.raises(ImportRejected):
        check(data, "file.json")


def test_a_correction_by_hand_reads_like_a_value():
    assert describe("manual", "location", "", "Room 12") == "Location: Room 12"
    assert describe("manual", "location", "Room 12", "") == "Location: no longer known, previously Room 12"


def test_every_change_has_a_sentence():
    for kind in KINDS:
        assert describe(kind, "tcp/22", "a", "b")
    assert describe("os.changed", "os", "Debian 11", "Debian 12") == (
        "Operating system: Debian 12, previously Debian 11")
    assert describe("device.missing", "", "observed", "not-observed") == "No longer observed. State: Not observed"
    assert describe("type.changed", "type", "server", "nas") == "Type: NAS, previously Server"
