"""Isolation, migrations, integrity, retention and exchange of workspaces."""
import json
import os
import sqlite3
import threading
import zipfile
from datetime import UTC, datetime, timedelta

import pytest

from fakes import IP
from ruxnetmap.core.errors import ImportRejected, StorageError
from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.model import Hop, HostRecord, LinkFact, PortState, ServiceFact, Severity
from ruxnetmap.core.ports import format_ports, parse_ports
from ruxnetmap.core.text import iso, utc_now
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.database import Database
from ruxnetmap.storage.findings import Finding, Status
from ruxnetmap.storage.workspace import DATABASE, Workspace, Workspaces


@pytest.fixture
def ws(tmp_path):
    workspace = Workspaces(tmp_path).create("Lab", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield workspace
    workspace.close()


def record(ip="192.168.42.2", mac="00:50:56:00:00:02"):
    host = HostRecord(IP(ip), mac, seen_at=utc_now(), latency_ms=1.5, hops=[Hop(1, ip, 1.5)])
    host.add("hostname", "nas", "dns", "ptr", 65, detail={"server": "192.168.42.1"})
    host.services.append(ServiceFact("tcp", 443, PortState.OPEN, "nmap", "probed", 95, host.seen_at,
                                     name="https", cpe=("cpe:/a:nginx:nginx:1.24",), tls={"issuer": "Lab CA"}))
    return host


def device(ws, device_id="d1", ip="192.168.42.2"):
    now = utc_now()
    ws.db.execute("INSERT INTO devices (id, first_seen, last_seen, presence_since) VALUES (?, ?, ?, ?)",
                  (device_id, now, now, now))
    ws.db.execute("INSERT INTO addresses VALUES (?, ?, '', ?, ?, 1)", (device_id, ip, now, now))
    return device_id


def test_port_notation():
    assert parse_ports("443, 22 8000-8002") == (22, 443, 8000, 8001, 8002)
    assert format_ports((8001, 22, 8000, 8002, 443)) == "22,443,8000-8002"
    for wrong in ("0", "70000", "9-1", "a", "-1", "²"):
        with pytest.raises(ValueError, match="port"):
            parse_ports(wrong)


def test_observations_are_stored_and_read_back_unchanged(ws):
    run = ws.runs.start("scan", profile="standard", targets=AddressSet.of("192.168.42.0/24"))
    original = record()
    ws.runs.save(run, [original])
    ws.runs.save(run, [original])   # Saving again replaces, it never duplicates.
    ws.runs.save_links(run, [LinkFact("physical", "mac:A", "mac:B", "lldp", "neighbour", 100, utc_now(), "1", "2")])
    ws.runs.save_artifact(run, "nmap-xml", "scan.xml", b"<nmaprun/>" * 1000)
    ws.runs.finish(run, "completed", coverage={"probed": [["192.168.42.1", "192.168.42.9"]], "tcp": "443"})
    (_, stored, device_id), = ws.runs.records(run)
    assert stored == original and device_id is None
    found = ws.runs.get(run)
    assert (found.status, found.hosts_up, found.targets.count, found.probed.count) == ("completed", 1, 256, 9)
    assert ws.runs.links()[0][1].remote == "mac:B"
    assert ws.runs.artifact(ws.runs.artifacts(run)[0][0]) == b"<nmaprun/>" * 1000


def test_a_run_whose_process_died_is_detected(ws):
    dead, alive = ws.runs.start("scan"), ws.runs.start("scan")
    ws.db.execute("UPDATE runs SET heartbeat = ? WHERE id = ?",
                  (iso(datetime.now(UTC) - timedelta(minutes=5)), dead))
    ws.runs.heartbeat(alive)
    assert ws.runs.abandoned() == [dead]


def test_manual_values_never_replace_the_automatic_ones(ws):
    key = device(ws)
    ws.db.execute("INSERT INTO attributes VALUES (?, 'type', 'printer', 'probable', 60, 'rules', 'x', ?, '[1]')",
                  (key, utc_now()))
    ws.inventory.set_manual(key, "type", "nas")
    ws.inventory.set_manual(key, "alias", "Backup server")
    found = ws.inventory.find("backup SERVER")
    assert (found.type.label, found.values["type"].manual, found.values["type"].evidence) == ("NAS", True, [1])
    ws.inventory.set_manual(key, "type", "")
    assert ws.inventory.device(key).get("type") == "printer"
    assert {c.kind for c in ws.inventory.changes(device_id=key)} == {"manual"}
    for attribute, value in (("type", "toaster"), ("vlan", "5000"), ("criticality", "huge"), ("ip", "1.1.1.1")):
        with pytest.raises(StorageError):
            ws.inventory.set_manual(key, attribute, value)


def test_lookup_refuses_ambiguity(ws):
    device(ws, "aaaaaaaa-1", "192.168.42.2")
    device(ws, "aaaaaaaa-2", "192.168.42.2")
    with pytest.raises(StorageError, match="matches 2 devices"):
        ws.inventory.find("192.168.42.2")
    with pytest.raises(StorageError, match="No device"):
        ws.inventory.find("192.168.42.99")


def test_removed_devices_are_hidden_not_erased(ws):
    key = device(ws)
    ws.inventory.set_presence(key, Presence.DECOMMISSIONED, "replaced")
    assert ws.inventory.devices() == []
    assert ws.inventory.devices(everything=True)[0].presence is Presence.DECOMMISSIONED


def test_finding_lifecycle(ws):
    key = device(ws)
    finding = Finding("telnet", "exposure", Severity.HIGH, 90, key, "tcp/23")
    assert ws.findings.sync([finding], run_id=None, covers=lambda f: True)["new"] == 1
    ws.findings.set_status(finding.id, Status.ACCEPTED, "Isolated bench")
    # Not produced and not covered: nothing can be concluded.
    ws.findings.sync([], run_id=None, covers=lambda f: False)
    assert ws.findings.get(finding.id[:8]).status is Status.ACCEPTED
    assert ws.findings.sync([], run_id=None, covers=lambda f: True)["resolved"] == 1
    assert ws.findings.sync([finding], run_id=None, covers=lambda f: True)["reopened"] == 1
    assert [e.after for e in ws.findings.events(finding.id)] == ["accepted", "resolved", "new"]
    assert ws.inventory.device(key).risk == "high"


def test_transactions_are_atomic(ws):
    with pytest.raises(StorageError), ws.db.transaction():
        ws.db.set_meta("probe", 1)
        ws.db.execute("INSERT INTO observations (run_id, key, state, seen_at) VALUES (999, 'x', 'up', 'now')")
    assert ws.db.meta("probe") is None


def test_threads_share_one_file(ws):
    errors = []

    def write(number):
        try:
            for i in range(20):
                ws.db.set_meta(f"k{number}-{i}", i)
        except Exception as exc:
            errors.append(exc)

    threads = [threading.Thread(target=write, args=(n,)) for n in range(6)]
    [t.start() for t in threads]
    [t.join() for t in threads]
    assert not errors and ws.db.value("SELECT count(*) FROM meta WHERE key LIKE 'k%'") == 120


def test_a_locked_database_gives_a_clear_error(ws, monkeypatch):
    ws.db.connection().execute("PRAGMA busy_timeout = 50")
    other = sqlite3.connect(ws.db.path, isolation_level=None)
    other.execute("BEGIN IMMEDIATE")
    try:
        with pytest.raises(StorageError, match="in use by another process"):
            ws.db.set_meta("x", 1)
    finally:
        other.execute("ROLLBACK")
        other.close()


def test_foreign_newer_and_damaged_files_are_refused(tmp_path):
    foreign = tmp_path / "foreign.sqlite3"
    with sqlite3.connect(foreign) as db:
        db.execute("CREATE TABLE t(x)")
    with pytest.raises(StorageError, match="not created by"):
        Database(foreign)
    Database(tmp_path / "newer.sqlite3").close()
    with sqlite3.connect(tmp_path / "newer.sqlite3") as db:
        db.execute("PRAGMA user_version = 99")
    with pytest.raises(StorageError, match="newer version"):
        Database(tmp_path / "newer.sqlite3")
    (tmp_path / "bad.sqlite3").write_bytes(b"garbage" * 1000)
    with pytest.raises(StorageError, match="damaged"):
        Database(tmp_path / "bad.sqlite3")


def test_migration_keeps_a_backup(tmp_path, monkeypatch):
    path = tmp_path / "db.sqlite3"
    first = Database(path)
    first.set_meta("kept", "yes")
    first.close()
    from ruxnetmap.storage import database
    scripts = database._scripts("ruxnetmap.storage", "")
    monkeypatch.setattr(database, "_scripts", lambda *_: [*scripts, "CREATE TABLE later (x);"])
    second = Database(path)
    assert second.meta("kept") == "yes" and second.value("SELECT count(*) FROM later") == 0
    assert (tmp_path / "db.schema-1.bak").is_file()
    second.close()


def test_failed_migration_changes_nothing(tmp_path, monkeypatch):
    path = tmp_path / "db.sqlite3"
    Database(path).close()
    from ruxnetmap.storage import database
    scripts = database._scripts("ruxnetmap.storage", "")
    monkeypatch.setattr(database, "_scripts", lambda *_: [*scripts, "CREATE TABLE ok (x); CREATE TABLE ok (x);"])
    with pytest.raises(StorageError):
        Database(path)
    monkeypatch.undo()
    db = Database(path)
    assert db.value("SELECT count(*) FROM sqlite_schema WHERE name = 'ok'") == 0
    db.close()


def test_workspaces_are_isolated(tmp_path):
    manager = Workspaces(tmp_path)
    a, b = manager.create("Customer A"), manager.create("Customer B")
    device(a)
    assert len(a.inventory.devices()) == 1 and b.inventory.devices() == []
    assert a.directory != b.directory
    if os.name == "posix":
        assert (a.directory / DATABASE).stat().st_mode & 0o077 == 0
    a.close()
    b.close()
    assert {w.name for w in manager.all()} == {"Customer A", "Customer B"}
    with pytest.raises(StorageError, match="no workspace"):
        manager.open("Customer C")
    trash = manager.discard("Customer A")
    assert (trash / DATABASE).is_file() and [w.name for w in manager.all()] == ["Customer B"]


def test_export_and_restore_round_trip(tmp_path, ws):
    device(ws)
    manager = Workspaces(tmp_path)
    archive = manager.export(ws, tmp_path / "lab.ruxws")
    copy = manager.restore(archive)
    assert (copy.name, len(copy.inventory.devices()), copy.id != ws.id) == ("Lab", 1, True)
    copy.close()
    from_backup = manager.restore(ws.backup(), "From backup")
    assert from_backup.name == "From backup" and not list(manager.root.glob(".import*"))
    from_backup.close()


def test_hostile_archives_are_refused(tmp_path, ws):
    manager = Workspaces(tmp_path)
    evil = ws.backup(tmp_path / "evil.sqlite3")
    with sqlite3.connect(evil) as db:
        db.execute("CREATE TRIGGER t AFTER INSERT ON meta BEGIN DELETE FROM devices; END")
    with pytest.raises(ImportRejected, match="unexpected objects"):
        manager.restore(evil)
    wrong = tmp_path / "wrong.zip"
    with zipfile.ZipFile(wrong, "w") as archive:
        archive.writestr("manifest.json", json.dumps({"format": "other"}))
        archive.writestr(DATABASE, b"")
    with pytest.raises(ImportRejected, match="not a Rux-NetMap workspace"):
        manager.restore(wrong)
    (tmp_path / "text.txt").write_text("hello")
    with pytest.raises(StorageError):
        manager.restore(tmp_path / "text.txt")
    assert not list(manager.root.glob(".import*"))


def test_retention_is_opt_in(ws):
    old = ws.runs.start("scan", started_at=iso(datetime.now(UTC) - timedelta(days=400)))
    ws.runs.finish(old, "completed")
    ws.runs.finish(ws.runs.start("scan"), "completed")
    assert ws.prune()["runs"] == 0
    ws.set_setting("keep_days", 365)
    assert ws.prune()["runs"] == 1 and len(ws.runs.recent()) == 1


def test_snapshots(ws):
    for i in range(5):
        ws.snapshots.save({"generated_at": f"2026-01-0{i + 1}T00:00:00.000Z", "devices": [i]}, keep=i == 0)
    ws.snapshots.prune(2)
    assert [(s.at[:10], s.kept) for s in ws.snapshots.all()] == [
        ("2026-01-05", False), ("2026-01-04", False), ("2026-01-01", True)]
    assert ws.snapshots.load(1)["devices"] == [0]


def test_workspace_reopens(tmp_path, ws):
    ws.add_scope(ScopeEntry.parse("10.0.0.0/8", label="Core", vlan=12))
    path = ws.directory
    ws.close()
    again = Workspace(path)
    assert [(str(e.network), e.label, e.vlan) for e in again.scope().entries] == [
        ("192.168.42.0/24", "", None), ("10.0.0.0/8", "Core", 12)]
    assert again.db.check() == []
    again.close()
