"""Workspaces. Each one is a separate folder and database: networks and customers never mix."""
from __future__ import annotations

import json
import os
import re
import secrets
import shutil
import sqlite3
import unicodedata
import zipfile
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
from typing import Any

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected, StorageError
from ruxnetmap.core.text import atomic_output, clean, iso, utc_now
from ruxnetmap.scope.plan import Scope, ScopeEntry
from ruxnetmap.storage.database import Database, check_file, compress, decompress, pack, stamp, unpack
from ruxnetmap.storage.findings import FindingStore
from ruxnetmap.storage.inventory import InventoryStore
from ruxnetmap.storage.runs import RunStore

DATABASE = "workspace.sqlite3"
DEFAULTS: dict[str, Any] = {
    "interface": "", "profile": "standard", "max_targets": config.DEFAULT_MAX_TARGETS,
    "workers": config.DEFAULT_WORKERS, "rate": config.DEFAULT_RATE, "timeout_ms": config.DEFAULT_TIMEOUT_MS,
    "keep_days": 0, "keep_samples_days": 90, "keep_snapshots": 60, "certificate_days": 30,
    "keep_captures_days": 30, "captures_mb": 4096,
    "audit_disabled": [], "network_reference": {}, "internet_probe": "",
    "snmp": [],              # accesses to the equipment, without their passwords (discovery.snmp)
}


@dataclass(slots=True)
class SnapshotInfo:
    id: int
    run_id: int | None
    at: str
    label: str
    kept: bool
    devices: int


class SnapshotStore:
    """Frozen copies of the inventory, comparable with each other or with an exported file."""

    def __init__(self, db: Database):
        self.db = db

    def save(self, document: dict, *, run_id: int | None = None, label: str = "", keep: bool = False) -> int:
        content = compress(json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode())
        cursor = self.db.execute(
            "INSERT INTO snapshots (run_id, at, label, kept, devices, content) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, document["generated_at"], clean(label, 120), int(keep), len(document["devices"]), content))
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def all(self) -> list[SnapshotInfo]:
        return [SnapshotInfo(r[0], r[1], r[2], r[3], bool(r[4]), r[5]) for r in self.db.rows(
            "SELECT id, run_id, at, label, kept, devices FROM snapshots ORDER BY at DESC, id DESC")]

    def load(self, snapshot_id: int) -> dict:
        row = self.db.row("SELECT content FROM snapshots WHERE id = ?", (snapshot_id,))
        if row is None:
            raise StorageError("There is no snapshot number {snapshot_id}.", snapshot_id=snapshot_id)
        return json.loads(decompress(row[0]))

    def keep(self, snapshot_id: int, label: str) -> None:
        self.db.execute("UPDATE snapshots SET kept = 1, label = ? WHERE id = ?", (clean(label, 120), snapshot_id))

    def delete(self, snapshot_id: int) -> None:
        self.db.execute("DELETE FROM snapshots WHERE id = ?", (snapshot_id,))

    def prune(self, keep: int) -> int:
        """Drop the oldest automatic snapshots. The ones kept by the operator are never touched."""
        return self.db.execute(
            "DELETE FROM snapshots WHERE kept = 0 AND id NOT IN "
            "(SELECT id FROM snapshots WHERE kept = 0 ORDER BY at DESC, id DESC LIMIT ?)", (keep,)).rowcount


class Workspace:
    def __init__(self, directory: Path):
        self.directory = Path(directory)
        self.id = self.directory.name
        _private(self.directory)
        self.db = Database(self.directory / DATABASE)
        self.runs = RunStore(self.db)
        self.inventory = InventoryStore(self.db)
        self.findings = FindingStore(self.db)
        self.snapshots = SnapshotStore(self.db)
        if os.name == "posix":
            (self.directory / DATABASE).chmod(0o600)

    @property
    def synthetic(self) -> bool:
        """The demonstration: nothing in it was observed, and nothing can be scanned from it."""
        return bool(self.db.meta("synthetic", False))

    @property
    def name(self) -> str:
        return self.db.meta("name", self.id)

    @property
    def description(self) -> str:
        return self.db.meta("description", "")

    def rename(self, name: str, description: str | None = None) -> None:
        text = clean(name, 80)
        if not text:
            raise StorageError("A workspace needs a name.")
        self.db.set_meta("name", text)
        if description is not None:
            self.db.set_meta("description", clean(description, 500))

    def setting(self, key: str) -> Any:
        return self.db.meta("settings", {}).get(key, DEFAULTS.get(key))

    def set_setting(self, key: str, value: Any) -> None:
        if key not in DEFAULTS:
            raise StorageError("{key} is not a setting.", key=key)
        with self.db.transaction():
            self.db.set_meta("settings", {**self.db.meta("settings", {}), key: value})

    # Scope

    def scope(self) -> Scope:
        return Scope(tuple(
            ScopeEntry(ip_network(r["network"]), r["label"], bool(r["excluded"]), r["vlan"], bool(r["public_ack"]))
            for r in self.db.rows("SELECT * FROM scope_entries ORDER BY id")))

    def add_scope(self, entry: ScopeEntry) -> None:
        # Validate again: this is the only way a network enters the perimeter.
        entry = ScopeEntry.parse(str(entry.network), label=clean(entry.label, 80), excluded=entry.excluded,
                                 vlan=entry.vlan, public_ack=entry.public_ack)
        self.db.execute(
            "INSERT INTO scope_entries (network, label, excluded, vlan, public_ack) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT (network, excluded) DO UPDATE SET label = excluded.label, vlan = excluded.vlan, "
            "public_ack = excluded.public_ack",
            (str(entry.network), entry.label, int(entry.excluded), entry.vlan, int(entry.public_ack)))

    def remove_scope(self, network: str, *, excluded: bool = False) -> None:
        self.db.execute("DELETE FROM scope_entries WHERE network = ? AND excluded = ?", (network, int(excluded)))

    # Policies

    def policies(self) -> list[tuple[int, str, dict, bool]]:
        return [(r[0], r[1], unpack(r[2]), bool(r[3])) for r in
                self.db.rows("SELECT id, name, definition, enabled FROM policies ORDER BY name")]

    def save_policy(self, name: str, definition: dict, *, enabled: bool = True) -> None:
        self.db.execute("INSERT INTO policies (name, definition, enabled) VALUES (?, ?, ?) ON CONFLICT (name) "
                        "DO UPDATE SET definition = excluded.definition, enabled = excluded.enabled",
                        (clean(name, 120), pack(definition), int(enabled)))

    def delete_policy(self, name: str) -> None:
        self.db.execute("DELETE FROM policies WHERE name = ?", (name,))

    # Diagnostics and reports

    def save_diagnostic(self, kind: str, title: str, target: str, result: dict) -> int:
        cursor = self.db.execute("INSERT INTO diagnostic_runs (at, kind, title, target, result) "
                                 "VALUES (?, ?, ?, ?, ?)", (utc_now(), kind, title, target, pack(result)))
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def diagnostics(self, limit: int = 100, kind: str | None = None) -> list[dict]:
        return [{"id": r["id"], "at": r["at"], "kind": r["kind"], "title": r["title"], "target": r["target"],
                 **unpack(r["result"])} for r in self.db.rows(
            "SELECT * FROM diagnostic_runs WHERE ? IS NULL OR kind = ? ORDER BY id DESC LIMIT ?",
            (kind, kind, limit))]

    def log_report(self, kind: str, fmt: str, path: Path, digest: str) -> None:
        self.db.execute("INSERT INTO reports (at, kind, format, path, sha256) VALUES (?, ?, ?, ?, ?)",
                        (utc_now(), kind, fmt, str(path), digest))

    def reports(self, limit: int = 100) -> list[dict]:
        return [dict(r) for r in self.db.rows("SELECT * FROM reports ORDER BY id DESC LIMIT ?", (limit,))]

    # Maintenance

    def prune(self, now: datetime | None = None) -> dict[str, int]:
        """Apply the retention chosen by the operator. Nothing is removed by default except samples."""
        now = now or datetime.now(UTC)
        removed = {"runs": 0, "samples": 0, "snapshots": 0}
        with self.db.transaction() as db:
            if days := int(self.setting("keep_days")):
                limit = iso(now - timedelta(days=days))
                removed["runs"] = db.execute(
                    "DELETE FROM runs WHERE started_at < ? AND status <> 'running' "
                    "AND id <> (SELECT max(id) FROM runs)", (limit,)).rowcount
                db.execute("DELETE FROM changes WHERE at < ?", (limit,))
            removed["samples"] = self.prune_samples(now)
            removed["snapshots"] = self.snapshots.prune(int(self.setting("keep_snapshots")))
        return removed

    def prune_samples(self, now: datetime | None = None) -> int:
        """Drop the measurements of the monitoring, and its alerts, once they are too old."""
        days = int(self.setting("keep_samples_days"))
        if not days:
            return 0
        limit = iso((now or datetime.now(UTC)) - timedelta(days=days))
        with self.db.transaction() as db:
            db.execute("DELETE FROM alerts WHERE at < ?", (limit,))
            # By monitor, so that the primary key finds the old ones without reading all the others.
            return db.execute("DELETE FROM samples WHERE monitor_id IN (SELECT id FROM monitors) AND at < ?",
                              (limit,)).rowcount

    def backup(self, destination: Path | None = None) -> Path:
        if destination is None:
            folder = self.directory / "backups"
            folder.mkdir(exist_ok=True)
            destination = folder / f"{stamp()}.sqlite3"
        return self.db.backup(destination)

    def folder(self, name: str) -> Path:
        path = self.directory / name
        path.mkdir(parents=True, exist_ok=True)
        return path

    def close(self) -> None:
        self.db.close()


@dataclass(slots=True)
class WorkspaceInfo:
    id: str
    name: str
    path: Path
    description: str = ""
    last_used: str = ""
    devices: int = 0
    networks: tuple[str, ...] = ()
    error: str = ""


class Workspaces:
    """The set of workspaces of this user."""

    def __init__(self, base: Path | None = None):
        self.base = Path(base) if base is not None else config.data_dir()
        self.root = self.base / "workspaces"

    def all(self) -> list[WorkspaceInfo]:
        found = []
        if self.root.is_dir():
            for path in sorted(self.root.iterdir()):
                if (path / DATABASE).is_file():
                    found.append(self._info(path))
        return sorted(found, key=lambda w: (w.last_used, w.name), reverse=True)

    def _info(self, path: Path) -> WorkspaceInfo:
        info = WorkspaceInfo(path.name, path.name, path)
        try:
            db = sqlite3.connect(f"file:{(path / DATABASE).as_posix()}?mode=ro", uri=True, timeout=2)
            try:
                meta = {k: json.loads(v) for k, v in db.execute(
                    "SELECT key, value FROM meta WHERE key IN ('name', 'description', 'last_used')")}
                info.name = meta.get("name", path.name)
                info.description = meta.get("description", "")
                info.last_used = meta.get("last_used", "")
                info.devices = db.execute("SELECT count(*) FROM devices").fetchone()[0]
                info.networks = tuple(r[0] for r in db.execute(
                    "SELECT network FROM scope_entries WHERE excluded = 0 ORDER BY id"))
            finally:
                db.close()
        except (sqlite3.Error, ValueError) as exc:
            info.error = str(exc)
        return info

    def create(self, name: str, description: str = "", scope: Iterable[ScopeEntry] = ()) -> Workspace:
        if not clean(name, 80):
            raise StorageError("A workspace needs a name.")
        _private(self.root)
        workspace = Workspace(self.root / _identifier(name))
        workspace.rename(name, description)
        workspace.db.set_meta("created_at", utc_now())
        workspace.db.set_meta("last_used", utc_now())
        for entry in scope:
            workspace.add_scope(entry)
        return workspace

    def path(self, reference: str) -> Path:
        """Folder of a workspace from its identifier or its exact name."""
        infos = self.all()
        exact = [w for w in infos if w.id == reference]
        matches = exact or [w for w in infos if w.name.casefold() == reference.casefold()]
        if len(matches) != 1:
            raise StorageError(f"There is no workspace called {reference}." if not matches else
                               f"Several workspaces are called {reference}. Use the identifier.")
        return matches[0].path

    def open(self, reference: str) -> Workspace:
        workspace = Workspace(self.path(reference))
        workspace.db.set_meta("last_used", utc_now())
        return workspace

    def last(self) -> Workspace | None:
        usable = [w for w in self.all() if not w.error]
        return self.open(usable[0].id) if usable else None

    def discard(self, reference: str) -> Path:
        """Move a workspace to the trash folder. Its data is only erased by hand."""
        source = self.path(reference)
        trash = self.base / "trash"
        _private(trash)
        destination = trash / f"{source.name}-{stamp()}"
        try:
            source.rename(destination)
        except OSError as exc:
            raise StorageError("The workspace is still in use ({error}).", error=exc) from exc
        return destination

    # Exchange

    def export(self, workspace: Workspace, destination: Path) -> Path:
        """One portable archive with the database only. Captures and secrets are never included."""
        copy = workspace.folder("backups") / f"export-{stamp()}-{secrets.token_hex(3)}.sqlite3"
        try:
            workspace.db.backup(copy)
            manifest = {"format": "rux-netmap-workspace", "version": 1, "application": config.VERSION,
                        "name": workspace.name, "exported_at": utc_now()}
            with atomic_output(destination, binary=True, private=True) as file, \
                    zipfile.ZipFile(file, "w", zipfile.ZIP_DEFLATED) as archive:
                archive.writestr("manifest.json", json.dumps(manifest, ensure_ascii=False, indent=2))
                archive.write(copy, DATABASE)
        except OSError as exc:
            raise StorageError("The archive could not be written ({error}).", error=exc) from exc
        finally:
            copy.unlink(missing_ok=True)
        return destination

    def restore(self, source: Path, name: str = "") -> Workspace:
        """Create a new workspace from an archive or a backup. Existing ones are never replaced."""
        _private(self.root)
        staging = self.root / f".import-{secrets.token_hex(6)}"
        staging.mkdir(mode=0o700)
        try:
            database = staging / DATABASE
            title = name
            if zipfile.is_zipfile(source):
                title = title or self._unpack(source, database)
            else:
                if Path(source).stat().st_size > config.MAX_XML_BYTES:
                    raise ImportRejected("This backup is larger than the accepted limit.")
                shutil.copyfile(source, database)
            check_file(database)
            _verify_schema(database)
            workspace = Workspace(staging)
            title = clean(title, 80) or workspace.name
            workspace.rename(title)
            workspace.db.set_meta("last_used", utc_now())
            workspace.close()
            final = self.root / _identifier(title)
            staging.rename(final)
            return Workspace(final)
        except OSError as exc:
            raise ImportRejected("The file could not be imported ({error}).", error=exc) from exc
        finally:
            shutil.rmtree(staging, ignore_errors=True)

    @staticmethod
    def _unpack(source: Path, database: Path) -> str:
        try:
            with zipfile.ZipFile(source) as archive:
                manifest = archive.getinfo("manifest.json")
                content = archive.getinfo(DATABASE)
                if manifest.file_size > 65_536 or content.file_size > config.MAX_XML_BYTES:
                    raise ImportRejected("This archive is larger than the accepted limit.")
                data = json.loads(archive.read(manifest))
                if not isinstance(data, dict) or data.get("format") != "rux-netmap-workspace":
                    raise ImportRejected("This archive is not a Rux-NetMap workspace.")
                if data.get("version") != 1:
                    raise ImportRejected("This archive was created by a newer version of Rux-NetMap.")
                remaining = content.file_size
                with archive.open(content) as stream, database.open("wb") as out:
                    while chunk := stream.read(1 << 20):
                        remaining -= len(chunk)
                        if remaining < 0:
                            raise ImportRejected("This archive is inconsistent.")
                        out.write(chunk)
                return clean(data.get("name"), 80)
        except (KeyError, ValueError, zipfile.BadZipFile) as exc:
            if isinstance(exc, ImportRejected):
                raise
            raise ImportRejected("This archive is not a Rux-NetMap workspace.") from exc


def _verify_schema(path: Path) -> None:
    """A database can carry triggers and views, which are code. Only plain known tables are accepted."""
    db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True)
    try:
        objects = db.execute("SELECT type, name FROM sqlite_schema").fetchall()
    finally:
        db.close()
    reference = sqlite3.connect(":memory:")
    try:
        from ruxnetmap.storage.database import _scripts
        for script in _scripts("ruxnetmap.storage", ""):
            reference.executescript(script)
        known = set(reference.execute("SELECT type, name FROM sqlite_schema"))
    finally:
        reference.close()
    foreign = [name for kind, name in objects if kind not in ("table", "index")
               or ((kind, name) not in known and not name.startswith("sqlite_"))]
    if foreign:
        raise ImportRejected("This database contains unexpected objects ({detail}).",
                             detail=', '.join(map(str, foreign[:3])))


def _identifier(name: str) -> str:
    plain = unicodedata.normalize("NFKD", name).encode("ascii", "ignore").decode().lower()
    slug = re.sub(r"[^a-z0-9]+", "-", plain).strip("-")[:40] or "workspace"
    return f"{slug}-{secrets.token_hex(2)}"


def _private(path: Path) -> None:
    try:
        path.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            path.chmod(0o700)
    except OSError as exc:
        raise StorageError("{path} is not writable ({error}).", path=path, error=exc.strerror or exc) from exc
