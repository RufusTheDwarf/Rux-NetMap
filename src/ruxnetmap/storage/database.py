"""SQLite access: migrations, integrity, transactions and backups."""
from __future__ import annotations

import json
import sqlite3
import threading
import zlib
from collections.abc import Iterable, Iterator, Sequence
from contextlib import contextmanager
from importlib import resources
from pathlib import Path
from typing import Any

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.text import utc_now

APPLICATION_ID = 0x5255584E  # "RUXN"
BUSY_MS = 8_000


def pack(value: Any) -> str:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":"), sort_keys=True)


def unpack(value: str | None, default: Any = None) -> Any:
    return default if value is None else json.loads(value)


def compress(data: bytes) -> bytes:
    return zlib.compress(data, 6)


def decompress(data: bytes, limit: int = 1 << 30) -> bytes:
    engine = zlib.decompressobj()
    out = engine.decompress(data, limit)
    if engine.unconsumed_tail:
        raise StorageError("A stored document is larger than the accepted limit.")
    return out


class Database:
    """One file, one writer at a time, one connection per thread."""

    def __init__(self, path: Path, migrations: str = "ruxnetmap.storage", prefix: str = ""):
        self.path = Path(path)
        self._local = threading.local()
        self._connections: list[sqlite3.Connection] = []
        self._lock = threading.RLock()
        self._closed = False
        self._scripts = _scripts(migrations, prefix)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._migrate()
        except BaseException:
            self.close()
            raise

    @property
    def version(self) -> int:
        return len(self._scripts)

    def connection(self) -> sqlite3.Connection:
        if self._closed:
            raise StorageError("This database is closed.")
        found = getattr(self._local, "connection", None)
        if found is None:
            try:
                found = sqlite3.connect(self.path, timeout=BUSY_MS / 1000, isolation_level=None,
                                        check_same_thread=False)
                found.row_factory = sqlite3.Row
                found.execute("PRAGMA foreign_keys = ON")
                found.execute("PRAGMA journal_mode = WAL")
                found.execute("PRAGMA synchronous = NORMAL")
                found.execute("PRAGMA trusted_schema = OFF")
                found.execute("PRAGMA temp_store = MEMORY")
            except sqlite3.Error as exc:
                raise self._translate(exc) from exc
            self._local.connection = found
            with self._lock:
                self._connections.append(found)
        return found

    def _translate(self, exc: sqlite3.Error) -> StorageError:
        text = str(exc).lower()
        if "locked" in text or "busy" in text:
            return StorageError("{name} is in use by another process. Try again in a moment.",
                                name=self.path.name)
        if "malformed" in text or "not a database" in text:
            return StorageError("{name} is damaged or is not a Rux-NetMap database. Restore it from a backup.",
                                name=self.path.name)
        if "full" in text:
            return StorageError("The disk is full. Nothing was written.")
        return StorageError("{name}: {error}.", name=self.path.name, error=exc)

    def execute(self, sql: str, args: Sequence | dict = ()) -> sqlite3.Cursor:
        try:
            return self.connection().execute(sql, args)
        except sqlite3.Error as exc:
            raise self._translate(exc) from exc

    def many(self, sql: str, rows: Iterable[Sequence]) -> None:
        try:
            self.connection().executemany(sql, rows)
        except sqlite3.Error as exc:
            raise self._translate(exc) from exc

    def rows(self, sql: str, args: Sequence | dict = ()) -> list[sqlite3.Row]:
        try:
            return self.connection().execute(sql, args).fetchall()
        except sqlite3.Error as exc:
            raise self._translate(exc) from exc

    def row(self, sql: str, args: Sequence | dict = ()) -> sqlite3.Row | None:
        try:
            return self.connection().execute(sql, args).fetchone()
        except sqlite3.Error as exc:
            raise self._translate(exc) from exc

    def value(self, sql: str, args: Sequence | dict = (), default: Any = None) -> Any:
        found = self.row(sql, args)
        return default if found is None else found[0]

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Write atomically. Nested use joins the outer transaction."""
        connection = self.connection()
        if connection.in_transaction:
            yield connection
            return
        with self._lock:
            try:
                connection.execute("BEGIN IMMEDIATE")
            except sqlite3.Error as exc:
                raise self._translate(exc) from exc
            try:
                yield connection
            except BaseException as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                if isinstance(exc, sqlite3.Error):
                    raise self._translate(exc) from exc
                raise
            try:
                connection.execute("COMMIT")
            except sqlite3.Error as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                raise self._translate(exc) from exc

    def meta(self, key: str, default: Any = None) -> Any:
        return unpack(self.value("SELECT value FROM meta WHERE key = ?", (key,)), default)

    def set_meta(self, key: str, value: Any) -> None:
        with self.transaction() as db:
            db.execute("INSERT INTO meta VALUES (?, ?) ON CONFLICT (key) DO UPDATE SET value = excluded.value",
                       (key, pack(value)))

    def _migrate(self) -> None:
        connection = self.connection()
        try:
            current = connection.execute("PRAGMA user_version").fetchone()[0]
            owner = connection.execute("PRAGMA application_id").fetchone()[0]
            tables = connection.execute("SELECT count(*) FROM sqlite_schema").fetchone()[0]
        except sqlite3.Error as exc:
            raise self._translate(exc) from exc
        if owner not in (0, APPLICATION_ID) or (tables and not current):
            raise StorageError("{name} was not created by Rux-NetMap.", name=self.path.name)
        if current > self.version:
            raise StorageError("{name} was created by a newer version of Rux-NetMap (schema {current}, this "
                               "version reads up to {version}).",
                               name=self.path.name, current=current, version=self.version)
        if current == self.version:
            return
        if current:
            self.backup(self.path.with_name(f"{self.path.stem}.schema-{current}.bak"))
        for number, script in enumerate(self._scripts[current:], current + 1):
            try:
                connection.executescript(f"BEGIN IMMEDIATE;\n{script}\n"
                                         f"PRAGMA application_id = {APPLICATION_ID};\n"
                                         f"PRAGMA user_version = {number};\nCOMMIT;")
            except sqlite3.Error as exc:
                if connection.in_transaction:
                    connection.execute("ROLLBACK")
                # Another process may have applied the same migration in the meantime.
                if connection.execute("PRAGMA user_version").fetchone()[0] >= number:
                    continue
                raise self._translate(exc) from exc

    def backup(self, destination: Path) -> Path:
        """Consistent copy, even while another process writes."""
        destination = Path(destination)
        temporary = destination.with_name(destination.name + ".partial")
        temporary.unlink(missing_ok=True)
        try:
            copy = sqlite3.connect(temporary)
            try:
                self.connection().backup(copy)
                copy.execute("PRAGMA journal_mode = DELETE")
            finally:
                copy.close()
            check_file(temporary)
            temporary.replace(destination)
        except (sqlite3.Error, OSError) as exc:
            raise StorageError("The backup could not be written ({error}).", error=exc) from exc
        finally:
            temporary.unlink(missing_ok=True)
        return destination

    def check(self) -> list[str]:
        """Integrity problems, empty when the file is sound."""
        problems = [r[0] for r in self.rows("PRAGMA integrity_check") if r[0] != "ok"]
        problems += [f"broken reference in {r[0]}, row {r[1]}" for r in self.rows("PRAGMA foreign_key_check")]
        return problems

    def compact(self) -> None:
        self.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.execute("VACUUM")

    def close(self) -> None:
        with self._lock:
            self._closed = True
            for connection in self._connections:
                try:
                    connection.close()
                except sqlite3.Error:
                    pass
            self._connections.clear()
        self._local = threading.local()


def _scripts(package: str, prefix: str) -> list[str]:
    names = sorted(f.name for f in resources.files(package).iterdir()
                   if f.name.endswith(".sql") and f.name[:len(prefix)] == prefix
                   and f.name[len(prefix):len(prefix) + 3].isdigit())
    return [resources.files(package).joinpath(name).read_text("utf-8") for name in names]


def check_file(path: Path) -> None:
    """Refuse a file that SQLite cannot read completely. Used before a restore."""
    try:
        connection = sqlite3.connect(f"file:{Path(path).as_posix()}?mode=ro", uri=True)
        try:
            result = connection.execute("PRAGMA integrity_check").fetchone()[0]
            owner = connection.execute("PRAGMA application_id").fetchone()[0]
        finally:
            connection.close()
    except sqlite3.Error as exc:
        raise StorageError("{name} is not a readable database ({error}).", name=Path(path).name, error=exc) from exc
    if result != "ok":
        raise StorageError("{name} is damaged ({result}).", name=Path(path).name, result=result)
    if owner != APPLICATION_ID:
        raise StorageError("{name} is not a Rux-NetMap database.", name=Path(path).name)


def stamp() -> str:
    return utc_now().replace("-", "").replace(":", "").split(".")[0]
