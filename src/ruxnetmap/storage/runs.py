"""Runs and the original observations they produced."""
from __future__ import annotations

import hashlib
import uuid
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.model import Fact, Hop, HostRecord, LinkFact, PortState, ServiceFact
from ruxnetmap.core.text import iso, utc_now
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.database import Database, compress, decompress, pack, unpack

HEARTBEAT_LIMIT = 90


@dataclass(slots=True)
class Run:
    id: int
    uid: str
    kind: str
    profile: str
    status: str
    started_at: str
    finished_at: str | None
    label: str = ""
    interface: str = ""
    vantage: str = ""
    targets: AddressSet = field(default_factory=AddressSet)
    coverage: dict[str, Any] = field(default_factory=dict)
    tools: dict[str, str] = field(default_factory=dict)
    options: dict[str, Any] = field(default_factory=dict)
    notices: list[Message] = field(default_factory=list)
    hosts_up: int = 0

    @property
    def probed(self) -> AddressSet:
        """Addresses the run really tested, which can be fewer than the plan after a cancellation."""
        return AddressSet.load(self.coverage.get("probed", ()))

    @property
    def title(self) -> str:
        return self.label or f"{self.profile or self.kind} {self.started_at[:16].replace('T', ' ')}"


class RunStore:
    def __init__(self, db: Database):
        self.db = db

    def start(self, kind: str, *, profile: str = "", interface: str = "", vantage: str = "",
              targets: AddressSet | None = None, options: dict | None = None, tools: dict | None = None,
              started_at: str | None = None, label: str = "") -> int:
        now = started_at or utc_now()
        with self.db.transaction() as db:
            cursor = db.execute(
                "INSERT INTO runs (uid, kind, profile, status, started_at, heartbeat, interface, vantage, "
                "targets, options, tools, label) VALUES (?, ?, ?, 'running', ?, ?, ?, ?, ?, ?, ?, ?)",
                (uuid.uuid4().hex, kind, profile, now, utc_now(), interface, vantage,
                 pack(targets.dump() if targets else []), pack(options or {}), pack(tools or {}), label))
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def heartbeat(self, run_id: int) -> None:
        self.db.execute("UPDATE runs SET heartbeat = ? WHERE id = ? AND status = 'running'", (utc_now(), run_id))

    def finish(self, run_id: int, status: str, *, coverage: dict | None = None, tools: dict | None = None,
               notices: Iterable[Message | str] = (), finished_at: str | None = None) -> None:
        with self.db.transaction() as db:
            up = db.execute("SELECT count(*) FROM observations WHERE run_id = ? AND state = 'up'",
                            (run_id,)).fetchone()[0]
            db.execute("UPDATE runs SET status = ?, finished_at = ?, coverage = ?, notices = ?, hosts_up = ?, "
                       "tools = CASE WHEN ? IS NULL THEN tools ELSE ? END WHERE id = ?",
                       (status, finished_at or utc_now(), pack(coverage or {}),
                        pack([Message.of(n).dump() for n in notices]), up,
                        *([pack(tools)] * 2 if tools is not None else [None, None]), run_id))

    def abandoned(self) -> list[int]:
        """Runs whose process disappeared: still open without a recent heartbeat."""
        limit = iso(datetime.now(UTC) - timedelta(seconds=HEARTBEAT_LIMIT))
        return [r[0] for r in self.db.rows(
            "SELECT id FROM runs WHERE status = 'running' AND coalesce(heartbeat, started_at) < ?", (limit,))]

    def recent(self, limit: int = 200, *, finished: bool = False) -> list[Run]:
        where = "WHERE status <> 'running'" if finished else ""
        return [_run(r) for r in self.db.rows(
            f"SELECT * FROM runs {where} ORDER BY started_at DESC, id DESC LIMIT ?", (limit,))]  # noqa: S608

    def get(self, run_id: int) -> Run:
        row = self.db.row("SELECT * FROM runs WHERE id = ?", (run_id,))
        if row is None:
            raise StorageError("There is no run number {run_id} in this workspace.", run_id=run_id)
        return _run(row)

    def rename(self, run_id: int, label: str) -> None:
        self.db.execute("UPDATE runs SET label = ? WHERE id = ?", (label, run_id))

    def delete(self, run_id: int) -> None:
        self.db.execute("DELETE FROM runs WHERE id = ?", (run_id,))

    def save(self, run_id: int, records: Iterable[HostRecord]) -> None:
        """Store or replace what this run knows about each host."""
        with self.db.transaction() as db:
            for record in records:
                key = record.key if record.ip is not None or record.mac else None
                if key is None:
                    continue
                db.execute("DELETE FROM observations WHERE run_id = ? AND key = ?", (run_id, key))
                observation = db.execute(
                    "INSERT INTO observations (run_id, key, ip, mac, state, reason, latency_ms, seen_at, hops, "
                    "ports) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (run_id, key, str(record.ip) if record.ip is not None else None, record.mac, record.state,
                     record.reason, record.latency_ms, record.seen_at or utc_now(),
                     pack([[h.ttl, h.ip, h.rtt_ms, h.name] for h in record.hops]) if record.hops else None,
                     pack(record.ports) if record.ports else None),
                ).lastrowid
                db.executemany(
                    "INSERT INTO facts (observation_id, attribute, value, source, method, score, seen_at, detail) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    [(observation, f.attribute, f.value, f.source, f.method, f.score, f.seen_at,
                      pack(f.detail) if f.detail else None) for f in record.facts])
                db.executemany(
                    "INSERT INTO service_facts (observation_id, proto, port, state, reason, name, product, "
                    "version, extra, tunnel, cpe, tls, details, source, method, score, seen_at) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    [(observation, s.proto, s.port, s.state, s.reason, s.name, s.product, s.version, s.extra,
                      s.tunnel, pack(list(s.cpe)), pack(s.tls) if s.tls else None, pack(s.details), s.source,
                      s.method, s.score, s.seen_at) for s in record.services])

    def save_links(self, run_id: int, links: Iterable[LinkFact]) -> None:
        with self.db.transaction():
            self.db.many(
                "INSERT INTO link_facts (run_id, kind, local, remote, local_port, remote_port, source, method, "
                "score, seen_at, detail) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [(run_id, x.kind, x.local, x.remote, x.local_port, x.remote_port, x.source, x.method, x.score,
                  x.seen_at, pack(x.detail) if x.detail else None) for x in links])

    def save_artifact(self, run_id: int, kind: str, name: str, content: bytes) -> None:
        self.db.execute(
            "INSERT INTO raw_artifacts (run_id, kind, name, size, sha256, content) VALUES (?, ?, ?, ?, ?, ?)",
            (run_id, kind, name, len(content), hashlib.sha256(content).hexdigest(), compress(content)))

    def artifacts(self, run_id: int) -> list[tuple[int, str, str, int, str]]:
        return [tuple(r) for r in self.db.rows(
            "SELECT id, kind, name, size, sha256 FROM raw_artifacts WHERE run_id = ? ORDER BY id", (run_id,))]

    def artifact(self, artifact_id: int) -> bytes:
        row = self.db.row("SELECT content FROM raw_artifacts WHERE id = ?", (artifact_id,))
        if row is None:
            raise StorageError("This raw document is no longer stored.")
        return decompress(row[0])

    def records(self, run_id: int) -> Iterator[tuple[int, HostRecord, str | None]]:
        """Original observations of one run, with their identifier and the device they belong to."""
        yield from self._records("SELECT id FROM observations WHERE run_id = ?", (run_id,))

    def device_records(self, device_id: str, limit: int = 100) -> list[tuple[int, HostRecord, str | None]]:
        return list(self._records(
            "SELECT id FROM observations WHERE device_id = ? ORDER BY seen_at DESC LIMIT ?", (device_id, limit)))

    def _records(self, chosen: str, args: tuple) -> Iterator[tuple[int, HostRecord, str | None]]:
        def query(sql: str):
            return self.db.rows(sql.replace("{chosen}", chosen), args)

        facts: dict[int, list[Fact]] = {}
        for r in query("SELECT * FROM facts WHERE observation_id IN ({chosen}) ORDER BY id"):
            facts.setdefault(r["observation_id"], []).append(
                Fact(r["attribute"], r["value"], r["source"], r["method"], r["score"], r["seen_at"],
                     unpack(r["detail"])))
        services: dict[int, list[ServiceFact]] = {}
        for r in query("SELECT * FROM service_facts WHERE observation_id IN ({chosen}) ORDER BY id"):
            services.setdefault(r["observation_id"], []).append(ServiceFact(
                r["proto"], r["port"], PortState(r["state"]), r["source"], r["method"], r["score"], r["seen_at"],
                r["reason"], r["name"], r["product"], r["version"], r["extra"], r["tunnel"],
                tuple(unpack(r["cpe"])), unpack(r["tls"]), unpack(r["details"])))
        for r in query("SELECT * FROM observations WHERE id IN ({chosen}) ORDER BY id"):
            record = HostRecord(ip_address(r["ip"]) if r["ip"] else None, r["mac"], r["state"], r["reason"],
                                r["latency_ms"], r["seen_at"], facts.get(r["id"], []), services.get(r["id"], []),
                                [Hop(*h) for h in unpack(r["hops"], [])], unpack(r["ports"], {}))
            yield r["id"], record, r["device_id"]

    def links(self, run_ids: Iterable[int] | None = None) -> list[tuple[int, LinkFact]]:
        chosen = None if run_ids is None else list(run_ids)
        rows = self.db.rows("SELECT * FROM link_facts ORDER BY id")
        return [(r["run_id"], LinkFact(r["kind"], r["local"], r["remote"], r["source"], r["method"], r["score"],
                                       r["seen_at"], r["local_port"], r["remote_port"], unpack(r["detail"])))
                for r in rows if chosen is None or r["run_id"] in chosen]


def _run(r) -> Run:
    return Run(r["id"], r["uid"], r["kind"], r["profile"], r["status"], r["started_at"], r["finished_at"],
               r["label"], r["interface"], r["vantage"], AddressSet.load(unpack(r["targets"])),
               unpack(r["coverage"]), unpack(r["tools"]), unpack(r["options"]),
               [Message.load(n) for n in unpack(r["notices"])],
               r["hosts_up"])
