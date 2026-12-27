"""Monitors, measurements, alerts and maintenance windows of one workspace."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from dataclasses import asdict, dataclass, replace
from typing import Any

from ruxnetmap.core.errors import RuxError, StorageError
from ruxnetmap.core.i18n import Message
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.monitoring.maintenance import Window
from ruxnetmap.monitoring.model import MAX_MONITORS, Alert, Kind, Limits, Monitor
from ruxnetmap.storage.database import pack, unpack
from ruxnetmap.storage.workspace import Workspace


@dataclass(frozen=True, slots=True)
class Sample:
    at: str
    ok: bool
    latency: float | None = None
    jitter: float | None = None
    loss: float | None = None
    planned: bool = False          # taken during a maintenance window


_SAMPLES = "SELECT at, ok, latency_ms, jitter_ms, loss, planned FROM samples"


class Monitors:
    """Everything the monitoring stores. The decisions of the operator are checked against the perimeter here."""

    def __init__(self, ws: Workspace):
        self.ws, self.db = ws, ws.db

    # Monitors

    def all(self) -> list[Monitor]:
        return [_monitor(r) for r in self.db.rows("SELECT * FROM monitors ORDER BY id")]

    def get(self, monitor_id: int) -> Monitor:
        row = self.db.row("SELECT * FROM monitors WHERE id = ?", (monitor_id,))
        if row is None:
            raise StorageError("There is no monitor number {number}.", number=monitor_id)
        return _monitor(row)

    def add(self, monitor: Monitor) -> Monitor:
        wanted = monitor.checked(self.ws.scope())
        with self.db.transaction() as db:
            if db.execute("SELECT 1 FROM monitors WHERE kind = ? AND target = ? AND port = ? AND name = ?",
                          (wanted.kind, wanted.target, wanted.port, wanted.name)).fetchone():
                raise RuxError("{target} already has a monitor of this kind.", target=wanted.title)
            if db.execute("SELECT count(*) FROM monitors").fetchone()[0] >= MAX_MONITORS:
                raise RuxError("A workspace holds {count} monitors at most.", count=MAX_MONITORS)
            cursor = db.execute("INSERT INTO monitors (kind, target, port, name, period_s, limits, enabled) "
                                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                                (wanted.kind, wanted.target, wanted.port, wanted.name, wanted.period,
                                 pack(asdict(wanted.limits)), int(wanted.enabled)))
        assert cursor.lastrowid is not None
        return self.get(cursor.lastrowid)

    def change(self, monitor: Monitor) -> Monitor:
        """Update the period, the limits and the activity."""
        known, wanted = self.get(monitor.id), monitor.checked(self.ws.scope() if monitor.enabled else None)
        if any(getattr(known, k) != getattr(wanted, k) for k in ("kind", "target", "port", "name")):
            raise RuxError("This monitor follows {target}, and its measurements belong to this target. Create "
                           "another monitor to follow something else.", target=known.title)
        self.db.execute("UPDATE monitors SET period_s = ?, limits = ?, enabled = ? WHERE id = ?",
                        (wanted.period, pack(asdict(wanted.limits)), int(wanted.enabled), wanted.id))
        return self.get(wanted.id)

    def delete(self, monitor_id: int) -> None:
        """Its measurements and its alerts go with it."""
        self.db.execute("DELETE FROM monitors WHERE id = ?", (monitor_id,))

    def note(self, monitor: Monitor, sample: Sample | None) -> None:
        """Keep the outcome of one check of an existing monitor, and its measurement when there is one."""
        with self.db.transaction() as db:
            db.execute("UPDATE monitors SET state = ?, since = ?, told = ?, known = ?, checked_at = ?, "
                       "worked_at = ?, last = ? WHERE id = ?",
                       (monitor.state, monitor.since, monitor.told, pack(monitor.known), monitor.checked_at,
                        monitor.worked_at, pack(monitor.last.dump()) if monitor.last else None, monitor.id))
            if sample is not None:
                db.execute("INSERT OR REPLACE INTO samples VALUES (?, ?, ?, ?, ?, ?, ?)",
                           (monitor.id, sample.at, int(sample.ok), sample.latency, sample.jitter, sample.loss,
                            int(sample.planned)))

    def samples(self, monitor_id: int, start: str = "", end: str = "9999") -> Iterator[Sample]:
        """In order of date, one by one: months of measurements do not have to fit in memory."""
        for r in self.db.execute(f"{_SAMPLES} WHERE monitor_id = ? AND at >= ? AND at < ? ORDER BY at",
                                 (monitor_id, start, end)):
            yield _sample(r)

    def before(self, monitor_id: int, at: str) -> tuple[Sample, Sample] | None:
        """The last measurement before this date, with the failure that began its interruption when it is one."""
        row = self.db.row(f"{_SAMPLES} WHERE monitor_id = ? AND at < ? ORDER BY at DESC LIMIT 1", (monitor_id, at))
        if row is None or row["ok"]:
            return (_sample(row), _sample(row)) if row is not None else None
        worked = self.db.value("SELECT at FROM samples WHERE monitor_id = ? AND at < ? AND ok = 1 "
                               "ORDER BY at DESC LIMIT 1", (monitor_id, at), "")
        first = self.db.row(f"{_SAMPLES} WHERE monitor_id = ? AND at > ? ORDER BY at LIMIT 1", (monitor_id, worked))
        return _sample(row), _sample(first or row)      # They can be deleted between two questions.

    # Alerts

    def alert(self, monitor_id: int | None, state: Verdict, text: Message, *, at: str, since: str,
              details: Iterable[Message] = (), seen: bool = False) -> Alert:
        kept = tuple(details)
        cursor = self.db.execute(
            "INSERT INTO alerts (monitor_id, at, since, state, text, details, seen) VALUES (?, ?, ?, ?, ?, ?, ?)",
            (monitor_id, at, since, state, pack(text.dump()), pack([d.dump() for d in kept]), int(seen)))
        assert cursor.lastrowid is not None
        return Alert(cursor.lastrowid, monitor_id, at, since, state, text, kept, seen)

    def alerts(self, limit: int = 200, *, unseen: bool = False, monitor_id: int | None = None) -> list[Alert]:
        """The most recent first."""
        return [Alert(r["id"], r["monitor_id"], r["at"], r["since"], Verdict(r["state"]),
                      Message.load(unpack(r["text"])), tuple(Message.load(d) for d in unpack(r["details"])),
                      bool(r["seen"])) for r in self.db.rows(
            "SELECT * FROM alerts WHERE (? = 0 OR seen = 0) AND (? IS NULL OR monitor_id = ?) "
            "ORDER BY at DESC, id DESC LIMIT ?", (int(unseen), monitor_id, monitor_id, limit))]

    def acknowledge(self, ids: Iterable[int] | None = None) -> None:
        """Mark some alerts as seen, or all of them."""
        with self.db.transaction() as db:
            if ids is None:
                db.execute("UPDATE alerts SET seen = 1 WHERE seen = 0")
            else:
                db.executemany("UPDATE alerts SET seen = 1 WHERE id = ?", [(i,) for i in ids])

    # Maintenance windows

    def windows(self) -> list[Window]:
        return [Window(r["start"], r["end"], tuple(map(int, r["days"])), r["target"], r["note"], r["id"])
                for r in self.db.rows("SELECT * FROM maintenance ORDER BY days <> '', start, id")]

    def add_window(self, window: Window) -> Window:
        cursor = self.db.execute("INSERT INTO maintenance (days, start, end, target, note) VALUES (?, ?, ?, ?, ?)",
                                 ("".join(map(str, window.days)), window.start, window.end, window.target,
                                  window.note))
        assert cursor.lastrowid is not None
        return replace(window, id=cursor.lastrowid)

    def delete_window(self, window_id: int) -> None:
        self.db.execute("DELETE FROM maintenance WHERE id = ?", (window_id,))

    # What the inventory knows

    def hardware(self) -> tuple[dict[str, bool], dict[str, set[str]]]:
        """Whether the device of each hardware address is still in service, and who uses each address.

        Nobody is named for an address whose device is only known by it, after an import for example.
        """
        active: dict[str, bool] = {}
        users: dict[str, set[str]] = {}
        for ip, mac, current, removed in self.db.rows(
                "SELECT a.ip, a.mac, a.current, d.presence IN ('removed', 'decommissioned') FROM addresses a "
                "JOIN devices d ON d.id = a.device_id"):
            if mac:
                active[mac] = active.get(mac, False) or not removed
            if current and ip and not removed:
                users.setdefault(ip, set()).update({mac} if mac else ())
        return active, users


def _sample(r: Any) -> Sample:
    return Sample(r["at"], bool(r["ok"]), r["latency_ms"], r["jitter_ms"], r["loss"], bool(r["planned"]))


def _monitor(r: Any) -> Monitor:
    return Monitor(Kind(r["kind"]), r["target"], r["port"], r["name"], r["period_s"], Limits(**unpack(r["limits"])),
                   bool(r["enabled"]), r["id"], Verdict(r["state"]), r["since"], r["checked_at"], r["worked_at"],
                   Message.load(unpack(r["last"])) if r["last"] else None, r["told"], tuple(unpack(r["known"])))
