"""Reading the derived inventory and recording the decisions of the operator."""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from dataclasses import dataclass
from ipaddress import ip_address
from typing import Any

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.inventory import (
    CRITICALITIES,
    MANUAL_FIELDS,
    Address,
    Device,
    DeviceType,
    Presence,
    Service,
    Value,
    sort_ip,
)
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import Level, PortState
from ruxnetmap.core.text import clean, clean_block, utc_now
from ruxnetmap.storage.database import Database, unpack

OPEN_FINDINGS = "('new', 'review', 'confirmed', 'planned')"


@dataclass(slots=True)
class Change:
    id: int
    run_id: int | None
    device_id: str | None
    at: str
    kind: str
    subject: str
    before: str
    after: str


@dataclass(slots=True)
class ManualLink:
    id: int
    a: str
    b: str
    a_port: str
    b_port: str
    kind: str
    note: str
    at: str


class InventoryStore:
    def __init__(self, db: Database):
        self.db = db

    def devices(self, ids: Iterable[str] | None = None, *, everything: bool = False) -> list[Device]:
        """Devices with their values. Removed ones are left out unless `everything` is set."""
        where, args = "", []
        if ids is not None:
            args = list(dict.fromkeys(ids))
            if not args:
                return []
            if len(args) > 500:   # Reading everything is faster than a very long list.
                chosen = set(args)
                return [d for d in self.devices(everything=True) if d.id in chosen]
            where = f"WHERE {{}} IN ({','.join('?' * len(args))})"
        elif not everything:
            where = "WHERE {} IN (SELECT id FROM devices WHERE presence NOT IN ('removed', 'decommissioned'))"

        def query(sql: str, column: str) -> list:
            return self.db.rows(sql.replace("{where}", where.format(column)), args)

        found: dict[str, Device] = {}
        for r in query("SELECT * FROM devices {where}", "id"):
            found[r["id"]] = Device(r["id"], r["first_seen"], r["last_seen"], Presence(r["presence"]),
                                    r["presence_since"], r["presence_note"], r["latency_ms"], r["first_run"],
                                    r["last_run"])
        for r in query("SELECT * FROM attributes {where}", "device_id"):
            found[r["device_id"]].values[r["attribute"]] = Value(
                r["value"], Level(r["level"]), r["score"], r["source"], r["method"], r["seen_at"], r["evidence"])
        for r in query("SELECT * FROM manual {where}", "device_id"):
            values = found[r["device_id"]].values
            automatic = values.get(r["attribute"])
            # The automatic claims stay visible next to the correction.
            values[r["attribute"]] = Value(r["value"], Level.CONFIRMED, 100, "operator", "manual entry", r["at"],
                                           automatic.raw_evidence if automatic else "[]", True)
        for r in query("SELECT * FROM addresses {where}", "device_id"):
            found[r["device_id"]].addresses.append(
                Address(r["ip"], r["mac"], r["first_seen"], r["last_seen"], bool(r["current"])))
        for r in query("SELECT * FROM services {where} ORDER BY device_id, proto, port", "device_id"):
            found[r["device_id"]].services.append(_service(r))
        tags: dict[str, list[str]] = {}
        for r in query("SELECT * FROM tags {where} ORDER BY tag", "device_id"):
            tags.setdefault(r["device_id"], []).append(r["tag"])
        for device_id, names in tags.items():
            found[device_id].tags = tuple(names)
        clause = where.format("device_id") or "WHERE device_id IS NOT NULL"
        for r in self.db.rows(
                f"SELECT device_id, severity, rule, subject, params FROM findings {clause} "  # noqa: S608
                f"AND status IN {OPEN_FINDINGS}", args):
            if (device := found.get(r[0])) is None:
                continue
            if r[2] in ("cve", "cve-packaged"):
                known = [r[3]] if r[2] == "cve" else unpack(r[4]).get("cves", ())
                device.marks.update(known)
                device.vulnerabilities += len(known)
            else:
                device.findings[r[1]] = device.findings.get(r[1], 0) + 1
                device.marks.add(f"rule:{r[2]}")
        return sorted(found.values(), key=lambda d: (sort_ip(d.ip), d.id))

    def device(self, device_id: str) -> Device:
        found = self.devices([device_id])
        if not found:
            raise StorageError("This device is no longer in the inventory.")
        return found[0]

    def find(self, text: str) -> Device:
        """One device from an identifier, an address, a MAC or a name. Ambiguity is an error."""
        text = text.strip()
        queries: list[tuple[str, str]] = [("SELECT id FROM devices WHERE id = ?", text)]
        try:
            queries.append(("SELECT DISTINCT device_id FROM addresses WHERE current = 1 AND ip = ?",
                            str(ip_address(text))))
        except ValueError:
            if mac := parse_mac(text):
                queries.append(("SELECT DISTINCT device_id FROM addresses WHERE mac = ?", mac))
            else:
                queries += [
                    ("SELECT DISTINCT device_id FROM manual WHERE attribute = 'alias' AND value = ? "
                     "COLLATE NOCASE", text),
                    ("SELECT DISTINCT device_id FROM attributes WHERE attribute = 'hostname' AND value = ? "
                     "COLLATE NOCASE", text)]
                if len(text) >= 6 and all(c in "0123456789abcdef-" for c in text.lower()):
                    queries.append(("SELECT id FROM devices WHERE substr(id, 1, length(?1)) = ?1", text.lower()))
        for sql, value in queries:
            ids = [r[0] for r in self.db.rows(sql, (value,))]
            if len(ids) == 1:
                return self.device(ids[0])
            if ids:
                raise StorageError("{text} matches {ids} devices. Use the identifier: {detail}.",
                                   text=text, ids=len(ids), detail=', '.join(i[:8] for i in ids[:5]))
        raise StorageError("No device matches {text}.", text=text)

    def count(self) -> dict[str, int]:
        return {r[0]: r[1] for r in self.db.rows("SELECT presence, count(*) FROM devices GROUP BY presence")}

    # Decisions of the operator

    def _known(self, device_id: str) -> None:
        if self.db.row("SELECT 1 FROM devices WHERE id = ?", (device_id,)) is None:
            raise StorageError("This device is no longer in the inventory.")

    def set_manual(self, device_id: str, attribute: str, value: str | None) -> None:
        """Set or clear one manual value. An empty value returns to the automatic result."""
        if attribute not in MANUAL_FIELDS:
            raise StorageError("{attribute} cannot be set by hand.", attribute=attribute)
        text = clean_block(value, 20_000) if attribute == "notes" else clean(value, 200)
        if attribute == "type" and text and text not in {t.value for t in DeviceType}:
            raise StorageError("{text} is not a known device type.", text=text)
        if attribute == "criticality" and text and text not in CRITICALITIES:
            raise StorageError("Criticality is one of {options}.", options=", ".join(CRITICALITIES))
        if attribute == "vlan" and text and not (text.isdigit() and 1 <= int(text) <= 4094):
            raise StorageError("A VLAN identifier is between 1 and 4094.")
        with self.db.transaction() as db:
            self._known(device_id)
            before = db.execute("SELECT value FROM manual WHERE device_id = ? AND attribute = ?",
                                (device_id, attribute)).fetchone()
            if (before[0] if before else "") == text:
                return
            if text:
                db.execute("INSERT INTO manual VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                           "value = excluded.value, at = excluded.at", (device_id, attribute, text, utc_now()))
            else:
                db.execute("DELETE FROM manual WHERE device_id = ? AND attribute = ?", (device_id, attribute))
            if attribute != "notes":
                self.record(None, device_id, "manual", attribute, before[0] if before else "", text)

    def set_tags(self, device_id: str, tags: Iterable[str]) -> None:
        names = sorted({clean(t, 40).lower() for t in tags} - {""})
        with self.db.transaction() as db:
            self._known(device_id)
            db.execute("DELETE FROM tags WHERE device_id = ?", (device_id,))
            db.executemany("INSERT INTO tags VALUES (?, ?)", [(device_id, t) for t in names])

    def set_presence(self, device_id: str, presence: Presence, note: str = "") -> None:
        """Only the operator removes a device or declares it decommissioned."""
        with self.db.transaction() as db:
            row = db.execute("SELECT presence FROM devices WHERE id = ?", (device_id,)).fetchone()
            if row is None:
                raise StorageError("This device is no longer in the inventory.")
            if row[0] == presence:
                return
            db.execute("UPDATE devices SET presence = ?, presence_since = ?, presence_note = ? WHERE id = ?",
                       (presence, utc_now(), clean(note, 500), device_id))
            self.record(None, device_id, "presence", "", row[0], presence)

    def forget(self, device_id: str) -> None:
        """Erase a device and what was derived from it. Its original observations stay in the runs."""
        with self.db.transaction() as db:
            db.execute("DELETE FROM devices WHERE id = ?", (device_id,))

    # History

    def record(self, run_id: int | None, device_id: str | None, kind: str, subject: str = "",
               before: Any = "", after: Any = "", at: str | None = None) -> None:
        self.db.execute("INSERT INTO changes (run_id, device_id, at, kind, subject, before, after) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        (run_id, device_id, at or utc_now(), kind, subject, clean(before, 500), clean(after, 500)))

    def changes(self, *, device_id: str | None = None, run_id: int | None = None, since: str | None = None,
                kinds: Iterable[str] | None = None, limit: int = 500) -> list[Change]:
        clauses, args = ["1"], []
        for column, value in (("device_id = ?", device_id), ("run_id = ?", run_id), ("at >= ?", since)):
            if value is not None:
                clauses.append(column)
                args.append(value)
        if kinds is not None:
            chosen = list(kinds)
            clauses.append(f"kind IN ({','.join('?' * len(chosen))})")
            args += chosen
        return [Change(*r) for r in self.db.rows(
            "SELECT id, run_id, device_id, at, kind, subject, before, after FROM changes "  # noqa: S608
            f"WHERE {' AND '.join(clauses)} ORDER BY at DESC, id DESC LIMIT ?", [*args, limit])]

    def suggestions(self) -> list[tuple[str, str, str, str]]:
        """Possible duplicates still waiting for a decision: both devices, reason and date."""
        return [tuple(r) for r in self.db.rows(
            "SELECT a, b, reason, at FROM suggestions WHERE dismissed = 0 ORDER BY at DESC")]

    def dismiss_suggestion(self, a: str, b: str) -> None:
        self.db.execute("UPDATE suggestions SET dismissed = 1 WHERE a = ? AND b = ?", tuple(sorted((a, b))))

    # Map

    def positions(self, view: str) -> dict[str, tuple[float, float]]:
        return {r["node"]: (r["x"], r["y"]) for r in
                self.db.rows("SELECT node, x, y FROM node_positions WHERE view = ?", (view,))}

    def save_positions(self, view: str, positions: Mapping[str, tuple[float, float]]) -> None:
        with self.db.transaction():
            self.db.many("INSERT INTO node_positions VALUES (?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                         "x = excluded.x, y = excluded.y",
                         [(view, node, float(x), float(y)) for node, (x, y) in positions.items()])

    def clear_positions(self, view: str) -> None:
        self.db.execute("DELETE FROM node_positions WHERE view = ?", (view,))

    def manual_links(self) -> list[ManualLink]:
        return [ManualLink(*r) for r in self.db.rows("SELECT * FROM manual_links ORDER BY id")]

    def add_link(self, a: str, b: str, *, a_port: str = "", b_port: str = "", kind: str = "physical",
                 note: str = "") -> int:
        if a == b:
            raise StorageError("A link needs two different endpoints.")
        if kind not in ("physical", "logical"):
            raise StorageError("A manual link is physical or logical.")
        cursor = self.db.execute("INSERT INTO manual_links (a, b, a_port, b_port, kind, note, at) "
                                 "VALUES (?, ?, ?, ?, ?, ?, ?)",
                                 (a, b, clean(a_port, 60), clean(b_port, 60), kind, clean(note, 300), utc_now()))
        assert cursor.lastrowid is not None
        return cursor.lastrowid

    def delete_link(self, link_id: int) -> None:
        self.db.execute("DELETE FROM manual_links WHERE id = ?", (link_id,))


def _service(r) -> Service:
    return Service(r["proto"], r["port"], PortState(r["state"]), r["name"], r["product"], r["version"],
                   r["extra"], r["tunnel"], tuple(unpack(r["cpe"])), unpack(r["tls"]), unpack(r["details"]),
                   tuple(unpack(r["addresses"])), r["source"], r["method"], r["score"], r["first_seen"],
                   r["last_seen"], r["changed_at"], r["last_run"])
