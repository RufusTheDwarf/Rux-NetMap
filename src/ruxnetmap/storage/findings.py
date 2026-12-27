"""Findings with their treatment state, and the policies that produce some of them."""
from __future__ import annotations

import uuid
from collections.abc import Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.model import Level, Severity, level_for
from ruxnetmap.core.text import clean, utc_now
from ruxnetmap.storage.database import Database, pack, unpack

_NAMESPACE = uuid.UUID("5a0f3f0e-7d5e-4b1d-9d2f-52555820f1d5")


class Status(StrEnum):
    NEW = "new"
    REVIEW = "review"
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false-positive"
    ACCEPTED = "accepted"
    PLANNED = "planned"
    RESOLVED = "resolved"

    @property
    def label(self) -> str:
        return {"new": "New", "review": "Under review", "confirmed": "Confirmed",
                "false-positive": "False positive", "accepted": "Accepted risk",
                "planned": "Remediation planned", "resolved": "Resolved"}[self.value]

    @property
    def open(self) -> bool:
        return self in (Status.NEW, Status.REVIEW, Status.CONFIRMED, Status.PLANNED)


@dataclass(slots=True)
class Finding:
    """One verifiable statement. Severity says how bad it would be, score how sure we are."""
    rule: str
    kind: str                 # configuration, exposure, change, vulnerability, inventory
    severity: Severity
    score: int
    device_id: str | None = None
    service: str = ""
    subject: str = ""         # what distinguishes two findings of one rule on one device
    params: dict[str, Any] = field(default_factory=dict)
    evidence: list[Any] = field(default_factory=list)      # messages in their stored form
    source: str = ""
    status: Status = Status.NEW
    note: str = ""
    first_seen: str = ""
    last_seen: str = ""
    resolved_at: str | None = None
    last_run: int | None = None

    @property
    def id(self) -> str:
        return uuid.uuid5(_NAMESPACE, "\n".join((self.rule, self.device_id or "", self.service,
                                                 self.subject))).hex

    @property
    def level(self) -> Level:
        return level_for(self.score)


@dataclass(slots=True)
class FindingEvent:
    at: str
    before: str
    after: str
    actor: str
    note: str


class FindingStore:
    def __init__(self, db: Database):
        self.db = db

    def select(self, *, device_id: str | None = None, open_only: bool = False,
               kinds: Iterable[str] | None = None) -> list[Finding]:
        clauses, args = ["1"], []
        if device_id is not None:
            clauses.append("device_id = ?")
            args.append(device_id)
        if open_only:
            clauses.append("status IN ('new', 'review', 'confirmed', 'planned')")
        if kinds is not None:
            chosen = list(kinds)
            clauses.append(f"kind IN ({','.join('?' * len(chosen))})")
            args += chosen
        found = [_finding(r) for r in self.db.rows(
            f"SELECT * FROM findings WHERE {' AND '.join(clauses)}", args)]  # noqa: S608
        return sorted(found, key=lambda f: (-f.severity.rank, -f.score, f.rule, f.device_id or "", f.subject))

    def get(self, finding_id: str) -> Finding:
        rows = self.db.rows("SELECT * FROM findings WHERE id = ? OR (length(?) >= 6 AND "
                            "substr(id, 1, length(?)) = ?)", (finding_id,) * 4)
        if len(rows) != 1:
            raise StorageError("No finding matches this identifier." if not rows else
                               "This identifier matches several findings. Use more characters.")
        return _finding(rows[0])

    def sync(self, produced: Iterable[Finding], *, run_id: int | None, covers, at: str | None = None) -> dict:
        """Store the result of an evaluation.

        `covers(finding)` says whether the evaluation was able to observe the subject again.
        Only then can a finding that is no longer produced be considered resolved.
        """
        now = at or utc_now()
        counts = {"new": 0, "reopened": 0, "resolved": 0, "open": 0}
        with self.db.transaction() as db:
            stored = {r["id"]: _finding(r) for r in db.execute("SELECT * FROM findings")}
            current: dict[str, Finding] = {}
            for finding in produced:
                current.setdefault(finding.id, finding)
            for key, finding in current.items():
                known = stored.get(key)
                seen = finding.last_seen or now       # when the network showed it, not when it was evaluated
                values = (finding.severity, finding.score, pack(finding.params), pack(finding.evidence),
                          finding.source, seen, run_id)
                if known is None:
                    db.execute(
                        "INSERT INTO findings (id, rule, kind, device_id, service, subject, severity, score, "
                        "params, evidence, source, last_seen, last_run, first_seen) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        (key, finding.rule, finding.kind, finding.device_id, finding.service, finding.subject,
                         *values, seen))
                    counts["new"] += 1
                else:
                    db.execute("UPDATE findings SET severity = ?, score = ?, params = ?, evidence = ?, "
                               "source = ?, last_seen = ?, last_run = ? WHERE id = ?", (*values, key))
                    if known.status is Status.RESOLVED:
                        self._move(key, known.status, Status.NEW, "audit", "Observed again.", now)
                        counts["reopened"] += 1
                counts["open"] += known is None or known.status.open or known.status is Status.RESOLVED
            for key, known in stored.items():
                if key not in current and known.status is not Status.RESOLVED and covers(known):
                    self._move(key, known.status, Status.RESOLVED, "audit", "No longer observed.", now)
                    counts["resolved"] += 1
        return counts

    def set_status(self, finding_id: str, status: Status, note: str = "") -> None:
        with self.db.transaction():
            known = self.get(finding_id)
            if known.status is status and not note:
                return
            self._move(known.id, known.status, status, "operator", clean(note, 1000), utc_now())

    def _move(self, key: str, before: Status, after: Status, actor: str, note: str, at: str) -> None:
        self.db.execute("UPDATE findings SET status = ?, resolved_at = ?, note = CASE WHEN ? = 'operator' "
                        "THEN ? ELSE note END WHERE id = ?",
                        (after, at if after is Status.RESOLVED else None, actor, note, key))
        self.db.execute("INSERT INTO finding_events (finding_id, at, before, after, actor, note) "
                        "VALUES (?, ?, ?, ?, ?, ?)", (key, at, before, after, actor, note))

    def events(self, finding_id: str) -> list[FindingEvent]:
        return [FindingEvent(*r) for r in self.db.rows(
            "SELECT at, before, after, actor, note FROM finding_events WHERE finding_id = ? ORDER BY id",
            (finding_id,))]


def _finding(r) -> Finding:
    return Finding(r["rule"], r["kind"], Severity(r["severity"]), r["score"], r["device_id"], r["service"],
                   r["subject"], unpack(r["params"]), unpack(r["evidence"]), r["source"], Status(r["status"]),
                   r["note"], r["first_seen"], r["last_seen"], r["resolved_at"], r["last_run"])
