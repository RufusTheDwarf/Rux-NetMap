"""Local copy of public vulnerability data, shared by every workspace."""
from __future__ import annotations

import json
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path

from ruxnetmap import config
from ruxnetmap.core.model import Severity
from ruxnetmap.core.text import parse_iso
from ruxnetmap.storage.database import Database

FILE = "vulnerabilities.sqlite3"
STALE_DAYS = 14


@dataclass(frozen=True, slots=True)
class Feed:
    name: str
    kind: str
    published: str
    imported: str
    source: str
    records: int


@dataclass(slots=True)
class Affected:
    """One statement of the public data: this product, in these versions."""
    cve: str
    origin: str
    condition: str
    versions: list[list[str]]


@dataclass(slots=True)
class PackageNotice:
    cve: str
    introduced: str
    fixed: str
    urgency: str


@dataclass(slots=True)
class Cve:
    id: str
    published: str
    modified: str
    state: str
    summary: str
    score: float | None
    cvss: str
    vector: str
    references: list[tuple[str, str]] = field(default_factory=list)
    epss: float | None = None
    percentile: float | None = None
    kev: dict[str, str] | None = None

    @property
    def severity(self) -> Severity:
        return severity_of(self.score, self.cvss)

    @property
    def url(self) -> str:
        return f"https://nvd.nist.gov/vuln/detail/{self.id}"


def severity_of(score: float | None, cvss: str = "") -> Severity:
    if not score:
        return Severity.INFO
    if score >= 9 and not cvss.startswith("2"):
        return Severity.CRITICAL
    return Severity.HIGH if score >= 7 else Severity.MEDIUM if score >= 4 else Severity.LOW


class VulnDB:
    def __init__(self, path: Path | None = None):
        self.path = path or config.data_dir() / FILE
        self.db = Database(self.path, "ruxnetmap.vuln")

    @classmethod
    def existing(cls, path: Path | None = None) -> VulnDB | None:
        """The local copy when there is one. Reading an inventory never creates it."""
        wanted = path or config.data_dir() / FILE
        return cls(wanted) if wanted.is_file() else None

    def close(self) -> None:
        self.db.close()

    # Freshness

    def feeds(self) -> list[Feed]:
        return [Feed(*r) for r in self.db.rows(
            "SELECT name, kind, published, imported, source, records FROM feeds ORDER BY kind, name")]

    @property
    def date(self) -> str:
        """Most recent publication among the vulnerability feeds, empty when none was imported."""
        return self.db.value("SELECT max(published) FROM feeds WHERE kind = 'nvd'") or ""

    def age_days(self, now: datetime | None = None) -> int | None:
        return ((now or datetime.now(UTC)) - parse_iso(self.date)).days if self.date else None

    def ecosystem_date(self, ecosystem: str) -> str:
        name = ecosystem.partition(":")[0].lower()
        return self.db.value("SELECT published FROM feeds WHERE name = ?", (name,)) or ""

    # Reading

    def affected(self, names: Iterable[tuple[str, str, str]]) -> Iterator[Affected]:
        for part, vendor, product in names:
            for r in self.db.rows("SELECT a.cve_id, a.origin, a.condition, a.versions FROM products p "
                                  "JOIN affected a ON a.product_id = p.id "
                                  "WHERE p.part = ? AND p.vendor = ? AND p.product = ?", (part, vendor, product)):
                yield Affected(r[0], r[1], r[2], json.loads(r[3]))

    def package(self, ecosystem: str, names: Iterable[str]) -> list[PackageNotice]:
        found: list[PackageNotice] = []
        for name in names:
            found += [PackageNotice(*r) for r in self.db.rows(
                "SELECT cve_id, introduced, fixed, urgency FROM packages WHERE ecosystem = ? AND package = ?",
                (ecosystem, name))]
        return found

    def cves(self, ids: Iterable[str]) -> dict[str, Cve]:
        wanted = list(dict.fromkeys(ids))
        found: dict[str, Cve] = {}
        for start in range(0, len(wanted), 500):
            chunk = wanted[start:start + 500]
            marks = ",".join("?" * len(chunk))
            for r in self.db.rows(
                    "SELECT c.*, e.score AS epss, e.percentile, k.name AS kev_name, k.added, k.due, k.action, "  # noqa: S608
                    "k.ransomware FROM cves c LEFT JOIN epss e ON e.cve_id = c.id "
                    f"LEFT JOIN kev k ON k.cve_id = c.id WHERE c.id IN ({marks})", chunk):
                kev = {"name": r["kev_name"], "added": r["added"], "due": r["due"], "action": r["action"],
                       "ransomware": "yes" if r["ransomware"] else ""} if r["added"] else None
                found[r["id"]] = Cve(r["id"], r["published"], r["modified"], r["state"], r["summary"], r["score"],
                                     r["cvss"], r["vector"], [(u, t) for u, t in json.loads(r["refs"])],
                                     r["epss"], r["percentile"], kev)
        return found

    def cve(self, cve_id: str) -> Cve | None:
        return self.cves([cve_id.strip().upper()]).get(cve_id.strip().upper())

    def products(self, text: str, limit: int = 50) -> list[tuple[str, str, str]]:
        """Names of the public catalogue that contain a word, to associate a product by hand."""
        word = text.strip().lower().replace(" ", "_")
        return [tuple(r) for r in self.db.rows(
            "SELECT part, vendor, product FROM products WHERE instr(product, ?) OR instr(vendor, ?) "
            "ORDER BY length(product), vendor LIMIT ?", (word, word, limit))]
