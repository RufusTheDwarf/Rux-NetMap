"""What every import has in common: dates, scores, perimeter, storage and inventory.

An import is a run of kind "import". Its records are observations like the others, so the inventory keeps
what a file says next to what a scan sees, and shows where they disagree. A file that describes a scan
gives records in the state "up". A file that describes an inventory gives records in the state "unknown":
the devices it adds stay unverified until something answers.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.evidence import DECLARED, IMPORTED
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import MANUAL_FIELDS
from ruxnetmap.core.model import IP, Fact, HostRecord, LinkFact
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean, clean_block, iso, utc_now
from ruxnetmap.engine.digest import Digest, digest
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.interop import Imported, Progress
from ruxnetmap.interop.source import OLDEST, Source
from ruxnetmap.scope.plan import Scope

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

MARK = ", imported"        # added to the method of a claim that another program observed
MAX_ADDRESSES = 500        # for one device
MAX_TAGS = 40
LONG, SHORT = 20_000, 200  # characters of the notes and of the other texts, as for a value entered by hand
BATCH = 500
DETAILED = 20              # problems described one by one, the others are counted


@dataclass(slots=True)
class Entry:
    """One device as a file describes it, with a record for each address. The first record holds the claims."""
    records: list[HostRecord]
    id: str = ""                                               # its identifier in the file
    tags: list[str] = field(default_factory=list)
    manual: dict[str, str] = field(default_factory=dict)       # entered by hand in another workspace
    first: dict[str, str] = field(default_factory=dict)        # first dates of "", an address, or tcp/443


@dataclass(slots=True)
class Link:
    """A link drawn by an operator between two devices of the file."""
    a: str
    b: str
    a_port: str = ""
    b_port: str = ""
    kind: str = "physical"
    note: str = ""


def counted(count: int, one: str, many: str) -> Message:
    return Message.of(one if count == 1 else many, count=count)


def moment(value: Any) -> str:
    """A date in our notation, or an empty text. A time without zone is the one of the clock of its author."""
    text = str(value).strip()
    try:
        found = datetime.fromisoformat(text)
        if found.tzinfo is None:
            # A day alone stays the same day, wherever it is read.
            found = found.astimezone() if len(text) > 10 else found.replace(tzinfo=UTC)
        return iso(found)
    except (ValueError, OverflowError, OSError):      # Windows refuses the local times before 1970.
        return ""


def marked(method: str) -> str:
    return method if method.endswith(MARK) else f"{method}{MARK}"


@dataclass(slots=True)
class Intake:
    ws: Workspace
    source: Source
    kind: str
    outside: bool = False
    cancel: Cancel = field(default_factory=Cancel)
    progress: Progress = lambda text, part: None
    notices: list[Message] = field(default_factory=list)       # about the whole file
    details: list[Message] = field(default_factory=list)       # about one line or one device
    skipped: int = 0
    problems: int = 0
    cut: int = 0
    scope: Scope = field(init=False)

    def __post_init__(self) -> None:
        self.scope = self.ws.scope()

    # For the readers

    def permits(self, ip: IP) -> bool:
        return self.outside or self.scope.permits(ip)

    def step(self, part: float) -> None:
        """Called regularly while the file is read, with the part already read."""
        self.cancel.check()
        self.progress(Message.of("Reading {name}", name=self.source.name), 0.3 * min(part, 1.0))

    def problem(self, where: Message, what: Message, *, lost: bool = True) -> None:
        """Something wrong in one line or one device. `lost` when it is left out entirely."""
        self.skipped += lost
        self.problems += 1
        if self.problems <= DETAILED:
            text = N_("{where} was left out: {problem}") if lost else N_("{where}: {problem}")
            self.details.append(Message.of(text, where=where, problem=what))

    def said(self, others: Iterable[Message] = ()) -> list[Message]:
        """Everything the operator must know. What concerns the whole file is read first."""
        found = [*self.notices, *others, *self.details]
        if (more := self.problems - DETAILED) > 0:
            found.append(counted(more, N_("One other problem is not listed."),
                                 N_("{count} other problems are not listed.")))
        return found

    def date(self, value: Any, otherwise: str | None = None) -> str:
        """A date of the file. One in the future would make every later scan look old, so it is not kept."""
        if OLDEST <= (found := moment(value)) <= utc_now():
            return found
        return self.source.date if otherwise is None else otherwise

    def declare(self, record: HostRecord, attribute: str, value: Any, *, score: int = DECLARED) -> None:
        """A claim that only this file supports. The evidence names the file."""
        text = clean_block(value, LONG) if attribute == "notes" else clean(value, SHORT)
        self.cut += text.endswith("…") and not str(value).rstrip().endswith("…")
        if text:
            record.facts.append(Fact(attribute, text, "import", self.source.name, score, record.seen_at))

    def observed(self, record: HostRecord) -> HostRecord:
        """Claims observed by another program at one moment. Their source stays, their score is limited."""
        record.seen_at = self.date(record.seen_at)
        record.facts = [replace(f, method=marked(f.method), score=min(f.score, IMPORTED), seen_at=record.seen_at)
                        for f in record.facts]
        for service in record.services:
            service.method, service.score = marked(service.method), min(service.score, IMPORTED)
            service.seen_at = record.seen_at
        return record

    # Storage

    def store(self, entries: Iterable[Entry], *, started: str = "", finished: str = "", status: str = "completed",
              tools: dict[str, str] | None = None, coverage: dict[str, Any] | None = None, interface: str = "",
              vantage: str = "", links: Iterable[LinkFact] = (), drawn: Iterable[Link] = ()) -> Imported:
        """Keep the entries as one run, then bring the inventory up to date.

        `links` are relations that a device announced, `drawn` the ones that an operator drew by hand.
        """
        kept = self._permitted(entries)
        if self.cut:
            self.notices.append(counted(
                self.cut, N_("One text is longer than the accepted limit. Its end was left out."),
                N_("{count} texts are longer than the accepted limit. Their end was left out.")))
        if not kept:
            return Imported(self.kind, None, 0, self.skipped, self.said())
        runs = self.ws.runs
        findings = {r[0] for r in self.ws.db.rows("SELECT id FROM findings")}
        run_id = runs.start(
            "import", started_at=started or utc_now(), label=self.source.name, interface=interface, vantage=vantage,
            tools=tools, options={"format": self.kind, "file": self.source.name, "sha256": self.source.sha256,
                                  "imported_at": utc_now()})

        def finish() -> None:
            runs.finish(run_id, status, coverage=coverage, notices=self.said(), finished_at=finished or None)

        try:
            records = [record for entry in kept for record in entry.records]
            for start in range(0, len(records), BATCH):
                self.cancel.check()
                self.progress(Message(N_("Saving the records")), 0.3 + 0.2 * start / len(records))
                runs.save(run_id, records[start:start + BATCH])
                runs.heartbeat(run_id)
            # A relation is left out with the device that announced it.
            ends = {end for r in records for end in (f"ip:{r.ip}", f"mac:{r.mac}")}
            runs.save_links(run_id, [replace(x, method=marked(x.method), score=min(x.score, IMPORTED),
                                             seen_at=self.date(x.seen_at)) for x in links if x.local in ends])
            finish()
            self.cancel.check()        # The last moment: the inventory is updated at once, or not at all.
            self.progress(Message(N_("Updating the inventory")), 0.5)
            result = digest(self.ws, run_id)
        except BaseException:
            # An import that did not reach the inventory leaves nothing behind.
            if not self.ws.db.value("SELECT count(device_id) FROM observations WHERE run_id = ?", (run_id,)):
                runs.delete(run_id)
            raise
        before = len(self.notices)
        devices = _Settling(self, run_id, result, findings).apply(kept, drawn)
        if len(self.notices) > before:
            finish()
        self.progress(Message(N_("Updating the inventory")), 1.0)
        return Imported(self.kind, run_id, devices, self.skipped, self.said(result.notices), result)

    def _permitted(self, entries: Iterable[Entry]) -> list[Entry]:
        """Leave out the addresses outside the perimeter, and those the file already described."""
        kept: list[Entry] = []
        taken: dict[str, str | None] = {}        # what was described, with its card
        outside = twice = crowded = 0
        for entry in entries:
            records: list[HostRecord] = []
            crowded += max(0, len(entry.records) - MAX_ADDRESSES)
            before = outside
            for record in entry.records[:MAX_ADDRESSES]:
                if record.ip is not None and not self.permits(record.ip):
                    outside += 1
                    continue
                if record.key in taken:
                    twice += 1
                    if record.mac in (None, taken[record.key]) or f"mac:{record.mac}" in taken:
                        continue
                    # Two cards for one address: the second one is kept, with the address as a simple claim.
                    self.declare(record, "interface.address", record.ip)
                    record.ip = None
                taken[record.key] = record.mac
                records.append(record)
            if not records or (outside > before and not any(r.ip for r in records)):
                continue       # The cards of a device are where its addresses are.
            if (main := entry.records[0]) is not records[0]:
                records[0].facts += main.facts
                records[0].services += main.services
            entry.records = records
            kept.append(entry)
        # When every address of a file is elsewhere, nothing places its other devices on this network.
        lost = len(kept) if outside and not any(r.ip for entry in kept for r in entry.records) else 0
        self.skipped += outside + twice + crowded + lost
        if outside:
            self.notices.append(counted(
                outside, N_("One address is outside the perimeter of this workspace and was not imported."),
                N_("{count} addresses are outside the perimeter of this workspace and were not imported.")))
        if lost:
            self.notices.append(counted(
                lost, N_("One device without IP address was left out with them: nothing shows that it is on this "
                         "network."),
                N_("{count} devices without IP address were left out with them: nothing shows that they are on "
                   "this network.")))
        if outside and not self.scope.allowed:
            self.notices.append(Message(N_("This workspace has no perimeter yet. Declare its networks, or import "
                                           "the file without this check.")))
        if twice:
            self.notices.append(counted(
                twice, N_("One address is described twice in the file. The first description was kept."),
                N_("{count} addresses are described twice in the file. The first description was kept.")))
        if crowded:
            self.notices.append(Message.of("A device has more than {limit} addresses in the file. Addresses left "
                                           "out: {count}.", limit=MAX_ADDRESSES, count=crowded))
        return [] if lost else kept


class _Settling:
    """What observations cannot carry: several addresses for one device, first dates, tags, manual values, links."""

    def __init__(self, intake: Intake, run_id: int, result: Digest, findings: set[str]):
        self.run_id, self.result, self.notices = run_id, result, intake.notices
        self.findings = findings                # the ones that existed before this import
        self.ws, self.db = intake.ws, intake.ws.db
        self.fresh = set(result.summary.new)
        self.moved: dict[str, str] = {}         # joined device to the one that remains
        self.homes: dict[int, str] = {}         # entry to its device

    def apply(self, entries: list[Entry], drawn: Iterable[Link]) -> int:
        """Returns the number of devices the file describes."""
        owners: dict[str, str] = {r[0]: r[1] for r in self.db.rows(
            "SELECT key, device_id FROM observations WHERE run_id = ? AND device_id IS NOT NULL", (self.run_id,))}
        before = self.db.connection().total_changes
        with self.db.transaction():
            for number, entry in enumerate(entries):
                found = [owners[r.key] for r in entry.records if r.key in owners]
                ids = list(dict.fromkeys(self.moved.get(i, i) for i in found))
                if ids:
                    self.homes[number] = self._join(ids) if len(ids) > 1 else ids[0]
                    self._dates(self.homes[number], entry.first)
            self._tags(entries)
            self._manual(entries)
            self._draw({entry.id: self.homes[n] for n, entry in enumerate(entries) if n in self.homes}, drawn)
        if self.db.connection().total_changes > before:
            self._again()
        described = {self.moved.get(i, i) for i in owners.values()}
        if gone := len(described & {r[0] for r in self.db.rows(
                "SELECT id FROM devices WHERE presence IN ('removed', 'decommissioned')")}):
            self.notices.append(counted(
                gone, N_("One device of the file was removed or decommissioned here. It was not brought back."),
                N_("{count} devices of the file were removed or decommissioned here. They were not brought back.")))
        return len(described)

    def _again(self) -> None:
        """The findings and the snapshot describe the inventory as it is now."""
        from ruxnetmap.audit.engine import evaluate
        from ruxnetmap.history.document import build
        summary, store = self.result.summary, self.ws.snapshots
        summary.changes = self.db.value("SELECT count(*) FROM changes WHERE run_id = ?", (self.run_id,))
        summary.new = [i for i in summary.new if i not in self.moved]
        summary.seen = [i for i in summary.seen if i not in self.moved]
        first, counts = self.result.findings, evaluate(self.ws, self.run_id)
        fresh = {r[0] for r in self.db.rows("SELECT id FROM findings WHERE status = 'new'")} - self.findings
        self.result.findings = counts | {"new": len(fresh)} | {
            name: counts[name] + first[name] for name in ("reopened", "resolved")}
        if self.result.snapshot is not None:
            store.delete(self.result.snapshot)
        self.result.snapshot = store.save(build(self.ws, self.run_id), run_id=self.run_id)

    def _join(self, ids: list[str]) -> str:
        """The file gives these addresses to one device. Only the operator joins two devices already known."""
        known = [i for i in ids if i not in self.fresh]
        target = (known or ids)[0]
        parts = [target, *(i for i in ids if i in self.fresh and i != target)]
        self.moved |= dict.fromkeys(parts[1:], target)
        while len(parts) > 1:        # Two by two: each merge reads all the observations of its device again.
            for one, other in zip(parts[::2], parts[1::2]):
                Correlator(self.ws).merge(one, other)
            parts = parts[::2]
        for other in known[1:]:
            self.db.execute("INSERT INTO suggestions VALUES (?, ?, ?, ?, 0) ON CONFLICT DO NOTHING", (
                *sorted((target, other)), N_("An imported file describes them as one device."), utc_now()))
        # Its history has one beginning and no merge: the file already described a single device.
        events = [r[0] for r in self.db.rows("SELECT id FROM changes WHERE run_id = ? AND device_id = ? "
                                             "AND kind = 'device.new' ORDER BY id", (self.run_id, target))]
        self.db.many("DELETE FROM changes WHERE id = ?", [(i,) for i in events[0 if known else 1:]])
        if events and not known:
            self.db.execute("DELETE FROM changes WHERE device_id = ? AND kind = 'device.merged' AND id > ?",
                            (target, events[0]))
        return target

    def _dates(self, device: str, first: dict[str, str]) -> None:
        """The history of a device starts with its oldest known date, not with the import."""
        for key, date in first.items():
            proto, service, port = key.partition("/")
            if not key:
                self.db.execute("UPDATE devices SET first_seen = ? WHERE id = ? AND first_seen > ?",
                                (date, device, date))
            elif service:
                self.db.execute("UPDATE services SET first_seen = ? WHERE device_id = ? AND proto = ? AND port = ? "
                                "AND first_seen > ?", (date, device, proto, int(port), date))
            else:
                self.db.execute("UPDATE addresses SET first_seen = ? WHERE device_id = ? AND ip = ? "
                                "AND first_seen > ?", (date, device, key, date))

    def _tags(self, entries: list[Entry]) -> None:
        """Tags are added to the ones of the device, never removed."""
        mine: dict[str, set[str]] = {}
        for r in self.db.rows("SELECT device_id, tag FROM tags"):
            mine.setdefault(r[0], set()).add(r[1])
        left = 0
        for number, device in self.homes.items():
            wanted = sorted({clean(t, 40).lower() for t in entries[number].tags} - {""})
            left += max(0, len(wanted) - MAX_TAGS)
            if new := set(wanted[:MAX_TAGS]) - mine.get(device, set()):
                mine[device] = mine.get(device, set()) | new
                self.ws.inventory.set_tags(device, mine[device])
        if left:
            self.notices.append(Message.of("A device has more than {limit} tags in the file. Tags left out: "
                                           "{count}.", limit=MAX_TAGS, count=left))

    def _manual(self, entries: list[Entry]) -> None:
        """Values entered by hand in the other workspace are added. The ones entered here always win."""
        mine = {(r[0], r[1]): r[2] for r in self.db.rows("SELECT device_id, attribute, value FROM manual")}
        added = kept = 0
        for number, device in self.homes.items():
            entry = entries[number]
            for attribute, value in entry.manual.items():
                if (device, attribute) not in mine:
                    self.ws.inventory.set_manual(device, attribute, value)
                    mine[device, attribute] = value
                    added += 1
            claims = {f.attribute.removeprefix("imported."): f.value for f in entry.records[0].facts
                      if f.source == "import"} | entry.manual
            kept += sum(name in MANUAL_FIELDS and mine.get((device, name), value) != value
                        for name, value in claims.items())
        if added:
            self.notices.append(counted(
                added, N_("One value entered by hand in the other workspace was added."),
                N_("{count} values entered by hand in the other workspace were added.")))
        if kept:
            self.notices.append(counted(
                kept, N_("One value entered by hand here differs from the file. It was kept."),
                N_("{count} values entered by hand here differ from the file. They were kept.")))

    def _draw(self, homes: dict[str, str], links: Iterable[Link]) -> None:
        inventory = self.ws.inventory
        known = {(frozenset({(x.a, x.a_port), (x.b, x.b_port)}), x.kind) for x in inventory.manual_links()}
        for link in links:
            a, b = homes.get(link.a), homes.get(link.b)
            if a is None or b is None or a == b:
                continue
            key = (frozenset({(a, link.a_port), (b, link.b_port)}), link.kind)
            if key not in known:
                known.add(key)
                inventory.add_link(a, b, a_port=link.a_port, b_port=link.b_port, kind=link.kind, note=link.note)
