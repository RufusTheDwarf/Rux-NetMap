"""Turn the observations of a run into an inventory, and remember what changed.

Observations are read, never modified. The inventory can be derived again from them.
"""
from __future__ import annotations

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.errors import StorageError
from ruxnetmap.core.evidence import score
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Presence, Service, Value
from ruxnetmap.core.mac import is_local
from ruxnetmap.core.model import Fact, HostRecord, Level, PortState, ServiceFact
from ruxnetmap.core.text import utc_now
from ruxnetmap.intel.classify import classify
from ruxnetmap.intel.identity import Group, Identity, keys_of
from ruxnetmap.intel.oui import maker
from ruxnetmap.intel.resolve import MULTIPLE, TABLES, Claim, merge_claims, resolve
from ruxnetmap.storage.database import pack, unpack
from ruxnetmap.storage.inventory import _service
from ruxnetmap.storage.runs import Run

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

# Attribute changes worth a line in the history. The others stay visible in the evidence.
_TRACKED = {"hostname": "name", "os": "os", "type": "type", "firmware": "firmware", "model": "model",
            "vendor": "vendor"}
_DERIVED = frozenset({"type"})


@dataclass(slots=True)
class Summary:
    run_id: int
    seen: list[str] = field(default_factory=list)
    new: list[str] = field(default_factory=list)
    missing: list[str] = field(default_factory=list)
    changes: int = 0
    notices: list[Message] = field(default_factory=list)


@dataclass(slots=True)
class _State:
    """Working copy of one device during correlation."""
    id: str
    new: bool
    claims: dict[str, list[Claim]] = field(default_factory=dict)
    values: dict[str, Value] = field(default_factory=dict)
    services: dict[tuple[str, int], Service] = field(default_factory=dict)
    addresses: dict[tuple[str, str], list] = field(default_factory=dict)   # first, last, current
    touched: set[str] = field(default_factory=set)
    dirty_services: set[tuple[str, int]] = field(default_factory=set)


def mac_facts(mac: str, seen_at: str) -> list[Fact]:
    """What the address of the network card tells, without confusing the card and the device."""
    found = maker(mac)
    if found is None:
        if is_local(mac):
            return [Fact("nic.role", "local", "ieee", "address type", 100, seen_at)]
        return []
    out = []
    if found.organisation:
        out.append(Fact("nic_vendor", found.organisation, "ieee", "registry",
                        score("nic_vendor", "ieee", "registry"), seen_at))
    if found.role != "unlisted":
        out.append(Fact("nic.role", found.role, "ieee", "address type", 100, seen_at))
    if found.role == "virtual":
        out.append(Fact("nic.platform", found.name, "ieee", "address type", 100, seen_at))
    if found.role == "device" and found.name:
        out.append(Fact("vendor", found.name, "ieee", "device maker",
                        score("vendor", "ieee", "device maker"), seen_at))
    if found.type:
        out.append(Fact("maker.type", f"{found.type}:{found.weight}", "ieee", "device maker", found.weight,
                        seen_at))
    return out


class Correlator:
    def __init__(self, workspace: Workspace):
        self.ws, self.db = workspace, workspace.db

    def apply(self, run_id: int) -> Summary:
        """Fold one finished run into the inventory, in one transaction."""
        run = self.ws.runs.get(run_id)
        summary = Summary(run_id)
        records = [(key, record) for key, record, _ in self.ws.runs.records(run_id)]
        alive = [(key, r) for key, r in records if r.state != "down"]
        down = {str(r.ip): r.reason for _, r in records if r.state == "down" and r.ip is not None}
        with self.db.transaction():
            before = self.db.value("SELECT coalesce(max(id), 0) FROM changes")
            assignment = Identity(self.db, run.uid).assign(alive)
            summary.notices = assignment.notices
            grouped: dict[str, list[Group]] = defaultdict(list)
            for group in assignment.groups:
                grouped[group.device_id].append(group)
            states = self._load(grouped)
            for device_id, groups in grouped.items():
                state = states.get(device_id) or _State(device_id, True)
                members = sorted((m for g in groups for m in g.records), key=lambda m: m[1].seen_at)
                late = not state.new and self._late(run, state, members, summary)
                if not late:
                    self._device(run, state, members, summary)
                self._keys(device_id, groups, members[-1][1].seen_at)
                self.db.many("UPDATE observations SET device_id = ? WHERE id = ?",
                             [(device_id, key) for key, _ in members])
                if late:
                    self._derive([device_id])
                else:
                    self._write(run, state)
            for s in assignment.suggestions:
                a, b = sorted((s.a, s.b))
                self.db.execute("INSERT INTO suggestions VALUES (?, ?, ?, ?, 0) ON CONFLICT DO NOTHING",
                                (a, b, s.reason, run.started_at))
            self._absent(run, set(grouped), down, summary)
            summary.changes = self.db.value("SELECT count(*) FROM changes WHERE id > ?", (before,))
        return summary

    # Loading

    def _load(self, ids: Iterable[str]) -> dict[str, _State]:
        wanted = set(ids)
        where = ""
        args: tuple[str, ...] = ()
        if len(wanted) <= 400:
            where, args = f" IN ({','.join('?' * len(wanted))})", tuple(wanted)

        def rows(table: str, column: str = "device_id") -> list:
            clause = f" WHERE {column}{where}" if where else ""
            return [r for r in self.db.rows(f"SELECT * FROM {table}{clause}", args)  # noqa: S608
                    if r[column] in wanted]

        states = {r["id"]: _State(r["id"], False) for r in rows("devices", "id")}
        for r in rows("attributes"):
            state = states[r["device_id"]]
            state.values[r["attribute"]] = Value(r["value"], Level(r["level"]), r["score"], r["source"],
                                                 r["method"], r["seen_at"], r["evidence"])
            if r["attribute"] not in _DERIVED:
                state.claims[r["attribute"]] = [Claim(**c) for c in unpack(r["evidence"])]
        for r in rows("services"):
            states[r["device_id"]].services[r["proto"], r["port"]] = _service(r)
        for r in rows("addresses"):
            states[r["device_id"]].addresses[r["ip"], r["mac"]] = [r["first_seen"], r["last_seen"],
                                                                   bool(r["current"])]
        return states

    # One device

    def _late(self, run: Run, state: _State, members: list[tuple[int, HostRecord]], summary: Summary) -> bool:
        """An imported file can be older than the last scan. Its place is in the history, not at the end of it."""
        if members[-1][1].seen_at >= self.db.value("SELECT last_seen FROM devices WHERE id = ?", (state.id,)):
            return False
        self.db.execute("UPDATE devices SET first_seen = min(first_seen, ?) WHERE id = ?",
                        (members[0][1].seen_at, state.id))
        if answered := max((r.seen_at for _, r in members if r.state == "up"), default=""):
            # Until now a file described this device, and the date of a file is not an observation.
            self.db.execute("UPDATE devices SET presence = 'observed', presence_since = ?1, last_seen = ?1, "
                            "last_run = ?2 WHERE id = ?3 AND presence = 'unverified'", (answered, run.id, state.id))
        summary.seen.append(state.id)
        return True

    def _device(self, run: Run, state: _State, members: list[tuple[int, HostRecord]], summary: Summary) -> None:
        confirmed = [r for _, r in members if r.state == "up"]
        first = min(r.seen_at for _, r in members)
        last = max(r.seen_at for _, r in members)
        latency = min((r.latency_ms for r in confirmed if r.latency_ms is not None), default=None)
        if state.new:
            presence = Presence.OBSERVED if confirmed else Presence.UNVERIFIED
            self.db.execute("INSERT INTO devices (id, first_seen, last_seen, first_run, last_run, presence, "
                            "presence_since, latency_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                            (state.id, first, last, run.id, run.id, presence, first, latency))
            self.ws.inventory.record(run.id, state.id, "device.new", "", "", members[0][1].key.partition(":")[2],
                                     first)
            summary.new.append(state.id)
        elif confirmed:
            row = self.db.row("SELECT presence, last_seen FROM devices WHERE id = ?", (state.id,))
            assert row is not None
            if row["presence"] != Presence.OBSERVED:
                self.ws.inventory.record(run.id, state.id, "device.returned", "", row["presence"],
                                         Presence.OBSERVED, last)
            self.db.execute(
                "UPDATE devices SET last_seen = max(last_seen, ?), first_seen = min(first_seen, ?), last_run = ?, "
                "latency_ms = coalesce(?, latency_ms), presence_since = CASE WHEN presence = 'observed' "
                "THEN presence_since ELSE ? END, presence = 'observed', presence_note = '' WHERE id = ?",
                (last, first, run.id, latency, last, state.id))
        if confirmed or state.new:
            summary.seen.append(state.id)
        self._addresses(run, state, [r for _, r in members])
        self._facts(state, [r for _, r in members])
        self._services(run, state, [r for _, r in members])
        self._classify(run, state, last)

    def _addresses(self, run: Run, state: _State, records: list[HostRecord]) -> None:
        seen: set[tuple[str, str]] = set()
        for record in records:
            ip, mac = str(record.ip) if record.ip is not None else "", record.mac or ""
            if not ip and any(i and m == mac for i, m in state.addresses):
                continue   # The card is already known with its address.
            if ip and not mac:
                # Without a MAC in this run, keep the pair already known for this address.
                mac = next((m for (i, m), a in state.addresses.items() if i == ip and m and a[2]), "")
            elif ip and (blank := state.addresses.pop((ip, ""), None)):
                self.db.execute("DELETE FROM addresses WHERE device_id = ? AND ip = ? AND mac = ''",
                                (state.id, ip))
                state.addresses.setdefault((ip, mac), blank)
            key = (ip, mac)
            seen.add(key)
            if ip and mac and (bare := state.addresses.pop(("", mac), None)):
                self.db.execute("DELETE FROM addresses WHERE device_id = ? AND ip = '' AND mac = ?",
                                (state.id, mac))
                state.addresses.setdefault(key, bare)
            known = state.addresses.get(key)
            if known is None or not known[2]:
                if not state.new and ip and not any(i == ip and a[2] for (i, _), a in state.addresses.items()):
                    self.ws.inventory.record(run.id, state.id, "address.added", ip, "", ip, record.seen_at)
                state.addresses[key] = [known[0] if known else record.seen_at, record.seen_at, True]
            else:
                known[0] = min(known[0], record.seen_at)
                if run.kind != "import" or record.state == "up":     # Writing about an address is not seeing it.
                    known[1] = max(known[1], record.seen_at)
        ips = {ip for ip, _ in seen if ip}
        probed = run.probed
        for (ip, mac), entry in state.addresses.items():
            if entry[2] and (ip, mac) not in seen and ip:
                replaced = ip in ips
                gone = ips and not replaced and ip_address(ip) in probed
                if replaced or gone:
                    entry[2] = False
                    if gone:
                        self.ws.inventory.record(run.id, state.id, "address.removed", ip, ip, "",
                                                 records[-1].seen_at)
        self.db.many("INSERT INTO addresses VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
                     "first_seen = excluded.first_seen, last_seen = excluded.last_seen, "
                     "current = excluded.current",
                     [(state.id, ip, mac, a[0], a[1], int(a[2])) for (ip, mac), a in state.addresses.items()])
        for ip in ips if run.kind != "import" or any(r.state == "up" for r in records) else ():
            # The address changed hands, except when several devices claim it during the same run.
            self.db.execute("UPDATE addresses SET current = 0 WHERE ip = ? AND current = 1 AND device_id <> ? "
                            "AND last_seen < ?", (ip, state.id, run.started_at))

    def _facts(self, state: _State, records: list[HostRecord]) -> None:
        fresh: dict[str, list[Claim]] = defaultdict(list)
        for record in records:
            for fact in record.facts:
                fresh[fact.attribute].append(Claim.of(fact))
            if record.mac:
                for fact in mac_facts(record.mac, record.seen_at):
                    fresh[fact.attribute].append(Claim.of(fact))
        for attribute, claims in fresh.items():
            stored = state.claims.get(attribute, [])
            if attribute in TABLES:
                read = {(c.source, c.method) for c in claims}
                stored = [c for c in stored if (c.source, c.method) not in read]
            state.claims[attribute] = merge_claims(stored, claims, attribute in MULTIPLE)
            state.touched.add(attribute)

    def _services(self, run: Run, state: _State, records: list[HostRecord]) -> None:
        reported: dict[tuple[str, int], list[tuple[str, ServiceFact]]] = defaultdict(list)
        silent: dict[tuple[str, int], tuple[PortState, str]] = {}
        for record in records:
            ip = str(record.ip) if record.ip is not None else ""
            for fact in record.services:
                reported[fact.proto, fact.port].append((ip, fact))
            for proto in ("tcp", "udp"):
                if record.ports.get(proto):
                    tested = record.unlisted(proto)
                    for key in state.services:
                        if key[0] == proto and key[1] in tested and key not in reported:
                            silent[key] = tested[key[1]], record.seen_at
        for key, facts in reported.items():
            self._service(run, state, key, facts)
        for key, (rest, at) in silent.items():
            service = state.services[key]
            state.dirty_services.add(key)
            if key not in reported:
                self._transition(run, state, service, rest, at)

    def _transition(self, run: Run, state: _State, service: Service, now: PortState, at: str) -> None:
        if service.state is now:
            return
        opened, closed = now is PortState.OPEN, service.state is PortState.OPEN
        if opened or closed:
            before, after = ("", service.name) if opened else (service.name, now)
            self.ws.inventory.record(run.id, state.id, "service.opened" if opened else "service.closed",
                                     service.key, before, after, at)
        service.state, service.changed_at = now, at
        state.dirty_services.add((service.proto, service.port))

    def _service(self, run: Run, state: _State, key: tuple[str, int],
                 facts: list[tuple[str, ServiceFact]]) -> None:
        opened = [f for f in facts if f[1].state is PortState.OPEN]
        usable = opened or facts
        best = max(usable, key=lambda f: (bool(f[1].name), f[1].score, f[1].seen_at))[1]
        at = max(f.seen_at for _, f in facts)
        known = state.services.get(key)
        if known is None:
            if best.state not in (PortState.OPEN, PortState.OPEN_FILTERED):
                return   # A port that was never open is not a service.
            known = Service(key[0], key[1], best.state, first_seen=min(f.seen_at for _, f in facts),
                            last_seen=at, changed_at=at)
            state.services[key] = known
            if not state.new and best.state is PortState.OPEN:
                self.ws.inventory.record(run.id, state.id, "service.opened", known.key, "", best.name, at)
        else:
            self._transition(run, state, known, best.state, at)
        before = (known.name, known.product, known.version)
        # A less precise scan must not erase what a precise one established.
        if best.score >= known.score or not known.name:
            known.name, known.product, known.version = best.name, best.product, best.version
            known.extra, known.cpe = best.extra, best.cpe
            known.source, known.method, known.score = best.source, best.method, best.score
            known.details["identified_at"] = best.seen_at
        elif best.name == known.name and best.product and not known.product:
            known.product, known.version, known.cpe = best.product, best.version, best.cpe
        after = (known.name, known.product, known.version)
        if before != after and before[1] and after[1] and known.first_seen != at:
            self.ws.inventory.record(run.id, state.id, "service.changed", known.key, " ".join(before[1:]).strip(),
                                     " ".join(after[1:]).strip(), at)
            known.changed_at = at
        for _, fact in usable:
            known.tunnel = fact.tunnel or known.tunnel
            known.details = {**known.details, **fact.details}
            if fact.tls:
                self._certificate(run, state, known, fact.tls, at)
        known.addresses = tuple(sorted({ip for ip, f in usable if ip}))
        known.last_seen, known.last_run = at, run.id
        state.dirty_services.add(key)

    def _certificate(self, run: Run, state: _State, service: Service, tls: dict[str, Any], at: str) -> None:
        old = ((service.tls or {}).get("certificate") or {}).get("sha256")
        new = (tls.get("certificate") or {}).get("sha256")
        if old and new and old != new:
            self.ws.inventory.record(run.id, state.id, "certificate.changed", service.key, old, new, at)
        service.tls = {**(service.tls or {}), **{k: v for k, v in tls.items() if v}}

    def _classify(self, run: Run, state: _State, at: str) -> None:
        for attribute in state.touched - _DERIVED:
            value = resolve(attribute, state.claims[attribute])
            before = state.values.get(attribute)
            if value is None:
                continue
            self._track(run, state, attribute, before, value, at)
            state.values[attribute] = value
        subjects = [Claim(str(c["subject"]), "tls", "certificate", 70, at) for s in state.services.values()
                    if s.tls and (c := s.tls.get("certificate")) and c.get("subject")]
        found = classify({**state.claims, "tls.subject": subjects}, state.services.values(), at)
        if found is not None:
            self._track(run, state, "type", state.values.get("type"), found, at)
            state.values["type"] = found
            state.touched.add("type")
        elif state.values.pop("type", None) is not None:
            self.db.execute("DELETE FROM attributes WHERE device_id = ? AND attribute = 'type'", (state.id,))

    def _track(self, run: Run, state: _State, attribute: str, before: Value | None, after: Value,
               at: str) -> None:
        if attribute == "ssh.hostkey" and before is not None:
            old, new = _latest_keys(state, before), _latest_keys(state, after)
            for kind in old.keys() & new.keys():
                if old[kind] != new[kind]:
                    self.ws.inventory.record(run.id, state.id, "hostkey.changed", kind, old[kind], new[kind], at)
        if (attribute in _TRACKED and before is not None and before.value != after.value
                and min(before.score, after.score) >= 55):
            self.ws.inventory.record(run.id, state.id, f"{_TRACKED[attribute]}.changed", attribute, before.value,
                                     after.value, at)

    def _keys(self, device_id: str, groups: list[Group], at: str) -> None:
        self.db.many("INSERT INTO device_keys (key, device_id, first_seen, last_seen) VALUES (?, ?, ?, ?) "
                     "ON CONFLICT (key) DO UPDATE SET last_seen = excluded.last_seen "
                     "WHERE device_id = excluded.device_id",
                     [(key, device_id, at, at) for g in groups for key in keys_of(g)])

    def _write(self, run: Run, state: _State) -> None:
        self.db.many(
            "INSERT INTO attributes VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT DO UPDATE SET "
            "value = excluded.value, level = excluded.level, score = excluded.score, source = excluded.source, "
            "method = excluded.method, seen_at = excluded.seen_at, evidence = excluded.evidence",
            [(state.id, a, v.value, v.level, v.score, v.source, v.method, v.seen_at, v.raw_evidence)
             for a in state.touched if (v := state.values.get(a)) is not None])
        self.db.many(
            "INSERT INTO services VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT DO UPDATE SET state = excluded.state, name = excluded.name, product = excluded.product, "
            "version = excluded.version, extra = excluded.extra, tunnel = excluded.tunnel, cpe = excluded.cpe, "
            "tls = excluded.tls, details = excluded.details, addresses = excluded.addresses, "
            "source = excluded.source, method = excluded.method, score = excluded.score, "
            "last_seen = excluded.last_seen, changed_at = excluded.changed_at, last_run = excluded.last_run",
            [(state.id, s.proto, s.port, s.state, s.name, s.product, s.version, s.extra, s.tunnel,
              pack(list(s.cpe)), pack(s.tls) if s.tls else None, pack(s.details), pack(list(s.addresses)),
              s.source, s.method, s.score, s.first_seen, s.last_seen, s.changed_at, s.last_run)
             for s in (state.services[k] for k in state.dirty_services)])

    # Devices the run did not see

    def _absent(self, run: Run, seen: set[str], down: dict[str, str], summary: Summary) -> None:
        probed = run.probed
        if not probed:
            return   # A passive run or an import proves nothing about the others.
        addresses: dict[str, list[str]] = defaultdict(list)
        replaced: dict[str, str] = {}
        for r in self.db.rows("SELECT device_id, ip, current FROM addresses WHERE ip <> '' ORDER BY last_seen"):
            if r["current"]:
                addresses[r["device_id"]].append(r["ip"])
            else:
                replaced[r["device_id"]] = r["ip"]
        at = run.finished_at or utc_now()
        for r in self.db.rows("SELECT id, presence, max(last_seen, presence_since) AS known FROM devices "
                              "WHERE presence NOT IN ('removed', 'decommissioned')"):
            device, before = r["id"], Presence(r["presence"])
            if r["known"] > at:
                continue     # An older run, imported later, says nothing about the present state.
            # A device whose address was taken by another one is judged on its last known address.
            known = addresses[device] or ([replaced[device]] if device in replaced else [])
            covered = [ip for ip in known if ip_address(ip) in probed]
            if device in seen or not covered:
                continue
            reasons = [down[ip] for ip in covered if ip in down]
            now = Presence.UNREACHABLE if any("unreach" in x for x in reasons) else Presence.NOT_OBSERVED
            if now is before:
                continue
            self.db.execute("UPDATE devices SET presence = ?, presence_since = ?, presence_note = ? WHERE id = ?",
                            (now, at, ", ".join(dict.fromkeys(reasons)), device))
            if before in (Presence.OBSERVED, Presence.UNVERIFIED):
                self.ws.inventory.record(run.id, device, "device.missing", "", before, now, at)
                summary.missing.append(device)

    # Corrections by the operator

    def merge(self, target: str, source: str) -> None:
        """Declare that two entries are one machine. `target` keeps its identifier."""
        if target == source:
            raise StorageError("Choose two different devices.")
        with self.db.transaction() as db:
            for device in (target, source):
                self.ws.inventory._known(device)
            db.execute("UPDATE observations SET device_id = ? WHERE device_id = ?", (target, source))
            db.execute("UPDATE device_keys SET device_id = ?, pinned = 1 WHERE device_id = ?", (target, source))
            db.execute("UPDATE device_keys SET pinned = 1 WHERE device_id = ?", (target,))
            db.execute("INSERT OR IGNORE INTO manual SELECT ?, attribute, value, at FROM manual "
                       "WHERE device_id = ?", (target, source))
            db.execute("INSERT OR IGNORE INTO tags SELECT ?, tag FROM tags WHERE device_id = ?", (target, source))
            db.execute("UPDATE changes SET device_id = ? WHERE device_id = ?", (target, source))
            title = self.ws.inventory.device(source).title
            db.execute("UPDATE devices SET first_seen = min(first_seen, (SELECT first_seen FROM devices "
                       "WHERE id = ?1)), last_seen = max(last_seen, (SELECT last_seen FROM devices WHERE id = ?1)) "
                       "WHERE id = ?2", (source, target))
            db.execute("DELETE FROM devices WHERE id = ?", (source,))
            self.ws.inventory.record(None, target, "device.merged", "", title, "")
            self._derive([target])

    def split(self, device_id: str, ip: str) -> str:
        """Detach one address, and the observations made on it, into a device of its own."""
        with self.db.transaction() as db:
            self.ws.inventory._known(device_id)
            own = {r[0] for r in db.execute("SELECT DISTINCT ip FROM observations WHERE device_id = ? "
                                            "AND ip IS NOT NULL", (device_id,))}
            if ip not in own or len(own) < 2:
                raise StorageError("Only one of several observed addresses can be detached.")
            now = utc_now()
            fresh = f"{device_id[:8]}-split-{self.db.value('SELECT hex(randomblob(6))').lower()}"
            db.execute("INSERT INTO devices SELECT ?, first_seen, last_seen, first_run, last_run, presence, "
                       "presence_since, presence_note, latency_ms FROM devices WHERE id = ?", (fresh, device_id))
            db.execute("UPDATE observations SET device_id = ? WHERE device_id = ? AND ip = ?",
                       (fresh, device_id, ip))
            for device in (fresh, device_id):
                for r in db.execute("SELECT DISTINCT mac, ip FROM observations WHERE device_id = ? "
                                    "AND mac IS NOT NULL", (device,)).fetchall():
                    # From now on this card is shared: the pair with the address is what identifies.
                    db.execute("INSERT INTO device_keys VALUES (?, ?, ?, ?, 1) ON CONFLICT (key) DO UPDATE SET "
                               "device_id = excluded.device_id, pinned = 1",
                               (f"shared:{r['mac']}@{r['ip']}", device, now, now))
            self.ws.inventory.record(None, device_id, "device.split", ip, ip, fresh)
            self._derive([fresh, device_id])
        return fresh

    def rebuild(self) -> int:
        """Derive every attribute, service and address again from the stored observations."""
        ids = [r[0] for r in self.db.rows("SELECT DISTINCT device_id FROM observations "
                                          "WHERE device_id IS NOT NULL")]
        with self.db.transaction():
            self._derive(ids)
        return len(ids)

    def _derive(self, ids: list[str]) -> None:
        runs: dict[int, Run] = {}
        for device in ids:
            before = self.db.value("SELECT coalesce(max(id), 0) FROM changes")
            for table in ("attributes", "services", "addresses"):
                self.db.execute(f"DELETE FROM {table} WHERE device_id = ?", (device,))  # noqa: S608
            state = _State(device, False)
            by_run: dict[int, list[HostRecord]] = defaultdict(list)
            owner = {r[0]: r[1] for r in self.db.rows("SELECT id, run_id FROM observations WHERE device_id = ?",
                                                      (device,))}
            for key, record, _ in self.ws.runs.device_records(device, 1000):
                if record.state != "down":
                    by_run[owner[key]].append(record)
            for run_id in sorted(by_run, key=lambda i: (max(r.seen_at for r in by_run[i]), i)):
                run = runs.get(run_id) or runs.setdefault(run_id, self.ws.runs.get(run_id))
                records = sorted(by_run[run_id], key=lambda r: r.seen_at)
                self._addresses(run, state, records)
                self._facts(state, records)
                self._services(run, state, records)
                self._classify(run, state, records[-1].seen_at)
                self._write(run, state)
            # The history was already recorded when it happened.
            self.db.execute("DELETE FROM changes WHERE id > ?", (before,))


def _latest_keys(state: _State, value: Value) -> dict[str, str]:
    """Most recent fingerprint of each key type."""
    found: dict[str, tuple[str, str]] = {}
    for claim in value.evidence:
        kind, _, fingerprint = claim["value"].partition(" ")
        if kind not in found or claim["seen_at"] > found[kind][0]:
            found[kind] = claim["seen_at"], fingerprint
    return {k: v[1] for k, v in found.items()}

