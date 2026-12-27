"""One scan, from the confirmed plan to the inventory.

Everything observed is saved as it arrives, so an interruption keeps what was learned.
What is stored states precisely which addresses and ports were tested: the absence of a
device or of a service is only concluded from that.
"""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from dataclasses import asdict, dataclass, field, replace
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any

from ruxnetmap import config
from ruxnetmap.core.errors import RuxError, StopScan, StorageError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.journal import Issues
from ruxnetmap.core.model import IP, HostRecord, LinkFact, PortState
from ruxnetmap.core.secrets import SecretStore
from ruxnetmap.core.tasks import Cancel, RateLimiter, bounded_map
from ruxnetmap.discovery import hosts, multicast, names, passive, path, services, snmp
from ruxnetmap.discovery.context import Context
from ruxnetmap.engine.digest import digest
from ruxnetmap.engine.profiles import PROFILES
from ruxnetmap.intel.correlate import Summary
from ruxnetmap.net.base import NetBackend
from ruxnetmap.net.sockets import source_for
from ruxnetmap.scanners import nmap as nmap_adapter
from ruxnetmap.scanners.nmap import NmapInfo
from ruxnetmap.scope.plan import Consent, Guard, ScanPlan
from ruxnetmap.scope.targets import AddressSet

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

PULSE = 4.0          # seconds between two signs of life in the database
BATCH = 128


@dataclass(frozen=True, slots=True)
class Progress:
    phase: Message
    fraction: float      # of the whole run
    done: int = 0
    total: int = 0
    hosts: int = 0
    detail: str = ""


@dataclass(slots=True)
class Outcome:
    run_id: int
    status: str
    hosts: int
    reason: Message | None = None
    summary: Summary | None = None
    findings: dict[str, Any] = field(default_factory=dict)
    notices: list[Message] = field(default_factory=list)


class Scan:
    """Runs a plan once. Call run() from a worker thread and cancel.set() from any thread."""

    def __init__(self, workspace: Workspace, consent: Consent, net: NetBackend, *, nmap: NmapInfo | None = None,
                 logger: logging.Logger | None = None, notices: tuple[Message, ...] = (),
                 on_progress: Callable[[Progress], None] | None = None,
                 on_notice: Callable[[Message], None] | None = None,
                 on_host: Callable[[HostRecord], None] | None = None):
        self.ws, self.consent, self.net, self.nmap = workspace, consent, net, nmap
        self.logger = logger or logging.getLogger("ruxnetmap.scan")
        self.cancel = Cancel()
        self._notices = notices
        self._on_progress, self._on_notice, self._on_host = on_progress, on_notice, on_host
        self._lock = threading.RLock()
        self._records: dict[IP, HostRecord] = {}
        self._dirty: set[IP] = set()
        self._live = False
        self._probed: set[IP] = set()
        self._links: list[LinkFact] = []
        self._coverage: dict[str, Any] = {}
        self._tools: dict[str, str] = {}
        self._phase: tuple[Message, float, float] = (Message(""), 0.0, 0.0)

    # Life cycle

    def run(self) -> Outcome:
        plan = self.consent.claim(self.ws.scope())
        self.cancel.limit(plan.options.max_seconds)
        interface = plan.interface
        source = source_for(interface, next(iter(plan.targets))) if interface else None
        vantage = next((str(a) for a in interface.addresses if a.ip == source), "") if interface else ""
        self._tools = {config.APP: config.VERSION}
        self.run_id = self.ws.runs.start(
            "scan", profile=plan.profile, interface=interface.title if interface else "", vantage=vantage,
            targets=plan.targets, options=_describe(plan), tools=self._tools)
        issues = Issues(self.logger, str(self.run_id), self._on_notice)
        for notice in self._notices:
            issues.note(notice.english, notice, level=logging.INFO)
        guard = Guard(plan, self.net, self.cancel)
        self.ctx = Context(interface, plan.options, self.net, guard, RateLimiter(plan.options.rate, self.cancel),
                           self.cancel, issues, self.logger, plan, self.ws.scope(), self._known_ports(plan))
        self._known = {ip_address(r[0]) for r in self.ws.db.rows(
            "SELECT DISTINCT ip FROM addresses WHERE current = 1 AND ip <> ''")}
        self.logger.info("[%d] %s started: %d addresses, %s", self.run_id, plan.profile, plan.count,
                         interface.title if interface else "no interface")
        status, reason = "completed", None
        with self._pulse():
            try:
                self._execute(plan)
            except StopScan:
                status = "interrupted" if self.cancel.failed else "cancelled"
                reason = self.cancel.reason
            except (RuxError, OSError) as exc:
                status, reason = "failed", exc.message if isinstance(exc, RuxError) else Message.of(str(exc))
                self.logger.error("[%d] %s", self.run_id, exc)
            except Exception as exc:
                status = "failed"
                reason = Message.of("Internal error: {error}", error=f"{type(exc).__name__}: {exc}")
                self.logger.exception("[%d] The scan failed", self.run_id)
        if reason is not None:
            issues.note("end", reason)
        return self._finish(status, reason)

    def _finish(self, status: str, reason: Message | None) -> Outcome:
        self._phase = (Message(N_("Correlation")), 0.96, 1.0)
        self._advance(0, 0)
        self._flush(everything=True)
        self.ws.runs.save_links(self.run_id, self._links)
        if self._probed:
            self._coverage["probed"] = AddressSet.of(*self._probed).dump()
        notices = list(self.ctx.issues.messages())
        self.ws.runs.finish(self.run_id, status, coverage=self._coverage, tools=self._tools, notices=notices)
        result = digest(self.ws, self.run_id)
        summary = result.summary
        up = sum(r.state == "up" for r in self._records.values())
        self.logger.info("[%d] %s: %d hosts, %d new, %d missing", self.run_id, status, up, len(summary.new),
                         len(summary.missing))
        return Outcome(self.run_id, status, up, reason, summary, result.findings, [*notices, *result.notices])

    @contextmanager
    def _pulse(self) -> Iterator[None]:
        """Keep the run alive in the database, save partial results and watch the interface."""
        stop = threading.Event()

        def beat() -> None:
            while not stop.wait(PULSE):
                try:
                    self.ws.runs.heartbeat(self.run_id)
                    if self._live:
                        self._flush()
                    self.ctx.guard.interface()
                except StopScan:
                    pass   # The main thread reports the reason.
                except StorageError as exc:
                    self.logger.warning("[%d] %s", self.run_id, exc)

        thread = threading.Thread(target=beat, name="RUX-pulse", daemon=True)
        thread.start()
        try:
            yield
        finally:
            stop.set()
            thread.join(10)

    # Phases

    def _execute(self, plan: ScanPlan) -> None:
        profile = PROFILES[plan.profile]
        self._report(N_("Local information"), 0.0, 0.02)
        for record in passive.inventory(self.ctx).values():
            self._merge(record)
        if profile.passive:
            self._links += passive.roles(self.ctx, self._records)
            return
        # Cache entries only help to find candidates. The probes decide.
        for ip, record in list(self._records.items()):
            if record.reason != "local-address":
                del self._records[ip]
        self._discover(plan)
        self._links += passive.roles(self.ctx, self._records)
        self._names(plan)
        if plan.nmap is not None or plan.options.tcp_ports:
            self._ports(plan)
        # The equipment can take longer than everything else, so it has its own part of the progress.
        share = 0.86 if plan.snmp else 0.92
        if plan.options.identify or plan.options.tls:
            self._report(N_("Services"), 0.80, share)
            services.identify(self.ctx, self._alive())
        if plan.options.traceroute:
            self._report(N_("Routes"), share, share + 0.03)
            path.observe(self.ctx, self._alive())
        if plan.snmp:
            self._equipment()

    def _discover(self, plan: ScanPlan) -> None:
        self._report(N_("Device discovery"), 0.02, 0.30)
        targets: list[IP] = list(plan.listed)
        if plan.targets != plan.listed:
            targets += [ip for ip in hosts.ipv6_candidates(self.ctx) if ip not in plan.listed]
        total = len(targets)

        def done(ip: IP, record: HostRecord | None) -> None:
            if record is None:
                return
            self._probed.add(ip)
            self._merge(record)
            count = len(self._probed)
            if count % 8 == 0 or count == total:
                self._advance(count, total, str(ip))

        self._live = True
        try:
            hosts.discover(self.ctx, targets, done)
        finally:
            self._live = False
        self.cancel.check()
        if plan.options.arp:
            hosts.settle(self.ctx, self._records)
        hosts.complete_from_neighbors(self.ctx, self._records)
        self._flush()

    def _names(self, plan: ScanPlan) -> None:
        self._report(N_("Names and announcements"), 0.30, 0.42)
        locations: dict[IP, set[str]] = {}
        if (plan.options.mdns or plan.options.ssdp) and multicast.usable(self.ctx):
            with ThreadPoolExecutor(2, "RUX-multicast") as pool:
                asked: dict[str, Future[Any]] = {}
                if plan.options.mdns:
                    asked["mDNS"] = pool.submit(multicast.mdns, self.ctx)
                if plan.options.ssdp:
                    asked["SSDP"] = pool.submit(multicast.ssdp, self.ctx)
                for method, future in asked.items():
                    try:
                        answer: Any = future.result()
                    except OSError as exc:
                        self.ctx.issues.error(method, exc)
                        continue
                    if method == "SSDP":
                        answer, locations = answer
                    for record in answer.values():
                        self._merge(record)
            hosts.complete_from_neighbors(self.ctx, self._records)
        self._advance(1, 3)
        if plan.options.netbios:
            names.netbios(self.ctx, self._alive())
        self._advance(2, 3)
        if plan.options.dns:
            names.reverse(self.ctx, self._alive())
        if plan.options.upnp_description and locations:
            self._descriptions(locations)
        self._advance(3, 3)
        self._flush(everything=True)

    def _descriptions(self, locations: dict[IP, set[str]]) -> None:
        work = [(self._records[ip], *found) for ip, urls in locations.items() if ip in self._records
                for found in [multicast.safe_location(url, ip) for url in sorted(urls)[:3]] if found]

        def read(item: tuple[HostRecord, int, str]) -> None:
            services.upnp_description(self.ctx, *item)

        for (record, *_), _, error in bounded_map(read, work, 8, self.cancel, "RUX-upnp"):
            if error is not None:
                self.logger.info("%s description: %s", record.ip, error)

    def _ports(self, plan: ScanPlan) -> None:
        alive = self._alive()
        if not alive:
            return
        if plan.nmap is not None and self.nmap is not None and self.nmap.usable and self._nmap(plan, alive):
            return
        self._report(N_("TCP ports"), 0.42, 0.80)
        ports = plan.options.tcp_ports or services.NATIVE_PORTS
        services.scan(self.ctx, alive, ports, self._advance)
        self._coverage["native_tcp"] = len(ports)
        self._flush(everything=True)

    def _equipment(self) -> None:
        """Read the tables of the equipment, once the addresses of each device are known."""
        self._report(N_("Network equipment"), 0.89, 0.95)
        records = {r.ip: r for r in self._alive() if r.ip is not None}
        found = snmp.observe(self.ctx, records, SecretStore(self.ws.id), self._advance)
        self._links += found.links
        for record in found.records:
            self._merge(record)
        for name, text in found.texts.items():
            self.ws.runs.save_artifact(self.run_id, "snmpwalk", name, text.encode())
        if found.questioned:
            self._coverage["snmp"] = found.questioned
        self._flush(everything=True)
        self.cancel.check()

    def _nmap(self, plan: ScanPlan, alive: list[HostRecord]) -> bool:
        """Run Nmap on the devices that answered. False when it produced nothing usable."""
        assert plan.nmap is not None and self.nmap is not None
        targets = []
        for record in alive:
            assert record.ip is not None
            try:
                self.ctx.guard.check(record.ip)
            except StopScan:
                raise
            except RuxError as exc:
                self.ctx.issues.denied(exc)
            else:
                targets.append(record.ip)
        self._tools["Nmap"] = self.nmap.version
        info, job = self.nmap, plan.nmap
        # TCP and UDP passes run side by side and share the confirmed rate, unless each of them
        # needs its own authorisation prompt.
        count = len(nmap_adapter.passes(job, rate=1))
        together = 1 if job.elevated else count
        steps = nmap_adapter.passes(job, rate=max(1, plan.options.rate // together))
        fractions = [0.0] * len(steps)
        zone = plan.interface.name if plan.interface else ""
        self._report(N_("Nmap"), 0.42, 0.80)

        def one(number: int) -> bool:
            useful = False

            def progress(task: str, fraction: float) -> None:
                fractions[number] = fraction
                self._advance(round(100 * sum(fractions) / len(steps)), 100, task)

            for result in nmap_adapter.execute(info, steps[number], targets, cancel=self.cancel,
                                               elevated=job.elevated, on_host=self._merge, on_progress=progress,
                                               zone=zone):
                self._coverage.setdefault("commands", []).append(" ".join(result.argv))
                if result.xml:
                    self.ws.runs.save_artifact(self.run_id, "nmap-xml", f"nmap-{number + 1}.xml", result.xml)
                for line in result.warnings:
                    self.logger.info("[%d] Nmap: %s", self.run_id, line)
                if result.error is not None:
                    self.ctx.issues.note(f"nmap:{number}", result.error)
                useful = useful or result.hosts > 0 or result.complete
            return useful

        self._live = True
        try:
            with ThreadPoolExecutor(together, "RUX-nmap") as pool:
                useful = list(pool.map(one, range(len(steps))))
        finally:
            self._live = False
            self._flush()
        self.cancel.check()
        return any(useful)

    # Shared state

    def _alive(self) -> list[HostRecord]:
        with self._lock:
            return [r for r in self._records.values() if r.state == "up"]

    def _merge(self, record: HostRecord) -> None:
        if record.ip is None:
            return
        if record.state == "down" and (record.ip not in self._known or "unreach" not in record.reason):
            return   # Silence is already described by the coverage of the run.
        with self._lock:
            known = self._records.get(record.ip)
            if known is None:
                known = self._records[record.ip] = record
            else:
                known.merge(record)
            self._dirty.add(record.ip)
        self._show(known)

    def _show(self, record: HostRecord) -> None:
        """Give a copy to the interface: the probes keep completing the record in other threads."""
        if self._on_host is not None and record.state == "up":
            with self._lock:
                shown = replace(record, facts=list(record.facts), services=list(record.services),
                                hops=list(record.hops), ports=dict(record.ports))
            self._on_host(shown)

    def _flush(self, *, everything: bool = False) -> None:
        with self._lock:
            chosen = list(self._records.values()) if everything else [self._records[ip] for ip in self._dirty
                                                                      if ip in self._records]
            self._dirty.clear()
            for start in range(0, len(chosen), BATCH):
                self.ws.runs.save(self.run_id, chosen[start:start + BATCH])
        if everything:
            for record in chosen:
                self._show(record)

    def _known_ports(self, plan: ScanPlan) -> dict[IP, tuple[int, ...]]:
        """Open ports of the known devices, to recognise the ones that ignore ICMP."""
        found: dict[IP, list[int]] = {}
        for r in self.ws.db.rows(
                "SELECT a.ip, s.port FROM addresses a JOIN services s ON s.device_id = a.device_id "
                "WHERE a.current = 1 AND a.ip <> '' AND s.proto = 'tcp' AND s.state = ? ORDER BY s.last_seen DESC",
                (PortState.OPEN,)):
            ip = ip_address(r[0])
            if ip in plan.targets:
                found.setdefault(ip, []).append(r[1])
        return {ip: tuple(ports) for ip, ports in found.items()}

    def _report(self, phase: str, low: float, high: float) -> None:
        self.cancel.check()
        self._phase = (Message(phase), low, high)
        self._advance(0, 0)

    def _advance(self, done: int, total: int, detail: str = "") -> None:
        if self._on_progress is None:
            return
        phase, low, high = self._phase
        fraction = low + (high - low) * (min(done / total, 1.0) if total else 0.0)
        self._on_progress(Progress(phase, fraction, done, total,
                                   sum(r.state == "up" for r in list(self._records.values())), detail))


def _describe(plan: ScanPlan) -> dict[str, Any]:
    options = asdict(plan.options)
    options["tcp_ports"] = list(plan.options.tcp_ports)
    if plan.names:
        options["names"] = {name: list(addresses) for name, addresses in plan.names}
    if plan.nmap is not None:
        options["nmap"] = {k: list(v) if isinstance(v, tuple) else v for k, v in asdict(plan.nmap).items()}
    return options


def recover(workspace: Workspace, logger: logging.Logger) -> list[int]:
    """Close the runs whose process disappeared and keep what they had already stored."""
    lost = workspace.runs.abandoned()
    for run_id in lost:
        workspace.runs.finish(run_id, "interrupted", notices=[
            Message(N_("The application stopped during this scan. What was stored before is kept."))])
        digest(workspace, run_id)
        logger.warning("Run %d was interrupted and has been closed.", run_id)
    return lost
