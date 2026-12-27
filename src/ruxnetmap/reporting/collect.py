"""Read a workspace once, into the plain records a report is made of.

The builders and the anonymisation only see these records, so nothing else can reach a document.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import UTC, datetime
from functools import reduce
from ipaddress import ip_address
from operator import or_
from typing import TYPE_CHECKING

from ruxnetmap import config
from ruxnetmap.audit.checks import Site
from ruxnetmap.audit.engine import site_of
from ruxnetmap.audit.rules import VULNERABILITY
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message, _
from ruxnetmap.core.inventory import Device, Service
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import iso
from ruxnetmap.diagnostics.model import Diagnosis, Step
from ruxnetmap.scope.plan import Scope, ScopeEntry, is_private
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.database import unpack
from ruxnetmap.storage.findings import Finding
from ruxnetmap.storage.inventory import ManualLink
from ruxnetmap.storage.runs import Run
from ruxnetmap.topology import graph as topology
from ruxnetmap.vuln.correlate import correlate
from ruxnetmap.vuln.database import Feed, VulnDB

if TYPE_CHECKING:
    from ruxnetmap.reporting import Options
    from ruxnetmap.storage.workspace import Workspace


@dataclass(slots=True)
class Coverage:
    """How much of one authorised network was really tested."""
    entry: ScopeEntry
    size: int               # addresses that can be tested one by one, zero when there are too many
    tested: int
    devices: set[str]


@dataclass(slots=True)
class Records:
    id: str
    name: str
    description: str
    at: str
    devices: list[Device] = field(default_factory=list)
    gone: list[Device] = field(default_factory=list)              # removed or decommissioned by the operator
    scope: Scope = field(default_factory=Scope)
    coverage: list[Coverage] = field(default_factory=list)
    runs: list[Run] = field(default_factory=list)                 # the most recent first
    ports: dict[int, dict[str, str]] = field(default_factory=dict)        # run to the ports really tested
    blind: set[str] = field(default_factory=set)                  # devices whose ports were never tested
    findings: list[Finding] = field(default_factory=list)
    reach: dict[tuple[str, str], str] = field(default_factory=dict)       # device and service to where it answers
    graph: topology.Graph = field(default_factory=topology.Graph)
    placed: dict[str, dict[str, tuple[float, float]]] = field(default_factory=dict)      # view to its positions
    links: list[ManualLink] = field(default_factory=list)
    policies: list[tuple[str, str, bool]] = field(default_factory=list)   # name, kind, enabled
    disabled: list[str] = field(default_factory=list)             # rules the operator switched off
    doubles: int = 0                                              # pairs that could be one device
    feeds: list[Feed] = field(default_factory=list)
    age: int | None = None                                        # of the vulnerability data, in days
    outdated: int = 0                                             # vulnerabilities that an evaluation would change
    problem: Message | None = None                                # why these data could not be read
    diagnostic: Diagnosis | None = None
    diagnosed_at: str = ""
    synthetic: bool = False                                       # the demonstration, where nothing is real

    def about(self, name: str) -> str:
        """A demonstration says so first: the end of a long text is cut at the foot of a sheet or in a drawing."""
        return _("Invented data: {name}", name=name) if self.synthetic else name

    @property
    def subject(self) -> str:
        return self.about(self.name)

    @property
    def seen(self) -> list[str]:
        """Last observation of each device that answered. The date of a file is not one."""
        return [d.answered_at for d in self.devices if d.answered_at]

    @property
    def data_date(self) -> str:
        return max((f.published for f in self.feeds if f.kind == "nvd"), default="")


def collect(ws: Workspace, kind: str, options: Options, cancel: Cancel) -> Records:
    connection = ws.db.connection()
    if connection.in_transaction:
        return _collected(ws, kind, options, cancel)
    # Every query sees the same state of the workspace, even when a scan ends in the meantime.
    connection.execute("BEGIN")
    try:
        return _collected(ws, kind, options, cancel)
    finally:
        connection.execute("COMMIT")


def _collected(ws: Workspace, kind: str, options: Options, cancel: Cancel) -> Records:
    now = datetime.now(UTC)
    found = Records(ws.id, ws.name, ws.description, iso(now), synthetic=ws.synthetic)
    if kind == "support":
        found.diagnostic, found.diagnosed_at = _diagnostic(ws, options.diagnostic_id)
    everything = ws.inventory.devices(everything=True)
    found.devices = [d for d in everything if not d.presence.manual]
    found.gone = [d for d in everything if d.presence.manual]
    cancel.check()
    if kind == "support":
        return found
    found.scope = ws.scope()
    found.runs = ws.runs.recent(1 << 31, finished=True)
    found.coverage = _coverage(found)
    found.ports, known = _ports(ws)
    found.blind = {d.id for d in found.devices if d.id not in known and not d.services}
    cancel.check()
    found.findings = ws.findings.select()
    site = site_of(ws, found.devices, now)
    found.reach = {(d.id, s.key): _reach(site, d, s) for d in found.devices for s in d.open_services}
    cancel.check()
    found.graph = topology.build(ws)
    found.placed = {view: ws.inventory.positions(view) for view in ("logical", "physical")}
    found.links = ws.inventory.manual_links()
    found.policies = [(name, str(definition.get("kind", "")), enabled)
                      for _id, name, definition, enabled in ws.policies()]
    found.disabled = list(ws.setting("audit_disabled"))
    found.doubles = len(ws.inventory.suggestions())
    _public_data(found, now, cancel)
    return found


def _coverage(found: Records) -> list[Coverage]:
    probed = reduce(or_, (r.probed for r in found.runs), AddressSet())
    excluded = AddressSet.of(*(e.network for e in found.scope.entries if e.excluded))
    addresses = {d.id: [ip_address(ip.partition("%")[0]) for ip in d.ips] for d in found.devices}
    out = []
    for entry in found.scope.entries:
        mine = AddressSet.hosts(entry.network) - excluded
        out.append(Coverage(entry, 0 if entry.excluded else mine.small(config.MAX_TARGETS).count,
                            (mine & probed).count,
                            {key for key, ips in addresses.items() if any(ip in entry.network for ip in ips)}))
    return out


def _ports(ws: Workspace) -> tuple[dict[int, dict[str, str]], set[str]]:
    """Ports tested by each run, as the observations recorded them, and the devices concerned."""
    # Every device of a run receives the same list. The longest record is the complete one, and SQLite
    # returns the row that holds the maximum.
    lists = {r["run_id"]: unpack(r["ports"]) for r in ws.db.rows(
        "SELECT run_id, ports, max(length(ports)) FROM observations WHERE ports IS NOT NULL GROUP BY run_id")}
    devices = {r[0] for r in ws.db.rows("SELECT DISTINCT device_id FROM observations WHERE ports IS NOT NULL")}
    return lists, devices


def _reach(site: Site, device: Device, service: Service) -> str:
    """From how far this service answered: the fact that matters most after its severity."""
    if any(not is_private(ip_address(ip.partition("%")[0])) for ip in service.addresses or device.ips):
        return "public"
    if "this-computer" in device.get("role"):
        return "itself"
    if not site.vantage(service):
        return ""
    return "routed" if site.routed(device, service) else "local"


def _public_data(found: Records, now: datetime, cancel: Cancel) -> None:
    try:
        local = VulnDB.existing()
        if local is None:
            return
        try:
            found.feeds, found.age = local.feeds(), local.age_days(now)
            found.outdated = _outdated(local, found, cancel) if local.date else 0
        finally:
            local.close()
    except RuxError as exc:
        found.problem = exc.message      # The report stays useful, and says what is missing.


def _outdated(local: VulnDB, found: Records, cancel: Cancel) -> int:
    """How many vulnerabilities an evaluation with these data would add or remove.

    The data can be newer than the last evaluation, or were never compared with this workspace. An empty list
    would then be read as a good result.
    """
    known = {f.id: f.status.open for f in found.findings if f.kind == VULNERABILITY}
    present = set()
    for finding in correlate(local, found.devices):
        cancel.check()
        if finding.rule not in found.disabled:
            present.add(finding.id)
    return len(present - known.keys()) + sum(opened and key not in present for key, opened in known.items())


def _diagnostic(ws: Workspace, wanted: int | None) -> tuple[Diagnosis, str]:
    """The saved diagnostic with its date. A single measurement is stored as one step, without a scenario."""
    known = [d for d in ws.diagnostics(1 << 31) if d.get("steps")]
    if not known:
        raise RuxError("No diagnostic is saved in this workspace. Run one, then write its report.")
    line = next((d for d in known if wanted is None or d["id"] == wanted), None)
    if line is None:
        raise RuxError("There is no diagnostic number {number} in this workspace.", number=wanted)
    if "scenario" in line:
        return Diagnosis.load(line), line["at"]
    steps = [Step.load(s) for s in line["steps"]]
    first = steps[0]
    return Diagnosis(line["kind"], first.title, line["target"], steps, first.result, first.verdict), line["at"]
