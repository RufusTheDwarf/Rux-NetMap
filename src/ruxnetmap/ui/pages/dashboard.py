"""What was measured, what changed and what needs attention. Every number leads to the devices behind it."""
from __future__ import annotations

from collections import Counter
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from PySide6.QtCore import QSize
from PySide6.QtWidgets import QWidget

from ruxnetmap.audit.rules import message as finding_text
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.model import Severity
from ruxnetmap.core.query import parse
from ruxnetmap.core.text import parse_iso
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.engine.prepare import perimeter
from ruxnetmap.history.changes import describe
from ruxnetmap.monitoring.model import Kind
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.ui.charts import Bar, Bars, Lines, Series, figure
from ruxnetmap.ui.instruments import Reading, block, board, strip
from ruxnetmap.ui.monitoring import percent
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.panel import Entry, Mark
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.theme import theme
from ruxnetmap.ui.widgets import Button, Elided, Empty, Label, clear, column, line, row, scroll
from ruxnetmap.vuln.database import STALE_DAYS

SEVERITIES = ("critical", "high", "medium", "low", "info")


class Dashboard(Page):
    id, title, icon = "dashboard", N_("Dashboard"), "dashboard"
    with_search = True

    def __init__(self, session: Session):
        super().__init__(session)
        go = session.go.emit
        self.devices = Reading(_("Devices observed"), lambda: self._devices("status:online"))
        self.services = Reading(_("Open services"), lambda: go("services", ""))
        self.findings = Reading(_("Open findings"), lambda: go("security", ""))
        self.changes = Reading(_("Recent changes"), lambda: go("history", None))
        self.certificates = Reading(_("Certificates to renew"), lambda: go("security", "certificates"))
        self.coverage = Reading(_("Perimeter tested"), lambda: go("discovery", None))
        self.evolution = Lines(_("Inventory over time"))
        self.types = Bars(_("Devices by type"))
        self.open_services = Bars(_("Most common services"), label_width=130)
        self.severities = Bars(_("Open findings by severity"), label_width=104)
        self.networks = column(gap=0)
        self.recent = column(gap=0)
        self.attention = column(gap=0)
        self.more_findings = Button("", lambda: go("security", ""), kind="link")
        self.availability = Bars(_("Availability, last 24 hours"), label_width=150)
        self.latencies = Lines(_("Latency of the monitored devices"), unit="ms")
        self.monitored = (block(_("Availability, last 24 hours"), self.availability),
                          block(_("Latency, last 24 hours"), self.latencies))
        content = QWidget()
        content.setLayout(
            column(
                strip((self.devices, self.services, self.findings, self.changes, self.certificates, self.coverage)),
                line(),
                board(
                    (block(_("Needs attention"), self.attention), 1),
                    (block(_("Recent changes"), self.recent), 1),
                    (block(_("Inventory over time"), self.evolution), 1),
                    (block(_("Open findings by severity"), self.severities, 6, self.more_findings), 1),
                    (block(_("Devices by type"), self.types), 1),
                    (block(_("Most common services"), self.open_services), 1),
                    (self.monitored[0], 1),
                    (self.monitored[1], 1),
                    (block(_("Networks of the perimeter"), self.networks), 2),
                ),
                None,
                gap=0,
            )
        )
        self.view = scroll(content)
        self.empty = Empty("", icon="discovery")
        self._holder = column(self.view, gap=0)
        self.setLayout(self._holder)
        session.watcher.changed.connect(self._watched)
        self._watched()

    def _devices(self, query: str) -> None:
        self.session.search(parse(query))
        self.session.go.emit("devices", None)

    def _welcome(self) -> Empty:
        session = self.session
        if session.ws is None:
            return Empty(
                _("No workspace"),
                _("A workspace holds one network or one customer, separate from the others."),
                Button(_("New workspace…"), lambda: session.go.emit("new", None), icon="add", kind="primary"),
                Button(_("Look at a demonstration"), session.demonstrate, icon="topology"), icon="open")
        if not any(not e.excluded for e in session.ws.scope().entries):
            return Empty(
                _("Declare your network first"),
                _("Rux-NetMap only contacts the networks you declare. Add the one of this computer, or another one "
                  "you are authorised to scan."),
                Button(_("Declare a network"), session.ask_perimeter.emit, icon="add",
                       kind="primary"), icon="network")
        return Empty(
            _("Ready for a first discovery"),
            _("It takes a few seconds and sends little traffic. The devices, their services and their relations "
              "will appear here."),
            Button(_("Prepare a discovery"), lambda: session.go.emit("discovery", None), icon="play",
                   kind="primary"),
            Button(_("Import a file"), lambda: session.go.emit("reports", "import"), icon="import"),
            icon="discovery")

    def refresh(self) -> None:
        data = self.session.data
        known = bool(data.devices)
        self.view.setVisible(known)
        self.empty.hide()
        self._holder.removeWidget(self.empty)
        if not known:
            self.empty.deleteLater()
            self.empty = self._welcome()
            self._holder.addWidget(self.empty)
            return
        self._readings()
        self._charts()
        self._attention()
        self._recent()
        self._networks()
        self._watched()

    def _readings(self) -> None:
        data, ws = self.session.data, self.session.ws
        assert ws is not None
        observed = sum(d.presence is Presence.OBSERVED for d in data.devices)
        self.devices.show_value(figure(observed), _("of {total} known", total=len(data.devices)))
        services = [s for d in data.devices for s in d.open_services]
        self.services.show_value(figure(len(services)), _("{count} without version", count=sum(
            not s.version for s in services)))
        opened = [f for f in data.open_findings() if f.kind != "vulnerability"]
        cves = sum(f.kind == "vulnerability" for f in data.open_findings())
        serious = sum(str(f.severity) in ("critical", "high") for f in opened)
        detail = plural(serious, "{count} high or critical", "{count} high or critical")
        self.findings.show_value(figure(len(opened)), detail + (_(", {count} CVE to check", count=cves) if cves
                                                                else ""), "alert" if serious else "")
        last = data.last_run
        recent = [c for c in data.changes if last is not None and c.run_id == last.id]
        self.changes.show_value(figure(len(recent)), local_time(last.finished_at) if last else "")
        days = int(ws.setting("certificate_days"))
        limit, now = datetime.now(UTC) + timedelta(days=days), datetime.now(UTC)
        ends = [parse_iso(c["not_after"]) for s in services
                if (c := (s.tls or {}).get("certificate")) and c.get("not_after")]
        expired = sum(e < now for e in ends)
        self.certificates.show_value(figure(sum(e < limit for e in ends)),
                                     plural(expired, "{count} already expired", "{count} already expired")
                                     if expired else _("in the next {days} days", days=days),
                                     "alert" if expired else "")
        scope = perimeter(ws.scope())
        tested = AddressSet()
        for run in data.runs:
            if run.finished_at:
                tested |= run.probed
        total, done = scope.only(4).count, (scope.only(4) & tested).count
        self.coverage.show_value(f"{100 * done / total:.0f} %" if total else "-", _(
            "{done} of {total} addresses", done=figure(done), total=figure(total)) if total else "")

    def _charts(self) -> None:
        data = self.session.data
        kinds = Counter(d.type for d in data.devices)
        bars = [Bar(_(k.label), n, symbol=str(k), action=lambda k=k: self._devices(f"type:{k.value}"))
                for k, n in kinds.most_common() if k is not DeviceType.UNKNOWN][:9]
        if kinds[DeviceType.UNKNOWN]:
            bars.append(Bar(_("Not identified"), kinds[DeviceType.UNKNOWN], theme().faint, "unknown",
                            action=lambda: self._devices("type:unknown")))
        self.types.show_bars(bars)
        names = Counter(s.name or s.key for d in data.devices for s in d.open_services)
        self.open_services.show_bars([
            Bar(name, count, action=lambda n=name: self.session.go.emit("services", f"service:{n}"))
            for name, count in names.most_common(10)])
        opened = [f for f in data.open_findings() if f.kind != "vulnerability"]
        levels = Counter(str(f.severity) for f in opened)
        self.severities.show_bars(
            [
                Bar(
                    _(Severity(s).label),
                    levels[s],
                    theme().severity(s),
                    severity=s,
                    action=lambda s=s: self.session.go.emit("security", f"severity:{s}"),
                )
                for s in SEVERITIES
                if levels[s] or s != "info"
            ]
        )
        cves = sum(f.kind == "vulnerability" for f in data.open_findings())
        self.more_findings.setText(plural(cves, "{count} published vulnerability to check separately",
                                          "{count} published vulnerabilities to check separately"))
        self.more_findings.setVisible(bool(cves))
        runs = [r for r in reversed(data.runs) if r.finished_at and r.kind == "scan"][-60:]
        born = sorted(d.first_seen for d in data.by_id.values())
        points, known = [], []
        for run in runs:
            assert run.finished_at is not None
            moment = parse_iso(run.finished_at)
            points.append((moment, float(run.hosts_up)))
            known.append((moment, float(sum(b <= run.finished_at for b in born))))
        self.evolution.show_series([Series(_("Addresses that answered"), tuple(points)),
                                    Series(_("Known devices"), tuple(known), theme().series[2])])

    def _watched(self) -> None:
        """Only what is really measured. Nothing appears before a monitor exists."""
        found = self.session.watcher.data
        measured = [(m, t) for m in found.monitors if m.enabled and m.kind in (Kind.REACHABILITY, Kind.SERVICE)
                    and (t := found.trends.get(m.id)) is not None and t.available is not None]
        for pane in self.monitored:
            pane.setVisible(bool(measured))
        names = {ip: d.title for d in self.session.data.devices for ip in d.ips}
        shown = sorted(measured, key=lambda e: (e[1].available or 0.0, e[0].id))[:8]
        self.availability.show_bars([
            Bar(names.get(m.target, m.target) + (f":{m.port}" if m.port else ""), t.available or 0.0,
                theme().critical if m.state is Verdict.FAILED else "", text=percent(t.available),
                detail=str(m.last or ""), action=lambda: self.session.go.emit("diagnostics", "monitoring"))
            for m, t in shown])
        # The first monitors keep their colour, whatever the others become.
        self.latencies.show_series([Series(names.get(m.target, m.target) + (f":{m.port}" if m.port else ""),
                                           tuple(t.points)) for m, t in measured if t.average is not None][:4])

    def _attention(self) -> None:
        clear(self.attention)
        data, session = self.session.data, self.session
        items: list[QWidget] = []
        for finding in [f for f in data.open_findings() if str(f.severity) in ("critical", "high")
                        and f.kind != "vulnerability"][:5]:
            device = data.by_id.get(finding.device_id or "")
            items.append(_notice(Mark("severity", finding.severity, QSize(20, 14)), finding_text(finding),
                                 device.title if device else "",
                                 lambda i=finding.id: session.go.emit("security", i)))
        if data.suggestions:
            a = data.suggestions[0][0]
            items.append(_notice(None, plural(len(data.suggestions), "{count} possible duplicate to confirm",
                                              "{count} possible duplicates to confirm"), "",
                                 lambda: (session.select(a), session.go.emit("devices", None))[0]))
        published, age = data.vulnerabilities
        if not published:
            items.append(
                _notice(
                    None,
                    _("No vulnerability data on this computer"),
                    _("Versions are not compared with the published CVE"),
                    lambda: session.go.emit("security", "data"), below=True,
                )
            )
        elif age is not None and age > STALE_DAYS:
            items.append(_notice(None, _("The vulnerability data is {days} days old", days=age), "",
                                 lambda: session.go.emit("security", "data"), below=True))
        if session.nmap_known and session.nmap is None:
            items.append(_notice(None, _("Nmap is not installed"), _("Versions and systems are less precise"),
                                 lambda: session.go.emit("settings", "tools"), below=True))
        for item in items or [Label(_("Nothing urgent."), tone="muted")]:
            self.attention.addWidget(item)

    def _recent(self) -> None:
        clear(self.recent)
        data = self.session.data
        for change in [c for c in data.changes if c.kind != "manual"][:7]:
            device = data.by_id.get(change.device_id or "")
            text = describe(change.kind, change.subject, change.before, change.after)
            self.recent.addWidget(_notice(None, device.title if device else "-", text, (
                lambda d=device: self.session.select(d.id)) if device else None, local_time(change.at)))
        if not data.changes:
            self.recent.addWidget(Label(_("No change recorded."), tone="muted"))

    def _networks(self) -> None:
        clear(self.networks)
        ws, data = self.session.ws, self.session.data
        assert ws is not None
        for entry in ws.scope().entries:
            if entry.excluded:
                continue
            inside = [d for d in data.devices if any(_inside(ip, entry.network) for ip in d.ips)]
            seen = sum(d.presence is Presence.OBSERVED for d in inside)
            last = next(
                (r for r in data.runs if r.finished_at and AddressSet.of(str(entry.network)) & r.probed), None
            )
            name = Label(str(entry.network))
            name.setMinimumWidth(170)
            text = plural(seen, "{count} device observed", "{count} devices observed")
            when = _("tested {date}", date=local_time(last.finished_at)) if last else _("never tested")
            content = row(name, Label(entry.label or "", tone="muted"), None, Label(text),
                          Label(when, tone="muted" if last else "warn"), gap=18)
            self.networks.addWidget(
                Entry(column(content), lambda n=str(entry.network): self._devices(f"network:{n}"))
            )


def _inside(ip: str, network: Any) -> bool:
    from ipaddress import ip_address
    found = ip_address(ip)
    return found.version == network.version and found in network


def _notice(mark: QWidget | None, text: str, detail: str, action: Callable[[], Any] | None,
            side: str = "", *, below: bool = False) -> QWidget:
    """One line of a list. A long detail goes `below`, so that it never cuts the text."""
    head = row(gap=7)
    if mark is not None:
        head.addWidget(mark)
    head.addWidget(Elided(text), 1)
    if detail and not below:
        head.addWidget(Elided(detail, tone="muted", natural=True))
    if side:
        head.addWidget(Label(side, tone="muted", size=-1))
    content = column(head, gap=1)
    if detail and below:
        content.addWidget(Elided(detail, tone="muted", size=-1))
    return Entry(content, action)
