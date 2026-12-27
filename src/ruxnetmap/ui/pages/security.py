"""Findings, published vulnerabilities, policies of the site and the public data they rely on."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from PySide6.QtCore import Qt, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QLineEdit,
    QMenu,
    QMessageBox,
    QSplitter,
    QTabWidget,
    QWidget,
)

from ruxnetmap.audit.policy import KINDS, Policy, PolicyError
from ruxnetmap.audit.rules import KIND_LABELS, RULES, evidence, message
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.inventory import Device
from ruxnetmap.core.model import Severity
from ruxnetmap.storage.findings import Finding, Status
from ruxnetmap.ui import icons
from ruxnetmap.ui.dialogs import Dialog
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.panel import level_mark
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import (
    Button,
    Choices,
    KeyValues,
    Label,
    Notice,
    Pane,
    clear,
    column,
    heading,
    line,
    row,
    scroll,
)
from ruxnetmap.vuln.database import STALE_DAYS, Feed, VulnDB
from ruxnetmap.vuln.feeds import Source, import_file, sources, update

CERTIFICATES = ("tls-expired", "tls-expiring", "tls-future")


@dataclass(frozen=True, slots=True)
class Program:
    """The vulnerabilities that name one program of one device."""
    device: Device | None
    product: str
    findings: tuple[Finding, ...]

    @property
    def key(self) -> tuple[str, str]:
        return (self.device.id if self.device else "", self.product)

    @property
    def worst(self) -> Severity:
        return max((f.severity for f in self.findings), key=lambda s: s.rank)

    @property
    def exploited(self) -> int:
        return sum(1 if f.params.get("kev") else len(f.params.get("exploited") or ()) for f in self.findings)

    @property
    def count(self) -> int:
        return sum(int(f.params.get("count") or 1) for f in self.findings)

    @property
    def likely(self) -> float:
        return max((float(f.params.get("epss") or 0) for f in self.findings), default=0.0)


class Security(Page):
    id, title, icon = "security", N_("Security"), "security"

    def __init__(self, session: Session):
        super().__init__(session)
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for build, text in ((self._findings, _("Findings")), (self._programs, _("Vulnerabilities")),
                            (self._policies, _("Policies")), (self._data, _("Public data"))):
            self.tabs.addTab(build(), text)
        self.setLayout(column(Pane(column(self.tabs)), gap=0))
        self._read_feeds()

    # Findings

    def _findings(self) -> QWidget:
        self.scope = Choices([("open", _("To treat")), ("closed", _("Treated")), ("all", _("All"))])
        self.scope.changed.connect(lambda _key: self._list())
        self.kind = QComboBox()
        self.kind.addItem(_("All kinds"), "")
        for key, text in KIND_LABELS.items():
            if key != "vulnerability":
                self.kind.addItem(_(text), key)
        self.kind.activated.connect(lambda _i: self._list())
        self.severity = QComboBox()
        self.severity.addItem(_("All severities"), "")
        for value in Severity:
            self.severity.addItem(_(value.label), str(value))
        self.severity.activated.connect(lambda _i: self._list())
        self.count = Label("", tone="muted")
        device = self.session
        self.table = Table("findings", [
            Column("severity", N_("Severity"), lambda f: f.severity, "severity", 122, lambda f: -f.severity.rank),
            Column("title", N_("Finding"), message, "text", 360),
            Column("device", N_("Device"), lambda f: device.data.by_id.get(f.device_id or ""), "device", 190),
            Column("service", N_("Service"), lambda f: f.service, "text", 84),
            Column("level", N_("Confidence"), lambda f: f.level, "level", 146, lambda f: f.score),
            Column("status", N_("State"), lambda f: _(f.status.label), "text", 128),
            Column("kind", N_("Kind"), lambda f: _(KIND_LABELS[f.kind]), "text", 110, hidden=True, muted=True),
            Column("first", N_("First seen"), lambda f: local_time(f.first_seen), "text", 134,
                   lambda f: f.first_seen, muted=True)],
            lambda f: f.id, self.session.prefs, sort="severity", menu=self._menu,
            empty=N_("Nothing to treat with these choices."))
        self.table.chosen.connect(self._chosen)
        self.about = column(margins=(20, 14, 20, 16), gap=4)
        area = QWidget()
        area.setLayout(self.about)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(1)
        split.setChildrenCollapsible(False)
        split.addWidget(self.table)
        split.addWidget(scroll(area))
        split.setSizes([380, 330])
        found = QWidget()
        found.setLayout(column(row(self.scope, self.kind, self.severity, self.count, None,
                                   Button(_("Evaluate again"), lambda: self.session.change(lambda _ws: None,
                                                                                           evaluate=True),
                                          icon="refresh"), margins=(16, 9, 12, 9), gap=8), line(), split, gap=0))
        return found

    def _list(self) -> None:
        scope, kind, severity = self.scope.current, self.kind.currentData(), self.severity.currentData()
        rows = [f for f in self.session.data.findings if f.kind != "vulnerability"
                and (scope == "all" or f.status.open == (scope == "open")) and (not kind or f.kind == kind)
                and (not severity or str(f.severity) == severity)]
        self.table.set_rows(rows)
        self.count.setText(plural(len(rows), "{count} finding", "{count} findings"))
        if self.table.current() is None and self.table.rows:
            # The device already in the panel keeps its place, otherwise the most severe finding comes first.
            here = [f for f in self.table.rows if f.device_id == self.session.selected]
            first = (here or self.table.rows)[0]
            self.table.select(self.table.model_.key(first))
            if first.device_id:
                self.session.select(first.device_id)
        self._show(self.table.current())

    def _chosen(self, finding: Finding | None) -> None:
        if finding is not None and finding.device_id:
            self.session.select(finding.device_id)
        self._show(finding)

    def _show(self, finding: Finding | None) -> None:
        clear(self.about)
        if finding is None:
            self.about.addWidget(
                Label(
                    _("Choose a finding to read what was observed, why it matters and what to do."),
                    tone="muted",
                    wrap=True,
                )
            )
            self.about.addStretch(1)
            return
        for item in self._sheet(finding):
            if isinstance(item, int):
                self.about.addSpacing(item)
            elif isinstance(item, QWidget):
                self.about.addWidget(item)
            else:
                self.about.addLayout(item)
        self.about.addStretch(1)

    def _sheet(self, finding: Finding) -> list[Any]:
        """Facts, interpretation and advice are three separate blocks."""
        device = self.session.data.by_id.get(finding.device_id or "")
        where = " ".join(p for p in (device.title if device else "", device.ip if device else "",
                                     finding.service) if p)
        state = QComboBox()
        for status in Status:
            state.addItem(_(status.label), status)
        state.setCurrentIndex(list(Status).index(finding.status))
        note = QLineEdit(finding.note)
        note.setPlaceholderText(_("Reason or reference of the decision"))
        note.setMaxLength(1000)
        save = Button(_("Save"), lambda: self._treat([finding], state.currentData(), note.text()), kind="primary")
        items: list[Any] = [
            row(heading(message(finding), 2.5), None, level_mark(finding.level), gap=8),
            Label(
                f"{_(finding.severity.label)}, {_(KIND_LABELS[finding.kind])}, {where}", tone="muted", select=True
            ),
            8,
            heading(_("Observed"), 0.5),
        ]
        items += [Label(text, wrap=True, select=True) for text in evidence(finding)] or [Label("-")]
        for part, title in (("meaning", _("What it means")), ("impact", _("Possible impact")),
                            ("fix", _("Recommendation"))):
            if text := message(finding, part):
                items += [8, heading(title, 0.5), Label(text, wrap=True, select=True)]
        rule = RULES.get(finding.rule)
        links = [str(finding.params["reference"])] if finding.params.get("reference") else []
        links += [r.format(**finding.params) if "{" in r else r for r in (rule.references if rule else ())]
        if links:
            items += [8, heading(_("References"), 0.5)]
            items += [Button(url, lambda u=url: QDesktopServices.openUrl(QUrl(u)), kind="link") for url in links[:6]
                      if url.startswith("https://")]
        items += [10, heading(_("Treatment"), 0.5), row(state, note, save, gap=8)]
        ws = self.session.ws
        for event in ws.findings.events(finding.id) if ws is not None else ():
            who = _("Operator") if event.actor == "operator" else _("Rux-NetMap")
            change = (
                f"{_(Status(event.before).label)}, {_('then')} {_(Status(event.after).label)}"
                if event.before
                else _(Status(event.after).label)
            )
            items.append(
                Label(
                    f"{local_time(event.at)}  {who}: {change}" + (f" ({event.note})" if event.note else ""),
                    tone="muted",
                    size=-1,
                    wrap=True,
                )
            )
        return items

    def _treat(self, findings: list[Finding], status: Status, note: str = "") -> None:
        self.session.change(lambda ws: [ws.findings.set_status(f.id, status, note) for f in findings])

    def _menu(self, rows: list[Any], menu: QMenu) -> None:
        for status in Status:
            menu.addAction(_(status.label), lambda s=status: self._treat(rows, s))
        rule = rows[0].rule
        if len({f.rule for f in rows}) == 1 and rule in RULES:
            menu.addSeparator()
            menu.addAction(_("Stop evaluating this rule in this workspace…"), lambda: self._disable(rule))

    def _disable(self, rule: str) -> None:
        answer = QMessageBox.question(self, _("Stop evaluating this rule"), _(
            "Its findings are resolved and it is no longer evaluated in this workspace. The settings can bring it "
            "back."))
        ws = self.session.ws
        if answer == QMessageBox.StandardButton.Yes and ws is not None:
            disabled = sorted({*ws.setting("audit_disabled"), rule})
            self.session.change(lambda w: w.set_setting("audit_disabled", disabled), evaluate=True)

    # Vulnerabilities

    def _programs(self) -> QWidget:
        self.programs = Table(
            "programs",
            [
                Column("severity", N_("Worst"), lambda p: p.worst, "severity", 122, lambda p: -p.worst.rank),
                Column("product", N_("Program"), lambda p: p.product, "text", 210),
                Column("device", N_("Device"), lambda p: p.device, "device", 190),
                Column("count", N_("CVE"), lambda p: p.count, "number", 60, lambda p: p.count),
                Column(
                    "exploited",
                    N_("Exploited"),
                    lambda p: p.exploited or None,
                    "number",
                    86,
                    lambda p: p.exploited,
                    lambda p: _("Listed by the CISA as exploited in real attacks"),
                ),
                Column(
                    "epss",
                    N_("Highest EPSS"),
                    lambda p: f"{100 * p.likely:.1f} %" if p.likely else "",
                    "number",
                    104,
                    lambda p: p.likely,
                    lambda p: _("Estimated probability of an exploitation in the next 30 days"),
                ),
            ],
            lambda p: p.key,
            self.session.prefs,
            sort="severity",
            multiple=False,
            empty=N_("No published vulnerability matches the versions seen."),
        )
        self.programs.chosen.connect(self._program)
        self.cves = Table(
            "cves",
            [
                Column("cve", N_("CVE"), lambda f: f.params.get("cve", ""), "text", 128),
                Column(
                    "severity", N_("Severity"), lambda f: f.severity, "severity", 122, lambda f: -f.severity.rank
                ),
                Column(
                    "cvss",
                    N_("CVSS"),
                    lambda f: f"{f.params['cvss']:.1f}" if f.params.get("cvss") else "",
                    "number",
                    58,
                    lambda f: f.params.get("cvss"),
                    lambda f: f"CVSS {f.params.get('cvss_version') or '-'}",
                ),
                Column(
                    "epss",
                    N_("EPSS"),
                    lambda f: f"{100 * f.params['epss']:.1f} %" if f.params.get("epss") else "",
                    "number",
                    64,
                    lambda f: f.params.get("epss"),
                ),
                Column("kev", N_("Exploited since"), lambda f: f.params.get("kev") or "", "text", 112),
                Column("level", N_("Confidence"), lambda f: f.level, "level", 146, lambda f: f.score),
                Column("status", N_("State"), lambda f: _(f.status.label), "text", 120),
                Column(
                    "text", N_("Description"), lambda f: f.params.get("description") or "", "text", 420, muted=True
                ),
            ],
            lambda f: f.id,
            self.session.prefs,
            sort="severity",
            menu=self._menu,
        )
        self.cves.chosen.connect(self._cve)
        self.vulnerability = column(margins=(20, 12, 20, 14), gap=4)
        area = QWidget()
        area.setLayout(self.vulnerability)
        split = QSplitter(Qt.Orientation.Vertical)
        split.setHandleWidth(1)
        split.setChildrenCollapsible(False)
        for widget in (self.programs, self.cves, scroll(area)):
            split.addWidget(widget)
        split.setSizes([210, 260, 230])
        self.data_state = Notice("", "info", (_("Public data"), lambda: self.tabs.setCurrentIndex(3)))
        found = QWidget()
        found.setLayout(column(self.data_state, Notice(_(
            "A program announces a version, and a public list says that this version is concerned. Nothing was "
            "tested: a correction may already be installed."), "info"), split, gap=0))
        return found

    def _group(self) -> None:
        groups: dict[tuple[str, str], list[Finding]] = defaultdict(list)
        for finding in self.session.data.findings:
            if finding.kind == "vulnerability" and finding.status.open:
                groups[finding.device_id or "", str(finding.params.get("product", ""))].append(finding)
        self.programs.set_rows(Program(self.session.data.by_id.get(device), product, tuple(found))
                               for (device, product), found in groups.items())
        published, age = self.session.data.vulnerabilities
        text = _("No vulnerability data on this computer. Versions are not compared.") if not published else \
            _("Data published on {date}, {days} days ago.", date=published[:10], days=age or 0)
        self.data_state.label.setText(text)
        self.data_state.setVisible(not published or (age or 0) > STALE_DAYS)
        self._program(self.programs.current())

    def _program(self, program: Program | None) -> None:
        self.cves.set_rows(program.findings if program is not None else ())
        if program is not None and program.device is not None:
            self.session.select(program.device.id)
        self._cve(self.cves.current())

    def _cve(self, finding: Finding | None) -> None:
        clear(self.vulnerability)
        if finding is None:
            self.vulnerability.addWidget(Label(_("Choose a program, then a vulnerability."), tone="muted"))
        else:
            params = finding.params
            self.vulnerability.addLayout(row(heading(message(finding), 1.5), None, level_mark(finding.level)))
            dates = ", ".join(p for p in (
                _("published on {date}", date=params["published"]) if params.get("published") else "",
                _("modified on {date}", date=params["modified"]) if params.get("modified") else "",
                _("corrected in {version}", version=params["fixed"]) if params.get("fixed") else "",
                _("only with {condition}", condition=params["condition"]) if params.get("condition") else "") if p)
            for text, tone in ((message(finding, "meaning"), ""), (dates, "muted"), *((t, "") for t in
                                                                                     evidence(finding)),
                               (message(finding, "impact"), "muted"), (message(finding, "fix"), "")):
                if text:
                    self.vulnerability.addWidget(Label(text, tone=tone, wrap=True, select=True))
            links = [str(params.get("reference") or ""), f"https://nvd.nist.gov/vuln/detail/{params.get('cve')}"
                     if params.get("cve") else ""]
            for url in dict.fromkeys(u for u in links if u.startswith("https://")):
                self.vulnerability.addWidget(
                    Button(url, lambda u=url: QDesktopServices.openUrl(QUrl(u)), kind="link")
                )
        self.vulnerability.addStretch(1)

    # Policies

    def _policies(self) -> QWidget:
        self.rules = Table(
            "policies",
            [
                Column("name", N_("Policy"), lambda p: p.name, "text", 240),
                Column("kind", N_("Expectation"), lambda p: _(KINDS[p.kind]), "text", 380),
                Column(
                    "severity", N_("Severity"), lambda p: p.severity, "severity", 122, lambda p: -p.severity.rank
                ),
                Column("state", N_("State"), lambda p: _("Active") if p.enabled else _("Paused"), "text", 90),
                Column("open", N_("Differences"), lambda p: self._against(p) or None, "number", 96),
            ],
            lambda p: p.name,
            self.session.prefs,
            sort="name",
            multiple=False,
            menu=self._policy_menu,
            empty=N_(
                "No policy yet. A policy says what you expect, for example that databases are reachable from the "
                "server network only. Each scan then reports the differences."
            ),
        )
        self.rules.opened.connect(self._edit_policy)
        found = QWidget()
        found.setLayout(column(row(Label(_("What you expect from this network, checked after each scan."),
                                         tone="muted"), None,
                                   Button(_("New policy…"), lambda: self._edit_policy(None), icon="add"),
                                   margins=(16, 9, 12, 9)), line(), self.rules, gap=0))
        return found

    def _against(self, policy: Policy) -> int:
        return sum(f.params.get("policy") == policy.name and f.status.open for f in self.session.data.findings)

    def _load_policies(self) -> None:
        rows = []
        ws = self.session.ws
        for _number, name, definition, enabled in ws.policies() if ws is not None else ():
            try:
                rows.append(Policy.load(name, definition, enabled))
            except PolicyError as exc:
                self.session.message.emit(
                    "warn",
                    Message.of("The policy {name} cannot be read: {problem}", name=name, problem=exc.message),
                )
        self.rules.set_rows(rows)

    def _policy_menu(self, rows: list[Any], menu: QMenu) -> None:
        policy = rows[0]
        menu.addAction(icons.icon("edit", size=16), _("Change…"), lambda: self._edit_policy(policy))
        menu.addAction(_("Pause") if policy.enabled else _("Activate"), lambda: self.session.change(
            lambda ws: ws.save_policy(policy.name, policy.dump(), enabled=not policy.enabled), evaluate=True))
        menu.addAction(icons.icon("delete", size=16), _("Delete"), lambda: self.session.change(
            lambda ws: ws.delete_policy(policy.name), evaluate=True))

    def _edit_policy(self, policy: Policy | None) -> None:
        dialog = PolicyDialog(policy, self)
        if dialog.exec() and dialog.found is not None:
            made = dialog.found

            def save(ws: Any) -> None:
                if policy is not None and policy.name != made.name:
                    ws.delete_policy(policy.name)
                ws.save_policy(made.name, made.dump(), enabled=made.enabled)
            self.session.change(save, evaluate=True)

    # Public data

    def _data(self) -> QWidget:
        self.feeds: dict[str, Feed] = {}
        self.sources = Table("feeds", [
            Column("title", N_("Source"), lambda s: _(s.title), "text", 320),
            Column("date", N_("Published"), lambda s: self._feed(s, "published")[:10], "text", 104),
            Column("imported", N_("Imported"), lambda s: local_time(self._feed(s, "imported")), "text", 130),
            Column("records", N_("Records"), lambda s: self.feeds[s.name].records if s.name in self.feeds else None,
                   "number", 86),
            Column("size", N_("Download"), lambda s: s.size, "text", 90, muted=True),
            Column("url", N_("Address"), lambda s: s.mirror if self.mirror.isChecked() and s.mirror else s.url,
                   "text", 420, muted=True)],
            lambda s: s.name, self.session.prefs)
        self.mirror = QCheckBox(_("Use the public mirrors on GitHub"))
        self.mirror.setChecked(self.session.prefs["mirror"])
        self.mirror.toggled.connect(self._mirrored)
        self.download = Button(_("Download the selection…"), self._download, icon="import", kind="primary")
        self.progress = Label("", tone="muted")
        self.schedule = QComboBox()
        for days, text in ((0, _("Never")), (1, _("Every day")), (7, _("Every week"))):
            self.schedule.addItem(text, days)
        self.schedule.setCurrentIndex(max(0, self.schedule.findData(self.session.prefs["vulnerability_updates"])))
        self.schedule.activated.connect(self._scheduled)
        found = QWidget()
        found.setLayout(
            column(
                column(
                    Label(
                        _(
                            "The versions seen on the network are compared with these lists on this computer. "
                            "Nothing about your network is sent, and nothing is downloaded unless you ask for it."
                        ),
                        wrap=True,
                    ),
                    row(
                        self.download,
                        Button(_("Import a file…"), self._import, icon="open"),
                        self.mirror,
                        None,
                        Label(_("Update by itself"), tone="muted"),
                        self.schedule,
                        gap=8,
                    ),
                    self.progress,
                    margins=(16, 12, 16, 10),
                    gap=8,
                ),
                line(),
                self.sources,
                gap=0,
            )
        )
        return found

    def _feed(self, source: Source, name: str) -> str:
        feed = self.feeds.get(source.name)
        return str(getattr(feed, name)) if feed is not None else ""

    def _scheduled(self, _number: int) -> None:
        self.session.prefs["vulnerability_updates"] = self.schedule.currentData()
        self.session.update_lists()

    def _mirrored(self, on: bool) -> None:
        self.session.prefs["mirror"] = on
        self.sources.viewport().update()

    def _read_feeds(self) -> None:
        try:
            database = VulnDB.existing()
        except RuxError as exc:
            self.session.message.emit("warn", exc.message)
            database = None
        self.feeds = {f.name: f for f in database.feeds()} if database is not None else {}
        if database is not None:
            database.close()
        self.sources.set_rows(sources())

    def _download(self) -> None:
        chosen = self.sources.selected() or [s for s in sources() if not s.optional]
        names = "\n".join(f"{_(s.title)}  {s.size}" for s in chosen[:12]) + ("\n…" if len(chosen) > 12 else "")
        answer = QMessageBox.question(self, _("Download public data"), plural(
            len(chosen), "Download {count} public list from its publisher?",
            "Download {count} public lists from their publishers?") + "\n\n" + names)
        if answer != QMessageBox.StandardButton.Yes:
            return
        mirror = self.mirror.isChecked()

        def work(job: Job) -> list[tuple[Source, int | None, str]]:
            vulns = VulnDB()
            try:
                return update(vulns, chosen, mirror=mirror, cancel=job.cancel,
                              progress=lambda text, part: job.report(text, -1.0 if part is None else part))
            finally:
                vulns.close()
        self._follow(self.session.start(_("Vulnerability data"), work, done=self._downloaded))

    def _follow(self, job: Job) -> None:
        self.download.setEnabled(False)
        job.progress.connect(lambda text, part: self.progress.setText(
            f"{text} {100 * part:.0f} %" if part >= 0 else str(text)))
        job.finished.connect(lambda: (self.download.setEnabled(True), self._read_feeds()))

    def _downloaded(self, results: list[tuple[Source, int | None, str]]) -> None:
        problems = [f"{_(source.title)}: {error}" for source, count, error in results if count is None]
        self.progress.setText(_("{done} of {total} lists are up to date.", done=len(results) - len(problems),
                                total=len(results)))
        for problem in problems[:3]:
            self.session.message.emit("alert", problem)
        self.session.change(lambda _ws: None, evaluate=True)

    def _import(self) -> None:
        names, _kind = QFileDialog.getOpenFileNames(self, _("Import vulnerability data"), "", _(
            "Published lists") + " (*.json *.gz *.xz *.bz2 *.zip *.csv)")
        if not names:
            return

        def work(job: Job) -> int:
            vulns = VulnDB()
            try:
                return sum(import_file(vulns, Path(n), cancel=job.cancel, progress=lambda text, part: job.report(
                    text, -1.0 if part is None else part)) for n in names)
            finally:
                vulns.close()

        def done(count: int) -> None:
            self.progress.setText(plural(count, "{count} record imported.", "{count} records imported."))
            self.session.change(lambda _ws: None, evaluate=True)
        self._follow(self.session.start(_("Vulnerability data"), work, done=done))

    # Page

    def refresh(self) -> None:
        self._list()
        self._group()
        self._load_policies()

    def receive(self, argument: Any) -> None:
        text = str(argument)
        if text in ("policies", "data"):
            self.tabs.setCurrentIndex(2 if text == "policies" else 3)
            return
        finding = next((f for f in self.session.data.findings if f.id == text), None)
        if finding is not None and finding.kind == "vulnerability":
            self.tabs.setCurrentIndex(1)
            self.programs.select((finding.device_id or "", str(finding.params.get("product", ""))))
            self._program(self.programs.current())
            self.cves.select(finding.id)
            self._cve(finding)
            return
        self.tabs.setCurrentIndex(0)
        self.kind.setCurrentIndex(0)
        self.severity.setCurrentIndex(max(0, self.severity.findData(text.removeprefix("severity:"))))
        self.scope.choose("open" if finding is None or finding.status.open else "all")
        self._list()
        if text == "certificates":
            finding = next((f for f in self.table.rows if f.rule in CERTIFICATES), None)
        if finding is not None:
            self.table.select(finding.id)
            self._chosen(finding)


class PolicyDialog(Dialog):
    """A policy is a choice of devices and one expectation about them."""

    def __init__(self, policy: Policy | None, parent: QWidget | None = None):
        super().__init__(_("Policy"), parent, _("Save"), width=640)
        self.found: Policy | None = None
        self.name = QLineEdit(policy.name if policy else "")
        self.name.setMaxLength(120)
        self.name.setPlaceholderText(_("Databases only from the server network"))
        self.kind = QComboBox()
        for key, text in KINDS.items():
            self.kind.addItem(_(text), key)
        self.kind.setCurrentIndex(max(0, self.kind.findData(policy.kind if policy else "access")))
        self.kind.currentIndexChanged.connect(self._fields)
        self.boxes: dict[str, QLineEdit] = {}
        for key, example in (("devices", _("All, or a search such as type:server tag:accounting")),
                             ("services", "service:mysql  service:postgresql"),
                             ("networks", "192.168.60.0/24, 10.20.0.0/16"),
                             ("ports", "tcp/443, udp/161, tcp/8000-8100"), ("product", "OpenSSH"),
                             ("minimum", "9.6")):
            value = getattr(policy, key) if policy else ""
            box = QLineEdit(", ".join(value) if isinstance(value, list) else value)
            box.setPlaceholderText(example)
            self.boxes[key] = box
        self.severity = QComboBox()
        for level in Severity:
            self.severity.addItem(_(level.label), level)
        self.severity.setCurrentIndex(list(Severity).index(policy.severity if policy else Severity.MEDIUM))
        self.active = QCheckBox(_("Check this policy after each scan"))
        self.active.setChecked(policy.enabled if policy else True)
        self.form = KeyValues(width=140)
        self.body.addWidget(self.form)
        self.body.addWidget(self.active)
        self._fields()

    USES = {"access": ("services", "networks"), "ports": ("ports",), "forbidden": ("services",),
            "segment": ("networks",), "version": ("product", "minimum")}
    TITLES = {
        "devices": N_("Devices"),
        "services": N_("Services"),
        "networks": N_("Networks"),
        "ports": N_("Ports"),
        "product": N_("Product"),
        "minimum": N_("Minimum version"),
    }

    def _fields(self) -> None:
        """Only the fields that this expectation uses."""
        for widget in (self.name, self.kind, self.severity, *self.boxes.values()):
            widget.setParent(None)
        shown = ("devices", *self.USES[self.kind.currentData()])
        self.form.show_pairs([(_("Name"), self.name), (_("Expectation"), self.kind),
                              *((_(self.TITLES[k]), self.boxes[k]) for k in shown), (_("Severity"), self.severity)])
        for widget in (self.name, self.kind, self.severity, *(self.boxes[k] for k in shown)):
            widget.show()

    def accept(self) -> None:
        kind = self.kind.currentData()
        used = {"devices", *self.USES[kind]}
        values = {k: b.text().strip() for k, b in self.boxes.items() if k in used and b.text().strip()}
        data: dict[str, Any] = {
            k: [p.strip() for p in v.split(",") if p.strip()] if k in ("networks", "ports") else v
            for k, v in values.items()
        }
        try:
            self.found = Policy.load(self.name.text().strip(), {"kind": kind, "severity": str(
                self.severity.currentData()), **data}, self.active.isChecked())
        except RuxError as exc:
            self.fail(exc)
            return
        super().accept()
