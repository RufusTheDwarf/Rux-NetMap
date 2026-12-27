"""What a capture contains: protocols, conversations, delays and anomalies. Never the content of an exchange."""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from datetime import timedelta
from pathlib import Path
from typing import Any, NamedTuple

from PySide6.QtWidgets import QComboBox, QFileDialog, QLineEdit, QTabWidget, QWidget

from ruxnetmap.capture import live
from ruxnetmap.capture.analysis import analyse
from ruxnetmap.capture.model import Analysis, Conversation, Endpoint, Listener, Weight
from ruxnetmap.capture.observe import ARTIFACT, Kept, import_capture, stored_analysis
from ruxnetmap.core import words
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message, _, plural
from ruxnetmap.core.inventory import Device, sort_ip
from ruxnetmap.core.text import parse_iso
from ruxnetmap.storage.runs import Run
from ruxnetmap.ui.capture import CapturesDialog, RecordDialog
from ruxnetmap.ui.charts import Bar, Bars, Lines, Series, figure
from ruxnetmap.ui.instruments import Reading, block, board, strip
from ruxnetmap.ui.jobs import Job
from ruxnetmap.ui.page import Page
from ruxnetmap.ui.session import Session, local_time
from ruxnetmap.ui.steps import Fact
from ruxnetmap.ui.tables import Column, Table
from ruxnetmap.ui.widgets import Button, Empty, IconButton, Label, Notice, Pane, clear, column, line, row, scroll

STATES = {"open": N_("Opened"), "refused": N_("Refused"), "silent": N_("No answer"), "undecided": N_("Undecided"),
          "one-way": N_("One direction seen"), "running": N_("Already open")}
SHOWN = 9        # lines of a chart before the others are grouped


def _address(text: str) -> tuple[int, int]:
    try:
        return sort_ip(text)
    except ValueError:       # a card without an IP address
        return 9, 0


def _service(name: str, proto: str, port: int, guessed: bool) -> str:
    text = f"{proto}/{port}" if port else proto
    return f"{text} {name}{' ?' if guessed else ''}" if name and name != proto else text


def _errors(found: dict[str, int]) -> str:
    return ", ".join(f"{name} {count}" for name, count in sorted(found.items(), key=lambda e: -e[1]))


def _delay(value: float | None) -> str:
    return "" if value is None else words.milliseconds(value)


CONVERSATIONS = [
    Column("a", N_("Client"), lambda c: c.a, "text", 130, lambda c: _address(c.a)),
    Column("b", N_("Server"), lambda c: c.b, "text", 130, lambda c: _address(c.b)),
    Column("service", N_("Service"), lambda c: _service(c.service, c.proto, c.b_port, c.guessed), "text", 150,
           lambda c: (c.proto, c.b_port), tip=lambda c: _(
               "Usual use of this port. The content did not confirm it.") if c.guessed else ""),
    Column("name", N_("Name asked"), lambda c: c.name, "text", 170),
    Column("state", N_("State"), lambda c: _(STATES[c.state]) if c.state in STATES else "", "text", 128),
    Column("packets", N_("Packets"), lambda c: c.packets, "number", 80),
    Column("bytes", N_("Volume"), lambda c: str(words.volume(c.bytes)), "number", 84, lambda c: c.bytes),
    Column("seconds", N_("Duration"), lambda c: str(words.duration(c.seconds)), "number", 88, lambda c: c.seconds),
    Column("handshake", N_("Opening"), lambda c: _delay(c.handshake_ms), "number", 80,
           lambda c: c.handshake_ms or 0.0),
    Column("resent", N_("Sent again"), lambda c: c.resent or "", "number", 84, lambda c: c.resent),
    Column("resets", N_("Resets"), lambda c: c.resets or "", "number", 70, lambda c: c.resets, hidden=True),
    Column("start", N_("Start"), lambda c: f"{c.start:.3f} s", "number", 84, lambda c: c.start, hidden=True,
           muted=True),
]
LISTENERS = [
    Column("ip", N_("Server"), lambda s: s.ip, "text", 130, lambda s: _address(s.ip)),
    Column("service", N_("Service"), lambda s: _service(s.service, s.proto, s.port, s.guessed), "text", 150,
           lambda s: (s.port, s.proto)),
    Column("product", N_("Software"), lambda s: s.product, "text", 170),
    Column("names", N_("Names asked"), lambda s: ", ".join(s.names), "text", 220),
    Column("connections", N_("Connections"), lambda s: s.connections, "number", 92),
    Column("tls", N_("Encryption"), lambda s: ", ".join(s.versions), "text", 110),
    Column("until", N_("Certificate until"), lambda s: str(s.certificate.get("not_after") or "")[:10], "text", 118),
    Column("last", N_("Last seen"), lambda s: local_time(s.last), "text", 134, lambda s: s.last, muted=True),
]
SERVERS = [
    Column("ip", N_("DNS server"), lambda s: s.ip, "text", 140, lambda s: _address(s.ip)),
    Column("questions", N_("Questions"), lambda s: s.questions, "number", 82),
    Column("silent", N_("No answer"), lambda s: s.silent or "", "number", 82, lambda s: s.silent),
    Column("repeated", N_("Repeated"), lambda s: s.repeated or "", "number", 82, lambda s: s.repeated),
    Column("median", N_("Median"), lambda s: _delay(s.delay.median) if s.delay.count else "", "number", 82,
           lambda s: s.delay.median),
    Column("p95", N_("95 %"), lambda s: _delay(s.delay.p95) if s.delay.count else "", "number", 82,
           lambda s: s.delay.p95, tip=lambda _s: _("95 answers of 100 were faster.")),
    Column("errors", N_("Errors"), lambda s: _errors(s.errors), "text", 200),
]
NAMES = [
    Column("name", N_("Name"), lambda n: n.name, "text", 320),
    Column("questions", N_("Questions"), lambda n: n.questions, "number", 90),
    Column("errors", N_("Errors"), lambda n: _errors(n.errors), "text", 200),
]


class Note(NamedTuple):
    """One thing the local network said, whatever the protocol."""
    kind: str
    subject: str
    detail: str
    packets: int = 0
    ip: str = ""


LOCAL = [
    Column("kind", N_("Source"), lambda n: n.kind, "text", 200),
    Column("subject", N_("Subject"), lambda n: n.subject, "text", 230),
    Column("packets", N_("Packets"), lambda n: n.packets or "", "number", 80, lambda n: n.packets),
    Column("detail", N_("Details"), lambda n: n.detail, "text", 460),
]


def notes(found: Analysis) -> Iterator[Note]:
    """Neighbours, address distribution, address resolution, VLAN and errors in one list."""
    for n in found.neighbours:
        parts = [_("port {port}", port=n.port_title) if n.port_title else "", n.platform or n.model, n.system,
                 _("VLAN {vlan}", vlan=n.vlan) if n.vlan else "", ", ".join(n.addresses)]
        yield Note(_("{protocol} neighbour", protocol=n.protocol), n.title, ", ".join(filter(None, parts)), n.count,
                   next(iter(n.addresses), ""))
    for s in found.dhcp:
        parts = [_("mask {mask}", mask=s.mask) if s.mask else "",
                 _("gateway {gateway}", gateway=", ".join(s.gateways)) if s.gateways else "",
                 _("DNS {servers}", servers=", ".join(s.dns)) if s.dns else "",
                 _("lease of {duration}", duration=words.duration(s.lease)) if s.lease else "",
                 _("through a relay") if s.relayed else ""]
        yield Note(_("DHCP server"), s.ip, ", ".join(filter(None, parts)), s.offers + s.acks + s.naks, s.ip)
    for lease in found.leases:
        parts = [lease.name, lease.vendor, _("given by {server}", server=lease.server) if lease.server else "",
                 "" if lease.answered else _("no server answered"),
                 _("address already used: {ips}", ips=", ".join(lease.declined)) if lease.declined else ""]
        yield Note(
            _("DHCP client"),
            lease.ip or lease.mac,
            ", ".join(filter(None, [lease.mac if lease.ip else "", *parts])),
            lease.requests,
            lease.ip,
        )
    for claim in found.arp.claims:
        macs = ", ".join(claim.macs)
        yield Note(_("Address used by several cards"), claim.ip, _("{macs} at the same time", macs=macs)
                   if claim.together else _("{macs}, one after the other", macs=macs), 0, claim.ip)
    for request in found.arp.silent:
        yield Note(_("Address without answer"), request.ip, _("asked by {mac}", mac=request.by), request.count,
                   request.ip)
    for router in found.routers:
        parts = [plural(router.carried, "carries the packets of {count} other address",
                        "carries the packets of {count} other addresses") if router.carried else "",
                 _("announces itself as an IPv6 router") if router.announces else "", ", ".join(router.prefixes)]
        yield Note(_("Router"), ", ".join(router.ips) or router.mac, ", ".join(filter(None, parts)), 0,
                   next(iter(router.ips), ""))
    for vlan in found.vlans:
        yield Note(_("VLAN"), vlan.id, str(words.volume(vlan.bytes)), vlan.packets)
    for tree in found.trees:
        yield Note(_("Spanning tree"), _("VLAN {vlan}", vlan=tree.vlan) if tree.vlan else tree.version,
                   _("root {root}, priority {priority}", root=tree.root, priority=tree.priority), tree.changes)
    for error in found.icmp:
        parts = [str(Message(error.problem)), error.target and _("towards {target}", target=error.target),
                 f"{error.proto}/{error.port}" if error.port else error.proto,
                 _("next link limited to {mtu} bytes", mtu=error.mtu) if error.mtu else ""]
        yield Note(_("ICMP error"), error.by, ", ".join(filter(None, parts)), error.count, error.by)


class Traffic(Page):
    id, title, icon = "traffic", N_("Traffic"), "traffic"

    def __init__(self, session: Session):
        super().__init__(session)
        self.analysis: Analysis | None = None
        self._run = 0
        self._job: Job | None = None
        self._devices: dict[str, Device] = {}
        self.choice = QComboBox()
        self.choice.setMinimumWidth(320)
        self.choice.activated.connect(lambda _number: self._chosen())
        self.about = Label("", tone="muted")
        self.filter = QLineEdit()
        self.filter.setPlaceholderText(_("Filter the lists"))
        self.filter.setClearButtonEnabled(True)
        self.filter.setFixedWidth(230)
        self.filter.textChanged.connect(lambda _text: self._lists())
        self.stop = Button(_("End the capture"), self._stop, icon="stop", kind="danger")
        bar = Pane(row(self.choice, self.about, None, self.filter,
                       Button(_("Open…"), self._open, icon="open", tooltip=_("Open a capture file")),
                       Button(_("Record…"), self._record, icon="play", tooltip=_("Capture on this computer")),
                       IconButton("more", _("Recorded captures"), self._captures), margins=(16, 7, 12, 7), gap=8))
        self.activity = Label("")
        self.recording = Pane(row(self.activity, None, self.stop, margins=(16, 7, 12, 7), gap=10))
        self.recording.hide()
        go = self._go
        self.length = Reading(_("Duration"))
        self.packets = Reading(_("Packets"))
        self.volume = Reading(_("Volume"))
        self.addresses = Reading(_("Addresses"), lambda: go(2))
        self.connections = Reading(_("TCP connections"), lambda: go(1))
        self.resent = Reading(_("Sent again"), lambda: go(1))
        self.facts, self.notices = column(gap=0), column(gap=0)
        self.rate = Lines(_("Throughput"), unit=_("Mbit/s"), height=250)
        self.protocols = Bars(_("Volume by protocol"), label_width=120)
        self.talkers = Bars(_("Largest addresses"), label_width=150)
        self.sizes = Bars(_("Size of the packets"), label_width=120)
        overview = QWidget()
        overview.setLayout(column(
            self.notices,
            strip((self.length, self.packets, self.volume, self.addresses, self.connections, self.resent)), line(),
            board((Pane(column(self.facts, gap=0)), 2), (block(_("Throughput"), self.rate), 1),
                  (block(_("Volume by protocol"), self.protocols), 1),
                  (block(_("Largest addresses"), self.talkers), 1),
                  (block(_("Size of the packets"), self.sizes), 1)), None, gap=0))

        def table(name: str, columns: list[Column], key: Callable[[Any], Any], sort: str, empty: str,
                  ip: Callable[[Any], str], *, descending: bool = True) -> Table:
            found = Table(f"traffic-{name}", columns, key, session.prefs, sort=sort, descending=descending,
                          multiple=False, empty=empty)
            found.chosen.connect(lambda item: self._select(ip(item)) if item is not None else None)
            return found

        endpoints = [
            Column("ip", N_("Address"), lambda e: e.ip, "text", 150, lambda e: _address(e.ip)),
            Column("device", N_("Device"), lambda e: self._devices.get(e.ip), "device", 190,
                   lambda e: self._name(e.ip).casefold()),
            Column("name", N_("Name in the capture"), lambda e: e.name, "text", 170, tip=lambda e: "\n".join(
                f"{name}, {protocol}" for name, protocol in e.names.items())),
            Column("mac", N_("Hardware address"), lambda e: ", ".join(e.macs), "raw", 140),
            Column("sent", N_("Sent"), lambda e: str(words.volume(e.sent_bytes)), "number", 90,
                   lambda e: e.sent_bytes),
            Column("received", N_("Received"), lambda e: str(words.volume(e.received_bytes)), "number", 90,
                   lambda e: e.received_bytes),
            Column("packets", N_("Packets"), lambda e: e.sent + e.received, "number", 84),
            Column("last", N_("Last packet"), lambda e: local_time(e.last, seconds=True), "text", 140,
                   lambda e: e.last, muted=True)]
        self.conversations = table("conversations", CONVERSATIONS, lambda c: (c.proto, c.a, c.a_port, c.b, c.b_port,
                                                                              c.start), "bytes",
                                   N_("No conversation matches this text."), lambda c: c.b)
        self.endpoints = table("addresses", endpoints, lambda e: e.ip, "sent",
                               N_("No address matches this text."), lambda e: e.ip)
        self.listeners = table("servers", LISTENERS, lambda s: (s.ip, s.proto, s.port), "connections",
                               N_("No server answered in this capture."), lambda s: s.ip)
        self.servers = table("dns", SERVERS, lambda s: s.ip, "questions",
                             N_("No DNS question in this capture."), lambda s: s.ip)
        self.names = table("names", NAMES, lambda n: n.name, "questions", N_("No DNS question in this capture."),
                           lambda _n: "")
        self.local = table("local", LOCAL, lambda n: n, "kind", N_("Nothing of the local network was captured."),
                           lambda n: n.ip, descending=False)
        dns = QWidget()
        dns.setLayout(column(self.servers, line(), self.names, gap=0))
        self.tabs = QTabWidget()
        self.tabs.setDocumentMode(True)
        for page, title in ((scroll(overview), _("Overview")), (self.conversations, _("Conversations")),
                            (self.endpoints, _("Addresses")), (self.listeners, _("Servers")), (dns, _("Names")),
                            (self.local, _("Local network"))):
            self.tabs.addTab(page, title)
        self.body = Pane(column(bar, line(), self.tabs, gap=0))
        self.empty = Empty(_("No capture analysed"), _(
            "Open a file recorded by Wireshark, tcpdump or a router. Rux-NetMap measures the exchanges, the delays "
            "and the errors. The content of the exchanges is neither displayed nor kept."),
            Button(_("Open a capture…"), self._open, icon="open", kind="primary"),
            Button(_("Record a capture…"), self._record, icon="play"), icon="traffic")
        self.setLayout(column(self.recording, self.body, self.empty, gap=0))
        session.workspace_changed.connect(self._forget)

    def _forget(self) -> None:
        """The analysis belongs to the workspace that was open."""
        self._run, self.analysis = 0, None
        self._changed()

    def _go(self, tab: int) -> None:
        self.tabs.setCurrentIndex(tab)

    def _name(self, ip: str) -> str:
        device = self._devices.get(ip)
        return device.title if device is not None else ""

    def _select(self, ip: str) -> None:
        if device := self._devices.get(ip):
            self.session.select(device.id)

    # One analysis

    def show_analysis(self, found: Analysis | None) -> None:
        self.analysis = found
        self.body.setVisible(found is not None)
        self.empty.setVisible(found is None)
        if found is None:
            return
        self._devices = {a.ip: d for d in self.session.data.devices for a in d.current if a.ip}
        self.about.setText(", ".join(filter(None, (found.format, ", ".join(found.interfaces[:3]),
                                                   str(words.volume(found.size)) if found.size else ""))))
        self._strip(found)
        self._facts(found)
        self._charts(found)
        self._lists()

    def _strip(self, found: Analysis) -> None:
        seconds, tcp = found.seconds, found.tcp
        self.length.show_value(str(words.duration(seconds)), local_time(found.started, seconds=True))
        self.packets.show_value(figure(found.packets), _("{count} per second", count=round(found.packets / seconds))
                                if seconds else "")
        self.volume.show_value(str(words.volume(found.bytes)), _("{rate} on average", rate=words.throughput(
            found.bytes * 8 / seconds)) if seconds else "")
        count = sum(found.conversation_count.values())
        self.addresses.show_value(figure(found.endpoint_count), plural(count, "{count} conversation",
                                                                       "{count} conversations"))
        refused = [plural(tcp.refused, "{count} refused", "{count} refused") if tcp.refused else "",
                   plural(tcp.silent, "{count} without answer", "{count} without answer") if tcp.silent else ""]
        self.connections.show_value(figure(tcp.connections), ", ".join(filter(None, refused)) or _(
            "opening in {ms} ms (median)", ms=f"{tcp.handshake.median:.1f}") if tcp.connections else "",
            "warn" if tcp.silent or tcp.refused else "")
        share = 100 * tcp.resent / tcp.segments if tcp.segments else 0.0
        self.resent.show_value(f"{share:.2f} %" if tcp.segments else "-", _(
            "{resent} of {total} TCP segments", resent=tcp.resent, total=tcp.segments) if tcp.segments else "",
            "warn" if share >= 1 else "")

    def _facts(self, found: Analysis) -> None:
        clear(self.facts)
        clear(self.notices)
        for notice in found.notices:
            self.notices.addWidget(Notice(notice, "info"))
        for item in found.observations:
            check = item.weight is Weight.CHECK
            self.facts.addWidget(Fact(item.result, ("warning", "high") if check else ("info", "faint"),
                                      state=(_(item.weight.label), "warn" if check else "muted"),
                                      evidence=item.evidence, hypothesis=item.hypothesis, following=item.following))
        if not found.observations:
            self.facts.addWidget(Fact(_("Nothing unusual was measured in this capture."), ("check", "accent")))

    def _charts(self, found: Analysis) -> None:
        width = found.rate.width
        points: list[tuple[Any, float | None]] = []
        if found.started and width:
            start = parse_iso(found.started)
            fast = max(found.rate.bytes, default=0) * 8 / width >= 1e6
            self.rate.unit, scale = (_("Mbit/s"), 1e6) if fast else (_("kbit/s"), 1e3)
            points = [(start + timedelta(seconds=number * width), size * 8 / width / scale)
                      for number, size in enumerate(found.rate.bytes)]
        self.rate.show_series([Series(_("Throughput"), tuple(points))])
        shares = sorted(found.protocols, key=lambda s: -s.bytes)
        bars = [Bar(s.name + (" ?" if s.guessed else ""), s.bytes, text=str(words.volume(s.bytes)), detail=plural(
            s.packets, "{count} packet", "{count} packets")) for s in shares[:SHOWN]]
        if rest := shares[SHOWN:]:
            total = sum(s.bytes for s in rest)
            bars.append(
                Bar(_("Others"), total, text=str(words.volume(total)), detail=", ".join(s.name for s in rest))
            )
        self.protocols.show_bars(bars)
        largest = sorted(((e.sent_bytes + e.received_bytes, e) for e in found.endpoints), key=lambda x: -x[0])[
            :SHOWN
        ]
        self.talkers.show_bars(
            [
                Bar(
                    self._name(e.ip) or e.name or e.ip,
                    size,
                    text=str(words.volume(size)),
                    detail=e.ip,
                    action=lambda ip=e.ip: self._focus(ip),
                )
                for size, e in largest
            ]
        )
        self.sizes.show_bars([Bar(_("{low} to {high} bytes", low=s.low, high=s.high), s.packets)
                              for s in found.sizes])

    def _focus(self, ip: str) -> None:
        self.filter.setText(ip)
        self._go(1)
        self._select(ip)

    def _lists(self) -> None:
        found, wanted = self.analysis, self.filter.text().strip().casefold()
        if found is None:
            return

        def matching(items: Iterable[Any], texts: Callable[[Any], Iterable[str]]) -> list[Any]:
            return [i for i in items if not wanted or any(wanted in t.casefold() for t in texts(i))]

        def talk(c: Conversation) -> Iterable[str]:
            return c.a, c.b, _service(c.service, c.proto, c.b_port, False), c.name, self._name(c.a), self._name(c.b)

        def endpoint(e: Endpoint) -> Iterable[str]:
            return e.ip, *e.macs, *e.names, self._name(e.ip)

        def listener(s: Listener) -> Iterable[str]:
            return s.ip, _service(s.service, s.proto, s.port, False), s.product, *s.names, self._name(s.ip)
        lists = (
            (
                1,
                _("Conversations"),
                self.conversations,
                matching(found.conversations, talk),
                sum(found.conversation_count.values()),
            ),
            (2, _("Addresses"), self.endpoints, matching(found.endpoints, endpoint), found.endpoint_count),
            (3, _("Servers"), self.listeners, matching(found.listeners, listener), len(found.listeners)),
            (4, _("Names"), self.names, matching(found.dns_names, lambda n: (n.name,)), len(found.dns_names)),
            (
                5,
                _("Local network"),
                self.local,
                matching(notes(found), lambda n: (n.kind, n.subject, n.detail)),
                -1,
            ),
        )
        for tab, title, table, items, total in lists:
            table.set_rows(items)
            count = len(items) if wanted or total < 0 else total
            self.tabs.setTabText(tab, f"{title} {figure(count)}" if count else title)
        self.servers.set_rows(matching(found.dns, lambda s: (s.ip, self._name(s.ip))))

    # Files and live captures

    def _open(self) -> None:
        names, _kind = QFileDialog.getOpenFileNames(self, _("Open a capture"), "", (
            f"{_('Captures')} (*.pcap *.pcapng *.cap *.pcap.gz *.pcapng.gz);;{_('All files')} (*)"))
        for name in names:
            self._analyse(Path(name))

    def _analyse(self, path: Path) -> None:
        """The devices that spoke inside the perimeter enter the inventory. The demonstration only reads."""
        ws = self.session.ws

        def work(job: Job) -> Kept:
            if ws is None or ws.synthetic:
                return Kept(analyse(path, cancel=job.cancel, progress=job.report))
            return import_capture(ws, path, cancel=job.cancel, progress=job.report)
        self.session.start(_("Analysis of {name}", name=path.name), work, done=self._analysed)

    def _analysed(self, found: Kept) -> None:
        self._run = found.run_id or 0
        self.show_analysis(found.analysis)
        self._fill()
        self._go(0)
        for notice in found.notices:
            if notice not in found.analysis.notices:
                self.session.message.emit("info", notice)
        if found.run_id:
            self.session.refresh()

    def _record(self) -> None:
        ws = self.session.ws
        if ws is None or ws.synthetic:
            self.session.message.emit(
                "warn", _("Open a workspace of your own first. The captures are kept with it.")
            )
            return
        if self._job is not None:
            return
        self.session.read_interfaces()
        try:
            tool = live.detect()
        except RuxError as exc:
            self.session.message.emit("warn", exc.message)
            return
        dialog = RecordDialog(self.session, tool, self.window())
        if not dialog.exec() or dialog.plan is None:
            return
        plan = dialog.plan

        def work(job: Job) -> live.Stored:
            def told(seconds: float, size: int) -> None:
                job.report(Message.of("{interface}, {duration}, {volume}", interface=plan.interface.title,
                                      duration=words.duration(round(seconds)), volume=words.volume(size)),
                           min(1.0, seconds / plan.seconds))

            return live.record(ws, plan, tool=tool, cancel=job.cancel, progress=told)
        job = self._job = self.session.start(_("Capture"), work, done=self._recorded)
        job.progress.connect(lambda text, _part: self.activity.setText(_("Capture on {link}", link=str(text))))
        job.finished.connect(self._ended)
        self.activity.setText(_("The capture starts"))
        self.recording.show()

    def _recorded(self, stored: live.Stored) -> None:
        if stored.files:
            self._analyse(stored.files[0])

    def _ended(self) -> None:
        self._job = None
        self.recording.hide()

    def _stop(self) -> None:
        """What was captured until now is kept and analysed."""
        if self._job is not None:
            self._job.stop()

    def _captures(self) -> None:
        if self.session.ws is not None:
            CapturesDialog(self.session.ws, self.session, self._analyse, self.window()).exec()

    # The analyses of the workspace

    def _known(self) -> list[Run]:
        return [r for r in self.session.data.runs if r.kind == "import" and r.options.get("format") == ARTIFACT]

    def _chosen(self) -> None:
        ws, run = self.session.ws, self.choice.currentData()
        if ws is None or not run or run == self._run:
            return
        self._run = run
        self.session.start(_("Reading the analysis"), lambda _job: stored_analysis(ws, run),
                           done=lambda found: self.show_analysis(found) if self._run == run else None, quiet=True)

    def _fill(self) -> list[Run]:
        """The analyses of this workspace, after the one on screen when it was only read."""
        known = self._known()
        self.choice.blockSignals(True)
        self.choice.clear()
        if self.analysis is not None and not self._run:
            self.choice.addItem(_("{name}, not kept", name=self.analysis.file), 0)
        for run in known:
            self.choice.addItem(f"{local_time(run.started_at)}  {run.label}", run.id)
        self.choice.setCurrentIndex(max(0, self.choice.findData(self._run)))
        self.choice.blockSignals(False)
        return known

    def refresh(self) -> None:
        if self._run and self._run not in {r.id for r in self._known()} and self.session.data.loaded_at:
            self._run, self.analysis = 0, None       # another workspace, or a run that was deleted
        known = self._fill()
        self.show_analysis(self.analysis)
        if self.analysis is None and known:
            self._chosen()

    def receive(self, argument: Any) -> None:
        if argument == "open":
            self._open()
        elif argument == "record":
            self._record()
        elif isinstance(argument, int):
            self.choice.setCurrentIndex(self.choice.findData(argument))
            self._chosen()
