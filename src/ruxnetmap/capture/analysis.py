"""One pass over the packets of a capture, within a bounded memory.

Every table has a limit. Beyond it the packets are still counted in the totals, and the operator is told. The
conversations that stay silent for the longest time are closed first, so the totals stay exact.
"""
from __future__ import annotations

import heapq
import struct
import time as clock
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from itertools import count, islice
from pathlib import Path

from ruxnetmap.capture import dissect, flows
from ruxnetmap.capture.dissect import ICMP, ICMP6, PLACE, TCP, UDP, UNREADABLE, address, hardware
from ruxnetmap.capture.files import SECOND, Capture, opened
from ruxnetmap.capture.flows import MILLISECOND, Flow, Side, reopened, segment
from ruxnetmap.capture.model import Analysis, Conversation, Endpoint, IcmpError, Listener, Share, Size, Vlan
from ruxnetmap.capture.naming import Naming
from ruxnetmap.capture.neighbourhood import MAX_ADDRESSES, Neighbourhood
from ruxnetmap.capture.remarks import counted, remarks
from ruxnetmap.capture.sessions import Sessions
from ruxnetmap.capture.tables import LISTED, Limits, Series, Table, Timeline, date, local
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.tasks import Cancel

Progress = Callable[[Message, float], None]

MAX_FLOWS = 50_000                  # conversations followed at the same time
MAX_LISTENERS = 20_000
MAX_SHARES = 500                    # protocols
LISTED_ADDRESSES = 5_000            # the ones of the site first
TROUBLED = 500                      # smaller conversations listed for their problems
BATCH = 1_024                       # packets between two looks at the operator
JUMBO = 1_519
SIZES = (64, 128, 256, 512, 1024, JUMBO)
PATIENCE = SECOND                   # an answer to an opening that takes longer is a missing one
_PORTS = struct.Struct("!HH").unpack
_SEGMENT = struct.Struct("!IIHH").unpack_from
_PORTED = frozenset({TCP, UDP})
_COUNTED = ("segments", "resent", "disordered", "missing", "keepalives", "resets", "zero_windows")


@dataclass(slots=True, eq=False)
class Host:
    """Totals of one address, from the conversations that are closed."""
    sent: int = 0
    received: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    first: int = 0
    last: int = 0
    ttl: int = 0


class Analyser:
    def __init__(self, cancel: Cancel | None = None, progress: Progress | None = None):
        self.cancel, self.progress = cancel or Cancel(), progress
        self.found = Analysis()
        self.limits = Limits()
        self.naming, self.near = Naming(self.limits), Neighbourhood(self.limits)
        self.sessions = Sessions(self.limits)
        self.first = self.last = 0
        self.undated = self.backwards = self.evictions = 0
        self.timeline, self.sizes, self.giant = Timeline(), [0] * (JUMBO + 1), JUMBO
        self.flows: dict[tuple, Side] = {}
        self.recent: flows.Recent = {}
        self.shares: dict[tuple[str, bool], Share] = {}
        table = self.limits.table
        self.vlans: Table[tuple[int, ...], list[int]] = table(N_("VLANs"), 4096)
        self.hosts: Table[bytes, Host] = table(N_("addresses"), MAX_ADDRESSES)
        self.listeners: Table[tuple[bytes, int, int], Listener] = table(N_("server ports"), MAX_LISTENERS)
        self.openings: Table[tuple[bytes, int, int], Series] = table(N_("server ports"), MAX_LISTENERS)
        self.trips = Series()
        self.errors: Table[tuple, IcmpError] = table(N_("ICMP errors"))
        self.largest: list[tuple[int, int, Flow]] = []
        self.troubled: list[tuple[int, int, Flow]] = []
        self.rank = count()
        self.datagrams: dict[int, Callable[..., None]] = {
            53: self.naming.dns, 67: self.near.dhcp, 68: self.near.dhcp, 137: self.naming.netbios,
            138: self.naming.netbios_sender, 443: self.sessions.quic, 1900: self.naming.ssdp,
            5353: self.naming.mdns, 5355: self.naming.llmnr}

    # The pass

    def read(self, capture: Capture) -> None:
        """Every packet crosses this loop, so it avoids calls and attributes when it can."""
        found, table, recent, sizes, timeline = self.found, self.flows, self.recent, self.sizes, self.timeline
        ipv4, ipv6, capture.check = dissect.ipv4, dissect.ipv6, self.cancel.check
        packets = iter(capture)
        first, last = self.first, self.last
        number, link, header = -1, 0, None
        low = high = in_bin = bytes_in_bin = shortened = 0
        giant, shown = self.giant, 0.0
        while True:
            seen = 0
            for time, tap, length, data in islice(packets, BATCH):
                seen += 1
                if tap != number:
                    number, link = tap, capture.taps[tap].link
                    header = dissect.HEADERS.get(link)
                if time > last:
                    last = time
                    first = first or time
                elif not time:
                    time = last
                    self.undated += 1
                elif time < last - SECOND:
                    first = min(first, time)
                    self.backwards += 1
                if not low <= time < high:
                    timeline.add(low, in_bin, bytes_in_bin)
                    low, high = timeline.interval(time)
                    in_bin = bytes_in_bin = 0
                in_bin += 1
                bytes_in_bin += length
                if length < JUMBO:
                    sizes[length] += 1
                else:
                    sizes[JUMBO] += 1
                    giant = length if length > giant else giant
                if len(data) < length:
                    shortened += 1
                if header is None:
                    self._unread(capture.taps[tap].title, length)
                    continue
                side = None
                try:
                    kind, offset, vlans = header(data)
                    if vlans:
                        self._vlan(vlans, length)
                    if kind == 0x0800:
                        source, target, proto, ttl, ident, piece, start, end = ipv4(data, offset, length)
                    elif kind == 0x86DD:
                        source, target, proto, ttl, ident, piece, start, end = ipv6(data, offset, length)
                    else:
                        self._frame(kind, offset, link, time, length, data, vlans)
                        continue
                    ports = data[start:start + 4] if proto in _PORTED and not piece & PLACE else b""
                    key = (proto, ports, source, target)
                    side = table.get(key)
                    if side is None:
                        side = self._open(key, time)
                    if ports and proto == TCP:
                        seq, ack, bits, window = _SEGMENT(data, start + 4)
                        if bits & 18 == 2 and reopened(side, bits, seq):
                            self._close(side.flow, time)
                            side = self._open(key, time)
                        size = end - start - (bits >> 12) * 4
                        if size < 0:
                            raise ValueError("The header is longer than the packet.")
                        copied = segment(side, time, bits, seq, ack, window, size, ident or data[start:end - size],
                                         recent)
                        start = end - size
                    else:
                        seq, size, copied = 0, end - start, False
                        if side.reader is not None:
                            mark = (ident, data[start:start + 8], source)       # ports, or type, and checksum
                            copied = time - recent.get(mark, -flows.COPY) < (flows.COPY if ident else MILLISECOND)
                            recent[mark] = time
                    if not side.packets:
                        self._begin(side, time, link, data, ttl)
                    side.packets += 1
                    side.bytes += length
                    side.last = time
                    if piece:
                        found.fragments += 1
                    elif copied:
                        found.copies += 1
                    elif size and side.reader is not None:
                        self._content(side, time, seq, data, start, end, len(data) < length)
                except UNREADABLE:
                    self._unreadable(side, time, link, length, data)
            if not seen:
                break
            for mark in list(recent)[:-256]:
                del recent[mark]
            found.packets += seen
            self.cancel.check()
            if self.progress is not None and clock.monotonic() - shown > 0.1:
                shown = clock.monotonic()
                self.progress(Message.of("Reading {name}", name=capture.name),
                              min(1.0, capture.position / capture.size) if capture.size else 0.0)
        timeline.add(low, in_bin, bytes_in_bin)
        self.first, self.last, self.giant = first, last, giant
        found.shortened += shortened
        self._describe(capture)

    def _describe(self, capture: Capture) -> None:
        found = self.found
        found.file, found.format = found.file or capture.name, capture.format
        found.program, found.system = found.program or capture.program, found.system or capture.system
        found.size += capture.size
        for tap in capture.taps:
            found.lost += tap.lost
            self.limits.add(found.interfaces, tap.name)
            self.limits.add(found.filters, tap.filter)
        found.notices += [n for n in capture.notices if n not in found.notices]

    def _share(self, name: str, packets: int, size: int, guessed: bool = False) -> None:
        share = self.shares.get((name, guessed))
        if share is None:
            if len(self.shares) >= MAX_SHARES:
                name, guessed = N_("Other protocols"), False
            share = self.shares.setdefault((name, guessed), Share(name, guessed=guessed))
        share.packets += packets
        share.bytes += size

    def _unread(self, title: str, length: int) -> None:
        self.found.unread[title] = self.found.unread.get(title, 0) + 1
        self._share(title, 1, length)

    def _unreadable(self, side: Side | None, time: int, link: int, length: int, data: bytes) -> None:
        """A header that contradicts the packet, or whose end was not captured."""
        if side is None:
            name = N_("Unreadable")
            self._share(name, 1, length)
        else:
            name = _label(side.flow.proto)
            if not side.packets:
                self._begin(side, time, link, data, 0)
            side.packets += 1
            side.bytes += length
            side.last = time
        if len(data) == length:
            self._malformed(name)

    def _malformed(self, name: str) -> None:
        self.found.malformed[name] = self.found.malformed.get(name, 0) + 1

    def _vlan(self, vlans: tuple[int, ...], length: int) -> None:
        found = self.vlans.entry(vlans, lambda: [0, 0])
        if found is not None:
            found[0] += 1
            found[1] += length

    def _frame(self, kind: int, offset: int, link: int, time: int, length: int, data: bytes,
               vlans: tuple[int, ...]) -> None:
        """Everything that is not IP."""
        self.found.broadcast += dissect.grouped(link, data)
        name = dissect.ETHERTYPES.get(kind) or f"Ethernet {kind:#06x}"
        if kind == dissect.LLC:
            name, offset = dissect.llc(data, offset)
        self._share(name, 1, length)
        try:
            if name == "ARP":
                self.near.resolution(time, data, offset)
            elif name == "LLDP":
                self.near.announcement(dissect.lldp(data, offset), time)
            elif name == "CDP":
                self.near.announcement(dissect.cdp(data, offset), time)
            elif name == "STP":
                self.near.tree(dissect.stp(data, offset), time, vlans)
        except UNREADABLE:
            if len(data) == length:
                self._malformed(name)

    # Conversations

    def _open(self, key: tuple[int, bytes, bytes, bytes], time: int) -> Side:
        if len(self.flows) >= 2 * MAX_FLOWS:
            self._evict(time)
        proto, ports, source, target = key
        flow = Flow(proto, key, time)
        a_port, b_port = _PORTS(ports) if ports else (0, 0)
        a = flow.a = Side(source, a_port, flow)
        b = flow.b = Side(target, b_port, flow)
        a.peer, b.peer = b, a
        if ports:
            a.reader = b.reader = self.sessions.recognise if proto == TCP else \
                self.datagrams.get(b_port) or self.datagrams.get(a_port)
        elif proto in (ICMP, ICMP6):
            a.reader = b.reader = self._icmp
        self.flows[proto, ports[2:] + ports[:2], target, source] = b
        self.flows[key] = a
        return a

    def _begin(self, side: Side, time: int, link: int, data: bytes, ttl: int) -> None:
        """First packet of one direction."""
        side.first, side.ttl = time, ttl
        side.grouped = dissect.grouped(link, data)
        side.mac, receiver = dissect.cards(link, data)
        self.near.sender(side, receiver, time)

    def _content(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int, cut: bool) -> None:
        assert side.reader is not None
        self.cancel.check()                 # A single message can be long to read when it was made for that.
        try:
            side.reader(side, time, seq, data, start, end)
        except UNREADABLE:
            if not cut:
                self._malformed(_service(side.flow, _roles(side.flow)[1])[0] or _label(side.flow.proto))

    def _icmp(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        version = 4 if side.flow.proto == ICMP else 6
        if version == 6 and dissect.ROUTER <= data[start] <= dissect.ANSWER:
            self.near.discovery(side, time, dissect.discovery(data, start, end))
            return
        error = dissect.icmp_error(version, data, start)
        if error is None:
            return
        problem, key, mtu = error
        if problem in (dissect.CLOSED, dissect.REFUSED):
            rejected = self.flows.get(key)
            if rejected is not None and rejected.flow.state == flows.SILENT:
                rejected.flow.state = flows.REFUSED
        proto, ports, _, target = key
        port = int.from_bytes(ports[2:4])
        found = self.errors.entry((side.ip, problem, target, proto, port), lambda: IcmpError(
            address(side.ip), problem, address(target) if target else "",
            dissect.PROTOCOLS.get(proto, "").lower(), port))
        if found is not None:
            found.count += 1
            found.mtu = mtu

    def _evict(self, time: int) -> None:
        """Close the half of the conversations that has been silent for the longest time."""
        followed = sorted(dict.fromkeys(side.flow for side in self.flows.values()), key=lambda flow: flow.last)
        self.evictions += 1
        for flow in followed[:(len(followed) + 1) // 2]:
            self._close(flow, time)

    def _close(self, flow: Flow, time: int) -> None:
        """Add a conversation to the totals. Only the largest ones and the troubled ones stay in memory."""
        proto, ports, source, target = flow.key
        self.flows.pop(flow.key, None)
        self.flows.pop((proto, ports[2:] + ports[:2], target, source), None)
        for side in (flow.a, flow.b):
            self.sessions.release(side)
            self._count(side)
        client, server = _roles(flow)
        name, guessed = _service(flow, server)
        label = _label(proto)
        self._share(name or label, flow.packets, flow.bytes, guessed)
        self.found.conversation_count[label] = self.found.conversation_count.get(label, 0) + 1
        if proto == TCP and ports:
            self._tally(flow, server, time)
        if ports and server.packets and not server.grouped and not client.grouped:
            self._listener(flow, client, server)
        for heap, value, limit in ((self.largest, flow.bytes, LISTED), (self.troubled, _trouble(flow), TROUBLED)):
            if value and len(heap) < limit:
                heapq.heappush(heap, (value, next(self.rank), flow))
            elif value and value > heap[0][0]:
                heapq.heapreplace(heap, (value, next(self.rank), flow))

    def _count(self, side: Side) -> None:
        if side.grouped:
            self.found.broadcast += side.packets
        host = self.hosts.entry(side.ip, Host)
        if host is None:
            return
        host.sent += side.packets
        host.sent_bytes += side.bytes
        host.received += side.peer.packets
        host.received_bytes += side.peer.bytes
        if side.packets:
            host.first = min(host.first or side.first, side.first)
            host.last = max(host.last, side.last)
            host.ttl = side.ttl or host.ttl

    def _tally(self, flow: Flow, server: Side, time: int) -> None:
        tcp = self.found.tcp
        if flow.state == flows.SILENT and time - flow.asked_at < PATIENCE:
            flow.state = flows.UNDECIDED
        tcp.connections += flow.state != flows.RUNNING
        tcp.running += flow.state == flows.RUNNING
        tcp.opened += flow.state == flows.OPEN
        tcp.refused += flow.state == flows.REFUSED
        tcp.silent += flow.state == flows.SILENT
        tcp.undecided += flow.state == flows.UNDECIDED
        tcp.one_way += flow.state == flows.ONE_WAY
        if flow.trip:
            self.trips.add(flow.trip)
            series = self.openings.entry((server.ip, TCP, server.port), lambda: Series(256))
            if series is not None:
                series.add(flow.trip)
        for side in (flow.a, flow.b):
            tcp.repeated += max(0, side.openings - 1)
            for name in _COUNTED:
                setattr(tcp, name, getattr(tcp, name) + getattr(side, name))

    def _listener(self, flow: Flow, client: Side, server: Side) -> None:
        """Remember a server port that answered. Only its own words identify it."""
        usual = dissect.USUAL.get(flow.proto, {}).get(server.port, "")
        name, guessed = server.spoke or usual, not server.spoke and bool(usual)
        if flow.proto == UDP:
            if not client.packets or not name:
                return
        elif flow.state == flows.RUNNING:
            # Without the opening, the content or a system port tells who is the server.
            if flow.client is None and not (guessed and client.port >= 1024 > server.port):
                return
        elif flow.state != flows.OPEN:
            return
        found = self.listeners.entry((server.ip, flow.proto, server.port), lambda: Listener(
            address(server.ip), _label(flow.proto).lower(), server.port, name, guessed))
        if found is None:
            return
        found.connections += 1
        if name and not guessed:
            found.service, found.guessed = name, False
        found.product = found.product or flow.product
        for values, value in ((found.names, flow.name), (found.versions, flow.version),
                              (found.protocols, flow.protocol)):
            self.limits.add(values, value)
        first, last = date(server.first), date(server.last)
        found.first, found.last = min(found.first or first, first), max(found.last, last)

    # Result

    def result(self) -> Analysis:
        found = self.found
        for flow in dict.fromkeys(side.flow for side in self.flows.values()):
            self._close(flow, self.last)
        found.bytes = sum(s.bytes for s in self.shares.values())
        found.started, found.finished = date(self.first), date(self.last)
        found.seconds = round((self.last - self.first) / SECOND, 6) if self.first else 0.0
        found.protocols = sorted(self.shares.values(), key=lambda s: (-s.bytes, s.name))
        found.rate = self.timeline.rate()
        found.sizes = [Size(low, high - 1, sum(self.sizes[low:high])) for low, high in zip((0, *SIZES), SIZES)]
        found.sizes.append(Size(JUMBO, self.giant, self.sizes[JUMBO]))
        found.tcp.handshake = self.trips.spread()
        found.vlans = [Vlan(".".join(map(str, v)), *n) for v, n in sorted(self.vlans.items())]
        found.icmp = self.limits.largest(N_("ICMP errors"), self.errors.values(), lambda e: e.count)
        found.http_methods, found.http_statuses = self.sessions.methods, self.sessions.statuses
        self.naming.report(found, self.last)
        self.near.report(found, self.last)
        self._servers()
        self._endpoints()
        chosen = {id(flow): flow for _, _, flow in (*self.largest, *self.troubled)}
        found.conversations = [self._conversation(f) for f in
                               sorted(chosen.values(), key=lambda f: (-f.bytes, f.start))]
        self._notices()
        found.observations = remarks(found)
        return found

    def _servers(self) -> None:
        for key, listener in self.listeners.items():
            ip, proto, port = key
            if key in self.openings:
                listener.opening = self.openings[key].spread()
            if proto == TCP:
                listener.certificate = self.sessions.certificate(ip, port)
            for version in listener.versions:
                self.found.tls_versions[version] = self.found.tls_versions.get(version, 0) + 1
        self.found.listeners = self.limits.largest(N_("server ports"), self.listeners.values(),
                                                   lambda s: s.connections)

    def _endpoints(self) -> None:
        found, cards = self.found, self.near.cards(self.found)
        for ip, uses in self.near.uses.items():
            host = self.hosts.entry(ip, Host)       # Some devices only answer address resolution.
            if host is not None:
                host.first = min(u.first for u in uses.values()) if not host.first else host.first
                host.last = max(host.last, *(u.last for u in uses.values()))
        found.endpoint_count = len(self.hosts)
        shown = self.limits.largest(N_("addresses"), self.hosts.items(), lambda i: (
            bool(i[1].sent or i[0] in cards) and local(i[0]), i[1].sent_bytes + i[1].received_bytes),
            LISTED_ADDRESSES)
        found.endpoints = [Endpoint(
            address(ip), [hardware(m) for m in cards.get(ip, ())], self.naming.of.get(ip, {}), h.sent, h.received,
            h.sent_bytes, h.received_bytes, date(h.first), date(h.last), h.ttl) for ip, h in shown]

    def _conversation(self, flow: Flow) -> Conversation:
        a, b = _roles(flow)
        name, guessed = _service(flow, b)
        found = Conversation(_label(flow.proto).lower(), address(a.ip), a.port,
                             address(b.ip), b.port, name, guessed, flow.name, a.packets, b.packets, a.bytes,
                             b.bytes, round(max(0, flow.start - self.first) / SECOND, 6),
                             round(max(0, flow.last - max(flow.start, self.first)) / SECOND, 6))
        if flow.proto == TCP and flow.key[1]:
            found.state, found.openings = flow.state, a.openings
            found.handshake_ms = round(flow.trip / MILLISECOND, 3) if flow.trip else None
            for name in _COUNTED:
                if hasattr(found, name):
                    setattr(found, name, getattr(a, name) + getattr(b, name))
        return found

    def _notices(self) -> None:
        found, notices = self.found, self.found.notices
        if not found.packets:
            notices.append(Message(N_("This capture contains no packet.")))
        if self.evictions:
            notices.append(Message.of(
                "More than {limit} conversations were followed at the same time. The ones that stayed silent were "
                "closed, and appear twice if they resumed later.", limit=MAX_FLOWS))
        notices += self.limits.notices()
        listed, total = len(found.conversations), sum(found.conversation_count.values())
        if listed < total:
            notices.append(Message.of("The list shows the {listed} largest or most troubled conversations of the "
                                      "{total}.", listed=listed, total=total))
        for title, packets in list(found.unread.items())[:8]:
            notices.append(counted(
                packets, N_("One packet was not read: its link type, {type}, is not supported."),
                N_("{count} packets were not read: their link type, {type}, is not supported."), type=title))
        if found.shortened:
            notices.append(counted(
                found.shortened, N_("One packet of {total} was captured without its end. The counters stay exact, "
                                    "but a name or an announcement can be missing."),
                N_("{count} packets of {total} were captured without their end. The counters stay exact, but names "
                   "and announcements can be missing."), total=found.packets))
        if self.undated:
            notices.append(counted(
                self.undated, N_("One packet has no date, or an impossible one. It takes the date of the previous "
                                 "one."),
                N_("{count} packets have no date, or an impossible one. They take the date of the previous one.")))
        if self.backwards:
            notices.append(counted(
                self.backwards, N_("One packet is older by more than one second than others that precede it in the "
                                   "file. Durations can be wrong around it."),
                N_("{count} packets are older by more than one second than others that precede them in the file. "
                   "Durations can be wrong around them.")))


# Rules shared by the lists

def _roles(flow: Flow) -> tuple[Side, Side]:
    """Client and server. When nothing tells who opened the conversation, the better known port is the server."""
    if flow.client is not None:
        return flow.client, flow.client.peer
    usual = dissect.USUAL.get(flow.proto, {})

    def order(side: Side) -> tuple[bool, int]:
        return side.port not in usual, side.port

    return (flow.b, flow.a) if order(flow.a) < order(flow.b) else (flow.a, flow.b)


def _service(flow: Flow, server: Side) -> tuple[str, bool]:
    """Name of the exchange, empty when nothing tells it, and whether the port alone suggests it."""
    if said := server.spoke or server.peer.spoke:
        return said, False
    if usual := dissect.USUAL.get(flow.proto, {}).get(server.port):
        return usual, True
    return N_("IP fragments") if flow.proto in _PORTED and not flow.key[1] else "", False


def _label(proto: int) -> str:
    return dissect.PROTOCOLS.get(proto) or f"IP {proto}"


def _trouble(flow: Flow) -> int:
    """Conversations worth a line even when they are small."""
    if flow.proto != TCP:
        return 0
    return (flow.state in (flows.SILENT, flows.REFUSED, flows.ONE_WAY)) + sum(
        s.resent + s.disordered + s.missing + s.zero_windows for s in (flow.a, flow.b))


def analyse(path: Path | str | Iterable[Path], *, cancel: Cancel | None = None,
            progress: Progress | None = None) -> Analysis:
    """Read a capture, or the successive files of one rotating capture. Nothing is contacted."""
    parts = [path] if isinstance(path, (str, Path)) else list(path)
    told = progress or (lambda text, part: None)
    work = Analyser(cancel)
    for number, part in enumerate(parts):
        work.progress = lambda text, done, before=number: told(text, (before + done) / len(parts))
        with opened(part) as capture:
            work.read(capture)
            told(Message.of("Reading {name}", name=capture.name), (number + 1) / len(parts))
    return work.result()
