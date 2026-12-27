"""Throughput between this computer and one device, measured with iPerf3.

iPerf3 is an optional program, started by the operator on both sides. A test fills the links
that it crosses, so it needs a plan and an explicit agreement, stays inside the perimeter and
is always short. Nothing here starts by itself.
"""
from __future__ import annotations

import json
import math
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from statistics import median
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.errors import ConsentError, RuxError, ScopeError, ToolError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import IP
from ruxnetmap.core.process import ToolResult, find_tool, run_tool
from ruxnetmap.core.text import clean
from ruxnetmap.diagnostics.bench import Bench, address
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Diagnosis, Step, Verdict, say
from ruxnetmap.net.base import Interface
from ruxnetmap.net.sockets import source_for
from ruxnetmap.scope.plan import is_private

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

PORT = 5201
MAX_SECONDS, MAX_STREAMS = 60, 8
UDP_MBPS, MAX_MBPS = 10.0, 100_000.0     # proposed for UDP, and accepted at most
MAX_WAIT = 3600                          # seconds during which a server stays open
CONNECT_MS, MARGIN = 5000, 15            # to reach the server, and to exchange the results
OBSERVED = 1.0                           # seconds during which the present traffic is measured
FULL = 0.8                               # share of a link from which the other users notice the test
MAX_OUTPUT = 16 << 20
SAFE_SERVER = (3, 22, 2)                 # corrects the defects of the server published until December 2026


class Direction(StrEnum):
    SEND = "send"            # from this computer to the device
    RECEIVE = "receive"

    @property
    def label(self) -> str:
        return {"send": N_("from this computer"), "receive": N_("to this computer")}[self.value]


@dataclass(frozen=True, slots=True)
class Iperf3:
    path: Path
    version: tuple[int, ...] = ()

    def __str__(self) -> str:
        return ".".join(map(str, self.version)) or "-"


def detect() -> Iperf3 | None:
    path = find_tool("iperf3")
    if path is None:
        return None
    try:
        text = run_tool([path, "--version"], timeout=10, max_output=1 << 16).stdout.decode("utf-8", "replace")
    except ToolError:
        return None      # A program that does not start is not usable.
    found = re.search(r"iperf (\d+(?:\.\d+)+)", text)
    return Iperf3(path, tuple(map(int, found[1].split("."))) if found else ())


# What the operator accepts

@dataclass(frozen=True, slots=True)
class Plan:
    """What the operator reads and accepts. The commands are executed exactly as they are here."""
    target: str                               # the device, or the address opened by a server
    summary: Message
    commands: tuple[tuple[str, ...], ...]
    notices: tuple[Message, ...]
    port: int = PORT
    udp: bool = False
    directions: tuple[Direction, ...] = ()
    seconds: int = 10                         # of each test, or during which a server waits
    streams: int = 1
    mbps: float = 0.0                         # total of the streams, 0 when nothing limits them
    link: Interface | None = None
    tool: Iperf3 | None = None

    @property
    def counterpart(self) -> str:
        """What to type on the device: its server before the test, or its client once the server here is open."""
        if not self.directions:
            return f"iperf3 -c {self.target} -p {self.port}"
        return f"iperf3 -s{'' if len(self.directions) > 1 else ' -1'} -p {self.port}"


def prepare(bench: Bench, tool: Iperf3 | None, ip: IP, *, port: int = PORT, udp: bool = False,
            directions: Iterable[Direction | str] = (Direction.SEND,), seconds: int = 10, streams: int = 1,
            mbps: float = 0.0, public: bool = False) -> Plan:
    """The test of a device that the operator names. The interface is observed during one second, nothing is sent.

    `mbps` is the total of the streams. UDP never leaves without a limit: it does not slow down by itself.
    """
    tool = _usable(tool)
    ways = tuple(dict.fromkeys(Direction(d) for d in directions))
    for value, low, high, problem in (
            (port, 1, 65535, N_("The port is between {low} and {high}.")),
            (seconds, 1, MAX_SECONDS, N_("A throughput test lasts between {low} and {high} seconds.")),
            (streams, 1, MAX_STREAMS, N_("A throughput test uses between {low} and {high} streams.")),
            (len(ways), 1, 2, N_("Choose the direction of the test.")),
            (mbps, 0, MAX_MBPS, N_("The bitrate is between {low} and {high} Mbit/s."))):
        if not low <= value <= high:
            raise ScopeError(problem, low=low, high=f"{high:g}")
    _authorised(bench, ip)
    if ip.version == 6 and ip.is_link_local:
        raise ScopeError("{ip} only has a meaning on one link, and iPerf3 cannot use it alone. Give another "
                         "address of the device.", ip=ip)
    if not is_private(ip) and not public:
        raise ConsentError("{ip} is a public address. This test would fill the Internet access of both sides. It "
                           "needs a separate confirmation.", ip=ip)
    rate = (mbps or UDP_MBPS) if udp else mbps
    link = _link(bench, ip)
    source = source_for(link, ip) if link is not None else None
    commands = []
    for way in ways:
        args = [str(tool.path), "-c", str(ip), "-p", str(port), "-t", str(seconds), "-P", str(streams), "-i", "1"]
        args += ["-B", str(source)] if source is not None else []
        args += ["-u"] if udp else []
        args += ["-b", str(max(1, round(rate * 1e6 / streams)))] if rate else []      # iPerf3 limits each stream
        args += ["-R"] if way is Direction.RECEIVE else []
        args += ["--connect-timeout", str(CONNECT_MS)] if tool.version >= (3, 2) else []
        commands.append((*args, _format(tool)))
    summary = say("{protocol} test of {seconds} s with {ip}, port {port}. Direction: {ways}. Streams: {streams}. "
                  "Bitrate: {rate}.", protocol="UDP" if udp else "TCP", seconds=seconds, ip=ip, port=port,
                  ways=Message(ways[0].label) if len(ways) == 1 else say("one after the other"), streams=streams,
                  rate=say("{rate} Mbit/s", rate=f"{rate:g}") if rate else say("not limited"))
    return Plan(str(ip), summary, tuple(commands), tuple(_effects(bench, ip, link, rate, seconds * len(ways))),
                port, udp, ways, seconds, streams, rate, link, tool)


def prepare_server(bench: Bench, tool: Iperf3 | None, *, port: int = PORT, wait: int = 300) -> Plan:
    """A server for one single test, on the address of the interface of the bench, closed after `wait` seconds."""
    tool, link = _usable(tool), bench.interface
    if not 1024 <= port <= 65535:
        raise ScopeError("The port of the server is between 1024 and 65535.")
    if not 10 <= wait <= MAX_WAIT:
        raise ScopeError("The server waits between {low} and {high} seconds.", low=10, high=MAX_WAIT)
    own = [a.ip for a in link.addresses if not a.ip.is_link_local] if link is not None and link.up else []
    if link is None or not own:
        raise RuxError("This computer has no active interface with an address, so nobody could reach the server.")
    chosen = min(own, key=lambda ip: ip.version)
    command = (str(tool.path), "-s", "-1", "-B", str(chosen), "-p", str(port), "-i", "1",
               *(("--idle-timeout", str(wait)) if tool.version >= (3, 11) else ()), _format(tool))
    notices = [say("Every computer that reaches {ip} can use this server, without any password. It ends after one "
                   "test, or after {minutes} min when nobody comes.", ip=chosen, minutes=math.ceil(wait / 60)),
               say("If the connection fails, allow the port {port} in TCP and UDP in the firewall of this computer "
                   "during the test.", port=port)]
    if tool.version < SAFE_SERVER:
        notices.append(say("Defects of the server of iPerf3 {version} are public, and nothing tells whether your "
                           "system corrected them. Prefer the version {safe} or a later one, and only accept "
                           "computers that you trust.", version=str(tool), safe=".".join(map(str, SAFE_SERVER))))
    return Plan(str(chosen), say("iPerf3 server for one test on {ip}, port {port}.", ip=chosen, port=port),
                (command,), tuple(notices), port, seconds=wait, link=link, tool=tool)


def _usable(tool: Iperf3 | None) -> Iperf3:
    if tool is None:
        raise ToolError("iPerf3 is not installed on this computer. A throughput test needs it on both sides.")
    return tool


def _link(bench: Bench, ip: IP) -> Interface | None:
    """The interface that the system uses towards a device. Nothing for an address of this computer."""
    return None if bench.is_local(ip) or ip.is_loopback else bench.towards(ip).interface


def _unchanged(bench: Bench, plan: Plan, ip: IP) -> None:
    """The operator accepted the load of one interface, and the command names its address."""
    def way(link: Interface | None) -> tuple[Any, ...]:
        return (link.index, link.name, source_for(link, ip)) if link is not None else ()
    if way(_link(bench, ip)) != way(plan.link) if plan.directions else not bench.is_local(ip):
        raise ConsentError("The network of this computer changed since this plan was displayed. Prepare the test "
                           "again.")


def _authorised(bench: Bench, ip: IP) -> None:
    """Stricter than the other diagnostics: the gateway or a DNS server is not accepted without the perimeter."""
    if not bench.scope.permits(ip):
        raise ScopeError("{ip} is outside the perimeter of this workspace. A throughput test is only made with a "
                         "device of the perimeter.", ip=ip)
    bench.target(ip)


def _format(tool: Iperf3) -> str:
    """Since version 3.17, one line per second: the progress is visible and an interrupted test is not lost."""
    return "--json-stream" if tool.version >= (3, 17) else "-J"


def _effects(bench: Bench, ip: IP, link: Interface | None, mbps: float, seconds: int) -> Iterable[Message]:
    """What the other users of the network will notice."""
    if link is None:
        yield say("This address belongs to this computer, so the test does not cross the network.")
        return
    speed, load = link.speed_mbps, _load(bench, link)
    if not mbps:
        yield say("This test takes all the available throughput during {seconds} s. The other users of these links "
                  "are slowed down.", seconds=seconds)
    elif speed is None:
        yield say("The speed of {interface} is not known. {mbps} Mbit/s can be enough to fill it.",
                  interface=link.title, mbps=f"{mbps:g}")
    elif mbps + load >= FULL * speed:
        yield say("{interface} carries {speed} Mbit/s at most. A test at {mbps} Mbit/s saturates it, or slows down "
                  "its other transfers.", mbps=f"{mbps:g}", interface=link.title, speed=speed)
    if load >= 1:
        yield say("{interface} already carries {load} Mbit/s. The result will be lower than what the link can do.",
                  interface=link.title, load=_figure(load))
    if link.kind == "wifi":
        yield say("On Wi-Fi, all the devices share the same radio channel: the test disturbs each of them.")
    if link.network_of(ip) is None:
        yield say("The traffic crosses a router and links whose speed is not known by this computer.")
    if most := mbps or speed or 0:
        yield say("At most {size} will be transferred.", size=_size(most * 1e6 / 8 * seconds))


def _load(bench: Bench, link: Interface) -> float:
    """Present throughput of the interface in Mbit/s, in its busiest direction."""
    before = bench.net.counters(link)
    if bench.cancel.wait(OBSERVED):
        bench.cancel.check()
    after = bench.net.counters(link)
    if before is None or after is None:
        return 0.0
    return max(0, after.rx_bytes - before.rx_bytes, after.tx_bytes - before.tx_bytes) * 8 / 1e6 / OBSERVED


# Reading what iPerf3 says

@dataclass(slots=True)
class Flow:
    """One direction of one test. A value that nobody reported is None: iPerf3 writes zero in this case."""
    direction: Direction
    udp: bool = False
    streams: int = 1
    limit: float | None = None           # total bitrate chosen by the client, 0 when nothing limits it
    seconds: float = 0.0                 # really measured
    each: list[float] = field(default_factory=list)      # Mbit/s, second by second
    sent: float | None = None            # Mbit/s that left the sender
    received: float | None = None        # Mbit/s that arrived
    volume: float = 0.0                  # bytes
    resent: int | None = None            # segments sent again
    resent_percent: float | None = None
    jitter: float | None = None          # ms
    loss: float | None = None            # percent of the datagrams
    cpu_here: float | None = None        # percent of one core
    cpu_there: float | None = None
    peer: str = ""
    version: str = ""
    error: str = ""                      # text of iPerf3
    complete: bool = False               # the test reached its end
    both: bool = False                   # the other direction was used at the same time

    @property
    def mbps(self) -> float | None:
        return self.received if self.received is not None else self.sent

    def data(self) -> dict[str, Any]:
        found = {name: getattr(self, name) for name in self.__slots__} | {"direction": str(self.direction),
                                                                          "mbps": self.mbps}
        return {k: round(v, 3) if isinstance(v, float) else [round(x, 3) for x in v] if isinstance(v, list) else v
                for k, v in found.items()}


def read(output: bytes, stderr: str = "") -> dict[str, Any]:
    """The document of iPerf3. The events of the recent versions are put back together in the same form."""
    text = output.decode("utf-8", "replace").strip()
    try:
        document = json.loads(text)
    except (ValueError, RecursionError):
        document = None      # Several events, or a document that was cut.
    if not isinstance(document, dict) or "event" in document:
        document = _events(text)
    if not document.get("error"):
        # A wrong option, and the failures of the first versions, are only written as plain text.
        said = next((x for x in stderr.splitlines() if x.startswith("iperf3:")), "")
        document["error"] = said.removeprefix("iperf3:").strip()
    return document


def _events(text: str) -> dict[str, Any]:
    document: dict[str, Any] = {}
    intervals: list[Any] = []
    for line in text.splitlines():
        try:
            item = json.loads(line)
        except (ValueError, RecursionError):
            continue      # The last line of a program that was killed.
        name = item.get("event") if isinstance(item, dict) else None
        if name == "interval":
            intervals.append(item.get("data"))
        elif name in ("start", "end", "error"):
            document[name] = item.get("data")
    return document | {"intervals": intervals}


def flows(document: dict[str, Any], *, server: bool = False) -> list[Flow]:
    """What each direction measured. A client that asks for both at once gives two of them to a server."""
    both = _at(document, "end", "sum_sent_bidir_reverse") is not None
    return [_flow(document, server, suffix) for suffix in (("", "_bidir_reverse") if both else ("",))]


def _flow(document: dict[str, Any], server: bool, suffix: str = "") -> Flow:
    test, summary = ("start", "test_start"), f"sum{suffix}"
    reverse = bool(_number(document, *test, "reverse")) != bool(suffix)
    sender = reverse == server                    # whether this computer is the one that sends
    flow = Flow(Direction.SEND if sender else Direction.RECEIVE,
                _at(document, *test, "protocol") == "UDP", int(_number(document, *test, "num_streams") or 1),
                version=clean(_at(document, "start", "version"), 40), error=clean(document.get("error"), 300))
    chosen = _number(document, *test, "target_bitrate")        # not written before version 3.11
    flow.limit = chosen * flow.streams / 1e6 if chosen is not None else None
    flow.complete = not flow.error and isinstance(document.get("end"), dict)
    flow.both = bool(_number(document, *test, "bidir"))
    host = ("accepted_connection", "host") if server else ("connecting_to", "host")
    flow.peer = str(address(clean(_at(document, "start", *host), 64)) or "")
    before, packets, lost = None, 0.0, 0.0
    intervals = document.get("intervals")
    for item in intervals if isinstance(intervals, list) else ():
        part = _at(item, summary)
        lasted, size = _number(part, "seconds"), _number(part, "bytes")
        limits = _at(part, "start"), _at(part, "end")
        # An interrupted test repeats its last interval, and a normal one ends with a few milliseconds.
        if lasted is None or size is None or lasted < 0.1 or limits == before or _at(part, "omitted") is True:
            continue
        before = limits
        flow.each.append(size * 8 / lasted / 1e6)
        flow.seconds, flow.volume = flow.seconds + lasted, flow.volume + size
        if (missing := _number(part, "lost_packets")) is not None:        # only counted by the side that receives
            packets, lost = packets + (_number(part, "packets") or 0), lost + missing
            flow.jitter = _number(part, "jitter_ms")
    if packets:
        flow.loss = min(100.0, 100 * lost / packets)
    own = flow.volume * 8 / flow.seconds / 1e6 if flow.seconds else None
    flow.sent, flow.received = (own, None) if sender else (None, own)
    if flow.complete:
        flow.cpu_here = _number(document, "end", "cpu_utilization_percent", "host_total")
        flow.cpu_there = _number(document, "end", "cpu_utilization_percent", "remote_total") or None
        if not server:       # A server never receives the results of its client, and writes zeros in their place.
            _both_ends(document, flow, suffix)
    if not flow.udp and (sender or (flow.complete and not server)):
        _segments(document, flow, suffix)
    return flow


def _both_ends(document: dict[str, Any], flow: Flow, suffix: str) -> None:
    sent, received = (_number(document, "end", f"{name}{suffix}", "bits_per_second")
                      for name in ("sum_sent", "sum_received"))
    if flow.udp:
        # The first versions only give one summary, with the bitrate of the sender and the losses of the receiver.
        total = ("end", f"sum{suffix}")
        sent = sent if sent is not None else _number(document, *total, "bits_per_second")
        loss, flow.jitter = _number(document, *total, "lost_percent"), _number(document, *total, "jitter_ms")
        left, arrived = (_number(document, "end", f"{name}{suffix}", "bytes")
                         for name in ("sum_sent", "sum_received"))
        if left and sent and arrived is not None and received is not None:
            # Versions before 3.21 can announce no loss at all when there is one. Towards a distant site, the end of
            # the test is not known at the same time on both sides: a real loss lowers the bitrate as well.
            missing = 100 * (1 - max(arrived / left, received / sent))
            loss = missing if missing > (loss or 0.0) + 1 else loss
        if received is None and sent is not None and loss is not None:
            received = sent * (1 - min(loss, 100.0) / 100)
        flow.loss = loss if loss is not None else flow.loss
    flow.sent = sent / 1e6 if sent is not None else flow.sent
    flow.received = received / 1e6 if received is not None else flow.received


def _segments(document: dict[str, Any], flow: Flow, suffix: str) -> None:
    """Segments sent again. Windows and some other systems do not count them."""
    count = _number(document, "end", f"sum_sent{suffix}", "retransmits")
    size = _number(document, "start", "tcp_mss_default")
    if count is not None:
        flow.resent = int(count)
        flow.resent_percent = 100 * count * size / flow.volume if size and flow.volume else None


def _at(data: Any, *path: str) -> Any:
    for key in path:
        data = data.get(key) if isinstance(data, dict) else None
    return data


def _number(data: Any, *path: str) -> float | None:
    """A positive finite number at this place, else nothing: the other side writes a part of this document."""
    value = _at(data, *path)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not 0 <= value < 1e18:
        return None
    return float(value)


# Running

Progress = Callable[[float], Any]        # receives the Mbit/s of each second, with iPerf3 3.17 or later


def measure(bench: Bench, plan: Plan, ws: Workspace | None = None, *, accepted: bool = False,
            on_step: Callable[[Step], None] | None = None, on_second: Progress | None = None,
            save: bool = True) -> Diagnosis:
    """Execute a plan of `prepare` once."""
    _agreed(accepted)
    ip = address(plan.target)
    if ip is None or not plan.directions:
        raise ScopeError("This plan is not the one of a throughput test.")
    _authorised(bench, ip)      # The perimeter can have changed since the plan was displayed.
    _unchanged(bench, plan, ip)
    found = Diagnosis("throughput", say("Throughput test"), plan.target)

    def add(step: Step) -> None:
        found.steps.append(step)
        if on_step:
            on_step(step)
    for number, (way, command) in enumerate(zip(plan.directions, plan.commands, strict=True)):
        if number and bench.cancel.wait(1.0):      # A server needs a moment between two tests.
            break
        bench.permit(ip)
        result, output = _run(bench, command, plan.seconds + MARGIN, on_second)
        document = read(output, result.stderr)
        flow = _flow(document, False)
        flow.direction, flow.udp, flow.streams, flow.peer = way, plan.udp, plan.streams, plan.target
        add(_step(plan, flow, result, _at(document, "start", "timestamp") is not None))
        if result.cancelled or flow.mbps is None:
            break
    if ws is not None and (step := _comparison(ws, plan.target, found.steps)) is not None:
        add(step)
    return _concluded(found, ws if save else None)


def serve(bench: Bench, plan: Plan, ws: Workspace | None = None, *, accepted: bool = False,
          on_second: Progress | None = None, save: bool = True) -> Diagnosis:
    """Wait for one test that another computer starts, during the time of the plan at most."""
    _agreed(accepted)
    ip = address(plan.target)
    if ip is None or plan.directions:
        raise ScopeError("This plan is not the one of a server.")
    _unchanged(bench, plan, ip)
    # A recent version closes itself when nobody comes. The end of the last test can then be waited for.
    more = MAX_SECONDS + MARGIN if "--idle-timeout" in plan.commands[0] else 0
    result, output = _run(bench, plan.commands[0], plan.seconds + more, on_second)
    document = read(output, result.stderr)
    found = Diagnosis("throughput", say("Throughput test received by this computer"), "")
    for flow in flows(document, server=True):
        found.target = flow.peer
        found.steps.append(_received(bench, plan, flow, result))
    if ws is not None and found.target and (step := _comparison(ws, found.target, found.steps)) is not None:
        found.steps.append(step)
    return _concluded(found, ws if save and found.target else None)


def _agreed(accepted: bool) -> None:
    if accepted is not True:
        raise ConsentError("The operator must accept this throughput test before it starts.")


def _run(bench: Bench, command: tuple[str, ...], limit: float,
         on_second: Progress | None) -> tuple[ToolResult, bytes]:
    output, seen = bytearray(), 0

    def receive(chunk: bytes) -> None:
        nonlocal seen
        output.extend(chunk)
        if len(output) > MAX_OUTPUT:
            raise ToolError("{name} produced more output than expected.", name="iPerf3")
        if on_second is not None and "--json-stream" in command:
            *lines, _rest = bytes(output[seen:]).split(b"\n")
            for line in lines:
                seen += len(line) + 1
                for value in _flow(_events(line.decode("utf-8", "replace")), False).each:
                    on_second(value)
    bench.logger.info("Throughput test: %s", " ".join(command))
    return run_tool(command, timeout=limit, cancel=bench.cancel.event, on_stdout=receive), bytes(output)


def _concluded(found: Diagnosis, ws: Workspace | None) -> Diagnosis:
    """The first problem, else the figure of each direction. One direction can work without the other."""
    problem = next((s for v in (FAILED, NOTICE) for s in found.steps if s.verdict is v), None)
    first, *others = [s for s in found.steps if s.id == "throughput"]
    if problem is not None:
        found.verdict, found.conclusion = problem.verdict, problem.result
    else:
        found.verdict = OK if any(s.verdict is OK for s in found.steps) else UNKNOWN
        found.conclusion = say("{first} {second}", first=first.result, second=others[0].result) if others else \
            first.result
    if ws is not None:
        ws.save_diagnostic("throughput", found.title.english, found.target, found.dump())
    return found


# What the figures suggest

def _figure(value: float) -> float | int:
    """Three significant digits, or all of them for a large number. No decimal that says nothing."""
    short = round(value, 0 if value >= 100 else 1 if value >= 10 else 2)
    return int(short) if short == int(short) else short


def _size(count: float) -> Message:
    return say("{size} GB", size=_figure(count / 1e9)) if count >= 1e9 else say("{size} MB",
                                                                                size=_figure(count / 1e6))


def _title(flow: Flow, target: str) -> Message:
    return say("Throughput from this computer to {ip}", ip=target) if flow.direction is Direction.SEND else \
        say("Throughput from {ip} to this computer", ip=target)


def _facts(flow: Flow) -> list[Message]:
    """The figures of both ends. What an end did not report is left out."""
    facts = [say("{protocol}, {size} in {seconds} s. Streams: {streams}.", protocol="UDP" if flow.udp else "TCP",
                 size=_size(flow.volume), seconds=round(flow.seconds, 1), streams=flow.streams)]
    if flow.sent is not None:
        facts.append(say("Sent: {mbps} Mbit/s.", mbps=_figure(flow.sent)))
    if flow.received is not None:
        facts.append(say("Received: {mbps} Mbit/s.", mbps=_figure(flow.received)))
    if len(flow.each) > 1:
        facts.append(say("Slowest second: {low} Mbit/s. Fastest second: {high} Mbit/s.",
                         low=_figure(min(flow.each)), high=_figure(max(flow.each))))
    if flow.resent is not None:
        facts.append(say("Segments sent again: {count}.", count=flow.resent) if not flow.resent_percent else
                     say("Segments sent again: {count}, {percent} % of the traffic.", count=flow.resent,
                         percent=_figure(flow.resent_percent)))
    if flow.loss is not None:
        facts.append(say("Datagrams lost: {loss} %.", loss=_figure(flow.loss)))
    if flow.jitter is not None:
        facts.append(say("Jitter: {jitter} ms.", jitter=_figure(flow.jitter)))
    for value, text in ((flow.cpu_here, N_("Processor used by iPerf3 on this computer: {percent} % of one core.")),
                        (flow.cpu_there, N_("Processor used by iPerf3 on the device: {percent} % of one core."))):
        if value is not None:
            facts.append(Message.of(text, percent=round(value)))
    if flow.both:
        facts.append(say("The other direction was used at the same time."))
    if not flow.complete:
        facts.append(say("The test stopped before its end. Only what this computer measured is known."))
    return facts


def _said(flow: Flow) -> list[Message]:
    return [say("Message of iPerf3: {error}.", error=flow.error.rstrip(" .:"))] if flow.error else []


def _step(plan: Plan, flow: Flow, result: ToolResult, connected: bool) -> Step:
    link, title = plan.link, _title(flow, plan.target)
    data = flow.data() | {"role": "client", "port": plan.port, "limit": plan.mbps,
                          "interface": link.title if link else "", "speed": link.speed_mbps if link else None}
    if flow.mbps is None:
        verdict, text, why, following, fix = _refusal(plan, flow, result, connected)
        return Step("throughput", title, verdict, text, _said(flow), why, following, fix, data)
    verdict, text, why, following = _opinion(flow, plan)
    facts = _facts(flow)
    if link is not None and link.speed_mbps:
        facts.append(say("Speed of {interface}: {speed} Mbit/s.", interface=link.title, speed=link.speed_mbps))
    return Step("throughput", title, verdict, text, facts, why, following, data=data)


def _received(bench: Bench, plan: Plan, flow: Flow, result: ToolResult) -> Step:
    peer = address(flow.peer)
    title = _title(flow, flow.peer) if peer is not None else say("iPerf3 server on {ip}", ip=plan.target)
    data = flow.data() | {"role": "server", "port": plan.port}

    def step(verdict: Verdict, text: Message, why: Message | None = None, following: Message | None = None,
             fix: Message | None = None) -> Step:
        return Step("throughput", title, verdict, text, facts, why, following, fix, data)
    facts = _said(flow)
    if flow.mbps is not None:
        facts = _facts(flow)
        verdict, text, why, following = _opinion(flow, None)
        if peer is not None and not bench.scope.permits(peer):
            facts.append(say("{ip} is outside the perimeter of this workspace.", ip=peer))
            verdict = NOTICE if verdict is OK else verdict
        return step(verdict, text, why, following)
    if "in use" in flow.error:
        return step(UNKNOWN, say("The port {port} of this computer is already used.", port=plan.port),
                    fix=say("Choose another port, or close the program that uses it."))
    if peer is not None:
        return step(NOTICE, say("{ip} connected, and its test measured nothing.", ip=peer),
                    say("A firewall blocks the data, often in UDP, or the test was stopped at once."))
    if result.cancelled:
        return step(UNKNOWN, say("The server was closed before any test."))
    if "listener" in flow.error:
        return step(
            UNKNOWN,
            say("The server could not start on {ip}, port {port}.", ip=plan.target, port=plan.port),
            fix=say("Check that this computer still has this address, then prepare the server again."),
        )
    if result.seconds < plan.seconds - 1:
        return step(UNKNOWN, say("The server ended before any test."),
                    say("Another program connected to the port {port}, as a scan or a monitoring tool does.",
                        port=plan.port), fix=say("Start the server again, then the test on the other computer."))
    return step(UNKNOWN, say("Nobody used the server. It is closed."),
                say("The other computer did not start its test, or a firewall blocks the port {port} of this "
                    "computer.", port=plan.port))


Opinion = tuple[Verdict, Message, Message | None, Message | None]


def _opinion(flow: Flow, plan: Plan | None) -> Opinion:
    """The speed of the first link is the only reference. This computer does not know the next ones."""
    mbps = flow.mbps or 0.0
    text = say("{mbps} Mbit/s from this computer to {ip}.", mbps=_figure(mbps), ip=flow.peer) \
        if flow.direction is Direction.SEND else \
        say("{mbps} Mbit/s from {ip} to this computer.", mbps=_figure(mbps), ip=flow.peer)
    return _udp_opinion(flow, plan, text) if flow.udp else _tcp_opinion(flow, plan, text, mbps)


def _tcp_opinion(flow: Flow, plan: Plan | None, text: Message, mbps: float) -> Opinion:
    link = plan.link if plan is not None else None
    limited, speed = plan is not None and plan.mbps, link.speed_mbps if link is not None else None
    # One thread did all the work before version 3.16. Each stream has its own one since then.
    recent = tuple(int(n) for n in re.findall(r"\d+", flow.version)[:2]) >= (3, 16)
    threads = flow.streams * (1 + flow.both) if recent else 1
    busy = max(flow.cpu_here or 0.0, flow.cpu_there or 0.0) >= 90 * threads
    if flow.resent_percent is not None and flow.resent_percent >= 2:
        return (NOTICE, text, say("Packets are lost on the way: weak Wi-Fi, damaged cable, or a device whose queue "
                                  "is full."),
                say("Read the error counters of the interfaces, then repeat the test with a cable."))
    if not limited and busy:
        return (NOTICE, text, say("A processor works at its limit, so the network may be faster than this figure."),
                say("Repeat the test with several streams, or from a faster computer."))
    if limited or speed is None or link is None or link.kind == "wifi" or mbps >= FULL * speed:
        return OK, text, None, None
    if speed > 100 and 80 <= mbps <= 98:
        return (NOTICE, text, say("This figure is typical of a link at 100 Mbit/s somewhere on the way."),
                say("Read the speed of the port of the device, then of each switch on the way."))
    return (NOTICE, text, say("The interface of this computer is faster. Another link, the device itself or a "
                              "transfer in progress limits the throughput."),
            say("Repeat the test with a device closer to this computer, then compare."))


def _udp_opinion(flow: Flow, plan: Plan | None, text: Message) -> Opinion:
    """UDP measures the quality of a given bitrate. Voice suffers from one percent of losses."""
    loss, jitter = flow.loss or 0.0, flow.jitter or 0.0
    if loss >= 1:
        return (FAILED if loss >= 5 else NOTICE, say("{text} {loss} % of the datagrams are lost.", text=text,
                                                     loss=_figure(loss)),
                say("A link on the way is slower than this bitrate, or it is disturbed: Wi-Fi, damaged cable, full "
                    "queue."),
                say("Repeat the test with half of this bitrate. Losses that stay come from a disturbed link."))
    if jitter >= 30:
        return (NOTICE, say("{text} The jitter reaches {jitter} ms.", text=text, jitter=round(jitter)),
                say("The delay changes from one packet to the next. Calls and video suffer from it."),
                say("Repeat the test when nobody uses the connection, or with a cable."))
    if plan is not None and flow.sent is not None and flow.sent < 0.9 * plan.mbps:
        return (NOTICE, text, say("The sender did not reach the bitrate of the plan: its processor or its "
                                  "interface is too slow."), None)
    return OK, text, None, None


Refusal = tuple[Verdict, Message, Message | None, Message | None, Message | None]


def _refusal(plan: Plan, flow: Flow, result: ToolResult, connected: bool) -> Refusal:
    """Why nothing was measured. The texts of iPerf3 changed with its versions, their key words did not."""
    said, ip, port = flow.error.casefold(), plan.target, plan.port
    start = say('On the device, type "{command}" and leave this window open during the test.',
                command=plan.counterpart)
    # Since version 3.2 an absent server gives an error of its own, long before the time limit of the test.
    connected = connected or (result.timed_out and "--connect-timeout" in plan.commands[0])

    def has(*words: str) -> bool:
        return any(word in said for word in words)
    if result.cancelled:
        return UNKNOWN, say("The test was stopped. iPerf3 gave no measurement."), None, None, None
    if has("busy"):
        return (UNKNOWN, say("The iPerf3 server of {ip} is busy with another test.", ip=ip), None, None,
                say("Wait until the other test is finished, then start again."))
    if plan.udp and (has("stream") or (result.timed_out and connected)):
        return (FAILED, say("The server of {ip} answers in TCP, and no UDP packet arrives.", ip=ip),
                say("A firewall allows the port {port} in TCP only.", port=port), None,
                say("Allow the port {port} in UDP as well, on the device and on the way.", port=port))
    if has("refused"):
        return (UNKNOWN, say("No iPerf3 server listens on the port {port} of {ip}.", port=port, ip=ip),
                say("The server is not started, it uses another port, or it ended after its only test."), None,
                start)
    if has("timed out", "timeout", "unreachable", "no route") or (result.timed_out and not connected):
        return (UNKNOWN, say("{ip} does not answer on the port {port}.", ip=ip, port=port),
                say("A firewall blocks this port, or the device is off."),
                say("Check that the device answers to an echo request."),
                say("Allow the port {port} in TCP and UDP on the device during the test.", port=port))
    if result.timed_out:
        return (UNKNOWN, say("{ip} accepts the connection, and no data follows.", ip=ip),
                say("A firewall on the way inspects or blocks the traffic, or the server does not respond any "
                    "more."), None, start)
    if has("terminated", "closed", "reset", "broken pipe", "receive control message"):
        return (UNKNOWN, say("The server of {ip} ended before the first measurement.", ip=ip),
                say("The program was stopped on the device, or the connection was cut."), None, start)
    if has("authoriz", "authenticat"):
        return (UNKNOWN, say("The server of {ip} asks for an account.", ip=ip), None, None,
                say("Start a server without account on the device during the test."))
    if has("server limit", "server's maximum"):
        return (UNKNOWN, say("The server of {ip} does not accept this duration or this bitrate.", ip=ip), None,
                None, say("Repeat the test with lower values."))
    if has("option", "parameter"):
        return (UNKNOWN, say("This version of iPerf3 does not know the options of the test."), None, None,
                say("Install a recent version of iPerf3 on this computer."))
    return (UNKNOWN, say("The test measured nothing.") if said else say("The answer of iPerf3 is incomplete."),
            None, say("Try the same test in the other direction."), None)


# Comparison with the past

def _comparison(ws: Workspace, target: str, steps: list[Step]) -> Step | None:
    """The previous tests towards the same target, made in the same way."""
    facts: list[Message] = []
    changes: list[float] = []
    for step in steps:
        now = step.data.get("mbps")
        if step.id != "throughput" or not now or not step.data.get("complete"):
            continue
        past = previous(ws, target, step.data)
        if not past:
            continue
        usual = median(value for _at, value in past)
        changes.append(now / usual - 1 if usual else 0.0)
        facts.append(say("{title}: {now} Mbit/s now, {usual} Mbit/s usually. Comparable tests: {count}, the last "
                         "one on {date}.", title=step.title, now=_figure(now), usual=_figure(usual),
                         count=len(past), date=past[0][0][:10]))
    if not changes:
        return None
    title, worst = say("Comparison with the previous tests"), min(changes)
    if worst <= -0.2:
        return Step("comparison", title, NOTICE, say("The throughput is {percent} % lower than usual.",
                                                     percent=min(99, round(-100 * worst))), facts,
                    say("Another transfer was in progress, or a link negotiated a lower speed."),
                    say("Repeat the test at another time, then compare the speed of the interfaces."))
    return Step("comparison", title, OK, say("The throughput is the usual one.") if worst < 0.2 else
                say("The throughput is higher than usual."), facts)


def previous(ws: Workspace, target: str, like: dict[str, Any], limit: int = 5) -> list[tuple[str, float]]:
    """Date and throughput of the last comparable tests, the most recent first."""
    keys = ("direction", "udp", "streams", "limit")
    if like.get("limit") is None:
        return []      # A test of the other side that does not say its limit is comparable with nothing.
    found = []
    for item in ws.diagnostics(1000, "throughput"):
        if item["target"] == target:
            found += [(item["at"], float(s["data"]["mbps"])) for s in item.get("steps", ())
                      if s.get("id") == "throughput" and s.get("data", {}).get("mbps") and s["data"].get("complete")
                      and all(s["data"].get(k) == like.get(k) for k in keys)]
    return found[:limit]
