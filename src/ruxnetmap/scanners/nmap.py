"""Nmap adapter: detection, structured arguments, supervised execution and XML results.

Nmap is an independent program installed by the operator. Rux-NetMap starts it as a
separate process and reads its documented XML output. It neither bundles it nor reads
its data files.
"""
from __future__ import annotations

import re
import sys
import tempfile
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from functools import cache
from ipaddress import ip_address
from math import isfinite
from pathlib import Path
from typing import Any
from xml.etree.ElementTree import Element

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected, ToolError
from ruxnetmap.core.evidence import score
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, Hop, HostRecord, PortState, ServiceFact
from ruxnetmap.core.ports import format_ports, parse_ports
from ruxnetmap.core.privileges import elevation, npcap, raw_packets
from ruxnetmap.core.process import find_tool, run_tool
from ruxnetmap.core.safexml import SafeXML
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean, from_epoch
from ruxnetmap.discovery.services import usual_name
from ruxnetmap.intel.osnames import short
from ruxnetmap.scanners import scripts

MIN_VERSION = (7, 80)
DOWNLOAD = "https://nmap.org/download"
_TOP = re.compile(r"top:([1-9]\d{0,4})")


@dataclass(frozen=True, slots=True)
class NmapInfo:
    path: Path
    version: str
    data: Path | None = None
    raw: bool = False                 # raw packets with the current rights
    elevate: Path | None = None       # pkexec, when it can ask for them
    driver: str = ""
    ipv6: bool = True
    problem: Message | None = None

    @property
    def usable(self) -> bool:
        return not self.problem


@dataclass(frozen=True, slots=True)
class NmapJob:
    """What Nmap is asked to do. Fields are validated and turned into arguments, never into text."""
    tcp: str = ""                     # "top:1000" or a port list
    udp: str = ""
    versions: bool = False
    os: bool = False
    scripts: tuple[str, ...] = ()
    raw: bool = False
    elevated: bool = False
    host_minutes: int = 15

    def validated(self) -> NmapJob:
        for ports in (self.tcp, self.udp):
            if match := _TOP.fullmatch(ports):
                if not 1 <= int(match[1]) <= 65535:
                    raise ToolError("Choose between 1 and 65535 ports.")
            elif ports:
                parse_ports(ports)
        if not self.tcp and not self.udp:
            raise ToolError("Choose at least one port to test.")
        if (self.udp or self.os) and not (self.raw or self.elevated):
            raise ToolError("UDP tests and system detection need access to raw packets.")
        if not 1 <= self.host_minutes <= 1440:
            raise ToolError("The time limit per host is between 1 and 1440 minutes.")
        for name in self.scripts:
            if name not in scripts.REVIEWED:
                raise ToolError("{name} is not in the reviewed list of scripts.", name=name)
        return self

    @property
    def sensitive(self) -> list[Message]:
        """Reasons to ask for a separate confirmation."""
        return [Message(why) for n in self.scripts if (why := scripts.REVIEWED[n].sensitive)]


# Detection

_FOLDERS = ((r"C:\Program Files (x86)\Nmap", r"C:\Program Files\Nmap") if sys.platform == "win32"
            else ("/usr/bin", "/usr/local/bin", "/opt/homebrew/bin", "/opt/local/bin"))


def detect(path: Path | None = None) -> NmapInfo | None:
    """The installed Nmap and what it can do here, or None. Runs it once with --version."""
    found = path or find_tool("nmap", [Path(p) for p in _FOLDERS])
    if found is None:
        return None
    try:
        result = run_tool([found, "--version"], timeout=20, max_output=1 << 16, cwd=found.parent)
    except ToolError as exc:
        return NmapInfo(found, "", problem=exc.message)
    text = result.stdout.decode("utf-8", "replace")
    match = re.search(r"^Nmap version (\S+)", text, re.M)
    if not result.ok or not match:
        return NmapInfo(found, "", problem=Message.of("{path} did not report an Nmap version.", path=found))
    version = match[1]
    numbers = tuple(int(n) for n in re.findall(r"\d+", version)[:2])
    problem = None
    if numbers < MIN_VERSION:
        problem = Message.of("Nmap {version} is too old. Version {minimum} or later is required.", version=version,
                             minimum=".".join(map(str, MIN_VERSION)))
    if sys.platform == "win32":
        driver = str(npcap() or "")
    else:
        pcap = re.search(r"\blibpcap-(\S+)", text)
        driver = f"libpcap {pcap[1]}" if pcap else ""
    without = re.search(r"^Compiled without:(.*)$", text, re.M)
    return NmapInfo(found, version, _data_folder(found), raw_packets(found), elevation(), driver,
                    "ipv6" not in (without[1] if without else ""), problem)


def _data_folder(path: Path) -> Path | None:
    """Data files delivered with this binary, so that personal overrides are never loaded."""
    for folder in (path.parent, path.resolve().parent.parent / "share" / "nmap"):
        if (folder / "scripts").is_dir() and (folder / "nse_main.lua").is_file():
            return folder
    return None


def catalogue(info: NmapInfo) -> dict[str, frozenset[str]]:
    """Categories of every script delivered with this installation, as reported by Nmap."""
    if info.data is None:
        return {}
    found: dict[str, frozenset[str]] = {}
    folder = (info.data / "scripts").resolve()

    def script(node: Element) -> None:
        file = Path(node.get("filename", ""))
        # A script located anywhere else was not delivered with Nmap.
        if node.tag == "script" and file.suffix == ".nse" and file.parent.resolve() == folder:
            found[file.stem] = frozenset((c.text or "").strip() for c in node.iter("category"))

    reader = SafeXML(script, max_bytes=16 << 20)
    result = run_tool([info.path, "--datadir", info.data, "--script-help", "all", "-oX", "-"], timeout=60,
                      on_stdout=reader.feed, cwd=info.path.parent)
    if not result.ok:
        return {}
    reader.close()
    return found


@cache
def top_ports(info: NmapInfo, count: int) -> tuple[int, ...]:
    """The most common TCP ports according to the installed Nmap, read from a run without target."""
    report = NmapReport()
    try:
        run_tool([info.path, *(["--datadir", str(info.data)] if info.data else []), "-n", "-sT", "--unprivileged",
                  "--top-ports", str(count), "-iL", "-", "-oX", "-"], timeout=20, stdin=b"",
                 on_stdout=report.feed, cwd=info.path.parent)
        return parse_ports(report.tested.get("tcp", ""))
    except (ToolError, ImportRejected, ValueError):
        return ()


# Arguments

def _ports(proto: str, text: str) -> list[str]:
    if match := _TOP.fullmatch(text):
        return ["--top-ports", match[1]]
    return ["-p", f"{'T' if proto == 'tcp' else 'U'}:{format_ports(parse_ports(text))}"]


def passes(job: NmapJob, *, rate: int) -> list[tuple[str, ...]]:
    """Argument lists to run one after the other. The target list and the output are added at start."""
    job.validated()
    raw = job.raw or job.elevated
    common = ["-n", "-Pn", "--max-rate", str(rate), "--host-timeout", f"{job.host_minutes}m",
              "--stats-every", "2s"]
    out = []
    if job.tcp:
        args = ["-sS" if raw else "-sT", *([] if raw else ["--unprivileged"]), *_ports("tcp", job.tcp), *common]
        if job.versions:
            args.append("-sV")
        if job.os:
            args += ["-O", "--osscan-limit"]
        if job.scripts:
            args += ["--script", ",".join(job.scripts), "--script-timeout", "60s"]
        out.append(tuple(args))
    if job.udp:
        args = ["-sU", *_ports("udp", job.udp), *common]
        if job.versions:
            args += ["-sV", "--version-intensity", "2"]   # Few probes: UDP services answer slowly.
        if job.scripts:
            args += ["--script", ",".join(job.scripts), "--script-timeout", "60s"]
        out.append(tuple(args))
    return out


def command(info: NmapInfo, args: Iterable[str], *, ipv6: bool, elevated: bool) -> list[str]:
    """Complete argument vector. Targets come from standard input, results leave by standard output."""
    argv = [str(info.elevate)] if elevated and info.elevate else []
    argv.append(str(info.path))
    if info.data is not None:
        argv += ["--datadir", str(info.data)]
    if info.raw and not elevated and sys.platform != "win32" and "--unprivileged" not in args:
        argv.append("--privileged")
    return [*argv, *(["-6"] if ipv6 else []), *args, "-iL", "-", "-oX", "-"]


# Execution

@dataclass(slots=True)
class PassResult:
    argv: list[str]
    xml: bytes = b""
    hosts: int = 0
    complete: bool = False
    seconds: float = 0.0
    error: Message | None = None
    warnings: list[str] = field(default_factory=list)


Progress = Callable[[str, float], None]


def execute(info: NmapInfo, args: tuple[str, ...], targets: Iterable[IP], *, cancel: Cancel, elevated: bool = False,
            on_host: Callable[[HostRecord], None], on_progress: Progress | None = None,
            seconds: float = config.MAX_SCAN_SECONDS, zone: str = "") -> Iterator[PassResult]:
    """Run one pass for each address family and deliver each host as soon as Nmap closes it."""
    addresses = list(targets)
    for version in (4, 6):
        chosen = [ip for ip in addresses if ip.version == version]
        if not chosen:
            continue
        argv = command(info, args, ipv6=version == 6, elevated=elevated)
        result = PassResult(argv)
        if version == 6 and not info.ipv6:
            result.error = Message.of("This build of Nmap does not support IPv6.")
            yield result
            continue
        allowed = set(chosen)
        report = NmapReport(on_progress=on_progress)
        kept: list[bytes] = []
        size = 0

        def feed(chunk: bytes, report: NmapReport = report, kept: list[bytes] = kept,
                 allowed: set[IP] = allowed, result: PassResult = result) -> None:
            nonlocal size
            size += len(chunk)
            if size <= config.MAX_IMPORT_BYTES:
                kept.append(chunk)
            for record in report.feed(chunk):
                if record.ip in allowed:   # Anything else was not requested and is not kept.
                    result.hosts += 1
                    on_host(record)

        lines = "".join(f"{ip}%{zone}\n" if ip.is_link_local and version == 6 and zone else f"{ip}\n"
                        for ip in chosen)
        folder = info.data or Path(tempfile.gettempdir())
        try:
            outcome = run_tool(argv, timeout=seconds, cancel=cancel.event, on_stdout=feed,
                               stdin=lines.encode("ascii"), cwd=folder)
        except (ToolError, ImportRejected) as exc:
            result.error = exc.message
        else:
            result.seconds = outcome.seconds
            result.complete = report.finished and not outcome.cancelled and not outcome.timed_out
            result.warnings = [clean(x, 300) for x in outcome.stderr.splitlines() if x.strip()][:20]
            if outcome.timed_out:
                result.error = Message.of("Nmap reached the time limit.")
            elif not outcome.cancelled and not report.finished:
                reason = report.error or next(iter(result.warnings), "") or f"code {outcome.returncode}"
                result.error = Message.of("Nmap stopped before the end: {reason}", reason=reason)
        result.xml = b"".join(kept)
        yield result


# Results

class NmapReport:
    """Incremental reader of the XML output, for a running Nmap or an imported file."""

    def __init__(self, *, on_progress: Progress | None = None, max_bytes: int = config.MAX_XML_BYTES):
        self.scanner = self.version = self.arguments = self.started = self.ended = ""
        self.finished = False
        self.error = ""
        self.tested: dict[str, str] = {}
        self.timed_out: list[str] = []
        self._progress = on_progress
        self._ready: list[HostRecord] = []
        self._reader = SafeXML(self._child, on_root=self._root, max_bytes=max_bytes)

    def feed(self, data: bytes) -> list[HostRecord]:
        self._ready = []
        try:
            self._reader.feed(data)
        except (LookupError, ValueError) as exc:
            # Expat asks Python about the encodings it does not know. Some cannot be used, others do not exist.
            if self._reader.root_tag is not None:
                raise
            raise ImportRejected("The encoding of this XML document is not supported.") from exc
        return self._ready

    @property
    def pending(self) -> list[HostRecord]:
        """Hosts closed by the last block, for the reader of a damaged file: feed() raised and returned nothing."""
        return self._ready

    def close(self) -> None:
        self._reader.close()

    def _root(self, tag: str, attributes: dict[str, str]) -> None:
        if tag != "nmaprun":
            raise ImportRejected("This XML document was not produced by Nmap.")
        self.scanner = clean(attributes.get("scanner"), 40)
        self.version = clean(attributes.get("version"), 40)
        self.arguments = clean(attributes.get("args"), 2000)
        self.started = from_epoch(attributes.get("start"))

    def _child(self, node: Element) -> None:
        if node.tag == "host":
            if (record := self._host(node)) is not None:
                self._ready.append(record)
        elif node.tag == "scaninfo":
            proto = node.get("protocol", "")
            if proto in ("tcp", "udp"):
                self.tested[proto] = clean(node.get("services"), 400_000)
        elif node.tag == "taskprogress" and self._progress:
            self._progress(clean(node.get("task"), 60), min(max(_number(node.get("percent")) / 100, 0), 1))
        elif node.tag == "taskbegin" and self._progress:
            self._progress(clean(node.get("task"), 60), 0.0)
        elif node.tag == "runstats":
            finished = node.find("finished")
            if finished is not None:
                self.finished = finished.get("exit", "success") == "success"
                self.ended = from_epoch(finished.get("time"))
                self.error = clean(finished.get("errormsg"), 300)

    def _host(self, node: Element) -> HostRecord | None:
        addresses = {a.get("addrtype"): a for a in node.findall("address")}
        main = addresses.get("ipv4", addresses.get("ipv6"))
        if main is None:
            return None
        try:
            ip = ip_address(main.get("addr", "").partition("%")[0])
        except ValueError:
            return None
        now = from_epoch(node.get("endtime") or node.get("starttime")) or self.started
        status = node.find("status")
        state = status.get("state", "unknown") if status is not None else "unknown"
        reason = clean(status.get("reason"), 60) if status is not None else ""
        record = HostRecord(ip, None, state if state in ("up", "down") else "unknown", reason, None, now)
        if "mac" in addresses:
            record.mac = parse_mac(addresses["mac"].get("addr", ""))
        if reason == "user-set" and state == "up":
            # With -Pn, Nmap declares every host up. Only an answer proves it.
            record.state = "unknown"
        for name in node.iterfind("hostnames/hostname"):
            if name.get("type") == "PTR":
                record.add("hostname", name.get("name"), "dns", "ptr", score("hostname", "dns", "ptr"), now)
        timed_out = node.get("timedout") == "true"
        if timed_out:
            self.timed_out.append(str(ip))
        for ports in node.findall("ports"):
            self._ports(record, ports, now)
            if not timed_out:
                self._coverage(record, ports)
        self._system(record, node, now)
        for hop in node.iterfind("trace/hop"):
            address = clean(hop.get("ipaddr"), 60)
            record.hops.append(Hop(int(_number(hop.get("ttl"))), address or None,
                                   _number(hop.get("rtt")) if hop.get("rtt", "--") != "--" else None,
                                   clean(hop.get("host"), 253)))
        times = node.find("times")
        if times is not None and _number(times.get("srtt")) > 0:
            record.latency_ms = round(_number(times.get("srtt")) / 1000, 2)
        for script in node.iterfind("hostscript/script"):
            scripts.read(record, None, script, now)
        answered = any(s.reason not in ("", "no-response", "user-set") for s in record.services)
        if record.state == "unknown" and (answered or record.mac or record.latency_ms is not None):
            record.state = "up"
            record.reason = next((s.reason for s in record.services if s.reason), "") or "answer"
        return record

    def _ports(self, record: HostRecord, ports: Element, now: str) -> None:
        for node in ports.findall("port"):
            proto, port = node.get("protocol", ""), int(_number(node.get("portid")))
            state = node.find("state")
            if proto not in ("tcp", "udp", "sctp") or not 0 < port < 65536 or state is None:
                continue
            service = ServiceFact(proto, port, PortState.parse(state.get("state", "")), "nmap", "port state", 25,
                                  now, clean(state.get("reason"), 60))
            info = node.find("service")
            if info is not None:
                _service(record, service, info, now)
            for script in node.findall("script"):
                scripts.read(record, service, script, now)
            record.services.append(service)

    def _coverage(self, record: HostRecord, ports: Element) -> None:
        """Ports tested on this host, and the state of those Nmap only counts."""
        for proto, tested in self.tested.items():
            record.ports[proto] = tested
            groups = [(int(_number(r.get("count"))), clean(group.get("state"), 20), r.get("ports", ""))
                      for group in ports.findall("extraports") for r in group.findall("extrareasons")
                      if r.get("proto", proto) == proto]
            groups = groups or [(int(_number(g.get("count"))), clean(g.get("state"), 20), "")
                                for g in ports.findall("extraports")]
            if not groups:
                continue
            groups.sort(reverse=True)
            record.ports[f"{proto}.rest"] = groups[0][1]
            for _, state, listed in groups[1:]:
                if state != groups[0][1] and listed:
                    record.ports[f"{proto}.{state}"] = listed

    def _system(self, record: HostRecord, node: Element, now: str) -> None:
        distance = node.find("distance")
        if distance is not None:
            record.add("distance", distance.get("value"), "nmap", "ttl", 60, now)
        found = node.find("os")
        if found is None:
            return
        matches = [(int(_number(m.get("accuracy"))), clean(m.get("name"), 160), m.findall("osclass"))
                   for m in found.findall("osmatch")]
        matches = [m for m in matches if m[0] >= 85 and m[1]]
        if not matches:
            return
        top = max(m[0] for m in matches)
        best = [m for m in matches if m[0] == top]
        value = 85 if top >= 100 else 75 if top >= 95 else 60 if top >= 90 else 45
        families = {short(c.get("osfamily", "")) for m in best for c in m[2] if c.get("osfamily")}
        states = {p.get("state") for p in found.findall("portused") if p.get("proto") == "tcp"}
        if len(families) > 1:
            value -= 25      # Several different systems match equally well.
        if not {"open", "closed"} <= states:
            value = min(value, 45)   # Nmap itself calls this result unreliable.
        classes = best[0][2]
        detail = {"accuracy": top, "others": [m[1] for m in matches[1:6]]}
        record.add("os", best[0][1], "nmap", "os detection", value, now, detail)
        for match in best[:4]:
            record.add("nmap.osmatch", match[1], "nmap", "os detection", value, now)
        for kind in sorted({clean(c.get("type"), 40) for c in classes if c.get("type")}):
            record.add("nmap.devicetype", kind, "nmap", "os detection", value, now)
        makers = {clean(c.get("vendor"), 60) for c in classes if c.get("vendor")}
        if len(makers) == 1 and makers.isdisjoint({"Linux", "Microsoft", "Google", "FreeBSD", "OpenBSD", "NetBSD"}):
            record.add("vendor", makers.pop(), "nmap", "os class", score("vendor", "nmap", "os class"), now)


def _service(record: HostRecord, service: ServiceFact, node: Element, now: str) -> None:
    service.name = clean(node.get("name"), 60)
    service.method = node.get("method", "table")
    confidence = int(_number(node.get("conf")))
    if service.method == "probed":
        service.score = 95 if confidence >= 10 else max(40, confidence * 9)
    else:
        service.method, service.score = "table", 25   # The usual service of this port number.
    if service.name == "tcpwrapped":
        # The service closed the connection without a word. Only the port number is left.
        service.name, service.method, service.score = usual_name(service.port), "table", 25
        service.details["closed_silently"] = True
    service.product = clean(node.get("product"), 160)
    service.version = clean(node.get("version"), 80)
    service.extra = clean(node.get("extrainfo"), 200)
    service.tunnel = clean(node.get("tunnel"), 20)
    names = [clean(c.text, 200) for c in node.findall("cpe")]
    if (service.product, service.version) == ("Samba smbd", "4.6.2"):
        # Nmap 7.94 answers this for every later version, whose replies are the same. Nmap 7.991 only says "4".
        service.version, names = "4.6.2 or later", [n.removesuffix(":4.6.2") for n in names]
    if re.match(r"5\.5\.5-\d+\.\d", service.version):
        # Before its version 11, MariaDB puts this false version first, for the old servers that copy its data.
        service.product, service.version = "MariaDB", service.version.removeprefix("5.5.5-")
        names = [n.replace(":5.5.5-", ":") for n in names]
    service.cpe = tuple(c for c in names if c.startswith("cpe:/a:"))
    for name in names:
        if name.startswith("cpe:/o:"):
            record.add("os.cpe", name, "nmap", "service detection", 60, now)
        elif name.startswith("cpe:/h:"):
            record.add("hardware.cpe", name, "nmap", "service detection", 60, now)
    if service.method != "probed":
        return
    system = node.get("ostype", "")
    record.add("os", "Cisco IOS" if system == "IOS" else system, "nmap", "service detection",
               score("os", "nmap", "service detection"), now)
    record.add("nmap.devicetype", node.get("devicetype"), "nmap", "service detection", 60, now)
    record.add("hostname", node.get("hostname"), "nmap", "service banner",
               score("hostname", "nmap", "service banner"), now)
    if node.get("servicefp"):
        service.details["unrecognised"] = True


def _number(text: Any) -> float:
    try:
        found = float(text)
    except (TypeError, ValueError):
        return 0.0
    return found if isfinite(found) else 0.0       # Python also reads "inf" and "nan".
