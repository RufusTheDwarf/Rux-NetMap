"""Live captures, made by dumpcap, or by tshark or tcpdump when it is missing.

This application never reads raw packets itself and needs no right for it. The capture program is started for a
limited time and size, on one interface, and nothing is sent. The files stay in the folder of the workspace, where
only their owner can read them, for a limited number of days.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime, timedelta
from io import BytesIO
from itertools import count
from pathlib import Path
from typing import IO, TYPE_CHECKING, Any

from ruxnetmap.capture.dissect import UNREADABLE, cdp, ethernet, llc, lldp
from ruxnetmap.capture.files import SECOND, Capture, opened
from ruxnetmap.capture.model import Neighbour, by_device
from ruxnetmap.core import privileges
from ruxnetmap.core.errors import ImportRejected, RuxError, ToolError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.process import ToolResult, find_tool, run_tool
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import atomic_output, clean, from_epoch, iso, parse_iso, utc_now
from ruxnetmap.core.words import duration, volume
from ruxnetmap.storage.database import stamp

if TYPE_CHECKING:
    from ruxnetmap.net.base import Interface
    from ruxnetmap.storage.workspace import Workspace

FOLDER = "captures"
MAX_SECONDS = 24 * 3600
MAX_MEGABYTES = 1024             # below the limit of the analysis
MAX_FILES = 100
HEADERS = 128                    # bytes: Ethernet with a VLAN tag, IPv6, and TCP with all its options
WHOLE = 262_144
ROOM = 200                       # megabytes that a capture leaves free on the disk
PROGRAMS = ("dumpcap", "tshark", "tcpdump")
WIRESHARK = [Path(os.environ.get("PROGRAMFILES", r"C:\Program Files"), "Wireshark")] \
    if sys.platform == "win32" else []
# Announcements of the switches. The second address also carries other protocols of Cisco, left out later.
ANNOUNCEMENTS = "(ether proto 0x88cc or ether dst 01:00:0c:cc:cc:cc)"
LLDP_SECONDS, CDP_SECONDS = 35, 65            # one usual interval of each protocol
MAX_HEARD = 1 << 18                           # bytes of announcements

Progress = Callable[[float, int], None]       # seconds since the start, bytes written


# Programs

@dataclass(frozen=True, slots=True)
class CaptureTool:
    name: str
    path: Path
    problem: Message | None = None            # why this user cannot capture with it, and what to do

    @property
    def usable(self) -> bool:
        return self.problem is None


def detect() -> CaptureTool:
    """The program to use here, the first one that this user can start. Raises ToolError when none is installed."""
    found: list[CaptureTool] = []
    for name in PROGRAMS:
        if name == "tshark" and found:
            continue                          # It starts the same dumpcap, with the same rights.
        path = find_tool(name, WIRESHARK) or (_reserved() if name == "dumpcap" else None)
        if path is not None:
            found.append(CaptureTool(name, path, rights(name, path)))
    if not found:
        raise ToolError("No capture program is installed. Wireshark contains dumpcap and Npcap: "
                        "https://www.wireshark.org/download.html" if sys.platform == "win32" else
                        "No capture program is installed. Install the package tshark, which contains dumpcap.")
    return next((t for t in found if t.usable), found[0])


def _reserved() -> Path | None:
    """dumpcap is often limited to a group. The system then hides it from the other users."""
    if sys.platform == "win32":
        return None
    return next((p for p in (Path("/usr/bin/dumpcap"), Path("/usr/sbin/dumpcap")) if p.exists()), None)


def rights(name: str, path: Path) -> Message | None:
    """What this user misses to capture with this program, with the smallest right that gives it."""
    if sys.platform == "win32":
        # In its restricted mode, Npcap asks for the rights itself, for the capture program alone.
        return None if privileges.npcap() is not None else Message(N_(
            "Npcap is not installed. It gives access to the network cards. Install it from https://npcap.com, or "
            "with Wireshark."))
    if not os.access(path, os.X_OK):
        return Message.of(
            "{path} is reserved for the group {group}. Join it with: sudo usermod -aG {group} {user}. Then close "
            "the session and open it again.", path=path, group=_group(path), user=_user())
    if name == "tshark" or privileges.raw_packets(path):
        return None                           # dumpcap, that tshark starts, will tell if a right is missing.
    if name == "dumpcap" and shutil.which("dpkg-reconfigure", path="/usr/sbin:/usr/bin"):
        return Message.of(
            "This user cannot capture. Allow it to dumpcap alone with: sudo dpkg-reconfigure wireshark-common. "
            "Then join its group with: sudo usermod -aG wireshark {user}, close the session and open it again.",
            user=_user())
    return Message.of(
        "This user cannot capture. Allow it to this program alone with: sudo setcap cap_net_raw,cap_net_admin+ep "
        "{path}. Every user of this computer who can start it then has this right.", path=path.resolve())


def _group(path: Path) -> str:
    try:
        return path.group()
    except (KeyError, OSError):               # The group has no name any more.
        return "wireshark"


def _user() -> str:
    import getpass
    try:
        return getpass.getuser()
    except (KeyError, OSError):               # This account has no name.
        return "$USER"


# What to capture

@dataclass(frozen=True, slots=True)
class CapturePlan:
    """A capture always has an end: its duration, its size, or the operator."""
    interface: Interface
    seconds: int
    megabytes: int
    filter: str = ""
    whole: bool = False                       # complete packets, with their content
    files: int = 1                            # above 1, the last files replace the first ones until the end

    def validated(self) -> CapturePlan:
        for value, high, problem in (
                (self.seconds, MAX_SECONDS, N_("The duration of a capture is between {low} and {high} seconds.")),
                (self.megabytes, MAX_MEGABYTES, N_("The size of a capture is between {low} and {high} MB.")),
                (self.files, MAX_FILES, N_("A capture is divided in {low} to {high} files."))):
            if not 1 <= value <= high:
                raise RuxError(problem, low=1, high=high)
        if self.files > self.megabytes:
            raise RuxError("Each file of a capture needs at least 1 MB.")
        text = self.filter.strip()
        if len(text) > 1000 or text.startswith("-") or not re.fullmatch(r"[ -~]*", text):
            raise RuxError("This capture filter is not valid. Example: host 192.168.1.10 and tcp port 443")
        return replace(self, filter=text)

    @property
    def notices(self) -> tuple[Message, ...]:
        """What the operator must read before the start."""
        return (
            Message(N_("Complete packets are kept. The passwords and the documents that travel without encryption "
                       "can be read in the file.")) if self.whole else
            Message.of("Only the first {size} bytes of each packet are kept: its headers, and sometimes the "
                       "beginning of a short message.", size=HEADERS),
            Message(N_("Capture only on a network where you are allowed to read the traffic of the others.")))


def device(interface: Interface) -> str:
    """Name of an interface for the capture programs."""
    if sys.platform != "win32":
        return interface.name
    return r"\Device\NPF_Loopback" if interface.kind == "loopback" else rf"\Device\NPF_{interface.guid}"


def command(tool: CaptureTool, plan: CapturePlan, target: Path | str = "-") -> list[str]:
    """Complete argument vector, which the front ends can show before the start."""
    start = [str(tool.path), "-i", device(plan.interface), "-s", str(WHOLE if plan.whole else HEADERS)]
    if plan.interface.kind == "wifi":
        start.append("-p")                    # Many wireless cards deliver nothing in promiscuous mode.
    if tool.name == "tcpdump":
        # Its AppArmor profile forbids the private folders of the user, so it writes on its standard output.
        return [*start, "-w", "-", *(["--", plan.filter] if plan.filter else [])]
    kilobytes = plan.megabytes * 1000 // plan.files
    size = ["-b", f"filesize:{kilobytes}", "-b", f"files:{plan.files}"] if plan.files > 1 else [
        "-a", f"filesize:{kilobytes}"]
    return [*start, *(["-n"] if tool.name == "tshark" else []), *(["-f", plan.filter] if plan.filter else []),
            "-q", "-a", f"duration:{plan.seconds}", *size, "-w", str(target)]


def check_filter(tool: CaptureTool, plan: CapturePlan) -> None:
    """Compile the filter without capturing. Raises RuxError with the explanation of the program."""
    plan = plan.validated()
    if not plan.filter or tool.name == "tshark":
        return                                # tshark cannot compile without capturing. Its start will tell.
    end = ["-d", "--", plan.filter] if tool.name == "tcpdump" else ["-f", plan.filter, "-d"]
    result = run_tool([tool.path, "-i", device(plan.interface), *end], timeout=20, max_output=1 << 20)
    # dumpcap reports a wrong filter with the exit code of a success. Only the compiled code proves it is right.
    if b"(000)" not in result.stdout:
        raise _failure(result, plan, compiling=True)


def _failure(result: ToolResult, plan: CapturePlan, *, compiling: bool = False) -> RuxError:
    """The words of the program, or a better explanation when the reason is known."""
    text, link, reason = result.stderr, plan.interface.title, _reason(result)
    if re.search(r"No such device|no device named", text, re.I):
        return ToolError("The interface {interface} does not exist any more.", interface=link)
    if re.search(r"permission|not permitted|access is denied", text, re.I):
        return ToolError("This user cannot capture on {interface}. {said}", interface=link, said=reason)
    refused = re.search(r"valid capture filter \((.+)\)", text)
    if compiling or refused:
        reason = clean(refused[1], 200) if refused else reason
        return RuxError(
            'The filter "{filter}" is not valid: {reason}. Example: host 192.168.1.10 and tcp port 443',
            filter=plan.filter, reason=str(reason).removeprefix("can't parse filter expression: "))
    return ToolError("The capture stopped: {reason}", reason=reason)


# What the programs write in every case, which explains nothing.
_USUAL = re.compile(r"(tcpdump: )?(Capturing on|File: |Packets (captured|received)|\d+ packets? |Running as user|"
                    r"listening on|verbose output|dropped privs)")


def _reason(result: ToolResult) -> Message | str:
    """Why a program ended by itself, in its own words unless they are long to read for a simple cause."""
    if re.search(r"no space left", result.stderr, re.I):
        return Message(N_("the disk is full"))
    if re.search(r"no longer (running|attached)|went down|disappeared", result.stderr, re.I):
        return Message(N_("the network interface was switched off or removed"))
    said = clean(" ".join(x for x in result.stderr.splitlines() if not _USUAL.match(x)), 300)
    return re.sub(r"^(dumpcap|tshark|tcpdump): ", "", said) or f"code {result.returncode}"


class _Watch(threading.Event):
    """Given to run_tool, which asks it several times per second whether the program must stop."""

    def __init__(self, cancel: Cancel, over: Callable[[float], bool]):
        super().__init__()
        self.cancel, self.over, self.started = cancel, over, time.monotonic()
        self.error: Exception | None = None

    def is_set(self) -> bool:
        try:
            return self.cancel.is_set() or self.over(time.monotonic() - self.started)
        except Exception as exc:              # The program is stopped first, then the error goes up.
            self.error = exc
            return True


def _run(argv: list[str], plan: CapturePlan, watch: _Watch, receive: Callable[[bytes], object] | None = None,
         ) -> ToolResult:
    try:
        result = run_tool(argv, timeout=plan.seconds + 30, cancel=watch, on_stdout=receive)
    except OSError as exc:                    # From `receive`, which writes the file of tcpdump.
        return ToolResult(1, b"", exc.strerror or str(exc), time.monotonic() - watch.started)
    if watch.error is not None:
        raise watch.error
    return result


# Recording

@dataclass(slots=True)
class Stored:
    """A capture made by this computer and kept in its workspace."""
    name: str
    at: str = ""
    interface: str = ""
    mac: str = ""                             # of the interface that captured
    addresses: list[str] = field(default_factory=list)
    filter: str = ""
    whole: bool = False
    seconds: float = 0.0
    packets: int | None = None                # in its files, unknown when the program did not say it
    lost: int | None = None
    notices: list[Message] = field(default_factory=list)      # why it ended before its duration
    files: list[Path] = field(default_factory=list)
    until: str = ""                           # date of its automatic deletion, empty when there is none

    @property
    def size(self) -> int:
        return _size(self.files)


# Written next to the files of a capture, with the types accepted when it is read again.
_ABOUT: dict[str, Any] = {"at": str, "interface": str, "mac": str, "addresses": list, "filter": str, "whole": bool,
                          "seconds": (int, float), "packets": int, "lost": int, "notices": list}


def record(ws: Workspace, plan: CapturePlan, *, tool: CaptureTool | None = None, cancel: Cancel | None = None,
           progress: Progress | None = None) -> Stored:
    """Capture until the duration, the size or the operator ends it. A capture stopped before its end is kept."""
    plan, tool, cancel = plan.validated(), tool or detect(), cancel or Cancel()
    if tool.problem is not None:
        raise ToolError(tool.problem)
    if plan.files > 1 and tool.name == "tcpdump":
        raise RuxError("Only dumpcap can divide a capture in several files. Install Wireshark or tshark.")
    folder = _folder(ws)
    _room(ws, folder, plan)
    check_filter(tool, plan)
    link = plan.interface
    kept = _reserve(folder, Stored("", utc_now(), link.title, link.mac or "", [str(a) for a in link.addresses],
                                   plan.filter, plan.whole))
    target = folder / f"{kept.name}.{'pcap' if tool.name == 'tcpdump' else 'pcapng'}"

    def over(seconds: float) -> bool:
        size = _size(_parts(folder, kept.name))
        if progress is not None:
            progress(seconds, size)
        # dumpcap and tshark know their limits. tcpdump only stops when it is asked to.
        return tool.name == "tcpdump" and (seconds >= plan.seconds or size >= plan.megabytes * 1_000_000)

    try:
        if tool.name == "tcpdump":
            with _private_file(target) as out:
                result = _run(command(tool, plan), plan, _Watch(cancel, over), lambda data: _write(out, data))
        else:
            result = _run(command(tool, plan, target), plan, _Watch(cancel, over))
        kept.files, kept.seconds = _parts(folder, kept.name), round(result.seconds, 1)
        accident = bool(result.returncode) and not result.cancelled
        if accident and not _begun(kept.files):
            raise _failure(result, plan)
    except BaseException:
        _erase(folder, kept.name)
        raise
    # The program also counts what a rotation has replaced, and what a full disk refused.
    whole = not accident and (plan.files == 1 or "_00001_" in kept.files[0].name)
    kept.packets = _told(_CAPTURED, result.stderr) if whole else None
    kept.lost = _told(_LOST, result.stderr)
    if accident or (result.seconds < plan.seconds and not cancel.is_set()):
        kept.notices = [_ending(kept, plan, result)]
    for part in kept.files:
        _protect(part)
    try:
        with atomic_output(folder / f"{kept.name}.json", private=True) as about:
            about.write(_about(kept))
    except OSError:
        pass                                  # The disk is full. The description written at the start stays.
    prune(ws)
    return _dated(ws, kept)


def _begun(files: list[Path]) -> bool:
    """Whether a capture that failed contains at least one packet."""
    for path in files:
        try:
            with opened(path) as found:
                if next(iter(found), None) is not None:
                    return True
        except ImportRejected:
            continue                          # Even its header was not written.
    return False


def _ending(kept: Stored, plan: CapturePlan, result: ToolResult) -> Message:
    """Why a capture ended before its duration, when the operator did not ask for it."""
    lasted = duration(kept.seconds)
    if plan.files == 1 and kept.size >= plan.megabytes * 1_000_000:
        return Message.of("The capture ended after {duration}, when it reached its size limit ({size}).",
                          duration=lasted, size=volume(plan.megabytes * 1_000_000))
    return Message.of("The capture ended after {duration}: {reason}", duration=lasted, reason=_reason(result))


def _reserve(folder: Path, kept: Stored) -> Stored:
    """Give a free name to a capture, and describe it now: it stays recognisable if this program dies."""
    link = re.sub(r"[^A-Za-z0-9]+", "-", kept.interface).strip("-")[:40]
    base = "-".join(filter(None, (stamp(), link)))
    for number in count(1):
        kept.name = base if number == 1 else f"{base}-{number}"
        try:
            with _private_file(folder / f"{kept.name}.json") as about:
                about.write(_about(kept).encode())
            return kept
        except FileExistsError:
            continue                          # Another capture of the same second.
    raise AssertionError


def _write(out: IO[bytes], data: bytes) -> None:
    """Without buffer: the size on the disk decides when to stop. A full disk only takes the beginning."""
    rest = memoryview(data)
    while rest:
        rest = rest[out.write(rest):]


_CAPTURED = re.compile(r"Packets captured: (\d+)|(\d+) packets? captured")
_LOST = re.compile(r"received/dropped on interface .*?: \d+/(\d+)|(\d+) packets? dropped (?:by kernel|from)")


def _told(pattern: re.Pattern[str], text: str) -> int | None:
    found = pattern.search(text)
    return int(found[1] or found[2]) if found else None


def _folder(ws: Workspace) -> Path:
    folder = ws.folder(FOLDER)
    _protect(folder, 0o700)
    return folder


def _protect(path: Path, mode: int = 0o600) -> None:
    if os.name == "posix":                    # On Windows the folder of the user is already private.
        path.chmod(mode)


def _private_file(path: Path) -> IO[bytes]:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    return os.fdopen(os.open(path, flags, 0o600), "wb", buffering=0)


def _room(ws: Workspace, folder: Path, plan: CapturePlan) -> None:
    allowed, used = int(ws.setting("captures_mb")), sum(s.size for s in captures(ws)) // 1_000_000
    if used + plan.megabytes > allowed:
        raise RuxError("The captures of this workspace use {used} MB of the {allowed} MB allowed. Delete some of "
                       "them, ask for a smaller one, or raise this limit in the settings.", used=used,
                       allowed=allowed)
    free = shutil.disk_usage(folder).free // 1_000_000
    if free < plan.megabytes + ROOM:
        raise RuxError("The disk has only {free} MB left, which is not enough for this capture.", free=free)


# Stored captures

def _parts(folder: Path, name: str) -> list[Path]:
    """Files of one capture in their order. A rotating one adds a number and a date to its name."""
    # The name can contain the special characters of `glob` when the operator put the file there.
    pattern = re.compile(re.escape(name) + r"(_\d{5}_\d{14})?\.(?i:pcapng|pcap)")
    return sorted(p for p in folder.iterdir() if pattern.fullmatch(p.name))


def _size(files: list[Path]) -> int:
    total = 0
    for path in files:
        try:
            total += path.stat().st_size
        except FileNotFoundError:
            continue                          # A rotating capture has just replaced it.
    return total


def _about(kept: Stored) -> str:
    about = {name: getattr(kept, name) for name in _ABOUT}
    return json.dumps(about | {"notices": [n.dump() for n in kept.notices]}, ensure_ascii=False, indent=1)


def _described(folder: Path, name: str) -> Stored | None:
    """A capture with its description. None when it is missing or damaged."""
    try:
        data = json.loads((folder / f"{name}.json").read_text("utf-8"))
        about = {k: data[k] for k, kind in _ABOUT.items() if isinstance(data.get(k), kind)}
        parse_iso(about["at"])
    except (OSError, ValueError, KeyError, AttributeError):
        return None
    about["notices"] = [Message.load(n) for n in about.get("notices", ())]
    return Stored(name, files=_parts(folder, name), **about)


def captures(ws: Workspace) -> list[Stored]:
    """The captures of the workspace, the most recent first."""
    folder = ws.folder(FOLDER)
    found = [s for p in folder.glob("*.json") if (s := _described(folder, p.stem)) is not None and s.files]
    known = {p for s in found for p in s.files}
    # A file without description still belongs to the list: it takes place, and only its date is known.
    found += [Stored(p.stem, from_epoch(p.stat().st_mtime), files=[p]) for p in folder.iterdir()
              if p.suffix.lower() in (".pcapng", ".pcap") and p not in known]
    return sorted((_dated(ws, s) for s in found), key=lambda s: s.at, reverse=True)


def _dated(ws: Workspace, stored: Stored) -> Stored:
    days = int(ws.setting("keep_captures_days"))
    stored.until = iso(parse_iso(stored.at) + timedelta(days=days)) if days else ""
    return stored


def made_here(ws: Workspace, path: Path) -> Stored | None:
    """The description of a file when this computer captured it for this workspace. None for any other file."""
    folder = ws.folder(FOLDER)
    if path.resolve().parent != folder.resolve():
        return None
    return _described(folder, re.sub(r"_\d{5}_\d{14}$", "", path.stem))


def delete(ws: Workspace, name: str) -> None:
    """Erase a capture. The analysis kept with its run stays readable."""
    if not any(s.name == name for s in captures(ws)):
        raise RuxError("There is no capture called {name}.", name=name)
    try:
        _erase(ws.folder(FOLDER), name)
    except OSError as exc:
        raise RuxError("{name} could not be deleted ({error}).", name=name, error=exc.strerror or exc) from exc


def _erase(folder: Path, name: str) -> None:
    for path in (*_parts(folder, name), folder / f"{name}.json"):
        path.unlink(missing_ok=True)


def prune(ws: Workspace, now: datetime | None = None) -> list[str]:
    """Erase the captures older than the retention of the workspace. Returns their names."""
    moment, gone = iso(now or datetime.now(UTC)), []
    for old in [s.name for s in captures(ws) if s.until and s.until < moment]:
        try:
            delete(ws, old)
        except RuxError:
            continue                          # Windows keeps a file that another program shows. The next pass
        gone.append(old)                      # tries again.
    return gone


# Neighbours

@dataclass(slots=True)
class Heard:
    """The announcements received on one interface."""
    interface: Interface
    at: str = ""
    seconds: float = 0.0
    neighbours: list[Neighbour] = field(default_factory=list)
    notices: list[Message] = field(default_factory=list)

    @property
    def switch(self) -> Neighbour | None:
        """The device at the other end of the cable, with its port. None when several ones announce themselves."""
        found = by_device(self.neighbours)
        return found[0][0] if len(found) == 1 else None


def listen_neighbours(interface: Interface, *, seconds: int = CDP_SECONDS, tool: CaptureTool | None = None,
                      cancel: Cancel | None = None, heard: Callable[[Neighbour], None] | None = None) -> Heard:
    """Wait for the switch to announce itself over LLDP or CDP: its name, and the port where this computer arrives.

    Nothing is sent. `heard` receives each device at once. The wait still lasts one interval of LLDP, because a
    second device on the same cable would change the conclusion.
    """
    tool, cancel = tool or detect(), cancel or Cancel()
    if tool.problem is not None:
        raise ToolError(tool.problem)
    if not interface.mac:
        raise RuxError("{interface} has no hardware address, so no switch announces itself on it.",
                       interface=interface.title)
    plan = CapturePlan(interface, max(5, min(seconds, 300)), 1,
                       f"{ANNOUNCEMENTS} and not ether src {interface.mac}", whole=True).validated()
    answer, received, read = Heard(interface, utc_now()), bytearray(), 0
    found: dict[tuple[str, str, str], Neighbour] = {}

    def receive(data: bytes) -> None:
        nonlocal read
        received.extend(data)
        read, told = _announced(bytes(received), read)
        for new in told:
            key = (new.protocol, new.chassis, new.port)
            if key in found:
                new.count += found[key].count
            elif heard is not None:
                heard(new)
            found[key] = new

    def over(elapsed: float) -> bool:
        return elapsed >= plan.seconds or len(received) > MAX_HEARD or (bool(found) and elapsed >= LLDP_SECONDS)

    argv = command(tool, plan)
    if tool.name == "tcpdump":
        argv.insert(1, "-U")                  # Deliver each packet as soon as it arrives.
    result = _run(argv, plan, _Watch(cancel, over), receive)
    if result.returncode and not result.cancelled:
        raise _failure(result, plan)
    answer.neighbours, answer.seconds = list(found.values()), round(result.seconds, 1)
    if len(received) > MAX_HEARD:
        answer.notices.append(Message(N_("The wait ended early: this link carries too many announcements.")))
    if not found:
        answer.notices.append(Message.of(
            "No device announced itself during {seconds} seconds. An unmanaged switch never does it, LLDP and CDP "
            "can be disabled on the others, and some network cards keep these messages for themselves.",
            seconds=round(result.seconds)))
    elif answer.switch is None:
        answer.notices.append(Message(N_(
            "Several devices announce themselves on this link. An unmanaged switch, a telephone or a virtual "
            "switch is between them and this computer, so the port is not certain.")))
    return answer


def _announced(data: bytes, read: int) -> tuple[int, list[Neighbour]]:
    """New announcements of a capture that is still being written, and the number of packets read so far."""
    found, number = [], 0
    try:
        for number, (moment, _, length, frame) in enumerate(Capture(BytesIO(data)), 1):
            if number <= read or len(frame) < length:
                continue
            try:
                kind, offset, _ = ethernet(frame)
                name, start = llc(frame, offset) if not kind else ("LLDP" if kind == 0x88CC else "", offset)
                if name in ("LLDP", "CDP"):
                    told = lldp(frame, start) if name == "LLDP" else cdp(frame, start)
                    told.count, told.seen_at = 1, from_epoch(moment / SECOND)
                    found.append(told)
            except UNREADABLE:
                continue                      # A device that breaks the protocol says nothing useful.
    except ImportRejected:
        pass                                  # The first bytes are not complete yet.
    return max(number, read), found
