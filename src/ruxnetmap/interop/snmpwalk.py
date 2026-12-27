"""Tables written by snmpwalk, read as if the equipment had been questioned.

An administrator can then give the ports, the neighbours and the learned addresses of a device without giving any
access to it. The file must hold the numeric names of the option -On. The types are optional.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING

from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.discovery.mib import OIDS, SCALARS, Value, Walk, interpret, own_addresses, spread
from ruxnetmap.discovery.mib.objects import BYTES, CARDS
from ruxnetmap.discovery.mib.values import column, identifier, number
from ruxnetmap.interop import Imported, Progress
from ruxnetmap.interop.intake import Entry, Intake, counted
from ruxnetmap.interop.source import Source

if TYPE_CHECKING:
    from ruxnetmap.core.tasks import Cancel
    from ruxnetmap.storage.workspace import Workspace

COMMAND = "snmpwalk -On -v3 ... ADDRESS .1"
MAX_VALUE = 4_096            # characters. The longest object that is read has 255 bytes
MAX_LINES = 400              # of one text. Beyond it, its quotation mark was never closed
MAX_LINE = 1 << 16           # characters read at once

_LINE = re.compile(r"[ \t]*\.?((?:iso|\d{1,10})(?:\.\d{1,10}){1,127})(?:[ \t]*=[ \t]*|[ \t]+)(.*)")
# A tabulation would be the one of a table whose first column holds identifiers.
_NUMERIC = re.compile(r"^[ \t]*\.?(?:iso\.3|1\.3|1\.0)(?:\.\d{1,10}){6,127}(?: |=)", re.M)
_NAMED = re.compile(r"^[ \t]*[A-Z]\w{1,40}-[\w-]{1,60}::[a-zA-Z][\w-]*\.\d\S*(?: |=)", re.M)
_WANTED = tuple(".".join(map(str, oid)) + "." for oid in OIDS.values())
_TYPED = re.compile(r"(?:Wrong Type \(should be [^)]{1,40}\): )?(STRING|Hex-STRING|INTEGER|Integer32|"
                    r"UInteger32|Unsigned32|Gauge32|Counter32|Counter64|Timeticks|OID|IpAddress|BITS|NULL|"
                    r"Opaque): ?(.*)", re.S)
_OPENED = re.compile(r'(?:Wrong Type \([^)]{1,60}\): )?(?:STRING: )?"')
_QUOTE = re.compile(r'(?<!\\)(?:\\\\)*"')         # one that is not escaped
_ABSENT = ("No Such ", "No more variables left")
# snmpwalk writes its errors at once, and its rows when 4 096 bytes are ready. In a file that holds both, a message
# cuts a row, and the last rows come after it.
_STOPPED = re.compile(r'(?:Timeout: No Response from [^"\s]+|Error: OID not increasing: \S+|Error in packet\.|'
                      r'snmp(?:bulk)?walk: [^"]{1,200})$')
_DETAILS = re.compile(r"(?:Reason: |Failed object: | >= ).*|")


def matches(source: Source) -> bool:
    if not source.is_text or (row := _NUMERIC.search(source.start) or _NAMED.search(source.start)) is None:
        return False
    return source.start.count('"', 0, row.start()) % 2 == 0       # otherwise it was pasted in the cell of a table


def load(intake: Intake) -> Imported:
    return _load(intake, None)


def load_walk(source: Path | str | Iterable[str]) -> Walk:
    """Rows of a file, given by its path, or of lines already read."""
    return (_open(Source(source)) if isinstance(source, (Path, str)) else _parse(source)).walk


def import_walk(ws: Workspace, path: Path | str, *, address: str = "", outside: bool = False,
                cancel: Cancel | None = None, progress: Progress | None = None) -> Imported:
    """Read the tables of one device into the inventory. `address` designates it when its tables do not."""
    ip = None
    if address.strip():
        try:
            ip = ip_address(address.strip())
        except ValueError:
            raise ImportRejected("{text} is not an IP address.", text=address) from None
    intake = Intake(ws, Source(path), "snmpwalk", outside)
    intake.cancel, intake.progress = cancel or intake.cancel, progress or intake.progress
    return _load(intake, ip)


def _load(intake: Intake, ip: IP | None) -> Imported:
    source, date = intake.source, intake.source.date
    file = _open(source, intake.step)
    if not file.walk:
        raise ImportRejected('"{name}" contains none of the tables that describe a device. Write it with: '
                             "{command}", name=source.name, command=COMMAND)
    found = interpret(file.walk, ip or _address(intake, file.walk), date)
    main = found.record
    if main.ip is None and main.mac is None:
        raise ImportRejected('"{name}" names neither the address nor the network card of the device. Give its '
                             "address, or write its whole tree: {command}", name=source.name, command=COMMAND)
    intake.notices += file.notices
    if found.cut:
        intake.notices.append(Message.of(
            "Some tables are too long, and only their first rows were kept: {names}.",
            names=", ".join(f"{name}: {limit}" for name, limit in sorted(found.cut.items()))))
    others = spread(found, {main.ip: main} if main.ip is not None else {}, lambda ip: True)
    others += _completed(intake, found.neighbours)
    result = intake.store([Entry([intake.observed(r)]) for r in (main, *others)], started=date, finished=date,
                          status="interrupted" if file.stopped else "completed", links=found.links)
    if result.devices > 1:
        result.notices.append(counted(
            result.devices - 1, N_("One device was read in the neighbour tables. It stays unverified until a scan "
                                   "finds it."),
            N_("{count} devices were read in the neighbour tables. They stay unverified until a scan finds them.")))
    return result


def _address(intake: Intake, walk: Walk) -> IP | None:
    """The address by which the inventory knows this equipment, otherwise the first one of the perimeter."""
    known = {r[0] for r in intake.ws.db.rows("SELECT ip FROM addresses WHERE current = 1")}
    return min(own_addresses(walk), default=None,
               key=lambda ip: (str(ip) not in known, not intake.permits(ip), ip.version, int(ip)))


def _completed(intake: Intake, neighbours: list[HostRecord]) -> list[HostRecord]:
    """Neighbours without an address, when the inventory already knows their card. The map shows the others."""
    return [HostRecord(None, r.mac, "unknown", r.reason, None, r.seen_at, r.facts) for r in neighbours
            if r.ip is None and intake.ws.db.row("SELECT 1 FROM addresses WHERE mac = ?", (r.mac,))]


# The text

@dataclass(slots=True)
class _File:
    walk: Walk = field(default_factory=Walk)
    notices: list[Message] = field(default_factory=list)
    stopped: str = ""            # what snmpwalk wrote when it did not reach the end
    ended: bool = True           # False between this message and the last row of the same walk
    ends: list[tuple[str, str]] = field(default_factory=list)      # last row of each walk that stopped, and why


def _open(source: Source, step: Callable[[float], None] = lambda part: None) -> _File:
    if not _NUMERIC.search(source.start) and _NAMED.search(source.start):
        raise ImportRejected('"{name}" holds names in place of numbers. Write it again with the option -On: '
                             "{command}", name=source.name, command=COMMAND)

    def lines() -> Iterator[str]:
        count = read = 0
        try:
            with source.path.open(encoding=source.encoding, newline="\n") as file:
                while line := file.readline(MAX_LINE):
                    if count % 2_000 == 0:
                        step(read / source.size)
                    count, read = count + 1, read + len(line)
                    yield line
        except OSError as exc:
            raise ImportRejected('"{name}" cannot be read ({error}).', name=source.name,
                                 error=exc.strerror or exc) from exc
        except UnicodeError as exc:
            raise ImportRejected('"{name}" changed while it was read. Import it again.', name=source.name) from exc
    return _parse(lines())


def _parse(lines: Iterable[str]) -> _File:
    file, dotted = _File(), 0
    for name, written in _records(lines, file):
        oid, (value, letters) = _numbers(name), _value(written)
        if value is None:
            continue
        if letters and _hidden(file.walk, oid, letters):
            dotted += 1
        else:
            file.walk.add(oid, value)
    for last, why in file.ends:
        if not (table := column(_numbers(last))) or table in SCALARS:
            continue
        # The rows after a wrong order never come. The ones after a silence exist, so this column says nothing sure.
        if why.startswith("Error: OID"):
            file.walk.unfinished[table] = "loop"
        else:
            file.walk.forget((table,))
    if dotted:
        file.notices.append(Message(N_(
            "Some hardware addresses are written with dots in place of their bytes, as the option -Oa of snmpwalk "
            "does. They were left out. Write the file again without this option.")))
    return file


def _hidden(walk: Walk, oid: tuple[int, ...], letters: str) -> bool:
    """With the option -Oa, a byte that is not a letter becomes a dot: what remains looks like another address."""
    if "." not in letters:
        return False
    name = column(oid)
    kind = CARDS.get(name)
    return name in BYTES or (
        kind is not None and len(letters) == 6 and walk.number(f"{name}Subtype", oid[len(OIDS[name]):]) == kind)


def _numbers(name: str) -> tuple[int, ...]:
    return tuple(map(int, name.split(".")))


def _records(lines: Iterable[str], file: _File) -> Iterator[tuple[str, str]]:
    """Name and complete value of each wanted object. A text or a list of bytes can cover several lines."""
    last, name, parts, size, count, quoted, complete = "", "", [""], 0, 0, False, False
    for line in _without_errors(lines, file):
        count += 1
        if quoted and count < MAX_LINES:
            complete = _QUOTE.search(line) is not None
            quoted = not complete
        elif found := _LINE.fullmatch(line):
            if name:
                yield name, "\n".join(parts)
            row, value = re.sub(r"^iso", "1", found[1]), found[2]
            if not file.ended and last and _numbers(row) <= _numbers(last):      # Another walk begins in the file.
                file.ends.append((last, file.stopped))
                file.ended = True
            opened = _OPENED.match(value)
            complete = opened is not None and _QUOTE.search(value, opened.end()) is not None
            quoted = opened is not None and not complete
            last, name = row, row if f"{row}.".startswith(_WANTED) else ""
            parts, size, count = [value[:MAX_VALUE]], len(value), 0
            continue
        elif complete:
            continue             # Nothing follows a closed quotation mark, except what the terminal wrote.
        if name and size < MAX_VALUE:
            parts.append(line[:MAX_VALUE])
            size += len(line)
    if name:
        yield name, "\n".join(parts)
    if not file.ended and last:
        file.ends.append((last, file.stopped))


def _without_errors(lines: Iterable[str], file: _File) -> Iterator[str]:
    """The lines of the rows. A message that cuts one of them is taken out, and its two parts are joined again."""
    cut, detailed = "", False
    for raw in lines:
        line = raw.rstrip("\r\n")
        if detailed and _DETAILS.fullmatch(line):
            continue
        line, cut, detailed = cut + line, "", False
        if not ("Timeout" in line or "Error" in line or "walk: " in line) or not (said := _STOPPED.search(line)):
            yield line
            continue
        cut, detailed, file.stopped, file.ended = line[:said.start()], True, said[0][:200], False
        file.notices.append(Message.of("snmpwalk stopped before the end: {reason}", reason=file.stopped))


def _value(written: str) -> tuple[Value | None, str]:
    """The value, and its letters when the file gives a text where it could have given bytes."""
    if written.startswith(_ABSENT):
        return None, ""
    typed = _TYPED.fullmatch(written)
    if typed is None or typed[1] == "STRING":
        text = _bare(written if typed is None else typed[2])
        return (text if typed is None else text.encode()), text
    return _typed(typed[1], typed[2]), ""


def _typed(kind: str, text: str) -> Value | None:
    if kind in ("Hex-STRING", "BITS"):
        # The option -OT adds the letters between brackets, and the names of the bits follow their bytes.
        text = re.sub(r"(?<![ \t])[ \t]+\[.*$", " ", text, flags=re.M)
        pairs = re.match(r"\s*((?:[0-9A-Fa-f]{2}(?:\s+|$))*)", text)
        return bytes.fromhex(pairs[1]) if pairs else None
    text = text.partition("\n")[0]
    if kind == "OID":
        return identifier(re.sub(r"^\.?iso\b", "1", text)) or None
    if kind == "IpAddress":
        try:
            return ip_address(text.strip()).packed
        except ValueError:
            return None
    return None if kind in ("NULL", "Opaque") else number(text)


def _bare(text: str) -> str:
    """Without its quotation marks. The space that ends a list of bytes is kept: it tells it from a text."""
    if len(text) > 1 and text[0] == text.rstrip()[-1:] == '"':
        return re.sub(r'\\(["\\])', r"\1", text.rstrip()[1:-1])
    return text
