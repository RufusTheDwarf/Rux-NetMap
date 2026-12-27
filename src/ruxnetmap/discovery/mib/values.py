"""The rows given by one agent, and how each value is read."""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address, ip_address

from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.mib.objects import BYTES, CARDS, LABELS, LIMITS, MAX_ROWS, OIDS

Oid = tuple[int, ...]
# A number, the bytes of a string or of an address, an object identifier. A text comes from a file written without
# the types: the column that holds it says how to read it.
Value = int | bytes | str | Oid

_NAMES = {oid: name for name, oid in OIDS.items()}
_SIZES = sorted({len(oid) for oid in _NAMES})
_HEX = re.compile(r"(?:[0-9A-Fa-f]{2}[ \n]+)+")
_CARD = re.compile(r"[0-9A-Fa-f]{1,2}(?::[0-9A-Fa-f]{1,2}){5}")


def column(oid: Oid) -> str:
    """Name of the object that this row belongs to, or an empty text."""
    return next((name for size in _SIZES if (name := _NAMES.get(oid[:size]))), "")


@dataclass(slots=True)
class Walk:
    """Rows by column. What is not in the list of the objects is not kept."""
    columns: dict[str, dict[Oid, Value]] = field(default_factory=dict)
    # Columns whose end is unknown, and why: "cut" when they are longer than the limit, or a word of the reader.
    unfinished: dict[str, str] = field(default_factory=dict)

    def __bool__(self) -> bool:
        return any(self.columns.values())

    def add(self, oid: Oid, value: Value) -> bool:
        if not (name := column(oid)):
            return False
        rows, index = self.columns.setdefault(name, {}), oid[len(OIDS[name]):]
        if len(rows) >= LIMITS.get(name, MAX_ROWS) and index not in rows:
            self.unfinished[name] = "cut"
            return False
        rows[index] = value
        return True

    def forget(self, names: Iterable[str]) -> None:
        for name in names:
            self.columns.pop(name, None)
            self.unfinished.pop(name, None)

    def rows(self, name: str) -> dict[Oid, Value]:
        assert name in OIDS, name
        return self.columns.get(name, {})

    def value(self, name: str, index: Oid = (0,)) -> Value | None:
        return self.rows(name).get(index)

    def text(self, name: str, index: Oid = (0,), limit: int = 255) -> str:
        return text(self.value(name, index), limit)

    def number(self, name: str, index: Oid = (0,)) -> int | None:
        return number(self.value(name, index), name)

    def numbers(self, name: str) -> dict[Oid, int]:
        return {index: n for index, value in self.rows(name).items() if (n := number(value, name)) is not None}

    def lines(self) -> Iterator[str]:
        """The rows as snmpwalk -On writes them, so that a reading can be kept, checked and imported again."""
        for name in sorted(self.columns, key=OIDS.__getitem__):
            for index, value in sorted(self.columns[name].items()):
                yield f".{'.'.join(map(str, (*OIDS[name], *index)))} = {_written(name, value)}"


def _written(name: str, value: Value) -> str:
    if isinstance(value, int):
        return f"INTEGER: {value}"
    if isinstance(value, tuple):
        return f"OID: .{'.'.join(map(str, value))}"
    raw = octets(value)
    if name in BYTES or name in CARDS or not all(32 <= byte < 127 for byte in raw):
        return f"Hex-STRING: {raw.hex(' ').upper()} "
    return 'STRING: "' + raw.decode("ascii").replace("\\", "\\\\").replace('"', '\\"') + '"'


def number(value: Value | None, name: str = "") -> int | None:
    if isinstance(value, int):
        return value
    if not isinstance(value, str):
        return None
    if (known := LABELS.get(name, {}).get(value.strip())) is not None:
        return known
    found = re.search(r"\((\d{1,20})\)", value) or re.match(r"\s*(-?\d{1,20})(?![\d.:])", value)
    return int(found[1]) if found else None


def ticks(value: Value | None) -> int | None:
    """Hundredths of a second. Without the types, snmpwalk writes days, hours, minutes and seconds."""
    if isinstance(value, str) and (m := re.fullmatch(r"\s*(\d+):(\d+):(\d+):(\d+)\.(\d+)\s*", value)):
        return ((int(m[1]) * 24 + int(m[2])) * 3600 + int(m[3]) * 60 + int(m[4])) * 100 + int(m[5])
    return number(value)


def octets(value: Value | None) -> bytes:
    if isinstance(value, bytes):
        return value
    if not isinstance(value, str):
        return b""
    return bytes.fromhex(value) if _HEX.fullmatch(value) else value.encode("utf-8", "replace")


def text(value: Value | None, limit: int = 255) -> str:
    if isinstance(value, tuple):
        return ".".join(map(str, value))
    if isinstance(value, int):
        return str(value)
    raw = octets(value).rstrip(b"\0")
    try:
        return clean(raw.decode("utf-8"), limit)
    except UnicodeDecodeError:
        return clean(raw.decode("cp1252", "replace"), limit)


def identifier(value: Value | None) -> Oid:
    if isinstance(value, tuple):
        return value
    if isinstance(value, str) and re.fullmatch(r"\s*\.?\d{1,10}(?:\.\d{1,10}){0,127}\s*", value):
        return tuple(map(int, value.strip().strip(".").split(".")))
    return ()


def card(value: Value | None) -> str | None:
    """Hardware address: six bytes, or the notation of a computer with the MIB files, such as 0:1c:58:4c:60:2."""
    raw = octets(value)
    if len(raw) != 6 and _CARD.fullmatch(written := raw.decode("ascii", "replace")):
        raw = bytes(int(part, 16) for part in written.split(":"))
    return parse_mac(raw) if len(raw) == 6 else None


def address(value: Value | None) -> IP | None:
    if isinstance(value, str) and not _HEX.fullmatch(value):
        try:
            return ip_address(value.strip())
        except ValueError:
            return None
    return packed(octets(value))


def packed(raw: bytes | Oid) -> IP | None:
    """An address of 4 or 16 bytes, followed or not by the 4 bytes of its zone."""
    if len(raw) not in (4, 8, 16, 20) or not all(0 <= n < 256 for n in raw):
        return None
    return IPv4Address(bytes(raw[:4])) if len(raw) < 16 else IPv6Address(bytes(raw[:16]))


def inet(index: Oid, start: int) -> tuple[IP | None, int]:
    """Type, length and bytes of an address inside an index. Returns the position that follows it."""
    if len(index) < start + 2 or not 0 <= index[start + 1] <= 20:
        return None, len(index)
    end = start + 2 + index[start + 1]
    return (packed(index[start + 2:end]) if len(index) >= end else None), end


def usable(ip: IP | None) -> IP | None:
    """An address that can designate a device outside of its own link."""
    if ip is None or ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
        return None
    return ip
