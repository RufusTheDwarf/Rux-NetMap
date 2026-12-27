"""DNS message codec for unicast DNS, mDNS and NetBIOS name service answers.

Every length and pointer comes from the network. Decoding is bounded and refuses
cycles, truncated records and oversized names.
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv6Address

A, NS, CNAME, SOA, PTR, TXT, AAAA, SRV, NSEC, ANY = 1, 2, 5, 6, 12, 16, 28, 33, 47, 255
TYPES = {A: "A", NS: "NS", CNAME: "CNAME", SOA: "SOA", PTR: "PTR", 15: "MX", TXT: "TXT", AAAA: "AAAA",
         SRV: "SRV", NSEC: "NSEC", 41: "OPT", 65: "HTTPS", ANY: "ANY"}
RCODES = {0: "NOERROR", 1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}
MAX_RECORDS = 512


class DnsError(ValueError):
    """The message is malformed."""


@dataclass(frozen=True, slots=True)
class Record:
    name: str
    type: int
    ttl: int
    value: object   # address, name, (priority, weight, port, target) or tuple of TXT byte strings


@dataclass(slots=True)
class Message:
    ident: int
    flags: int
    questions: list[tuple[str, int]] = field(default_factory=list)
    answers: list[Record] = field(default_factory=list)
    authority: list[Record] = field(default_factory=list)
    additional: list[Record] = field(default_factory=list)

    @property
    def response(self) -> bool:
        return bool(self.flags & 0x8000)

    @property
    def truncated(self) -> bool:
        return bool(self.flags & 0x0200)

    @property
    def rcode(self) -> int:
        return self.flags & 0xF

    @property
    def records(self) -> list[Record]:
        return [*self.answers, *self.authority, *self.additional]


def encode_name(name: str) -> bytes:
    out = b""
    for label in split_name(name.rstrip(".")):
        raw = label.encode("utf-8")
        if not 1 <= len(raw) <= 63:
            raise DnsError(f"Invalid label in {name!r}.")
        out += bytes([len(raw)]) + raw
    if len(out) > 254:
        raise DnsError("Name too long.")
    return out + b"\0"


def split_name(name: str) -> list[str]:
    """Split on dots that are not escaped. DNS-SD instance names can contain dots."""
    labels, current, escaped = [], "", False
    for char in name:
        if escaped:
            current, escaped = current + char, False
        elif char == "\\":
            escaped = True
        elif char == ".":
            labels.append(current)
            current = ""
        else:
            current += char
    return [*labels, current] if current or labels else []


def query(name: str, kind: int, ident: int, *, recursive: bool = False, unicast: bool = False) -> bytes:
    return queries([(name, kind)], ident, recursive=recursive, unicast=unicast)


def queries(items: list[tuple[str, int]], ident: int, *, recursive: bool = False,
            unicast: bool = False) -> bytes:
    """`unicast` sets the mDNS QU bit, asking for a direct answer (RFC 6762, 5.4)."""
    out = struct.pack("!6H", ident, 0x0100 if recursive else 0, len(items), 0, 0, 0)
    for name, kind in items:
        out += encode_name(name) + struct.pack("!HH", kind, 0x8001 if unicast else 1)
    return out


def read_name(packet: bytes, offset: int) -> tuple[str, int]:
    """Decode a possibly compressed name. Returns it with the offset of the next field."""
    labels: list[str] = []
    visited: set[int] = set()
    end: int | None = None
    length = 0
    while offset < len(packet) and offset not in visited and len(visited) < 128:
        visited.add(offset)
        size = packet[offset]
        if size == 0:
            return ".".join(labels), offset + 1 if end is None else end
        if size & 0xC0 == 0xC0:
            if offset + 1 >= len(packet):
                break
            if end is None:
                end = offset + 2
            offset = ((size & 0x3F) << 8) | packet[offset + 1]
            continue
        if size & 0xC0:
            break
        part = packet[offset + 1:offset + size + 1]
        length += size + 1
        if len(part) != size or length > 254:
            break
        labels.append(part.decode("utf-8", "replace").replace("\\", "\\\\").replace(".", "\\."))
        offset += size + 1
    raise DnsError("Invalid or cyclic name.")


def _rdata(packet: bytes, offset: int, size: int, kind: int) -> object:
    raw = packet[offset:offset + size]
    if kind == A and size == 4:
        return IPv4Address(raw)
    if kind == AAAA and size == 16:
        return IPv6Address(raw)
    if kind in (PTR, CNAME, NS):
        name, end = read_name(packet, offset)
        if end != offset + size:
            raise DnsError("Name longer than its record.")
        return name
    if kind == SRV and size >= 7:
        priority, weight, port = struct.unpack_from("!3H", raw)
        return priority, weight, port, read_name(packet, offset + 6)[0]
    if kind == TXT:
        parts, position = [], 0
        while position < len(raw):
            length = raw[position]
            parts.append(raw[position + 1:position + 1 + length])
            position += 1 + length
        return tuple(p for p in parts if p)
    return raw


def decode(packet: bytes) -> Message:
    try:
        ident, flags, *counts = struct.unpack_from("!6H", packet)
        if sum(counts) > MAX_RECORDS:
            raise DnsError("Too many records.")
        message, offset = Message(ident, flags), 12
        for _ in range(counts[0]):
            name, offset = read_name(packet, offset)
            kind, _ = struct.unpack_from("!HH", packet, offset)
            message.questions.append((name, kind))
            offset += 4
        for count, section in zip(counts[1:], (message.answers, message.authority, message.additional)):
            for _ in range(count):
                name, offset = read_name(packet, offset)
                kind, _, ttl, size = struct.unpack_from("!HHIH", packet, offset)
                offset += 10
                if offset + size > len(packet):
                    raise DnsError("Truncated record.")
                section.append(Record(name, kind, ttl, _rdata(packet, offset, size, kind)))
                offset += size
        return message
    except (struct.error, IndexError) as exc:
        raise DnsError("Truncated message.") from exc


def txt_values(parts: object) -> dict[str, str]:
    """DNS-SD key/value pairs. Keys are case-insensitive and the first occurrence wins."""
    found: dict[str, str] = {}
    if isinstance(parts, tuple):
        for part in parts:
            key, separator, value = part.partition(b"=")
            name = key.decode("ascii", "ignore").lower()
            if name and name not in found:
                found[name] = value.decode("utf-8", "replace") if separator else ""
    return found
