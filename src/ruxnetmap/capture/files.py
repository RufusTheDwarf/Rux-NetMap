"""Packet captures in the pcap and pcapng formats: a streaming reader, also for gzip, and a small writer.

One packet is in memory at a time. Every length comes from the file, so it is checked before it is used. A file
without its end keeps what precedes. A file that contradicts itself is refused: after a wrong length, nothing says
where the next packet starts.
"""
from __future__ import annotations

import gzip
import io
import stat
import struct
import zlib
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from dataclasses import dataclass
from math import gcd
from pathlib import Path
from typing import IO, Any

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.text import clean

# Date in nanoseconds since 1970 (0 when the file gives none, or an impossible one), number of the interface, length
# on the network, captured bytes. A plain tuple: it is created for every packet.
Packet = tuple[int, int, int, bytes]

# Link types (https://www.tcpdump.org/linktypes.html)
NULL, ETHERNET, RAW, LOOP, COOKED, COOKED2 = 0, 1, 101, 108, 113, 276
LINKS = {NULL: "BSD loopback", ETHERNET: "Ethernet", 12: "raw IP", 14: "raw IP", RAW: "raw IP",
         LOOP: "OpenBSD loopback", COOKED: "Linux cooked", 228: "raw IPv4", 229: "raw IPv6",
         COOKED2: "Linux cooked v2",
         # Announced to the operator, not read.
         9: "PPP", 50: "PPP", 51: "PPPoE", 105: "802.11", 119: "802.11 Prism", 127: "802.11 radiotap",
         163: "802.11 AVS", 187: "Bluetooth", 189: "USB", 192: "PPI", 195: "802.15.4", 201: "Bluetooth",
         220: "USB", 227: "CAN", 230: "802.15.4", 239: "nflog", 249: "USBPcap", 251: "Bluetooth LE", 253: "netlink"}

MAX_PACKET = 1 << 18           # limit of Wireshark and tcpdump for one packet
MAX_BLOCK = 1 << 24
MAX_INTERFACES = 1024
SECOND = 1_000_000_000
LAST = 1 << 63                 # date in 2262, when a signed number of nanoseconds ends

_PCAP = {b"\xd4\xc3\xb2\xa1": ("<", 1000), b"\xa1\xb2\xc3\xd4": (">", 1000),
         b"\x4d\x3c\xb2\xa1": ("<", 1), b"\xa1\xb2\x3c\x4d": (">", 1)}
_SECTION = b"\x0a\x0d\x0d\x0a"
MAGICS = frozenset({*_PCAP, _SECTION})       # first four bytes of a readable file
_ORDERS = {b"\x4d\x3c\x2b\x1a": "<", b"\x1a\x2b\x3c\x4d": ">"}
_VERSIONS = ((1, 0), (1, 2))   # The second one was written by a few programs and has the same layout.
_GZIP = b"\x1f\x8b"
_COMPRESSED = (_GZIP, b"\x28\xb5\x2f\xfd", b"\x04\x22\x4d\x18", b"\xfd7zX", b"BZh", b"PK\x03\x04")
# Types of blocks, and codes of the options that are read.
_HEADER, _INTERFACE, _OBSOLETE, _SIMPLE, _STATISTICS, _ENHANCED, _SECRETS = 0x0A0D0D0A, 1, 2, 3, 5, 6, 10
_PACKETS = frozenset({_OBSOLETE, _SIMPLE, _ENHANCED})
_SYSTEM, _PROGRAM = 3, 4
_NAME, _DESCRIPTION, _RESOLUTION, _FILTER, _SHIFT = 2, 3, 9, 11, 14
_LOST = (5, 7)                 # by the interface, by the system


@dataclass(slots=True)
class Tap:
    """One interface described by the file, and how to read its dates."""
    link: int
    name: str = ""
    filter: str = ""
    snap: int = 0              # bytes kept for each packet, 0 when the file does not say it
    lost: int = 0              # packets the capture program could not keep
    scale: int = 1000          # nanoseconds = ticks * scale // divider + shift
    divider: int = 1
    shift: int = 0

    @property
    def title(self) -> str:
        return LINKS.get(self.link, str(self.link))


class Capture:
    """The packets of one capture, read once from the beginning to the end."""

    def __init__(self, stream: IO[bytes], name: str = "", size: int = 0, source: IO[bytes] | None = None):
        self.name, self.size = name, size
        self.taps: list[Tap] = []
        self.notices: list[Message] = []
        self.program = self.system = ""
        self.count = 0                 # packets read, exact once the iteration stops
        self.check: Callable[[], None] = lambda: None      # called between the blocks that are not packets
        self._stream, self._source = stream, source or stream
        magic = stream.read(4)
        if magic in _PCAP:
            self.format = "pcap"
            self._packets = self._pcap(*_PCAP[magic])
        elif magic == _SECTION:
            self.format = "pcapng"
            self._packets = self._pcapng()
        elif magic.startswith(_COMPRESSED):
            raise ImportRejected('"{name}" is compressed. Extract it first.', name=name)
        else:
            raise ImportRejected('"{name}" is not a packet capture. Accepted: pcap and pcapng. Wireshark converts '
                                 'most other formats, and "pktmon etl2pcap" converts the traces of Windows.',
                                 name=name)

    def __iter__(self) -> Iterator[Packet]:
        return self._packets

    @property
    def position(self) -> int:
        """Place in the file, which advances more slowly than the content when it is compressed."""
        return self._source.tell()

    def _damaged(self, problem: str) -> ImportRejected:
        return ImportRejected('"{name}" is damaged after packet {count}: {problem}.', name=self.name,
                              count=self.count, problem=Message(problem))

    def _cut(self, head: bytes = b"") -> None:
        """The end is missing: the program was killed, the disk was full, or the computer stopped."""
        self.notices.append(Message.of(
            "The end of the file was never written. Packets read before this point: {count}." if head else
            "The file ends in the middle of a packet. Packets read before this point: {count}.", count=self.count))

    # pcap: one header, then the packets

    def _pcap(self, order: str, scale: int) -> Iterator[Packet]:
        read = self._stream.read
        header = read(20)
        if len(header) < 20:
            raise self._damaged(N_("its header is incomplete"))
        major, _, _, _, snap, link = struct.unpack(order + "HHiIII", header)
        if major != 2:
            raise self._damaged(N_("its version is unknown"))
        # The upper half describes a checksum that some cards leave at the end of the frames.
        self.taps.append(Tap(link & 0xFFFF, snap=snap))
        unpack = struct.Struct(order + "IIII").unpack
        count = 0
        while head := read(16):
            self.count = count
            if len(head) < 16:
                return self._cut()
            seconds, fraction, captured, length = unpack(head)
            if captured > MAX_PACKET:
                raise self._damaged(N_("a packet has an impossible size"))
            if not length and not any(head):
                return self._cut(head)
            data = read(captured)
            if len(data) < captured:
                return self._cut()
            count += 1
            yield seconds * SECOND + fraction * scale, 0, length if length > captured else captured, data
        self.count = count
        return None

    # pcapng: a chain of blocks, each one framed by its length

    def _pcapng(self) -> Iterator[Packet]:
        read = self._stream.read
        head = _SECTION + read(4)
        order, base = "<", 0
        header, enhanced = struct.Struct("<II").unpack, struct.Struct("<IIIII").unpack_from
        last, scale, divider, shift = -1, 1, 1, 0
        count, skipped, readable = 0, False, False
        while head:
            self.count = count
            if len(head) < 8:
                return self._cut()
            kind, size = header(head)
            start = b""
            if kind == _HEADER:            # The same in both byte orders. The next field tells which one follows.
                start = read(4)
                if len(start) < 4:
                    return self._cut()
                if start not in _ORDERS:
                    raise self._damaged(N_("the byte order of a section is unknown"))
                order, base, last = _ORDERS[start], len(self.taps), -1
                header = struct.Struct(order + "II").unpack
                enhanced = struct.Struct(order + "IIIII").unpack_from
                kind, size = header(head)
            if size < 12 or size & 3 or size > MAX_BLOCK:
                if not any(head):
                    return self._cut(head)
                raise self._damaged(N_("a block has an impossible size"))
            body = start + read(size - 8 - len(start))
            if len(body) < size - 8:
                return self._cut()
            if body[-4:] != head[4:]:
                raise self._damaged(N_("the two sizes of a block are different"))
            head = read(8)
            if kind == _HEADER:
                skipped = self._foreign(struct.unpack_from(order + "HH", body, 4))
                readable = readable or not skipped
            if skipped:                    # The specification asks to go to the next section.
                self.check()
                continue
            if kind == _ENHANCED and size >= 32:
                number, high, low, captured, length = enhanced(body)
                offset = 20
            elif kind == _OBSOLETE and size >= 32:
                number, high, low, captured, length = struct.unpack_from(order + "HxxIIII", body)
                offset = 20
            elif kind == _SIMPLE and size >= 16:
                length, = struct.unpack_from(order + "I", body)
                number, high, low, offset = 0, 0, 0, 4
                captured = min(length, size - 16)
                if base < len(self.taps) and self.taps[base].snap:
                    captured = min(captured, self.taps[base].snap)
            elif kind in _PACKETS:
                raise self._damaged(N_("a packet has an impossible size"))
            else:
                self.check()
                self._describe(kind, body, order, base)
                continue
            number += base
            if number != last:
                if number >= len(self.taps):
                    raise self._damaged(N_("a packet belongs to no interface"))
                tap = self.taps[number]
                last, scale, divider, shift = number, tap.scale, tap.divider, tap.shift
            if captured > MAX_PACKET or offset + captured > size - 12:
                raise self._damaged(N_("a packet has an impossible size"))
            count += 1
            # A simple block has no date.
            moment = (high << 32 | low) * scale // divider + shift if offset == 20 else 0
            yield (moment if 0 < moment < LAST else 0, number, length if length > captured else captured,
                   body[offset:offset + captured])
        self.count = count
        if not readable:
            raise self._damaged(N_("its version is unknown"))
        return None

    def _foreign(self, version: tuple[int, ...]) -> bool:
        """A section whose blocks can have another layout."""
        if version in _VERSIONS:
            return False
        text = N_("A part of this file uses the version {version} of its format, which is unknown. Its packets "
                  "were not read.")
        if not any(n.text == text for n in self.notices):
            self.notices.append(Message.of(text, version="{}.{}".format(*version)))
        return True

    def _describe(self, kind: int, body: bytes, order: str, base: int) -> None:
        """The blocks that surround the packets. The unknown ones are allowed by the format, and skipped."""
        if kind == _HEADER:
            found = dict(_options(body, 16, order))
            self.system = self.system or clean(found.get(_SYSTEM), 80)
            self.program = self.program or clean(found.get(_PROGRAM), 80)
        elif kind == _INTERFACE and len(body) >= 12:
            if len(self.taps) >= MAX_INTERFACES:
                raise self._damaged(N_("it describes too many interfaces"))
            link, snap = struct.unpack_from(order + "HxxI", body)
            found = dict(_options(body, 8, order))
            tap = Tap(link, clean(found.get(_DESCRIPTION) or found.get(_NAME), 80), snap=snap)
            tap.filter = clean(found.get(_FILTER, b"")[1:], 200)      # The first byte tells its form.
            code = (found.get(_RESOLUTION) or b"\x06")[0]
            units = 1 << (code & 0x7F) if code & 0x80 else 10 ** code
            shared = gcd(units, SECOND)
            tap.scale, tap.divider = SECOND // shared, units // shared
            if len(moved := found.get(_SHIFT, b"")) == 8:
                tap.shift = int.from_bytes(moved, "little" if order == "<" else "big", signed=True) * SECOND
            self.taps.append(tap)
        elif kind == _STATISTICS and len(body) >= 16:
            number = base + struct.unpack_from(order + "I", body)[0]
            found = dict(_options(body, 12, order))
            values = [struct.unpack(order + "Q", found[c])[0] for c in _LOST if len(found.get(c, b"")) == 8]
            if number < len(self.taps):
                self.taps[number].lost = sum(values)
        elif kind == _SECRETS and not any("secrets" in n.text for n in self.notices):
            self.notices.append(Message(N_("This file contains the secrets of encrypted sessions. They were not "
                                           "used. Remove them before you give this file to anybody.")))


def _options(body: bytes, offset: int, order: str) -> Iterator[tuple[int, bytes]]:
    head = struct.Struct(order + "HH").unpack_from
    while offset + 8 <= len(body):       # The last four bytes repeat the size of the block.
        code, size = head(body, offset)
        if not code or offset + 4 + size > len(body) - 4:
            return
        yield code, body[offset + 4:offset + 4 + size]
        offset += 4 + (size + 3 & ~3)


class _Extracted(io.RawIOBase):
    """Content of a capture compressed with gzip. A small file can hide an enormous one, so its size is limited."""

    def __init__(self, source: IO[bytes], name: str):
        self._content: io.BufferedIOBase = gzip.GzipFile(fileobj=source, mode="rb")
        self._name, self._left = name, config.MAX_CAPTURE_BYTES
        self.notices: list[Message] = []

    def readable(self) -> bool:
        return True

    def readinto(self, buffer: Any) -> int:
        try:
            data = self._content.read1(len(buffer))       # `read` would lose what precedes a missing end.
        except EOFError:
            self.notices.append(Message(N_("The end of this compressed file is missing.")))
            self._content = io.BytesIO()          # Nothing else can be read.
            return 0
        except (zlib.error, gzip.BadGzipFile) as exc:
            raise ImportRejected('"{name}" is damaged: its compressed content is not valid.',
                                 name=self._name) from exc
        self._left -= len(data)
        if self._left < 0:
            raise ImportRejected('"{name}" is larger than the accepted limit once it is extracted ({limit} MB).',
                                 name=self._name, limit=config.MAX_CAPTURE_BYTES >> 20)
        buffer[:len(data)] = data
        return len(data)


def recognised(head: bytes) -> bool:
    """Whether a file that starts with these bytes is a capture, compressed with gzip or not."""
    if head.startswith(_GZIP):
        try:
            head = zlib.decompressobj(zlib.MAX_WBITS | 16).decompress(head, 4)      # 16: a gzip header is expected.
        except zlib.error:
            return False
    return head[:4] in MAGICS


@contextmanager
def opened(path: Path | str) -> Iterator[Capture]:
    """A capture file chosen by the operator."""
    path = Path(path)
    name = clean(path.name, 120)
    try:
        info = path.stat()
        if not stat.S_ISREG(info.st_mode):
            raise ImportRejected('"{name}" is not a file.', name=name)
        if not info.st_size:
            raise ImportRejected('"{name}" is empty.', name=name)
        if info.st_size > config.MAX_CAPTURE_BYTES:
            raise ImportRejected('"{name}" is larger than the accepted limit ({limit} MB). Wireshark contains a '
                                 'program that divides it: editcap -c 1000000 {name} part.pcapng', name=name,
                                 limit=config.MAX_CAPTURE_BYTES >> 20)
        with path.open("rb", buffering=1 << 20) as stream:
            compressed = stream.read(2) == _GZIP
            stream.seek(0)
            if not compressed:
                yield Capture(stream, name, info.st_size)
                return
            content = _Extracted(stream, name)
            capture = Capture(io.BufferedReader(content, 1 << 20), name, info.st_size, stream)
            capture.notices = content.notices
            yield capture
    except OSError as exc:
        raise ImportRejected('"{name}" cannot be read ({error}).', name=name, error=exc.strerror or exc) from exc


def save(stream: IO[bytes], packets: Iterable[Packet], link: int = ETHERNET) -> int:
    """Write packets of one link type in the pcap format, with their nanoseconds. Returns their number."""
    stream.write(struct.pack("<IHHiIII", 0xA1B23C4D, 2, 4, 0, 0, MAX_PACKET, link))
    pack = struct.Struct("<IIII").pack
    count = 0
    for time, _, length, data in packets:
        stream.write(pack(time // SECOND, time % SECOND, len(data), length) + data)
        count += 1
    return count
