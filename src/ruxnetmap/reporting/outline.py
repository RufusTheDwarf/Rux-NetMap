"""Outline, links and language of a PDF file, which Qt does not write.

They are appended as an incremental update (ISO 32000-1, 7.5.6): the original objects stay at the
beginning, and a reader uses the most recent version of each one.
"""
from __future__ import annotations

import re
from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import pairwise

# The two forms of a date that Qt writes, in the information of the file and in its XMP description.
_STAMP = re.compile(rb"(?<=\(D:)(?P<compact>\d{14})(?P<shift>[+-]\d\d'\d\d')|"
                    rb"(?<=Date=\")(?P<long>\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)(?P<zone>[+-]\d\d:\d\d)")


@dataclass(frozen=True, slots=True)
class Place:
    sheet: int              # counted from zero
    y: float                # in points, from the top


@dataclass(frozen=True, slots=True)
class Link:
    sheet: int
    area: tuple[float, float, float, float]      # left, top, right and bottom, in points from the top left corner
    target: Place | str                          # inside the document, or the address of a page


@dataclass(frozen=True, slots=True)
class Entry:
    title: str
    place: Place
    inside: list[Entry] = field(default_factory=list)


class _File:
    def __init__(self, data: bytes, heights: Sequence[float]):
        self.data, self.heights = data, heights
        self.start = int(re.findall(rb"startxref\s+(\d+)", data)[-1])
        head = _find(rb"xref\s+0 (\d+)\s+", data[self.start:self.start + 64])
        table = self.start + head.end()
        size = int(head[1])
        self.offsets = [int(data[table + 20 * i:table + 20 * i + 10]) for i in range(size)]
        trailer = data[table + 20 * size:]
        self.root, self.info = (int(_find(rb"/%s (\d+) 0 R" % name, trailer)[1]) for name in (b"Root", b"Info"))
        self.identity = _find(rb"/ID \[[^\]]*\]", trailer)[0]
        self.catalogue = self.read(self.root)
        pages = self.read(int(_find(rb"/Pages (\d+) 0 R", self.catalogue)[1]))
        self.pages = [int(n) for n in re.findall(rb"(\d+) 0 R", _find(rb"/Kids\s*\[(.*?)\]", pages)[1])]
        if len(self.pages) != len(heights):
            raise ValueError("Unexpected number of pages.")
        self.objects: dict[int, bytes] = {}
        self.next = size
        for table in {int(n) for n in re.findall(rb"/ToUnicode (\d+) 0 R", data)}:
            self._spaces(self.offsets[table])
        self.data = _STAMP.sub(_universal, self.data)

    def _spaces(self, start: int) -> None:
        """Qt declares a tab where a space is drawn, since they share a glyph: a search for two words would fail."""
        end = self.data.index(b"endstream", start)
        characters = re.sub(rb"(?<=[\[ ])<0009>", b"<0020>", self.data[start:end])     # The same length.
        self.data = self.data[:start] + characters + self.data[end:]

    def read(self, number: int) -> bytes:
        return _find(rb"\d+ 0 obj\s*(.*?)\s*endobj", self.data[self.offsets[number]:])[1]

    def add(self, content: bytes = b"") -> int:
        self.objects[self.next] = content
        self.next += 1
        return self.next - 1

    def place(self, place: Place) -> bytes:
        top = self.heights[place.sheet] - max(0.0, place.y - 12)
        return b"[%d 0 R /XYZ 0 %.1f null]" % (self.pages[place.sheet], top)

    def link(self, link: Link) -> int:
        height, (x, top, x2, low) = self.heights[link.sheet], link.area
        if isinstance(link.target, Place):
            action = b"/Dest " + self.place(link.target)
        else:
            address = re.sub(rb"([()\\])", rb"\\\1", link.target.encode("ascii", "replace"))
            action = b"/A << /S /URI /URI (" + address + b") >>"
        return self.add(b"<< /Type /Annot /Subtype /Link /F 4 /Border [0 0 0] /Rect [%.1f %.1f %.1f %.1f] " % (
            x, height - low, x2, height - top) + action + b" >>")

    def level(self, entries: list[Entry], parent: int) -> bytes:
        """Write the entries of one level, and return how their parent refers to them."""
        numbers = [self.add() for _entry in entries]
        for i, (number, entry) in enumerate(zip(numbers, entries)):
            near = b"/Prev %d 0 R " % numbers[i - 1] if i else b""
            near += b"/Next %d 0 R " % numbers[i + 1] if i + 1 < len(numbers) else b""
            # A negative number of descendants keeps the branch closed.
            below = self.level(entry.inside, number) + b" /Count -%d" % len(entry.inside) if entry.inside else b""
            title = b"<FEFF" + entry.title.encode("utf-16-be", "replace").hex().upper().encode() + b">"
            self.objects[number] = b"<< /Title %s /Parent %d 0 R /Dest %s %s%s >>" % (
                title, parent, self.place(entry.place), near, below)
        return b"/First %d 0 R /Last %d 0 R" % (numbers[0], numbers[-1])

    def written(self) -> bytes:
        out = bytearray(self.data)
        places = {}
        for number, content in sorted(self.objects.items()):
            places[number] = len(out) + 1
            out += b"\n%d 0 obj\n%s\nendobj" % (number, content)
        start = len(out) + 1
        out += b"\nxref\n0 1\n0000000000 65535 f \n"
        known = sorted(places)
        cuts = [0, *(i for i, (a, b) in enumerate(pairwise(known), 1) if b != a + 1), len(known)]
        for low, high in pairwise(cuts):
            out += b"%d %d\n" % (known[low], high - low)
            out += b"".join(b"%010d 00000 n \n" % places[n] for n in known[low:high])
        out += b"trailer\n<< /Size %d /Root %d 0 R /Info %d 0 R %s /Prev %d >>\nstartxref\n%d\n%%%%EOF\n" % (
            self.next, self.root, self.info, self.identity, self.start, start)
        return bytes(out)


def _universal(match: re.Match[bytes]) -> bytes:
    """The date of the file without the time zone of its author, in the same number of characters."""
    compact = match["compact"] is not None
    date, zone = (match["compact"], match["shift"]) if compact else (match["long"], match["zone"])
    form = "%Y%m%d%H%M%S" if compact else "%Y-%m-%dT%H:%M:%S"
    shift = re.sub(rb"\D", b"", zone[1:]).decode()
    away = timedelta(hours=int(shift[:2]), minutes=int(shift[2:])) * (-1 if zone[:1] == b"-" else 1)
    moment = datetime.strptime(date.decode(), form) - away
    return moment.strftime(form).encode() + b"+" + re.sub(rb"\d", b"0", zone[1:])


def complete(data: bytes, heights: Sequence[float], links: Sequence[Link], entries: list[Entry],
             language: str) -> bytes:
    """The same file with its links and its outline. An unexpected structure leaves it as it is."""
    try:
        file = _File(data, heights)
        for index, page in enumerate(file.pages):
            if numbers := [file.link(link) for link in links if link.sheet == index]:
                array = int(_find(rb"/Annots (\d+) 0 R", file.read(page))[1])
                file.objects[array] = b"[" + b" ".join(b"%d 0 R" % n for n in numbers) + b"]"
        extra = b" /Lang (%s) /ViewerPreferences << /DisplayDocTitle true >>" % language.encode()
        if entries:
            root = file.add()
            file.objects[root] = b"<< /Type /Outlines %s /Count %d >>" % (file.level(entries, root), len(entries))
            extra += b" /PageMode /UseOutlines /Outlines %d 0 R" % root
        file.objects[file.root] = re.sub(rb"\s*>>\s*\Z", b"", file.catalogue) + extra + b" >>"
        return file.written()
    except (LookupError, ValueError):
        return data      # Every page is there and readable. Only the navigation is missing.


def _find(pattern: bytes, data: bytes) -> re.Match[bytes]:
    found = re.search(pattern, data, re.S)
    if found is None:
        raise ValueError("This file was not written as expected.")
    return found
