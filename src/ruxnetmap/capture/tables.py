"""Containers with a limit, shared by the parts of the analysis, and what is said when a limit is reached."""
from __future__ import annotations

import heapq
from array import array
from collections.abc import Callable, Iterable, Iterator, Sized
from ipaddress import ip_address
from typing import Any, Generic, TypeVar

from ruxnetmap.capture.files import SECOND
from ruxnetmap.capture.model import Rate, Spread
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.text import from_epoch
from ruxnetmap.scope.plan import is_private

K = TypeVar("K")
V = TypeVar("V")

LISTED = 2_000                      # rows kept in each list of the result
MAX_SMALL = 2_000                   # servers, announcements, errors
SHORT = 64                          # entries of a list inside a row, such as the names of one server
TOGETHER = 200_000                  # and of all these lists
_LOOPBACK = bytes(15) + b"\1"


class Table(dict[K, V], Generic[K, V]):
    """A dictionary with a limit, which remembers that something was left out."""

    def __init__(self, what: str, limit: int):
        super().__init__()
        self.what, self.limit, self.full = what, limit, False

    def entry(self, key: K, make: Callable[[], V]) -> V | None:
        found = self.get(key)
        if found is None:
            if len(self) >= self.limit:
                self.full = True
                return None
            found = self[key] = make()
        return found


class Limits:
    """The limits of one analysis. The operator is told about each one that was reached."""

    def __init__(self) -> None:
        self.tables: list[Table[Any, Any]] = []
        self.left, self.cut = TOGETHER, False
        self.lists: dict[str, tuple[int, int]] = {}       # rows shown and rows found, when they differ

    def table(self, what: str, limit: int = MAX_SMALL) -> Table[Any, Any]:
        self.tables.append(Table(what, limit))
        return self.tables[-1]

    def room(self, short: Sized, weight: int = 1) -> bool:
        """Whether a list inside a row accepts one more entry. `weight` compares its size with the one of a name."""
        if len(short) < SHORT and self.left >= weight:
            self.left -= weight
            return True
        self.cut = True
        return False

    def add(self, short: list[str], value: str) -> None:
        if value and value not in short and self.room(short):
            short.append(value)

    def largest(self, what: str, rows: Iterable[V], weight: Callable[[V], Any], limit: int = LISTED) -> list[V]:
        """A list of the result, largest first. Rows of the same weight keep their order."""
        rows = list(rows)
        if len(rows) > limit:
            self.lists[what] = limit, len(rows)
        return heapq.nlargest(limit, rows, key=weight)

    def notices(self) -> Iterator[Message]:
        for what, limit in sorted({(t.what, t.limit) for t in self.tables if t.full}):
            yield Message.of("The limit of {limit} {what} was reached. The others are only counted in the totals.",
                             limit=limit, what=Message(what))
        if self.cut:
            yield Message.of("Some lists of names, cards or services are cut after {limit} entries.", limit=SHORT)
        for what, (listed, total) in self.lists.items():
            yield Message.of("The list of the {what} shows {listed} of {total}.", what=Message(what), listed=listed,
                             total=total)


class Series:
    """Durations. Beyond `limit` values, the median and the slowest ones come from a regular sample."""

    __slots__ = ("count", "high", "limit", "low", "step", "values")

    def __init__(self, limit: int = 4096) -> None:
        self.count, self.step, self.limit = 0, 1, limit
        self.low = self.high = 0.0
        self.values = array("d")

    def add(self, nanoseconds: int) -> None:
        value = nanoseconds / 1_000_000
        self.low = min(self.low, value) if self.count else value
        self.high = max(self.high, value)
        if not self.count % self.step:
            self.values.append(value)
            if len(self.values) == self.limit:
                del self.values[1::2]
                self.step *= 2
        self.count += 1

    def spread(self) -> Spread:
        if not self.count:
            return Spread()
        ordered = sorted(self.values)
        middle, late = ordered[len(ordered) // 2], ordered[min(len(ordered) - 1, len(ordered) * 95 // 100)]
        return Spread(self.count, *(round(v, 3) for v in (self.low, middle, late, self.high)))


class Timeline:
    """Traffic by intervals of equal width. They widen with the duration, so their number stays limited."""

    WIDTHS = tuple(int(s * SECOND) for s in (.1, .2, 1, 2, 10, 30, 60, 300, 600, 3600, 21_600, 86_400, 604_800))
    LIMIT = 600

    def __init__(self) -> None:
        self.origin = 0
        self.level, self.width = 0, self.WIDTHS[0]
        self.bins: dict[int, list[int]] = {}
        self.first = self.last = 0

    def interval(self, time: int) -> tuple[int, int]:
        """Limits of the interval that contains a date."""
        if not self.origin:         # The first packets without date join the first interval that has one.
            self.origin = time
        low = time - (time - self.origin) % self.width
        return low, low + self.width

    def add(self, low: int, packets: int, size: int) -> None:
        if not packets:
            return
        number = (low - self.origin) // self.width
        found = self.bins.setdefault(number, [0, 0])
        found[0] += packets
        found[1] += size
        self.first, self.last = min(self.first, number), max(self.last, number)
        while self.last - self.first >= self.LIMIT:
            self._widen()

    def _widen(self) -> None:
        self.level += 1
        wider = self.WIDTHS[self.level] if self.level < len(self.WIDTHS) else self.width * 10
        ratio, self.width = wider // self.width, wider
        self.first, self.last = self.first // ratio, self.last // ratio
        former, self.bins = self.bins, {}
        for number, (packets, size) in former.items():
            found = self.bins.setdefault(number // ratio, [0, 0])
            found[0] += packets
            found[1] += size

    def rate(self) -> Rate:
        if not self.bins:
            return Rate()
        dense = [self.bins.get(i, (0, 0)) for i in range(self.first, self.last + 1)]
        return Rate(self.width / SECOND, [p for p, _ in dense], [s for _, s in dense])


def date(time: int) -> str:
    return from_epoch(time / SECOND) if time else ""


def unicast(ip: bytes) -> bool:
    """An address that one device can have on a network."""
    if len(ip) == 4:
        return 0 < ip[0] < 224 and ip[0] != 127
    return any(ip) and ip[0] != 255 and ip != _LOOPBACK


def local(ip: bytes) -> bool:
    """A private address: the device that uses it can belong to the site."""
    return unicast(ip) and is_private(ip_address(ip))
