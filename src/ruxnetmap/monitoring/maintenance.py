"""Maintenance windows: planned periods during which a change of state raises no alert."""
from __future__ import annotations

import re
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, date, datetime, time, timedelta
from ipaddress import ip_network

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, _
from ruxnetmap.core.text import clean, iso, parse_iso
from ruxnetmap.scope.targets import AddressSet

DAYS = (N_("Monday"), N_("Tuesday"), N_("Wednesday"), N_("Thursday"), N_("Friday"), N_("Saturday"), N_("Sunday"))
_HOUR = re.compile(r"([01]?\d|2[0-3]):([0-5]\d)")


@dataclass(frozen=True, slots=True)
class Window:
    """One period, or the same hours every week in the time zone of this computer."""
    start: str                      # date in UTC, or "22:00" every week
    end: str
    days: tuple[int, ...] = ()      # 1 is Monday and 7 is Sunday (ISO 8601). Empty for one period
    target: str = ""                # address or network, empty for every monitor
    note: str = ""
    id: int = 0

    @classmethod
    def once(cls, start: datetime, end: datetime, target: str = "", note: str = "") -> Window:
        """A date without time zone is read in the time zone of this computer."""
        first, last = min(_instants(start)), max(_instants(end))
        if last <= first:
            raise RuxError("The end of a maintenance window comes after its start.")
        return cls(iso(first), iso(last), (), _place(target), clean(note, 200))

    @classmethod
    def weekly(cls, days: Iterable[int], start: str, end: str, target: str = "", note: str = "") -> Window:
        """An end that is not after the start belongs to the next day: 22:00 to 02:00, or 00:00 to 00:00."""
        chosen = tuple(sorted(set(days)))
        if not chosen or not all(1 <= d <= 7 for d in chosen):
            raise RuxError("Choose at least one day of the week, from 1 for Monday to 7 for Sunday.")
        return cls(f"{_hour(start):%H:%M}", f"{_hour(end):%H:%M}", chosen, _place(target), clean(note, 200))

    def covers(self, target: str) -> bool:
        """Whether a monitor of this address or of this network is concerned."""
        return not self.target or not AddressSet.of(target) - AddressSet.of(self.target)

    def active(self, now: datetime) -> bool:
        return any(start <= now < end for start, end in self._around(now))

    def following(self, now: datetime) -> tuple[datetime, datetime] | None:
        """The present occurrence, else the next one. Nothing when the only period is over."""
        return next((o for o in self._around(now) if now < o[1]), None)

    def _around(self, now: datetime) -> list[tuple[datetime, datetime]]:
        if not self.days:
            return [(parse_iso(self.start), parse_iso(self.end))]
        today = now.astimezone().date()
        return [self._occurrence(day) for n in range(-1, 8)
                if (day := today + timedelta(days=n)).isoweekday() in self.days]

    def _occurrence(self, day: date) -> tuple[datetime, datetime]:
        """The night when the clocks change, an hour can exist twice or never. The window is then never shorter
        than what the operator reads: it opens at the first of the two possible instants and closes at the last."""
        first, last = _hour(self.start), _hour(self.end)
        start = datetime.combine(day, first)
        end = datetime.combine(day + timedelta(days=last <= first), last)
        return min(_instants(start)), max(_instants(end))

    def __str__(self) -> str:
        if self.days:
            return _("Every week, {days}, from {start} to {end}",
                     days=", ".join(_(DAYS[d - 1]) for d in self.days), start=self.start, end=self.end)
        start, end = (f"{parse_iso(t).astimezone():%Y-%m-%d %H:%M}" for t in (self.start, self.end))
        return _("From {start} to {end}", start=start, end=end)


def _instants(moment: datetime) -> list[datetime]:
    """What a local time can designate, in UTC. Both values are equal except when the clocks change."""
    return [moment.replace(fold=fold).astimezone(UTC) for fold in (0, 1)]


def _hour(text: str) -> time:
    match = _HOUR.fullmatch(text.strip())
    if match is None:
        raise RuxError('"{text}" is not a time. Write the hour and the minutes, for example 22:30.',
                       text=clean(text, 40))
    return time(int(match[1]), int(match[2]))


def _place(text: str) -> str:
    if not text.strip():
        return ""
    try:
        return str(ip_network(text.strip()))
    except ValueError:
        raise RuxError("{text}: enter an address or an exact network such as 192.168.1.0/24.",
                       text=clean(text, 120)) from None
