"""What the measurements of a period say: availability, and a latency curve that keeps its extremes."""
from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from itertools import chain

from ruxnetmap.core.text import iso, parse_iso
from ruxnetmap.monitoring.model import Monitor
from ruxnetmap.monitoring.store import Monitors, Sample
from ruxnetmap.monitoring.watch import AGAIN

Point = tuple[datetime, float | None]      # None is an interruption: no answer, or nothing was measured
OUTAGES = 200


@dataclass(frozen=True, slots=True)
class Outage:
    start: datetime
    end: datetime | None       # nothing when it was still there at the last measurement
    planned: bool = False      # it began during a maintenance window


@dataclass(slots=True)
class Trend:
    points: list[Point] = field(default_factory=list)            # latency in ms
    available: float | None = None      # percent of the measured time, maintenance excluded
    measured: float = 0.0               # percent of the period. Nothing is known about the rest
    planned: float = 0.0                # percent of the period, measured during a maintenance window
    checks: int = 0
    failures: int = 0
    low: float | None = None
    average: float | None = None
    high: float | None = None
    outages: list[Outage] = field(default_factory=list)          # the last ones, `outage_count` tells how many
    outage_count: int = 0


def trend(monitors: Monitors, monitor: Monitor, start: datetime, end: datetime, points: int = 400) -> Trend:
    """A measurement is valid until the next one. After two periods and a half without any, nothing is known."""
    found = Trend()
    series: list[Point] = []
    latencies: list[float] = []
    period = timedelta(seconds=monitor.period)
    limit = max(period, timedelta(seconds=AGAIN)) * 2.5
    seconds = {"up": 0.0, "down": 0.0, "planned": 0.0}
    last: tuple[datetime, Sample] | None = None
    began: tuple[datetime, bool] | None = None
    # The period opens on what was already known, and an interruption keeps the date of its real beginning.
    if (opening := monitors.before(monitor.id, iso(start))) is not None:
        last, first = (parse_iso(opening[0].at), opening[0]), opening[1]
        began = None if first.ok else (parse_iso(first.at), first.planned)
    for sample in chain(monitors.samples(monitor.id, iso(start), iso(end)), (None,)):
        moment = parse_iso(sample.at) if sample is not None else end
        if last is not None:
            before, previous = last
            lost = moment - before > limit
            until = before + period if lost else moment
            if lost and until <= start:
                began = None       # The opening is too old to say anything about this period.
            else:
                seconds["planned" if previous.planned else "up" if previous.ok else "down"] += (
                    until - max(before, start)).total_seconds()
                if lost and sample is not None:
                    series.append((until, None))
            if began is not None and (lost or sample is None or sample.ok):
                over = moment if sample is not None and not lost else None
                found.outages.append(Outage(began[0], over, began[1]))
                began = None
        if sample is None:
            break
        if not sample.ok:
            found.failures += 1
            began = began or (moment, sample.planned)
        elif sample.latency is not None:
            latencies.append(sample.latency)
        found.checks += 1
        series.append((moment, sample.latency if sample.ok else None))
        last = moment, sample
    judged, span = seconds["up"] + seconds["down"], max((end - start).total_seconds(), 1.0)
    found.available = 100 * seconds["up"] / judged if judged else None
    found.measured = min(100.0, 100 * sum(seconds.values()) / span)
    found.planned = min(100.0, 100 * seconds["planned"] / span)
    if latencies:
        found.low, found.high = min(latencies), max(latencies)
        found.average = sum(latencies) / len(latencies)
    found.outage_count, found.outages = len(found.outages), found.outages[-OUTAGES:]
    found.points = reduce(series, points)
    return found


def reduce(series: Sequence[Point], limit: int) -> list[Point]:
    """About `limit` points, all of them real. Each part of the period keeps its lowest value, its highest one
    and one interruption, so the failure of one minute stays visible on the curve of one year."""
    if len(series) <= limit:
        return list(series)
    first, parts = series[0][0], max(1, limit // 3)
    span = (series[-1][0] - first).total_seconds() or 1.0
    groups: list[list[Point]] = [[] for _ in range(parts)]
    for point in series:
        groups[min(parts - 1, int((point[0] - first).total_seconds() / span * parts))].append(point)
    kept: list[Point] = []
    for group in groups:
        values = [(value, moment) for moment, value in group if value is not None]
        chosen: set[Point] = {(moment, value) for value, moment in (min(values), max(values))} if values else set()
        chosen |= {next(p for p in group if p[1] is None)} if len(values) < len(group) else set()
        kept += sorted(chosen, key=lambda p: p[0])
    return kept
