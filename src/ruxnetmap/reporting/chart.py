"""The course of a throughput test as a small drawing, with the inks of the maps and no script."""
from __future__ import annotations

import math
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from xml.sax.saxutils import escape

from ruxnetmap.brand import LIGHT
from ruxnetmap.core import words
from ruxnetmap.core.i18n import _
from ruxnetmap.reporting.model import number
from ruxnetmap.topology.export import SANS

WIDTH, LEFT, RIGHT = 440, 70, 6                 # of the drawing, and of the margins of a plot
TITLE, PLOT, GAP, FOOT = 28, 76, 14, 20         # heights


@dataclass(frozen=True, slots=True)
class Curve:
    title: str
    average: float                              # Mbit/s, as every value here
    values: Sequence[float]                     # the average of each second


def draw(curves: Sequence[Curve]) -> str:
    """One plot for each curve, on the same scales: two directions are measured one after the other."""
    high, seconds = max(max(c.values) for c in curves), max(len(c.values) for c in curves)
    scale, unit = (1000, "Gbit/s") if high >= 10_000 else (1, "Mbit/s")
    levels = graduations(high / scale, 3)
    height = len(curves) * (TITLE + PLOT + GAP) - GAP + FOOT
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {height}" width="{WIDTH}" '
           f'height="{height}" font-family="{escape(SANS)}" font-size="11" fill="{LIGHT.muted}">']
    for place, curve in enumerate(curves):
        top = place * (TITLE + PLOT + GAP) + TITLE
        average = _("{throughput} on average", throughput=words.throughput(curve.average * 1e6))
        out += [f'<text x="0" y="{top - 14}" font-size="12" font-weight="bold" fill="{LIGHT.text}">'
                f"{escape(curve.title)}</text>",
                f'<text x="{WIDTH - RIGHT}" y="{top - 14}" text-anchor="end">{escape(average)}</text>']
        for level in levels:
            y = top + PLOT * (1 - level / levels[-1])
            name = f"{_amount(level)} {unit}" if level == levels[-1] else _amount(level)
            out += [f'<path d="M{LEFT} {y:.1f}H{WIDTH - RIGHT}" stroke="{LIGHT.line if level else LIGHT.faint}"/>',
                    f'<text x="{LEFT - 7}" y="{y + 4:.1f}" text-anchor="end">{name}</text>']
        out += _plot([v / scale / levels[-1] for v in curve.values], curve.values, top, seconds)
    for tick in graduations(seconds, 4):
        if tick <= seconds:
            text = _("{seconds} s", seconds=round(tick)) if tick else "0"
            side = "end" if tick == seconds else "middle"            # Nothing is drawn outside of the frame.
            out.append(f'<text x="{_x(tick, seconds):.1f}" y="{height - 5}" text-anchor="{side}">{text}</text>')
    return "\n".join([*out, "</svg>"])


def _x(moment: float, seconds: int) -> float:
    return LEFT + (WIDTH - RIGHT - LEFT) * moment / seconds


def _plot(shares: list[float], values: Sequence[float], top: float, seconds: int) -> Iterator[str]:
    """The line, then one area for each second, which a pointer can read."""
    points = [(_x(n + 0.5, seconds), top + PLOT * (1 - share)) for n, share in enumerate(shares)]
    line = "L".join(f"{x:.1f} {y:.1f}" for x, y in points)
    yield (f'<path d="M{line}" fill="none" stroke="{LIGHT.series[0]}" stroke-width="2" stroke-linejoin="round" '
           'stroke-linecap="round"/>')
    wide = _x(1, seconds) - _x(0, seconds)
    for n, ((x, y), value) in enumerate(zip(points, values), 1):
        said = _("Second {number}: {throughput}", number=n, throughput=words.throughput(value * 1e6))
        yield (f'<g class="second"><title>{escape(said)}</title><path d="M{x:.1f} {top}V{top + PLOT}" '
               f'stroke="{LIGHT.panel}" stroke-opacity="0" stroke-width="{wide:.1f}"/>'
               f'<circle cx="{x:.1f}" cy="{y:.1f}" r="4" fill="{LIGHT.series[0]}" stroke="{LIGHT.panel}" '
               'stroke-width="2" visibility="hidden"/></g>')


def graduations(high: float, count: int) -> list[float]:
    """Round values from zero to at least `high`, in about this number of steps."""
    size = (high or 1) / count
    scale = 10.0 ** math.floor(math.log10(size))
    step = next(m * scale for m in (1, 2, 5, 10) if m * scale >= size * (1 - 1e-9))
    return [step * n for n in range(math.ceil((high or 1) / step - 1e-9) + 1)]


def _amount(value: float) -> str:
    return number(round(value)) if value >= 1 or not value else f"{value:g}"
