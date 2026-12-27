"""Port lists in the compact notation shared by the command line, Nmap and the database."""
from __future__ import annotations

from collections.abc import Iterable

from ruxnetmap.core.errors import ScopeError


def parse_ports(text: str) -> tuple[int, ...]:
    """ "22,80,8000-8010" as a sorted tuple. Nothing outside 1-65535 is accepted."""
    found: set[int] = set()
    for part in text.replace(";", ",").replace(" ", ",").split(","):
        if not part:
            continue
        low, dash, high = part.partition("-")
        if not (low.isascii() and low.isdigit()) or (dash and not (high.isascii() and high.isdigit())):
            raise ScopeError("{part}: expected a port or a range such as 8000-8010.", part=part)
        first, last = int(low), int(high) if dash else int(low)
        if not 1 <= first <= last <= 65535:
            raise ScopeError("{part}: TCP and UDP ports are between 1 and 65535.", part=part)
        found.update(range(first, last + 1))
    return tuple(sorted(found))


def format_ports(ports: Iterable[int]) -> str:
    out: list[str] = []
    start = previous = None
    for port in sorted(set(ports)):
        if previous is not None and port == previous + 1:
            previous = port
            continue
        if start is not None:
            out.append(str(start) if start == previous else f"{start}-{previous}")
        start = previous = port
    if start is not None:
        out.append(str(start) if start == previous else f"{start}-{previous}")
    return ",".join(out)
