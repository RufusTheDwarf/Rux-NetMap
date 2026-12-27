"""What every probe shares: the way out, the guard, the pace and the clock."""
from __future__ import annotations

import logging
import socket
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Protocol

from ruxnetmap.core.journal import Issues
from ruxnetmap.core.model import IP
from ruxnetmap.core.tasks import Cancel, RateLimiter
from ruxnetmap.core.text import utc_now
from ruxnetmap.net.base import Interface, NetBackend
from ruxnetmap.net.sockets import attach, endpoint, family
from ruxnetmap.scope.plan import Guard, Options, ScanPlan, Scope


class Checker(Protocol):
    def check(self, ip: IP) -> None:
        """Raise TargetDenied unless this address can be contacted now."""


@dataclass(slots=True)
class Line:
    """One way out of this computer, with everything that limits its use."""
    interface: Interface | None
    options: Options
    net: NetBackend
    guard: Checker
    limiter: RateLimiter
    cancel: Cancel
    issues: Issues
    logger: logging.Logger

    @property
    def seconds(self) -> float:
        return self.options.timeout_ms / 1000

    def now(self) -> str:
        return utc_now()

    def permit(self, ip: IP) -> None:
        """Called before every active request. Raises when the destination is not allowed."""
        self.guard.check(ip)
        self.limiter.acquire()

    def on_link(self, ip: IP) -> bool:
        return self.interface is not None and self.interface.network_of(ip) is not None

    def is_local(self, ip: IP) -> bool:
        return self.interface is not None and ip in self.interface.own_addresses

    @contextmanager
    def tcp(self, ip: IP, port: int, timeout: float | None = None) -> Iterator[socket.socket]:
        """A connected socket that leaves by the confirmed interface."""
        self.permit(ip)
        with socket.socket(family(ip), socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout or self.seconds)
            if not self.is_local(ip) and not ip.is_loopback:
                attach(sock, self.interface, ip)
            sock.connect(endpoint(ip, port, self.interface))
            yield sock

    @contextmanager
    def udp(self, ip: IP, port: int, timeout: float | None = None) -> Iterator[socket.socket]:
        """A UDP socket that only accepts answers from this destination."""
        with socket.socket(family(ip), socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout or self.seconds)
            if not self.is_local(ip) and not ip.is_loopback:
                attach(sock, self.interface, ip)
            sock.connect(endpoint(ip, port, self.interface))
            yield sock


@dataclass(slots=True)
class Context(Line):
    """The line of a scan, with the plan confirmed by the operator."""
    guard: Guard
    plan: ScanPlan
    scope: Scope
    # TCP ports already known to be open, tried first on hosts that ignore the other probes.
    known_ports: dict[IP, tuple[int, ...]] = field(default_factory=dict)


def read_some(sock: socket.socket, limit: int = 4096) -> bytes:
    try:
        return sock.recv(limit)
    except (TimeoutError, ConnectionError):
        return b""
