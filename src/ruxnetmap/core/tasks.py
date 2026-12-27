"""Bounded concurrency with cancellation, shared by every active module."""
from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterable, Iterator
from concurrent.futures import FIRST_COMPLETED, Future, ThreadPoolExecutor, wait
from typing import Any, TypeVar

from ruxnetmap.core.errors import StopScan
from ruxnetmap.core.i18n import N_, Message

T = TypeVar("T")
R = TypeVar("R")


class Cancel:
    """A cancellation signal that remembers its reason and honours a global deadline."""

    def __init__(self, seconds: float | None = None):
        self.event = threading.Event()
        self.reason: Message | None = None
        self.failed = False
        self._deadline: float | None = None
        self._lock = threading.Lock()
        if seconds:
            self.limit(seconds)

    def limit(self, seconds: float) -> None:
        """Stop automatically after this delay."""
        self._deadline = time.monotonic() + seconds

    def set(self, reason: str = N_("Stopped by the operator."), /, *, failed: bool = False, **values: Any) -> None:
        with self._lock:
            if self.reason is None:
                self.reason, self.failed = Message.of(reason, **values), failed
        self.event.set()

    def is_set(self) -> bool:
        if not self.event.is_set() and self._deadline is not None and time.monotonic() > self._deadline:
            self.set("The global time limit was reached.", failed=True)
        return self.event.is_set()

    def check(self) -> None:
        if self.is_set():
            raise StopScan(self.reason or "")

    def wait(self, seconds: float) -> bool:
        self.event.wait(seconds)
        return self.is_set()


class RateLimiter:
    """Token bucket. Callers sleep until their slot, or stop as soon as the scan is cancelled."""

    def __init__(self, per_second: float, cancel: Cancel, burst: int | None = None):
        self._interval = 1.0 / per_second if per_second > 0 else 0.0
        self._burst = self._interval * (burst if burst is not None else max(1, int(per_second / 10)))
        self._cancel = cancel
        self._next = 0.0
        self._lock = threading.Lock()

    def acquire(self) -> None:
        self._cancel.check()
        if not self._interval:
            return
        with self._lock:
            now = time.monotonic()
            self._next = max(self._next, now - self._burst) + self._interval
            delay = self._next - now
        if delay > 0 and self._cancel.wait(delay):
            self._cancel.check()


def bounded_map(work: Callable[[T], R], items: Iterable[T], workers: int, cancel: Cancel,
                name: str = "RUX") -> Iterator[tuple[T, R | None, Exception | None]]:
    """Yield results as they complete with at most `workers` items in flight.

    Items not started when the scan is cancelled are skipped. Results already
    obtained are still delivered.
    """
    source = iter(items)
    with ThreadPoolExecutor(max_workers=max(1, workers), thread_name_prefix=name) as pool:
        pending: dict[Future[R], T] = {}
        exhausted = False
        while True:
            while not exhausted and len(pending) < workers and not cancel.is_set():
                try:
                    item = next(source)
                except StopIteration:
                    exhausted = True
                    break
                pending[pool.submit(work, item)] = item
            if not pending:
                return
            done, _ = wait(pending, timeout=0.5, return_when=FIRST_COMPLETED)
            for future in done:
                item = pending.pop(future)
                error = future.exception()
                if isinstance(error, StopScan):
                    continue
                if error is not None and not isinstance(error, Exception):
                    raise error
                yield item, (None if error else future.result()), error
