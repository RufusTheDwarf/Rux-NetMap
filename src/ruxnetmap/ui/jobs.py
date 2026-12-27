"""Long work outside the interface thread, with progress, cancellation and one place for errors."""
from __future__ import annotations

import logging
import threading
from collections.abc import Callable
from typing import Any

from PySide6.QtCore import QObject, Signal, Slot

from ruxnetmap.core.errors import RuxError, StopScan
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.tasks import Cancel


class Job(QObject):
    """One background task. The work calls report() and give(). Public signals come from the interface thread."""
    progress = Signal(object, float)      # text or message, part done between 0 and 1, negative when unknown
    step = Signal(object)                 # any partial result
    done = Signal(object)
    failed = Signal(object)               # Message
    finished = Signal()
    _reported = Signal(object, float)     # these three cross the threads
    _given = Signal(object)
    _over = Signal(object, object)

    def __init__(self, title: str, work: Callable[[Job], Any], parent: QObject | None = None, *,
                 cancel: Cancel | None = None, quiet: bool = False):
        super().__init__(parent)
        self.title, self.quiet = title, quiet
        self.cancel = cancel or Cancel()
        self.text: Any = ""
        self.part = -1.0
        self.running = False
        self._thread: threading.Thread | None = None
        self._work = work
        self._reported.connect(self._note)
        self._given.connect(self._relay)
        self._over.connect(self._end)

    def start(self) -> Job:
        self.running = True
        self._thread = threading.Thread(target=self._run, name=f"RUX-{self.title[:24]}", daemon=True)
        self._thread.start()
        return self

    def wait(self, seconds: float) -> None:
        """Give the work the time to finish, only used when the window closes."""
        if self._thread is not None:
            self._thread.join(max(0.0, seconds))

    def stop(self) -> None:
        self.cancel.set()

    def report(self, text: Any, part: float = -1.0) -> None:
        self._emit(self._reported, text, part)

    def give(self, item: Any) -> None:
        self._emit(self._given, item)

    @staticmethod
    def _emit(signal: Any, *values: Any) -> None:
        try:
            signal.emit(*values)
        except RuntimeError:
            pass     # The window was closed and destroyed this object during the work.

    def _run(self) -> None:
        result: Any = None
        problem: Message | None = None
        try:
            result = self._work(self)
        except StopScan as exc:
            problem = exc.message
        except RuxError as exc:
            problem = exc.message
        except OSError as exc:
            problem = Message.of("The system refused the operation: {error}", error=exc.strerror or exc)
        except Exception as exc:
            logging.getLogger("ruxnetmap").exception("Unexpected error in %s", self.title)
            problem = Message.of("Unexpected error: {error}. The details are in the log.", error=exc)
        self._emit(self._over, result, problem)

    @Slot(object, float)
    def _note(self, text: Any, part: float) -> None:
        self.text, self.part = text, part
        self.progress.emit(text, part)

    @Slot(object)
    def _relay(self, item: Any) -> None:
        self.step.emit(item)

    @Slot(object, object)
    def _end(self, result: Any, problem: Message | None) -> None:
        self.running = False
        if problem is None:
            self.done.emit(result)
        else:
            self.failed.emit(problem)
        self.finished.emit()
