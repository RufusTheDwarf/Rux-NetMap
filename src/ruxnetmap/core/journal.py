"""Rotating local log. Remote text is flattened before it reaches a handler."""
from __future__ import annotations

import logging
import time
from collections.abc import Callable
from logging.handlers import RotatingFileHandler
from pathlib import Path
from threading import Lock
from typing import Any

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.text import clean

FORMAT = "%(asctime)sZ  %(levelname)-7s  %(message)s"


class _Clean(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg, record.args = clean(record.getMessage(), 2000), None
        return True


class _View(logging.Handler):
    def __init__(self, show: Callable[[str], None]):
        super().__init__()
        self.show = show

    def emit(self, record: logging.LogRecord) -> None:
        self.show(self.format(record))


def open_journal(directory: Path | None, show: Callable[[str], None] | None = None,
                 level: int = logging.INFO) -> logging.Logger:
    """A private logger. Nothing propagates to the root logger or to another program."""
    logger = logging.Logger("ruxnetmap", level)
    formatter = logging.Formatter(FORMAT, "%Y-%m-%dT%H:%M:%S")
    formatter.converter = time.gmtime
    logger.addFilter(_Clean())
    if show is not None:
        view = _View(show)
        view.setFormatter(formatter)
        logger.addHandler(view)
    if directory is not None:
        try:
            directory.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(directory / "rux.log", maxBytes=1 << 20, backupCount=3,
                                          encoding="utf-8", delay=True)
            handler.setFormatter(formatter)
            logger.addHandler(handler)
        except OSError as exc:
            logger.warning("The log file is unavailable (%s).", exc)
    if not logger.handlers:
        logger.addHandler(logging.NullHandler())
    return logger


def close_journal(logger: logging.Logger) -> None:
    for handler in logger.handlers[:]:
        handler.close()
        logger.removeHandler(handler)


class Issues:
    """One notice per cause. A method that lacks permission is disabled for the rest of the run."""

    def __init__(self, logger: logging.Logger, run_id: str = "-",
                 on_notice: Callable[[Message], None] | None = None):
        self.logger, self.run_id, self.on_notice = logger, run_id, on_notice
        self._lock = Lock()
        self._notes: dict[str, Message] = {}
        self._disabled: set[str] = set()

    def available(self, method: str) -> bool:
        with self._lock:
            return method not in self._disabled

    def note(self, key: str, text: str | Message, /, *, level: int = logging.WARNING, **values: Any) -> None:
        message = Message.of(text, **values)
        with self._lock:
            if key in self._notes:
                return
            self._notes[key] = message
        self.logger.log(level, "[%s] %s", self.run_id, message.english)
        if self.on_notice:
            self.on_notice(message)

    def denied(self, error: RuxError) -> None:
        """A destination refused before any packet was sent."""
        self.note(f"denied:{error.message.english}", error.message)

    def error(self, method: str, exc: OSError) -> None:
        code = getattr(exc, "winerror", None) or exc.errno
        if isinstance(exc, PermissionError) or code in (1, 5, 13, 1314, 10013):
            with self._lock:
                self._disabled.add(method)
            self.note(method, "{method} is unavailable (permission denied).", method=method)
        else:
            self.note(f"{method}:{code}", "{method}: {error}", method=method, error=exc)

    def messages(self) -> tuple[Message, ...]:
        with self._lock:
            return tuple(self._notes.values())
