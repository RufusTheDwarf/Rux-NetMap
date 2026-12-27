"""Exceptions that carry a message meant for the operator."""
from __future__ import annotations

from typing import Any

from ruxnetmap.core.i18n import Message


class RuxError(Exception):
    """Base class. The text is a template, completed by the values and translated when displayed."""

    def __init__(self, text: str | Message = "", /, **values: Any):
        self.message = Message.of(text, **values)
        super().__init__(self.message.english)

    def __str__(self) -> str:
        return str(self.message)


class ScopeError(RuxError, ValueError):
    """The requested targets or options do not fit the authorised perimeter."""


class ConsentError(RuxError, PermissionError):
    """An active operation was requested without a valid confirmation."""


class TargetDenied(RuxError):
    """One destination was refused before any packet left the machine."""


class StopScan(RuxError):
    """Cancellation, global timeout or loss of the confirmed interface."""


class ToolError(RuxError):
    """An external program is missing, failed or returned unusable output."""


class ImportRejected(RuxError, ValueError):
    """A file supplied by the user is malformed, too large or unsafe."""


class StorageError(RuxError):
    """The workspace database refused an operation."""
