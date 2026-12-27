"""Interface language. The English text is the key, a catalogue gives its translation.

Texts that are stored or raised keep their template and their values apart, so the same
record can be read in another language later.
"""
from __future__ import annotations

import json
import locale
import os
import sys
from dataclasses import dataclass, field
from functools import cache
from importlib import resources
from typing import Any

LANGUAGES = {"en": "English", "fr": "Français"}
_state: dict[str, Any] = {"language": "en", "texts": {}}
# Values that count something. Ports, years and identifiers are never written with separators.
_QUANTITIES = frozenset({"count", "total", "shown"})


@cache
def catalogue(code: str) -> dict[str, str]:
    if code == "en":
        return {}
    return json.loads(resources.files("ruxnetmap.locale").joinpath(f"{code}.json").read_text("utf-8"))


def set_language(code: str | None = None) -> str:
    """Use this language, or the one of the system when none is given."""
    chosen = (code or os.environ.get("RUX_LANG") or system_language()).lower()[:2]
    if chosen not in LANGUAGES:
        chosen = "en"
    try:
        texts = catalogue(chosen)
    except (OSError, ValueError):       # An incomplete installation must still start.
        chosen, texts = "en", {}
    _state["texts"], _state["language"] = texts, chosen
    return chosen


def language() -> str:
    return _state["language"]


def system_language() -> str:
    if sys.platform == "win32":
        import ctypes
        return locale.windows_locale.get(ctypes.windll.kernel32.GetUserDefaultUILanguage(), "en")
    return os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or "en"


def _(text: str, /, **values: Any) -> str:
    """Translate a literal text, then insert the values. Large quantities are written with grouped digits."""
    found = _state["texts"].get(text, text)
    if not values:
        return found
    return found.format(**{k: grouped(v) if k in _QUANTITIES and type(v) is int else v for k, v in values.items()})


def grouped(number: int) -> str:
    return f"{number:,}".replace(",", "\u00a0") if abs(number) >= 10_000 else str(number)


def N_(text: str) -> str:
    """Mark a text defined at import time. It is translated when it is displayed."""
    return text


def plural(count: int, one: str, many: str) -> str:
    """The right form for a number. French uses the singular for zero."""
    single = count < 2 if _state["language"] == "fr" else count == 1
    return _(one if single else many, count=count)


@dataclass(frozen=True, slots=True)
class Message:
    """A template and its values. A value can be another message, translated with the first."""
    text: str
    values: dict[str, Any] = field(default_factory=dict)

    @classmethod
    def of(cls, text: str | Message, /, **values: Any) -> Message:
        return text if isinstance(text, Message) else cls(text, {k: _plain(v) for k, v in values.items()})

    def __str__(self) -> str:
        return _(self.text, **self.values)

    @property
    def english(self) -> str:
        values = {k: v.english if isinstance(v, Message) else v for k, v in self.values.items()}
        return self.text.format(**values) if values else self.text

    def dump(self) -> Any:
        """A plain text, or the text and its values. Only basic types, ready for JSON."""
        if not self.values:
            return self.text
        return [self.text, {k: [v.text, v.dump()[1] if v.values else {}] if isinstance(v, Message) else v
                            for k, v in self.values.items()}]

    @classmethod
    def load(cls, data: Any) -> Message:
        if isinstance(data, list) and len(data) == 2 and isinstance(data[1], dict):
            return cls(str(data[0]), {str(k): cls.load(v) if isinstance(v, list) else v
                                      for k, v in data[1].items()})
        return cls(str(data))


def _plain(value: Any) -> Any:
    return value if isinstance(value, (int, float, str, Message)) and not isinstance(value, bool) else str(value)
