"""Choices of this user that belong to no workspace: language, appearance and window."""
from __future__ import annotations

import json
from typing import Any

from ruxnetmap import config
from ruxnetmap.core.text import atomic_output

DEFAULTS: dict[str, Any] = {
    "language": "", "theme": "system", "rows": "compact", "font_points": 9, "geometry": "", "splitters": {},
    "panel": True, "navigation": True, "last_page": "dashboard", "columns": {}, "vulnerability_updates": 0,
    "nmap": "", "mirror": False,
}


class Preferences:
    def __init__(self) -> None:
        self.path = config.data_dir() / "preferences.json"
        try:
            stored = json.loads(self.path.read_text("utf-8"))
        except (OSError, ValueError):
            stored = {}
        self._values = {k: v for k, v in stored.items() if k in DEFAULTS and type(v) is type(DEFAULTS[k])} \
            if isinstance(stored, dict) else {}

    def __getitem__(self, key: str) -> Any:
        return self._values.get(key, DEFAULTS[key])

    def __setitem__(self, key: str, value: Any) -> None:
        if self[key] != value:
            self._values[key] = value
            self.save()

    def later(self, key: str, value: Any) -> None:
        """Change a value that moves all the time. It is written with the next one, or when the window closes."""
        self._values[key] = value

    def save(self) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with atomic_output(self.path, private=True) as file:
                json.dump(self._values, file, ensure_ascii=False, indent=1)
        except OSError:
            pass     # A read-only profile starts with the default appearance next time.
