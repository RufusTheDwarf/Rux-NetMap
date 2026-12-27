"""Shared fixtures. No test sends a packet outside the loopback interface."""
from __future__ import annotations

import os
import sys

import pytest

if sys.platform.startswith("linux") and not os.environ.get("DISPLAY"):
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


@pytest.fixture(autouse=True)
def private_home(tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path / "rux-home"))
    monkeypatch.setenv("RUX_LANG", "en")
    return tmp_path / "rux-home"
