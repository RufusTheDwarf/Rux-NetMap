"""The images of assets/ that other programs read: icon proposals and header."""
from __future__ import annotations

import struct
from pathlib import Path

import pytest

from ruxnetmap.brand import DARK, LIGHT, SYMBOLS

ASSETS = Path(__file__).resolve().parent.parent / "assets"


@pytest.mark.parametrize("name", ["nodes", "graph", "connections", "geometry", "map", "monogram"])
def test_a_proposal_can_replace_the_icon_of_the_program(name):
    """scripts/package.py extracts the Linux icons from this file and refuses anything but PNG pictures."""
    data = (ASSETS / "icons" / name / f"{name}.ico").read_bytes()
    count, = struct.unpack_from("<H", data, 4)
    entries = [struct.unpack_from("<BBBBHHII", data, 6 + 16 * i) for i in range(count)]
    assert [entry[0] or 256 for entry in entries] == [16, 24, 32, 48, 64, 128, 256]
    for width, _height, *_rest, start in entries:
        assert data[start:start + 8] == b"\x89PNG\r\n\x1a\n"
        assert struct.unpack_from(">II", data, start + 16) == (width or 256, width or 256)


@pytest.mark.parametrize(("name", "theme"), [("header.svg", DARK), ("header-light.svg", LIGHT)])
def test_the_header_follows_the_program_and_respects_reduced_motion(name, theme):
    text = (ASSETS / "header" / name).read_text("utf-8")
    assert len(text) < 60_000
    assert "<text" not in text                      # the typeface is not installed where the README is read
    assert theme.accent in text and theme.panel in text
    assert all(SYMBOLS[kind] in text for kind in ("router", "nas", "printer", "desktop", "unknown"))
    always, moving = text.split("@media (prefers-reduced-motion: no-preference)")
    assert "animation:" not in always and moving.count("animation:") == 3
    assert text.count('class="packet" opacity="0"') == 1      # invisible when nothing moves
