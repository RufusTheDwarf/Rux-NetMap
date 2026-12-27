"""The plugins of Qt that a program made of widgets needs.

The others would bring GTK and its thirty libraries, the drivers of embedded screens, or the OpenGL of the computer
that builds, which must come from the computer that runs.
"""
from pathlib import PurePath

from PyInstaller.utils.hooks.qt import add_qt6_dependencies

KEPT = {
    "platforms": {"qwindows", "qxcb", "qwayland", "qoffscreen"},      # the last one draws the PDF reports
    "platforminputcontexts": {"composeplatforminputcontextplugin", "ibusplatforminputcontextplugin"},
    "platformthemes": {"qxdgdesktopportal"},
    "wayland-shell-integration": {"xdg-shell"},
    "wayland-decoration-client": {"adwaita", "bradient"},
    "iconengines": {"qsvgicon"},
    "imageformats": {"qico", "qsvg"},
}


def kept(source: str) -> bool:
    path = PurePath(source)
    return "plugins" not in path.parts or path.stem.removeprefix("lib") in KEPT.get(path.parent.name, ())


hiddenimports, binaries, datas = add_qt6_dependencies(__file__)
binaries = [entry for entry in binaries if kept(entry[0])]
