"""Colours and symbols shared by the interface, the exports and the reports.

Contrast and colour vision separation were computed for both themes: text reaches 4.5:1 on
every surface it is used on, and `series` keeps its order because neighbours were checked.
"""
from __future__ import annotations

from dataclasses import dataclass

from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.model import Level, Severity


@dataclass(frozen=True, slots=True)
class Theme:
    name: str
    window: str
    panel: str
    raised: str
    line: str
    text: str
    muted: str
    faint: str        # marks and separators, never small text
    accent: str
    on_accent: str
    selection: str
    critical: str
    high: str
    medium: str
    low: str
    info: str
    series: tuple[str, ...]

    def severity(self, value: Severity | str) -> str:
        return getattr(self, str(value))

    def presence(self, value: Presence) -> str:
        return {Presence.OBSERVED: self.accent, Presence.UNREACHABLE: self.critical,
                Presence.NOT_OBSERVED: self.high}.get(value, self.faint)

    def level(self, value: Level) -> str:
        return {Level.CONFIRMED: self.accent, Level.HIGH: self.accent, Level.PROBABLE: self.text,
                Level.CONFLICT: self.high}.get(value, self.muted)


DARK = Theme("dark", "#101f27", "#172a34", "#1f3641", "#304a57", "#e4edef", "#a3b6be", "#7a919b", "#65cbb1",
             "#0c1a20", "#24505a", "#ff7a7f", "#f2995a", "#dcbc4a", "#7db4e6", "#a3b6be",
             ("#3ab496", "#d6853e", "#5b9be0", "#b8992a", "#b084e0", "#e0707a"))
LIGHT = Theme("light", "#e9eeef", "#fbfcfc", "#dfe6e8", "#c2cdd1", "#14232b", "#475b65", "#66797f", "#00665e",
              "#ffffff", "#bfe0d9", "#b01c2e", "#a84a00", "#7a5f00", "#23639f", "#475b65",
              ("#00836f", "#b4600f", "#2a6db8", "#8a7400", "#7a4bb5", "#b83a4b"))
THEMES = {t.name: t for t in (DARK, LIGHT)}

# Colour of each kind of relation: copper for cables, blue for paths, violet for declarations.
RELATIONS = {"membership": 0, "physical": 1, "route": 2, "gateway": 3, "declared": 4}


def dot(x: float, y: float, r: float) -> str:
    """A circle as four curves, so that every symbol is a single path."""
    k = r * 0.5523
    return (f"M{x - r:g} {y:g}C{x - r:g} {y - k:g} {x - k:g} {y - r:g} {x:g} {y - r:g}"
            f"C{x + k:g} {y - r:g} {x + r:g} {y - k:g} {x + r:g} {y:g}"
            f"C{x + r:g} {y + k:g} {x + k:g} {y + r:g} {x:g} {y + r:g}"
            f"C{x - k:g} {y + r:g} {x - r:g} {y + k:g} {x - r:g} {y:g}Z")


def box(x: float, y: float, w: float, h: float) -> str:
    return f"M{x:g} {y:g}H{x + w:g}V{y + h:g}H{x:g}Z"


# Stroke symbols on a 24 by 24 grid. Only the absolute commands M, L, H, V, C and Z are used.
SYMBOLS: dict[str, str] = {
    DeviceType.ROUTER: dot(12, 12, 9.2) + (
        "M7 9.6H16.4M13.6 6.8L16.4 9.6L13.6 12.4M17 14.6H7.6M10.4 11.8L7.6 14.6L10.4 17.4"),
    DeviceType.SWITCH: box(2.5, 7.5, 19, 9) + (
        "M6 16.5V13H9V16.5M10.5 16.5V13H13.5V16.5M15 16.5V13H18V16.5M6 10.2H7.5"),
    DeviceType.FIREWALL: box(3.5, 4.5, 17, 15) + (
        "M3.5 9.5H20.5M3.5 14.5H20.5M12 4.5V9.5M8 9.5V14.5M16 9.5V14.5M12 14.5V19.5"),
    DeviceType.ACCESS_POINT: dot(12, 9.5, 1.6) + (
        "M12 11.1V20.5M8.5 20.5H15.5M8.2 13.3C6.1 11.2 6.1 7.8 8.2 5.7M15.8 5.7C17.9 7.8 17.9 11.2 15.8 13.3"
        "M5.4 16.1C1.8 12.5 1.8 6.5 5.4 2.9M18.6 2.9C22.2 6.5 22.2 12.5 18.6 16.1"),
    DeviceType.DESKTOP: box(3, 4, 18, 11.5) + "M12 15.5V19.5M8 19.5H16",
    DeviceType.LAPTOP: box(5, 5, 14, 9.5) + "M5 14.5L2.5 19H21.5L19 14.5",
    DeviceType.SERVER: box(4, 3.5, 16, 7.5) + box(4, 13, 16, 7.5) + (
        "M7.2 7.2H8.4M11 7.2H16.8M7.2 16.8H8.4M11 16.8H16.8"),
    DeviceType.HYPERVISOR: box(3.5, 14.5, 17, 6) + box(3.5, 3.5, 7.5, 7.5) + box(13, 3.5, 7.5, 7.5) + (
        "M6.5 17.5H7.7"),
    DeviceType.VIRTUAL_MACHINE: box(7.8, 7.8, 8.4, 8.4) + (
        "M3.5 8V3.5H8M16 3.5H20.5V8M20.5 16V20.5H16M8 20.5H3.5V16"),
    DeviceType.NAS: box(5, 2.8, 14, 18.4) + "M8.2 6.6H15.8M8.2 10.2H15.8M8.2 13.8H15.8M8.2 17.8H9.4",
    DeviceType.PRINTER: box(7, 14, 10, 6.5) + "M7 9V3.5H17V9M7 17H3V9H21V17H17",
    DeviceType.SMARTPHONE: box(7, 2.5, 10, 19) + "M10.8 18.4H13.2",
    DeviceType.TABLET: box(4, 3.5, 16, 17) + "M10.5 17.4H13.5",
    DeviceType.SMART_TV: box(2.5, 5, 19, 12) + "M7.5 17L6 20.2M16.5 17L18 20.2",
    DeviceType.CAMERA: "M3 8.2L16 4.2L18 10.8L5 14.8ZM18.3 6.4L21.3 5.5M9.6 13.4V18H4M4 15.2V20.8",
    DeviceType.IOT: box(7, 7, 10, 10) + dot(12, 12, 1.7) + (
        "M10 7V3.5M14 7V3.5M10 17V20.5M14 17V20.5M7 10H3.5M7 14H3.5M17 10H20.5M17 14H20.5"),
    DeviceType.INDUSTRIAL: "M3 20.5V10L9 13.5V10L15 13.5V3.5H21V20.5ZM7 17H8.2M11.8 17H13M16.8 17H18",
    DeviceType.GAME_CONSOLE: (
        "M7.2 7H16.8C20.4 7 22 12 22 15.4C22 19 18.6 19 16.4 15.4H7.6C5.4 19 2 19 2 15.4C2 12 3.6 7 7.2 7Z"
        "M8 9.4V13M6.2 11.2H9.8M15 11.2H16.6"),
    DeviceType.CONTAINER_HOST: box(2.5, 6.5, 19, 11) + "M7 9.5V14.5M12 9.5V14.5M17 9.5V14.5",
    DeviceType.KUBERNETES_NODE: dot(12, 12, 2.8) + (
        "M12 2.8L20 7.4V16.6L12 21.2L4 16.6V7.4ZM12 9.2V6.2M14.4 13.4L17 14.9M9.6 13.4L7 14.9"),
    DeviceType.CLOUD_INSTANCE: (
        "M6.8 18.5C3.6 18.5 2 16.3 2 14.1C2 11.7 3.9 9.9 6.2 9.8C6.8 6.9 9.2 5 12 5C15 5 17.3 6.9 18 9.8"
        "C20.4 9.9 22 11.8 22 14.1C22 16.6 20 18.5 17.4 18.5Z"),
    DeviceType.UNKNOWN: (
        "M8.4 9.2C8.4 6.7 10 5.2 12.1 5.2C14.2 5.2 15.7 6.6 15.7 8.6C15.7 11.3 12 11.4 12 14.6M12 18V18.9"),
    "junction": dot(12, 12, 3) + "M12 9V3M12 15V21M9 12H3M15 12H21",
}


def bars(severity: Severity | str) -> int:
    """Severity is also shown by a number of bars, so that it never depends on colour alone."""
    return {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(str(severity), 0)
