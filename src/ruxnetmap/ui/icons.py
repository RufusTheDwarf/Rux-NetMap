"""Every pictogram of the interface, drawn from paths so that it stays sharp and follows the theme."""
from __future__ import annotations

import re
from functools import cache

from PySide6.QtCore import QPointF, QRectF, QSize, Qt
from PySide6.QtGui import QIcon, QPainter, QPainterPath, QPen, QPixmap
from PySide6.QtWidgets import QApplication

from ruxnetmap.brand import SYMBOLS, bars, box, dot
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.model import Severity
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.ui.theme import color, state, theme

# Same grid and same commands as the symbols of the devices.
ICONS: dict[str, str] = {
    "dashboard": "M4 17.5C2.6 12 5.6 5.5 12 5.5C18.4 5.5 21.4 12 20 17.5M12 15L16 9.6" + dot(12, 15, 1.4),
    "discovery": dot(11, 11, 7.2) + dot(11, 11, 2.6) + "M16.2 16.2L21 21",
    "topology": box(9, 3.5, 6, 5) + box(3, 15.5, 6, 5) + box(15, 15.5, 6, 5) + "M12 8.5V12M6 15.5V12H18V15.5",
    "devices": box(3.5, 4.5, 17, 5) + box(3.5, 14.5, 17, 5) + "M6.5 7H8M6.5 17H8M12 9.5V14.5",
    "services": "M4 6H20M4 12H20M4 18H20M8 4V8M15 10V14M10 16V20",
    "security": "M12 3L20 6V11.5C20 16.2 16.8 19.6 12 21.2C7.2 19.6 4 16.2 4 11.5V6ZM8.6 12L11.2 14.6"
                "L15.6 9.6",
    "diagnostics": "M2.5 12.5H7L9.5 6L14 18.5L16.5 12.5H21.5",
    "traffic": "M4 8.5H18M14.5 5L18 8.5L14.5 12M20 15.5H6M9.5 12L6 15.5L9.5 19",
    "history": dot(12, 12, 8.6) + "M12 7V12L15.6 14.4",
    "reports": "M5.5 3H14.5L18.5 7V21H5.5ZM14.5 3V7H18.5M8.5 11.5H15.5M8.5 14.5H15.5M8.5 17.5H12.5",
    "settings": "M4 7H13M17 7H20M4 17H7M11 17H20" + dot(15, 7, 2) + dot(9, 17, 2),
    "search": dot(10.5, 10.5, 6.5) + "M15.4 15.4L20.5 20.5",
    "play": "M7 4.5L19 12L7 19.5Z",
    "stop": box(6, 6, 12, 12),
    "add": "M12 5V19M5 12H19",
    "remove": "M5 12H19",
    "close": "M6 6L18 18M18 6L6 18",
    "check": "M5 12.6L10 17.4L19 7",
    "edit": "M4 20L5 15.8L16.4 4.4L19.6 7.6L8.2 19ZM14 6.8L17.2 10",
    "delete": "M5 7H19M9.5 7V4.5H14.5V7M6.8 7L7.8 20H16.2L17.2 7M10.4 10.5V16.5M13.6 10.5V16.5",
    "refresh": "M19.5 12C19.5 16.2 16.2 19.5 12 19.5C7.8 19.5 4.5 16.2 4.5 12C4.5 7.8 7.8 4.5 12 4.5"
               "C14.4 4.5 16.6 5.6 18 7.4M18.4 3.6V7.8H14.2",
    "import": "M12 4V15M7.5 10.5L12 15L16.5 10.5M4.5 16V20H19.5V16",
    "export": "M12 15V4M7.5 8.5L12 4L16.5 8.5M4.5 16V20H19.5V16",
    "fit": "M4 9V4H9M15 4H20V9M20 15V20H15M9 20H4V15",
    "zoom-in": dot(10.5, 10.5, 6.5) + "M15.4 15.4L20.5 20.5M10.5 7.8V13.2M7.8 10.5H13.2",
    "zoom-out": dot(10.5, 10.5, 6.5) + "M15.4 15.4L20.5 20.5M7.8 10.5H13.2",
    "map": box(3.5, 5, 17, 14) + "M12.5 12.5H18V16.5H12.5Z",
    "layers": "M12 4L21 9L12 14L3 9ZM4.5 13L12 17.2L19.5 13",
    "filter": "M4 5H20L14 12.5V19L10 17V12.5Z",
    "panel": box(3.5, 5, 17, 14) + "M14.5 5V19",
    "menu": "M4 7H20M4 12H20M4 17H20",
    "warning": "M12 4L21 20H3ZM12 10V14.5M12 17V17.6",
    "info": dot(12, 12, 8.6) + "M12 11V16.5M12 7.6V8.2",
    "link": "M9.5 14.5L14.5 9.5M8 11L5.6 13.4C3.8 15.2 3.8 17.4 5.2 18.8C6.6 20.2 8.8 20.2 10.6 18.4L13 16"
            "M16 13L18.4 10.6C20.2 8.8 20.2 6.6 18.8 5.2C17.4 3.8 15.2 3.8 13.4 5.6L11 8",
    "copy": box(8.5, 8.5, 11.5, 11.5) + "M15.5 8.5V4H4V15.5H8.5",
    "tag": "M4 4H12L20.5 12.5L12.5 20.5L4 12Z" + dot(8, 8, 1.3),
    "note": "M5 4H19V15L14 20H5ZM19 15H14V20M8 8.5H16M8 12H13",
    "network": dot(12, 12, 8.6) + "M3.4 12H20.6M12 3.4C8.4 7 8.4 17 12 20.6M12 3.4C15.6 7 15.6 17 12 20.6",
    "watch": "M2.5 12C5 7.4 8.2 5.2 12 5.2C15.8 5.2 19 7.4 21.5 12C19 16.6 15.8 18.8 12 18.8"
             "C8.2 18.8 5 16.6 2.5 12Z" + dot(12, 12, 3),
    "gauge": "M4 17.5C2.6 12 5.6 5.5 12 5.5C18.4 5.5 21.4 12 20 17.5M12 15L8 9.6" + dot(12, 15, 1.4),
    "chevron-right": "M9 5L16 12L9 19",
    "chevron-left": "M15 5L8 12L15 19",
    "chevron-down": "M5 9L12 16L19 9",
    "more": dot(5, 12, 1.3) + dot(12, 12, 1.3) + dot(19, 12, 1.3),
    "open": "M4 19V5.5H10L12 8H20V19ZM4 11H20",
    "external": "M10 5H5V19H19V14M13.5 4.5H19.5V10.5M19 5L11 13",
}
# Result of a check: the pictogram and the colour of the theme.
MARKS = {Verdict.OK: ("check", "accent"), Verdict.NOTICE: ("warning", "medium"),
         Verdict.FAILED: ("close", "critical"), Verdict.UNKNOWN: ("more", "faint")}
_TOKEN = re.compile(r"[MLHVCZ]|-?\d*\.?\d+")


@cache
def path(name: str) -> QPainterPath:
    """Path of a symbol or of an icon on a grid of 24 units."""
    tokens = _TOKEN.findall(SYMBOLS.get(name) or ICONS[name])
    found = QPainterPath()
    command, index = "", 0

    def number() -> float:
        nonlocal index
        index += 1
        return float(tokens[index - 1])
    while index < len(tokens):
        if tokens[index].isalpha():
            command = tokens[index]
            index += 1
            if command == "Z":
                found.closeSubpath()
                continue
        here = found.currentPosition()
        if command == "M":
            found.moveTo(number(), number())
            command = "L"
        elif command == "L":
            found.lineTo(number(), number())
        elif command == "H":
            found.lineTo(number(), here.y())
        elif command == "V":
            found.lineTo(here.x(), number())
        else:
            a, b, c = (QPointF(number(), number()) for _ in range(3))
            found.cubicTo(a, b, c)
    return found


def draw(painter: QPainter, name: str, x: float, y: float, size: float, ink: str, *, width: float = 1.5,
         fill: str = "") -> None:
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.translate(x, y)
    painter.scale(size / 24, size / 24)
    pen = QPen(color(ink), width * 24 / size)
    pen.setCapStyle(Qt.PenCapStyle.RoundCap)
    pen.setJoinStyle(Qt.PenJoinStyle.RoundJoin)
    painter.setPen(pen)
    painter.setBrush(color(fill) if fill else Qt.BrushStyle.NoBrush)
    painter.drawPath(path(name))
    painter.restore()


_icons: dict[tuple[str, str, int], QIcon] = {}


def icon(name: str, ink: str = "", size: int = 18) -> QIcon:
    """Icon in the colours of the current theme, with its disabled form."""
    t = theme()
    ink = ink or t.text
    key = (name, ink + t.name, size)
    if key not in _icons:
        found = QIcon()
        app = QApplication.instance()
        ratios = {1.0, 2.0, app.devicePixelRatio() if isinstance(app, QApplication) else 1.0}
        for mode, shade in ((QIcon.Mode.Normal, ink), (QIcon.Mode.Disabled, t.faint)):
            for ratio in ratios:
                image = QPixmap(QSize(round(size * ratio), round(size * ratio)))
                image.setDevicePixelRatio(ratio)
                image.fill(Qt.GlobalColor.transparent)
                painter = QPainter(image)
                draw(painter, name, 0, 0, size, shade, width=1.4)
                painter.end()
                found.addPixmap(image, mode)
        _icons[key] = found
    return _icons[key]


state.changed.connect(_icons.clear)


# Marks shared by the tables, the map and the panels. A shape always completes the colour.

def presence_mark(painter: QPainter, x: float, y: float, presence: Presence, size: float = 9) -> None:
    """Full disc when observed, ring when not observed, crossed ring when unreachable, dash when removed."""
    t = theme()
    ink = color(t.presence(presence))
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing)
    painter.setPen(QPen(ink, 1.6))
    area = QRectF(x + 0.8, y + 0.8, size - 1.6, size - 1.6)
    if presence is Presence.OBSERVED:
        painter.setBrush(ink)
        painter.drawEllipse(area)
    elif presence in (Presence.REMOVED, Presence.DECOMMISSIONED):
        painter.drawLine(QPointF(x, y + size / 2), QPointF(x + size, y + size / 2))
    else:
        painter.setBrush(Qt.BrushStyle.NoBrush)
        painter.drawEllipse(area)
        if presence is Presence.UNREACHABLE:
            painter.drawLine(area.bottomLeft(), area.topRight())
    painter.restore()


def severity_bars(painter: QPainter, x: float, y: float, severity: Severity | str, height: float = 11) -> float:
    """Four rising bars, as many filled as the severity requires. Returns the width used."""
    t = theme()
    count = bars(severity)
    painter.save()
    painter.setRenderHint(QPainter.RenderHint.Antialiasing, False)
    painter.setPen(Qt.PenStyle.NoPen)
    for rank in range(4):
        tall = round(height * (0.4 + 0.2 * rank))
        painter.setBrush(color(t.severity(severity) if rank < count else t.line))
        painter.drawRect(QRectF(x + rank * 5, y + height - tall, 3, tall))
    painter.restore()
    return 20.0


def device_symbol(painter: QPainter, kind: DeviceType, x: float, y: float, size: float, ink: str) -> None:
    draw(painter, str(kind), x, y, size, ink, width=1.4)
