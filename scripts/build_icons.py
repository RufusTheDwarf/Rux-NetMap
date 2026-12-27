"""Draw the images of assets/: icons, comparison sheet, header, footer and social preview.

    python scripts/build_icons.py

The files assets/icons/<proposal>/*.svg are drawn by hand and are the sources of the icons. The other
images are composed here with the colours, the symbols and the rules of the map, so that they follow the
program. The same sources and the same version of Qt give the same files. Needs the gui extra, no screen.
"""
from __future__ import annotations

import re
import struct
import textwrap
from functools import cache
from pathlib import Path

from PySide6.QtCore import QBuffer, QByteArray, QIODevice, QRectF, Qt
from PySide6.QtGui import (
    QFont,
    QFontDatabase,
    QFontMetricsF,
    QGuiApplication,
    QImage,
    QImageReader,
    QImageWriter,
    QPainter,
    QPainterPath,
)
from PySide6.QtSvg import QSvgRenderer

from ruxnetmap import config
from ruxnetmap.brand import DARK, LIGHT, SYMBOLS, Theme, box, dot
from ruxnetmap.topology.export import DASHES, WIDTHS
from ruxnetmap.topology.graph import Certainty, Layer
from ruxnetmap.topology.layout import HALF

ASSETS = Path(__file__).resolve().parent.parent / "assets"
PROPOSALS = ("nodes", "graph", "connections", "geometry", "map", "monogram")
SIZES = (256, 128, 64, 48, 32, 24, 16)
Images = dict[int, QImage]


# Icons

def drawing(name: str, size: int) -> Path:
    """The drawing made for a size. 48 pixels are the grid of 24 twice as large, to keep edges on whole pixels."""
    folder = ASSETS / "icons" / name
    small = folder / f"{name}-{24 if size == 48 else size}.svg"
    return small if small.exists() else folder / f"{name}.svg"


def render(svg: bytes, width: int, height: int) -> QImage:
    renderer = QSvgRenderer(QByteArray(svg))
    if not renderer.isValid():
        raise SystemExit(f"Not a valid drawing: {svg[:120]!r}")
    image = QImage(width, height, QImage.Format.Format_ARGB32)
    image.fill(Qt.GlobalColor.transparent)
    painter = QPainter(image)
    renderer.render(painter)
    painter.end()
    return image


def png(image: QImage) -> bytes:
    data = QByteArray()
    buffer = QBuffer(data)
    buffer.open(QIODevice.OpenModeFlag.WriteOnly)
    if not QImageWriter(buffer, QByteArray(b"png")).write(image):
        raise SystemExit("An image could not be written.")
    return bytes(data.data())


def ico(images: Images) -> bytes:
    """PNG at every size, like the present icon: Windows reads it, and scripts/package.py extracts it for Linux."""
    blocks = {size: png(images[size]) for size in sorted(images)}
    offset = 6 + 16 * len(blocks)
    head = struct.pack("<HHH", 0, 1, len(blocks))
    for size, block in blocks.items():
        side = size % 256       # one byte, where 0 stands for 256
        head += struct.pack("<BBBBHHII", side, side, 0, 0, 1, 32, len(block), offset)
        offset += len(block)
    return head + b"".join(blocks.values())


def frames(path: Path) -> Images:
    reader = QImageReader(str(path))
    images = [reader.read() for index in range(reader.imageCount()) if reader.jumpToImage(index)]
    return {image.width(): image for image in images}


# Lettering. The letters become outlines, because the typeface is rarely installed where an image is read.

FULL, GRID = 2000, 500      # size used to measure the letters, and grid of the outlines


@cache
def typeface(bold: bool) -> QFont:
    font = QFont("B612")
    font.setPixelSize(FULL)
    font.setBold(bold)
    font.setHintingPreference(QFont.HintingPreference.PreferNoHinting)
    return font


def ink(text: str, bold: bool = False) -> QRectF:
    path = QPainterPath()
    path.addText(0, 0, typeface(bold), text)
    return path.boundingRect()


@cache
def outline(letter: str, bold: bool) -> str:
    """Path data in whole relative numbers. The typeface has quadratic curves, which Qt returns as cubic ones."""
    path = QPainterPath()
    path.addText(0, 0, typeface(bold), letter)
    out: list[str] = []
    pen, here = (0, 0), (0.0, 0.0)
    index = 0
    while index < path.elementCount():
        first = path.elementAt(index)
        points = [(first.x, first.y)]
        if first.isCurveTo():
            last = path.elementAt(index + 2)
            points = [((3 * first.x - here[0]) / 2, (3 * first.y - here[1]) / 2), (last.x, last.y)]
            index += 2
        here = points[-1]
        spots = [(round(x * GRID / FULL), round(y * GRID / FULL)) for x, y in points]
        numbers = " ".join(f"{x - pen[0]} {y - pen[1]}" for x, y in spots).replace(" -", "-")
        out.append(("q" if first.isCurveTo() else "l" if first.isLineTo() else "zm" if out else "m") + numbers)
        pen = spots[-1]
        index += 1
    return "".join(out) + "z"


def shape(d: str, fill: str = "none", stroke: str = "", width: float = 1, dash: str = "", more: str = "") -> str:
    line = f' stroke="{stroke}" stroke-width="{width:g}"' if stroke else ""
    return f'<path{more} fill="{fill}"{line}' + (f' stroke-dasharray="{dash}"' if dash else "") + f' d="{d}"/>'


class Drawing:
    """An SVG document in the colours of a theme. Each letter is written once and used many times."""

    def __init__(self, theme: Theme, width: int, height: int):
        self.theme, self.width, self.height = theme, width, height
        self.letters: dict[str, str] = {}
        self.parts: list[str] = []
        self.pictures: list[tuple[QImage, int, int]] = []

    def add(self, *parts: str) -> None:
        self.parts.extend(parts)

    def text(self, text: str, x: float, y: float, size: float, fill: str, *, bold: bool = False,
             align: float = 0) -> str:
        """`align` places x at the left (0), in the middle (0.5) or at the right (1) of the ink."""
        metrics, area = QFontMetricsF(typeface(bold)), ink(text, bold)
        x -= (area.left() + area.width() * align) * size / FULL
        uses = []
        for index, letter in enumerate(text):
            if letter != " ":
                key = f"{'b' if bold else 'r'}{ord(letter)}"
                self.letters[key] = outline(letter, bold)
                at = metrics.horizontalAdvance(text[:index + 1]) - metrics.horizontalAdvance(letter)
                uses.append(f'<use href="#{key}" x="{round(at * GRID / FULL)}"/>')
        return f'<g fill="{fill}" transform="translate({x:.2f} {y:g}) scale({size / GRID:g})">{"".join(uses)}</g>'

    def document(self, title: str, description: str = "", style: str = "") -> bytes:
        letters = "".join(f'<path id="{key}" d="{d}"/>' for key, d in sorted(self.letters.items()))
        return "\n".join([
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.width}" height="{self.height}" '
            f'viewBox="0 0 {self.width} {self.height}" role="img" aria-labelledby="title description">',
            f'<title id="title">{title}</title>', f'<desc id="description">{description}</desc>',
            *([f"<style>{style}</style>"] if style else []), f"<defs>{letters}</defs>", *self.parts, "</svg>", "",
        ]).encode()

    def picture(self, image: QImage, x: float, y: float) -> None:
        """Place an image on whole pixels, at its own size. It exists in image(), not in document()."""
        self.pictures.append((image, round(x), round(y)))

    def image(self) -> QImage:
        found = render(self.document(""), self.width, self.height)
        painter = QPainter(found)
        for picture, x, y in self.pictures:
            painter.drawImage(x, y, picture)
        painter.end()
        return found


# Header, footer and social preview: a segment of the map, whose bar also underlines the name

NAME, WORDS = config.APP, "Network Engineering Workstation"
LEFT, RIGHT = 56, 1224          # ends of the bar
STUB = 16.625                   # from the vertical wire to the symbol, in units of the map
SPEED = 360                     # pixels per second, for the packet of the header
# Names and addresses of the laboratory in lab/devices.toml. The last one is not identified: the map uses dashes.
DEVICES = (("nas", "nas-01", "192.168.50.10"), ("printer", "printer-2f", "192.168.50.20"),
           ("camera", "cam-entrance", "192.168.50.30"), ("desktop", "pc-reception", "192.168.50.41"),
           ("server", "pi-meteo", "192.168.50.52"), ("unknown", "", "192.168.50.77"))
ROUTER, SEGMENT = ("router", "gw-lab", "192.168.50.1"), "192.168.50.0/24"
STYLE = """
@media (max-width: 640px) {
  .label { display: none }
  .wire { stroke-width: 2.2 }
  .tile { stroke-width: 2.4 }
  .symbol { stroke-width: 2 }
}
@media (prefers-reduced-motion: no-preference) {
  .packet { animation: travel 14s linear infinite }
  .copy { animation: copy 14s linear infinite }
  .found { animation: found 14s ease-out infinite }
  @keyframes travel {
    0% { opacity: 1 }
    22.6% { opacity: 1; transform: translateX(1140px) }
    22.7%, 100% { opacity: 0; transform: translateX(1140px) }
  }
  @keyframes copy {
    0% { opacity: 1 }
    2.4% { opacity: 1; transform: translateY(var(--y)) }
    3.6% { opacity: 1; transform: translate(var(--x), var(--y)) }
    3.7%, 100% { opacity: 0 }
  }
  @keyframes found { 0% { opacity: 1 } 3.6%, 10% { opacity: .3 } 12%, 100% { opacity: 1 } }
}
"""


def sheet(theme: Theme, height: int) -> Drawing:
    """An empty sheet with its border and the centring marks of a technical drawing."""
    draw = Drawing(theme, 1280, height)
    draw.add(shape(f"{box(.5, .5, 1279, height - 1)}M640 0V12M640 {height}V{height - 12}"
                   f"M0 {height // 2}H12M1280 {height // 2}H1268", theme.panel, theme.line))
    return draw


def device(draw: Drawing, about: tuple[str, str, str], left: float, top: float, side: float, bar: float,
           moving: bool = False) -> str:
    """A device as the map draws it, in the units of the map: wire beside it, symbol, name and address."""
    kind, name, address = about
    theme, unit = draw.theme, side / (2 * HALF)
    level, known = (bar - top) / unit, kind != "unknown"
    wire = shape(f"M{-STUB} {level:.2f}V{HALF:g}H0", stroke=theme.faint, width=WIDTHS[Layer.MEMBERSHIP],
                 dash=DASHES[Certainty.CONFIRMED if known else Certainty.INFERRED], more=' class="wire"')
    tile = (shape(box(0, 0, 2 * HALF, 2 * HALF), theme.raised, theme.accent if known else theme.faint, 1.4,
                  "" if known else "4 3", ' class="tile"')
            + shape(SYMBOLS[kind], stroke=theme.text, width=1.4,
                    more=' class="symbol" transform="translate(6 6) scale(1.0833)"'))
    if moving:
        # The copy of the packet goes down the wire, then the device lights up. The unknown one stays as it is.
        delay = (left - STUB * unit - LEFT - 14) / SPEED
        style = f"--x:{STUB}px;--y:{HALF - level:.2f}px;animation-delay:{delay:.2f}s"
        wire += shape(box(-STUB - 2.4, level - 2.4, 4.8, 4.8), theme.text,
                      more=f' class="copy" opacity="0" style="{style}"')
        if known:
            tile = f'<g class="found" style="animation-delay:{delay - .9:.2f}s">{tile}</g>'
    lines = [(name, 11, theme.text)] * bool(name) + [(address, 9.5, theme.muted)]
    label = "".join(draw.text(text, HALF, 2 * HALF + 12.5 + 12 * row, size, fill, align=.5)
                    for row, (text, size, fill) in enumerate(lines))
    return (f'<g transform="translate({left:g} {top:g}) scale({unit:.4f})">{wire}{tile}'
            f'<g class="label">{label}</g></g>')


def header(theme: Theme) -> bytes:
    draw, bar, side, first, pitch = sheet(theme, 320), 160, 64, 728, 136
    size = 100 * ink(NAME, True).width() / ink(WORDS).width()       # both lines have the same width
    draw.add(draw.text(NAME, LEFT, 118, 100, theme.text, bold=True), draw.text(WORDS, LEFT, 216, size, theme.muted),
             device(draw, ROUTER, first, 40, side, bar, moving=True))
    shown = [about for about in DEVICES if about[0] in ("nas", "printer", "desktop", "unknown")]
    for i, about in enumerate(shown):
        draw.add(device(draw, about, first + pitch * i, 184, side, bar, moving=True))
    draw.add(shape(box(LEFT, bar - 3, RIGHT - LEFT, 6), theme.accent),
             shape(box(LEFT, bar - 3, 28, 6), theme.text, more=' class="packet" opacity="0"'))
    notes = draw.text(SEGMENT, RIGHT, 143, 18, theme.text, bold=True, align=1)
    for x, certainty in ((LEFT, Certainty.CONFIRMED), (LEFT + 176, Certainty.INFERRED)):
        notes += shape(f"M{x} 281h44", stroke=theme.faint, width=2, dash="10 7" if DASHES[certainty] else "")
        notes += draw.text(certainty.label, x + 56, 287, 18, theme.muted)
    draw.add(f'<g class="label">{notes}</g>')
    return draw.document(NAME, WORDS, STYLE)


def footer(theme: Theme) -> bytes:
    """The other end of the bar. A bus of coaxial cable stops at a resistor connected to the earth."""
    draw = Drawing(theme, 1280, 72)
    draw.add(shape(box(LEFT, 6, RIGHT - LEFT, 4), theme.accent),
             shape(f"M1210 10V20{box(1204, 20, 12, 24)}M1210 44V52M1198 52H1222M1203 57H1217M1207 62H1213",
                   stroke=theme.faint, width=2),
             draw.text(NAME, LEFT, 44, 24, theme.text, bold=True),
             draw.text(config.AUTHOR, 1180, 44, 24, theme.muted, align=1))
    return draw.document(NAME, config.AUTHOR)


def social() -> QImage:
    draw, bar, side, first, pitch = sheet(DARK, 640), 320, 92, 104, 196
    size = 124 * ink(NAME, True).width() / ink(WORDS).width()
    draw.add(draw.text(NAME, LEFT, 178, 124, DARK.text, bold=True), draw.text(WORDS, LEFT, 256, size, DARK.muted),
             device(draw, ROUTER, first + 4 * pitch, 122, side, bar))
    for i, about in enumerate(DEVICES):
        draw.add(device(draw, about, first + pitch * i, 364, side, bar))
    draw.add(shape(box(LEFT, bar - 4, RIGHT - LEFT, 8), DARK.accent),
             draw.text(SEGMENT, RIGHT, 298, 22, DARK.text, bold=True, align=1),
             draw.text("Local-first discovery, mapping, diagnostics and defensive audit", LEFT, 582, 28,
                       DARK.muted))
    return draw.image()


# Comparison sheet

INKS = (("Petrol", "#408598"), ("Mint", "#0f9f86"), ("Dark petrol", "#12303b"), ("Paper", "#f2f7f6"),
        ("Bright mint", "#3ab496"), ("Copper", "#e2a45c"))
# Shapes that stand for the other programs of a taskbar, on a grid of 24 units.
NEIGHBOURS = (("M2 5H9L11 7H22V20H2Z", "#d9a935"), (box(2, 5, 20, 14), "#4a7fc1"), (dot(12, 12, 10), "#8a6fc0"))
DARK_X, LIGHT_X, FIELD, STAMP_X, EDGE = 286, 1058, 760, 1830, 1928


def comparison(icons: dict[str, Images]) -> QImage:
    """Every icon at every size, one pixel for one pixel, then where Windows and a browser show it."""
    draw = Drawing(LIGHT, 1960, 2664)
    draw.add(shape(box(0, 0, draw.width, draw.height), LIGHT.window),
             draw.text("Icon proposals", 32, 60, 30, LIGHT.text, bold=True),
             draw.text("One colour", STAMP_X, 104, 14, LIGHT.muted))
    for x in (DARK_X, LIGHT_X):
        for size, at in columns(x):
            draw.add(draw.text(str(size), at + size / 2, 104, 14, LIGHT.muted, align=.5))
    for row, (name, images) in enumerate(icons.items()):
        y = 118 + 300 * row
        title, idea = "Present icon", "The icon of the program today"
        if name in PROPOSALS:
            title, idea = re.findall("<title>(.+): (.+)</title>", drawing(name, 64).read_text("utf-8"))[0]
            stamps(draw, name, y)
        note(draw, title, idea[0].upper() + idea[1:] + ".", y + 20)
        for x, ground in ((DARK_X, DARK.window), (LIGHT_X, "#ffffff")):
            draw.add(shape(box(x + .5, y + .5, FIELD - 1, 287), ground, LIGHT.line))
            for size, at in columns(x):
                draw.picture(images[size], at, y + (288 - size) / 2)
    taskbars(draw, icons, 2230)
    tabs(draw, icons, 2302)
    installers(draw, icons, 2374)
    title_block(draw, 2560)
    return draw.image()


def columns(x: float) -> list[tuple[int, float]]:
    """Where each size is placed in a field that starts at x."""
    return [(size, x + 24 * (i + 1) + sum(SIZES[:i])) for i, size in enumerate(SIZES)]


def note(draw: Drawing, title: str, text: str, y: float) -> None:
    draw.add(draw.text(title, 32, y, 20, LIGHT.text, bold=True))
    for i, line in enumerate(textwrap.wrap(text, 32)):
        draw.add(draw.text(line, 32, y + 23 + 19 * i, 14, LIGHT.muted))


def stamps(draw: Drawing, name: str, y: float) -> None:
    source = (ASSETS / "icons" / name / f"{name}-mono.svg").read_bytes()
    for top, ground, tone in ((y, "#ffffff", b"#000000"), (y + 144, "#202020", b"#ffffff")):
        draw.add(shape(box(STAMP_X + .5, top + .5, 97, 143), ground, LIGHT.line))
        for size, down in ((64, 18), (16, 106)):
            stamp = render(source.replace(b"currentColor", tone), size, size)
            draw.picture(stamp, STAMP_X + 49 - size / 2, top + down)


def taskbars(draw: Drawing, icons: dict[str, Images], y: float) -> None:
    note(draw, "Taskbar", "24 pixels, Windows 11 at 100 %.", y + 16)
    for x, ground, tone in ((DARK_X, "#202020", "#ffffff"), (LIGHT_X, "#f3f3f3", "#1a1a1a")):
        draw.add(shape(box(x, y, FIELD, 48), ground),
                 draw.text("14:05", x + FIELD - 16, y + 29, 13, tone, align=1))
        at = x + (FIELD - 44 * (len(icons) + len(NEIGHBOURS))) / 2 + 10
        for d, fill in NEIGHBOURS:
            draw.add(shape(d, fill, more=f' transform="translate({at:g} {y + 12})"'))
            at += 44
        for images in icons.values():
            draw.picture(images[24], at, y + 12)
            at += 44


def tabs(draw: Drawing, icons: dict[str, Images], y: float) -> None:
    note(draw, "Browser tabs", "16 pixels.", y + 16)
    for x, ground, tab, tone in ((DARK_X, "#202124", "#3c3d41", "#e8eaed"),
                                 (LIGHT_X, "#dee3e9", "#ffffff", "#202124")):
        draw.add(shape(box(x, y, FIELD, 40), ground))
        for i, images in enumerate(icons.values()):
            at = x + 6 + 107 * i
            draw.add(shape(box(at, y + 6, 105, 34), tab), draw.text(NAME, at + 32, y + 28, 11, tone))
            draw.picture(images[16], at + 9, y + 15)


def installers(draw: Drawing, icons: dict[str, Images], y: float) -> None:
    note(draw, "Installer", "16 and 48 pixels.", y + 16)
    for i, images in enumerate(icons.values()):
        x = DARK_X + 236 * i
        draw.add(shape(box(x + .5, y + .5, 225, 153), "#ffffff", "#9aa5aa"),
                 shape(box(x + 1, y + 1, 224, 30), "#eef1f3"),
                 draw.text(f"Install {NAME}", x + 32, y + 21, 12, "#1a1a1a"),
                 draw.text(NAME, x + 74, y + 62, 15, "#1a1a1a", bold=True),
                 draw.text("Ready to install", x + 74, y + 80, 12, "#5a5a5a"),
                 shape(box(x + 134, y + 116, 80, 26), LIGHT.accent),
                 draw.text("Install", x + 174, y + 133, 12, LIGHT.on_accent, bold=True, align=.5))
        draw.picture(images[16], x + 9, y + 8)
        draw.picture(images[48], x + 14, y + 43)


def title_block(draw: Drawing, y: float) -> None:
    """Same look as the title block of an exported map."""
    scale = "One pixel of an icon is one pixel of this sheet. Taskbar, tabs and installer are simulated."
    draw.add(shape(box(32.5, y + .5, EDGE - 33, 71), LIGHT.panel, LIGHT.line))
    for x, head, line in ((48, NAME, "Six proposals and the present icon"), (DARK_X + 24, "Scale 1:1", scale)):
        draw.add(draw.text(head, x, y + 31, 16, LIGHT.text, bold=True), draw.text(line, x, y + 52, 13, LIGHT.muted))
    for i, (name, tone) in enumerate(INKS):
        x = LIGHT_X + 24 + 140 * i
        draw.add(shape(box(x + .5, y + 18.5, 34, 34), tone, LIGHT.line),
                 draw.text(name, x + 44, y + 32, 13, LIGHT.text), draw.text(tone, x + 44, y + 50, 13, LIGHT.muted))


def main() -> int:
    app = QGuiApplication(["build_icons", "-platform", "offscreen"])
    for weight in ("Regular", "Bold"):
        if QFontDatabase.addApplicationFont(str(config.DATA / "fonts" / f"B612-{weight}.ttf")) < 0:
            raise SystemExit(f"The typeface B612 {weight} cannot be loaded.")
    icons = {name: {size: render(drawing(name, size).read_bytes(), size, size) for size in SIZES}
             for name in PROPOSALS}
    for name, images in icons.items():
        folder = ASSETS / "icons" / name
        for size, image in images.items():
            (folder / f"{name}-{size}.png").write_bytes(png(image))
        (folder / f"{name}.ico").write_bytes(ico(images))
    present = {"present": frames(config.DATA / "rux.ico")}
    (ASSETS / "icons" / "comparison.png").write_bytes(png(comparison(icons | present)))
    folder = ASSETS / "header"
    for name, theme in (("", DARK), ("-light", LIGHT)):
        (folder / f"header{name}.svg").write_bytes(header(theme))
        (folder / f"footer{name}.svg").write_bytes(footer(theme))
    (folder / "social-preview.png").write_bytes(png(social()))
    app.quit()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
