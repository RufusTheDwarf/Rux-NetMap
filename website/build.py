"""Build the site from the program itself: the drawing, the pictures, the colours and the version are real.

    python website/build.py [--output FOLDER]        default: dist/website

The result is a folder of static files that any web server can publish. Nothing is loaded from another site.
"""
from __future__ import annotations

import argparse
import html
import shutil
import sys
import tempfile
import tomllib
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from ruxnetmap import __version__, config
from ruxnetmap.brand import RELATIONS, SYMBOLS, THEMES, Theme
from ruxnetmap.core.i18n import set_language
from ruxnetmap.core.inventory import Presence
from ruxnetmap.engine.demo import create
from ruxnetmap.reporting.html import _woff
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.topology.export import frame_title
from ruxnetmap.topology.graph import Certainty, Edge, Graph, Layer, build, unplaced
from ruxnetmap.topology.layout import Layout, physical, port_labels, wire

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
REPOSITORY = "https://github.com/RufusTheDwarf/Rux-NetMap"
RELEASE = f"{REPOSITORY}/releases/tag/v1.1.0"
COMMANDS = f"""git clone {REPOSITORY}.git
cd Rux-NetMap
python -m venv .venv
.venv/bin/pip install ".[all]"
.venv/bin/rux-netmap"""
HALF, LIFT = 15.0, 14.0         # half of a tile, and its height above the centre of a cell
SIDE = 2 * HALF
DASH = "5 3.5"


def text(value: Any) -> str:
    return html.escape(str(value))


def colours(theme: Theme) -> str:
    absent = theme.presence(Presence.NOT_OBSERVED)
    names = {
        "window": theme.window,
        "panel": theme.panel,
        "line": theme.line,
        "text": theme.text,
        "muted": theme.muted,
        "accent": theme.accent,
        "on-accent": theme.on_accent,
        "absent": absent,
        "field": theme.raised,
        "cable": theme.series[RELATIONS["physical"]],
    }
    return " ".join(f"--{k}: {v};" for k, v in names.items())


# The drawing

def draw(graph: Graph, layout: Layout, words: dict[str, Any]) -> str:
    """The physical view as SVG, where every line and every device carries its own explanation."""
    left, top, right, bottom = layout.bounds()
    out = [f'<svg viewBox="{left:g} {top:g} {right - left:g} {bottom - top:g}" role="group" '
           f'aria-label="{text(words["drawing"])}">']
    for frame in layout.frames.values():
        out.append(
            f'<rect class="frame" x="{frame.x:g}" y="{frame.y:g}" width="{frame.w:g}" height="{frame.h:g}"/>'
            f'<text class="frame-name" x="{frame.x + 12:g}" y="{frame.y + 19:g}">'
            f'{text(frame_title(frame.id))}</text>'
        )
    cables = {child: next(e for e in graph.edges if e.layer is Layer.PHYSICAL and {e.a, e.b} == {child, parent})
              for child, parent in layout.tree.items()}
    for child, edge in cables.items():
        out.append(_link(graph, layout, words, child, edge))
    lost = {n.id for n in unplaced(graph)}
    for key, (x, y) in layout.positions.items():
        node = graph.nodes[key]
        facts = _about(graph, words, cables.get(key), key in lost)
        title, address = node.title.partition(".")[0] if not node.title[:1].isdigit() else node.title, node.subtitle
        absent = " absent" if node.presence is not Presence.OBSERVED else ""
        out.append(
            f'<g class="device{absent}" tabindex="0" role="img" data-key="{key}" data-title="{text(title)}" '
            f'{facts} '
            f'style="--depth: {_depth(layout, key)}"><title>{text(title)}, {text(address)}</title>'
            f'<rect class="tile" x="{x - HALF:g}" y="{y - LIFT - HALF:g}" width="{SIDE:g}" height="{SIDE:g}"/>'
            f'<path class="symbol" transform="translate({x - 9:g} {y - LIFT - 9:g}) scale(.75)" '
            f'd="{SYMBOLS[node.type]}"/>'
            f'<text class="name" x="{x:g}" y="{y + 15:g}">{text(title)}</text>'
            + (f'<text class="ip" x="{x:g}" y="{y + 27:g}">{text(address)}</text>' if address != title else "")
            + "</g>"
        )
    return "\n".join([*out, "</svg>"])


def _depth(layout: Layout, key: str) -> int:
    depth = 0
    while (parent := layout.tree.get(key)) is not None:
        key, depth = parent, depth + 1
    return depth


def _link(graph: Graph, layout: Layout, words: dict[str, Any], child: str, edge: Edge) -> str:
    points = wire(edge, layout)
    path = "M" + "L".join(f"{x:g} {y:g}" for x, y in points)
    names = {k: graph.nodes[k].title.partition(".")[0] if not graph.nodes[k].title[:1].isdigit()
             else graph.nodes[k].title for k in (edge.a, edge.b)}
    parent = edge.a if edge.b == child else edge.b
    title = words["to"].format(a=names[parent], b=names[child])
    plugs = "".join(f'<text class="plug" x="{x:g}" y="{y:g}">{text(name)}</text>'
                    for name, x, y, _right in port_labels(edge, points, layout))
    return (f'<g class="link {edge.certainty.value}" data-key="link:{child}" data-title="{text(title)}" '
            f'{_about(graph, words, edge, False)} style="--depth: {_depth(layout, child)}">'
            f'<path class="wire" d="{path}"/><path class="hit" d="{path}"/>{plugs}</g>')


def _about(graph: Graph, words: dict[str, Any], edge: Edge | None, lost: bool) -> str:
    """Attributes read by drawing.js. The sentences are the ones of the program."""
    if edge is None:
        return f'data-why="{text(words["no_cable"] if lost else words["root"])}"'
    ports = [words["to"].format(a=edge.a_port, b=edge.b_port)] if edge.a_port and edge.b_port else [
        words["port"].format(port=p) for p in (edge.a_port, edge.b_port) if p]
    certain = edge.certainty is Certainty.CONFIRMED
    return (f'data-level="{text(words["confirmed" if certain else "inferred"])}" '
            f'data-why="{text(" ".join(str(m) for m in edge.evidence))}" data-where="{text(", ".join(ports))}"'
            + ("" if certain else f' data-dash="{DASH}"'))


# The page

def page(words: dict[str, Any], svg: str, code: str, others: dict[str, dict[str, Any]]) -> str:
    base = "" if code == "en" else "../"
    other = next(k for k in others if k != code)
    link = f"{REPOSITORY}/blob/main/"

    def sample(dash: str = "none", kind: str = "cable") -> str:
        return (
            f'<svg width="80" height="8" aria-hidden="true"><line x1="0" y1="4" x2="80" y2="4" '
            f'stroke="var(--{kind})" '
            f'stroke-width="2.4" stroke-dasharray="{dash}"/></svg>'
        )

    def section(key: str, content: str) -> str:
        return f'<section id="{key}"><h2>{text(words[key + "_title"])}</h2><div>{content}</div></section>'
    kinds = "".join(f"<li>{sample(dash)}<strong>{text(words[k])}</strong><p>{text(words[k + '_text'])}</p></li>"
                    for k, dash in (("confirmed", "none"), ("inferred", DASH), ("declared", "2 4")))
    does = "".join(f"<div><dt>{text(a)}</dt><dd>{text(b)}</dd></div>" for a, b in words["does"])
    steps = "".join(f"<li><strong>{text(a)}</strong><p>{text(b)}</p></li>" for a, b in words["before"])
    screens = "".join(
        f'<figure><a href="{base}images/{name}-dark.png"><picture><source media="(prefers-color-scheme: light)" '
        f'srcset="{base}images/{name}-light.png"><img src="{base}images/{name}-dark.png" '
        f'width="2880" height="1800" '
        f'loading="lazy" alt="{text(about)}"></picture></a><figcaption>{text(about)}</figcaption></figure>'
        for name, about in words["screens"]
    )
    limits = "".join(f"<li>{text(x)}</li>" for x in words["limits"])
    docs = "".join(f'<li><a href="{link}{path}">{text(name)}</a></li>' for path, name in words["docs"])
    block = "".join(f"<div><dt>{text(a)}</dt><dd>{text(b.format(version=__version__))}</dd></div>"
                    for a, b in words["block"])
    canonical = {"en": "./" if code == "en" else "../", "fr": "fr/" if code == "en" else "./"}
    return f"""<!doctype html>
<html lang="{code}">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{text(words["title"])}</title>
<meta name="description" content="{text(words["description"])}">
<meta property="og:title" content="{text(words["title"])}">
<meta property="og:description" content="{text(words["description"])}">
<meta property="og:image" content="{base}images/social-preview.png">
<meta http-equiv="Content-Security-Policy" content="default-src 'self'; style-src 'self' 'unsafe-inline'">
<link rel="icon" href="{base}favicon.ico">
<link rel="alternate" hreflang="{other}" href="{canonical[other]}">
<link rel="stylesheet" href="{base}style.css">
<script defer src="{base}drawing.js"></script>
</head>
<body>
<a class="skip" href="#lines">{text(words["skip"])}</a>
<header class="sheet">
<div class="top"><strong>Rux-NetMap</strong>
<nav><a href="#does">{text(words["does_title"])}</a><a href="#get">{text(words["get_title"])}</a>
<a href="#docs">{text(words["docs_title"])}</a><a href="{canonical[other]}" lang="{other}">{
        text(words["other"])
    }</a></nav></div>
<div class="lead"><h1>{text(words["lead"])}</h1>
<div><p>{text(words["intro"])}</p>
<div class="actions"><a class="button main" href="{REPOSITORY}">{text(words["sources"])}</a>
<a class="button" href="{link}docs/USER_GUIDE.md">{text(words["guide"])}</a></div></div></div>
<hr class="bar">
<div class="drawing"><div class="canvas">
{svg}
</div>
<aside class="reading" aria-live="polite"><h2>{text(words["invite_title"])}</h2>
<p class="level" hidden>{sample()}<span></span></p>
<p class="why">{text(words["invite"])}</p><p class="where"></p></aside></div>
<p class="slide">{text(words["scroll"])}</p>
</header>
<main class="sheet">
{
        section(
            "lines",
            f'<p class="intro">{text(words["lines_intro"])}</p><ul class="kinds">{kinds}</ul>'
            f'<p class="after">{text(words["unplaced"])}</p>',
        )
    }
{section("does", f'<dl class="pairs">{does}</dl>')}
{
        section(
            "before",
            f'<p class="intro">{text(words["before_intro"])}</p><ol class="steps">{steps}</ol>'
            f'<p class="after">{text(words["never"])}</p>',
        )
    }
{section("screens", f'<div class="screens">{screens}</div><p class="note">{text(words["screens_note"])}</p>')}
{
        section(
            "limits",
            f'<ul class="limits">{limits}</ul>'
            f'<p><a href="{link}docs/LIMITATIONS.md">{text(words["limits_link"])}</a></p>',
        )
    }
{
        section(
            "get",
            f'<p class="intro">{text(words["get_intro"])}</p><pre>{text(COMMANDS)}</pre>'
            f'<p>{text(words["get_demo"])}</p>'
            f'<p class="after">{text(words["get_optional"])}</p>'
            f'<p class="after">{text(words["status"].format(version=__version__))} '
            f'<a href="{RELEASE}">{text(words["get_old"])}</a></p>',
        )
    }
{section("docs", f'<ul class="links">{docs}</ul>')}
<footer><dl class="block">{block}</dl></footer>
</main>
</body>
</html>
"""


def main() -> int:
    reader = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    reader.add_argument("--output", type=Path, default=ROOT / "dist" / "website")
    output: Path = reader.parse_args().output
    texts = tomllib.loads((HERE / "texts.toml").read_text("utf-8"))
    if texts["en"].keys() != texts["fr"].keys():
        raise SystemExit(f"The languages differ: {texts['en'].keys() ^ texts['fr'].keys()}")
    for folder in ("images", "fonts", "fr"):
        (output / folder).mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="rux-", ignore_cleanup_errors=True) as home:
        ws = create(Workspaces(Path(home)), datetime(2026, 12, 20, 9, 0, tzinfo=UTC))
        for code, words in texts.items():
            set_language(code)
            graph = build(ws)
            svg = draw(graph, physical(graph), words)
            place = output / ("index.html" if code == "en" else f"{code}/index.html")
            place.write_text(page(words, svg, code, texts), "utf-8")
        ws.close()
    dark, light = colours(THEMES["dark"]), colours(THEMES["light"])
    faces = "".join(
        f'@font-face {{ font-family: "{family}"; font-weight: {weight}; font-display: swap; '
        f'src: url(fonts/{name}.woff) format("woff") }}\n'
        for family, weight, name in (
            ("B612", 400, "B612-Regular"),
            ("B612", 700, "B612-Bold"),
            ("B612 Mono", 400, "B612Mono-Regular"),
        )
    )
    (output / "style.css").write_text(
        f"{faces}:root {{ {dark} }}\n@media (prefers-color-scheme: light) {{ :root {{ {light} }} }}\n"
        + (HERE / "style.css").read_text("utf-8"), "utf-8")
    for name in ("B612-Regular", "B612-Bold", "B612Mono-Regular"):
        (output / "fonts" / f"{name}.woff").write_bytes(_woff((config.DATA / "fonts" / f"{name}.ttf").read_bytes()))
    shutil.copy(config.DATA / "fonts" / "OFL.txt", output / "fonts" / "OFL.txt")
    shutil.copy(HERE / "drawing.js", output / "drawing.js")
    shutil.copy(config.DATA / "rux.ico", output / "favicon.ico")
    shutil.copy(ROOT / "assets" / "header" / "social-preview.png", output / "images")
    for name, _about in texts["en"]["screens"]:
        for look in THEMES:
            shutil.copy(ROOT / "docs" / "images" / f"{name}-{look}.png", output / "images")
    size = sum(f.stat().st_size for f in output.rglob("*") if f.is_file())
    print(f"{output}: {size // 1024} kB")
    return 0


if __name__ == "__main__":
    sys.exit(main())
