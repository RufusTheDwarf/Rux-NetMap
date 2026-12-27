"""One HTML file without script or external resource, that reads the same on screen and on paper."""
from __future__ import annotations

import base64
import re
import struct
import zlib
from collections.abc import Iterator
from dataclasses import replace
from functools import cache
from html import escape

from ruxnetmap import config
from ruxnetmap.brand import LIGHT, bars
from ruxnetmap.core.i18n import _
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.reporting.model import (
    SEVERITIES,
    VERDICTS,
    Cell,
    Claim,
    Document,
    Facts,
    Figure,
    Heading,
    Matrix,
    Row,
    Span,
    Table,
    Text,
    number,
    plain,
    spans,
)
from ruxnetmap.topology.export import shorten

FONTS = (("B612", "normal", "normal", "B612-Regular"), ("B612", "bold", "normal", "B612-Bold"),
         ("B612", "normal", "italic", "B612-Italic"), ("B612 Mono", "normal", "normal", "B612Mono-Regular"))
# Marks of the verdicts, as lines on a grid of 12. Each one has its own shape.
MARKS = {"ok": ((1, 6), (4.5, 9.5), (11, 2.5)), "notice": ((6, 1.5), (11, 10.5), (1, 10.5), (6, 1.5)),
         "failed": ((2, 2), (10, 10), (6, 6), (10, 2), (2, 10)), "unknown": ((2, 6), (10, 6))}
INKS = {"ok": LIGHT.accent, "notice": LIGHT.medium, "failed": LIGHT.critical, "unknown": LIGHT.muted}
WIDE = 1700             # a drawing larger than this is scrolled on screen instead of being reduced
SHORT = 26              # characters. A column of shorter texts keeps each of them on one line
# A word without end is cut after a separator when it has one. This does not change the text that is copied.
_ENDLESS = re.compile(r"\S{41,}")
_PART = re.compile(r"\S{1,30}?[,;/\\&?=]|\S{1,20}")
# A browser cuts a line after any hyphen: "web-01", a date or the number of a vulnerability would be in two parts.
_HYPHEN = re.compile(r"(?<![\w.:-])(?=[\w.:+-]{3,32}(?![\w.:+-]))[\w.:+]+(?:-[\w.:+]+)+")


def render(report: Document, fmt: str, cancel: Cancel) -> bytes:
    return "".join(_Page(report, cancel).parts()).encode("utf-8", "replace")


class _Page:
    def __init__(self, report: Document, cancel: Cancel):
        self.report, self.cancel, self.anchors = report, cancel, report.anchors

    def parts(self) -> Iterator[str]:
        r = self.report
        title = escape(f"{r.title}, {r.subject}" if r.subject else r.title)
        yield (f'<!DOCTYPE html>\n<html lang="{escape(r.language)}">\n<head>\n<meta charset="utf-8">\n'
               f"<title>{title}</title>\n"
               '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
               # Even a mistake in this file could not run a script or contact a server.
               '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src '
               '\'unsafe-inline\'; font-src data:; img-src data:; base-uri \'none\'; form-action \'none\'">\n'
               f'<meta name="generator" content="{escape(config.APP)} {escape(config.VERSION)}">\n')
        if r.author:
            yield f'<meta name="author" content="{escape(r.author)}">\n'
        yield f"<style>\n{_fonts()}{_style()}{_running(r)}</style>\n</head>\n<body>\n{_symbols()}"
        notice = f"<p><strong>{escape(r.notice)}</strong></p>\n" if r.notice else ""
        yield (f'<header>\n<h1>{escape(r.title)}</h1>\n<p class="subject">{escape(r.subject)}</p>\n{notice}'
               '<dl class="block">')
        for fact in r.about:
            yield f"<div><dt>{escape(fact.label)}</dt><dd>{self.inline(fact.value)}</dd></div>"
        yield f'</dl>\n</header>\n<nav id="contents" aria-label="{escape(_("Contents"))}"><ol>'
        for section in r.sections:
            yield f'<li><a href="#{section.anchor}">{escape(section.title)}</a></li>'
        yield "</ol></nav>\n<main>\n"
        for section in r.sections:
            self.cancel.check()
            yield (f'<section id="{section.anchor}">\n<h2><a href="#contents"><span>{section.number}</span>'
                   f"{escape(section.title)}</a></h2>\n")
            for block in section.blocks:
                yield from getattr(self, type(block).__name__.lower())(block)
            yield "</section>\n"
        yield "</main>\n" + (f"<footer>\n{notice}</footer>\n" if notice else "") + "</body>\n</html>\n"

    # Inline content

    def inline(self, content: Cell) -> str:
        return "".join(map(self._span, spans(content)))

    def _span(self, span: Span) -> str:
        text = _text(span.text)
        if span.role in SEVERITIES or span.role in VERDICTS:
            text = f'<span class="mark"><svg aria-hidden="true"><use href="#{span.role}"/></svg>{text}</span>'
        elif span.role == "bar":
            return f'<span class="bar"><b>{text}</b><i style="width:{span.share * 5:.2f}rem"></i></span>'
        elif span.role:
            tag = {"strong": "strong", "code": "code", "guess": "em"}.get(span.role, "small")
            text = f"<{tag}>{text}</{tag}>"
        if span.link.startswith("#") and span.link[1:] in self.anchors:
            return f'<a href="{escape(span.link)}">{text}</a>'
        if span.link.startswith(("https://", "http://")):
            return f'<a href="{escape(span.link)}" rel="noreferrer">{text}</a>'
        return text

    # Blocks

    def heading(self, block: Heading) -> Iterator[str]:
        name = f' id="{escape(block.anchor)}"' if block.anchor else ""
        aside = f"<span>{self.inline(block.aside)}</span>" if block.aside else ""
        yield f"<h3{name}><b>{self.inline(block.text)}</b>{aside}</h3>\n"

    def text(self, block: Text) -> Iterator[str]:
        if plain(block.content):
            role = f' class="{block.role}"' if block.role else ""
            yield f"<p{role}>{self.inline(block.content)}</p>\n"

    def claim(self, block: Claim) -> Iterator[str]:
        lines = "".join(f"<p>{self.inline(line)}</p>" for line in block.lines)
        yield (f'<div class="claim {block.nature.value}"><p class="label">{escape(block.label)}</p>'
               f"<div>{lines}</div></div>\n")

    def facts(self, block: Facts) -> Iterator[str]:
        yield '<dl class="facts">'
        for fact in block.rows:
            yield f"<dt>{escape(fact.label)}</dt><dd>{self.inline(fact.value)}</dd>"
        yield "</dl>\n"

    def figure(self, block: Figure) -> Iterator[str]:
        size = re.search(r'width="(\d+)"', block.svg)
        large = " large" if size and int(size[1]) > WIDE else ""
        kind = "chart" if block.table else f"drawing{large}"
        yield (f'<figure class="{kind}" role="img" aria-label="{escape(block.description)}">'
               f"<figcaption>{escape(block.title)}</figcaption><div>{block.svg}</div></figure>\n")
        if block.table:
            yield f"<details><summary>{escape(block.table.title)}</summary>\n"
            yield from self.table(replace(block.table, title=""))
            yield "</details>\n"

    def table(self, block: Table) -> Iterator[str]:
        block = block.view()
        group, shown = block.group, block.shown
        names = " ".join([block.id, *["narrow"] * block.narrow, *["whole"] * (len(block.rows) < 10)])
        title = f"<caption>{escape(block.title)}</caption>" if block.title else ""
        roles = [c.role or ("short" if self._short(block, i) else "") for i, c in enumerate(block.columns)]
        yield f'<table class="{escape(names)}">{title}<thead><tr>'
        for i in shown:
            yield f'<th scope="col"{_role(roles[i])}>{_text(block.columns[i].title)}</th>'
        yield "</tr></thead>\n<tbody>\n"
        last = None
        for count, row in enumerate(block.rows):
            if count % 500 == 499:
                self.cancel.check()
            anchor = f' id="{escape(row.anchor)}"' if row.anchor else ""
            if group is not None and plain(row.cells[group]) != last:
                last = plain(row.cells[group])
                yield (f'<tr class="group"{anchor}><th colspan="{len(shown)}" scope="rowgroup">'
                       f"{self.inline(row.cells[group])}</th></tr>\n")
                anchor = ""
            elif group is not None:
                anchor = ""     # The line of the group already carries it.
            yield f"<tr{anchor}>{self._cells(row, roles, shown)}</tr>\n"
        yield "</tbody></table>\n"
        if block.note:
            yield f'<p class="note">{_text(block.note)}</p>\n'

    @staticmethod
    def _short(block: Table, i: int) -> bool:
        """A browser would cut the short texts of a column to widen the next one, which is already long."""
        return all(len(line) <= SHORT for row in block.rows for line in plain(row.cells[i]).split("\n"))

    def _cells(self, row: Row, roles: list[str], shown: list[int]) -> str:
        out = []
        for i in shown:
            role, cell = roles[i], row.cells[i]
            text = self.inline(cell) if role != "box" else \
                f'<i role="img" aria-label="{escape(_("Not done"))}"></i>'
            out.append(f"<td{_role(role)}>{text}</td>")
        return "".join(out)

    def matrix(self, block: Matrix) -> Iterator[str]:
        yield (f'<table class="matrix"><caption>{escape(block.title)}</caption><thead><tr>'
               f'<th scope="col">{escape(block.corner)}</th>')
        yield "".join(f'<th scope="col">{escape(c)}</th>' for c in block.columns) + "</tr></thead>\n<tbody>\n"
        for y, (label, counts) in enumerate(block.rows):
            yield f'<tr><th scope="row">{self.inline(label)}</th>'
            for x, count in enumerate(counts):
                here, areas = block.groups[y][x], block.groups
                edges = [side for side, other in (
                    ("top", areas[y - 1][x] if y else 0), ("left", areas[y][x - 1] if x else 0),
                    ("bottom", areas[y + 1][x] if y + 1 < len(areas) else 0),
                    ("right", areas[y][x + 1] if x + 1 < len(counts) else 0)) if other != here]
                yield (f'<td class="{" ".join(edges)}"><b>{number(count)}</b> '
                       f"<small>{escape(block.names[here])}</small></td>")
            yield "</tr>\n"
        yield "</tbody></table>\n"
        if block.note:
            yield f'<p class="note">{escape(block.note)}</p>\n'


def _text(text: str) -> str:
    """Escaped text, cut at the right places: never inside an identifier, but inside a word without end."""
    if len(text) > 40:
        text = _ENDLESS.sub(lambda m: "\0".join(_PART.findall(m[0])), text)
    text = _HYPHEN.sub(r"<span>\g<0></span>", escape(text))
    return text.replace("\n", "<br>").replace("\0", "<wbr>")


def _role(role: str) -> str:
    return f' class="{role}"' if role else ""


def _symbols() -> str:
    """Severity is four rising bars, a verdict is a shape. The word always stands next to them."""
    out = ['<svg width="0" height="0" aria-hidden="true" style="position:absolute">']
    for name in SEVERITIES:
        inks = [LIGHT.severity(name) if rank < bars(name) else LIGHT.line for rank in range(4)]
        steps = "".join(f'<path d="M{rank * 5} 11V{8.8 - 2.2 * (rank + 1):g}h3V11z" fill="{ink}"/>'
                        for rank, ink in enumerate(inks))
        out.append(f'<symbol id="{name}" viewBox="0 0 18 11">{steps}</symbol>')
    for name, points in MARKS.items():
        path = "M" + "L".join(f"{x:g} {y:g}" for x, y in points)
        out.append(f'<symbol id="{name}" viewBox="0 0 12 12"><path d="{path}" fill="none" stroke="{INKS[name]}" '
                   'stroke-width="1.8"/></symbol>')
    return "".join([*out, "</svg>\n"])


# Style

def _style() -> str:
    c = LIGHT
    return f"""
:root {{ --ink: {c.text}; --soft: {c.muted}; --line: {c.line}; --mark: {c.faint}; --accent: {c.accent};
  --paper: {c.panel}; --ground: {c.window}; }}
* {{ box-sizing: border-box; margin: 0; }}
html {{ background: var(--ground); color: var(--ink); font: 14px/1.5 "B612", "DejaVu Sans", "Segoe UI", sans-serif;
  -webkit-text-size-adjust: 100%; }}
body {{ max-width: 1180px; margin: 28px auto; padding: 44px 52px 64px; background: var(--paper); }}
code {{ font-family: "B612 Mono", "DejaVu Sans Mono", Consolas, monospace; font-size: .93em; }}
a {{ color: var(--accent); text-decoration-thickness: 1px; text-underline-offset: 2px; }}
a, em, strong, small, code {{ unicode-bidi: isolate; }}
a:focus-visible {{ outline: 2px solid var(--accent); outline-offset: 2px; }}
small {{ font-size: inherit; color: var(--soft); }}
:target {{ background: {c.selection}; }}
section:target, nav:target {{ background: none; }}

h1 {{ font-size: 33px; line-height: 1.15; overflow-wrap: anywhere; }}
.subject {{ font-size: 33px; line-height: 1.2; color: var(--soft); overflow-wrap: anywhere; }}
.block {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 1px; margin: 26px 0 30px;
  border: 1px solid var(--ink); background: var(--line); }}
.block div {{ padding: 7px 12px 8px; background: var(--paper); overflow-wrap: anywhere; }}
.block dt {{ color: var(--soft); font-size: 11.5px; }}
nav ol {{ columns: 3; column-gap: 40px; list-style: none; padding: 0; counter-reset: part; }}
nav li {{ counter-increment: part; display: flex; padding: 3px 0; break-inside: avoid; }}
nav li::before {{ content: counter(part); flex: 0 0 26px; color: var(--soft); }}
nav a {{ color: inherit; text-decoration-color: var(--line); }}

section {{ margin-top: 46px; }}
h2 {{ position: sticky; top: 0; z-index: 1; border-top: 1px solid var(--ink); background: var(--paper);
  font-size: 20px; padding: 9px 0 8px; margin-bottom: 8px; }}
h2 a {{ color: inherit; text-decoration: none; }}
h2 span {{ display: inline-block; min-width: 40px; color: var(--soft); font-weight: normal; }}
h3 {{ display: flex; gap: 24px; justify-content: space-between; align-items: baseline; font-size: 14.5px;
  margin: 26px 0 6px; scroll-margin-top: 52px; overflow-wrap: anywhere; }}
h3 > span {{ flex: none; font-weight: normal; color: var(--soft); }}
p {{ max-width: 88ch; margin: 7px 0; overflow-wrap: anywhere; }}
.lead {{ font-size: 18px; margin: 4px 0 12px; }}
.note {{ color: var(--soft); font-size: 12.5px; }}
.quote {{ white-space: pre-wrap; border: 1px solid var(--line); padding: 10px 14px; margin: 14px 0; }}

.claim {{ display: grid; grid-template-columns: 9.5em 1fr; margin: 8px 0; break-inside: avoid; }}
.claim .label {{ color: var(--soft); font-size: 12.5px; margin: 0; padding-top: 2px; }}
.claim > div {{ border-left: 2px solid var(--accent); padding: 1px 0 1px 14px; }}
.claim p {{ margin: 0 0 3px; }}
.claim.hypothesis > div {{ border-left: 2px dashed var(--mark); font-style: italic; }}
.claim.advice > div {{ border: 0; position: relative; padding-left: 16px; }}
.claim.advice > div::before {{ content: ""; position: absolute; left: -6px; top: 5px; width: 11px; height: 11px;
  border: 1.3px solid var(--ink); }}

dl.facts {{ display: grid; grid-template-columns: 15em 1fr; border-top: 1px solid var(--ink); margin: 8px 0 18px;
  font-size: 12.5px; }}
.facts dt, .facts dd {{ padding: 4px 0; border-bottom: 1px solid var(--line); overflow-wrap: anywhere; }}
.facts dt {{ color: var(--soft); padding-right: 14px; }}

table {{ width: 100%; border-collapse: collapse; font-size: 12.5px; line-height: 1.42; margin: 18px 0 6px; }}
caption {{ text-align: left; font-weight: bold; font-size: 14.5px; padding-bottom: 5px; }}
th {{ text-align: left; font-weight: normal; color: var(--soft); vertical-align: bottom; }}
thead th {{ border-bottom: 1px solid var(--ink); padding: 3px 12px 4px 0; }}
td {{ vertical-align: top; border-bottom: 1px solid var(--line); padding: 4px 12px 4px 0;
  overflow-wrap: break-word; }}
td.id, th.id, td.short, td.number {{ white-space: nowrap; }}
td.long, td.code {{ overflow-wrap: anywhere; }}
td.code {{ font-family: "B612 Mono", "DejaVu Sans Mono", Consolas, monospace; font-size: 11.5px; }}
.number {{ text-align: right; }}
td.number, th.number {{ padding-right: 24px; }}
td:last-child, th:last-child {{ padding-right: 0; }}
.narrow {{ width: auto; }}
.narrow td, .narrow th {{ padding-right: 40px; }}
.narrow td:last-child, .narrow th:last-child {{ padding-right: 8px; }}
tr {{ break-inside: avoid; }}
tr.group th {{ color: var(--ink); font-weight: bold; border-bottom: 1px solid var(--mark); padding: 13px 0 3px;
  overflow-wrap: anywhere; }}
tr.group {{ break-after: avoid; }}
tr.group a {{ text-decoration: none; }}
tr.group a:hover {{ text-decoration: underline; }}
td.box i {{ display: block; width: 11px; height: 11px; margin: 3px 14px 0 1px; border: 1.3px solid var(--ink); }}
.mark {{ white-space: nowrap; }}
.mark svg {{ width: 18px; height: 11px; margin-right: 6px; }}
span.bar {{ display: flex; align-items: center; gap: 8px; }}
td span, th span, p span, dd span, b span {{ white-space: nowrap; }}
.bar b {{ font-weight: normal; min-width: 1.9em; text-align: right; }}
.bar i {{ height: 8px; background: {c.series[0]}; }}

.matrix {{ width: auto; }}
.matrix td, .matrix td:last-child {{ border: 1px solid var(--line); padding: 6px 28px 6px 12px; }}
.matrix td b {{ display: inline-block; min-width: 2.2em; font-size: 15px; }}
.matrix tbody th {{ padding-right: 40px; vertical-align: middle; color: var(--ink); }}
.matrix td small {{ white-space: nowrap; }}
.matrix td.top {{ border-top: 2px solid var(--ink); }}
.matrix td.left {{ border-left: 2px solid var(--ink); }}
.matrix td.bottom {{ border-bottom: 2px solid var(--ink); }}
.matrix td.right {{ border-right: 2px solid var(--ink); }}
.matrix thead th {{ border: 0; padding-left: 12px; }}
.matrix thead th:first-child {{ padding-left: 0; }}

figure {{ margin: 18px 0 8px; break-inside: avoid; }}
figcaption {{ font-weight: bold; font-size: 14.5px; padding-bottom: 6px; }}
figure > div {{ border: 1px solid var(--line); background: {c.window}; }}
figure svg {{ display: block; max-width: 100%; height: auto; margin: 0 auto; }}
figure.large > div {{ overflow: auto; max-height: 85vh; }}
figure.large svg {{ max-width: none; }}
figure.chart > div {{ border: 0; background: none; padding-top: 4px; }}
figure.chart svg {{ margin: 0; }}
.second:hover circle {{ visibility: visible; }}
summary {{ color: var(--soft); font-size: 12.5px; cursor: pointer; }}

@media screen and (max-width: 820px) {{
  body {{ margin: 0; padding: 22px 16px; }}
  h1, .subject {{ font-size: 26px; }}
  .block {{ grid-template-columns: 1fr 1fr; }}
  nav ol {{ columns: 1; }}
  dl.facts, .claim {{ grid-template-columns: 1fr; }}
  .facts dt {{ border: 0; padding-bottom: 0; }}
  table {{ display: block; overflow-x: auto; }}
  td:not([class]) {{ min-width: 11em; }}
  td.long {{ min-width: 18em; }}
  .matrix td, .matrix td:last-child {{ min-width: 0; padding: 5px 9px; }}
  .matrix tbody th {{ padding-right: 12px; }}
}}
@media print {{
  html {{ background: none; font-size: 8.6pt; }}
  body {{ max-width: none; margin: 0; padding: 0; background: none; }}
  h1, .subject {{ font-size: 22pt; }}
  h2 {{ position: static; break-after: avoid; font-size: 13pt; background: none; }}
  h3, caption, figcaption {{ break-after: avoid; font-size: 9.4pt; }}
  section {{ margin-top: 24pt; }}
  table, dl.facts, .note, .claim .label {{ font-size: 7.6pt; }}
  td.code {{ font-size: 7.1pt; }}
  td, thead th {{ padding-right: 7pt; }}
  td.number, th.number {{ padding-right: 12pt; }}
  thead {{ display: table-header-group; }}
  thead, tbody tr:first-child:not(:last-child) {{ break-after: avoid; }}
  .whole, .matrix, .facts {{ break-inside: avoid; }}
  .note {{ break-before: avoid; }}
  p {{ break-inside: avoid; }}
  p:not(.note):has(+ table, + figure, + dl) {{ break-after: avoid; }}
  a {{ color: inherit; text-decoration: none; }}
  figure.large > div {{ overflow: visible; max-height: none; }}
  details {{ display: none; }}
  figure.large svg {{ max-width: 100%; }}
  :target {{ background: none; }}
}}
"""


def _running(report: Document) -> str:
    """Title and page numbers in the margin of each printed page."""
    def text(value: str) -> str:
        plain_ = (x if x == " " or (x.isascii() and x.isalnum()) else f"\\{ord(x):x} " for x in value)
        return '"' + "".join(plain_) + '"'

    face = f"font: 7pt B612, sans-serif; color: {LIGHT.muted};"
    title = f"{shorten(report.title, 60)}, {shorten(report.subject, 60)}"       # On one line, beside the number.
    return (f"@page {{ size: A4; margin: 15mm 13mm 17mm 16mm;\n"
            f"  @bottom-left {{ content: {text(title)}; {face} }}\n"
            f'  @bottom-right {{ content: counter(page) " / " counter(pages); {face} }} }}\n')


@cache
def _fonts() -> str:
    out = []
    for family, weight, style, name in FONTS:
        try:
            font = (config.DATA / "fonts" / f"{name}.ttf").read_bytes()
        except OSError:
            continue      # A damaged installation. The page then uses the fonts of its reader.
        data = base64.b64encode(_woff(font)).decode()
        out.append(f'@font-face {{ font-family: "{family}"; font-weight: {weight}; font-style: {style}; '
                   f'src: url(data:font/woff;base64,{data}) format("woff"); }}\n')
    return "".join(out)


def _woff(font: bytes) -> bytes:
    """The same font with compressed tables (WOFF 1.0), which divides the size of a report by two."""
    count = int.from_bytes(font[4:6], "big")
    start = 44 + 20 * count
    directory, body, size = b"", b"", 12 + 16 * count
    for i in range(count):
        tag, checksum, offset, length = struct.unpack(">4sLLL", font[12 + 16 * i:28 + 16 * i])
        table = font[offset:offset + length]
        packed = min(zlib.compress(table, 9), table, key=len)
        directory += struct.pack(">4sLLLL", tag, start + len(body), len(packed), length, checksum)
        body += packed + b"\0" * (-len(packed) % 4)
        size += length + -length % 4
    header = struct.pack(">4s4sLHHLHH20x", b"wOFF", font[:4], start + len(body), count, 0, size, 1, 0)
    return header + directory + body
