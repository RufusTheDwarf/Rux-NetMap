"""Terminal output: the results on the standard output, everything else on the error output.

The same code serves a wide terminal, a pipe closed too early, a console without UTF-8 and a
file. A colour only repeats what a word already says.
"""
from __future__ import annotations

import codecs
import errno
import getpass
import json
import os
import re
import sys
import threading
import time
import unicodedata
from collections.abc import Callable, Iterable, Mapping, Sequence
from contextlib import AbstractContextManager
from dataclasses import dataclass
from typing import Any, NamedTuple, TextIO

from ruxnetmap.core.i18n import _

GAP = 2                 # spaces between two columns
WORD = 24               # longest word that a folded column keeps in one piece
REFRESH = 0.1           # seconds between two updates of the progress line
_COMMAND = re.compile(r"(^|(?<=\s))(ruxnetmap|sudo|python) ")      # never folded, so that it can be copied and used
_STYLES = {"bold": "1", "red": "31", "green": "32", "yellow": "33", "cyan": "36"}
_CONTROLS = dict.fromkeys([*range(9), *range(11, 32), *range(127, 160)])
_PLAIN = {"\u202f": " ", "\u00a0": " ", "…": "...", "’": "'", "œ": "oe", "Œ": "OE", "«": '"', "»": '"'}


class Cell(NamedTuple):
    """A text and the colour that repeats its meaning."""
    text: str
    style: str = ""


@dataclass(frozen=True, slots=True)
class Column:
    title: str
    right: bool = False      # figures
    least: int = 0           # narrowest useful width of a text that can be shortened, 0 when it cannot
    rank: int = 0            # the highest rank disappears first when there is no room, 0 never does
    listed: bool = False     # items separated by commas, shortened between two items
    whole: bool = False      # folded on several lines instead of being shortened


def _simplify(error: UnicodeError) -> tuple[str, int]:
    """A character that this output cannot represent becomes its closest plain form."""
    assert isinstance(error, UnicodeEncodeError)
    found = []
    for c in error.object[error.start:error.end]:
        found.append(_PLAIN.get(c) or unicodedata.normalize("NFKD", c).encode("ascii", "ignore").decode() or "?")
    return "".join(found), error.end


codecs.register_error("ruxnetmap.plain", _simplify)


# Layout

def width_of(text: str) -> int:
    """Places used on a terminal: two for a wide character, none for a combining mark."""
    if text.isascii():
        return len(text)
    return sum(0 if unicodedata.combining(c) else 2 if unicodedata.east_asian_width(c) in "WF" else 1 for c in text)


def wrap(text: str, limit: int, *, cut: bool = False) -> list[str]:
    """Fold a text between its words, by the places they use. `cut` also divides a word that is too long."""
    lines, line = [], ""
    for word in text.split():
        if line and width_of(line) + 1 + width_of(word) > limit:
            lines.append(line)
            line = ""
        line = f"{line} {word}" if line else word
        while cut and width_of(line) > limit:
            size = next(n for n in range(1, len(line) + 1) if width_of(line[:n + 1]) > limit)
            lines.append(line[:size])
            line = line[size:]
    return [*lines, line] if line or not lines else lines


def shorten(text: str, limit: int, *, listed: bool = False, mark: str = "…") -> str:
    """Cut a text. A list keeps whole items and says how many are left out: half a port is another port."""
    if width_of(text) <= limit:
        return text
    if listed:
        items = text.split(", ")
        for count in range(len(items) - 1, 0, -1):
            short = f"{', '.join(items[:count])} +{len(items) - count}"
            if width_of(short) <= limit:
                return short
    kept = ""
    for c in text:
        if width_of(kept + c + mark) > limit:
            break
        kept += c
    return kept.rstrip() + mark


def arrange(columns: Sequence[Column], rows: Sequence[Sequence[str]], width: int | None) -> dict[int, int]:
    """Width of the columns that are kept: texts are shortened first, then the least useful columns go."""
    natural = {i: max([width_of(c.title), *(width_of(row[i]) for row in rows)]) for i, c in enumerate(columns)}
    kept = dict(natural)
    if width is None:
        return kept
    least = {i: max([c.least, width_of(c.title), *(min(width_of(w), WORD) for row in rows for w in row[i].split()
                                                   if c.whole)]) for i, c in enumerate(columns) if c.least}
    while sum(kept.values()) + GAP * (len(kept) - 1) > width:
        flexible = [i for i in kept if i in least and kept[i] > least[i]]
        if flexible:
            kept[max(flexible, key=lambda i: kept[i])] -= 1
            continue
        optional = [i for i in kept if columns[i].rank]
        if not optional:
            break     # What is left is never cut: the terminal wraps the line.
        del kept[max(optional, key=lambda i: columns[i].rank)]
        kept = {i: natural[i] for i in kept}
    return kept


class Sheet:
    """One output stream, written for the terminal or the program that reads it."""

    def __init__(self, stream: TextIO | None, color: str = "auto", *, enabled: bool = True,
                 before: Callable[[], None] = lambda: None, lock: AbstractContextManager[Any] | None = None):
        self.stream: TextIO = stream or open(os.devnull, "w", encoding="utf-8")  # noqa: SIM115
        self.enabled, self._before, self._lock = enabled, before, lock or threading.RLock()
        reconfigure = getattr(self.stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(errors="ruxnetmap.plain")
        self.encoding = (getattr(self.stream, "encoding", None) or "ascii").lower()
        self.terminal = _is_terminal(self.stream)
        self.color = _colours(self.stream, color)
        self.hidden: list[str] = []       # titles of the columns that had no room, until narrow() names them
        self.banner = ""                  # written once, before the first result
        self.mark = "…" if _can_encode("…", self.encoding) else "..."

    @property
    def width(self) -> int | None:
        """Columns of the terminal. None when a program or a file reads the output: nothing is cut for them."""
        try:
            wanted = int(os.environ.get("COLUMNS", ""))
        except ValueError:
            wanted = 0
        if wanted <= 0 and self.terminal:
            try:
                wanted = os.get_terminal_size(self.stream.fileno()).columns
            except OSError:
                wanted = 80
        # A Windows console starts a new line by itself when the last column is written.
        return max(wanted - (sys.platform == "win32"), 20) if wanted > 0 else None

    def write(self, text: str) -> None:
        with self._lock:
            self._before()
            try:
                self.stream.write(text)
                self.stream.flush()
            except OSError as exc:
                closed = exc.errno == errno.EIO and self.terminal
                if not closed and exc.errno not in (errno.EPIPE, errno.EINVAL):
                    raise
                # The reader left, as "head" does, or the terminal was closed. The work goes on for nobody.
                os.dup2(os.open(os.devnull, os.O_WRONLY), self.stream.fileno())

    def paint(self, text: str, style: str) -> str:
        """Add the colour, and remove what could give an order to the terminal."""
        text = text.translate(_CONTROLS)
        codes = ";".join(_STYLES[s] for s in style.split())
        return f"\x1b[{codes}m{text}\x1b[0m" if codes and self.color and text else text

    def line(self, text: str | Cell = "", indent: int = 0) -> None:
        """One paragraph, folded at the width of the terminal."""
        self.lines([" " * indent + self.paint(t, text.style if isinstance(text, Cell) else "")
                    for t in self.fold(_text(text), indent)])

    def lines(self, lines: Iterable[str]) -> None:
        if self.enabled:
            if self.banner:
                text, self.banner = self.banner, ""
                self.line(Cell(text, "yellow"))
            self.write("".join(f"{x.rstrip()}\n" for x in lines))

    def item(self, mark: Cell, width: int, text: str, indent: int = 0) -> None:
        """One statement after the word that judges it, on a column of this width."""
        first, *others = self.fold(text, indent + width)
        self.lines([" " * indent + self.paint(mark.text, mark.style) + " " * (width - width_of(mark.text)) + first,
                    *(" " * (indent + width) + x for x in others)])

    def heading(self, text: str) -> None:
        self.lines(["", *(self.paint(x, "bold") for x in self.fold(text))])

    def fold(self, text: str, indent: int = 0) -> list[str]:
        width = self.width
        if width is None:
            return text.split("\n")
        limit, out = max(width - indent, 20), []
        for part in text.split("\n"):
            found = _COMMAND.search(part)
            if found is None or width_of(part) <= limit:
                out += wrap(part, limit)
            else:      # The command has a line of its own.
                out += [*(wrap(part[:found.start()], limit) if found.start() else ()), part[found.start():]]
        return out

    def fields(self, pairs: Iterable[tuple[str, str | Cell]], indent: int = 0) -> None:
        """Labels and values. A value that is not known is left out."""
        shown = [(label, value) for label, value in pairs if _text(value)]
        left = max((width_of(label) for label, _value in shown), default=0) + GAP
        out = []
        for label, value in shown:
            style = value.style if isinstance(value, Cell) else ""
            for number, text in enumerate(self.fold(_text(value), indent + left)):
                head = label + " " * (left - width_of(label)) if not number else " " * left
                out.append(" " * indent + head + self.paint(text, style))
        self.lines(out)

    def table(self, columns: Sequence[Column], rows: Iterable[Sequence[str | Cell]], indent: int = 0,
              titles: Mapping[int, tuple[Cell, str]] | None = None) -> list[str]:
        """Print a table and return the titles of the columns for which there was no room.

        `titles` separates the rows into groups: a word and a title are written before the row of that number.
        """
        cells = [[value if isinstance(value, Cell) else Cell(value) for value in row] for row in rows]
        # A secondary column without any value is left out.
        useful = [i for i, c in enumerate(columns) if not c.rank or any(row[i].text for row in cells)]
        columns = [columns[i] for i in useful]
        cells = [[row[i] if row[i].text else Cell("-") for i in useful] for row in cells]
        if not cells:
            return []
        room = self.width
        kept = arrange(columns, [[c.text for c in row] for row in cells], room and room - indent)

        def place(text: str, column: Column, width: int) -> list[str]:
            if column.whole:
                return wrap(text, width, cut=True)
            return [shorten(text, width, listed=column.listed, mark=self.mark) if column.least else text]

        def show(row: Sequence[Cell]) -> list[str]:
            parts = {i: place(row[i].text, columns[i], width) for i, width in kept.items()}
            out = []
            for number in range(max(map(len, parts.values()))):
                line = []
                for i, width in kept.items():
                    text = parts[i][number] if number < len(parts[i]) else ""
                    space, painted = " " * (width - width_of(text)), self.paint(text, row[i].style)
                    line.append(space + painted if columns[i].right else painted + space)
                out.append(" " * indent + (" " * GAP).join(line))
            return out
        out = show([Cell(c.title, "bold") for c in columns])
        for number, row in enumerate(cells):
            if titles and number in titles:
                word, title = titles[number]
                first, *others = self.fold(f"{word.text}: {title}", 2)
                out += ["", self.paint(word.text, word.style) + self.paint(first[len(word.text):], ""),
                        *(f"  {x}" for x in others)]
            out += show(row)
        self.lines(out)
        hidden = [c.title for i, c in enumerate(columns) if i not in kept]
        if self.enabled:
            self.hidden += [title for title in hidden if title not in self.hidden]
        return hidden


def _text(value: str | Cell) -> str:
    return value.text if isinstance(value, Cell) else value


def _is_terminal(stream: TextIO) -> bool:
    try:
        return stream.isatty()
    except ValueError:
        return False     # Closed by the program that started this one.


def _can_encode(text: str, encoding: str) -> bool:
    try:
        text.encode(encoding)
    except (UnicodeEncodeError, LookupError):
        return False
    return True


def _colours(stream: TextIO, choice: str) -> bool:
    if choice == "never" or (choice == "auto" and (
            os.environ.get("NO_COLOR") or os.environ.get("TERM") == "dumb" or not _is_terminal(stream))):
        return False
    return _understands_colours(stream) or choice == "always"


def _understands_colours(stream: TextIO) -> bool:
    """A Windows console interprets the colour sequences only when it is asked to."""
    if sys.platform != "win32":
        return True
    import ctypes
    import msvcrt
    kernel, mode = ctypes.windll.kernel32, ctypes.c_uint32()
    try:
        handle = ctypes.c_void_p(msvcrt.get_osfhandle(stream.fileno()))
    except OSError:
        return False
    return bool(kernel.GetConsoleMode(handle, ctypes.byref(mode)) and kernel.SetConsoleMode(handle, mode.value | 4))


class Console:
    """`out` receives the results, `err` what accompanies them: progress, notices, questions and errors."""

    def __init__(self, *, color: str = "auto", quiet: bool = False, machine: bool = False):
        self.machine, self.quiet = machine, quiet
        self.notices: list[str] = []
        self._lock = threading.RLock()
        self._live = 0                # width of the progress line on the screen
        self._phase, self._drawn = "", 0.0
        self.out = Sheet(sys.stdout, color, enabled=not machine, before=self.clear, lock=self._lock)
        self.err = Sheet(sys.stderr, color, before=self.clear, lock=self._lock)

    def document(self, data: Any) -> None:
        """One JSON document. It stays readable by any program, whatever the encoding of the output."""
        self.out.write(json.dumps(data, ensure_ascii=self.out.encoding not in ("utf-8", "utf8"), indent=2,
                                  default=str) + "\n")

    def notice(self, text: object) -> None:
        """Something the operator should know, that is not the result."""
        with self._lock:
            if str(text) not in self.notices:
                self.notices.append(str(text))
                if not self.quiet:
                    self.err.line(_("Note: {text}", text=text))

    def tell(self, text: object = "") -> None:
        """What happens, or what can be done next. Never needed to understand the result."""
        with self._lock:
            if not self.quiet:
                self.err.line(str(text))

    def narrow(self) -> None:
        """Name the columns that had no room, so that nobody believes that they do not exist."""
        if self.out.hidden:
            self.tell(_("No room for: {names}. A wider terminal or --json shows them.",
                        names=", ".join(self.out.hidden)))
            self.out.hidden.clear()

    def fail(self, text: object, hint: object = "", *, error: bool = True) -> None:
        """Why the command stopped. A choice of the operator is not an error."""
        with self._lock:
            self.err.line(Cell(_("Error: {text}", text=text), "red") if error else str(text))
            if hint:
                self.err.line(str(hint))

    @property
    def interactive(self) -> bool:
        return sys.stdin is not None and _is_terminal(sys.stdin)

    def ask(self, question: str) -> bool:
        """The question is on the error output, so that a redirected result stays clean. Silence means no."""
        yes, no = _("yes"), _("no")
        with self._lock:
            self.err.write(f"{question} [{yes[0]}/{no[0].upper()}] ")
        try:
            answer = sys.stdin.readline().strip().casefold()
        except KeyboardInterrupt:
            self.err.line()
            raise
        return answer in {"y", "yes", yes[0].casefold(), yes.casefold()}

    def secret(self, question: str) -> str:
        """A password, typed on the terminal without being displayed."""
        self.clear()
        try:
            return getpass.getpass(f"{question}: ", self.err.stream)
        except EOFError:
            return ""
        except KeyboardInterrupt:
            self.err.line()
            raise

    # Progress

    def waiting(self, text: str, fraction: float | None = None) -> None:
        """What is being done now, for somebody in front of the screen only."""
        if self.err.terminal:
            self.progress(text, fraction=fraction)

    def progress(self, phase: str, detail: str = "", fraction: float | None = None) -> None:
        """One line updated in place. A file or a log only receives the name of each phase."""
        if self.quiet:
            return
        with self._lock:
            now = time.monotonic()
            fresh, self._phase = phase != self._phase, phase
            if not self.err.terminal:
                if fresh:
                    self.err.line(phase)
                return
            if not fresh and now - self._drawn < REFRESH:
                return
            self._drawn = now
            part = f"{100 * fraction:3.0f} %  " if fraction is not None else ""
            text = shorten(part + ", ".join(x for x in (phase, detail) if x), (self.err.width or 80) - 1,
                           mark=self.err.mark)
            space = " " * max(0, self._live - width_of(text))
            self._live = 0
            self.err.write(f"\r{text}{space}")
            self._live = width_of(text)

    def clear(self) -> None:
        """Remove the progress line before anything else is written on the same screen."""
        with self._lock:
            if self._live:
                space, self._live = " " * self._live, 0
                self.err.write(f"\r{space}\r")
