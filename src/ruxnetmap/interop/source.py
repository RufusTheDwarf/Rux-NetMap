"""A file chosen by the operator, read within limits. Nothing in it is trusted."""
from __future__ import annotations

import codecs
import csv
import hashlib
import json
import stat
import time
from collections.abc import Iterator
from contextlib import contextmanager
from functools import cached_property
from pathlib import Path
from typing import IO, Any

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.text import clean, from_epoch, utc_now

HEAD = 1 << 16
OLDEST = "1990"              # an older date is the one of an archive or of a clock that was never set
MAX_VALUES = 10_000_000      # in a JSON file. In memory each value costs far more than its place in the file
LONGEST = 1 << 20            # characters in one line of a table, for the same reason
_CHUNK = 1 << 20

# Files an operator can choose by mistake, with what to do about them.
_OTHERS = (
    (b"PK\x03\x04", N_('"{name}" is a workbook or an archive. Save the sheet as CSV, or extract the file.')),
    (b"\xd0\xcf\x11\xe0", N_('"{name}" is a workbook of an old Excel. Save the sheet as CSV.')),
    (b"\x1f\x8b", N_('"{name}" is compressed. Extract it first.')),
    (b"SQLite format 3\0", N_('"{name}" is not a database of Rux 1.x. A workspace of Rux-NetMap is restored, not '
                              'imported.')),
)


class DamagedRow(ImportRejected):
    """A row that cannot be read. The ones before it are valid, or the separator is another one."""


class Source:
    def __init__(self, path: Path | str):
        self.path = Path(path)
        self.name = clean(self.path.name, 120)
        try:
            info = self.path.stat()
            if not stat.S_ISREG(info.st_mode):
                raise ImportRejected('"{name}" is not a file.', name=self.name)
        except OSError as exc:
            raise self._unreadable(exc) from exc
        with self._open(mode="rb") as file:
            self.head = file.read(HEAD)
        if not self.head:
            raise ImportRejected('"{name}" is empty.', name=self.name)
        self.size = info.st_size
        # What a file says without a date is as old as the file.
        written = from_epoch(min(info.st_mtime, time.time()))
        self.date = written if written > OLDEST else utc_now()

    def _unreadable(self, exc: OSError) -> ImportRejected:
        return ImportRejected('"{name}" cannot be read ({error}).', name=self.name, error=exc.strerror or exc)

    @contextmanager
    def _open(self, **options: Any) -> Iterator[IO[Any]]:
        try:
            with self.path.open(**options) as file:
                yield file
        except OSError as exc:
            raise self._unreadable(exc) from exc

    def blocks(self, size: int = _CHUNK) -> Iterator[bytes]:
        with self._open(mode="rb") as file:
            while data := file.read(size):
                yield data

    def limit(self, size: int = config.MAX_IMPORT_BYTES) -> None:
        if self.size > size:
            raise ImportRejected('"{name}" is larger than the accepted limit ({limit} MB).', name=self.name,
                                 limit=size >> 20)

    def unknown(self) -> ImportRejected:
        for magic, advice in _OTHERS:
            if self.head.startswith(magic):
                return ImportRejected(advice, name=self.name)
        return ImportRejected('The content of "{name}" was not recognised. Accepted: Nmap XML, inventories of '
                              "Rux-NetMap and Rux 1.x, NetBox CSV and JSON, and tables whose first line names the "
                              "columns, with an IP address or a hardware address.", name=self.name)

    @cached_property
    def sha256(self) -> str:
        found = hashlib.sha256()
        for data in self.blocks():
            found.update(data)
        return found.hexdigest()

    # Text

    @property
    def wide(self) -> bool:
        """UTF-16, as Excel and PowerShell write it."""
        return self.head.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE))

    @property
    def is_text(self) -> bool:
        return self.wide or b"\0" not in self.head

    @cached_property
    def start(self) -> str:
        """First visible characters."""
        return self.head.decode("utf-16" if self.wide else "utf-8", "replace").lstrip("\ufeff \t\r\n")

    @cached_property
    def encoding(self) -> str:
        """UTF-8, UTF-16 with its mark, or what Excel writes on Windows when nothing else is asked."""
        self.limit()
        for name in ("utf-16",) if self.wide else ("utf-8-sig", "cp1252"):
            if self._readable(name):
                return name
        raise ImportRejected('The encoding of "{name}" was not recognised. Save the file in UTF-8.', name=self.name)

    def _readable(self, encoding: str) -> bool:
        with self._open(encoding=encoding, newline="") as file:
            try:
                while chunk := file.read(_CHUNK):
                    if "\0" in chunk:
                        raise ImportRejected('"{name}" contains binary data.', name=self.name)
            except UnicodeError:
                return False
        return True

    def rows(self, delimiter: str) -> Iterator[tuple[int, list[str]]]:
        """Cells of a table, each row with the number of its first line. Empty rows are left out."""
        with self._open(encoding=self.encoding, newline="") as file:
            reader = csv.reader(_lines(file), delimiter=delimiter)
            while True:
                line = reader.line_num + 1
                try:
                    cells = next(reader)
                except StopIteration:
                    return
                except csv.Error as exc:
                    raise DamagedRow("Line {line}: a cell is longer than the accepted limit. A quotation mark "
                                     "is probably missing.", line=line) from exc
                except UnicodeError as exc:
                    raise ImportRejected('"{name}" changed while it was read. Import it again.',
                                         name=self.name) from exc
                if any(cell.strip() for cell in cells):
                    yield line, cells

    # JSON

    @cached_property
    def json(self) -> Any:
        self.limit()
        data = b"".join(self.blocks())
        if sum(map(data.count, (b",", b"[", b"{"))) > MAX_VALUES:
            raise ImportRejected('"{name}" contains more values than the accepted limit.', name=self.name)
        try:
            return json.loads(data, parse_constant=_refuse)
        except RecursionError:
            raise ImportRejected('"{name}" is nested too deeply.', name=self.name) from None
        except json.JSONDecodeError as exc:
            raise ImportRejected('"{name}" is not valid JSON at line {line}: {error}.', name=self.name,
                                 line=exc.lineno, error=exc.msg) from exc
        except ValueError as exc:
            raise ImportRejected('"{name}" is not valid JSON: {error}.', name=self.name,
                                 error=clean(exc, 200)) from exc

    @property
    def is_json(self) -> bool:
        return self.is_text and self.start[:1] in ("{", "[")


def _lines(file: IO[str]) -> Iterator[str]:
    number = 0
    while line := file.readline(LONGEST):
        number += 1
        if len(line) == LONGEST:
            raise DamagedRow("Line {line} is longer than the accepted limit.", line=number)
        yield line


def _refuse(name: str) -> None:
    raise ValueError(f"{name} is not a JSON value")
