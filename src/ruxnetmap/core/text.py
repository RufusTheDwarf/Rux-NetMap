"""Text hygiene. Everything received from a device or a file is untrusted."""
from __future__ import annotations

import os
import unicodedata
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from tempfile import NamedTemporaryFile
from typing import IO, Any

# Categories removed from remote text: controls, format characters (bidirectional
# overrides, zero width), surrogates and private use code points.
_DROPPED = frozenset({"Cc", "Cf", "Cs", "Co", "Cn"})


def utc_now() -> str:
    return iso(datetime.now(UTC))


def iso(moment: datetime) -> str:
    return moment.astimezone(UTC).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def from_epoch(seconds: float | str | None) -> str:
    """Date of a Unix time, or an empty text when it is missing or absurd."""
    try:
        return iso(datetime.fromtimestamp(float(seconds or ""), UTC))
    except (ValueError, OverflowError, OSError):
        return ""


def parse_iso(value: str) -> datetime:
    return datetime.fromisoformat(value)


def clean(value: Any, limit: int = 512) -> str:
    """Flatten remote text to one printable line so it cannot forge an interface or a log."""
    if value is None:
        return ""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    text = str(value)
    if len(text) > limit * 8:
        text = text[:limit * 8]
    out = "".join(" " if c in "\t\r\n\v\f\u2028\u2029" else c for c in text
                  if c in "\t\r\n" or unicodedata.category(c) not in _DROPPED)
    out = " ".join(out.split())
    return out if len(out) <= limit else out[:limit - 1].rstrip() + "…"


def clean_block(value: Any, limit: int = 8192) -> str:
    """Same as clean(), but keeps line breaks for multi-line tool output."""
    if value is None:
        return ""
    lines = str(value)[:limit * 2].replace("\r\n", "\n").replace("\r", "\n").split("\n")
    text = "\n".join(clean(line, limit) if line.strip() else "" for line in lines).strip("\n")
    return text if len(text) <= limit else text[:limit - 1] + "…"


def spreadsheet_safe(value: Any) -> Any:
    """Neutralise text a spreadsheet would evaluate as a formula."""
    if isinstance(value, str) and (value.startswith(("\t", "\n", "\r")) or
                                   value.lstrip().startswith(("=", "+", "-", "@"))):
        return "'" + value
    return value


@contextmanager
def atomic_output(path: Path, *, binary: bool = False, encoding: str = "utf-8",
                  private: bool = False) -> Iterator[IO[Any]]:
    """Write next to the destination, then replace it. A failure keeps the previous file."""
    path = Path(path)
    temporary: Path | None = None
    options: dict[str, Any] = {} if binary else {"encoding": encoding, "newline": ""}
    try:
        with NamedTemporaryFile(mode="wb" if binary else "w", dir=path.parent, prefix=".rux-",
                                delete=False, **options) as file:
            temporary = Path(file.name)
            yield file
            file.flush()
            os.fsync(file.fileno())
        if os.name == "posix" and not private:
            umask = os.umask(0)
            os.umask(umask)
            temporary.chmod(0o666 & ~umask)
        os.replace(temporary, path)
        temporary = None
    finally:
        if temporary is not None:
            temporary.unlink(missing_ok=True)


def human_count(count: int, singular: str, plural: str | None = None) -> str:
    return f"{count:,}".replace(",", " ") + " " + (singular if count == 1 else plural or singular + "s")


_PORT_NAMES = (("TwentyFiveGigE", "Twe"), ("TenGigabitEthernet", "Te"), ("FortyGigabitEthernet", "Fo"),
               ("HundredGigE", "Hu"), ("GigabitEthernet", "Gi"), ("FastEthernet", "Fa"), ("Port-channel", "Po"),
               ("Ethernet", "Eth"))


def short_port(name: str) -> str:
    """Usual abbreviation of an interface name: GigabitEthernet1/0/3 is written Gi1/0/3."""
    for long, short in _PORT_NAMES:
        if name.lower().startswith(long.lower()):
            return short + name[len(long):].strip()
    return name
