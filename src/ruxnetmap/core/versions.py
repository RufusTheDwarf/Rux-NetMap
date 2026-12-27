"""Order of software versions: the general case, and the exact rule of Debian packages."""
from __future__ import annotations

import re
from itertools import zip_longest

_TOKEN = re.compile(r"\d+|[a-z]+")
_BEFORE = frozenset({"rc", "beta", "alpha", "pre", "preview", "dev", "snapshot", "milestone"})


def compare(a: str, b: str) -> int:
    """Compare part by part: 7.4p1 is before 8.0, 1.0.2k is after 1.0.2, 5.0-rc1 is before 5.0."""
    x, y = _parts(a), _parts(b)
    for left, right in zip_longest(x, y, fillvalue=(1, 0, "")):
        if left != right:
            return -1 if left < right else 1
    return 0


def _parts(text: str) -> list[tuple[int, int, str]]:
    tokens = _TOKEN.findall(text.lower())
    found = []
    for i, token in enumerate(tokens):
        if token.isdigit():
            found.append((1, int(token), ""))
        elif token in _BEFORE or (token in ("a", "b") and i and i + 1 < len(tokens) and tokens[i + 1].isdigit()):
            found.append((0, 0, token))
        else:
            found.append((1, 0, token))
    return found


def compare_packages(a: str, b: str) -> int:
    """Order defined by the Debian policy: epoch, upstream version, revision, a tilde sorting first."""
    (ea, ua, ra), (eb, ub, rb) = _package(a), _package(b)
    return (ea > eb) - (ea < eb) or _fragment(ua, ub) or _fragment(ra, rb)


def _package(text: str) -> tuple[int, str, str]:
    epoch, sep, rest = text.strip().partition(":")
    if not sep or not epoch.isdigit():
        epoch, rest = "0", text.strip()
    upstream, sep, revision = rest.rpartition("-")
    return int(epoch), upstream if sep else rest, revision if sep else "0"


def _rank(character: str) -> int:
    if character == "~":
        return -1
    return ord(character) if character.isalpha() else ord(character) + 256


def _fragment(a: str, b: str) -> int:
    while a or b:
        # The part without digits first, character by character, then the number.
        left, right = re.match(r"\D*", a)[0], re.match(r"\D*", b)[0]  # type: ignore[index]
        for x, y in zip_longest(left, right):
            p, q = (_rank(x) if x else 0), (_rank(y) if y else 0)
            if p != q:
                return -1 if p < q else 1
        a, b = a[len(left):], b[len(right):]
        left, right = re.match(r"\d*", a)[0], re.match(r"\d*", b)[0]  # type: ignore[index]
        if int(left or 0) != int(right or 0):
            return -1 if int(left or 0) < int(right or 0) else 1
        a, b = a[len(left):], b[len(right):]
    return 0
