"""Product names of the Common Platform Enumeration, in both notations."""
from __future__ import annotations

import re
from dataclasses import dataclass
from urllib.parse import unquote

ANY = ("", "*")
# The updates that the public data writes apart from the version. The last two forms are the ones of Junos, where
# 21.4R3-S5.4 is a build of 21.4R3-S5.
_UPDATE = re.compile(r"(\d[\d.]*)(?:-release)?[-_ ]?((?:p|rc|beta|alpha|sp|patch|u|h)\d+)|"
                     r"(\d+\.\d+)(r\d+(?:-s\d+)?)(?:\.\d+)?|(\d+\.\dx\d+)-(d\d+)(?:\.\d+)?")


@dataclass(frozen=True, slots=True)
class Cpe:
    part: str
    vendor: str
    product: str
    version: str = ""
    update: str = ""
    target: str = ""         # the system for which this edition is made

    @property
    def name(self) -> tuple[str, str, str]:
        return self.part, self.vendor, self.product


def parse(text: str) -> Cpe | None:
    if text.startswith("cpe:2.3:"):
        fields = [re.sub(r"\\(.)", r"\1", f) for f in re.split(r"(?<!\\):", text[8:])]
        if len(fields) != 11:
            return None
        part, vendor, product, version, update = fields[:5]
        target = fields[8]
    elif text.startswith("cpe:/"):
        fields = [unquote(f) for f in text[5:].split(":")]
        part, vendor, product, version, update = (fields + [""] * 5)[:5]
        target = ""
    else:
        return None
    if part not in ("a", "o", "h") or not vendor or not product:
        return None
    return Cpe(part, vendor.lower(), product.lower(), "" if version in ANY else version.lower(),
               "" if update in ANY else update.lower(), "" if target in (*ANY, "-") else target.lower())


def split_version(text: str) -> tuple[str, str]:
    """8.2p1 is version 8.2, update p1. The version of a package loses its revision."""
    version = text.strip().lower().split(" ")[0]
    version = re.sub(r"^(\d+\.\d+)-(?=\d{4,6}\b)", r"\1.0-", version)      # DSM 7.2-64570 precedes 7.2.1-69057
    if match := _UPDATE.fullmatch(version):
        found = [part for part in match.groups() if part]
        return found[0], found[1]
    return re.split(r"[-+~](?=\D|\d+(?:ubuntu|\+?deb|\.el|\.fc|build))", version, maxsplit=1)[0], ""


def endless(bound: str) -> str:
    """The star of a CVE record is an infinity: 7.4.* comes after every version 7.4."""
    return bound.replace("*", "999999999")
