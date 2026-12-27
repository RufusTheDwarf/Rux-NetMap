"""Local registry of MAC prefixes, and what a registration really says about a device."""
from __future__ import annotations

import csv
import re
import tomllib
from dataclasses import dataclass
from functools import cache
from importlib import resources
from ipaddress import IPv4Address

from ruxnetmap.config import DATA
from ruxnetmap.core.mac import is_local, parse_mac

_LEGAL = re.compile(r"[\s,.]+(inc|incorporated|corp|corporation|co|company|ltd|limited|llc|gmbh|ag|sa|sas|bv|b\.v|"
                    r"s\.a|ab|oy|kg|plc|pte|pty|s\.r\.l|srl|s\.p\.a|spa|technologies|technology|international|"
                    r"electronics|systems|industries|trading|communications|co\.,ltd)\.?(?=[\s,.]|$)", re.I)


@dataclass(frozen=True, slots=True)
class Maker:
    """Reading of one prefix."""
    organisation: str        # as registered, empty for addresses that belong to no registry
    name: str = ""           # commercial name when the organisation builds devices
    role: str = "unlisted"   # device, component, virtual, unlisted
    type: str = ""
    weight: int = 0


@cache
def registry() -> dict[str, str]:
    with (DATA / "oui.csv").open(encoding="utf-8-sig", newline="") as file:
        return {row["prefix"].upper(): row["organization"] for row in csv.DictReader(file)}


@cache
def _tables() -> tuple[dict[str, dict], list[tuple[re.Pattern[str], dict]]]:
    data = tomllib.loads(resources.files("ruxnetmap.intel").joinpath("vendors.toml").read_text("utf-8"))
    prefixes = {p: entry for entry in data["prefix"] for p in entry["match"]}
    return prefixes, [(re.compile(v["match"], re.I), v) for v in data["vendor"]]


def organisation(mac: str | None) -> str:
    """Registered owner of the prefix: 36, 28, then 24 bits. Local addresses have none."""
    raw = (parse_mac(mac) or "").replace(":", "")
    if not raw or is_local(mac or ""):
        return ""
    return next((name for size in (9, 7, 6) if (name := registry().get(raw[:size]))), "")


def short_name(name: str) -> str:
    """Commercial form of a registered name: "Apple, Inc." becomes "Apple"."""
    previous = None
    while previous != name:
        previous, name = name, _LEGAL.sub("", name).strip(" ,.")
    return name.title() if name.isupper() and len(name) > 4 else name


def maker(mac: str | None) -> Maker | None:
    parsed = parse_mac(mac)
    if parsed is None:
        return None
    raw = parsed.replace(":", "")
    prefixes, vendors = _tables()
    for size in (6, 4):
        if entry := prefixes.get(raw[:size]):
            return Maker(organisation(parsed), entry["name"], entry["role"])
    owner = organisation(parsed)
    if not owner:
        return None
    for pattern, entry in vendors:
        if pattern.search(owner):
            name = "" if entry["role"] == "component" else entry["name"] or short_name(owner)
            return Maker(owner, name, entry["role"], entry.get("type", ""), entry.get("weight", 0))
    return Maker(owner)


def docker_address(mac: str) -> IPv4Address | None:
    """Docker derives some addresses from the container IP, so they follow the IP, not the device."""
    raw = bytes.fromhex(mac.replace(":", ""))
    return IPv4Address(raw[2:]) if raw[:2] == b"\x02\x42" else None
