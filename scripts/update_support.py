"""Refresh src/ruxnetmap/data/support.json, the end of support dates used by the audit.

The dates come from the endoflife.date project (MIT licence). Run this before a release:

    python scripts/update_support.py
"""
from __future__ import annotations

import json
import re
import sys
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, date, datetime
from pathlib import Path

SOURCE = "https://raw.githubusercontent.com/endoflife-date/endoflife.date/master/products/{}.md"
TARGET = Path(__file__).resolve().parent.parent / "src/ruxnetmap/data/support.json"
PRODUCTS = ("apache-http-server", "centos", "debian", "elasticsearch", "fedora", "freebsd", "macos", "mariadb",
            "mongodb", "mssqlserver", "mysql", "openssl", "php", "postgresql", "proxmox-ve", "python", "redis",
            "rhel", "ubuntu", "windows", "windows-server")


def value(block: str, key: str) -> str:
    found = re.search(rf"^\s+{key}: *(.+?) *$", block, re.M)
    return found[1].strip("\"'") if found else ""


def read(product: str) -> tuple[str, dict]:
    with urllib.request.urlopen(SOURCE.format(product), timeout=30) as answer:  # noqa: S310
        text = answer.read().decode("utf-8")
    front = text.split("\n---", 1)[0]
    title = re.search(r"^title: *(.+)$", front, re.M)
    if title is None or "\nreleases:" not in front:
        raise ValueError(f"{product}: unexpected format")
    cycles = {}
    for block in front.split("\nreleases:", 1)[1].split("\n  - releaseCycle:")[1:]:
        name = block.split("\n", 1)[0].strip().strip("\"'")
        dates = [value(block, "eol"), value(block, "eoes")]
        kept = [d if re.fullmatch(r"\d{4}-\d\d-\d\d", d) else "" for d in dates]
        if kept[0]:
            date.fromisoformat(kept[0])
            cycles[name] = kept if kept[1] else kept[:1]
    return product, {"title": title[1].strip("\"'"), "cycles": cycles}


def main() -> int:
    with ThreadPoolExecutor(8) as pool:
        products = dict(pool.map(read, PRODUCTS))
    empty = [name for name, data in products.items() if not data["cycles"]]
    if empty:
        print("No date found for:", ", ".join(empty), file=sys.stderr)
        return 1
    document = {"checked": datetime.now(UTC).date().isoformat(), "source": "https://endoflife.date",
                "licence": "MIT, Copyright 2020 endoflife.date contributors", "products": products}
    TARGET.write_text(json.dumps(document, indent=1, ensure_ascii=False, sort_keys=True) + "\n", "utf-8")
    print(f"{sum(len(p['cycles']) for p in products.values())} versions of {len(products)} products")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
