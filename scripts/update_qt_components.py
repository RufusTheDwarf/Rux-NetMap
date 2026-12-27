"""List the code of other projects that is compiled into the Qt libraries, with its licences.

    python scripts/update_qt_components.py

Qt describes it in the qt_attribution.json files of its sources, read here at the version of build/requirements.txt.
Run this after each change of that version. It writes packaging/qt.json, read by scripts/sbom.py, and
licenses/Qt-components.txt, delivered with the portable packages.
"""
from __future__ import annotations

import json
import posixpath
import re
import shutil
import subprocess
import tempfile
import textwrap
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parent.parent
SOURCES = "https://github.com/qt/qtbase"
MODULES = {"qtcore", "qtgui", "qtdbus", "qtwidgets", "qtsvg"}
# Code for other systems or processors, and one picture format that is not delivered.
LEFT_OUT = {"android-native-style", "cocoa-platform-plugin", "qeventdispatcher_cf", "dejayvu", "pixman", "libjpeg"}
# The Linux libraries use FreeType and zlib of the system.
WINDOWS = {"d3d12memoryallocator", "rhi-miniengine-d3d12-mipmap", "wintab", "zlib", "freetype", "freetype-zlib",
           "freetype-bdf", "freetype-pcf"}
LINUX = {"forkfd", "xcb-xinput"}
# The licence that is retained when there is a choice.
CHOSEN = {"FTL OR GPL-2.0-only": "FTL", "AFL-2.1 OR GPL-2.0-or-later": "AFL-2.1", "Apache-2.0 OR MIT": "MIT",
          "CC0-1.0 OR Apache-2.0": "CC0-1.0"}


def git(folder: str, *arguments: str) -> str:
    program = shutil.which("git")
    assert program, "git is needed"
    return subprocess.run([program, "-C", folder, *arguments], check=True, stdout=subprocess.PIPE,
                          encoding="utf-8").stdout


def attributions(folder: str) -> list[dict[str, Any]]:
    """The descriptions that concern the delivered libraries, with the place of their licence."""
    names = [n for n in git(folder, "ls-tree", "-r", "--name-only", "HEAD").splitlines()
             if n.endswith("/qt_attribution.json")]
    git(folder, "checkout", "--quiet", "HEAD", "--", *names, "LICENSES")
    found = []
    for name in names:
        read = json.loads(Path(folder, name).read_text("utf-8"), strict=False)
        for item in read if isinstance(read, list) else [read]:
            if (item.get("QDocModule") in MODULES and item["Id"] not in LEFT_OUT
                    and "libs" in item.get("QtParts", ["libs"])):
                chosen = CHOSEN.get(item["LicenseId"], item["LicenseId"])
                files = item.get("LicenseFiles") or [f for f in [item.get("LicenseFile")] if f]
                places = [posixpath.normpath(posixpath.join(posixpath.dirname(name), f)) for f in files]
                if chosen != item["LicenseId"] or not places:
                    places = [f"LICENSES/{part}.txt" for part in re.split(r" AND | OR ", chosen)]
                found.append(item | {"licence": chosen, "places": [] if chosen == "CC0-1.0" else places})
    return sorted(found, key=lambda item: item["Name"].lower())


def main() -> int:
    locked = re.search(r"^pyside6-essentials==(\S+)", (ROOT / "build/requirements.txt").read_text("utf-8"), re.M)
    assert locked, "build/requirements.txt does not name PySide6"
    version, listed = locked[1], []
    with tempfile.TemporaryDirectory(prefix="rux-") as folder:
        git(folder, "clone", "--quiet", "--depth", "1", "--branch", f"v{version}", "--filter=blob:none",
            "--no-checkout", "-c", "advice.detachedHead=false", "-c", "gc.auto=0", SOURCES, ".")
        found = attributions(folder)
        places = sorted({place for item in found for place in item["places"]})
        git(folder, "checkout", "--quiet", "HEAD", "--", *places)
        texts = [Path(folder, place).read_text("utf-8").strip() for place in places]
    parts = [f"Code of other projects compiled into the libraries of Qt {version}: Core, Gui, Widgets, Svg, DBus "
             "and their plugins.",
             "Made by scripts/update_qt_components.py from the qt_attribution.json files of Qt.\n"]
    for item in found:
        number = re.fullmatch(r"v?(\d[\w.]*)", item.get("Version") or "")
        name, owners = item["Name"], item.get("Copyright") or ""
        only = "windows" if item["Id"] in WINDOWS else "linux" if item["Id"] in LINUX else ""
        listed.append({"name": name, "version": number[1] if number else "", "licence": item["licence"],
                       "systems": [only] if only else ["linux", "windows"]})
        given = ", ".join(str(places.index(place) + 1) for place in item["places"])
        parts.append(f"{name} {listed[-1]['version']}".rstrip() + f"\n  Licence: {item['licence']}"
                     + (f" (text {given})\n" if given else "\n")
                     + textwrap.indent(owners if isinstance(owners, str) else "\n".join(owners), "  ") + "\n")
    parts += [f"{'=' * 78}\nText {position}\n{'=' * 78}\n\n{text}\n" for position, text in enumerate(texts, 1)]
    (ROOT / "packaging/qt.json").write_text(json.dumps(
        {"version": version, "components": listed}, ensure_ascii=False, indent=1) + "\n", "utf-8")
    (ROOT / "licenses/Qt-components.txt").write_text(
        "\n".join(line.rstrip() for line in "\n".join(parts).splitlines()) + "\n", "utf-8")
    print(f"{len(listed)} components and {len(texts)} texts for Qt {version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
