"""Name everything that a package delivers, and write the list as a CycloneDX document.

PyInstaller knows from where it took each file. The owner of that place is a Python distribution, a package of the
system or Python itself, unless packaging/components.toml names it. A file that belongs to nobody stops the build:
no package leaves with something that this project cannot name.

This module is used by scripts/package.py, in the environment that builds.
"""
from __future__ import annotations

import decimal
import json
import os
import platform
import pyexpat
import re
import shutil
import sqlite3
import ssl
import subprocess
import sys
import sysconfig
import tomllib
import uuid
import zlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import Any
from urllib.parse import quote

ROOT = Path(__file__).resolve().parent.parent
LICENSES = ROOT / "licenses"
TABLE = tomllib.loads((ROOT / "packaging/components.toml").read_text("utf-8"))
PROJECT = "rux-netmap"
QT_FOR_PYTHON = ("PySide6_Essentials", "shiboken6")


@dataclass(slots=True)
class Component:
    name: str
    version: str = ""
    licence: str = ""                # SPDX expression
    terms: str = ""                  # conditions that have no SPDX identifier, in words
    kind: str = "library"
    purl: str = ""
    cpe: str = ""                    # vendor:product, to find its vulnerabilities
    url: str = ""
    project: str = ""                # how the notices call it, when the name is the one of a system package
    places: set[str] = field(default_factory=set)         # files of the package that hold it
    texts: list[Path] = field(default_factory=list)       # its licence, delivered with it
    inside: list[dict[str, Any]] = field(default_factory=list)      # what is compiled into it


# Owners

def named(target: str) -> Component | None:
    """The component of packaging/components.toml that a delivered file belongs to."""
    for known in TABLE["component"]:
        if re.fullmatch(known["files"], target, re.I):      # Windows writes VCRUNTIME140.dll in several ways.
            given: dict[str, Any] = {"version": _version(known["name"], target), **known}
            given["texts"] = [LICENSES / name for name in known.get("texts", ())]
            if known["name"] == "Qt":
                given["inside"] = _inside_qt(given["version"])
            del given["files"]
            return Component(**given)
    return None


def _version(name: str, target: str) -> str:
    """A version that is only known where the package is built."""
    if name == "Qt":
        return metadata.version("PySide6_Essentials")      # Both are released together, with the same number.
    if name == "endoflife.date":
        return json.loads((ROOT / "src/ruxnetmap/data/support.json").read_text("utf-8"))["checked"]
    if name == "ICU":
        return target.rpartition(".")[2]
    return {"OpenSSL": ssl.OPENSSL_VERSION.split()[1], "SQLite": sqlite3.sqlite_version}.get(name, "")


def _inside_qt(version: str) -> list[dict[str, Any]]:
    """The code of other projects compiled into the Qt libraries of this system."""
    listed = json.loads((ROOT / "packaging/qt.json").read_text("utf-8"))
    if listed["version"] != version:
        raise SystemExit("The version of Qt has changed. Run scripts/update_qt_components.py.")
    system = "windows" if sys.platform == "win32" else "linux"
    return [entry(Component(c["name"], c["version"], c["licence"])) for c in listed["components"]
            if system in c["systems"]]


def _distribution(found: metadata.Distribution) -> Component:
    name, version = found.name, found.version
    wanted = ("type", "name", "version", "licenses", "purl")
    own = [f for f in found.files or () if ".dist-info" in f.parts[0]]
    inside = []
    for file in own:
        if "sboms" in file.parts and file.suffix == ".json":      # PEP 770: what was compiled into the distribution
            for part in json.loads(file.read_text("utf-8")).get("components", ()):
                # The documents of Qt for Python describe the tools of its build, not what it contains.
                if "purl" in part and "qt:sbom" not in json.dumps(part.get("properties", "")):
                    inside.append({key: part[key] for key in wanted if key in part})
    if name in QT_FOR_PYTHON:      # Used under the LGPL. Its files only give the text of the commercial licence.
        texts = [LICENSES / "LGPL-3.0.txt", LICENSES / "GPL-3.0.txt"]
    else:
        texts = [Path(str(f.locate())) for f in own
                 if "licenses" in f.parts or re.match(r"licen[cs]e|copying|notice|authors", f.name, re.I)]
    licence = TABLE["licences"].get(name) or found.metadata["License-Expression"] or ""
    return Component(name, version, licence, purl=f"pkg:pypi/{re.sub(r'[-_.]+', '-', name).lower()}@{version}",
                     url=f"https://pypi.org/project/{name}/{version}/", texts=texts, inside=inside)


def _python(delivered: set[str]) -> Component:
    """Python, with the libraries compiled into it. The ones delivered as files are components of their own."""
    expat = pyexpat.EXPAT_VERSION.removeprefix("expat_")
    parts = (Component("Expat", expat, "MIT", cpe="libexpat_project:libexpat"),
             Component("mpdecimal", decimal.__libmpdec_version__, "BSD-2-Clause"),
             Component("OpenSSL", ssl.OPENSSL_VERSION.split()[1], "Apache-2.0", cpe="openssl:openssl"),
             Component("SQLite", sqlite3.sqlite_version, "blessing", cpe="sqlite:sqlite"),
             Component("zlib", zlib.ZLIB_RUNTIME_VERSION, "Zlib", cpe="zlib:zlib"))
    texts = (Path(sysconfig.get_path("stdlib"), "LICENSE.txt"), Path(sys.base_prefix, "LICENSE.txt"))
    version = platform.python_version()
    return Component("CPython", version, "PSF-2.0", purl=f"pkg:generic/python@{version}", cpe="python:python",
                     url="https://www.python.org", texts=[t for t in texts if t.is_file()][:1],
                     inside=[entry(part) for part in parts if part.name.lower() not in delivered])


def _system(paths: Iterable[str]) -> dict[str, Component]:
    """The packages of Debian or Ubuntu that own these files."""
    wanted, dpkg = list(paths), shutil.which("dpkg-query")
    if not wanted or dpkg is None:
        return {}
    system = platform.freedesktop_os_release()
    distribution, release = system["ID"], system.get("VERSION_ID", "")
    fields = "\t".join(("${Package}", "${Version}", "${source:Package}", "${Architecture}", "${Homepage}"))
    found = {}
    for line in subprocess.run([dpkg, "--search", *wanted], capture_output=True, text=True).stdout.splitlines():
        package, _colon, path = line.rpartition(": ")
        if path in wanted and "diversion" not in package:
            answer = subprocess.run([dpkg, "--show", f"--showformat={fields}", package.partition(",")[0]],
                                    capture_output=True, text=True, check=True).stdout
            name, version, project, architecture, url = answer.split("\t")
            found[path] = Component(
                name, version, terms=f"See licenses/system/{project}.txt", url=url, project=project,
                purl=f"pkg:deb/{distribution}/{name}@{quote(version, safe='')}?arch={architecture}"
                     f"&distro={distribution}-{release}&upstream={quote(project, safe='')}",
                texts=[Path("/usr/share/doc", name, "copyright")])
    return found


def survey(files: Iterable[tuple[str, str]]) -> list[Component]:
    """Components of a folder, from pairs of a path inside it and the file that was copied there."""
    distributions = {_real(found.locate_file(file)): found for found in metadata.distributions()
                     for file in found.files or ()}
    ours = _real(ROOT / "build") + os.sep
    components: dict[str, Component] = {}
    waiting: dict[str, set[str]] = {}

    def keep(component: Component, places: Iterable[str]) -> None:
        components.setdefault(f"{component.name} {component.version}", component).places.update(places)

    for target, source in files:
        path = _real(source)
        owner = distributions.get(path)
        if known := named(target):
            keep(known, [target])
        elif owner is not None:
            if owner.name != PROJECT:
                key = f"{owner.name} {owner.version}"
                keep(components[key] if key in components else _distribution(owner), [target])
        elif not path.startswith(ours):
            waiting.setdefault(path, set()).add(target)
    interpreter: set[str] = set()
    for path, component in _system(waiting).items():
        places = waiting.pop(path)
        if re.fullmatch(r"python3(\.\d+)?", component.project):
            interpreter |= places
        else:
            keep(component, places)
    python = (_real(sys.base_prefix) + os.sep, _real(sysconfig.get_path("stdlib")) + os.sep)
    for path in [p for p in waiting if p.startswith(python)]:
        interpreter |= waiting.pop(path)
    if waiting:
        raise SystemExit("These files belong to no known component. Name them in packaging/components.toml:\n  "
                         + "\n  ".join(f"{', '.join(sorted(places))}: {path}" for path, places in waiting.items()))
    if interpreter:
        delivered = {name.lower() for c in components.values() for name in (c.name, c.project)}
        keep(_python(delivered | ({"sqlite"} if "sqlite3" in delivered else set())), interpreter)
    return sorted(components.values(), key=lambda c: c.name.lower())


def data(files: Iterable[str]) -> list[Component]:
    """The components of the Python wheel: only the data that comes from other projects."""
    found: dict[str, Component] = {}
    for name in files:
        if component := named(name):
            found.setdefault(component.name, component).places.add(name)
    return list(found.values())


def _real(path: object) -> str:
    return os.path.normcase(os.path.realpath(str(path)))


def unnamed(components: Iterable[Component], notices: str) -> list[str]:
    """Components that the notices forgot. Their last sections are about what is not delivered."""
    delivered = notices.partition("Not Included //")[0]
    return sorted({name for c in components if (name := c.project or c.name)
                   and not re.search(rf"(?<![\w.-]){re.escape(name)}(?![\w-])", delivered, re.I)})


# CycloneDX

def entry(component: Component) -> dict[str, Any]:
    c = component
    licence: dict[str, Any] = {"expression": c.licence} if c.licence else {"license": {"name": c.terms}}
    found = {
        "type": c.kind, "name": c.name, "version": c.version,
        "licenses": [licence] if c.licence or c.terms else [],
        "cpe": f"cpe:2.3:a:{c.cpe}:{c.version or '*'}:*:*:*:*:*:*:*" if c.cpe else "", "purl": c.purl,
        "externalReferences": [{"type": "website", "url": c.url}] if c.url else [], "components": c.inside,
        "evidence": {"occurrences": [{"location": place} for place in sorted(c.places)]} if c.places else {}}
    return {key: value for key, value in found.items() if value}


def document(subject: Component, components: Iterable[Component], moment: int) -> dict[str, Any]:
    """The inventory of one package. The same content always gives the same document."""
    listed = [{"bom-ref": c.purl or c.name, **entry(c)} for c in components]
    content = {
        "metadata": {
            "timestamp": datetime.fromtimestamp(moment, UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {"components": [{"type": "application", "name": f"{PROJECT} scripts/sbom.py",
                                      "version": subject.version}]},
            "component": {"bom-ref": subject.purl, **entry(subject)}},
        "components": listed,
        "dependencies": [{"ref": subject.purl, "dependsOn": [c["bom-ref"] for c in listed]}]}
    serial = uuid.uuid5(uuid.NAMESPACE_URL, json.dumps(content, sort_keys=True))
    return {"$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json", "bomFormat": "CycloneDX",
            "specVersion": "1.6", "serialNumber": f"urn:uuid:{serial}", "version": 1, **content}
