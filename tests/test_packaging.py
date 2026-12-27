"""What the packages contain, what they say about it, and how they start. The wheel is really made and installed."""
from __future__ import annotations

import ast
import hashlib
import inspect
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import tomllib
import venv
import zipfile
from email.parser import HeaderParser
from pathlib import Path
from xml.etree import ElementTree

import pytest

import ruxnetmap
from ruxnetmap import config

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import package  # noqa: E402
import sbom  # noqa: E402

PROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text("utf-8"))["project"]
LOCK = dict(re.findall(r"^([\w.-]+)==([^\s;]+)", (ROOT / "build/requirements.txt").read_text("utf-8"), re.M))
NOTICES = (ROOT / "THIRD_PARTY_NOTICES.md").read_text("utf-8")
INSTALLER = (ROOT / "packaging/windows/rux-netmap.iss").read_text("utf-8")
INTERFACE = (ROOT / "src/ruxnetmap/ui/app.py").read_text("utf-8")
OPTIONAL = ("PySide6", "shiboken6", "pysnmp", "pyasn1", "cryptography", "keyring")
linux = pytest.mark.skipif(not sys.platform.startswith("linux"), reason="concerns the packages of Linux")


def plain(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


@pytest.fixture(scope="session")
def made(tmp_path_factory):
    """The folder where the command that makes the published packages made a wheel and a source archive."""
    pytest.importorskip("setuptools", "77", reason='the wheel needs setuptools: pip install -e ".[dev]"')
    work = tmp_path_factory.mktemp("packages")
    package.python_packages(work)
    return work


@pytest.fixture(scope="session")
def wheel(made):
    found, = (made / "python").glob("*.whl")
    return found


# Content

def test_the_wheel_holds_every_file_of_the_package_and_nothing_else(made, wheel):
    source = made / "source/src"
    names = {n for n in zipfile.ZipFile(wheel).namelist() if ".dist-info/" not in n}
    assert names == {p.relative_to(source).as_posix() for p in (source / "ruxnetmap").rglob("*") if p.is_file()}
    known = {".py", ".sql", ".toml", ".json", ".csv", ".ttf", ".txt", ".svg", ".ico"}
    assert not [n for n in names if Path(n).suffix not in known], "a database, a capture or a key would be private"
    assert {"ruxnetmap/data/oui.csv", "ruxnetmap/data/support.json", "ruxnetmap/data/fonts/B612-Regular.ttf",
            "ruxnetmap/storage/001_initial.sql", "ruxnetmap/intel/rules.toml"} <= names


def test_the_source_archive_can_be_tested_and_packaged(made):
    path, = (made / "python").glob("*.tar.gz")
    with tarfile.open(path) as archive:
        names = {n.partition("/")[2] for n in archive.getnames()}
    assert {"tests/conftest.py", "tests/fakes.py", "build/RUX.spec", "build/hooks/hook-PySide6.QtGui.py",
            "packaging/components.toml", "scripts/package.py", "licenses/GPL-3.0.txt", "Build-RUX.cmd",
            ".github/workflows/tests.yml"} <= names
    assert not [n for n in names if n.startswith((".git/", ".pyi-work", "dist/")) or "__pycache__" in n]


def test_every_data_file_is_ours_or_has_a_known_origin():
    ours = re.compile(r"__init__\.py|rux\.ico|demo\.toml|ui/\w+-(dark|light)\.svg")
    unknown = [name for path in sorted(config.DATA.rglob("*")) if path.is_file() and "__pycache__" not in path.parts
               and not ours.fullmatch(name := path.relative_to(config.DATA).as_posix())
               and sbom.named(f"ruxnetmap/data/{name}") is None]
    assert not unknown, "add their origin to packaging/components.toml and to THIRD_PARTY_NOTICES.md"


def test_the_same_files_always_give_the_same_archive(tmp_path, monkeypatch):
    monkeypatch.setenv("SOURCE_DATE_EPOCH", "1796117129")
    results = []
    for number, folder in enumerate((tmp_path / "a", tmp_path / "b")):
        for name in ("z", "a")[:: 1 if number else -1]:
            folder.mkdir(exist_ok=True)
            (folder / name).write_text(name)
            os.utime(folder / name, (number * 1000, number * 1000))
        output = io.BytesIO()
        package.tar(output, folder, "Rux")
        results.append(output.getvalue())
    assert results[0] == results[1]
    with tarfile.open(fileobj=io.BytesIO(results[0])) as archive:
        inside = archive.getmembers()
    assert [m.name for m in inside] == ["Rux", "Rux/a", "Rux/z"]
    assert {(m.uid, m.uname, m.mtime) for m in inside} == {(0, "", 1796117129)}


# Version

def test_the_version_is_the_same_everywhere(made, wheel, tmp_path):
    version = ruxnetmap.__version__
    metadata = HeaderParser().parsestr(zipfile.ZipFile(wheel).read(
        f"rux_netmap-{version}.dist-info/METADATA").decode())
    assert metadata["Version"] == version == package.VERSION
    assert (made / f"python/rux_netmap-{version}.tar.gz").is_file()
    numbers = tuple(int(n) for n in re.findall(r"\d+", version)[:3])
    assert package.numbers() == "{}.{}.{}.0".format(*numbers)
    heading = re.search(r"^<h2.*?>(\S+) // (.+)</h2>", (ROOT / "CHANGELOG.md").read_text("utf-8"), re.M)
    assert heading and heading[1] == "{}.{}.{}".format(*numbers)
    assert ("Unreleased" in heading[2]) or not package.preview()
    for name, description in package.PROGRAMS.items():
        text = Path(package.resource(name, tmp_path)).read_text("utf-8")
        assert not re.search(r"\{\w+\}", text)
        calls = {c.args[0].value: c.args[1].value for c in ast.walk(ast.parse(text)) if isinstance(c, ast.Call)
                 and isinstance(c.func, ast.Name) and c.func.id == "StringStruct"}
        assert (calls["ProductVersion"], calls["FileDescription"]) == (version, description)
        assert calls["CompanyName"] == config.AUTHOR
        assert f"filevers={(*numbers, 0)}" in text


def test_a_preview_is_marked_as_one():
    assert [package.preview(v) for v in ("2.0.0rc1", "2.0.0", "2.1.0b2")] == [True, False, True]
    assert package.numbers("2.0.10rc1") == "2.0.10.0"


def test_the_exact_versions_follow_the_project():
    extras = PROJECT["optional-dependencies"]
    for name, version in (item.split("==") for item in extras["build"]):
        assert LOCK[plain(name)] == version, "run the command of docs/PACKAGING.md again"
    wanted = {plain(re.match(r"[\w.-]+", item)[0]) for name in ("gui", "snmp") for item in extras[name]}
    assert wanted <= set(LOCK)


# Licences

def test_the_notices_name_every_component():
    known = plain(NOTICES)
    assert not [name for name in LOCK if plain(name) not in known]
    assert not [c["name"] for c in sbom.TABLE["component"] if c["name"] not in NOTICES]


def test_a_component_that_the_notices_only_name_as_a_tool_is_reported():
    delivered = [sbom.Component("pysnmp"), sbom.Component("setuptools"),
                 sbom.Component("libx11-6", project="libx11"), sbom.Component("libreadline8", project="readline")]
    assert sbom.unnamed(delivered, NOTICES) == ["readline", "setuptools"]


def test_the_facts_of_the_notices_are_the_ones_of_the_files():
    csv = (config.DATA / "oui.csv").read_bytes()
    prefixes = csv.count(b"\n") - 1
    assert hashlib.sha256(csv).hexdigest() in NOTICES
    assert f"{prefixes:,} associations".replace(",", " ") in NOTICES
    products = json.loads((config.DATA / "support.json").read_text("utf-8"))["products"]
    assert f"dates of {len(products)} products" in NOTICES
    qt = LOCK["pyside6-essentials"]
    assert json.loads((ROOT / "packaging/qt.json").read_text("utf-8"))["version"] == qt == LOCK["shiboken6"]
    assert set(re.findall(r"(?:Qt|Python|qt/\d+\.\d+/|PySide6-|shiboken6) ?(\d+\.\d+\.\d+)", NOTICES)) == {qt}


def test_every_licence_that_is_mentioned_is_delivered():
    texts = {text for component in sbom.TABLE["component"] for text in component.get("texts", ())}
    links = set(re.findall(r"\]\((?!http)([^)]+)\)", NOTICES))
    assert not [name for name in {f"licenses/{t}" for t in texts} | links if not (ROOT / name).exists()]
    assert (ROOT / "licenses/OFL-1.1-B612.txt").read_bytes() == (config.DATA / "fonts/OFL.txt").read_bytes()


def test_the_inventory_names_the_owner_of_a_file(monkeypatch):
    monkeypatch.setattr(sbom, "_inside_qt", lambda version: [])
    monkeypatch.setattr(sbom, "_version", lambda name, target: "1.0")
    owners = {target: sbom.named(target).name for target in (
        "_internal/PySide6/Qt6Core.dll", "_internal/PySide6/Qt/lib/libQt6Core.so.6", "_internal/libQt6Gui.so.6",
        "_internal/PySide6/plugins/platforms/qwindows.dll", "_internal/libcrypto-3.dll",
        "_internal/VCRUNTIME140.dll", "_internal/ruxnetmap/data/oui.csv")}
    assert list(owners.values()) == ["Qt", "Qt", "Qt", "Qt", "OpenSSL", "Microsoft Visual C++ runtime",
                                     "IEEE address prefixes"]
    assert sbom.named("_internal/unexpected.dll") is None
    inside = sbom.data(["ruxnetmap/data/oui.csv", "ruxnetmap/config.py"])
    document = sbom.document(sbom.Component("Rux", "1", purl="pkg:x/rux@1"), inside, 0)
    assert document["components"][0]["evidence"] == {"occurrences": [{"location": "ruxnetmap/data/oui.csv"}]}
    assert document == sbom.document(sbom.Component("Rux", "1", purl="pkg:x/rux@1"), inside, 0)


# Start

def test_only_the_modules_that_draw_need_an_optional_library(tmp_path):
    program = f"""
import importlib, json, pkgutil, sys
class Absent:
    def find_spec(self, name, path=None, target=None):
        if name.partition(".")[0] in {OPTIONAL}:
            raise ModuleNotFoundError(name, name=name)
sys.meta_path.insert(0, Absent())
import ruxnetmap
refused = {{}}
for module in pkgutil.walk_packages(ruxnetmap.__path__, "ruxnetmap."):
    try:
        importlib.import_module(module.name)
    except ModuleNotFoundError as exc:
        refused[module.name] = exc.name
from ruxnetmap.ui.app import main
print(json.dumps([refused, main([])]))
"""
    done = subprocess.run([sys.executable, "-c", program], cwd=tmp_path, capture_output=True, text=True)
    assert done.returncode == 0, done.stderr
    refused, code = json.loads(done.stdout)
    assert not {name.partition(".")[0] for name in refused.values()} - set(OPTIONAL), "another library is needed"
    assert not [n for n in refused if not n.startswith("ruxnetmap.ui.")
                and n not in ("ruxnetmap.reporting.pdf", "ruxnetmap.reporting.typeset")]
    assert code == 5
    assert "rux-netmap[gui]" in done.stderr


def test_the_programs_start_from_the_wheel_in_a_clean_environment(wheel, tmp_path):
    environment = tmp_path / "environment"
    venv.create(environment)
    programs = environment / ("Scripts" if sys.platform == "win32" else "bin")
    suffix = ".exe" if sys.platform == "win32" else ""
    # With PYTHONPATH, pip would find the sources and install nothing.
    outside = {k: v for k, v in os.environ.items() if not k.startswith("PYTHON")}
    subprocess.run([sys.executable, "-m", "pip", "--python", programs / f"python{suffix}", "install", "--quiet",
                    "--disable-pip-version-check", "--no-index", "--no-deps", wheel], check=True, env=outside)
    kept = {k: v for k, v in outside.items() if k.upper() in ("PATH", "SYSTEMROOT", "TEMP", "TMP", "COMSPEC")}

    def start(name: str, *words: str) -> subprocess.CompletedProcess:
        return subprocess.run([programs / f"{name}{suffix}", *words], cwd=tmp_path, capture_output=True, timeout=60,
                              env=kept | {"RUX_HOME": str(tmp_path / "home"), "RUX_LANG": "en"})

    assert start("ruxnetmap", "--version").stdout.split() == [b"Rux-NetMap", ruxnetmap.__version__.encode()]
    assert b"doctor" in start("ruxnetmap", "--help").stdout
    doctor = start("ruxnetmap", "doctor", "--json")
    assert doctor.returncode in (0, 1), doctor.stderr       # 1 when this computer has a problem, such as no network
    checks = {c["id"]: c["state"] for c in json.loads(doctor.stdout)["data"]["checks"]}
    assert checks["extra-gui"] == checks["extra-snmp"] == "absent"
    assert start("rux-netmap").returncode == 5, "the interface must say that it needs its extra"


def test_the_programs_of_the_system_do_not_receive_our_libraries(tmp_path):
    program = ("import json, os, runpy, sys; sys._MEIPASS = sys.argv[2]; runpy.run_path(sys.argv[1]); "
               "print(json.dumps(dict(os.environ)))")

    def after(**given: str) -> dict[str, str]:
        done = subprocess.run([sys.executable, "-c", program, ROOT / "build/environment.py", tmp_path],
                              env=os.environ | given, capture_output=True, text=True, check=True)
        return json.loads(done.stdout)

    if sys.platform == "win32":
        assert after()      # What this changes on Windows is not visible in the environment.
        return
    found = after(LD_LIBRARY_PATH="/rux:/opt/lib", LD_LIBRARY_PATH_ORIG="/opt/lib", QT_PLUGIN_PATH="/rux/plugins")
    assert found["LD_LIBRARY_PATH"] == "/opt/lib"
    assert not {"LD_LIBRARY_PATH_ORIG", "QT_PLUGIN_PATH", "QML2_IMPORT_PATH"} & set(found)
    assert "LD_LIBRARY_PATH" not in after(LD_LIBRARY_PATH="/rux")


# Menus and installers

def test_the_menu_entry_opens_the_interface():
    entry = dict(line.split("=", 1) for line in (ROOT / "packaging/linux/rux-netmap.desktop").read_text(
        "utf-8").splitlines() if "=" in line)
    assert entry["Exec"] in PROJECT["gui-scripts"]
    assert entry["Name"] == entry["StartupWMClass"] == config.APP
    assert 'setDesktopFileName("rux-netmap")' in INTERFACE, "the name of the file associates it with the window"
    sizes = [size for size, _picture in package.icons((config.DATA / "rux.ico").read_bytes())]
    assert {16, 32, 48, 256} <= set(sizes)


def test_the_description_for_linux_is_complete():
    root = ElementTree.parse(ROOT / f"packaging/linux/{package.APPSTREAM}.metainfo.xml").getroot()
    assert root.findtext("id") == package.APPSTREAM
    assert re.fullmatch(r"[a-z][a-z0-9]*(\.[A-Za-z][A-Za-z0-9_]*)+", package.APPSTREAM)
    for tag in ("name", "summary", "metadata_license", "project_license", "description", "content_rating", "url"):
        assert root.find(tag) is not None, tag
    assert root.findtext("launchable") == "rux-netmap.desktop"
    assert {b.text for b in root.iter("binary")} == {*PROJECT["scripts"], *PROJECT["gui-scripts"]}
    assert root.find("releases/release").get("version") == "@VERSION@"


def test_the_installer_needs_no_administrator_and_gets_every_name_it_uses():
    assert "PrivilegesRequired=lowest" in INSTALLER
    given = set(re.findall(r"/D(\w+)=", inspect.getsource(package.installer)))
    assert set(re.findall(r"\{#(\w+)\}", INSTALLER)) == given
    identifier = re.search(r'SetCurrentProcessExplicitAppUserModelID\("(.+?)"\)', INTERFACE)[1]
    assert set(re.findall(r'AppUserModelID: "(.+?)"', INSTALLER)) == {identifier}


@linux
def test_the_linux_script_installs_updates_and_removes(tmp_path):
    folder, home = tmp_path / "new version", tmp_path / "a home"
    for name in ("rux-netmap", "ruxnetmap", "share/applications/rux-netmap.desktop", "share/icons/x.png"):
        (folder / name).parent.mkdir(parents=True, exist_ok=True)
        (folder / name).write_text("[Desktop Entry]\nExec=rux-netmap\n")
    (home / ".local/bin").mkdir(parents=True)
    (home / ".local/bin/ruxnetmap").write_text("something else")
    (home / ".local/share/RUX").mkdir(parents=True)

    def script(*words: str) -> int:
        command = ["sh", ROOT / "packaging/linux/install.sh", *words]
        copy = folder / "install.sh"
        copy.write_bytes(Path(command[1]).read_bytes())
        return subprocess.run(["sh", copy, *words], env={"HOME": str(home), "PATH": "/usr/bin:/bin"},
                              capture_output=True).returncode

    program = home / ".local/lib/rux-netmap"
    assert script("--remove") == 1
    assert script() == script() == 0
    assert f'Exec="{program}/rux-netmap"' in (home / ".local/share/applications/rux-netmap.desktop").read_text()
    assert (home / ".local/bin/rux-netmap").resolve() == program / "rux-netmap"
    assert (home / ".local/bin/ruxnetmap").read_text() == "something else"
    assert script("--remove") == 0
    assert sorted(p.name for p in home.rglob("*") if not p.is_dir()) == ["ruxnetmap"]
    assert (home / ".local/share/RUX").is_dir()


# Automation

def test_the_workflows_only_read_and_use_fixed_actions():
    texts = {p.name: p.read_text("utf-8") for p in (ROOT / ".github/workflows").glob("*.yml")}
    assert {"tests.yml", "windows.yml", "linux.yml"} <= set(texts)
    for name, text in texts.items():
        assert re.findall(r"^permissions:\n((?:  .+\n)+)", text, re.M) == ["  contents: read\n"], name
        assert not re.search(r"secrets\.|pull_request_target|gh release|: write\b", text), name
        for action in re.findall(r"uses: (.+)", text):
            assert re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40} # v\d+\.\d+\.\d+", action), f"{name}: {action}"
