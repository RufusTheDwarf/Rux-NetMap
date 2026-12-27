# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller: one folder with the interface and the command line, which share their libraries.

scripts/package.py runs this file in an environment that only holds the versions of build/requirements.txt and the
wheel that was just built. It then adds the licences and tries both programs.
"""
import json
import os
import sys
from importlib.metadata import distribution
from pathlib import Path

import PyInstaller
import ruxnetmap
from PyInstaller.utils.hooks import collect_data_files, collect_submodules
from ruxnetmap.core.i18n import LANGUAGES

here, code = Path(SPECPATH), Path(ruxnetmap.__file__).parent
sys.path.insert(0, str(here.parent / "scripts"))
from package import PROGRAMS, WINDOWS, resource

analysis = Analysis(
    [str(here / "environment.py"), str(code / "__main__.py"), str(code / "ui/app.py")],
    # The commands, the reports and the formats are imported by name, and the extras only when they are used.
    hiddenimports=[*collect_submodules("ruxnetmap"), "keyring", "pysnmp"],
    datas=[*collect_data_files("ruxnetmap"),
           # "ruxnetmap doctor" reads the versions of the extras.
           *((str(file.locate()), str(file.parent)) for name in ("PySide6_Essentials", "pysnmp")
             for file in distribution(name).files if file.name == "METADATA")],
    hookspath=[str(here / "hooks")],
    # Nothing uses them here. Readline is under the GPL, and the last two belong to the computer that builds.
    excludes=["tkinter", "curses", "readline", "pydoc", "setuptools", "_distutils_hack", "PySide6.QtNetwork",
              "sitecustomize", "usercustomize"])


def useful(entry) -> bool:
    """Leave out the other languages and styles of Qt, its OpenGL without graphics card, and the installation records."""
    path = Path(entry[0])
    if "translations" in path.parts:
        return path.name in {f"qtbase_{language}.qm" for language in LANGUAGES}
    return not (path.parent.name == "styles" or path.name == "opengl32sw.dll"
                or path.parts[0].endswith(".dist-info") and path.name not in ("METADATA", "entry_points.txt"))


analysis.binaries = [entry for entry in analysis.binaries if useful(entry)]
analysis.datas = [entry for entry in analysis.datas if useful(entry)]
pyz = PYZ(analysis.pure)


def program(name: str, main: str, left_out: set[str]) -> EXE:
    return EXE(pyz, [script for script in analysis.scripts if script[0] not in left_out], exclude_binaries=True,
               name=name, console=main == "__main__", upx=False,
               icon=str(code / "data/rux.ico") if WINDOWS else None,
               version=resource(name, Path(workpath)) if WINDOWS else None)


line, window = PROGRAMS
# Qt is only prepared at the start of the interface. The command line loads it when it draws a PDF report.
folder = COLLECT(program(line, "__main__", {"app", "pyi_rth_pyside6"}), program(window, "app", {"__main__"}),
                 analysis.binaries, analysis.datas, upx=False, name="Rux-NetMap")

# What was collected, and from where: scripts/sbom.py makes the inventory of the folder with it.
files = [[f"_internal/{Path(target).as_posix()}", os.__file__ if target == "base_library.zip" else source]
         for target, source, kind in [*analysis.binaries, *analysis.datas] if kind != "SYMLINK"]
modules = [source for _name, source, _kind in [*analysis.pure, *analysis.scripts]] + [PyInstaller.__file__]
suffix = ".exe" if WINDOWS else ""
Path(workpath, "contents.json").write_text(json.dumps(
    files + [[name + suffix, source] for name in PROGRAMS for source in modules if os.path.isfile(source)]), "utf-8")
