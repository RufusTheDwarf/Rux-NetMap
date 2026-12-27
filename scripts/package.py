"""Make the packages of Rux-NetMap for this system, with one command.

    python scripts/package.py                     everything, in the folder dist
    python scripts/package.py --sign PROGRAM      start PROGRAM with the path of each Windows program, to sign it

Linux gives the wheel, the source archive and a portable archive. Windows gives a portable archive and, when Inno
Setup is installed, an installer. Each system adds the inventory of its packages (CycloneDX), their provenance and
their SHA-256 sums. The work is done in .pyi-work, in a virtual environment that only holds the versions of
build/requirements.txt, checked by their hashes. docs/PACKAGING.md explains the results.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import json
import lzma
import os
import platform
import re
import shutil
import struct
import subprocess
import sys
import sysconfig
import tarfile
import tempfile
import time
import venv
import zipfile
from datetime import UTC, datetime
from importlib import metadata
from pathlib import Path
from typing import IO, Any, NoReturn, cast

ROOT = Path(__file__).resolve().parent.parent
WORK, DIST = ROOT / ".pyi-work", ROOT / "dist"
LOCK = ROOT / "build/requirements.txt"
PROJECT = "https://github.com/RufusTheDwarf/Rux-NetMap"
VERSION = (ROOT / "src/ruxnetmap/__init__.py").read_text("utf-8").partition('__version__ = "')[2].partition('"')[0]
WINDOWS = sys.platform == "win32"
SYSTEM, SUFFIX = ("windows-x64", ".exe") if WINDOWS else ("linux-x86_64", "")
NAME = f"Rux-NetMap-{VERSION}-{SYSTEM}"
PROGRAMS = {"ruxnetmap": "Rux-NetMap command line", "Rux-NetMap" if WINDOWS else "rux-netmap": "Rux-NetMap"}
APPSTREAM = "io.github.rufusthedwarf.RuxNetMap"
PYTHONS = ((3, 12), (3, 14))         # accepted by every dependency of the packages
SECONDS = 8                          # the interface must still be running after this delay


def stop(text: str) -> NoReturn:
    raise SystemExit(f"Error: {text}")


def say(text: str) -> None:
    print(f"== {text}", flush=True)


def run(*command: object, **options: Any) -> str:
    """Start a program and return what it wrote. Its errors are displayed."""
    done = subprocess.run([str(c) for c in command], stdout=subprocess.PIPE, encoding="utf-8", errors="replace",
                          **options)
    if done.returncode:
        stop(f"{Path(str(command[0])).name} ended with the code {done.returncode}.\n{done.stdout[-4000:]}")
    return done.stdout


def git(*arguments: str) -> str:
    """The answer of git, empty when these files are not in a repository."""
    program = shutil.which("git")
    return run(program, "-C", ROOT, *arguments) if program and (ROOT / ".git").exists() else ""


def moment() -> int:
    """The date written in every package: the one of the last commit, so that two builds give the same files."""
    return int(os.environ.get("SOURCE_DATE_EPOCH") or git("log", "-1", "--format=%ct") or time.time())


def now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# Version. It is written in src/ruxnetmap/__init__.py and nowhere else.

def preview(version: str = VERSION) -> bool:
    return re.fullmatch(r"[\d.]+", version) is None


def numbers(version: str = VERSION) -> str:
    """The four numbers that Windows wants. A preview has the numbers of the version that it prepares."""
    return ".".join([*re.findall(r"\d+", version)[:3], "0"])


def resource(name: str, folder: Path) -> str:
    """The properties of one Windows program, in a file that PyInstaller reads."""
    text = (ROOT / "build/version_info.txt").read_text("utf-8")
    for word, value in (("numbers", f"({numbers().replace('.', ', ')})"), ("flags", "0x2" if preview() else "0x0"),
                        ("version", VERSION), ("name", name), ("description", PROGRAMS[name])):
        text = text.replace(f"{{{word}}}", value)
    path = folder / f"{name}.version.txt"
    path.write_text(text, "utf-8")
    return str(path)


# Environment

def prepare() -> Path:
    """A new environment with the exact versions of build/requirements.txt. Returns its interpreter."""
    if not PYTHONS[0] <= sys.version_info[:2] <= PYTHONS[1] or sys.maxsize < 1 << 32:
        stop("This command needs a 64-bit Python from {}.{} to {}.{}.".format(*PYTHONS[0], *PYTHONS[1]))
    if not WINDOWS and not sysconfig.get_config_var("Py_ENABLE_SHARED"):
        stop("PyInstaller needs a Python built with --enable-shared, as the one of Debian or Ubuntu.")
    say("Environment")
    venv.create(WORK / "env", clear=True, with_pip=True)
    python = WORK / "env" / ("Scripts/python.exe" if WINDOWS else "bin/python")
    run(python, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--require-hashes",
        "--only-binary", ":all:", "--requirement", LOCK)
    return python


# Wheel and source archive

def sources() -> list[str]:
    """The files of the project: what git follows or would add, or everything in an extracted source archive."""
    if listed := git("ls-files", "-z", "--cached", "--others", "--exclude-standard"):
        return sorted({name for name in listed.split("\0") if name and (ROOT / name).is_file()})
    left = {".git", ".pyi-work", ".venv", "dist", "__pycache__"}
    return sorted(p.relative_to(ROOT).as_posix() for p in ROOT.rglob("*")
                  if p.is_file() and not left.intersection(p.relative_to(ROOT).parts))


def python_packages(work: Path) -> tuple[Path, Path]:
    """The source archive, then the wheel made from this archive alone, which proves that it is complete."""
    stage, made = work / "source", work / "python"
    for name in sources():
        copy = stage / name
        copy.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, copy)
        copy.chmod(0o755 if os.access(ROOT / name, os.X_OK) else 0o644)
    made.mkdir()
    backend = "import sys; from setuptools import build_meta; getattr(build_meta, sys.argv[1])(sys.argv[2])"
    run(sys.executable, "-c", backend, "build_sdist", made, cwd=stage, stderr=subprocess.STDOUT)
    archive, = made.glob("*.tar.gz")
    with tarfile.open(archive) as content:
        content.extractall(work / "sdist", filter="data")
    folder, = (work / "sdist").iterdir()
    with archive.open("wb") as raw, gzip.GzipFile("", "wb", 9, raw, moment()) as packed:
        tar(cast(IO[bytes], packed), folder, folder.name)
    run(sys.executable, "-c", backend, "build_wheel", made, cwd=folder, stderr=subprocess.STDOUT)
    wheel, = made.glob("*.whl")
    return wheel, archive


# Portable folder

def portable(wheel: Path) -> tuple[Path, list[Any]]:
    """The folder with both programs, made from the wheel, and the list of its components."""
    import sbom

    run(sys.executable, "-m", "pip", "install", "--quiet", "--disable-pip-version-check", "--no-index", "--no-deps",
        wheel)
    run(sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--log-level", "WARN", "--workpath",
        WORK / "pyinstaller", "--distpath", WORK / "folder", ROOT / "build/RUX.spec")
    folder = WORK / "folder/Rux-NetMap"
    contents, = (WORK / "pyinstaller").rglob("contents.json")
    components = sbom.survey(tuple(pair) for pair in json.loads(contents.read_text("utf-8")))
    if forgotten := sbom.unnamed(components, (ROOT / "THIRD_PARTY_NOTICES.md").read_text("utf-8")):
        stop(f"THIRD_PARTY_NOTICES.md does not name: {', '.join(forgotten)}.")
    documents(folder, components)
    if not WINDOWS:
        desktop(folder)
        libraries(folder)
    return folder, components


def documents(folder: Path, components: list[Any]) -> None:
    """The text for the user, the licence of the program, the notices, and the licence of each component."""
    for name in ("LICENSE", "THIRD_PARTY_NOTICES.md", f"packaging/{'windows' if WINDOWS else 'linux'}/README.txt"):
        shutil.copyfile(ROOT / name, folder / Path(name).name)
    shutil.copytree(ROOT / "licenses", folder / "licenses")
    for component in components:
        for text in component.texts:
            if text.parent != ROOT / "licenses":
                target = folder / (f"licenses/system/{component.project}.txt" if component.project else
                                   f"licenses/python/{component.name}/{text.name}")
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(text, target)


def desktop(folder: Path) -> None:
    """The files of the Linux menus, in the usual places below share, and the script that installs them."""
    given, share = ROOT / "packaging/linux", folder / "share"
    words = {"@VERSION@": re.sub(r"(a|b|rc)", r"~\1", VERSION), "@TYPE@": "development" if preview() else "stable",
             "@DATE@": datetime.fromtimestamp(moment(), UTC).date().isoformat()}
    for name, place in (("rux-netmap.desktop", "applications"), (f"{APPSTREAM}.metainfo.xml", "metainfo")):
        text = (given / name).read_text("utf-8")
        for word, value in words.items():
            text = text.replace(word, value)
        (share / place).mkdir(parents=True)
        (share / place / name).write_text(text, "utf-8")
    for size, picture in icons((ROOT / "src/ruxnetmap/data/rux.ico").read_bytes()):
        target = share / f"icons/hicolor/{size}x{size}/apps/rux-netmap.png"
        target.parent.mkdir(parents=True)
        target.write_bytes(picture)
    shutil.copyfile(given / "install.sh", folder / "install.sh")
    (folder / "install.sh").chmod(0o755)


def icons(data: bytes) -> list[tuple[int, bytes]]:
    """The PNG pictures of a Windows icon, with their size."""
    found = []
    for position in range(6, 6 + 16 * struct.unpack_from("<H", data, 4)[0], 16):
        width, length, start = struct.unpack_from("<B7xII", data, position)
        picture = data[start:start + length]
        if not picture.startswith(b"\x89PNG"):
            stop("The icon must only contain PNG pictures.")
        found.append((width or 256, picture))
    return found


def libraries(folder: Path) -> None:
    """Every library must be in the folder, or be one that each Linux with a graphical interface provides.

    The most recent glibc that one of them needs is written in the text for the user.
    """
    ours = folder / "_internal"
    versions: set[tuple[int, int]] = set()
    absent: set[str] = set()
    given = re.compile(r"lib(c|m|dl|rt|pthread|resolv|util|GL|GLX|EGL|OpenGL|GLdispatch|drm|xcb|wayland-\w+)\.so")
    for file in ours.rglob("*.so*"):
        versions.update((int(a), int(b)) for a, b in re.findall(rb"\0GLIBC_(\d+)\.(\d+)", file.read_bytes()))
        listed = run("/usr/bin/ldd", file, env={"LD_LIBRARY_PATH": str(ours), "LC_ALL": "C"})
        for name, place in re.findall(r"^\s*(\S+) => (.+?)(?: \(0x\w+\))?$", listed, re.M):
            if not place.startswith(f"{ours}/") and not given.match(name):
                absent.add(f"{name}, needed by {file.name}: {place}")
    if absent:
        stop("Libraries are missing in the folder:\n  " + "\n  ".join(sorted(absent)))
    readme = folder / "README.txt"
    readme.write_text(readme.read_text("utf-8").replace("@GLIBC@", "{}.{}".format(*max(versions))), "utf-8")


def try_programs(folder: Path) -> None:
    """Both programs must start from the folder, without the environment that built it."""
    from ruxnetmap.core.i18n import LANGUAGES

    line, window = (folder / f"{name}{SUFFIX}" for name in PROGRAMS)
    kept = ("SYSTEMROOT", "SYSTEMDRIVE", "WINDIR", "TEMP", "TMP", "COMSPEC", "LOCALAPPDATA", "USERPROFILE")
    with tempfile.TemporaryDirectory(prefix="rux-", ignore_cleanup_errors=True) as home:
        clean = {k: v for k, v in os.environ.items() if k.upper() in kept} | {
            "PATH": os.path.join(os.environ["SYSTEMROOT"], "System32") if WINDOWS else "/usr/bin:/bin",
            "HOME": home, "RUX_HOME": home, "RUX_LANG": "en", "QT_QPA_PLATFORM": "offscreen"}
        if run(line, "--version", env=clean, cwd=home).strip() != f"Rux-NetMap {VERSION}":
            stop("The command line does not give the expected version.")
        run(line, "--help", env=clean, cwd=home)
        answer = subprocess.run([line, "doctor", "--json"], env=clean, cwd=home, capture_output=True)
        checks = {c["id"]: c["state"] for c in json.loads(answer.stdout)["data"]["checks"]}
        if missing := [extra for extra in ("extra-gui", "extra-snmp") if checks[extra] != "works"]:
            stop(f"The command line does not find: {', '.join(missing)}.")
        for language in LANGUAGES:       # A missing translation would only stop the computers that use it.
            settings = clean | {"RUX_LANG": language}
            with subprocess.Popen([window], env=settings, cwd=home, stderr=subprocess.PIPE) as interface:
                try:
                    errors = interface.communicate(timeout=SECONDS)[1].decode(errors="replace")
                    stop(f"The interface ({language}) ended with the code {interface.returncode}.\n{errors}")
                except subprocess.TimeoutExpired:
                    interface.kill()
        log = Path(home, "logs/rux.log")
        if log.is_file() and "Unexpected error" in (text := log.read_text("utf-8")):
            stop(f"The interface wrote an error in its log.\n{text[-4000:]}")


# Archives. The same content always gives the same file: sorted names, one date, no owner.

def tar(output: IO[bytes], folder: Path, name: str) -> None:
    def neutral(info: tarfile.TarInfo) -> tarfile.TarInfo:
        info.uid = info.gid = 0
        info.uname = info.gname = ""
        info.mtime = moment()
        info.mode = 0o755 if info.isdir() or info.mode & 0o100 else 0o644
        return info

    with tarfile.open(fileobj=output, mode="w") as archive:
        for path in [folder, *sorted(folder.rglob("*"))]:
            archive.add(path, Path(name, path.relative_to(folder)).as_posix(), recursive=False, filter=neutral)


def pack(folder: Path) -> Path:
    """The portable archive, in the usual format of the system."""
    if not WINDOWS:
        output = DIST / f"{NAME}.tar.xz"
        with lzma.open(output, "wb", preset=9) as packed:
            tar(cast(IO[bytes], packed), folder, NAME)
        return output
    output = DIST / f"{NAME}.zip"
    with zipfile.ZipFile(output, "w") as archive:
        for path in sorted(p for p in folder.rglob("*") if p.is_file()):
            info = zipfile.ZipInfo(f"{NAME}/{path.relative_to(folder).as_posix()}", time.gmtime(moment())[:6])
            archive.writestr(info, path.read_bytes(), zipfile.ZIP_DEFLATED, 9)
    return output


def installer(folder: Path, sign: str) -> Path | None:
    """The installer of Windows, when Inno Setup is present."""
    places = [Path(os.environ[name], f"Inno Setup {number}/ISCC.exe") for number in (7, 6)
              for name in ("PROGRAMFILES", "PROGRAMFILES(X86)") if name in os.environ]
    compiler = shutil.which("ISCC") or next((p for p in places if p.is_file()), None)
    if compiler is None:
        print("Inno Setup is not installed, so there is no installer: https://jrsoftware.org/isdl.php")
        return None
    say("Installer")
    run(compiler, "/Q", f"/DVersion={VERSION}", f"/DNumbers={numbers()}", f"/DSource={folder}", f"/DOutput={DIST}",
        f"/DName={NAME}-setup", *([f"/Srux=$q{sign}$q $f", "/DSign=rux"] if sign else []),
        ROOT / "packaging/windows/rux-netmap.iss")
    return DIST / f"{NAME}-setup.exe"


# What accompanies the packages

def digest(path: Path) -> str:
    with path.open("rb") as file:
        return hashlib.file_digest(file, "sha256").hexdigest()


def write(path: Path, document: dict[str, Any]) -> Path:
    path.write_text(json.dumps(document, ensure_ascii=False, indent=1) + "\n", "utf-8", newline="\n")
    return path


def inventories(components: list[Any], wheel: Path | None) -> list[Path]:
    """One CycloneDX document for the portable folder, and one for the wheel when it is delivered."""
    import sbom

    subject = sbom.Component("Rux-NetMap", VERSION, "MIT", kind="application", url=PROJECT,
                             purl=f"pkg:github/rufusthedwarf/rux-netmap@v{VERSION}")
    written = [write(DIST / f"{NAME}.cdx.json", sbom.document(subject, components, moment()))]
    if wheel is not None:
        inside = sbom.data(zipfile.ZipFile(wheel).namelist())
        written.append(write(DIST / f"{wheel.stem}.cdx.json", sbom.document(subject, inside, moment())))
    return written


def provenance(packages: list[Path], began: str) -> Path:
    """Where the packages come from, as an in-toto statement with the predicate of SLSA. It is not signed."""
    commit = git("rev-parse", "HEAD").strip()
    changed = len(git("status", "--porcelain", "--untracked-files=all").splitlines())
    if changed:
        print(f"{changed} files differ from the last commit: these packages are only good for tests.")
    action = f"{PROJECT}/actions/runs/{os.environ['GITHUB_RUN_ID']}" if "GITHUB_RUN_ID" in os.environ else ""
    installed = sorted(f"pkg:pypi/{re.sub(r'[-_.]+', '-', d.name).lower()}@{d.version}"
                       for d in metadata.distributions() if d.name != "rux-netmap")
    return write(DIST / f"{NAME}.provenance.json", {
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{"name": p.name, "digest": {"sha256": digest(p)}} for p in packages],
        "predicateType": "https://slsa.dev/provenance/v1",
        "predicate": {
            "buildDefinition": {
                "buildType": f"{PROJECT}/blob/main/docs/PACKAGING.md",
                "externalParameters": {
                    "command": "python scripts/package.py", "version": VERSION, "system": SYSTEM},
                "internalParameters": {
                    "platform": platform.platform(), "source_date_epoch": moment(),
                    "files_different_from_commit": changed, "requirements_sha256": digest(LOCK)},
                "resolvedDependencies": [
                    {"uri": f"git+{PROJECT}", "digest": {"gitCommit": commit}} if commit else {"uri": PROJECT},
                    {"uri": f"pkg:generic/python@{platform.python_version()}"}, *({"uri": x} for x in installed)]},
            "runDetails": {
                "builder": {"id": "https://github.com/actions/runner" if action else f"{PROJECT}#local-computer"},
                "metadata": {"invocationId": action, "startedOn": began, "finishedOn": now()}}}})


# The whole work

def build(sign: str) -> None:
    tag = os.environ.get("GITHUB_REF_NAME") if os.environ.get("GITHUB_REF_TYPE") == "tag" else None
    if tag not in (None, f"v{VERSION}"):
        stop(f"The tag {tag} does not match the version {VERSION} of the sources.")
    began = now()
    for name in ("source", "sdist", "python", "pyinstaller", "folder"):
        shutil.rmtree(WORK / name, ignore_errors=True)
    DIST.mkdir(exist_ok=True)
    say("Wheel and source archive")
    wheel, archive = python_packages(WORK)
    say("Portable folder")
    folder, components = portable(wheel)
    if sign:
        for name in PROGRAMS:
            run(sign, folder / f"{name}{SUFFIX}")
    say("First start of both programs")
    try_programs(folder)
    say("Portable archive")
    packages = [pack(folder)]
    if WINDOWS:
        packages += filter(None, [installer(folder, sign)])
    else:
        packages += [Path(shutil.copy(p, DIST)) for p in (wheel, archive)]
    packages += inventories(components, None if WINDOWS else wheel)
    packages.append(provenance(packages, began))
    sums = "".join(f"{digest(p)}  {p.name}\n" for p in sorted(packages))
    (DIST / f"SHA256SUMS-{SYSTEM}.txt").write_text(sums, "ascii", newline="\n")
    say("Done")
    print(sums, end="")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--sign", metavar="PROGRAM", default="", help="signs the file whose path it receives")
    wanted = parser.parse_args().sign
    sign = shutil.which(wanted) or ""
    if wanted and not sign:
        stop(f"{wanted} was not found.")
    if Path(sys.prefix).resolve() == (WORK / "env").resolve():
        build(sign)
        return 0
    python = prepare()
    left = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME")}
    # A fixed seed gives the same bytecode, and a fixed date the same archives, at each build.
    settings = {"PYTHONHASHSEED": "0", "PYTHONUTF8": "1", "PYTHONNOUSERSITE": "1", "PYTHONDONTWRITEBYTECODE": "1",
                "SOURCE_DATE_EPOCH": str(moment()), "PYINSTALLER_CONFIG_DIR": str(WORK / "cache")}
    return subprocess.call([python, __file__, *sys.argv[1:]], env=left | settings)


if __name__ == "__main__":
    raise SystemExit(main())
