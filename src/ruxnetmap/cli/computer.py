"""This computer: what it can do for a scan or a diagnostic, and its network interfaces."""
from __future__ import annotations

import os
import platform
import re
import shutil
import sqlite3
import sys
from argparse import Namespace
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from importlib import metadata
from ipaddress import ip_address
from pathlib import Path
from typing import Any

from ruxnetmap import config
from ruxnetmap.capture import live
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Handler
from ruxnetmap.cli.console import Cell, Column
from ruxnetmap.cli.parser import Parser
from ruxnetmap.core import i18n, privileges
from ruxnetmap.core.errors import RuxError, ToolError
from ruxnetmap.core.i18n import N_, _, plural
from ruxnetmap.core.process import run_tool
from ruxnetmap.core.secrets import SecretStore
from ruxnetmap.core.words import volume
from ruxnetmap.diagnostics import throughput
from ruxnetmap.net.base import Interface
from ruxnetmap.scanners import nmap, scripts
from ruxnetmap.storage.database import check_file
from ruxnetmap.storage.workspace import DATABASE
from ruxnetmap.vuln.database import FILE, STALE_DAYS


class State(StrEnum):
    WORKS = "works"
    LIMITED = "limited"          # usable, with a reason and a consequence
    ABSENT = "absent"            # optional, and not installed
    PROBLEM = "problem"

    @property
    def cell(self) -> Cell:
        return {"works": Cell(_("Works"), "green"), "limited": Cell(_("Limited"), "yellow"),
                "absent": Cell(_("Absent")), "problem": Cell(_("Problem"), "red")}[self.value]


@dataclass(slots=True)
class Check:
    id: str
    title: str
    state: State
    result: str
    fix: str = ""
    data: dict[str, Any] = field(default_factory=dict)


# Programs

# What each extra needs: one package of each group.
EXTRAS = {"gui": (N_("Graphical interface"), (("PySide6-Essentials", "PySide6"),)),
          "snmp": (N_("Reading of the network equipment (SNMP)"), (("pysnmp",), ("cryptography",), ("keyring",)))}
ALLOW_ECHO = 'sudo sysctl -w net.ipv4.ping_group_range="0 2147483647"'
IPERF = "https://software.es.net/iperf/obtaining.html"


MANAGERS = {"apt": "sudo apt install", "dnf": "sudo dnf install", "pacman": "sudo pacman -S",
            "zypper": "sudo zypper install", "apk": "sudo apk add", "brew": "brew install"}
# The packages that have another name than their program.
PACKAGES = {"tshark": {"dnf": "wireshark-cli", "pacman": "wireshark-cli", "zypper": "wireshark",
                       "brew": "wireshark"}, "iperf3": {"zypper": "iperf"}}


def install(package: str, windows: str) -> str:
    """How to install a program here, with the package manager of this system."""
    if sys.platform == "win32":
        return _("Install it from {source}.", source=windows)
    for manager, command in MANAGERS.items():
        if shutil.which(manager):
            name = PACKAGES.get(package, {}).get(manager, package)
            return _("To install it: {command}", command=f"{command} {name}")
    return _("Install the package {name} of your system.", name=package)


def program_version(path: Path) -> str:
    try:
        result = run_tool([path, "--version"], timeout=10, max_output=1 << 18)
    except RuxError:
        return ""
    text = result.stdout.decode("utf-8", "replace") or result.stderr
    found = re.search(r"\d+\.\d+[\w.-]*", text)
    return found[0].rstrip(".") if found else ""


def _nmap(app: App) -> Iterator[Check]:
    title = "Nmap"
    info = nmap.detect()
    if info is None:
        yield Check("nmap", title, State.ABSENT,
                    _("Not installed. Rux-NetMap tests a short list of TCP ports itself, without identifying "
                      "versions or systems."), install("nmap", nmap.DOWNLOAD))
        return
    data = {"path": str(info.path), "version": info.version, "raw_packets": info.raw, "driver": info.driver}
    if info.problem:
        yield Check("nmap", title, State.PROBLEM, str(info.problem), install("nmap", nmap.DOWNLOAD), data)
        return
    known = nmap.catalogue(info)
    accepted, refused = scripts.verify(scripts.REVIEWED, known)
    data["scripts"] = accepted
    text = _("Version {version}, {path}, {driver}. {count} of the {total} reviewed scripts are usable.",
             version=info.version, path=info.path, driver=info.driver or "-", count=len(accepted),
             total=len(scripts.REVIEWED))
    yield Check("nmap", title, State.LIMITED if refused else State.WORKS, " ".join([text, *map(str, refused[:3])]),
                data=data)
    title = _("Raw packets for Nmap")
    if info.raw:
        yield Check("raw-packets", title, State.WORKS,
                    _("Available for the fast TCP scan, the UDP ports and the identification of systems."),
                    data={"available": True})
        return
    data = {"available": False, "elevation": str(info.elevate or "")}
    if sys.platform == "win32":
        driver = privileges.npcap()
        if driver is None:
            yield Check("raw-packets", title, State.LIMITED,
                        _("Npcap is not installed: UDP ports and system identification are skipped."),
                        _("Install it from {source}.", source="https://npcap.com"), data)
        else:
            yield Check("raw-packets", title, State.LIMITED,
                        _("{driver} only accepts administrators: UDP ports and system identification are skipped.",
                          driver=driver),
                        _("Start the terminal as administrator, or install Npcap again without this restriction."),
                        data)
        return
    yield Check("raw-packets", title, State.LIMITED,
                _("Not available to this user: UDP ports and system identification are skipped."),
                _("Add --elevate to a discovery, which asks for the rights for Nmap only.") if info.elevate else
                _("To give this right to Nmap: {command}. Every user of this computer then has it through Nmap.",
                  command=f"sudo setcap cap_net_raw+ep {info.path.resolve()}"), data)


def _capture() -> Check:
    title = _("Captures (dumpcap)")
    try:
        tool = live.detect()
    except ToolError:
        return Check("capture", title, State.ABSENT, _("Not installed. It records the traffic of an interface."),
                     install("tshark", "https://www.wireshark.org/download.html"))
    version = program_version(tool.path)
    about = f"{tool.name} {version}".strip()
    data = {"program": tool.name, "path": str(tool.path), "version": version, "allowed": tool.usable}
    if tool.problem is not None:
        return Check("capture", title, State.LIMITED, f"{about}, {tool.path}.", str(tool.problem), data)
    return Check("capture", title, State.WORKS, _("{name}, {path}. This user can capture.", name=about,
                                                  path=tool.path), data=data)


def _iperf() -> Check:
    title, tool = _("Throughput (iPerf3)"), throughput.detect()
    if tool is None:
        return Check("iperf3", title, State.ABSENT,
                     _("Not installed. It measures the throughput between two computers."),
                     # Its author only supports Linux, FreeBSD and macOS, and distributes no program.
                     _("Its author does not officially support Windows, and only names programs built by others: "
                       "{source}", source=IPERF) if sys.platform == "win32" else install("iperf3", IPERF))
    return Check("iperf3", title, State.WORKS, _("Version {version}, {path}.", version=tool, path=tool.path),
                 data={"path": str(tool.path), "version": str(tool)})


def _extras() -> Iterator[Check]:
    for name, (title, needed) in EXTRAS.items():
        found = {p: v for group in needed for p in group if (v := _package(p))}
        lacking = [group[0] for group in needed if not found.keys() & set(group)]
        text = ", ".join(f"{p} {v}" for p, v in found.items())
        fix = _("To install it: {command}", command=f'python -m pip install "rux-netmap[{name}]"')
        if not lacking:
            yield Check(f"extra-{name}", _(title), State.WORKS, f"{text}.", data=found)
        elif found:
            yield Check(f"extra-{name}", _(title), State.LIMITED, _("{found}. Missing: {names}.", found=text,
                                                                    names=", ".join(lacking)), fix, found)
        else:
            yield Check(f"extra-{name}", _(title), State.ABSENT,
                        _("Not installed. The command line does not need it.") if name == "gui" else
                        _("Not installed. The tables of the switches and of the routers are not read."), fix)
    if _package("keyring"):
        yield _passwords()


def _passwords() -> Check:
    title, store = _("Passwords of the SNMP accesses"), SecretStore("doctor")
    if store.notice is None:
        return Check("passwords", title, State.WORKS, _("Kept by: {store}.", store=store.place))
    return Check("passwords", title, State.LIMITED, str(store.notice),
                 _("Each discovery started from a terminal asks for them. A scheduled one cannot use them."))


def _package(name: str) -> str:
    try:
        return metadata.version(name)
    except metadata.PackageNotFoundError:
        return ""


# Network

def _interfaces(found: Iterable[Interface]) -> Check:
    title = _("Network interfaces")
    active = [i for i in found if i.up and i.addresses and i.kind != "loopback"]
    data = {"active": [i.name for i in active]}
    if not active:
        return Check("interfaces", title, State.PROBLEM, _("No interface is active with an address."),
                     _("Connect the cable or join the Wi-Fi network, then check: {command}",
                       command=f"{PROGRAM} diagnostics computer"), data)
    text = "; ".join(f"{i.title} {', '.join(str(a) for a in i.addresses if not a.ip.is_link_local) or '-'}"
                     for i in active)
    if not any(i.gateways for i in active):
        return Check("interfaces", title, State.LIMITED,
                     _("{names}. No gateway: only the local network can be reached.", names=text),
                     _("Check the DHCP server or the fixed configuration of this computer."), data)
    return Check("interfaces", title, State.WORKS, f"{text}.", data=data)


def _echo(app: App) -> Check:
    """The real function is tested on the loopback address, so nothing leaves this computer."""
    title = _("Echo requests (ICMP)")
    try:
        answer = app.net.echo(ip_address("127.0.0.1"), 1000)
    except OSError as exc:
        return Check("icmp", title, State.PROBLEM,
                     _("Refused by the system ({reason}). Discovery relies on ARP and TCP only.",
                       reason=exc.strerror or exc),
                     _("To allow them: {command}", command=ALLOW_ECHO) if sys.platform.startswith("linux") else "")
    if answer is None:
        return Check("icmp", title, State.LIMITED,
                     _("Accepted by the system, but this computer does not answer itself: a local firewall ignores "
                       "them."),
                     _("Allow the ICMP echo in the firewall of this computer."))
    return Check("icmp", title, State.WORKS, _("Available to this user."))


def _arp(app: App) -> Check:
    title = _("Address resolution (ARP)")
    if app.net.resolves_directly:
        return Check("arp", title, State.WORKS, _("Direct requests. Addresses used twice are detected."),
                     data={"direct": True})
    return Check("arp", title, State.LIMITED,
                 _("Through the tables of the system: slower, and addresses used twice are not detected."),
                 _("Direct requests need administrator rights. Discovery works without them."), {"direct": False})


# Data. Everything is opened read only: this command never changes anything.

def _folder() -> Check:
    title, path = _("Data directory"), config.data_dir()
    near = next((p for p in (path, *path.parents) if p.exists()), path)
    data: dict[str, Any] = {"path": str(path), "exists": path.exists()}
    if not os.access(near, os.W_OK):
        return Check("data", title, State.PROBLEM, _("{path} is not writable.", path=path),
                     _("Correct the rights, or choose another folder with the variable RUX_HOME."), data)
    data["free_bytes"] = shutil.disk_usage(near).free
    text = _("{path}, {free} free.", path=path, free=volume(data["free_bytes"]))
    if not path.exists():
        text += " " + _("It is created with the first workspace.")
    if data["free_bytes"] < 1 << 30:
        return Check("data", title, State.LIMITED, text, _("Free some space: the vulnerability data needs 1 GB."),
                     data)
    return Check("data", title, State.WORKS, text, data=data)


def _workspaces(app: App) -> Check:
    title = _("Workspaces")
    found = app.stores.all()
    damaged: dict[str, str] = {}
    for item in found:
        try:
            check_file(item.path / DATABASE)
        except RuxError as exc:
            damaged[item.id] = str(exc)
    data = {"count": len(found), "damaged": damaged}
    if damaged:
        return Check("workspaces", title, State.PROBLEM, " ".join(f"{k}: {v}" for k, v in damaged.items()),
                     _("Create it again from a backup: {command}", command=f"{PROGRAM} workspace restore FILE"),
                     data)
    if not found:
        return Check("workspaces", title, State.LIMITED, _("None yet. A discovery needs one."),
                     _("To create one: {command}",
                       command=f"{PROGRAM} workspace create Office --scope 192.168.1.0/24"), data)
    return Check("workspaces", title, State.WORKS, plural(
        len(found), "{count} workspace, its database is sound.", "{count} workspaces, their databases are sound."),
        data=data)


def _vulnerabilities() -> Check:
    title, path = _("Vulnerability data"), config.data_dir() / FILE
    published = ""
    if path.is_file():
        try:
            db = sqlite3.connect(f"file:{path.as_posix()}?mode=ro", uri=True, timeout=5)
            try:
                published = db.execute("SELECT max(published) FROM feeds WHERE kind = 'nvd'").fetchone()[0] or ""
            finally:
                db.close()
        except sqlite3.Error as exc:
            return Check("vulnerabilities", title, State.PROBLEM, _("{path} cannot be read ({error}).", path=path,
                                                                    error=exc),
                         _("Delete this file, then download the data again: {command}",
                           command=f"{PROGRAM} vulnerabilities update"))
    if not published:
        return Check("vulnerabilities", title, State.ABSENT,
                     _("Not downloaded. The versions found are not compared with the known vulnerabilities."),
                     _("To download it: {command}", command=f"{PROGRAM} vulnerabilities update"))
    age = _days(published)
    data = {"published": published, "age_days": age}
    text = plural(age, "Published {count} day ago.", "Published {count} days ago.")
    if age > STALE_DAYS:
        return Check("vulnerabilities", title, State.LIMITED, text, _("To refresh it: {command}",
                                                                      command=f"{PROGRAM} vulnerabilities update"),
                     data)
    return Check("vulnerabilities", title, State.WORKS, text, data=data)


def _days(published: str) -> int:
    from datetime import UTC, datetime

    from ruxnetmap.core.text import parse_iso
    return max(0, (datetime.now(UTC) - parse_iso(published)).days)


def _terminal(app: App) -> Check:
    sheet, code = app.console.out, i18n.language()
    data = {"language": code, "encoding": sheet.encoding, "columns": sheet.width}
    text = _("{language}. Output in {encoding}.", language=i18n.LANGUAGES[code], encoding=sheet.encoding.upper())
    wanted = os.environ.get("RUX_LANG", "")
    if wanted and wanted.lower()[:2] != code:
        return Check("language", _("Language"), State.LIMITED,
                     _("RUX_LANG asks for {name}, which is not available. {text}", name=wanted, text=text),
                     _("Available languages: {names}.", names=", ".join(i18n.LANGUAGES)), data)
    if "utf" not in sheet.encoding:
        return Check("language", _("Language"), State.LIMITED,
                     _("{text} Some characters are simplified.", text=text), _("Use a terminal in UTF-8."), data)
    return Check("language", _("Language"), State.WORKS, text, data=data)


# Commands

def doctor(parser: Parser) -> Handler:
    parser.about(_("Checks what this computer can do, and says how to correct the rest. Nothing is changed, and no "
                   "packet leaves this computer.\n\nThe exit code is 1 when a problem prevents the normal work. "
                   "What is limited or absent is not a problem."), "", "--json")
    return _doctor


def _doctor(app: App, _options: Namespace) -> Answer:
    out = app.console.out
    versions = {"application": config.VERSION, "python": platform.python_version(),
                "sqlite": sqlite3.sqlite_version, "system": f"{platform.system()} {platform.release()}",
                "machine": platform.machine()}
    out.line(Cell(f"{config.APP} {config.VERSION}", "bold"))
    out.line("Python {python}, SQLite {sqlite}, {system}, {machine}".format(**versions))
    checks: list[Check] = []

    def network() -> Iterator[Check]:
        try:
            yield _interfaces(app.net.interfaces())
            yield _echo(app)
            yield _arp(app)
        except (CommandError, OSError) as exc:
            yield Check("network", _("Network functions"), State.PROBLEM, str(exc))

    def tools() -> Iterator[Check]:
        yield from _nmap(app)
        yield _capture()
        yield _iperf()

    def data() -> Iterator[Check]:
        yield _folder()
        yield _workspaces(app)
        yield _vulnerabilities()
        yield _terminal(app)

    for title, found in ((_("Network"), network()), (_("Programs"), tools()), (_("Python extras"), _extras()),
                         (_("Data"), data())):
        out.heading(title)
        for check in found:
            checks.append(check)
            _show(app, check)
    problems = sum(c.state is State.PROBLEM for c in checks)
    out.line()
    out.line(plural(problems, "{count} problem to correct.", "{count} problems to correct.") if problems else
             _("Nothing prevents the normal work."))
    return Answer({"versions": versions, "checks": [
        {"id": c.id, "title": c.title, "state": str(c.state), "result": c.result, "fix": c.fix or None,
         "details": c.data} for c in checks]}, Code.ATTENTION if problems else Code.OK)


def _show(app: App, check: Check) -> None:
    out = app.console.out
    left = max(len(s.cell.text) for s in State) + 2
    out.item(check.state.cell, left, f"{check.title}: {check.result}", 2)
    if check.fix:
        out.line(check.fix, left + 2)


def interfaces(parser: Parser) -> Handler:
    parser.option("--all", action="store_true", help=_("also show the ones without address or not connected"))
    parser.about(_("Lists the network interfaces of this computer. Nothing is sent."), "", "--all")
    return _interfaces_command


def _interfaces_command(app: App, options: Namespace) -> Answer:
    found = app.net.interfaces()
    shown = [i for i in found if options.all or (i.up and i.addresses and i.kind != "loopback")]
    kinds = {"ethernet": _("Ethernet"), "wifi": _("Wi-Fi"), "virtual": _("Virtual"), "tunnel": _("Tunnel"),
             "loopback": _("Loopback"), "other": _("Other")}
    app.console.out.table(
        (Column(_("Interface")), Column(_("Kind"), rank=2), Column(_("State"), rank=4), Column(_("Addresses")),
         Column(_("Gateway"), rank=1), Column(_("DNS servers"), rank=3), Column(_("Hardware address"), rank=5),
         Column(_("MTU"), right=True, rank=7), Column(_("Speed"), right=True, rank=6)),
        [(i.title, kinds.get(i.kind, i.kind), _("Connected") if i.up else _("Not connected"),
          ", ".join(map(str, i.addresses)), ", ".join(map(str, i.gateways)), ", ".join(map(str, i.dns)),
          i.mac or "", str(i.mtu or ""), _("{speed} Mbit/s", speed=i.speed_mbps) if i.speed_mbps else "")
         for i in shown])
    if hidden := len(found) - len(shown):
        app.console.tell(plural(hidden, "{count} interface has no address or is not connected.",
                                "{count} interfaces have no address or are not connected."))
        app.console.tell(_("To see everything: {command}", command=f"{PROGRAM} interfaces --all"))
    return Answer({"interfaces": [
        {"index": i.index, "name": i.name, "title": i.title, "kind": i.kind, "up": i.up, "mac": i.mac,
         "addresses": [str(a) for a in i.addresses], "gateways": [str(g) for g in i.gateways],
         "dns": [str(d) for d in i.dns], "mtu": i.mtu or None, "speed_mbps": i.speed_mbps} for i in found]})
