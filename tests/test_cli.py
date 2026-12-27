"""The command line: what is typed, what is displayed, what is refused, and the exit code of each outcome.

The network is in memory. Only the tests named "real" start another process, and they stay on this computer.
"""
from __future__ import annotations

import ctypes
import errno
import io
import json
import os
import re
import shlex
import signal
import socket
import sqlite3
import subprocess
import sys
import threading
import time
from datetime import UTC, datetime, timedelta
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace
from typing import ClassVar

import pytest

import packets as P
from fakes import ETH, IP, FakeNet
from ruxnetmap.capture import live
from ruxnetmap.cli import app as application
from ruxnetmap.cli import console, exchange, vulnerabilities, words
from ruxnetmap.cli.console import Cell, Column, Sheet, arrange, shorten, width_of
from ruxnetmap.cli.main import ROOT, Command, declare, find, main
from ruxnetmap.cli.parser import Parser, protect, shared
from ruxnetmap.core import secrets
from ruxnetmap.core.errors import StorageError, ToolError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.text import iso
from ruxnetmap.diagnostics import throughput
from ruxnetmap.diagnostics.model import Step, Verdict
from ruxnetmap.discovery import snmp
from ruxnetmap.discovery.names import Answer
from ruxnetmap.engine import demo
from ruxnetmap.engine.digest import digest
from ruxnetmap.engine.prepare import prepare
from ruxnetmap.engine.profiles import PROFILES, Custom
from ruxnetmap.monitoring import checks, watch
from ruxnetmap.monitoring.store import Monitors, Sample
from ruxnetmap.net.base import Echo, Route
from ruxnetmap.scanners import nmap
from ruxnetmap.scanners.nmap import NmapInfo
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import DATABASE, Workspaces
from ruxnetmap.vuln.database import VulnDB
from ruxnetmap.vuln.feeds import sources
from scenario import Timeline

ROUTER, NAS, PRINTER, SERVER = "48:8F:5A:00:00:01", "00:11:32:AA:BB:CC", "00:80:77:00:00:20", "00:50:B6:00:00:10"
POSIX = pytest.mark.skipif(sys.platform == "win32", reason="needs the signals and the pipes of POSIX")


class Cli:
    """One command after the other, in this process."""

    def __init__(self, capsys):
        self.capsys, self.out, self.err = capsys, "", ""

    def __call__(self, *line, code=0):
        """Without a code, any result is accepted."""
        found = main([str(w) for w in line])
        self.out, self.err = self.capsys.readouterr()
        assert code is None or found == code, f"{found}\n{self.out}\n{self.err}"
        return self.out

    def json(self, *line, code=0):
        """The data of a command that succeeds, or the whole document with another code."""
        document = json.loads(self(*line, "--json", code=code))
        assert code in (None, document["exit_code"]) and document["schema"] == 1
        return document if code else document["data"]


@pytest.fixture
def cli(capsys):
    return Cli(capsys)


@pytest.fixture
def net(monkeypatch):
    """A small network in memory. The probes that open their own sockets are replaced, and none may leave."""
    left, connect = [], socket.socket.connect

    def guarded(sock, address):
        if isinstance(address, tuple) and not str(address[0]).startswith("127."):
            left.append(address)
            raise OSError(errno.ENETUNREACH, "Network is unreachable")
        return connect(sock, address)
    monkeypatch.setattr(socket.socket, "connect", guarded)
    found = FakeNet()
    found.macs = {"192.168.42.1": ROUTER, "192.168.42.9": NAS, "192.168.42.66": PRINTER}
    found.echoes = {"192.168.42.1": 0.4, "192.168.42.9": 0.9, "127.0.0.1": 0.1}
    monkeypatch.setattr(application, "native_backend", lambda: found)
    monkeypatch.setattr(nmap, "detect", lambda path=None: None)
    for name in ("multicast.usable", "names.netbios", "names.reverse", "services.scan", "services.identify"):
        monkeypatch.setattr(f"ruxnetmap.discovery.{name}", lambda *_: False)
    yield found
    assert not left


@pytest.fixture
def office(cli):
    """A workspace created by the command itself, with its perimeter."""
    cli("workspace", "create", "Office", "--scope", "192.168.42.0/24")
    return cli


@pytest.fixture
def site(cli):
    """A workspace with two runs: a web server appears, a printer disappears, a version changes."""
    ws = Workspaces().create("Site", scope=[ScopeEntry.parse("192.168.42.0/24", label="Desks")])
    t = Timeline(ws)

    def nas(version):
        return t.host("192.168.42.9", NAS, "nas-01.example.net", type__hint="x", services=[
            t.tcp(22, "ssh", "OpenSSH", version), t.tcp(23, "telnet"), t.tcp(445, "microsoft-ds", score=25)])
    digest(ws, t.run(t.host("192.168.42.1", ROUTER, "gw.example.net"), nas("8.2p1"),
                     t.host("192.168.42.20", PRINTER, "printer-2f")).run_id)
    digest(ws, t.run(t.host("192.168.42.1", ROUTER, "gw.example.net"), nas("9.6p1"),
                     t.host("192.168.42.30", SERVER, "web-01.example.net",
                            services=[t.tcp(80, "http", "nginx", "1.24.0")]),
                     vantage="192.168.42.100/24").run_id)
    cli.names = {d.name: d.id for d in ws.inventory.devices()}
    ws.close()
    return cli


# Help and writing

def commands(node=ROOT, path=()):
    for member in node.members:
        if isinstance(member, Command):
            yield (*path, member.name)
        else:
            yield from commands(member, (*path, member.name))


EVERY = list(commands())


@pytest.mark.parametrize("line", EVERY, ids=" ".join)
def test_every_command_explains_itself_with_an_example(cli, line):
    text = cli(*line, "--help")
    name = " ".join(("ruxnetmap", *line))
    assert text.startswith(f"Usage: {name}") and f"\n  {name}" in text.partition("Examples:")[2]
    options = [x for x in text.partition("Global options:")[0].splitlines() if x.startswith("  -")]
    assert all(re.match(r"  -.+?(  \S|$)", x) for x in options)
    assert not re.search(r"\w-$", text, re.M)      # A value such as false-positive is never cut.
    # The rules of the texts: no typographic dash, no exclamation mark, no emoji, readable on 100 columns.
    assert not re.search("[\u2012-\u2015!\u2600-\u27bf\U0001f000-\U0001faff]", text)
    assert max(map(len, text.splitlines())) <= 100 or "[" in text


def test_the_general_help_lists_every_command_by_theme(cli):
    text = cli()
    assert all(re.search(rf"^  {m.name} +\S", text, re.M) for m in ROOT.members)
    assert cli("help", "device") == cli("device", "--help") == cli("--help", "device")
    assert "suggestions" in cli.out and "Without a command" in cli("runs", "--help")


@pytest.mark.parametrize(("line", "said"), [
    (["inventroy"], "Did you mean ruxnetmap inventory?"), (["device", "sohw", "x"], "ruxnetmap device show"),
    (["workspace", "scope", "ad"], "ruxnetmap workspace scope add"), (["inventory", "--srot", "name"], "--sort"),
    (["--colour", "never", "doctor"], "--color"),
    (["discover", "--profile", "deep"], "passive, quick, standard"),
    (["discover", "--rate"], "--rate needs a value"), (["discover", "--rate", "9999"], "between 1 and 2000"),
    (["device"], "ruxnetmap device --help"), (["policy", "add"], "Something is missing"),
    (["diagnostics", "results", "abc"], "is not a number"), (["discover", "--yes=1"], "does not take a value"),
    (["inventory", "--lang", "de"], "en, fr"),
    (["diagnostics", "ping", "x", "--no-save"], "ruxnetmap diagnostics ping --help"),
    # A command of a group, another usual name, and a word that only looks like one of them.
    (["ping", "192.168.42.1"], "ruxnetmap diagnostics ping?"), (["scope", "add"], "ruxnetmap workspace scope?"),
    (["devices"], "ruxnetmap inventory?"), (["show", "nas"], "ruxnetmap --help"),
    (["lldp"], "ruxnetmap capture switch?"), (["maintenance"], "ruxnetmap monitor maintenance?"),
    (["banana"], "ruxnetmap --help"),
    (["throughput", "tset", "x"], "ruxnetmap throughput test")])
def test_a_wrong_request_is_explained_and_corrected(cli, line, said):
    cli(*line, code=2)
    assert said in cli.err and not cli.out and "Traceback" not in cli.err


def test_the_word_after_a_group_can_be_a_shortcut():
    assert find(["runs"])[1:] == ("ruxnetmap runs list", [])
    assert find(["runs", "--limit", "5"])[1:] == ("ruxnetmap runs list", ["--limit", "5"])
    assert find(["runs", "5"])[1:] == ("ruxnetmap runs show", ["5"])
    assert find(["device", "nas-01", "--evidence"])[1:] == ("ruxnetmap device show", ["nas-01", "--evidence"])
    line = ["192.168.42.9", "--seconds", "5"]      # The value of the option is not a second name.
    assert find(["throughput", *line])[1:] == ("ruxnetmap throughput test", line)
    assert find(["scan", "x"])[1:] == ("ruxnetmap discover", ["x"])


def understood(line):
    """Read a line as the program does, without starting its command."""
    options, rest = shared(protect(shlex.split(line)))
    if not options.help and not options.version:
        node, path, rest = find(rest)
        parser = Parser(path)
        declare(node, parser)
        parser.read(rest, options)


@pytest.mark.parametrize("line", EVERY, ids=" ".join)
def test_every_example_of_the_help_is_accepted(cli, line):
    examples = [x.strip() for x in cli(*line, "--help").partition("Examples:")[2].splitlines() if x.strip()]
    for example in examples:
        understood(re.split(" [<>|] ", example)[0].removeprefix("ruxnetmap"))


COMMANDS = re.compile(r"^(?:\$ |sudo python3 lab/lab\.py run python3 -m |rux/bin/|\.\\)?ruxnetmap(?:\.exe)?\b(.*)$",
                      re.M)
PAGES = [Path(__file__).parents[1] / "README.md", *sorted((Path(__file__).parents[1] / "docs").glob("*.md"))]


@pytest.mark.parametrize("file", PAGES, ids=lambda p: p.stem)
def test_every_command_of_the_documentation_is_accepted(file):
    """The ones of a block are complete. The ones quoted in a sentence can leave out what they need."""
    text = file.read_text("utf-8")
    for line in COMMANDS.findall(text):
        understood(re.split(r" [<>|] |;| 2>", line)[0].replace('"$env:LOCALAPPDATA', '"'))
    for line in re.findall(r"`ruxnetmap\b([^`]*)`", text):
        try:
            understood("" if "COMMAND" in line else line)
        except application.CommandError as exc:
            assert exc.message.text.startswith("Something is missing"), line


def test_every_option_explains_itself(cli):
    for line in EVERY:
        node, path, _rest = find(line)
        parser = Parser(path)
        declare(node, parser)
        assert all(a.help and a.help.strip() for a in parser._actions), line


# JSON and exit codes

@pytest.mark.parametrize(("line", "code", "status"), [
    (["workspace"], 0, "ok"), (["inventory"], 2, "error"), (["nothing"], 2, "error"), ([], 2, "error"),
    (["discover", "--rate", "x"], 2, "error"), (["--version"], 0, "ok")])
def test_json_is_one_document_whatever_happens(cli, line, code, status):
    document = json.loads(cli(*line, "--json", code=code))
    assert document["status"] == status and (document["error"] is None) is (code == 0)
    assert list(document) == ["schema", "generator", "command", "status", "exit_code", "workspace", "data",
                              "notices", "error"]
    if code:
        assert document["error"]["message"] and "Traceback" not in cli.err


REFUSED = [
    ["capture", "record"], ["capture", "analyse", "none.pcap"], ["capture", "show", "last"],
    ["capture", "delete", "x"], ["monitor", "run"], ["monitor", "check"], ["monitor", "trend", "1"],
    ["monitor", "add", "x"], ["monitor", "maintenance", "add"], ["throughput", "192.168.42.9"], ["report"],
    ["throughput", "serve"], ["snmp", "add"], ["snmp", "change", "x"], ["snmp", "remove", "x"], ["runs", "3"],
    ["workspace", "use", "x"],
    ["topology", "unlink"], ["import", "none.xml"], ["discover", "@none.txt"], ["diagnostics", "results", "4"]]


@pytest.mark.parametrize("line", REFUSED, ids=" ".join)
def test_a_command_that_fails_still_gives_one_valid_document(office, net, line):
    document = json.loads(office(*line, "--json", code=None))
    assert document["exit_code"] in (2, 3, 5) and document["error"]["message"] and document["data"] is None
    assert document["status"] in ("error", "refused", "unavailable") and "Traceback" not in office.err


@pytest.mark.parametrize("line", [
    ["inventory"], ["device", "nas"], ["findings"], ["policy"], ["history"], ["compare"], ["runs"], ["topology"],
    ["capture"], ["capture", "record", "--interface", "eth-test", "--duration", "60s", "--size", "5"], ["monitor"],
    ["monitor", "add", "192.168.42.9"], ["monitor", "run"], ["monitor", "check"], ["monitor", "alerts"],
    ["monitor", "trend", "1"], ["monitor", "maintenance"], ["snmp"], ["snmp", "add", "Core", "192.168.42.1"],
    ["discover"], ["report", "-o", "x.html"], ["export", "x.json"], ["import", __file__], ["workspace", "show"],
    ["workspace", "scope"], ["workspace", "set"], ["workspace", "backup"], ["diagnostics", "results"],
], ids=" ".join)
def test_without_a_workspace_the_first_step_is_proposed(cli, net, line):
    cli(*line, code=2)
    assert "There is no workspace yet." in cli.err and not cli.out
    assert "ruxnetmap workspace create Office --scope 192.168.42.0/24" in cli.err


OLDER = """DROP TABLE samples; DROP TABLE alerts; DROP TABLE monitors; DROP TABLE maintenance;
CREATE TABLE monitors (id INTEGER PRIMARY KEY, target TEXT NOT NULL, period_s INTEGER, enabled INTEGER, state TEXT);
CREATE TABLE maintenance (id INTEGER PRIMARY KEY, start TEXT NOT NULL, end TEXT NOT NULL, target TEXT, note TEXT)"""


def test_a_workspace_with_an_older_structure_is_explained(site, net):
    """The number of the structure stayed the same while the monitoring was completed."""
    with sqlite3.connect(next(Workspaces().root.iterdir()) / DATABASE) as db:
        db.executescript(OLDER)
    for line in (["monitor", "add", "192.168.42.9"], ["monitor", "maintenance"], ["monitor", "alerts"]):
        site(*line, code=2)
        assert "created by a test version of Rux-NetMap" in site.err, site.err
        assert "ruxnetmap export inventory.json" in site.err and "Traceback" not in site.err
    assert len(site.json("inventory")["devices"]) == 4      # The rest of this workspace is still readable.


def test_the_global_options_are_accepted_anywhere(site):
    expected = site("inventory", "--json", "-q")
    assert site("--json", "-q", "inventory") == expected and not site.err
    assert site("-q", "inventory") and not site.err


def test_a_defect_is_logged_and_told_in_one_sentence(cli, monkeypatch, private_home):
    monkeypatch.setattr(Workspaces, "all", lambda _: 1 / 0)
    cli("workspace", code=70)
    log = private_home / "logs" / "rux.log"
    assert "Traceback" not in cli.err and str(log) in cli.err and len(cli.err.splitlines()) == 1
    assert "ZeroDivisionError" in log.read_text("utf-8")
    document = cli.json("workspace", code=70)
    assert document["status"] == "defect"


# Terminal

ROWS = [("192.168.42.10", "a-very-long-name.example.net", "22, 80, 443, 8080, 8443", "Observed"),
        ("2001:db8:1234:5678:9abc:def0:1234:5678", "nas", "22", "Not observed")]
COLUMNS = (Column("Address"), Column("Name", least=8, rank=2), Column("Ports", least=8, rank=1, listed=True),
           Column("Presence"))


@pytest.mark.parametrize("width", [20, 60, 70, 80, 100, None])
def test_a_narrow_terminal_never_cuts_an_address(width):
    kept = arrange(COLUMNS, ROWS, width)
    assert kept[0] == 38 and kept[3] == 12
    if width and width >= 60:
        assert sum(kept.values()) + 2 * (len(kept) - 1) <= width
    if width is None or width == 100:
        assert len(kept) == 4


def test_a_folded_column_keeps_everything(terminal, monkeypatch):
    monkeypatch.setenv("COLUMNS", "44")
    columns = (Column("Value", least=10, whole=True), Column("Source", rank=1), Column("Seen", rank=2))
    text = "Subject CN=web-01.example.net, issued by the authority of the company"
    assert Sheet(terminal, "never").table(columns, [(text, "tls, certificate", "2026-12-26")]) == ["Seen"]
    lines = terminal.getvalue().splitlines()
    assert max(map(len, lines)) <= 44 and " ".join(x[:26].strip() for x in lines[1:]) == text
    assert lines[1].endswith("tls, certificate") and "CN=web-01.example.net," in lines[2]


def test_texts_are_shortened_without_changing_their_meaning():
    assert shorten("22, 80, 443, 8080, 8443", 14, listed=True) == "22, 80, 443 +2"
    assert shorten("workstation", 6) == "works…" and shorten("workstation", 6, mark="...") == "wor..."
    assert width_of("日本") == 4 and width_of("e\u0301") == 1 and width_of(shorten("日本語日本語", 7)) <= 7


class Terminal(io.StringIO):
    encoding = "utf-8"

    def isatty(self):
        return True


@pytest.fixture
def terminal(monkeypatch):
    for name in ("NO_COLOR", "TERM", "COLUMNS"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setattr(console, "_understands_colours", lambda _: True)
    return Terminal()


def test_a_colour_only_repeats_a_word(terminal, monkeypatch):
    def written(color):
        terminal.seek(0)
        terminal.truncate()
        Sheet(terminal, color).table((Column("Name"), Column("Risk")), [("nas", Cell("High", "red"))])
        return terminal.getvalue()
    painted, plain = written("auto"), written("never")
    assert "\x1b[31mHigh\x1b[0m" in painted and re.sub(r"\x1b\[[\d;]*m", "", painted) == plain
    monkeypatch.setenv("NO_COLOR", "1")
    assert written("auto") == plain and written("always") == painted
    assert not Sheet(io.StringIO(), "auto").color


def test_a_windows_console_is_asked_to_interpret_the_colours(monkeypatch):
    calls = []

    def read(handle, mode):
        mode._obj.value = 3
        return 1
    kernel = SimpleNamespace(GetConsoleMode=read, SetConsoleMode=lambda handle, mode: calls.append(mode) or 1)
    monkeypatch.setattr(ctypes, "windll", SimpleNamespace(kernel32=kernel), raising=False)
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(get_osfhandle=lambda number: 7))
    monkeypatch.setattr(sys, "platform", "win32")
    monkeypatch.setattr(Terminal, "fileno", lambda _: 1, raising=False)
    monkeypatch.setenv("COLUMNS", "80")
    for name in ("NO_COLOR", "TERM"):
        monkeypatch.delenv(name, raising=False)
    sheet = Sheet(Terminal())
    assert sheet.color and calls == [7] and sheet.width == 79      # The last column would start a new line.
    kernel.GetConsoleMode = lambda handle, mode: 0
    assert not Sheet(Terminal()).color


def test_a_table_is_complete_when_a_program_reads_it(terminal, monkeypatch):
    file = io.StringIO()
    assert Sheet(file).table(COLUMNS, ROWS) == [] and "8080, 8443" in file.getvalue()
    monkeypatch.setenv("COLUMNS", "64")
    assert Sheet(file).table(COLUMNS, ROWS) == ["Name"]
    lines = file.getvalue().splitlines()[-2:]
    assert lines[0].startswith("192.168.42.10  ") and lines[0].index("Observed") == lines[1].index("Not observed")


def test_a_column_without_room_is_named(cli, net, monkeypatch):
    monkeypatch.setenv("COLUMNS", "60")
    cli("interfaces")
    assert "No room for: " in cli.err and "Hardware address" in cli.err.partition("No room for: ")[2]
    assert not json.loads(cli("interfaces", "--json"))["notices"] and "No room for" not in cli.err
    monkeypatch.setenv("COLUMNS", "200")
    cli("interfaces")
    assert "No room for" not in cli.err


def test_a_text_cannot_give_orders_to_the_terminal(terminal):
    sheet = Sheet(terminal, "always")
    sheet.table((Column("Name"),), [("printer\x1b]0;owned\x07\x9b2J",)])
    sheet.line("file\x1b[2Jname\r")
    assert re.sub(r"\x1b\[[\d;]*m", "", terminal.getvalue()) == "Name\nprinter]0;owned2J\nfile[2Jname\n"


def test_the_progress_line_leaves_nothing_on_the_screen(terminal, monkeypatch):
    monkeypatch.setattr(console, "REFRESH", 0)
    monkeypatch.setattr(sys, "stderr", terminal)
    monkeypatch.setattr(sys, "stdout", io.StringIO())
    monkeypatch.setenv("COLUMNS", "40")
    view = console.Console(color="never")
    view.progress("Device discovery", "12 devices, 192.168.42.200", 0.25)
    view.progress("Names", fraction=0.5)
    view.out.line("result")
    lines = terminal.getvalue().split("\r")
    assert lines[1].startswith(" 25 %  Device discovery") and width_of(lines[1]) < 40
    assert lines[2].rstrip() == " 50 %  Names" and len(lines[2]) >= len(lines[1])
    assert not lines[3].strip() and lines[4] == "" and sys.stdout.getvalue() == "result\n"


LONG = ".".join(("a" * 63, "b" * 63, "c" * 63, "example.net"))
READING = [
    ["workspace"], ["workspace", "show"], ["workspace", "scope"], ["workspace", "set"], ["runs"], ["runs", "last"],
    ["inventory"], ["inventory", "--services", "--all"], ["device", "192.168.42.9", "--evidence"], ["topology"],
    ["history"], ["compare"], ["findings"], ["policy"], ["snmp"], ["capture"], ["monitor"], ["monitor", "alerts"],
    ["monitor", "maintenance"], ["diagnostics"], ["interfaces"], ["discover", "--list-scripts"]]


@pytest.fixture
def hostile(cli, net):
    """Names that try to command the terminal, that have no end, or that use two places for each character."""
    ws = Workspaces().create("Site \x1b[2J", scope=[ScopeEntry.parse("192.168.42.0/24", label="Büro \x07 " * 3)])
    t = Timeline(ws)
    for port in (80, 81):
        digest(ws, t.run(
            t.host("192.168.42.9", NAS, LONG, services=[
                t.tcp(22, "ssh", "OpenSSH" * 9, "9" * 40), t.tcp(23, "telnet"),
                t.tcp(port, "http", "日本語" * 20)]),
            t.host("192.168.42.10", PRINTER, "name\x1b]0;owned\x07\u202e", os="Ünïcode " * 30),
            t.host("192.168.42.11", None, "日本語" * 25)).run_id)
    ws.close()
    cli("policy", "add", "No Telnet", "--kind", "forbidden", "--services", "service:telnet")
    cli("snmp", "add", "Core \x1b[31m", "192.168.42.1", "--user", "reader", code=None)
    cli("monitor", "add", "192.168.42.9")
    return cli


@pytest.mark.parametrize("width", [60, 100])
def test_hostile_names_neither_command_the_terminal_nor_break_the_tables(hostile, monkeypatch, width):
    monkeypatch.setenv("COLUMNS", str(width))
    for line in READING:
        for text in (hostile(*line), hostile.err):
            assert not re.search("[\x00-\x09\x0b-\x1f\x7f-\x9f\u202a-\u202e]", text), line
            # Only what cannot be cut is wider: a name in one word, the folder of a workspace, a command to copy.
            wide = [x for x in text.splitlines() if width_of(x) > width]
            assert all(re.search(r"\S{30}|ruxnetmap ", x) for x in wide), (line, wide)


def test_an_output_without_utf8_stays_readable(site):
    narrow = {"PYTHONIOENCODING": "ascii", "PYTHONUTF8": "0"}
    done = real("inventory", "--columns", "address,name", env=narrow)
    assert done.returncode == 0 and "nas-01" in done.stdout
    site("device", "set", "nas-01", "alias=Büro Œuvre 日本")
    done = real("inventory", "--columns", "name", env=narrow)
    assert done.returncode == 0 and "Buro OEuvre ??" in done.stdout
    data = json.loads(real("inventory", "--json", env=narrow).stdout)["data"]
    assert "Büro Œuvre 日本" in [d["name"] for d in data["devices"]]
    assert "12\u202f345 …".encode("ascii", "ruxnetmap.plain") == b"12 345 ..."


# Another process

def real(*line, env=None, **options):
    """The installed program, as a shell starts it."""
    return subprocess.run([sys.executable, "-m", "ruxnetmap", *map(str, line)], capture_output=True, text=True,
                          timeout=60, env={**os.environ, **(env or {})}, **options)


def test_real_exit_codes_and_streams(site):
    assert real("--version").stdout.startswith("Rux-NetMap ")
    done = real("findings", "--fail-on", "high")
    assert done.returncode == 1 and "Telnet" in done.stdout and "finding" in done.stderr
    assert real("findings", "--fail-on", "critical", "-q").stderr == ""
    done = real("device", "nobody")
    assert (done.returncode, done.stdout) == (2, "") and done.stderr.startswith("Error: ")


@POSIX
def test_real_pipe_closed_early(site):
    process = subprocess.Popen([sys.executable, "-m", "ruxnetmap", "inventory", "-q"], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE)
    process.stdout.close()      # The reader is already gone when the first line is written.
    assert process.stderr.read() == b"" and process.wait(30) == 0


@pytest.mark.skipif(not os.path.exists("/dev/full"), reason="needs a device that is always full")
@pytest.mark.parametrize("line", [["inventory"], ["inventory", "--json"], ["--help"]], ids=" ".join)
def test_real_output_that_cannot_be_written(site, line):
    with open("/dev/full", "w") as full:
        done = subprocess.run([sys.executable, "-m", "ruxnetmap", *line], stdout=full, stderr=subprocess.PIPE,
                              text=True, timeout=60)
    assert done.returncode == 2 and "No space left" in done.stderr and "Traceback" not in done.stderr


DRIVER = """
import signal, sys, time
{first}
sys.path[:0] = {folder!r}, {tests!r}
from fakes import FakeNet
from ruxnetmap.cli import app
from ruxnetmap.cli.main import main
from ruxnetmap.discovery import multicast, names
net = FakeNet()
net.macs = {{"192.168.42.1": "48:8F:5A:00:00:01"}}
quick = net.resolve
def resolve(interface, ip, timeout_ms):
    print("probe", file=sys.stderr, flush=True)
    time.sleep({slow} * (str(ip) != "192.168.42.1"))
    return quick(interface, ip, timeout_ms)
net.resolve = resolve
app.native_backend = lambda: net
multicast.usable = lambda *_: False
names.netbios = names.reverse = lambda *_: None
sys.exit(main(["discover", "192.168.42.1-60", "--profile", "quick", "--yes", "--json", "--workers", "1"]))
"""


def driver(slow, first=""):
    tests = str(Path(__file__).parent)
    return DRIVER.format(folder=str(Path(tests).parent / "src"), tests=tests, slow=slow, first=first)


def interrupted(slow, signals, first=""):
    """Start a discovery, wait for its first probe, then send each signal after its delay."""
    process = subprocess.Popen([sys.executable, "-c", driver(slow, first)], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True)
    for line in process.stderr:
        if line.startswith("probe"):
            break
    for delay, number in signals:
        time.sleep(delay)
        process.send_signal(number)
    out, err = process.communicate(timeout=30)
    return process.returncode, out, err


SYSTEM = ("interrupted", "The system asked the program to stop, or its terminal was closed.")


@POSIX
@pytest.mark.parametrize(("signals", "ended"), [
    ([(0.5, "SIGINT")], ("cancelled", "Stopped by the operator.")), ([(0.5, "SIGTERM")], SYSTEM),
    # A terminal that closes is announced by the system, then by the shell. That is not a second Ctrl+C.
    ([(0.5, "SIGHUP"), (0.02, "SIGHUP")], SYSTEM)], ids=["key", "system", "terminal"])
def test_real_interruption_keeps_what_was_found(office, signals, ended):
    code, out, err = interrupted(0.05, [(delay, getattr(signal, name)) for delay, name in signals])
    document = json.loads(out)
    assert code == 4 and document["status"] == "partial" and "Stopping." in err
    run = document["data"]["run"]
    assert (run["status"], run["reason"]) == ended and 0 < run["addresses_tested"] < 60
    assert "192.168.42.1" in [d["address"] for d in document["data"]["devices"]]
    assert office.json("runs")["runs"][0]["status"] == ended[0]


@POSIX
def test_real_scan_started_with_nohup_survives_its_terminal(office):
    code, out, err = interrupted(0.01, [(0.2, signal.SIGHUP)], "signal.signal(signal.SIGHUP, signal.SIG_IGN)")
    assert code == 0 and json.loads(out)["data"]["run"]["status"] == "completed" and "Stopping." not in err


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs a pseudo-terminal of Linux")
def test_real_terminal_that_disappears(office):
    """The connection of an SSH session is lost: every write fails, and the run is still closed properly."""
    master, slave = os.openpty()
    process = subprocess.Popen(
        [sys.executable, "-c", driver(0.05, "import fcntl, termios; fcntl.ioctl(0, termios.TIOCSCTTY, 0)")],
        stdin=slave, stdout=slave, stderr=slave, start_new_session=True)
    os.close(slave)
    seen = b""
    while b"probe" not in seen:
        seen += os.read(master, 4096)
    time.sleep(0.3)
    os.close(master)
    assert process.wait(30) == 4
    run, = office.json("runs")["runs"]
    assert run["status"] == "interrupted" and 0 < run["addresses_tested"] < 60


@POSIX
def test_real_second_interruption_leaves_at_once(office):
    started = time.monotonic()
    code, out, _err = interrupted(8, [(0.3, signal.SIGINT), (0.5, signal.SIGINT)])
    assert code == 130 and not out and time.monotonic() - started < 8
    # The run has no more sign of life: the next command closes it and keeps what it had stored.
    path = next(Workspaces().root.iterdir()) / DATABASE
    with sqlite3.connect(path) as db:
        db.execute("UPDATE runs SET heartbeat = '2026-01-01T00:00:00.000Z', started_at = heartbeat")
    assert office.json("runs")["runs"][0]["status"] == "interrupted"


# Workspaces

def test_life_of_a_workspace(office, tmp_path):
    office("workspace", "create", "Branch", "--description", "Second site")
    assert "Second site" in office("workspace", "show")
    office("workspace", "delete", "Branch", "--yes")
    office("workspace", "scope", "add", "10.20.0.0/24", "--label", "Servers", "--vlan", "20")
    office("workspace", "scope", "add", "192.168.42.64/28", "--exclude")
    entries = {e["network"]: e for e in office.json("workspace", "scope")["scope"]}
    assert entries["10.20.0.0/24"]["vlan"] == 20 and entries["192.168.42.64/28"]["excluded"]
    office("workspace", "scope", "remove", "10.20.0.0/24", "192.168.42.64/28")
    assert [e["network"] for e in office.json("workspace", "scope")["scope"]] == ["192.168.42.0/24"]
    office("workspace", "scope", "remove", "10.0.0.0/8", code=2)
    archive = tmp_path / "office.rux.zip"
    office("workspace", "export", archive)
    office("workspace", "export", archive, code=2)
    assert "--force" in office.err
    office("workspace", "restore", archive, "--name", "Copy")
    assert office.json("workspace", "show")["name"] == "Copy"
    assert Path(office.json("workspace", "backup")["file"]).is_file()
    office("workspace", "delete", "Copy", code=3)       # There is no terminal to ask.
    trash = Path(office.json("workspace", "delete", "Copy", "--yes")["trash"])
    assert (trash / DATABASE).is_file()
    assert [w["name"] for w in office.json("workspace")["workspaces"]] == ["Office"]


def test_the_demonstration_is_opened_and_left(office):
    assert "37" in office("workspace", "demo") + office("workspace", "show")
    assert office.json("workspace", "show")["synthetic"] is True
    assert "is invented" in office("workspace", "demo") and "workspace use office-" in office.err
    listed = {w["name"]: w["synthetic"] for w in office.json("workspace")["workspaces"]}
    assert listed == {"Demonstration": True, "Office": False} and "Demonstration (invented)" in office("workspace")
    office("workspace", "use", "Office")
    assert office.json("workspace", "show")["synthetic"] is False and "invented" not in office("inventory")


def test_every_result_about_the_demonstration_says_that_it_is_invented(cli, net, tmp_path):
    """Even without the notices, and in a file that receives the standard output."""
    cli("workspace", "demo")
    files = (["export", tmp_path / "demo.csv", "--force"],
             ["topology", "--output", tmp_path / "demo.svg", "--force"])
    for line in (["inventory"], ["device", "fw-01.atelier.example"], ["findings"], ["topology"], ["history"],
                 ["compare"], ["runs"], ["policy"], ["workspace", "show"], ["workspace", "scope"], *files):
        text = cli(*line, "--quiet")
        assert text.splitlines()[0].endswith("is invented.") and text.count("is invented.") == 1, line
        document = json.loads(cli(*line, "--json"))
        assert document["workspace"]["synthetic"] and "is invented" in document["notices"][0], line
    assert "Demonstration, invented data" in (tmp_path / "demo.svg").read_text("utf-8")


def test_nothing_real_enters_the_demonstration(cli, net, tmp_path, monkeypatch):
    cli("workspace", "demo")
    (tmp_path / "list.csv").write_text("name,ip\nap-hall,10.42.10.77\n", "utf-8")
    monkeypatch.setattr(live, "detect", lambda: pytest.fail("No program is looked for."))
    for line in (["import", tmp_path / "list.csv"], ["monitor", "add", "10.42.10.1"], ["monitor", "run"],
                 ["monitor", "check"], ["discover", "--yes"], ["monitor", "maintenance", "add", "--for", "1h"],
                 ["snmp", "add", "Core", "10.42.10.2", "--user", "reader"],
                 ["capture", "record", "--interface", "eth-test", "--duration", "60s", "--size", "5", "--yes"],
                 ["diag", "reference"]):
        cli(*line, code=3)
        assert not cli.out and "The demonstration only holds what was invented" in cli.err, line
        assert "ruxnetmap workspace create Office --scope" in cli.err
    # A capture can be read, and nothing of it is kept.
    file = exchange_of(P.Tape(), "10.42.10.20", "10.42.10.9").save(tmp_path / "real.pcap")
    assert "Largest conversations" in cli("capture", "analyse", file) and "invented" not in cli.out
    assert "keeps nothing in it" in cli.err and "Nothing was added to an inventory." in cli.err
    assert len(cli.json("inventory")["devices"]) == 37 and not net.calls


def test_naming_a_workspace_once_does_not_change_the_current_one(office, monkeypatch):
    office("workspace", "create", "Second")
    assert office.json("workspace", "show", "-w", "office")["name"] == "Office"
    assert office.json("workspace", "show")["name"] == "Second"
    monkeypatch.setenv("RUX_WORKSPACE", "Office")
    assert office.json("workspace", "show")["name"] == "Office"
    assert [w["name"] for w in office.json("workspace")["workspaces"] if w["current"]] == ["Office"]
    monkeypatch.delenv("RUX_WORKSPACE")
    office("workspace", "use", "Office")
    assert office.json("workspace", "show")["name"] == "Office"
    office("workspace", "create", "office", code=2)
    office("workspace", "show", "nowhere", code=2)


def test_a_public_network_needs_a_declaration(office):
    office("workspace", "scope", "add", "8.8.8.0/24", code=2)
    assert "--public" in office.err
    office("workspace", "scope", "add", "192.168.42.7/24", code=2)
    assert "192.168.42.0/24" in office.err
    office("workspace", "scope", "add", "8.8.8.0/24", "--public")
    assert office.json("workspace", "scope")["scope"][1]["public"] is True


def test_settings_are_verified_before_they_are_recorded(office, net):
    for wrong in ("rate=0", "rate", "profile=deep", "audit_disabled=nothing", "colour=red", "interface=eth9",
                  "internet_probe=a b"):
        office("workspace", "set", "workers=8", wrong, code=2)
    assert office.json("workspace", "set")["settings"]["workers"] == 32
    office("workspace", "set", "rate=50", "max-targets=300", "audit_disabled=netbios,http-admin", "profile=quick",
           "interface=eth-test", "name=Head office", "internet_probe=www.example.org")
    found = office.json("workspace", "set")
    assert found["name"] == "Head office" and found["settings"]["audit_disabled"] == ["http-admin", "netbios"]
    plan = office.json("discover", "--dry-run")["plan"]
    assert (plan["profile"], plan["rate"], plan["interface"]) == ("quick", 50, "eth-test")
    office("workspace", "set", "interface=auto", "audit_disabled=none", "internet_probe=auto")
    assert office.json("workspace", "set")["settings"]["interface"] == ""


# Accounts of the network equipment

def typed(monkeypatch, *answers):
    """A terminal, and what is typed when a password is asked. Returns the questions."""
    questions, waiting = [], list(answers)

    def getpass(question, stream):
        questions.append(question)
        return waiting.pop(0)
    monkeypatch.setattr(console.getpass, "getpass", getpass)
    return questions


def test_an_account_is_recorded_without_its_passwords(office, net, monkeypatch, private_home):
    monkeypatch.setattr(sys, "stdin", io.StringIO("maple-syrup\nbirch-syrup\n"))
    text = office("snmp", "add", "Core", "192.168.42.1", "--user", "reader", "--priv", "aes-256")
    assert "Core is recorded for 192.168.42.1" in text and "asks for them again" in office.err
    access, = office.json("snmp")["accesses"]
    assert (access["user"], access["priv"], access["weakness"]) == ("reader", "AES-256", None)
    monkeypatch.setattr(sys, "stdin", io.StringIO("common-word\n"))
    office("snmp", "add", "Old", "10.9.0.7", "--v2c", code=2)
    assert "in clear" in office.err
    office("snmp", "add", "Old", "10.9.0.7", "--v2c", "--accept-weak")
    assert "never contacted: 10.9.0.7" in office.err
    old = office.json("snmp")["accesses"][1]
    assert old["weakness"] and (old["version"], old["auth"], old["priv"]) == ("2c", "", "")
    for wrong in (("Other", "192.168.42.1"), ("Other", "192.168.42.9/24"), ("Other",)):
        office("snmp", "add", *wrong, "--user", "reader", code=2)
    monkeypatch.setattr(sys, "stdin", None)
    office("snmp", "add", "Third", "192.168.42.9", "--user", "reader", code=2)      # no password
    kept = b"".join(p.read_bytes() for p in private_home.rglob("*") if p.is_file())
    assert not any(word in kept for word in (b"maple-syrup", b"birch-syrup", b"common-word"))
    office("snmp", "remove", "CORE")
    office("snmp", "remove", "Core", code=2)
    assert [a["name"] for a in office.json("snmp")["accesses"]] == ["Old"]


class Vault:
    """The credential store of a desktop, as the package keyring presents it."""
    kept: ClassVar[dict] = {}

    def get_password(self, service, name):
        return self.kept.get((service, name))

    def set_password(self, service, name, text):
        self.kept[service, name] = text

    def delete_password(self, service, name):
        del self.kept[service, name]


@pytest.fixture
def vault(monkeypatch):
    store = type("Keyring", (Vault,), {"__module__": "keyring.backends.SecretService", "kept": {}})()
    monkeypatch.setitem(sys.modules, "keyring", SimpleNamespace(get_keyring=lambda: store))
    monkeypatch.setattr(secrets, "_session", {})
    return store.kept


def test_an_account_is_changed_without_typing_what_stays(office, monkeypatch, vault):
    monkeypatch.setattr(sys, "stdin", io.StringIO("maple-syrup\nbirch-syrup\n"))
    text = office("snmp", "add", "Core", "192.168.42.1", "--user", "reader", "--auth", "sha-512", "--context",
                  "core", "--port", "1161")
    assert "Its passwords are kept by: Secret Service of the desktop." in text and len(vault) == 2
    assert "Secret Service" in office("snmp") and office.json("snmp")["accesses"][0]["ready"] is True
    monkeypatch.setattr(sys, "stdin", None)      # Nothing can be typed, and nothing is asked.
    office("snmp", "add", "core", "192.168.42.2", "--user", "other", code=2)
    assert "ruxnetmap snmp change core" in office.err
    office("snmp", "change", "core", "--rename", "Core switch", "--context", "main", "--port", "161")
    access, = office.json("snmp")["accesses"]
    assert (access["name"], access["user"], access["auth"], access["context"], access["port"], access["ready"]) == (
        "Core switch", "reader", "SHA-512", "main", 161, True)
    # Other passwords replace the first ones, and an account without encryption forgets one of them.
    monkeypatch.setattr(sys, "stdin", io.StringIO("cherry-syrup\nwalnut-syrup\n"))
    office("snmp", "change", "Core switch", "--passwords")
    assert any("walnut-syrup" in kept for kept in vault.values()) and "syrup" not in office.out + office.err
    office("snmp", "change", "Core switch", "--priv", "none", code=2)
    assert "Accept it explicitly" in office.err
    monkeypatch.setattr(sys, "stdin", io.StringIO("cherry-syrup\n"))
    office("snmp", "change", "Core switch", "--priv", "none", "--accept-weak")
    assert "anybody on the path can read the tables" in office.err and len(vault) == 1
    monkeypatch.setattr(sys, "stdin", io.StringIO("cherry-syrup\nwalnut-syrup\n"))
    strong = office.json("snmp", "change", "Core switch", "--priv", "aes-256", "--passwords")["access"]
    assert strong["weakness"] is None and strong["weak"] is False, "another weakness needs another agreement"
    monkeypatch.setattr(sys, "stdin", io.StringIO("cherry-syrup\nwalnut-syrup\n"))
    changed = office.json("snmp", "change", "Core switch", "--address", "192.168.42.2", "--address", "192.168.42.3")
    assert changed["access"]["networks"] == ["192.168.42.2/32", "192.168.42.3/32"]
    for wrong in (["Core switch"], ["nobody", "--port", "1"], ["Core switch", "--address", "nas"]):
        office("snmp", "change", *wrong, code=2)
    monkeypatch.setattr(sys, "stdin", io.StringIO("common-word\n"))
    office("snmp", "add", "Old", "192.168.42.9", "--v2c", "--accept-weak")
    office("snmp", "change", "Old", "--user", "reader", code=2)
    assert "--user" in office.err
    office("snmp", "remove", "Core switch")
    office("snmp", "remove", "Old")
    assert vault == {}


def test_a_damaged_account_is_said_and_not_used(office):
    ws = Workspaces().last()
    ws.set_setting("snmp", [{"name": "Core", "networks": ["nowhere"]}])
    ws.close()
    assert office.json("snmp")["accesses"] == [] and "damaged" in office.err


def test_the_plan_announces_the_accounts_and_the_scan_receives_them(office, net, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("maple-syrup\nbirch-syrup\n"))
    office("snmp", "add", "Core", "192.168.42.1", "--user", "reader")
    secrets._session.clear()      # Another process has none of them.
    line = ("discover", "192.168.42.1", "--profile", "standard")
    plan = office.json(*line, "--dry-run")["plan"]
    assert plan["snmp"] == ["Core"] and "not known in this session" in plan["equipment"][0]
    assert office.json("discover", "192.168.42.9", "--profile", "standard", "--dry-run")["plan"]["snmp"] == []
    received = []

    def observe(ctx, records, store, progress):
        received.extend(store.get(f"snmp/{ctx.plan.snmp[0].id}/{kind}").reveal() for kind in ("auth", "priv"))
        return snmp.Harvest()
    monkeypatch.setattr("ruxnetmap.engine.scan.snmp.observe", observe)
    questions = typed(monkeypatch, "maple-syrup", "birch-syrup")
    answer(monkeypatch, "y\n")
    office(*line)
    assert questions == ["Authentication password of Core: ", "Encryption password of Core: "]
    assert "One device is questioned over SNMP" in office.err and received == ["maple-syrup", "birch-syrup"]
    assert "maple" not in office.out + office.err
    # Without an answer, the devices are left out and the plan says it. A scheduled task never waits for one.
    secrets._session.clear()
    typed(monkeypatch, "", "")
    answer(monkeypatch, "n\n")
    office(*line, code=3)
    assert "not known in this session" in " ".join(office.err.split())
    questions = typed(monkeypatch)
    answer(monkeypatch, "")
    office(*line, "--dry-run")
    assert questions == []


# Discovery

def probed(net):
    return {ip for kind, ip in net.calls if kind in ("icmp", "arp")}


def test_the_plan_is_complete_and_nothing_is_sent(office, net):
    text = office("discover", "192.168.42.0/28", "--exclude", "192.168.42.5", "--profile", "standard", "--dry-run",
                  "--time-limit", "30min")
    for part in ("Standard Inventory", "Ethernet test, 192.168.42.20/24", "13 addresses", "Permissions", "Traffic",
                 "Limits", "Risks", "192.168.42.5, 1 address", "200 packets per second", "30 min",
                 "Nmap is not installed"):
        assert part in text, part
    assert not net.calls and not office.err
    office("discover", "192.168.42.0/28", code=3)
    assert "--yes" in office.err and "Standard Inventory" in office.err and not office.out and not net.calls


def test_outside_of_the_perimeter_everything_is_refused(office, net):
    office("discover", "192.168.42.0/28", "10.9.0.7", "--yes", code=3)
    assert "10.9.0.7" in office.err and "workspace scope add 10.9.0.7" in office.err and not net.calls
    office("workspace", "create", "Empty")
    office("discover", "--yes", code=3)
    assert "is empty" in office.err and not net.calls


def test_a_discovery_from_the_plan_to_the_result(office, net):
    data = office.json("discover", "192.168.42.0/26", "192.168.42.66", "--exclude", "192.168.42.9", "--profile",
                       "quick", "--yes", "--label", "First", "--rate", "1000")
    assert [d["address"] for d in data["devices"]] == ["192.168.42.1", "192.168.42.20", "192.168.42.66"]
    assert len(data["new"]) == 3 and data["run"]["status"] == "completed" and data["run"]["label"] == "First"
    assert "192.168.42.9" not in probed(net) and "192.168.42.66" in probed(net)
    del net.macs["192.168.42.66"]
    text = office("discover", "192.168.42.66", "--profile", "quick", "--yes")
    assert "1 no longer observed" in text
    assert "Quick Discovery" in office.err and "Device discovery" in office.err


def test_targets_in_every_form(office, net, tmp_path, monkeypatch):
    answers = {"nas.lan": ["192.168.42.9", "10.0.0.9"], "far.lan": ["10.0.0.9"], "gone.lan": []}

    def resolve(name, *_, **__):
        if not answers[name]:
            raise socket.gaierror(-2, "unknown")
        return [(0, 0, 0, "", (ip, 0)) for ip in answers[name]]
    monkeypatch.setattr(socket, "getaddrinfo", resolve)
    file = tmp_path / "targets.txt"
    file.write_text("\ufeff192.168.42.1  # router\n192.168.42.30-32\n!192.168.42.31\n", "utf-8")
    plan = office.json("discover", f"@{file}", "nas.lan", "--dry-run")["plan"]
    assert plan["addresses"] == 4 and plan["names"] == {"nas.lan": ["192.168.42.9"]}
    assert "nas.lan: 10.0.0.9 is outside" in plan["restrictions"][-1]
    assert "nas.lan: 10.0.0.9 is outside" in office("discover", "nas.lan", "--dry-run")
    # A name without any usable address refuses the whole plan, instead of being left out.
    office("discover", "192.168.42.1", "far.lan", "--yes", code=3)
    assert "far.lan designates 10.0.0.9" in office.err and "workspace scope add 10.0.0.9" in office.err
    office("discover", "192.168.42.1", "gone.lan", code=2)
    assert "diagnostics name gone.lan" in office.err and not net.calls
    office("discover", f"@{tmp_path / 'none.txt'}", code=2)
    file.write_bytes(b"\xff\xfe\x00\x01")
    office("discover", f"@{file}", code=2)
    # An empty list is a mistake. It must never become the whole perimeter.
    for nothing in ("", "# 192.168.42.1\n\n"):
        file.write_text(nothing, "utf-8")
        office("discover", f"@{file}", "--dry-run", code=2)
        assert "The list of targets is empty." in office.err
    assert office.json("discover", "scope", "--dry-run")["plan"]["addresses"] == 254
    office("discover", "--max-targets", "10", "--dry-run", code=3)
    assert "--max-targets 254" in office.err


def answer(monkeypatch, text):
    monkeypatch.setattr(sys, "stdin", Terminal(text))


def test_the_question_is_asked_on_the_error_output(office, net, monkeypatch):
    answer(monkeypatch, "\n")
    office("discover", "192.168.42.1", "--profile", "quick", code=3)
    assert "[y/N]" in office.err and "Nothing was done." in office.err and not office.out and not net.calls
    answer(monkeypatch, "y\n")
    assert "192.168.42.1" in office("discover", "192.168.42.1", "--profile", "quick")


def test_disruptive_methods_need_their_own_agreement(office, net, monkeypatch):
    info = NmapInfo(Path("/x/nmap"), "7.95", raw=True)
    monkeypatch.setattr(nmap, "detect", lambda path=None: info)
    monkeypatch.setattr("ruxnetmap.engine.profiles.catalogue", lambda _: {"ftp-anon": frozenset({"auth", "safe"})})
    line = ("discover", "192.168.42.9", "--profile", "lab", "--tcp", "21", "--script", "ftp-anon")
    office(*line, "--yes", code=3)
    assert "--accept-disruptive" in office.err and "ftp-anon opens an anonymous session" in office.err
    assert not net.calls
    plan = office.json(*line, "--dry-run")["plan"]
    assert plan["disruptive"] and "--script ftp-anon" in plan["commands"][0]
    office("discover", "--profile", "lab", "--script", "smb-brute", code=2)
    office("discover", "--tcp", "80", code=2)
    assert "--profile lab" in office.err
    monkeypatch.setattr(nmap, "detect", lambda path=None: None)
    office(*line, code=5)
    office("discover", "--elevate", code=5)


NMAP = """
import sys
if "--version" in sys.argv:
    print("Nmap version 7.95 ( https://nmap.org )\\nCompiled with: libpcap-1.10.4 ipv6")
elif "-iL" in sys.argv:
    targets = sys.stdin.read().split()
    print('<nmaprun scanner="nmap" version="7.95" start="1790000000">'
          '<scaninfo type="connect" protocol="tcp" services="22,80"/>')
    for ip in targets:
        print(f'<host endtime="1790000001"><status state="up" reason="syn-ack"/><address addr="{ip}" '
              'addrtype="ipv4"/><ports><port protocol="tcp" portid="22"><state state="open" reason="syn-ack"/>'
              '<service name="ssh" product="OpenSSH" version="9.6p1" method="probed" conf="10"/></port></ports>'
              '</host>')
    print('<runstats><finished exit="success"/></runstats></nmaprun>')
"""


@POSIX
def test_the_command_shown_is_the_command_executed(office, net, tmp_path, monkeypatch):
    program = tmp_path / "nmap"
    program.write_text(f"#!{sys.executable}\n{NMAP}")
    program.chmod(0o755)
    monkeypatch.setattr(nmap, "detect", lambda path=None: NmapInfo(program, "7.95", raw=True))
    # Two passes run side by side and share the rate that was accepted.
    data = office.json("discover", "192.168.42.9", "--profile", "lab", "--tcp", "22", "--udp", "161", "--rate",
                       "300", "--no-versions", "--yes")
    assert sorted(data["plan"]["commands"]) == sorted(data["run"]["commands"]) and len(data["run"]["commands"]) == 2
    assert all("--max-rate 150" in c and "-sV" not in c for c in data["run"]["commands"])
    ws = Workspaces().last()
    plan = prepare(ws, "192.168.42.9", "lab", custom=Custom("22", "161"), nmap=NmapInfo(program, "7.95", raw=True))
    ws.close()
    assert [c[c.index("--max-rate") + 1] for c in plan.commands] == ["100", "100"], "the interface shows the same"
    monkeypatch.setattr(nmap, "detect", lambda path=None: NmapInfo(program, "7.95"))
    data = office.json("discover", "192.168.42.9", "--profile", "standard", "--yes", "--rate", "300")
    assert data["plan"]["commands"] == data["run"]["commands"] and "--max-rate 300" in data["run"]["commands"][0]
    device, = data["devices"]
    assert device["open_ports"] == ["tcp/22"]
    office("discover", "192.168.42.9", "--profile", "standard", "--no-nmap", "--dry-run")
    assert "as requested" in office.out and "Nmap command" not in office.out


def test_the_shared_preparation_keeps_every_target_and_every_account(office, net, monkeypatch):
    """The interface gives the text of a field that can have several lines, with comments."""
    monkeypatch.setattr(sys, "stdin", io.StringIO("maple-syrup\nbirch-syrup\n"))
    office("snmp", "add", "Core", "192.168.42.1", "--user", "reader")
    ws = Workspaces().last()
    found = prepare(ws, "192.168.42.1  # router\n192.168.42.2, 192.168.42.3", "standard")
    assert found.plan.count == 3 and [a.name for a in found.plan.snmp] == ["Core"]
    assert any("over SNMP" in str(n) for n in found.notices), "what is presented to a device is announced"
    assert prepare(ws, "scope\n!192.168.42.7", "quick").plan.count == 253
    ws.close()


def test_the_choices_of_the_lab_profile_reach_nmap(office, net, monkeypatch):
    monkeypatch.setattr(nmap, "detect", lambda path=None: NmapInfo(Path("/x/nmap"), "7.95", raw=True))
    line = ("discover", "192.168.42.9", "--profile", "lab", "--dry-run", "--timeout", "900", "--workers", "8")
    plan = office.json(*line, "--tcp", "all", "--os", "--no-trace")["plan"]
    assert "-p T:1-65535" in plan["commands"][0] and "-O" in plan["commands"][0] and "-sV" in plan["commands"][0]
    assert (plan["timeout_ms"], plan["workers"], "traceroute" in plan["methods"]) == (900, 8, False)
    plan = office.json(*line, "--udp", "161,500")["plan"]
    assert ["-sU" in c for c in plan["commands"]] == [True] and "traceroute" in plan["methods"]
    # A wrong number of ports is a mistake to correct, and not a program that is missing.
    for wrong in (["--tcp", "top:70000"], ["--tcp", "top:0"], ["--tcp", "0"], ["--udp", "all"], ["--udp", "x"]):
        office(*line, *wrong, code=2)


def test_the_interface_is_the_one_of_the_routes(office, net):
    vpn = ETH.__class__(index=9, name="tun0", addresses=(), up=True, kind="tunnel")
    office("discover", "--interface", "eth9", code=2)
    assert "eth-test" in office.err or "Ethernet test" in office.err
    net.nics = (ETH, vpn)
    net.route_to = lambda ip, interface=None: SimpleNamespace(interface=9 if ip == IP("192.168.42.40") else 7)
    office("discover", "192.168.42.2", "192.168.42.40", "--dry-run", code=2)
    assert "several interfaces" in office.err
    net.route_to = lambda ip, interface=None: None
    office("discover", "192.168.42.2", "--dry-run", code=2)
    assert "no route to 192.168.42.2" in office.err


def test_reviewed_scripts_are_listed(cli):
    found = {s["name"]: s for s in cli.json("discover", "--list-scripts")["scripts"]}
    assert found["ftp-anon"]["disruptive"] and not found["ssl-cert"]["disruptive"]


# Inventory

def names(document):
    return [d["name"] for d in document["devices"]]


def test_searches_sorts_and_columns(site):
    assert names(site.json("inventory")) == ["gw.example.net", "nas-01.example.net", "printer-2f",
                                             "web-01.example.net"]
    assert names(site.json("inventory", "port:22,80", "-name:web*")) == ["nas-01.example.net"]
    assert names(site.json("inventory", "-vendor:none", "status:offline")) == ["printer-2f"]
    assert names(site.json("inventory", "--sort", "name", "--reverse", "--limit", "1")) == ["web-01.example.net"]
    services = site.json("inventory", "--services", "service:ssh,telnet")["services"]
    assert [(s["port"], s["software"]) for s in services] == [(22, "OpenSSH 9.6p1"), (23, "")]
    text = site("inventory", "--columns", "name,mac")
    assert NAS in text and "192.168.42.9" not in text
    assert "Not observed" in site("inventory") and "High" in site.out
    site("inventory", "--columns", "name,colour", code=2)
    site("inventory", "prot:22", code=2)
    assert 'Did you mean "proto"?' in site.err
    site("inventory", "nothing-like-this")
    assert not site.out and "No device matches" in site.err


def test_one_device_with_all_its_evidence(site):
    text = site("device", "nas-01")
    for part in ("nas-01.example.net", NAS, "tcp/22", "OpenSSH 9.6p1", "High confidence", "DNS, reverse name",
                 "Low confidence", "now announces OpenSSH 9.6p1", "Last seen", "Technical details"):
        assert part in text, part
    assert "Evidence: Name" not in text and "Evidence: Name" in site("device", "show", NAS, "--evidence")
    found = site.json("device", "192.168.42.9")["device"]
    assert found["values"]["hostname"]["source"] == "dns" and found["evidence"]["hostname"][0]["score"] == 65
    site("device", "nas-02", code=2)
    assert "Did you mean nas-01?" in site.err


def test_a_device_known_from_a_file_was_never_seen(office, tmp_path):
    file = tmp_path / "list.csv"
    file.write_text("name,ip,location\nap-hall,192.168.42.77,Hall\n", "utf-8")
    office("import", file)
    text = office("device", "ap-hall")
    assert "Known since" in text and "Last seen" not in text and "First seen" not in text
    assert "Imported file, list.csv" in text and "Not verified" in text
    device, = office.json("inventory")["devices"]
    assert (device["presence"], device["last_seen"]) == ("unverified", None) and device["first_seen"]
    assert re.search(r"192\.168\.42\.77 +-", office("inventory", "--columns", "address,seen"))


def test_decisions_of_the_operator(site):
    site("device", "set", "nas-01", "name=Main storage", "type=nas", "location=Rack 2")
    site("device", "tag", "192.168.42.9", "Backup", "critical")
    site("device", "untag", "192.168.42.9", "CRITICAL")
    device, = site.json("inventory", "tag:backup", "location:rack")["devices"]
    assert (device["name"], device["type"], device["tags"]) == ("Main storage", "nas", ["backup"])
    site("device", "set", "192.168.42.9", "location=", "name=")
    assert site.json("device", "nas-01")["device"]["name"] == "nas-01.example.net"
    for wrong in ("colour=red", "location", "type=toaster", "approved=perhaps"):
        site("device", "set", "nas-01", "owner=IT", wrong, code=2)
    assert "owner" not in site.json("device", "nas-01")["device"]["values"]
    assert any("Location: no longer known" in c["text"] for c in site.json("history")["changes"])


def test_an_approved_inventory_reveals_the_unknown(site):
    site("device", "approve", "nas-01", "gw")
    assert "2 new findings" in site.err
    site("device", "approve", "--all", code=3)
    site("device", "approve", "--all", "--yes")
    assert not site.json("findings", "--search", "approved:no")["findings"]
    site("device", "approve", code=2)


def test_presence_is_a_decision(site):
    site("device", "presence", "printer-2f", "decommissioned", "--note", "Replaced")
    assert "printer-2f" not in names(site.json("inventory"))
    assert names(site.json("inventory", "status:decommissioned")) == ["printer-2f"]
    assert len(site.json("inventory", "--all")["devices"]) == 4 and "Replaced" in site("device", "printer-2f")
    site("device", "presence", "printer-2f", "restored")
    assert site.json("device", "printer-2f")["device"]["presence"] == "unverified"


def test_merging_and_splitting(site):
    site("device", "merge", "nas-01", "web-01", code=3)
    site("device", "merge", "nas-01", "web-01", "--yes")
    merged = site.json("device", "192.168.42.30")["device"]
    assert merged["id"] == site.names["nas-01.example.net"] and len(merged["addresses"]) == 2
    site("device", "split", "192.168.42.9", "192.168.42.30")
    assert len(site.json("inventory")["devices"]) == 4
    site("device", "merge", "192.168.42.9", "192.168.42.9", "--yes", code=2)
    site("device", "split", "192.168.42.9", "192.168.42.77", code=2)


def test_suggestions_are_accepted_or_dismissed(site):
    ws = Workspaces().last()
    for a, b in (("nas-01.example.net", "web-01.example.net"), ("gw.example.net", "printer-2f")):
        ws.db.execute("INSERT INTO suggestions VALUES (?, ?, 'They present the same SSH host key.', ?, 0)",
                      (*sorted((site.names[a], site.names[b])), iso(datetime.now(UTC))))
    ws.close()
    assert len(site.json("device", "suggestions")["suggestions"]) == 2
    site("device", "accept", "nas-01", "gw", "--yes", code=2)
    site("device", "accept", "nas-01", "web-01", "--yes")
    site("device", "dismiss", "gw", "printer-2f")
    assert not site.json("device", "suggestions")["suggestions"] and len(site.json("inventory")["devices"]) == 3


# Time

def test_history_and_runs(site):
    changes = site.json("history", "--run", "2")["changes"]
    assert {c["kind"] for c in changes} == {"device.new", "device.missing", "service.changed"}
    assert [c["kind"] for c in site.json("history", "--kind", "gone")["changes"]] == ["device.missing"]
    assert not site.json("history", "--since", "1h", "--device", "nas-01")["changes"]
    assert site.json("history", "--limit", "1")["more"] is True
    site("runs", "rename", "2", "After  the change")
    assert [r["label"] for r in site.json("runs")["runs"]] == ["After the change", ""]
    assert "After the change" in site("runs", "2") and "192.168.42.100/24" in site.out
    assert site("runs", "last") == site("runs", "2") and site.json("history", "--run", "last")["changes"] == changes
    for line in (("runs", "9"), ("history", "--run", "9"), ("history", "--since", "soon"), ("runs", "first"),
                 ("runs", "rename", "9", "x"), ("runs", "9" * 30)):
        site(*line, code=2)


def test_comparison_of_runs_and_files(site, tmp_path):
    text = site("compare")
    assert "New devices (1)" in text and "Devices no longer observed (1)" in text and "OpenSSH 8.2p1" in text
    assert site.json("compare", "1", "2")["counts"] == {"new": 1, "returned": 0, "missing": 1, "changed": 1,
                                                        "unchanged": 1}
    assert "No difference." in site("compare", "last", "now", "--fail-on", "change")
    site("compare", "--fail-on", "new", code=1)
    site("compare", "2", "1", "--fail-on", "returned", code=2)
    ws = Workspaces().last()
    file = tmp_path / "before.json"
    file.write_text(json.dumps(ws.snapshots.load(ws.snapshots.all()[-1].id)), "utf-8")
    ws.close()
    assert site.json("compare", file, "now")["counts"]["new"] == 1
    site("compare", file, file, code=2)
    assert "Both sides are the same inventory" in site.err
    file.write_text("{", "utf-8")
    site("compare", file, "now", code=2)
    for wrong in (("2",), ("9", "now"), ("9" * 30, "now")):      # The last run is compared with itself.
        site("compare", *wrong, code=2)


# Audit

def test_findings_are_explained_treated_and_watched(site):
    found, = site.json("findings", "--severity", "high")["findings"]
    assert found["title"] == "Telnet carries credentials in clear" and found["device"]["address"] == "192.168.42.9"
    site("findings", "--fail-on", "high", code=1)
    text = site("findings", found["id"][:8])
    assert "Evidence" in text and "What to do" in text and "rfc-editor.org" in text
    site("findings", found["id"][:8], "--set", "accepted", "--note", "Test bench")
    site("findings", "--fail-on", "high")
    assert "Test bench" in site("findings", found["id"][:8]) and "Accepted risk" in site.out
    assert "Accepted risk" in site("findings", "--all")
    site("findings", "--set", "accepted", code=2)
    site("findings", found["id"][:8], "--note", "Without a decision", code=2)
    site("findings", "ffffffff", code=2)


def test_the_rules_are_applied_again_on_request(site):
    ws = Workspaces().last()
    ws.save_policy("No web", {"kind": "forbidden", "services": "service:http", "severity": "critical"})
    ws.close()
    assert not site.json("findings", "--severity", "critical")["findings"]
    assert site.json("findings", "--severity", "critical", "--refresh")["total"] == 1


def test_the_most_severe_findings_come_first_then_the_lowest_addresses_and_ports(cli):
    ws = Workspaces().create("Site", scope=[ScopeEntry.parse("192.168.42.0/24")])
    t = Timeline(ws)
    digest(ws, t.run(
        t.host("192.168.42.30", SERVER, "a-web",
               services=[t.tcp(8080, "http"), t.tcp(443, "https"), t.tcp(80, "http")]),
        t.host("192.168.42.9", NAS, "z-nas", services=[t.tcp(8443, "https"), t.tcp(23, "telnet")])).run_id)
    ws.close()
    cli("policy", "add", "Closed", "--kind", "ports", "--port", "tcp/9", "--severity", "low")
    text = cli("findings")
    titles = re.findall(r"^(High|Medium|Low|Informational): ", text, re.M)
    assert titles[0] == "High" and titles == sorted(titles, key=["High", "Medium", "Low", "Informational"].index)
    chapter = text.partition("Low: Closed")[2].partition("\n\n")[0]
    assert re.findall(r"192\.168\.42\.(\d+) +tcp/(\d+)", chapter) == [
        ("9", "23"), ("9", "8443"), ("30", "80"), ("30", "443"), ("30", "8080")]


def test_policies(site):
    site("policy", "add", "No Telnet", "--kind", "forbidden", "--services", "service:telnet", "--severity", "high")
    assert "Every device: no service:telnet" in site.out and "nas-01" in site.out
    policy, = site.json("policy")["policies"]
    assert (policy["name"], policy["findings"]) == ("No Telnet", 1)
    site("policy", "check", "--fail-on", "high", code=1)
    site("policy", "disable", "no telnet")
    site("policy", "check", code=2)
    site("policy", "enable", "No Telnet")
    site("policy", "add", "Web", "--kind", "ports", "--devices", "-name:nas*", "--port", "tcp/443")
    assert site.json("policy", "check", "Web")["total"] == 1
    site("policy", "remove", "No Telnet")
    assert [p["name"] for p in site.json("policy")["policies"]] == ["Web"]
    found = site.json("policy", "add", "Consoles", "--kind", "access", "--services", "service:ssh", "--network",
                      "192.168.42.0/28")
    assert found["policies"] == ["Consoles"] and "service:ssh only from 192.168.42.0/28" in site("policy")
    old = ("policy", "add", "SSH version", "--kind", "version", "--product", "OpenSSH", "--minimum", "9.8")
    assert site.json(*old, "--disabled")["total"] == 0 and site.json(*old)["total"] == 1
    for wrong in (("--kind", "access"), ("--kind", "ports", "--port", "80"), ("--kind", "other"),
                  ("--kind", "forbidden", "--services", "prot:1")):
        site("policy", "add", "Wrong", *wrong, code=2)


FEED = {"format": "NVD_CVE", "version": "2.0", "timestamp": "2026-12-20T03:00:00.000", "vulnerabilities": [{"cve": {
    "id": "CVE-2026-0002", "published": "2026-04-01T10:00:00.000", "lastModified": "2026-05-01T10:00:00.000",
    "vulnStatus": "Analyzed", "descriptions": [{"lang": "en", "value": "A flaw in nginx."}],
    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"version": "3.1", "baseScore": 7.5,
                                                                   "vectorString": "AV:N"}}]},
    "references": [], "configurations": [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.25.4"}
    ]}]}]}}]}


def test_vulnerability_data_from_a_file(site, tmp_path):
    assert site.json("vuln")["feeds"] == []
    site("vuln", "show", "CVE-2026-0002", code=2)
    file = tmp_path / "nvdcve-2.0-2026.json"
    file.write_text(json.dumps(FEED), "utf-8")
    found = site.json("vuln", "import", file)
    assert found["files"][0]["records"] == 1
    assert found["vulnerabilities"] == {"open": 1, "new": 1, "resolved": 0} and found["findings"]["new"] == 0
    text = site("vuln", "show", "cve-2026-0002")
    assert "A flaw in nginx." in text and "web-01.example.net" in text and "7.5" in text
    assert "CVE-2026-0002" in site("findings", "--kind", "vulnerability")
    assert "NVD, 2026 to 2026" in site("vuln", "status")
    site("vuln", "import", tmp_path / "missing.json", code=2)
    site("vuln", "show", "CVE-1999-0001", code=2)


@pytest.fixture
def exposed(site, tmp_path):
    """The same site after the import of twelve vulnerabilities, all possible on its web server."""
    entry, = FEED["vulnerabilities"]
    flaws = [{"cve": entry["cve"] | {"id": f"CVE-2026-{1000 + n}"}} for n in range(12)]
    file = tmp_path / "nvdcve-2.0-2026.json"
    file.write_text(json.dumps(FEED | {"vulnerabilities": flaws}), "utf-8")
    assert "12 new possible vulnerabilities." in site("vuln", "import", file) + site.err
    return site


def test_a_possible_vulnerability_is_counted_apart(exposed):
    text = exposed("findings")
    assert "Possible vulnerabilities. A version" in text and "12 possible vulnerabilities." in exposed.err
    data = exposed.json("findings")
    assert data["vulnerabilities"] == 12 and data["total"] == 12 + sum(data["counts"].values())
    contents = exposed.json("workspace", "show")
    assert contents["vulnerabilities"] == 12 and contents["open_findings"] == data["total"] - 12
    server, = exposed.json("inventory", "name:web*")["devices"]
    assert server["vulnerabilities"] == 12 and server["risk"] is None
    # A version proves nothing, so a check only fails on it when it is asked to.
    exposed("findings", "--search", "name:web*", "--fail-on", "low")
    exposed("findings", "--kind", "vulnerability", "--fail-on", "high", code=1)


def test_hundreds_of_vulnerabilities_do_not_hide_the_rest(exposed):
    text = exposed("device", "web-01")
    assert len(re.findall("CVE-2026-10", text)) == 10 and "The 10 most urgent of 12." in text
    assert "findings --kind vulnerability --search ip:192.168.42.30" in text
    assert len(re.findall("CVE-2026-10", exposed("findings", "--limit", "3"))) == 3 and "--limit 12" in exposed.out
    text = exposed("compare", "last", "now")
    assert "12 new possible vulnerabilities" in text and "CVE-" not in text
    device, = exposed.json("compare", "last", "now")["devices"]
    assert len(device["differences"]) == 12


def test_a_program_of_a_distribution_is_never_declared_safe(exposed):
    """Its version does not tell whether it was corrected. "None" would be false."""
    ws = Workspaces().last()
    t = Timeline(ws)
    t.day = 40
    digest(ws, t.run(t.host("192.168.42.60", "00:50:B6:00:00:60", "proxy-01.example.net", services=[
        t.tcp(80, "http", "nginx", "1.18.0", details={"http_server": "nginx/1.18.0 (Ubuntu)"})])).run_id)
    ws.close()
    text = exposed("vuln", "show", "CVE-2026-1003")
    assert re.search(r"proxy-01.+Insufficient information", text) and "web-01" not in text.partition("proxy")[2]
    assert "does not tell whether it is corrected" in exposed("findings", "CVE-2026-1003")
    grouped, = exposed.json("findings", "--search", "name:proxy*")["findings"]
    assert grouped["rule"] == "cve-packaged"
    # A decision about one CVE never hides the others of the group, nor concerns a device that left.
    exposed("findings", "CVE-2026-1003", "--set", "accepted")
    assert "web-01" in exposed.out and "proxy-01" not in exposed.out
    exposed("device", "presence", "web-01", "removed")
    assert "web-01" not in exposed("vuln", "show", "CVE-2026-1003")
    exposed("findings", "CVE-2026-1003", "--set", "accepted", code=2)
    assert grouped["id"][:8] in exposed.err
    assert exposed.json("findings", "--search", "name:proxy*")["total"] == 1


def test_a_cve_designates_every_finding_about_it(exposed):
    assert "CVE-2026-1003 potentially affects nginx 1.24.0" in exposed("findings", "cve-2026-1003")
    exposed("findings", "CVE-2026-1003", "--set", "false-positive", "--note", "Corrected by the distribution")
    assert exposed.json("findings")["vulnerabilities"] == 11
    exposed("findings", "CVE-2019-0001", code=2)
    assert "vulnerabilities show CVE-2019-0001" in exposed.err
    exposed("findings", "high", code=2)
    assert "findings --severity high" in exposed.err


def test_an_update_only_asks_for_what_is_missing(site, monkeypatch):
    asked = []

    def download(vulns, chosen, **options):
        asked.append([s.name for s in chosen])
        return [(s, None if s.name == "epss" else 3, "It is blocked." if s.name == "epss" else "") for s in chosen]
    monkeypatch.setattr(vulnerabilities, "download", download)
    data = site.json("vuln", "update", "--since", "2025", code=4)["data"]
    assert asked[0][-3:] == ["nvd-modified", "kev", "epss"] and "debian" not in asked[0]
    assert {f["name"]: f["error"] for f in data["files"]}["epss"] == "It is blocked."
    site("vuln", "update", "--with", "fedora", code=2)
    seen = []
    monkeypatch.setattr(vulnerabilities, "download", lambda vulns, chosen, mirror, **_: seen.append(
        (mirror, {s.name for s in chosen})) or [(s, 1, "") for s in chosen])
    site("vuln", "update", "--mirror", "--with", "debian")
    assert seen[-1][0] is True and "debian" in seen[-1][1]
    site("vuln", "update", "--all-years", "--since", "2024")
    assert {"nvd-2024", "nvd-2025"} <= seen[-1][1] and seen[-1][0] is False
    monkeypatch.setattr(vulnerabilities, "download",
                        lambda vulns, chosen, **_: [(s, None, "No.") for s in chosen])
    site("vuln", "update", code=5)


def test_a_year_is_read_again_after_a_long_pause(tmp_path):
    vulns, now = VulnDB(tmp_path / "v.sqlite3"), datetime(2026, 12, 20, tzinfo=UTC)
    chosen = [s for s in sources(2025, now.date()) if not s.optional]

    def record(name, days):
        vulns.db.execute("INSERT OR REPLACE INTO feeds VALUES (?, 'nvd', '', ?, '', '', '', 1)",
                         (name, iso(now - timedelta(days=days))))

    def asked(**options):
        return {s.name for s in vulnerabilities.due(vulns, chosen, now=now, **options)}
    everything = {"nvd-2025", "nvd-2026", "nvd-modified", "kev", "epss"}
    assert asked() == everything
    record("nvd-2025", 30)
    record("nvd-modified", 2)
    assert asked() == everything - {"nvd-2025"} and asked(every=True) == everything
    record("nvd-modified", 9)      # The file of the changes only goes back eight days: some were missed.
    assert asked() == everything
    vulns.close()


# Map, reports and files

def test_the_map_in_words_and_as_a_drawing(site, tmp_path):
    text = site("topology")
    assert "192.168.42.0/24, Desks, 4 devices" in text and "The cables of 4 devices are unknown." in text
    data = site.json("topology")
    assert len(data["cable_unknown"]) == 4 and {e["layer"] for e in data["links"]} == {"membership"}
    for name, start in (("map.svg", "<svg"), ("map.graphml", "<?xml"), ("map.dot", "graph network"),
                        ("cables.svg", "<svg")):
        view = "physical" if name.startswith("cables") else "logical"
        site("topology", "--output", tmp_path / name, "--view", view)
        assert (tmp_path / name).read_text("utf-8").startswith(start)
    dark = tmp_path / "dark.svg"
    site("topology", "--output", dark, "--theme", "dark", "--present")
    assert dark.read_text("utf-8") != (tmp_path / "map.svg").read_text("utf-8") and "printer-2f" not in \
        dark.read_text("utf-8") and "printer-2f" in (tmp_path / "map.svg").read_text("utf-8")
    site("topology", "--output", tmp_path / "map.svg", code=2)
    site("topology", "--output", tmp_path / "map.bmp", code=2)
    site("topology", "--output", tmp_path / "none" / "map.svg", code=2)


def test_a_declared_cable_is_shown_as_a_declaration(site):
    data = site.json("topology", "link", "gw", "nas-01", "--port", "Gi1/0/3", "--other-port", "eno1", "--note",
                     "Panel A12")
    text = site("topology")
    assert "Gi1/0/3" in text and "eno1" in text and "Panel A12" in text and "Declared by the operator" in text
    assert "The cables of 2 devices are unknown." in text
    site("topology", "unlink", "99", code=2)
    site("topology", "link", "gw", "gw", code=2)
    site("topology", "unlink", str(data["declaration"]))
    assert {e["layer"] for e in site.json("topology")["links"]} == {"membership"}


def test_a_report_receives_the_choices_of_the_operator(site, tmp_path, monkeypatch):
    seen = {}

    def write(ws, path, *, kind, fmt, options, cancel):
        seen.update(kind=kind, fmt=fmt, options=options)
        path.write_text("report", "utf-8")
        return path
    monkeypatch.setattr(exchange.reporting, "write", write)
    data = site.json("report", "-o", tmp_path / "a.HTML", "--author", "A. Keller", "--anonymous", "--sections",
                     "scope, findings")
    assert data["bytes"] == 6 and (seen["kind"], seen["fmt"]) == ("audit", "html")
    assert seen["options"].anonymous and list(seen["options"].sections) == ["scope", "findings"]
    site("report", "support", "-o", tmp_path / "b.md", "--diagnostic", "3")
    assert seen["options"].diagnostic_id == 3 and seen["options"].sections is None
    site("report", "-o", tmp_path / "a.HTML", code=2)
    site("report", "-o", tmp_path / "c.doc", code=2)
    assert "--format" in site.err
    # The file can be the last word, alone or after the kind of report. It is named once.
    site("report", tmp_path / "d.html", "--title", "Site", "--comment", "First visit")
    assert (seen["kind"], seen["options"].title, seen["options"].comment) == ("audit", "Site", "First visit")
    assert site.json("report", "SUPPORT", tmp_path / "e.html")["kind"] == "support" == seen["kind"]
    twice = tmp_path / "f.html"
    for wrong in ([], ["support"], ["suport", twice], [twice, "-o", twice]):
        site("report", *wrong, code=2)
    assert not twice.exists()


def test_a_report_that_needs_a_missing_extra_says_which_one(site, tmp_path, monkeypatch):
    monkeypatch.setitem(sys.modules, "ruxnetmap.reporting.pdf", None)      # as without PySide6
    site("report", "-o", tmp_path / "audit.pdf", code=5)
    assert "rux-netmap[gui]" in site.err and not (tmp_path / "audit.pdf").exists()


def test_files_enter_and_leave(site, tmp_path, monkeypatch):
    calls = []

    def load(ws, path, *, kind, outside, cancel, progress):
        calls.append((path.name, kind, outside))
        progress(Message("Reading"), 0.5)
        kept = path.name != "far.xml"
        return exchange.interop.Imported("nmap", 7 if kept else None, 2, 1, [Message("One address is outside.")])
    monkeypatch.setattr(exchange.interop, "load", load)
    good, far = tmp_path / "scan.xml", tmp_path / "far.xml"
    good.write_text("x", "utf-8")
    far.write_text("x", "utf-8")
    assert "run 7, 2 devices" in site("import", good, "--outside") and "One address is outside." in site.err
    assert site.json("import", good, far, "--kind", "nmap", code=4)["data"]["imports"][1]["run"] is None
    assert calls[0] == ("scan.xml", "", True) and calls[1] == ("scan.xml", "nmap", False)
    site("import", good, tmp_path / "missing.xml", code=2)
    assert len(calls) == 3      # Nothing is imported when one of the files is missing.

    def save(ws, path, fmt, *, query, cancel):
        calls.append((fmt, query))
        path.write_text("x", "utf-8")
        return path
    monkeypatch.setattr(exchange.interop, "save", save)
    site("export", tmp_path / "devices.csv", "--search", "-type:printer")
    assert calls[-1][0] == "csv-devices" and calls[-1][1].strip() == "-type:printer" and "csv-services" in site.err
    site("export", tmp_path / "x.json", "--search", "prot:1", code=2)
    site("export", tmp_path / "devices.csv", code=2)


# Diagnostics and this computer

def test_symptoms_and_measurements_are_listed(cli):
    data = cli.json("diagnostics")
    assert len(data["symptoms"]) == 11 and "ping" in {m["id"] for m in data["measurements"]}
    known = {line[1] for line in EVERY if line[0] == "diagnostics"}
    assert {s["id"] for s in data["symptoms"]} | {m["id"] for m in data["measurements"]} <= known


def test_a_measurement_and_its_limits(office, net):
    text = office("diag", "ping", "192.168.42.9", "--count", "2", "--interval", "200")
    assert "1. 0.9 ms" in text and "2 of 2 answers, 0 % lost." in text
    document = office.json("diag", "ping", "192.168.42.66", "--count", "1", code=1)
    assert document["status"] == "attention" and document["data"]["verdict"] == "failed"
    net.calls.clear()
    office("diag", "ping", "10.9.0.7", code=3)
    assert "--outside" in office.err and not net.calls
    net.echoes["10.9.0.7"] = Echo("unreachable", IP("192.168.42.1"), 1.0)
    office("diag", "trace", "10.9.0.7", "--outside")
    office("diag", "ping", "192.168.42.1", "--count", "1", "-w", "nowhere", code=2)
    office("diag", "port", "192.168.42.9", code=2)
    office("diag", "port", "192.168.42.9", "1-100", code=2)
    office("diag", "remote", "192.168.42.9", code=2)
    office("diag", "name", "192.168.42.9", code=2)
    office("diag", "ping", "a b", code=2)


def test_a_measurement_that_proves_nothing_is_not_a_success(office, net):
    def refused(*_, **__):
        raise PermissionError(1, "Operation not permitted")
    net.echo = refused
    office("diag", "ping", "192.168.42.9", code=5)
    assert "Operation not permitted" in office.err and "ruxnetmap doctor" in office.err
    document = office.json("diag", "mtu", "192.168.42.9", code=1)
    assert document["data"]["verdict"] == "unknown" and document["status"] == "attention"


def test_a_device_is_designated_as_the_inventory_knows_it(site, net):
    site("device", "set", "nas-01", "alias=Main storage")
    for text in ("Main storage", NAS):
        assert "2 of 2" in site("diag", "ping", text, "--count", "2", "--interval", "200")
        assert f"{text} designates 192.168.42.9." in site.err
        steps = site.json("diag", "vanished", text, "--no-save", code=None)["steps"]
        assert steps and "192.168.42.9" in str(steps)
    # Outside of the perimeter, the refusal is the one of an address.
    site("workspace", "scope", "remove", "192.168.42.0/24")
    site("workspace", "scope", "add", "10.0.0.0/24")
    net.nics = (ETH.__class__(index=7, name="eth-test", addresses=(), up=True),)
    for line in (("ping", "Main storage"), ("vanished", "Main storage")):
        site("diag", *line, code=3)
        assert "add --outside" in site.err


def test_a_password_in_a_web_address_is_not_repeated(office, net):
    line = ("diag", "certificate", "https://admin:Hunter2@192.168.42.9:8443/login?token=Hunter2")
    document = json.loads(office(*line, "--json", code=None))
    assert document["data"]["target"] == "https://192.168.42.9:8443"
    assert "Hunter2" not in office.out + office.err and "Hunter2" not in office("diag", "results") + office.err
    office("diag", "port", "https://admin:Hunter2@192.168.42.9:9", "--json", code=1)
    assert "Hunter2" not in office.out + office.err


def test_the_names_of_the_inventory_stay_private(site, net, monkeypatch):
    """A public DNS server never receives a name that the inventory knows, whatever its domain."""
    asked = []
    monkeypatch.setattr("ruxnetmap.discovery.names.ask", lambda ctx, server, name, kind, attempts=2: asked.append(
        (str(server), name)) or Answer(server, name, kind, "NXDOMAIN", [], 1.0))
    monkeypatch.setattr("ruxnetmap.diagnostics.bench.Bench.resolvers", [IP("9.9.9.9")])
    site("diag", "name", "web-01.example.net", code=None)
    assert not asked


def test_ports_of_this_computer(cli, net):
    with socket.create_server(("127.0.0.1", 0)) as server:
        opened = server.getsockname()[1]
        assert "accepts connections" in cli("diag", "port", f"127.0.0.1:{opened}")
    data = cli.json("diag", "port", "127.0.0.1", str(opened), code=1)["data"]
    assert data["steps"][0]["data"]["state"] == "closed" and data["steps"][0]["fix"]


def test_the_demonstration_authorises_nothing(cli, net):
    """Its perimeter was invented, and real devices can use the same private addresses."""
    demo.create(Workspaces()).close()
    for line in (["discover", "--yes"], ["discover", "10.42.10.1", "--yes"], ["discover", "--dry-run"],
                 ["diag", "ping", "10.42.20.5"], ["diag", "device", "10.42.20.5"],
                 ["diag", "port", "10.42.20.5", "80"], ["diag", "reference"]):
        cli(*line, code=3)
        assert not cli.out and "ruxnetmap workspace create Office --scope" in cli.err, line
    assert net.calls == []
    # What is displayed says that it is invented, in words and in JSON.
    assert "atelier" in cli("inventory") and "is invented" in cli.out
    document = json.loads(cli("inventory", "--json"))
    assert document["workspace"]["synthetic"] is True and "is invented" in " ".join(document["notices"])
    assert cli.json("workspace", "show")["synthetic"] is True
    # The network of this computer can still be examined, and nothing of it enters the demonstration.
    cli("diag", "ping", "192.168.42.1", "--count", "1")
    assert "Works" in cli.out and "keeps nothing in it" in cli.err and ("icmp", "192.168.42.1") in net.calls
    assert "invented" not in cli.out, "a real measurement is not presented as an invention"
    cli("diag", "computer", code=None)
    assert "Kept under the number" not in cli.err and cli.json("diag", "results")["diagnostics"] == []
    cli("workspace", "create", "Office", "--scope", "192.168.42.0/24")
    assert json.loads(cli("inventory", "--json"))["workspace"]["synthetic"] is False


def test_a_diagnostic_step_by_step(office, net, monkeypatch):
    monkeypatch.setattr("ruxnetmap.discovery.names.ask", lambda ctx, server, name, kind, attempts=2: Answer(
        server, name, kind, "NOERROR", ["192.0.2.80"] if kind == 1 else [], 1.0))
    monkeypatch.setattr("ruxnetmap.diagnostics.bench.Bench.system_names", lambda *_: (["192.0.2.80"], ""))
    text = office("diag", "names", "web.example.org")
    assert "Works" in text and "web.example.org designates 192.0.2.80." in text and "Conclusion:" in text
    assert "report support --diagnostic 1" in office.err
    kept = office.json("diag", "results")["diagnostics"]
    assert [(d["id"], d["symptom"]) for d in kept] == [(1, "names")]
    assert "web.example.org designates" in office("diag", "results", "1") and "Conclusion: " in office.out
    office("diag", "results", "9", code=2)
    # A name that leads outside of the perimeter stops the diagnostic, which is not a failure of the network.
    office("diag", "vanished", "web.example.org", "--no-save", code=3)
    assert "--outside" in office.err and len(office.json("diag", "results")["diagnostics"]) == 1
    office("diag", "names")
    assert len(office.json("diag", "results")["diagnostics"]) == 2
    assert "web.example.org designates" in office("diag", "results", "1")
    # The graphical interface keeps its measurements too, without a symptom nor a conclusion.
    ws = Workspaces().last()
    ws.save_diagnostic("measure", "Echo of 192.168.42.9", "192.168.42.9", {"verdict": "ok", "steps": [
        Step("echo", Message("Echo"), Verdict.OK, Message("It answers.")).dump()]})
    ws.close()
    kept = office.json("diag", "results", "3")
    assert (kept["symptom"], kept["conclusion"], kept["verdict"]) == (None, None, "ok")
    assert "Echo. It answers." in office("diag", "results", "3") and "Conclusion" not in office.out


def test_the_expected_network_settings_are_recorded(office, net):
    assert office.json("diag", "reference")["reference"]["gateways"] == ["192.168.42.1"]
    assert office.json("workspace", "show")["settings"]["network_reference"]["mtu"] == 1500
    office("diag", "reference", "--forget")
    assert office.json("workspace", "show")["settings"]["network_reference"] == {}


# Captures

DUMPCAP = """
import sys, time
sys.path.insert(0, {tests!r})
import packets as P
line = sys.argv[1:]
if "-d" in line:      # the compilation of a filter, that captures nothing
    if "porto" in " ".join(line):
        sys.exit("dumpcap: Invalid capture filter (can't parse filter expression: syntax error).")
    sys.exit(print("(000) ret #262144"))
target = line[line.index("-w") + 1]
out = sys.stdout.buffer if target == "-" else open(target, "wb")
out.write(P.pcapng([]))
for frame in {frames!r}:
    out.write(P.enhanced(time.time_ns(), frame))
    out.flush()
    time.sleep(0.01)
time.sleep(max(int(x[9:]) for x in line if x.startswith("duration:")))
print("Packets captured: {count}", "Packets received/dropped on interface 'x': {count}/{lost} (pcap:0)", sep="\\n",
      file=sys.stderr)
"""


@pytest.fixture
def tap(tmp_path, monkeypatch):
    """A capture program that writes these frames, then waits for the end of its duration."""
    def install(*frames, lost=0):
        path = tmp_path / "dumpcap"
        text = DUMPCAP.format(tests=str(Path(__file__).parent), frames=list(frames), count=len(frames), lost=lost)
        path.write_text(f"#!{sys.executable}\n{text}")
        path.chmod(0o755)
        monkeypatch.setattr(live, "detect", lambda: live.CaptureTool("dumpcap", path))
    return install


def exchange_of(tape, client="192.168.42.20", server="192.168.42.9"):
    """A web page read without encryption, and a connection that nobody answers."""
    P.Session(tape, client, server, 80).open().send("client", b"GET / HTTP/1.1\r\nHost: nas.lan\r\n\r\n").send(
        "server", b"HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n").close()
    P.Session(tape, client, server, 9000, 50_001).segment("client", "S", after=3000)
    return tape.add(P.arp(1, P.card(client), client, server))


def test_a_capture_file_is_read_without_storing_anything(cli, net, tmp_path, private_home):
    file = exchange_of(P.Tape()).save(tmp_path / "office.pcap")
    text = cli("capture", "analyse", file)
    for part in ("office.pcap", "TCP connections  2, 1 without answer", "One connection received no answer.",
                 "Hypothesis  ", "To do next  ", "Largest conversations", "tcp/80 HTTP", "nas.lan", "No answer"):
        assert part in text, part
    assert "Nothing was added to an inventory." in cli.err and not private_home.exists()
    data = cli.json("capture", "analyse", file)
    assert data["run"] is None and data["analysis"]["schema"] == 1 and len(data["analysis"]["conversations"]) == 2
    silent = next(o for o in data["observations"] if o["id"] == "tcp-silent")
    assert (silent["weight"], silent["result"]) == ("check", "One connection received no answer.")
    assert silent["next"].startswith("Test the same port") and silent["evidence"]
    assert "The 1 largest of 2. To see more of them: --limit 2" in cli("capture", "analyse", file, "--limit", "1")
    (tmp_path / "x.pcap").write_bytes(b"not a capture")
    for line in (["analyse", tmp_path / "x.pcap"], ["analyse", tmp_path / "none.pcap"], ["analyse", "last"],
                 ["analyse", file, "--outside", "--no-import"], ["show", "last"]):
        cli("capture", *line, code=2)
        assert cli.err.startswith("Error: ") and not cli.out
    cli("capture", "show", file, code=2)
    assert f"capture analyse {file}" in cli.err


def test_an_imported_capture_is_shown_again_from_its_run(office, tmp_path):
    file = exchange_of(P.Tape()).save(tmp_path / "office.pcap")
    office("capture", "analyse", file, "--no-import")
    assert office.json("inventory")["devices"] == office.json("runs")["runs"] == []
    text = office("capture", "analyse", file)
    assert "office.pcap (Packet capture): run 1, 2 devices, 2 new." in text and "One connection received" in text
    assert [d["address"] for d in office.json("inventory")["devices"]] == ["192.168.42.9", "192.168.42.20"]
    office("import", file)      # The usual import does the same, and tells where the analysis is.
    assert "ruxnetmap capture show 2" in office.err
    file.unlink()
    assert "One connection received no answer." in office("capture", "show", "1")
    assert office.json("capture", "1")["run"] == 1
    data = office.json("capture")
    assert data["captures"] == [] and [r["id"] for r in data["runs"]] == [2, 1]
    assert data["runs"][0]["file"] == "office.pcap" and data["runs"][0]["devices"] == 2
    ws = Workspaces().last()
    other = Timeline(ws).run()
    ws.close()
    office("capture", "show", str(other.run_id), code=2)
    assert "is not the analysis of a capture" in office.err
    # Outside of the perimeter, a private address is only kept on request.
    away = exchange_of(P.Tape(), "10.9.0.20", "10.9.0.9").save(tmp_path / "away.pcap")
    assert office.json("capture", "analyse", away)["devices"] == 0 and "--outside" in office.err
    assert office.json("capture", "analyse", away, "--outside")["devices"] == 2


RECORD = ("capture", "record", "--interface", "eth-test")


def test_a_recording_needs_an_interface_and_an_end(office, net, tap, monkeypatch):
    tap()
    for line, said in ((["capture", "record"], "--interface, --duration, --size"),
                       ([*RECORD, "--duration", "60s"], "--size"), ([*RECORD, "--size", "5"], "--duration"),
                       ([*RECORD, "--duration", "2d", "--size", "5"], "between 1 and 86400 seconds"),
                       ([*RECORD, "--duration", "60s", "--size", "5000"], "between 1 and 1024"),
                       ([*RECORD, "--duration", "60s", "--size", "2", "--files", "3"], "at least 1 MB"),
                       (["capture", "record", "--interface", "eth9", "--duration", "60s", "--size", "5"], "eth9")):
        office(*line, code=2)
        assert said in office.err, line
    office(*RECORD, "--duration", "60s", "--size", "5", code=3)
    assert "add --yes" in office.err and "dumpcap -i eth-test -s 128" in office.err
    monkeypatch.setattr(live, "detect", lambda: live.CaptureTool("dumpcap", Path("/x/dumpcap"), Message(
        "This user cannot capture.")))
    office(*RECORD, "--duration", "60s", "--size", "5", "--yes", code=5)
    assert "This user cannot capture." in office.err and office.json("capture")["captures"] == []


@POSIX
def test_a_recording_is_announced_kept_shown_and_erased(office, net, tap):
    frames = [data for _time, _tap, _size, data in exchange_of(P.Tape()).packets]
    tap(*frames, lost=3)
    line = (*RECORD, "--duration", "1s", "--size", "5", "--filter", "tcp port 80", "--yes")
    text = office(*line)
    for part in ("Capture on Ethernet test", "1 s at most", "5 MB at most", "tcp port 80", "Headers",
                 "-f 'tcp port 80' -q -a duration:1 -a filesize:5000 -w", "allowed to read the traffic"):
        assert part in office.err, part
    assert f"Packets     {len(frames)}" in text and "Lost        3" in text and "too slow" in office.err
    kept, = office.json("capture")["captures"]
    assert (kept["interface"], kept["filter"], kept["whole"]) == ("Ethernet test", "tcp port 80", False)
    assert kept["packets"] == len(frames) and Path(kept["files"][0]).is_file() and kept["until"]
    shown = office("capture", "show", "last")
    assert kept["name"] in shown and "Largest conversations" in shown and office("capture", kept["name"]) == shown
    assert office.json("capture", "analyse", "last", "--no-import")["run"] is None
    # What this computer recorded also describes this computer itself.
    assert office.json("capture", "analyse", kept["name"])["run"] == 1
    office("capture", "delete", kept["name"], code=3)
    office("capture", "delete", "last", "--yes", code=2)
    assert office.json("capture", "delete", kept["name"], "--yes")["deleted"] == kept["name"]
    assert office.json("capture")["captures"] == [] and not Path(kept["files"][0]).exists()
    assert kept["name"] in office("capture", "show", "1")
    office(*RECORD, "--duration", "60s", "--size", "5", "--filter", "porto 80", "--yes", code=2)
    assert "is not valid: syntax error" in office.err


@POSIX
def test_complete_packets_and_several_files_are_announced(office, net, tap):
    tap(P.arp(1, P.card("192.168.42.20"), "192.168.42.20", "192.168.42.1"))
    document = json.loads(office(*RECORD, "--duration", "1s", "--size", "20", "--files", "4", "--whole", "--yes",
                                 "--json", code=None))
    assert "passwords and the documents" in " ".join(document["notices"]) and "4 files that replace" in office.err
    assert "-s 262144" in office.err and "-b filesize:5000 -b files:4" in office.err
    assert document["data"]["capture"]["whole"] is True


@POSIX
def test_a_capture_stopped_with_the_keyboard_is_kept(office, net, tap):
    tap(P.arp(1, P.card("192.168.42.20"), "192.168.42.20", "192.168.42.1"))
    started = time.monotonic()
    threading.Timer(1.0, os.kill, (os.getpid(), signal.SIGINT)).start()
    document = office.json(*RECORD, "--duration", "60s", "--size", "5", "--yes", code=4)
    assert time.monotonic() - started < 20 and document["status"] == "partial" and "Stopping." in office.err
    assert document["data"]["capture"]["bytes"] > 0 and len(office.json("capture")["captures"]) == 1


CORE = "00:1b:54:00:00:02"


@POSIX
def test_the_switch_tells_the_port_of_this_computer(office, net, tap, monkeypatch):
    monkeypatch.setattr(live, "LLDP_SECONDS", 0.5)
    office("workspace", "scope", "add", "192.168.60.0/24")
    lldp = P.lldp(CORE, "Gi1/0/24", name="sw-core", address="192.168.60.2")
    tap(lldp)
    assert office.json("capture", "switch", "--duration", "5s", "--no-import")["run"] is None
    text = office("capture", "switch", "--duration", "5s")
    assert "sw-core, port Gi1/0/24" in text and "Announced by" in text and "Nothing is sent." in office.err
    assert "Announcements of the switch, Ethernet test" in office("runs")
    cable, = [e for e in office.json("topology")["links"] if e["layer"] == "physical"]
    assert {cable["from_port"], cable["to_port"]} == {"Ethernet test", "Gi1/0/24"}
    # Two devices on one cable: the port is not certain, and nothing is invented.
    tap(lldp, P.lldp("00:1b:54:00:00:09", "PC", name="phone-9", address="192.168.60.9"))
    document = office.json("capture", "switch", "--duration", "5s", "--no-import", code=1)
    assert document["data"]["certain"] is False and len(document["data"]["neighbours"]) == 2
    assert "the port is not certain" in " ".join(document["notices"])
    tap()
    assert "The port of this computer is not known." in office("capture", "switch", "--duration", "5s", code=1)
    office("capture", "switch", "--duration", "1h", code=2)


# Throughput

IPERF = """
import json, sys
line = sys.argv[1:]
open({log!r}, "a").write(" ".join(line) + "\\n")
size = {mbps} * 125000
if "-s" in line and {alone}:
    sys.exit(print(json.dumps({{"start": {{}}, "intervals": [], "end": {{}}, "error": "idle timeout"}})))
total = {{"start": 0, "end": 2, "seconds": 2, "bytes": 2 * size, "bits_per_second": size * 8, "retransmits": 0}}
host = {{"host": "192.168.42.9", "port": 5201}}
print(json.dumps({{
    "start": {{"version": "iperf 3.16", "timestamp": {{"timesecs": 1}}, "connecting_to": host,
               "accepted_connection": host,
               "test_start": {{"protocol": "TCP", "num_streams": 1, "reverse": int("-R" in line)}}}},
    "intervals": [{{"sum": {{"start": n, "end": n + 1, "seconds": 1, "bytes": size}}}} for n in range(2)],
    "end": {{"sum_sent": total, "sum_received": total,
             "cpu_utilization_percent": {{"host_total": 5, "remote_total": 5}}}}}}))
"""


@pytest.fixture
def iperf(tmp_path, monkeypatch):
    """An iPerf3 that measures what the test decides. Returns the commands that were started."""
    def install(mbps=941, alone=False):
        path = tmp_path / "iperf3"
        text = IPERF.format(log=str(tmp_path / "iperf.log"), mbps=mbps, alone=alone)
        path.write_text(f"#!{sys.executable}\n{text}")
        path.chmod(0o755)
        monkeypatch.setattr(throughput, "detect", lambda: throughput.Iperf3(path, (3, 16)))
        monkeypatch.setattr(throughput, "OBSERVED", 0.001)
        log = tmp_path / "iperf.log"
        return lambda: log.read_text().splitlines() if log.exists() else []
    return install


@POSIX
def test_a_throughput_test_is_read_accepted_and_kept(office, net, iperf):
    started = iperf()
    line = ("throughput", "192.168.42.9", "--seconds", "2")
    office(*line, code=3)
    for part in ("TCP test of 2 s with 192.168.42.9", "takes all the available throughput",
                 "What this computer runs", "-c 192.168.42.9 -p 5201 -t 2", "Start this on the device first",
                 "  iperf3 -s -1 -p 5201", "add --yes"):
        assert part in office.err, part
    assert not started() and not office.out
    text = office(*line, "--yes")
    assert "Works" in text and "Conclusion: 941 Mbit/s from this computer to 192.168.42.9." in text
    assert "diagnostics results 1" in office.err and "941 Mbit/s" in office("diagnostics", "results", "1")
    data = office.json("throughput", "test", "192.168.42.9", "--direction", "both", "--port", "5300", "--streams",
                       "2", "--rate", "50", "--no-save", "--yes")
    assert data["diagnostic"] is None and data["plan"]["directions"] == ["send", "receive"]
    assert [" -R " in f" {c} " for c in started()[1:]] == [False, True] and "-b 25000000" in started()[-1]
    assert data["plan"]["counterpart"] == "iperf3 -s -p 5300" and len(data["steps"]) >= 2
    data = office.json(*line, "--udp", "--no-save", "--yes", code=None)
    assert " -u " in started()[-1] and data["plan"]["mbps"] == 10


@POSIX
def test_a_throughput_test_stays_inside_the_perimeter(office, net, iperf, monkeypatch):
    started = iperf()
    office("throughput", "10.9.0.7", "--yes", code=3)
    assert "outside the perimeter" in office.err and "workspace scope add 10.9.0.7" in office.err
    office("workspace", "scope", "add", "9.9.9.0/24", "--public")
    net.extra_routes = [Route(ip_network("9.9.9.0/24"), IP("192.168.42.1"), 7)]
    office("throughput", "9.9.9.9", "--yes", code=3)
    assert "add --public" in office.err and not started()
    assert office.json("throughput", "9.9.9.9", "--seconds", "1", "--public", "--yes")["target"] == "9.9.9.9"
    office("throughput", "192.168.42.9", "--rate", "fast", code=2)
    monkeypatch.setattr(throughput, "detect", lambda: None)
    office("throughput", "192.168.42.9", "--yes", code=5)
    assert "iPerf3 is not installed" in office.err


@POSIX
def test_a_server_waits_for_one_test(office, net, iperf):
    started = iperf(mbps=500)
    office("throughput", "serve", code=3)
    assert "Then start this on the other side" in office.err and "  iperf3 -c 192.168.42.20 -p 5201" in office.err
    data = office.json("throughput", "serve", "--wait", "2min", "--interface", "eth-test", "--yes")
    assert data["target"] == "192.168.42.9" and data["diagnostic"] == 1 and "-s -1 -B 192.168.42.20" in started()[0]
    assert "500 Mbit/s from 192.168.42.9 to this computer." in data["conclusion"] and data["plan"]["seconds"] == 120
    iperf(alone=True)
    document = office.json("throughput", "serve", "--wait", "10s", "--yes", code=1)
    assert document["data"]["verdict"] == "unknown" and document["data"]["diagnostic"] is None
    office("throughput", "serve", "--wait", "5s", "--yes", code=2)


# Monitoring

@pytest.fixture
def watched(office, net, monkeypatch):
    """Two devices that answer, in a watch that does not wait between two confirmations."""
    monkeypatch.setattr(checks, "ECHOES", 1)
    monkeypatch.setattr(watch, "AGAIN", 0.02)
    net.macs["192.168.42.66"] = ()
    office("monitor", "add", "192.168.42.9")
    office("monitor", "add", "192.168.42.1", "--every", "5min", "--failures", "2")
    return office


def test_a_monitor_is_described_before_it_sends_anything(office, net):
    text = office("monitor", "add", "192.168.42.9", "--every", "2min", "--latency", "50", "--loss", "20",
                  "--successes", "3")
    assert "Monitor 1: 192.168.42.9, Reachability, every 2 min." in text and "Sends: One echo request" in office.err
    assert "monitor run" in office.err and "monitor check" in office.err
    office("monitor", "add", "192.168.42.9:443", "--paused")
    office("monitor", "add", "192.168.42.9:8443", "--kind", "certificate", "--name", "nas.lan", "--days", "14")
    office("monitor", "add", "192.168.42.0/24")
    found = office.json("monitor")["monitors"]
    assert [(m["kind"], m["target"], m["port"]) for m in found] == [
        ("reachability", "192.168.42.9", None), ("service", "192.168.42.9", 443),
        ("certificate", "192.168.42.9", 8443), ("inventory", "192.168.42.0/24", None)]
    assert found[0]["limits"] == {"failures": 3, "returns": 3, "latency_ms": 50, "loss": 20, "days": 30}
    assert found[1]["enabled"] is False and "Paused" in office("monitor") and found[2]["name"] == "nas.lan"
    assert found[2]["limits"]["days"] == 14 and found[0]["state"] == "unknown" and not net.calls
    for line, code in ((["add", "192.168.42.9"], 2), (["add", "10.9.0.7"], 3), (["add", "10.9.0.0/24"], 3),
                       (["add", "nobody"], 2), (["add", "192.168.42.9:80", "--kind", "reachability"], 2),
                       (["add", "192.168.42.1", "--every", "5s"], 2), (["change", "1"], 2), (["change", "9"], 2),
                       (["pause", "1", "9"], 2), (["remove", "9", "--yes"], 2), (["trend", "9"], 2)):
        office("monitor", *line, code=code)
        assert office.err.startswith("Error: "), line
    assert office.json("monitor")["monitors"] == found


def test_a_monitor_follows_a_device_of_the_inventory(site):
    site("device", "set", "nas-01", "alias=Main storage")
    assert "192.168.42.9, Reachability" in site("monitor", "add", "Main storage")
    assert "192.168.42.30:80, TCP service" in site("monitor", "add", "web-01.example.net:80")
    text = site("monitor")
    assert "Main storage" in text and "web-01.example.net" in text and "Not checked yet" in text


def test_a_monitor_is_changed_paused_and_removed(watched):
    watched("monitor", "change", "1", "--every", "10min", "--failures", "5")
    changed = watched.json("monitor")["monitors"][0]
    assert (changed["period"], changed["limits"]["failures"], changed["limits"]["returns"]) == (600, 5, 2)
    watched("monitor", "pause", "1", "2")
    watched("monitor", "check", code=2)
    assert "There is no active monitor." in watched.err
    # A target that left the perimeter can stay paused, and is not checked again.
    watched("workspace", "scope", "remove", "192.168.42.0/24")
    watched("monitor", "resume", "1", code=3)
    assert "workspace scope add 192.168.42.9" in watched.err
    watched("workspace", "scope", "add", "192.168.42.0/24")
    watched("monitor", "resume", "1")
    assert [m["enabled"] for m in watched.json("monitor")["monitors"]] == [True, False]
    watched("monitor", "remove", "1", code=3)
    assert watched.json("monitor", "remove", "1", "2", "--yes")["removed"] == [1, 2]
    assert watched.json("monitor")["monitors"] == []


def test_one_pass_says_whether_something_is_wrong(watched, net):
    text = watched("monitor", "check")
    assert text.count("Works") == 2 and "Every monitor works." in watched.err
    # A single failure is confirmed before it is told, and told once.
    net.echoes.pop("192.168.42.9")
    net.macs["192.168.42.9"] = ()
    data = watched.json("monitor", "check", code=1)["data"]
    assert data["attention"] == [1] and [m["state"] for m in data["monitors"]] == ["failed", "ok"]
    alert, = data["alerts"]
    assert alert["state"] == "failed" and alert["text"] == "192.168.42.9 does not answer."
    assert watched.json("monitor", "check", code=1)["data"]["alerts"] == []
    assert "192.168.42.9 does not answer." in watched("monitor", "check", "--quiet", code=1) and not watched.err
    # A planned maintenance is not a problem to report.
    watched("monitor", "maintenance", "add", "--for", "1h", "--target", "192.168.42.9", "--note", "New disk")
    assert watched.json("monitor", "check")["attention"] == []
    watched("monitor", "maintenance", "remove", "1")
    net.echoes["192.168.42.9"] = 0.9
    data = watched.json("monitor", "check")
    assert data["alerts"][0]["text"].startswith("Back to normal.")
    trend = watched.json("monitor", "trend", "1")
    assert trend["outage_count"] == 1 and trend["failures"] >= 3 and trend["outages"][0]["end"]


def test_a_pass_always_ends_and_never_invents_a_result(watched, monkeypatch):
    """The disk is full: nothing can be kept, and what was known before is not presented as the result."""
    watched("monitor", "check")

    def full(self, *_):
        raise StorageError("The disk is full. Nothing was written.")
    monkeypatch.setattr("ruxnetmap.cli.monitoring.SPARE", 1)
    monkeypatch.setattr("ruxnetmap.cli.monitoring.AGAIN", 0.02)
    monkeypatch.setattr(Monitors, "note", full)
    started = time.monotonic()
    document = watched.json("monitor", "check", code=1)
    assert time.monotonic() - started < 10 and "The disk is full." in " ".join(document["notices"])
    assert {(m["state"], m["last"]) for m in document["data"]["monitors"]} == {
        ("unknown", "Not measured during this pass.")}


def test_a_pass_from_a_lost_network_blames_no_device(watched, net):
    watched("monitor", "check")
    net.nics = ()
    document = watched.json("monitor", "check", code=1)
    assert {m["state"] for m in document["data"]["monitors"]} == {"unknown"} and document["notices"]
    assert not document["data"]["alerts"] and watched.json("monitor", "alerts")["alerts"] == []
    # What was known about the devices is not lost with the network of this computer.
    assert {m["state"] for m in watched.json("monitor")["monitors"]} == {"ok"}


@POSIX
def test_the_watch_displays_one_line_per_change_until_the_keyboard_ends_it(watched, net):
    def cut():
        net.echoes.pop("192.168.42.9")
        net.macs["192.168.42.9"] = ()
    watched("monitor", "change", "1", "--every", "30s", "--failures", "2")
    threading.Timer(0.8, cut).start()
    threading.Timer(1.0, lambda: running[0].check_now()).start()
    threading.Timer(2.0, os.kill, (os.getpid(), signal.SIGINT)).start()
    running, create = [], watch.Watch.start

    def started(self):
        running.append(self)
        create(self)
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(watch.Watch, "start", started)
        text = watched("monitor", "run")
    lines = [x for x in text.splitlines() if not x.startswith(" ")]
    assert [x.split()[0] for x in lines] == ["Works", "Works", "Problem"], text
    assert "192.168.42.9 does not answer." in lines[2] and "Ctrl+C ends it." in watched.err
    alert, = watched.json("monitor", "alerts", "--new")["alerts"]
    assert alert["state"] == "failed" and not running[0].running


def test_alerts_are_read_once(watched, net):
    net.echoes.clear()
    net.macs = {}
    net.echoes["192.168.42.1"] = 0.4
    watched("monitor", "check", code=1)
    net.echoes["192.168.42.9"] = 0.9
    watched("monitor", "check")
    text = watched("monitor", "alerts")
    assert text.index("Back to normal.") < text.index("does not answer.") and text.count("(new)") == 2
    assert "2 alerts were not read." in watched("monitor") + watched.err
    assert watched.json("monitor", "alerts", "--limit", "1")["more"] is True
    assert watched.json("monitor", "alerts", "--monitor", "2")["alerts"] == []
    first = watched.json("monitor", "alerts")["alerts"][-1]["id"]
    assert watched.json("monitor", "alerts", first, "--read")["read"] == [first]
    assert [a["read"] for a in watched.json("monitor", "alerts")["alerts"]] == [False, True]
    watched("monitor", "alerts", "--read")
    assert watched.json("monitor", "alerts", "--new")["alerts"] == [] and "not read" not in watched("monitor")
    for wrong in (["99", "--read"], ["1"], ["--monitor", "9"]):
        watched("monitor", "alerts", *wrong, code=2)


def test_maintenance_windows_are_planned_once_or_every_week(office):
    office("monitor", "maintenance", "add", "--days", "sat,SUN,1", "--from", "22:00", "--to", "02:00")
    assert "Every week, Monday, Saturday, Sunday, from 22:00 to 02:00" in office.out
    office("monitor", "maintenance", "add", "--from", "2099-12-31 22:00", "--to", "2100-01-01 02:00", "--target",
           "192.168.42.0/24", "--note", "Migration")
    weekly, once = (next(w for w in office.json("monitor", "maintenance")["windows"] if bool(w["days"]) is every)
                    for every in (True, False))
    assert weekly["days"] == [1, 6, 7] and weekly["next"] and once["note"] == "Migration" and not once["active"]
    assert "Planned" in office("monitor", "maintenance") and "every monitor" in office.out
    office("monitor", "maintenance", "add", "--for", "30min")
    assert "In progress" in office("monitor", "maintenance")
    for wrong in (["--for", "1h", "--to", "2099-01-01 10:00"], [], ["--days", "sat", "--for", "1h"],
                  ["--days", "someday", "--from", "22:00", "--to", "23:00"], ["--from", "22:00", "--for", "1h"],
                  ["--from", "2020-01-01 10:00", "--for", "1h"], ["--for", "1h", "--target", "192.168.42.9/24"],
                  ["--from", "2099-01-02 10:00", "--to", "2099-01-01 10:00"]):
        office("monitor", "maintenance", "add", *wrong, code=2)
        assert office.err.startswith("Error: "), wrong
    office("monitor", "maintenance", "remove", "9", code=2)
    office("monitor", "maintenance", "remove", str(weekly["id"]))
    assert len(office.json("monitor", "maintenance")["windows"]) == 2


def test_a_trend_separates_what_was_measured_from_what_is_not_known(watched):
    ws = Workspaces().last()
    store, now = Monitors(ws), datetime.now(UTC)
    for minute in range(60, 0, -1):
        broken = 20 < minute <= 30
        store.note(store.get(1), Sample(iso(now - timedelta(minutes=minute)), not broken, None if broken else 2.0))
    ws.close()
    text = watched("monitor", "trend", "1", "--since", "2h")
    assert "Interruptions" in text and "10 min" in text and "2 ms to 2 ms, 2 ms on average" in text
    data = watched.json("monitor", "trend", "1", "--since", "2h")
    assert 82 < data["available"] < 85 and 48 < data["measured"] < 52 and data["checks"] == 60
    until = iso(now - timedelta(minutes=35))
    assert watched.json("monitor", "trend", "1", "--since", "2h", "--until", until)["available"] == 100
    watched("monitor", "trend", "1", "--since", "1h", "--until", "2h", code=2)
    assert "Not measured" in watched("monitor", "trend", "2")


def snapshot(folder):
    return {p.relative_to(folder): (p.stat().st_mtime_ns, p.stat().st_size) for p in folder.rglob("*")
            if p.is_file() and not p.name.endswith(("-shm", "-wal"))}


def test_doctor_explains_everything_and_changes_nothing(cli, net, private_home):
    cli("doctor")
    assert not private_home.exists() and "None yet. A discovery needs one." in cli.out
    cli("workspace", "create", "Office")
    before = snapshot(private_home)
    checks = {c["id"]: c for c in cli.json("doctor")["checks"]}
    assert snapshot(private_home) == before
    assert {"interfaces", "icmp", "arp", "nmap", "capture", "iperf3", "extra-gui", "extra-snmp", "data",
            "workspaces", "vulnerabilities", "language"} <= set(checks)
    assert checks["nmap"]["state"] == "absent" and checks["nmap"]["fix"]
    assert checks["interfaces"]["state"] == "works" and "192.168.42.20/24" in checks["interfaces"]["result"]
    assert all(c["fix"] or c["state"] == "works" for c in checks.values())
    assert {kind for kind, ip in net.calls if ip != "127.0.0.1"} == set()


def test_doctor_proposes_a_package_that_exists(cli, net, monkeypatch):
    """The name of a package is not always the one of its program."""
    monkeypatch.setattr(throughput, "detect", lambda: None)

    def missing():
        raise ToolError("No capture program is installed.")
    monkeypatch.setattr(live, "detect", missing)

    def proposed(manager):
        monkeypatch.setattr("shutil.which", lambda name, **_: f"/usr/bin/{name}" if name == manager else None)
        return {c["id"]: c["fix"] for c in cli.json("doctor", code=None)["checks"]}
    assert proposed("apt")["capture"].endswith("sudo apt install tshark")
    assert proposed("dnf")["capture"].endswith("sudo dnf install wireshark-cli")
    assert proposed("zypper")["iperf3"].endswith("sudo zypper install iperf")
    assert proposed("nothing")["iperf3"] == "Install the package iperf3 of your system."
    monkeypatch.setattr("ruxnetmap.cli.computer.sys", SimpleNamespace(platform="win32"))
    text = proposed("nothing")["iperf3"]
    assert "does not officially support Windows" in text and "https://software.es.net/iperf/" in text


def test_doctor_names_what_an_extra_lacks(cli, net, monkeypatch):
    monkeypatch.setattr("ruxnetmap.cli.computer._package", lambda name: "1.0" if name == "pysnmp" else "")
    checks = {c["id"]: c for c in cli.json("doctor")["checks"]}
    extra = checks["extra-snmp"]
    assert extra["state"] == "limited" and "Missing: cryptography, keyring." in extra["result"]
    assert "rux-netmap[snmp]" in extra["fix"] and checks["extra-gui"]["state"] == "absent"
    assert "passwords" not in checks


def test_doctor_reports_what_prevents_the_work(cli, net, private_home, monkeypatch):
    cli("workspace", "create", "Office")
    path = next((private_home / "workspaces").iterdir()) / DATABASE
    path.write_bytes(b"not a database" * 100)

    def refused(*_, **__):
        raise PermissionError(1, "Operation not permitted")
    net.echo = refused
    net.resolves_directly = False
    monkeypatch.setattr(nmap, "detect", lambda path=None: NmapInfo(Path("/x/nmap"), "7.60",
                                                                   problem=Message("Nmap 7.60 is too old.")))
    checks = {c["id"]: c for c in cli.json("doctor", code=1)["data"]["checks"]}
    assert {k for k, c in checks.items() if c["state"] == "problem"} == {"icmp", "nmap", "workspaces"}
    assert checks["arp"]["state"] == "limited"
    net.nics = ()
    assert "problems to correct" in cli("doctor", code=1)

    def unsupported():
        raise OSError("Not on this system.")
    monkeypatch.setattr(application, "native_backend", unsupported)
    assert "Not on this system." in cli("doctor", code=1)
    cli("interfaces", code=5)


def test_interfaces(cli, net):
    net.nics = (ETH, ETH.__class__(index=1, name="lo", kind="loopback", addresses=ETH.addresses))
    assert "192.168.42.20/24" in cli("interfaces") and "lo " not in cli.out and "--all" in cli.err
    assert "Loopback" in cli("interfaces", "--all")
    assert [i["name"] for i in cli.json("interfaces")["interfaces"]] == ["eth-test", "lo"]


# Documentation

DOC = Path(__file__).parents[1] / "docs" / "CLI.md"


def documented(title):
    """The keys written in the row of a table, in the chapter of the reference about JSON."""
    chapter = DOC.read_text("utf-8").partition(">JSON //")[2]
    row, = (x for x in chapter.splitlines() if x.startswith(f"| {title} |"))
    return set(re.findall(r"`(\w+)`", row.removeprefix(f"| {title} |")))


def test_the_reference_describes_every_command_and_every_exit_code():
    text = DOC.read_text("utf-8")
    assert not [" ".join(line) for line in EVERY if f"| `{' '.join(line)}` |" not in text]
    assert not [c for c in application.Code if f"| {int(c)} | `{c.name.lower()}` |" not in text]
    assert all(f"`{name}`" in text for name in ("RUX_HOME", "RUX_LANG", "RUX_WORKSPACE", "NO_COLOR", *PROFILES))
    # A title is "Title // Short Description", centred, without number. No typographic dash, no emoji.
    titles = [x for x in text.splitlines() if x.startswith(("<h", "#"))]
    assert all(re.fullmatch(r'<h[12] align="center">[A-Z][^/\d]* // [A-Z].*</h[12]>', x) for x in titles)
    assert not re.search("[\u2012-\u2015\u2600-\u27bf\U0001f000-\U0001faff]", text)


def test_the_reference_describes_the_real_documents(site, net, monkeypatch):
    monkeypatch.setattr(sys, "stdin", io.StringIO("maple-syrup\nbirch-syrup\n"))
    answers = {
        "`doctor`": ["doctor"], "`interfaces`": ["interfaces"], "`workspace list`": ["workspace"],
        "`workspace create`, `use`, `show`, `demo`, `restore`": ["workspace", "show"],
        "`workspace scope`": ["workspace", "scope"], "`workspace set`": ["workspace", "set"],
        "`workspace snmp add`": ["workspace", "snmp", "add", "Core", "192.168.42.1", "--user", "reader"],
        "`workspace snmp list`": ["workspace", "snmp"],
        "`workspace backup`, `export`": ["workspace", "backup"], "`inventory`": ["inventory"],
        "`device show`": ["device", "nas-01"], "`device approve`": ["device", "approve", "gw"],
        "`device set`, `tag`, `untag`, `presence`, `merge`, `accept`": ["device", "tag", "nas-01", "x"],
        "`device suggestions`": ["device", "suggestions"], "`topology show`": ["topology"],
        "`topology link`": ["topology", "link", "gw", "nas-01"], "`history`": ["history"],
        "`compare`": ["compare"], "`runs list`": ["runs"], "`runs show`, `rename`": ["runs", "1"],
        "`findings`": ["findings"], "`policy list`": ["policy"], "`vulnerabilities status`": ["vuln"],
        "`policy add`, `enable`, `check`": ["policy", "add", "Web", "--kind", "ports", "--port", "tcp/80"],
        "`policy disable`, `remove`": ["policy", "disable", "Web"],
        "`diagnostics list`": ["diagnostics"], "`diagnostics reference`": ["diagnostics", "reference"],
        "`diagnostics` with a measurement": ["diagnostics", "ping", "192.168.42.1", "--count", "1"],
        "`diagnostics` with a symptom": ["diagnostics", "vanished", "192.168.42.1"],
        "`discover`": ["discover", "192.168.42.1", "--profile", "quick", "--yes"]}
    found = {title: site.json(*line, code=None) for title, line in answers.items()}
    # A key that is written in the reference and absent here depends on an option, which the reference names.
    options = {"`inventory`": {"services"}, "`topology show`": {"file"}, "`device show`": {"evidence", "findings"},
               "`vulnerabilities status`": {"path"}}
    assert {t: set(d) for t, d in found.items()} == {t: documented(t) - options.get(t, set()) for t in answers}
    objects = {
        "Device in a list": found["`inventory`"]["devices"][0], "Check of `doctor`": found["`doctor`"]["checks"][0],
        "Interface": found["`interfaces`"]["interfaces"][0], "Run": found["`runs list`"]["runs"][0],
        "Finding": found["`findings`"]["findings"][0], "Change": found["`history`"]["changes"][0],
        "Plan": found["`discover`"]["plan"], "Device in a comparison": found["`compare`"]["devices"][0],
        "Step of a diagnostic": found["`diagnostics` with a measurement"]["steps"][0],
        "SNMP access": found["`workspace snmp list`"]["accesses"][0],
        "Service in a list": site.json("inventory", "--services")["services"][0]}
    assert {t: set(d) for t, d in objects.items()} == {t: documented(t) - {"doctor"} for t in objects}


# Small parts

def test_dates_and_figures():
    assert [words.percent(v) for v in (None, 100.0, 99.999, 99.5)] == ["", "100 %", "99.99 %", "99.50 %"]
    assert words.seconds_of("30min") == 1800 and words.seconds_of("7d") == 604_800
    assert words.figure(1 << 64) == "1.8e+19" and words.figure(256) == "256"
    assert words.moment("2026-12-01T10:00:00Z") == "2026-12-01T10:00:00.000Z"
    assert "[222 ports]" in words.command("nmap -sS -p T:" + ",".join(str(n) for n in range(2, 446, 2)) + " -n")


def test_the_work_is_stopped_from_another_thread(cli):
    view = application.App(console.Console(quiet=True), SimpleNamespace(workspace="", verbose=False))
    cancel = application.Cancel()
    threading.Timer(0.1, cancel.set).start()
    before = signal.getsignal(signal.SIGINT)
    assert view.stoppable(lambda: cancel.event.wait(20), cancel) and signal.getsignal(signal.SIGINT) is before
    with pytest.raises(ZeroDivisionError):
        view.stoppable(lambda: 1 / 0, cancel)
