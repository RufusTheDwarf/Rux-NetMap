"""Entry point: find the command, run it, and turn every outcome into an exit code."""
from __future__ import annotations

import difflib
import os
import platform
import re
import sys
from argparse import Namespace
from collections.abc import Iterator, Sequence
from dataclasses import dataclass
from importlib import import_module
from typing import Any

from ruxnetmap import config
from ruxnetmap.cli.app import PROGRAM, Answer, App, Code, CommandError, Declined, Handler
from ruxnetmap.cli.console import Console, Sheet
from ruxnetmap.cli.parser import SHARED, WIDTH, Parser, misunderstood, protect, shared
from ruxnetmap.core import i18n
from ruxnetmap.core.errors import ConsentError, RuxError, StopScan, StorageError, TargetDenied, ToolError
from ruxnetmap.core.i18n import N_, _

# What SQLite says about a table that was completed since: the version of the structure did not change with it.
_OLDER = re.compile(r"no such (table|column)|table \w+ has no column")
SCHEMA = 1      # of the JSON document. Keys can be added, none changes or disappears without another number.


@dataclass(frozen=True, slots=True)
class Command:
    name: str
    summary: str
    source: str                      # module:function, imported only when the command is used


@dataclass(frozen=True, slots=True)
class Group:
    name: str
    summary: str
    members: tuple[Command | Group, ...]
    default: str = ""                # what the name of the group does alone
    shortcut: str = ""               # what it does when it is followed by one word that is not a member


WORKSPACE = Group("workspace", N_("Workspaces: networks you may scan, settings, backups"), (
    Command("list", N_("List the workspaces"), "workspaces:listing"),
    Command("create", N_("Create a workspace and make it the current one"), "workspaces:create"),
    Command("use", N_("Choose the current workspace"), "workspaces:use"),
    Command("show", N_("Perimeter, contents and settings of a workspace"), "workspaces:show"),
    Command("demo", N_("Open a demonstration with invented devices"), "workspaces:demo"),
    Group("scope", N_("Perimeter: the networks that may be contacted"), (
        Command("list", N_("List the networks and the exclusions"), "workspaces:scope_list"),
        Command("add", N_("Authorise a network, or exclude a part of it"), "workspaces:scope_add"),
        Command("remove", N_("Remove a network or an exclusion"), "workspaces:scope_remove"),
    ), default="list"),
    Command("set", N_("Read or change the settings"), "workspaces:settings"),
    Command("backup", N_("Copy the database, even during a scan"), "workspaces:backup"),
    Command("export", N_("Write one archive to move the workspace elsewhere"), "workspaces:export"),
    Command("restore", N_("Create a workspace from an archive or a backup"), "workspaces:restore"),
    Command("delete", N_("Move a workspace to the trash folder"), "workspaces:delete"),
), default="list")

THROUGHPUT = Group("throughput", N_("Throughput towards a device, with iPerf3 on both sides"), (
    Command("test", N_("Measure the throughput towards a device"), "throughput:client"),
    Command("serve", N_("Wait for one test that another computer starts"), "throughput:serve"),
), shortcut="test")

MONITOR = Group("monitor", N_("Regular checks of the devices that must not be forgotten"), (
    Command("list", N_("List the monitors and their state"), "monitoring:listing"),
    Command("add", N_("Watch a device, a service, a certificate or a network"), "monitoring:add"),
    Command("change", N_("Change the period or the limits of a monitor"), "monitoring:change"),
    Command("pause", N_("Suspend monitors, and keep their measurements"), "monitoring:pause"),
    Command("resume", N_("Check paused monitors again"), "monitoring:resume"),
    Command("remove", N_("Remove monitors with their measurements"), "monitoring:forget"),
    Command("run", N_("Watch in this terminal until Ctrl+C"), "monitoring:run"),
    Command("check", N_("Make one pass, for a scheduled task"), "monitoring:check"),
    Command("alerts", N_("Read the changes of state, and mark them as read"), "monitoring:alerts"),
    Command("trend", N_("Availability and latency of one monitor over a period"), "monitoring:trend"),
    Group("maintenance", N_("Planned periods without alert"), (
        Command("list", N_("List the maintenance windows"), "monitoring:windows"),
        Command("add", N_("Plan a window, once or every week"), "monitoring:window_add"),
        Command("remove", N_("Remove a window"), "monitoring:window_remove"),
    ), default="list"),
), default="list")

CAPTURE = Group("capture", N_("Captures: read a file, record an interface, find the switch"), (
    Command("list", N_("List the captures and the analyses of this workspace"), "capture:listing"),
    Command("analyse", N_("Read a capture, and add the devices that spoke to the inventory"), "capture:analyse"),
    Command("record", N_("Record the traffic of one interface, with an end"), "capture:record"),
    Command("show", N_("Show an analysis again"), "capture:show"),
    Command("delete", N_("Erase a capture"), "capture:delete"),
    Command("switch", N_("Find the switch and the port where this computer is connected"), "capture:switch"),
), default="list", shortcut="show")

SNMP = Group("snmp", N_("Accounts that read the network equipment"), (
    Command("list", N_("List the accounts and the devices that accept them"), "snmp:listing"),
    Command("add", N_("Record an account created for reading"), "snmp:add"),
    Command("change", N_("Change an account, its addresses or its passwords"), "snmp:change"),
    Command("remove", N_("Remove an account and erase its passwords"), "snmp:forget"),
), default="list")

RUNS = Group("runs", N_("Scans and imports already done"), (
    Command("list", N_("List the runs, the most recent first"), "workspaces:runs_list"),
    Command("show", N_("Plan, coverage, tools and notices of one run"), "workspaces:runs_show"),
    Command("rename", N_("Give a name to a run"), "workspaces:runs_rename"),
), default="list", shortcut="show")

DEVICE = Group("device", N_("One device: evidence, corrections, merging"), (
    Command("show", N_("Every value, with its source, its date and its confidence"), "devices:show"),
    Command("set", N_("Correct or complete values by hand"), "devices:assign"),
    Command("tag", N_("Add tags"), "devices:tag"),
    Command("untag", N_("Remove tags"), "devices:untag"),
    Command("approve", N_("Declare that devices are known and expected"), "devices:approve"),
    Command("presence", N_("Declare a device removed, decommissioned or back"), "devices:presence"),
    Command("merge", N_("Declare that two entries are one device"), "devices:merge"),
    Command("split", N_("Detach one address into a device of its own"), "devices:split"),
    Command("suggestions", N_("Entries that could be the same device"), "devices:suggestions"),
    Command("accept", N_("Accept a suggestion and merge both entries"), "devices:accept"),
    Command("dismiss", N_("Dismiss a suggestion"), "devices:dismiss"),
), shortcut="show")

POLICY = Group("policy", N_("What you expect from the network, checked after each scan"), (
    Command("list", N_("List the policies"), "audit:policy_list"),
    Command("add", N_("Add or replace a policy"), "audit:policy_add"),
    Command("enable", N_("Enable a policy"), "audit:policy_enable"),
    Command("disable", N_("Disable a policy without deleting it"), "audit:policy_disable"),
    Command("remove", N_("Delete a policy"), "audit:policy_remove"),
    Command("check", N_("Compare the inventory with the policies"), "audit:policy_check"),
), default="list")

VULNERABILITIES = Group("vulnerabilities", N_("Public vulnerability data, kept on this computer"), (
    Command("status", N_("Origin, date and size of the local data"), "vulnerabilities:status"),
    Command("update", N_("Download the public data"), "vulnerabilities:update"),
    Command("import", N_("Import public files that were already downloaded"), "vulnerabilities:load"),
    Command("show", N_("Describe one CVE and the devices to verify"), "vulnerabilities:show"),
), default="status", shortcut="show")

SECTIONS: tuple[tuple[str, tuple[Command | Group, ...]], ...] = (
    (N_("First steps"), (
        Command("doctor", N_("Check what this computer can do, and how to correct the rest"), "computer:doctor"),
        Command("interfaces", N_("List the network interfaces of this computer"), "computer:interfaces"),
        WORKSPACE)),
    (N_("Network"), (
        Command("discover", N_("Find the devices and their services"), "scan:discover"),
        Group("diagnostics", N_("Start from a symptom, or make one measurement"), (
            Command("list", N_("List the symptoms and the measurements"), "diagnostics:listing"),
            Command("computer", N_("Check the connection of this computer"), "diagnostics:computer"),
            Command("internet", N_("The Internet does not work"), "diagnostics:internet"),
            Command("device", N_("A device cannot be reached"), "diagnostics:device"),
            Command("names", N_("Names are not resolved"), "diagnostics:names"),
            Command("slow", N_("The network is slow"), "diagnostics:slow"),
            Command("vanished", N_("A device disappeared"), "diagnostics:vanished"),
            Command("application", N_("An application does not answer"), "diagnostics:application"),
            Command("remote", N_("A service works on its device and not from the network"), "diagnostics:remote"),
            Command("duplicate", N_("An address is used twice"), "diagnostics:duplicate"),
            Command("certificate", N_("Read and verify the certificate of a service"), "diagnostics:certificate"),
            Command("dhcp", N_("Find the DHCP servers"), "diagnostics:dhcp"),
            Command("ping", N_("Measure the answers of an address"), "diagnostics:ping"),
            Command("trace", N_("List the routers on the way"), "diagnostics:trace"),
            Command("port", N_("Test TCP ports"), "diagnostics:port"),
            Command("name", N_("Resolve a name with each DNS server"), "diagnostics:name"),
            Command("mtu", N_("Find the largest packet that crosses the path"), "diagnostics:mtu"),
            Command("results", N_("Read the diagnostics already carried out"), "diagnostics:results"),
            Command("reference", N_("Record the network settings of this computer as the expected ones"),
                    "diagnostics:reference"),
        ), default="list"),
        THROUGHPUT, MONITOR, CAPTURE, SNMP)),
    (N_("Inventory"), (
        Command("inventory", N_("List and search the devices and their services"), "devices:inventory"),
        DEVICE,
        Group("topology", N_("Segments, cables and routes, with the certainty of each"), (
            Command("show", N_("Display the map, or write it as a drawing"), "topology:show"),
            Command("link", N_("Declare a cable that no device announces"), "topology:link"),
            Command("unlink", N_("Remove a declared cable"), "topology:unlink"),
        ), default="show"),
        Command("history", N_("Timeline of the changes"), "history:history"),
        Command("compare", N_("Compare two dates or two exported files"), "history:compare"),
        RUNS)),
    (N_("Audit"), (
        Command("findings", N_("Weaknesses to correct, with their evidence"), "audit:findings"),
        POLICY,
        VULNERABILITIES)),
    (N_("Exchange"), (
        Command("report", N_("Write a report"), "exchange:report"),
        Command("import", N_("Add files produced by other tools to the inventory"), "exchange:load"),
        Command("export", N_("Write the inventory in another format"), "exchange:save"))),
)
ROOT = Group(PROGRAM, "", tuple(m for _title, members in SECTIONS for m in members))
ALIASES = {"scan": "discover", "diag": "diagnostics", "vuln": "vulnerabilities"}
# What an administrator can try first for a command that has another name here.
SYNONYMS = {"devices": "inventory", "hosts": "inventory", "services": "inventory --services",
            "ports": "inventory --services", "map": "topology", "changes": "history", "diff": "compare",
            "audit": "findings", "cve": "vulnerabilities", "perimeter": "workspace scope",
            "settings": "workspace set", "dns": "diagnostics name", "watch": "monitor run", "iperf": "throughput",
            "iperf3": "throughput", "pcap": "capture analyse", "sniff": "capture record", "lldp": "capture switch",
            "cdp": "capture switch", "neighbours": "capture switch", "passwords": "snmp"}


def find(words: Sequence[str], *, help: bool = False) -> tuple[Command | Group, str, list[str]]:
    """The command that the first words name, its complete name, and the words left for it.

    A group alone does what its default command does, except when its help is requested.
    """
    node: Command | Group = ROOT
    path, rest = [PROGRAM], list(words)
    while isinstance(node, Group):
        position = next((i for i, w in enumerate(rest) if not w.startswith("-")), None)
        members = {m.name: m for m in node.members}
        name = " ".join(path)
        if position is None:
            if help:
                break
            if not node.default:
                raise CommandError("Something is missing after {name}.", name=name,
                                   hint=_("The commands: {command}", command=f"{name} --help"))
            node = members[node.default]
        else:
            word = ALIASES.get(rest[position], rest[position]) if node is ROOT else rest[position]
            if word in members:
                del rest[position]
                node = members[word]
            elif position and node.default:
                node = members[node.default]      # "runs --limit 5": the word belongs to the option.
            elif node.shortcut and (sum(not w.startswith("-") for w in rest) == 1 or not word.isalpha()):
                node = members[node.shortcut]
            else:
                if position:      # The word can be the value of an option that does not exist.
                    raise misunderstood(rest[:1], SHARED, _("Options are written after the command."))
                meant = _meant(word, node)
                raise CommandError('"{word}" is not a command of {name}.', word=word, name=name,
                                   hint=_("Did you mean {name}?", name=f"{name} {meant}") if meant else
                                   _("The commands: {command}", command=f"{name} --help"))
        path.append(node.name)
    return node, " ".join(path), rest


def _below(group: Group) -> Iterator[tuple[str, str]]:
    """Every name under a group, with the words that lead to it."""
    for member in group.members:
        yield member.name, member.name
        if isinstance(member, Group):
            yield from ((name, f"{member.name} {words}") for name, words in _below(member))


def _meant(word: str, group: Group) -> str:
    """What a wrong word probably designates: another name, a command of a group below, or a typing mistake."""
    if group is ROOT and word in SYNONYMS:
        return SYNONYMS[word]
    below = [words for name, words in _below(group) if name == word]
    if len(below) == 1:
        return below[0]
    names = {m.name: m.name for m in group.members} | (ALIASES if group is ROOT else {})
    close = difflib.get_close_matches(word, names, 1, 0.7)
    return names[close[0]] if close else ""


# Help

def overview(sheet: Sheet, group: Group, path: str) -> None:
    """The commands of a group, or all of them."""
    sheet.line(_("Usage: {program} COMMAND [options]", program=path))
    sheet.line()
    sheet.line(_("Discovers, documents, diagnoses and audits the networks you administer.") if group is ROOT
               else f"{_(group.summary)}.")
    left = max(len(m.name) for m in group.members)
    for title, members in SECTIONS if group is ROOT else ((N_("Commands"), group.members),):
        sheet.heading(_(title))
        sheet.fields(((m.name.ljust(left), _(m.summary)) for m in members), 2)
    if group.default:
        sheet.line()
        sheet.line(_("Without a command: {command}", command=f"{path} {group.default}"))
    if group is ROOT:
        sheet.heading(_("Everywhere"))
        sheet.fields((
            ("-w, --workspace NAME", _("work in this workspace, without making it the current one")),
            ("--json", _("give one JSON document instead of a text")),
            ("--lang CODE, --color WHEN", _("language, and colours: auto, always or never")),
            ("-q, --quiet and -v, --verbose", _("less, or more of what accompanies the result")),
            ("--version", _("show the version"))), 2)
    sheet.line()
    sheet.line(_("Options and examples of a command: {command}", command=f"{path} COMMAND --help"))


def declare(command: Command, parser: Parser) -> Handler:
    """Import the module of a command and let it describe its options."""
    module, _colon, function = command.source.partition(":")
    return getattr(import_module(f"ruxnetmap.cli.{module}"), function)(parser)


def explain(words: Sequence[str], color: str) -> None:
    """The help of a command or of a group."""
    node, path, _rest = find(words, help=True)
    sheet = Sheet(sys.stdout, color)
    if isinstance(node, Group):
        overview(sheet, node, path)
    else:
        parser = Parser(path, min(sheet.width or WIDTH, WIDTH))
        declare(node, parser)
        sheet.write(parser.format_help())


# Outcomes

def describe(problem: Exception) -> tuple[Code, str, str]:
    """Exit code, sentence and advice for an error that was foreseen."""
    if isinstance(problem, CommandError):
        return problem.code, str(problem), str(problem.hint)
    if isinstance(problem, StopScan):
        return Code.PARTIAL, str(problem), ""
    if isinstance(problem, (ConsentError, TargetDenied)):
        return Code.REFUSED, str(problem), ""
    if isinstance(problem, ToolError):
        return Code.UNAVAILABLE, str(problem), _("What this computer can do: {command}",
                                                 command=f"{PROGRAM} doctor")
    if isinstance(problem, StorageError) and _OLDER.match(said := str(problem.message.values.get("error", ""))):
        text = _("This workspace was created by a test version of Rux-NetMap, and its database does not have what "
                 "this command needs ({error}).", error=said)
        return Code.ERROR, text, _("To keep its inventory, export it, then import the file in a new workspace: "
                                   "{command}", command=f"{PROGRAM} export inventory.json")
    if isinstance(problem, RuxError):
        # A message that names an extra concerns an optional component of Python that is not installed.
        return Code.UNAVAILABLE if "extra" in problem.message.values else Code.ERROR, str(problem), ""
    if isinstance(problem, OSError):
        reason = problem.strerror or str(problem)
        if problem.filename:
            return Code.ERROR, _("{file}: {reason}.", file=problem.filename, reason=reason), ""
        return Code.ERROR, _("The system refused the operation: {reason}.", reason=reason), ""
    raise problem


def unexpected(app: App, path: str, defect: Exception) -> str:
    """Keep the details of a defect for its correction, and say where they are."""
    app.logger.error("Unexpected error in %s", path, exc_info=defect)
    log, name = app.log_folder / "rux.log", type(defect).__name__
    if log.is_file():
        return _("Something unexpected happened ({error}). The details are in {path}.", error=name, path=log)
    return _("Something unexpected happened ({error}), and {path} cannot be written.", error=name, path=log)


def document(app: App, path: str, answer: Answer, error: dict[str, Any] | None) -> dict[str, Any]:
    return {"schema": SCHEMA, "generator": f"{config.APP} {config.VERSION}",
            "command": path.removeprefix(PROGRAM).strip(), "status": answer.code.name.lower(),
            "exit_code": int(answer.code), "workspace": app.opened, "data": answer.data or None,
            "notices": app.console.notices, "error": error}


def _language(words: Sequence[str]) -> str:
    """Needed before anything is displayed, the help and the errors included."""
    for i, word in enumerate(words):
        if word == "--lang" and i + 1 < len(words):
            return words[i + 1]
        if word.startswith("--lang="):
            return word.partition("=")[2]
    return ""


def main(argv: Sequence[str] | None = None) -> int:
    words = protect(sys.argv[1:] if argv is None else argv)
    try:
        i18n.set_language(_language(words) or None)
    except (OSError, ValueError):
        i18n.set_language("en")      # The catalogue is missing or damaged. English is written in the code.
    machine = "--json" in words
    app = App(Console(machine=machine), Namespace(workspace="", verbose=False))
    path, answer, error, chosen = PROGRAM, Answer(), None, False
    try:
        options, rest = shared(words)
        machine = options.json
        if rest[:1] == ["help"]:
            rest, options.help = rest[1:], True
        if options.help or not (rest or options.version or machine):
            explain(rest, options.color)
            return int(Code.OK)
        options.workspace = options.workspace or os.environ.get("RUX_WORKSPACE", "")
        app = App(Console(color=options.color, quiet=options.quiet, machine=machine), options)
        if options.version:
            answer = Answer({"version": config.VERSION, "python": platform.python_version()})
            app.console.out.line(f"{config.APP} {config.VERSION}")
        else:
            node, path, rest = find(rest)
            assert isinstance(node, Command)
            parser = Parser(path)
            handler = declare(node, parser)
            answer = handler(app, parser.read(rest, options))
            app.console.narrow()
            if answer.problem is not None:
                error = {"message": str(answer.problem), "hint": str(answer.problem.hint) or None}
    except KeyboardInterrupt:
        answer, error, chosen = Answer(code=Code.INTERRUPTED), {"message": _("Interrupted."), "hint": None}, True
    except Exception as problem:
        chosen = isinstance(problem, (Declined, StopScan))
        try:
            code, message, hint = describe(problem)
        except Exception as defect:
            code, message, hint = Code.DEFECT, unexpected(app, path, defect), ""
        answer, error = Answer(code=code), {"message": message, "hint": hint or None}
    finally:
        app.console.clear()
    if error is not None:
        app.console.fail(error["message"], error["hint"], error=not chosen)
    if machine:
        try:
            app.console.document(document(app, path, answer, error))
        except OSError as problem:      # The disk that receives the document is full, for example.
            answer.code, message, _hint = describe(problem)
            app.console.fail(message)
    app.close()
    return int(answer.code)


if __name__ == "__main__":
    raise SystemExit(main())
