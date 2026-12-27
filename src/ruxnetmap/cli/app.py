"""What every command shares: exit codes, the open workspace, the network and a clean stop."""
from __future__ import annotations

import logging
import os
import signal
import threading
import time
from argparse import Namespace
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import IntEnum
from functools import cached_property
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any, TypeVar

from ruxnetmap import config
from ruxnetmap.cli.console import Console
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import Message, _, plural
from ruxnetmap.core.journal import close_journal, open_journal
from ruxnetmap.core.model import IP
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.net import native_backend
from ruxnetmap.net.base import Interface, NetBackend

if TYPE_CHECKING:
    from ruxnetmap.scope.targets import AddressSet
    from ruxnetmap.storage.workspace import Workspace, Workspaces

T = TypeVar("T")
PROGRAM = "ruxnetmap"
# What asks for the end: Ctrl+C, the system, a terminal that is closed, Ctrl+Break of Windows. Nmap ignores the end
# of its reader and would go on alone, so none of them may simply kill this program.
STOPS = tuple(n for name in ("SIGINT", "SIGTERM", "SIGHUP", "SIGBREAK") if (n := getattr(signal, name, None)))


class Code(IntEnum):
    """Exit codes. Scripts rely on them: a number never changes its meaning."""
    OK = 0
    ATTENTION = 1        # the answer is a problem: a limit chosen with --fail-on, a failed diagnostic
    ERROR = 2            # the request cannot be satisfied as it is written
    REFUSED = 3          # refused by the safety rules, or not confirmed
    PARTIAL = 4          # stopped before the end, what was obtained is kept
    UNAVAILABLE = 5      # a program, a right or an optional component is missing
    DEFECT = 70          # an unexpected error, described in the log
    INTERRUPTED = 130    # left at once with Ctrl+C


class CommandError(RuxError):
    """An error with its exit code and, when there is one, the command that corrects it."""

    def __init__(self, text: str | Message, /, *, code: Code = Code.ERROR, hint: object = "", **values: Any):
        super().__init__(text, **values)
        self.code, self.hint = code, hint


class Declined(CommandError):
    """The operator answered no."""

    def __init__(self) -> None:
        super().__init__("Nothing was done.", code=Code.REFUSED)


@dataclass(slots=True)
class Answer:
    """What a command found. The text was already displayed, the data becomes the JSON document.

    `problem` explains what stopped a command that already has something to show.
    """
    data: dict[str, Any] = field(default_factory=dict)
    code: Code = Code.OK
    problem: CommandError | None = None


Handler = Callable[["App", Namespace], Answer]


class App:
    """Everything a command may need, opened only when it is used."""

    def __init__(self, console: Console, options: Namespace):
        self.console, self.options = console, options
        self._ws: Workspace | None = None
        self._told = False           # that the devices of this workspace are invented

    def close(self) -> None:
        if self._ws is not None:
            self._ws.close()
        if "logger" in self.__dict__:
            close_journal(self.logger)

    @property
    def log_folder(self) -> Path:
        return config.data_dir() / "logs"

    @cached_property
    def logger(self) -> logging.Logger:
        return open_journal(self.log_folder, self.console.err.line if self.options.verbose else None)

    # Workspace

    @cached_property
    def stores(self) -> Workspaces:
        from ruxnetmap.storage.workspace import Workspaces
        return Workspaces()

    @property
    def ws(self) -> Workspace:
        """The workspace named by the operator, or the last one that was used."""
        found = self.ws_if_any
        if found is None:
            if self.stores.all():
                raise CommandError("No workspace can be opened.",
                                   hint=_("To see why: {command}", command=f"{PROGRAM} doctor"))
            raise CommandError("There is no workspace yet. It holds the networks you may scan and what is found "
                               "there.", hint=self.first_workspace())
        return found

    @property
    def ws_if_any(self) -> Workspace | None:
        found = self._found()
        self._say_invented()
        return found

    def _found(self) -> Workspace | None:
        if self._ws is None:
            from ruxnetmap.engine.scan import recover
            from ruxnetmap.storage.workspace import Workspace
            wanted = self.options.workspace
            # Naming a workspace for one command does not make it the current one.
            self._ws = Workspace(self.folder(wanted)) if wanted else self.stores.last()
            if self._ws is not None and recover(self._ws, self.logger):
                self.console.notice(_("The last scan was interrupted with the program. What it stored is kept."))
        return self._ws

    @property
    def site(self) -> Workspace | None:
        """The workspace whose perimeter was written by the operator. The demonstration authorises nothing: real
        devices can use the private addresses that were invented for it."""
        ws = self._found()
        return None if ws is None or ws.synthetic else ws

    @property
    def own_ws(self) -> Workspace:
        """The workspace of a command that measures or keeps something real, which is never the demonstration."""
        if self._found() is not None and self.site is None:
            raise CommandError("The demonstration only holds what was invented for it: nothing real is measured or "
                               "kept in it.", code=Code.REFUSED, hint=self.first_workspace())
        return self.ws

    def _say_invented(self) -> None:
        """A part of the result: it stays when the output is redirected, or when the notices are not wanted."""
        if self._told or self._ws is None or not self._ws.synthetic:
            return
        self._told = True
        text = _("Demonstration: every device and every result of this workspace is invented.")
        if self.console.machine:
            self.console.notice(text)
        else:
            self.console.out.banner = text

    def folder(self, name: str) -> Path:
        try:
            return self.stores.path(name)
        except RuxError as exc:
            raise CommandError(exc.message, hint=_("The workspaces: {command}",
                                                   command=f"{PROGRAM} workspace")) from exc

    def adopt(self, ws: Workspace) -> Workspace:
        if self._ws is not None:
            self._ws.close()
        self._ws, self._told, self.console.out.banner = ws, False, ""
        self._say_invented()
        return ws

    @property
    def opened(self) -> dict[str, Any] | None:
        if self._ws is None:
            return None
        try:
            return {"id": self._ws.id, "name": self._ws.name, "synthetic": self._ws.synthetic}
        except RuxError:      # The error that is being reported concerns this database.
            return {"id": self._ws.id, "name": "", "synthetic": False}

    def first_workspace(self) -> str:
        """How to create a workspace, with the network of this computer as the example."""
        try:
            link = self.interface()
        except (RuxError, OSError):
            link = None      # The usual example is enough to understand.
        network = next((str(n) for n in link.networks(4)), "") if link else ""
        return _("To create one: {command}",
                 command=f"{PROGRAM} workspace create Office --scope {network or '192.168.1.0/24'}")

    def open_findings(self) -> dict[str, set[str]]:
        """The open findings and, apart from them, the vulnerabilities that a version only suggests."""
        from ruxnetmap.audit.rules import VULNERABILITY
        found: dict[str, set[str]] = {"findings": set(), "vulnerabilities": set()}
        for item in self.ws.findings.select(open_only=True):
            found["vulnerabilities" if item.kind == VULNERABILITY else "findings"].add(item.id)
        return found

    def since(self, before: dict[str, set[str]]) -> dict[str, dict[str, int]]:
        """What opened and what was resolved, in numbers."""
        return {kind: {"open": len(now), "new": len(now - before[kind]), "resolved": len(before[kind] - now)}
                for kind, now in self.open_findings().items()}

    def reassess(self) -> dict[str, dict[str, int]]:
        """Apply the rules again after a decision that they depend on."""
        from ruxnetmap.audit.engine import evaluate
        before = self.open_findings()
        for text in evaluate(self.ws)["notices"]:
            self.console.notice(text)
        counts = self.since(before)
        found, possible, tell = counts["findings"], counts["vulnerabilities"], self.console.tell
        if new := found["new"]:
            tell(plural(new, "{count} new finding.", "{count} new findings."))
        if gone := found["resolved"]:
            tell(plural(gone, "{count} finding is resolved.", "{count} findings are resolved."))
        if new := possible["new"]:
            tell(plural(new, "{count} new possible vulnerability.", "{count} new possible vulnerabilities."))
        if gone := possible["resolved"]:
            tell(plural(gone, "{count} possible vulnerability no longer applies.",
                        "{count} possible vulnerabilities no longer apply."))
        return counts

    # Network

    @cached_property
    def net(self) -> NetBackend:
        try:
            return native_backend()
        except OSError as exc:
            raise CommandError("{error}", code=Code.UNAVAILABLE, error=exc) from exc

    def named_interface(self, wanted: str) -> Interface:
        known = self.net.interfaces()
        text = wanted.casefold()
        found = [i for i in known if text in (i.name.casefold(), i.label.casefold(), str(i.index))
                 or wanted in map(str, i.own_addresses)]
        if not found:
            raise CommandError("There is no interface called {name}. Known interfaces: {names}.",
                               name=wanted, names=", ".join(i.title for i in known) or "-")
        return found[0]

    def interface(self, wanted: str = "") -> Interface | None:
        """The interface named by the operator or chosen for the workspace, else the main one."""
        chosen = wanted or (self._ws.setting("interface") if self._ws is not None else "")
        if chosen:
            return self.named_interface(chosen)
        usable = [i for i in self.net.interfaces() if i.up and i.addresses and i.kind != "loopback"]
        return next((i for i in usable if i.gateways), None) or next(iter(usable), None)

    def ways(self, addresses: Iterable[IP]) -> tuple[list[Interface], list[IP]]:
        """The interfaces that lead to these addresses, and the addresses without any route."""
        known = {i.index: i for i in self.net.interfaces()}
        found: dict[int, Interface] = {}
        lost = []
        for ip in addresses:
            own = next((i for i in known.values() if ip in i.own_addresses), None)
            route = None if own else self.net.route_to(ip)
            link = own or (known.get(route.interface) if route is not None else None)
            if link is None:
                lost.append(ip)
            else:
                found[link.index] = link
        return list(found.values()), lost

    # Conversation

    def confirm(self, question: str, *, yes: bool) -> None:
        """Ask before an action that cannot be undone by the same command."""
        if yes:
            return
        if not self.console.interactive:
            raise CommandError("This action needs your agreement, and there is no terminal to ask for it.",
                               code=Code.REFUSED, hint=_("If you agree, add --yes."))
        if not self.console.ask(question):
            raise Declined

    def stoppable(self, work: Callable[[], T], cancel: Cancel) -> T:
        """Run outside the main thread, which stays free to hear Ctrl+C: once to stop, twice to leave."""
        results: list[T] = []
        failures: list[BaseException] = []
        pressed = 0

        def run() -> None:
            try:
                results.append(work())
            except BaseException as exc:      # Raised again below, in the thread that waits.
                failures.append(exc)

        def stop(number: int, _frame: Any) -> None:
            nonlocal pressed
            pressed += number == signal.SIGINT      # The end of a terminal is announced twice, by the shell too.
            if pressed > 1:
                self.console.clear()
                time.sleep(0.2)      # The programs started by this one receive their own stop in the meantime.
                os._exit(Code.INTERRUPTED)
            self.console.err.line(_("Stopping. What was obtained is kept. Press Ctrl+C again to leave at once."))
            if pressed:
                cancel.set()
            else:
                cancel.set("The system asked the program to stop, or its terminal was closed.", failed=True)

        previous = {}
        if threading.current_thread() is threading.main_thread():
            ignored = [n for n in STOPS[1:] if signal.getsignal(n) is signal.SIG_IGN]      # as "nohup" asks
            previous = {n: signal.signal(n, stop) for n in STOPS if n not in ignored}
        thread = threading.Thread(target=run, name="RUX-command", daemon=True)
        thread.start()
        try:
            while thread.is_alive():
                thread.join(0.2)      # Without this limit, Windows would not hear Ctrl+C.
        finally:
            for number, handler in previous.items():
                signal.signal(number, handler)
            self.console.clear()
        if failures:
            raise failures[0]
        return results[0]


def destination(text: str, *, force: bool) -> Path:
    """Where to write a file. An existing one is only replaced on request."""
    path = Path(text).expanduser()
    if path.is_dir():
        raise CommandError("{path} is a folder. Add the name of the file.", path=path)
    if not path.parent.is_dir():
        raise CommandError("The folder {path} does not exist.", path=path.parent)
    if path.exists() and not force:
        raise CommandError("{path} already exists.", path=path, hint=_("To replace it, add --force."))
    return path


def samples(addresses: AddressSet, limit: int = 64) -> list[IP]:
    """One address of each range, enough to know by which interface the traffic leaves."""
    return [ip_address(low) for low, _high in addresses.dump()[:limit]]
