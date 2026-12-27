"""From what the operator typed to a plan that can be shown, confirmed and executed."""
from __future__ import annotations

import re
import socket
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from ipaddress import ip_address
from pathlib import Path

from ruxnetmap.core.errors import ImportRejected, ScopeError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.model import IP
from ruxnetmap.discovery.snmp import accesses, announce
from ruxnetmap.engine.profiles import Custom, Recipe, recipe, seconds_for_discovery
from ruxnetmap.net.base import Interface
from ruxnetmap.scanners.nmap import NmapInfo, command, passes
from ruxnetmap.scope.plan import Options, ScanPlan, Scope, make_plan
from ruxnetmap.scope.targets import AddressSet, parse_targets, resolve_names
from ruxnetmap.storage.workspace import Workspace

EVERYTHING = "scope"
MAX_LIST = 4 << 20          # bytes of a list of targets
Chooser = Callable[[AddressSet], Interface | None]      # the interface that leads to these addresses


@dataclass(frozen=True, slots=True)
class Prepared:
    """A plan with everything the operator should read before accepting it."""
    plan: ScanPlan
    recipe: Recipe
    duplicates: int = 0
    refused: tuple[Message, ...] = ()          # names without usable address
    commands: tuple[tuple[str, ...], ...] = ()     # what Nmap will be asked, one per pass
    seconds: float = 0.0
    excluded: AddressSet = field(default_factory=AddressSet)      # requested, and left out on purpose
    equipment: tuple[Message, ...] = ()        # what SNMP will read, or why it will not

    @property
    def notices(self) -> tuple[Message, ...]:
        return (*self.recipe.notices, *self.refused, *self.equipment)


def system_resolver(name: str) -> list[IP]:
    try:
        found = socket.getaddrinfo(name, None, type=socket.SOCK_STREAM)
    except (OSError, UnicodeError):
        return []
    return list(dict.fromkeys(ip_address(str(a[4][0]).partition("%")[0]) for a in found))


def read_targets(path: Path | str) -> str:
    """The targets of a text file: addresses, ranges, networks and names, with # before a comment."""
    try:
        with Path(path).open("rb") as file:
            data = file.read(MAX_LIST + 1)
    except OSError as exc:
        raise ImportRejected("{path} cannot be read: {error}.", path=path, error=exc.strerror or exc) from exc
    if len(data) > MAX_LIST:
        raise ImportRejected("{path} is too large for a list of targets.", path=path)
    encoding = "utf-16" if data[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig"
    try:
        text = data.decode(encoding)
    except UnicodeDecodeError:
        text = data.decode("cp1252", "replace")
    if "\0" in text:
        raise ImportRejected("{path} is not a text file.", path=path)
    return text


def perimeter(scope: Scope) -> AddressSet:
    """Every address of the perimeter that can belong to a device."""
    found = AddressSet()
    for entry in scope.entries:
        if not entry.excluded:
            found |= AddressSet.hosts(entry.network)
    return found


def options_of(ws: Workspace) -> Options:
    return Options(workers=int(ws.setting("workers")), rate=int(ws.setting("rate")),
                   timeout_ms=int(ws.setting("timeout_ms")))


def prepare(ws: Workspace, text: str, profile: str, *, exclude: str = "", base: Options | None = None,
            custom: Custom | None = None, interface: Interface | Chooser | None = None,
            nmap: NmapInfo | None = None, elevated: bool = False, max_targets: int = 0,
            resolver: Callable[[str], Iterable[IP]] = system_resolver) -> Prepared:
    """`text` holds addresses, ranges, networks and names. The word "scope" is the whole perimeter."""
    if ws.synthetic:
        raise ScopeError("The demonstration cannot scan anything. Create a workspace for your own network.")
    scope = ws.scope()
    # A comment ends with its line, so the lines are read before the words.
    words = [w for line in text.splitlines() for w in re.split(r"[\s,;]+", line.partition("#")[0]) if w]
    named = [w for w in words if w.casefold() != EVERYTHING]
    parsed = parse_targets(" ".join(named), exclude)
    addresses = parsed.addresses
    if not words or len(named) < len(words):
        addresses |= perimeter(scope)
    names: dict[str, list[str]] = {}
    refused: list[Message] = []
    if parsed.names:
        found, names, refused = resolve_names(parsed.names, resolver, scope.permits)
        addresses |= found
    chosen = recipe(profile, nmap, base=base or options_of(ws), custom=custom, elevated=elevated)
    wanted = addresses - parsed.excluded
    link = interface(wanted & scope.allowed) if callable(interface) else interface
    plan = make_plan(scope, wanted, profile, chosen.options, link, names=names, nmap=chosen.nmap,
                     max_targets=max_targets or int(ws.setting("max_targets")), disruptive=chosen.disruptive,
                     snmp=accesses(ws))
    return Prepared(plan, chosen, parsed.duplicates, tuple(refused), tuple(_commands(plan, nmap)),
                    seconds_for_discovery(plan), addresses - plan.targets, tuple(announce(ws, plan)))


def _commands(plan: ScanPlan, nmap: NmapInfo | None) -> Iterator[tuple[str, ...]]:
    """Exactly what the scan starts: the passes that run side by side share the confirmed rate."""
    if plan.nmap is None or nmap is None:
        return
    together = 1 if plan.nmap.elevated else len(passes(plan.nmap, rate=1))
    for args in passes(plan.nmap, rate=max(1, plan.options.rate // together)):
        for version in (4, 6):
            if plan.targets.only(version):
                yield tuple(command(nmap, args, ipv6=version == 6, elevated=plan.nmap.elevated))
