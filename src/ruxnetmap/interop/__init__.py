"""Files that enter and leave a workspace.

Each format is one entry of a table. The module that reads or writes it is only loaded when it is
used, so another package adds a format with a single line:

    ImportFormat("capture", N_("Packet capture"), (".pcap",), N_("..."), "ruxnetmap.capture.observe")

The module of an import offers `matches(source) -> bool`, which recognises the content of a file
(see `interop.source.Source`), and `load(intake) -> Imported`, which usually ends with
`intake.store(...)` (see `interop.intake.Intake`).
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from importlib import import_module
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.errors import ImportRejected, RuxError
from ruxnetmap.core.i18n import N_, Message

if TYPE_CHECKING:
    from ruxnetmap.core.tasks import Cancel
    from ruxnetmap.engine.digest import Digest
    from ruxnetmap.interop.source import Source
    from ruxnetmap.storage.workspace import Workspace

Progress = Callable[[Message, float], None]


@dataclass(frozen=True, slots=True)
class ImportFormat:
    id: str
    title: str
    extensions: tuple[str, ...]      # proposed when a file is chosen, never used to recognise it
    note: str
    module: str


@dataclass(frozen=True, slots=True)
class ExportFormat:
    id: str
    title: str
    extension: str
    note: str
    writer: str                      # "module:function"


@dataclass(slots=True)
class Imported:
    """What a file brought. There is no run and no digest when nothing could be kept."""
    kind: str
    run_id: int | None
    devices: int                     # described by the file, whether they were known or not
    skipped: int                     # lines, devices and addresses that were left out
    notices: list[Message] = field(default_factory=list)
    digest: Digest | None = None


IMPORTS: dict[str, ImportFormat] = {f.id: f for f in (
    ImportFormat("nmap", N_("Nmap report"), (".xml",),
                 N_("XML report written by Nmap with -oX or -oA. It is replayed with its own dates, and an "
                    "interrupted report keeps the devices that are complete."), "ruxnetmap.interop.nmap_report"),
    ImportFormat("inventory", N_("Rux-NetMap inventory"), (".json",),
                 N_("Inventory exported by Rux-NetMap in JSON. Findings are evaluated again in this workspace."),
                 "ruxnetmap.interop.inventory"),
    ImportFormat("rux1", N_("Rux 1.x"), (".json", ".csv", ".sqlite3"),
                 N_("JSON and CSV reports of Rux 1.x, and its memory inventory.sqlite3 with the first dates."),
                 "ruxnetmap.interop.rux1"),
    ImportFormat("netbox", N_("NetBox"), (".csv", ".json"),
                 N_("Devices or IP addresses exported by NetBox in CSV, or read from its REST API in JSON."),
                 "ruxnetmap.interop.netbox"),
    ImportFormat("capture", N_("Packet capture"), (".pcap", ".pcapng", ".cap"),
                 N_("Recorded by Wireshark, tcpdump or a router. The devices that spoke enter the inventory, and "
                    "the analysis is on the Traffic page."), "ruxnetmap.capture.observe"),
    ImportFormat("snmpwalk", N_("Tables of a network device"), (".txt", ".walk", ".snmpwalk"),
                 N_("Output of snmpwalk with numeric identifiers (-On): neighbours, ports and addresses of a "
                    "switch or a router, without giving access to it."), "ruxnetmap.interop.snmpwalk"),
    ImportFormat("csv", N_("List of devices"), (".csv", ".tsv", ".txt"),
                 N_("Table with a line of titles, in English or in French. One column must give the IP address or "
                    "the hardware address."), "ruxnetmap.interop.table"),
)}

EXPORTS: dict[str, ExportFormat] = {f.id: f for f in (
    ExportFormat("json", N_("Rux-NetMap inventory"), ".json",
                 N_("The complete inventory, to compare it or to import it in another workspace."),
                 "ruxnetmap.interop.export:inventory"),
    ExportFormat("csv-devices", N_("Devices"), ".csv",
                 N_("One line per device, for a spreadsheet. The file can be completed, then imported again."),
                 "ruxnetmap.interop.export:devices"),
    ExportFormat("csv-services", N_("Services"), ".csv", N_("One line per open port, for a spreadsheet."),
                 "ruxnetmap.interop.export:services"),
    ExportFormat("csv-findings", N_("Findings"), ".csv",
                 N_("One line per finding with its status, including the resolved ones, for a spreadsheet."),
                 "ruxnetmap.interop.export:findings"),
    ExportFormat("csv-links", N_("Links"), ".csv",
                 N_("Cables, gateways, routes and declared links, for a spreadsheet. The segment of each device is "
                    "in the list of devices."), "ruxnetmap.interop.export:links"),
    ExportFormat("markdown", N_("Documentation pages"), ".zip",
                 N_("An index and one Markdown page per device, for a wiki or a documentation tool."),
                 "ruxnetmap.interop.pages:write"),
    ExportFormat("svg", N_("Map as a drawing"), ".svg",
                 N_("The map by segment, readable by every browser. The cables are in the list of links."),
                 "ruxnetmap.interop.export:svg"),
    ExportFormat("graphml", N_("Map for Gephi and yEd"), ".graphml",
                 N_("The devices and their relations as a GraphML graph."), "ruxnetmap.interop.export:graphml"),
    ExportFormat("dot", N_("Map for Graphviz"), ".dot",
                 N_("The devices and their relations as a Graphviz source."), "ruxnetmap.interop.export:dot"),
    ExportFormat("netbox", N_("NetBox"), ".zip",
                 N_("CSV files for the bulk import of NetBox, with the order to follow."),
                 "ruxnetmap.interop.netbox_files:write"),
    ExportFormat("nmap-targets", N_("Target list for Nmap"), ".txt",
                 N_("The addresses of the devices that are inside the perimeter, one per line, for nmap -iL."),
                 "ruxnetmap.interop.export:targets"),
)}


def recognise(path: Path | str) -> str:
    """Format of a file, from its content and never from its extension."""
    from ruxnetmap.interop.source import Source
    return _recognise(Source(path))


def _recognise(source: Source) -> str:
    for known in IMPORTS.values():
        if import_module(known.module).matches(source):
            return known.id
    raise source.unknown()


def load(ws: Workspace, path: Path | str, *, kind: str = "", outside: bool = False, cancel: Cancel | None = None,
         progress: Progress | None = None) -> Imported:
    """Read a file into the inventory. Nothing is contacted, and nothing entered by hand is replaced.

    Addresses outside the perimeter of the workspace are counted and left out, unless `outside` is set.
    """
    from ruxnetmap.interop.intake import Intake
    from ruxnetmap.interop.source import Source
    if kind and kind not in IMPORTS:
        raise ImportRejected('"{kind}" is not an import format. Use one of: {options}.', kind=kind,
                             options=", ".join(IMPORTS))
    if ws.synthetic:
        raise ImportRejected("The demonstration does not accept real data. Create a workspace for your own "
                             "network.")
    source = Source(path)
    intake = Intake(ws, source, kind or _recognise(source), outside)
    intake.cancel, intake.progress = cancel or intake.cancel, progress or intake.progress
    return import_module(IMPORTS[intake.kind].module).load(intake)


def save(ws: Workspace, path: Path | str, fmt: str, *, query: str = "", cancel: Cancel | None = None) -> Path:
    """Write the inventory, or the devices found by a search. A failure keeps the previous file."""
    from ruxnetmap.core.text import atomic_output
    from ruxnetmap.interop.export import Selection
    if fmt not in EXPORTS:
        raise RuxError('"{name}" is not an export format. Use one of: {options}.', name=fmt,
                       options=", ".join(EXPORTS))
    module, _, name = EXPORTS[fmt].writer.partition(":")
    write: Any = getattr(import_module(module), name)
    chosen = Selection(ws, query, cancel)
    path = Path(path)
    try:
        with atomic_output(path, binary=True) as file:
            write(chosen, file)
    except OSError as exc:
        raise RuxError("{path} could not be written ({error}).", path=path, error=exc.strerror or exc) from exc
    return path
