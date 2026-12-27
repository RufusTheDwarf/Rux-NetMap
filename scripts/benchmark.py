"""Measure the engine and the interface on synthetic networks of 10 to 10 000 devices.

    python scripts/benchmark.py 10 100 1000 10000 [--json FILE] [--no-interface]

Everything is generated from a fixed seed: no address, name or result of a real network.
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import random
import sys
import tempfile
import time
import tracemalloc
from collections.abc import Callable, Iterator
from ipaddress import ip_address, ip_network
from pathlib import Path
from typing import Any

from ruxnetmap.core.model import Hop, HostRecord, PortState, ServiceFact
from ruxnetmap.core.query import parse
from ruxnetmap.core.text import utc_now
from ruxnetmap.engine.digest import digest
from ruxnetmap.history.compare import compare
from ruxnetmap.history.document import build as document
from ruxnetmap.scanners.nmap import NmapReport
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.workspace import Workspace, Workspaces
from ruxnetmap.topology.export import svg
from ruxnetmap.topology.graph import build as graph_of
from ruxnetmap.topology.layout import logical

# Registered prefix, kind of name, system and services of the devices of an ordinary site.
MODELS = (
    ("18:66:DA", "pc", "Windows 11 (10.0.22631)", ((135, "msrpc", "", ""), (445, "microsoft-ds", "", ""))),
    ("00:50:56", "vm", "Ubuntu 22.04", ((22, "ssh", "OpenSSH", "8.9p1"), (443, "https", "nginx", "1.24.0"))),
    ("3C:D9:2B", "printer", "", ((80, "http", "", ""), (9100, "jetdirect", "", ""), (631, "ipp", "", ""))),
    ("44:19:B6", "camera", "", ((80, "http", "", ""), (554, "rtsp", "", ""))),
    ("00:11:32", "nas", "Synology DSM 7.2", ((5001, "https", "nginx", ""), (445, "microsoft-ds", "Samba", "4.15"))),
    ("DC:A6:32", "pi", "Debian 12", ((22, "ssh", "OpenSSH", "9.2p1"), (1883, "mqtt", "", ""))),
)


def records(count: int, seed: int = 1) -> Iterator[HostRecord]:
    """One gateway per segment of 254 addresses, then ordinary devices."""
    chance = random.Random(seed)       # noqa: S311  (reproducible data, not a secret)
    now = utc_now()
    base = int(ip_address("10.20.0.0"))
    for number in range(count):
        segment, host = divmod(number, 254)
        ip = ip_address(base + 256 * segment + host + 1)
        prefix, kind, system, services = MODELS[chance.randrange(len(MODELS))]
        if host == 0:
            prefix, kind, system, services = "48:8F:5A", "gw", "MikroTik RouterOS 7.12", ((22, "ssh", "", ""),)
        mac = f"{prefix}:{(number >> 16) & 255:02X}:{(number >> 8) & 255:02X}:{number & 255:02X}"
        found = HostRecord(ip, mac, "up", "echo-reply", round(chance.uniform(0.1, 4.0), 2), now)
        found.add("hostname", f"{kind}-{number:05d}.bench.example", "dns", "ptr", 65, now)
        if system:
            found.add("os", system, "banner", "ssh", 70, now)
        if host == 0:
            found.add("role", "gateway", "local system", "routing table", 100, now)
        if segment:
            found.hops = [Hop(1, "10.20.0.1", 0.4), Hop(2, str(ip), 0.9)]
        for port, name, product, version in services:
            found.services.append(
                ServiceFact(
                    "tcp",
                    port,
                    PortState.OPEN,
                    "nmap",
                    "service detection",
                    95 if product else 60,
                    now,
                    name=name,
                    product=product,
                    version=version,
                )
            )
        yield found


def nmap_xml(count: int) -> bytes:
    hosts = []
    for r in records(count):
        ports = "".join(
            f'<port protocol="tcp" portid="{s.port}"><state state="open" reason="syn-ack" reason_ttl="64"/>'
            f'<service name="{s.name}" product="{s.product}" version="{s.version}" method="probed" '
            f'conf="10"/></port>'
            for s in r.services
        )
        hosts.append(f'<host starttime="1767225600" endtime="1767225660"><status state="up" reason="arp-response"/>'
                     f'<address addr="{r.ip}" addrtype="ipv4"/><address addr="{r.mac}" addrtype="mac"/>'
                     f'<hostnames><hostname name="{r.first("hostname")}" type="PTR"/></hostnames>'
                     f"<ports>{ports}</ports></host>")
    return ('<?xml version="1.0"?><nmaprun scanner="nmap" args="nmap" start="1767225600" version="7.95" '
            'xmloutputversion="1.05">' + "".join(hosts) +
            '<runstats><finished time="1767229200" exit="success"/></runstats></nmaprun>').encode()


def timed(action: Callable[[], Any]) -> tuple[float, Any]:
    started = time.perf_counter()
    result = action()
    return (time.perf_counter() - started) * 1000, result


def engine(count: int, folder: Path) -> tuple[dict[str, float], Workspace]:
    measures: dict[str, float] = {}
    text = nmap_xml(count)

    def read() -> int:
        report, total = NmapReport(), 0
        for start in range(0, len(text), 65_536):
            total += len(report.feed(text[start:start + 65_536]))
        report.close()
        return total
    measures["read the Nmap XML"], total = timed(read)
    assert total == count
    networks = [str(n) for n in ip_network("10.20.0.0/16").subnets(new_prefix=24)][:count // 254 + 1]
    ws = Workspaces(folder).create(f"Benchmark {count}", scope=[ScopeEntry.parse(n) for n in networks])
    site = list(records(count))
    for number, name in enumerate(("store and correlate a first scan", "store and correlate the next one")):
        def scan() -> None:
            run = ws.runs.start(
                "scan", profile="standard", vantage="10.20.0.10/24", targets=AddressSet.of(*networks)
            )
            for start in range(0, count, 128):
                ws.runs.save(run, site[start:start + 128])
            ws.runs.finish(run, "completed", coverage={"probed": AddressSet.of(*networks).dump()})
            digest(ws, run)
        measures[name], _nothing = timed(scan)
        if number == 0:
            before = document(ws)
    tracemalloc.start()
    measures["load the inventory"], devices = timed(ws.inventory.devices)
    measures["memory of the inventory (MB)"] = tracemalloc.get_traced_memory()[0] / 1e6
    tracemalloc.stop()
    for text_ in ("printer", 'vendor:Synology port:443,5001 -tag:lab', "network:10.20.3.0/24 service:ssh"):
        measures[f"search: {text_}"], _found = timed(lambda t=text_: parse(t).devices(devices))
    measures["build the graph"], graph = timed(lambda: graph_of(ws))
    measures["place the devices"], layout = timed(lambda: logical(graph))
    from ruxnetmap.brand import DARK
    measures["export the map (SVG)"], _drawing = timed(lambda: svg(graph, layout, DARK))
    measures["export the inventory (JSON)"], after = timed(lambda: document(ws))
    json.dumps(after)
    measures["compare two inventories"], _difference = timed(lambda: compare(before, after))
    measures["size of the database (MB)"] = (ws.directory / "workspace.sqlite3").stat().st_size / 1e6 \
        if (ws.directory / "workspace.sqlite3").exists() else sum(
            f.stat().st_size for f in ws.directory.glob("*.sqlite3*")) / 1e6
    return measures, ws


def interface(ws: Workspace) -> dict[str, float]:
    """Time until each page is displayed, then the time of the usual actions."""
    from PySide6.QtWidgets import QApplication

    from ruxnetmap.core.journal import open_journal
    from ruxnetmap.ui import theme
    from ruxnetmap.ui.preferences import Preferences
    from ruxnetmap.ui.session import Session, read
    from ruxnetmap.ui.window import Window
    app = QApplication.instance() or QApplication([])
    theme.load_fonts()
    preferences = Preferences()
    theme.apply(app, "dark", 9)       # type: ignore[arg-type]
    session = Session(preferences, open_journal(None))
    window = Window(session)
    window.resize(1440, 900)
    window.show()
    measures: dict[str, float] = {}
    session.ws, session.nmap_known = ws, True
    measures["interface: read the workspace (outside the display)"], session.data = timed(lambda: read(ws))

    def shown(action: Callable[[], Any]) -> float:
        duration, _nothing = timed(lambda: (action(), app.processEvents(), window.repaint(), app.processEvents()))
        return duration
    for page in ("dashboard", "devices", "services", "topology", "security", "history"):
        measures[f"interface: open {page}"] = shown(lambda p=page: window.show_page(p))
    window.show_page("devices")
    measures["interface: search in the devices"] = shown(lambda: session.search(parse("type:printer")))
    session.search(parse(""))
    table = window.pages["devices"].table           # type: ignore[attr-defined]
    measures["interface: sort the devices"] = shown(lambda: table._sort_by(0))
    measures["interface: scroll one screen"] = shown(lambda: table.verticalScrollBar().setValue(600))
    window.show_page("topology")
    view = window.pages["topology"].map             # type: ignore[attr-defined]
    measures["interface: draw the whole map"] = shown(view.fit)
    measures["interface: zoom the map"] = shown(lambda: view.zoom(4.0))
    first = session.data.devices[0]
    measures["interface: select a device"] = shown(lambda: session.select(first.id))
    window.hide()
    session.ws = None
    window.close()
    return measures


def main() -> int:
    reader = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    reader.add_argument("sizes", nargs="*", type=int, default=[10, 100, 1000, 10_000])
    reader.add_argument("--json", type=Path, help="also write the results in this file")
    reader.add_argument("--no-interface", action="store_true", help="measure the engine only")
    options = reader.parse_args()
    results: dict[int, dict[str, float]] = {}
    with tempfile.TemporaryDirectory(prefix="ruxnetmap-benchmark-") as folder:
        os.environ["RUX_HOME"] = folder
        os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
        for size in options.sizes:
            found, ws = engine(size, Path(folder) / str(size))
            if not options.no_interface:
                found |= interface(ws)
            ws.close()
            results[size] = found
            print(f"{size} devices measured", file=sys.stderr)
    names = list(dict.fromkeys(name for found in results.values() for name in found))
    width = max(map(len, names)) + 2
    print("".ljust(width) + "".join(f"{size:>12}" for size in results))
    for name in names:
        unit = "" if "(MB)" in name else " ms"
        print(name.ljust(width) + "".join(f"{results[s].get(name, 0):>{12 - len(unit)}.1f}{unit}" for s in results))
    if options.json:
        options.json.write_text(json.dumps({
            "system": platform.platform(), "python": platform.python_version(), "processors": os.cpu_count(),
            "date": utc_now(), "milliseconds": results}, indent=1), "utf-8")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
