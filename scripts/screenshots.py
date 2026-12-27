"""Draw the pictures of the documentation with the real window and the demonstration workspace.

    python scripts/screenshots.py [--only NAME]

The dates are fixed, so a new run only changes a picture when the interface changed. No network is used.
"""
from __future__ import annotations

import argparse
import os
import sys
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from random import Random
from typing import Any

os.environ |= {"QT_QPA_PLATFORM": "offscreen", "QT_SCALE_FACTOR": "2", "TZ": "UTC"}
ROOT = Path(__file__).resolve().parent.parent
IMAGES = ROOT / "docs" / "images"
NOW = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)
SIZE = 1440, 900


def topology(window: Any) -> None:
    window.pages["topology"].views.choose("physical")
    choose(window, "sw-office")


def traffic(window: Any) -> None:
    from ruxnetmap.capture.analysis import analyse
    page = window.pages["traffic"]
    page.show_analysis(analyse(ROOT / "lab" / "captures" / "office.pcap"))
    page._fill()


def monitoring(window: Any) -> None:
    window.pages["diagnostics"].tabs.setCurrentIndex(3)


# Only the pictures that a page shows.
PICTURES: dict[str, tuple[str, str, Callable[[Any], None] | None]] = {
    "dashboard-dark": ("dashboard", "dark", None), "dashboard-light": ("dashboard", "light", None),
    "topology-dark": ("topology", "dark", topology), "topology-light": ("topology", "light", topology),
    "devices-dark": ("devices", "dark", lambda w: choose(w, "files-01")),
    "security-light": ("security", "light", None), "traffic-dark": ("traffic", "dark", traffic),
    "monitoring-light": ("diagnostics", "light", monitoring),
}


def choose(window: Any, name: str) -> None:
    window.session.select(next(d.id for d in window.session.data.devices if d.title.startswith(name)))


def measurements(ws: Any) -> None:
    """One synthetic day of monitoring, in the invented workspace."""
    import math

    from ruxnetmap.core.text import iso
    from ruxnetmap.diagnostics.model import Verdict, say
    from ruxnetmap.monitoring.model import Kind, Monitor
    from ruxnetmap.monitoring.store import Monitors, Sample
    store, chance = Monitors(ws), Random(3)       # noqa: S311  (reproducible data, not a secret)
    now = datetime.now(UTC)
    for kind, ip, port, base, lost in (
        (Kind.REACHABILITY, "10.42.10.1", 0, 0.6, ()),
        (Kind.REACHABILITY, "10.42.20.30", 0, 1.1, range(121, 128)),
        (Kind.SERVICE, "10.42.20.41", 443, 4.2, ()),
        (Kind.REACHABILITY, "10.42.30.12", 0, 2.8, range(271, 288)),
    ):
        monitor = store.add(Monitor.propose(kind, ip, port, period=300))
        for number in range(288):
            ok = number not in lost
            value = base * (1 + 0.4 * abs(chance.gauss(0, 1)) + 0.5 * math.sin(number / 40) ** 2)
            store.note(monitor, Sample(iso(now - timedelta(minutes=5 * (288 - number))), ok,
                                       round(value, 2) if ok else None, 0.1, 0.0, False))
        failed = 287 in lost
        monitor.state = Verdict.FAILED if failed else Verdict.OK
        monitor.since = iso(now - timedelta(minutes=85 if failed else 1400))
        monitor.checked_at = iso(now)
        monitor.last = (
            say("{ip} does not answer.", ip=ip) if failed else say("{ip} answers in {ms} ms.", ip=ip, ms=base)
        )
        store.note(monitor, None)
        if failed:
            store.alert(monitor.id, Verdict.FAILED, say("{ip} does not answer any more.", ip=ip),
                        at=iso(now - timedelta(minutes=80)), since=monitor.since)


def main() -> int:
    reader = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    reader.add_argument("--only", default="", help="names that contain this text")
    reader.add_argument("--folder", type=Path, default=IMAGES)
    options = reader.parse_args()
    with tempfile.TemporaryDirectory(prefix="rux-", ignore_cleanup_errors=True) as home:
        os.environ["RUX_HOME"] = home
        from PySide6.QtWidgets import QApplication

        from ruxnetmap.core.journal import open_journal
        from ruxnetmap.engine.demo import create
        from ruxnetmap.net.base import Interface
        from ruxnetmap.storage.workspace import Workspaces
        from ruxnetmap.ui import session as sessions
        from ruxnetmap.ui import theme
        from ruxnetmap.ui.preferences import Preferences
        from ruxnetmap.ui.window import Window
        app = QApplication([])
        theme.load_fonts()
        ws = create(Workspaces(), NOW)
        measurements(ws)
        ws.close()
        # The computer that draws the pictures does not appear in them.
        from ipaddress import ip_address, ip_interface

        link = Interface(
            1,
            "Ethernet",
            "Ethernet",
            "ethernet",
            "18:66:DA:10:00:50",
            (ip_interface("10.42.10.50/24"),),
            (ip_address("10.42.10.1"),),
            (ip_address("10.42.10.1"),),
            1500,
            1000,
            True,
        )
        sessions.detect = lambda: None      # type: ignore[assignment]
        options.folder.mkdir(parents=True, exist_ok=True)
        for name, (page, look, action) in PICTURES.items():
            if options.only not in name:
                continue
            theme.apply(app, look, 9)
            found = sessions.Session(Preferences(), open_journal(None))
            found.interfaces, found.read_interfaces = (link,), lambda: None      # type: ignore[method-assign]
            window = Window(found)
            window.resize(*SIZE)
            window.show()
            found.detect_tools()
            workspace = found.stores.last()
            assert workspace is not None
            found.open(workspace)
            wait(app, lambda f=found: bool(f.data.loaded_at and f.nmap_known and f.watcher.data.monitors))
            window.show_page(page)
            if action is not None:
                action(window)
            wait(app, lambda: False, 0.8)
            path = options.folder / f"{name}.png"
            window.grab().toImage().save(str(path), "PNG", 0)      # type: ignore[call-overload]
            print(f"{path.name}: {path.stat().st_size // 1024} kB")
            window.close()
    return 0


def wait(app: Any, ready: Callable[[], bool], seconds: float = 20) -> None:
    end = time.monotonic() + seconds
    while not ready() and time.monotonic() < end:
        app.processEvents()
        time.sleep(0.01)


if __name__ == "__main__":
    sys.exit(main())
