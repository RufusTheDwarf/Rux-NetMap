"""The real window, without display and without network."""
from __future__ import annotations

import os
import time
from pathlib import Path

import pytest

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
pytest.importorskip("PySide6")

from PySide6.QtCore import QEvent, QPoint, QPointF, Qt
from PySide6.QtGui import QKeyEvent, QMouseEvent
from PySide6.QtWidgets import QApplication, QCheckBox, QLabel

import packets
from fakes import IP, FakeNet
from ruxnetmap.audit.engine import evaluate
from ruxnetmap.capture import live
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.journal import open_journal
from ruxnetmap.core.query import parse
from ruxnetmap.diagnostics import throughput
from ruxnetmap.diagnostics.model import Diagnosis, Verdict
from ruxnetmap.discovery.snmp import accesses, missing
from ruxnetmap.monitoring.model import Kind, Monitor
from ruxnetmap.monitoring.store import Monitors
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.topology.graph import Layer
from ruxnetmap.ui import access, capture, dialogs, icons, monitoring, session, theme
from ruxnetmap.ui.map import MapView
from ruxnetmap.ui.pages import PAGES
from ruxnetmap.ui.panel import SECTIONS
from ruxnetmap.ui.preferences import Preferences
from ruxnetmap.ui.widgets import Button, Notice, tip
from ruxnetmap.ui.window import Window
from scenario import Timeline

HOSTILE = '<img src="file:///etc/passwd"><b>=cmd()</b>'


@pytest.fixture(scope="session")
def app():
    found = QApplication.instance() or QApplication([])
    theme.load_fonts()
    theme.apply(found, "dark", 9)
    return found


@pytest.fixture
def net(monkeypatch):
    found = FakeNet()
    monkeypatch.setattr(session, "native_backend", lambda: found)
    monkeypatch.setattr(session, "detect", lambda: None)
    return found


def pump(app, condition=lambda: False, seconds=6.0):
    """Let the event loop work until the condition holds."""
    end = time.monotonic() + seconds
    while not condition() and time.monotonic() < end:
        app.processEvents()
        time.sleep(0.004)
    app.processEvents()
    return condition()


@pytest.fixture
def window(app, net, tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path))
    found = Window(session.Session(Preferences(), open_journal(None)))
    found.resize(1440, 900)
    found.show()
    found.session.detect_tools()
    assert pump(app, lambda: found.session.nmap_known)
    yield found
    if found.session.scan is not None:
        found.session.stop_scan()
        pump(app, lambda: found.session.scan is None)
    found.close()
    pump(app, seconds=0.05)


@pytest.fixture
def site(window, app):
    """A workspace with three devices, two scans and a hostile name."""
    ws = window.session.stores.create("Site", scope=[ScopeEntry.parse("192.168.42.0/24", label="Offices")])
    t = Timeline(ws)
    for version, extra in (("9.2p1", [t.tcp(8080, "http", "nginx", "1.24.0")]), ("9.6p1", [])):
        services = [t.tcp(22, "ssh", "OpenSSH", version), t.tcp(23, "telnet"), *extra]
        t.run(t.host("192.168.42.1", "48:8F:5A:00:00:01", "gw.example", role="gateway", os="RouterOS 7"),
              t.host("192.168.42.10", "00:11:32:00:00:0A", "nas.example", services=services, tested="1-9000"),
              t.host("192.168.42.66", "18:66:DA:00:00:42", HOSTILE), vantage="192.168.42.20/24")
    evaluate(ws)
    window.session.open(ws)
    assert pump(app, lambda: window.session.data.loaded_at)
    return window


def device(window, name):
    return next(d for d in window.session.data.devices if name in d.title)


def texts(widget):
    return [w.text() for w in widget.findChildren(QLabel) if w.text()]


# Pages

def test_the_first_start_asks_for_a_workspace_and_explains_every_empty_page(window, app):
    for page in PAGES:
        window.show_page(page.id)
        pump(app, seconds=0.02)
        assert not window.grab().isNull()
    window.show_page("dashboard")
    assert "No workspace" in texts(window.pages["dashboard"])


@pytest.mark.parametrize("look", ["dark", "light"])
def test_every_page_displays_the_workspace_in_both_themes(site, app, look):
    site.set_theme(look)
    site.session.select(device(site, "nas").id)
    for page in PAGES:
        site.show_page(page.id)
        pump(app, seconds=0.05)
        assert not site.grab().isNull() and site.navigation.current == page.id
    assert theme.theme().name == look


def test_the_dashboard_counts_what_was_observed(site, app):
    site.show_page("dashboard")
    page = site.pages["dashboard"]
    assert (page.devices.value, page.services.value) == ("3", "2")
    assert page.coverage.value == "100 %"
    assert {b.label for b in page.types.bars} >= {"Router", "NAS"}
    page.types.bars[0].action()
    assert site.navigation.current == "devices" and site.session.query.text.startswith("type:")


def test_search_filters_the_table_and_dims_the_map(site, app):
    site.show_page("devices")
    table = site.pages["devices"].table
    site.session.search(parse("vendor:Synology"))
    assert [d.title for d in table.rows] == ["nas.example"]
    site.show_page("topology")
    view = site.pages["topology"].map
    assert view.matching == {device(site, "nas").id} and len(view.layout_.positions) == 3
    site.session.search(parse(""))
    assert view.matching is None


def test_what_appeared_at_the_last_scan_is_one_click_away(site, app):
    ws, stamp = site.session.ws, site.session.data.loaded_at
    t = Timeline(ws)
    t.day = 2
    t.run(
        t.host("192.168.42.10", "00:11:32:00:00:0A", "nas.example", services=[t.tcp(445, "smb")], tested="1-9000"),
        t.host("192.168.42.70", "00:80:77:00:00:46", "printer.example"),
        vantage="192.168.42.20/24",
    )
    site.session.refresh()
    assert pump(app, lambda: site.session.data.loaded_at != stamp)
    for page, expected in (("devices", ["printer.example"]), ("services", ["tcp/445"])):
        site.show_page(page)
        shortcut = next(b for b in site.pages[page].findChildren(Button) if b.text() == "New at the last scan 1")
        shortcut.click()
        rows = site.pages[page].table.rows
        assert [r.title if page == "devices" else r.service.key for r in rows] == expected
        site.session.search(parse(""))


def test_an_invalid_search_is_refused_without_losing_the_result(site):
    site.show_page("devices")
    site.search.set_query("type:router")
    site.search.set_query("type:banana")
    assert site.search.property("state") == "error" and "banana" in site.search.toolTip()
    assert site.session.query.text == "type:router"


def test_the_selection_survives_a_refresh(site, app):
    site.show_page("devices")
    table = site.pages["devices"].table
    chosen = device(site, "nas").id
    table.select(chosen)
    site.session.select(chosen)
    loaded = site.session.data.loaded_at
    site.session.change(lambda ws: ws.inventory.set_manual(chosen, "alias", "Archive"))
    assert pump(app, lambda: site.session.data.loaded_at != loaded)
    assert table.current().id == chosen and table.current().title == "Archive"


# Panel

def test_every_section_of_the_panel(site, app):
    site.session.select(device(site, "nas").id)
    for key, _title in SECTIONS:
        site.panel._choices.choose(key)
        assert texts(site.panel), key
    site.panel._choices.choose("identity")
    shown = " ".join(texts(site.panel))
    assert all(part in shown for part in ("IEEE registry", "DNS, reverse name", "Probable"))
    site.panel._choices.choose("history")
    assert any("9.6p1" in t and "9.2p1" in t for t in texts(site.panel))


def test_a_hostile_name_stays_a_text(site, app):
    found = next(d for d in site.session.data.devices if "img" in d.title)
    site.session.select(found.id)
    labels = [w for w in site.panel.findChildren(QLabel) if "<img" in w.text() or "<b>" in w.text()]
    assert labels and all(w.textFormat() is Qt.TextFormat.PlainText for w in labels)
    assert "<img" not in tip(found.title) and "&lt;img" in tip(found.title)
    site.show_page("devices")
    table = site.pages["devices"].table
    table.select(found.id)
    table.copy()
    assert "\t=cmd" not in QApplication.clipboard().text()


def test_corrections_and_presence(site, app):
    nas = device(site, "nas")
    site.session.select(nas.id)
    site.panel._save(nas, "location", "Room 12")
    assert pump(app, lambda: site.session.device(nas.id).get("location") == "Room 12")
    site.session.change(lambda ws: ws.inventory.set_presence(nas.id, Presence.REMOVED, "Sold"))
    assert pump(app, lambda: nas.id not in {d.id for d in site.session.data.devices})
    assert site.session.device(nas.id).presence is Presence.REMOVED


# Map

def mouse(view, kind, point, button=Qt.MouseButton.LeftButton, held=Qt.MouseButton.LeftButton):
    return QMouseEvent(kind, QPointF(point), QPointF(point), button, held, Qt.KeyboardModifier.NoModifier)


def drag(view, start, end):
    view.mousePressEvent(mouse(view, QEvent.Type.MouseButtonPress, start))
    view.mouseMoveEvent(mouse(view, QEvent.Type.MouseMove, QPoint(*((a + b) // 2 for a, b in zip(
        (start.x(), start.y()), (end.x(), end.y()), strict=True)))))
    view.mouseMoveEvent(mouse(view, QEvent.Type.MouseMove, end))
    view.mouseReleaseEvent(mouse(view, QEvent.Type.MouseButtonRelease, end))


def test_a_click_selects_and_a_drag_is_remembered(site, app):
    site.show_page("topology")
    pump(app, seconds=0.05)
    page = site.pages["topology"]
    view, nas = page.map, device(site, "nas").id

    def place():
        x, y = view.layout_.positions[nas]
        return view.to_view(x, y - 10).toPoint()
    start = place()
    view.mousePressEvent(mouse(view, QEvent.Type.MouseButtonPress, start))
    view.mouseReleaseEvent(mouse(view, QEvent.Type.MouseButtonRelease, start))
    assert site.session.selected == nas
    before = view.layout_.positions[nas]
    drag(view, start, start + QPoint(60, 40))
    after = view.layout_.positions[nas]
    assert after != before and site.session.ws.inventory.positions("logical")[nas] == pytest.approx(after)
    page._arrange()
    assert view.layout_.positions[nas] == before and not site.session.ws.inventory.positions("logical")


def test_the_map_can_be_used_with_the_keyboard(site, app):
    site.show_page("topology")
    view = site.pages["topology"].map
    for key in (Qt.Key.Key_Down, Qt.Key.Key_Right, Qt.Key.Key_Plus, Qt.Key.Key_0):
        view.keyPressEvent(QKeyEvent(QEvent.Type.KeyPress, key, Qt.KeyboardModifier.NoModifier))
    assert site.session.selected in view.layout_.positions
    view.setFocus()
    view.keyPressEvent(QKeyEvent(QEvent.Type.KeyPress, Qt.Key.Key_Escape, Qt.KeyboardModifier.NoModifier))
    assert site.session.selected == ""


def test_the_focus_frame_does_not_cover_the_map(app, site):
    site.show_page("topology")
    view: MapView = site.pages["topology"].map
    view.setFocus()
    pump(app, seconds=0.05)
    corner = view.grab().toImage().pixelColor(6, 6)
    assert corner == theme.color(theme.theme().window)


def test_views_layers_and_exports(site, app, tmp_path):
    site.show_page("topology")
    page = site.pages["topology"]
    page.views.choose("physical")
    assert page.uncabled.isVisibleTo(page) and Layer.ROUTE in page.hidden
    page.views.choose("group")
    assert {f.title for f in page.map.layout_.frames.values()} >= {"Router", "NAS"}
    from ruxnetmap.brand import LIGHT
    from ruxnetmap.topology.export import svg
    from ruxnetmap.ui.pages.topology import write_png
    path = write_png(svg(page.map.graph, page.map.layout_, LIGHT, page.cartouche()), tmp_path / "map.png")
    assert path.read_bytes()[:4] == b"\x89PNG"


def test_a_declared_link_is_distinct_from_an_observation(site, app):
    a, b = device(site, "nas").id, device(site, "gw").id
    site.session.change(lambda ws: ws.inventory.add_link(a, b, a_port="LAN 1", b_port="ether3"))
    assert pump(app, lambda: any(e.link_id for e in site.session.data.graph.edges))
    site.show_page("topology")
    page = site.pages["topology"]
    edge = next(e for e in page.map.graph.edges if e.link_id)
    page.map.edge = edge
    page._edge(edge)
    assert "Declared" in page.about.label.text() and page._remove.isVisibleTo(page.about)
    page._remove_link()
    assert pump(app, lambda: not any(e.link_id for e in site.session.data.graph.edges))


# Scan

def ready(window, app, targets, profile="quick"):
    window.show_page("discovery")
    page = window.pages["discovery"]
    page.profiles.button(page._names.index(profile)).setChecked(True)
    page.targets.setPlainText(targets)
    page._delay.start()
    assert pump(app, lambda: not page._delay.isActive() and page._job is None)
    return page


def test_nothing_starts_without_a_plan_inside_the_perimeter(site, app):
    page = ready(site, app, "10.0.0.0/24")
    assert page.prepared is None and not page.start_button.isEnabled()
    assert any("Outside the authorised scope" in t for t in texts(page))
    page = ready(site, app, "192.168.42.0/30")
    assert page.prepared.plan.count == 2 and page.start_button.isEnabled()
    assert "2 addresses" in page.start_button.text()
    assert site.session.net.calls == []


def test_a_scan_from_the_window(site, app, net):
    net.macs["192.168.42.77"], net.echoes["192.168.42.77"] = "00:80:77:00:00:07", 0.4
    page = ready(site, app, "192.168.42.77")
    page.names.setChecked(False)
    page.routes.setChecked(False)
    assert pump(app, lambda: page.prepared is not None and not page.prepared.plan.options.dns)
    finished = []
    site.session.scan_finished.connect(finished.append)
    page.start_button.click()
    assert page.prepared is None, "a confirmation is valid once"
    assert pump(app, lambda: finished, 15)
    assert finished[0].status == "completed" and page.stack.currentIndex() == 1
    assert [str(r.ip) for r in page.hosts.rows] == ["192.168.42.77"]
    assert pump(app, lambda: any(d.ip == "192.168.42.77" for d in site.session.data.devices))
    assert {ip for _kind, ip in net.calls if ip.startswith("192.")} == {"192.168.42.77"}


def test_quitting_during_a_scan_keeps_what_was_found(site, app, net, monkeypatch):
    import threading

    from PySide6.QtWidgets import QMessageBox
    release = threading.Event()
    net.macs["192.168.42.77"], net.echoes["192.168.42.77"] = "00:80:77:00:00:07", 0.4
    slow = net.resolve
    net.resolve = lambda *a: (a[1] == IP("192.168.42.78") and release.wait(3), slow(*a))[1]
    page = ready(site, app, "192.168.42.77-78")
    page.start_button.click()
    assert pump(app, lambda: page._records)
    monkeypatch.setattr(QMessageBox, "question", lambda *_a, **_k: QMessageBox.StandardButton.Yes)
    path = site.session.ws.directory
    assert not site.close(), "the window waits for the end of the scan"
    release.set()
    assert pump(app, lambda: not site.isVisible())
    from ruxnetmap.storage.workspace import Workspace
    ws = Workspace(path)
    assert ws.runs.recent()[0].status == "cancelled"
    assert "192.168.42.77" in {d.ip for d in ws.inventory.devices()}
    ws.close()


def test_disruptive_options_need_their_own_confirmation(site, app):
    page = ready(site, app, "192.168.42.10")
    page.limits["rate"].setValue(1500)
    assert pump(app, lambda: page.prepared is not None and page.prepared.plan.disruptive)
    assert not page.start_button.isEnabled() and page.accept_disruptive.isVisibleTo(page)
    page.accept_disruptive.setChecked(True)
    assert page.start_button.isEnabled()


# Security and history

def test_findings_can_be_treated(site, app):
    telnet = next(f for f in site.session.data.findings if f.rule == "cleartext-login")
    site.open_page("security", telnet.id)
    page = site.pages["security"]
    assert any("Telnet carries credentials" in t for t in texts(page))
    from ruxnetmap.storage.findings import Status
    page._treat([telnet], Status.ACCEPTED, "Isolated bench")
    assert pump(app, lambda: next(f for f in site.session.data.findings if f.id == telnet.id).status
                is Status.ACCEPTED)
    assert telnet.id not in {f.id for f in page.table.rows}


def test_the_policy_dialog_refuses_an_incomplete_policy(app):
    from ruxnetmap.ui.pages.security import PolicyDialog
    dialog = PolicyDialog(None)
    dialog.name.setText("Databases")
    dialog.boxes["services"].setText("service:mysql")
    dialog.accept()
    assert dialog.found is None and "network" in dialog.problem.text()
    dialog.boxes["networks"].setText("192.168.42.0/24")
    dialog.accept()
    assert dialog.found.networks == ["192.168.42.0/24"]


def test_history_compares_two_moments(site, app):
    site.show_page("history")
    page = site.pages["history"]
    assert len(page.changes.rows) == len(site.session.data.changes)
    assert pump(app, lambda: page.difference.text())
    page._choose("gone")
    assert page.changes.rows and "tcp/8080 is no longer open" in [
        page.changes.model_.data(page.changes.model_.index(n, 2)) for n in range(len(page.changes.rows))]


# Dialogs, work in the background, preferences

def test_the_workspace_dialog_requires_an_authorisation(window, app):
    dialog = dialogs.WorkspaceDialog(window.session, None)
    dialog.name.setText("Lab")
    dialog.networks.setPlainText("192.168.42.0/24 vlan 12 Offices\n8.8.8.0/24")
    dialog.accept()
    assert dialog.result_ is None and "authorised" in dialog.problem.text()
    dialog.agreed.setChecked(True)
    dialog.accept()
    assert dialog.result_ is None and dialog.public.isVisibleTo(dialog) and "public" in dialog.problem.text()
    dialog.public.setChecked(True)
    dialog.accept()
    entry = dialog.result_.scope().entry_for(IP("192.168.42.9"))
    assert (entry.vlan, entry.label) == (12, "Offices")
    dialog.result_.close()


def test_the_networks_of_this_computer_are_suggested(window):
    assert dialogs.suggested(window.session.interfaces) == [("192.168.42.0/24", "Ethernet test")]


def test_a_job_reports_from_the_interface_thread(window, app):
    import threading
    seen, main = [], threading.current_thread()

    def work(job):
        job.report("half", 0.5)
        job.give(threading.current_thread() is main)
        raise dialogs.RuxError("Refused: {why}", why="test")
    job = window.session.start("Work", work, failed=lambda problem: seen.append(str(problem)))
    job.progress.connect(lambda text, part: seen.append((text, part, threading.current_thread() is main)))
    job.step.connect(seen.append)
    assert pump(app, lambda: not job.running)
    assert seen == [("half", 0.5, True), False, "Refused: test"]


def test_messages_do_not_pile_up(window, app):
    for number in range(6):
        window.notify("alert", Message.of("Problem {n}", n=number))
    assert window.notices.count() == 3


def test_preferences_survive_and_ignore_a_damaged_file(tmp_path, monkeypatch):
    monkeypatch.setenv("RUX_HOME", str(tmp_path))
    prefs = Preferences()
    prefs["theme"] = "light"
    assert Preferences()["theme"] == "light"
    prefs.path.write_text('{"theme": 12, "unknown": 1, "rows": "comfortable"}')
    assert (Preferences()["theme"], Preferences()["rows"]) == ("system", "comfortable")
    prefs.path.write_text("not json")
    assert Preferences()["theme"] == "system"


def test_every_pictogram_is_a_valid_path():
    for name in [*icons.ICONS, *(str(t) for t in DeviceType), "junction"]:
        area = icons.path(name).boundingRect()
        assert area.width() + area.height() > 4, name
        assert area.left() >= 0 and area.top() >= 0 and area.right() <= 24 and area.bottom() <= 24, name


def test_public_lists_are_refreshed_only_on_request(window, app, monkeypatch):
    from ruxnetmap.vuln.database import VulnDB
    asked = []
    monkeypatch.setattr(session, "update", lambda vulns, chosen, **_options: asked.append(len(list(chosen))) or [])
    vulns = VulnDB()
    vulns.db.execute("INSERT INTO feeds (name, kind, published, imported, source, sha256, records) VALUES "
                     "('kev', 'kev', '2026-01-01T00:00:00.000Z', '2026-01-01T00:00:00.000Z', '', '', 1)")
    vulns.close()
    window.session.update_lists()
    assert window.session._updating is None
    window.prefs["vulnerability_updates"] = 7
    window.session.update_lists()
    assert pump(app, lambda: window.session._updating is None) and len(asked) == 1


def test_the_demonstration_announces_itself(window, app):
    window.session.demonstrate()
    assert pump(app, lambda: window.session.data.devices, 10)
    assert window.synthetic.isVisibleTo(window) and "invented" in window.synthetic.label.text()
    first = window.session.ws.id
    window.session.demonstrate()
    assert pump(app, lambda: window.session.data.devices, 10) and window.session.ws.id == first
    page = ready(window, app, "10.42.10.61")
    assert page.prepared is None and any("demonstration" in t for t in texts(page))


# Captures

@pytest.fixture
def recorded(tmp_path, monkeypatch):
    """Two exchanges of the site and one question without answer, as Wireshark would save them."""
    nas, desk = "192.168.42.10", "192.168.42.66"
    cards = {"192.168.42.1": "48:8F:5A:00:00:01", nas: "00:11:32:00:00:0A", desk: "18:66:DA:00:00:42"}
    monkeypatch.setattr(packets, "card", lambda ip: cards.get(ip, "00:50:56:00:00:77"))
    frames = [
        (
            0.0,
            packets.datagram(
                desk,
                50000,
                "192.168.42.1",
                53,
                packets.dns_answer("nas.example", 1, 7)[:2]
                + b"\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x03nas\x07example\x00\x00\x01\x00\x01",
            ),
        )
    ]
    for number, (source, target, content) in enumerate((
            (desk, nas, packets.tcp(50001, 22, "S", 100)), (nas, desk, packets.tcp(22, 50001, "SA", 900, 101)),
            (desk, nas, packets.tcp(50001, 22, "A", 101, 901)),
            (nas, desk, packets.tcp(22, 50001, "PA", 901, 101, b"SSH-2.0-OpenSSH_9.6\r\n")),
            (desk, "192.168.42.77", packets.tcp(50002, 443, "S", 5)))):
        frames.append((0.1 * number + 0.1, packets.packet(content, source, target, 6)))
    path = tmp_path / "office.pcapng"
    start = 1_781_000_000 * packets.SECOND
    path.write_bytes(packets.pcapng([(start + int(at * packets.SECOND), 1, len(frame), frame)
                                     for at, frame in frames]))
    return path


def test_a_capture_is_analysed_kept_and_opened_again(site, app, recorded):
    site.show_page("traffic")
    page = site.pages["traffic"]
    assert page.empty.isVisibleTo(page)
    page._analyse(recorded)
    assert pump(app, lambda: page.analysis is not None and page.choice.currentData())
    assert page.body.isVisibleTo(page) and page.packets.value == "6"
    assert {(c.a, c.b, c.b_port) for c in page.conversations.rows} >= {("192.168.42.66", "192.168.42.10", 22)}
    page.filter.setText("nas")                 # the name known by the inventory, absent from the packets
    assert {c.b for c in page.conversations.rows} == {"192.168.42.10"}
    page.conversations.selectRow(0)
    assert site.session.selected == device(site, "nas").id
    run = page.choice.currentData()
    page.show_analysis(None)
    page._run = 0
    page.receive(run)
    assert pump(app, lambda: page.analysis is not None) and page.analysis.file == "office.pcapng"


def test_the_demonstration_never_receives_a_real_capture(window, app, recorded):
    window.session.demonstrate()
    assert pump(app, lambda: window.session.data.devices, 10)
    window.show_page("traffic")
    page, before = window.pages["traffic"], len(window.session.ws.runs.recent())
    page._analyse(recorded)
    assert pump(app, lambda: page.analysis is not None)
    assert len(window.session.ws.runs.recent()) == before and "not kept" in page.choice.currentText()


def test_a_live_capture_has_limits_and_says_what_is_kept(site, app, monkeypatch):
    tool = live.CaptureTool("dumpcap", Path("/usr/bin/dumpcap"))
    dialog = capture.RecordDialog(site.session, tool, site)
    assert any("headers" in t for t in texts(dialog))
    dialog.whole.setChecked(True)
    assert any("passwords" in t for t in texts(dialog))
    monkeypatch.setattr(live, "check_filter", lambda _tool, _plan: None)
    dialog.filter.setText("-w /tmp/elsewhere")
    dialog.accept()
    assert dialog.plan is None and "not valid" in dialog.problem.text()
    dialog.filter.setText("port 53")
    dialog.accept()
    assert dialog.plan.seconds == 60 and dialog.plan.megabytes == 50 and dialog.plan.whole
    refused = capture.RecordDialog(
        site.session, live.CaptureTool("dumpcap", Path("/x"), Message("No right.")), site
    )
    assert not refused.main.isEnabled() and "No right." in texts(refused)


# Monitoring

def test_a_monitor_is_created_watched_and_reported(site, app, net):
    net.echoes = {"192.168.42.1": 0.4, "192.168.42.10": 1.2}
    site.open_page("diagnostics", "monitoring")
    view, watcher = site.pages["diagnostics"].monitoring, site.session.watcher
    dialog = monitoring.MonitorDialog(site.session, Monitor.propose(Kind.REACHABILITY, "10.9.9.9"), site)
    dialog.accept()
    assert "perimeter" in dialog.problem.text() and not watcher.data.monitors
    dialog.target.setText("192.168.42.10")
    dialog.accept()
    watcher.refresh()
    assert pump(app, lambda: watcher.data.monitors) and not watcher.running
    view.start.click()
    assert watcher.running and pump(app, lambda: watcher.data.monitors[0].checked_at)
    assert watcher.data.monitors[0].state is Verdict.OK and "Watching" in view.state.text()
    changed = monitoring.MonitorDialog(site.session, watcher.data.monitors[0], site)
    assert not changed.target.isEnabled() and changed.period.isEnabled()
    view.stop.click()
    assert not watcher.running
    site.show_page("dashboard")
    assert pump(app, lambda: site.pages["dashboard"].monitored[0].isVisibleTo(site))


def test_an_alert_is_visible_everywhere_until_it_is_read(site, app):
    store = Monitors(site.session.ws)
    monitor = store.add(Monitor.propose(Kind.REACHABILITY, "192.168.42.10"))
    alert = store.alert(
        monitor.id,
        Verdict.FAILED,
        Message.of("{ip} does not answer any more.", ip="192.168.42.10"),
        at="2026-06-01T08:00:00.000Z",
        since="2026-06-01T07:59:00.000Z",
    )
    site.session.watcher.alerted.emit(alert)
    assert any("does not answer any more" in n.label.text() for n in site.findChildren(Notice))
    site.session.watcher.refresh()
    assert pump(app, lambda: site.session.watcher.data.unseen == 1)
    assert site.navigation.counts["diagnostics"][0] == 1
    site.open_page("diagnostics", "monitoring")
    site.pages["diagnostics"].monitoring.seen.click()
    assert pump(app, lambda: not site.session.watcher.data.unseen)


# Throughput

def test_a_throughput_test_needs_a_plan_then_an_agreement(site, app, net, monkeypatch):
    done = []
    tool = throughput.Iperf3(Path("/usr/bin/iperf3"), (3, 22, 2))
    monkeypatch.setattr(throughput, "detect", lambda: tool)
    monkeypatch.setattr(throughput, "measure", lambda bench, plan, ws, accepted, on_step, on_second: done.append(
        (plan.target, accepted)) or Diagnosis("throughput", Message("Throughput test"), plan.target,
                                              conclusion=Message("Enough."), verdict=Verdict.OK))
    site.open_page("diagnostics", ("throughput", "10.9.9.9"))
    view = site.pages["diagnostics"].throughput
    view.ready.click()
    assert pump(app, lambda: any("perimeter" in t for t in texts(view))) and view.plan is None
    view.aim("192.168.42.10")
    view.ready.click()
    assert pump(app, lambda: view.plan is not None)
    start = next(b for b in view.findChildren(Button) if b.text().strip() == "Start the test")
    assert not start.isEnabled() and not done
    next(b for b in view.findChildren(QCheckBox) if "mine" in b.text()).setChecked(True)
    start.click()
    assert pump(app, lambda: "Enough." in texts(view)) and done == [("192.168.42.10", True)]
    view.aim("192.168.42.1")
    view.mode.choose("server")
    assert view.plan is None, "a change makes the accepted plan obsolete"


# Equipment access

def test_an_access_keeps_its_password_away_from_the_database(site, app):
    ws = site.session.ws
    dialog = access.AccessDialog(ws, None, site)
    dialog.name.setText("Switches")
    dialog.addresses.setText("192.168.42.2")
    dialog.version.setCurrentIndex(1)
    dialog.secrets["community"].setText("only-for-this-test")
    dialog.accept()
    assert "in clear" in dialog.problem.text() and not accesses(ws)
    dialog.weak.setChecked(True)
    dialog.accept()
    saved, = accesses(ws)
    assert saved.version == "2c" and not missing(ws, saved) and not dialog.secrets["community"].text()
    ws.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    assert not any(b"only-for-this-test" in f.read_bytes() for f in ws.directory.rglob("*") if f.is_file())
    site.open_page("settings", "access")
    shown = " ".join(texts(site.pages["settings"]))
    assert "Switches" in shown and "SNMPv2c" in shown and "only-for-this-test" not in shown


def test_the_targets_of_a_file_fill_the_form(site, app, tmp_path):
    (tmp_path / "list.txt").write_text("192.168.42.10-12\n10.9.9.9\n")
    page = ready(site, app, "192.168.42.1")
    page.load_targets(str(tmp_path / "list.txt"))
    assert pump(app, lambda: any("10.9.9.9" in t for t in texts(page))) and page.prepared is None
