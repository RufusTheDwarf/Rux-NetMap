"""A file describes devices. It is not an observation, and nothing presents it as one."""
from __future__ import annotations

import os

import pytest

from ruxnetmap.core import words
from ruxnetmap.core.inventory import Presence
from ruxnetmap.history.document import build
from ruxnetmap.interop import load
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.topology.graph import Certainty, Layer
from ruxnetmap.topology.graph import build as graph
from scenario import START, Timeline

NAS = "00:11:32:AA:BB:CC"


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path / "home").create("Site", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield found
    found.close()


@pytest.fixture
def describe(ws, tmp_path):
    """Import one line of a table, written twenty days after the first scan."""
    def imported(titles, line):
        path = tmp_path / "list.csv"
        path.write_text(f"{titles}\n{line}\n")
        os.utime(path, (START.timestamp() + 20 * 86_400,) * 2)
        load(ws, path)
        return ws.inventory.devices()
    return imported


def test_writing_about_an_address_is_not_seeing_it(ws, describe):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"))
    device, = describe("Name;IP;MAC;Owner", f"nas-01;192.168.42.9;{NAS};Alice")
    assert device.addresses[0].last_seen == device.last_seen == "2026-06-01T08:00:00.000Z"
    assert device.get("owner") == "Alice"


def test_a_card_already_known_with_its_address_stays_one_line(ws, describe):
    t = Timeline(ws)
    t.run(t.host("192.168.42.9", NAS, "nas-01.lan"))
    device, = describe("Name;MAC;Owner", f"nas-01;{NAS};Alice")
    assert [(a.ip, a.mac) for a in device.addresses] == [("192.168.42.9", NAS)] and device.get("owner") == "Alice"


def test_the_map_does_not_claim_that_an_imported_device_answered(ws, describe):
    describe("Name;IP;MAC", f"nas-01;192.168.42.9;{NAS}")

    def edge():
        found, = (e for e in graph(ws).edges if e.layer is Layer.MEMBERSHIP)
        return found.certainty, str(found.evidence[0])
    assert edge() == (Certainty.INFERRED, "192.168.42.9 is known from a file or a cache. Nothing answered yet.")
    t = Timeline(ws)
    t.day = 30
    t.run(t.host("192.168.42.9", NAS))
    assert edge()[0] is Certainty.CONFIRMED


def test_removed_devices_are_in_the_document_when_asked(ws, describe):
    device, = describe("Name;IP", "nas-01;192.168.42.9")
    ws.inventory.set_presence(device.id, Presence.REMOVED)
    assert not build(ws)["devices"] and [d["name"] for d in build(ws, removed=True)["devices"]] == ["nas-01"]


def test_an_imported_claim_is_named_as_such():
    assert str(words.origin("snmp", "sysName, imported")) == "SNMP, system name, read in a file"
    assert str(words.origin("snmp", "sysName")) == "SNMP, system name"
    assert str(words.origin("import", "devices.csv")) == "Imported file, devices.csv"
