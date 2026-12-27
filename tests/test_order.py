"""Runs that are older than what the inventory already knows."""
from __future__ import annotations

import pytest

from ruxnetmap.core.inventory import Presence
from ruxnetmap.core.model import PortState
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.workspace import Workspaces
from scenario import Timeline

A, B = "00:50:B6:00:00:10", "00:80:77:00:00:20"


@pytest.fixture
def t(tmp_path):
    ws = Workspaces(tmp_path / "home").create("Site")
    yield Timeline(ws)
    ws.close()


def imported(t, day, *records):
    t.day = day
    records = [make() for make in records]
    run = t.ws.runs.start("import", started_at=t.now)
    t.ws.runs.save(run, records)
    t.ws.runs.finish(run, "completed", finished_at=t.now)
    return Correlator(t.ws).apply(run)


def state(device):
    return {s.key: (s.state, s.version) for s in device.services}


def test_an_older_file_completes_the_history_and_undoes_nothing(t):
    t.day = 100
    t.run(t.host("192.168.42.10", A, "nas.example", tested="1-9000", os="Synology DSM 7.2", services=[
        t.tcp(22, "ssh", "OpenSSH", "9.2p1"), t.tcp(443, "https", "nginx", "1.24")]))
    before = t.only()
    summary = imported(t, 10, lambda: t.host(
        "192.168.42.99", A, "nas.example", tested="1-9000", os="Synology DSM 6.0", serial="S1",
        services=[t.tcp(22, "ssh", "OpenSSH", "8.2p1"), t.tcp(23, "telnet")]))
    after = t.only()
    assert after.first_seen < before.first_seen and after.last_seen == before.last_seen
    assert after.presence is Presence.OBSERVED and after.ips == ["192.168.42.10"]
    assert {a.ip for a in after.addresses} == {"192.168.42.10", "192.168.42.99"}
    assert state(after) == {"tcp/22": (PortState.OPEN, "9.2p1"), "tcp/443": (PortState.OPEN, "1.24"),
                            "tcp/23": (PortState.CLOSED, "")}
    assert after.get("os") == "Synology DSM 7.2" and after.get("serial") == "S1"
    assert summary.seen == [after.id] and not summary.new and not summary.changes


def test_an_older_file_does_not_bring_an_absent_device_back(t):
    t.run(t.host("192.168.42.10", A, "nas.example"))
    t.run(t.host("192.168.42.1", B, "gw.example"))
    assert {d.title: d.presence for d in t.devices()}["nas.example"] is Presence.NOT_OBSERVED
    imported(t, -30, lambda: t.host("192.168.42.10", A, "nas.example"))
    assert {d.title: d.presence for d in t.devices()}["nas.example"] is Presence.NOT_OBSERVED


def test_an_older_file_does_not_make_a_recent_device_absent(t):
    t.run(t.host("192.168.42.10", A, "nas.example"), t.host("192.168.42.1", B, "gw.example"))
    t.day = -30
    run = t.ws.runs.start("import", targets=AddressSet.of("192.168.42.0/24"), started_at=t.now)
    t.ws.runs.save(run, [t.host("192.168.42.1", B, "gw.example")])
    t.ws.runs.finish(run, "completed", finished_at=t.now)
    assert not Correlator(t.ws).apply(run).missing
    assert {d.presence for d in t.devices()} == {Presence.OBSERVED}


def test_a_file_does_not_take_the_address_of_a_device_that_answered(t):
    t.run(t.host("192.168.42.10", A, "nas.example"))
    imported(t, 5, lambda: t.host("192.168.42.10", B, "documented", state="unknown", reason="file", latency=None))
    found = {d.title: d for d in t.devices()}
    assert found["nas.example"].addresses[0].current and found["documented"].presence is Presence.UNVERIFIED
    imported(t, 6, lambda: t.host("192.168.42.10", B, "documented"))        # Nmap received an answer.
    assert not {d.title: d for d in t.devices()}["nas.example"].addresses[0].current


def test_a_card_known_without_address_gets_one(t):
    imported(t, 0, lambda: t.host(None, A, state="unknown", reason="file", latency=None))
    assert [(a.ip, a.mac) for a in t.only().addresses] == [("", A)]
    t.day = 3
    t.run(t.host("192.168.42.10", A, "nas.example"))
    address, = t.only().addresses
    assert (address.ip, address.mac, address.current) == ("192.168.42.10", A, True)
    assert address.first_seen < address.last_seen


def test_rebuilding_gives_the_same_inventory_whatever_the_order_of_import(t):
    t.day = 100
    t.run(t.host("192.168.42.10", A, tested="1-9000", services=[t.tcp(22, "ssh", "OpenSSH", "9.2p1")]))
    imported(t, 10, lambda: t.host("192.168.42.99", A, tested="1-9000", services=[t.tcp(23, "telnet")]))
    before = state(t.only()), [(a.ip, a.current) for a in t.only().addresses]
    Correlator(t.ws).rebuild()
    assert (state(t.only()), [(a.ip, a.current) for a in t.only().addresses]) == before


def test_a_device_described_before_it_was_observed_becomes_observed(t):
    """The documentation is often imported first, then the scans that precede it."""
    imported(t, 60, lambda: t.host("192.168.42.10", A, "documented", state="unknown", reason="file", latency=None))
    assert t.only().presence is Presence.UNVERIFIED
    imported(t, 30, lambda: t.host("192.168.42.10", A, "nas.example", services=[t.tcp(22, "ssh")]))
    device = t.only()
    assert device.presence is Presence.OBSERVED and device.last_seen == device.first_seen == t.now
    assert state(device) == {"tcp/22": (PortState.OPEN, "")}
    imported(t, 70, lambda: t.host("192.168.42.10", A, "documented", state="unknown", reason="file", latency=None))
    assert t.only().last_seen == device.last_seen and t.only().presence is Presence.OBSERVED
