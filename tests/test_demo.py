"""The demonstration goes through the real engine, and never passes for a real network."""
from __future__ import annotations

import subprocess
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest

from ruxnetmap.capture.analysis import analyse
from ruxnetmap.core.errors import ImportRejected, ScopeError
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.engine.demo import create
from ruxnetmap.engine.prepare import prepare
from ruxnetmap.interop import load
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.topology.graph import Certainty, Layer, build

NOW = datetime(2026, 12, 20, 9, 0, tzinfo=UTC)


@pytest.fixture(scope="module")
def ws(tmp_path_factory):
    found = create(Workspaces(tmp_path_factory.mktemp("demo")), NOW)
    yield found
    found.close()


def test_it_is_marked_and_cannot_scan(ws):
    assert ws.synthetic and "no device" in ws.description
    assert all(run.label.startswith("Synthetic") for run in ws.runs.recent())
    with pytest.raises(ScopeError, match="demonstration"):
        prepare(ws, "scope", "quick")


def test_names_and_serial_numbers_are_visibly_invented(ws):
    for device in ws.inventory.devices(everything=True):
        assert not device.get("hostname") or device.get("hostname").endswith(".example")
        assert not device.get("serial") or device.get("serial").startswith("DEMO-")


def test_it_shows_what_the_program_can_tell(ws):
    devices = {d.title.partition(".")[0]: d for d in ws.inventory.devices()}
    kinds = {name: devices[name].type for name in ("fw-01", "sw-core", "ap-hall", "hv-01", "files-01", "plc-line-1",
                                                   "printer-1f", "cam-dock", "web-01", "tablet-stock")}
    assert kinds == {
        "fw-01": DeviceType.FIREWALL, "sw-core": DeviceType.SWITCH, "ap-hall": DeviceType.ACCESS_POINT,
        "hv-01": DeviceType.HYPERVISOR, "files-01": DeviceType.NAS, "plc-line-1": DeviceType.INDUSTRIAL,
        "printer-1f": DeviceType.PRINTER, "cam-dock": DeviceType.CAMERA, "web-01": DeviceType.VIRTUAL_MACHINE,
        "tablet-stock": DeviceType.TABLET}
    assert devices["cam-hall"].presence is Presence.NOT_OBSERVED
    rules = {f.rule for f in ws.findings.select(open_only=True)}
    assert rules >= {
        "cleartext-login",
        "policy-access",
        "tls-expired",
        "tls-expiring",
        "end-of-support",
        "unapproved",
    }
    changes = {c.kind for c in ws.inventory.changes()}
    assert changes >= {"device.new", "device.missing", "device.returned", "address.added", "service.changed",
                       "service.opened"}
    cables = [e for e in build(ws).edges if e.layer is Layer.PHYSICAL]
    assert {e.certainty for e in cables} == {Certainty.CONFIRMED, Certainty.INFERRED}


def test_real_data_never_enters_it(ws, tmp_path):
    path = tmp_path / "list.csv"
    path.write_text("ip;name\n10.42.10.200;real\n")
    with pytest.raises(ImportRejected, match="demonstration"):
        load(ws, path)


def test_the_synthetic_capture_is_rebuilt_from_its_script():
    folder = Path(__file__).resolve().parents[1] / "lab" / "captures"
    built = subprocess.run([sys.executable, "-c", "import make, sys; sys.stdout.buffer.write(make.build())"],
                           cwd=folder, capture_output=True, check=True, timeout=60).stdout
    assert built == (folder / "office.pcap").read_bytes()
    found = analyse(folder / "office.pcap")
    said = " ".join(str(o.result) for o in found.observations)
    assert all(text in said for text in ("DNS questions received no answer", "One connection received no answer",
                                         "sent again", "Telnet", "asked and did not answer"))
    assert [(n.title, n.port_title) for n in found.neighbours] == [("sw-office", "Gi1/0/1")]
