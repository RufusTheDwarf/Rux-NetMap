"""Complete runs of the engine over an in-memory network."""
from __future__ import annotations

import logging
import threading
from dataclasses import replace

import pytest

from fakes import ETH, IP, FakeNet
from ruxnetmap.core.errors import ConsentError, ImportRejected
from ruxnetmap.engine.prepare import read_targets
from ruxnetmap.engine.profiles import recipe
from ruxnetmap.engine.scan import Scan, recover
from ruxnetmap.net.base import Echo
from ruxnetmap.scope.plan import Consent, Options, ScopeEntry, make_plan
from ruxnetmap.scope.targets import parse_targets
from ruxnetmap.storage.workspace import Workspaces

QUIET = Options(mdns=False, ssdp=False, netbios=False, dns=False, rate=2000)
LOG = logging.getLogger("test")


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path / "data").create("Lab", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield found
    found.close()


@pytest.fixture
def net():
    found = FakeNet()
    found.macs = {"192.168.42.1": "48:8F:5A:00:00:01", "192.168.42.9": "00:11:32:AA:BB:CC",
                  "192.168.42.66": "7C:2F:80:00:00:66"}
    found.echoes = {"192.168.42.1": 0.4, "192.168.42.9": 0.9}
    return found


def scan(ws, net, targets="192.168.42.0/26 192.168.42.64/29", profile="quick", options=QUIET, **more):
    found = recipe(profile, None, base=options)
    plan = make_plan(ws.scope(), parse_targets(targets), profile, found.options, net.nics[0])
    return Scan(ws, Consent(plan, accepted=True), net, logger=LOG, notices=found.notices, **more)


def presence(ws):
    return {d.ip: str(d.presence) for d in ws.inventory.devices()}


def test_quick_scan_from_plan_to_inventory(ws, net):
    seen, heard = [], []
    outcome = scan(ws, net, on_progress=seen.append, on_host=heard.append).run()
    assert outcome.status == "completed" and outcome.hosts == 4
    assert presence(ws) == dict.fromkeys(("192.168.42.1", "192.168.42.9", "192.168.42.20", "192.168.42.66"),
                                         "observed")
    fractions = [p.fraction for p in seen]
    assert fractions == sorted(fractions) and fractions[-1] <= 1
    run, = ws.runs.recent(1)
    assert run.profile == "quick" and run.vantage == "192.168.42.20/24" and run.coverage["probed"]
    assert {str(r.ip) for r in heard} == set(presence(ws))


def test_absence_is_only_concluded_from_a_probe(ws, net):
    scan(ws, net).run()
    del net.macs["192.168.42.9"], net.macs["192.168.42.66"]
    scan(ws, net, "192.168.42.0/27").run()
    assert presence(ws)["192.168.42.9"] == "not-observed"
    assert presence(ws)["192.168.42.66"] == "observed"      # This one was not tested.


def test_passive_profile_sends_nothing(ws, net):
    net.learn("192.168.42.9", "00:11:32:AA:BB:CC")
    net.names["192.168.42.9"] = "nas.lan"
    outcome = scan(ws, net, profile="passive").run()
    assert outcome.status == "completed" and {kind for kind, _ in net.calls} <= {"cache"}
    assert "192.168.42.9" in presence(ws) and "probed" not in ws.runs.recent(1)[0].coverage


def test_a_confirmation_is_used_once(ws, net):
    first = scan(ws, net)
    first.run()
    with pytest.raises(ConsentError):
        Scan(ws, first.consent, net, logger=LOG).run()


def test_cancellation_keeps_what_was_learned(ws, net):
    job = scan(ws, net, on_host=lambda h: job.cancel.set("Stopped by the operator.")
               if str(h.ip) == "192.168.42.9" else None)
    outcome = job.run()
    assert outcome.status == "cancelled" and "Stopped" in str(outcome.reason)
    assert "192.168.42.9" in presence(ws) and ws.runs.recent(1)[0].status == "cancelled"


def test_a_changed_interface_interrupts_the_scan(ws, net):
    original = net.resolve

    def resolve(interface, ip, timeout):
        net.nics = (replace(ETH, network_id="another-network"),)
        return original(interface, ip, timeout)
    net.resolve = resolve
    outcome = scan(ws, net, "192.168.42.0/25", options=replace(QUIET, rate=40)).run()
    assert outcome.status == "interrupted" and outcome.reason is not None
    assert len([c for c in net.calls if c[0] == "arp"]) < 100


def test_an_unexpected_error_closes_the_run(ws, net):
    net.neighbors = lambda: 1 / 0
    outcome = scan(ws, net).run()
    assert outcome.status == "failed" and "ZeroDivisionError" in str(outcome.reason)
    assert ws.runs.recent(1)[0].status == "failed"


def test_a_refused_method_is_reported_once(ws, net):
    def denied(*_, **__):
        raise PermissionError(1, "Operation not permitted")
    net.echo = denied
    outcome = scan(ws, net).run()
    assert outcome.status == "completed" and outcome.hosts == 4
    assert sum("ICMP" in str(n) for n in outcome.notices) == 1


def test_a_known_silent_device_that_becomes_unreachable(ws, net):
    scan(ws, net).run()
    net.macs.pop("192.168.42.9")
    net.resolves_directly = False
    net.echoes["192.168.42.9"] = Echo("unreachable", IP("192.168.42.1"), 1.0)
    scan(ws, net).run()
    assert presence(ws)["192.168.42.9"] == "unreachable"


def test_an_abandoned_run_is_recovered(ws, net, monkeypatch):
    run = ws.runs.start("scan", profile="quick")
    monkeypatch.setattr("ruxnetmap.storage.runs.STALE_SECONDS", -1, raising=False)
    monkeypatch.setattr(type(ws.runs), "abandoned", lambda _: [run])
    assert recover(ws, LOG) == [run]
    stored, = ws.runs.recent(1)
    assert stored.status == "interrupted" and "stopped during this scan" in str(stored.notices[0])


def test_two_scans_can_run_side_by_side(ws, net):
    outcomes = []
    jobs = [scan(ws, net, "192.168.42.0/27"), scan(ws, net, "192.168.42.64/29")]
    threads = [threading.Thread(target=lambda j=j: outcomes.append(j.run().status)) for j in jobs]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(30)
    assert outcomes == ["completed", "completed"] and len(presence(ws)) == 4


@pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "cp1252"])
def test_a_list_of_targets_is_read_from_a_file(tmp_path, encoding):
    path = tmp_path / "targets.txt"
    path.write_text("# Bâtiment A\n192.168.42.10-12   # serveurs\n192.168.42.20, nas.lan\n", encoding=encoding)
    found = parse_targets(read_targets(path))
    assert found.effective.count == 4 and found.names == ("nas.lan",)


def test_a_file_that_is_not_a_list_is_refused(tmp_path):
    path = tmp_path / "targets.bin"
    path.write_bytes(b"192.168.42.1\0\x01")
    with pytest.raises(ImportRejected, match="not a text file"):
        read_targets(path)
    path.write_bytes(b"192.168.42.1\n" * 400_000)
    with pytest.raises(ImportRejected, match="too large"):
        read_targets(path)
    with pytest.raises(ImportRejected, match="cannot be read"):
        read_targets(tmp_path / "absent")
