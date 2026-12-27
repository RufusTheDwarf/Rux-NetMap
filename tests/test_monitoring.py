"""Monitoring: confirmed changes, one alert each, and no conclusion when this computer is the problem."""
from __future__ import annotations

import socket
import ssl
import struct
import subprocess
import sys
import threading
import time
from contextlib import contextmanager
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from ipaddress import ip_interface, ip_network

import pytest

from fakes import ETH, IP, FakeNet
from ruxnetmap.core.errors import RuxError, ScopeError, StorageError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.model import PortState
from ruxnetmap.core.text import iso, parse_iso
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN
from ruxnetmap.monitoring import checks
from ruxnetmap.monitoring.maintenance import Window
from ruxnetmap.monitoring.model import Kind, Limits, Monitor
from ruxnetmap.monitoring.store import Monitors, Sample
from ruxnetmap.monitoring.trends import reduce, trend
from ruxnetmap.monitoring.watch import Watch, settle
from ruxnetmap.net.base import Echo, Neighbor, Route
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces

GW, NAS, PRINTER, REMOTE = "192.168.42.1", "192.168.42.10", "192.168.42.11", "10.9.0.5"
MACS = {GW: "48:8F:5A:00:00:01", NAS: "00:11:32:00:00:10", PRINTER: "3C:D9:2B:00:00:11"}
NIGHT = datetime(2026, 6, 1, 1, 0, tzinfo=UTC)


class Network(FakeNet):
    """A local link whose devices answer to echo requests and to address resolution until they are cut."""

    def __init__(self, *interfaces, up=(GW, NAS, PRINTER, REMOTE)):
        super().__init__(*interfaces)
        self.up, self.here = set(up), dict(MACS)

    def echo(self, ip, timeout_ms, **options):
        self.calls.append(("icmp", str(ip)))
        return Echo("reply", ip, 1.5, 64) if str(ip) in self.up else None

    def resolve(self, interface, ip, timeout_ms):
        self.calls.append(("arp", str(ip)))
        return (self.here[str(ip)],) if str(ip) in self.up and str(ip) in self.here else ()

    def neighbors(self):
        return tuple(Neighbor(IP(ip), mac, ETH.index, "reachable") for ip, mac in self.here.items()
                     if ip in self.up) + tuple(self.table)

    def asked(self):
        """Who was contacted since the last question."""
        found, self.calls = {ip for _how, ip in self.calls}, []
        return found


class Time:
    def __init__(self):
        self.seconds = self.uncounted = 0.0       # the second one passes in the date and not in the clock

    def clock(self):
        return self.seconds

    def now(self):
        return NIGHT + timedelta(seconds=self.seconds + self.uncounted)


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path).create("Site", scope=[ScopeEntry.parse(n) for n in (
        "192.168.42.0/24", "10.9.0.0/16", "127.0.0.0/8")])
    yield found
    found.close()


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    """One echo request, so that the fake network does not wait between two of them."""
    monkeypatch.setattr(checks, "ECHOES", 1)


class Site:
    """A watch without thread: the test moves the time."""

    def __init__(self, ws, *targets, net=None, **options):
        self.ws, self.monitors, self.time, self.net = ws, Monitors(ws), Time(), net or Network()
        self.told, self.results, self.troubles = [], [], []
        for target in targets:
            self.monitors.add(Monitor.propose(Kind.REACHABILITY, target, **options))
        self.watch = Watch(ws, self.net, clock=self.time.clock, now=self.time.now, on_alert=self.told.append,
                           on_result=lambda m, r: self.results.append((m.target, r.state)),
                           on_trouble=self.troubles.append)

    def run(self, seconds, step=5):
        """Every turn of this period, as the thread would do them. Returns the alerts that were told."""
        before, end = len(self.told), self.time.seconds + seconds
        while self.time.seconds < end:
            self.watch.turn()
            self.time.seconds += step
        return [(a.state, str(a.text)) for a in self.told[before:]]

    def states(self):
        return {m.target: m.state for m in self.monitors.all()}


# From several results to one state

def follow(state, results, **limits):
    trail, dates, changes = [], "abcdefghijkl", []
    for at, found in zip(dates, results, strict=False):
        if change := settle(state, trail, found, at, Limits(**limits)):
            state = change[0]
            changes.append(change)
    return changes


def test_a_change_is_confirmed_and_keeps_the_date_of_its_first_result():
    assert follow(OK, [FAILED, FAILED, FAILED, FAILED]) == [(FAILED, "a")]
    assert follow(OK, [FAILED, FAILED, OK, FAILED, FAILED]) == []
    assert follow(FAILED, [OK, FAILED, OK, OK, OK]) == [(OK, "c")]
    assert follow(OK, [FAILED], failures=1) == [(FAILED, "a")]


def test_mixed_results_confirm_what_they_have_in_common():
    assert follow(OK, [FAILED, NOTICE, FAILED]) == [(NOTICE, "a")]
    # The two failures already seen count for the next change, which began with the first of them.
    assert follow(OK, [NOTICE, FAILED, FAILED, FAILED]) == [(NOTICE, "a"), (FAILED, "b")]
    assert follow(OK, [FAILED, NOTICE, NOTICE, FAILED, FAILED]) == [(NOTICE, "a")]
    assert follow(FAILED, [NOTICE, OK]) == [(NOTICE, "a")]


def test_a_success_is_conclusive_for_an_unknown_target_and_a_failure_is_not():
    assert follow(UNKNOWN, [OK]) == [(OK, "a")]
    assert follow(UNKNOWN, [FAILED, FAILED]) == []
    assert follow(UNKNOWN, [FAILED, FAILED, FAILED]) == [(FAILED, "a")]


def test_an_impossible_check_is_neither_better_nor_worse():
    assert follow(NOTICE, [UNKNOWN, NOTICE, UNKNOWN, UNKNOWN, NOTICE], returns=1) == []
    assert follow(FAILED, [UNKNOWN, UNKNOWN, UNKNOWN], returns=1) == [(UNKNOWN, "a")]
    assert follow(OK, [FAILED, UNKNOWN, FAILED, FAILED]) == []
    assert follow(FAILED, [UNKNOWN, OK], returns=1) == [(OK, "b")]


# Alerts

def test_one_alert_per_change_and_not_per_failure(ws):
    site = Site(ws, NAS)
    assert site.run(180) == [] and site.states() == {NAS: OK}
    site.net.up.discard(NAS)
    down = site.time.now()
    assert site.run(600) == [(FAILED, "192.168.42.10 does not answer.")]
    alert = site.told[0]
    assert [str(d) for d in alert.details] == ["The gateway 192.168.42.1 answers."]
    assert down <= parse_iso(alert.since) < down + timedelta(seconds=60)
    assert parse_iso(alert.at) - parse_iso(alert.since) == timedelta(seconds=60)      # three checks, 30 s apart
    site.net.up.add(NAS)
    assert site.run(600) == [(OK, "Back to normal. 192.168.42.10 answers in 1.5 ms.")]
    assert [a.id for a in site.monitors.alerts()] == [2, 1]
    assert [a.id for a in site.monitors.alerts(unseen=True, limit=1)] == [2]
    site.monitors.acknowledge([2])
    assert [a.id for a in site.monitors.alerts(unseen=True)] == [1]
    site.monitors.acknowledge()
    assert site.monitors.alerts(unseen=True) == []


def test_a_short_failure_is_measured_and_not_reported(ws):
    site = Site(ws, NAS)
    site.run(120)
    site.net.up.discard(NAS)
    site.run(50)
    site.net.up.add(NAS)
    assert site.run(300) == [] and site.states() == {NAS: OK}
    assert not all(s.ok for s in site.monitors.samples(1))


def test_a_failure_is_verified_sooner_than_the_period(ws):
    site = Site(ws, NAS, period=3600)
    site.run(10)
    site.net.up.discard(NAS)
    site.run(3600)
    assert site.states() == {NAS: OK}
    assert site.run(120) == [(FAILED, "192.168.42.10 does not answer.")]


def test_a_shorter_period_applies_at_once(ws):
    site = Site(ws, NAS, period=43_200)
    site.run(10)
    site.monitors.change(replace(site.monitors.get(1), period=60))
    site.run(600)
    assert 9 <= len(list(site.monitors.samples(1))) - 1 <= 10


def test_the_state_survives_a_restart_without_a_second_alert(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(60)
    site.net.up -= {NAS}
    site.run(300)
    again = Site(ws, net=site.net)
    assert again.run(300) == [] and again.states() == {NAS: FAILED, PRINTER: OK}
    again.net.up.add(NAS)
    assert again.run(120) == [(OK, "Back to normal. 192.168.42.10 answers in 1.5 ms.")]


def test_a_device_that_never_answered_gets_an_explanation(ws):
    site = Site(ws, REMOTE, net=Network(up=(GW,)))
    assert site.run(300) == [(FAILED, "10.9.0.5 does not answer.")]
    assert "never answered" in str(site.told[0].details[0])


def test_the_router_that_refuses_needs_no_other_explanation(ws):
    site = Site(ws, REMOTE)
    site.net.echo = lambda ip, timeout_ms, **o: Echo("reply" if str(ip) == GW else "unreachable", IP(GW), 1.0)
    assert site.run(300) == [(FAILED, "192.168.42.1 reports that 10.9.0.5 cannot be reached.")]
    assert [str(d) for d in site.told[0].details] == ["The gateway 192.168.42.1 answers."]


def test_a_listener_with_a_defect_does_not_stop_the_watch(ws):
    site = Site(ws, NAS)
    site.watch._on_result = lambda *_: 1 / 0
    site.run(60)
    assert site.monitors.get(1).state is OK


def test_a_monitor_deleted_or_disabled_is_left_alone(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(60)
    site.monitors.change(replace(site.monitors.get(2), enabled=False))
    site.monitors.delete(1)
    site.net.asked()
    assert site.run(300) == [] and site.net.asked() == set()
    assert list(site.monitors.samples(1)) == [] and list(site.monitors.samples(2))


# Maintenance

def test_a_maintenance_window_silences_what_begins_and_ends_inside(ws):
    site = Site(ws, NAS)
    site.run(60)
    site.monitors.add_window(Window.once(site.time.now(), site.time.now() + timedelta(minutes=30), NAS))
    site.net.up.discard(NAS)
    assert site.run(600) == [] and site.states() == {NAS: FAILED}
    site.net.up.add(NAS)
    assert site.run(3600) == [] and site.states() == {NAS: OK}
    planned = [s for s in site.monitors.samples(1) if not s.ok]
    assert planned and all(s.planned for s in planned)


def test_what_is_still_broken_after_the_window_is_reported_with_its_real_date(ws):
    site = Site(ws, NAS)
    site.run(60)
    end = site.time.now() + timedelta(minutes=30)
    site.monitors.add_window(Window.once(site.time.now(), end))
    site.net.up.discard(NAS)
    assert site.run(1795) == []
    assert site.run(120) == [(FAILED, "192.168.42.10 does not answer.")]
    assert parse_iso(site.told[0].since) < end <= parse_iso(site.told[0].at)


def test_a_window_for_another_device_changes_nothing(ws):
    site = Site(ws, NAS)
    site.monitors.add_window(Window.once(NIGHT - timedelta(days=1), NIGHT + timedelta(days=1), "10.9.0.0/16"))
    site.run(60)
    site.net.up.discard(NAS)
    assert len(site.run(300)) == 1


def test_a_window_for_everything_also_silences_the_network_of_this_computer(ws):
    """The update of the router was planned. What is still broken after the window is told, with its real date."""
    site = Site(ws, REMOTE)
    site.run(60)
    end = site.time.now() + timedelta(minutes=30)
    site.monitors.add_window(Window.once(site.time.now(), end, "10.9.0.0/16"))
    site.net.up = set()
    assert site.run(600) == [] and "The gateway" in str(site.watch.troubles[0])
    site.net.up = {GW, REMOTE}
    assert site.run(600) == []
    site.net.up = set()
    assert [state for state, _text in site.run(1200)] == [NOTICE]
    assert parse_iso(site.told[0].since) < end <= parse_iso(site.told[0].at)


# This computer is the problem

def test_a_sleep_is_said_and_no_device_is_declared_lost(ws):
    site = Site(ws, NAS, PRINTER, REMOTE)
    site.run(120)
    site.net.up.discard(NAS)
    site.run(35)                 # two failures before the sleep: they must not count with the ones after it
    asleep = site.time.now()
    site.time.seconds += 8 * 3600
    site.net.up = set()          # the radio link is not back yet
    assert site.run(30) == []
    site.net.up = {GW, PRINTER, REMOTE}
    assert site.run(25) == []    # one more failure, the third in all and the first since the return
    assert any(not s.ok for s in site.monitors.samples(1, iso(site.time.now() - timedelta(minutes=1))))
    site.net.up.add(NAS)
    assert site.run(300) == [] and set(site.states().values()) == {OK}
    event, = site.monitors.alerts()
    assert "asleep or suspended" in str(event.text) and event.seen and event.monitor_id is None
    assert abs(parse_iso(event.since) - asleep) <= timedelta(seconds=5)
    assert parse_iso(event.at) - parse_iso(event.since) >= timedelta(hours=8)


def test_a_sleep_is_noticed_even_by_a_clock_that_stops_with_the_computer(ws):
    site = Site(ws, NAS, REMOTE)
    site.run(120)
    site.time.uncounted += 8 * 3600
    site.net.here, site.net.up = {GW: "F0:9F:C2:00:00:99", NAS: "AC:CC:8E:00:00:01"}, {GW, NAS}
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert "192.168.42.1 is now F0:9F:C2:00:00:99" in str(site.told[0].details[0])
    assert "asleep or suspended" in str(site.monitors.alerts()[-1].text) and set(site.states().values()) == {OK}


def test_a_date_that_goes_back_is_not_a_sleep(ws):
    site = Site(ws, NAS)
    site.run(120)
    site.time.uncounted -= 3600
    assert site.run(300) == [] and site.monitors.alerts() == [] and site.states() == {NAS: OK}


def test_a_silent_gateway_gives_one_alert_for_this_computer_and_none_for_the_devices(ws):
    site = Site(ws, REMOTE, "10.9.0.6", "10.9.0.7", net=Network(up=(GW, REMOTE, "10.9.0.6", "10.9.0.7")))
    site.run(120)
    site.net.up, site.net.calls = set(), []
    assert [state for state, _text in site.run(600)] == [NOTICE]
    assert [str(d) for d in site.told[0].details] == [
        "The gateway 192.168.42.1 does not answer.", "Monitors that wait: 3 (10.9.0.5, 10.9.0.6, 10.9.0.7)."]
    assert [str(t) for t in site.watch.troubles] == ["The gateway 192.168.42.1 does not answer."]
    assert set(site.states().values()) == {OK} and site.net.asked() == {GW}
    site.net.up = {GW, REMOTE, "10.9.0.6", "10.9.0.7"}
    assert site.run(120) == [(OK, "The network of this computer works, and the monitors that waited are checked.")]
    assert site.watch.troubles == () and site.troubles[-1] == ()


def test_the_devices_of_the_local_link_are_still_watched_without_their_gateway(ws):
    site = Site(ws, NAS, PRINTER, REMOTE)
    site.run(120)
    site.net.up = {PRINTER}
    found = site.run(300)
    assert sorted(found) == [
        (FAILED, "192.168.42.10 does not answer."),
        (NOTICE, "This computer does not reach a part of the monitored network. The monitors that depend on it "
                 "wait, and no device is declared lost.")]
    assert site.states() == {NAS: FAILED, PRINTER: OK, REMOTE: OK}


def test_a_link_where_nobody_answers_condemns_nobody(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(120)
    site.net.up = set()
    assert [state for state, _text in site.run(600)] == [NOTICE]
    assert str(site.told[0].details[0]) == "Nothing answers on 192.168.42.0/24."
    assert set(site.states().values()) == {OK}


def test_failures_on_both_sides_of_a_network_problem_are_not_consecutive(ws):
    """Two failures, a silent gateway, one failure: nobody saw three failures in a row."""
    site = Site(ws, REMOTE)
    site.run(60)
    site.net.up = {GW}
    site.run(35)
    assert sum(not s.ok for s in site.monitors.samples(1)) == 2
    site.net.up = set()
    site.run(300)
    site.net.up = {GW}
    assert FAILED not in [state for state, _text in site.run(30)]
    assert FAILED in [state for state, _text in site.run(60)]


def test_a_device_that_answered_is_never_a_silence(ws, monkeypatch):
    """Without gateway, two expired certificates or two closed ports are not a network where nothing answers."""
    from base64 import b64decode

    from certificates import EC
    monkeypatch.setattr(checks, "_presented", lambda *_: b64decode(EC))
    expired = checks.certificate
    monkeypatch.setitem(checks.CHECKS, Kind.CERTIFICATE,
                        lambda tools, monitor: expired(tools, monitor, datetime(2028, 1, 1, tzinfo=UTC)))
    site = Site(ws, net=Network(replace(ETH, gateways=())))
    for ip in (NAS, PRINTER):
        site.monitors.add(Monitor.propose(Kind.CERTIFICATE, ip, 443))
    assert [state for state, _text in site.run(120)] == [FAILED, FAILED] and site.watch.troubles == ()

    def refused(*_):
        raise ConnectionRefusedError(111, "Connection refused")
    monkeypatch.setattr(checks, "_presented", refused)
    monkeypatch.setitem(checks.CHECKS, Kind.CERTIFICATE, expired)
    again = Site(ws, net=site.net)
    assert [state for state, _text in again.run(120)] == [UNKNOWN, UNKNOWN] and again.watch.troubles == ()


def test_a_filtered_port_is_not_a_silent_network(ws, monkeypatch):
    """A firewall ignores the connections to two devices that are present."""
    monkeypatch.setattr(Bench, "port", lambda *_, **_o: (PortState.FILTERED, None, ""))
    site = Site(ws, net=Network(replace(ETH, gateways=())))
    for ip in (NAS, PRINTER):
        site.monitors.add(Monitor.propose(Kind.SERVICE, ip, 443))
    assert [state for state, _text in site.run(200)] == [FAILED, FAILED] and site.watch.troubles == ()
    site.net.up = set()
    site.run(60)
    assert [str(t) for t in site.watch.troubles] == ["Nothing answers on 192.168.42.0/24."]


def test_known_devices_are_witnesses_when_the_gateway_is_silent(ws):
    """Only one monitor is due: the others, seen before, tell whether the link works."""
    site = Site(ws, NAS)
    site.monitors.add(Monitor.propose(Kind.REACHABILITY, PRINTER, period=86_400))
    site.run(120)
    site.net.up = {PRINTER}
    assert (FAILED, "192.168.42.10 does not answer.") in site.run(300)


def test_a_device_alone_on_a_network_without_gateway_can_be_lost(ws):
    site = Site(ws, NAS, net=Network(replace(ETH, gateways=())))
    site.run(120)
    site.net.up = set()
    assert site.run(300) == [(FAILED, "192.168.42.10 does not answer.")]


@pytest.mark.parametrize("nics", [(), (replace(ETH, up=False),), (replace(ETH, addresses=(), gateways=()),)])
def test_a_missing_interface_is_said_at_once(ws, nics):
    site = Site(ws, NAS, REMOTE)
    site.run(120)
    site.net.nics, site.net.calls = nics, []
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert str(site.told[0].details[0]) == "No network interface of this computer is active."
    assert not site.net.asked() and set(site.states().values()) == {OK}


def test_fifty_devices_without_a_route_are_one_problem(ws):
    """The watch starts before the VPN. The alert names the first monitors that wait, and counts them all."""
    site = Site(ws, *(f"10.9.0.{n}" for n in range(1, 51)), net=Network(replace(ETH, gateways=())))
    assert [state for state, _text in site.run(120)] == [NOTICE]
    assert [str(t) for t in site.watch.troubles] == [
        "This computer has no route to some targets. Connect the VPN or the interface that leads there."]
    reason, waiting = map(str, site.told[0].details)
    assert reason == str(site.watch.troubles[0])
    assert waiting.startswith("Monitors that wait: 50 (10.9.0.1, 10.9.0.2, ") and waiting.endswith(", …).")


def test_a_warning_disappears_with_the_monitor_that_it_concerns(ws):
    site = Site(ws, REMOTE, net=Network(replace(ETH, gateways=())))
    site.run(20)
    assert site.watch.troubles
    site.monitors.delete(1)
    site.run(10)
    assert site.watch.troubles == () and site.troubles[-1] == ()


def test_another_address_of_the_interface_does_not_stop_the_monitors(ws):
    """A technician adds the network of a device in its factory state. The gateway and the way are the same."""
    site = Site(ws, REMOTE, NAS)
    site.run(60)
    site.net.nics = (replace(ETH, addresses=(*ETH.addresses, ip_interface("192.168.1.5/24"))),)
    before = len(list(site.monitors.samples(1)))
    assert site.run(300) == [] and site.watch.troubles == ()
    assert len(list(site.monitors.samples(1))) - before == 5


HOME = replace(ETH, name="wlan", index=ETH.index, addresses=(ip_interface("192.168.1.30/24"),),
               gateways=(IP("192.168.1.1"),))


def test_another_network_is_recognised_even_if_its_gateway_answers(ws):
    site = Site(ws, NAS, REMOTE)
    site.run(120)
    office = site.net.nics
    site.time.seconds += 3600
    site.net.nics, site.net.up, site.net.calls = (HOME,), {"192.168.1.1"}, []
    assert [state for state, _text in site.run(300)] == [NOTICE]
    texts = [str(d) for d in site.told[0].details]
    assert "This computer now uses 192.168.1.0/24 by the gateway 192.168.1.1, and no longer 192.168.42.0/24" \
        in texts[0]
    assert not site.net.asked() - {"192.168.1.1"} and set(site.states().values()) == {OK}
    site.net.nics, site.net.up = office, {GW, NAS, REMOTE}
    assert [state for state, _text in site.run(120)] == [OK]


def test_the_same_addresses_in_another_place_are_recognised_by_the_hardware(ws):
    """Two sites often use the same private network. At home, .1 is another router and .10 is a television."""
    site = Site(ws, NAS, REMOTE)
    site.run(120)
    site.time.seconds += 3600
    site.net.here = {GW: "F0:9F:C2:00:00:99", NAS: "AC:CC:8E:00:00:01"}
    site.net.up = {GW, NAS}
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert "192.168.42.1 is now F0:9F:C2:00:00:99" in str(site.told[0].details[0])
    before = len(list(site.monitors.samples(1)))
    site.run(300)
    assert len(list(site.monitors.samples(1))) == before and set(site.states().values()) == {OK}


def test_the_same_network_with_an_unknown_gateway_address_is_another_place(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(120)
    site.time.seconds += 3600
    site.net.nics = (replace(ETH, gateways=(IP("192.168.42.254"),)),)
    site.net.here, site.net.up = {"192.168.42.254": "F0:9F:C2:00:00:99"}, {"192.168.42.254"}
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert "seen before and asked again on 192.168.42.0/24: 3. None answers." in str(site.told[0].details[0])


def test_a_replaced_router_is_accepted_when_a_known_device_is_still_there(ws):
    site = Site(ws, NAS, REMOTE)
    site.run(120)
    site.net.up = {NAS}
    site.run(20)
    site.net.here[GW] = "F0:9F:C2:00:00:99"
    site.net.up = {GW, NAS, REMOTE}
    assert site.run(300) == [] and set(site.states().values()) == {OK}
    assert site.watch.troubles == ()


def test_a_lost_vpn_is_not_a_lost_device(ws):
    vpn = replace(ETH, index=9, name="tun0", kind="tunnel", mac=None, addresses=(ip_interface("10.8.0.2/24"),),
                  gateways=(), dns=())
    net = Network(ETH, vpn)
    net.extra_routes = [Route(ip_network("10.9.0.0/16"), None, 9)]
    site = Site(ws, REMOTE, NAS, net=net)
    assert site.run(120) == []
    net.nics, net.extra_routes = (ETH,), []
    net.up.discard(REMOTE)
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert "no longer 10.8.0.0/24" in str(site.told[0].details[0])
    assert site.states() == {REMOTE: OK, NAS: OK}


def test_a_check_that_was_interrupted_by_a_sleep_is_not_a_failure(ws):
    site = Site(ws, REMOTE, failures=1)
    site.run(60)
    echo = site.net.echo

    def asleep(ip, timeout_ms, **options):
        if str(ip) == GW:
            return echo(ip, timeout_ms, **options)
        site.time.seconds += 3600         # The answer arrived while this computer was asleep.
        return None
    site.net.echo = asleep
    site.watch.check_now()
    site.watch.turn()
    assert str(site.watch.troubles[0]) == "The check was interrupted. It is done again."
    site.net.echo = echo
    assert site.run(60) == [] and site.states() == {REMOTE: OK}
    assert all(s.ok for s in site.monitors.samples(1))


def test_a_sleep_during_a_check_makes_the_place_uncertain(ws):
    """The lid is closed at the office in the middle of a check, and opened at home."""
    site = Site(ws, REMOTE, NAS)
    site.run(60)
    echo = site.net.echo

    def moved(ip, timeout_ms, **options):
        if str(ip) == REMOTE:
            site.time.seconds += 3600
            site.net.up, site.net.here[GW] = {GW, NAS}, "F0:9F:C2:00:00:99"
            site.net.here[NAS] = "AC:CC:8E:00:00:01"
        return echo(ip, timeout_ms, **options)
    site.net.echo = moved
    site.run(10)
    site.net.echo = echo
    assert [state for state, _text in site.run(300)] == [NOTICE]
    assert "192.168.42.1 is now F0:9F:C2:00:00:99" in str(site.told[0].details[0])
    assert set(site.states().values()) == {OK} and "asleep" in str(site.monitors.alerts()[-1].text)


def test_a_silent_link_is_not_asked_more_often_than_promised(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(120)
    site.net.up, site.net.calls = set(), []
    site.run(300)
    assert 9 <= sum(c == ("icmp", NAS) for c in site.net.calls) <= 11


def test_a_monitor_deleted_during_its_check_stores_nothing(ws):
    site = Site(ws, NAS, PRINTER)
    echo = site.net.echo

    def deleted(ip, timeout_ms, **options):
        if str(ip) == NAS and len(site.monitors.all()) == 2:
            site.monitors.delete(1)
        return echo(ip, timeout_ms, **options)
    site.net.echo = deleted
    site.run(60)
    assert site.results[:1] == [(PRINTER, OK)] and ws.db.value("SELECT count(*) FROM samples") > 0
    assert ws.db.value("SELECT count(*) FROM samples WHERE monitor_id = 1") == 0


def test_a_target_that_left_the_perimeter_receives_nothing_more(ws):
    site = Site(ws, NAS, PRINTER)
    site.run(120)
    ws.add_scope(ScopeEntry.parse("192.168.42.10/32", excluded=True))
    site.net.asked()
    found = site.run(300)
    assert NAS not in site.net.asked()
    assert found == [(UNKNOWN, "The state is no longer known. 192.168.42.10 is no longer in the perimeter of this "
                               "workspace, so it is not contacted.")]


def test_a_check_that_could_not_be_stored_is_reported_and_soon_done_again(ws, monkeypatch):
    """A certificate is verified twice a day: waiting for the next period would lose half a day."""
    monkeypatch.setattr("ruxnetmap.monitoring.watch.TICK", 0.05)
    site = Site(ws, NAS, period=43_200)

    def refused(_self):
        raise StorageError("The disk is full. Nothing was written.")
    with monkeypatch.context() as full:
        full.setattr(Monitors, "windows", refused)
        site.watch.start()
        until(lambda: site.watch.troubles)
    assert "The disk is full" in str(site.watch.troubles[0]) and site.states() == {NAS: UNKNOWN}
    site.time.seconds += 31
    until(lambda: site.states() == {NAS: OK})
    assert site.watch.stop() and site.watch.troubles == ()


def test_what_could_not_be_written_is_told_as_soon_as_it_can_be(ws, monkeypatch):
    """The disk is full at the very moment of the confirmation: neither the alert nor its date is lost."""
    def turns(site, count):
        for _ in range(count):
            try:
                site.watch.turn()
            except StorageError as exc:
                site.watch._refused(exc)
            site.time.seconds += 5
    refusals, alert = [], Monitors.alert

    def full(self, *values, **options):
        if len(refusals) % 2 == 0:
            refusals.append(values)
            raise StorageError("The disk is full. Nothing was written.")
        refusals.append(values)
        return alert(self, *values, **options)
    site = Site(ws, NAS, REMOTE)
    site.run(60)
    down = site.time.now()
    monkeypatch.setattr(Monitors, "alert", full)
    site.net.up.discard(NAS)
    turns(site, 60)
    assert [str(a.text) for a in site.told] == ["192.168.42.10 does not answer."]
    assert parse_iso(site.told[0].since) == down and len(refusals) == 2
    site.net.up = {PRINTER}
    turns(site, 60)
    assert [a.monitor_id for a in site.told] == [1, None] and len(refusals) == 4


def until(condition, seconds=5.0):
    deadline = time.monotonic() + seconds
    while not condition():
        assert time.monotonic() < deadline, "the expected state never came"
        time.sleep(0.02)


# Windows in local time

@pytest.fixture
def swiss(monkeypatch):
    """The rules of the European Union, written without any file of time zones."""
    if not hasattr(time, "tzset"):
        pytest.skip("this system does not let a program choose its time zone")
    monkeypatch.setenv("TZ", "CET-1CEST,M3.5.0,M10.5.0/3")
    time.tzset()
    yield
    monkeypatch.undo()
    time.tzset()


def utc(text):
    return datetime.fromisoformat(text).replace(tzinfo=UTC)


def spans(window, start, hours):
    """First and last minute of each part of this period during which the window is active."""
    found, now = [], utc(start)
    for _ in range(hours * 60):
        if window.active(now):
            if found and found[-1][1] == now - timedelta(minutes=1):
                found[-1][1] = now
            else:
                found.append([now, now])
        now += timedelta(minutes=1)
    return [(f"{a:%d %H:%M}", f"{b + timedelta(minutes=1):%d %H:%M}") for a, b in found]


def test_a_weekly_window_follows_the_local_clock_in_summer_and_in_winter(swiss):
    window = Window.weekly([7], "02:00", "04:00")
    assert spans(window, "2026-01-10T12:00", 48) == [("11 01:00", "11 03:00")]
    assert spans(window, "2026-07-11T12:00", 48) == [("12 00:00", "12 02:00")]


def test_a_window_that_ends_before_it_starts_goes_through_midnight(swiss):
    window = Window.weekly([5], "22:00", "02:00")       # from Friday evening to Saturday morning
    assert spans(window, "2026-07-09T00:00", 7 * 24) == [("10 20:00", "11 00:00")]
    whole = Window.weekly([1], "00:00", "00:00")
    assert spans(whole, "2026-07-11T00:00", 5 * 24) == [("12 22:00", "13 22:00")]


@pytest.mark.parametrize(("start", "end", "night", "expected"), [
    # 29 March 2026, 02:00 becomes 03:00: 01:00 UTC. The hour that does not exist cannot open too late.
    ("02:30", "04:00", "2026-03-28T18:00", ("29 00:30", "29 02:00")),
    ("01:00", "02:30", "2026-03-28T18:00", ("29 00:00", "29 01:30")),
    # 25 October 2026, 03:00 becomes 02:00: 01:00 UTC. The hour that exists twice is covered both times.
    ("02:15", "02:45", "2026-10-24T18:00", ("25 00:15", "25 01:45")),
    ("01:30", "02:30", "2026-10-24T18:00", ("24 23:30", "25 01:30"))])
def test_the_night_of_the_clock_change_never_shortens_a_window(swiss, start, end, night, expected):
    assert spans(Window.weekly([7], start, end), night, 24) == [expected]


def test_one_period_is_typed_in_local_time_and_kept_in_utc(swiss):
    window = Window.once(datetime(2026, 7, 4, 22, 0), datetime(2026, 7, 5, 1, 30), "192.168.42.10", "New firmware")
    assert (window.start, window.end) == ("2026-07-04T20:00:00.000Z", "2026-07-04T23:30:00.000Z")
    assert str(window) == "From 2026-07-04 22:00 to 2026-07-05 01:30"
    assert not window.active(utc("2026-07-04T19:59")) and window.active(utc("2026-07-04T20:00"))
    assert window.following(utc("2026-07-01T00:00")) == (utc("2026-07-04T20:00"), utc("2026-07-04T23:30"))
    assert window.following(utc("2026-07-05T00:00")) is None
    weekend = Window.weekly([6, 7, 6], "9:05", "10:00")
    assert weekend.following(utc("2026-07-01T00:00"))[0] == utc("2026-07-04T07:05")


def test_a_window_covers_an_address_a_network_or_everything():
    def window(target=""):
        return Window.weekly([1], "01:00", "02:00", target)
    assert window().covers("10.9.0.5") and window("10.9.0.0/16").covers("10.9.0.5")
    assert window("10.9.0.0/16").covers("10.9.8.0/24") and window("10.9.0.5").covers("10.9.0.5")
    assert not window("10.9.0.0/16").covers("192.168.42.10") and not window("10.9.0.5").covers("10.9.0.0/16")
    assert str(window()) == "Every week, Monday, from 01:00 to 02:00"


@pytest.mark.parametrize("wrong", [
    lambda: Window.weekly([], "01:00", "02:00"), lambda: Window.weekly([0], "01:00", "02:00"),
    lambda: Window.weekly([1], "24:00", "02:00"), lambda: Window.weekly([1], "1h", "02:00"),
    lambda: Window.weekly([1], "01:00", "02:00", "nas-01"),
    lambda: Window.weekly([1], "01:00", "02:00", "10.0.0.1/8"),
    lambda: Window.once(datetime(2026, 7, 5), datetime(2026, 7, 5))])
def test_an_impossible_window_is_refused(wrong):
    with pytest.raises(RuxError):
        wrong()


# What is stored

def test_a_monitor_stays_inside_the_perimeter(ws):
    monitors = Monitors(ws)
    for kind, target in ((Kind.REACHABILITY, "192.168.43.1"), (Kind.REACHABILITY, "1.1.1.1"),
                         (Kind.REACHABILITY, "nas-01"), (Kind.SERVICE, "8.8.8.8"),
                         (Kind.INVENTORY, "192.168.0.0/16"), (Kind.INVENTORY, "192.168.42.1/24"),
                         (Kind.INVENTORY, "")):
        with pytest.raises(ScopeError):
            monitors.add(Monitor.propose(kind, target, 443))
    assert monitors.all() == []
    assert monitors.add(Monitor.propose("inventory", " 192.168.42.0/24 ")).target == "192.168.42.0/24"
    assert monitors.add(Monitor.propose("service", "192.168.42.10", 443)).title == "192.168.42.10:443"


@pytest.mark.parametrize("changes", [
    {"period": 29}, {"period": 10 ** 9}, {"failures": 0}, {"failures": 21}, {"returns": 0}, {"latency_ms": -1},
    {"latency_ms": float("nan")}, {"loss": 101}, {"days": 0}])
def test_absurd_limits_are_refused(ws, changes):
    with pytest.raises(RuxError, match=r"[Bb]etween"):
        Monitors(ws).add(Monitor.propose(Kind.REACHABILITY, NAS, **changes))


def test_the_same_target_is_not_watched_twice_and_a_service_needs_a_port(ws):
    monitors = Monitors(ws)
    monitors.add(Monitor.propose(Kind.SERVICE, NAS, 443))
    monitors.add(Monitor.propose(Kind.SERVICE, NAS, 80))
    monitors.add(Monitor.propose(Kind.REACHABILITY, NAS))
    with pytest.raises(RuxError, match="already has"):
        monitors.add(Monitor.propose(Kind.SERVICE, f"[{NAS}]", 443))
    with pytest.raises(RuxError, match="needs a port"):
        monitors.add(Monitor.propose(Kind.CERTIFICATE, NAS))


def test_a_monitor_keeps_its_target_because_its_measurements_belong_to_it(ws):
    monitors = Monitors(ws)
    found = monitors.add(Monitor.propose(Kind.CERTIFICATE, NAS, 443, "nas.example"))
    for changes in ({"target": PRINTER}, {"port": 5001}, {"name": "other.example"}, {"kind": Kind.SERVICE}):
        for enabled in (True, False):
            with pytest.raises(RuxError, match="Create another monitor"):
                monitors.change(replace(found, enabled=enabled, **changes))
    assert monitors.get(found.id) == found
    # A form can give a port that this kind of monitor does not use.
    ping = monitors.add(Monitor.propose(Kind.REACHABILITY, NAS))
    assert monitors.change(replace(ping, port=443, period=90, enabled=False)).period == 90


def test_a_monitor_outside_the_perimeter_can_be_suspended_and_not_resumed(ws):
    monitors = Monitors(ws)
    found = monitors.add(Monitor.propose(Kind.REACHABILITY, NAS))
    ws.add_scope(ScopeEntry.parse("192.168.42.10/32", excluded=True))
    suspended = monitors.change(replace(found, enabled=False))
    assert not suspended.enabled
    with pytest.raises(ScopeError):
        monitors.change(replace(suspended, enabled=True))
    with pytest.raises(RuxError, match="period"):
        monitors.change(replace(suspended, period=1))


def test_a_change_keeps_what_the_checks_found_and_a_deletion_removes_everything(ws):
    site = Site(ws, NAS)
    site.run(120)
    site.net.up.discard(NAS)
    site.run(120)
    changed = site.monitors.change(replace(site.monitors.get(1), period=300, limits=Limits(latency_ms=20)))
    assert (changed.period, changed.limits.latency_ms, changed.state) == (300, 20, FAILED)
    site.monitors.delete(1)
    assert [ws.db.value(f"SELECT count(*) FROM {t}") for t in ("monitors", "samples", "alerts")] == [0, 0, 0]
    with pytest.raises(StorageError, match="no monitor number 1"):
        site.monitors.get(1)
    assert ws.db.check() == []


def test_old_measurements_and_alerts_are_removed_by_the_watch_itself(ws):
    site = Site(ws, NAS)
    old = NIGHT - timedelta(days=91)
    monitor = site.monitors.get(1)
    for at in (old, NIGHT - timedelta(days=89)):
        site.monitors.note(monitor, Sample(iso(at), True, 1.0))
        site.monitors.alert(1, OK, Message("Back to normal."), at=iso(at), since=iso(at))
    site.watch.turn()
    assert min(s.at for s in site.monitors.samples(1)) > iso(NIGHT - timedelta(days=90))
    assert len(site.monitors.alerts()) == 1
    ws.set_setting("keep_samples_days", 0)
    assert ws.prune(datetime(2036, 1, 1, tzinfo=UTC))["samples"] == 0
    ws.set_setting("keep_samples_days", 1)
    assert ws.prune(datetime(2036, 1, 1, tzinfo=UTC))["samples"] == 2


def test_windows_are_kept_as_they_were_written(ws):
    monitors = Monitors(ws)
    weekly = monitors.add_window(Window.weekly([1, 5], "22:00", "02:00", "10.9.0.0/16", "Backups"))
    once = monitors.add_window(Window.once(NIGHT, NIGHT + timedelta(hours=1)))
    assert monitors.windows() == [once, weekly]
    monitors.delete_window(weekly.id)
    assert monitors.windows() == [once]


# One check of each kind

def bench(ws, net=None, **options):
    found = net or Network()
    return Bench(found, next(iter(found.nics), None), ws.scope(), **options)


def reach(ws, net, target=NAS, **limits):
    return checks.reachability(bench(ws, net), Monitor.propose(Kind.REACHABILITY, target, **limits))


def test_reachability_measures_and_judges_only_on_request(ws, monkeypatch):
    monkeypatch.setattr(checks, "ECHOES", 3)
    net, times = Network(), iter([10.0, None, 40.0] * 3)
    net.echo = lambda ip, timeout_ms, **o: Echo("reply", ip, t, 64) if (t := next(times)) else None
    found = reach(ws, net)
    assert (found.state, found.latency, found.jitter, found.loss) == (OK, 25.0, 30.0, 33)
    assert "The limit is 20 ms" in str(reach(ws, net, latency_ms=20).text)
    slow = reach(ws, net, latency_ms=20, loss=30)
    assert slow.state is NOTICE and str(slow.text) == \
        "192.168.42.10 loses 33 % of the echo requests. The limit is 30 %."


def test_a_device_that_ignores_echo_requests_is_present_when_it_resolves(ws):
    net = Network()
    net.echo = lambda ip, timeout_ms, **o: None
    found = reach(ws, net)
    assert found.state is OK and found.latency is None and "does not answer echo requests" in str(found.text)
    # Behind a router, nothing proves its presence.
    assert reach(ws, net, REMOTE).state is FAILED


def test_a_total_loss_is_not_better_than_a_partial_one(ws, monkeypatch):
    monkeypatch.setattr(checks, "ECHOES", 3)
    net, times = Network(), iter([1.0, None, None, None, None, None])
    net.echo = lambda ip, timeout_ms, **o: Echo("reply", ip, t, 64) if (t := next(times)) else None
    assert reach(ws, net, loss=30).state is NOTICE
    found = reach(ws, net, loss=30)
    assert found.state is NOTICE and found.loss == 100 and "loses 100 %" in str(found.text)
    assert "is present" in str(found.details[0])


def test_the_router_that_refuses_is_named_and_a_local_refusal_proves_nothing(ws):
    net = Network(up=())
    net.echo = lambda ip, timeout_ms, **o: Echo("unreachable", IP(GW), 1.0)
    assert str(reach(ws, net, REMOTE).text) == "192.168.42.1 reports that 10.9.0.5 cannot be reached."

    def forbidden(ip, timeout_ms, **o):
        raise PermissionError(1, "Operation not permitted")
    net.echo = forbidden
    assert reach(ws, net).state is UNKNOWN


@contextmanager
def server(answer=lambda sock: None, port=0):
    """A service of the loopback address. Each connection is given to `answer`, then closed."""
    listener = socket.create_server(("127.0.0.1", port))
    listener.settimeout(0.1)
    stop = threading.Event()

    def serve():
        while not stop.is_set():
            try:
                sock, _peer = listener.accept()
            except TimeoutError:
                continue
            with sock:
                sock.settimeout(5)
                try:
                    answer(sock)
                except OSError:
                    pass
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield listener.getsockname()[1]
    finally:
        stop.set()
        thread.join(5)
        listener.close()


def test_a_service_is_open_or_refused_and_can_be_slow(ws):
    with server() as port:
        monitor = Monitor.propose(Kind.SERVICE, "127.0.0.1", port)
        found = checks.service(bench(ws), monitor)
        assert found.state is OK and found.latency is not None
        slow = checks.service(bench(ws), replace(monitor, limits=Limits(latency_ms=1e-9)))
        assert slow.state is NOTICE and "The limit is" in str(slow.text)
    refused = checks.service(bench(ws), monitor)
    # A refusal is an answer: it proves that the way works, so it has a latency.
    assert refused.state is FAILED and refused.latency is not None and "refuses connections" in str(refused.text)


def test_a_silent_service_and_a_forbidden_connection_are_different(ws, monkeypatch):
    for answer, state in ((PortState.FILTERED, FAILED), (PortState.UNKNOWN, UNKNOWN)):
        monkeypatch.setattr(Bench, "port", lambda *_, _a=answer, **_o: (_a, None, "Permission denied"))
        found = checks.service(bench(ws), Monitor.propose(Kind.SERVICE, NAS, 443))
        assert found.state is state and str(found.details[0]) == "Message of the system: Permission denied."


@pytest.mark.parametrize(("today", "state", "text"), [
    (datetime(2026, 12, 24, tzinfo=UTC), NOTICE, "ends on 2027-01-22, in 29 days."),
    (datetime(2026, 12, 23, tzinfo=UTC), OK, "ends on 2027-01-22, in 30 days."),
    (datetime(2027, 1, 23, tzinfo=UTC), FAILED, "expired on 2027-01-22.")])
def test_a_certificate_is_announced_before_its_end(ws, monkeypatch, today, state, text):
    from base64 import b64decode

    from certificates import EC
    monkeypatch.setattr(checks, "_presented", lambda *_: b64decode(EC))
    monitor = Monitor.propose(Kind.CERTIFICATE, NAS, 443, "intranet.lab.test")
    found = checks.certificate(bench(ws), monitor, today)
    assert found.state is state and str(found.text) == f"The certificate of intranet.lab.test {text}"


@pytest.fixture(scope="module")
def identity(tmp_path_factory):
    """A key and a certificate that exist during this test only."""
    from ruxnetmap.core.process import find_tool
    openssl = find_tool("openssl")
    if openssl is None:
        pytest.skip("openssl is not installed")
    folder = tmp_path_factory.mktemp("tls")
    subprocess.run([openssl, "req", "-x509", "-newkey", "ec", "-pkeyopt", "ec_paramgen_curve:prime256v1", "-nodes",
                    "-keyout", folder / "key.pem", "-out", folder / "cert.pem", "-days", "90", "-subj",
                    "/CN=web-01.lab.test"], check=True, capture_output=True)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(folder / "cert.pem", folder / "key.pem")
    return context


def test_a_certificate_is_read_even_from_a_slow_device(ws, identity, monkeypatch):
    monkeypatch.setattr(checks, "SLICE", 0.1)
    names = []
    identity.sni_callback = lambda _sock, name, _context: names.append(name)

    def slow(sock):
        time.sleep(0.35)          # longer than one slice: the exchange continues where it stopped
        with identity.wrap_socket(sock, server_side=True) as tls:
            tls.recv(1)
    with server(slow) as port:
        monitor = Monitor.propose(Kind.CERTIFICATE, "127.0.0.1", port, "web-01.lab.test")
        found = checks.certificate(bench(ws), monitor)
    assert found.state is OK and "in 89 days" in str(found.text) and names == ["web-01.lab.test"]


def cut(sock):
    """The connection is reset, and not closed."""
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))


@pytest.mark.parametrize(("answer", "text"), [
    (lambda sock: sock.sendall(b"220 ready\r\n"), "the TLS exchange failed"),
    (cut, "the other side closed the connection"),
    (lambda sock: time.sleep(0.6), "the port is open, and the TLS exchange does not end")])
def test_a_port_without_tls_is_not_an_expired_certificate(ws, monkeypatch, answer, text):
    monkeypatch.setattr(checks, "SLICE", 0.1)
    monkeypatch.setattr(checks, "TLS_SECONDS", 0.3)
    with server(answer) as port:
        found = checks.certificate(bench(ws), Monitor.propose(Kind.CERTIFICATE, "127.0.0.1", port))
    assert found.state is UNKNOWN and text in str(found.text) and found.heard
    refused = checks.certificate(bench(ws), Monitor.propose(Kind.CERTIFICATE, "127.0.0.1", port))
    assert refused.state is UNKNOWN and "the port refuses connections" in str(refused.text) and refused.heard


def test_nothing_answers_is_only_said_when_nothing_answers(ws, monkeypatch):
    def silent(*_):
        raise TimeoutError("timed out")
    monkeypatch.setattr(checks, "_presented", silent)
    found = checks.certificate(bench(ws), Monitor.propose(Kind.CERTIFICATE, NAS, 443))
    assert str(found.text) == "The certificate of 192.168.42.10:443 was not received: nothing answers."
    assert found.state is UNKNOWN and found.heard is False


@pytest.mark.parametrize("name", ["https://nas.example", "nas.example:8443", "nas example", ".nas.example",
                                  "nas..example", "x" * 80 + ".example"])
def test_a_name_that_a_tls_service_cannot_understand_is_refused(ws, name):
    with pytest.raises(RuxError, match="name"):
        Monitors(ws).add(Monitor.propose(Kind.CERTIFICATE, NAS, 443, name))


def test_a_name_is_kept_in_the_form_of_the_dns(ws):
    monitors = Monitors(ws)
    assert monitors.add(Monitor.propose(Kind.CERTIFICATE, NAS, 443, " München.example ")).name == \
        "xn--mnchen-3ya.example"
    assert monitors.add(Monitor.propose(Kind.CERTIFICATE, NAS, 443, " ")).name == ""


# The inventory, compared with what is already heard

@pytest.fixture
def known(ws):
    from scenario import Timeline
    timeline = Timeline(ws)
    timeline.run(timeline.host(GW, MACS[GW]), timeline.host(NAS, MACS[NAS], "nas-01"),
                 timeline.host(PRINTER, MACS[PRINTER]))
    return ws


def compared(ws, net, target="192.168.42.0/24"):
    return checks.inventory(bench(ws, net), Monitor.propose(Kind.INVENTORY, target), Monitors(ws).hardware())


def test_the_passive_comparison_sends_nothing_and_ignores_absences(known):
    net = Network(up=(GW,))
    found = compared(known, net)
    assert found.state is OK and net.calls == []
    assert str(found.text) == "Neighbours heard on 192.168.42.0/24: 1. The inventory knows all of them."


def test_unknown_hardware_is_named_with_its_maker(known):
    net = Network()
    net.table = [Neighbor(IP("192.168.42.50"), "00:11:32:AA:BB:CC", ETH.index, "stale"),
                 Neighbor(IP("192.168.42.51"), "DA:A1:19:00:00:01", ETH.index, "reachable"),
                 Neighbor(IP("192.168.42.52"), "00:11:32:AA:BB:DD", ETH.index, "failed"),
                 Neighbor(IP("192.168.42.53"), None, ETH.index, "incomplete"),
                 Neighbor(IP("192.168.43.1"), "00:11:32:AA:BB:EE", ETH.index, "reachable"),
                 Neighbor(IP("192.168.42.54"), "00:11:32:AA:BB:FF", 99, "reachable")]
    found = compared(known, net)
    assert found.state is NOTICE and set(found.subjects) == {"00:11:32:AA:BB:CC", "DA:A1:19:00:00:01"}
    assert str(found.text) == "2 neighbours of 192.168.42.0/24 differ from the inventory."
    assert "made by Synology" in str(found.details[0]) and "No manufacturer assigned" in str(found.details[1])


def test_an_address_taken_by_another_device_and_a_removed_device_are_differences(known):
    from ruxnetmap.core.inventory import Presence
    net = Network()
    net.here = {GW: MACS[GW], NAS: MACS[PRINTER]}
    found = compared(known, net)
    assert found.state is NOTICE and "is now used by 3C:D9:2B:00:00:11" in str(found.text)
    known.inventory.set_presence(known.inventory.find(PRINTER).id, Presence.DECOMMISSIONED)
    assert "declared out of service" in str(compared(known, Network()).text)


def test_a_comparison_without_reference_or_from_elsewhere_concludes_nothing(ws, known, tmp_path):
    assert compared(known, Network(), "10.9.0.0/16").state is UNKNOWN
    empty = Workspaces(tmp_path / "other").create("Empty", scope=[ScopeEntry.parse("192.168.42.0/24")])
    assert "The inventory is empty" in str(compared(empty, Network()).text)
    empty.close()


def test_an_address_known_without_its_hardware_is_not_a_stranger(ws):
    """An import gives addresses only. Hearing the hardware of a known device adds a detail, nothing differs."""
    from scenario import Timeline
    timeline = Timeline(ws)
    timeline.run(timeline.host(NAS, None, "nas-01"))
    found = compared(ws, Network(up=(NAS, PRINTER)))
    assert found.state is NOTICE and set(found.subjects) == {MACS[PRINTER]}
    assert compared(ws, Network(up=(NAS,))).state is OK


def test_an_entry_written_by_hand_is_not_something_heard(known):
    net = Network(up=())
    net.table = [Neighbor(IP("192.168.42.60"), "00:11:32:AA:BB:CC", ETH.index, "permanent")]
    assert compared(known, net).state is OK


def test_the_comparison_never_sends_anything_even_to_verify_the_network(known):
    """The operator was told so. After a sleep, the neighbour table alone tells whether the place is the same."""
    site = Site(known)
    site.monitors.add(Monitor.propose(Kind.INVENTORY, "192.168.42.0/24", period=60))
    assert site.run(300) == [] and site.states() == {"192.168.42.0/24": OK}
    site.time.seconds += 3600
    site.net.here, site.net.up = {NAS: "AC:CC:8E:00:00:01"}, {NAS}
    assert site.run(20) == []
    assert [str(t) for t in site.watch.troubles] == ["No device seen before was heard yet on 192.168.42.0/24."]
    site.net.here[GW] = "F0:9F:C2:00:00:99"
    site.net.up.add(GW)
    assert [state for state, _text in site.run(60)] == [NOTICE]
    assert "192.168.42.1 is now F0:9F:C2:00:00:99" in str(site.told[0].details[0])
    site.net.here, site.net.up = dict(MACS), {GW, NAS}
    assert [state for state, _text in site.run(120)] == [OK] and site.states() == {"192.168.42.0/24": OK}
    assert site.net.calls == []


def test_an_old_entry_of_the_table_does_not_end_the_doubt_of_the_other_checks(known):
    """The gateway is silent and still listed. The one that answers afterwards is another one."""
    site = Site(known, REMOTE)
    site.monitors.add(Monitor.propose(Kind.INVENTORY, "192.168.42.0/24", period=60))
    site.run(120)
    site.net.table = [Neighbor(IP(GW), MACS[GW], ETH.index, "stale")]
    site.net.up = set()
    site.run(60)
    site.net.table, site.net.here, site.net.up = [], {GW: "F0:9F:C2:00:00:99"}, {GW}
    site.run(300)
    assert "192.168.42.1 is now F0:9F:C2:00:00:99" in str(site.watch.troubles[0])
    assert site.states() == {REMOTE: OK, "192.168.42.0/24": OK}


def test_a_flood_of_unknown_devices_gives_one_alert_with_a_list_that_ends(known):
    """More of them than what the monitor remembers of the past."""
    site = Site(known)
    site.monitors.add(Monitor.propose(Kind.INVENTORY, "10.9.0.0/16", period=60))
    site.net.nics = (replace(ETH, addresses=(ip_interface("10.9.0.20/16"),), gateways=()),)
    site.net.here = {}
    for n in range(1200):
        site.net.learn(f"10.9.{n // 250 + 1}.{n % 250 + 1}", f"00:11:32:99:{n // 256:02X}:{n % 256:02X}", "stale")
    site.run(300)
    alert, = site.told
    assert str(alert.text) == "1200 neighbours of 10.9.0.0/16 differ from the inventory."
    assert len(alert.details) == 101 and str(alert.details[-1]) == "Not listed here: 1100."


def test_each_difference_is_reported_once_even_if_it_disappears_and_returns(known):
    site = Site(known)
    site.monitors.add(Monitor.propose(Kind.INVENTORY, "192.168.42.0/24", period=60))
    visitor = Neighbor(IP("192.168.42.50"), "00:11:32:AA:BB:CC", ETH.index, "stale")
    assert site.run(300) == []
    for _ in range(3):
        site.net.table = [visitor]
        site.run(300)
        site.net.table = []
        site.run(300)
    assert [(a.state, "192.168.42.50" in str(a.text)) for a in site.told] == [(NOTICE, True)]
    site.net.table = [visitor, Neighbor(IP("192.168.42.51"), "00:11:32:AA:BB:DD", ETH.index, "stale")]
    arrived = site.time.now()
    site.run(120)
    alert = site.told[1]
    # It names what is new, with its own date. The first difference has its alert already.
    assert len(site.told) == 2 and "192.168.42.51" in str(alert.text) and alert.details == ()
    assert arrived <= parse_iso(alert.since) < arrived + timedelta(seconds=60)


# Trends

def measure(monitors, monitor, start, results, step=60):
    """One character per check: a figure is a latency in ms, x a failure, p a planned failure, a space nothing."""
    for n, c in enumerate(results):
        if c != " ":
            monitors.note(monitor, Sample(iso(start + timedelta(seconds=n * step)), c.isdigit(),
                                          float(c) if c.isdigit() else None, planned=c == "p"))
    return monitor


def of(ws, results, minutes, period=60, points=400):
    monitors = Monitors(ws)
    monitor = monitors.add(Monitor.propose(Kind.REACHABILITY, NAS, period=period))
    measure(monitors, monitor, NIGHT, results)
    return trend(monitors, monitor, NIGHT, NIGHT + timedelta(minutes=minutes), points)


def test_availability_is_a_share_of_the_time_that_was_measured(ws):
    found = of(ws, "11xx111111", 10)
    assert (found.checks, found.failures, found.available, found.measured) == (10, 2, 80.0, 100.0)
    outage, = found.outages
    assert (outage.start, outage.end) == (NIGHT + timedelta(minutes=2), NIGHT + timedelta(minutes=4))


def test_a_period_without_measurement_is_neither_up_nor_down(ws):
    found = of(ws, "1x        11", 12)
    assert found.available == pytest.approx(75.0) and found.measured == pytest.approx(100 * 4 / 12)
    # After the failure, nobody knows when the device came back.
    assert [o.end for o in found.outages] == [None]
    values = [value for _at, value in found.points]
    assert values == [1.0, None, None, 1.0, 1.0]


def test_a_failure_checked_more_often_does_not_weigh_more(ws):
    """The confirmation of a failure divides the period. A count of the checks would say 25 %."""
    monitors = Monitors(ws)
    monitor = monitors.add(Monitor.propose(Kind.REACHABILITY, NAS, period=600))
    for seconds, ok in ((0, True), (600, False), (630, False), (660, False), (690, True), (1290, True)):
        monitors.note(monitor, Sample(iso(NIGHT + timedelta(seconds=seconds)), ok, 1.0 if ok else None))
    found = trend(monitors, monitor, NIGHT, NIGHT + timedelta(seconds=1800))
    assert found.available == pytest.approx(100 * (1800 - 90) / 1800)


def test_maintenance_does_not_lower_the_availability(ws):
    found = of(ws, "11pp111111", 10)
    assert (found.available, found.planned) == (100.0, 20.0)
    assert [o.planned for o in found.outages] == [True]


def test_an_interruption_keeps_its_beginning_even_before_the_period(ws):
    """Lost for three hours, seen on the last hour: it did not begin one hour ago."""
    monitors = Monitors(ws)
    monitor = monitors.add(Monitor.propose(Kind.REACHABILITY, NAS))
    measure(monitors, monitor, NIGHT, "1" * 60 + "x" * 180)
    end = NIGHT + timedelta(hours=4)
    for start in (end - timedelta(hours=1), end - timedelta(minutes=90, seconds=20)):
        found = trend(monitors, monitor, start, end)
        assert [(o.start, o.end) for o in found.outages] == [(NIGHT + timedelta(hours=1), None)]
        assert (found.available, found.measured) == (0.0, 100.0)
    # The watch was stopped in between: the old failure says nothing about the last hour.
    late = end + timedelta(days=1)
    measure(monitors, monitor, late, "11")
    assert trend(monitors, monitor, late, late + timedelta(minutes=2)).outages == []


def test_the_last_measurement_before_the_period_is_still_valid_when_it_begins(ws):
    """A check of every twelve hours, seen on one hour."""
    monitors = Monitors(ws)
    monitor = monitors.add(Monitor.propose(Kind.CERTIFICATE, NAS, 443))
    monitors.note(monitor, Sample(iso(NIGHT), True))
    now = NIGHT + timedelta(hours=5)
    found = trend(monitors, monitor, now - timedelta(hours=1), now)
    assert (found.available, found.measured, found.checks) == (100.0, 100.0, 0)
    found = trend(monitors, monitor, NIGHT + timedelta(days=9), NIGHT + timedelta(days=10))
    assert (found.available, found.measured) == (None, 0.0)


def test_nothing_measured_gives_no_figure(ws):
    found = of(ws, "", 10)
    assert (found.available, found.measured, found.points, found.average) == (None, 0.0, [], None)


def test_a_reduced_curve_keeps_its_extremes_and_its_interruptions():
    series = [(NIGHT + timedelta(seconds=30 * n), 1.0 + n % 7 / 10) for n in range(20_000)]
    series[12_345] = (series[12_345][0], 950.0)
    series[7_001] = (series[7_001][0], 0.01)
    series[3_333] = (series[3_333][0], None)
    found = reduce(series, 300)
    assert len(found) <= 300 and set(found) <= set(series) and found == sorted(found, key=lambda p: p[0])
    assert {series[12_345], series[7_001], series[3_333]} <= set(found)
    assert reduce(series[:200], 300) == series[:200]
    assert reduce([(NIGHT, 1.0)] * 10, 3) == [(NIGHT, 1.0)]


# The thread

def threads():
    return {t.name for t in threading.enumerate() if t.name.startswith("RUX-watch")}


def test_nothing_runs_without_an_active_monitor_and_a_start(ws):
    site = Site(ws, NAS)
    time.sleep(0.05)
    assert site.net.calls == [] and not site.watch.running
    site.monitors.change(replace(site.monitors.get(1), enabled=False))
    with pytest.raises(RuxError, match="no active monitor"):
        site.watch.start()
    assert not site.watch.running and not threads()


def test_a_stop_is_quick_even_when_nothing_answers(ws, monkeypatch):
    monkeypatch.setattr(checks, "ECHOES", 3)
    site = Site(ws, *(f"10.9.0.{n}" for n in range(1, 40)), net=Network(up=(GW,)))
    echo = site.net.echo

    def silent(ip, timeout_ms, **options):
        answer = echo(ip, timeout_ms, **options)
        if answer is None:
            time.sleep(timeout_ms / 1000)
        return answer
    site.net.echo = silent
    with server(lambda sock: time.sleep(3)) as port:
        site.monitors.add(Monitor.propose(Kind.CERTIFICATE, "127.0.0.1", port))
        site.watch.start()
        until(lambda: len(site.net.calls) > 8)
        time.sleep(0.3)
        started = time.monotonic()
        assert site.watch.stop()
        assert time.monotonic() - started < 2.0 and not threads()
    before = len(site.net.calls), len(list(site.monitors.samples(1)))
    time.sleep(0.3)
    assert (len(site.net.calls), len(list(site.monitors.samples(1)))) == before


def test_a_watch_can_be_stopped_and_started_again(ws):
    site = Site(ws, NAS)
    for _ in range(3):
        site.results.clear()
        site.watch.start()
        site.watch.start()                 # A second request changes nothing.
        until(lambda: site.results)
        assert threads() and site.watch.stop() and not site.watch.running
    assert site.watch.stop()


def test_one_watch_per_workspace(ws):
    first, second = Site(ws, NAS), Site(ws)
    first.watch.start()
    with pytest.raises(RuxError, match="already runs"):
        second.watch.start()
    assert not second.watch.running and first.watch.stop()
    second.watch.start()
    assert second.watch.stop()


def test_the_watch_of_a_program_that_died_does_not_block_the_next_one(ws):
    script = ("import sys, time; from pathlib import Path; from ruxnetmap.monitoring.watch import _claim; "
              "lock = _claim(Path(sys.argv[1])); print('held', flush=True); time.sleep(60)")
    other = subprocess.Popen([sys.executable, "-c", script, str(ws.directory / "watch.lock")],
                             stdout=subprocess.PIPE)
    site = Site(ws, NAS)
    try:
        assert other.stdout.readline().strip() == b"held"
        with pytest.raises(RuxError, match="already runs"):
            site.watch.start()
    finally:
        other.kill()
        other.wait()
        other.stdout.close()
    site.watch.start()
    assert site.watch.stop()


@pytest.mark.skipif(sys.platform == "win32", reason="replaces the lock of Linux")
def test_a_disk_without_locks_is_not_another_watch(ws, monkeypatch):
    def refused(*_):
        raise OSError(37, "No locks available")
    monkeypatch.setattr("fcntl.flock", refused)
    with pytest.raises(RuxError, match="No locks available"):
        Site(ws, NAS).watch.start()


def test_a_lost_site_is_checked_by_enough_threads(ws):
    """Two hundred silent devices, 3.2 seconds each, are checked within the shortest period of 30 seconds."""
    site = Site(ws, *(f"10.9.0.{n}" for n in range(1, 25)))
    together, echo = threading.Barrier(24, timeout=5), site.net.echo

    def silent(ip, timeout_ms, **options):
        if str(ip) == GW:
            return echo(ip, timeout_ms, **options)
        together.wait()      # A broken barrier raises: fewer checks were made at the same time.
        return None
    site.net.echo = silent
    site.watch.turn()
    assert not together.broken and [state for _target, state in site.results] == [FAILED] * 24


def test_the_lock_of_windows_is_freed_before_its_file_is_closed(tmp_path, monkeypatch):
    """A double records what would be asked from Windows, which is not available here."""
    from types import SimpleNamespace

    from ruxnetmap.monitoring import watch
    asked = []
    monkeypatch.setitem(sys.modules, "msvcrt", SimpleNamespace(
        LK_NBLCK="lock", LK_UNLCK="unlock", locking=lambda *values: asked.append(values)))
    monkeypatch.setattr(watch, "sys", SimpleNamespace(platform="win32"))
    held = watch._claim(tmp_path / "watch.lock")
    number = held.fileno()
    watch._release(held)
    assert asked == [(number, "lock", 1), (number, "unlock", 1)] and held.closed


def test_a_real_service_that_stops_and_returns_gives_two_alerts(ws):
    """Without any double, except the list of the interfaces: thread, connections and database are real."""
    site = Site(ws)
    told, results = [], []
    watch = Watch(ws, site.net, on_alert=told.append, on_result=lambda _m, r: results.append(r.state))
    with server() as port:
        monitor = site.monitors.add(Monitor.propose(Kind.SERVICE, "127.0.0.1", port, failures=1, returns=1))
        watch.start()
        until(lambda: results == [OK])
    watch.check_now(monitor.id)
    until(lambda: len(told) == 1)
    with server(port=port):
        watch.check_now()
        until(lambda: len(told) == 2)
        assert watch.stop()
    assert [a.state for a in told] == [FAILED, OK]
    assert str(told[0].text) == f"127.0.0.1:{port} refuses connections. Nothing listens on this port."
    assert str(told[1].text).startswith(f"Back to normal. 127.0.0.1:{port} accepts connections in ")
    assert [s.ok for s in site.monitors.samples(monitor.id)] == [True, False, True]


def test_a_monitor_created_during_the_watch_is_measured_without_a_restart(ws, monkeypatch):
    monkeypatch.setattr("ruxnetmap.monitoring.watch.TICK", 0.05)
    site = Site(ws, NAS)
    site.watch.start()
    until(lambda: site.results)
    site.monitors.add(Monitor.propose(Kind.REACHABILITY, PRINTER))
    site.watch.check_now()
    until(lambda: (PRINTER, OK) in site.results)
    assert site.watch.stop()


def test_a_workspace_closed_too_early_does_not_leave_a_thread(ws):
    site = Site(ws, NAS)
    site.watch.start()
    until(lambda: site.results)
    ws.close()
    assert site.watch.stop() and not threads()


def test_a_stop_during_a_check_stores_nothing(ws):
    site, inside, leave = Site(ws, NAS), threading.Event(), threading.Event()

    def blocked(ip, timeout_ms, **options):
        inside.set()
        leave.wait(5)
        return Echo("reply", ip, 1.0, 64)
    site.net.echo = blocked
    site.net.nics = (replace(ETH, gateways=()),)
    site.watch.start()
    assert inside.wait(5)
    assert site.watch.stop(0.2) is False           # The system still holds the thread, and this is said.
    with pytest.raises(RuxError, match="not finished yet"):
        site.watch.start()
    leave.set()
    until(lambda: not site.watch.running)
    assert list(site.monitors.samples(1)) == [] and site.results == []

