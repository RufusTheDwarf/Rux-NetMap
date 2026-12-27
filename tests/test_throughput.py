"""Throughput tests: consent, perimeter, limits, and every form of answer that iPerf3 can give."""
from __future__ import annotations

import json
import socket
import subprocess
import threading
import time
from dataclasses import replace
from ipaddress import ip_interface, ip_network
from pathlib import Path

import pytest

from fakes import ETH, IP, FakeNet
from ruxnetmap.core.errors import ConsentError, RuxError, ScopeError, StopScan, ToolError
from ruxnetmap.core.process import ToolResult
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.diagnostics import throughput
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Diagnosis
from ruxnetmap.diagnostics.throughput import Direction, Iperf3, flows, measure, prepare, prepare_server, read, serve
from ruxnetmap.net.base import Counters, Route
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces

NAS, REMOTE = IP("192.168.42.10"), IP("10.9.0.5")
PROGRAM = Path("/opt/iperf3" if Path("/").drive == "" else "C:/iperf3.exe")
OLD, USUAL, RECENT = Iperf3(PROGRAM, (3, 1, 3)), Iperf3(PROGRAM, (3, 16)), Iperf3(PROGRAM, (3, 22, 2))


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path).create("Site", scope=[
        *(ScopeEntry.parse(n) for n in ("192.168.42.0/24", "10.9.0.0/16", "127.0.0.0/8")),
        ScopeEntry.parse("9.9.9.0/24", public_ack=True)])
    yield found
    found.close()


@pytest.fixture(autouse=True)
def quick(monkeypatch):
    monkeypatch.setattr(throughput, "OBSERVED", 0.001)


def bench(ws, net=None, **options):
    net = net or FakeNet()
    return Bench(net, net.nics[0], ws.scope(), **options)


# Documents in the form of each version

def part(number, mbps, **more):
    return {"start": number, "end": number + 1, "seconds": 1.0, "bytes": round(mbps * 125_000),
            "bits_per_second": mbps * 1e6, "omitted": False} | more


def document(rates=(940, 942, 941), *, udp=False, reverse=False, server=False, version="iperf 3.16", streams=1,
             sent=None, received=None, loss=0.0, jitter=0.2, resent=7, cpu=(20.0, 30.0), error="", bidir=0,
             mss=1448, chosen=None):
    """A test of one second per rate, as the client or the server of this version writes it."""
    size, seconds = sum(rates) * 125_000, float(len(rates))
    receiver = reverse != server
    counted = {"lost_packets": 10 * loss, "packets": 1000, "lost_percent": loss, "jitter_ms": jitter} if udp else {}
    peer = {"accepted_connection" if server else "connecting_to": {"host": "192.168.42.10", "port": 5201}}
    total = {"start": 0, "end": seconds, "seconds": seconds, "bytes": size, "bits_per_second": size * 8 / seconds}
    other = total | {"bytes": 0, "bits_per_second": 0}       # written about the end that is not known
    known = not server and not error
    end = {"sum_sent": dict(total if not receiver or known else other),
           "sum_received": dict(total if receiver or known else other),
           "cpu_utilization_percent": {"host_total": cpu[0], "remote_total": cpu[1] if known else 0}}
    if sent is not None:
        end["sum_sent"] |= {"bits_per_second": sent * 1e6, "bytes": sent * 125_000 * seconds}
    if received is not None:
        end["sum_received"] |= {"bits_per_second": received * 1e6, "bytes": received * 125_000 * seconds}
    if udp:
        end["sum"] = end["sum_sent"] | {"lost_percent": loss, "jitter_ms": jitter}
    elif resent is not None and (known or not receiver):
        end["sum_sent"]["retransmits"] = resent
    return {"start": {"version": version, "timestamp": {"timesecs": 1}, "tcp_mss_default": mss if not server else 0,
                      "test_start": {"protocol": "UDP" if udp else "TCP", "num_streams": streams, "bidir": bidir,
                                     "reverse": int(reverse)} | (
                          {"target_bitrate": round(chosen * 1e6)} if chosen is not None else {})} | peer,
            "intervals": [{"streams": [], "sum": part(n, r, **(counted if receiver else {}))}
                          for n, r in enumerate(rates)], "end": end} | ({"error": error} if error else {})


def one(found, **options):
    flow, = flows(read(json.dumps(found, indent=1).encode()), **options)
    return flow


def events(found):
    """The same document as the lines of --json-stream."""
    lines = [{"event": "start", "data": found["start"]},
             *({"event": "interval", "data": i} for i in found["intervals"]),
             *([{"event": "error", "data": found["error"]}] if found.get("error") else []),
             {"event": "end", "data": found["end"]}]
    return "\n".join(json.dumps(line) for line in lines).encode() + b"\n"


# Reading

def test_both_ends_of_a_tcp_test_are_read():
    flow = one(document(sent=941, received=940.5, streams=2))
    assert (flow.direction, flow.udp, flow.streams) == ("send", False, 2)
    assert (flow.seconds, flow.each) == (3, [940, 942, 941])
    assert (flow.sent, flow.received, flow.mbps, flow.resent, flow.complete) == (941, 940.5, 940.5, 7, True)
    assert flow.resent_percent == pytest.approx(100 * 7 * 1448 / flow.volume)
    assert (flow.cpu_here, flow.cpu_there, flow.peer, flow.version) == (20, 30, "192.168.42.10", "iperf 3.16")
    assert one(document(reverse=True)).direction == "receive"


def test_an_unknown_end_is_never_a_zero():
    """A server does not receive the results of its client, and iPerf3 then writes zeros."""
    receiving = one(document(server=True), server=True)
    sending = one(document(server=True, reverse=True), server=True)
    assert (receiving.direction, receiving.sent, receiving.received) == ("receive", None, 941)
    assert (sending.direction, sending.sent, sending.received) == ("send", 941, None)
    assert receiving.cpu_there is None and receiving.resent is None and sending.resent == 7
    stopped = one(document(error="interrupt - the client has terminated"))
    assert (stopped.sent, stopped.received, stopped.complete) == (941, None, False)


def test_a_real_zero_is_kept():
    flow = one(document(udp=True, received=0.0, loss=100.0))
    assert (flow.received, flow.loss) == (0.0, 100.0)


def test_repeated_and_tiny_intervals_do_not_change_the_figures():
    found = document((100, 200), server=True, error="the client has terminated")
    found["intervals"].append(found["intervals"][-1])
    found["intervals"].append({"sum": part(2, 90_000) | {"seconds": 0.0006}})
    found["intervals"].append({"sum": part(3, 900, omitted=True)})
    flow = one(found, server=True)
    assert flow.each == [100, 200] and flow.received == 150


def test_the_losses_of_udp_come_from_the_side_that_receives():
    flow = one(document((50, 50), udp=True, received=48, loss=4.0, jitter=1.5))
    assert (flow.sent, flow.received, flow.loss, flow.jitter, flow.resent) == (50, 48, 4.0, 1.5, None)
    # A reception that was stopped keeps what this computer counted.
    stopped = one(document((50, 50), udp=True, reverse=True, loss=3.0, error="interrupt"))
    assert (stopped.received, stopped.loss, stopped.sent) == (50, 3.0, None)


def test_the_first_versions_only_give_one_summary_for_udp():
    found = document((50, 50), udp=True, loss=10.0, version="iperf 3.1.3")
    del found["end"]["sum_sent"], found["end"]["sum_received"]
    flow = one(found)
    assert (flow.sent, flow.received, flow.loss) == (50, 45, 10.0)


def test_losses_that_a_version_forgets_are_found_again():
    flow = one(document((50, 50), udp=True, received=40, loss=0.0))
    assert flow.loss == pytest.approx(20.0)


def test_the_end_of_a_test_with_a_distant_site_is_not_a_loss():
    """Real figures, 120 ms away: the server sends until it hears, too late, that the test is over."""
    found = document((10,) * 10, udp=True, reverse=True)
    found["end"]["sum_sent"] |= {"bytes": 12_681_216, "seconds": 10.122236, "bits_per_second": 10_022_462.2}
    found["end"]["sum_received"] |= {"bytes": 12_517_376, "seconds": 10.001024, "bits_per_second": 10_012_875.5}
    assert one(found).loss == 0
    # In the other direction, the bitrate alone would show a loss: the last datagrams arrive after the end.
    found = document((10, 10, 10), udp=True)
    found["end"]["sum_sent"] |= {"bytes": 3_768_320, "seconds": 3.000295, "bits_per_second": 10_047_865.3}
    found["end"]["sum_received"] |= {"bytes": 3_768_320, "seconds": 3.121278, "bits_per_second": 9_658_402.7}
    assert one(found).loss == 0


def test_a_system_without_counter_of_segments():
    assert one(document(resent=None)).resent is None
    flow = one(document(mss=0))
    assert flow.resent == 7 and flow.resent_percent is None


def test_events_give_the_same_result_as_one_document():
    for found in (document(), document(udp=True, loss=2.0), document(error="the server has terminated")):
        assert flows(read(events(found))) == flows(read(json.dumps(found).encode()))
    lines = events(document()).splitlines()
    cut = b"\n".join(lines[:3]) + b"\n" + lines[3][:40]      # The program was killed while it wrote a line.
    flow, = flows(read(cut))
    assert (flow.each, flow.sent, flow.received, flow.complete) == ([940, 942], 941, None, False)


def test_a_client_can_use_both_directions_at_once():
    found = document(server=True, bidir=1)
    back = document((500, 500, 500), server=True, reverse=True)
    for interval, other in zip(found["intervals"], back["intervals"], strict=True):
        interval["sum_bidir_reverse"] = other["sum"]
    found["end"] |= {f"{k}_bidir_reverse": back["end"][k] for k in ("sum_sent", "sum_received")}
    into, out = flows(read(json.dumps(found).encode()), server=True)
    assert (into.direction, into.received, into.sent) == ("receive", 941, None)
    assert (out.direction, out.sent, out.received, out.both) == ("send", 500, None, True)


@pytest.mark.parametrize("output", [
    b"", b"\xff\xfe\x00", b"[]", b"null", b"3", b'{"start": ', json.dumps(document()).encode()[:900],
    b"[" * 100_000, b'{"event": "interval", "data": 3}\n{"event": []}\n[1]',
    b'{"start": [], "intervals": 7, "end": "x"}',
    b'{"intervals": [null, 1, {"sum": []}, {"sum": {"seconds": true}}]}',
    b'{"start": {"test_start": 1, "connecting_to": {"host": {}}}, "end": {"sum": [], "sum_sent": 4}}'])
def test_an_unreadable_answer_measures_nothing_and_breaks_nothing(output):
    for server in (False, True):
        assert all(f.mbps is None and f.each == [] for f in flows(read(output), server=server))


@pytest.mark.parametrize("value", [-1, float("nan"), float("inf"), 1e30, True, "940", None, [1], 10 ** 400])
def test_absurd_figures_are_not_displayed(value):
    found = document()
    for name in ("bits_per_second", "retransmits"):
        found["end"]["sum_sent"][name] = found["end"]["sum_received"][name] = value
    found["end"]["cpu_utilization_percent"] = dict.fromkeys(("host_total", "remote_total"), value)
    found["intervals"].append({"sum": {"seconds": value, "bytes": value}})
    flow = one(found)
    assert (flow.sent, flow.received, flow.resent, flow.cpu_here) == (941, None, None, None)
    json.dumps(flow.data(), allow_nan=False)


def test_the_text_of_the_other_side_is_cleaned():
    found = document(error="the server\x1b[31m has \u202eterminated\n" + "x" * 5000)
    found["start"]["accepted_connection"] = {"host": "nas\x07.example"}
    flow = one(found, server=True)
    assert flow.error.startswith("the server[31m has terminated x") and len(flow.error) <= 300 and flow.peer == ""


def test_errors_written_as_plain_text_are_read():
    assert read(b"", "warning: x\niperf3: parameter error - unrecognized option\nUsage: iperf3")["error"] == \
        "parameter error - unrecognized option"


# The plan

def test_the_plan_is_complete_and_uses_the_address_of_the_interface(ws):
    plan = prepare(bench(ws), USUAL, NAS, seconds=5, streams=4, directions=["send", "receive", "send"])
    first = [str(PROGRAM), "-c", "192.168.42.10", "-p", "5201", "-t", "5", "-P", "4", "-i", "1", "-B",
             "192.168.42.20"]
    last = ["--connect-timeout", "5000", "-J"]
    assert [list(c) for c in plan.commands] == [first + last, [*first, "-R", *last]]
    assert plan.counterpart == "iperf3 -s -p 5201" and prepare(bench(ws), USUAL, NAS).counterpart == \
        "iperf3 -s -1 -p 5201"
    assert str(prepare(bench(ws), USUAL, NAS).summary) == (
        "TCP test of 10 s with 192.168.42.10, port 5201. Direction: from this computer. Streams: 1. Bitrate: not "
        "limited.")


def test_the_options_follow_the_version(ws):
    old, recent = (prepare(bench(ws), tool, NAS).commands[0] for tool in (OLD, RECENT))
    assert "--connect-timeout" not in old and old[-1] == "-J" and recent[-1] == "--json-stream"
    unknown = prepare(bench(ws), Iperf3(PROGRAM), NAS).commands[0]
    assert unknown[-1] == "-J" and "--connect-timeout" not in unknown


def test_udp_is_always_limited_and_the_limit_is_shared_by_the_streams(ws):
    def rate(**options):
        command = prepare(bench(ws), USUAL, NAS, **options).commands[0]
        return command[command.index("-b") + 1] if "-b" in command else None
    assert rate(udp=True) == "10000000" and rate(udp=True, mbps=40, streams=8) == "5000000"
    assert rate() is None and rate(mbps=0.5) == "500000"


@pytest.mark.parametrize("wrong", [{"seconds": 61}, {"seconds": 0}, {"streams": 9}, {"streams": 0}, {"port": 0},
                                   {"port": 65536}, {"mbps": -1}, {"mbps": 1e6}, {"mbps": float("nan")},
                                   {"directions": ()}])
def test_limits_cannot_be_passed(ws, wrong):
    with pytest.raises(ScopeError):
        prepare(bench(ws), USUAL, NAS, **wrong)


@pytest.mark.parametrize("ip", ["192.168.43.1", "1.1.1.1", "192.168.42.255", "224.0.0.1"])
def test_only_a_device_of_the_perimeter_is_tested(ws, ip):
    for options in ({}, {"outside": True}):      # The permission of the other diagnostics is not enough here.
        with pytest.raises(ScopeError):
            prepare(bench(ws, **options), USUAL, IP(ip), public=True)


def test_the_gateway_is_not_tested_without_the_perimeter(ws):
    ws.add_scope(ScopeEntry.parse("192.168.42.1/32", excluded=True))
    with pytest.raises(ScopeError, match="outside the perimeter"):
        prepare(bench(ws), USUAL, IP("192.168.42.1"))


def test_an_address_of_the_link_only_is_refused_with_its_reason(ws):
    ws.add_scope(ScopeEntry.parse("fe80::/10"))
    with pytest.raises(ScopeError, match="another address"):
        prepare(bench(ws), USUAL, IP("fe80::211:32ff:fe00:10"))


def test_a_public_address_needs_another_agreement(ws):
    with pytest.raises(ConsentError, match="public address"):
        prepare(bench(ws), USUAL, IP("9.9.9.9"))
    assert prepare(bench(ws), USUAL, IP("9.9.9.9"), public=True).target == "9.9.9.9"


def test_the_missing_program_is_said(ws):
    for work in (lambda: prepare(bench(ws), None, NAS), lambda: prepare_server(bench(ws), None)):
        with pytest.raises(ToolError, match="not installed"):
            work()


def notices(ws, ip=NAS, net=None, **options):
    return " ".join(map(str, prepare(bench(ws, net), USUAL, ip, **options).notices))


def test_the_effects_are_announced(ws):
    assert "takes all the available throughput during 20 s" in notices(ws, directions=("send", "receive"))
    assert "At most 1.25 GB will be transferred." in notices(ws)
    assert "At most 12.5 MB will be transferred." in notices(ws, udp=True)
    assert "saturate" not in notices(ws, udp=True, mbps=700)
    assert "Ethernet test carries 1000 Mbit/s at most. A test at 900 Mbit/s saturates it" in \
        notices(ws, udp=True, mbps=900)
    assert "speed of Ethernet test is not known" in notices(ws, mbps=5, net=FakeNet(replace(ETH, speed_mbps=None)))
    assert "On Wi-Fi" in notices(ws, net=FakeNet(replace(ETH, kind="wifi")))
    assert "crosses a router" in notices(ws, REMOTE) and "crosses a router" not in notices(ws)
    assert "does not cross the network" in notices(ws, IP("192.168.42.20"))


def test_the_traffic_already_there_counts_in_the_saturation(ws, monkeypatch):
    monkeypatch.setattr(throughput, "OBSERVED", 0.1)
    net, seen = FakeNet(), iter((0, 5_000_000))       # 5 MB in 0.1 s: 400 Mbit/s
    net.counters = lambda link: Counters(0, next(seen), 0, 0, 0, 0)
    text = notices(ws, net=net, udp=True, mbps=500)
    assert "already carries 400 Mbit/s" in text and "saturates it, or slows down" in text


# Running

class Program:
    """In place of iPerf3: gives the prepared outputs one after the other."""

    def __init__(self, monkeypatch, *outputs, **result):
        self.outputs, self.commands, self.result = list(outputs), [], result
        monkeypatch.setattr(throughput, "run_tool", self)

    def __call__(self, command, *, timeout, cancel, on_stdout):
        self.commands.append((command, timeout))
        output = self.outputs.pop(0)
        for start in range(0, len(output), 700):
            on_stdout(output[start:start + 700])
        return ToolResult(0, b"", self.result.get("stderr", ""), self.result.get("seconds", 1.0),
                          self.result.get("timed_out", False), self.result.get("cancelled", False))


def answer(found):
    return json.dumps(found).encode()


def test_nothing_starts_without_an_agreement(ws, monkeypatch):
    program, tools = Program(monkeypatch), bench(ws)
    for accepted in (False, None, 1, "yes"):
        with pytest.raises(ConsentError):
            measure(tools, prepare(tools, USUAL, NAS), ws, accepted=accepted)
        with pytest.raises(ConsentError):
            serve(tools, prepare_server(tools, USUAL), ws, accepted=accepted)
    assert program.commands == [] and ws.diagnostics() == []


def test_a_perimeter_reduced_after_the_plan_refuses_the_test(ws, monkeypatch):
    program, plan = Program(monkeypatch), prepare(bench(ws), USUAL, NAS)
    ws.add_scope(ScopeEntry.parse("192.168.42.10/32", excluded=True))
    with pytest.raises(ScopeError):
        measure(bench(ws), plan, accepted=True)
    stopped = Cancel()
    stopped.set()
    with pytest.raises(StopScan):
        measure(bench(ws, cancel=stopped), prepare(bench(ws), USUAL, REMOTE), accepted=True)
    assert program.commands == []


def test_a_test_leaves_by_the_way_that_was_accepted_or_not_at_all(ws, monkeypatch):
    """A VPN opens between the plan and the test. Its load was never announced."""
    program, plan = Program(monkeypatch), prepare(bench(ws), USUAL, REMOTE)
    vpn = replace(ETH, index=9, name="tun0", kind="tunnel", mac=None, addresses=(ip_interface("10.8.0.2/24"),),
                  gateways=(), dns=())
    changed, renumbered = FakeNet(ETH, vpn), FakeNet(replace(ETH, addresses=(ip_interface("192.168.42.21/24"),)))
    changed.extra_routes = [Route(ip_network("10.9.0.0/16"), None, 9)]
    for net in (changed, renumbered):
        with pytest.raises(ConsentError, match="Prepare the test again"):
            measure(bench(ws, net), plan, accepted=True)
    with pytest.raises(ConsentError, match="Prepare the test again"):
        serve(bench(ws, renumbered), prepare_server(bench(ws), USUAL), accepted=True)
    assert program.commands == []


def test_a_plan_is_used_for_its_own_role(ws, monkeypatch):
    Program(monkeypatch)
    tools = bench(ws)
    with pytest.raises(ScopeError):
        measure(tools, prepare_server(tools, USUAL), accepted=True)
    with pytest.raises(ScopeError):
        serve(tools, prepare(tools, USUAL, NAS), accepted=True)


def test_each_direction_is_executed_as_it_was_accepted_and_the_result_is_kept(ws, monkeypatch):
    program = Program(monkeypatch, answer(document()), answer(document((900, 900), reverse=True)))
    tools, seen = bench(ws), []
    plan = prepare(tools, USUAL, NAS, directions=list(Direction))
    monkeypatch.setattr(tools.cancel, "wait", lambda seconds: False)
    found = measure(tools, plan, ws, accepted=True, on_step=seen.append)
    assert [c for c, _timeout in program.commands] == list(plan.commands) and seen == found.steps
    assert program.commands[0][1] == 25
    assert found.verdict is OK and str(found.conclusion) == \
        "941 Mbit/s from this computer to 192.168.42.10. 900 Mbit/s from 192.168.42.10 to this computer."
    kept, = ws.diagnostics(kind="throughput")
    assert (kept["title"], kept["target"], kept["verdict"]) == ("Throughput test", "192.168.42.10", "ok")
    assert Diagnosis.load(kept).dump() == found.dump()
    assert kept["steps"][0]["data"]["each"] == [940, 942, 941]


def test_the_seconds_are_followed_live_by_the_recent_versions(ws, monkeypatch):
    Program(monkeypatch, events(document()), answer(document()))
    live = []
    measure(bench(ws), prepare(bench(ws), RECENT, NAS), accepted=True, on_second=live.append)
    assert live == [940, 942, 941]
    measure(bench(ws), prepare(bench(ws), USUAL, NAS), accepted=True, on_second=live.append)
    assert len(live) == 3


def opinion(ws, monkeypatch, found, net=None, **options):
    Program(monkeypatch, answer(found))
    tools = bench(ws, net)
    return measure(tools, prepare(tools, USUAL, NAS, **options), accepted=True).steps[0]


def test_the_figure_is_compared_with_the_link_and_explained(ws, monkeypatch):
    assert opinion(ws, monkeypatch, document()).verdict is OK
    hundred = opinion(ws, monkeypatch, document((94, 94, 94)))
    assert hundred.verdict is NOTICE and "100 Mbit/s somewhere" in str(hundred.hypothesis)
    slow = opinion(ws, monkeypatch, document((300, 300)))
    assert slow.verdict is NOTICE and "interface of this computer is faster" in str(slow.hypothesis)
    lossy = opinion(ws, monkeypatch, document((300, 300), resent=2000))
    assert "Packets are lost" in str(lossy.hypothesis)
    busy = opinion(ws, monkeypatch, document((300, 300), cpu=(20.0, 97.0)))
    assert "processor works at its limit" in str(busy.hypothesis)
    # Two streams use two threads since version 3.16, and only one before.
    assert "processor" not in str(opinion(ws, monkeypatch, document((300, 300), cpu=(97.0, 9.0), streams=2),
                                          streams=2).hypothesis)
    assert "processor" in str(opinion(ws, monkeypatch, document((300, 300), cpu=(97.0, 9.0), version="iperf 3.9"),
                                      streams=2).hypothesis)


def test_a_figure_that_nothing_can_judge_is_not_judged(ws, monkeypatch):
    found = document((300, 300))
    assert opinion(ws, monkeypatch, found, mbps=300).verdict is OK
    assert opinion(ws, monkeypatch, found, FakeNet(replace(ETH, kind="wifi", speed_mbps=866))).verdict is OK
    assert opinion(ws, monkeypatch, found, FakeNet(replace(ETH, speed_mbps=None))).verdict is OK


@pytest.mark.parametrize(("options", "verdict", "text"), [
    ({"loss": 0.4}, OK, ""), ({"loss": 1.2, "received": 9.88}, NOTICE, "1.2 % of the datagrams are lost."),
    ({"loss": 6.0, "received": 9.4}, FAILED, "6 % of the datagrams are lost."),
    ({"jitter": 42.0}, NOTICE, "The jitter reaches 42 ms."), ({"sent": 4, "received": 4}, NOTICE, "")])
def test_udp_is_judged_on_its_losses_and_its_regularity(ws, monkeypatch, options, verdict, text):
    step = opinion(ws, monkeypatch, document((10, 10), udp=True, **options), udp=True)
    assert step.verdict is verdict and text in str(step.result)


REFUSALS = [
    ("error - unable to connect to server: Connection refused", UNKNOWN, "No iPerf3 server listens"),
    ("unable to connect to server - server may have stopped running or use a different port, firewall issue, etc.: "
     "Connection refused", UNKNOWN, "No iPerf3 server listens"),
    ("error - unable to connect to server: Connection timed out", UNKNOWN, "does not answer on the port 5201"),
    ("error - unable to connect to server: No route to host", UNKNOWN, "does not answer on the port 5201"),
    ("error - the server is busy running a test. try again later", UNKNOWN, "is busy with another test"),
    ("control socket has closed unexpectedly", UNKNOWN, "ended before the first measurement"),
    ("error - unable to receive control message: Connection reset by peer", UNKNOWN, "ended before the first"),
    ("test authorization failed", UNKNOWN, "asks for an account"),
    ("total required bandwidth is larger than server limit", UNKNOWN, "does not accept this duration"),
    ("client's requested duration exceeds the server's maximum permitted limit", UNKNOWN, "does not accept"),
    ("something new", UNKNOWN, "The test measured nothing.")]


@pytest.mark.parametrize(("error", "verdict", "text"), REFUSALS)
def test_each_refusal_has_an_explanation(ws, monkeypatch, error, verdict, text):
    Program(monkeypatch, answer({"start": {"version": "iperf 3.x"}, "intervals": [], "end": {}, "error": error}))
    tools = bench(ws)
    found = measure(tools, prepare(tools, USUAL, NAS, directions=list(Direction)), ws, accepted=True)
    step, = found.steps                      # The other direction would only repeat the same failure.
    assert step.verdict is verdict and text in str(step.result) and found.conclusion == step.result
    assert str(step.evidence[0]) == f"Message of iPerf3: {error}."


@pytest.mark.parametrize("result", [
    {"error": "unable to read from stream socket: Resource temporarily unavailable"}, {"timed_out": True},
    {"error": "error - unable to connect stream: Connection refused"}])
def test_udp_blocked_by_a_firewall_is_recognised(ws, monkeypatch, result):
    # The control connection was accepted, then nothing began.
    found = {"start": {"connecting_to": {"host": "192.168.42.10"}, "timestamp": {"timesecs": 1}}, "intervals": [],
             "end": {}, "error": result.get("error", "interrupt - the client has terminated")}
    Program(monkeypatch, answer(found), timed_out="timed_out" in result)
    tools = bench(ws)
    step = measure(tools, prepare(tools, USUAL, NAS, udp=True), accepted=True).steps[0]
    assert step.verdict is FAILED and "no UDP packet arrives" in str(step.result)


def test_other_failures_of_the_program(ws, monkeypatch):
    tools = bench(ws)
    plan = prepare(tools, OLD, NAS)
    Program(monkeypatch, b"", stderr="iperf3: parameter error - unrecognized option '--x'\n\nUsage: iperf3 [-s|-c]")
    assert "does not know the options" in str(measure(tools, plan, accepted=True).conclusion)
    Program(monkeypatch, answer(document())[:700])
    assert str(measure(tools, plan, accepted=True).conclusion) == "The answer of iPerf3 is incomplete."
    Program(monkeypatch, b"", timed_out=True)
    assert "does not answer on the port" in str(measure(tools, plan, accepted=True).conclusion)
    Program(monkeypatch, b"", cancelled=True)
    assert "The test was stopped" in str(measure(tools, plan, accepted=True).conclusion)
    # iPerf3 says that its client ended, because this program ended it. The server did nothing wrong.
    Program(monkeypatch, answer({"start": {"timestamp": {}}, "end": {},
                                 "error": "interrupt - the client has terminated"}), timed_out=True)
    assert "accepts the connection, and no data follows" in str(measure(tools, plan, accepted=True).conclusion)


def test_an_interrupted_test_keeps_its_seconds_and_says_so(ws, monkeypatch):
    stopped = document((940, 942), error="interrupt - the client has terminated")
    Program(monkeypatch, answer(stopped), cancelled=True)
    tools = bench(ws)
    step, = measure(tools, prepare(tools, USUAL, NAS, directions=list(Direction)), ws, accepted=True).steps
    assert "941 Mbit/s" in str(step.result) and "stopped before its end" in " ".join(map(str, step.evidence))
    assert "Received" not in " ".join(map(str, step.evidence))


def test_one_direction_can_work_without_the_other(ws, monkeypatch):
    """A server that ends after one test refuses the second one."""
    Program(monkeypatch, answer(document()), answer({"end": {}, "error": "Connection refused"}))
    tools = bench(ws)
    monkeypatch.setattr(tools.cancel, "wait", lambda seconds: False)
    found = measure(tools, prepare(tools, USUAL, NAS, directions=list(Direction)), accepted=True)
    assert [s.verdict for s in found.steps] == [OK, UNKNOWN] and found.verdict is OK
    assert "941 Mbit/s" in str(found.conclusion) and "No iPerf3 server listens" in str(found.conclusion)


def test_the_result_is_compared_with_the_same_kind_of_test(ws, monkeypatch):
    def tested(rate, streams=1, net=None, **options):
        Program(monkeypatch, answer(document((rate, rate), **options)))
        tools = bench(ws, net)
        return measure(tools, prepare(tools, USUAL, NAS, streams=streams), ws, accepted=True)
    assert len(tested(940).steps) == 1
    tested(100, streams=8)
    tested(5, error="interrupt - the client has terminated")       # Not a reference.
    tested(942)
    lower = tested(500)
    assert [s.id for s in lower.steps] == ["throughput", "comparison"]
    assert str(lower.steps[1].result) == "The throughput is 47 % lower than usual." and lower.verdict is NOTICE
    assert "941 Mbit/s usually. Comparable tests: 2" in str(lower.steps[1].evidence[0])
    assert "usual one" in str(tested(935).steps[1].result)
    assert "higher than usual" in str(tested(2000).steps[1].result)
    assert "99 % lower than usual" in str(tested(1).steps[1].result)       # 100 % would be nothing at all


# A server for one test

def test_a_server_opens_one_address_for_a_limited_time(ws):
    plan = prepare_server(bench(ws), USUAL, wait=120)
    assert plan.commands == ((str(PROGRAM), "-s", "-1", "-B", "192.168.42.20", "-p", "5201", "-i", "1",
                              "--idle-timeout", "120", "-J"),)
    texts = " ".join(map(str, plan.notices))
    assert "without any password" in texts and "3.22.2" in texts and "after 2 min when nobody comes" in texts
    assert plan.counterpart == "iperf3 -c 192.168.42.20 -p 5201"      # The device is the client this time.
    assert "3.22.2" not in " ".join(map(str, prepare_server(bench(ws), RECENT).notices))
    assert "--idle-timeout" not in prepare_server(bench(ws), OLD).commands[0]
    for wrong in ({"port": 80}, {"wait": 5}, {"wait": 7200}):
        with pytest.raises(ScopeError):
            prepare_server(bench(ws), USUAL, **wrong)
    for link in (replace(ETH, up=False), replace(ETH, addresses=(ip_interface("169.254.1.1/16"),))):
        with pytest.raises(RuxError, match="no active interface"):
            prepare_server(bench(ws, FakeNet(link)), USUAL)


def served(ws, monkeypatch, output, tool=USUAL, **result):
    program, tools = Program(monkeypatch, output, **result), bench(ws)
    return program, serve(tools, prepare_server(tools, tool, wait=60), ws, accepted=True)


def test_a_test_received_by_the_server_is_kept_under_the_name_of_its_client(ws, monkeypatch):
    program, found = served(ws, monkeypatch, answer(document(server=True)))
    assert program.commands[0][1] == 60 + 60 + 15      # The last client can finish its test.
    assert found.target == "192.168.42.10" and str(found.conclusion) == \
        "941 Mbit/s from 192.168.42.10 to this computer."
    assert ws.diagnostics(kind="throughput")[0]["target"] == "192.168.42.10"
    program, _found = served(ws, monkeypatch, answer(document(server=True)), OLD)
    assert program.commands[0][1] == 60                # This version does not close itself: the limit is strict.


def test_a_client_that_limits_its_bitrate_is_not_a_slow_network(ws, monkeypatch):
    def received(rate, chosen, **options):
        output = answer(document((rate, rate), server=True, chosen=chosen, **options))
        return served(ws, monkeypatch, output)[1].steps
    assert len(received(940, 0)) == 1 and str(received(940, 0)[1].result) == "The throughput is the usual one."
    assert len(received(50, 50)) == 1
    limited = received(40, 20, streams=2)
    assert len(limited) == 1 and limited[0].data["limit"] == 40
    assert len(received(300, None)) == 1                 # An old version does not say whether there was a limit.
    assert str(received(470, 0)[1].result) == "The throughput is 50 % lower than usual."


def test_a_client_outside_the_perimeter_is_pointed_out(ws, monkeypatch):
    found = document(server=True)
    found["start"]["accepted_connection"]["host"] = "172.16.5.5"
    step = served(ws, monkeypatch, answer(found))[1].steps[0]
    assert step.verdict is NOTICE and "172.16.5.5 is outside the perimeter" in " ".join(map(str, step.evidence))


@pytest.mark.parametrize(("output", "result", "text"), [
    (b"", {"seconds": 60.0}, "Nobody used the server"), (b"", {"cancelled": True}, "closed before any test"),
    (b"", {"seconds": 0.5}, "ended before any test"),
    (answer({"end": {}, "error": "error - unable to receive cookie at server: "}), {}, "ended before any test"),
    (answer({"end": {}, "error": "error - unable to start listener for connections: Cannot assign requested "
                                 "address"}), {}, "could not start on 192.168.42.20, port 5201"),
    (answer({"end": {}, "error": "error - unable to start listener for connections: Address already in use"}), {},
     "already used"),
    (answer({"start": {"accepted_connection": {"host": "192.168.42.10"}}, "end": {}}), {}, "measured nothing")])
def test_a_server_without_result_explains_itself(ws, monkeypatch, output, result, text):
    found = served(ws, monkeypatch, output, **result)[1]
    assert text in str(found.conclusion) and found.verdict in (UNKNOWN, NOTICE)
    assert not any(":." in str(e) for e in found.steps[0].evidence)
    assert "None" not in str(found.steps[0].title)


# The real program, on the loopback address

@pytest.fixture(scope="module")
def tool():
    found = throughput.detect()
    if found is None or not found.version:
        pytest.skip("iperf3 is not installed")
    return found


LOOP = replace(ETH, index=1, name="lo", kind="loopback", mac=None, addresses=(ip_interface("127.0.0.1/8"),),
               gateways=(), dns=())


def free_port():
    with socket.create_server(("127.0.0.1", 0)) as sock:
        return sock.getsockname()[1]


@pytest.fixture
def running(tool):
    """A real server that stays during one test."""
    port = free_port()
    process = subprocess.Popen([tool.path, "-s", "-B", "127.0.0.1", "-p", str(port)], stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    time.sleep(0.3)
    yield port
    process.terminate()
    process.wait(5)
    process.stdout.close()


def test_the_real_program_measures_both_protocols(ws, tool, running):
    tools, net = bench(ws, FakeNet(LOOP)), IP("127.0.0.1")
    tcp = measure(tools, prepare(tools, tool, net, port=running, seconds=1, mbps=200,
                                 directions=list(Direction)), ws, accepted=True)
    assert [s.verdict for s in tcp.steps] == [OK, OK]
    assert all(150 < s.data["mbps"] < 250 and s.data["complete"] for s in tcp.steps)
    udp = measure(tools, prepare(tools, tool, net, port=running, seconds=1, udp=True, mbps=20), ws, accepted=True)
    data = udp.steps[0].data
    assert data["udp"] and 15 < data["sent"] < 25 and data["loss"] is not None


def test_the_real_program_can_be_stopped_and_refused(ws, tool, running):
    tools, net = bench(ws, FakeNet(LOOP)), IP("127.0.0.1")
    plan = prepare(tools, tool, net, port=running, seconds=30, mbps=100)
    threading.Timer(1.5, tools.cancel.set).start()
    started = time.monotonic()
    found = measure(tools, plan, accepted=True)
    assert time.monotonic() - started < 6 and found.steps[0].data["complete"] is False
    refused = measure(bench(ws, FakeNet(LOOP)), prepare(bench(ws, FakeNet(LOOP)), tool, net, port=free_port(),
                                                        seconds=1), accepted=True)
    assert "No iPerf3 server listens" in str(refused.conclusion)


def test_the_real_server_tells_apart_a_scan_and_a_silence(ws, tool):
    """A program that only opens the port ends the server: no firewall is to be blamed."""
    tools, port, results = bench(ws, FakeNet(LOOP)), free_port(), []
    plan = prepare_server(tools, tool, port=port, wait=30)
    thread = threading.Thread(target=lambda: results.append(serve(tools, plan, accepted=True)))
    thread.start()
    time.sleep(0.5)
    socket.create_connection(("127.0.0.1", port)).close()
    thread.join(10)
    assert not thread.is_alive() and str(results[0].conclusion) == "The server ended before any test."


def test_the_real_server_accepts_one_test_then_ends(ws, tool):
    tools, port, results = bench(ws, FakeNet(LOOP)), free_port(), []
    plan = prepare_server(tools, tool, port=port, wait=30)
    thread = threading.Thread(target=lambda: results.append(serve(tools, plan, ws, accepted=True)))
    thread.start()
    time.sleep(0.5)
    command = [tool.path, "-c", "127.0.0.1", "-p", str(port), "-t", "1", "-b", "50M"]
    assert subprocess.run(command, capture_output=True, timeout=20).returncode == 0
    thread.join(10)
    assert not thread.is_alive() and results[0].target == "127.0.0.1"
    assert 40 < results[0].steps[0].data["received"] < 60
    assert subprocess.run(command, capture_output=True, timeout=20).returncode != 0
