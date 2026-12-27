"""The map: what is drawn, how sure it is, and where."""
from __future__ import annotations

import time
import xml.etree.ElementTree as ET
from itertools import pairwise

import pytest

from ruxnetmap.brand import DARK, LIGHT, SYMBOLS
from ruxnetmap.core.inventory import DeviceType
from ruxnetmap.core.model import Hop, LinkFact
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.topology import export, layout
from ruxnetmap.topology.graph import Certainty, Layer, build, segment_id, unplaced
from scenario import Timeline

ROUTER, SWITCH, SERVER = "48:8F:5A:00:00:01", "48:8F:5A:00:00:02", "00:50:B6:00:00:10"
PRINTER, CAMERA = "00:80:77:00:00:20", "3C:EF:8C:00:00:30"


@pytest.fixture
def t(tmp_path):
    ws = Workspaces(tmp_path / "home").create("Site")
    yield Timeline(ws)
    ws.close()


def link(t, kind, local, remote, port="", remote_port="", source="lldp", **detail):
    return LinkFact(kind, local, remote, source, "table", 95, t.now, port, remote_port, detail or None)


def by_name(t):
    return {d.name: d.id for d in t.devices()}


def edges(graph, layer):
    return [e for e in graph.edges if e.layer is layer]


def test_an_address_with_a_mac_is_confirmed_and_a_routed_one_is_not(t):
    t.run(t.host("192.168.42.10", SERVER), t.host("10.9.0.7"))
    members = {e.b: e.certainty for e in edges(build(t.ws), Layer.MEMBERSHIP)}
    assert members == {"net:192.168.42.0/24": Certainty.CONFIRMED, "net:10.9.0.0/24": Certainty.INFERRED}


def test_the_size_of_a_segment_is_read_declared_or_assumed(t):
    t.ws.add_scope(ScopeEntry.parse("10.20.0.0/23", label="Servers", vlan=20))
    t.run(t.host("10.20.1.7"), t.host("172.16.5.9"),
          t.host("10.30.0.1", ROUTER, interface__address=["10.30.0.1/26", "10.30.0.200/32"]))
    segments = {n.title: n for n in build(t.ws).segments()}
    assert set(segments) == {"10.20.0.0/23", "10.30.0.0/26", "172.16.5.0/24"}
    assert segments["10.20.0.0/23"].subtitle == "Servers, VLAN 20"
    assert [n.assumed for _, n in sorted(segments.items())] == [False, False, True]


def test_a_cable_announced_by_both_ends_is_drawn_once(t):
    run = t.run(t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.10", SERVER, "srv-1")).run_id
    t.ws.runs.save_links(run, [
        link(t, "physical", "ip:192.168.42.2", f"mac:{SERVER}", "Gi1/0/3"),
        link(t, "physical", f"mac:{SERVER}", "name:sw-1", "eno1", "gi1/0/3"),
        link(t, "physical", "ip:192.168.42.2", f"mac:{SERVER}", "Gi1/0/4")])
    names = by_name(t)
    first, second = edges(build(t.ws), Layer.PHYSICAL)
    assert {first.a, first.b} == {names["sw-1"], names["srv-1"]} and first.certainty is Certainty.CONFIRMED
    assert {first.a_port, first.b_port} == {"Gi1/0/3", "eno1"}
    assert second.a_port == "Gi1/0/4"     # a second cable between the same devices


def test_a_forwarding_table_gives_an_inferred_position(t):
    run = t.run(t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.10", SERVER, "srv-1"),
                t.host("192.168.42.20", PRINTER, "prn"), t.host("192.168.42.30", CAMERA, "cam")).run_id
    t.ws.runs.save_links(run, [
        link(t, "forwarding", "ip:192.168.42.2", f"mac:{SERVER}", "Gi1/0/1", source="snmp"),
        link(t, "forwarding", "ip:192.168.42.2", f"mac:{PRINTER}", "Gi1/0/8", source="snmp"),
        link(t, "forwarding", "ip:192.168.42.2", f"mac:{CAMERA}", "Gi1/0/8", source="snmp"),
        link(t, "forwarding", "ip:192.168.42.2", "mac:02:00:00:00:00:99", "Gi1/0/9", source="snmp")])
    graph, names = build(t.ws), by_name(t)
    direct = [e for e in edges(graph, Layer.PHYSICAL) if names["srv-1"] in (e.a, e.b)]
    assert [e.certainty for e in direct] == [Certainty.INFERRED] and direct[0].a_port == "Gi1/0/1"
    junction, = (n for n in graph.nodes.values() if n.kind == "junction")
    behind = {x for e in graph.around(junction.id) for x in (e.a, e.b)} - {junction.id}
    assert behind == {names["sw-1"], names["prn"], names["cam"]}
    assert not unplaced(graph)


def test_an_uplink_known_by_lldp_does_not_place_what_is_behind_it(t):
    run = t.run(t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.1", ROUTER, "gw"),
                t.host("192.168.42.10", SERVER, "srv-1")).run_id
    t.ws.runs.save_links(run, [
        link(t, "physical", "ip:192.168.42.2", f"mac:{ROUTER}", "Gi1/0/24", "lan1"),
        link(t, "forwarding", "ip:192.168.42.2", f"mac:{ROUTER}", "Gi1/0/24", source="snmp"),
        link(t, "forwarding", "ip:192.168.42.2", f"mac:{SERVER}", "Gi1/0/24", source="snmp")])
    graph = build(t.ws)
    assert len(edges(graph, Layer.PHYSICAL)) == 1
    assert [n.title for n in unplaced(graph)] == ["srv-1"]


def test_a_new_reading_of_the_same_table_replaces_the_old_one(t):
    hosts = (t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.10", SERVER, "srv-1"))
    for port in ("Gi1/0/1", "Gi1/0/7"):
        run = t.run(*hosts).run_id
        t.ws.runs.save_links(run, [link(t, "physical", "ip:192.168.42.2", f"mac:{SERVER}", port)])
    assert [e.a_port or e.b_port for e in edges(build(t.ws), Layer.PHYSICAL)] == ["Gi1/0/7"]


def test_a_neighbour_absent_from_the_inventory_stays_visible(t):
    run = t.run(t.host("192.168.42.2", SWITCH, "sw-1")).run_id
    t.ws.runs.save_links(run, [link(t, "physical", "ip:192.168.42.2", "mac:02:AA:00:00:00:01", "Gi1/0/2",
                                    name="ap-hall", platform="Access point")])
    node, = (n for n in build(t.ws).nodes.values() if n.kind == "endpoint")
    assert (node.title, node.subtitle) == ("ap-hall", "Access point") and node.note is not None


def test_a_name_shared_by_two_devices_designates_none(t):
    run = t.run(t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.10", SERVER, "node"),
                t.host("192.168.42.20", PRINTER, "node")).run_id
    t.ws.runs.save_links(run, [link(t, "physical", "ip:192.168.42.2", "name:node", "Gi1/0/2")])
    graph = build(t.ws)
    assert any(n.kind == "endpoint" for n in graph.nodes.values())


def test_a_path_is_drawn_only_when_its_end_answered(t):
    reached, lost = t.host("10.9.0.7"), t.host("10.8.0.7")
    reached.hops = [Hop(1, "192.168.42.1", 0.4), Hop(2, None), Hop(3, "10.0.0.2", 2.0), Hop(4, "10.9.0.7", 3.0)]
    lost.hops = [Hop(1, "192.168.42.1", 0.4), Hop(2, "10.0.0.6", 1.0)]
    t.run(t.host("192.168.42.1", ROUTER, "gw"), reached, lost)
    graph, gateway = build(t.ws), by_name(t)["gw"]
    routes = {(e.a, e.b): e.certainty for e in edges(graph, Layer.ROUTE)}
    assert routes == {(gateway, "end:ip:10.0.0.2"): Certainty.INFERRED,
                      ("end:ip:10.0.0.2", segment_id(ip("10.9.0.0/24"))): Certainty.CONFIRMED}


def ip(text):
    from ipaddress import ip_network
    return ip_network(text)


def test_a_declared_link_stays_declared_and_a_removed_device_takes_it_away(t):
    t.run(t.host("192.168.42.2", SWITCH, "sw-1"), t.host("192.168.42.10", SERVER, "srv-1"))
    names = by_name(t)
    t.ws.inventory.add_link(names["sw-1"], names["srv-1"], a_port="24", note="Rack 2")
    edge, = edges(build(t.ws), Layer.DECLARED)
    assert edge.certainty is Certainty.DECLARED and edge.link_id and "Rack 2" in str(edge.evidence[0])
    t.ws.inventory.forget(names["srv-1"])
    assert not edges(build(t.ws), Layer.DECLARED)


# Drawing

@pytest.fixture
def site(t):
    """Three segments behind one router, with enough devices to need several rows."""
    office = [t.host(f"192.168.42.{i}", f"00:50:B6:00:01:{i:02X}", f"pc-{i}") for i in range(10, 40)]
    router = t.host("192.168.42.1", ROUTER, "gw", interface__address=[
        "192.168.42.1/24", "10.1.0.1/24", "10.2.0.1/24", "10.3.0.1/24"])
    others = [t.host(f"10.{n}.0.1", gateway__address="192.168.42.1") for n in (1, 2, 3)]
    distant = [t.host(f"10.{n}.0.{i}") for n in (1, 2, 3) for i in range(10, 10 + 12 * n)]
    t.run(router, *others, *office, *distant)
    return build(t.ws)


def tiles(drawing):
    return {k: (x - layout.HALF, y - layout.HALF - layout.LIFT, x + layout.HALF, y + layout.HALF - layout.LIFT)
            for k, (x, y) in drawing.positions.items()}


def test_every_device_is_drawn_once_and_nothing_overlaps(site):
    drawing = layout.logical(site, home="net:192.168.42.0/24")
    assert set(drawing.positions) == {n.id for n in site.nodes.values() if n.kind == "device"}
    cells = {(round(x / layout.CELL_W, 1), round(y / layout.CELL_H, 1)) for x, y in drawing.positions.values()}
    assert len(cells) == len(drawing.positions)
    boxes = [(f.x, f.y, f.x + f.w, f.y + f.h) for f in drawing.frames.values()]
    for i, a in enumerate(boxes):
        for b in boxes[i + 1:]:
            assert a[2] <= b[0] or b[2] <= a[0] or a[3] <= b[1] or b[3] <= a[1]
    for key, (x, y) in drawing.positions.items():
        frame = drawing.frames[drawing.inside[key]]
        assert frame.x < x < frame.x + frame.w and frame.y < y < frame.y + frame.h
    assert drawing.frames["net:10.1.0.0/24"].count == 13      # the router is one of its members
    assert layout.logical(site, home="net:192.168.42.0/24").positions == drawing.positions


def test_wires_are_orthogonal_and_avoid_symbols_and_titles(site):
    drawing = layout.logical(site, home="net:192.168.42.0/24")
    obstacles = tiles(drawing) | {f"title:{f.id}": (f.x + 12, f.y + 8, f.x + 250, f.y + 26)
                                  for f in drawing.frames.values()}
    assert len(drawing.lanes) == 3
    for edge in site.edges:
        points = layout.wire(edge, drawing)
        assert len(points) >= 2
        for (x1, y1), (x2, y2) in pairwise(points):
            assert abs(x1 - x2) < 0.01 or abs(y1 - y2) < 0.01
            for name, (left, top, right, bottom) in obstacles.items():
                if name == edge.a:
                    continue
                crosses = (min(x1, x2) < right - 0.5 and max(x1, x2) > left + 0.5
                           and min(y1, y2) < bottom - 0.5 and max(y1, y2) > top + 0.5)
                assert not crosses, (edge.a, edge.b, name)


def test_a_moved_device_keeps_its_place_and_its_wire(site):
    device = next(n.id for n in site.nodes.values() if n.title == "pc-10")
    drawing = layout.logical(site, {device: (2500.0, 40.0)}, home="net:192.168.42.0/24")
    assert drawing.positions[device] == (2500.0, 40.0)
    edge, = (e for e in site.edges if e.a == device)
    points = layout.wire(edge, drawing)
    frame = drawing.frames[edge.b]
    assert points[-1] == (frame.bar_span[1], frame.bar)


def test_the_physical_view_lists_what_has_no_known_position(t):
    run = t.run(t.host("192.168.42.1", ROUTER, "gw"), t.host("192.168.42.2", SWITCH, "sw-1"),
                t.host("192.168.42.10", SERVER, "srv-1"), t.host("192.168.42.20", PRINTER, "prn")).run_id
    t.ws.runs.save_links(run, [link(t, "physical", "ip:192.168.42.2", f"mac:{ROUTER}", "24", "lan1"),
                               link(t, "forwarding", "ip:192.168.42.2", f"mac:{SERVER}", "1", source="snmp")])
    graph, names = build(t.ws), by_name(t)
    drawing = layout.physical(graph)
    assert drawing.tree == {names["gw"]: names["sw-1"], names["srv-1"]: names["sw-1"]}
    assert drawing.inside == {names["prn"]: "group:unplaced"} and set(drawing.positions) == set(names.values())
    for edge in edges(graph, Layer.PHYSICAL):
        points = layout.wire(edge, drawing)
        assert all(abs(a[0] - b[0]) < 0.01 or abs(a[1] - b[1]) < 0.01 for a, b in pairwise(points))


def test_devices_can_be_grouped_by_any_property(site):
    drawing = layout.grouped(site, lambda n: (n.type.value, n.type.label))
    assert sum(f.count for f in drawing.frames.values()) == len(drawing.positions)


# Files

HOSTILE = '<script>alert("x")</script> & "co\\'


def test_exports_stay_valid_with_hostile_names(t):
    t.run(t.host("192.168.42.1", ROUTER, HOSTILE), t.host("192.168.42.10", SERVER, "srv-1"))
    graph = build(t.ws)
    for theme in (DARK, LIGHT):
        text = export.svg(graph, layout.logical(graph), theme, export.Cartouche(HOSTILE, "192.168.42.9/24"))
        root = ET.fromstring(text)
        assert not list(root.iter("{http://www.w3.org/2000/svg}script"))
    xml = ET.fromstring(export.graphml(graph, layout.logical(graph)))
    space = "{http://graphml.graphdrawing.org/xmlns}"
    assert len(list(xml.iter(f"{space}node"))) == len(graph.nodes)
    assert len(list(xml.iter(f"{space}edge"))) == len(graph.edges)
    for line in export.dot(graph).splitlines():
        assert line.replace("\\\\", "").replace('\\"', "").count('"') % 2 == 0


def test_every_device_type_has_a_symbol():
    assert not [kind for kind in DeviceType if kind not in SYMBOLS]
    allowed = set("MLHVCZ0123456789.- ")
    assert all(set(path) <= allowed and path.startswith("M") for path in SYMBOLS.values())


def test_a_large_site_is_drawn_quickly(t):
    t.network = t.network.of("10.0.0.0/16")
    t.run(*[t.host(f"10.0.{i // 200}.{i % 200 + 1}", f"00:50:B6:{i >> 16:02X}:{i >> 8 & 255:02X}:{i & 255:02X}")
            for i in range(2000)])
    start = time.perf_counter()
    graph = build(t.ws)
    export.svg(graph, layout.logical(graph), DARK)
    assert time.perf_counter() - start < 4
