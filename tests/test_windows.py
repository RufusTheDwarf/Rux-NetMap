"""Windows SDK layouts and calls, checked with native buffers on any 64-bit system."""
import ctypes as C
import os
import socket
from unittest.mock import Mock

import pytest

from fakes import ETH, IP
from ruxnetmap.net import windows as win

pytestmark = pytest.mark.skipif(C.sizeof(C.c_void_p) != 8, reason="64-bit layouts")


@pytest.fixture
def api():
    return object.__new__(win.WindowsNet)


@pytest.mark.parametrize(("struct", "size"), [
    (win.Inet, 28), (win.SockaddrIn6, 28), (win.RouteRow, 104), (win.NeighborRow, 88),
    (win.SocketAddress, 16), (win.Unicast, 64), (win.InterfaceRow, 1352)])
def test_sdk_sizes(struct, size):
    assert C.sizeof(struct) == size


def test_sdk_offsets():
    assert win.AdapterRow.gateway.offset == 208
    assert win.AdapterRow.luid.offset == 224
    assert win.AdapterRow.network_guid.offset == 252
    assert win.DnsRecord.ptr_name.offset == 32
    assert win.Unicast.prefix.offset == 56
    assert win.RouteRow.next_hop.offset == 44
    assert win.InterfaceRow.in_octets.offset == 1208


def test_adapter_list_reads_both_families_gateways_and_state():
    v4, v6 = win.Inet.from_ip(ETH.addresses[0].ip), win.Inet.from_ip(IP("fd00::20"))
    gateway = win.Inet.from_ip(IP("192.168.42.1"))
    nodes = [win.Unicast(), win.Unicast()]
    for node, address, size, prefix in ((nodes[0], v4, 16, 24), (nodes[1], v6, 28, 64)):
        node.length, node.dad, node.prefix = C.sizeof(node), 4, prefix
        node.socket = win.SocketAddress(C.addressof(address), size)
    nodes[0].next = C.addressof(nodes[1])
    hop = win.AddressNode()
    hop.socket = win.SocketAddress(C.addressof(gateway), 16)
    row = win.AdapterRow()
    row.length, row.index, row.luid, row.guid = C.sizeof(row), 7, 42, b"{test}"
    row.name, row.description = "Ethernet", "Intel(R) Ethernet"
    row.status, row.kind, row.mtu, row.tx_speed = 1, 6, 1500, 1_000_000_000
    row.unicast, row.gateway = C.addressof(nodes[0]), C.addressof(hop)
    row.mac_len, row.physical[:6] = 6, bytes.fromhex("005056040506")
    found, = win.WindowsNet._read_interfaces(row)
    assert [str(a) for a in found.addresses] == ["192.168.42.20/24", "fd00::20/64"]
    assert (found.index, found.native, found.mac, found.kind) == (7, 42, "00:50:56:04:05:06", "ethernet")
    assert (found.gateways, found.speed_mbps, found.up) == ((IP("192.168.42.1"),), 1000, True)
    row.status = 2
    assert not win.WindowsNet._read_interfaces(row)[0].up


def test_tentative_addresses_are_ignored():
    address, node = win.Inet.from_ip(IP("169.254.1.1")), win.Unicast()
    node.length, node.dad, node.prefix = C.sizeof(node), 1, 16
    node.socket = win.SocketAddress(C.addressof(address), 16)
    row = win.AdapterRow()
    row.length, row.guid, row.name, row.status = C.sizeof(row), b"{x}", "Wi-Fi", 1
    row.unicast = C.addressof(node)
    assert win.WindowsNet._read_interfaces(row)[0].addresses == ()


def test_route_accepts_both_forms_of_a_local_next_hop(api):
    """Windows can return 0.0.0.0 or an entirely zero structure for an on-link route."""
    state = {"hop": win.Inet.from_ip(IP("0.0.0.0")), "prefix": "192.168.42.0"}

    def best(luid, index, src, dst, options, out, chosen):
        row = C.cast(out, C.POINTER(win.RouteRow)).contents
        row.luid, row.index, row.prefix.length = ETH.native, index, 24
        row.next_hop = state["hop"]
        row.prefix.address = win.Inet.from_ip(IP(state["prefix"]))
        C.memmove(chosen, src, C.sizeof(win.Inet))
        return 0

    api._best = best
    target = IP("192.168.42.2")
    assert api.route_to(target, ETH).gateway is None
    state["hop"] = win.Inet()
    assert api.route_to(target, ETH).gateway is None
    state["hop"].v6.ip[10] = 1  # Unknown family with data: refused.
    assert api.route_to(target, ETH) is None
    state["hop"] = win.Inet.from_ip(IP("192.168.42.1"))
    assert api.route_to(target, ETH).gateway == IP("192.168.42.1")
    state.update(hop=win.Inet(), prefix="192.168.99.0")
    assert target not in api.route_to(target, ETH).network


def test_a_route_without_chosen_interface_starts_from_the_best_one(api):
    """GetBestRoute2 only answers for an interface that it is given, as a LUID or as an index."""
    def nearest(address, out):
        assert C.cast(address, C.POINTER(win.Inet)).contents.ip == IP("10.9.0.5")
        C.cast(out, C.POINTER(C.c_uint32))[0] = 12
        return 0

    def best(luid, index, src, dst, options, out, chosen):
        assert (luid, index, src) == (None, 12, None)
        row = C.cast(out, C.POINTER(win.RouteRow)).contents
        row.index, row.prefix.length, row.prefix.address = index, 0, win.Inet.from_ip(IP("0.0.0.0"))
        row.next_hop = win.Inet.from_ip(IP("192.168.42.1"))
        C.memmove(chosen, C.byref(win.Inet.from_ip(IP("192.168.42.20"))), C.sizeof(win.Inet))
        return 0

    api._nearest, api._best = nearest, best
    found = api.route_to(IP("10.9.0.5"))
    assert (found.interface, found.gateway, found.source) == (12, IP("192.168.42.1"), IP("192.168.42.20"))
    api._nearest, api._best = lambda *_: 1231, Mock()
    assert api.route_to(IP("10.9.0.5")) is None and not api._best.called


@pytest.mark.parametrize(("code", "reason"), [
    (2, "interface not found"), (50, "no such IP stack"), (1168, "not found"), (1231, "network unreachable"),
    (1232, "host unreachable")])
def test_a_missing_route_is_not_an_error(api, code, reason):
    api._nearest = api._best = lambda *_: code
    assert api.route_to(IP("192.168.42.2"), ETH) is None is api.route_to(IP("fd00::2")), reason


def test_an_error_is_neither_a_missing_route_nor_a_silence(api, monkeypatch):
    """87 is an invalid parameter. For the resolution, 1168 is an unknown interface: nobody was asked."""
    monkeypatch.setattr(win, "_error", lambda code: OSError(code, "test"))
    api._nearest = api._best = lambda *_: 87
    for interface in (ETH, None):
        with pytest.raises(OSError, match="87"):
            api.route_to(IP("192.168.42.2"), interface)
    api._resolve = lambda *_: 1168
    with pytest.raises(OSError, match="1168"):
        api.resolve(ETH, IP("192.168.42.2"), 100)


def test_route_through_another_interface_is_refused(api):
    def best(luid, index, src, dst, options, out, chosen):
        row = C.cast(out, C.POINTER(win.RouteRow)).contents
        row.luid, row.index, row.prefix.length = 1, 99, 24
        row.prefix.address = win.Inet.from_ip(IP("192.168.42.0"))
        C.memmove(chosen, src, C.sizeof(win.Inet))
        return 0

    api._best = best
    assert api.route_to(IP("192.168.42.2"), ETH) is None


@pytest.mark.parametrize("native", [True, False])
def test_echo_checks_source_and_reads_ttl_in_both_layouts(api, native):
    api._icmp_open, api._icmp_close = Mock(return_value=9), Mock()
    source = {"ip": "192.168.42.2"}

    def send(handle, event, apc, context, src, dst, data, size, options, reply, length, timeout):
        assert src.to_bytes(4, "little") == ETH.addresses[0].ip.packed
        assert (options.raw[0], options.raw[2]) == (1, 2)
        base = C.addressof(reply)
        C.memmove(base, IP(source["ip"]).packed + bytes(4) + (3).to_bytes(4, "little"), 12)
        if native:
            C.c_uint64.from_buffer(reply, 16).value = base + 40
        reply[24 if native else 20] = b"\x40"
        return 1

    api._icmp = send
    answer = api.echo(IP("192.168.42.2"), 500, interface=ETH, ttl=1, dont_fragment=True)
    assert (answer.kind, answer.rtt_ms, answer.ttl) == ("reply", 3.0, 64)
    source["ip"] = "192.168.42.9"
    assert api.echo(IP("192.168.42.2"), 500, interface=ETH, ttl=1, dont_fragment=True) is None
    assert api._icmp_close.call_count == 2


def test_echo_reports_the_router_that_expired_the_packet(api):
    api._icmp_open, api._icmp_close = Mock(return_value=9), Mock()

    def send(*args):
        reply = args[9]
        C.memmove(reply, IP("192.168.42.1").packed + (11013).to_bytes(4, "little") + bytes(4), 12)
        return 1

    api._icmp = send
    answer = api.echo(IP("10.9.9.9"), 500, ttl=1)
    assert (answer.kind, answer.ip) == ("expired", IP("192.168.42.1"))


def test_neighbor_resolution_is_bound_to_the_confirmed_interface(api):
    def resolve(out, src):
        row = C.cast(out, C.POINTER(win.NeighborRow)).contents
        assert (row.luid, row.index, row.address.ip) == (ETH.native, ETH.index, IP("192.168.42.2"))
        assert C.cast(src, C.POINTER(win.Inet)).contents.ip == ETH.addresses[0].ip
        row.physical[:6], row.mac_len = bytes.fromhex("005056010203"), 6
        return 0

    api._resolve = resolve
    assert api.resolve(ETH, IP("192.168.42.2"), 100) == ("00:50:56:01:02:03",)
    api._resolve = lambda *_: 67
    assert api.resolve(ETH, IP("192.168.42.2"), 100) == ()


def test_neighbor_table_is_read_then_released(api):
    size = 8 + 2 * C.sizeof(win.NeighborRow)
    memory = C.create_string_buffer(size)
    C.c_uint32.from_buffer(memory).value = 2
    rows = (win.NeighborRow * 2).from_buffer(memory, 8)
    for row, ip, state in zip(rows, ("192.168.42.2", "fe80::1"), (5, 4)):
        row.address, row.index, row.state = win.Inet.from_ip(IP(ip)), 7, state
        row.mac_len, row.physical[:6] = 6, bytes.fromhex("005056010203")
    rows[1].flags = 1

    def table(family, out):
        assert family == 0
        C.cast(out, C.POINTER(C.c_void_p))[0] = C.addressof(memory)
        return 0

    api._neighbors, api._free_table = table, Mock()
    found = api.neighbors()
    assert [(str(n.ip), n.state, n.router) for n in found] == [
        ("192.168.42.2", "reachable", False), ("fe80::1", "stale", True)]
    api._free_table.assert_called_once()


def test_dns_cache_never_queries_the_wire(api):
    record = win.DnsRecord()
    record.kind, record.ptr_name = 12, "host.lan."

    def query(name, kind, flags, extra, out, reserved):
        assert (name, kind, flags) == ("2.42.168.192.in-addr.arpa.", 12, 0x10)
        C.cast(out, C.POINTER(C.c_void_p))[0] = C.addressof(record)
        return 0

    api._query, api._free = query, Mock()
    assert api.cached_name(IP("192.168.42.2")) == "host.lan"
    api._free.assert_called_once()


@pytest.mark.skipif(os.name != "nt", reason="needs the native Windows libraries")
def test_native_calls():
    api = win.WindowsNet()
    interfaces = api.interfaces()
    assert any(i.kind == "loopback" for i in interfaces)
    assert any(r.network.prefixlen == 8 or r.network.prefixlen == 0 for r in api.routes())
    api.neighbors()
    answer = api.echo(IP("127.0.0.1"), 1000)
    assert answer is not None and answer.kind == "reply"
    assert socket.AF_INET6 == win.AF6
