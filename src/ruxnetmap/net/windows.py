"""Windows x64 adapter: IP Helper, ICMP and the local DNS cache.

Structures follow the widths of the Windows SDK, including when the ABI tests run
on another system. Buffers returned by the system stay alive while they are read.
"""
from __future__ import annotations

import ctypes as C
import os
import socket
from ipaddress import (
    IPv4Address,
    IPv4Interface,
    IPv4Network,
    IPv6Address,
    IPv6Interface,
    IPv6Network,
)
from uuid import UUID

from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP
from ruxnetmap.net.base import Counters, Echo, Interface, Neighbor, Route
from ruxnetmap.net.sockets import source_for

U8, U16, U32, U64 = C.c_uint8, C.c_uint16, C.c_uint32, C.c_uint64
P, ptr = C.c_void_p, C.byref
AF, AF6 = socket.AF_INET, 23  # AF_INET6 has this value on Windows only.


class SockaddrIn(C.Structure):
    _fields_ = [("family", U16), ("port", U16), ("ip", U8 * 4), ("zero", U8 * 8)]


class SockaddrIn6(C.Structure):
    _fields_ = [("family", U16), ("port", U16), ("flow", U32), ("ip", U8 * 16), ("scope", U32)]


class Inet(C.Union):
    # SOCKADDR_INET: 28 bytes, alignment 4.
    _fields_ = [("v4", SockaddrIn), ("v6", SockaddrIn6)]

    @classmethod
    def from_ip(cls, ip: IP, scope: int = 0) -> Inet:
        result = cls()
        if ip.version == 4:
            result.v4.family = AF
            result.v4.ip[:] = ip.packed
        else:
            result.v6.family = AF6
            result.v6.ip[:] = ip.packed
            result.v6.scope = scope if ip.is_link_local else 0
        return result

    @property
    def ip(self) -> IP | None:
        if self.v4.family == AF:
            return IPv4Address(bytes(self.v4.ip))
        if self.v4.family == AF6:
            return IPv6Address(bytes(self.v6.ip))
        return None

    @property
    def unspecified(self) -> bool:
        """A local next hop is 0.0.0.0, :: or an entirely zero structure."""
        ip = self.ip
        return ip.is_unspecified if ip is not None else not any(bytes(self))


class SocketAddress(C.Structure):
    _fields_ = [("address", P), ("length", C.c_int32)]

    def ip(self) -> IP | None:
        if not self.address or self.length < C.sizeof(SockaddrIn):
            return None
        family = C.cast(self.address, C.POINTER(U16)).contents.value
        if family == AF:
            return IPv4Address(bytes(C.cast(self.address, C.POINTER(SockaddrIn)).contents.ip))
        if family == AF6 and self.length >= C.sizeof(SockaddrIn6):
            return IPv6Address(bytes(C.cast(self.address, C.POINTER(SockaddrIn6)).contents.ip))
        return None


class Unicast(C.Structure):
    _fields_ = [("length", U32), ("flags", U32), ("next", P), ("socket", SocketAddress),
                ("origin", U32), ("suffix", U32), ("dad", U32), ("valid", U32),
                ("preferred", U32), ("lease", U32), ("prefix", U8)]


class AddressNode(C.Structure):
    # Common layout of the DNS server and gateway lists.
    _fields_ = [("alignment", U64), ("next", P), ("socket", SocketAddress)]


class AdapterRow(C.Structure):
    # SDK prefix through NetworkGuid. Windows owns the variable-length tail.
    _fields_ = [
        ("length", U32), ("index", U32), ("next", P), ("guid", C.c_char_p),
        ("unicast", P), ("anycast", P), ("multicast", P), ("dns", P),
        ("dns_suffix", P), ("description", C.c_wchar_p), ("name", C.c_wchar_p),
        ("physical", U8 * 8), ("mac_len", U32), ("flags", U32),
        ("mtu", U32), ("kind", U32), ("status", U32), ("ipv6_index", U32),
        ("zones", U32 * 16), ("first_prefix", P), ("tx_speed", U64),
        ("rx_speed", U64), ("wins", P), ("gateway", P), ("metric4", U32),
        ("metric6", U32), ("luid", U64), ("dhcp4", SocketAddress),
        ("compartment", U32), ("network_guid", U8 * 16),
    ]


class Prefix(C.Structure):
    _fields_ = [("address", Inet), ("length", U8)]


class RouteRow(C.Structure):
    _fields_ = [("luid", U64), ("index", U32), ("prefix", Prefix), ("next_hop", Inet),
                ("site_prefix", U8), ("valid", U32), ("preferred", U32), ("metric", U32),
                ("protocol", U32), ("loopback", U8), ("autoconf", U8), ("publish", U8),
                ("immortal", U8), ("age", U32), ("origin", U32)]

    def route(self, source: IP | None = None) -> Route | None:
        prefix = self.prefix.address.ip
        if prefix is None or self.prefix.length > (32 if prefix.version == 4 else 128):
            return None
        network = IPv4Network if prefix.version == 4 else IPv6Network
        hop = None if self.next_hop.unspecified else self.next_hop.ip
        if hop is None and not self.next_hop.unspecified:
            return None  # An unknown family with data must fail closed.
        return Route(network((prefix, self.prefix.length), strict=False), hop, self.index, source, self.metric)


class NeighborRow(C.Structure):
    _fields_ = [("address", Inet), ("index", U32), ("luid", U64), ("physical", U8 * 32),
                ("mac_len", U32), ("state", U32), ("flags", U8), ("reachability", U32)]


class InterfaceRow(C.Structure):
    # MIB_IF_ROW2, 1352 bytes on x64.
    _fields_ = [
        ("luid", U64), ("index", U32), ("guid", U8 * 16), ("alias", U16 * 257), ("description", U16 * 257),
        ("mac_len", U32), ("physical", U8 * 32), ("permanent", U8 * 32), ("mtu", U32), ("kind", U32),
        ("tunnel", U32), ("media", U32), ("medium", U32), ("access", U32), ("direction", U32),
        ("status_flags", U8), ("status", U32), ("admin", U32), ("media_state", U32),
        ("network_guid", U8 * 16), ("connection", U32), ("tx_speed", U64), ("rx_speed", U64),
        *[(name, U64) for name in (
            "in_octets", "in_ucast", "in_nucast", "in_discards", "in_errors", "in_unknown",
            "in_ucast_octets", "in_mcast_octets", "in_bcast_octets", "out_octets", "out_ucast",
            "out_nucast", "out_discards", "out_errors", "out_ucast_octets", "out_mcast_octets",
            "out_bcast_octets", "out_queue")],
    ]


class DnsRecord(C.Structure):
    # DNS_RECORDW header plus the PTR data variant.
    _fields_ = [("next", P), ("name", P), ("kind", U16), ("length", U16),
                ("flags", U32), ("ttl", U32), ("reserved", U32), ("ptr_name", C.c_wchar_p)]


_NEIGHBOR_STATES = ("failed", "incomplete", "probe", "delay", "stale", "reachable", "permanent")
_VIRTUAL_NAMES = ("virtual", "vmware", "virtualbox", "hyper-v", "vethernet", "docker", "wsl", "host-only")
_TUNNEL_NAMES = ("vpn", "tap-", "wireguard", "wintun", "tunnel", "openvpn", "tailscale", "zerotier")
# Network, host, protocol and port unreachable, timed out, expired, general failures.
_NO_ANSWER = {11002, 11003, 11004, 11005, 11010, 11013, 11018, 11050, 1231, 1232}
# Interface not found, no stack for this version of IP, no matching entry, network and host unreachable.
_NO_ROUTE = {2, 50, 1168, 1231, 1232}


def _nodes(pointer, structure):
    while pointer:
        node = C.cast(pointer, C.POINTER(structure)).contents
        yield node
        pointer = node.next


def _mac(raw, length):
    return parse_mac(bytes(raw[:6])) if length == 6 else None


def _function(dll, name, result, *args):
    fn = getattr(dll, name)
    fn.restype = result
    fn.argtypes = args
    return fn


def _error(code):
    return C.WinError(code)


class WindowsNet:
    platform = "windows"

    def __init__(self):
        if os.name != "nt" or C.sizeof(P) != 8:
            raise OSError("The Windows adapter needs Windows 10 or 11 and a 64-bit process.")
        api = C.WinDLL("iphlpapi", use_last_error=True)
        dns = C.WinDLL("dnsapi", use_last_error=True)
        self._list = _function(api, "GetAdaptersAddresses", U32, U32, U32, P, P, C.POINTER(U32))
        self._nearest = _function(api, "GetBestInterfaceEx", U32, P, C.POINTER(U32))
        self._best = _function(api, "GetBestRoute2", U32, P, U32, P, P, U32, P, P)
        self._resolve = _function(api, "ResolveIpNetEntry2", U32, P, P)
        self._neighbors = _function(api, "GetIpNetTable2", U32, U16, C.POINTER(P))
        self._routes = _function(api, "GetIpForwardTable2", U32, U16, C.POINTER(P))
        self._free_table = _function(api, "FreeMibTable", None, P)
        self._entry = _function(api, "GetIfEntry2", U32, P)
        self._icmp_open = _function(api, "IcmpCreateFile", P)
        self._icmp6_open = _function(api, "Icmp6CreateFile", P)
        self._icmp_close = _function(api, "IcmpCloseHandle", C.c_int32, P)
        self._icmp = _function(api, "IcmpSendEcho2Ex", U32, P, P, P, P, U32, U32, P, U16, P, P, U32, U32)
        self._icmp6 = _function(api, "Icmp6SendEcho2", U32, P, P, P, P, P, P, P, U16, P, P, U32, U32)
        self._query = _function(dns, "DnsQuery_W", C.c_int32, C.c_wchar_p, U16, U32, P, C.POINTER(P), P)
        self._free = _function(dns, "DnsFree", None, P, C.c_int)

    # Tables ---------------------------------------------------------------

    def interfaces(self) -> tuple[Interface, ...]:
        size = U32(15 * 1024)
        for _ in range(4):
            buf = C.create_string_buffer(size.value)
            # Every family, without anycast and multicast records, with gateways.
            code = self._list(0, 0x02 | 0x04 | 0x80, None, buf, ptr(size))
            if code == 232:  # ERROR_NO_DATA
                return ()
            if code == 111:  # ERROR_BUFFER_OVERFLOW, also during a configuration change
                continue
            if code:
                raise _error(code)
            return self._read_interfaces(buf)
        raise OSError("The list of network interfaces changes too quickly.")

    @staticmethod
    def _read_interfaces(buf) -> tuple[Interface, ...]:
        found = []
        for row in _nodes(C.addressof(buf), AdapterRow):
            if row.length < AdapterRow.network_guid.offset + 16 or not row.guid:
                continue
            addresses = []
            for item in _nodes(row.unicast, Unicast):
                ip = item.socket.ip()
                # Only addresses that passed duplicate address detection.
                if ip is None or item.length <= Unicast.prefix.offset or item.dad != 4:
                    continue
                if item.prefix <= (32 if ip.version == 4 else 128):
                    kind = IPv4Interface if ip.version == 4 else IPv6Interface
                    addresses.append(kind((ip, item.prefix)))

            def listed(pointer):
                return tuple(dict.fromkeys(ip for node in _nodes(pointer, AddressNode)
                                           if (ip := node.socket.ip()) is not None))
            description = row.description or ""
            speed = row.tx_speed if 0 < row.tx_speed < 1 << 62 else 0
            found.append(Interface(
                index=row.index or row.ipv6_index, name=row.name or description, label=row.name or description,
                kind=_kind(row.kind, description + " " + (row.name or "")), mac=_mac(row.physical, row.mac_len),
                addresses=tuple(sorted(addresses, key=lambda a: (a.version, int(a.ip)))),
                gateways=listed(row.gateway), dns=listed(row.dns), mtu=row.mtu if row.mtu < 1 << 31 else 0,
                speed_mbps=speed // 1_000_000 or None, up=row.status == 1,
                guid=row.guid.decode("ascii", "replace"),
                network_id=str(UUID(bytes_le=bytes(row.network_guid))), native=row.luid))
        return tuple(sorted(found, key=lambda i: (not i.up, i.kind == "loopback", not i.gateways,
                                                  i.name.casefold())))

    def _table(self, function, row_type):
        table = P()
        code = function(0, ptr(table))
        if code == 1168:  # ERROR_NOT_FOUND
            return
        if code:
            raise _error(code)
        try:
            count = C.cast(table, C.POINTER(U32)).contents.value
            # Rows contain 64-bit members, so the array starts at offset 8.
            yield from (row_type * count).from_address((table.value or 0) + 8)
        finally:
            self._free_table(table)

    def neighbors(self) -> tuple[Neighbor, ...]:
        found = []
        for row in self._table(self._neighbors, NeighborRow):
            ip = row.address.ip
            if ip is None or ip.is_multicast or ip.is_unspecified or row.state >= len(_NEIGHBOR_STATES):
                continue
            mac = _mac(row.physical, row.mac_len)
            if mac is None and row.state not in (0, 1):
                continue
            state = "failed" if row.flags & 2 else _NEIGHBOR_STATES[row.state]
            found.append(Neighbor(ip, mac, row.index, state, bool(row.flags & 1)))
        return tuple(found)

    def routes(self) -> tuple[Route, ...]:
        found = [r for row in self._table(self._routes, RouteRow) if not row.loopback and (r := row.route())
                 and not r.network.is_multicast and str(r.network) != "255.255.255.255/32"]
        return tuple(sorted(found, key=lambda r: (r.network.version, -r.network.prefixlen, r.metric)))

    def route_to(self, ip: IP, interface: Interface | None = None) -> Route | None:
        row, best = RouteRow(), Inet()
        source = source_for(interface, ip) if interface else None
        if interface and source is None:
            return None
        src = Inet.from_ip(source, interface.index) if interface and source else None
        index = U32(interface.index if interface else 0)
        dst = Inet.from_ip(ip, index.value)
        luid = U64(interface.native) if interface else None
        # GetBestRoute2 only answers for the interface that it is given.
        code = 0 if interface else self._nearest(ptr(dst), ptr(index))
        code = code or self._best(ptr(luid) if luid is not None else None, index.value,
                                  ptr(src) if src is not None else None, ptr(dst), 0, ptr(row), ptr(best))
        if code in _NO_ROUTE:
            return None
        if code:
            raise _error(code)
        if interface and (row.luid != interface.native or row.index != interface.index or best.ip != source):
            return None
        return row.route(best.ip)

    def dns_servers(self) -> tuple[IP, ...]:
        return tuple(dict.fromkeys(s for i in self.interfaces() if i.up for s in i.dns
                                   # Site-local placeholders Windows lists when IPv6 has no server.
                                   if not str(s).startswith("fec0:")))

    def counters(self, interface: Interface) -> Counters | None:
        row = InterfaceRow()
        row.luid = interface.native
        if self._entry(ptr(row)):
            return None
        return Counters(row.in_octets, row.out_octets, row.in_errors, row.out_errors,
                        row.in_discards, row.out_discards)

    # Active requests ------------------------------------------------------

    @property
    def resolves_directly(self) -> bool:
        return True

    def multicast_echo(self, interface: Interface, timeout_ms: int) -> tuple[IP, ...]:
        """Not offered by the ICMP functions of Windows. The neighbour table is used instead."""
        return ()

    def resolve(self, interface: Interface, ip: IP, timeout_ms: int) -> tuple[str, ...]:
        source = source_for(interface, ip)
        if source is None:
            return ()
        row = NeighborRow()
        row.address = Inet.from_ip(ip, interface.index)
        row.luid, row.index = interface.native, interface.index
        src = Inet.from_ip(source, interface.index)
        code = self._resolve(ptr(row), ptr(src))  # Windows controls this delay.
        # Not 1168, which means that the interface disappeared: nobody was asked.
        if code in (67, 11010, 121, 1231, 1232):
            return ()
        if code:
            raise _error(code)
        mac = _mac(row.physical, row.mac_len)
        return (mac,) if mac else ()

    def echo(self, ip: IP, timeout_ms: int, *, interface: Interface | None = None, ttl: int = 64,
             size: int = 32, dont_fragment: bool = False) -> Echo | None:
        v4 = ip.version == 4
        handle = self._icmp_open() if v4 else self._icmp6_open()
        if not handle or handle == P(-1).value:
            raise _error(C.get_last_error())
        # IP_OPTION_INFORMATION: TTL, TOS, flags (2 = do not fragment), no options.
        options = C.create_string_buffer(16)
        options[0], options[2] = bytes([ttl]), b"\x02" if dont_fragment else b"\0"
        reply = C.create_string_buffer(256 + size)
        data = C.create_string_buffer((b"RUX-NETMAP" * (size // 10 + 1))[:size], max(size, 1))
        source = source_for(interface, ip) if interface else None
        try:
            if v4:
                count = self._icmp(handle, None, None, None,
                                   int.from_bytes(source.packed, "little") if source else 0,
                                   int.from_bytes(ip.packed, "little"), data, size, options,
                                   reply, len(reply), timeout_ms)
            else:
                zone = interface.index if interface else 0
                src = Inet.from_ip(source, zone) if source else Inet.from_ip(IPv6Address(0))
                count = self._icmp6(handle, None, None, None, ptr(src), ptr(Inet.from_ip(ip, zone)),
                                    data, size, options, reply, len(reply), timeout_ms)
            if not count:
                code = C.get_last_error()
                if code in _NO_ANSWER:
                    return Echo("unreachable", ip, 0.0) if code in (11002, 11003) else None
                if code == 11009:
                    return Echo("too-big", ip, 0.0, mtu=interface.mtu if interface else None)
                raise _error(code)
            return self._read_reply(reply, ip)
        finally:
            self._icmp_close(handle)

    @staticmethod
    def _read_reply(reply, target: IP) -> Echo | None:
        if target.version == 4:
            source: IP = IPv4Address(reply.raw[:4])
            status, elapsed = U32.from_buffer(reply, 4).value, U32.from_buffer(reply, 8).value
            # The data pointer tells which of the two documented layouts the system used.
            base = C.addressof(reply)
            native = base <= U64.from_buffer(reply, 16).value < base + len(reply)
            ttl = reply.raw[24 if native else 20] or None
        else:
            source = IPv6Address(reply.raw[6:22])  # IPV6_ADDRESS_EX is packed: port, flow, address.
            status, elapsed, ttl = U32.from_buffer(reply, 28).value, U32.from_buffer(reply, 32).value, None
        if status == 0:
            return Echo("reply", source, float(elapsed), ttl) if source == target else None
        kind = {11013: "expired", 11009: "too-big"}.get(status)
        if kind is None and status in (11002, 11003, 11004, 11005):
            kind = "unreachable"
        return Echo(kind, source, float(elapsed)) if kind else None

    def cached_name(self, ip: IP) -> str | None:
        records = P()
        # DNS_QUERY_NO_WIRE_QUERY: restrict this call to the local cache.
        code = self._query(ip.reverse_pointer + ".", 12, 0x10, None, ptr(records), None)
        try:
            if code in (9003, 9501, 9701):
                return None
            if code:
                raise _error(code)
            for item in _nodes(records.value, DnsRecord):
                if item.kind == 12 and item.ptr_name:
                    return item.ptr_name.rstrip(".")
            return None
        finally:
            if records:
                self._free(records, 1)  # DnsFreeRecordList


def _kind(if_type: int, text: str) -> str:
    text = text.casefold()
    if if_type == 24:
        return "loopback"
    if if_type in (131, 23) or any(word in text for word in _TUNNEL_NAMES):
        return "tunnel"
    if any(word in text for word in _VIRTUAL_NAMES):
        return "virtual"
    return {6: "ethernet", 161: "ethernet", 71: "wifi", 53: "virtual"}.get(if_type, "other")
