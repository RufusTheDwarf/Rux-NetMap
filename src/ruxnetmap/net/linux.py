"""Linux adapter: netlink tables, ICMP datagram sockets and optional raw ARP.

No external command is needed. Reading interfaces, routes and neighbours works
without privileges. Raw ARP is used only when the process owns CAP_NET_RAW.
"""
from __future__ import annotations

import errno
import os
import select
import socket
import struct
import threading
import time
from collections.abc import Iterator
from ipaddress import IPv4Network, IPv6Network, ip_address, ip_interface
from pathlib import Path

from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP
from ruxnetmap.net.base import Counters, Echo, Interface, Neighbor, Route
from ruxnetmap.net.sockets import attach, endpoint, family, source_for

_GETLINK, _GETADDR, _GETROUTE, _GETNEIGH = 18, 22, 26, 30
_REQUEST, _DUMP = 0x1, 0x300
_ERROR, _DONE = 2, 3
_STATES = {0x01: "incomplete", 0x02: "reachable", 0x04: "stale", 0x08: "delay", 0x10: "probe",
           0x20: "failed", 0x40: "permanent", 0x80: "permanent"}
_TUNNELS = {"tun", "wireguard", "ppp", "sit", "gre", "ipip", "vti", "xfrm", "ip6tnl"}
_SYS = Path("/sys/class/net")
_RECVERR = {4: (socket.IPPROTO_IP, 11), 6: (socket.IPPROTO_IPV6, 25)}


def _attributes(data: bytes) -> dict[int, bytes]:
    found: dict[int, bytes] = {}
    offset = 0
    while offset + 4 <= len(data):
        size, kind = struct.unpack_from("=HH", data, offset)
        if size < 4 or offset + size > len(data):
            break
        found[kind & 0x3FFF] = data[offset + 4:offset + size]
        offset += (size + 3) & ~3
    return found


def _attribute(kind: int, value: bytes) -> bytes:
    size = 4 + len(value)
    return struct.pack("=HH", size, kind) + value + bytes(-size % 4)


def _netlink(kind: int, body: bytes, dump: bool = True) -> Iterator[bytes]:
    """Send one rtnetlink request and yield the body of each answer."""
    with socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, 0) as sock:
        sock.settimeout(3)
        sock.bind((0, 0))
        flags = _REQUEST | (_DUMP if dump else 0)
        sock.send(struct.pack("=IHHII", 16 + len(body), kind, flags, 1, 0) + body)
        while True:
            packet = sock.recv(1 << 18)
            offset = 0
            while offset + 16 <= len(packet):
                size, answer, _, _, _ = struct.unpack_from("=IHHII", packet, offset)
                if size < 16 or offset + size > len(packet):
                    return
                payload = packet[offset + 16:offset + size]
                if answer == _DONE:
                    return
                if answer == _ERROR:
                    code = -struct.unpack_from("=i", payload)[0]
                    if code:
                        raise OSError(code, os.strerror(code))
                    return
                yield payload
                offset += (size + 3) & ~3
            if not dump:
                return


class LinuxNet:
    platform = "linux"

    def __init__(self) -> None:
        self._raw_arp: bool | None = None
        self._icmp_kind: dict[int, int | None] = {}
        self._lock = threading.Lock()

    def interfaces(self) -> tuple[Interface, ...]:
        addresses: dict[int, list] = {}
        for body in _netlink(_GETADDR, bytes(8)):
            _, prefix, _, _, index = struct.unpack_from("=BBBBI", body)
            attributes = _attributes(body[8:])
            # IFA_LOCAL is the interface address on point-to-point links.
            raw = attributes.get(2) or attributes.get(1)
            if raw:
                addresses.setdefault(index, []).append(ip_interface(f"{ip_address(raw)}/{prefix}"))
        gateways: dict[int, list[IP]] = {}
        for route in self.routes():
            if route.network.prefixlen == 0 and route.gateway is not None:
                gateways.setdefault(route.interface, []).append(route.gateway)
        dns = self.dns_servers()
        found = []
        for body in _netlink(_GETLINK, bytes(16)):
            _, _, hardware, index, flags, _ = struct.unpack_from("=BBHiII", body)
            attributes = _attributes(body[16:])
            name = attributes.get(3, b"").rstrip(b"\0").decode("utf-8", "replace")
            state = attributes.get(16, b"\0")[0]
            up = bool(flags & 1) and (state == 6 or (state == 0 and bool(flags & 0x40)))
            mtu = struct.unpack("=I", attributes[4])[0] if 4 in attributes else 0
            mac = parse_mac(attributes.get(1)) if hardware == 1 else None
            nested = _attributes(attributes.get(18, b""))
            driver = nested.get(1, b"").rstrip(b"\0").decode("ascii", "replace")
            found.append(Interface(
                index=index, name=name, kind=self._kind(name, hardware, driver), mac=mac,
                addresses=tuple(sorted(addresses.get(index, []), key=lambda a: (a.version, int(a.ip)))),
                gateways=tuple(dict.fromkeys(gateways.get(index, []))),
                dns=dns if index in gateways else (), mtu=mtu, speed_mbps=self._speed(name), up=up))
        return tuple(sorted(found, key=lambda i: (not i.up, i.kind == "loopback", not i.gateways, i.name)))

    @staticmethod
    def _kind(name: str, hardware: int, driver: str) -> str:
        if hardware == 772:
            return "loopback"
        if driver in _TUNNELS or hardware in (65534, 512, 776, 778, 768):
            return "tunnel"
        if (_SYS / name / "wireless").exists() or (_SYS / name / "phy80211").exists():
            return "wifi"
        if driver and driver != "vlan":
            return "virtual"
        return "ethernet" if hardware == 1 else "other"

    @staticmethod
    def _speed(name: str) -> int | None:
        try:
            speed = int((_SYS / name / "speed").read_text())
        except (OSError, ValueError):
            return None
        return speed if speed > 0 else None

    def neighbors(self) -> tuple[Neighbor, ...]:
        found = []
        for body in _netlink(_GETNEIGH, bytes(12)):
            kind, index, state, flags, _ = struct.unpack_from("=B3xiHBB", body)
            attributes = _attributes(body[12:])
            if kind not in (socket.AF_INET, socket.AF_INET6) or 1 not in attributes or state == 0x40:
                continue
            ip = ip_address(attributes[1])
            if ip.is_multicast:
                continue
            found.append(Neighbor(ip, parse_mac(attributes.get(2)), index,
                                  _STATES.get(state, "stale"), bool(flags & 0x80)))
        return tuple(found)

    def routes(self) -> tuple[Route, ...]:
        found = []
        for body in _netlink(_GETROUTE, bytes(12)):
            if route := self._route(body):
                found.append(route)
        return tuple(sorted(found, key=lambda r: (r.network.version, -r.network.prefixlen, r.metric)))

    @staticmethod
    def _route(body: bytes, *, lookup: bool = False) -> Route | None:
        kind, length, _, _, table, _, _, route_type, _ = struct.unpack_from("=BBBBBBBBI", body)
        attributes = _attributes(body[12:])
        table = struct.unpack("=I", attributes[15])[0] if 15 in attributes else table
        if kind not in (socket.AF_INET, socket.AF_INET6) or 4 not in attributes:
            return None
        if not lookup and (table != 254 or route_type != 1):
            return None  # Keep unicast routes of the main table.
        if lookup and route_type not in (1, 2):
            return None
        width = 4 if kind == socket.AF_INET else 16
        network = IPv4Network if width == 4 else IPv6Network
        return Route(network((int.from_bytes(attributes.get(1, bytes(width))), length)),
                     ip_address(attributes[5]) if 5 in attributes else None,
                     struct.unpack("=i", attributes[4])[0],
                     ip_address(attributes[7]) if 7 in attributes else None,
                     struct.unpack("=I", attributes[6])[0] if 6 in attributes else 0)

    def route_to(self, ip: IP, interface: Interface | None = None) -> Route | None:
        if interface is not None:
            # A lookup constrained by RTA_OIF invents an on-link route when none exists,
            # so the longest prefix is searched in the table of the interface instead.
            matches = [r for r in self.routes() if r.interface == interface.index
                       and r.network.version == ip.version and ip in r.network]
            return max(matches, key=lambda r: (r.network.prefixlen, -r.metric), default=None)
        width = 32 if ip.version == 4 else 128
        body = struct.pack("=BBBBBBBBI", family(ip), width, 0, 0, 0, 0, 0, 0, 0) + _attribute(1, ip.packed)
        try:
            for answer in _netlink(_GETROUTE, body, dump=False):
                return self._route(answer, lookup=True)
        except OSError as exc:
            if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EINVAL, errno.EACCES):
                return None
            raise
        return None

    def dns_servers(self) -> tuple[IP, ...]:
        servers: list[IP] = []
        for path in ("/run/systemd/resolve/resolv.conf", "/etc/resolv.conf"):
            try:
                lines = Path(path).read_text("utf-8", "replace").splitlines()
            except OSError:
                continue
            for line in lines:
                parts = line.split()
                if len(parts) >= 2 and parts[0] == "nameserver":
                    try:
                        servers.append(ip_address(parts[1].split("%")[0]))
                    except ValueError:
                        continue
            if servers:
                break  # The systemd file lists the real servers behind the local stub.
        return tuple(dict.fromkeys(servers))

    def cached_name(self, ip: IP) -> str | None:
        return None

    def counters(self, interface: Interface) -> Counters | None:
        folder = _SYS / interface.name / "statistics"

        def read(name: str) -> int:
            try:
                return int((folder / name).read_text())
            except (OSError, ValueError):
                return 0
        if not folder.is_dir():
            return None
        return Counters(read("rx_bytes"), read("tx_bytes"), read("rx_errors"), read("tx_errors"),
                        read("rx_dropped"), read("tx_dropped"),
                        {k: read(k) for k in ("rx_crc_errors", "collisions", "tx_carrier_errors")})

    # ICMP -----------------------------------------------------------------

    def _icmp_socket(self, version: int) -> tuple[socket.socket, bool]:
        fam = socket.AF_INET if version == 4 else socket.AF_INET6
        proto = socket.IPPROTO_ICMP if version == 4 else socket.IPPROTO_ICMPV6
        if self._icmp_kind.get(version) != socket.SOCK_RAW:
            try:
                sock = socket.socket(fam, socket.SOCK_DGRAM, proto)
                self._icmp_kind[version] = socket.SOCK_DGRAM
                return sock, False
            except PermissionError:
                pass  # net.ipv4.ping_group_range excludes this user.
        sock = socket.socket(fam, socket.SOCK_RAW, proto)
        self._icmp_kind[version] = socket.SOCK_RAW
        return sock, True

    def echo(self, ip: IP, timeout_ms: int, *, interface: Interface | None = None, ttl: int = 64,
             size: int = 32, dont_fragment: bool = False) -> Echo | None:
        v4 = ip.version == 4
        sock, raw = self._icmp_socket(ip.version)
        with sock:
            attach(sock, interface, ip, bind=not raw)
            level = socket.IPPROTO_IP if v4 else socket.IPPROTO_IPV6
            sock.setsockopt(level, socket.IP_TTL if v4 else socket.IPV6_UNICAST_HOPS, ttl)
            sock.setsockopt(level, 12 if v4 else 51, 1)          # IP_RECVTTL, IPV6_RECVHOPLIMIT
            sock.setsockopt(*_RECVERR[ip.version], 1)
            if dont_fragment:
                sock.setsockopt(level, 10 if v4 else 23, 3)      # MTU_DISCOVER = PMTUDISC_PROBE
            ident, sequence = os.getpid() & 0xFFFF, int.from_bytes(os.urandom(2))
            payload = (b"RUX-NETMAP" * (size // 10 + 1))[:size]
            packet = struct.pack("!BBHHH", 8 if v4 else 128, 0, 0, ident, sequence) + payload
            if raw and v4:
                packet = packet[:2] + struct.pack("!H", _checksum(packet)) + packet[4:]
            started = time.perf_counter()
            try:
                sock.sendto(packet, endpoint(ip, 0, interface))
            except OSError as exc:
                if exc.errno == errno.EMSGSIZE:
                    return Echo("too-big", ip, 0.0, mtu=interface.mtu if interface else None)
                if exc.errno in (errno.ENETUNREACH, errno.EHOSTUNREACH, errno.EADDRNOTAVAIL):
                    return None
                raise
            poller = select.poll()
            poller.register(sock, select.POLLIN | select.POLLERR)
            deadline = started + timeout_ms / 1000
            while (left := deadline - time.perf_counter()) > 0:
                events = poller.poll(left * 1000)
                if not events:
                    return None
                elapsed = round((time.perf_counter() - started) * 1000, 3)
                if events[0][1] & select.POLLERR:
                    if (error := self._icmp_error(sock, ip, elapsed)) is not None:
                        return error
                    continue
                try:
                    data, ancillary, _, address = sock.recvmsg(65535, 128)
                except OSError:
                    continue
                if raw and v4:
                    data = data[(data[0] & 15) * 4:]
                if len(data) < 8:
                    continue
                kind, _, _, got_ident, got_sequence = struct.unpack_from("!BBHHH", data)
                if kind != (0 if v4 else 129) or got_sequence != sequence or (raw and got_ident != ident):
                    continue
                source = ip_address(address[0].split("%")[0])
                if source != ip:
                    continue
                hops = next((struct.unpack("=i", v[:4])[0] for lvl, typ, v in ancillary
                             if lvl == level and typ in (2, 52)), None)
                return Echo("reply", source, elapsed, ttl=hops)
        return None

    @staticmethod
    def _icmp_error(sock: socket.socket, target: IP, elapsed: float) -> Echo | None:
        try:
            _, ancillary, _, _ = sock.recvmsg(2048, 512, socket.MSG_ERRQUEUE)
        except OSError:
            return None
        for level, kind, value in ancillary:
            if (level, kind) != _RECVERR[target.version] or len(value) < 16:
                continue
            _, origin, icmp_type, code, _, info, _ = struct.unpack_from("=IBBBBII", value)
            offender = _sockaddr(value[16:]) or target
            v4 = origin == 2
            if origin not in (2, 3):
                return Echo("unreachable", target, elapsed)  # Reported by the local stack.
            if icmp_type == (11 if v4 else 3):
                return Echo("expired", offender, elapsed)
            if (v4 and (icmp_type, code) == (3, 4)) or (not v4 and icmp_type == 2):
                return Echo("too-big", offender, elapsed, mtu=info or None)
            return Echo("unreachable", offender, elapsed)
        return None

    # Link layer -----------------------------------------------------------

    def can_send_arp(self) -> bool:
        if self._raw_arp is None:
            try:
                socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0).close()
                self._raw_arp = True
            except OSError:
                self._raw_arp = False
        return self._raw_arp

    @property
    def resolves_directly(self) -> bool:
        return self.can_send_arp()

    def multicast_echo(self, interface: Interface, timeout_ms: int) -> tuple[IP, ...]:
        if not any(a.version == 6 for a in interface.addresses):
            return ()
        sock, _ = self._icmp_socket(6)
        found: list[IP] = []
        with sock:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, interface.index)
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 1)
            sequence = int.from_bytes(os.urandom(2))
            sock.sendto(struct.pack("!BBHHH", 128, 0, 0, os.getpid() & 0xFFFF, sequence) + b"RUX-NETMAP",
                        ("ff02::1", 0, 0, interface.index))
            deadline = time.monotonic() + timeout_ms / 1000
            while (left := deadline - time.monotonic()) > 0 and len(found) < 4096:
                sock.settimeout(left)
                try:
                    data, address = sock.recvfrom(2048)
                except TimeoutError:
                    break
                if len(data) >= 8 and data[0] == 129 and int.from_bytes(data[6:8]) == sequence:
                    found.append(ip_address(address[0].split("%")[0]))
        return tuple(dict.fromkeys(found))

    def resolve(self, interface: Interface, ip: IP, timeout_ms: int) -> tuple[str, ...]:
        if ip.version == 4 and interface.mac and self.can_send_arp():
            return self._arp(interface, ip, timeout_ms)
        return self._kernel_resolve(interface, ip, timeout_ms)

    def _arp(self, interface: Interface, ip: IP, timeout_ms: int) -> tuple[str, ...]:
        source = source_for(interface, ip)
        if source is None or interface.mac is None:
            return ()
        own = bytes.fromhex(interface.mac.replace(":", ""))
        request = (b"\xff" * 6 + own + b"\x08\x06" + struct.pack("!HHBBH", 1, 0x0800, 6, 4, 1)
                   + own + source.packed + bytes(6) + ip.packed)
        found: list[str] = []
        with socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(0x0806)) as sock:
            sock.bind((interface.name, 0x0806))
            started = time.monotonic()
            sock.send(request.ljust(60, b"\0"))
            deadline, resend = started + timeout_ms / 1000, started + timeout_ms / 2000
            while (now := time.monotonic()) < deadline:
                if resend and now >= resend and not found:
                    sock.send(request.ljust(60, b"\0"))
                    resend = 0.0
                limit = min(deadline, resend) if resend and not found else deadline
                sock.settimeout(max(0.001, limit - now))
                try:
                    frame = sock.recv(256)
                except TimeoutError:
                    continue
                if len(frame) < 42 or frame[20:22] != b"\x00\x02" or frame[28:32] != ip.packed:
                    continue
                mac = parse_mac(frame[22:28])
                if mac and mac not in found:
                    found.append(mac)
                    # A second owner answers almost at once. Do not wait the full delay for it.
                    deadline = min(deadline, time.monotonic() + 0.12)
        return tuple(found)

    def _kernel_resolve(self, interface: Interface, ip: IP, timeout_ms: int) -> tuple[str, ...]:
        """Let the kernel resolve the address, then read the result in its table."""
        with socket.socket(family(ip), socket.SOCK_DGRAM) as sock:
            attach(sock, interface, ip)
            try:
                sock.sendto(b"", endpoint(ip, 9, interface))
            except OSError as exc:
                if exc.errno in (errno.EHOSTUNREACH, errno.ENETUNREACH):
                    return ()
                raise
        deadline = time.monotonic() + timeout_ms / 1000
        while time.monotonic() < deadline:
            time.sleep(0.04)
            entry = next((n for n in self.neighbors() if n.ip == ip and n.interface == interface.index), None)
            if entry is None or entry.state == "failed":
                return ()
            if entry.state in ("reachable", "permanent") and entry.mac:
                return (entry.mac,)
        return ()


def _checksum(data: bytes) -> int:
    if len(data) % 2:
        data += b"\0"
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total >> 16) + (total & 0xFFFF)
    return ~(total + (total >> 16)) & 0xFFFF


def _sockaddr(raw: bytes) -> IP | None:
    if len(raw) < 8:
        return None
    kind = struct.unpack_from("=H", raw)[0]
    if kind == socket.AF_INET:
        return ip_address(raw[4:8])
    if kind == socket.AF_INET6 and len(raw) >= 24:
        return ip_address(raw[8:24])
    return None
