"""Builder of synthetic frames and capture files. No frame of a real network is used."""
from __future__ import annotations

import base64
import struct
from io import BytesIO
from ipaddress import ip_address
from itertools import count
from pathlib import Path

from certificates import RSA
from ruxnetmap.capture.files import ETHERNET, SECOND, Capture
from ruxnetmap.net import dnswire

START = 1_790_000_000 * SECOND            # 21 September 2026
PC, SERVER, ROUTER, REMOTE = "192.168.42.20", "192.168.42.10", "192.168.42.1", "203.0.113.80"
EVERYONE = "ff:ff:ff:ff:ff:ff"
CERTIFICATE = base64.b64decode(RSA)       # for web-01.lab.test and intranet.lab.test


def raw_mac(text: str) -> bytes:
    return bytes.fromhex(text.replace(":", ""))


def raw_ip(text: str) -> bytes:
    return ip_address(text).packed


def card(ip: str) -> str:
    """Hardware address of a device of the local link. Everything else arrives by the router."""
    address = ip_address(ip)
    if address.is_multicast and address.version == 6:
        return "33:33:" + address.packed[-4:].hex(":")
    if address.is_multicast:
        return "01:00:5e:" + address.packed[-3:].hex(":")
    if ip.endswith(".255"):
        return EVERYONE
    if address.version == 4 and not ip.startswith("192.168.42."):
        return card(ROUTER)
    return "00:50:56:" + address.packed[-3:].hex(":")


# Frames

def ethernet(kind: int, content: bytes, source: str, target: str, vlans: tuple[int, ...] = ()) -> bytes:
    tags = b"".join(struct.pack("!HH", 0x88A8 if i == 0 and len(vlans) > 1 else 0x8100, v) for i,
                    v in enumerate(vlans))
    return raw_mac(target) + raw_mac(source) + tags + struct.pack("!H", kind) + content


def logical_link(content: bytes, source: str, target: str) -> bytes:
    """IEEE 802.2: the length takes the place of the protocol."""
    return raw_mac(target) + raw_mac(source) + struct.pack("!H", len(content)) + content


def checksum(data: bytes) -> int:
    data += b"\0" * (len(data) % 2)
    total = sum(struct.unpack(f"!{len(data) // 2}H", data))
    total = (total & 0xFFFF) + (total >> 16)
    return ~((total & 0xFFFF) + (total >> 16)) & 0xFFFF


def ipv4(content: bytes, source: str, target: str, proto: int, *, ttl: int = 64, ident: int = 0, piece: int = 0,
         options: bytes = b"", total: int | None = None) -> bytes:
    size = 20 + len(options)
    head = struct.pack("!BBHHHBBH4s4s", 0x40 | size // 4, 0, size + len(content) if total is None else total, ident,
                       piece, ttl, proto, 0, raw_ip(source), raw_ip(target)) + options
    return head[:10] + struct.pack("!H", checksum(head)) + head[12:] + content


def ipv6(content: bytes, source: str, target: str, proto: int, *, ttl: int = 64, ident: int = 0) -> bytes:
    """`ident` is only accepted to build both versions in the same way: this header has none."""
    return struct.pack("!IHBB", 6 << 28, len(content), proto, ttl) + raw_ip(source) + raw_ip(target) + content


def packet(content: bytes, source: str, target: str, proto: int, *, vlans: tuple[int, ...] = (),
           source_mac: str = "",
           target_mac: str = "", **options) -> bytes:
    build, kind = (ipv4, 0x0800) if ip_address(source).version == 4 else (ipv6, 0x86DD)
    return ethernet(kind, build(content, source, target, proto, **options), source_mac or card(source),
                    target_mac or card(target), vlans)


FLAGS = {"F": 1, "S": 2, "R": 4, "P": 8, "A": 16}


def tcp(source_port: int, target_port: int, flags: str = "A", seq: int = 0, ack: int = 0, data: bytes = b"",
        window: int = 64240, options: bytes = b"") -> bytes:
    bits = sum(FLAGS[f] for f in flags) | (5 + len(options) // 4) << 12
    return struct.pack("!HHIIHHHH", source_port, target_port, seq & 0xFFFFFFFF, ack & 0xFFFFFFFF, bits, window, 0,
                       0) + options + data


def udp(source_port: int, target_port: int, data: bytes) -> bytes:
    return struct.pack("!HHHH", source_port, target_port, 8 + len(data), checksum(data)) + data


def datagram(source: str, source_port: int, target: str, target_port: int, data: bytes, **options) -> bytes:
    return packet(udp(source_port, target_port, data), source, target, 17, **options)


def icmp(kind: int, code: int, rest: bytes = bytes(4), data: bytes = b"") -> bytes:
    return struct.pack("!BBH", kind, code, 0) + rest + data


def arp(operation: int, mac: str, ip: str, asked: str, asked_mac: str = "00:00:00:00:00:00") -> bytes:
    content = struct.pack("!HHBBH", 1, 0x0800, 6, 4, operation) + raw_mac(mac) + raw_ip(ip) + raw_mac(asked_mac) \
        + raw_ip(asked)
    return ethernet(0x0806, content.ljust(46, b"\0"), mac, EVERYONE if operation == 1 else asked_mac)


# Names

def dns_name(text: str) -> bytes:
    return dnswire.encode_name(text)


def record(name: str, kind: int, value: bytes, ttl: int = 60) -> bytes:
    return dns_name(name) + struct.pack("!HHIH", kind, 1, ttl, len(value)) + value


def dns_answer(name: str, kind: int, ident: int, records: tuple[bytes, ...] = (), code: int = 0) -> bytes:
    return (struct.pack("!6H", ident, 0x8180 | code, 1, len(records), 0, 0) + dns_name(name)
            + struct.pack("!HH", kind, 1) + b"".join(records))


def announcement(*records: bytes) -> bytes:
    """Multicast DNS answer."""
    return struct.pack("!6H", 0, 0x8400, 0, len(records), 0, 0) + b"".join(records)


def texts(**values: str) -> bytes:
    return b"".join(bytes([len(k) + len(v) + 1]) + f"{k}={v}".encode() for k, v in values.items())


def netbios_name(name: str, suffix: int) -> bytes:
    padded = name.encode().ljust(15) + bytes([suffix])
    return b"\x20" + b"".join(bytes([65 + (b >> 4), 65 + (b & 15)]) for b in padded) + b"\0"


def netbios_registration(name: str, ip: str, suffix: int = 0, group: bool = False) -> bytes:
    return (struct.pack("!6H", 9, 0x2910, 1, 0, 0, 1) + netbios_name(name, suffix) + struct.pack("!HH", 0x20, 1)
            + b"\xc0\x0c" + struct.pack("!HHIHH", 0x20, 1, 300000, 6, 0x8000 if group else 0) + raw_ip(ip))


# DHCP

OPTIONS = {"mask": 1, "gateway": 3, "dns": 6, "hostname": 12, "domain": 15, "requested": 50, "lease": 51,
           "server": 54, "vendor": 60}


def dhcp(kind: int, mac: str, *, reply: bool = False, offered: str = "0.0.0.0", relay: str = "0.0.0.0",
         **options) -> bytes:
    out = bytes([53, 1, kind])
    for name, value in options.items():
        raw = value.encode() if name in ("hostname", "domain", "vendor") else \
            value.to_bytes(4) if name == "lease" else raw_ip(value)
        out += bytes([OPTIONS[name], len(raw)]) + raw
    head = struct.pack("!BBBBIHH", 2 if reply else 1, 1, 6, 0, 0x1234, 0, 0x8000)
    return (head + bytes(4) + raw_ip(offered) + bytes(4) + raw_ip(relay) + raw_mac(mac).ljust(16, b"\0")
            + bytes(192) + b"\x63\x82\x53\x63" + out + b"\xff")


# Switches

def tlv(kind: int, value: bytes) -> bytes:
    return struct.pack("!H", kind << 9 | len(value)) + value


def lldp(chassis: str, port: str, *, name: str = "", system: str = "", address: str = "", capabilities: int = 0x14,
         vlan: int = 0, extra: bytes = b"", source: str = "") -> bytes:
    content = tlv(1, b"\4" + raw_mac(chassis)) + tlv(2, b"\5" + port.encode()) + tlv(3, struct.pack("!H", 120))
    content += tlv(4, f"Port {port}".encode()) + tlv(5, name.encode()) + tlv(6, system.encode())
    content += tlv(7, struct.pack("!HH", capabilities, capabilities))
    if address:
        raw = raw_ip(address)
        content += tlv(8, bytes([len(raw) + 1, 1 if len(raw) == 4 else 2]) + raw + b"\2" + bytes(4) + b"\0")
    if vlan:
        content += tlv(127, b"\0\x80\xc2\1" + struct.pack("!H", vlan))
    return ethernet(0x88CC, content + extra + tlv(0, b""), source or chassis, "01:80:c2:00:00:0e")


def cdp(name: str, port: str, *, platform: str = "", system: str = "", address: str = "", vlan: int = 0,
        source: str = "00:1c:58:00:00:01") -> bytes:
    def part(kind: int, value: bytes) -> bytes:
        return struct.pack("!HH", kind, 4 + len(value)) + value

    content = b"\2\xb4\0\0" + part(1, name.encode()) + part(3, port.encode()) + part(4, struct.pack("!I", 0x28))
    content += part(5, system.encode()) + part(6, platform.encode())
    if address:
        content += part(2, struct.pack("!IBBBH", 1, 1, 1, 0xCC, 4) + raw_ip(address))
    if vlan:
        content += part(10, struct.pack("!H", vlan))
    return logical_link(b"\xaa\xaa\3\0\0\x0c\x20\0" + content, source, "01:00:0c:cc:cc:cc")


def stp(root: str, bridge: str, *, change: bool = False, priority: int = 32768, version: int = 2) -> bytes:
    content = b"\x42\x42\3" + struct.pack("!HBBBH6sIH6sHHHHH", 0, version, 2 if version else 0, int(change),
                                          priority,
                                          raw_mac(root), 4, 32768, raw_mac(bridge), 0x8001, 0, 5120, 512, 3840)
    return logical_link(content.ljust(46, b"\0"), bridge, "01:80:c2:00:00:00")


# TLS

def _extension(kind: int, value: bytes) -> bytes:
    return struct.pack("!HH", kind, len(value)) + value


def tls_record(kind: int, body: bytes, version: int = 0x0303) -> bytes:
    content = bytes([kind]) + len(body).to_bytes(3) + body
    return struct.pack("!BHH", 22, version, len(content)) + content


def client_hello(name: str = "", versions: tuple[int, ...] = (0x0304, 0x0303), protocols: tuple[str, ...] = (),
                 filler: int = 0) -> bytes:
    """`filler` makes the message as long as the ones with post-quantum keys, which need two segments."""
    extensions = _extension(0x0A0A, bytes(filler)) if filler else b""
    if protocols:
        listed = b"".join(bytes([len(p)]) + p.encode() for p in protocols)
        extensions += _extension(16, struct.pack("!H", len(listed)) + listed)
    if 0x0304 in versions:
        extensions += _extension(43, bytes([2 * len(versions)]) + b"".join(v.to_bytes(2) for v in versions))
    if name:
        extensions += _extension(0, struct.pack("!HBH", len(name) + 3, 0, len(name)) + name.encode())
    body = struct.pack("!H", min(max(versions), 0x0303)) + bytes(32) + b"\0" + b"\0\4\x13\1\xc0\x2f" + b"\1\0"
    return tls_record(1, body + struct.pack("!H", len(extensions)) + extensions, 0x0301)


def server_hello(version: int = 0x0303, protocol: str = "") -> bytes:
    extensions = _extension(43, b"\3\4") if version == 0x0304 else b""
    if protocol:
        extensions += _extension(16, struct.pack("!HB", len(protocol) + 1, len(protocol)) + protocol.encode())
    body = struct.pack("!H", min(version, 0x0303)) + bytes(32) + b"\0" + b"\xc0\x2f" + b"\0"
    return tls_record(2, body + struct.pack("!H", len(extensions)) + extensions)


def certificate(der: bytes = CERTIFICATE) -> bytes:
    chain = len(der).to_bytes(3) + der
    return tls_record(11, len(chain).to_bytes(3) + chain)


# Exchanges

class Tape:
    """Packets in their order, with their dates in nanoseconds."""

    def __init__(self, start: int = START):
        self.now = start
        self.packets: list[tuple[int, int, int, bytes]] = []
        self._ident = count(1)

    def wait(self, milliseconds: float) -> Tape:
        self.now += int(milliseconds * 1_000_000)
        return self

    def add(self, *frames: bytes, after: float = 0.1) -> Tape:
        """Each frame comes `after` milliseconds after the previous one."""
        for frame in frames:
            self.packets.append((self.now, 0, len(frame), frame))
            self.wait(after)
        return self

    def cut(self, size: int) -> Tape:
        """What a capture keeps when it only takes the beginning of the packets."""
        self.packets = [(t, i, n, data[:size]) for t, i, n, data in self.packets]
        return self

    @property
    def ident(self) -> int:
        return next(self._ident) & 0xFFFF

    def capture(self) -> Capture:
        return Capture(BytesIO(pcap(self.packets)), "synthetic.pcap")

    def save(self, path: Path) -> Path:
        path.write_bytes(pcap(self.packets))
        return path


class Session:
    """One TCP connection written on a tape, one segment after the other."""

    def __init__(self, tape: Tape, client: str = PC, server: str = SERVER, port: int = 443,
                 client_port: int = 50000,
                 trip: float = 1.0, **options):
        self.tape, self.trip, self.options = tape, trip, options
        self.ends = {"client": (client, client_port), "server": (server, port)}
        self.next = {"client": 1000, "server": 9_000_000}

    def segment(self, side: str, flags: str = "A", data: bytes = b"", *, seq: int | None = None,
                window: int = 64240,
                after: float = 0.05, ident: int | None = None) -> bytes:
        other = "server" if side == "client" else "client"
        (source, source_port), (target, target_port) = self.ends[side], self.ends[other]
        number = self.next[side] if seq is None else seq
        content = tcp(source_port, target_port, flags, number, self.next[other] if "A" in flags else 0, data,
                      window)
        frame = packet(content, source, target, 6, ident=self.tape.ident if ident is None else ident,
                       **self.options)
        self.tape.add(frame, after=after)
        if seq is None:
            self.next[side] += len(data) + ("S" in flags) + ("F" in flags)
        return frame

    def open(self) -> Session:
        self.segment("client", "S", after=self.trip)
        self.segment("server", "SA")
        self.segment("client")
        return self

    def send(self, side: str, data: bytes, size: int = 1448) -> Session:
        """Data cut in segments, and one acknowledgement for all of them."""
        for start in range(0, len(data), size):
            self.segment(side, "PA", data[start:start + size])
        self.segment("server" if side == "client" else "client")
        return self

    def close(self) -> Session:
        self.segment("client", "FA")
        self.segment("server", "FA")
        self.segment("client")
        return self


# Files

def pcap(packets, *, order: str = "<", nanoseconds: bool = True, link: int = ETHERNET, snap: int = 262144) -> bytes:
    unit = 1 if nanoseconds else 1000
    out = [struct.pack(order + "IHHiIII", 0xA1B23C4D if nanoseconds else 0xA1B2C3D4, 2, 4, 0, 0, snap, link)]
    for time, _, length, data in packets:
        out += [struct.pack(order + "IIII", time // SECOND, time % SECOND // unit, len(data), length), data]
    return b"".join(out)


def option(code: int, value: bytes, order: str = "<") -> bytes:
    return struct.pack(order + "HH", code, len(value)) + value + bytes(-len(value) % 4)


def block(kind: int, body: bytes, order: str = "<") -> bytes:
    body += bytes(-len(body) % 4)
    size = struct.pack(order + "I", len(body) + 12)
    return struct.pack(order + "I", kind) + size + body + size


def section(order: str = "<", *options: bytes, version: tuple[int, int] = (1, 0)) -> bytes:
    return block(0x0A0D0D0A, struct.pack(order + "IHHq", 0x1A2B3C4D, *version, -1) + b"".join(options), order)


def interface(link: int = ETHERNET, order: str = "<", *options: bytes, snap: int = 0) -> bytes:
    return block(1, struct.pack(order + "HHI", link, 0, snap) + b"".join(options), order)


def enhanced(ticks: int, data: bytes, order: str = "<", *, number: int = 0, length: int | None = None) -> bytes:
    return block(6, struct.pack(order + "IIIII", number, ticks >> 32, ticks & 0xFFFFFFFF, len(data),
                                len(data) if length is None else length) + data, order)


def simple(data: bytes, order: str = "<", *, length: int | None = None) -> bytes:
    return block(3, struct.pack(order + "I", len(data) if length is None else length) + data, order)


def obsolete(ticks: int, data: bytes, order: str = "<", *, number: int = 0) -> bytes:
    return block(2, struct.pack(order + "HHIIII", number, 0, ticks >> 32, ticks & 0xFFFFFFFF, len(data), len(data))
                 + data, order)


def statistics(lost: int, order: str = "<", *, number: int = 0) -> bytes:
    return block(5, struct.pack(order + "III", number, 0, 0) + option(5, struct.pack(order + "Q", lost), order),
                 order)


def pcapng(packets, order: str = "<") -> bytes:
    return section(order) + interface(ETHERNET, order, option(9, b"\x09", order)) + b"".join(
        enhanced(time, data, order, length=length) for time, _, length, data in packets)
