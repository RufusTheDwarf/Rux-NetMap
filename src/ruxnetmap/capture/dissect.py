"""Headers of the packets, and the metadata of the protocols that describe a network.

Metadata only: no function returns a body, a password, a cookie or an authorisation header, and nothing is ever
decrypted. Every length comes from the network. A field that is outside of the packet raises one of UNREADABLE,
which the analysis counts and survives. A name whose end was not captured stays unknown: half of it is another name.
"""
from __future__ import annotations

import re
import struct
from collections.abc import Callable, Iterator
from functools import lru_cache
from ipaddress import ip_address
from typing import NamedTuple

from ruxnetmap.capture import files
from ruxnetmap.capture.model import Neighbour
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.names import netbios_answer
from ruxnetmap.net import dnswire

UNREADABLE = (ValueError, LookupError, struct.error)
IPV4, ARP, IPV6, LLDP, LLC = 0x0800, 0x0806, 0x86DD, 0x88CC, 0      # LLC: a length instead of a protocol
ICMP, TCP, UDP, ICMP6 = 1, 6, 17, 58
FIRST, PLACE = 0x2000, 0x1FFF        # in the field of the fragments: more of them follow, position of this one

ETHERTYPES = {ARP: "ARP", LLDP: "LLDP", 0x8035: "RARP", 0x8809: "LACP", 0x8863: "PPPoE discovery", 0x8864: "PPPoE",
              0x8847: "MPLS", 0x888E: "802.1X", 0x8892: "PROFINET", 0x8899: "Realtek loop detection",
              0x88A4: "EtherCAT", 0x88E1: "HomePlug AV", 0x88E5: "MACsec", 0x88F7: "PTP", 0x8902: "Ethernet OAM",
              0x893A: "IEEE 1905.1", 0x9000: "Loopback test"}
PROTOCOLS = {ICMP: "ICMP", 2: "IGMP", 4: "IPv4 tunnel", TCP: "TCP", UDP: "UDP", 41: "IPv6 tunnel", 47: "GRE",
             50: "IPsec ESP", 51: "IPsec AH", ICMP6: "ICMPv6", 88: "EIGRP", 89: "OSPF", 103: "PIM", 112: "VRRP",
             115: "L2TP", 132: "SCTP"}
# Usual use of a port. It names a conversation whose content says nothing, and is always shown as a guess.
USUAL = {
    TCP: {20: "FTP", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 88: "Kerberos",
          102: "S7", 110: "POP3", 135: "MSRPC", 139: "SMB", 143: "IMAP", 179: "BGP", 389: "LDAP", 443: "HTTPS",
          445: "SMB", 465: "SMTPS", 502: "Modbus", 515: "LPD", 548: "AFP", 554: "RTSP", 587: "SMTP", 631: "IPP",
          636: "LDAPS", 853: "DNS over TLS", 873: "rsync", 990: "FTPS", 993: "IMAPS", 995: "POP3S",
          1433: "SQL Server", 1521: "Oracle", 1723: "PPTP", 1883: "MQTT", 2049: "NFS", 3128: "HTTP proxy",
          3260: "iSCSI", 3268: "LDAP", 3269: "LDAPS", 3306: "MySQL", 3389: "RDP", 5060: "SIP", 5061: "SIPS",
          5201: "iPerf3", 5222: "XMPP", 5432: "PostgreSQL", 5672: "AMQP", 5900: "VNC", 5985: "WinRM",
          5986: "WinRM", 6379: "Redis", 6443: "Kubernetes", 8006: "Proxmox VE", 8080: "HTTP", 8291: "Winbox",
          8443: "HTTPS", 8883: "MQTT over TLS", 9100: "JetDirect", 9200: "Elasticsearch", 10050: "Zabbix",
          10051: "Zabbix", 27017: "MongoDB"},
    UDP: {53: "DNS", 67: "DHCP", 68: "DHCP", 69: "TFTP", 88: "Kerberos", 123: "NTP", 137: "NetBIOS",
          138: "NetBIOS", 161: "SNMP", 162: "SNMP", 389: "LDAP", 443: "QUIC", 500: "IKE", 514: "syslog",
          520: "RIP", 546: "DHCPv6", 547: "DHCPv6", 1194: "OpenVPN", 1812: "RADIUS", 1813: "RADIUS", 1900: "SSDP",
          2055: "NetFlow", 3478: "STUN", 3702: "WS-Discovery", 4500: "IKE", 4789: "VXLAN", 5060: "SIP",
          5353: "mDNS", 5355: "LLMNR", 5683: "CoAP", 6343: "sFlow", 51820: "WireGuard"}}
_SNAP = {(b"\0\0\x0c", 0x2000): "CDP", (b"\0\0\x0c", 0x2003): "VTP", (b"\0\0\x0c", 0x2004): "DTP",
         (b"\0\0\x0c", 0x0104): "PAgP", (b"\0\0\x0c", 0x0111): "UDLD", (b"\0\0\x0c", 0x010B): "STP"}

# Link layers: protocol, offset of its header, then the VLAN identifiers

Header = tuple[int, int, tuple[int, ...]]
_TAGS = frozenset({0x8100, 0x88A8, 0x9100})


def ethernet(data: bytes) -> Header:
    kind = data[12] << 8 | data[13]
    if kind >= 0x0600 and kind not in _TAGS:
        return kind, 14, ()
    return _untag(kind, data, 14)


def _untag(kind: int, data: bytes, offset: int) -> Header:
    """Skip one or two VLAN tags. The identifier 0 only carries a priority."""
    vlans: tuple[int, ...] = ()
    for _ in range(2):
        if kind not in _TAGS:
            break
        number = (data[offset] << 8 | data[offset + 1]) & 0xFFF
        vlans += (number,) if number else ()
        kind = data[offset + 2] << 8 | data[offset + 3]
        offset += 4
    return kind if kind >= 0x0600 else LLC, offset, vlans


def _raw(data: bytes) -> Header:
    return {4: IPV4, 6: IPV6}[data[0] >> 4], 0, ()


def _loopback(data: bytes) -> Header:
    # The family is written in the byte order of the computer, and IPv6 has a number for each system.
    return {2: IPV4, 10: IPV6, 23: IPV6, 24: IPV6, 28: IPV6, 30: IPV6}[data[0] | data[3]], 4, ()


HEADERS: dict[int, Callable[[bytes], Header]] = {
    files.ETHERNET: ethernet,
    files.COOKED: lambda data: _untag(data[14] << 8 | data[15], data, 16),
    files.COOKED2: lambda data: _untag(data[0] << 8 | data[1], data, 20),
    files.NULL: _loopback, files.LOOP: _loopback,
    files.RAW: _raw, 12: _raw, 14: _raw, 228: _raw, 229: _raw}
_ADDRESSED = {files.COOKED: 1, files.COOKED2: 10}      # where the cooked headers tell to whom a packet was sent


def cards(link: int, data: bytes) -> tuple[bytes, bytes]:
    """Hardware addresses of the sender and of the receiver, empty when the capture does not contain them."""
    if link == files.ETHERNET:
        return data[6:12], data[:6]
    if link == files.COOKED and data[4:6] == b"\0\6":
        return data[6:12], b""
    if link == files.COOKED2 and data[11] == 6:
        return data[12:18], b""
    return b"", b""


def grouped(link: int, data: bytes) -> bool:
    """Sent to every device or to a group."""
    if link == files.ETHERNET:
        return bool(data[0] & 1)
    return link in _ADDRESSED and data[_ADDRESSED[link]] in (1, 2)


# Network layer: source, target, protocol, lifetime, identifier, fragment, start and end of the content.
# The end comes from the header, because a frame can be padded and its end can be missing from the capture.

Datagram = tuple[bytes, bytes, int, int, int, int, int, int]
_V4 = struct.Struct("!BxHHHBBxx4s4s").unpack_from
_V6 = struct.Struct("!IHBB16s16s").unpack_from
_EXTENSIONS = frozenset({0, 43, 44, 51, 60, 135, 139, 140})


def ipv4(data: bytes, offset: int, length: int) -> Datagram:
    first, total, ident, piece, ttl, proto, source, target = _V4(data, offset)
    size = (first & 15) * 4
    if not total:
        total = length - offset      # Left empty by the systems whose card cuts the segments itself.
    if first >> 4 != 4 or not 20 <= size <= total:
        raise ValueError("Invalid IPv4 header.")
    return source, target, proto, ttl, ident, piece & 0x3FFF, offset + size, offset + total


def ipv6(data: bytes, offset: int, length: int) -> Datagram:
    first, size, proto, ttl, source, target = _V6(data, offset)
    if first >> 28 != 6:
        raise ValueError("Invalid IPv6 header.")
    start, piece = offset + 40, 0
    end = start + size if size else length
    for _ in range(16):              # Each extension is expected once.
        if proto not in _EXTENSIONS or piece & PLACE:
            break
        kind, proto = proto, data[start]
        if kind == 44:
            place = data[start + 2] << 8 | data[start + 3]
            piece = place >> 3 | (place & 1) << 13
            start += 8
        else:
            start += (data[start + 1] + 2) * 4 if kind == 51 else (data[start + 1] + 1) * 8
    return source, target, proto, ttl, 0, piece, start, end


def address(raw: bytes) -> str:
    return str(ip_address(raw))


def hardware(raw: bytes) -> str:
    return raw.hex(":").upper()


# Neighbour resolution and errors

def arp(data: bytes, offset: int) -> tuple[int, bytes, bytes, bytes, bytes]:
    """Operation, then hardware and IPv4 addresses of the sender and of the target."""
    if data[offset + 2:offset + 6] != b"\x08\0\6\4":
        raise ValueError("Not an IPv4 address resolution.")
    return struct.unpack_from("!H6s4s6s4s", data, offset + 6)


class Discovery(NamedTuple):
    """One message of the IPv6 neighbour discovery (RFC 4861)."""
    kind: int
    target: bytes = b""              # address asked or announced
    mac: bytes = b""                 # card of the sender, or of the announced address
    router: bool = False             # announces itself as a default router
    prefixes: tuple[str, ...] = ()


ROUTER, ASK, ANSWER = 134, 135, 136


def discovery(data: bytes, start: int, end: int) -> Discovery:
    kind = data[start]
    offset = start + {133: 8, ROUTER: 16, ASK: 24, ANSWER: 24}[kind]
    target = data[start + 8:start + 24] if kind in (ASK, ANSWER) else b""
    mac = b""
    prefixes: list[str] = []
    while offset + 8 <= min(end, len(data)):
        code, size = data[offset], data[offset + 1] * 8
        if not size:
            raise ValueError("Empty option.")
        if code in (1, 2) and size == 8:
            mac = data[offset + 2:offset + 8]
        elif code == 3 and size == 32 and offset + 32 <= len(data):
            prefixes.append(f"{address(data[offset + 16:offset + 32])}/{min(data[offset + 2], 128)}")
        offset += size
    return Discovery(kind, target, mac, kind == ROUTER and data[start + 6:start + 8] != b"\0\0", tuple(prefixes))


Key = tuple[int, bytes, bytes, bytes]        # protocol, ports, source and target of a packet
TOO_BIG, REDIRECT = N_("the packet is larger than the path accepts"), N_("another router is closer")
EXPIRED = N_("the packet crossed too many routers")
CLOSED, REFUSED = N_("the port is closed"), N_("a filter forbids it")
_PROBLEMS: dict[int, dict[int, dict[int, str]]] = {
    4: {3: {0: N_("no route to this network"), 1: N_("the device does not answer"),
            2: N_("the protocol is not used"), 3: CLOSED, 4: TOO_BIG, 9: REFUSED, 10: REFUSED,
            13: REFUSED},
        5: dict.fromkeys(range(4), REDIRECT), 11: {0: EXPIRED, 1: N_("a fragment is missing")},
        12: dict.fromkeys(range(3), N_("a header is not valid"))},
    6: {1: {0: N_("no route to this network"), 1: REFUSED, 3: N_("the device does not answer"),
            4: CLOSED, 5: REFUSED, 6: REFUSED},
        2: {0: TOO_BIG}, 3: {0: EXPIRED, 1: N_("a fragment is missing")},
        4: dict.fromkeys(range(3), N_("a header is not valid")), 137: {0: REDIRECT}}}


def icmp_error(version: int, data: bytes, start: int) -> tuple[str, Key, int] | None:
    """Problem, packet that caused it and size accepted by the path. None when the message is not an error."""
    codes = _PROBLEMS[version].get(data[start])
    if codes is None:
        return None
    problem = codes.get(data[start + 1], N_("the destination cannot be reached"))
    if data[start] == 137:                                   # An IPv6 redirect gives its two addresses directly.
        return problem, (0, b"", b"", data[start + 24:start + 40]), 0
    # The last bytes of this field give the size, the others are not used by all routers.
    mtu = int.from_bytes(data[start + (6 if version == 4 else 4):start + 8]) if problem == TOO_BIG else 0
    if start + (28 if version == 4 else 48) > len(data):
        return problem, (0, b"", b"", b""), mtu
    source, target, proto, _, _, piece, begin, _ = (ipv4 if version == 4 else ipv6)(data, start + 8, len(data))
    ports = data[begin:begin + 4] if proto in (TCP, UDP) and not piece & PLACE else b""
    return problem, (proto, ports, source, target), mtu


# Announcements of the switches

def llc(data: bytes, offset: int) -> tuple[str, int]:
    """Protocol of an IEEE 802.2 frame and start of its content."""
    head = data[offset:offset + 3]
    if head == b"\x42\x42\x03":
        return "STP", offset + 3
    if head == b"\xaa\xaa\x03":
        kind = int.from_bytes(data[offset + 6:offset + 8])
        return _SNAP.get((data[offset + 3:offset + 6], kind), "") or ETHERTYPES.get(kind, "802.2"), offset + 8
    return {b"\xfe\xfe\x03": "IS-IS", b"\xf0\xf0\x03": "NetBEUI", b"\xe0\xe0\x03": "IPX"}.get(head, "802.2"), offset


class Bpdu(NamedTuple):
    """A bridge announcement of the spanning tree (IEEE 802.1D and 802.1Q)."""
    version: str
    change: bool
    root: str = ""
    priority: int = 0
    cost: int = 0
    bridge: str = ""


def stp(data: bytes, offset: int) -> Bpdu:
    protocol, version, kind = struct.unpack_from("!HBB", data, offset)
    if protocol:
        raise ValueError("Unknown spanning tree protocol.")
    name = {0: "STP", 2: "RSTP", 3: "MSTP"}.get(version, f"STP {version}")
    if kind == 0x80:
        return Bpdu(name, True)
    flags, priority, root, cost, _, bridge = struct.unpack_from("!BH6sIH6s", data, offset + 4)
    # The lower part of the priority is the number of the VLAN.
    return Bpdu(name, bool(flags & 1), hardware(root), priority & 0xF000, cost, hardware(bridge))


_LLDP_ABLE = ("other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station", "c-vlan", "s-vlan",
              "relay")
_CDP_ABLE = ("router", "bridge", "source-route-bridge", "switch", "host", "igmp", "repeater", "telephone")


def lldp(data: bytes, offset: int) -> Neighbour:
    """Mandatory and usual fields of IEEE 802.1AB, with the inventory of the telephones (TIA-1057)."""
    found = Neighbour("LLDP", hardware(data[6:12]))
    while offset + 2 <= len(data):
        head = data[offset] << 8 | data[offset + 1]
        kind, size = head >> 9, head & 0x1FF
        value = data[offset + 2:offset + 2 + size]
        offset += 2 + size
        if not kind or offset > len(data):
            break
        if kind == 1:
            found.chassis = _identifier(value, hardware_kind=4, network_kind=5)
        elif kind == 2:
            found.port = _identifier(value, hardware_kind=3, network_kind=4)
        elif kind == 4:
            found.port_name = clean(value, 120)
        elif kind == 5:
            found.name = clean(value, 253)
        elif kind == 6:
            found.system = clean(value, 400)
        elif kind == 7:
            enabled = int.from_bytes(value[2:4])
            found.capabilities = [name for bit, name in enumerate(_LLDP_ABLE) if enabled >> bit & 1]
        elif kind == 8 and value:
            raw = value[2:1 + value[0]]
            if (value[1:2], len(raw)) in ((b"\1", 4), (b"\2", 16)) and any(raw):
                found.addresses.append(address(raw))
        elif kind == 127:
            _organisation(found, value[:4], value[4:])
    if not found.chassis or not found.port:
        raise ValueError("The mandatory fields are missing.")
    return found


def _identifier(value: bytes, hardware_kind: int, network_kind: int) -> str:
    kind, raw = value[0], value[1:]
    if kind == hardware_kind and len(raw) == 6:
        return hardware(raw)
    if kind == network_kind and (raw[:1], len(raw)) in ((b"\1", 5), (b"\2", 17)):
        return address(raw[1:])
    # The bytes of a local identifier are not always a text.
    text = clean(raw, 120)
    return text if text and "\ufffd" not in text else raw[:32].hex()


def _organisation(found: Neighbour, owner: bytes, value: bytes) -> None:
    if owner == b"\0\x80\xc2\1":                      # IEEE 802.1: VLAN of the untagged frames
        found.vlan = int.from_bytes(value[:2])
    elif owner == b"\0\x12\xbb\2" and value[:1] == b"\1":        # TIA: network policy, for voice
        found.voice_vlan = int.from_bytes(value[1:4]) >> 9 & 0xFFF
    elif owner == b"\0\x12\xbb\x08":
        found.serial = clean(value, 80)
    elif owner == b"\0\x12\xbb\x09":
        found.vendor = clean(value, 80)
    elif owner == b"\0\x12\xbb\x0a":
        found.model = clean(value, 80)


def cdp(data: bytes, offset: int) -> Neighbour:
    found = Neighbour("CDP", hardware(data[6:12]))
    offset += 4                                       # version, lifetime and checksum
    while offset + 4 <= len(data):
        kind, size = struct.unpack_from("!HH", data, offset)
        if size < 4:
            break
        value = data[offset + 4:offset + size]
        offset += size
        if offset > len(data):
            break
        if kind == 1:
            name = clean(value, 253)
            # Some models add their serial number to their name: core-1(FOX1234ABCD)
            match = re.fullmatch(r"(.+)\((\w{8,20})\)", name)
            found.name, found.serial = (match[1], match[2]) if match else (name, "")
            found.chassis = name
        elif kind in (2, 0x16):
            found.addresses = list(dict.fromkeys([*found.addresses, *_cdp_addresses(value)]))[:8]
        elif kind == 3:
            found.port = clean(value, 120)
        elif kind == 4:
            bits = int.from_bytes(value[:4])
            found.capabilities = [name for bit, name in enumerate(_CDP_ABLE) if bits >> bit & 1]
        elif kind == 5:
            found.system = clean(value, 400)
        elif kind == 6:
            found.platform = clean(value, 120)
        elif kind == 0x0A:
            found.vlan = int.from_bytes(value[:2])
        elif kind == 0x0E:
            found.voice_vlan = int.from_bytes(value[1:3])
    if not found.chassis or not found.port:
        raise ValueError("The mandatory fields are missing.")
    return found


def _cdp_addresses(value: bytes) -> Iterator[str]:
    offset = 4
    for _ in range(min(int.from_bytes(value[:4]), 16)):
        offset += 2 + value[offset + 1]
        size = int.from_bytes(value[offset:offset + 2])
        raw = value[offset + 2:offset + 2 + size]
        offset += 2 + size
        if len(raw) in (4, 16) and any(raw):
            yield address(raw)


# Names

_ESCAPED = re.compile(r"\\(.)")


def dns_question(data: bytes) -> tuple[str, int]:
    """Name and type of the first question. They can be read when the end of the message was not captured."""
    end = data.find(b"\0", 12, 12 + 256)
    return _question(data[12:end + 5] if end > 0 else data[12:12 + 256])


@lru_cache(4096)
def _question(raw: bytes) -> tuple[str, int]:
    """Each name is asked and answered many times, so its reading is remembered."""
    packet = bytes(12) + raw                  # A pointer counts from the beginning of the message.
    name, offset = dnswire.read_name(packet, 12)
    return plain(name), int.from_bytes(packet[offset:offset + 2])


@lru_cache(4096)
def plain(name: str, limit: int = 253) -> str:
    """A name without the escapes of the DNS decoder, safe to display."""
    return clean(_ESCAPED.sub(r"\1", name).rstrip("."), limit)


class NetbiosName(NamedTuple):
    name: str
    suffix: int
    group: bool
    ip: str                          # empty for the sender itself


def netbios(data: bytes) -> list[NetbiosName]:
    """Names that a computer registers, refreshes or gives as an answer (RFC 1002), with their address."""
    ident, _, questions, answers = struct.unpack_from("!4H", data)
    if answers and not questions:
        offset = dnswire.read_name(data, 12)[1]
        if data[offset:offset + 2] == b"\0\x21":           # Node status. This number means SRV for the DNS.
            return [NetbiosName(name, suffix, group, "") for name, suffix, group in netbios_answer(data, ident)[0]]
    message = dnswire.decode(data)
    found = []
    for record in message.records:
        if record.type == 0x20 and isinstance(record.value, bytes) and len(record.value) >= 6:
            name, suffix = _netbios_name(record.name)
            found.append(NetbiosName(name, suffix, bool(record.value[0] & 0x80), address(record.value[2:6])))
    return found


def netbios_sender(data: bytes) -> NetbiosName:
    """Computer that sent a datagram of the NetBIOS service, such as the announcements of a file server."""
    if data[0] not in (0x10, 0x11, 0x12):
        raise ValueError("Not a NetBIOS datagram.")
    name, suffix = _netbios_name(dnswire.read_name(data[14:], 0)[0])
    return NetbiosName(name, suffix, False, address(data[4:8]))


def _netbios_name(label: str) -> tuple[str, int]:
    """Each byte of the name was written with two letters, from A to P."""
    if not re.fullmatch("[A-P]{32}", label[:32]):
        raise ValueError("Not a NetBIOS name.")
    raw = bytes((ord(a) - 65) << 4 | ord(b) - 65 for a, b in zip(label[0:32:2], label[1:32:2]))
    return clean(raw[:15].decode("cp850", "replace").rstrip(" \0"), 15), raw[15]


# HTTP and SSDP. The pattern is searched in the headers alone, and no other header is ever read.

_REQUEST = re.compile(rb"(GET|HEAD|POST|PUT|DELETE|OPTIONS|PATCH|CONNECT|TRACE|PROPFIND|PROPPATCH|REPORT|MKCOL|"
                      rb"LOCK|UNLOCK|COPY|MOVE|SEARCH|SUBSCRIBE|NOTIFY) [^\r\n]*(?: HTTP/1\.[01]\r\n|\Z)")
_STATUS = re.compile(rb"HTTP/1\.[01] ([1-5]\d\d)[ \r]")
_HOST, _SERVER, _KIND, _IDENTIFIER = (re.compile(rb"\r\n" + name + rb":[ \t]*([^\r\n]{1,253})\r\n", re.I)
                                      for name in (rb"host", rb"server", rb"[ns]t", rb"usn"))
MAX_HEADERS = 8192


def http(data: bytes) -> tuple[str, str] | None:
    """Method and host of a request, or status and server product of an answer."""
    if match := _STATUS.match(data):
        return match[1].decode(), _header(_SERVER, data, 120)
    if match := _REQUEST.match(data):
        # A name of account can precede the host. It is not kept.
        return match[1].decode(), _header(_HOST, data, 253).rpartition("@")[2]
    return None


def _header(pattern: re.Pattern[bytes], data: bytes, limit: int) -> str:
    head, end, _ = data[:MAX_HEADERS].partition(b"\r\n\r\n")
    match = pattern.search(head + end[:2])
    return clean(match[1], limit) if match else ""


def ssdp(data: bytes) -> tuple[str, str, str] | None:
    """Type, server product and identifier of a device that presents itself. None for a search."""
    if not data.startswith((b"NOTIFY ", b"HTTP/1.1 200")):
        return None
    identifier = re.match(r"uuid:([0-9A-Fa-f-]{8,64})", _header(_IDENTIFIER, data, 200))
    return _header(_KIND, data, 200), _header(_SERVER, data, 200), identifier[1].lower() if identifier else ""


# TLS: what is visible before the encryption starts

VERSIONS = {0x0300: "SSLv3", 0x0301: "TLSv1", 0x0302: "TLSv1.1", 0x0303: "TLSv1.2", 0x0304: "TLSv1.3"}
CLIENT_HELLO, SERVER_HELLO, CERTIFICATE = 1, 2, 11


class TlsMessage(NamedTuple):
    kind: int
    body: bytes
    whole: bool                      # its end was captured


class Hello(NamedTuple):
    version: str                     # the highest one offered by a client, the one chosen by a server
    name: str = ""                   # server wanted by the client
    protocols: tuple[str, ...] = ()  # ALPN


def tls_messages(stream: bytes) -> tuple[list[TlsMessage], int]:
    """First handshake messages of one direction, and the length to wait for before reading again (0: no more)."""
    content, offset = b"", 0
    while offset + 5 <= len(stream) and stream[offset] == 22:
        size = stream[offset + 3] << 8 | stream[offset + 4]
        content += stream[offset + 5:offset + 5 + size]
        offset += 5 + size
    found, start = [], 0
    while start + 4 <= len(content):
        size = int.from_bytes(content[start + 1:start + 4])
        body = content[start + 4:start + 4 + size]
        found.append(TlsMessage(content[start], body, len(body) == size))
        start += 4 + size
    if offset < len(stream) and stream[offset] != 22:
        return found, 0
    return found, offset if offset > len(stream) else offset + 5


def tls_hello(message: TlsMessage) -> Hello:
    """Version, server name and application protocols. What was not captured stays empty."""
    kind, body = message.kind, message.body
    version = body[0] << 8 | body[1] if message.whole else 0
    offset = 35 + body[34]
    offset += 3 if kind == SERVER_HELLO else 2 + (body[offset] << 8 | body[offset + 1])
    if kind == CLIENT_HELLO:
        offset += 1 + body[offset]
    offset += 2
    name = ""
    protocols: tuple[str, ...] = ()
    while offset + 4 <= len(body):
        code, size = struct.unpack_from("!HH", body, offset)
        value = body[offset + 4:offset + 4 + size]
        offset += 4 + size
        if offset > len(body):
            break
        if code == 0 and len(value) > 5:
            name = clean(value[5:5 + int.from_bytes(value[3:5])], 253).lower()
        elif code == 16:
            protocols = tuple(_alpn(value))
        elif code == 43:             # The version of the header stays the one of TLS 1.2 for compatibility.
            offered = [value] if kind == SERVER_HELLO else [value[i:i + 2] for i in range(1, len(value), 2)]
            version = max((v for raw in offered if (v := int.from_bytes(raw)) in VERSIONS), default=version)
    return Hello(VERSIONS.get(version, f"{version:#06x}") if version else "", name, protocols)


def _alpn(value: bytes) -> Iterator[str]:
    offset = 2
    for _ in range(8):
        if offset >= len(value):
            return
        size = value[offset]
        yield clean(value[offset + 1:offset + 1 + size], 40)
        offset += 1 + size


def tls_certificate(body: bytes) -> bytes:
    """Certificate of the server, first of the chain. Empty when its end is missing."""
    size = int.from_bytes(body[3:6])
    return body[6:6 + size] if 0 < size <= len(body) - 6 else b""


def usable_mac(raw: bytes) -> str:
    """Canonical address of one card, empty for a group or for zeros."""
    return parse_mac(raw) or ""
