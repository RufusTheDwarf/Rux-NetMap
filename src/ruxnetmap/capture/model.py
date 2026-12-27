"""What the analysis of a capture contains. It is stored with the run, so it can be read again without the file.

Addresses, names, ports, counters and dates only. No content of any exchange is kept here.
"""
from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass, field, fields, is_dataclass
from enum import StrEnum
from functools import cache
from types import UnionType
from typing import Any, get_args, get_origin, get_type_hints

from ruxnetmap.core.i18n import N_, Message

SCHEMA = 1


class Weight(StrEnum):
    """Whether an observation deserves attention. None of them is a fault by itself."""
    INFO = "info"
    CHECK = "check"

    @property
    def label(self) -> str:
        return {"info": N_("Information"), "check": N_("To check")}[self.value]


@dataclass(slots=True)
class Observation:
    """The result is measured in the packets. The hypothesis is an interpretation, always presented as such."""
    id: str
    weight: Weight
    result: Message
    hypothesis: Message | None = None
    following: Message | None = None                       # what to check next
    evidence: list[Message] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)     # endpoints concerned, to show them in the lists


@dataclass(slots=True)
class Share:
    """Part of the traffic that belongs to one protocol. Each packet counts once, in its most precise protocol."""
    name: str
    packets: int = 0
    bytes: int = 0
    guessed: bool = False          # named after the usual use of the port, which the content did not confirm


@dataclass(slots=True)
class Spread:
    """Distribution of a duration, in milliseconds."""
    count: int = 0
    low: float = 0.0
    median: float = 0.0
    p95: float = 0.0
    high: float = 0.0


@dataclass(slots=True)
class Endpoint:
    ip: str
    macs: list[str] = field(default_factory=list)          # cards proven to use this address on the captured link
    names: dict[str, str] = field(default_factory=dict)    # name, and the protocol that gave it
    sent: int = 0
    received: int = 0
    sent_bytes: int = 0
    received_bytes: int = 0
    first: str = ""                # dates of what it sent, ARP included, empty when it was only addressed
    last: str = ""
    ttl: int = 0                   # remaining lifetime of its packets where they were captured

    @property
    def name(self) -> str:
        return next(iter(self.names), "")

    @property
    def heard(self) -> bool:
        """It said something itself, so it was present. The others were only addressed."""
        return bool(self.sent or self.macs)


@dataclass(slots=True)
class Conversation:
    """`a` opened the exchange when the capture shows it, otherwise it is the side that uses the higher port."""
    proto: str                     # tcp, udp, or the name of another protocol
    a: str
    a_port: int
    b: str
    b_port: int
    service: str = ""              # empty when nothing tells it
    guessed: bool = False          # the service is only the usual use of the port
    name: str = ""                 # name of the server asked by the client
    a_packets: int = 0
    b_packets: int = 0
    a_bytes: int = 0
    b_bytes: int = 0
    start: float = 0.0             # seconds since the beginning of the capture
    seconds: float = 0.0
    state: str = ""                # TCP: open, refused, silent, undecided, one-way, running (opened before)
    openings: int = 0              # requests sent by the client before it received an answer or gave up
    handshake_ms: float | None = None
    segments: int = 0              # with data
    resent: int = 0
    disordered: int = 0
    missing: int = 0               # holes in the numbering: packets lost before the capture point or by the capture
    zero_windows: int = 0
    resets: int = 0

    @property
    def packets(self) -> int:
        return self.a_packets + self.b_packets

    @property
    def bytes(self) -> int:
        return self.a_bytes + self.b_bytes


@dataclass(slots=True)
class Listener:
    """A server port that answered."""
    ip: str
    proto: str
    port: int
    service: str = ""
    guessed: bool = False
    connections: int = 0
    product: str = ""              # HTTP server header
    names: list[str] = field(default_factory=list)         # asked by the clients (TLS, HTTP)
    versions: list[str] = field(default_factory=list)      # negotiated versions of TLS
    protocols: list[str] = field(default_factory=list)     # negotiated by ALPN
    certificate: dict[str, Any] = field(default_factory=dict)
    opening: Spread = field(default_factory=Spread)      # time to open a connection
    first: str = ""
    last: str = ""


@dataclass(slots=True)
class Rate:
    """Throughput over time: what each interval of `width` seconds contains."""
    width: float = 0.0
    packets: list[int] = field(default_factory=list)
    bytes: list[int] = field(default_factory=list)


@dataclass(slots=True)
class Size:
    """Packets whose length is between two limits, both included."""
    low: int
    high: int
    packets: int = 0


@dataclass(slots=True)
class Tcp:
    connections: int = 0           # whose opening was captured
    opened: int = 0
    refused: int = 0
    silent: int = 0                # without any answer
    undecided: int = 0             # the capture ended too early to tell
    one_way: int = 0               # one direction was not captured
    running: int = 0               # already open when the capture began
    repeated: int = 0              # opening requests and answers sent again
    segments: int = 0              # with data
    resent: int = 0
    disordered: int = 0
    missing: int = 0
    keepalives: int = 0
    resets: int = 0
    zero_windows: int = 0
    handshake: Spread = field(default_factory=Spread)


@dataclass(slots=True)
class DnsServer:
    ip: str
    questions: int = 0
    answers: int = 0
    silent: int = 0
    repeated: int = 0
    errors: dict[str, int] = field(default_factory=dict)
    delay: Spread = field(default_factory=Spread)


@dataclass(slots=True)
class DnsName:
    name: str
    questions: int = 0
    errors: dict[str, int] = field(default_factory=dict)


@dataclass(slots=True)
class DhcpServer:
    ip: str
    mac: str = ""
    relayed: bool = False          # its answers cross a relay, so `mac` is the one of the relay
    offers: int = 0
    acks: int = 0
    naks: int = 0
    mask: str = ""
    gateways: list[str] = field(default_factory=list)
    dns: list[str] = field(default_factory=list)
    domain: str = ""
    lease: int = 0                 # seconds


@dataclass(slots=True)
class Lease:
    """What one client asked, and the address it received."""
    mac: str
    ip: str = ""                   # confirmed by a server
    prefix: int = 0
    server: str = ""
    name: str = ""
    vendor: str = ""               # class announced by the DHCP client
    requests: int = 0
    silent: bool = False           # no answer came, although this place would have shown it
    declined: list[str] = field(default_factory=list)      # addresses the client found already used
    at: str = ""

    @property
    def answered(self) -> bool:
        return not self.silent


@dataclass(slots=True)
class Claim:
    """An address used by several cards."""
    ip: str
    macs: list[str]
    together: bool = False         # at the same time, not one after the other
    answered: bool = False         # each of them answered a request for this address


@dataclass(slots=True)
class Request:
    """Address resolution requests for one address, from one card."""
    ip: str
    by: str
    count: int = 0


@dataclass(slots=True)
class Arp:
    requests: int = 0
    replies: int = 0
    announcements: int = 0         # gratuitous: a card announces its own address
    silent: list[Request] = field(default_factory=list)
    hidden: int = 0                # requests whose answer could not be seen from the capture point
    claims: list[Claim] = field(default_factory=list)
    announced: list[Request] = field(default_factory=list)


@dataclass(slots=True)
class IcmpError:
    by: str
    problem: str                   # template of a message
    target: str = ""               # destination of the packet that caused the error
    proto: str = ""
    port: int = 0
    mtu: int = 0
    count: int = 0


@dataclass(slots=True)
class Vlan:
    id: str                        # "20", or "100.20" for two tags
    packets: int = 0
    bytes: int = 0


@dataclass(slots=True)
class SpanningTree:
    vlan: str = ""
    version: str = ""
    root: str = ""
    priority: int = 0
    bridges: list[str] = field(default_factory=list)       # that announced it here
    changes: int = 0               # announcements of a topology change
    roots: list[str] = field(default_factory=list)         # every root announced during the capture


@dataclass(slots=True)
class Neighbour:
    """What a device announces to the other end of its cable, over LLDP or CDP."""
    protocol: str = "LLDP"
    mac: str = ""                  # card that sent the announcement
    chassis: str = ""              # identifier of the device, most often a hardware address
    port: str = ""
    port_name: str = ""
    name: str = ""
    system: str = ""
    platform: str = ""
    capabilities: list[str] = field(default_factory=list)
    addresses: list[str] = field(default_factory=list)     # where the device is managed
    vlan: int = 0                  # of the untagged frames of the port
    voice_vlan: int = 0
    vendor: str = ""
    model: str = ""
    serial: str = ""
    count: int = 0
    seen_at: str = ""

    @property
    def title(self) -> str:
        return self.name or next(iter(self.addresses), "") or self.chassis or self.mac

    @property
    def port_title(self) -> str:
        """The name printed on the equipment. A port identified by its hardware address has a better description."""
        return self.port_name if self.port_name and (not self.port or self.port.count(":") == 5) else self.port


def by_device(told: Iterable[Neighbour]) -> list[list[Neighbour]]:
    """Announcements grouped by device. A switch often speaks LLDP and CDP, with two different identifiers."""
    groups: list[list[Neighbour]] = []
    for new in told:
        marks = {new.mac, new.chassis, *new.addresses} - {""}
        label = new.name.partition(".")[0].casefold()
        # Two devices can have the same name when nobody configured them, but not in two protocols on one cable.
        known = next((g for g in groups if any(
            marks & {o.mac, o.chassis, *o.addresses} or (o.protocol != new.protocol and label and label ==
                                                         o.name.partition(".")[0].casefold()) for o in g)), None)
        if known is None:
            groups.append([new])
        else:
            known.append(new)
    return [sorted(g, key=lambda n: n.protocol != "LLDP") for g in groups]


@dataclass(slots=True)
class Announcer:
    """A device that describes itself over mDNS or SSDP."""
    ip: str
    names: list[str] = field(default_factory=list)
    services: list[dict[str, Any]] = field(default_factory=list)      # type, instance, port, text
    upnp: dict[str, Any] = field(default_factory=dict)                # types, server, uuid


@dataclass(slots=True)
class Router:
    """A card that carries the packets of other addresses, or announces itself as an IPv6 router."""
    mac: str
    ips: list[str] = field(default_factory=list)           # its own addresses
    carried: int = 0               # number of other addresses behind it
    announces: bool = False        # router advertisements
    prefixes: list[str] = field(default_factory=list)


@dataclass(slots=True)
class Analysis:
    file: str = ""
    size: int = 0
    format: str = ""
    program: str = ""              # that wrote the file, and the system it ran on
    system: str = ""
    interfaces: list[str] = field(default_factory=list)
    filters: list[str] = field(default_factory=list)       # what the capture left out on purpose
    started: str = ""
    finished: str = ""
    seconds: float = 0.0
    packets: int = 0
    bytes: int = 0                 # on the network, not in the file
    shortened: int = 0             # packets whose end was not captured
    lost: int = 0                  # packets the capture program could not keep
    copies: int = 0                # packets captured twice, not counted as sent again
    unread: dict[str, int] = field(default_factory=dict)   # packets by link type that is not read
    malformed: dict[str, int] = field(default_factory=dict)           # complete packets that break their protocol
    broadcast: int = 0             # packets sent to every device or to a group
    fragments: int = 0
    protocols: list[Share] = field(default_factory=list)
    rate: Rate = field(default_factory=Rate)
    sizes: list[Size] = field(default_factory=list)
    endpoints: list[Endpoint] = field(default_factory=list)
    endpoint_count: int = 0
    conversations: list[Conversation] = field(default_factory=list)
    conversation_count: dict[str, int] = field(default_factory=dict)  # by protocol, listed or not
    listeners: list[Listener] = field(default_factory=list)
    tcp: Tcp = field(default_factory=Tcp)
    dns: list[DnsServer] = field(default_factory=list)
    dns_names: list[DnsName] = field(default_factory=list)
    dhcp: list[DhcpServer] = field(default_factory=list)
    leases: list[Lease] = field(default_factory=list)
    arp: Arp = field(default_factory=Arp)
    icmp: list[IcmpError] = field(default_factory=list)
    tls_versions: dict[str, int] = field(default_factory=dict)
    http_methods: dict[str, int] = field(default_factory=dict)
    http_statuses: dict[str, int] = field(default_factory=dict)
    vlans: list[Vlan] = field(default_factory=list)
    trees: list[SpanningTree] = field(default_factory=list)
    neighbours: list[Neighbour] = field(default_factory=list)
    announcers: list[Announcer] = field(default_factory=list)
    routers: list[Router] = field(default_factory=list)
    observations: list[Observation] = field(default_factory=list)
    notices: list[Message] = field(default_factory=list)   # limits reached, parts of the file that were not read

    def dump(self) -> dict[str, Any]:
        """Only basic types, ready for JSON."""
        return {"schema": SCHEMA, **_plain(self)}

    @classmethod
    def load(cls, data: dict[str, Any]) -> Analysis:
        return _built(cls, data)


def _plain(value: Any) -> Any:
    if isinstance(value, Message):
        return value.dump()
    if is_dataclass(value):
        return {f.name: _plain(getattr(value, f.name)) for f in fields(value)}
    if isinstance(value, dict):
        return {str(k): _plain(v) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_plain(v) for v in value]
    return str(value) if isinstance(value, StrEnum) else value


def _built(kind: Any, data: Any) -> Any:
    """The object described by a type. Fields of a later version are left out, missing ones keep their default."""
    if get_origin(kind) is list:
        return [_built(get_args(kind)[0], item) for item in data]
    if get_origin(kind) is UnionType:                      # `X | None`
        return None if data is None else _built(get_args(kind)[0], data)
    if kind is Message:
        return Message.load(data)
    if is_dataclass(kind):
        known = _hints(kind)       # type: ignore[arg-type]
        return kind(**{k: _built(known[k], v) for k,
                       v in data.items() if k in known})       # type: ignore[operator]
    return kind(data) if isinstance(kind, type) and issubclass(kind, StrEnum) else data


_hints = cache(get_type_hints)
