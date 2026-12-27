"""From the tables of one device to facts about it, to its neighbours and to its cables."""
from __future__ import annotations

import re
from collections import Counter, defaultdict
from collections.abc import Callable, Iterable, Iterator, Mapping
from dataclasses import dataclass, field, replace
from datetime import timedelta
from ipaddress import ip_interface, ip_network
from typing import Any

from ruxnetmap.core.evidence import score
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, HostRecord, LinkFact
from ruxnetmap.core.text import clean, parse_iso, short_port
from ruxnetmap.discovery.mib.names import ENTERPRISES, MAKERS, describe, filled, maker, serial
from ruxnetmap.discovery.mib.objects import LIMITS, MAX_ROWS
from ruxnetmap.discovery.mib.values import (
    Oid,
    Value,
    Walk,
    address,
    card,
    identifier,
    inet,
    octets,
    packed,
    text,
    ticks,
    usable,
)
from ruxnetmap.intel.oui import short_name
from ruxnetmap.intel.resolve import first_label
from ruxnetmap.scope.targets import Network

MAX_PORTS = 1_000            # interfaces described one by one
MAX_NEIGHBOURS = 1_000
MAX_ROUTES = 60              # networks named for each next hop. The others are counted
SHORTEST = 8                 # a shorter prefix is a mistake, and would put every device in one segment
SWITCH_PORTS = 4             # a telephone also joins three ports: the wall, a computer and itself

LEARNED, REMOTE, CHASSIS, STACK = 3, 4, 3, 11           # values of the columns that hold a state or a class
VIRTUAL, RADIO, AGGREGATE = 53, 71, 161                 # kinds of interfaces registered by IANA
_STATES = {1: "up", 2: "down", 3: "testing", 5: "dormant", 6: "absent", 7: "down"}
_LLDP_ROLES = ("other", "repeater", "bridge", "wlan", "router", "telephone", "docsis", "station")
_CDP_ROLES = ("router", "bridge", "source-route-bridge", "switch", "host", "igmp", "repeater", "telephone")


@dataclass(slots=True)
class Port:
    name: str
    kind: int = 0
    card: str | None = None
    detail: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Equipment:
    """What the tables of one device say, about itself and about the others."""
    record: HostRecord
    links: list[LinkFact] = field(default_factory=list)
    neighbours: list[HostRecord] = field(default_factory=list)     # as they announce themselves to this device
    resolved: dict[IP, str] = field(default_factory=dict)          # hardware addresses it knows on its own links
    vlans: dict[str, int] = field(default_factory=dict)            # VLAN of the cards that it learned in only one
    networks: set[Network] = field(default_factory=set)
    cut: dict[str, int] = field(default_factory=dict)              # columns that reached a limit, with this limit


def interpret(walk: Walk, ip: IP | None, now: str) -> Equipment:
    """Facts and links of one device. Without an address, it is known by its card."""
    record = HostRecord(ip, None, "up", "snmp-answer", None, now)
    found = Equipment(record, cut={name: LIMITS.get(name, MAX_ROWS) for name, why in walk.unfinished.items()
                                   if why == "cut"})
    ports, addresses, vlans = _ports(walk), own_addresses(walk), vlan_names(walk)
    own = {p.card for p in ports.values()} | {card(walk.value("dot1dBaseBridgeAddress"))}
    if ip is None:
        record.mac = _own_card(walk, ports)
    _system(walk, record, now)
    _hardware(walk, record)
    for vlan, name in sorted(vlans.items()):
        _claim(record, "vlan.name", f"{vlan} {name}".strip(), "VLAN table")
    for ip_, (index, length) in addresses.items():
        interface, port = ip_interface(f"{ip_}/{length}"), ports.get(index)
        _claim(record, "interface.address", interface, "address table",
               detail={"interface": port.name} if port else None)
        if port is not None:
            port.detail.setdefault("addresses", []).append(str(interface))
            _claim(record, "interface.mac", port.card, "interface table")
        if length < interface.max_prefixlen:
            found.networks.add(interface.network)
    if walk.number("ipForwarding") == 1 and len(found.networks) > 1:
        _claim(record, "snmp.capability", "router", "forwarding")
    found.resolved = {a: c for a, c in _resolved(walk).items() if a not in addresses and c not in own}
    _neighbours(walk, ports, found)
    _bridge(walk, ports, own, vlans, found)
    _routes(walk, addresses, found)
    if len(ports) > MAX_PORTS:
        found.cut["ifDescr"] = MAX_PORTS
    for port in list(ports.values())[:MAX_PORTS]:
        _claim(record, "interface", port.name, "interface table", detail=port.detail)
    return found


def spread(found: Equipment, records: Mapping[IP, HostRecord], accepts: Callable[[IP], bool]) -> list[HostRecord]:
    """Give to each device what this equipment knows about it. Returns the devices that nobody had seen yet."""
    at, origin = found.record.seen_at, {"device": found.record.key.partition(":")[2]}
    fresh: dict[IP, HostRecord] = {}

    def device(ip: IP, reason: str) -> HostRecord | None:
        if (known := records.get(ip) or fresh.get(ip)) is None and accepts(ip):
            known = fresh[ip] = HostRecord(ip, None, "unknown", reason, None, at)
        return known

    for ip, own in found.resolved.items():
        if (known := device(ip, "arp-table")) is not None and known.mac is None:
            # Behind a router, only the router can tell the card that answers for an address. The other addresses
            # of our own gateway keep the card by which it is known on the local link.
            if known.first("gateway.address") is None:
                known.mac = own
            _claim(known, "nic.remote", own, "arp table", detail=origin)
    cards = {r.mac: r for r in (*records.values(), *fresh.values()) if r.mac}
    for other in found.neighbours:
        # The card that names a neighbour is often not the one of its address: it only helps to find the device.
        known = device(other.ip, other.reason) if other.ip is not None else cards.get(other.mac or "")
        if known is not None:
            known.merge(replace(other, mac=None))
    for own, vlan in found.vlans.items():
        if own in cards:
            _claim(cards[own], "vlan", vlan, "forwarding table", detail=origin)
    return list(fresh.values())


def _claim(record: HostRecord, attribute: str, value: Any, method: str, source: str = "snmp",
           detail: dict[str, Any] | None = None) -> None:
    record.add(attribute, value, source, method, score(attribute, source, method), None, detail)


# The device itself

def _own_card(walk: Walk, ports: dict[int, Port]) -> str | None:
    """The address that identifies the whole device, before the one of a single port."""
    announced = walk.value("lldpLocChassisId") if walk.number("lldpLocChassisIdSubtype") == 4 else None
    return (card(walk.value("dot1dBaseBridgeAddress")) or card(announced)
            or next((p.card for p in ports.values() if p.card), None))


def _system(walk: Walk, record: HostRecord, now: str) -> None:
    described, kind = walk.text("sysDescr", limit=512), identifier(walk.value("sysObjectID"))
    for attribute, column in (("hostname", "sysName"), ("location", "sysLocation"), ("contact", "sysContact")):
        _claim(record, attribute, filled(walk.text(column)), column)
    _claim(record, "snmp.description", described, "sysDescr")
    if len(kind) > len(ENTERPRISES):
        _claim(record, "snmp.objectid", text(kind), "sysObjectID")
        _claim(record, "vendor", maker(kind), "enterprise number")
    for attribute, value in zip(("os", "model", "firmware"), describe(described, kind)):
        _claim(record, attribute, value, "sysDescr")
    _claim(record, "snmp.engine", octets(walk.value("snmpEngineID"))[:32].hex(), "engine identifier")
    for role in _lldp_roles(walk.value("lldpLocSysCapEnabled")):
        _claim(record, "lldp.capability", role, "local capabilities")
    # The counter of the system returns to zero after 497 days, the one of the engine after 68 years.
    if (elapsed := ticks(walk.value("sysUpTime"))) is not None:
        seconds = max(elapsed // 100, walk.number("snmpEngineTime") or 0)
        if 0 < seconds < 1 << 31:
            started = parse_iso(now) - timedelta(seconds=seconds)
            _claim(record, "uptime", f"{started:%Y-%m-%d %H:%M} UTC", "sysUpTime")


def _lldp_roles(value: Value | None) -> list[str]:
    """The first role is the highest bit of the first byte."""
    raw = octets(value)[:1]
    return [role for n, role in enumerate(_LLDP_ROLES) if raw and raw[0] & 0x80 >> n]


def _hardware(walk: Walk, record: HostRecord) -> None:
    """The box itself: the first chassis, alone or as a member of a stack."""
    kinds = sorted(walk.numbers("entPhysicalClass").items())
    boxes = [i for i, kind in kinds if kind == CHASSIS] or [i for i, kind in kinds if kind == STACK]

    def first(column: str) -> str:
        return next((v for i in boxes if (v := filled(walk.text(column, i, 120)))), "")

    numbers = [s for i in boxes if (s := serial(walk.text("entPhysicalSerialNum", i, 64)))]
    stack = {"stack": numbers} if len(numbers) > 1 else None
    made = short_name(first("entPhysicalMfgName"))
    _claim(record, "vendor", next((m for m in MAKERS.values() if m.casefold() == made.casefold()), made), "entity")
    _claim(record, "model", first("entPhysicalModelName"), "entity")
    _claim(record, "serial", numbers[0] if numbers else "", "entity", detail=stack)
    _claim(record, "firmware", first("entPhysicalSoftwareRev") or first("entPhysicalFirmwareRev"), "entity")
    if walk.rows("prtGeneralConfigChanges"):
        _claim(record, "snmp.capability", "printer", "printer table")
        for value in list(walk.rows("prtGeneralSerialNumber").values())[:1]:
            _claim(record, "serial", serial(text(value, 64)), "printer table")


# Interfaces and addresses

_COUNTERS = {"rx_bytes": ("ifHCInOctets", "ifInOctets"), "tx_bytes": ("ifHCOutOctets", "ifOutOctets"),
             "rx_errors": ("ifInErrors",), "tx_errors": ("ifOutErrors",),
             "rx_dropped": ("ifInDiscards",), "tx_dropped": ("ifOutDiscards",)}


def _ports(walk: Walk) -> dict[int, Port]:
    """Interfaces with their usual name, the same one for the cables and for the learned addresses."""
    kinds, sizes = walk.numbers("ifType"), walk.numbers("ifMtu")
    states, wanted = walk.numbers("ifOperStatus"), walk.numbers("ifAdminStatus")
    fast, speeds = walk.numbers("ifHighSpeed"), walk.numbers("ifSpeed")
    counters = {key: next((rows for c in columns if (rows := walk.numbers(c))), {})
                for key, columns in _COUNTERS.items()}
    names = {i: short_port(walk.text("ifName", i, 60) or walk.text("ifDescr", i, 60)) or f"#{i[0]}"
             for i in sorted({*walk.rows("ifDescr"), *walk.rows("ifName")}) if len(i) == 1}
    shared = Counter(names.values())
    found: dict[int, Port] = {}
    for i, name in names.items():
        described, own = walk.text("ifDescr", i, 120), card(walk.value("ifPhysAddress", i))
        # The highest value of the old column means that the speed does not fit in it.
        speed = fast.get(i) or (speeds[i] // 1_000_000 if 0 < speeds.get(i, 0) < 0xFFFFFFFF else None)
        detail = {"index": i[0], "description": described if described != name else None,
                  "alias": walk.text("ifAlias", i, 120), "state": _STATES.get(states.get(i, 0)),
                  "admin": _STATES.get(wanted.get(i, 0)), "speed_mbps": speed, "mtu": sizes.get(i), "mac": own,
                  **{key: values.get(i) for key, values in counters.items()}}
        found[i[0]] = Port(name if shared[name] == 1 else f"{name} (#{i[0]})", kinds.get(i, 0), own,
                           {k: v for k, v in detail.items() if v not in (None, "")})
    return found


def own_addresses(walk: Walk) -> dict[IP, tuple[int, int]]:
    """Addresses of the device, with the interface of each one and the length of its prefix."""
    found: dict[IP, tuple[int, int]] = {}
    kinds = walk.numbers("ipAddressType")
    for index, port in walk.numbers("ipAddressIfIndex").items():
        if (ip := usable(inet(index, 0)[0])) is not None and kinds.get(index, 1) == 1:
            # The value designates the row of the prefix, whose last number is the length.
            row = identifier(walk.value("ipAddressPrefix", index))
            found[ip] = port, _length(row[-1] if len(row) > 10 else 0, ip)
    for index, port in walk.numbers("ipAdEntIfIndex").items():
        if len(index) == 4 and (ip := usable(packed(index))) is not None:
            try:
                length = ip_network(f"0.0.0.0/{address(walk.value('ipAdEntNetMask', index))}").prefixlen
            except ValueError:
                length = 0
            if ip not in found or found[ip][1] == ip.max_prefixlen:
                found[ip] = port, _length(length, ip)
    return dict(sorted(found.items(), key=lambda x: _order(x[0])))


def _length(length: int, ip: IP) -> int:
    """Without a credible prefix, the address stands alone."""
    return length if SHORTEST <= length <= ip.max_prefixlen else ip.max_prefixlen


def _order(ip: IP) -> tuple[int, int]:
    return ip.version, int(ip)


def _resolved(walk: Walk) -> dict[IP, str]:
    """Neighbour tables of IPv4 and IPv6, without the entries that failed."""
    found: dict[IP, str] = {}
    kinds, states = walk.numbers("ipNetToPhysicalType"), walk.numbers("ipNetToPhysicalState")
    for index, value in walk.rows("ipNetToPhysicalPhysAddress").items():
        ip, own = usable(inet(index, 1)[0]), card(value)
        if ip and own and kinds.get(index) not in (2, 5) and states.get(index) not in (5, 7):
            found[ip] = own
    kinds = walk.numbers("ipNetToMediaType")
    for index, value in walk.rows("ipNetToMediaPhysAddress").items():
        ip, own = usable(packed(index[1:])) if len(index) == 5 else None, card(value)
        if ip and own and kinds.get(index) != 2:
            found.setdefault(ip, own)
    return found


def _routes(walk: Walk, own: Iterable[IP], found: Equipment) -> None:
    """Networks reached through another router, grouped by next hop."""
    ways: dict[IP, list[str]] = defaultdict(list)
    for index, kind in walk.numbers("inetCidrRouteType").items():
        target, at = inet(index, 0)
        if kind != REMOTE or target is None or len(index) < at + 2 or index[at] > target.max_prefixlen:
            continue
        # After the length of the prefix comes the policy, an identifier preceded by its own length.
        if (hop := usable(inet(index, at + 2 + index[at + 1])[0])) is not None:
            ways[hop].append(f"{target}/{index[at]}")
    for index, kind in walk.numbers("ipCidrRouteType").items():
        if kind == REMOTE and len(index) == 13 and (hop := usable(packed(index[9:]))) is not None:
            try:
                ways[hop].append(str(ip_network(f"{packed(index[:4])}/{packed(index[4:8])}")))
            except ValueError:
                continue
    record, mine = found.record, set(own)
    for hop in sorted(ways.keys() - mine, key=_order):
        networks = sorted(set(ways[hop]))
        found.links.append(LinkFact(
            "route", record.key, f"ip:{hop}", "snmp", "routing table", score("route", "snmp", "routing table"),
            record.seen_at, detail={"networks": networks[:MAX_ROUTES], "count": len(networks)}))


# Neighbours that announce themselves

@dataclass(slots=True)
class _Neighbour:
    """The other end of a port, in its own words. The record has an address or a card, or neither."""
    port: str
    remote_port: str
    source: str
    record: HostRecord
    name: str
    platform: str = ""
    port_card: str | None = None        # of its port, which can differ from the one of the device

    @property
    def references(self) -> list[str]:
        """What can designate it in the inventory, the surest first."""
        found = (("mac", self.record.mac), ("ip", self.record.ip), ("name", self.name), ("mac", self.port_card))
        return list(dict.fromkeys(f"{kind}:{value}" for kind, value in found if value))


def _neighbours(walk: Walk, ports: dict[int, Port], found: Equipment) -> None:
    local, at = found.record.key, found.record.seen_at
    everyone = [n for n in (*_lldp(walk, ports), *_cdp(walk, ports)) if n.references]
    if len(everyone) > MAX_NEIGHBOURS:
        found.cut["lldpRemChassisId"] = MAX_NEIGHBOURS
        del everyone[MAX_NEIGHBOURS:]
    known: dict[str, list[tuple[_Neighbour, list[str]]]] = defaultdict(list)
    for item in everyone:
        names = item.references
        # LLDP and CDP often announce the same device. One reference for both keeps it single on the map.
        same = next((others for other, others in known[item.port] if other.source != item.source and (
            set(names) & set(others) or first_label(item.name) == first_label(other.name) != "")), None)
        if same is not None:
            names = list(dict.fromkeys((same[0], *names)))
        known[item.port].append((item, names))
        detail = {"name": item.name, "platform": item.platform, "also": names[1:]}
        found.links.append(LinkFact("physical", local, names[0], item.source, "neighbour table",
                                    score("link", item.source, "neighbour table"), at, item.port, item.remote_port,
                                    {k: v for k, v in detail.items() if v}))
        if (record := item.record).ip is not None or record.mac is not None:
            origin = {"device": local.partition(":")[2], "port": item.port}
            record.seen_at, record.facts = at, [replace(f, seen_at=at, detail=origin) for f in record.facts]
            found.neighbours.append(record)


def _lldp(walk: Walk, ports: dict[int, Port]) -> Iterator[_Neighbour]:
    local = _lldp_ports(walk, ports)
    managed: dict[Oid, IP] = {}
    for index in sorted(walk.rows("lldpRemManAddrIfSubtype")):
        ip = usable(inet(index, 3)[0])
        if ip and (index[:3] not in managed or managed[index[:3]].version > ip.version):
            managed[index[:3]] = ip
    # The first number of the index is a date: only the last state of a neighbour counts.
    latest = {index[1:]: index for index in sorted(walk.rows("lldpRemChassisId")) if len(index) == 3}
    for (slot, _), index in sorted(latest.items()):
        kind, chassis = walk.number("lldpRemChassisIdSubtype", index), walk.value("lldpRemChassisId", index)
        own = card(chassis) if kind == 4 else None
        ip = managed.get(index) or (_family(octets(chassis)) if kind == 5 else None)
        record = HostRecord(ip, own, "unknown", "lldp-neighbour")
        name, described = walk.text("lldpRemSysName", index), walk.text("lldpRemSysDesc", index)
        system, model, firmware = describe(described)
        _claim(record, "hostname", name, "system name", "lldp")
        for attribute, value in (("os", system), ("model", model), ("firmware", firmware)):
            _claim(record, attribute, value, "system description", "lldp")
        for role in _lldp_roles(walk.value("lldpRemSysCapEnabled", index)):
            _claim(record, "lldp.capability", role, "capabilities", "lldp")
        port, port_card = _remote_port(walk, index)
        yield _Neighbour(local(slot), port, "lldp", record, name or ("" if own or ip else text(chassis)),
                         model or system or clean(described, 60), port_card)


def _family(raw: bytes) -> IP | None:
    """A network address of LLDP starts with the number of its family."""
    return usable(packed(raw[1:])) if raw[:1] in (b"\1", b"\2") else None


def _remote_port(walk: Walk, index: Oid) -> tuple[str, str | None]:
    """Name of the port at the other end, and its own hardware address when this is what identifies it."""
    value, described = walk.value("lldpRemPortId", index), walk.text("lldpRemPortDesc", index, 60)
    if walk.number("lldpRemPortIdSubtype", index) == 3 and (own := card(value)):
        return short_port(described) or own, own
    name = text(value, 60)
    # A number is the least readable name. The description is preferred when it says more.
    return short_port(described if name.isdecimal() and described and not described.isdecimal() else name), None


def _lldp_ports(walk: Walk, ports: dict[int, Port]) -> Callable[[int], str]:
    """LLDP numbers the ports in its own way. Their name, their description or their card give the interface."""
    names: dict[str, str] = {}
    cards: dict[str, set[str]] = defaultdict(set)
    bridge = walk.numbers("dot1dBasePortIfIndex")
    for port in ports.values():
        for text_ in (port.name, short_port(str(port.detail.get("description", "")))):
            names.setdefault(text_.casefold(), port.name)
        if port.card:
            cards[port.card].add(port.name)

    def name(slot: int) -> str:
        value, described = walk.value("lldpLocPortId", (slot,)), walk.text("lldpLocPortDesc", (slot,), 60)
        own = card(value) if walk.number("lldpLocPortIdSubtype", (slot,)) == 3 else None
        said = "" if own else text(value, 60)
        for candidate in (said, described):
            if candidate and (known := names.get(short_port(candidate).casefold())):
                return known
        if own and len(cards[own]) == 1:
            return next(iter(cards[own]))
        # The number is the one of the port of the bridge, or of the interface when the device is not one.
        for interface in (int(said) if said.isdecimal() else 0, bridge.get((slot,), 0) if bridge else slot):
            if interface in ports:
                return ports[interface].name
        return short_port(said or described) or str(slot)
    return name


def _cdp(walk: Walk, ports: dict[int, Port]) -> Iterator[_Neighbour]:
    for index in sorted(i for i in walk.rows("cdpCacheDeviceId") if len(i) == 2):
        announced = walk.text("cdpCacheDeviceId", index)
        # NX-OS adds the serial number. Telephones and access points can announce their card.
        numbered = re.fullmatch(r"(.+?)\((\w{5,20})\)", announced)
        name = numbered[1] if numbered else announced
        own = re.fullmatch(r"(?:SEP|ATA|AP)?([0-9A-Fa-f]{12})", name)
        ip = address(walk.value("cdpCacheAddress", index)) \
            if walk.number("cdpCacheAddressType", index) in (1, 20, None) else None
        record = HostRecord(usable(ip), parse_mac(own[1]) if own else None, "unknown", "cdp-neighbour")
        platform = re.sub(r"^cisco ", "", walk.text("cdpCachePlatform", index, 80), flags=re.I)
        for attribute, value, method in (
                ("hostname", name, "device id"), ("serial", serial(numbered[2]) if numbered else "", "device id"),
                ("model", platform, "platform"),
                ("os", describe(walk.text("cdpCacheVersion", index, 512))[0], "software version")):
            _claim(record, attribute, value, method, "cdp")
        bits = int.from_bytes(octets(walk.value("cdpCacheCapabilities", index))[-4:])
        for n, role in enumerate(_CDP_ROLES):
            if bits >> n & 1:
                _claim(record, "cdp.capability", role, "capabilities", "cdp")
        yield _Neighbour(ports[index[0]].name if index[0] in ports else f"#{index[0]}",
                         short_port(walk.text("cdpCacheDevicePort", index, 60)), "cdp", record, name, platform)


# Bridge

def vlan_names(walk: Walk) -> dict[int, str]:
    """VLANs declared on the device."""
    # The numbers from 1002 to 1005 are reserved for networks of the past.
    found = {i[1]: walk.text("vtpVlanName", i, 60) for i in walk.rows("vtpVlanName")
             if len(i) == 2 and not 1002 <= i[1] <= 1005}
    found |= {i[0]: walk.text("dot1qVlanStaticName", i, 60) for i in walk.rows("dot1qVlanStaticName")
              if len(i) == 1}
    return {vlan: name for vlan, name in found.items() if 1 <= vlan <= 4094}


def _bridge(walk: Walk, ports: dict[int, Port], own: set[str | None], vlans: dict[int, str],
            found: Equipment) -> None:
    """Addresses learned behind each port. The path between the port and the device stays unknown."""
    record = found.record
    wires = {i[0]: interface for i, interface in walk.numbers("dot1dBasePortIfIndex").items() if len(i) == 1}
    count = max(walk.number("dot1dBaseNumPorts") or 0, len(wires))
    if count > 1 and any(port.kind == RADIO for port in ports.values()):
        _claim(record, "snmp.capability", "wlan", "bridge table")
    elif count >= SWITCH_PORTS:
        _claim(record, "snmp.capability", "bridge", "bridge table")
    access = {wires.get(i[0], 0): vlan for i, vlan in walk.numbers("dot1qPvid").items() if len(i) == 1}
    access |= {i[0]: vlan for i, vlan in walk.numbers("vmVlan").items() if len(i) == 1}
    for interface, vlan in access.items():
        if interface in ports and 1 <= vlan <= 4094:
            ports[interface].detail["vlan"] = vlan
    below = _below(walk, ports, {x.local_port for x in found.links if x.kind == "physical"})
    learned: dict[str, list[LinkFact]] = defaultdict(list)
    seen: dict[str, set[int]] = defaultdict(set)
    for slot, other, vlan in _learned(walk, vlans):
        if other in own:
            continue
        seen[other].add(vlan)
        interface = wires.get(slot, 0)
        name = ports[interface].name if interface in ports else str(slot)
        detail: dict[str, Any] = {"vlan": vlan, "vlan_name": vlans.get(vlan)}
        if interface in below:
            name, detail["learned_on"] = below[interface], name
        learned[name].append(LinkFact("forwarding", record.key, f"mac:{other}", "snmp", "forwarding table",
                                      score("link", "snmp", "forwarding table"), record.seen_at, name,
                                      detail={k: v for k, v in detail.items() if v} or None))
    whole = not walk.unfinished.keys() & {"dot1qTpFdbPort", "dot1dTpFdbPort"}
    for links in learned.values():
        # The part that was not read can hold other addresses of this port, and other VLANs of this card.
        if whole or len({x.remote for x in links}) > 1:
            found.links += links
    found.vlans = {other: vlan for other, (vlan, *more) in seen.items() if whole and vlan and not more}


def _below(walk: Walk, ports: dict[int, Port], announced: set[str]) -> dict[int, str]:
    """The port under each logical interface: an aggregate, or a unit of Junos.

    The addresses are learned on the whole, and the cables are announced on its ports. With several ports, only a
    cable tells which one.
    """
    upper: dict[int, list[int]] = defaultdict(list)
    lower: dict[int, list[int]] = defaultdict(list)
    for index, state in walk.numbers("ifStackStatus").items():
        if len(index) != 2 or state != 1 or index[0] not in ports or index[1] not in ports:
            continue
        upper[index[1]].append(index[0])
        lower[index[0]].append(index[1])
        whole = ports[index[0]]
        # Some equipment declares its aggregates as virtual interfaces, like many other things.
        if whole.kind == AGGREGATE or (whole.kind == VIRTUAL and re.match(r"po\d|port-?channel", whole.name, re.I)):
            ports[index[1]].detail["aggregate"] = whole.name
    found: dict[int, str] = {}
    climbing = [i for i, port in ports.items() if port.name in announced]
    for interface in climbing:                # The list grows while it is read, one layer after the other.
        for above in upper[interface]:
            if above not in found:
                found[above] = found.get(interface, ports[interface].name)
                climbing.append(above)
    return {i: ports[members[0]].name for i, members in lower.items() if len(members) == 1} | found


def _learned(walk: Walk, vlans: dict[int, str]) -> Iterator[tuple[int, str, int]]:
    """Port of the bridge, hardware address and VLAN of each address learned from the traffic."""
    tables: dict[int, set[int]] = defaultdict(set)
    for index, table in walk.numbers("dot1qVlanFdbId").items():
        if len(index) == 2:
            tables[table].add(index[1])
    known: set[str] = set()
    for table_name, size in (("dot1qTpFdb", 7), ("dot1dTpFdb", 6)):
        states = walk.numbers(f"{table_name}Status")
        for index, slot in walk.numbers(f"{table_name}Port").items():
            if len(index) != size or not slot or states.get(index, LEARNED) != LEARNED or max(index[-6:]) > 255:
                continue
            other = parse_mac(bytes(index[-6:]))
            if other is None or (size == 6 and other in known):
                continue
            known.add(other)
            # A table shared by several VLANs does not tell which one. Without the list, its number is often the
            # one of the VLAN, which is only believed when this VLAN exists.
            table = index[0] if size == 7 else 0
            choices = tables.get(table, set()) if tables else {table} & vlans.keys()
            yield slot, other, next(iter(choices)) if len(choices) == 1 else 0
