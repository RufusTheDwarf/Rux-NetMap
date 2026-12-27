"""Readable names of attributes, sources and methods, shared by the interface, the command line and the reports."""

from __future__ import annotations

from ruxnetmap.core.i18n import N_, Message, _
from ruxnetmap.core.inventory import MANUAL_FIELDS

ATTRIBUTES: dict[str, str] = {
    **MANUAL_FIELDS,
    "hostname": N_("Name"), "alias.hostname": N_("Announced name"), "domain": N_("Domain"),
    "workgroup": N_("Workgroup"), "nic_vendor": N_("Network card"), "nic.role": N_("Kind of address"),
    "nic.platform": N_("Virtual platform"), "role": N_("Role on the network"), "os.cpe": N_("System identifier"),
    "hardware.cpe": N_("Hardware identifier"), "http.title": N_("Page title"), "http.server": N_("Web server"),
    "http.realm": N_("Authentication realm"), "upnp.server": N_("UPnP server"), "upnp.type": N_("UPnP type"),
    "upnp.udn": N_("UPnP identifier"), "mdns.service": N_("Announced services"), "ssh.hostkey": N_("SSH host key"),
    "smb.dialects": N_("SMB versions"), "smb.signing": N_("SMB signature"), "smb1.signing": N_("SMB 1 signature"),
    "snmp.engine": N_("SNMP engine"), "snmp.objectid": N_("SNMP object"), "contact": N_("Contact"),
    "snmp.description": N_("SNMP description"), "interface": N_("Interfaces"),
    "interface.mac": N_("Interface hardware address"), "vlan.name": N_("VLANs of the equipment"),
    "ipv6.identifier": N_("IPv6 identifier"), "gateway": N_("Gateway"), "gateway.address": N_("Gateway address"),
    "ttl": N_("Time to live"), "distance": N_("Distance in hops"), "arp.conflict": N_("Address conflict"),
    "nic.remote": N_("Address seen through a router"), "maker.type": N_("Usual products of the manufacturer"),
    "imported.type": N_("Imported type"), "nmap.osmatch": N_("Systems compared by Nmap"),
    "nmap.devicetype": N_("Type reported by Nmap"), "nmap.script": N_("Script results"),
    "interface.address": N_("Interface address"), "lldp.capability": N_("LLDP capabilities"),
    "snmp.capability": N_("SNMP capabilities"), "cdp.capability": N_("CDP capabilities"),
    "uptime": N_("Running since"), "asset": N_("Asset tag"), "netbox.status": N_("State in NetBox"),
}

# Useful to understand a conclusion, too technical for a first reading.
TECHNICAL = frozenset({
    "maker.type", "imported.type", "nic.role", "nic.remote", "ttl", "distance", "gateway.address", "nmap.osmatch",
    "nmap.devicetype", "nmap.script", "os.cpe", "hardware.cpe", "ipv6.identifier", "upnp.udn", "upnp.type",
    "snmp.engine", "smb1.signing", "arp.conflict", "interface.address", "snmp.objectid", "snmp.description",
    "interface", "interface.mac"})

SOURCES: dict[str, str] = {
    "operator": N_("Operator"), "import": N_("Imported file"), "nmap": "Nmap", "snmp": "SNMP", "lldp": "LLDP",
    "cdp": "CDP", "mdns": "mDNS", "ssdp": "SSDP", "upnp": "UPnP", "dns": "DNS", "netbios": "NetBIOS", "tls": "TLS",
    "http": "HTTP", "banner": N_("Service banner"), "icmp": "ICMP", "arp": "ARP", "ndp": "NDP", "tcp": "TCP",
    "dhcp": "DHCP", "ieee": N_("IEEE registry"), "rules": N_("Classification rules"),
    "local system": N_("This computer"), "resolver": N_("System resolver"), "capture": N_("Capture"),
    "route": N_("Observed route"), "neighbor": N_("Neighbour table"),
}

METHODS: dict[str, str] = {
    "manual entry": N_("entered by hand"),
    "ptr": N_("reverse name"),
    "generic ptr": N_("automatic reverse name"),
    "host record": N_("host record"),
    "txt record": N_("text record"),
    "device info": N_("device information"),
    "service announcement": N_("service announcement"),
    "node status": N_("node status"),
    "registry": N_("registered prefix"),
    "device maker": N_("manufacturer of devices"),
    "address type": N_("type of address"),
    "server header": N_("server header"),
    "search answer": N_("answer to a search"),
    "description": N_("device description"),
    "certificate": N_("certificate"),
    "service detection": N_("service detection"),
    "os class": N_("system comparison"),
    "echo reply": N_("echo answer"),
    "first hop": N_("first hop"),
    "initial ttl": N_("initial time to live"),
    "resolver configuration": N_("DNS configuration"),
    "cache": N_("name cache"),
    "service banner": N_("service banner"),
    "connect": N_("connection"),
    "router flag": N_("router announcement"),
    "routing table": N_("routing table"),
    "configuration": N_("configuration"),
    "os detection": N_("system detection"),
    "port state": N_("state of the port"),
    "friendly name": N_("friendly name"),
    "entity": N_("hardware inventory"),
    "sysName": N_("system name"),
    "sysDescr": N_("system description"),
    "sysObjectID": N_("object identifier"),
    "sysLocation": N_("declared location"),
    "sysContact": N_("declared contact"),
    "sysUpTime": N_("start of the SNMP agent"),
    "engine identifier": N_("engine identifier"),
    "interface table": N_("table of the interfaces"),
    "address table": N_("table of the addresses"),
    "arp table": N_("neighbour table"),
    "forwarding table": N_("addresses learned by a switch"),
    "bridge table": N_("ports of the bridge"),
    "forwarding": N_("routing function"),
    "printer table": N_("printer table"),
    "VLAN table": N_("table of the VLANs"),
    "local capabilities": N_("declared functions"),
    "capabilities": N_("declared functions"),
    "neighbour table": N_("table of the neighbours"),
    "enterprise number": N_("manufacturer number"),
    "system name": N_("system name"),
    "system description": N_("system description"),
    "platform": N_("platform"),
    "device id": N_("device identifier"),
    "software version": N_("software version"),
    "host name option": N_("name option"),
    "table": N_("usual port"),
    "banner": N_("banner"),
    "http headers": N_("page headers"),
    "tls handshake": N_("TLS exchange"),
    "probed": N_("version detection"),
}


def attribute(name: str) -> str:
    return _(ATTRIBUTES[name]) if name in ATTRIBUTES else name


def source(name: str) -> str:
    return _(SOURCES.get(name, name))


def origin(name: str, method: str = "") -> Message:
    """Where a value comes from: "mDNS, host record"."""
    first = Message(SOURCES[name]) if name in SOURCES else Message.of("{name}", name=name)
    if not method or method == name:
        return first
    method, imported, _rest = method.partition(", imported")
    how = Message(METHODS[method]) if method in METHODS else method
    if imported:
        return Message.of("{source}, {method}, read in a file", source=first, method=how)
    return Message.of("{source}, {method}", source=first, method=how)


_VOLUMES = ((1e12, N_("{value} TB")), (1e9, N_("{value} GB")), (1e6, N_("{value} MB")), (1e3, N_("{value} kB")))
_RATES = ((1e9, N_("{value} Gbit/s")), (1e6, N_("{value} Mbit/s")), (1e3, N_("{value} kbit/s")))


def volume(count: float) -> Message:
    """A quantity of data, in the decimal units used for networks."""
    return next((Message.of(text, value=_rounded(count / size)) for size, text in _VOLUMES if count >= size),
                Message.of("{value} bytes", value=int(count)))


def throughput(bits: float) -> Message:
    return next((Message.of(text, value=_rounded(bits / size)) for size, text in _RATES if bits >= size),
                Message.of("{value} bit/s", value=round(bits)))


_UNITS = ((86_400, N_("{count} d")), (3600, N_("{count} h")), (60, N_("{count} min")), (1, N_("{count} s")))


def duration(seconds: float) -> Message:
    """Two units at most: 3 d 4 h, 12 min, 4.2 s."""
    if seconds < 60:
        return Message.of("{count} s", count=_rounded(seconds))
    whole = round(seconds)
    number = next(n for n, (size, _text) in enumerate(_UNITS) if whole >= size)
    (size, text), (next_size, next_text) = _UNITS[number:number + 2]
    count, rest = divmod(whole, size)
    first = Message.of(text, count=count)
    if not (following := rest // next_size):
        return first
    return Message.of("{first} {following}", first=first, following=Message.of(next_text, count=following))


def milliseconds(value: float) -> str:
    return f"{_rounded(value)} ms"


def _rounded(value: float) -> str:
    """Two or three digits that mean something: 0.07, 4.2, 38.5, 412."""
    if 0 < value < 1:
        return f"{value:.2g}" if value >= 0.001 else "0.001"
    return f"{value:.0f}" if value >= 100 else f"{value:.1f}".removesuffix(".0")
