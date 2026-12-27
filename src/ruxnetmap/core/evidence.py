"""How much each source can be trusted, in one table shared by the probes and the documentation.

100 is an authoritative source: the equipment itself through an authenticated or
unambiguous protocol. Values below 55 never decide anything on their own.
"""
from __future__ import annotations

SCORES: dict[tuple[str, str, str], int] = {
    # Names. Self-declared names come first, then what a resolver says about an address.
    ("hostname", "snmp", "sysName"): 90,
    ("hostname", "lldp", "system name"): 90,
    ("hostname", "cdp", "device id"): 90,
    ("hostname", "nmap", "smb-os-discovery"): 85,
    ("hostname", "nmap", "rdp-ntlm-info"): 85,
    ("hostname", "mdns", "host record"): 80,
    ("hostname", "netbios", "node status"): 75,
    ("hostname", "nmap", "nbstat"): 75,
    ("hostname", "dhcp", "host name option"): 70,
    ("hostname", "dns", "ptr"): 65,
    ("hostname", "resolver", "cache"): 45,
    ("hostname", "nmap", "service banner"): 45,
    ("hostname", "tls", "certificate"): 35,
    ("hostname", "dns", "generic ptr"): 25,
    # Manufacturer. The registry identifies who bought the address block, not who built the device.
    ("nic_vendor", "ieee", "registry"): 100,
    ("vendor", "snmp", "entity"): 95,
    ("vendor", "upnp", "description"): 85,
    ("vendor", "snmp", "enterprise number"): 80,
    ("vendor", "lldp", "system description"): 75,
    ("vendor", "mdns", "txt record"): 75,
    ("vendor", "ieee", "device maker"): 65,
    ("vendor", "nmap", "os class"): 40,
    # Position. Only the gateway itself can answer a packet that lives for one hop.
    ("gateway.address", "icmp", "first hop"): 85,
    # Model and firmware.
    ("model", "snmp", "entity"): 95,
    ("model", "upnp", "description"): 85,
    ("model", "cdp", "platform"): 90,
    ("model", "mdns", "txt record"): 80, ("model", "mdns", "device info"): 60,
    ("model", "nmap", "ssl-cert"): 30,
    ("firmware", "snmp", "entity"): 90,
    ("firmware", "upnp", "description"): 75,
    ("serial", "snmp", "entity"): 100,
    ("serial", "upnp", "description"): 80,
    # Operating system.
    ("os", "snmp", "sysDescr"): 90,
    ("os", "cdp", "software version"): 90,
    ("os", "lldp", "system description"): 85,
    ("os", "nmap", "smb-os-discovery"): 90,
    ("os", "nmap", "rdp-ntlm-info"): 85,
    ("os", "mdns", "txt record"): 70,
    ("os", "banner", "ssh"): 70,
    ("os", "nmap", "service detection"): 60,
    ("os", "ssdp", "server header"): 45,
    ("os", "icmp", "initial ttl"): 25,
    # Free descriptions, where a program recognises a name or a version.
    ("model", "snmp", "sysDescr"): 60, ("firmware", "snmp", "sysDescr"): 85,
    ("model", "lldp", "system description"): 60, ("firmware", "lldp", "system description"): 75,
    ("serial", "cdp", "device id"): 85, ("serial", "snmp", "printer table"): 95,
    # Typed by an administrator on the equipment, and not always up to date.
    ("location", "snmp", "sysLocation"): 85, ("contact", "snmp", "sysContact"): 85,
    # What an equipment publishes about itself. See SHARED for a reading without authentication.
    ("snmp.description", "snmp", "sysDescr"): 100, ("snmp.objectid", "snmp", "sysObjectID"): 100,
    ("snmp.engine", "snmp", "engine identifier"): 100, ("uptime", "snmp", "sysUpTime"): 95,
    ("snmp.capability", "snmp", "bridge table"): 100, ("snmp.capability", "snmp", "forwarding"): 100,
    ("snmp.capability", "snmp", "printer table"): 100, ("lldp.capability", "snmp", "local capabilities"): 100,
    ("lldp.capability", "lldp", "capabilities"): 95, ("cdp.capability", "cdp", "capabilities"): 95,
    ("interface", "snmp", "interface table"): 100, ("interface.mac", "snmp", "interface table"): 100,
    ("interface.address", "snmp", "address table"): 100, ("vlan.name", "snmp", "VLAN table"): 100,
    # What it says about the others. Its tables keep an entry for minutes or hours after the last frame.
    ("nic.remote", "snmp", "arp table"): 85, ("vlan", "snmp", "forwarding table"): 85,
    ("link", "lldp", "neighbour table"): 95, ("link", "cdp", "neighbour table"): 95,
    ("link", "snmp", "forwarding table"): 85, ("route", "snmp", "routing table"): 95,
    # Packets captured on the network and read here. A file received from elsewhere is limited by IMPORTED.
    ("hostname", "capture", "LLDP system name"): 90, ("hostname", "capture", "CDP device identifier"): 90,
    ("hostname", "capture", "mDNS host record"): 80, ("hostname", "capture", "NetBIOS name"): 75,
    ("hostname", "capture", "DHCP host name"): 70, ("hostname", "capture", "LLMNR answer"): 70,
    ("hostname", "capture", "reverse DNS answer"): 65, ("hostname", "capture", "generic reverse name"): 25,
    ("alias.hostname", "capture", "DNS answer"): 50,
    ("os", "capture", "CDP software version"): 90, ("os", "capture", "LLDP system description"): 85,
    ("model", "capture", "CDP platform"): 90, ("model", "capture", "LLDP system description"): 60,
    ("firmware", "capture", "LLDP system description"): 75, ("serial", "capture", "CDP device identifier"): 85,
    ("vendor", "capture", "LLDP inventory"): 85, ("model", "capture", "LLDP inventory"): 85,
    ("serial", "capture", "LLDP inventory"): 90,
    ("lldp.capability", "capture", "LLDP capabilities"): 95, ("cdp.capability", "capture", "CDP capabilities"): 95,
    ("mdns.service", "capture", "mDNS announcement"): 90, ("upnp.type", "capture", "SSDP announcement"): 85,
    ("upnp.udn", "capture", "SSDP announcement"): 80, ("upnp.server", "capture", "SSDP announcement"): 60,
    ("role", "capture", "DHCP answer"): 95, ("role", "capture", "DHCP option"): 90,
    ("role", "capture", "DNS answer"): 90, ("role", "capture", "forwarded packets"): 80,
    ("role", "capture", "router advertisement"): 95, ("interface.address", "capture", "DHCP lease"): 85,
    ("arp.conflict", "capture", "several answers"): 95,
    ("link", "lldp", "capture"): 95, ("link", "cdp", "capture"): 95,
    # An answered connection proves that a port is open. Only the content tells which protocol it speaks.
    ("service", "capture", "content"): 80, ("service", "capture", "connection"): 25,
}
# A reading that anybody on the path can falsify, such as SNMPv2c, is never an authoritative source.
SHARED = 90
# Files. Nobody verified here what they say, so a value read in a file is never more than probable.
IMPORTED = 75       # limit for what another program observed
DECLARED = 60       # what a person or another inventory wrote


def imported(method: str) -> bool:
    """Whether a value was read in a file. The imports add this mark to the method of what they read."""
    return method.endswith(", imported")


def score(attribute: str, source: str, method: str, default: int = 40) -> int:
    return SCORES.get((attribute, source, method), default)
