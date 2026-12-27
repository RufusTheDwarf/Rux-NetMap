"""What a manufacturer number and a free description really say about a device."""
from __future__ import annotations

import re

from ruxnetmap.intel import osnames

# Numbers of the IANA registry. Net-SNMP and the other programs are not in this list: their number says nothing
# about the equipment. HP kept one number for its printers and for the switches that became HPE.
MAKERS: dict[tuple[int, ...], str] = {
    (2,): "IBM", (9,): "Cisco", (11,): "HPE", (11, 2, 3, 9): "HP", (43,): "3Com", (45,): "Nortel",
    (171,): "D-Link", (207,): "Allied Telesis", (231,): "Fujitsu", (232,): "HPE", (236,): "Samsung",
    (248,): "Hirschmann", (253,): "Xerox", (311,): "Microsoft", (318,): "APC", (367,): "Ricoh", (368,): "Axis",
    (476,): "Vertiv", (534,): "Eaton", (641,): "Lexmark", (674,): "Dell", (789,): "NetApp", (872,): "AVM",
    (890,): "Zyxel", (1248,): "Epson", (1347,): "Kyocera", (1588,): "Brocade", (1602,): "Canon",
    (1916,): "Extreme Networks", (1991,): "Brocade", (2001,): "OKI", (2011,): "Huawei", (2356,): "LANCOM",
    (2435,): "Brother", (2604,): "Sophos", (2606,): "Rittal", (2620,): "Check Point", (2636,): "Juniper",
    (3097,): "WatchGuard", (3375,): "F5", (3902,): "ZTE", (3955,): "Linksys", (4196,): "Siemens",
    (4329,): "Siemens", (4346,): "Phoenix Contact", (4526,): "NETGEAR", (5624,): "Extreme Networks",
    (5951,): "NetScaler", (6027,): "Dell", (6486,): "Alcatel-Lucent Enterprise", (6527,): "Nokia",
    (6574,): "Synology", (6876,): "VMware", (7779,): "Infoblox", (8691,): "Moxa", (8741,): "SonicWall",
    (11256,): "Stormshield", (11863,): "TP-Link", (12356,): "Fortinet", (14179,): "Cisco",
    (14823,): "HPE Aruba", (14988,): "MikroTik", (17713,): "Cambium Networks", (18334,): "Konica Minolta",
    (19046,): "Lenovo", (24681,): "QNAP", (25053,): "Ruckus", (25461,): "Palo Alto Networks", (25506,): "H3C",
    (29671,): "Cisco Meraki", (30065,): "Arista", (39165,): "Hikvision", (41112,): "Ubiquiti", (47196,): "HPE",
    (55062,): "QNAP",
}
ENTERPRISES = (1, 3, 6, 1, 4, 1)

_VERSION = r".*?\bVersion (?P<v>\d[\w.()]*)"
_UNIFI = r"(?P<m>U(?:S|SW|AP|6|7|DM|XG)(?:-[\w-]+)?), (?P<f>\d+\.\d+\.[\d.]+)"
# How the usual systems describe themselves. The name is the one of the public vulnerability data, and the version
# is only given where it designates one published image.
_SYSTEMS = tuple((re.compile(pattern, re.I | re.S), name) for pattern, name in (
    # Some routers announce the number of their IOS part, such as 15.5(3)S5, which is not a version of IOS XE.
    (r"(?=.*(?:IOS[- ]?XE|LINUX_IOSD|CAT3K_CAA))Cisco IOS.*?\bVersion (?P<v>\d+\.\d+\.\d\w*)?", "Cisco IOS XE"),
    (r"Cisco (?:IOS|Internetwork Operating System) Software" + _VERSION, "Cisco IOS"),
    (r"Cisco NX-OS" + _VERSION, "Cisco NX-OS"),
    (r"Cisco Adaptive Security Appliance" + _VERSION, "Cisco ASA"),
    (r".*\bkernel JUNOS (?P<v>\d[\w.-]*)", "Junos"),
    (r"(?:MikroTik )?RouterOS\b(?: (?P<v>\d[\w.]*) \()?", "MikroTik RouterOS"),
    (r"VMware ESXi (?P<v>\d[\w.]*)", "VMware ESXi"),
    (r"pfSense \S+ (?P<v>\d[\w.-]*)", "pfSense"),
    (r"FreeBSD \S+ (?P<v>\d[\w.-]*)", "FreeBSD"),
    (r".*\bSonicOS\b\D*(?P<v>\d[\w.-]*)", "SonicOS"),
    (_UNIFI, ""),                          # Its system has no name, and the text ends with the one of its kernel.
    (r"Linux \S+ (?P<v>\d\S*)", "Linux"),
    (r".*Software: Windows Version \S+ \(Build (?P<v>\d+)", "Windows"),
))
_MODELS = tuple(re.compile(pattern, re.I | re.S) for pattern in (
    r"Cisco .*?\b(?P<m>[A-Z]+\d[\w-]*) Software \(",
    r"Juniper Networks, Inc\. (?P<m>[a-z]+\d\S*)",
    r"(?:ProCurve|HPE?|Aruba|Hewlett-Packard Company) (?P<m>J\w{4,5} \S+) Switch, revision (?P<f>[\w.]+)",
    r"(?:MikroTik )?RouterOS (?:\d[\w.]* \([\w -]+\) )?(?P<m>[A-Z]\S+)",
    r"Palo Alto Networks (?P<m>PA-\w+)",
    r"SonicWALL (?P<m>.{2,30}?) \(SonicOS",
    _UNIFI,
))
_FAMILIES = frozenset({"HPE Aruba", "Ubiquiti"})       # products, which are not the name of a system
# Written by the manufacturers when nobody filled the field.
_BLANK = frozenset({"", "-", "0", "n/a", "na", "none", "null", "unknown", "undefined", "not set", "not specified",
                    "not available", "default string", "system serial number", "to be filled by o.e.m"})


def maker(kind: tuple[int, ...]) -> str:
    """Manufacturer of an object identifier. The longest known prefix wins."""
    if kind[:len(ENTERPRISES)] != ENTERPRISES:
        return ""
    rest = kind[len(ENTERPRISES):]
    return next((MAKERS[rest[:n]] for n in range(4, 0, -1) if rest[:n] in MAKERS), "")


def describe(description: str, kind: tuple[int, ...] = ()) -> tuple[str, str, str]:
    """System, model and firmware named by a description. What is not recognised gives an empty text."""
    system = ""
    for pattern, name in _SYSTEMS:
        if found := pattern.match(description):
            version = (found.groupdict().get("v") or "").rstrip(".-")
            if name == "Windows":
                # The last number of the identifier tells a workstation from a server.
                name = "Windows Server" if kind[-1:] in ((2,), (3,)) else name
                version = f"(build {version})"
            system = f"{name} {version}".strip()
            if name == "Linux" and (distribution := osnames.short(description[found.end():])):
                system += f" ({distribution})"
            break
    else:
        system = osnames.short(description)
        system = "" if system in _FAMILIES else system
    for pattern in _MODELS:
        if found := pattern.match(description):
            return system, found["m"], found.groupdict().get("f") or ""
    return system, "", ""


def filled(value: str) -> str:
    return "" if value.casefold().strip(" .") in _BLANK else value


def serial(value: str) -> str:
    """A serial number identifies a device for good. A doubtful one would join foreign devices: it is not kept."""
    plausible = (len(value) >= 5 and len(set(value)) > 2 and any(c.isdigit() for c in value)
                 and value not in "0123456789")
    return filled(value) if plausible else ""
