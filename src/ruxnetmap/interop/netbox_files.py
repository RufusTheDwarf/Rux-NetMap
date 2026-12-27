"""CSV files for the bulk import of NetBox, in the order in which they must be imported.

Written for the import forms of NetBox 4.7.8. NetBox is a reference: it receives what is at least probable,
and a weaker guess is only written as a comment. It also requires fields that nobody observed. They get a
value that says so, and the README explains each of them.
"""
from __future__ import annotations

import csv
import io
import re
import zipfile
from collections import defaultdict
from ipaddress import ip_address
from typing import IO, Any

from ruxnetmap import config
from ruxnetmap.core import words
from ruxnetmap.core.i18n import N_, _
from ruxnetmap.core.inventory import Device, Presence
from ruxnetmap.core.model import Level
from ruxnetmap.core.text import clean, spreadsheet_safe, utc_now
from ruxnetmap.intel.oui import organisation
from ruxnetmap.interop.export import Selection, shown, slug
from ruxnetmap.topology.graph import Layer

UNKNOWN = N_("Unknown")
_REMARKS = ("location", "owner", "contact", "criticality", "vlan", "notes")
_SURE = (Level.CONFIRMED, Level.HIGH, Level.PROBABLE)
# The status of a device in NetBox. The others are active.
_STATUS = {Presence.NOT_OBSERVED: "offline", Presence.UNREACHABLE: "offline",
           Presence.REMOVED: "decommissioning", Presence.DECOMMISSIONED: "decommissioning"}
_DNS = re.compile(r"[0-9A-Za-z_-]+(\.[0-9A-Za-z_-]+)*\.?")          # accepted by NetBox as a DNS name

# File, menu of NetBox and columns of its import form.
SHEETS: dict[str, tuple[str, tuple[str, ...]]] = {
    "sites": ("Organization > Sites", ("name", "slug", "status")),
    "manufacturers": ("Devices > Manufacturers", ("name", "slug")),
    "device-types": ("Devices > Device Types", ("manufacturer", "model", "slug", "u_height")),
    "device-roles": ("Devices > Device Roles", ("name", "slug", "color")),
    "platforms": ("Devices > Platforms", ("name", "slug")),
    "tags": ("Customization > Tags", ("name", "slug", "color")),
    "devices": ("Devices > Devices", ("name", "role", "manufacturer", "device_type", "platform", "serial",
                                      "asset_tag", "status", "site", "description", "comments", "tags")),
    "interfaces": ("Devices > Interfaces", ("device", "name", "type", "enabled", "description")),
    "mac-addresses": ("Devices > MAC Addresses", ("mac_address", "device", "interface", "is_primary",
                                                  "description")),
    "prefixes": ("IPAM > Prefixes", ("prefix", "status", "description")),
    "ip-addresses": ("IPAM > IP Addresses", ("address", "status", "dns_name", "device", "interface", "is_primary")),
    "services": ("IPAM > Application Services", ("parent_object_type", "parent", "name", "port_mappings",
                                                 "description")),
}


class _Names:
    """Objects that others refer to by name: each name once, in the length NetBox accepts, with its own slug."""

    def __init__(self, limit: int = 100):
        self.limit = limit
        self.known: dict[str, str] = {}
        self.slugs: dict[str, str] = {}

    def add(self, name: str) -> str:
        """The name under which the object exists. Two spellings that only differ by case are one object."""
        name = clean(name, self.limit)
        if name.casefold() not in self.known:
            base, number = slug(name), 1
            while (found := base if number == 1 else f"{base}-{number}") in self.slugs.values():
                number += 1
            self.known[name.casefold()] = name
            self.slugs[name] = found
        return self.known[name.casefold()]


class _Files:
    def __init__(self, chosen: Selection):
        self.chosen = chosen
        self.rows: dict[str, list[tuple[Any, ...]]] = {name: [] for name in SHEETS}
        self.makers, self.roles, self.platforms, self.tags = _Names(), _Names(), _Names(), _Names()
        self.types: dict[str, _Names] = defaultdict(_Names)
        self.devices: set[str] = set()
        self.assets: set[str] = set()
        self.addresses: set[str] = set()
        self.shared = self.local = 0
        self.site = clean(chosen.ws.name, 100)
        # Size of the segment of each address, unless it is only a convention.
        self.sizes: dict[tuple[str, str], int] = {}
        for edge in chosen.graph.edges:
            segment = chosen.graph.nodes[edge.b]
            if edge.layer is Layer.MEMBERSHIP and segment.network is not None and not segment.assumed:
                for ip in edge.a_port.split(", "):
                    self.sizes[edge.a, ip] = segment.network.prefixlen

    def build(self) -> None:
        for device in self.chosen.devices:
            self.chosen.cancel.check()
            self._device(device)
        self.rows["sites"].append((self.site, slug(self.site), "active"))
        self.rows["manufacturers"] = list(self.makers.slugs.items())
        self.rows["device-types"] = [(maker, model, f"{self.makers.slugs[maker]}-{key}"[:100], 0)
                                     for maker, models in self.types.items() for model, key in models.slugs.items()]
        self.rows["device-roles"] = [(name, key, "9e9e9e") for name, key in self.roles.slugs.items()]
        self.rows["platforms"] = list(self.platforms.slugs.items())
        self.rows["tags"] = [(name, key, "9e9e9e") for name, key in self.tags.slugs.items()]
        self.rows["prefixes"] = [(node.title, "active", clean(node.subtitle, 200))
                                 for node in self.chosen.graph.segments() if not node.assumed]

    def _name(self, device: Device) -> str:
        """Other files refer to a device by its name, which must be unique."""
        name, number = clean(device.title, 64), 1
        while name.casefold() in self.devices:
            number += 1
            end = f" ({device.ip or device.id[-8:]})" if number == 2 else f" ({number})"
            name = clean(device.title, 64 - len(end)) + end
        self.devices.add(name.casefold())
        return name

    def _device(self, device: Device) -> None:
        name, remarks = self._name(device), []

        def sure(attribute: str) -> str:
            """The value when it is at least probable. A weaker one becomes a remark."""
            found, text = device.values.get(attribute), shown(device, attribute)
            if found is None or found.level in _SURE:
                return text
            remarks.append(_("{attribute} not certain: {value}", attribute=words.attribute(attribute), value=text))
            return ""

        role = self.roles.add(sure("type") or _(UNKNOWN))
        maker = self.makers.add(sure("vendor") or _(UNKNOWN))
        model = self.types[maker].add(sure("model") or _(UNKNOWN))
        platform = sure("os")
        asset = clean(device.get("asset"), 50)
        if asset in self.assets:
            remarks.append(_("Asset tag already used: {value}", value=asset))
            asset = ""
        self.assets |= {asset} - {""}
        seen = _("Last seen on {date}", date=device.last_seen[:10])
        if device.presence is Presence.UNVERIFIED:
            seen = _("Known from a file or a cache, nothing has answered yet")
        remarks += [f"{words.attribute(attribute)}: {value}" for attribute in _REMARKS
                    if (value := " ".join(shown(device, attribute).split()))]
        self.rows["devices"].append((
            name, role, maker, model, self.platforms.add(platform) if platform else "",
            clean(device.get("serial"), 50), asset, _STATUS.get(device.presence, "active"),
            self.site, seen, ". ".join(remarks),
            ",".join(self.tags.slugs[self.tags.add(tag)] for tag in device.tags)))
        self._interfaces(device, name)
        for service in device.open_services:
            what = service.software or (_("Usual service of this port, not verified") if service.score < 55 else "")
            self.rows["services"].append(("dcim.device", name, service.name or service.key, service.key,
                                          clean(what, 200)))

    def _interfaces(self, device: Device, name: str) -> None:
        """One interface per card. Nothing on the network tells its name, so it takes the one of its address."""
        cards: dict[str, None] = {}
        wide = (ip for ip in device.ips if ":" in ip and not ip_address(ip).is_link_local)
        main = {4: device.ip, 6: next(wide, "")}
        for address in device.current:
            card = address.mac or address.ip
            if card not in cards:
                cards[card] = None
                self.rows["interfaces"].append((name, card, "other", "true", _("Name not observed")))
                if address.mac:
                    self.rows["mac-addresses"].append((address.mac, name, card, "true",
                                                       clean(organisation(address.mac), 200)))
            if not address.ip:
                continue
            ip = ip_address(address.ip)
            if ip.is_link_local and ip.version == 6:
                self.local += 1
            elif address.ip in self.addresses:
                self.shared += 1
            else:
                self.addresses.add(address.ip)
                host = device.get("hostname")
                self.rows["ip-addresses"].append((
                    f"{ip}/{self.sizes.get((device.id, address.ip), ip.max_prefixlen)}",
                    "deprecated" if device.presence.manual else "active",
                    host if address.ip == device.ip and _DNS.fullmatch(host) else "", name, card,
                    "true" if address.ip == main[ip.version] else "false"))


def write(chosen: Selection, out: IO[bytes]) -> None:
    files = _Files(chosen)
    files.build()
    kept = [name for name, rows in files.rows.items() if rows]
    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as archive:
        archive.writestr("README.txt", _readme(files, kept))
        for number, name in enumerate(kept, 1):
            text = io.StringIO(newline="")
            writer = csv.writer(text)
            writer.writerow(SHEETS[name][1])
            writer.writerows([spreadsheet_safe(cell) for cell in row] for row in files.rows[name])
            archive.writestr(f"{number:02}-{name}.csv", text.getvalue().encode())


def _readme(files: _Files, kept: list[str]) -> bytes:
    steps = [f"  {number:2}. {SHEETS[name][0]:<30} {number:02}-{name}.csv ({len(files.rows[name])})"
             for number, name in enumerate(kept, 1)]
    lines = [
        _("{name}, inventory for NetBox", name=files.site), "",
        _("Written by {name} {version} on {date} UTC for the bulk import of NetBox 4.7.", name=config.APP,
          version=config.VERSION, date=utc_now()[:16].replace("T", " ")), "",
        *([_("Only the devices of this search: {query}", query=files.chosen.query.text), ""]
          if files.chosen.query else []),
        _("Order"), "",
        _("In NetBox, open each menu, choose Import, then the file. Select the format CSV and the delimiter Comma. "
          "Each file needs the objects of the previous ones."), "", *steps, "",
        _("What to check first"), "",
        "- " + _("NetBox refuses a whole file when one of its lines already exists. Remove the lines of the "
                 "objects you already have, or give yours the same names."),
        "- " + _("Every device goes to the site {site}. To use another site, replace this name in the files.",
                 site=files.site),
        "- " + _("NetBox requires a role, a manufacturer and a model. {unknown} means that nothing reliable was "
                 "observed. A weaker guess is in the comments of the device.", unknown=_(UNKNOWN)),
        "- " + _("The height of every model is 0 U, which means outside a rack, because it was not observed."),
        "- " + _("The name of an interface is not visible from the network. It takes its hardware address, or "
                 "its IP address when the card is behind a router."),
        "- " + _("An address in /32 or /128 belongs to a segment whose size is not known."),
        "- " + _("The status is Offline for the devices that did not answer the last scan, Decommissioning for "
                 "those that were removed or decommissioned here, and Active for the others, even when only a file "
                 "describes them."),
        "- " + _("The services need NetBox 4.7. Older versions use other columns: leave this file out."),
    ]
    if files.shared:
        lines.append("- " + _("Addresses used by several devices, given to the first one only: {count}",
                              count=files.shared))
    if files.local:
        lines.append("- " + _("Local IPv6 addresses (fe80::/10), left out: {count}", count=files.local))
    return ("\n".join(lines) + "\n").encode("utf-8-sig")
