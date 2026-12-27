"""Devices and IP addresses exported by NetBox, in CSV or by its REST API.

The titles and the fields were read in the sources of NetBox 4.7.8, published on 22 December 2026: tables
exported by the interface in English and in French, import forms, and serializers of the REST API. There,
`Type` is the model of a device and `Role` is what we call its type.
"""
from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import DeviceType
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.text import clean
from ruxnetmap.interop import Imported
from ruxnetmap.interop.intake import Entry, Intake, counted
from ruxnetmap.interop.source import Source
from ruxnetmap.interop.table import Table, address_of, describe, first, key, known, type_of, words

_DEVICES = words({
    "name": "name, nom", "status": "status, statut", "site": "site", "area": "location, emplacement",
    "rack": "rack, baie", "position": "position", "role": "role", "vendor": "manufacturer, fabricant",
    "model": "type, device type", "os": "platform, plateforme",
    "address": "ip address, ipv4 address, ipv6 address, oob ip, adresse ip, adresse ipv4, adresse ipv6",
    "serial": "serial, serial number, numero de serie", "asset": "asset tag, etiquette d actif",
    "notes": "description, comments, commentaires", "tags": "tags, etiquettes", "owner": "owner, proprietaire",
    "tenant": "tenant, entite", "contact": "contacts"})
_ADDRESSES = words({
    "address": "ip address, address, adresse ip", "status": "status, statut", "vrf": "vrf", "role": "role",
    "tenant": "tenant, entite", "assigned": "assigned, attribue", "name": "dns name, nom dns",
    "notes": "description, comments, commentaires", "interface": "interface", "primary": "is primary",
    "parent": "parent, device, virtual machine, appareil, machine virtuelle", "tags": "tags, etiquettes"})
_UNUSED = frozenset({"reserved", "deprecated", "reserve", "obsolete"})
_SHOWN = 12              # names quoted in one message

Cells = Mapping[str, list[str]]


def _tables(source: Source) -> tuple[Table | None, Table | None]:
    """The file as a list of devices and as a list of addresses, when its titles are those of NetBox."""
    devices, addresses = Table.find(source, _DEVICES), Table.find(source, _ADDRESSES)
    if addresses and not ({"address", "status"} <= addresses.columns.keys() and len(
            addresses.columns.keys() & {"vrf", "assigned", "name", "parent", "interface", "primary"}) > 1):
        addresses = None
    if devices and not {"name", "status", "site", "role", "vendor", "model"} <= devices.columns.keys():
        devices = None
    return devices, addresses


def _objects(data: Any) -> list[Any] | None:
    """Objects of an answer of the REST API, or of a list made from several answers."""
    found = data.get("results") if isinstance(data, dict) else data
    if not isinstance(found, list) or not all(isinstance(x, dict) for x in found):
        return None
    if not found:
        return found if isinstance(data, dict) and "count" in data else None
    return found if all(_is_device(x) or _is_address(x) for x in found) else None


def _is_device(item: Mapping[str, Any]) -> bool:
    return "device_type" in item and "site" in item


def _is_address(item: Mapping[str, Any]) -> bool:
    return "address" in item and "assigned_object_type" in item


def matches(source: Source) -> bool:
    if source.is_json:
        return _objects(source.json) is not None
    return any(_tables(source))


def load(intake: Intake) -> Imported:
    source = intake.source
    reader = _Reader(intake)
    if source.is_json:
        if (objects := _objects(source.json)) is None:
            raise ImportRejected('"{name}" contains neither devices nor IP addresses of NetBox.', name=source.name)
        for number, item in enumerate(objects, 1):
            where = Message.of("Object {number}", number=number)
            if _is_device(item):
                reader.device(where, _device_cells(item))
            else:
                reader.address(where, _address_cells(item), *_parent(item))
            if number % 500 == 0:
                intake.step(number / len(objects))
        total = source.json.get("count") if isinstance(source.json, dict) else None
        if isinstance(total, int) and total > len(objects):
            # MAX_PAGE_SIZE also applies to ?limit=0, and its default value is 1000.
            intake.notices.append(Message.of(
                "This answer of NetBox holds {count} objects out of {total}. Import the other pages too: a page "
                'holds 1000 objects at most, and the field "next" gives the address of the following one.',
                count=len(objects), total=total))
        return reader.store()
    devices, addresses = _tables(source)
    if (table := addresses or devices or Table.find(source, _DEVICES)) is None or "address" not in table.columns:
        raise ImportRejected('"{name}" is not a list of devices or IP addresses exported by NetBox.',
                             name=source.name)
    for line, cells in table.rows():
        where = Message.of("Line {line}", line=line)
        if cells is None:
            intake.problem(where, Message(N_("it has more cells than titles.")))
        elif table is addresses:
            reader.address(where, cells, first(cells, "parent"), False)
        else:
            reader.device(where, cells)
        if line % 500 == 0:
            intake.step(table.progress(line))
    return reader.store()


class _Reader:
    """Devices of NetBox as entries, with the addresses of one device together."""

    def __init__(self, intake: Intake):
        self.intake = intake
        self.entries: list[Entry] = []
        self.parents: dict[str, Entry] = {}
        self.roles: dict[str, None] = {}
        self.silent = self.unused = 0

    def device(self, where: Message, cells: Cells) -> None:
        ips = self._ips(where, cells)
        if not ips:
            self.silent += not cells.get("address")
            return
        records = [self._record(ip) for ip in ips]
        place = [text for name in ("site", "area", "rack") if (text := first(cells, name))]
        if position := first(cells, "position"):
            place.append(f"U{position.removesuffix('.0')}")
        self._describe(where, records[0], {
            **cells, "location": place, "owner": cells.get("owner") or cells.get("tenant") or []})
        self.intake.declare(records[0], "netbox.status", first(cells, "status"))
        if role := first(cells, "role"):
            if kind := type_of(role):
                self.intake.declare(records[0], "imported.type", kind)
            else:
                self.roles[clean(role, 40)] = None
        self.entries.append(Entry(records, tags=_split(cells.get("tags", ()))))

    def address(self, where: Message, cells: Cells, parent: str, virtual: bool) -> None:
        if key(first(cells, "status")) in _UNUSED:
            self.unused += 1
            return
        if not cells.get("address"):
            self.intake.problem(where, Message(N_("no IP address.")))
        for ip in self._ips(where, cells):
            record = self._record(ip)
            if parent and (entry := self.parents.get(parent)):
                entry.records.append(record)
                if name := first(cells, "name"):
                    self.intake.declare(entry.records[0], "alias.hostname", name)
                continue
            names = [name for name in (parent.partition("\n")[0], first(cells, "name")) if name]
            self._describe(where, record, {"name": names, "notes": list(cells.get("notes", ()))})
            if virtual:
                self.intake.declare(record, "imported.type", DeviceType.VIRTUAL_MACHINE)
            self.entries.append(Entry([record], tags=_split(cells.get("tags", ()))))
            if parent:
                self.parents[parent] = self.entries[-1]

    def store(self) -> Imported:
        notices = self.intake.notices
        self.intake.skipped += self.silent + self.unused
        if self.silent:
            notices.append(counted(
                self.silent, N_("One device has no primary address in NetBox. Nothing would identify it on the "
                                "network, so it was left out."),
                N_("{count} devices have no primary address in NetBox. Nothing would identify them on the network, "
                   "so they were left out.")))
        if self.unused:
            notices.append(counted(
                self.unused, N_("One address is reserved or deprecated in NetBox and was left out."),
                N_("{count} addresses are reserved or deprecated in NetBox and were left out.")))
        if self.roles:
            names = [*self.roles][:_SHOWN] + (["…"] if len(self.roles) > _SHOWN else [])
            notices.append(Message.of("These roles have no equivalent among the types of device: {names}.",
                                      names=", ".join(names)))
        return self.intake.store(self.entries)

    def _record(self, ip: IP) -> HostRecord:
        return HostRecord(ip, None, "unknown", "netbox", None, self.intake.source.date)

    def _ips(self, where: Message, cells: Cells) -> list[IP]:
        found: dict[IP, None] = {}
        wrong = None
        for text in cells.get("address", ()):
            ip = address_of(text)
            if isinstance(ip, Message):
                wrong = ip
            else:
                found[ip] = None
        if wrong is not None:
            self.intake.problem(where, wrong, lost=not found)
        return list(found)

    def _describe(self, where: Message, record: HostRecord, cells: Cells) -> None:
        for problem in describe(self.intake, record, cells):
            self.intake.problem(where, problem, lost=False)


def _split(texts: Iterable[str]) -> list[str]:
    return [tag for text in texts for tag in text.split(",")]


def _text(item: Any, *path: str) -> str:
    """A value inside nested objects, or an empty text."""
    for name in path:
        item = item.get(name) if isinstance(item, dict) else None
    return known(str(item)) if isinstance(item, (str, int, float)) and not isinstance(item, bool) else ""


def _named(item: Mapping[str, Any], **paths: tuple[str, ...]) -> dict[str, list[str]]:
    return {name: [text] for name, path in paths.items() if (text := _text(item, *path))}


def _device_cells(item: Mapping[str, Any]) -> dict[str, list[str]]:
    cells = _named(
        item, name=("name",), status=("status", "label"), site=("site", "name"), area=("location", "name"),
        rack=("rack", "name"), position=("position",), role=("role", "name"), model=("device_type", "model"),
        vendor=("device_type", "manufacturer", "name"), os=("platform", "name"), serial=("serial",),
        asset=("asset_tag",), owner=("owner", "name"), tenant=("tenant", "name"))
    cells["address"] = [text for name in ("primary_ip4", "primary_ip6", "primary_ip", "oob_ip")
                        if (text := _text(item, name, "address"))]
    return cells | _common(item)


def _address_cells(item: Mapping[str, Any]) -> dict[str, list[str]]:
    return _named(item, address=("address",), status=("status", "value"), name=("dns_name",)) | _common(item)


def _common(item: Mapping[str, Any]) -> dict[str, list[str]]:
    tags = item.get("tags")
    return {"notes": [text for name in ("description", "comments") if (text := _text(item, name))],
            "tags": [_text(tag, "name") for tag in tags] if isinstance(tags, list) else []}


def _parent(item: Mapping[str, Any]) -> tuple[str, bool]:
    """The device that has this address: its name, made unique by its identifier, and whether it is virtual."""
    for name in ("device", "virtual_machine"):
        if title := _text(item, "assigned_object", name, "name"):
            return f"{title}\n{name} {_text(item, 'assigned_object', name, 'id')}", name == "virtual_machine"
    return "", False
