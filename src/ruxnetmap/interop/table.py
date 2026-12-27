"""Tables of devices kept by hand, in a spreadsheet or in a text file.

The encoding, the separator and the line of titles are found in the file. Valid lines are imported, and
the others are reported with their number.
"""
from __future__ import annotations

import re
import unicodedata
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from ipaddress import ip_interface
from itertools import islice

from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device, DeviceType
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.text import clean, spreadsheet_safe
from ruxnetmap.interop import Imported
from ruxnetmap.interop.intake import Entry, Intake
from ruxnetmap.interop.source import DamagedRow, Source

DELIMITERS = ";,\t|"
SEARCHED = 30            # lines among which the titles are expected
_BLANK = frozenset({"", "-", "--", "?", "n/a", "n/s", "na", "none", "null", "unknown", "inconnu", "inconnue",
                    "aucun", "aucune", "\u2013", "\u2014"})
_SECRET = re.compile(r"\b(?:password|passwd|pwd|mots? de passe|mdp|passwort|kennwort)\b")


def key(text: str) -> str:
    """A text without accents, case or punctuation, to compare it with the known ones."""
    plain = "".join(c for c in unicodedata.normalize("NFKD", text[:200]) if not unicodedata.combining(c))
    return " ".join(re.sub(r"[\W_]+", " ", plain).casefold().split())


def words(groups: Mapping[str, str]) -> dict[str, str]:
    """Each accepted word with what it means."""
    return {word: meaning for meaning, accepted in groups.items() for word in accepted.split(", ")}


@dataclass(slots=True)
class Table:
    source: Source
    delimiter: str
    line: int                          # where the titles are
    titles: list[str]
    columns: dict[str, list[int]]      # positions of each known column
    others: list[str]                  # titles that mean nothing here

    @classmethod
    def find(cls, source: Source, titles: Mapping[str, str]) -> Table | None:
        """The separator and the line that give the most known titles."""
        best: Table | None = None
        if not source.is_text or source.is_json or source.start.startswith("<"):
            return None
        for delimiter in DELIMITERS:
            try:
                for line, cells in islice(source.rows(delimiter), SEARCHED):
                    found = cls(source, delimiter, line, [clean(cell, 40) for cell in cells], {}, [])
                    for position, cell in enumerate(cells):
                        title = key(cell)
                        column = titles.get(title, titles.get(re.sub(r" ?\d+$", "", title)))     # "IP 2"
                        if column:
                            found.columns.setdefault(column, []).append(position)
                        elif column is None and cell.strip():
                            found.others.append(found.titles[position])
                    if best is None or len(found.columns) > len(best.columns):
                        best = found
            except DamagedRow:
                continue               # This is not a table with this separator.
        return best

    def rows(self) -> Iterator[tuple[int, dict[str, list[str]] | None]]:
        """Cells of each line by column. None when a line has more cells than titles: they would be shifted."""
        for line, cells in self.source.rows(self.delimiter):
            if line <= self.line:
                continue
            if any(cell.strip() for cell in cells[len(self.titles):]):
                yield line, None
                continue
            found = {column: [text for p in positions if p < len(cells) and (text := known(cells[p]))]
                     for column, positions in self.columns.items()}
            yield line, {column: texts for column, texts in found.items() if texts}

    def progress(self, line: int) -> float:
        """Part of the file already read, estimated from the length of its first lines."""
        head = self.source.head
        return line * len(head) / max(head.count(b"\n"), 1) / self.source.size


def known(text: str) -> str:
    """A cell without the words that mean nothing is known."""
    text = text.strip()
    if text.startswith("'") and spreadsheet_safe(text[1:]) == text:
        text = text[1:]                # Our exports put this apostrophe before what looks like a formula.
    return "" if text.strip("[]()<>").casefold() in _BLANK else text


# Types of device, in the words of a person

_EXACT = {**{key(t.value): t for t in DeviceType}, **{key(t.label): t for t in DeviceType}, **{
    word: DeviceType(kind) for word, kind in words({
        "access-point": "ap, wap, borne", "router": "box, gateway, passerelle", "laptop": "portable",
        "smartphone": "mobile, telephone mobile", "desktop": "poste, station, ordinateur, computer",
        "smart-tv": "tv, tele", "industrial": "automate"}).items()}}
# The first match wins, so the precise words come before the general ones.
_LIKE = tuple((DeviceType(kind), re.compile(rf"\b(?:{pattern})\b")) for kind, pattern in (
    ("smartphone", r"smart ?phones?|i ?phones?|natels?|telephones? portables?"),
    ("tablet", r"tablets?|tablettes?|i ?pads?"),
    ("laptop", r"laptops?|notebooks?|ultrabooks?|mac ?books?|(?:pc|ordinateur|poste)s? portables?"),
    ("game-console", r"game consoles?|consoles? de jeux?|playstation|xbox|nintendo"),
    ("smart-tv", r"smart tvs?|televisions?|televiseurs?|apple tv|chromecast"),
    ("camera", r"cameras?|nvr|dvr|cctv|videosurveillance"),
    ("printer", r"printers?|imprimantes?|copiers?|copieurs?|photocopieurs?|multifonctions?|plotters?|traceurs?"),
    ("access-point", r"access points?|points? d acces|bornes? wi ?fi|(?:wi ?fi|wireless|wlan) aps?"),
    ("firewall", r"firewalls?|pare ?feux?|ngfw|utm"),
    ("switch", r"switch(?:es)?|commutateurs?"),
    ("router", r"routers?|routeurs?"),
    ("nas", r"nas|storage|stockage"),
    ("hypervisor", r"hypervis(?:or|eur)s?|esxi?|proxmox|hyper v|vm hosts?|virtuali[sz]ation (?:hosts?|servers?)|"
                   r"(?:hotes?|serveurs?) (?:de )?(?:vms?|virtualisation)"),
    ("kubernetes-node", r"kubernetes|k8s"),
    ("container-host", r"docker|containers?|conteneurs?"),
    ("virtual-machine", r"vms?|virtual (?:machine|server)s?|(?:machine|serveur)s? virtuel(?:le)?s?|vps"),
    ("cloud-instance", r"cloud"),
    ("industrial", r"plcs?|automates? (?:programmables?|industriels?)|scada|hmi|ihm"),
    ("server", r"servers?|serveurs?"),
    ("iot", r"iot|sensors?|capteurs?|thermostats?|domotique|objets? connectes?"),
    ("desktop", r"desktops?|workstations?|pcs?|postes? de travail|stations? de travail|ordinateurs? de bureau")))


def type_of(text: str) -> DeviceType | None:
    """The type meant by a word, in English or in French."""
    word = key(text)
    return _EXACT.get(word) or next((kind for kind, pattern in _LIKE if pattern.search(word)), None)


# Claims of a person

_HOST = re.compile(r"(?=.{1,253}\Z)(?![\d.]+\Z)[A-Za-z0-9_][A-Za-z0-9_-]{0,62}(\.[A-Za-z0-9_-]{1,63})*\.?")
_SPACED = re.compile(r"[0-9A-Fa-f]{2}(?: [0-9A-Fa-f]{2}){5}")          # one card, written 00 11 32 AA BB CC
_VLAN = re.compile(r"(?:vlan\s*)?0*(\d{1,4})(?:\s*[(:-].*)?", re.I)
_LEVELS = words({"low": "low, faible, basse", "normal": "normal, normale, medium, moyen, moyenne, standard",
                 "high": "high, haute, elevee, eleve, important, importante",
                 "critical": "critical, critique, vital, vitale"})


def address_of(text: str) -> IP | Message:
    """The address of a device, with or without its mask, or what is wrong."""
    try:
        found = ip_interface(text.partition("%")[0])
    except ValueError:
        return Message.of('"{text}" is not an IP address.', text=clean(text, 60))
    ip, network = found.ip, found.network
    edge = ip.version == 4 and network.prefixlen < 31 and ip in (network.network_address, network.broadcast_address)
    if edge or ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        return Message.of('"{text}" is not the address of a device.', text=clean(text, 60))
    return ip


def describe(intake: Intake, record: HostRecord, cells: Mapping[str, list[str]]) -> list[Message]:
    """Turn the words of a person into claims. Returns what was not understood."""
    unclear: list[Message] = []
    names = [name for name in cells.get("name", ()) if not re.fullmatch(r"\d+(\.\d+){3}", name)]
    hosts = [name for name in names if _HOST.fullmatch(name)]
    intake.declare(record, "hostname", hosts[0] if hosts else "")
    for other in hosts[1:]:
        intake.declare(record, "alias.hostname", other)
    # Anything else is how people call the device, not how it calls itself.
    others = [name for name in names if name not in hosts]
    intake.declare(record, "alias", others[0] if others else "")
    for column in ("vendor", "model", "serial", "asset", "os", "firmware", "contact"):
        intake.declare(record, column, first(cells, column))
    intake.declare(record, "owner", first(cells, "owner") or first(cells, "user"))
    intake.declare(record, "location", ", ".join(cells.get("location", ())))
    intake.declare(record, "notes", "\n".join((*others[1:], *cells.get("notes", ()))))
    if text := first(cells, "type"):
        if (kind := type_of(text)) is None:
            unclear.append(Message.of('"{text}" is not a known type of device.', text=clean(text, 60)))
        elif kind is not DeviceType.UNKNOWN:
            intake.declare(record, "imported.type", kind)
    if text := first(cells, "criticality"):
        if (level := _LEVELS.get(key(text))) is None:
            unclear.append(Message.of('"{text}" is not a criticality: low, normal, high or critical.',
                                      text=clean(text, 60)))
        intake.declare(record, "criticality", level)
    if text := first(cells, "vlan"):
        number = _VLAN.fullmatch(text)
        if number and 1 <= int(number[1]) <= 4094:
            intake.declare(record, "vlan", number[1])
        else:
            unclear.append(Message.of('"{text}" is not a VLAN identifier, between 1 and 4094.',
                                      text=clean(text, 60)))
    return unclear


def first(cells: Mapping[str, list[str]], column: str) -> str:
    return next(iter(cells.get(column, ())), "")


# The inventory of a person

TITLES = words({
    "name": "name, device, device name, host, hostname, host name, computer, computer name, machine, equipment, "
            "alias, fqdn, dns name, nom, nom d hote, nom de l hote, nom dns, nom de l equipement, "
            "nom de l appareil, nom de la machine, equipement, appareil, hote, designation, libelle",
    "address": "ip, ips, ip address, ip addresses, address, addresses, ipv4, ipv6, ipv4 address, ipv6 address, "
               "adresse, adresses, adresse ip, adresses ip, adresse ipv4, adresse ipv6",
    "mac": "mac, macs, mac address, mac addresses, hardware address, hardware addresses, physical address, "
           "ethernet address, adresse mac, adresses mac, adresse physique, adresse materielle",
    "vendor": "vendor, manufacturer, maker, brand, make, constructeur, fabricant, marque",
    "model": "model, model name, product, modele, produit",
    "serial": "serial, serial number, serial no, s n, sn, service tag, numero de serie, no de serie, n de serie, "
              "num serie, n serie",
    "asset": "asset, asset tag, asset number, inventory number, numero d inventaire, no d inventaire, "
             "n d inventaire",
    "type": "type, device type, kind, category, categorie, type d equipement, type d appareil, type de materiel",
    "os": "os, operating system, system, os version, systeme, systeme d exploitation, platform, plateforme",
    "firmware": "firmware, firmware version, version du firmware, micrologiciel",
    "location": "location, place, site, building, floor, room, rack, localisation, emplacement, lieu, batiment, "
                "etage, salle, local, bureau, baie",
    "owner": "owner, assigned to, responsible, proprietaire, responsable, attribue a, detenteur",
    "user": "user, utilisateur",
    "contact": "contact, contacts, contact person, personne de contact",
    "criticality": "criticality, importance, criticite, niveau de criticite",
    "vlan": "vlan, vlan id, vid, id vlan, id de vlan, numero de vlan, no de vlan, n de vlan, n vlan",
    "tags": "tag, tags, labels, keywords, groups, etiquette, etiquettes, mots cles, groupes",
    "notes": "note, notes, comment, comments, remark, remarks, description, remarque, remarques, commentaire, "
             "commentaires, observations",
    "first": "first seen, premiere observation",
    "last": "last seen, derniere observation",
    "id": "device id",
    # What our own export only shows for information.
    "": "presence, risk, findings, open ports, network card, latency ms, name confidence, vendor confidence, "
        "model confidence, os confidence, type confidence",
})
_NO_ADDRESS = frozenset({"dhcp", "dynamic", "dynamique", "auto", "-"})


def _find(source: Source) -> Table | None:
    table = Table.find(source, TITLES)
    return table if table and table.columns.keys() & {"address", "mac"} else None


def matches(source: Source) -> bool:
    return _find(source) is not None


def load(intake: Intake) -> Imported:
    source = intake.source
    if (table := _find(source)) is None:
        raise ImportRejected('No line of "{name}" names the columns. The first line must contain titles such as '
                             "Name, IP address, MAC address, Type or Location.", name=source.name)
    if "id" in table.columns and {"protocol", "severity"} & set(table.others):
        raise ImportRejected('"{name}" is our list of services or findings: its lines are not devices. Import the '
                             "list of devices, or the inventory in JSON.", name=source.name)
    if any(_SECRET.search(key(title)) for title in table.others):
        # Next to a password, a user is the login of the device and not the person who has it.
        table.others += [table.titles[p] for p in table.columns.pop("user", ())]
    if source.encoding == "cp1252":
        intake.notices.append(Message(N_("The file is not in UTF-8. It was read as Windows-1252: check the "
                                         "accented letters.")))
    if table.others:
        intake.notices.append(Message.of("These columns have no equivalent and were left out: {names}.",
                                         names=", ".join(table.others[:20])))
    return intake.store(_entries(intake, table))


def _entries(intake: Intake, table: Table) -> Iterator[Entry]:
    lines: dict[IP | str, int] = {}        # where each address was described first
    own = {d.id: d for d in intake.ws.inventory.devices()} if "id" in table.columns else {}
    try:
        for line, cells in table.rows():
            if line % 500 == 0:
                intake.step(table.progress(line))
            where = Message.of("Line {line}", line=line)
            if cells is None:
                intake.problem(where, Message(N_("it has more cells than titles. A text that contains the "
                                                 "separator needs quotation marks.")))
            elif entry := _entry(intake, where, line, cells, lines):
                if device := own.get(first(cells, "id")):
                    _forget_known(entry, device)
                yield entry
    except DamagedRow as exc:
        intake.notices += [exc.message, Message(N_("The rest of the file was not read."))]


def _entry(intake: Intake, where: Message, line: int, cells: dict[str, list[str]],
           lines: dict[IP | str, int]) -> Entry | None:
    unclear: list[Message] = []
    ips: list[IP] = []
    claimed: list[IP] = []
    macs: list[str | None] = []
    for text in _parts(cells, "address"):
        if text.casefold() in _NO_ADDRESS:
            continue
        found = address_of(text)
        if isinstance(found, Message):
            unclear.append(found)
        elif found in lines:
            claimed.append(found)
            unclear.append(Message.of("the address {ip} is already in line {line}.", ip=found, line=lines[found]))
        elif found not in ips:
            ips.append(found)
    for text in _parts(cells, "mac"):
        if text == "-":
            macs.append(None)          # Our exports keep the place of an address without card.
            continue
        if (mac := parse_mac(text)) is None:
            unclear.append(Message.of('"{text}" is not the hardware address of a device.', text=clean(text, 60)))
            continue
        if mac in lines:
            unclear.append(Message.of("the hardware address {mac} is also in line {line}. Both lines describe one "
                                      "device.", mac=mac, line=lines[mac]))
        macs.append(mac)
    fresh = [mac for mac in macs if mac and mac not in lines]
    if not ips and not fresh:
        intake.problem(where, unclear[0] if unclear else Message(N_("no IP address and no hardware address.")))
        return None
    seen = _date(intake, first(cells, "last"), unclear) or intake.source.date
    oldest = _date(intake, first(cells, "first"), unclear)
    # As many cards as addresses are pairs. Otherwise only the first address has a card.
    cards = macs if len(macs) == len(ips) else [*macs[:1], *[None] * len(ips)]
    pairs: list[tuple[IP | None, str | None]] = list(zip(ips, cards))
    pairs += [(None, mac) for mac in fresh if mac not in cards[:len(ips)]]
    records = [HostRecord(ip, mac, "unknown", "table", None, seen) for ip, mac in pairs]
    for item in (*ips, *fresh):
        lines[item] = line
    for ip in claimed:
        intake.declare(records[0], "interface.address", ip)
    for problem in (*unclear, *describe(intake, records[0], cells)):
        intake.problem(where, problem, lost=False)
    return Entry(records, tags=re.split(r"[,;|\n]+", ",".join(cells.get("tags", ()))),
                 first={"": oldest} if oldest else {})


def _date(intake: Intake, text: str, unclear: list[Message]) -> str:
    """A date with the year first, or with points as in 01.06.2026. With slashes nobody knows which is the month."""
    written = re.sub(r"^(\d\d?)\.(\d\d?)\.(\d{4})\b", lambda m: f"{m[3]}-{m[2]:0>2}-{m[1]:0>2}", text)
    found = intake.date(written, "")
    if text and not found:
        unclear.append(Message.of('"{text}" is not a past date such as 2026-06-01.', text=clean(text, 60)))
    return found


def _parts(cells: Mapping[str, list[str]], column: str) -> list[str]:
    found: list[str] = []
    for text in cells.get(column, ()):
        found += [text] if _SPACED.fullmatch(text) else re.split(r"[\s,;|]+", text)
    return [part for part in found if part not in ("", "/")]


def _forget_known(entry: Entry, device: Device) -> None:
    """In our own export completed by hand, a value that comes from this inventory does not confirm itself."""
    mine = {"imported.type": device.get("type"), "hostname": device.name, "alias": device.name}
    main = entry.records[0]
    main.facts = [f for f in main.facts if f.value != mine.get(f.attribute, device.get(f.attribute))]
