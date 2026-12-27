"""What a capture tells the inventory. It proves that a device was present, never that another one was absent.

A device is only described by what it said, or by what a server said about it. The public addresses that the
devices contacted stay in the analysis: they are not devices of the site.
"""
from __future__ import annotations

import hashlib
import json
import re
from collections.abc import Iterable
from dataclasses import dataclass, field, replace
from datetime import UTC, datetime
from ipaddress import ip_address
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ruxnetmap.capture.analysis import Progress, analyse
from ruxnetmap.capture.files import recognised
from ruxnetmap.capture.live import Heard, Stored, captures, made_here
from ruxnetmap.capture.model import Analysis, Listener, Neighbour, by_device
from ruxnetmap.capture.remarks import OLD_TLS, remarks
from ruxnetmap.core.evidence import IMPORTED, score
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, HostRecord, LinkFact, PortState, ServiceFact
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import from_epoch, iso, parse_iso, short_port, utc_now
from ruxnetmap.discovery.mib.names import describe, serial
from ruxnetmap.discovery.multicast import _text_facts
from ruxnetmap.discovery.services import recognise, usual_name
from ruxnetmap.engine.digest import Digest, digest
from ruxnetmap.intel.resolve import generic_name
from ruxnetmap.scope.plan import is_private
from ruxnetmap.storage.database import unpack

if TYPE_CHECKING:
    from ruxnetmap.interop import Imported
    from ruxnetmap.interop.intake import Intake
    from ruxnetmap.interop.source import Source
    from ruxnetmap.storage.workspace import Workspace

SOURCE = ARTIFACT = "capture"
MARK = ", imported"          # the same as in `interop`: nobody here knows where the file comes from
BATCH = 500
EPHEMERAL = 32_768           # ports that a client or a file transfer opens for a moment
_NAMES = {"mDNS": "mDNS host record", "NetBIOS": "NetBIOS name", "LLMNR": "LLMNR answer",
          "reverse DNS": "reverse DNS answer"}
# Names of the services in the inventory, which are the ones of Nmap.
_SERVICES = {"HTTP": "http", "SSH": "ssh", "DNS": "domain", "DHCP": "dhcps", "NetBIOS": "netbios-ns", "NTP": "ntp",
             "SNMP": "snmp", "SSDP": "upnp", "mDNS": "mdns", "LLMNR": "llmnr", "QUIC": "https", "TFTP": "tftp",
             "syslog": "syslog", "SIP": "sip"}


@dataclass(slots=True)
class Kept:
    """What a capture brought to a workspace."""
    analysis: Analysis
    run_id: int | None = None
    devices: int = 0             # described by the capture and stored
    skipped: int = 0             # private addresses left out because they are outside the perimeter
    notices: list[Message] = field(default_factory=list)
    digest: Digest | None = None


# Facts

class _Records:
    """One record for each device that was heard."""

    def __init__(self, a: Analysis, imported: bool):
        self.a, self.imported = a, imported
        self.found: dict[str, HostRecord] = {}

    def claim(self, record: HostRecord, attribute: str, value: Any, method: str,
              detail: dict[str, Any] | None = None, trust: int | None = None) -> None:
        trust = score(attribute, SOURCE, method) if trust is None else trust
        if self.imported:
            method, trust = method + MARK, min(IMPORTED, trust)
        record.add(attribute, value, SOURCE, method, trust, None, detail)

    def heard(self, ip: str, reason: str, at: str, mac: str | None = None) -> HostRecord:
        return self.found.setdefault(ip, HostRecord(ip_address(ip), mac, "up", reason, None, at))

    def all(self) -> list[HostRecord]:
        for e in self.a.endpoints:
            if e.heard and _device(ip_address(e.ip)):
                # The last card is the current one when the address went from a device to another.
                record = self.heard(e.ip, "capture" if e.sent else "arp-capture", e.last,
                                    e.macs[-1] if e.macs else None)
                for name, origin in e.names.items():
                    self._name(record, name, origin)
        self._distribution()
        self._roles()
        self._announcements()
        for listener in self.a.listeners:
            lasting = listener.port < EPHEMERAL or _identified(listener) or listener.connections > 1
            if listener.ip in self.found and lasting:
                self.found[listener.ip].services.append(self._service(listener))
        for told in by_device(self.a.neighbours):
            self._neighbour(told)
        return list(self.found.values())

    def _name(self, record: HostRecord, name: str, origin: str) -> None:
        if origin == "reverse DNS" and generic_name(name):
            self.claim(record, "hostname", name, "generic reverse name")
        elif origin in _NAMES:
            self.claim(record, "hostname", name, _NAMES[origin])
        else:                    # Asked by a client. It can name a site, not the device.
            self.claim(record, "alias.hostname", name, "DNS answer")

    def _distribution(self) -> None:
        """Who gives the addresses, and who received one."""
        for lease in self.a.leases:
            if lease.ip:
                record = self.heard(lease.ip, "dhcp-capture", lease.at, parse_mac(lease.mac))
                self.claim(record, "hostname", lease.name, "DHCP host name")
                if lease.prefix:
                    self.claim(record, "interface.address", f"{lease.ip}/{lease.prefix}", "DHCP lease")
        for server in self.a.dhcp:
            if not (server.offers or server.acks or server.naks):
                continue
            self.claim(self.heard(server.ip, "dhcp-capture", self.a.finished), "role", "dhcp-server", "DHCP answer")
            for gateway in server.gateways:
                # The server names it. That does not prove that it is present.
                named = HostRecord(ip_address(gateway), None, "unknown", "dhcp-option", None, self.a.finished)
                self.claim(self.found.setdefault(gateway, named), "role", "gateway", "DHCP option")

    def _roles(self) -> None:
        for resolver in self.a.dns:
            if resolver.answers and resolver.ip in self.found:
                self.claim(self.found[resolver.ip], "role", "dns-server", "DNS answer")
        for router in self.a.routers:
            for own in (self.found[ip] for ip in router.ips if ip in self.found):
                if router.carried:
                    self.claim(own, "role", "gateway", "forwarded packets")
                if router.announces and own.ip is not None and own.ip.version == 6:
                    self.claim(own, "role", "ndp-router", "router advertisement")
        for shared in self.a.arp.claims:
            if shared.together and shared.answered and shared.ip in self.found:
                for mac in shared.macs:
                    self.claim(self.found[shared.ip], "arp.conflict", mac, "several answers")

    def _announcements(self) -> None:
        """What the devices say about themselves over mDNS and SSDP."""
        for announcer in self.a.announcers:
            record = self.found.get(announcer.ip)
            if record is None:
                continue
            for service in announcer.services:
                detail = {k: service[k] for k in ("instance", "port") if service[k]}
                self.claim(record, "mdns.service", service["type"], "mDNS announcement", detail)
                told = HostRecord(record.ip)
                _text_facts(told, service["type"], service["text"])
                for fact in told.facts:
                    self.claim(record, fact.attribute, fact.value, f"mDNS {fact.method}", None, fact.score)
            for kind in announcer.upnp.get("types", ()):
                self.claim(record, "upnp.type", kind, "SSDP announcement")
            self.claim(record, "upnp.udn", announcer.upnp.get("uuid"), "SSDP announcement")
            self.claim(record, "upnp.server", announcer.upnp.get("server"), "SSDP announcement")

    def _service(self, told: Listener) -> ServiceFact:
        method, tcp = "content" if _identified(told) else "connection", told.proto == "tcp"
        trust, usual = score("service", SOURCE, method), usual_name(told.port) if tcp else ""
        fact = ServiceFact(
            told.proto, told.port, PortState.OPEN, SOURCE, method + (MARK if self.imported else ""),
            min(IMPORTED, trust) if self.imported else trust, told.last, "syn-ack" if tcp else "udp-response",
            _SERVICES.get(told.service) or usual)
        if told.service == "TLS":
            fact.tunnel, fact.name = "ssl", usual or "ssl"
            # What the clients obtained is not everything the server accepts. Only an old version is worth a
            # finding: the others would replace the complete list of a scan.
            if old := [v for v in told.versions if v in OLD_TLS]:
                fact.tls = {"source": SOURCE, "versions": old}
            fact.details["tls_negotiated"] = told.versions
        if told.product:
            fact.product, fact.version, fact.cpe = recognise(told.product)
            fact.details["http_server"] = told.product
        if told.names:
            fact.details["names_asked"] = told.names
        return fact

    def _neighbour(self, told: list[Neighbour]) -> None:
        """Identity of a switch or of a router, from everything it announces."""
        addresses = [ip for n in told for ip in n.addresses if _device(ip_address(ip))]
        cards = [mac for n in told for text in (n.chassis, n.mac) if (mac := parse_mac(text))]
        record = next((self.found[ip] for ip in addresses if ip in self.found), None) or next(
            (r for r in self.found.values() if r.mac in cards), None)
        if record is None:
            reason, at = f"{told[0].protocol.lower()}-capture", max(n.seen_at for n in told)
            if addresses:        # Its card is not certain: the announcement gives the ones of the box and the port.
                record = self.heard(addresses[0], reason, at)
            elif cards:
                record = self.found[cards[0]] = HostRecord(None, cards[0], "up", reason, None, at)
            else:
                return
        for n in told:
            origin = {"port": n.port_title}
            system, model, firmware = describe(n.system)
            if n.protocol == "CDP":
                values = [("hostname", n.name, "CDP device identifier"), ("os", system, "CDP software version"),
                          ("model", re.sub(r"^cisco ", "", n.platform, flags=re.I), "CDP platform"),
                          ("serial", serial(n.serial), "CDP device identifier"),
                          *(("cdp.capability", ability, "CDP capabilities") for ability in n.capabilities)]
            else:
                values = [("hostname", n.name, "LLDP system name"), ("os", system, "LLDP system description"),
                          ("model", model, "LLDP system description"),
                          ("firmware", firmware, "LLDP system description"),
                          ("vendor", n.vendor, "LLDP inventory"), ("model", n.model, "LLDP inventory"),
                          ("serial", serial(n.serial), "LLDP inventory"),
                          *(("lldp.capability", ability, "LLDP capabilities") for ability in n.capabilities)]
            for attribute, value, method in values:
                self.claim(record, attribute, value, method, origin)


def _identified(told: Listener) -> bool:
    """The content named the protocol. An answered connection only proves that the port is open."""
    return bool(told.service) and not told.guessed


def _device(ip: IP) -> bool:
    return not (ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip == ip_address("255.255.255.255"))


def records(a: Analysis, place: Stored | None = None) -> list[HostRecord]:
    """The devices that were heard. `place` tells that this computer made the capture, and on which interface."""
    found = _Records(a, imported=place is None)
    if place is not None and (own := _own(place)):
        found.heard(own, "local-capture", a.finished, parse_mac(place.mac))
    return found.all()


def _own(place: Stored) -> str:
    return next((a.partition("/")[0] for a in place.addresses), "")


def links(a: Analysis, place: Stored | None) -> list[LinkFact]:
    """The cable of this computer, when it made the capture and only one device announces itself on it."""
    mine = "" if place is None else f"ip:{own}" if (own := _own(place)) else f"mac:{place.mac}" if place.mac else ""
    if place is None or not mine:
        return []
    heard = by_device(n for n in a.neighbours if n.mac != place.mac)
    if len(heard) != 1:
        return []                # A hub or an unmanaged switch is between them: no cable is direct.
    told = heard[0]
    names = [*(f"mac:{mac}" for n in told if (mac := parse_mac(n.chassis))),
             *(f"ip:{ip}" for n in told for ip in n.addresses), *(f"name:{n.name}" for n in told if n.name),
             *(f"mac:{n.mac}" for n in told)]
    names = list(dict.fromkeys(names))
    source = told[0].protocol.lower()
    detail = {"name": told[0].name, "platform": next((n.platform for n in told if n.platform), ""),
              "also": names[1:]}
    return [LinkFact("physical", mine, names[0], source, SOURCE, score("link", source, SOURCE), told[0].seen_at,
                     place.interface, short_port(told[0].port_title), {k: v for k, v in detail.items() if v})]


# Storage

def import_capture(ws: Workspace, path: Path | str, *, outside: bool = False, cancel: Cancel | None = None,
                   progress: Progress | None = None) -> Kept:
    """Analyse a capture and add what it proves to the inventory.

    Only the addresses of the perimeter are stored. `outside` adds the other private addresses, never the public
    ones. A capture made by this computer also tells to which port of the switch it is connected.
    """
    cancel, told = cancel or Cancel(), progress or (lambda text, part: None)
    path = Path(path)
    place = made_here(ws, path)
    files = place.files if place is not None else [path]
    found = analyse(files, cancel=cancel, progress=lambda text, part: told(text, 0.7 * part))
    if not found.packets:
        return Kept(found, notices=found.notices)      # Nothing to keep, and no date to give to a run.
    if place is not None:
        _complete(found, place)
    seal = hashlib.sha256()      # of the files one after the other, when the capture has several
    for part in files:
        with part.open("rb") as file:
            while data := file.read(1 << 20):
                cancel.check()
                seal.update(data)
    return keep(ws, found, outside=outside, place=place, date=files[-1].stat().st_mtime, sha256=seal.hexdigest(),
                cancel=cancel, progress=lambda text, part: told(text, 0.7 + 0.3 * part))


def _complete(found: Analysis, place: Stored) -> None:
    """What this computer knows about its own capture. The files of tcpdump contain none of it."""
    found.file = place.name
    found.interfaces = found.interfaces or [place.interface]
    found.filters = found.filters or [place.filter] * bool(place.filter)
    if place.lost and not found.lost:
        found.lost, found.observations = place.lost, []
        found.observations = remarks(found)
    found.notices = [*place.notices, *found.notices]


def keep_neighbours(ws: Workspace, heard: Heard) -> Kept:
    """Add the switch that was heard, and the port where the cable of this computer arrives, to the inventory."""
    link = heard.interface
    ended = iso(datetime.fromtimestamp(parse_iso(heard.at).timestamp() + heard.seconds, UTC))
    found = Analysis(interfaces=[link.title], started=heard.at, finished=min(ended, utc_now()),
                     seconds=heard.seconds, neighbours=heard.neighbours, notices=heard.notices)
    return keep(ws, found, place=Stored("", heard.at, link.title, link.mac or "", [str(a) for a in link.addresses]))


def keep(ws: Workspace, found: Analysis, *, outside: bool = False, place: Stored | None = None,
         date: float | None = None, sha256: str = "", cancel: Cancel | None = None,
         progress: Progress = lambda text, part: None) -> Kept:
    """Store an analysis as a run, with the records it gives, then bring the inventory up to date."""
    cancel, notices = cancel or Cancel(), list(found.notices)
    kept, skipped = _permitted(ws, records(found, place), outside)
    if skipped:
        notices.append(Message.of(
            "One address is outside the perimeter of this workspace and was not imported." if skipped == 1 else
            "{count} addresses are outside the perimeter of this workspace and were not imported.", count=skipped))
    started, finished = found.started, found.finished
    if not "1990" <= started <= finished <= utc_now():
        # A date in the future would make every later scan look old.
        started = finished = from_epoch(date) or utc_now()
        for record in kept:
            _date(record, started)
        notices.append(Message(N_("The dates of this capture are missing or wrong. Its devices take the date of "
                                  "the file.")))
    result = Kept(found, devices=len(kept), skipped=skipped, notices=notices)
    runs = ws.runs
    run_id = runs.start(
        "import", started_at=started, label=found.file, interface=", ".join(found.interfaces[:3]),
        tools=dict(re.findall(r"^(.{1,60}?) v?(\d[\w.]{0,20})", found.program)),
        options={"format": SOURCE, "file": found.file, "size": found.size, "sha256": sha256,
                 "imported_at": utc_now()})
    try:
        for start in range(0, len(kept), BATCH):
            cancel.check()
            progress(Message(N_("Saving the records")), 0.5 * start / len(kept))
            runs.save(run_id, kept[start:start + BATCH])
            runs.heartbeat(run_id)
        runs.save_links(run_id, links(found, place))
        runs.save_artifact(run_id, ARTIFACT, f"{found.file or SOURCE}.json", json.dumps(
            found.dump(), ensure_ascii=False, separators=(",", ":")).encode())
        runs.finish(run_id, "completed", notices=notices, finished_at=finished)
        progress(Message(N_("Updating the inventory")), 0.5)
        result.digest = digest(ws, run_id)
    except BaseException:
        # An import that did not reach the inventory leaves nothing behind.
        if not ws.db.value("SELECT count(device_id) FROM observations WHERE run_id = ?", (run_id,)):
            runs.delete(run_id)
        raise
    progress(Message(N_("Updating the inventory")), 1.0)
    result.run_id, result.notices = run_id, [*notices, *result.digest.notices]
    return result


def _permitted(ws: Workspace, found: Iterable[HostRecord], outside: bool) -> tuple[list[HostRecord], int]:
    """The records to store, and the number of private addresses left out."""
    scope, inside, apart, skipped = ws.scope(), [], [], 0
    for record in found:
        if record.ip is None:
            apart.append(record)
        elif scope.permits(record.ip) or (outside and is_private(record.ip)):
            inside.append(record)
        elif is_private(record.ip) and not record.ip.is_link_local:
            skipped += 1
    # An equipment without address belongs to the site when the same link shows devices of the site.
    return [*inside, *(apart if inside or outside else ())], skipped


def _date(record: HostRecord, date: str) -> None:
    record.seen_at, record.facts = date, [replace(f, seen_at=date) for f in record.facts]
    for service in record.services:
        service.seen_at = date


@dataclass(frozen=True, slots=True)
class Known:
    """An analysis kept in a workspace, described without reading it."""
    run_id: int
    name: str                    # of the capture, unless the operator gave another one to the run
    at: str                      # date of the first packet
    size: int                    # of the capture, in bytes
    exists: bool                 # the capture is still in the workspace, where a received file is never copied


def analyses(ws: Workspace) -> list[Known]:
    """The captures analysed in this workspace, the most recent first."""
    here = {name for s in captures(ws) for name in (s.name, *(p.name for p in s.files))}
    found = []
    for run in ws.db.rows("SELECT id, label, started_at, options FROM runs WHERE status <> 'running' AND id IN "
                          "(SELECT run_id FROM raw_artifacts WHERE kind = ?) ORDER BY started_at DESC, id DESC",
                          (ARTIFACT,)):
        options = unpack(run["options"])
        if file := options.get("file"):              # Listening to a switch has none.
            found.append(Known(run["id"], run["label"] or file, run["started_at"], options.get("size", 0),
                               file in here))
    return found


def stored_analysis(ws: Workspace, run_id: int) -> Analysis | None:
    """The analysis kept with a run, readable when the capture itself was deleted."""
    chosen = next((i for i, kind, *_ in ws.runs.artifacts(run_id) if kind == ARTIFACT), None)
    return Analysis.load(json.loads(ws.runs.artifact(chosen))) if chosen is not None else None


# Entry points for the table of `interop`

def matches(source: Source) -> bool:
    return recognised(source.head)


def load(intake: Intake) -> Imported:
    from ruxnetmap.interop import Imported
    kept = import_capture(intake.ws, intake.source.path, outside=intake.outside, cancel=intake.cancel,
                          progress=intake.progress)
    return Imported(intake.kind, kept.run_id, kept.devices, kept.skipped, kept.notices, kept.digest)
