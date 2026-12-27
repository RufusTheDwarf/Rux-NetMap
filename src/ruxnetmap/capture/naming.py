"""Names seen in a capture: DNS, mDNS, LLMNR, NetBIOS and SSDP, and how the DNS servers answer."""
from __future__ import annotations

import re
import struct
from ipaddress import IPv4Address, IPv6Address, ip_address

from ruxnetmap.capture import dissect
from ruxnetmap.capture.dissect import address, plain
from ruxnetmap.capture.files import SECOND
from ruxnetmap.capture.flows import Side
from ruxnetmap.capture.model import Analysis, Announcer, DnsName, DnsServer
from ruxnetmap.capture.tables import Limits, Series, Table
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.text import clean
from ruxnetmap.net import dnswire

MAX_WAITING = 20_000                # questions without answer yet
MAX_NAMES = 20_000
PATIENCE = 2 * SECOND               # a program repeats its question before
# Fields of the service announcements that describe a device. The others can carry an account.
TOLD = frozenset({"model", "md", "ty", "product", "usb_mdl", "am", "mdl", "manufacturer", "usb_mfg", "vendor",
                  "mfg", "fn", "osxvers", "serialnumber", "serial"})
_POINTED_4 = re.compile(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.in-addr\.arpa", re.I | re.A)
_POINTED_6 = re.compile(r"((?:[0-9a-f]\.){32})ip6\.arpa", re.I | re.A)
_SERVICE = re.compile(r"(_[\w-]{1,30}\._(?:tcp|udp))\.local", re.I | re.A)


class Naming:
    def __init__(self, limits: Limits) -> None:
        self.limits = limits
        self.of: Table[bytes, dict[str, str]] = limits.table(N_("names"), MAX_NAMES)      # with origin, by address
        self._servers: Table[bytes, tuple[DnsServer, Series]] = limits.table(N_("DNS servers"))
        self._asked: Table[str, DnsName] = limits.table(N_("DNS names"), MAX_NAMES)
        self._waiting: dict[tuple[bytes, int, bytes, int], int] = {}
        self._announcers: Table[bytes, Announcer] = limits.table(N_("announcements"))

    def _name(self, ip: bytes, name: str, origin: str) -> None:
        text = plain(name)
        names = self.of.entry(ip, dict) if text and any(ip) else None
        if names is not None and (text in names or self.limits.room(names)):
            names.setdefault(text, origin)

    # DNS

    def dns(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        packet = data[start + 8:end]
        ident, flags, _, answers = struct.unpack_from("!4H", packet)
        client, server = (side.peer, side) if flags & 0x8000 else (side, side.peer)
        side.flow.client, side.spoke = side.flow.client or client, "DNS"
        entry = self._servers.entry(server.ip, lambda: (DnsServer(address(server.ip)), Series()))
        if entry is None:
            return
        try:
            name, kind = dissect.dns_question(packet)
        except dnswire.DnsError:            # Its end was not captured.
            name, kind = "", 0
        key = (client.ip, client.port, server.ip, ident)
        if server is side:
            self._answer(key, time, entry, name, flags & 15)
            if answers and not flags & 15 and kind in (dnswire.A, dnswire.AAAA, dnswire.PTR):
                self._addresses(packet, name, kind)
        else:
            self._question(key, time, entry[0], name)

    def _question(self, key: tuple[bytes, int, bytes, int], time: int, server: DnsServer, name: str) -> None:
        server.questions += 1
        if key in self._waiting:
            server.repeated += 1
            return
        if len(self._waiting) >= MAX_WAITING:
            self._forget(next(iter(self._waiting)))
        self._waiting[key] = time
        asked = self._asked.entry(name, lambda: DnsName(name)) if name else None
        if asked is not None:
            asked.questions += 1

    def _answer(self, key: tuple[bytes, int, bytes, int], time: int, entry: tuple[DnsServer, Series], name: str,
                code: int) -> None:
        server, delays = entry
        server.answers += 1
        if (since := self._waiting.pop(key, None)) is not None:
            delays.add(max(0, time - since))
        if code:
            asked = self._asked.entry(name, lambda: DnsName(name)) if name else None
            text = dnswire.RCODES.get(code, f"RCODE{code}")
            for errors in (server.errors, *([asked.errors] if asked is not None else [])):
                errors[text] = errors.get(text, 0) + 1

    def _addresses(self, packet: bytes, name: str, kind: int) -> None:
        """Names of the addresses that the answer contains, or of the one that was asked."""
        for record in dnswire.decode(packet).answers:
            if record.type != kind:
                continue
            if isinstance(record.value, (IPv4Address, IPv6Address)):
                self._name(record.value.packed, name, "DNS")
            elif (ip := pointed(name)) is not None:
                self._name(ip, str(record.value), "reverse DNS")

    def _forget(self, key: tuple[bytes, int, bytes, int]) -> None:
        del self._waiting[key]
        if (entry := self._servers.get(key[2])) is not None:
            entry[0].silent += 1

    # Announcements

    def mdns(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        message = dnswire.decode(data[start + 8:end])
        side.spoke = "mDNS"
        if message.response:
            self._services(side.ip, message.records)

    def _services(self, sender: bytes, records: list[dnswire.Record]) -> None:
        """Services of DNS-SD. A device can speak for another one that sleeps, whose address it then gives."""
        homes: dict[str, set[bytes]] = {}
        for record in records:
            if isinstance(record.value, (IPv4Address, IPv6Address)):
                homes.setdefault(record.name.casefold(), set()).add(record.value.packed)
                self._name(record.value.packed, record.name, "mDNS")
        places = {r.name.casefold(): r.value for r in records
                  if r.type == dnswire.SRV and isinstance(r.value, tuple)}
        texts = {r.name.casefold(): dnswire.txt_values(r.value) for r in records if r.type == dnswire.TXT}
        for record in records:
            match = _SERVICE.fullmatch(record.name) if record.type == dnswire.PTR else None
            if match is None:
                continue
            instance = str(record.value)
            port, home = places.get(instance.casefold(), (0, 0, 0, ""))[2:]
            known = homes.get(str(home).casefold())
            announcer = self._announcers.entry(sender, lambda: Announcer(address(sender))) \
                if known is None or sender in known else None
            if announcer is None:
                continue
            text = {k: clean(v, 120) for k, v in texts.get(instance.casefold(), {}).items() if k in TOLD and v}
            found = {"type": match[1].lower(), "port": port, "text": text,
                     "instance": plain(instance[:-len(record.name) - 1], 120)}
            same = next((s for s in announcer.services if s["type"] == found["type"]
                         and s["instance"] == found["instance"]), None)
            if same is not None:
                same["port"], same["text"] = port or same["port"], {**same["text"], **text}
            elif self.limits.room(announcer.services, 10):
                announcer.services.append(found)

    def llmnr(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        message = dnswire.decode(data[start + 8:end])
        side.spoke = "LLMNR"
        for record in message.answers if message.response else ():
            if isinstance(record.value, (IPv4Address, IPv6Address)):
                self._name(record.value.packed, record.name, "LLMNR")

    def netbios(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        for name in dissect.netbios(data[start + 8:end]):
            self._netbios(side, name)
        side.spoke = "NetBIOS"

    def netbios_sender(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        self._netbios(side, dissect.netbios_sender(data[start + 8:end]))
        side.spoke = "NetBIOS"

    def _netbios(self, side: Side, name: dissect.NetbiosName) -> None:
        if not name.group and name.suffix in (0x00, 0x20):       # the computer, and its file server
            self._name(ip_address(name.ip).packed if name.ip else side.ip, name.name, "NetBIOS")

    def ssdp(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        told = dissect.ssdp(data[start + 8:end])
        side.spoke = "SSDP"
        announcer = self._announcers.entry(side.ip, lambda: Announcer(address(side.ip))) if told else None
        if announcer is None or told is None:
            return
        kind, server, identifier = told
        self.limits.add(announcer.upnp.setdefault("types", []), kind)
        for key, value in (("server", server), ("uuid", identifier)):
            if value:
                announcer.upnp.setdefault(key, value)

    def report(self, found: Analysis, last: int) -> None:
        for key, since in list(self._waiting.items()):
            if last - since >= PATIENCE:
                self._forget(key)
        for server, delays in self._servers.values():
            server.delay = delays.spread()
        largest = self.limits.largest
        found.dns = largest(N_("DNS servers"), (s for s, _ in self._servers.values()),
                            lambda s: s.questions + s.answers)
        found.dns_names = largest(N_("DNS names"), self._asked.values(),
                                  lambda n: n.questions + sum(n.errors.values()))
        found.announcers = list(self._announcers.values())


def pointed(name: str) -> bytes | None:
    """Address asked by a reverse question."""
    if match := _POINTED_4.fullmatch(name):
        numbers = [int(x) for x in reversed(match.groups())]
        return bytes(numbers) if max(numbers) < 256 else None
    if match := _POINTED_6.fullmatch(name):
        return bytes.fromhex(match[1].replace(".", "")[::-1])
    return None
