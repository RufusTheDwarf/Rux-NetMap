"""DNS-SD over mDNS (RFC 6762, 6763) and SSDP. Devices describe themselves.

Questions leave from an ephemeral port, so each device answers directly to this
computer and no privileged or shared port is needed. Answers coming from outside the
confirmed targets are counted and dropped.
"""
from __future__ import annotations

import re
import select
import socket
import sys
import time
from collections import defaultdict
from collections.abc import Iterator
from ipaddress import IPv4Address, ip_address
from urllib.parse import urlsplit

from ruxnetmap.core.evidence import score
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.context import Context
from ruxnetmap.net import dnswire

MDNS_GROUP, MDNS_PORT = "224.0.0.251", 5353
SSDP_GROUP, SSDP_PORT = "239.255.255.250", 1900
SERVICES = "_services._dns-sd._udp.local"
# Asked directly as well: some small devices do not implement service enumeration.
COMMON = ("_device-info._tcp.local", "_ipp._tcp.local", "_googlecast._tcp.local", "_airplay._tcp.local",
          "_hap._tcp.local", "_http._tcp.local", "_ssh._tcp.local", "_smb._tcp.local", "_workstation._tcp.local",
          "_androidtvremote2._tcp.local", "_sonos._tcp.local", "_printer._tcp.local")
_TYPE = re.compile(r"(_[A-Za-z0-9-]{1,30}\._(?:tcp|udp))\.local", re.I)
MAX_TYPES, MAX_INSTANCES, MAX_PACKETS = 128, 1024, 20_000

# TXT keys that carry a model, by order of trust.
_MODEL_KEYS = ("model", "md", "ty", "product", "usb_mdl", "am", "mdl")
_VENDOR_KEYS = ("manufacturer", "usb_mfg", "vendor", "mfg")
# These services use the same keys for their own purposes, unless they also name a maker.
_GENERIC_SERVICES = frozenset({"_http._tcp", "_smb._tcp", "_workstation._tcp", "_ssh._tcp", "_sftp-ssh._tcp"})
_APPLE = re.compile(r"(MacBook(Pro|Air)?|Macmini|iMac(Pro)?|MacPro|Mac|AppleTV|AudioAccessory|iPhone|iPad)\d+,\d+$")


def multicast_socket(ctx: Context) -> socket.socket:
    assert ctx.interface is not None
    source = next(a.ip for a in ctx.interface.addresses if a.version == 4)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_IF, source.packed)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_TTL, 1)
        sock.setsockopt(socket.IPPROTO_IP, socket.IP_MULTICAST_LOOP, 0)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 1 << 20)
        if sys.platform.startswith("linux"):
            try:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, ctx.interface.name.encode() + b"\0")
            except OSError:
                pass
        sock.bind((str(source), 0))
    except BaseException:
        sock.close()
        raise
    return sock


def _collect(ctx: Context, sock: socket.socket, seconds: float, outside: set[str],
             quiet: float = 60.0) -> Iterator[tuple[IPv4Address, bytes]]:
    """Datagrams from confirmed targets, until the delay expires or the answers dry up."""
    deadline = time.monotonic() + seconds
    for _ in range(MAX_PACKETS):
        left = deadline - time.monotonic()
        if left <= 0 or ctx.cancel.is_set():
            return
        if not select.select([sock], [], [], min(left, 0.1))[0]:
            continue
        deadline = min(deadline, time.monotonic() + quiet)
        try:
            data, sender = sock.recvfrom(9000)
        except ConnectionError:
            continue   # Windows reports the ICMP errors of earlier datagrams here.
        source = IPv4Address(sender[0])
        if source not in ctx.plan.targets:
            outside.add(str(source))
            continue
        yield source, data


def usable(ctx: Context) -> bool:
    """Multicast stays on the local link, so it needs an interface with a confirmed neighbour."""
    return (ctx.interface is not None and any(a.version == 4 for a in ctx.interface.addresses)
            and ctx.interface.kind != "loopback"
            and any(ctx.interface.network_of(net.network_address) for net in ctx.plan.targets.networks()))


def mdns(ctx: Context, seconds: float = 1.4) -> dict[IP, HostRecord]:
    """Services, names and models announced over mDNS by the confirmed targets."""
    outside: set[str] = set()
    raw: dict[IPv4Address, list[dnswire.Record]] = defaultdict(list)
    asked: set[tuple[str, int]] = set()

    with multicast_socket(ctx) as sock:
        def ask(questions: list[tuple[str, int]], wait: float) -> None:
            fresh = [q for q in dict.fromkeys(questions) if q not in asked]
            asked.update(fresh)
            for i in range(0, len(fresh), 12):
                ctx.guard.interface()
                ctx.limiter.acquire()
                sock.sendto(dnswire.queries(fresh[i:i + 12], 0, unicast=True), (MDNS_GROUP, MDNS_PORT))
            if fresh:
                for source, data in _collect(ctx, sock, wait, outside, quiet=0.7):
                    try:
                        message = dnswire.decode(data)
                    except dnswire.DnsError:
                        continue
                    if message.response and len(raw[source]) < 4096:
                        raw[source] += message.records

        ask([(SERVICES, dnswire.PTR), *((t, dnswire.PTR) for t in COMMON)], seconds)
        asked.discard((SERVICES, dnswire.PTR))
        ask([(SERVICES, dnswire.PTR)], seconds / 2)   # Multicast is not reliable. Ask twice.
        types = {str(r.value) for records in raw.values() for r in records
                 if r.type == dnswire.PTR and r.name.casefold() == SERVICES and _TYPE.fullmatch(str(r.value))}
        ask([(t, dnswire.PTR) for t in sorted(types)[:MAX_TYPES]], seconds)
        known = {(r.name.casefold(), r.type) for records in raw.values() for r in records}
        instances = {str(r.value) for records in raw.values() for r in records
                     if r.type == dnswire.PTR and _TYPE.fullmatch(r.name)}
        missing = [(name, kind) for name in sorted(instances)[:MAX_INSTANCES]
                   for kind in (dnswire.SRV, dnswire.TXT) if (name.casefold(), kind) not in known]
        ask(missing, seconds)
    if outside:
        ctx.issues.note("mdns:outside", "{count} mDNS senders outside the confirmed targets were ignored.",
                        count=len(outside))
    return {ip: _describe(ctx, ip, records) for ip, records in raw.items() if records}


def _describe(ctx: Context, ip: IPv4Address, records: list[dnswire.Record]) -> HostRecord:
    now = ctx.now()
    host = HostRecord(ip, None, "up", "mdns-answer", None, now)
    texts = {r.name.casefold(): dnswire.txt_values(r.value) for r in records if r.type == dnswire.TXT}
    ports = {r.name.casefold(): r.value for r in records if r.type == dnswire.SRV and isinstance(r.value, tuple)}
    # Another device can publish records on behalf of this one. Keep the names bound to this address.
    names = {r.name for r in records if r.type == dnswire.A and r.value == ip}
    targets = {str(v[3]) for v in ports.values()}
    for name in sorted(names or targets)[:4]:
        host.add("hostname", _unescape(name), "mdns", "host record", score("hostname", "mdns", "host record"))
    for record in records:
        match = _TYPE.fullmatch(record.name) if record.type == dnswire.PTR else None
        if match is None:
            continue
        kind, instance = match[1].lower(), str(record.value)
        text = texts.get(instance.casefold(), {})
        service = ports.get(instance.casefold())
        detail = {"instance": clean(_unescape(instance[:-len(record.name) - 1]), 120)}
        if service:
            detail["port"] = service[2]
        host.add("mdns.service", kind, "mdns", "service announcement", 90, detail=detail)
        _text_facts(host, kind, text)
    return host


def _unescape(name: str) -> str:
    return re.sub(r"\\(.)", r"\1", name)


def _text_facts(host: HostRecord, kind: str, text: dict[str, str]) -> None:
    maker = next((text[k] for k in _VENDOR_KEYS if text.get(k)), "")
    if maker:
        host.add("vendor", maker, "mdns", "txt record", score("vendor", "mdns", "txt record"))
    model = next((v for k in _MODEL_KEYS if (v := text.get(k, "").strip("() ")) and not v.isdigit()), "")
    if kind == "_device-info._tcp":
        # This record only selects an icon in the file browser of Apple computers. File servers
        # of other makers publish the identifier of an old Apple product.
        if model and _APPLE.match(model):
            host.add("model", model, "mdns", "device info", score("model", "mdns", "device info"))
    elif model and (maker or kind not in _GENERIC_SERVICES):
        host.add("model", model, "mdns", "txt record", score("model", "mdns", "txt record"))
    if friendly := text.get("fn"):
        host.add("alias.hostname", friendly, "mdns", "friendly name", 60)
    if kind == "_device-info._tcp" and (darwin := text.get("osxvers", "")).isdigit():
        host.add("os", f"macOS {_macos(int(darwin))}", "mdns", "txt record", score("os", "mdns", "txt record"))
    if serial := text.get("serialnumber") or (text.get("serial") if maker else ""):
        host.add("serial", serial, "mdns", "txt record", 80)


def _macos(darwin: int) -> str:
    """The announced number is the Darwin major version. Apple aligned its numbering in 2025."""
    return f"10.{darwin - 4}" if darwin < 20 else str(darwin - 9 if darwin < 25 else darwin + 1)


# SSDP

_HEADER = re.compile(r"^([!-9;-~]{1,40}):[ \t]*(.*?)[ \t]*$", re.M)


def ssdp_headers(data: bytes) -> dict[str, str]:
    text = data[:8192].decode("utf-8", "replace").replace("\r\n", "\n")
    first, _, rest = text.partition("\n")
    if not (first.startswith("HTTP/1.") and " 200" in first):
        return {}
    return {k.lower(): clean(v, 400) for k, v in _HEADER.findall(rest)}


def ssdp(ctx: Context, seconds: float = 3.0) -> tuple[dict[IP, HostRecord], dict[IP, set[str]]]:
    """Devices that answer an SSDP search, with the description addresses they announce."""
    outside: set[str] = set()
    found: dict[IP, HostRecord] = {}
    locations: dict[IP, set[str]] = defaultdict(set)
    with multicast_socket(ctx) as sock:
        for target in ("upnp:rootdevice", "ssdp:all"):
            ctx.guard.interface()
            ctx.limiter.acquire()
            sock.sendto((f"M-SEARCH * HTTP/1.1\r\nHOST: {SSDP_GROUP}:{SSDP_PORT}\r\nMAN: \"ssdp:discover\"\r\n"
                         f"MX: 2\r\nST: {target}\r\n\r\n").encode(), (SSDP_GROUP, SSDP_PORT))
        for source, data in _collect(ctx, sock, seconds, outside):
            headers = ssdp_headers(data)
            if not headers:
                continue
            host = found.setdefault(source, HostRecord(source, None, "up", "ssdp-answer", None, ctx.now()))
            if len(host.facts) > 200:
                continue
            if kind := headers.get("st"):
                host.add("upnp.type", kind, "ssdp", "search answer", 85)
            if server := headers.get("server"):
                host.add("upnp.server", server, "ssdp", "server header", 60)
                # Some makers put the address of the device where the version is expected.
                if system := re.sub(r"[ /]+\d+(?:\.\d+){3}$", "", server.split(" ", 1)[0]).replace("/", " "):
                    host.add("os", system, "ssdp", "server header", score("os", "ssdp", "server header"))
            if match := re.match(r"uuid:([0-9A-Fa-f-]{8,64})", headers.get("usn", "")):
                host.add("upnp.udn", match[1].lower(), "ssdp", "search answer", 80)
            if location := headers.get("location"):
                locations[source].add(location)
    if outside:
        ctx.issues.note("ssdp:outside", "{count} SSDP senders outside the confirmed targets were ignored.",
                        count=len(outside))
    return found, dict(locations)


def safe_location(location: str, source: IP) -> tuple[int, str] | None:
    """Port and path of a description, only when the device designates itself.

    The address comes from the network. Following it anywhere else would let any device
    make this computer send requests on its behalf.
    """
    try:
        url = urlsplit(location)
        host, port = url.hostname, url.port or 80
        if url.scheme != "http" or host is None or ip_address(host) != source or url.username or not port:
            return None
    except ValueError:
        return None
    path = url.path or "/"
    if url.query:
        path += f"?{url.query}"
    if len(path) > 1024 or not path.startswith("/") or not re.fullmatch(r"[!-~]+", path):
        return None
    return port, path
