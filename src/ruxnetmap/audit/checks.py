"""Rules applied to one device at a time.

Each check reads what the inventory established and yields findings with their evidence.
The confidence of a finding is never higher than the confidence of what it relies on.
"""
from __future__ import annotations

import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from typing import Any

from ruxnetmap.audit.rules import RULES
from ruxnetmap.audit.support import Support
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Device, DeviceType, Service
from ruxnetmap.core.model import Severity
from ruxnetmap.core.text import parse_iso
from ruxnetmap.intel.resolve import first_label, generic_name
from ruxnetmap.storage.findings import Finding

# Protocols that have no encrypted login at all.
CLEAR = {"telnet": "Telnet", "login": "rlogin", "shell": "rsh", "exec": "rexec"}
CLEAR_PORTS = {23: "telnet", 513: "login", 514: "shell", 512: "exec"}
# Protocols where encryption is optional and starts inside the session.
OPTIONAL = {"ftp": "FTP", "pop3": "POP3", "imap": "IMAP"}
DATABASES = {
    "mysql": "MySQL", "mariadb": "MariaDB", "postgresql": "PostgreSQL", "ms-sql-s": "Microsoft SQL Server",
    "oracle-tns": "Oracle", "mongodb": "MongoDB", "mongod": "MongoDB", "redis": "Redis", "memcached": "Memcached",
    "cassandra": "Cassandra", "couchdb": "CouchDB", "influxdb": "InfluxDB"}
CONTROL = {"docker": "Docker", "etcd": "etcd", "etcd-client": "etcd", "kubelet": "Kubernetes kubelet",
           "asf-rmcp": "IPMI", "ipmi": "IPMI"}
INDUSTRIAL = {
    "modbus": "Modbus", "mbap": "Modbus", "iso-tsap": "Siemens S7", "s7comm": "Siemens S7", "bacnet": "BACnet",
    "ethernetip-2": "EtherNet/IP", "ethernet-ip": "EtherNet/IP", "enip": "EtherNet/IP", "dnp": "DNP3",
    "dnp3": "DNP3", "iec-104": "IEC 60870-5-104"}
LEGACY = {"finger": "finger", "chargen": "chargen", "echo": "echo", "discard": "discard", "daytime": "daytime",
          "tftp": "TFTP", "netstat": "netstat", "systat": "systat", "qotd": "qotd"}
MANAGED = {DeviceType.ROUTER, DeviceType.SWITCH, DeviceType.FIREWALL, DeviceType.ACCESS_POINT, DeviceType.NAS,
           DeviceType.PRINTER, DeviceType.CAMERA, DeviceType.HYPERVISOR, DeviceType.INDUSTRIAL}
SIGNING_OFF = re.compile(r"not required|disabled", re.I)


@dataclass(slots=True)
class Site:
    """What the checks know beyond the device itself."""
    now: datetime
    vantages: dict[int, str] = field(default_factory=dict)       # run to the address it observed from
    links: list[Any] = field(default_factory=list)               # subnets this computer was directly on
    support: Support = field(default_factory=Support)
    expiring_days: int = 30
    baseline: bool = False                                       # the operator approves devices
    changes: dict[str, list[Any]] = field(default_factory=dict)  # recent changes by device

    def vantage(self, service: Service) -> str:
        return self.vantages.get(service.last_run or 0, "").partition("/")[0]

    def routed(self, device: Device, service: Service) -> bool:
        """The connection crossed a router. A device with a known card is on the same link."""
        source = self.vantage(service)
        if not source or "this-computer" in device.get("role"):
            return False
        targets = service.addresses or tuple(device.ips)
        near = [n for n in self.links if ip_address(source) in n]
        return bool(near and targets) and not any(ip_address(t) in n for t in targets for n in near)


def make(rule: str, device: Device, service: Service | None = None, /, *, score: int, evidence: list[Message],
         severity: Severity | None = None, subject: str = "", seen: str = "", **params: Any) -> Finding:
    info = RULES[rule]
    return Finding(rule, info.kind, severity or info.severity, max(20, min(100, score)), device.id,
                   service.key if service else "", subject, params, [e.dump() for e in evidence],
                   service.source if service else "inventory", last_seen=seen or (
                       service.last_seen if service else device.last_seen))


def opened(service: Service) -> Message:
    if service.score < 55:
        return Message.of("{service} is open. This is the usual port of {name}, the protocol itself was not "
                          "verified.", service=service.key, name=service.name)
    if service.software:
        return Message.of("{service} is open and was identified as {name}, {software}.", service=service.key,
                          name=service.name, software=service.software)
    return Message.of("{service} is open and was identified as {name}.", service=service.key, name=service.name)


def seen_from(site: Site, service: Service) -> list[Message]:
    source = site.vantage(service)
    return [Message.of("The connection was accepted from {vantage}.", vantage=source)] if source else []


Check = Callable[[Device, Service, Site], Iterator[Finding]]


# One service

def credentials(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    name = service.name
    if service.tunnel == "ssl":
        return
    if name in CLEAR:
        # Below this score only the port number speaks: it must be the usual one.
        if service.score >= 55 or CLEAR_PORTS.get(service.port) == name:
            yield make("cleartext-login", device, service, score=service.score, evidence=[opened(service)],
                       protocol=CLEAR[name])
    elif name in OPTIONAL and service.proto == "tcp" and service.score >= 55:
        yield make("cleartext-possible", device, service, score=min(service.score, 70),
                   evidence=[opened(service)], protocol=OPTIONAL[name],
                   severity=Severity.LOW if service.details.get("starttls") else None)


def web(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    details = service.details
    if service.encrypted or "http_status" not in details:
        return
    status = details["http_status"]
    if details.get("http_auth"):
        why = [Message.of("{service} answered {status} and asks for {method} authentication.", service=service.key,
                          status=status, method=details["http_auth"])]
        if details.get("http_realm"):
            why.append(Message.of("Realm: {realm}", realm=details["http_realm"]))
        yield make("http-login", device, service, score=95, evidence=why,
                   severity=Severity.MEDIUM if details["http_auth"] == "basic" else Severity.LOW)
    elif device.type in MANAGED and status == 200 and not str(details.get("http_redirect", "")).startswith("https"):
        why = [Message.of("{service} answered {status} without redirecting to HTTPS.", service=service.key,
                          status=status)]
        if details.get("http_title"):
            why.append(Message.of("Title of the page: {title}", title=details["http_title"]))
        yield make("http-admin", device, service, score=min(85, device.values["type"].score), evidence=why,
                   type=device.type.label)


def certificate(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    tls = service.tls or {}
    found = tls.get("certificate") or {}
    if not found:
        return
    print_ = str(found.get("sha256", ""))[:16]
    who = Message.of("Certificate of {service}: {subject}, SHA-256 {fingerprint}…", service=service.key,
                     subject=found.get("subject") or "-", fingerprint=print_)
    start: datetime | None = None
    end: datetime | None = None
    try:
        start, end = parse_iso(found["not_before"]), parse_iso(found["not_after"])
    except (KeyError, ValueError):
        pass
    if start and end:
        if end < site.now:
            yield make("tls-expired", device, service, score=95, subject=print_, date=found["not_after"][:10],
                       evidence=[who, Message.of("Days since the end of validity: {days}.",
                                                 days=(site.now - end).days)])
        elif end < site.now + timedelta(days=site.expiring_days):
            left = (end - site.now).days
            yield make("tls-expiring", device, service, score=95, subject=print_, date=found["not_after"][:10],
                       severity=Severity.MEDIUM if left < 8 else None,
                       evidence=[who, Message.of("Days left: {days}.", days=left)])
        if start > site.now + timedelta(hours=1):
            yield make("tls-future", device, service, score=90, subject=print_, date=found["not_before"][:10],
                       evidence=[who])
    kind, bits = str(found.get("key", "")), int(found.get("bits") or 0)
    if bits and (bits < 2048 if kind in ("RSA", "DSA") else bits < 224 and kind.startswith(("EC", "P-", "secp"))):
        yield make("tls-weak-key", device, service, score=95, subject=print_, key=f"{kind} {bits}", evidence=[who],
                   severity=Severity.HIGH if bits <= 1024 and kind in ("RSA", "DSA") else None)
    signature = str(found.get("signature", ""))
    # Nobody verifies the signature of a self-signed certificate: it is its own reference.
    if re.search(r"md5|sha1", signature, re.I) and not found.get("self_signed"):
        yield make("tls-weak-signature", device, service, score=95, subject=print_, algorithm=signature,
                   evidence=[who], severity=Severity.HIGH if "md5" in signature.lower() else None)
    trust = str(tls.get("trust") or "")
    if trust and trust not in ("trusted", "not verified") and not (end and end < site.now):
        yield make("tls-untrusted", device, service, score=90, reason=trust, evidence=[who])
    yield from _names(device, service, found, who)


def _names(device: Device, service: Service, found: dict[str, Any], who: Message) -> Iterator[Finding]:
    known = device.values.get("hostname")
    if known is None or known.score < 65 or "." not in known.value.rstrip(".") or generic_name(known.value):
        return
    name = known.value.rstrip(".").lower()
    names = [str(n).lower() for n in found.get("names") or [found.get("common_name", "")] if n]
    if not names or known.source == "tls":
        return
    parent = name.partition(".")[2]
    if any(n in (name, f"*.{parent}") or first_label(n) == first_label(name) for n in names):
        return
    yield make("tls-name", device, service, score=min(75, known.score), name=name, names=", ".join(names[:6]),
               evidence=[who])


def tls_protocol(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    tls = service.tls or {}
    old = [v for v in tls.get("versions", ()) if v in ("SSLv2", "SSLv3", "TLSv1", "TLSv1.0", "TLSv1.1")]
    if old:
        yield make("tls-old-version", device, service, score=95, versions=", ".join(sorted(old)),
                   severity=Severity.HIGH if any(v.startswith("SSL") for v in old) else None,
                   evidence=[Message.of("Handshakes completed on {service} with: {versions}.", service=service.key,
                                        versions=", ".join(tls["versions"]))])
    if weak := tls.get("weak_ciphers"):
        yield make("tls-weak-cipher", device, service, score=95, evidence=[
            Message.of("Accepted on {service}: {ciphers}", service=service.key, ciphers=", ".join(weak[:12]))])


def ssh(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    protocol = str(service.details.get("ssh_protocol", ""))
    if protocol.startswith("1"):
        yield make("ssh-v1", device, service, score=95, severity=None if protocol != "1.99" else Severity.MEDIUM,
                   evidence=[Message.of("The banner of {service} announces protocol {version}.",
                                        service=service.key, version=protocol)])
    if weak := service.details.get("ssh_weak"):
        yield make("ssh-weak", device, service, score=95, algorithms=", ".join(weak[:12]), evidence=[
            Message.of("Algorithms read in the key exchange of {service}.", service=service.key)])


def remote_desktop(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    layers = [str(v) for v in service.details.get("rdp_layers", ())]
    loose = [v for v in layers if re.search(r"^(Native RDP|SSL|TLS|RDSTLS)", v)]
    if loose:
        yield make("rdp-nla", device, service, score=90, layers=", ".join(layers), evidence=[opened(service)])
    if any(v.lower() == "none" for v in service.details.get("vnc_security", ())):
        yield make("vnc-open", device, service, score=95, evidence=[opened(service)])


def access(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    name = service.name.lower()
    label = DATABASES.get(name) or CONTROL.get(name) or INDUSTRIAL.get(name) or service.name
    if service.details.get("open_access"):
        yield make("open-access", device, service, score=95, protocol=label,
                   evidence=[opened(service), *seen_from(site, service)])
    if service.details.get("ftp_anonymous"):
        yield make("ftp-anonymous", device, service, score=95, evidence=[opened(service)])
    if service.details.get("dns_recursion") and any(ip_address(ip).is_global for ip in service.addresses):
        yield make("dns-open", device, service, score=90, evidence=seen_from(site, service) or [opened(service)])


def exposure(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    name = service.name.lower()
    if "this-computer" in device.get("role"):
        return   # A connection to oneself says nothing about what others can reach.
    why = [opened(service), *seen_from(site, service)]
    if name in CONTROL and not (name == "docker" and service.tunnel == "ssl"):
        yield make("control-interface", device, service, score=service.score, protocol=CONTROL[name], evidence=why,
                   severity=Severity.CRITICAL if name == "docker" and service.score >= 55 else None)
    elif name in INDUSTRIAL:
        yield make("industrial", device, service, score=service.score, protocol=INDUSTRIAL[name], evidence=why,
                   vantage=site.vantage(service) or "-",
                   severity=None if site.routed(device, service) else Severity.MEDIUM)
    elif name in DATABASES and not service.details.get("open_access") and site.routed(device, service):
        yield make("database-routed", device, service, score=service.score, protocol=DATABASES[name],
                   vantage=site.vantage(service), evidence=why)
    elif name in LEGACY and service.port < 1024:
        yield make("legacy-service", device, service, score=service.score, protocol=LEGACY[name],
                   evidence=[opened(service)])


def software(device: Device, service: Service, site: Site) -> Iterator[Finding]:
    if service.score < 55 or not service.version:
        return
    entry = site.support.product(service.product, service.version)
    if entry is not None:
        yield from _support(device, entry, site, service.score, [opened(service)], service)


SERVICE_CHECKS: tuple[Check, ...] = (credentials, web, certificate, tls_protocol, ssh, remote_desktop, access,
                                     exposure, software)


# One device

def system(device: Device, site: Site) -> Iterator[Finding]:
    known = device.values.get("os")
    if known is None or known.score < 55:
        return
    entry = site.support.system(known.value)
    if entry is not None:
        yield from _support(device, entry, site, known.score, [
            Message.of("Operating system: {os}, from {source}.", os=known.value,
                       source=f"{known.source}, {known.method}")])


def _support(device: Device, entry: Any, site: Site, score: int, why: list[Message],
             service: Service | None = None) -> Iterator[Finding]:
    end = datetime.combine(entry.end, datetime.min.time(), UTC)
    if end >= site.now + timedelta(days=180):
        return
    if entry.extended and entry.extended > site.now.date():
        why = [*why, Message.of("An extended support, often paid, can exist until {date}.", date=entry.extended)]
    why = [*why, Message.of("Support dates read on {date} from {source}", date=site.support.checked,
                            source=entry.source)]
    if service is not None:
        score = min(score, 50)     # A package maintained by a distribution can hide behind this version.
    yield make("end-of-support" if end < site.now else "support-ending", device, service, score=min(score, 85),
               subject=entry.name, evidence=why, product=entry.name, date=entry.end.isoformat())


def file_sharing(device: Device, site: Site) -> Iterator[Finding]:
    port = device.service("tcp/445") or device.service("tcp/139")
    dialects = device.values.get("smb.dialects")
    if dialects and re.search(r"SMBv?1|NT LM 0\.12", dialects.value):
        yield make("smb1", device, port, score=dialects.score, seen=dialects.seen_at, evidence=[
            Message.of("Accepted dialects: {dialects}", dialects=dialects.value)])
    signing = device.values.get("smb.signing")
    if signing and SIGNING_OFF.search(signing.value):
        yield make("smb-signing", device, port, score=signing.score, seen=signing.seen_at, state=signing.value,
                   severity=Severity.HIGH if "domain-controller" in device.get("role") else None, evidence=[
                       Message.of("State announced by the server: {state}", state=signing.value)])


def addressing(device: Device, site: Site) -> Iterator[Finding]:
    conflict = device.values.get("arp.conflict")
    if conflict is not None:
        macs = sorted({*device.macs, *(c["value"] for c in conflict.evidence)})
        yield make("duplicate-ip", device, score=conflict.score, seen=conflict.seen_at, ip=device.ip,
                   subject=device.ip, macs=", ".join(macs), evidence=[
                       Message.of("{mac} answered an address resolution request for {ip}.", mac=m, ip=device.ip)
                       for m in macs])
    name = device.values.get("hostname")
    for claim in name.evidence if name else ():
        if claim["source"] == "dns" and (claim.get("detail") or {}).get("consistent") is False:
            yield make("dns-mismatch", device, score=80, name=claim["value"], subject=claim["value"],
                       seen=claim["seen_at"], evidence=[
                           Message.of("PTR record of {ip}: {name}. The forward resolution of this name gives other "
                                      "addresses, or none.", ip=device.ip, name=claim["value"])])


def discovery(device: Device, site: Site) -> Iterator[Finding]:
    kind = device.get("upnp.type")
    if "InternetGatewayDevice" in kind:
        yield make("upnp-gateway", device, score=85, evidence=[
            Message.of("Announced over SSDP: {type}", type=kind[:200])])
    name = device.values.get("hostname")
    found = next((c for c in (name.evidence if name else ()) if c["source"] == "netbios"), None)
    if found is not None:
        yield make("netbios", device, score=90, seen=found["seen_at"], evidence=[
            Message.of("NetBIOS answered with the name {name}.", name=found["value"])])


def review(device: Device, site: Site) -> Iterator[Finding]:
    if site.baseline and device.get("approved") != "yes" and "this-computer" not in device.get("role"):
        yield make("unapproved", device, score=100, date=device.first_seen[:10], evidence=[
            Message.of("First observation: {date}.", date=device.first_seen[:16].replace("T", " "))])


def changed(device: Device, site: Site) -> Iterator[Finding]:
    approved = device.values.get("approved")
    since = approved.seen_at if approved and approved.value == "yes" else ""
    for change in site.changes.get(device.id, ()):
        if change.kind == "hostkey.changed":
            yield make("hostkey-changed", device, score=95, subject=change.after[:40], seen=change.at,
                       kind=change.subject, old=change.before, new=change.after, evidence=[
                           Message.of("Observed on {date}.", date=change.at[:16].replace("T", " "))])
        elif change.kind == "service.opened" and since and change.at > since:
            service = device.service(change.subject)
            if service is not None and service in device.open_services:
                yield make("service-appeared", device, service, score=90, seen=change.at,
                           service=f"{service.key} {service.label}", evidence=[
                               opened(service), Message.of("Device approved on {date}.", date=since[:10])])


DEVICE_CHECKS = (system, file_sharing, addressing, discovery, review, changed)


def check(device: Device, site: Site) -> Iterator[Finding]:
    for rule in DEVICE_CHECKS:
        yield from rule(device, site)
    for service in device.open_services:
        for test in SERVICE_CHECKS:
            yield from test(device, service, site)
