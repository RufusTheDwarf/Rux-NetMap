"""Native service checks: connection state, banners, HTTP headers, SSH algorithms and TLS.

They complete Nmap or replace the essential part of it when it is not installed. Every
exchange stops before authentication and sends nothing that changes a device.
"""
from __future__ import annotations

import errno
import re
import socket
import ssl
import struct
import time
import warnings
from collections.abc import Callable, Iterable
from html import unescape
from typing import Any
from xml.etree.ElementTree import Element

from ruxnetmap import config
from ruxnetmap.core.errors import TargetDenied
from ruxnetmap.core.evidence import score
from ruxnetmap.core.model import IP, HostRecord, PortState, ServiceFact
from ruxnetmap.core.ports import format_ports
from ruxnetmap.core.safexml import SafeXML
from ruxnetmap.core.tasks import bounded_map
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.context import Line, read_some
from ruxnetmap.discovery.x509 import CertificateError, describe
from ruxnetmap.intel.osnames import from_ssh
from ruxnetmap.net.dnswire import split_name

# Ports checked without Nmap: one per usual administration, sharing or application service.
NATIVE_PORTS = (21, 22, 23, 25, 53, 80, 88, 102, 110, 111, 135, 139, 143, 389, 443, 445, 465, 502, 515, 548, 554,
                587, 631, 636, 853, 873, 902, 993, 995, 1433, 1521, 1883, 2049, 2375, 2376, 3128, 3268, 3306, 3389,
                5000, 5001, 5060, 5432, 5672, 5900, 5985, 5986, 6379, 6443, 8000, 8006, 8080, 8123, 8291, 8443,
                8883, 8888, 9000, 9090, 9100, 9200, 9443, 10250, 11211, 27017, 32400, 44818)
_USUAL = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "domain", 80: "http", 88: "kerberos-sec",
          102: "iso-tsap", 110: "pop3", 111: "rpcbind", 135: "msrpc", 139: "netbios-ssn", 143: "imap", 389: "ldap",
          443: "https",
          445: "microsoft-ds", 465: "smtps", 502: "modbus", 515: "printer", 548: "afp", 554: "rtsp",
          587: "submission", 631: "ipp", 636: "ldaps", 853: "domain-s", 873: "rsync", 902: "vmware-auth",
          993: "imaps", 995: "pop3s", 1433: "ms-sql-s", 1521: "oracle", 1883: "mqtt", 2049: "nfs", 2375: "docker",
          2376: "docker", 3128: "squid-http", 3268: "globalcatLDAP", 3306: "mysql", 3389: "ms-wbt-server",
          5060: "sip", 5432: "postgresql", 5672: "amqp", 5900: "vnc", 5985: "wsman", 5986: "wsmans", 6379: "redis",
          6443: "https", 8000: "http-alt", 8006: "https", 8080: "http-proxy", 8291: "winbox", 8443: "https-alt",
          8883: "secure-mqtt", 9100: "jetdirect", 9200: "elasticsearch", 9443: "https", 10250: "kubelet",
          11211: "memcache", 27017: "mongodb"}
TLS_PORTS = frozenset({443, 465, 636, 853, 993, 995, 2376, 5001, 5986, 6443, 8006, 8443, 8883, 9443, 10250, 3269})
HTTP_PORTS = frozenset({80, 3128, 5000, 8000, 8080, 8123, 8888, 9000, 9090, 9200, 32400})
_BANNER_PORTS = frozenset({21, 22, 23, 25, 110, 143, 587, 3306, 5900})
# A printer prints whatever arrives on these ports, and an old controller can stop: they are only listened to.
FRAGILE_PORTS = frozenset({102, 502, 2404, 20000, 44818, *range(9100, 9108)})
_REFUSED = {errno.ECONNREFUSED, 10061}


def connect_state(ctx: Line, ip: IP, port: int) -> tuple[PortState, str]:
    """State of one TCP port through a normal connection, closed immediately."""
    try:
        with ctx.tcp(ip, port):
            return PortState.OPEN, "syn-ack"
    except TimeoutError:
        return PortState.FILTERED, "no-response"
    except OSError as exc:
        if exc.errno in _REFUSED:
            return PortState.CLOSED, "conn-refused"
        return PortState.FILTERED, clean(exc.strerror or str(exc), 60)


def scan(ctx: Line, hosts: Iterable[HostRecord], ports: tuple[int, ...],
         progress: Callable[[int, int], None] | None = None) -> None:
    """Connect to each port of each host. Every state is an observation, including silence."""
    hosts = [h for h in hosts if h.ip is not None]
    work = [(h, p) for p in ports for h in hosts]   # Spread the load between the hosts.
    states: dict[str, dict[str, int]] = {}
    tested: dict[str, set[int]] = {}

    def check(item: tuple[HostRecord, int]) -> tuple[PortState, str]:
        assert item[0].ip is not None
        return connect_state(ctx, item[0].ip, item[1])

    for count, ((host, port), result, error) in enumerate(
            bounded_map(check, work, ctx.options.workers, ctx.cancel, "RUX-tcp"), 1):
        if progress and count % 25 == 0:
            progress(count, len(work))
        if isinstance(error, TargetDenied):
            ctx.issues.denied(error)
            continue
        if error is not None or result is None:
            ctx.logger.warning("TCP %s:%d: %s", host.ip, port, error)
            continue
        state, reason = result
        tested.setdefault(host.key, set()).add(port)
        tally = states.setdefault(host.key, {})
        tally[state] = tally.get(state, 0) + 1
        if state is PortState.OPEN:
            host.services.append(ServiceFact("tcp", port, state, "tcp", "connect", 25, ctx.now(), reason,
                                             _USUAL.get(port, "")))
    for host in hosts:
        if host.key in tested:
            host.ports["tcp"] = format_ports(tested[host.key])
            quiet = {s: n for s, n in states[host.key].items() if s != PortState.OPEN}
            host.ports["tcp.rest"] = max(quiet, key=lambda s: quiet[s]) if quiet else "closed"


def identify(ctx: Line, hosts: Iterable[HostRecord]) -> None:
    """Read what open services say about themselves."""
    work = [(h, s) for h in hosts for s in h.services
            if s.proto == "tcp" and s.state is PortState.OPEN and h.ip is not None]

    for (host, service), _, error in bounded_map(lambda item: examine(ctx, *item), work,
                                                 min(16, ctx.options.workers), ctx.cancel, "RUX-service"):
        if isinstance(error, TargetDenied):
            ctx.issues.denied(error)
        elif error is not None:
            ctx.logger.info("%s %s: %s", host.ip, service.key, clean(error, 160))


def examine(ctx: Line, host: HostRecord, service: ServiceFact) -> bool:
    """Read one service with the protocol its port or its name suggests. False when nothing suggests one."""
    if service.port == 22 or service.name == "ssh":
        _ssh(ctx, host, service)
    elif service.port in TLS_PORTS or service.tunnel == "ssl" or service.name in ("https", "ssl"):
        if ctx.options.tls:
            _tls(ctx, host, service)
    elif service.port in HTTP_PORTS or service.name.startswith("http"):
        _http(ctx, host, service)
    elif service.port in _BANNER_PORTS:
        if service.score < 55:
            _banner(ctx, host, service)
    else:
        return False
    return True


def question(ctx: Line, host: HostRecord, service: ServiceFact) -> None:
    """Find the protocol of one port chosen by the operator: the usual one, a greeting, HTTP, then TLS."""
    for method in (_banner,) if service.port in FRAGILE_PORTS else (examine, _banner, _http, _tls):
        try:
            method(ctx, host, service)
        except (OSError, ValueError) as exc:
            ctx.logger.debug("%s %s: %s", host.ip, service.key, exc)
        # A server that waits for TLS often answers 400 to a request sent in clear.
        if service.score >= 55 and service.details.get("http_status") != 400:
            return


# Banners sent before any request

_GREETINGS = (
    (re.compile(rb"^220[ -].*\bftp", re.I), "ftp"),
    (re.compile(rb"^220[ -].*(smtp|mail|postfix|exim)", re.I), "smtp"),
    (re.compile(rb"^\+OK"), "pop3"), (re.compile(rb"^\* OK"), "imap"), (re.compile(rb"^RFB \d"), "vnc"),
    (re.compile(rb"^\xff[\xfb-\xfe]"), "telnet"), (re.compile(rb"^SSH-\d"), "ssh"),
)
_PRODUCTS = (
    (r"OpenSSH[_ ](?P<v>[\w.]+)", "OpenSSH", "openbsd:openssh"),
    (r"dropbear[_ ]?(?P<v>[\w.]*)", "Dropbear sshd", "matt_johnston:dropbear_ssh_server"),
    (r"vsFTPd (?P<v>[\d.]+)", "vsftpd", "vsftpd:vsftpd"), (r"ProFTPD (?P<v>[\w.]+)", "ProFTPD", "proftpd:proftpd"),
    (r"Pure-FTPd", "Pure-FTPd", "pureftpd:pure-ftpd"), (r"Postfix", "Postfix smtpd", "postfix:postfix"),
    (r"Exim (?P<v>[\d.]+)", "Exim smtpd", "exim:exim"), (r"Dovecot", "Dovecot", "dovecot:dovecot"),
    (r"nginx/?(?P<v>[\d.]*)", "nginx", "f5:nginx"),
    (r"Apache/?(?P<v>[\d.]*)", "Apache httpd", "apache:http_server"),
    (r"Microsoft-IIS/(?P<v>[\d.]+)", "Microsoft IIS httpd", "microsoft:internet_information_services"),
    (r"lighttpd/?(?P<v>[\d.]*)", "lighttpd", "lighttpd:lighttpd"), (r"Caddy", "Caddy httpd", "caddyserver:caddy"),
    (r"openresty/?(?P<v>[\d.]*)", "OpenResty web app server", "openresty:openresty"),
    (r"Jetty\((?P<v>[\w.]+)\)", "Jetty", "eclipse:jetty"), (r"CUPS/(?P<v>[\d.]+)", "CUPS", "apple:cups"),
)


def usual_name(port: int) -> str:
    return _USUAL.get(port, "")


def recognise(text: str) -> tuple[str, str, tuple[str, ...]]:
    """Product, version and CPE named by a banner. An unknown banner gives nothing."""
    for pattern, product, cpe in _PRODUCTS:
        if match := re.search(pattern, text, re.I):
            version = (match.groupdict().get("v") or "").strip(".")
            return product, version, (f"cpe:/a:{cpe}" + (f":{version.lower()}" if version else ""),)
    return "", "", ()


def _identified(service: ServiceFact, name: str, text: str, method: str, now: str) -> None:
    """Record a protocol proven by a complete exchange."""
    product, version, cpe = recognise(text)
    if service.score > 85:
        if service.name.startswith(name.rstrip("s")):
            return   # Nmap already established more.
        # The exchange contradicts a signature match. What the service really spoke wins.
        service.details["other_identification"] = " ".join(
            x for x in (service.name, service.product, service.version) if x)
        service.product = service.version = service.extra = ""
        service.cpe = ()
    service.name, service.method, service.score, service.seen_at = name, method, 85, now
    service.source = service.source or "tcp"
    if product:
        service.product, service.version, service.cpe = product, version, cpe


def _banner(ctx: Line, host: HostRecord, service: ServiceFact) -> None:
    assert host.ip is not None
    with ctx.tcp(host.ip, service.port) as sock:
        sock.settimeout(max(1.5, ctx.seconds))
        data = read_some(sock, 1024)
    if not data:
        return
    name = next((n for pattern, n in _GREETINGS if pattern.search(data)), "")
    if not name and service.port == 3306 and len(data) > 5 and data[4] == 10:
        name = "mysql"
        version = data[5:].split(b"\0", 1)[0].decode("latin-1")
        service.product = "MariaDB" if "MariaDB" in version else "MySQL"
        service.version = clean(re.sub(r"^5\.5\.5-|-MariaDB.*$", "", version), 40)
    text = clean(re.sub(rb"[\x00-\x08\x0b-\x1f\x7f-\xff]", b" ", data), 200)
    if name:
        product, version = service.product, service.version
        _identified(service, name, text, "banner", ctx.now())
        service.product, service.version = service.product or product, service.version or version
    if text:
        service.details["banner"] = text


# SSH: identification string and algorithm list, both sent in clear before any key exchange.

WEAK_SSH = re.compile(r"group1-sha1|group-exchange-sha1$|^rsa1024-sha1$|^gss-(?:gex|group14)-sha1-|^ssh-dss$|"
                      r"arcfour|3des-cbc|blowfish|cast128|-cbc$|hmac-md5|hmac-sha1-96|^none$")


def _ssh(ctx: Line, host: HostRecord, service: ServiceFact) -> None:
    assert host.ip is not None
    with ctx.tcp(host.ip, service.port) as sock:
        sock.settimeout(max(2.0, ctx.seconds))
        stream = sock.makefile("rb")
        banner = b""
        for _ in range(20):   # Other lines may precede the identification (RFC 4253, 4.2).
            banner = stream.readline(255)
            if banner.startswith(b"SSH-") or not banner:
                break
        if not banner.startswith(b"SSH-"):
            return
        text = clean(banner, 200)
        _identified(service, "ssh", text, "banner", ctx.now())
        service.details["banner"] = text
        service.details["ssh_protocol"] = text.split("-", 2)[1]
        host.add("os", from_ssh(text), "banner", "ssh", score("os", "banner", "ssh"), ctx.now())
        sock.sendall(b"SSH-2.0-RuxNetMap\r\n")
        header = stream.read(6)
        if len(header) < 6:
            return
        size, _, message = struct.unpack("!IBB", header)
        if message != 20 or not 100 <= size <= 35_000:
            return
        lists = _name_lists(stream.read(size - 2)[16:])
    names = ("kex", "host_key", "cipher", "cipher", "mac", "mac")
    algorithms: dict[str, list[str]] = {}
    for label, values in zip(names, lists):
        algorithms[label] = sorted({*algorithms.get(label, ()), *values})
    service.details["ssh_algorithms"] = algorithms
    service.details["ssh_weak"] = sorted({v for values in algorithms.values() for v in values
                                          if WEAK_SSH.search(v)})


def _name_lists(data: bytes) -> list[list[str]]:
    out, offset = [], 0
    for _ in range(6):
        if offset + 4 > len(data):
            break
        size = int.from_bytes(data[offset:offset + 4], "big")
        raw = data[offset + 4:offset + 4 + size]
        if len(raw) != size:
            break
        out.append([clean(v, 80) for v in raw.decode("ascii", "replace").split(",") if v][:100])
        offset += 4 + size
    return out


# HTTP

MAX_BODY = 65_536


def http_get(sock: socket.socket, host: str, path: str = "/", limit: int = MAX_BODY) -> tuple[int, dict, bytes]:
    """One GET request on an open connection. Redirections are reported and never followed."""
    sock.sendall(f"GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: Rux-NetMap/{config.VERSION}\r\n"
                 "Accept: */*\r\nConnection: close\r\n\r\n".encode("ascii"))
    data, end = b"", time.monotonic() + 3 * (sock.gettimeout() or 5.0)
    while len(data) < limit and time.monotonic() < end and not _complete(data):
        chunk = read_some(sock, min(16_384, limit - len(data)))
        if not chunk:
            break
        data += chunk
    head, _, body = data.partition(b"\r\n\r\n")
    lines = head.decode("latin-1").split("\r\n")
    if not (match := re.match(r"HTTP/\d(?:\.\d)? (\d{3})", lines[0])):
        raise ValueError("This is not an HTTP answer.")
    headers: dict[str, str] = {}
    for line in lines[1:100]:
        name, colon, value = line.partition(":")
        if colon:
            headers.setdefault(name.strip().lower(), clean(value, 500))
    if headers.get("transfer-encoding", "").lower() == "chunked":
        body = _chunks(body)
    return int(match[1]), headers, body


def _complete(data: bytes) -> bool:
    """Some devices announce the size of their answer, then keep the connection open although it should close."""
    head, separator, body = data.partition(b"\r\n\r\n")
    size = re.search(rb"\r\ncontent-length:[ \t]*(\d{1,12})", head, re.I)
    return bool(separator) and (bool(re.match(rb"HTTP/\d(?:\.\d)? (?:204|304)", head))
                                or (size is not None and len(body) >= int(size[1])))


def _chunks(body: bytes) -> bytes:
    out = b""
    while body:
        size, separator, rest = body.partition(b"\r\n")
        try:
            count = int(size.split(b";")[0], 16)
        except ValueError:
            break
        if not separator or count <= 0:
            break
        out, body = out + rest[:count], rest[count + 2:]
    return out


_TITLE = re.compile(rb"<title[^>]{0,200}>(.{0,1000}?)</title", re.I | re.S)


def _http(ctx: Line, host: HostRecord, service: ServiceFact, tls: ssl.SSLSocket | None = None) -> None:
    assert host.ip is not None
    # One address can publish several sites. The name typed by the operator tells which one is wanted.
    given = next((f.value for f in host.facts if f.attribute == "hostname" and f.source == "operator"), "")
    name = given or (f"[{host.ip}]" if host.ip.version == 6 else str(host.ip))
    if service.port not in (80, 443):
        name += f":{service.port}"
    if tls is not None:
        status, headers, body = http_get(tls, name)
    else:
        with ctx.tcp(host.ip, service.port) as sock:
            sock.settimeout(max(2.0, ctx.seconds))
            status, headers, body = http_get(sock, name)
    now = ctx.now()
    server = headers.get("server", "")
    _identified(service, "http" if tls is None else "https", server, "http headers", now)
    match = _TITLE.search(body)
    title = clean(unescape(match[1].decode("utf-8", "replace")), 150) if match else ""
    realm = re.search(r'realm="?([^",]{1,120})', headers.get("www-authenticate", ""), re.I)
    details: dict[str, Any] = {"http_status": status, "http_server": server, "http_title": title}
    if location := headers.get("location"):
        details["http_redirect"] = location
    if realm:
        details["http_realm"] = clean(realm[1], 120)
        details["http_auth"] = headers["www-authenticate"].split(" ", 1)[0].lower()
    if tls is not None:
        details["hsts"] = "strict-transport-security" in headers
    service.details.update({k: v for k, v in details.items() if v or v is False or k == "http_status"})
    for attribute, value in (("http.title", title), ("http.server", server),
                             ("http.realm", details.get("http_realm"))):
        host.add(attribute, value, "http", service.key, 60, now)


# TLS

_VERSIONS = (("TLSv1", ssl.TLSVersion.TLSv1), ("TLSv1.1", ssl.TLSVersion.TLSv1_1),
             ("TLSv1.2", ssl.TLSVersion.TLSv1_2), ("TLSv1.3", ssl.TLSVersion.TLSv1_3))


def _tls_context(version: ssl.TLSVersion | None = None) -> ssl.SSLContext:
    """Accepts any certificate: the aim is to read it, and nothing confidential is sent."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    context.set_ciphers("ALL:@SECLEVEL=0")
    with warnings.catch_warnings():
        warnings.simplefilter("ignore", DeprecationWarning)   # Old versions are tested on purpose.
        context.minimum_version = version or ssl.TLSVersion.TLSv1
        if version is not None:
            context.maximum_version = version
    return context


def tls_facts(ctx: Line, ip: IP, port: int, name: str = "",
              then: Callable[[ssl.SSLSocket], None] | None = None) -> dict[str, Any] | None:
    """Certificate, negotiated parameters and accepted protocol versions of one port."""
    facts: dict[str, Any] = {"source": "tls"}
    server_name = name if name and not re.fullmatch(r"[\d.:]+", name) else None
    with ctx.tcp(ip, port, max(3.0, ctx.seconds)) as raw:
        try:
            with _tls_context().wrap_socket(raw, server_hostname=server_name) as sock:
                der = sock.getpeercert(binary_form=True)
                cipher = sock.cipher()
                facts["negotiated"] = sock.version()
                facts["cipher"] = cipher[0] if cipher else ""
                facts["cipher_bits"] = cipher[2] if cipher else 0
                if der:
                    try:
                        facts["certificate"] = describe(der)
                    except CertificateError as exc:
                        ctx.logger.info("%s:%d certificate: %s", ip, port, exc)
                if then is not None:
                    then(sock)
        except (ssl.SSLError, ConnectionError, TimeoutError) as exc:
            if "negotiated" not in facts:
                ctx.logger.info("%s:%d TLS: %s", ip, port, clean(exc, 160))
                return None
    accepted, unknown = [], []
    for label, version in _VERSIONS:
        if label == facts["negotiated"]:
            accepted.append(label)
            continue
        try:
            with ctx.tcp(ip, port, max(3.0, ctx.seconds)) as raw, \
                    _tls_context(version).wrap_socket(raw, server_hostname=server_name) as sock:
                accepted.append(sock.version() or label)
        except ssl.SSLError as exc:
            # A refusal by this computer says nothing about the server.
            if "NO_PROTOCOLS_AVAILABLE" in str(exc) or "NO_CIPHERS_AVAILABLE" in str(exc):
                unknown.append(label)
        except (ConnectionError, TimeoutError):
            pass   # Closing the connection is a common way to refuse a version.
        except (OSError, ValueError):
            unknown.append(label)
    facts["versions"] = accepted
    if unknown:
        facts["untested"] = unknown
    facts["trust"] = _trust(ctx, ip, port, server_name)
    return facts


def _trust(ctx: Line, ip: IP, port: int, server_name: str | None) -> str:
    """Opinion of the certificate store of this computer, without checking the name."""
    context = ssl.create_default_context()
    context.check_hostname = False
    # Python 3.13 refuses by default some private authorities that the systems and the browsers accept.
    context.verify_flags &= ~ssl.VERIFY_X509_STRICT
    try:
        with ctx.tcp(ip, port, max(3.0, ctx.seconds)) as raw, context.wrap_socket(raw, server_hostname=server_name):
            return "trusted"
    except ssl.SSLCertVerificationError as exc:
        return clean(exc.verify_message, 160)
    except (OSError, ValueError):
        return "not verified"


def _tls(ctx: Line, host: HostRecord, service: ServiceFact) -> None:
    assert host.ip is not None
    name = host.first("hostname") or ""

    def after(sock: ssl.SSLSocket) -> None:
        if service.port in (443, 5001, 6443, 8006, 8443, 9443) or service.name.startswith("http"):
            try:
                _http(ctx, host, service, sock)
            except (OSError, ValueError) as exc:
                ctx.logger.debug("%s %s: %s", host.ip, service.key, exc)

    facts = tls_facts(ctx, host.ip, service.port, name, after)
    if facts is None:
        return
    service.tls = facts
    service.tunnel = "ssl"
    service.seen_at = ctx.now()
    if service.score < 55:
        service.score, service.method = 60, "tls handshake"
    certificate = facts.get("certificate") or {}
    names = [*certificate.get("names", ()), certificate.get("common_name", "")]
    chosen = next((n for n in names if n and "*" not in n and " " not in n and len(split_name(n)) > 1
                   and not re.fullmatch(r"[\d.:a-f]+", n)), "")
    if chosen and len({n for n in names if n}) <= 3:
        host.add("hostname", chosen, "tls", "certificate", score("hostname", "tls", "certificate"), ctx.now())


# UPnP descriptions

def _local(node: Element) -> str:
    return node.tag.rpartition(":")[2]


def upnp_description(ctx: Line, host: HostRecord, port: int, path: str) -> None:
    """Manufacturer and model published by the device on its own address."""
    assert host.ip is not None
    with ctx.tcp(host.ip, port) as sock:
        sock.settimeout(max(2.0, ctx.seconds))
        status, _, body = http_get(sock, f"{host.ip}:{port}", path, 262_144)
    if status != 200:
        return
    devices: list[Element] = []
    reader = SafeXML(lambda e: devices.append(e) if _local(e) == "device" else None, max_bytes=262_144)
    reader.feed(body)
    reader.close()
    now = ctx.now()
    for device in devices[:1]:
        values = {_local(child): (child.text or "").strip() for child in device}
        model = " ".join(dict.fromkeys(v for v in (values.get("modelName"), values.get("modelNumber")) if v))
        for attribute, value, method in (
                ("vendor", values.get("manufacturer"), "description"), ("model", model, "description"),
                ("serial", values.get("serialNumber"), "description"),
                ("upnp.udn", (values.get("UDN") or "").removeprefix("uuid:").lower(), "description"),
                ("alias.hostname", values.get("friendlyName"), "description"),
                ("upnp.type", values.get("deviceType"), "description")):
            if value and value.strip("0 -") and value.lower() not in ("none", "unknown", "123456789"):
                host.add(attribute, value, "upnp", method, score(attribute, "upnp", method, 70), now)


