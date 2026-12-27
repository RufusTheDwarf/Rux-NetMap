"""The NSE scripts Rux-NetMap accepts to run, and what is read from their results.

A script is a program executed against the network. Only the names listed here can be
requested, each one reviewed for what it sends. Their categories are also verified in the
installed version of Nmap before every use, because a name alone proves nothing.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from typing import Any
from xml.etree.ElementTree import Element

from ruxnetmap.core.evidence import score
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.model import HostRecord, ServiceFact
from ruxnetmap.core.text import clean, clean_block
from ruxnetmap.discovery.services import WEAK_SSH
from ruxnetmap.discovery.x509 import CertificateError, describe

# Refused whatever the profile and whatever the operator confirms.
FORBIDDEN = frozenset({"brute", "dos", "exploit", "external", "fuzzer", "malware", "vuln"})
# Accepted only one by one, with a separate confirmation.
SENSITIVE = frozenset({"intrusive", "auth", "broadcast"})


@dataclass(frozen=True, slots=True)
class Script:
    name: str
    purpose: str
    sensitive: str = ""   # why it needs a separate confirmation


REVIEWED = {s.name: s for s in (
    Script("ssl-cert", N_("Reads the certificate, including after STARTTLS.")),
    Script("ssh-hostkey", N_("Reads the public host keys.")),
    Script("ssh2-enum-algos", N_("Lists the algorithms offered by the SSH server.")),
    Script("sshv1", N_("Checks whether the obsolete SSH version 1 is accepted.")),
    Script("sslv2", N_("Checks whether the obsolete SSL version 2 is accepted.")),
    Script("http-title", N_("Reads the title of the first page.")),
    Script("http-security-headers", N_("Reads the security headers of the first page.")),
    Script("smb-protocols", N_("Lists the accepted SMB dialects.")),
    Script("smb2-security-mode", N_("Reads the SMB signing requirement.")),
    Script("smb-security-mode", N_("Reads the security mode of SMB version 1.")),
    Script("smb-os-discovery", N_("Reads the system and names announced by SMB version 1.")),
    Script("nbstat", N_("Reads the NetBIOS name table.")),
    Script("rdp-enum-encryption", N_("Lists the security layers accepted by Remote Desktop.")),
    Script("rdp-ntlm-info", N_("Reads the names and version announced by Remote Desktop.")),
    Script("snmp-info", N_("Reads the SNMPv3 engine identifier, without any community or account.")),
    Script("ntp-info", N_("Reads the time and version announced by NTP.")),
    Script("rpcinfo", N_("Lists the registered RPC programs.")),
    Script("nfs-showmount", N_("Lists the NFS exports.")),
    Script("dns-recursion", N_("Checks whether the DNS server resolves names for anyone.")),
    Script("dns-nsid", N_("Reads the identity announced by the DNS server.")),
    Script("mysql-info", N_("Reads the greeting of MySQL and MariaDB.")),
    Script("ms-sql-info", N_("Reads the version announced by SQL Server.")),
    Script("mongodb-info", N_("Reads the build information of MongoDB.")),
    Script("redis-info", N_("Reads the version of Redis when it requires no password.")),
    Script("vnc-info", N_("Lists the security types accepted by VNC.")),
    Script("ldap-rootdse", N_("Reads the public root entry of the directory.")),
    Script("smtp-commands", N_("Lists the extensions offered by the mail server.")),
    Script("imap-capabilities", N_("Lists the IMAP capabilities.")),
    Script("pop3-capabilities", N_("Lists the POP3 capabilities.")),
    Script("ftp-syst", N_("Reads the system announced by the FTP server.")),
    Script("cups-info", N_("Lists the printers shared by CUPS.")),
    Script("ipmi-version", N_("Reads the IPMI version of a management controller.")),
    Script("ssl-enum-ciphers", N_("Tests every cipher suite of every TLS version."),
           N_("ssl-enum-ciphers opens hundreds of connections per port, which can disturb small devices.")),
    Script("ftp-anon", N_("Checks whether the FTP server accepts anonymous access."),
           N_("ftp-anon opens an anonymous session on the server.")),
)}
AUDIT = tuple(n for n, s in REVIEWED.items() if not s.sensitive)
IDENTIFY = ("ssl-cert", "ssh-hostkey", "http-title", "nbstat", "smb-os-discovery", "rdp-ntlm-info", "snmp-info")


def verify(names: Iterable[str], catalogue: dict[str, frozenset[str]]) -> tuple[list[str], list[Message]]:
    """Scripts that can run with this installation, and one message per refusal."""
    accepted: list[str] = []
    refused: list[Message] = []
    for name in dict.fromkeys(names):
        known = REVIEWED.get(name)
        categories = catalogue.get(name)
        if known is None:
            refused.append(Message.of("The script {name} is not in the reviewed list.", name=name))
        elif categories is None:
            refused.append(Message.of("The script {name} is not available in this version of Nmap.", name=name))
        elif found := categories & FORBIDDEN:
            refused.append(Message.of("The script {name} is refused: Nmap places it in the category {category}.",
                                      name=name, category=", ".join(sorted(found))))
        elif (found := categories & SENSITIVE) and not known.sensitive:
            refused.append(Message.of("The script {name} is refused: Nmap declares it as {category}.",
                                      name=name, category=", ".join(sorted(found))))
        else:
            accepted.append(name)
    return accepted, refused


# Reading results. Structured elements are used when the script provides them.

def _elems(node: Element) -> dict[str, str]:
    return {e.get("key", ""): e.text or "" for e in node.findall("elem") if e.get("key")}


def _tables(node: Element) -> dict[str, list[str]]:
    return {t.get("key", ""): [clean(e.text, 200) for e in t.findall("elem")] for t in node.findall("table")}


Handler = Callable[[HostRecord, "ServiceFact | None", Element, str, str], None]


def read(host: HostRecord, service: ServiceFact | None, node: Element, now: str) -> None:
    """Turn one script result into facts. The text itself is always kept."""
    name = clean(node.get("id"), 60)
    output = clean_block(node.get("output"), 4000)
    if not output or output.startswith("ERROR"):
        return
    handler = _HANDLERS.get(name)
    if handler is not None:
        try:
            handler(host, service, node, output, now)
        except (ValueError, IndexError, KeyError, binascii.Error):
            pass   # An unexpected layout leaves the raw output, which is stored below.
    if service is not None:
        service.details.setdefault("scripts", {})[name] = output
    else:
        host.add("nmap.script", f"{name}: {output[:400]}", "nmap", name, 60, now)


def _ssl_cert(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is None or not (pem := _elems(node).get("pem")):
        return
    body = re.sub(r"-----(BEGIN|END) CERTIFICATE-----|\s", "", pem)
    try:
        certificate = describe(base64.b64decode(body, validate=True))
    except CertificateError:
        return
    service.tls = {**(service.tls or {"source": "nmap"}), "certificate": certificate}


def _ssh_hostkey(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    for table in node.findall("table"):
        values = _elems(table)
        if values.get("type") and values.get("key"):
            digest = hashlib.sha256(base64.b64decode(values["key"], validate=True)).digest()
            fingerprint = "SHA256:" + base64.b64encode(digest).decode().rstrip("=")
            host.add("ssh.hostkey", f"{values['type']} {fingerprint}", "nmap", "ssh-hostkey", 95, now,
                     {"bits": clean(values.get("bits"), 10), "port": service.port if service else 22})


def _ssh_algorithms(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is None:
        return
    names = {"kex_algorithms": "kex", "server_host_key_algorithms": "host_key",
             "encryption_algorithms": "cipher", "mac_algorithms": "mac"}
    found = {names[k]: v for k, v in _tables(node).items() if k in names}
    service.details["ssh_algorithms"] = found
    service.details["ssh_weak"] = sorted({v for values in found.values() for v in values if WEAK_SSH.search(v)})


def _sshv1(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None and "supports SSHv1" in output:
        service.details["ssh_protocol"] = "1"


def _sslv2(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None and "SSLv2 supported" in output:
        tls = service.tls or {"source": "nmap"}
        service.tls = {**tls, "versions": sorted({"SSLv2", *tls.get("versions", ())})}


def _ciphers(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is None:
        return
    versions = [t.get("key", "") for t in node.findall("table") if re.match(r"(SSL|TLS)v", t.get("key", ""))]
    weak = sorted({clean(values.get("name"), 80) for t in node.iter("table")
                   if (values := _elems(t)).get("strength", "A") > "C" and values.get("name")})
    if versions:
        tls = service.tls or {"source": "nmap"}
        service.tls = {**tls, "versions": sorted({*versions, *tls.get("versions", ())}), "weak_ciphers": weak[:40]}


def _http_title(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    values = _elems(node)
    title = clean(values.get("title"), 150)
    if service is not None:
        service.details.update({k: v for k, v in (
            ("http_title", title), ("http_redirect", clean(values.get("redirect_url"), 400))) if v})
    host.add("http.title", title, "nmap", "http-title", 60, now)


def _http_headers(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        service.details["hsts"] = "Strict_Transport_Security" in output and "not configured" not in output


def _smb_protocols(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    dialects = [v for values in _tables(node).values() for v in values]
    if dialects:
        host.add("smb.dialects", ", ".join(dialects), "nmap", "smb-protocols", 95, now)


def _smb2_signing(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    text = " ".join(v for values in _tables(node).values() for v in values) or output
    state = ("not required" if "not required" in text else "required" if "required" in text else
             "disabled" if "disabled" in text else "")
    host.add("smb.signing", state, "nmap", "smb2-security-mode", 95, now)


def _smb1_security(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    values = _elems(node)
    host.add("smb1.signing", values.get("message_signing", ""), "nmap", "smb-security-mode", 90, now)


def _names(host: HostRecord, method: str, values: dict[str, str], now: str) -> None:
    full, simple = values.get("fqdn", ""), values.get("name", "")
    host.add("hostname", full or simple, "nmap", method, score("hostname", "nmap", method), now)
    host.add("domain", values.get("domain", ""), "nmap", method, 85, now)
    host.add("workgroup", values.get("workgroup", ""), "nmap", method, 80, now)


def _smb_os(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    values = _elems(node)
    _names(host, "smb-os-discovery", {
        "fqdn": values.get("fqdn", ""), "name": values.get("server", "").rstrip("\0"),
        "domain": values.get("domain_dns", ""), "workgroup": values.get("workgroup", "").rstrip("\0")}, now)
    host.add("os", values.get("os", ""), "nmap", "smb-os-discovery", score("os", "nmap", "smb-os-discovery"), now)


def _rdp_ntlm(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    values = _elems(node)
    _names(host, "rdp-ntlm-info", {
        "fqdn": values.get("DNS_Computer_Name", ""), "name": values.get("NetBIOS_Computer_Name", ""),
        "domain": values.get("DNS_Domain_Name", ""), "workgroup": values.get("NetBIOS_Domain_Name", "")}, now)
    if name := windows_name(values.get("Product_Version", "")):
        host.add("os", name, "nmap", "rdp-ntlm-info", score("os", "nmap", "rdp-ntlm-info"), now)


# Build numbers published by Microsoft. Client and server share many of them. The name of an unknown build is not
# guessed from its neighbours, which can be another product.
_BUILDS = {
    28000: "Windows 11 26H1", 26300: "Windows 11 26H2", 26200: "Windows 11 25H2",
    26100: "Windows 11 24H2 / Server 2025", 25398: "Windows Server 23H2", 22631: "Windows 11 23H2",
    22621: "Windows 11 22H2", 22000: "Windows 11 21H2", 20348: "Windows Server 2022", 19045: "Windows 10 22H2",
    19044: "Windows 10 21H2", 19043: "Windows 10 21H1", 19042: "Windows 10 20H2 / Server 20H2",
    19041: "Windows 10 2004 / Server 2004", 18363: "Windows 10 1909 / Server 1909",
    18362: "Windows 10 1903 / Server 1903", 17763: "Windows 10 1809 / Server 2019",
    17134: "Windows 10 1803 / Server 1803", 16299: "Windows 10 1709 / Server 1709", 15063: "Windows 10 1703",
    14393: "Windows 10 1607 / Server 2016", 10586: "Windows 10 1511", 10240: "Windows 10 1507",
    9600: "Windows 8.1 / Server 2012 R2", 9200: "Windows 8 / Server 2012",
    **dict.fromkeys((7600, 7601), "Windows 7 / Server 2008 R2"),
    **dict.fromkeys((6000, 6001, 6002, 6003), "Windows Vista / Server 2008")}


def windows_name(version: str) -> str:
    match = re.match(r"\d+\.\d+\.(\d+)", version)
    if not match:
        return ""
    return f"{_BUILDS.get(int(match[1]), 'Windows')} (build {match[1]})"


def _rdp_layers(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        found = re.findall(r"^\s*(.+?): SUCCESS", output, re.M)
        service.details["rdp_layers"] = [clean(name, 60) for name in found]


def _nbstat(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if match := re.search(r"NetBIOS name: ([^,\s]+)", output):
        host.add("hostname", match[1], "nmap", "nbstat", score("hostname", "nmap", "nbstat"), now)


def _snmp_info(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if engine := _elems(node).get("engineIDData"):
        host.add("snmp.engine", engine, "nmap", "snmp-info", 85, now)


def _recursion(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        service.details["dns_recursion"] = "enabled" in output


def _vnc(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        types = [clean(_elems(t).get("name"), 60) for t in node.iter("table") if _elems(t).get("name")]
        types = types or re.findall(r"^\s+(.+?) \(\d+\)", output, re.M)
        service.details["vnc_security"] = types


def _redis(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        service.details["open_access"] = True   # The script only succeeds without a password.


def _anonymous(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        service.details["ftp_anonymous"] = "Anonymous FTP login allowed" in output


def _smtp(host: HostRecord, service: ServiceFact | None, node: Element, output: str, now: str) -> None:
    if service is not None:
        service.details["starttls"] = "STARTTLS" in output.upper()


_HANDLERS: dict[str, Any] = {
    "ssl-cert": _ssl_cert, "ssh-hostkey": _ssh_hostkey, "ssh2-enum-algos": _ssh_algorithms, "sshv1": _sshv1,
    "sslv2": _sslv2, "ssl-enum-ciphers": _ciphers, "http-title": _http_title,
    "http-security-headers": _http_headers, "smb-protocols": _smb_protocols, "smb2-security-mode": _smb2_signing,
    "smb-security-mode": _smb1_security, "smb-os-discovery": _smb_os, "rdp-ntlm-info": _rdp_ntlm,
    "rdp-enum-encryption": _rdp_layers, "nbstat": _nbstat, "snmp-info": _snmp_info, "dns-recursion": _recursion,
    "vnc-info": _vnc, "redis-info": _redis, "ftp-anon": _anonymous, "smtp-commands": _smtp,
    "imap-capabilities": _smtp, "pop3-capabilities": _smtp,
}
