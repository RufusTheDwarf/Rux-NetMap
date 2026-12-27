"""What the public data says about the software seen on the network.

A version read in a banner is a hint. It never proves that a flaw is present: the
distributions correct their packages without changing the version they announce, and many
flaws need a configuration that cannot be seen from the network.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from enum import StrEnum
from functools import lru_cache

from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device, Service
from ruxnetmap.core.versions import compare, compare_packages
from ruxnetmap.intel.osnames import from_ssh
from ruxnetmap.vuln.cpe import endless, parse, split_version
from ruxnetmap.vuln.database import Affected, VulnDB

Name = tuple[str, str, str]


class State(StrEnum):
    CONFIRMED = "confirmed"          # only by an administrator or by an authoritative report
    POTENTIAL = "potential"
    PATCHED = "patched"
    NOT_AFFECTED = "not-affected"
    INSUFFICIENT = "insufficient"

    @property
    def label(self) -> str:
        return {"confirmed": N_("Confirmed by authoritative evidence"), "potential": N_("Potentially affected"),
                "patched": N_("Patched"), "not-affected": N_("Not affected"),
                "insufficient": N_("Insufficient information")}[self.value]


@dataclass(frozen=True, slots=True)
class Package:
    distribution: str        # Debian 12
    ecosystem: str           # Debian:12
    names: tuple[str, ...]   # possible source packages
    version: str


@dataclass(frozen=True, slots=True)
class Component:
    """One program recognised on a device, with the exact text that names it."""
    label: str
    names: tuple[Name, ...]
    version: str
    update: str = ""
    score: int = 0
    evidence: str = ""
    distribution: str = ""   # maintained by a distribution, whose corrections are not visible
    package: Package | None = None


@dataclass(slots=True)
class Assessment:
    cve: str
    state: State
    score: int
    reasons: list[Message] = field(default_factory=list)
    condition: str = ""
    fixed: str = ""


def _name(part: str, text: str) -> Name:
    vendor, _, product = text.partition(":")
    return part, vendor, product


# One program carries several names in the public catalogue, according to the year and to who describes the flaw.
_NAMES: dict[str, tuple[str, ...]] = {
    "openssh": ("openbsd:openssh",),
    "nginx": ("f5:nginx", "f5:nginx_open_source", "nginx:nginx", "igor_sysoev:nginx"),
    "apache httpd": ("apache:http_server", "apache_software_foundation:apache_http_server"),
    "microsoft iis httpd": ("microsoft:internet_information_services", "microsoft:internet_information_server",
                            "microsoft:iis"),
    "mysql": ("oracle:mysql", "mysql:mysql", "oracle:mysql_server", "oracle_corporation:mysql_server"),
    "mariadb": ("mariadb:mariadb", "mariadb:mariadb_server"),
    "postgresql db": ("postgresql:postgresql",),
    "redis key-value store": ("redis:redis", "redislabs:redis"),
    "mongodb": ("mongodb:mongodb", "mongodb:mongodb_server", "mongodb_inc:mongodb_server"),
    "vsftpd": ("vsftpd_project:vsftpd", "vsftpd:vsftpd", "beasts:vsftpd"),
    "proftpd": ("proftpd:proftpd", "proftpd_project:proftpd"),
    "pure-ftpd": ("pureftpd:pure-ftpd",),
    "exim smtpd": ("exim:exim",),
    "postfix smtpd": ("postfix:postfix",),
    "dovecot": ("dovecot:dovecot", "open-xchange:dovecot"),
    "dropbear sshd": ("dropbear_ssh_project:dropbear_ssh", "matt_johnston:dropbear_ssh_server",
                      "mkj:dropbear"),
    "lighttpd": ("lighttpd:lighttpd",),
    "jetty": ("eclipse:jetty", "eclipse_foundation:eclipse_jetty", "mortbay:jetty", "mortbay_jetty:jetty"),
    "openresty web app server": ("openresty:openresty",),
    "cups": ("openprinting:cups", "apple:cups", "easy_software_products:cups", "cups:cups"),
    "isc bind": ("isc:bind", "isc:bind_9"),
    "dnsmasq": ("thekelleys:dnsmasq", "dnsmasq:dnsmasq"),
    "samba smbd": ("samba:samba",),
    "elasticsearch": ("elastic:elasticsearch", "elasticsearch:elasticsearch"),
    "mosquitto": ("eclipse:mosquitto", "eclipse_foundation:eclipse_mosquitto"),
    "openssl": ("openssl:openssl", "openssl_projects:openssl_library"),
    "php": ("php:php", "php_group:php"),
    "node.js": ("nodejs:node.js", "nodejs:node", "nodejs:nodejs"),
    "python": ("python:python", "python_software_foundation:cpython", "python:cpython"),
    "caddy httpd": ("caddyserver:caddy",),
    "haproxy": ("haproxy:haproxy",),
    "squid http proxy": ("squid-cache:squid",),
    "miniupnpd": ("miniupnp_project:miniupnpd",),
    "lldpd": ("lldpd_project:lldpd",),
    "net-snmp": ("net-snmp:net-snmp",),
}
_ALIASES = {tuple(n.split(":", 1)): names for names in _NAMES.values() for n in names}
# "3.X - 4.X", "10.3.23 or earlier" and "2.0.X" name several versions. So does "9.4.z", a build of Jetty.
_SEVERAL = re.compile(r" (?:-|or) |\.[xz]\b", re.I)
# Only these programs of the table publish versions of two numbers. For the others, two numbers name a family:
# "Apache/2.4" and "CUPS/2.4" are usual settings, and a program made with aiohttp only says "Python/3.11".
_TWO_NUMBERS = frozenset({"openssh", "microsoft iis httpd", "postgresql db", "exim smtpd", "dropbear sshd",
                          "dnsmasq", "haproxy", "squid http proxy", "miniupnpd", "mosquitto", "net-snmp"})
_THREE_NUMBERS = frozenset(n for title, names in _NAMES.items() if title not in _TWO_NUMBERS for n in names)
# Systems whose announced version designates one published image, so that a comparison has a meaning.
_FIRMWARE = tuple((re.compile(pattern, re.I), tuple(
    _name(part, text) for text in names.split() for part in ("o", "a"))) for pattern, names in (
    (r"\bRouterOS (\d+\.\d[\w.]*)", "mikrotik:routeros"),
    (r"\bFortiOS (\d+\.\d+\.\d\w*)", "fortinet:fortios"),
    (r"\bPAN-OS (\d+\.\d+\.\d[\w.-]*)", "paloaltonetworks:pan-os palo_alto_networks:pan-os"),
    (r"\bCisco IOS (\d+\.\d[\w.()]*)", "cisco:ios"),
    (r"\bCisco IOS XE (\d+\.\d+\.\d[\w.()]*)", "cisco:ios_xe cisco:cisco_ios_xe_software"),
    (r"\bCisco NX-OS (\d+\.\d[\w.()]*)", "cisco:nx-os cisco:cisco_nx-os_software"),
    (r"\bJunos (?:OS )?(\d+\.\d[\w.-]*)", "juniper:junos juniper_networks:junos_os"),
    (r"\bArubaOS-CX (?:[A-Z]+\.)?(\d+\.\d+\.\d[\w.]*)", "hpe:arubaos-cx arubanetworks:aos-cx"),
    (r"\bDSM (\d+\.\d[\w.-]*)", "synology:diskstation_manager synology:diskstation_manager_dsm"),
    (r"\bQTS (\d+\.\d+\.\d[\w.]*)", "qnap:qts"), (r"\bOpenWrt (\d+\.\d+\.\d[\w.]*)", "openwrt:openwrt"),
    (r"\bpfSense (\d+\.\d+\.\d[\w.]*)", "netgate:pfsense pfsense:pfsense netgate:pfsense_ce"),
    (r"\bVMware ESXi ([78]\.0)\.([1-9])\b", "vmware:esxi"),      # ESXi 8.0.2 is "8.0 update 2" for the NVD
    (r"\bVMware ESXi (\d+\.\d[\w.]*)", "vmware:esxi"),
    (r"\bProxmox VE (\d+\.\d[\w.-]*)", "proxmox:virtual_environment "
                                       "proxmox_server_solutions_gmbh:proxmox_virtual_environment_ve"),
    (r"\bFreeBSD (\d+\.\d+(?:-RELEASE-p\d+)?)", "freebsd:freebsd"),
))
_DISTRIBUTION = re.compile(r"\b(debian|ubuntu|raspbian|red hat|centos|rocky|alma|fedora|suse|alpine|amazon)|"
                           r"(deb\d+u|\.el\d|\.fc\d\d|\.amzn)", re.I)
_TOKENS = re.compile(r"\b(OpenSSL|PHP|Python|mod_\w+|Node\.js)[/ ]([\w.+~-]+)")


def names_of(service: Service) -> tuple[Name, ...]:
    found: list[tuple[str, ...]] = []
    for text in service.cpe:
        if (cpe := parse(text)) and cpe.part == "a":
            found.append((cpe.vendor, cpe.product))
            found += [tuple(n.split(":", 1)) for n in _ALIASES.get((cpe.vendor, cpe.product), ())]
    found += [tuple(n.split(":", 1)) for n in _NAMES.get(service.product.casefold(), ())]
    return tuple(("a", v, p) for v, p in dict.fromkeys(found))


def precise(version: str, names: tuple[Name, ...] = ()) -> bool:
    """Whether a text designates one version of a program.

    "4" is a family. Read as 4.0.0, it would receive the flaws of every version published since. A year is an
    exception: it is the name of an edition, and the public data uses it alone.
    """
    least = r"\d+\.\d+\.\d" if any(f"{v}:{p}" in _THREE_NUMBERS for _, v, p in names) else r"\d{4}\b|\d+\.\d"
    return re.match(least, version) is not None and not _SEVERAL.search(version)


def package_of(service: Service) -> Package | None:
    """The distribution package, when its full revision is written in the banner."""
    banner = str(service.details.get("banner", ""))
    if match := re.search(r"OpenSSH_(\S+) (Debian|Ubuntu|Raspbian)-(\S+)", banner):
        return _package(from_ssh(banner), ("openssh",), f"1:{match[1]}-{match[3]}")
    # MariaDB announces "5.5.5-" before its own version, up to the version 11.
    text = re.sub(r"\b5\.5\.5-(?=\d+\.\d)", "", f"{service.version} {service.extra} {banner}")
    if service.name in ("mysql", "mariadb") and (match := re.search(
            r"(\d+\.\d+)(\.\d+)-(MariaDB-)?(?:log-)?(\S*(?:ubuntu|deb)\S*)", text)):
        maria = bool(match[3])
        upstream = match[1] + match[2]
        system = _system(match[4])
        found = (f"mariadb-{match[1]}", "mariadb") if maria else (f"mysql-{match[1]}",)
        return _package(system, found, ("1:" if maria else "") + f"{upstream}-{match[4]}")
    if service.name == "domain" and (match := re.search(
            r"(\d+\.\d+\.\d+(?:\+dfsg\S*?)?)-(\S+?)-(Debian|Ubuntu)\b", text)):
        return _package(_system(match[2]), ("bind9",), f"1:{match[1]}-{match[2]}")
    if match := re.search(r"PHP/(\d+\.\d+)(\.\d+)-(\S*(?:ubuntu|deb)[\w.+~]*)", str(service.details)):
        return _package(_system(match[3]), (f"php{match[1]}",), f"{match[1]}{match[2]}-{match[3]}")
    return None


_UBUNTU = re.compile(r"ubuntu\d+(?:\.\d+)*[.~+](\d\d\.\d\d)|ubuntu0\.(\d\d\.\d\d)")


def _system(revision: str) -> str:
    if match := re.search(r"deb(\d+)u", revision):
        return f"Debian {match[1]}"
    match = _UBUNTU.search(revision)
    return f"Ubuntu {match[1] or match[2]}" if match else ""


def _package(system: str, names: tuple[str, ...], version: str) -> Package | None:
    distribution, _, release = system.replace("Raspberry Pi OS", "Debian").rpartition(" ")
    if not distribution or not release:
        return None
    long_term = ":LTS" if distribution == "Ubuntu" and re.fullmatch(r"\d[02468]\.04", release) else ""
    return Package(system, f"{distribution}:{release}{long_term}", names, version)


def components(device: Device) -> Iterator[tuple[Component, Service | None]]:
    """The programs of a device whose version is known, with the service that names them."""
    linux = _DISTRIBUTION.search(device.get("os"))
    for service in device.open_services:
        banner = " ".join((service.product, service.version, service.extra, str(service.details.get("banner", "")),
                           str(service.details.get("http_server", ""))))
        own = _DISTRIBUTION.search(banner)
        distribution = own[0] if own else ""
        names = names_of(service)
        if names and precise(service.version, names):
            version, update = split_version(service.version)
            package = package_of(service)
            yield Component(service.software, names, version, update,
                            service.score if distribution or not linux else min(service.score, 50),
                            service.software, package.distribution if package else _title(distribution),
                            package), service
        for name, found in _TOKENS.findall(str(service.details.get("http_server", ""))):
            known = tuple(_name("a", n) for n in _NAMES.get(name.casefold(), ()))
            if known and precise(found, known):
                version, update = split_version(found)
                yield Component(f"{name} {found}", known, version, update, min(service.score, 80),
                                f"{name}/{found}", _title(distribution)), service
    for text, value in {v.value: v for a in ("os", "firmware") if (v := device.values.get(a))}.items():
        for pattern, known in _FIRMWARE if not _SEVERAL.search(text) else ():
            if match := pattern.search(text):
                version, update = split_version(match[1])
                if pattern.groups > 1:
                    update = f"update_{match[2]}"
                yield Component(text, known, version, update, value.score, text), None
                break


def _title(distribution: str) -> str:
    names = {"debian": "Debian", "ubuntu": "Ubuntu", "raspbian": "Raspberry Pi OS", "red hat": "Red Hat",
             "centos": "CentOS", "rocky": "Rocky Linux", "alma": "AlmaLinux", "fedora": "Fedora", "suse": "SUSE",
             "alpine": "Alpine", "amazon": "Amazon Linux"}
    text = distribution.lower()
    return names.get(text, "Debian" if text.startswith("deb") else "Red Hat" if text.startswith(".el") else
                     "Fedora" if text.startswith(".fc") else distribution.strip("."))


# Matching

def concerns(entry: list[str], version: str, update: str) -> bool:
    """Whether a version belongs to one interval of the public data."""
    if entry[0] == "*" and len(entry) == 1:
        return True
    if entry[0] == "=":
        wanted, extra = entry[1], entry[2] if len(entry) > 2 else ""
        if not extra or extra == "-":
            wanted, own = split_version(wanted) if not extra else (wanted, "")
            return compare(version, wanted) == 0 and (update == own if own or extra == "-" else True)
        return compare(version, wanted) == 0 and compare(update or "0", extra) == 0
    def order(bound: str) -> int:
        limit, extra = split_version(endless(bound))
        return compare(version, limit) or (compare(update or "0", extra) if extra else 0)
    start, start_open, end, end_open = entry
    if start and ((place := order(start)) < 0 or (place == 0 and start_open)):
        return False
    if end and ((place := order(end)) > 0 or (place == 0 and end_open)):
        return False
    return bool(start or end)


def corrected(entry: list[str]) -> str:
    """The version that ends an interval, when it is a correction and not the last affected version."""
    return entry[2] if len(entry) == 4 and entry[3] and "*" not in entry[2] else ""


class Assessor:
    """Compares programs with the public data. One answer is kept per program and version."""

    def __init__(self, vulns: VulnDB):
        self.vulns = vulns
        self._cache: dict[Component, list[Assessment]] = {}
        self._known = lru_cache(maxsize=512)(self._load)

    def _load(self, names: tuple[Name, ...]) -> list[Affected]:
        return list(self.vulns.affected(names))

    def assess(self, component: Component) -> list[Assessment]:
        if component not in self._cache:
            self._cache[component] = self._by_package(component) or self._by_version(component)
        return self._cache[component]

    def _upstream(self, component: Component) -> dict[str, tuple[Affected, list[str]]]:
        """CVEs whose upstream version range contains the announced version."""
        found: dict[str, tuple[Affected, list[str]]] = {}
        for item in self._known(component.names):
            entry = next((e for e in item.versions if concerns(e, component.version, component.update)), None)
            if entry is None:
                continue
            known = found.get(item.cve)
            # An unconditional statement of the NVD about a precise range is the strongest one.
            if known is None or _strength(item, entry) > _strength(*known):
                found[item.cve] = item, entry
        return found

    def _by_version(self, component: Component) -> list[Assessment]:
        result = []
        for cve, (item, entry) in self._upstream(component).items():
            fixed = corrected(entry)
            reasons = [Message.of("The published data names {product}, and the announced version is {version}.",
                                  product=" ".join(component.names[0][1:]).replace("_", " "),
                                  version=component.version + component.update)]
            score = min(component.score, 65)
            if fixed:
                reasons.append(Message.of("Corrected upstream in version {version}.", version=fixed))
            if item.condition:
                reasons.append(Message.of("Applies only together with: {condition}.", condition=item.condition))
                score = min(score, 35)
            if entry == ["*"]:
                reasons.append(Message.of("The published data does not limit the versions concerned."))
                score = min(score, 25)
            if item.origin == "cna":
                reasons.append(Message.of("Range given by the publisher, not yet analysed by the NVD."))
                score = min(score, 50)
            state = State.POTENTIAL
            if component.distribution:
                state, score = State.INSUFFICIENT, min(score, 30)
                reasons.append(Message.of("{distribution} corrects its packages without changing this version.",
                                          distribution=component.distribution))
            result.append(Assessment(cve, state, score, reasons, item.condition, fixed))
        return result

    def _by_package(self, component: Component) -> list[Assessment]:
        """Exact answer for a package whose revision is known and whose distribution publishes its corrections."""
        package = component.package
        if package is None or not (notices := self.vulns.package(package.ecosystem, package.names)):
            return []
        source = Message.of("Package {version}, compared with the security data of {distribution} of {date}.",
                            version=package.version, distribution=package.distribution,
                            date=self.vulns.ecosystem_date(package.ecosystem)[:10])
        result: dict[str, Assessment] = {}
        for notice in notices:
            before = notice.introduced not in ("", "0") and compare_packages(package.version, notice.introduced) < 0
            if before:
                state, reasons = State.NOT_AFFECTED, [source]
            elif notice.fixed and compare_packages(package.version, notice.fixed) >= 0:
                state = State.PATCHED
                reasons = [source, Message.of("Corrected since {version}.", version=notice.fixed)]
            elif notice.urgency == "unimportant":
                state = State.NOT_AFFECTED
                reasons = [source, Message.of("Classified as without security impact by the distribution.")]
            else:
                state = State.POTENTIAL
                reasons = [source, Message.of("Corrected in {version}.", version=notice.fixed) if notice.fixed else
                           Message.of("No correction is published for this release.")]
            known = result.get(notice.cve)
            if known is None or state is State.POTENTIAL:
                result[notice.cve] = Assessment(notice.cve, state, min(component.score, 85), reasons,
                                                fixed=notice.fixed)
        # What the distribution does not mention does not concern its package.
        for cve in self._upstream(component):
            if cve not in result:
                result[cve] = Assessment(cve, State.NOT_AFFECTED, min(component.score, 70), [
                    source, Message.of("The distribution does not list this CVE for its package.")])
        return list(result.values())


def _strength(item: Affected, entry: list[str]) -> tuple[bool, bool, bool]:
    return entry != ["*"], not item.condition, item.origin == "nvd"


def assess_device(vulns: VulnDB | Assessor, device: Device) -> list[tuple[Component, Service | None,
                                                                         list[Assessment]]]:
    judge = vulns if isinstance(vulns, Assessor) else Assessor(vulns)
    return [(component, service, judge.assess(component)) for component, service in components(device)]


def summary(assessments: Iterable[Assessment]) -> dict[State, int]:
    counts = dict.fromkeys(State, 0)
    for item in assessments:
        counts[item.state] += 1
    return counts
