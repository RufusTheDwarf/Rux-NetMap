"""The inventory as the operator sees it: derived values, each one with its evidence."""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from enum import StrEnum
from ipaddress import ip_address
from typing import Any

from ruxnetmap.core.i18n import N_
from ruxnetmap.core.model import Level, PortState


class Presence(StrEnum):
    """Not being observed never means that a device was removed."""
    OBSERVED = "observed"
    NOT_OBSERVED = "not-observed"        # covered by the last scan, no answer
    UNREACHABLE = "unreachable"          # covered, with explicit negative evidence
    UNVERIFIED = "unverified"            # known from an import or a system cache, no direct answer yet
    REMOVED = "removed"                  # removed from the inventory by the operator
    DECOMMISSIONED = "decommissioned"    # confirmed by the operator

    @property
    def label(self) -> str:
        return {"observed": "Observed", "not-observed": "Not observed", "unreachable": "Unreachable",
                "unverified": "Not verified", "removed": "Removed from inventory",
                "decommissioned": "Confirmed decommissioned"}[self.value]

    @property
    def manual(self) -> bool:
        return self in (Presence.REMOVED, Presence.DECOMMISSIONED)


class DeviceType(StrEnum):
    ROUTER = "router"
    SWITCH = "switch"
    FIREWALL = "firewall"
    ACCESS_POINT = "access-point"
    DESKTOP = "desktop"
    LAPTOP = "laptop"
    SERVER = "server"
    HYPERVISOR = "hypervisor"
    VIRTUAL_MACHINE = "virtual-machine"
    NAS = "nas"
    PRINTER = "printer"
    SMARTPHONE = "smartphone"
    TABLET = "tablet"
    SMART_TV = "smart-tv"
    CAMERA = "camera"
    IOT = "iot"
    INDUSTRIAL = "industrial"
    GAME_CONSOLE = "game-console"
    CONTAINER_HOST = "container-host"
    KUBERNETES_NODE = "kubernetes-node"
    CLOUD_INSTANCE = "cloud-instance"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        return {"router": "Router", "switch": "Switch", "firewall": "Firewall", "access-point": "Access point",
                "desktop": "Desktop", "laptop": "Laptop", "server": "Server", "hypervisor": "Hypervisor",
                "virtual-machine": "Virtual machine", "nas": "NAS", "printer": "Printer",
                "smartphone": "Smartphone", "tablet": "Tablet", "smart-tv": "Smart TV", "camera": "Camera",
                "iot": "IoT device", "industrial": "Industrial device", "game-console": "Game console",
                "container-host": "Container host", "kubernetes-node": "Kubernetes node",
                "cloud-instance": "Cloud instance", "unknown": "Unknown"}[self.value]


CRITICALITIES = {"low": N_("Low"), "normal": N_("Normal"), "high": N_("High"), "critical": N_("Critical")}

# Attributes an operator can set by hand, with their labels.
MANUAL_FIELDS = {
    "alias": N_("Alias"), "type": N_("Type"), "vendor": N_("Vendor"), "model": N_("Model"),
    "os": N_("Operating system"), "firmware": N_("Firmware"), "serial": N_("Serial number"),
    "location": N_("Location"), "owner": N_("Owner"), "criticality": N_("Criticality"), "vlan": N_("VLAN"),
    "notes": N_("Notes"), "approved": N_("Approved"),
}


@dataclass(slots=True)
class Value:
    """The retained value of one attribute, and every claim it was chosen from."""
    value: str
    level: Level
    score: int
    source: str
    method: str
    seen_at: str
    raw_evidence: str = "[]"
    manual: bool = False

    @property
    def evidence(self) -> list[dict[str, Any]]:
        return json.loads(self.raw_evidence)


@dataclass(slots=True)
class Address:
    ip: str
    mac: str
    first_seen: str
    last_seen: str
    current: bool = True


@dataclass(slots=True)
class Service:
    proto: str
    port: int
    state: PortState
    name: str = ""
    product: str = ""
    version: str = ""
    extra: str = ""
    tunnel: str = ""
    cpe: tuple[str, ...] = ()
    tls: dict[str, Any] | None = None
    details: dict[str, Any] = field(default_factory=dict)
    addresses: tuple[str, ...] = ()
    source: str = ""
    method: str = ""
    score: int = 0
    first_seen: str = ""
    last_seen: str = ""
    changed_at: str = ""
    last_run: int | None = None

    @property
    def key(self) -> str:
        return f"{self.proto}/{self.port}"

    @property
    def encrypted(self) -> bool:
        return self.tunnel == "ssl" or self.tls is not None or self.name in ("https", "ssh", "ldaps", "imaps",
                                                                             "pop3s", "smtps")

    @property
    def software(self) -> str:
        return " ".join(p for p in (self.product, self.version) if p)

    @property
    def label(self) -> str:
        name = self.name or "unknown"
        return f"{name} over TLS" if self.tunnel == "ssl" and name not in ("https", "ssl") else name


@dataclass(slots=True)
class Device:
    id: str
    first_seen: str
    last_seen: str
    presence: Presence = Presence.OBSERVED
    presence_since: str = ""
    presence_note: str = ""
    latency_ms: float | None = None
    first_run: int | None = None
    last_run: int | None = None
    values: dict[str, Value] = field(default_factory=dict)
    addresses: list[Address] = field(default_factory=list)
    services: list[Service] = field(default_factory=list)
    tags: tuple[str, ...] = ()
    findings: dict[str, int] = field(default_factory=dict)   # open findings by severity
    vulnerabilities: int = 0                                 # published ones to verify, never part of the risk
    marks: set[str] = field(default_factory=set)             # "rule:…" and CVE identifiers of these findings

    def get(self, attribute: str, default: str = "") -> str:
        found = self.values.get(attribute)
        return found.value if found else default

    @property
    def current(self) -> list[Address]:
        return [a for a in self.addresses if a.current] or self.addresses

    @property
    def ips(self) -> list[str]:
        return sorted({a.ip for a in self.current if a.ip}, key=sort_ip)

    @property
    def macs(self) -> list[str]:
        return sorted({a.mac for a in self.current if a.mac})

    @property
    def ip(self) -> str:
        """Address shown first: IPv4 before IPv6, the local link before a routed one, then the most recent."""
        known = [a for a in self.current if a.ip]
        if not known:
            return ""
        return max(known, key=lambda a: (":" not in a.ip, bool(a.mac), a.last_seen, -sort_ip(a.ip)[1])).ip

    @property
    def name(self) -> str:
        return self.get("alias") or self.get("hostname").rstrip(".")

    @property
    def title(self) -> str:
        return self.name or self.ip or (self.macs[0] if self.macs else self.id[:8])

    @property
    def type(self) -> DeviceType:
        try:
            return DeviceType(self.get("type", "unknown"))
        except ValueError:
            return DeviceType.UNKNOWN

    @property
    def answered_at(self) -> str:
        """Last time it gave a sign of life. Empty when it is only known from a file or a cache."""
        return "" if self.presence is Presence.UNVERIFIED else self.last_seen

    @property
    def open_services(self) -> list[Service]:
        return [s for s in self.services if s.state is PortState.OPEN]

    def service(self, key: str) -> Service | None:
        return next((s for s in self.services if s.key == key), None)

    @property
    def risk(self) -> str:
        """Highest severity among the open findings. A vulnerability deduced from a version is not one of them."""
        return next((s for s in ("critical", "high", "medium", "low", "info") if self.findings.get(s)), "")


def sort_ip(text: str) -> tuple[int, int]:
    if not text:
        return (9, 0)
    ip = ip_address(text.split("%", 1)[0])
    return (ip.version, int(ip))
