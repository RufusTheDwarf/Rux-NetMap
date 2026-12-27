"""What the operator expects from the network, compared with what a scan observed.

A policy is data: a name, a severity, the devices it applies to, and one expectation. The
devices are chosen with the search language, which is validated when the policy is saved.
"""
from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from ipaddress import ip_address, ip_network
from typing import Any

from ruxnetmap.audit.checks import Site, make, opened, seen_from
from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device
from ruxnetmap.core.model import Severity
from ruxnetmap.core.query import Query, parse
from ruxnetmap.core.text import clean
from ruxnetmap.core.versions import compare
from ruxnetmap.storage.findings import Finding
from ruxnetmap.vuln.assess import names_of, precise

KINDS = {
    "access": N_("These services accept connections only from the listed networks"),
    "ports": N_("These devices expose only the listed ports"),
    "forbidden": N_("These services are not expected on these devices"),
    "segment": N_("These devices stay inside the listed networks"),
    "version": N_("This product has at least the given version"),
}


class PolicyError(RuxError):
    """The definition of the policy is not valid."""


@dataclass(slots=True)
class Policy:
    name: str
    kind: str
    devices: str = ""                    # search text, empty for every device
    services: str = ""                   # search text applied to each service
    networks: list[str] = field(default_factory=list)
    ports: list[str] = field(default_factory=list)      # tcp/443, udp/161, tcp/8000-8100
    product: str = ""
    minimum: str = ""
    severity: Severity = Severity.MEDIUM
    enabled: bool = True
    _devices: Query = field(default_factory=lambda: parse(""), repr=False)
    _services: Query = field(default_factory=lambda: parse(""), repr=False)
    _ports: list[tuple[str, int, int]] = field(default_factory=list, repr=False)

    def __post_init__(self) -> None:
        self.name = clean(self.name, 120)
        if not self.name:
            raise PolicyError("Give the policy a name.")
        if self.kind not in KINDS:
            raise PolicyError('Unknown kind of policy "{kind}". Use one of: {options}.', kind=self.kind,
                              options=", ".join(KINDS))
        try:
            self.severity = Severity(self.severity)
        except ValueError:
            raise PolicyError('"{value}" is not a severity.', value=str(self.severity)) from None
        self._devices, self._services = parse(self.devices), parse(self.services)
        try:
            self.networks = [str(ip_network(n, strict=False)) for n in self.networks]
        except ValueError:
            raise PolicyError("One of the networks is not valid.") from None
        self._ports = [_port(p) for p in self.ports]
        if self.kind in ("access", "segment") and not self.networks:
            raise PolicyError("This policy needs at least one network.")
        if self.kind == "ports" and not self.ports:
            raise PolicyError("This policy needs at least one port.")
        if self.kind in ("access", "forbidden") and not self._services:
            raise PolicyError("This policy needs a choice of services, for example service:mysql.")
        if self.kind == "version" and not (self.product and re.match(r"\d", self.minimum)):
            raise PolicyError("This policy needs a product and a minimum version.")

    @classmethod
    def load(cls, name: str, data: dict[str, Any], enabled: bool = True) -> Policy:
        known = {k: data[k] for k in ("kind", "devices", "services", "networks", "ports", "product", "minimum",
                                      "severity") if k in data}
        if unknown := set(data) - set(known):
            raise PolicyError("Unknown setting in the policy: {names}.", names=", ".join(sorted(unknown)))
        return cls(name, enabled=enabled, **{"kind": "", **known})

    def dump(self) -> dict[str, Any]:
        found = {k: getattr(self, k) for k in ("kind", "devices", "services", "networks", "ports", "product",
                                               "minimum")}
        return {k: v for k, v in found.items() if v} | {"severity": str(self.severity)}

    # Evaluation

    def check(self, device: Device, site: Site) -> Iterator[Finding]:
        if not self._devices.device(device):
            return
        common: dict[str, Any] = {"severity": self.severity, "policy": self.name}
        if self.kind == "segment":
            outside = [ip for ip in device.ips if not self._inside(ip)
                       and not ip_address(ip.partition("%")[0]).is_link_local]
            for ip in outside:
                yield make("policy-segment", device, score=90, subject=f"{self.name}|{ip}", ip=ip,
                           allowed=", ".join(self.networks), evidence=[
                               Message.of("Current address: {ip}.", ip=ip)], **common)
            return
        for service in device.open_services:
            why = [opened(service), *seen_from(site, service)]
            label = f"{service.key} {service.label}"
            values: dict[str, Any] = {"subject": self.name, "evidence": why, "service": label, **common}
            if self.kind == "ports":
                if not any(p == service.proto and a <= service.port <= b for p, a, b in self._ports):
                    yield make("policy-port", device, service, score=95, allowed=", ".join(self.ports), **values)
            elif self.kind == "version":
                if service.product.casefold() == self.product.casefold() \
                        and precise(service.version, names_of(service)) \
                        and compare(service.version, self.minimum) < 0:
                    yield make("policy-version", device, service, score=min(service.score, 80),
                               product=self.product, minimum=self.minimum, version=service.version, **values)
            elif not self._services.service(device, service):
                continue
            elif self.kind == "forbidden":
                yield make("policy-forbidden", device, service, score=service.score, **values)
            elif self.kind == "access":
                source = site.vantage(service)
                if source and not self._inside(source) and "this-computer" not in device.get("role"):
                    yield make("policy-access", device, service, score=max(service.score, 60), vantage=source,
                               allowed=", ".join(self.networks), **values)

    def _inside(self, ip: str) -> bool:
        return any(ip_address(ip.partition("%")[0]) in ip_network(n) for n in self.networks)


def _port(text: str) -> tuple[str, int, int]:
    match = re.fullmatch(r"(tcp|udp)/(\d{1,5})(?:-(\d{1,5}))?", text.strip().lower())
    if match is None or not 0 < int(match[2]) <= int(match[3] or match[2]) <= 65535:
        raise PolicyError('"{value}" is not a port. Examples: tcp/443, udp/161, tcp/8000-8100.', value=text)
    return match[1], int(match[2]), int(match[3] or match[2])
