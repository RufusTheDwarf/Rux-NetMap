"""What is watched, how often, and from which limits a change of state is reported."""
from __future__ import annotations

from dataclasses import dataclass, field, replace
from enum import StrEnum
from ipaddress import ip_network
from typing import Any

from ruxnetmap.core.errors import RuxError, ScopeError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.text import clean
from ruxnetmap.diagnostics.bench import address, split_target
from ruxnetmap.diagnostics.model import Verdict
from ruxnetmap.scope.plan import Scope
from ruxnetmap.scope.targets import AddressSet

MIN_PERIOD, MAX_PERIOD = 30, 7 * 86_400      # seconds
MAX_MONITORS = 200


class Kind(StrEnum):
    REACHABILITY = "reachability"
    SERVICE = "service"
    CERTIFICATE = "certificate"
    INVENTORY = "inventory"


@dataclass(frozen=True, slots=True)
class Limits:
    failures: int = 3          # consecutive bad results before the state changes
    returns: int = 2           # consecutive good results before the return to normal
    latency_ms: float = 0.0    # 0: the latency is measured and never judged
    loss: int = 0              # percent of the echo requests of one check, 0: never judged
    days: int = 30             # before the end of a certificate


@dataclass(frozen=True, slots=True)
class About:
    """What the operator reads before the creation of a monitor, and the values that are proposed."""
    label: str
    explains: str
    sends: str
    period: int
    limits: Limits


KINDS: dict[Kind, About] = {
    Kind.REACHABILITY: About(
        N_("Reachability"), N_("Whether a device answers, with the latency, the jitter and the losses."),
        N_("One echo request to the gateway, then three to the device, and one address resolution when it is "
           "silent. If the gateway is silent or has changed, a few known neighbours are asked."),
        60, Limits()),
    Kind.SERVICE: About(
        N_("TCP service"), N_("Whether a port accepts connections, and how fast."),
        N_("One echo request to the gateway, then one connection to the service, closed at once. If the gateway is "
           "silent or has changed, a few known neighbours are asked."), 60, Limits()),
    Kind.CERTIFICATE: About(
        N_("Certificate expiry"), N_("The last day of validity of the certificate of a TLS service."),
        N_("One echo request to the gateway, then one TLS connection, closed after the certificate is received. If "
           "the gateway is silent or has changed, a few known neighbours are asked."),
        43_200, Limits(failures=2, returns=1)),
    Kind.INVENTORY: About(
        N_("Differences with the inventory"),
        N_("Hardware addresses that this computer already hears and that the inventory does not know. A silent "
           "device is never reported."),
        N_("Nothing. Only the neighbour table of this computer is read."), 300, Limits(failures=1, returns=1)),
}


@dataclass(frozen=True, slots=True)
class Result:
    """One check. The text is what was observed, ready to be displayed."""
    state: Verdict
    text: Message
    latency: float | None = None
    jitter: float | None = None
    loss: float | None = None
    details: tuple[Message, ...] = ()
    heard: bool | None = None           # whether the device answered, even to refuse. None: this check cannot tell
    subjects: dict[str, Message] = field(default_factory=dict)      # each difference with the inventory


@dataclass(slots=True)
class Monitor:
    kind: Kind
    target: str                         # address, or network compared with the inventory
    port: int = 0
    name: str = ""                      # name asked to a TLS service that has several certificates
    period: int = 60
    limits: Limits = field(default_factory=Limits)
    enabled: bool = True
    id: int = 0
    # What the checks concluded
    state: Verdict = Verdict.UNKNOWN
    since: str = ""
    checked_at: str = ""
    worked_at: str = ""
    last: Message | None = None         # text of the last result
    told: str = ""                      # state of the last alert
    known: tuple[str, ...] = ()         # differences already reported

    @classmethod
    def propose(cls, kind: Kind | str, target: str, port: int = 0, name: str = "", **changes: Any) -> Monitor:
        """A monitor with the usual period and limits of its kind."""
        about = KINDS[Kind(kind)]
        return cls(Kind(kind), target, port, name, changes.pop("period", about.period),
                   replace(about.limits, **changes))

    @property
    def title(self) -> str:
        if not self.port:
            return self.target
        return f"[{self.target}]:{self.port}" if ":" in self.target else f"{self.target}:{self.port}"

    def checked(self, scope: Scope | None) -> Monitor:
        """The same monitor with a normalised target. Refused outside the perimeter, or with an absurd limit.

        Without `scope` the perimeter is not verified: a suspended monitor sends nothing.
        """
        target = _network(self.target, scope) if self.kind is Kind.INVENTORY else _device(self.target, scope)
        if self.kind in (Kind.SERVICE, Kind.CERTIFICATE) and not 1 <= self.port <= 65535:
            raise RuxError("This monitor needs a port between 1 and 65535.")
        limits = self.limits
        for value, low, high, problem in (
                (self.period, MIN_PERIOD, MAX_PERIOD, N_("The period is between {low} and {high} seconds.")),
                (limits.failures, 1, 20, N_("Between {low} and {high} failures can be asked before an alert.")),
                (limits.returns, 1, 20, N_("Between {low} and {high} successes can be asked before the return to "
                                           "normal.")),
                (limits.latency_ms, 0, 60_000, N_("The latency limit is between {low} and {high} ms.")),
                (limits.loss, 0, 100, N_("The loss limit is between {low} and {high} percent.")),
                (limits.days, 1, 3650, N_("The notice before the end of a certificate is between {low} and {high} "
                                          "days."))):
            if not low <= value <= high:
                raise RuxError(problem, low=low, high=high)
        return replace(self, target=target, port=self.port if self.kind in (Kind.SERVICE, Kind.CERTIFICATE) else 0,
                       name=_name(self.name) if self.kind is Kind.CERTIFICATE else "")


def _device(text: str, scope: Scope | None) -> str:
    ip = address(text)
    if ip is None:
        raise ScopeError('"{text}" is not an address. A monitor follows one address.', text=clean(text, 120))
    if ip.is_multicast or ip.is_unspecified or (scope is not None and not scope.permits(ip)):
        raise ScopeError("{ip} is outside the perimeter of this workspace, so it cannot be monitored.", ip=ip)
    return str(ip)


def _network(text: str, scope: Scope | None) -> str:
    try:
        net = ip_network(text.strip(), strict=True)
    except ValueError:
        raise ScopeError("{text}: enter an exact network such as 192.168.1.0/24.", text=clean(text, 120)) from None
    declared = [e.network for e in scope.entries if not e.excluded] if scope is not None else [net]
    if AddressSet.of(net) - AddressSet.of(*declared):
        raise ScopeError("{net} is not entirely inside the perimeter of this workspace.", net=net)
    return str(net)


def _name(text: str) -> str:
    """In the form of the DNS, the only one that a TLS service understands."""
    if not text.strip():
        return ""
    name, port = split_target(clean(text, 300))
    if port is not None:
        raise RuxError('"{text}" is more than a name. Enter it without protocol and without port.',
                       text=clean(text, 120))
    return name


@dataclass(frozen=True, slots=True)
class Alert:
    """One change of state, told once. Without monitor, it concerns this computer itself."""
    id: int
    monitor_id: int | None
    at: str                             # when it was confirmed
    since: str                          # when it began
    state: Verdict
    text: Message
    details: tuple[Message, ...] = ()
    seen: bool = False
