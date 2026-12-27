"""Search language for devices and services.

    vendor:Intel type:server port:443 service:ssh status:online risk:high network:192.168.50.0/24

A space means and, a comma means or, a leading minus excludes. Words without a field search
the names, addresses and makers. A query is parsed into closures over known fields: nothing
in it is ever evaluated or used as a regular expression.
"""
from __future__ import annotations

import difflib
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from functools import partial
from ipaddress import ip_address, ip_network
from typing import Any

from ruxnetmap.core.errors import RuxError
from ruxnetmap.core.i18n import N_
from ruxnetmap.core.inventory import CRITICALITIES, Device, DeviceType, Presence, Service
from ruxnetmap.core.model import Severity
from ruxnetmap.core.text import iso, parse_iso

MAX_QUERY = 1000
Test = Callable[[Any], bool]


class QueryError(RuxError):
    """The search text is not valid."""


@dataclass(frozen=True, slots=True)
class Field:
    name: str
    scope: str                              # device or service
    build: Callable[[str], Test]
    help: str
    values: tuple[str, ...] = ()            # closed list, offered by the completion


@dataclass(slots=True)
class Query:
    text: str
    terms: list[tuple[bool, str, Test]] = field(default_factory=list)      # negated, scope, test

    def device(self, device: Device) -> bool:
        """Service conditions are satisfied by any open service of the device."""
        for negated, scope, test in self.terms:
            found = test(device) if scope == "device" else any(test(s) for s in device.open_services)
            if found is negated:
                return False
        return True

    def service(self, device: Device, service: Service) -> bool:
        """Service conditions apply to this very service."""
        for negated, scope, test in self.terms:
            if test(device if scope == "device" else service) is negated:
                return False
        return True

    def devices(self, devices: Iterable[Device]) -> list[Device]:
        return [d for d in devices if self.device(d)]

    def __bool__(self) -> bool:
        return bool(self.terms)


# Values

def wildcard(pattern: str, text: str) -> bool:
    """Match `*` and `?` in linear time with one backtracking point."""
    p = t = 0
    star, mark = -1, 0
    while t < len(text):
        if p < len(pattern) and (pattern[p] == "?" or pattern[p] == text[t]) and pattern[p] != "*":
            p, t = p + 1, t + 1
        elif p < len(pattern) and pattern[p] == "*":
            star, mark = p, t
            p += 1
        elif star >= 0:
            mark += 1
            p, t = star + 1, mark
        else:
            return False
    return all(c == "*" for c in pattern[p:])


def _text(value: str) -> Callable[[str], bool]:
    """`=value` is exact, a wildcard applies to the whole text, anything else is contained."""
    wanted = value.casefold()
    if wanted.startswith("=") and len(wanted) > 1:
        return lambda found: found.casefold() == wanted[1:]
    if "*" in wanted or "?" in wanted:
        return lambda found: wildcard(wanted, found.casefold())
    return lambda found: wanted in found.casefold()


def _texts(read: Callable[[Any], Iterable[str]], value: str) -> Test:
    if value.casefold() == "none":
        return lambda item: not any(read(item))
    match = _text(value)
    return lambda item: any(match(t) for t in read(item) if t)


def _choice(allowed: Iterable[str], read: Callable[[Any], str], value: str) -> Test:
    options = list(allowed)
    wanted = value.casefold()
    if wanted not in options:
        raise QueryError('"{value}" is not accepted here. Use one of: {options}.', value=value,
                         options=", ".join(options))
    return lambda item: read(item) == wanted


_COMPARE = re.compile(r"(>=|<=|>|<)?(.+)", re.S)


def _number(read: Callable[[Any], float | None], low: float, high: float, value: str) -> Test:
    operator, rest = _COMPARE.fullmatch(value).groups()      # type: ignore[union-attr]

    def number(text: str) -> float:
        try:
            found = float(text)
        except ValueError:
            raise QueryError('"{value}" is not a number.', value=text) from None
        if not low <= found <= high:
            raise QueryError("{value} is outside the accepted range, {low} to {high}.", value=text, low=int(low),
                             high=int(high))
        return found

    if operator is None and (match := re.fullmatch(r"(\d+(?:\.\d+)?)-(\d+(?:\.\d+)?)", rest)):
        first, last = number(match[1]), number(match[2])
        return lambda item: (v := read(item)) is not None and first <= v <= last
    limit = number(rest)
    tests: dict[str | None, Callable[[float], bool]] = {
        None: lambda v: v == limit, ">": lambda v: v > limit, "<": lambda v: v < limit,
        ">=": lambda v: v >= limit, "<=": lambda v: v <= limit}
    test = tests[operator]
    return lambda item: (v := read(item)) is not None and test(v)


_UNITS = {"m": timedelta(minutes=1), "h": timedelta(hours=1), "d": timedelta(days=1), "w": timedelta(weeks=1)}


def _age(read: Callable[[Any], str], value: str) -> Test:
    """`<7d` is more recent than seven days, `>30d` is older. A plain age or a date means since then."""
    match = re.fullmatch(r"([<>]?)(\d{1,5})([mhdw])", value.casefold())
    if match is None:
        try:
            since = iso(datetime.fromisoformat(value))      # without a zone, the time of this computer
        except (ValueError, OverflowError):
            raise QueryError('"{value}" is not an age or a date. Examples: <24h, >30d, 2026-01-31.',
                             value=value) from None
        return lambda item: read(item) >= since
    limit = iso(datetime.now(UTC) - int(match[2]) * _UNITS[match[3]])
    if match[1] == ">":
        return lambda item: bool(read(item)) and read(item) < limit
    return lambda item: read(item) >= limit


def _address(value: str) -> Test:
    if "/" in value:
        try:
            network = ip_network(value, strict=False)
        except ValueError:
            raise QueryError('"{value}" is not a valid network.', value=value) from None
        return lambda d: any(ip_address(ip.partition("%")[0]) in network for ip in d.ips)
    if "*" in value or "?" in value:
        return lambda d: any(wildcard(value.casefold(), ip) for ip in d.ips)
    try:
        exact = str(ip_address(value))
        return lambda d: exact in d.ips
    except ValueError:
        if re.fullmatch(r"[0-9a-fA-F:.]+", value):
            return lambda d: any(ip.startswith(value.casefold()) for ip in d.ips)
        raise QueryError('"{value}" is not a valid address.', value=value) from None


def _network(value: str) -> Test:
    if "/" not in value:
        raise QueryError('"{value}" is not a valid network.', value=value)
    return _address(value)


def _mac(value: str) -> Test:
    digits = re.sub(r"[:.\-]", "", value).upper()
    if not re.fullmatch(r"[0-9A-F*?]{1,17}", digits):
        raise QueryError('"{value}" is not part of a hardware address.', value=value)
    if "*" in digits or "?" in digits:
        return lambda d: any(wildcard(digits, m.replace(":", "")) for m in d.macs)
    return lambda d: any(digits in m.replace(":", "") for m in d.macs)


_STATUS: dict[str, tuple[Presence, ...]] = {
    "online": (Presence.OBSERVED,), "observed": (Presence.OBSERVED,),
    "offline": (Presence.NOT_OBSERVED, Presence.UNREACHABLE), "not-observed": (Presence.NOT_OBSERVED,),
    "unreachable": (Presence.UNREACHABLE,), "unverified": (Presence.UNVERIFIED,),
    "removed": (Presence.REMOVED,), "decommissioned": (Presence.DECOMMISSIONED,)}


def _status(value: str) -> Test:
    if value.casefold() not in _STATUS:
        raise QueryError('"{value}" is not accepted here. Use one of: {options}.', value=value,
                         options=", ".join(_STATUS))
    wanted = _STATUS[value.casefold()]
    return lambda d: d.presence in wanted


def _severity(value: str) -> Test:
    operator, name = _COMPARE.fullmatch(value.casefold()).groups()       # type: ignore[union-attr]
    if name == "none" and operator is None:
        return lambda d: not d.risk
    try:
        limit = Severity(name).rank
    except ValueError:
        raise QueryError('"{value}" is not accepted here. Use one of: {options}.', value=value,
                         options=", ".join([*Severity, "none"])) from None
    return _number(lambda d: Severity(d.risk).rank if d.risk else None, 0, 9, f"{operator or ''}{limit}")


def _type(value: str) -> Test:
    wanted = value.casefold().replace(" ", "-")
    if "*" in wanted:
        return lambda d: wildcard(wanted, d.type.value)
    return _choice(list(DeviceType), lambda d: d.type.value, wanted)


def _certificate(value: str) -> Test:
    """expired, self-signed, untrusted, or a remaining life such as <30d."""
    def dates(service: Service) -> dict[str, Any]:
        return (service.tls or {}).get("certificate") or {}
    def ends_before(service: Service, moment: datetime) -> bool:
        end = dates(service).get("not_after")
        return bool(end) and parse_iso(str(end)) < moment
    wanted = value.casefold()
    now = datetime.now(UTC)
    if wanted == "any":
        return lambda s: bool(dates(s))
    if wanted == "expired":
        return lambda s: ends_before(s, now)
    if wanted == "self-signed":
        return lambda s: bool(dates(s).get("self_signed"))
    if wanted == "untrusted":
        return lambda s: (s.tls or {}).get("trust", "trusted") not in ("trusted", "not verified")
    if match := re.fullmatch(r"<(\d{1,5})d", wanted):
        limit = now + timedelta(days=int(match[1]))
        return lambda s: ends_before(s, limit)
    raise QueryError('"{value}" is not accepted here. Use one of: {options}.', value=value,
                     options="any, expired, self-signed, untrusted, <30d")


def _service(value: str) -> Test:
    wanted = value.casefold()
    if wanted == "tls":
        return lambda s: s.encrypted and s.name != "ssh"
    if wanted == "unknown":
        return lambda s: not s.name or s.name in ("unknown", "tcpwrapped")
    if wanted == "smb":
        return lambda s: s.name in ("microsoft-ds", "netbios-ssn", "smb")
    match = _text(value if "*" in value else f"={value.lstrip('=')}")
    # https is http over TLS: a search for http finds both.
    family = {"http": ("http", "https", "http-proxy", "http-alt"), "rdp": ("ms-wbt-server", "rdp"),
              "dns": ("domain", "dns")}.get(wanted, ())
    return lambda s: match(s.name) or s.name in family


def _version(value: str) -> Test:
    if value.casefold() in ("unknown", "none"):
        return lambda s: not s.version
    return _texts(lambda s: (s.version,), value if "*" in value or value.startswith("=") else f"{value}*")


def _marks(prefix: str, value: str) -> Test:
    wanted = value.casefold()
    if wanted in ("any", "none"):
        return lambda d: any(m.startswith(prefix) for m in d.marks) is (wanted == "any")
    return lambda d: any(wildcard(wanted, m.casefold()) for m in d.marks if m.startswith(prefix))


def _yes(read: Callable[[Any], bool], value: str) -> Test:
    if value.casefold() not in ("yes", "no"):
        raise QueryError('"{value}" is not accepted here. Use one of: {options}.', value=value, options="yes, no")
    return lambda item: read(item) is (value.casefold() == "yes")


def _names(d: Device) -> Iterable[str]:
    yield d.name
    yield d.get("hostname")
    yield d.get("alias.hostname")


def _attribute(name: str, value: str) -> Test:
    return _texts(lambda d: (d.get(name),), value)


def _any_vendor(value: str) -> Test:
    return _texts(lambda d: tuple(v for v in (d.get("vendor"), d.get("nic_vendor")) if v), value)


FIELDS: dict[str, Field] = {f.name: f for f in (
    Field("ip", "device", _address, N_("Address, network or start of an address")),
    Field("network", "device", _network, N_("Network in CIDR form")),
    Field("mac", "device", _mac, N_("Hardware address, whole or in part")),
    Field("name", "device", partial(_texts, _names), N_("Host name or alias")),
    Field("vendor", "device", _any_vendor, N_("Maker of the device or of its network card")),
    Field("model", "device", partial(_attribute, "model"), N_("Model")),
    Field("type", "device", _type, N_("Type of device"), tuple(DeviceType)),
    Field("os", "device", partial(_attribute, "os"), N_("Operating system")),
    Field("firmware", "device", partial(_attribute, "firmware"), N_("Firmware")),
    Field("serial", "device", partial(_attribute, "serial"), N_("Serial number")),
    Field("role", "device", partial(_attribute, "role"), N_("Role, such as gateway or dns-server")),
    Field("port", "service", partial(_number, lambda s: s.port, 0, 65535), N_("Open port, range or comparison")),
    Field("proto", "service", partial(_choice, ("tcp", "udp"), lambda s: s.proto), N_("Transport protocol"),
          ("tcp", "udp")),
    Field("service", "service", _service, N_("Protocol of a service. tls and unknown are accepted"),
          ("ssh", "http", "https", "tls", "smb", "rdp", "dns", "unknown")),
    Field("software", "service", partial(_texts, lambda s: (s.product,)), N_("Product behind a service")),
    Field("version", "service", _version, N_("Version of this product, or unknown")),
    Field("cert", "service", _certificate, N_("Certificate: expired, self-signed, untrusted or <30d"),
          ("any", "expired", "self-signed", "untrusted", "<30d")),
    Field("opened", "service", partial(_age, lambda s: s.first_seen),
          N_("First detection of a service: an age, or a date")),
    Field("cve", "device", partial(_marks, "CVE-"), N_("Vulnerability to verify on the device"), ("any", "none")),
    Field("finding", "device", partial(_marks, "rule:"), N_("Open finding, by rule"), ("any", "none")),
    Field("risk", "device", _severity, N_("Highest severity of the open findings"), (*Severity, "none")),
    Field("status", "device", _status, N_("Presence during the last scan"), tuple(_STATUS)),
    Field("tag", "device", partial(_texts, lambda d: d.tags), N_("Tag")),
    Field("location", "device", partial(_attribute, "location"), N_("Location")),
    Field("owner", "device", partial(_attribute, "owner"), N_("Owner")),
    Field("notes", "device", partial(_attribute, "notes"), N_("Notes")),
    Field("vlan", "device", partial(_attribute, "vlan"), N_("VLAN")),
    Field("criticality", "device", partial(_choice, CRITICALITIES, lambda d: d.get("criticality", "normal")),
          N_("Criticality given by the operator"), tuple(CRITICALITIES)),
    Field("approved", "device", partial(_yes, lambda d: d.get("approved") == "yes"),
          N_("Reviewed by the operator"), ("yes", "no")),
    Field("seen", "device", partial(_age, lambda d: d.last_seen), N_("Last observation: an age, or a date")),
    Field("first", "device", partial(_age, lambda d: d.first_seen), N_("First observation: an age, or a date")),
    Field("latency", "device", partial(_number, lambda d: d.latency_ms, 0, 60000),
          N_("Response time in milliseconds")),
)}
ALIASES = {"host": "name", "hostname": "name", "net": "network", "subnet": "network", "protocol": "proto",
           "product": "software", "maker": "vendor", "severity": "risk", "state": "status", "certificate": "cert",
           "presence": "status", "rule": "finding", "vuln": "cve"}


def _marks_value(name: str, value: str) -> str:
    """`finding:tls` finds every rule about TLS, `cve:2024` every identifier of that year."""
    if name == "finding" and value.casefold() not in ("any", "none"):
        return f"rule:{value}*" if "*" not in value else f"rule:{value}"
    if name == "cve" and value.casefold() not in ("any", "none") and "*" not in value:
        return value if value.casefold().startswith("cve-") and value.count("-") == 2 else f"*{value}*"
    return value


def _words(value: str) -> Test:
    match = _text(value)
    mac = re.sub(r"[:.\-]", "", value).upper()
    hardware = mac if re.fullmatch(r"[0-9A-F]{4,12}", mac) else ""

    def test(d: Device) -> bool:
        return (any(match(t) for t in (*_names(d), *d.ips, *d.tags, d.type.label) if t)
                or any(match(v.value) for k in ("vendor", "nic_vendor", "model", "os", "location", "owner")
                       if (v := d.values.get(k)))
                or (bool(hardware) and any(hardware in m.replace(":", "") for m in d.macs)))
    return test


_TOKEN = re.compile(r'(?P<minus>-?)(?:(?P<field>[A-Za-z][A-Za-z_-]*):)?(?P<values>(?:"[^"]*"|[^\s"])+)')
_VALUE = re.compile(r'"([^"]*)"|([^,"]+)')


def parse(text: str) -> Query:
    if len(text) > MAX_QUERY:
        raise QueryError("The search text is too long.")
    query = Query(text.strip())
    if text.count('"') % 2:
        raise QueryError("A quotation mark is missing.")
    position = 0
    for token in _TOKEN.finditer(text):
        if text[position:token.start()].strip():
            break
        position = token.end()
        name = (token["field"] or "").casefold()
        name = ALIASES.get(name, name)
        values = [a or b for a, b in _VALUE.findall(token["values"])]
        if name and name not in FIELDS:
            if _plain_word(token[0]):
                name, values = "", [token[0].lstrip("-")]
            else:
                close = difflib.get_close_matches(name, [*FIELDS, *ALIASES], 1)
                if close:
                    raise QueryError('Unknown field "{field}". Did you mean "{close}"?', field=name, close=close[0])
                raise QueryError('Unknown field "{field}".', field=name)
        if not name and token["values"].endswith(":") and token["values"][:-1].casefold() in {*FIELDS, *ALIASES}:
            name, values = token["values"][:-1].casefold(), []
        values = [v for v in values if v]
        if not values:
            raise QueryError('A value is missing after "{field}:".', field=name)
        if name:
            chosen = FIELDS[name]
            tests, scope = [chosen.build(_marks_value(name, v)) for v in values], chosen.scope
        else:
            tests, scope = [_words(v) for v in values], "device"
        query.terms.append((bool(token["minus"]), scope, _either(tests)))
    if text[position:].strip():
        raise QueryError('"{rest}" was not understood.', rest=text[position:].strip()[:60])
    return query


def _plain_word(token: str) -> bool:
    """An IPv6 or a MAC address contains colons without naming a field."""
    return bool(re.fullmatch(r"-?[0-9A-Fa-f]{0,4}(:[0-9A-Fa-f]{0,4}){2,7}", token))


def _either(tests: list[Test]) -> Test:
    return tests[0] if len(tests) == 1 else lambda item: any(t(item) for t in tests)


def complete(text: str, devices: Iterable[Device] = ()) -> list[str]:
    """Continuations of the last word: field names, then known values."""
    last = text.rsplit(" ", 1)[-1].lstrip("-")
    name, colon, start = last.partition(":")
    if not colon:
        return [f"{f}:" for f in FIELDS if f.startswith(name.casefold())] if name else []
    name = ALIASES.get(name.casefold(), name.casefold())
    if name not in FIELDS:
        return []
    start = start.rsplit(",", 1)[-1].casefold()
    options: Iterable[str] = FIELDS[name].values
    if name == "tag":
        options = sorted({t for d in devices for t in d.tags})
    elif name == "vendor":
        options = sorted({d.get("vendor") for d in devices} - {""})
    return [f'"{o}"' if " " in o else o for o in options if o.casefold().startswith(start)][:20]
