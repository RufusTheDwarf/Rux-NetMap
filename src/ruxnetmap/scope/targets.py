"""Exact address sets and the target language accepted by the GUI, the CLI and target files."""
from __future__ import annotations

import re
from bisect import bisect_right
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
    ip_network,
    summarize_address_range,
)

from ruxnetmap.core.errors import ScopeError
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.model import IP

Network = IPv4Network | IPv6Network
_HOSTNAME = re.compile(r"(?=.{1,253}\Z)(?!-)[A-Za-z0-9_-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9_-]{1,63}(?<!-))*\.?")
_SHORT_RANGE = re.compile(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)")


def _make(version: int, value: int) -> IP:
    return IPv4Address(value) if version == 4 else IPv6Address(value)


class AddressSet:
    """Immutable set of addresses held as sorted, disjoint ranges."""

    __slots__ = ("_ranges", "_starts")

    def __init__(self, ranges: Iterable[tuple[int, int, int]] = ()):
        merged: list[tuple[int, int, int]] = []
        for version, low, high in sorted(ranges):
            if merged and merged[-1][0] == version and low <= merged[-1][2] + 1:
                merged[-1] = (version, merged[-1][1], max(high, merged[-1][2]))
            else:
                merged.append((version, low, high))
        self._ranges = tuple(merged)
        self._starts = [(v, low) for v, low, _ in merged]

    @classmethod
    def of(cls, *items: IP | Network | str) -> AddressSet:
        ranges = []
        for item in items:
            net = ip_network(item) if not isinstance(item, (IPv4Network, IPv6Network)) else item
            ranges.append((net.version, int(net.network_address), int(net.broadcast_address)))
        return cls(ranges)

    @classmethod
    def hosts(cls, net: Network) -> AddressSet:
        """Usable host addresses: without the network and broadcast addresses of an IPv4 subnet."""
        low, high = int(net.network_address), int(net.broadcast_address)
        if net.version == 4 and net.prefixlen < 31:
            low, high = low + 1, high - 1
        elif net.version == 6 and net.prefixlen < 127:
            low += 1  # Subnet-Router anycast address.
        return cls([(net.version, low, high)])

    def __contains__(self, ip: IP) -> bool:
        index = bisect_right(self._starts, (ip.version, int(ip))) - 1
        if index < 0:
            return False
        version, low, high = self._ranges[index]
        return version == ip.version and low <= int(ip) <= high

    def __len__(self) -> int:
        return min(self.count, (1 << 63) - 1)

    @property
    def count(self) -> int:
        return sum(high - low + 1 for _, low, high in self._ranges)

    def __bool__(self) -> bool:
        return bool(self._ranges)

    def __eq__(self, other: object) -> bool:
        return isinstance(other, AddressSet) and self._ranges == other._ranges

    def __hash__(self) -> int:
        return hash(self._ranges)

    def __iter__(self) -> Iterator[IP]:
        for version, low, high in self._ranges:
            for value in range(low, high + 1):
                yield _make(version, value)

    def __or__(self, other: AddressSet) -> AddressSet:
        return AddressSet((*self._ranges, *other._ranges))

    def __sub__(self, other: AddressSet) -> AddressSet:
        kept = list(self._ranges)
        for version, low, high in other._ranges:
            following = []
            for v, a, b in kept:
                if v != version or b < low or a > high:
                    following.append((v, a, b))
                    continue
                if a < low:
                    following.append((v, a, low - 1))
                if b > high:
                    following.append((v, high + 1, b))
            kept = following
        return AddressSet(kept)

    def __and__(self, other: AddressSet) -> AddressSet:
        return self - (self - other)

    def networks(self) -> list[Network]:
        out: list[Network] = []
        for version, low, high in self._ranges:
            out.extend(summarize_address_range(_make(version, low), _make(version, high)))
        return out

    def only(self, version: int) -> AddressSet:
        return AddressSet(r for r in self._ranges if r[0] == version)

    def small(self, limit: int) -> AddressSet:
        """Without the IPv6 ranges larger than `limit`, which cannot be tested one by one."""
        return AddressSet(r for r in self._ranges if r[0] == 4 or r[2] - r[1] < limit)

    def dump(self) -> list[list]:
        return [[str(_make(v, a)), str(_make(v, b))] for v, a, b in self._ranges]

    @classmethod
    def load(cls, data: Iterable[Iterable[str]]) -> AddressSet:
        ranges = []
        for low, high in data:
            a, b = ip_address(low), ip_address(high)
            if a.version != b.version or int(a) > int(b):
                raise ScopeError("Invalid address range.")
            ranges.append((a.version, int(a), int(b)))
        return cls(ranges)

    def __str__(self) -> str:
        parts = []
        for version, low, high in self._ranges:
            nets: list[Network] = list(summarize_address_range(_make(version, low), _make(version, high)))
            if len(nets) == 1:
                net = nets[0]
                parts.append(str(net.network_address) if net.num_addresses == 1 else str(net))
            else:
                # Hosts of a subnet are easier to read as the subnet itself.
                wider = _enclosing(version, low, high)
                parts.append(wider or f"{_make(version, low)}-{_make(version, high)}")
        return ", ".join(parts)


def _enclosing(version: int, low: int, high: int) -> str | None:
    if version == 4:
        size = high - low + 3
        if size & (size - 1) == 0 and (low - 1) % size == 0:
            return str(IPv4Network((low - 1, 32 - (size.bit_length() - 1))))
    return None


@dataclass(frozen=True, slots=True)
class Targets:
    """Parsed target expression. Names stay unresolved until the scope can judge the answer."""
    addresses: AddressSet = field(default_factory=AddressSet)
    excluded: AddressSet = field(default_factory=AddressSet)
    names: tuple[str, ...] = ()
    duplicates: int = 0

    @property
    def effective(self) -> AddressSet:
        return self.addresses - self.excluded


def _check(ip: IP, token: str) -> IP:
    if ip.is_multicast or ip.is_unspecified or (ip.version == 4 and int(ip) >= 0xF0000000):
        raise ScopeError("{token}: multicast, broadcast, reserved and unspecified addresses are not targets.",
                         token=token)
    if ip.version == 6 and getattr(ip, "scope_id", None):
        raise ScopeError("{token}: remove the zone index and choose the interface in the plan.", token=token)
    return ip


def _parse_token(token: str) -> AddressSet | str:
    if "/" in token:
        try:
            net = ip_network(token, strict=True)
        except ValueError:
            try:
                loose = ip_network(token, strict=False)
            except ValueError:
                raise ScopeError("{token}: this is not a valid CIDR block.", token=token) from None
            address = token.split("/", 1)[0]
            raise ScopeError("{token}: host bits are set. Use {loose} for the whole subnet or {address} for this "
                             "host only.", token=token, loose=loose, address=address) from None
        _check(net.network_address, token)
        _check(net.broadcast_address, token)
        return AddressSet.hosts(net)
    if match := _SHORT_RANGE.fullmatch(token):
        token = f"{match[1]}{match[2]}-{match[1]}{match[3]}"
    if "-" in token:
        left, _, right = token.partition("-")
        try:
            low, high = ip_address(left), ip_address(right)
        except ValueError:
            pass  # A hostname can contain hyphens.
        else:
            if low.version != high.version or int(low) > int(high):
                raise ScopeError("{token}: the range must go from the lower to the higher address.", token=token)
            _check(low, token)
            _check(high, token)
            return AddressSet([(low.version, int(low), int(high))])
    try:
        ip = _check(ip_address(token), token)
        return AddressSet([(ip.version, int(ip), int(ip))])
    except ValueError as exc:
        if isinstance(exc, ScopeError):
            raise
    if _HOSTNAME.fullmatch(token) and not re.fullmatch(r"[\d.]+", token):
        return token.rstrip(".").lower()
    raise ScopeError("{token}: expected an address, a CIDR block, a range or a host name.", token=token)


def parse_targets(text: str, exclude: str = "", *, max_tokens: int = 100_000) -> Targets:
    """Parse free-form input. A leading "!" excludes a token, "#" starts a comment."""
    include: list[AddressSet] = []
    remove: list[AddressSet] = []
    names: list[str] = []
    seen: set[str] = set()
    duplicates = tokens = 0
    for source, forced in ((text, False), (exclude, True)):
        for line in source.splitlines():
            for token in re.split(r"[\s,;]+", line.split("#", 1)[0]):
                if not token:
                    continue
                tokens += 1
                if tokens > max_tokens:
                    raise ScopeError("More than {max_tokens} targets in the list.", max_tokens=max_tokens)
                negative = forced or token.startswith("!")
                parsed = _parse_token(token.lstrip("!"))
                if isinstance(parsed, str):
                    if negative:
                        raise ScopeError("{token}: exclusions must be addresses, ranges or CIDR blocks.",
                                         token=token)
                    if parsed in seen:
                        duplicates += 1
                    else:
                        names.append(parsed)
                        seen.add(parsed)
                    continue
                (remove if negative else include).append(parsed)
    total = AddressSet(r for s in include for r in s._ranges)
    duplicates += min(sum(s.count for s in include) - total.count, 1 << 31)
    return Targets(total, AddressSet(r for s in remove for r in s._ranges), tuple(names), duplicates)


def resolve_names(names: Iterable[str], resolver: Callable[[str], Iterable[IP]],
                  permits: Callable[[IP], bool]) -> tuple[AddressSet, dict[str, list[str]], list[Message]]:
    """Resolve names and keep only the answers inside the perimeter.

    Returns the accepted addresses, the mapping name -> accepted addresses, and one
    message for each name or answer that was refused.
    """
    accepted: list[IP] = []
    mapping: dict[str, list[str]] = {}
    refused: list[Message] = []
    for name in names:
        answers = list(resolver(name))
        if not answers:
            refused.append(Message.of("{name}: no address found.", name=name))
        for ip in answers:
            if permits(ip):
                accepted.append(ip)
                mapping.setdefault(name, []).append(str(ip))
            else:
                refused.append(Message.of("{name}: {ip} is outside the authorised scope.", name=name, ip=ip))
    return AddressSet.of(*accepted), mapping, refused
