"""A new addressing plan with the same structure, for an anonymous copy."""
from __future__ import annotations

from bisect import bisect_right, insort
from collections.abc import Iterable
from dataclasses import dataclass, field
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address, ip_network

from ruxnetmap.core.model import IP
from ruxnetmap.scope.plan import is_private
from ruxnetmap.scope.targets import AddressSet

Net = IPv4Network | IPv6Network
# Where the networks go: private blocks for private ones, blocks that nobody can use on the Internet
# for public ones (RFC 2544, RFC 1112, RFC 3849 and RFC 9637).
_POOLS: dict[tuple[int, bool], tuple[Net, ...]] = {
    (4, True): (IPv4Network("10.0.0.0/8"), IPv4Network("172.16.0.0/12"), IPv4Network("192.168.0.0/16")),
    (4, False): (IPv4Network("198.18.0.0/15"), IPv4Network("240.0.0.0/4")),
    (6, True): (IPv6Network("fd00::/8"),),
    (6, False): (IPv6Network("2001:db8::/32"), IPv6Network("3fff::/20"))}
_WIDTH = {4: 32, 6: 128}


@dataclass(slots=True)
class _Block:
    """One original network and its place in the new plan."""
    size: int
    base: int
    next: int = 0                 # first offset that is still free
    used: set[int] = field(default_factory=set)


class Plan:
    """What was inside a network stays inside it, and the devices keep their order.

    Networks move to free blocks and devices are numbered again from the first address, so no bit
    of an original address is left. A new address is never an original one, nor one of the numbers to
    avoid, unless a network covers the whole private space and no other number is free. A network that
    was not declared here gets its place when it is met.
    """

    def __init__(self, networks: Iterable[Net], addresses: Iterable[IP], avoid: Iterable[IP] = ()):
        known, avoided = set(networks), {a for a in avoid if not constant(a)}
        wanted = sorted({a for a in addresses if not constant(a)}, key=lambda a: (a.version, int(a)))
        self._original = {(a.version, int(a)) for a in (*wanted, *avoided)}
        self._blocks: dict[tuple[int, int, int], _Block] = {}
        self._lengths: dict[int, list[int]] = {4: [], 6: []}     # prefix lengths in use, the longest first
        self._taken: dict[int, list[tuple[int, int]]] = {4: [], 6: []}
        self._cursors: dict[tuple[Net, bool], int] = {}
        self._numbers: dict[tuple[int, int], int] = {}
        for network in known:
            self._learn(network)
        kept = {self._key(n) for n in known}
        for address in wanted:
            if not any(self._key_at(address, n) in kept for n in self._lengths[address.version]):
                segment = _segment(address)
                known.add(segment)
                kept.add(self._key(segment))
                self._learn(segment)
        real = known | set(map(_segment, avoided))
        self._real = {v: _merged((int(n.network_address), int(n.broadcast_address) + 1)
                                 for n in real if n.version == v) for v in (4, 6)}
        # The largest first: each one is then aligned inside the network that contains it.
        for network in sorted(known, key=lambda n: (n.version, n.prefixlen, int(n.network_address))):
            self._place(network)
        for address in wanted:
            self.address(address)

    # Networks

    @staticmethod
    def _key(network: Net) -> tuple[int, int, int]:
        width = _WIDTH[network.version]
        return network.version, network.prefixlen, int(network.network_address) >> (width - network.prefixlen)

    @staticmethod
    def _key_at(address: IP, length: int) -> tuple[int, int, int]:
        return address.version, length, int(address) >> (_WIDTH[address.version] - length)

    def _learn(self, network: Net) -> None:
        """Without its length, a network is never found from one of its addresses."""
        lengths = self._lengths[network.version]
        if network.prefixlen not in lengths:
            insort(lengths, network.prefixlen, key=lambda n: -n)

    def _late(self, network: Net) -> _Block:
        """A network that only a text mentions, met after the others."""
        self._learn(network)
        return self._place(network)

    def _home(self, address: IP, below: int = 129) -> _Block | None:
        """The smallest known network that contains an address."""
        for length in self._lengths[address.version]:
            if length < below and (found := self._blocks.get(self._key_at(address, length))):
                return found
        return None

    def _place(self, network: Net) -> _Block:
        size = network.num_addresses
        parent = self._home(network.network_address, network.prefixlen)
        if parent is not None and (start := -(-parent.next // size) * size) + size <= parent.size:
            base, parent.next = parent.base + start, start + size
        elif parent is not None:
            base = parent.base
        elif network.is_link_local:
            base = int(network.network_address)      # The same on every network of the world.
        else:
            base = self._free(network.version, size, is_private(network.network_address))
        block = self._blocks[self._key(network)] = _Block(size, base)
        return block

    def _free(self, version: int, size: int, private: bool) -> int:
        """First block of this size that avoids the original networks, or at least the ones already given."""
        pools = _POOLS[version, private]
        for strict in (True, False):
            for pool in pools:
                start, end = int(pool.network_address), int(pool.broadcast_address) + 1
                at = -(-self._cursors.get((pool, strict), start) // size) * size
                while at + size <= end:
                    limit = _overlap(self._taken[version], at, size) or (
                        _overlap(self._real[version], at, size) if strict else None)
                    if limit is None:
                        self._cursors[pool, strict] = at + size
                        insort(self._taken[version], (at, at + size))
                        return at
                    at = -(-limit // size) * size
        return int(pools[-1].network_address)

    # Addresses

    def network(self, network: Net) -> Net:
        if network.prefixlen in (0, network.max_prefixlen):
            return ip_network(self.address(network.network_address)) if network.prefixlen else network
        block = self._blocks.get(self._key(network)) or self._late(network)
        kind = IPv4Network if network.version == 4 else IPv6Network
        return kind((block.base, network.prefixlen), strict=False)

    def address(self, address: IP) -> IP:
        if constant(address):
            return address
        plain = ip_address(int(address)) if address.version == 4 else IPv6Address(int(address))
        block = self._home(plain) or self._late(_segment(plain))
        key = plain.version, int(plain)
        if key not in self._numbers:
            edge = int(plain) & (block.size - 1)
            if plain.version == 4 and block.size > 2 and edge in (0, block.size - 1) and edge not in block.used:
                block.used.add(edge)        # What designated a whole network still does.
                self._numbers[key] = block.base + edge
            else:
                self._numbers[key] = self._number(plain.version, block)
        return (IPv4Address if plain.version == 4 else IPv6Address)(self._numbers[key])

    def covers(self, address: IP) -> bool:
        """Whether this number belongs to one of the networks of the plan."""
        return self._home(address) is not None

    def _number(self, version: int, block: _Block) -> int:
        lowest = 1 if block.size > 2 else 0          # Zero is the address of the network itself.
        for start, avoid in ((max(block.next, lowest), True), (lowest, True), (0, False)):
            for offset in range(start, min(block.size, start + 70_000)):
                value = block.base + offset
                if version == 4 and avoid and block.size > 255 and value & 255 in (0, 255):
                    continue      # Correct in a large network, but it reads like a mistake.
                if offset not in block.used and not (avoid and (version, value) in self._original):
                    block.used.add(offset)
                    block.next = max(block.next, offset + 1)
                    return value
        return block.base

    def sample(self, addresses: AddressSet) -> AddressSet:
        """A set with the same number of addresses in each network, for the coverage of a scan."""
        out, left = [], addresses
        for key, block in sorted(self._blocks.items(), key=lambda item: item[0][1]):
            version, length, value = key
            start = value << (_WIDTH[version] - length)
            mine = left & AddressSet([(version, start, start + block.size - 1)])
            if mine:
                left = left - mine
                first = block.base + (1 if mine.count < block.size else 0)
                out.append((version, first, first + mine.count - 1))
        return AddressSet(out)


def constant(address: IP) -> bool:
    """A number of the protocols, the same everywhere: loopback, multicast, mask or broadcast of a link."""
    return address.is_loopback or address.is_multicast or address.is_unspecified or (
        address.version == 4 and int(address) >> 24 in (0, 255))


def _segment(address: IP) -> Net:
    """The usual size of a segment, when nothing tells the real one. The topology does the same."""
    length = 64 if address.version == 6 else 16 if address.is_link_local else 24
    return ip_network(f"{address}/{length}", strict=False)


def enclosing(low: IP, high: IP) -> Net:
    """The smallest network that contains two addresses."""
    different = (int(low) ^ int(high)).bit_length()
    return ip_network(f"{low}/{_WIDTH[low.version] - different}", strict=False)


def _merged(intervals: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for low, high in sorted(intervals):
        if out and low <= out[-1][1]:
            out[-1] = out[-1][0], max(high, out[-1][1])
        else:
            out.append((low, high))
    return out


def _overlap(intervals: list[tuple[int, int]], start: int, size: int) -> int | None:
    """End of the interval that covers a part of this block."""
    index = bisect_right(intervals, (start + size - 1, 1 << 129)) - 1
    return intervals[index][1] if index >= 0 and intervals[index][1] > start else None
