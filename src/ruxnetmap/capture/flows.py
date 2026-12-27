"""Conversations, and what the numbering of TCP tells about the network between two devices.

The rules are the ones of Wireshark, with two cases counted apart. A packet captured twice, which is usual on a
mirror port, has the same IP identifier as the first one: the network did not lose anything. Without identifier, its
complete header takes this place. An opening sent again says that nobody answered, not that data was lost.
"""
from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

FIN, SYN, RST, ACK = 1, 2, 4, 16
MASK, HALF = 0xFFFFFFFF, 0x80000000
MILLISECOND = 1_000_000                 # dates are in nanoseconds
COPY = 20 * MILLISECOND                 # a second capture of the same packet arrives before
HOLES = 8                               # the last ones of each side. What fills an older one was sent again

# States of a TCP connection
OPEN, REFUSED, SILENT, UNDECIDED, ONE_WAY, RUNNING = "open", "refused", "silent", "undecided", "one-way", "running"

Recent = dict[tuple, int]               # date of the last packets of the whole capture, by identifier and content
Mark = int | bytes                      # identifier of an IP packet, or header of its segment when it has none


@dataclass(slots=True, eq=False)
class Side:
    """What one end of a conversation sent."""
    ip: bytes
    port: int
    flow: Flow
    peer: Side = field(init=False)
    mac: bytes = b""
    ttl: int = 0
    grouped: bool = False               # sent to a group or to every device
    packets: int = 0
    bytes: int = 0
    first: int = 0
    last: int = 0
    # TCP
    initial: int = -1                   # number of the first segment seen
    expected: int = -1                  # number of the next one
    expected_at: int = 0
    holes: tuple[tuple[int, int], ...] = ()                # numbers that were passed without being captured
    acked: int = -1                     # last number received by this side, as it says
    acked_at: int = 0
    echoes: int = 0                     # times it repeated the same number
    window: int = -1
    openings: int = 0                   # requests to open a connection, or their answers
    segments: int = 0
    resent: int = 0
    disordered: int = 0
    missing: int = 0
    keepalives: int = 0
    resets: int = 0
    zero_windows: int = 0
    # Content
    reader: Callable[..., None] | None = None              # who looks at its next data, nobody after the beginning
    stream: Any = None                  # beginning of its data, while it is being read
    spoke: str = ""                     # protocol recognised in what this side sent


@dataclass(slots=True, eq=False)
class Flow:
    proto: int
    key: tuple
    start: int
    a: Side = field(init=False)
    b: Side = field(init=False)
    client: Side | None = None          # who opened it, when it is known
    state: str = RUNNING
    asked_at: int = 0                   # date of the last opening request
    answered_at: int = 0
    trip: int = 0                       # duration of the opening, from the request to the last acknowledgement
    closed: bool = False
    name: str = ""                      # server asked by the client
    version: str = ""                   # of TLS, with the protocol it carries
    protocol: str = ""
    product: str = ""                   # HTTP server

    @property
    def packets(self) -> int:
        return self.a.packets + self.b.packets

    @property
    def bytes(self) -> int:
        return self.a.bytes + self.b.bytes

    @property
    def last(self) -> int:
        return max(self.a.last, self.b.last)


def reopened(side: Side, bits: int, seq: int) -> bool:
    """A request to open a connection that uses the ports of an earlier one again."""
    if bits & (SYN | ACK) != SYN:
        return False
    if side.expected < 0:
        return side.peer.expected >= 0 and side.flow.state == RUNNING
    return side.flow.closed or seq != side.initial


def segment(side: Side, time: int, bits: int, seq: int, ack: int, window: int, size: int, mark: Mark,
            recent: Recent) -> bool:
    """Follow one TCP segment of `size` bytes of data. True when the capture contains it twice."""
    flow, span, copied = side.flow, size, False
    if bits & (SYN | FIN | RST):
        _control(side, time, bits)
        span += (bits & FIN) + (bits >> 1 & 1)       # Both count as one byte in the numbering.
    elif flow.asked_at and not flow.trip:
        _settle(side, time)
    if span:
        side.segments += size > 0
        if seq == side.expected:
            side.expected, side.expected_at = (seq + span) & MASK, time
        elif side.expected < 0:
            side.initial, side.expected, side.expected_at = seq, (seq + span) & MASK, time
        elif (seq - side.expected) & MASK < HALF:
            _miss(side, seq)
            side.expected, side.expected_at = (seq + span) & MASK, time
        else:
            copied = _late(side, time, bits, seq, size, span, mark, recent)
        recent[mark, seq, size] = time
    elif not bits & RST:
        if seq != side.expected:
            _acknowledgement(side, time, seq)
        if ack == side.acked and window == side.window and window:
            side.echoes += 1
            side.acked_at = time
            return False
    if bits & ACK:
        side.acked, side.acked_at, side.echoes = ack, time, 0
    if not window and not bits & (SYN | FIN | RST):
        side.zero_windows += 1
    side.window = window
    return copied


def _acknowledgement(side: Side, time: int, seq: int) -> None:
    """A segment without data whose number is not the expected one."""
    ahead = (seq - side.expected) & MASK
    if side.expected < 0:
        side.initial, side.expected, side.expected_at = seq, seq, time
    elif ahead == MASK:
        side.keepalives += 1
    elif ahead < HALF:
        _miss(side, seq)
        side.expected, side.expected_at = seq, time


def _miss(side: Side, seq: int) -> None:
    side.missing += 1
    side.holes = (*side.holes[1 - HOLES:], (side.expected, seq))


def _fills(side: Side, seq: int, end: int) -> bool:
    """Whether a late segment brings something that was never captured, which then leaves the holes."""
    if not side.holes:
        return False
    kept: list[tuple[int, int]] = []
    found = False
    for low, high in side.holes:
        if (seq - high) & MASK < HALF or (low - end) & MASK < HALF:
            kept.append((low, high))
            continue
        found = True
        if low != seq and (seq - low) & MASK < HALF:
            kept.append((low, seq))
        if high != end and (high - end) & MASK < HALF:
            kept.append((end, high))
    side.holes = tuple(kept)
    return found


def _control(side: Side, time: int, bits: int) -> None:
    flow = side.flow
    if bits & RST:
        side.resets += 1
        flow.closed = True
        if flow.state == SILENT and flow.client is side.peer:
            flow.state = REFUSED
    elif bits & SYN and not bits & ACK:
        side.openings += 1
        if flow.client is None:
            flow.client, flow.state = side, SILENT
        flow.asked_at = time
    elif bits & SYN:
        side.openings += 1
        if flow.client is None:         # The request itself was not captured.
            flow.client = side.peer
        flow.state = OPEN
        flow.answered_at = flow.answered_at or time
    if bits & FIN:
        flow.closed = True


def _settle(side: Side, time: int) -> None:
    """An ordinary segment while the opening is not measured."""
    flow = side.flow
    if flow.client is side:
        if flow.state == SILENT:
            flow.state = ONE_WAY        # The client continues, so it received an answer that was not captured.
        elif flow.asked_at and flow.answered_at:
            flow.trip = max(1, time - flow.asked_at)
    elif flow.state == SILENT:
        flow.state = OPEN
        flow.answered_at = time


def _late(side: Side, time: int, bits: int, seq: int, size: int, span: int, mark: Mark, recent: Recent) -> bool:
    """A segment whose number was already passed: copied by the capture, sent again, or out of order."""
    peer, end = side.peer, (seq + span) & MASK
    behind = (side.expected - end) & MASK
    absent = _fills(side, seq, end)
    # A segment sent again can have the same header, but not before its sender could learn that the first was lost.
    soon = COPY if isinstance(mark, int) else min(COPY, side.flow.trip or MILLISECOND)
    if time - recent.get((mark, seq, size), -COPY) < soon:
        side.segments -= size > 0
        side.openings -= bits >> 1 & 1
        return True
    if bits & SYN or not size:
        pass                            # The openings are counted apart, and an end alone carries no data.
    elif size <= 1 and span == size and seq == (side.expected - 1) & MASK:
        side.keepalives += 1
    elif peer.acked >= 0 and (peer.acked - end) & MASK < HALF:
        side.resent += 1                # The other side already confirmed it.
    elif size > 1 and seq == (side.expected - 1) & MASK:
        pass                            # The first byte alone probed a closed window. The rest is new.
    elif not absent and behind < HALF:
        side.resent += 1                # It was already captured, so it does not arrive late: it was lost further.
    elif peer.echoes >= 2 and peer.acked == seq and time - peer.acked_at < 20 * MILLISECOND:
        side.resent += 1                # The other side asked for it by repeating the same number.
    elif time - side.expected_at < (side.flow.trip or 3 * MILLISECOND) and end != side.expected:
        side.disordered += 1
    else:
        side.resent += 1
    if behind >= HALF:                  # It also brings new data.
        side.expected, side.expected_at = end, time
    return False
