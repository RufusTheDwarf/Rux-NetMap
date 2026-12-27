"""What TCP connections and QUIC show before their encryption, and the metadata of HTTP.

A handshake is assembled across segments within a limit, then forgotten. No other content is ever kept.
"""
from __future__ import annotations

import hashlib
from collections.abc import Iterable
from dataclasses import dataclass, field
from typing import Any

from ruxnetmap.capture import dissect
from ruxnetmap.capture.flows import HALF, MASK, Side
from ruxnetmap.capture.tables import Limits, Table
from ruxnetmap.core.i18n import N_
from ruxnetmap.discovery.x509 import describe

MAX_STREAM = 24 << 10               # beginning of a session, for each direction
MAX_STREAMS = 16 << 20              # and for all of them together
MAX_READS = 16                      # a server sends its messages in a few records, not in a thousand
MAX_CERTIFICATES = 500


@dataclass(slots=True, eq=False)
class Stream:
    """The beginning of one direction of a TLS session."""
    follows: int                    # number of the next byte
    data: bytearray = field(default_factory=bytearray)
    wanted: int = 0                 # useless to read again before this length
    reads: int = 0


class Sessions:
    def __init__(self, limits: Limits) -> None:
        self.methods: dict[str, int] = {}
        self.statuses: dict[str, int] = {}
        self._known: Table[bytes, dict[str, Any]] = limits.table(N_("certificates"), MAX_CERTIFICATES)
        self._presented: Table[tuple[bytes, int], bytes] = limits.table(N_("server ports with a certificate"),
                                                                        10 * MAX_CERTIFICATES)
        self._held = 0              # bytes of all the streams being read

    def recognise(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        """First data of one side. What a server answers tells what it is, not what a client tries on its port."""
        head = data[start:start + 4]
        if len(head) > 2 and 20 <= head[0] <= 23 and head[1] == 3 and head[2] <= 4:
            side.spoke, side.reader = "TLS", None
            if head[0] == 22:
                side.stream, side.reader = Stream(seq), self.tls
        elif dissect.http(data[start:min(end, start + dissect.MAX_HEADERS)]):
            side.spoke, side.reader = "HTTP", self.http
        elif head == b"SSH-":
            side.spoke, side.reader = "SSH", None
        elif side.segments > 2:             # The first segment can arrive after the second one.
            side.reader = None
        if side.spoke and side.reader is not None:
            side.reader(side, time, seq, data, start, end)

    def http(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        if not 65 <= data[start] <= 90:
            return                  # Neither a method nor a status: a body, which is not read.
        read = dissect.http(data[start:min(end, start + dissect.MAX_HEADERS)])
        if read is None:
            return
        flow, (kind, detail) = side.flow, read
        if kind.isdigit():
            flow.client, flow.product = flow.client or side.peer, flow.product or detail
        else:
            flow.client, flow.name = flow.client or side, flow.name or detail
        values = self.statuses if kind.isdigit() else self.methods
        values[kind] = values.get(kind, 0) + 1

    def tls(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        stream = side.stream
        if seq != stream.follows:
            if (seq - stream.follows) & MASK < HALF:
                self.release(side)  # A segment is missing.
            return
        part = data[start:end]
        stream.data += part
        stream.follows = seq + (end - start) & MASK
        self._held += len(part)
        stop = len(part) < end - start or len(stream.data) > MAX_STREAM or self._held > MAX_STREAMS
        if len(stream.data) < stream.wanted and not stop:
            return
        stream.reads += 1
        messages, stream.wanted = dissect.tls_messages(bytes(stream.data))
        last = stop or not stream.wanted or stream.reads >= MAX_READS
        try:
            # The rest of a message can be in the next segment.
            last = self._read(side, (m for m in messages if m.whole or last)) or last
        except dissect.UNREADABLE:
            self.release(side)
            raise
        if last:
            self.release(side)

    def _read(self, side: Side, messages: Iterable[dissect.TlsMessage]) -> bool:
        """True when this direction has nothing more to say in clear."""
        flow = side.flow
        for message in messages:
            if message.kind == dissect.CLIENT_HELLO:
                flow.client, flow.name = flow.client or side, dissect.tls_hello(message).name
                return True
            if message.kind == dissect.SERVER_HELLO:
                hello = dissect.tls_hello(message)
                flow.client, flow.version = flow.client or side.peer, hello.version
                flow.protocol = next(iter(hello.protocols), "")
                if hello.version == "TLSv1.3":
                    return True     # The certificate is encrypted.
            elif message.kind == dissect.CERTIFICATE and message.whole:
                self._certificate(side, dissect.tls_certificate(message.body))
                return True
        return False

    def _certificate(self, side: Side, der: bytes) -> None:
        seal = hashlib.sha256(der).digest()
        if self._known.entry(seal, lambda: describe(der)) is not None and \
                self._presented.entry((side.ip, side.port), lambda: seal) is not None:
            self._presented[side.ip, side.port] = seal     # The last one is the current one.

    def certificate(self, ip: bytes, port: int) -> dict[str, Any]:
        return self._known.get(self._presented.get((ip, port), b""), {})

    def release(self, side: Side) -> None:
        """Nothing more is read in this direction."""
        if side.stream is not None:
            self._held -= len(side.stream.data)
        side.stream = side.reader = None

    def quic(self, side: Side, time: int, seq: int, data: bytes, start: int, end: int) -> None:
        """A long header with a published version. Everything after it is encrypted."""
        if data[start + 8] & 0xC0 == 0xC0 and data[start + 9:start + 13] in (b"\0\0\0\1", b"\x6b\x33\x43\xcf"):
            side.spoke = "QUIC"
        side.reader = None
