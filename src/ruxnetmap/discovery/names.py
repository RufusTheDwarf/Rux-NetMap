"""Names from DNS servers and from NetBIOS, with their consistency."""
from __future__ import annotations

import secrets
import struct
import time
from collections.abc import Iterable
from dataclasses import dataclass, field

from ruxnetmap.core.evidence import score
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP, HostRecord
from ruxnetmap.core.tasks import bounded_map
from ruxnetmap.core.text import clean
from ruxnetmap.discovery.context import Context, Line
from ruxnetmap.intel.resolve import generic_name
from ruxnetmap.net import dnswire
from ruxnetmap.net.base import NetBackend
from ruxnetmap.scope.plan import is_private


@dataclass(slots=True)
class Answer:
    """Result of one DNS question. Silence, refusal and absence are three different things."""
    server: IP
    name: str
    kind: int
    status: str                      # rcode name, "timeout" or an operating system error
    values: list[str] = field(default_factory=list)
    milliseconds: float | None = None

    @property
    def ok(self) -> bool:
        return self.status == "NOERROR"


def ask(ctx: Line, server: IP, name: str, kind: int, attempts: int = 2) -> Answer:
    """One recursive question to one server. The answer must echo the question to be accepted."""
    answer = Answer(server, name, kind, "timeout")
    wanted = name.rstrip(".").casefold()
    for _ in range(attempts):
        ctx.cancel.check()
        ctx.limiter.acquire()
        ident = secrets.randbelow(1 << 16)
        started = time.perf_counter()
        try:
            with ctx.udp(server, 53) as sock:
                sock.send(dnswire.query(name, kind, ident, recursive=True))
                deadline = started + ctx.seconds
                while (left := deadline - time.perf_counter()) > 0:
                    sock.settimeout(left)
                    try:
                        message = dnswire.decode(sock.recv(4096))
                    except dnswire.DnsError:
                        continue
                    if message.ident != ident or not message.response:
                        continue
                    if [(n.casefold(), k) for n, k in message.questions[:1]] != [(wanted, kind)] and (
                            message.questions or not message.rcode):
                        continue      # Only a refusal may leave the question out, as some servers do.
                    answer.milliseconds = round((time.perf_counter() - started) * 1000, 2)
                    answer.status = dnswire.RCODES.get(message.rcode, f"RCODE{message.rcode}")
                    # A record of the wrong size stays raw: it is not an address.
                    answer.values = [str(r.value) for r in message.answers
                                     if r.type == kind and not isinstance(r.value, bytes)]
                    if message.truncated and not answer.values:
                        answer.status = "TRUNCATED"      # too long for one datagram: this is not an absence
                    return answer
        except TimeoutError:
            continue
        except OSError as exc:
            answer.status = clean(exc.strerror or str(exc), 80)
    return answer


def servers_for(net: NetBackend, ctx: Context) -> tuple[list[IP], list[IP]]:
    """Configured resolvers, split between usable ones and public ones.

    A question about a private address sent to a public resolver would disclose the
    inventory to a third party, so public resolvers are never asked.
    """
    configured = list(ctx.interface.dns) if ctx.interface is not None else []
    if not configured:
        try:
            configured = list(net.dns_servers())
        except OSError as exc:
            ctx.issues.error("DNS configuration", exc)
    usable = [s for s in dict.fromkeys(configured) if is_private(s)]
    return usable, [s for s in configured if s not in usable]


def reverse(ctx: Context, records: Iterable[HostRecord]) -> None:
    """PTR name of each address, then the addresses this name points to."""
    usable, public = servers_for(ctx.net, ctx)
    if public:
        ctx.issues.note("dns:public", "The public resolver {servers} is not asked about private addresses.",
                        servers=", ".join(map(str, public)))
    if not usable:
        ctx.issues.note("dns:none", "No private DNS server is configured. Names come from the other sources.")
        return
    server = usable[0]
    if ask(ctx, server, "localhost", dnswire.A).status == "timeout":
        reachable = [s for s in usable[1:] if ask(ctx, s, "localhost", dnswire.A).status != "timeout"]
        if not reachable:
            ctx.issues.note("dns:silent", "The DNS server {server} does not answer.", server=server)
            return
        ctx.issues.note("dns:first", "The DNS server {server} does not answer. {other} is used instead.",
                        server=server, other=reachable[0])
        server = reachable[0]

    def work(record: HostRecord) -> None:
        assert record.ip is not None
        found = ask(ctx, server, record.ip.reverse_pointer, dnswire.PTR)
        if not found.ok:
            return
        for value in found.values[:3]:
            name = clean(value.replace("\\.", "."), 253)
            method = "generic ptr" if generic_name(name) else "ptr"
            kind = dnswire.A if record.ip.version == 4 else dnswire.AAAA
            forward = ask(ctx, server, name, kind)
            consistent = str(record.ip) in forward.values if forward.status != "timeout" else None
            record.add("hostname", name, "dns", method, score("hostname", "dns", method), ctx.now(),
                       {"server": str(server), "ms": found.milliseconds, "forward": forward.values[:8],
                        "consistent": consistent})

    for record, _, error in bounded_map(work, list(records), min(8, ctx.options.workers), ctx.cancel, "RUX-dns"):
        if isinstance(error, OSError):
            ctx.issues.error("DNS", error)
        elif error is not None:
            ctx.logger.warning("DNS %s: %s", record.ip, error)


# NetBIOS name service (RFC 1002). Only the node status request is used.

_SUFFIXES = {(0x00, False): "workstation", (0x20, False): "file server", (0x1C, True): "domain controllers",
             (0x1B, False): "domain master", (0x1D, False): "master browser"}


def netbios_query(ident: int) -> bytes:
    encoded = b"\x20" + b"CK" + b"A" * 30 + b"\0"   # "*" padded with zeros, first level encoding
    return struct.pack("!6H", ident, 0, 1, 0, 0, 0) + encoded + struct.pack("!HH", 0x21, 1)


def netbios_answer(packet: bytes, ident: int) -> tuple[list[tuple[str, int, bool]], str | None]:
    """Names with their suffix and group flag, and the network card address of the node."""
    if len(packet) < 57 or struct.unpack_from("!H", packet)[0] != ident or not packet[2] & 0x80:
        raise ValueError("Unexpected NetBIOS answer.")
    _, offset = dnswire.read_name(packet, 12)
    kind, _, _, size = struct.unpack_from("!HHIH", packet, offset)
    data = packet[offset + 10:offset + 10 + size]
    if kind != 0x21 or not data or len(data) < 1 + data[0] * 18:
        raise ValueError("Truncated NetBIOS answer.")
    names = []
    for i in range(data[0]):
        entry = data[1 + 18 * i:19 + 18 * i]
        names.append((clean(entry[:15].decode("cp850", "replace").rstrip(" \0"), 15), entry[15],
                      bool(entry[16] & 0x80)))
    return names, parse_mac(data[1 + data[0] * 18:7 + data[0] * 18])


def netbios(ctx: Context, records: Iterable[HostRecord]) -> None:
    def work(record: HostRecord) -> None:
        ip = record.ip
        if ip is None or ip.version != 4 or ctx.is_local(ip):
            return
        ctx.permit(ip)
        ident = secrets.randbelow(1 << 16)
        with ctx.udp(ip, 137) as sock:
            sock.send(netbios_query(ident))
            try:
                names, mac = netbios_answer(sock.recv(2048), ident)
            except (TimeoutError, ConnectionError, ValueError, struct.error):
                return
        now = ctx.now()
        for name, suffix, group in names:
            role = _SUFFIXES.get((suffix, group))
            if suffix == 0x00 and not group:
                record.add("hostname", name, "netbios", "node status", score("hostname", "netbios", "node status"),
                           now)
            elif suffix == 0x00 and group:
                record.add("workgroup", name, "netbios", "node status", 75, now)
            elif role == "domain controllers":
                record.add("role", "domain-controller", "netbios", "node status", 80, now)
        if mac and record.mac is None:
            # Behind a router, this is the only way to learn the address of the card.
            record.add("nic.remote", mac, "netbios", "node status", 60, now)

    for record, _, error in bounded_map(work, list(records), ctx.options.workers, ctx.cancel, "RUX-nbns"):
        if isinstance(error, OSError):
            ctx.issues.error("NetBIOS", error)
        elif error is not None:
            ctx.logger.debug("NetBIOS %s: %s", record.ip, error)
