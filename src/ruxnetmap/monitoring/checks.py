"""One check of each kind. They send what `KINDS` announces, and nothing else."""
from __future__ import annotations

import ssl
import time
from collections.abc import Callable, Sequence
from datetime import UTC, datetime
from ipaddress import ip_address, ip_network

from ruxnetmap.core.i18n import Message
from ruxnetmap.core.mac import is_local
from ruxnetmap.core.model import IP, PortState
from ruxnetmap.core.text import clean, parse_iso
from ruxnetmap.diagnostics.bench import Bench, Ping
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, say
from ruxnetmap.discovery.services import _tls_context
from ruxnetmap.discovery.x509 import CertificateError, describe
from ruxnetmap.intel.oui import maker
from ruxnetmap.monitoring.model import Kind, Monitor, Result

ECHOES = 3
TLS_SECONDS, SLICE = 8.0, 1.0      # an old device needs seconds to answer, and a stop never waits for it
HEARD = frozenset({"reachable", "stale", "delay", "probe"})      # a permanent entry was written, not heard
LISTED = 100       # differences written in one alert


def reachability(bench: Bench, monitor: Monitor) -> Result:
    ip = bench.target(ip_address(monitor.target))
    found, limits = bench.ping(ip, ECHOES), monitor.limits
    if not found.received:
        return _silent(bench.towards(ip), ip, found, monitor)
    ms, lost = round(found.average, 2), round(found.loss)
    state, text = OK, say("{ip} answers in {ms} ms.", ip=ip, ms=ms)
    if limits.latency_ms and ms > limits.latency_ms:
        state, text = NOTICE, say("{ip} answers in {ms} ms. The limit is {limit} ms.", ip=ip, ms=ms,
                                  limit=f"{limits.latency_ms:g}")
    if limits.loss and lost >= limits.loss:
        state, text = NOTICE, say("{ip} loses {loss} % of the echo requests. The limit is {limit} %.", ip=ip,
                                  loss=lost, limit=limits.loss)
    return Result(state, text, ms, round(found.jitter, 2), lost, heard=True)


def _silent(bench: Bench, ip: IP, found: Ping, monitor: Monitor) -> Result:
    """Many devices ignore echo requests. On the local link, the address resolution still proves a presence."""
    if found.error and not found.sent:
        return Result(UNKNOWN, say("No echo request could be sent to {ip} ({error}).", ip=ip, error=found.error))
    link, limit = bench.interface, monitor.limits.loss
    if link is not None and link.mac and bench.on_link(ip) and not bench.is_local(ip) and bench.owners(ip):
        present = say("{ip} is present, and does not answer echo requests.", ip=ip)
        # Without a limit, the operator did not ask to hear about it.
        return Result(OK, present, heard=True) if not limit else Result(
            NOTICE, say("{ip} loses {loss} % of the echo requests. The limit is {limit} %.", ip=ip, loss=100,
                        limit=limit), loss=100, details=(present,), heard=True)
    if found.refused_by and found.refused_by != str(ip):
        return Result(FAILED, say("{router} reports that {ip} cannot be reached.", router=found.refused_by, ip=ip),
                      loss=100)
    never = () if monitor.worked_at else (say(
        "It has never answered this monitor. A device can ignore echo requests: watch one of its TCP services "
        "instead."),)
    return Result(FAILED, say("{ip} does not answer.", ip=ip), loss=100, details=never, heard=False)


def service(bench: Bench, monitor: Monitor) -> Result:
    ip = bench.target(ip_address(monitor.target))
    port_state, ms, error = bench.port(ip, monitor.port, attempts=1)
    where, limit = monitor.title, monitor.limits.latency_ms
    details = (say("Message of the system: {error}.", error=error.rstrip(".")),) if error else ()
    if port_state is PortState.OPEN:
        if limit and ms is not None and ms > limit:
            return Result(NOTICE, say("{target} accepts connections in {ms} ms. The limit is {limit} ms.",
                                      target=where, ms=ms, limit=f"{limit:g}"), ms, heard=True)
        return Result(OK, say("{target} accepts connections in {ms} ms.", target=where, ms=ms), ms, heard=True)
    if port_state is PortState.CLOSED:
        return Result(FAILED, say("{target} refuses connections. Nothing listens on this port.", target=where), ms,
                      heard=True)
    if port_state is PortState.UNKNOWN:
        return Result(UNKNOWN, say("This computer does not allow a connection to {target}.", target=where),
                      details=details)
    return Result(FAILED, say("{target} does not accept connections: nothing answers.", target=where),
                  details=details, heard=False)


def certificate(bench: Bench, monitor: Monitor, now: datetime | None = None) -> Result:
    ip, where = bench.target(ip_address(monitor.target)), monitor.name or monitor.title
    try:
        cert = describe(_presented(bench, ip, monitor))
    except (OSError, CertificateError) as exc:      # Every ssl.SSLError and TimeoutError is an OSError.
        text, heard = _unread(exc, where)
        return Result(UNKNOWN, text, details=(say(
            "Message of the system: {error}.", error=clean(exc, 160).rstrip(".")),), heard=heard)
    end, day = parse_iso(cert["not_after"]), cert["not_after"][:10]
    left = end - (now or datetime.now(UTC))
    if left.total_seconds() < 0:
        return Result(FAILED, say("The certificate of {name} expired on {date}.", name=where, date=day), heard=True)
    text = say("The certificate of {name} ends on {date}, in {days} days.", name=where, date=day, days=left.days)
    return Result(NOTICE if left.days < monitor.limits.days else OK, text, heard=True)


class Mute(TimeoutError):
    """The connection was accepted, and the TLS exchange never ends."""


def _presented(bench: Bench, ip: IP, monitor: Monitor) -> bytes:
    with bench.tcp(ip, monitor.port, 1.5) as raw:
        raw.settimeout(SLICE)
        with _tls_context().wrap_socket(raw, server_hostname=monitor.name or None,
                                        do_handshake_on_connect=False) as sock:
            deadline = time.monotonic() + TLS_SECONDS
            while True:
                try:
                    sock.do_handshake()
                    return sock.getpeercert(binary_form=True) or b""
                except TimeoutError as exc:       # The exchange continues where it stopped.
                    bench.cancel.check()
                    if time.monotonic() > deadline:
                        raise Mute(*exc.args) from exc


def _unread(exc: Exception, where: str) -> tuple[Message, bool]:
    """Why there is no certificate, and whether the device answered all the same."""
    if isinstance(exc, CertificateError):
        return say("The certificate of {name} cannot be read.", name=where), True
    if isinstance(exc, ConnectionRefusedError):
        return say("The certificate of {name} was not received: the port refuses connections.", name=where), True
    if isinstance(exc, Mute):
        return say("The certificate of {name} was not received: the port is open, and the TLS exchange does not "
                   "end.", name=where), True
    if isinstance(exc, ssl.SSLError):
        return say("The certificate of {name} was not received: the TLS exchange failed.", name=where), True
    if isinstance(exc, ConnectionError):
        return say("The certificate of {name} was not received: the other side closed the connection.",
                   name=where), True
    return say("The certificate of {name} was not received: nothing answers.", name=where), False


def inventory(bench: Bench, monitor: Monitor, hardware: tuple[dict[str, bool], dict[str, set[str]]]) -> Result:
    """Who is already in the neighbour table and not in the inventory. An absence proves nothing here."""
    net, (active, users) = ip_network(monitor.target), hardware
    if not active and not users:
        return Result(UNKNOWN, say("The inventory is empty, so nothing can be compared. Run a discovery first."))
    links = {i.index for i in bench.net.interfaces() if any(a.network.overlaps(net) for a in i.addresses
                                                            if a.version == net.version)}
    if not links:
        return Result(UNKNOWN, say("This computer is not connected to {network}. It only hears its own networks.",
                                   network=net))
    heard = {(n.ip, n.mac) for n in bench.net.neighbors() if n.interface in links and n.mac and n.state in HEARD
             and n.ip in net and bench.scope.permits(n.ip)}
    found: dict[str, Message] = {}
    for ip, mac in sorted(heard, key=lambda pair: (int(pair[0]), pair[1])):
        owners = users.get(str(ip))
        if mac not in active:
            if owners != set():      # An imported device can be known by its address only: nothing differs.
                found.setdefault(mac, _stranger(mac, ip))
        elif not active[mac]:
            found.setdefault(f"{mac} returned",
                             say("{ip} is used by {mac}, a device declared out of service.", ip=ip, mac=mac))
        elif ip.version == 4 and owners and mac not in owners:
            found[f"{mac} {ip}"] = say("{ip} is now used by {mac}. The inventory gives it to {other}.", ip=ip,
                                       mac=mac, other=", ".join(sorted(owners)))
    if not found:
        return Result(OK, say("Neighbours heard on {network}: {count}. The inventory knows all of them.",
                              network=net, count=len({mac for _ip, mac in heard})))
    text, details = summary(monitor.target, list(found.values()))
    return Result(NOTICE, text, details=details, subjects=found)


def summary(network: str, found: Sequence[Message], others: bool = False) -> tuple[Message, tuple[Message, ...]]:
    """One sentence for these differences, then their list. `others`: some were already reported."""
    if len(found) == 1:
        return found[0], ()
    text = say("{count} other neighbours of {network} differ from the inventory." if others else
               "{count} neighbours of {network} differ from the inventory.", count=len(found), network=network)
    rest = len(found) - LISTED
    return text, (*found[:LISTED], *([say("Not listed here: {count}.", count=rest)] if rest > 0 else ()))


def _stranger(mac: str, ip: IP) -> Message:
    if is_local(mac):
        return say("{ip} is used by {mac}, unknown to the inventory. No manufacturer assigned this address: many "
                   "phones and virtual machines choose their own.", ip=ip, mac=mac)
    known = maker(mac)
    if known is None or not (known.name or known.organisation):
        return say("{ip} is used by {mac}, unknown to the inventory.", ip=ip, mac=mac)
    return say("{ip} is used by {mac}, made by {vendor}, unknown to the inventory.", ip=ip, mac=mac,
               vendor=known.name or known.organisation)


CHECKS: dict[Kind, Callable[[Bench, Monitor], Result]] = {
    Kind.REACHABILITY: reachability, Kind.SERVICE: service, Kind.CERTIFICATE: certificate}
