"""Steps about one destination: its route, its ports and what its services say."""
from __future__ import annotations

import re
import socket
import ssl
from collections.abc import Callable, Iterator, Sequence
from copy import copy
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from functools import partial
from ipaddress import ip_address
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Device, Presence
from ruxnetmap.core.model import IP, HostRecord, PortState, ServiceFact
from ruxnetmap.core.text import clean, parse_iso
from ruxnetmap.diagnostics.bench import CONVERSATION_SECONDS, Bench, address
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Step, Verdict, say
from ruxnetmap.diagnostics.network import devices, hardware_of, listed, maker_name, ping_text, system_says
from ruxnetmap.discovery import path, services
from ruxnetmap.discovery.context import read_some
from ruxnetmap.discovery.x509 import covers
from ruxnetmap.history.changes import sentence

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

LOCAL_LATENCY_MS = 15.0
JITTER_MS = 20.0
PATIENCE = 8.0            # a web application can take several seconds to answer the first time
USUAL_PATH = 1280         # guaranteed on every path by IPv6 (RFC 8200), when IPv4 only promises 68 bytes (RFC 791)
MAX_ADDRESSES = 8

# Services that speak first, or answer any request of their protocol. Their silence is abnormal. The other ports
# often used by the web also carry protocols of their own: 8000 is the one of many cameras.
SPOKEN = frozenset({21, 22, 23, 25, 80, 110, 143, 443, 465, 587, 636, 853, 993, 995, 5900})
# Ports where the same service is often installed.
WEB = ((80, 8080, 8000, 8081, 8888), (443, 8443, 9443, 4443))      # in clear, then encrypted
SIBLINGS = (*WEB, (22, 2222, 2200), (3389, 3390), (21, 2121))


@dataclass(frozen=True, slots=True)
class Probe:
    """A public page made to answer this exact question. Without status, any page of this site is right."""
    host: str
    path: str = "/"
    status: int = 0
    text: str = ""


# Path

def route(bench: Bench, ip: IP) -> Step:
    step, found = partial(Step, "route", say("Route to {ip}", ip=ip)), bench.route(ip)
    if found is None:
        return step(FAILED, say("This computer has no route to {ip}.", ip=ip), [],
                    say("The gateway or a static route is missing."),
                    fix=say("Add the gateway, or the route to this network."))
    if bench.is_local(ip) or ip.is_loopback:
        return step(OK, say("{ip} is an address of this computer.", ip=ip))
    used = next((i for i in bench.net.interfaces() if i.index == found.interface), None)
    name, link = used.title if used else "-", bench.interface
    # A lookup can answer for one address only. The line of the table says which route was chosen.
    table = [r.network for r in bench.net.routes() if r.interface == found.interface
             and r.network.version == ip.version and ip in r.network]
    evidence = [say("Route used: {network} by {interface}.",
                    network=max(table, key=lambda n: n.prefixlen, default=found.network), interface=name)]
    data = {"gateway": str(found.gateway)} if found.gateway is not None else {}
    if link is not None and used is not None and used.index != link.index:
        if link.network_of(ip) is not None:
            return step(NOTICE, say("{ip} is on the network of {interface}, but the traffic leaves by {other}.",
                                    ip=ip, interface=link.title, other=name), evidence,
                        say("A VPN or another network card takes this destination."),
                        fix=say("Disconnect the VPN, or correct the metric of the route."), data=data)
        return step(OK, say("The traffic to {ip} leaves by {interface}, a VPN or a tunnel.", ip=ip, interface=name)
                    if used.kind == "tunnel" else say("The traffic to {ip} leaves by {interface}.", ip=ip,
                                                      interface=name), evidence, data=data)
    if found.gateway is None:
        return step(OK, say("{ip} is on the network of this computer.", ip=ip), evidence)
    return step(OK, say("{ip} is reached by the gateway {gateway}.", ip=ip, gateway=found.gateway), evidence,
                data=data)


def echo(bench: Bench, ip: IP, count: int = 4) -> Step:
    step, found = partial(Step, "echo", say("Echo of {ip}", ip=ip)), bench.ping(ip, count)
    evidence, data = [ping_text(found)], {"ping": found.data()}
    following = say("Test a TCP port that this device should offer.")
    if not found.received and found.expired_at:
        return step(FAILED, say("The requests to {ip} turn in circles until {router} discards them.", ip=ip,
                                router=found.expired_at), evidence,
                    say("Two routers send this destination to each other: a route is missing or wrong."), following,
                    say("Compare the routes of the routers on the way."), data)
    if not found.received and (found.error or not found.refused_by):
        return step(UNKNOWN, say("{ip} does not answer echo requests.", ip=ip) if found.sent else
                    say("This computer cannot send echo requests."), evidence,
                    say("The device is off, or a firewall ignores these requests. This alone proves nothing.")
                    if found.sent else
                    say("The system reserves them to some users, or its network card has just changed."), following,
                    data=data)
    if not found.received:
        router = address(found.refused_by)
        if router is None or router == ip or bench.is_local(router):
            return step(FAILED, say("An error message says that {ip} cannot be reached.", ip=ip), evidence,
                        say("Nobody has this address on its network, or a firewall refuses the requests."),
                        following, data=data)
        return step(FAILED, say("{router} reports that {ip} cannot be reached.", router=router, ip=ip), evidence,
                    say("A filtering rule of this router rejects the traffic, or it has no route to this network."),
                    following, say("Check the filtering rules and the routes of this router."), data)
    if found.loss:
        return step(NOTICE, say("{loss} % of the packets are lost.", loss=round(found.loss)), evidence,
                    say("A link is saturated or disturbed on the way."),
                    say("Compare with the loss measured to the gateway."), data=data)
    return step(OK, say("{ip} answers in {average} ms.", ip=ip, average=round(found.average, 1)), evidence,
                data=data)


def latency(bench: Bench, ip: IP, count: int = 20,
            progress: Callable[[int, float | None], None] | None = None) -> Step:
    """Regularity of the answers, with the values usual on a local network as reference."""
    step, found = partial(Step, "latency", say("Latency to {ip}", ip=ip)), bench.ping(ip, count, progress=progress)
    evidence, data = [ping_text(found)], {"ping": found.data()}
    if not found.received:
        return step(UNKNOWN, say("{ip} does not answer echo requests.", ip=ip) if found.sent else
                    say("This computer cannot send echo requests."), evidence, data=data)
    evidence.append(say("Slowest answer: {ms} ms.", ms=round(max(found.received), 1)))
    compare = say("Compare with the loss measured to the gateway. A router can also limit its own answers.")
    if found.loss:
        # One lost request among twenty is frequent on a radio link.
        return step(FAILED if found.loss >= 10 else NOTICE,
                    say("{loss} % of the packets are lost.", loss=round(found.loss)), evidence,
                    say("A link is saturated or disturbed: Wi-Fi, damaged cable or full connection."), compare,
                    data=data)
    way = bench.towards(ip)
    beside = way.interface is not None and way.interface.kind != "tunnel" and way.on_link(ip)
    if beside and found.average > LOCAL_LATENCY_MS:
        return step(NOTICE, say("The answers take {ms} ms on the local network.", ms=round(found.average, 1)),
                    evidence, say("A wired network answers in about one millisecond. A slow answer shows a weak "
                                  "Wi-Fi or a busy device."),
                    fix=say("Test with a cable, close to the router."), data=data)
    if found.jitter > max(JITTER_MS, found.average / 2):
        return step(NOTICE, say("The latency is irregular: {ms} ms of jitter.", ms=round(found.jitter, 1)),
                    evidence, say("Voice, video and remote sessions suffer from this variation. The line is often "
                                  "busy."),
                    say("Repeat the measurement when nobody uses the connection."), data=data)
    return step(OK, say("The answers are regular: {ms} ms on average.", ms=round(found.average, 1)), evidence,
                data=data)


def trace(bench: Bench, ip: IP) -> Step:
    step = partial(Step, "path", say("Path to {ip}", ip=ip))
    try:
        hops = path.trace(bench.towards(ip), ip, attempts=1)
    except OSError as exc:
        return step(UNKNOWN, say("This computer cannot send echo requests."), [system_says(exc.strerror or exc)])
    evidence = [say("{ttl}. {ip}, {ms} ms", ttl=h.ttl, ip=h.ip, ms=round(h.rtt_ms or 0, 1)) if h.ip else
                say("{ttl}. no answer", ttl=h.ttl) for h in hops]
    data = {"hops": [{"ttl": h.ttl, "ip": h.ip, "ms": h.rtt_ms} for h in hops]}
    if not hops:
        return step(UNKNOWN, say("No router answered on the way."), evidence, data=data)
    if hops[-1].ip == str(ip):
        return step(OK, say("The path to {ip} is complete.", ip=ip), evidence, data=data)
    if circle := _circle([h.ip for h in hops if h.ip]):
        return step(FAILED, say("The packets turn in circles between {routers}.", routers=listed(circle)), evidence,
                    say("Each router sends this destination to the other: a route is missing or wrong."),
                    fix=say("Compare the routes of these routers."), data=data)
    if len(hops) >= path.MAX_HOPS:
        return step(UNKNOWN, say("The search stopped after {count} routers, before the destination.",
                                 count=len(hops)), evidence, say("The path is longer than this check."), data=data)
    return step(NOTICE, say("The last router that answers is {ip}.", ip=hops[-1].ip), evidence,
                say("The traffic stops after this router, or the next ones do not answer these requests."),
                fix=say("Check the routes and the filtering rules of this router."), data=data)


def _circle(routers: list[str]) -> list[str]:
    """The routers between two passages by the same one. A second passage alone can come from a shared load."""
    way = [r for r, before in zip(routers, ["", *routers], strict=False) if r != before]
    again = next((r for r in way if way.count(r) > 2), None)
    if again is None:
        return []
    start = way.index(again)
    return way[start:way.index(again, start + 1)]


def mtu(bench: Bench, ip: IP) -> Step:
    step, bench = partial(Step, "mtu", say("Packet size to {ip}", ip=ip)), bench.towards(ip)
    near = bench.on_link(ip)
    own = bench.interface.mtu if bench.interface and bench.interface.mtu else 1500
    link = min(own, 9000 if near else 1500)
    try:
        found, announced = bench.path_mtu(ip, link)
    except OSError as exc:
        return step(UNKNOWN, say("This computer cannot send echo requests."), [system_says(exc.strerror or exc)])
    data = {"link": own, "tested": link, "path": found}
    if found is None:
        return step(UNKNOWN, say("{ip} does not answer to echo requests of variable size.", ip=ip), data=data)
    evidence = [say("Interface: {link} bytes. Path: {path} bytes.", link=own, path=found)]
    if link < own:
        evidence.append(say("The sizes above {limit} bytes were not tested.", limit=link))
    if found == link:
        return step(OK, say("Packets of {size} bytes cross the path.", size=found), evidence, data=data)
    if announced:
        return step(OK, say("The path accepts {size} bytes and announces it correctly.", size=found), evidence,
                    data=data)
    if found < USUAL_PATH:
        return step(UNKNOWN, say("{ip} only answers echo requests of {size} bytes or less.", ip=ip, size=found),
                    evidence, say("The device or a firewall limits the size of these requests, or the path is "
                                  "really that narrow and no router says it."),
                    say("Transfer a large file with this device. If it stays blocked, the path is the cause."),
                    data=data)
    result = say("Packets larger than {size} bytes disappear without a message.", size=found)
    if near:
        return step(FAILED, result, evidence,
                    say("This computer sends larger frames than the device or a switch accepts."),
                    fix=say("Give the same MTU to every device of this network."), data=data)
    return step(FAILED, result, evidence,
                say("Small exchanges work, large transfers and some web pages stay blocked. A tunnel or a VPN "
                    "reduces the size, and a firewall hides the ICMP messages."),
                fix=say('Allow the ICMP message "fragmentation needed", or limit the TCP segment size on the '
                        "router."), data=data)


# Ports and services

def _holder(ws: Workspace | None, ip: IP) -> Device | None:
    """The device that uses this address now, according to the inventory."""
    return next((d for d in devices(ws, ip) if str(ip) in d.ips), None)


# Hypothesis and possible fix when the connection does not even leave.
_HERE = (say("Its firewall or a security program blocks this connection, or its network card has just changed."),
         say("Check the security settings of this computer, then its cable and its address."))


def port(bench: Bench, ip: IP, number: int, ws: Workspace | None = None) -> Step:
    step = partial(Step, "port", say("TCP port {port} of {ip}", port=number, ip=ip))
    state, ms, error = bench.port(ip, number)
    data: dict[str, Any] = {"port": number, "state": str(state), "ms": ms}
    evidence = [say("Answer in {ms} ms.", ms=round(ms, 1)) if ms is not None else system_says(error) if error else
                say("Two connection attempts stayed without answer.")]
    holder = _holder(ws, ip)
    if holder and (known := holder.service(f"tcp/{number}")) and known.state is PortState.OPEN:
        evidence.append(say("Inventory: {service}, last seen open on {date}.",
                            service=known.software or known.label, date=known.last_seen[:10]))
    if state is PortState.OPEN:
        return step(OK, say("The port {port} accepts connections.", port=number), evidence, data=data)
    if state is PortState.CLOSED:
        return step(FAILED, say("The device refuses the connection on the port {port}.", port=number), evidence,
                    say("Nothing listens on this port: the service is stopped, uses another port, or only listens "
                        "on the device itself. Some firewalls also refuse in this way."),
                    say('On the device, list the listening ports with "ss -ltnp" on Linux or '
                        '"Get-NetTCPConnection -State Listen" on Windows.'),
                    say("Start the service, or make it listen on the network address."), data)
    if state is PortState.UNKNOWN:
        return step(FAILED, say("This computer itself prevents the connection to the port {port}.", port=number),
                    evidence, _HERE[0], fix=_HERE[1], data=data)
    near = bench.towards(ip).on_link(ip)
    following = None if near else say("Try from a computer of the same network as the device.")
    allow = say("Allow this port from this network in the firewall.")
    if error:
        return step(FAILED, say("The port {port} cannot be reached.", port=number), evidence,
                    say("The firewall of the device rejects the connection, or nobody uses this address.") if near
                    else say("A router or a firewall rejects the connection, or the device left its network."),
                    following, allow, data)
    if ip not in bench.heard:
        why = say("Nobody uses this address now, or a firewall ignores the connection.")
    elif near:
        why = say("The firewall of the device ignores the connection.")
    else:
        why = say("A firewall ignores the connection, on the device or on the way.")
    return step(FAILED, say("The port {port} does not answer.", port=number), evidence, why, following, allow, data)


def moved(bench: Bench, ip: IP, number: int, ws: Workspace | None = None) -> Step | None:
    """Look for the service behind the ports where the inventory saw it, or where it is often installed."""
    holder = _holder(ws, ip)
    before = holder.service(f"tcp/{number}") if holder else None
    name = before.name if before else services.usual_name(number)
    same = [s for s in (holder.open_services if holder else ()) if s.proto == "tcp" and name and s.name == name]
    ports = [s.port for s in same]
    ports += [p for group in SIBLINGS if number in group for p in group]
    if any(number in group for group in WEB):
        ports += [p for group in WEB for p in group[:2]]      # A site can gain or lose its encryption.
    ports = [p for p in dict.fromkeys(ports) if p != number][:6]
    if not ports:
        return None
    step = partial(Step, "moved", say("Search for the service on other ports"))
    opened = [p for p, state in bench.ports(ip, ports).items() if state is PortState.OPEN]
    evidence = [say("Ports tested: {ports}.", ports=listed(ports))]
    if not opened:
        return step(UNKNOWN, say("The service is not on its other usual ports either."), evidence)
    for p in opened[:3]:
        fact = service(bench, ip, p)[1]
        if fact.score >= 55:
            evidence.append(say("Port {port}: {service}.", port=p,
                                service=" ".join(x for x in (fact.name, fact.product, fact.version) if x)))
    return step(NOTICE, say("The device accepts connections on other ports: {ports}.", ports=listed(opened)),
                evidence, say("The service moved to this port, or this is the right one."),
                say("Test the application again with this port."), data={"ports": opened})


def every_address(bench: Bench, name: str, ips: Sequence[IP], number: int) -> Step:
    """A name can have several addresses, and each program chooses one of them."""
    step = partial(Step, "addresses", say("Other addresses of {name}", name=name))
    states = {ip: bench.port(ip, number, attempts=1)[0] for ip in ips[:MAX_ADDRESSES]}
    evidence = [say("{ip}: {state}.", ip=ip, state=Message(s.label)) for ip, s in states.items()]
    if len(ips) > MAX_ADDRESSES:
        evidence.append(say("Only {limit} of the {count} addresses were tested.", limit=MAX_ADDRESSES,
                            count=len(ips)))
    if dead := [ip for ip, state in states.items() if state is not PortState.OPEN]:
        return step(NOTICE, say("{name} also designates {ips}, where the port {port} is not open.", name=name,
                                ips=listed(dead), port=number), evidence,
                    say("The programs that choose this address wait or fail, so the problem comes and goes."),
                    fix=say("Repair the service at this address, or remove it from the DNS records."))
    return step(OK, say("The port {port} is also open at the other addresses of {name}.", port=number, name=name),
                evidence)


def ports(bench: Bench, ip: IP, numbers: list[int], ws: Workspace | None = None) -> Step:
    """Whether at least one service answers. The silence of a port that was open is a problem."""
    step, states = partial(Step, "ports", say("Services of {ip}", ip=ip)), bench.ports(ip, numbers)
    holder = _holder(ws, ip)
    known = [n for n in numbers if holder and (s := holder.service(f"tcp/{n}")) and s.state is PortState.OPEN]
    evidence = [say("Port {port}: {state}.", port=n, state=Message(s.label)) for n, s in states.items()]
    data = {"ports": {str(n): str(s) for n, s in states.items()}}
    opened = [n for n, s in states.items() if s is PortState.OPEN]
    lost = [n for n in known if n not in opened]
    if opened and not lost:
        return step(OK, say("The device accepts connections. Open ports: {ports}.", ports=listed(opened)), evidence,
                    data=data)
    if opened:
        return step(NOTICE, say("The device answers, but ports seen open before are closed or silent: {ports}.",
                                ports=listed(lost)), evidence,
                    say("These services are stopped, use other ports, or a firewall now blocks them."),
                    say("Test one of these ports to know whether it is refused or ignored."), data=data)
    if PortState.CLOSED in states.values():
        return step(FAILED if known else NOTICE,
                    say("The device answers, but none of the tested services is open."), evidence,
                    say("Its services are stopped or use other ports, or a firewall refuses in its place."),
                    say("Test the port of the service you expect."), data=data)
    if set(states.values()) == {PortState.UNKNOWN}:
        return step(FAILED, say("This computer itself prevents these connections."), evidence, _HERE[0], None,
                    _HERE[1], data)
    return step(FAILED, say("The device does not answer on any tested port."), evidence,
                say("The device is there, so a firewall ignores this computer.") if ip in bench.heard else
                say("The device is off, or a firewall blocks this computer."),
                say("Check the device itself, then the rules of the firewall."), data=data)


def service(bench: Bench, ip: IP, number: int, name: str = "") -> tuple[Step, ServiceFact]:
    """Read what the service says, without any credentials."""
    step = partial(Step, "service", say("Answer of the service"))
    fact = ServiceFact("tcp", number, PortState.OPEN, "native", "usual port", 25, bench.now(),
                       name=services.usual_name(number))
    record = HostRecord(ip, None, "up", seen_at=bench.now())
    if name:
        record.add("hostname", name, "operator", "given", 100)
    if number in services.HTTP_PORTS | services.TLS_PORTS:
        try:
            services.examine(bench.patient(PATIENCE), record, fact)
        except (OSError, ValueError) as exc:
            bench.logger.debug("%s:%d %s", ip, number, clean(exc, 160))      # another protocol is tried below
    if fact.score < 55:
        services.question(bench, record, fact)
    status, banner = fact.details.get("http_status"), fact.details.get("banner")
    data = {"name": fact.name if fact.score >= 55 else "", "http_status": status}
    evidence = [say("Protocol: {name}. Software: {software}.", name=fact.name or "TLS",
                    software=" ".join(p for p in (fact.product, fact.version) if p) or say("not announced"))
                ] if fact.score >= 55 else []
    if banner:
        evidence.append(say("Banner: {text}", text=banner))
    if status:
        evidence.append(say("HTTP status {status}. Title: {title}", status=status,
                            title=fact.details.get("http_title") or "-"))
    if fact.details.get("http_redirect"):
        evidence.append(say("Redirection to {address}.", address=fact.details["http_redirect"]))
    evidence += _cut(bench)
    if status and status >= 500:
        return step(FAILED, say("The web server answers with the error {status}.", status=status), evidence,
                    say("The web server works, the application behind it does not."),
                    fix=say("Read the log of the application and check its database."), data=data), fact
    if status and status >= 400 and status != 401:      # A request for a login is a normal answer.
        return step(NOTICE, say("The web server refuses its first page, with the status {status}.", status=status),
                    evidence, say("The application is under another path, or expects another name or a client "
                                  "certificate."),
                    say("Open the complete address of the application with a browser."), data=data), fact
    if fact.score >= 55:
        return step(OK, say("The service answers as {name}.", name=fact.name or "TLS"), evidence, data=data), fact
    if number in services.FRAGILE_PORTS:
        return _untouched(step, number), fact
    if number in services.TLS_PORTS and (reason := _refusal(bench, ip, number, name)[1]):
        return step(UNKNOWN, say("The service speaks TLS and refuses this connection."),
                    [say("Message received: {reason}.", reason=reason)],
                    say("It asks for a client certificate, expects another name, or only accepts old versions."),
                    data=data), fact
    if number in SPOKEN and not banner:
        return step(FAILED, say("The connection is accepted, then the service stays silent."), evidence,
                    say("The program is blocked or overloaded: the system accepts the connections in its place."),
                    fix=say("Read the log of the service on the device, then restart it."), data=data), fact
    if fact.name:
        evidence.append(say("This port is usually the one of {name}.", name=fact.name))
    return step(UNKNOWN, say("The port is open, but nothing identifies the service."), evidence,
                say("Many services wait for a request of their own protocol before they answer."), data=data), fact


def _untouched(step: Callable[..., Step], number: int) -> Step:
    return step(UNKNOWN, say("The port {port} is open. Nothing was sent to it on purpose.", port=number),
                [say("This port is usually the one of {name}.", name=services.usual_name(number))]
                if services.usual_name(number) else [],
                say("A printer would print an unknown request, and an old controller could stop."),
                say("Test the device with its own software, for example with the test page of a printer."))


def _cut(bench: Bench) -> list[Message]:
    """The limit of a conversation, when one of the last ones reached it."""
    if not bench.cut.is_set():
        return []
    bench.cut.clear()
    return [say("The service did not end its answer. The reading was stopped after {seconds} seconds.",
                seconds=round(CONVERSATION_SECONDS))]


# Certificates

# Dialogue that starts the encryption on the ports that begin in clear: what to read, then what to send.
# RFC 3207, 2595, 4217 and 4511, then the PostgreSQL and the remote desktop protocols.
_MAIL = ((rb"^220 ", b"EHLO rux-netmap\r\n"), (rb"^250 ", b"STARTTLS\r\n"), (rb"^220 ", b""))
UPGRADES: dict[int, tuple[tuple[bytes, bytes], ...]] = {
    25: _MAIL, 587: _MAIL,
    21: ((rb"^220 ", b"AUTH TLS\r\n"), (rb"^234", b"")),
    110: ((rb"^\+OK", b"STLS\r\n"), (rb"^\+OK", b"")),
    143: ((rb"^\* OK", b"a STARTTLS\r\n"), (rb"^a OK", b"")),
    389: ((b"", b"\x30\x1d\x02\x01\x01\x77\x18\x80\x161.3.6.1.4.1.1466.20037"), (rb"\x0a\x01\x00", b"")),
    3389: ((b"", bytes.fromhex("030000130ee000000000000100080003000000")), (rb"^\x03\x00.{9}\x02", b"")),
    5432: ((b"", b"\x00\x00\x00\x08\x04\xd2\x16\x2f"), (rb"^S", b"")),
}


class NoEncryption(ConnectionError):
    """The service does not accept to start the encryption."""


def _upgrade(number: int, sock: socket.socket) -> None:
    for wanted, answer in UPGRADES[number]:
        data = b""
        while wanted and not re.search(wanted, data, re.M | re.S):
            more = read_some(sock, 4096)
            if not more or len(data) > 32_768:
                raise NoEncryption(clean(data, 160) if re.fullmatch(rb"[\t\r\n -~]+", data) else "")
            data += more
        if answer:
            sock.sendall(answer)


def _refusal(bench: Bench, ip: IP, number: int, name: str) -> tuple[str, str]:
    """How a handshake fails: "alert" and its reason, "silence", "cut", or nothing for another protocol."""
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname, context.verify_mode = False, ssl.CERT_NONE
    try:
        with bench.tcp(ip, number, 3.0) as raw, context.wrap_socket(raw, server_hostname=name or None) as sock:
            read_some(sock, 1)      # With TLS 1.3, the refusal of a client arrives after the handshake.
    except TimeoutError:
        return "silence", ""
    except (ssl.SSLEOFError, ssl.SSLZeroReturnError, ConnectionError):
        return "cut", ""
    except ssl.SSLError as exc:
        reason = (exc.reason or "").replace("_", " ").lower()
        if "alert" in reason or "unrecognized name" in reason or "unsupported protocol" in reason:
            return "alert", reason
    except (OSError, ValueError):
        pass      # Not a TLS service, as the caller already knows.
    return "", ""


def certificate(bench: Bench, ip: IP, number: int, name: str, facts: dict[str, Any] | None = None,
                days: int = 30) -> Step:
    """`facts` avoids a second reading. `days` is the notice wanted before the expiry."""
    step = partial(Step, "certificate", say("Certificate of {name}, port {port}", name=name or ip, port=number))
    evidence: list[Message] = []
    if number in services.FRAGILE_PORTS:
        return _untouched(step, number)
    if facts is None and number in UPGRADES:
        bench = copy(bench)
        bench.opening = partial(_upgrade, number)
        evidence.append(say("This kind of service begins in clear, then starts the encryption on request."))
    try:
        facts = facts or services.tls_facts(bench, ip, number, name)
    except NoEncryption as exc:
        evidence += _cut(bench)
        if str(exc):
            evidence.append(say("Answer of the service: {text}", text=str(exc)))
        return step(NOTICE, say("The service does not offer encryption on this port."), evidence,
                    say("The encryption is disabled in its settings, or no certificate is installed."),
                    fix=say("Enable TLS in the settings of the service."))
    except OSError as exc:
        return step(FAILED, say("The connection to the port {port} failed.", port=number),
                    [system_says(exc.strerror or exc)], following=say("Check first that the port is open."))
    evidence += _cut(bench)
    if facts is None:
        how, reason = _refusal(bench, ip, number, name)
        by_name = None if name else say("Repeat this check with the name of the site in place of its address.")
        check = say("Check the port number and the TLS settings of the service.")
        if how == "alert":
            return step(FAILED, say("The service speaks TLS and refuses this connection."),
                        [*evidence, say("Message received: {reason}.", reason=reason)],
                        say("It asks for a client certificate, expects another name, or only accepts old "
                            "versions."), by_name)
        if how == "cut":
            return step(FAILED, say("The connection is closed as soon as the encryption starts."), evidence,
                        say("The service expects another protocol or the name of a site, or a firewall on the way "
                            "refuses the encrypted connections."), by_name, check)
        if how == "silence":
            return step(FAILED, say("The service does not answer the request for encryption."), evidence,
                        say("It expects another protocol on this port, or it is blocked or overloaded."), fix=check)
        return step(FAILED, say("This port does not speak TLS."), evidence,
                    say("The service is not encrypted, or starts its encryption in its own way."), fix=check)
    if not (cert := facts.get("certificate")):
        return step(UNKNOWN, say("The certificate could not be read."), evidence)
    versions, trust = facts.get("versions") or [], facts.get("trust")
    evidence += [say("Subject {subject}, issued by {issuer}.", subject=cert.get("subject") or "-",
                     issuer=cert.get("issuer") or "-"),
                 say("Names: {names}.", names=listed(cert.get("names") or ())),
                 say("Valid from {start} to {end}. Today is {today}.", start=str(cert.get("not_before"))[:10],
                     end=str(cert.get("not_after"))[:10], today=f"{datetime.now(UTC):%Y-%m-%d}"),
                 say("Versions accepted: {versions}.", versions=listed(versions))]
    if trust and trust != "trusted":
        evidence.append(say("Check of the chain: {reason}.", reason=trust))
    problems = list(_certificate_problems(cert, versions, trust or "", name, ip, days))
    data = {"certificate": cert, "trust": trust}
    if not problems:
        return step(OK, say("The certificate is valid for {name}.", name=name or ip), evidence, data=data)
    verdict, result, why, fix = min(problems, key=lambda p: p[0] is not FAILED)
    evidence += [say("Another problem: {result}", result=p[1]) for p in problems if p[1] is not result]
    return step(verdict, result, evidence, why, fix=fix, data=data)


OBSOLETE = ("md5WithRSAEncryption", "sha1WithRSAEncryption", "ecdsa-with-SHA1", "dsa-with-SHA1")
# Messages of OpenSSL that concern the chain. The other ones speak about the certificate itself.
_ISSUER = re.compile(r"self.signed|issuer|first certificate|not trusted|expired", re.I)


Problem = tuple[Verdict, Message, Message | None, Message]


def _certificate_problems(cert: dict[str, Any], versions: list[str], trust: str, name: str, ip: IP,
                          days: int) -> Iterator[Problem]:
    now, names = datetime.now(UTC), cert.get("names") or []
    start, end = (parse_iso(cert[k]) if cert.get(k) else None for k in ("not_before", "not_after"))
    expired, early = end is not None and end < now, start is not None and start > now
    if expired:
        yield (FAILED, say("The certificate expired on {date}.", date=str(cert["not_after"])[:10]),
               say("The automatic renewal failed, nobody renewed it, or the clock of this computer is wrong."),
               say("Renew the certificate, then reload the service."))
    if early:
        yield (FAILED, say("The certificate is not valid yet."),
               say("The clock of this computer or of the server is wrong."),
               say("Synchronise the clocks with a time server."))
    if name and not covers(cert, name):
        yield (FAILED, say("The certificate was not issued for {name}.", name=name),
               say("Another site answers at this address, or the name was forgotten in the certificate."),
               say("Use one of the names of the certificate, or issue one that contains {name}.", name=name))
    elif not name and str(ip) not in names:
        yield (NOTICE, say("The certificate does not contain the address {ip}.", ip=ip),
               say("A browser refuses it when somebody types the address in place of a name."),
               say("Use one of the names of the certificate, or issue one that contains {name}.", name=ip))
    elif not names:
        yield (NOTICE, say("The certificate only has a common name, that the browsers ignore."), None,
               say("Issue a certificate that contains {name} in its alternative names.", name=name))
    if versions and not {"TLSv1.2", "TLSv1.3"} & set(versions):
        yield (FAILED, say("The service only accepts obsolete versions of TLS."),
               say("Its software or its settings are old. The current browsers refuse these versions."),
               say("Enable TLS 1.2 or 1.3 on the service, or update it."))
    # A message about the dates only repeats what was already said.
    dated = (expired and "expired" in trust) or (early and "not yet valid" in trust)
    if trust not in ("trusted", "not verified", "") and not dated:
        yield _distrust(cert, trust)
    if cert.get("signature") in OBSOLETE or (cert.get("key") == "RSA" and 0 < cert.get("bits", 0) < 2048):
        yield (NOTICE, say("The certificate uses an obsolete algorithm: {key} {bits} bits, {signature}.",
                           key=cert.get("key") or "-", bits=cert.get("bits") or "-",
                           signature=cert.get("signature") or "-"),
               say("The current browsers and systems refuse it."),
               say("Issue a new certificate with SHA-256 and a key of 2048 bits or more."))
    if end is not None and now <= end <= now + timedelta(days=days):
        yield (NOTICE, say("The certificate expires on {date}.", date=str(cert["not_after"])[:10]), None,
               say("Prepare its renewal."))


def _distrust(cert: dict[str, Any], trust: str) -> Problem:
    """What the message of the certificate store means."""
    if not _ISSUER.search(trust):
        return (NOTICE, say("This computer refuses the certificate: {reason}.", reason=trust),
                say("Its key, its algorithm or its purpose does not fit the rules of this computer."),
                say("Issue a new certificate for this service."))
    fix = say("Install the authority on the computers that need it, or complete the chain on the server.")
    if cert.get("self_signed"):
        why = say("The device signed the certificate itself.")
        fix = say("Install a certificate of your own authority on the device, or accept this one on the computers "
                  "that need it, after a check of its fingerprint.")
    elif "expired" in trust:
        why = say("A certificate of the chain has expired.")
    else:
        why = say("An intermediate certificate is missing on the server, or the authority is internal: a company, "
                  "or a proxy or an antivirus that inspects the traffic.")
    return NOTICE, say("This computer does not trust the issuer of the certificate."), why, fix


# What the inventory remembers

def memory(ws: Workspace | None, ip: IP | None, name: str = "") -> Step | None:
    found = devices(ws, ip, name)
    if ws is None or not found:
        return None
    step, device = partial(Step, "memory", say("What the inventory knows")), found[0]
    evidence = [say("{name}: {addresses}, last seen on {date} UTC.", name=device.title,
                    addresses=listed(device.ips), date=device.last_seen[:16].replace("T", " "))]
    if macs := device.macs:
        evidence.append(say("Hardware address {mac}, {vendor}.", mac=macs[0],
                            vendor=device.get("nic.vendor") or maker_name(macs[0])))
    if device.open_services:
        evidence.append(say("Open ports at the last scan: {ports}.",
                            ports=listed((s.key for s in device.open_services), 12)))
    evidence += [say("{date}: {change}", date=c.at[:10], change=sentence(c.kind, c.subject, c.before, c.after))
                 for c in ws.inventory.changes(device_id=device.id, limit=3)]
    data = {"device": device.id}
    if ip is not None and str(ip) not in device.ips:
        former = any(a.ip == str(ip) for a in device.addresses)
        return step(NOTICE, say("{name} no longer uses {ip}.", name=device.title, ip=ip) if former else
                    say("The inventory knows {name} at another address.", name=device.title), evidence,
                    say("The device changed its address.") if former else
                    say("The record of the DNS server is old, or the device changed its address."),
                    say("Test its current address: {ip}.", ip=device.ip or "-"), data=data)
    if device.presence is not Presence.OBSERVED:
        return step(NOTICE, say("{name} was not observed during the last scan.", name=device.title), evidence,
                    data=data)
    return step(OK, say("{name} was observed during the last scan.", name=device.title), evidence, data=data)


def elsewhere(bench: Bench, ws: Workspace | None, ip: IP, name: str = "") -> Step | None:
    """Look for a known device under another address, without scanning anything."""
    macs = {m for d in devices(ws, ip, name)[:1] for m in d.macs}
    if not macs:
        return None
    step = partial(Step, "elsewhere", say("Search for the device under another address"))
    evidence = [say("Hardware address searched: {macs}.", macs=listed(sorted(macs)))]
    # The table can be hours old. The address is asked again when the perimeter allows it.
    seen = sorted({n.ip for n in bench.net.neighbors() if n.mac in macs and n.ip != ip and not n.ip.is_link_local
                   and n.state != "failed"}, key=lambda a: (a.version, int(a)))
    now = [a for a in seen if bench.permits(a) and bench.on_link(a)
           and macs & set(hardware_of(bench, bench.target(a))[0])]
    if now:
        return step(NOTICE, say("The device now uses {ip}.", ip=listed(now)), evidence,
                    say("The DHCP server gave it another address, or somebody changed it."),
                    fix=say("Reserve an address for this device on the DHCP server, or use its name."),
                    data={"addresses": list(map(str, now))})
    if seen:
        return step(NOTICE, say("This computer recently saw the device at {ip}.", ip=listed(seen)), evidence,
                    say("The DHCP server gave it another address, or somebody changed it."),
                    say("Test this address."), data={"addresses": list(map(str, seen))})
    return step(UNKNOWN, say("This computer has not seen the device under another address recently."), evidence,
                following=say("Run a quick discovery of the network, then search for this hardware address."))


# This computer as a server

def listening(bench: Bench, number: int) -> Step:
    """Compare the loopback address with the addresses of the network."""
    step = partial(Step, "listening", say("Port {port} of this computer", port=number))
    inside: list[IP] = [ip for ip in bench.own if ip.is_loopback] or [ip_address("127.0.0.1")]
    outside = sorted((ip for ip in bench.own if not ip.is_loopback and not ip.is_link_local),
                     key=lambda a: (a.version, int(a)))
    bench.allowed.addresses |= {*inside, *outside}
    states = {ip: bench.port(ip, number, attempts=1)[0] for ip in (*inside, *outside)}
    evidence = [say("{ip}: {state}.", ip=ip, state=Message(s.label)) for ip, s in states.items()]
    reached = [ip for ip in outside if states[ip] is PortState.OPEN]
    if reached:
        return step(OK, say("The service accepts connections on {addresses}.", addresses=listed(reached)), evidence,
                    following=say("If other devices cannot connect, check the firewall of this computer."))
    if PortState.OPEN in states.values():
        return step(FAILED, say("The service only accepts the connections of this computer."), evidence,
                    say("It listens on the loopback address, that no other device can reach."),
                    fix=say("Make the service listen on the address of the network, then allow its port in the "
                            "firewall of this computer."))
    return step(FAILED, say("Nothing listens on the port {port}.", port=number), evidence,
                say("The service is stopped or uses another port."), fix=say("Start the service."))


# Internet

def web_check(bench: Bench, ip: IP, probe: Probe, others: Sequence[IP] = (), proxy: int = 0) -> Step:
    """The page that the operating system itself uses to know whether it is online.

    `others` has an address of the other version of IP. `proxy` is the port of the proxy at `ip`.
    """
    step, evidence = partial(Step, "internet", say("Access to the Internet")), []
    page, reached, refused, replaced = f"http://{probe.host}{probe.path}", 0, 0, False
    for way in (ip, *others):
        try:
            with bench.tcp(way, proxy or 80, 5.0) as sock:
                status, headers, body = services.http_get(sock, probe.host, page if proxy else probe.path, 4096)
        except (OSError, ValueError) as exc:
            evidence.append(say("{ip}: no page ({error}).", ip=way,
                                error=getattr(exc, "strerror", None) or str(exc).rstrip(".")))
            continue
        evidence.append(say("{ip}: {page} gives the status {status}.", ip=way, page=page, status=status))
        location = headers.get("location", "")
        if location:
            evidence.append(say("Redirection to {address}.", address=location))
        if proxy and status == 407:
            return step(UNKNOWN, say("The proxy asks for an identification, so this check stops here."), evidence,
                        following=say("Open a web page with a browser, which can identify itself."))
        if proxy and probe.status and status >= 400:      # This page never answers with an error.
            return step(FAILED, say("The proxy answers with the error {status}.", status=status), evidence,
                        say("It has no access to the Internet, or refuses this page."),
                        fix=say("Check the proxy settings of this computer, then the proxy itself."))
        if (probe.text.encode() in body if status == probe.status else
                not probe.status and status < 400 and _same_site(location, probe.host)):
            reached += 1
        elif not probe.status and status >= 400:
            refused += 1
        else:
            replaced = True
    evidence += _cut(bench)
    if reached and reached + refused > len(others):
        return step(OK, say("The Internet is reachable."), evidence)
    if reached:
        return step(NOTICE, say("The Internet is reachable with one version of IP only."), evidence,
                    say("The programs wait for the other version before they use the one that works."),
                    fix=say("Check the IPv6 settings of the router, or ask the provider."))
    if replaced:
        return step(FAILED, say("Another page answers in place of {name}.", name=probe.host), evidence,
                    say("A captive portal or a filter intercepts the web."),
                    fix=say("Open any web page and accept the conditions of this network."))
    if refused:
        return step(UNKNOWN, say("{name} answers with an error, which proves nothing.", name=probe.host), evidence,
                    say("This site refuses the check or has a problem, or a filter answers in its place."),
                    fix=say("Choose another site for this check in the settings of the workspace."))
    if proxy:
        return step(FAILED, say("The proxy {ip} gives no page.", ip=ip), evidence,
                    say("The proxy is stopped, or refuses this computer."),
                    fix=say("Check the proxy settings of this computer, then the proxy itself."))
    return step(FAILED, say("{name} cannot be reached.", name=probe.host), evidence,
                say("The line of the provider is cut, or a firewall blocks the web."),
                fix=say("Restart the modem or the router, then check the state of the line with the provider."))


def _same_site(location: str, host: str) -> bool:
    """A site can redirect to its own secure or complete address. A portal redirects elsewhere."""
    match = re.match(r"https?://([^/:?#]+)", location, re.I)
    other, host = (match[1].casefold() if match else host.casefold()), host.casefold()
    return other == host or other.endswith("." + host) or host.endswith("." + other)
