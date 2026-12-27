"""From a symptom to an ordered series of checks. Each check decides whether the next one makes sense."""
from __future__ import annotations

from collections.abc import Callable, Generator, Iterator, Sequence
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import TYPE_CHECKING

from ruxnetmap.core.errors import RuxError, ScopeError
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device, sort_ip
from ruxnetmap.core.mac import parse_mac
from ruxnetmap.core.model import IP
from ruxnetmap.diagnostics import network, target
from ruxnetmap.diagnostics.bench import Bench, address, split_target, without_secrets
from ruxnetmap.diagnostics.model import FAILED, OK, UNKNOWN, Diagnosis, Step, Verdict, decisive, say, telling
from ruxnetmap.diagnostics.target import Probe

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

# The pages that Windows and Ubuntu request themselves to know whether they are online.
PROBES = {"windows": Probe("www.msftconnecttest.com", "/connecttest.txt", 200, "Microsoft Connect Test"),
          "linux": Probe("connectivity-check.ubuntu.com", "/", 204)}
USUAL_PORTS = (22, 80, 135, 443, 445, 3389)
MAX_PORTS = 12
Steps = Generator[Step, None, bool]      # ends with True when the following checks make sense


@dataclass(slots=True)
class Case:
    """What the operator reported, completed by what the steps find."""
    bench: Bench
    ws: Workspace | None
    target: str = ""
    name: str = ""
    port: int | None = None
    ip: IP | None = None
    others: list[IP] = field(default_factory=list)      # the other addresses of the name
    known: list[Device] = field(default_factory=list)

    def __post_init__(self) -> None:
        network.learn_names(self.bench, self.ws)

    @property
    def device(self) -> Device | None:
        """The device that has this address now, or this name. Not the one that had the address before."""
        holder = next((d for d in self.known if str(self.ip) in d.ips), None)
        return holder or next(iter(network.devices(self.ws, name=self.name)), None)

    def read(self) -> None:
        """Understand what was typed. An alias or a hardware address only means something to the inventory."""
        mac = parse_mac(self.target) or "" if set(self.target) & set(":-.") else ""      # 44-19-B6-00-00-30 too
        try:
            if mac:
                raise ScopeError("No known device has the hardware address {mac}. Give its address or its name.",
                                 mac=mac)
            self.name, self.port = split_target(self.target)
        except ScopeError:
            same = self._named("" if mac else self.target, mac)
            if not same:
                raise
            if len(same) > 1:
                raise ScopeError("Several devices are called {name}: {addresses}. Give the address of one of them.",
                                 name=self.target, addresses=network.listed(d.ip for d in same)) from None
            self.name, self.ip = "", ip_address(same[0].ip)
            return
        self.target = without_secrets(self.target)
        self.ip = address(self.name)
        self.name = "" if self.ip is not None else self.name.rstrip(".")

    def _named(self, name: str, mac: str = "") -> list[Device]:
        """The alias chosen by the operator comes first, then the device that was seen last."""
        found = [d for d in network.devices(self.ws, name=name, mac=mac) if d.ip]
        found.sort(key=lambda d: sort_ip(d.ip))
        found.sort(key=lambda d: (d.get("alias").casefold() == name.casefold(), d.last_seen), reverse=True)
        return found

    def locate(self) -> Steps:
        """Address of the target: given, resolved by the DNS servers or known by the inventory."""
        if not self.name and self.ip is None:
            self.read()
        if self.ip is None:
            step = network.resolution(self.bench, self.name)
            if ignored := self._choose([ip_address(a) for a in step.data["addresses"]]):
                step.evidence.append(say("Outside the perimeter, so not tested: {addresses}.",
                                         addresses=network.listed(ignored)))
            if self.ip is None and (same := self._named(self.name)):
                known, *others = same
                self.ip = ip_address(known.ip)
                step.evidence.append(say("The inventory knows {name} at {ip}.", name=self.name, ip=self.ip))
                if others:
                    step.evidence.append(say("Other devices also have this name: {addresses}.",
                                             addresses=network.listed(d.ip for d in others)))
                if known.get("alias").casefold() == self.name.casefold():      # Not a name for the DNS servers.
                    step = Step(step.id, step.title, UNKNOWN, say("{name} is an alias of the inventory.",
                                                                  name=self.name), step.evidence, data=step.data)
            yield step
        if self.ip is None:
            return False
        for ip in (self.ip, *self.others):
            self.bench.target(ip)
        self.known = network.devices(self.ws, self.ip, self.name)
        return True

    def _choose(self, found: list[IP]) -> list[IP]:
        """An address that has a route, inside the perimeter, IPv4 first. Returns the ones that are left out."""
        usable = [a for a in found if self.bench.route(a) is not None] or found
        allowed = sorted((a for a in usable if self.bench.permits(a)), key=lambda a: a.version)
        self.ip = next(iter(allowed or usable), None)
        self.others = allowed[1:]
        return [a for a in usable if a not in allowed] if allowed else []


Flow = Callable[[Case], Iterator[Step]]


@dataclass(frozen=True, slots=True)
class Scenario:
    id: str
    title: str
    asks: str            # "", "device" or "service": what the operator has to name
    optional: bool
    explains: str
    traffic: str
    flow: Flow
    answers: tuple[str, ...] = ()      # steps whose result answers the question when nothing is wrong


# Sequences

def _computer(case: Case) -> Steps:
    step = network.interface(case.bench)
    yield step
    if step.verdict is FAILED:
        if case.bench.interface is not None and case.bench.interface.up:
            yield network.dhcp(case.bench, case.ws)      # The only server that a computer without address can ask.
        return False
    if (known := network.reference(case.bench, case.ws)) is not None:
        yield known
    return True


def _towards(case: Case) -> Steps:
    """From this computer to the device, up to the point where something blocks."""
    bench, ip = case.bench, case.ip
    assert ip is not None
    if (known := target.memory(case.ws, ip, case.name)) is not None:
        yield known
    route = target.route(bench, ip)
    yield route
    if route.verdict is FAILED:
        return False
    if (near := network.neighbour(bench, ip, case.ws)) is not None:
        yield near
        if near.verdict is FAILED and not near.data:      # nobody has this address
            if (found := target.elsewhere(bench, case.ws, ip, case.name)) is not None:
                yield found
            return False
    elif hop := route.data.get("gateway"):
        router = network.gateway(bench, hops=[ip_address(hop)])
        yield router
        if router.verdict is FAILED:
            return False
    yield target.echo(bench, ip)
    return True


def _reach(case: Case) -> Steps:
    if _local(case):
        return (yield from case.locate())      # A service of this computer needs no network.
    return (yield from _computer(case)) and (yield from case.locate()) and (yield from _towards(case))


def _local(case: Case) -> bool:
    return case.ip is not None and (case.bench.is_local(case.ip) or case.ip.is_loopback)


def _routed(case: Case) -> bool:
    return case.ip is not None and not _local(case) and not case.bench.towards(case.ip).on_link(case.ip)


def _door(case: Case, number: int) -> Steps:
    """One port, then what explains that it does not open."""
    assert case.ip is not None
    step = target.port(case.bench, case.ip, number, case.ws)
    if case.port is None:
        step.evidence.append(say("No port was given, so the port {port} was tested.", port=number))
    yield step
    if step.verdict is OK:
        return True
    if (found := target.moved(case.bench, case.ip, number, case.ws)) is not None:
        yield found
    if step.data["state"] == "filtered" and _routed(case):
        yield target.trace(case.bench, case.ip)
    return False


def _services(case: Case) -> Iterator[Step]:
    assert case.ip is not None
    known = [s.port for s in case.device.open_services if s.proto == "tcp"] if case.device else []
    step = target.ports(case.bench, case.ip, known[:MAX_PORTS] or list(USUAL_PORTS), case.ws)
    if len(known) > MAX_PORTS:
        step.evidence.append(say("Only {limit} of the {count} known ports were tested.", limit=MAX_PORTS,
                                 count=len(known)))
    yield step
    if step.verdict is FAILED and _routed(case):
        yield target.trace(case.bench, case.ip)


def _probe(case: Case) -> Probe:
    chosen = case.ws.setting("internet_probe") if case.ws is not None else ""
    return Probe(split_target(chosen)[0]) if chosen else PROBES.get(case.bench.net.platform, PROBES["linux"])


def _public_name(case: Case) -> str:
    """A name that every DNS server with an access to the Internet knows."""
    host = _probe(case).host
    return host if address(host) is None else PROBES["linux"].host


def _this_computer(case: Case) -> Iterator[Step]:
    if not (yield from _computer(case)):
        return
    yield network.gateway(case.bench)
    yield network.own_address(case.bench)
    yield network.dns_servers(case.bench, _public_name(case), needed=False)
    yield network.errors(case.bench)


def _way_out(bench: Bench, needed: bool = False) -> Step:
    """The gateway that the system uses, maybe behind another card. A VPN still needs the one of the cable."""
    somewhere = next((a for a in map(ip_address, network.SOMEWHERE) if bench.route(a) is not None), None)
    used = bench.towards(somewhere) if somewhere is not None else bench
    if used.interface is None or used.interface.kind == "tunnel" or used is bench:
        return network.gateway(bench, needed)
    step = network.gateway(used, needed)
    step.evidence.insert(0, say("The way out of this computer is {interface}.", interface=used.interface.title))
    return step


def _internet(case: Case) -> Iterator[Step]:
    bench = case.bench
    if not (yield from _computer(case)):
        return
    if (proxy := bench.proxy()) is not None:
        yield from _by_proxy(case, *proxy)
        return
    gateway = _way_out(bench, needed=True)
    yield gateway
    if gateway.verdict is FAILED:
        return
    probe = _probe(case)
    given = address(probe.host)
    addresses = [given] if given is not None else (yield from _public_addresses(bench, probe.host))
    # One address for each version of IP that has a way out.
    ways = {a.version: a for a in reversed(addresses) if bench.route(a) is not None}
    if not ways:
        if addresses:
            yield target.route(bench, addresses[0])
        return
    first, *others = (ways[version] for version in sorted(ways))
    bench.allowed.addresses |= {first, *others}      # The operator accepted this page with the description.
    answer = target.web_check(bench, first, probe, others)
    yield answer
    yield target.trace(bench, first) if answer.verdict is FAILED else target.mtu(bench, first)


def _public_addresses(bench: Bench, host: str) -> Generator[Step, None, list[IP]]:
    servers = network.dns_servers(bench, host)
    yield servers
    if servers.verdict is FAILED:
        yield from _way_to_servers(bench)
        return []
    found = network.resolution(bench, host, exists=True)
    yield found
    return [ip_address(a) for a in found.data["addresses"]]


def _way_to_servers(bench: Bench) -> Iterator[Step]:
    """The silence of a distant DNS server often comes from the line that leads to it."""
    distant = [s for s in bench.resolvers if not bench.on_link(s) and not bench.is_local(s) and not s.is_loopback]
    for server in distant[:1]:
        yield target.trace(bench, server)


def _by_proxy(case: Case, host: str, port: int) -> Iterator[Step]:
    """The programs of this computer ask the proxy, so a direct access would prove nothing."""
    case.ip, case.name = address(host), host
    if case.ip is None:
        found = network.resolution(case.bench, host)
        yield found
        if not found.data["addresses"]:
            return
        case.ip = ip_address(found.data["addresses"][0])
    case.bench.allowed.addresses.add(case.ip)      # It belongs to the settings of this computer.
    if (yield from _towards(case)):
        yield target.web_check(case.bench, case.ip, _probe(case), proxy=port)


def _device(case: Case) -> Iterator[Step]:
    if (yield from _reach(case)):
        if case.port is None:
            yield from _services(case)
        else:
            yield from _door(case, case.port)


def _names(case: Case) -> Iterator[Step]:
    if not (yield from _computer(case)):
        return
    yield _way_out(case.bench)
    if case.name:
        found = network.resolution(case.bench, case.name)
        yield found
        if found.data["addresses"]:
            return
    # Without address, a public name tells whether the servers work at all.
    servers = network.dns_servers(case.bench, _public_name(case))
    yield servers
    if servers.verdict is FAILED:
        yield from _way_to_servers(case.bench)
    elif not case.name:
        yield network.resolution(case.bench, _public_name(case), exists=True)


def _slow(case: Case) -> Iterator[Step]:
    bench = case.bench
    if not (yield from _computer(case)):
        return
    yield network.errors(bench)
    if bench.interface is not None and bench.interface.gateways:
        yield target.latency(bench, bench.interface.gateways[0])
    yield network.dns_servers(bench, _public_name(case), needed=False)
    if case.target and (yield from case.locate()) and case.ip is not None:
        route = target.route(bench, case.ip)
        yield route
        if route.verdict is not FAILED:
            yield target.latency(bench, case.ip)
            if _routed(case):
                yield target.trace(bench, case.ip)
            yield target.mtu(bench, case.ip)


def _vanished(case: Case) -> Iterator[Step]:
    if (yield from _reach(case)):
        yield from _services(case)


def _application(case: Case) -> Iterator[Step]:
    number = case.port or 443
    if not (yield from _reach(case)) or not (yield from _door(case, number)):
        return
    assert case.ip is not None
    answer, fact = target.service(case.bench, case.ip, number, case.name)
    yield answer
    if fact.tls:
        yield target.certificate(case.bench, case.ip, number, case.name, fact.tls, _notice(case))
    if case.others:
        yield target.every_address(case.bench, case.name, case.others, number)
    yield target.latency(case.bench, case.ip, 10)


def _notice(case: Case) -> int:
    """Days before the expiry of a certificate when the operator wants to know."""
    return int(case.ws.setting("certificate_days")) if case.ws is not None else 30


def _remote(case: Case) -> Iterator[Step]:
    assert case.port is not None      # Verified before the first check.
    if not _local(case) and not ((yield from _computer(case)) and (yield from case.locate())):
        return
    if _local(case):
        yield target.listening(case.bench, case.port)
    elif (yield from _towards(case)):
        yield from _door(case, case.port)


def _certificate(case: Case) -> Iterator[Step]:
    number = case.port or 443
    if (yield from _reach(case)) and (yield from _door(case, number)) and case.ip is not None:
        yield target.certificate(case.bench, case.ip, number, case.name, days=_notice(case))


def _duplicate(case: Case) -> Iterator[Step]:
    bench = case.bench
    if not (yield from _computer(case)) or (case.target and not (yield from case.locate())):
        return
    if case.ip is None or _local(case):
        yield network.own_address(bench)
    else:
        yield network.neighbour(bench, case.ip, case.ws, unique=True) or Step(
            "neighbour", say("Owner of the address {ip}", ip=case.ip), UNKNOWN,
            say("{ip} is not on the network of this computer.", ip=case.ip),
            following=say("Repeat this check from a computer of the same network."))
    yield network.dhcp(bench, case.ws)


def _dhcp(case: Case) -> Iterator[Step]:
    if (yield from _computer(case)):
        yield network.dhcp(case.bench, case.ws)


_TARGET = N_("DNS questions, echo requests and a few connections to the device you name.")

SCENARIOS: dict[str, Scenario] = {s.id: s for s in (
    Scenario("computer", N_("Check the connection of this computer"), "", False,
             N_("Interface, address, gateway, address conflict, DNS servers and errors of the network card."),
             N_("A few requests to the gateway and to the DNS servers, and one ARP request about the address of "
                "this computer."), _this_computer),
    Scenario("internet", N_("The Internet does not work"), "", False,
             N_("Follows the way out: interface, gateway, DNS servers or proxy, then a page made for this check."),
             N_("Requests to the gateway and the DNS servers, then one web page and echo requests to its site: "
                "www.msftconnecttest.com on Windows, connectivity-check.ubuntu.com elsewhere, or the site chosen "
                "for this workspace."),
             _internet, ("internet",)),
    Scenario("device", N_("A device cannot be reached"), "device", False,
             N_("Name, route, presence on the local network, echo, then the services of the device."), _TARGET,
             _device, ("port", "ports")),
    Scenario("names", N_("Names are not resolved"), "device", True,
             N_("Questions each DNS server separately and compares the answers with what the programs obtain."),
             N_("Echo requests to the gateway and to a DNS server that stays silent, and DNS questions. Internal "
                "names are never sent to a public server."),
             _names, ("resolution",)),
    Scenario("slow", N_("The network is slow"), "device", True,
             N_("Speed and errors of the card, regularity of the answers, DNS delay, then the path to a device."),
             N_("DNS questions, twenty echo requests to the gateway, then echo requests of several sizes to the "
                "device. No throughput test."), _slow),
    Scenario("vanished", N_("A device disappeared"), "device", False,
             N_("Compares the memory of the inventory with who answers now, also under another address."), _TARGET,
             _vanished, ("ports",)),
    Scenario("application", N_("An application does not answer"), "service", False,
             N_("Port, protocol, HTTP status, certificate and latency of one service."), _TARGET, _application,
             ("service",)),
    Scenario("remote", N_("A service works on its device and not from the network"), "service", False,
             N_("Distinguishes a service limited to its own device from a port blocked by a firewall."), _TARGET,
             _remote, ("port", "listening")),
    Scenario("certificate", N_("A certificate is refused"), "service", False,
             N_("Validity dates, names, chain and protocol versions of the certificate."),
             N_("DNS questions, echo requests, then about six connections to the port, closed before any login."),
             _certificate, ("certificate",)),
    Scenario("duplicate", N_("An address is used twice"), "device", True,
             N_("Looks for two hardware addresses that answer for the same address."),
             N_("ARP requests on the local network, then two DHCP discovery messages. No address is requested."),
             _duplicate, ("neighbour", "own-address")),
    Scenario("dhcp", N_("Find the DHCP servers"), "", False,
             N_("Lists the servers that offer an address, with the settings they give."),
             N_("Two DHCP discovery messages on the local network. No address is requested."), _dhcp, ("dhcp",)),
)}


def conclude(steps: Sequence[Step], answers: Sequence[str] = ()) -> tuple[Verdict, Message]:
    """One verdict and one sentence for the operator, always taken from what was observed."""
    answer = next((s for name in answers for s in steps if s.id == name), None)
    failure = next((s for s in telling(steps) if s.verdict is FAILED), None)
    if failure is None and steps and steps[-1].id in ("stopped", "system"):      # A remark explains nothing here.
        return UNKNOWN, say("The diagnostic stopped before its end: {reason}", reason=steps[-1].result)
    if (problem := decisive(steps)) is not None:
        if failure is not None and failure is not problem:      # A search found where it went.
            return FAILED, say("{failure} {found}", failure=failure.result, found=problem.result)
        if failure is None and answer is not None and answer.verdict is OK:
            return problem.verdict, say("{result} To check: {remark}", result=answer.result, remark=problem.result)
        return problem.verdict, say("{step}: {result}", step=problem.title, result=problem.result)
    if answer is not None and answer.verdict is OK:
        refused = any(s.id == "echo" and s.verdict is FAILED for s in steps)
        return OK, say("{result} Only the echo requests are refused.", result=answer.result) if refused else \
            say("{result} No check shows a problem.", result=answer.result)
    if answers or not any(s.verdict is OK for s in steps if s.id != "memory"):
        last = answer or next((s for s in reversed(steps) if s.verdict is UNKNOWN), None)
        return UNKNOWN, last.result if last is not None else \
            say("The checks could not be carried out from this computer.")
    return OK, say("No check shows a problem. It is over, or it is not visible from this computer.")


def run(name: str, bench: Bench, ws: Workspace | None = None, text: str = "",
        on_step: Callable[[Step], None] | None = None, *, save: bool = True) -> Diagnosis:
    """Carry out the checks of one symptom. A refusal or a stop keeps what was already found."""
    scenario = SCENARIOS.get(name)
    if scenario is None:
        raise ScopeError('"{name}" is not a known symptom.', name=name)
    case = Case(bench, ws, text.strip() if scenario.asks else "")
    if case.target:
        case.read()
        if case.ip is not None:
            bench.target(case.ip)      # Refused before anything is sent.
            if name == "names":
                raise ScopeError("This diagnostic needs a name. An address is used without the DNS servers.")
    elif scenario.asks and not scenario.optional:
        raise ScopeError("This diagnostic needs the name or the address of a device.")
    if name == "remote" and case.port is None:
        raise ScopeError("Give the port of the service, for example 192.168.1.10:8080.")
    bench.cancel.check()
    found = Diagnosis(scenario.id, say(scenario.title), case.target)

    def keep(step: Step) -> None:
        found.steps.append(step)
        if on_step:
            on_step(step)
    try:
        for step in scenario.flow(case):
            keep(step)
    except (RuxError, OSError) as exc:
        if not found.steps:
            raise
        rest = say("Rest of the diagnostic")
        keep(Step("stopped", rest, UNKNOWN, exc.message) if isinstance(exc, RuxError) else
             Step("system", rest, UNKNOWN, say("The system refused a check."),
                  [network.system_says(exc.strerror or exc)]))
    found.verdict, found.conclusion = conclude(found.steps, scenario.answers)
    if ws is not None and save:
        ws.save_diagnostic("assistant", found.title.english, case.target, found.dump())
    return found
