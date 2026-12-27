"""Steps about this computer and the network it is connected to."""
from __future__ import annotations

import secrets
import socket
import time
from collections.abc import Iterable, Sequence
from functools import partial
from ipaddress import IPv4Interface, IPv4Network, ip_address
from typing import TYPE_CHECKING, Any

from ruxnetmap.core.errors import RuxError, TargetDenied
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.core.inventory import Device, sort_ip
from ruxnetmap.core.model import IP
from ruxnetmap.core.text import utc_now
from ruxnetmap.diagnostics.bench import MAX_SERVERS, Bench, Ping
from ruxnetmap.diagnostics.model import FAILED, NOTICE, OK, UNKNOWN, Step, Verdict, say
from ruxnetmap.discovery import names
from ruxnetmap.intel.oui import maker
from ruxnetmap.net import dhcpwire, dnswire
from ruxnetmap.net.base import Interface
from ruxnetmap.scope.plan import is_private

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

SLOW_DNS_MS = 200
SOMEWHERE = ("198.41.0.4", "2001:503:ba3e::2:30")      # any address of the Internet, for a question to the system
DHCP_SECONDS = 6.0        # some servers verify during three seconds that the address they offer is free


def listed(values: Iterable[Any], limit: int = 6) -> str | Message:
    found = [str(v) for v in values]
    if len(found) > limit:
        return say("{values} and {count} more", values=", ".join(found[:limit]), count=len(found) - limit)
    return ", ".join(found) or say("none")


def system_says(error: Any) -> Message:
    return say("Message of the system: {error}.", error=str(error).rstrip("."))


def maker_name(mac: str) -> str:
    found = maker(mac)
    return (found.name or found.organisation or "-") if found else "-"


def owner(mac: str) -> Message:
    vendor = maker_name(mac)
    if vendor == "-":
        return say("{mac} answers for this address.", mac=mac)
    return say("{mac}, made by {vendor}, answers for this address.", mac=mac, vendor=vendor)


# What the inventory knows

def names_of(ws: Workspace) -> list[tuple[str, str]]:
    """Identifier and name of each device, without reading the whole inventory."""
    return [(r[0], r[1]) for r in ws.db.rows(
        "SELECT device_id, value FROM manual WHERE attribute = 'alias' UNION ALL "
        "SELECT device_id, value FROM attributes WHERE attribute = 'hostname'")]


def learn_names(bench: Bench, ws: Workspace | None) -> None:
    """The names of the inventory are internal, whatever their domain: no public server receives them."""
    if ws is not None:
        bench.internal = frozenset(name.casefold().rstrip(".") for _, name in names_of(ws))


def _same_name(a: str, b: str) -> bool:
    """A short name, or the one a device announces under .local, can designate a complete name."""
    a, b = (n.casefold().rstrip(".").removesuffix(".local") for n in (a, b))
    return a == b or (("." not in a or "." not in b) and a.partition(".")[0] == b.partition(".")[0])


def devices(ws: Workspace | None, ip: IP | None = None, name: str = "", mac: str = "") -> list[Device]:
    """The devices that use this address, the ones that used it before, then the ones that have this name."""
    if ws is None:
        return []
    ids: list[str] = []
    for column, value in (("ip", str(ip) if ip is not None else ""), ("mac", mac)):
        if value:
            ids += [r[0] for r in ws.db.rows(f"SELECT device_id FROM addresses WHERE {column} = ? "  # noqa: S608
                                             "ORDER BY current DESC, last_seen DESC", (value,))]
    if name:
        ids += [device_id for device_id, known in names_of(ws) if _same_name(known, name)]
    found = {d.id: d for d in ws.inventory.devices(ids) if not d.presence.manual}
    return [found[i] for i in dict.fromkeys(ids) if i in found]


# This computer

def interface(bench: Bench) -> Step:
    title = say("Network interface of this computer")
    link, every = bench.interface, bench.net.interfaces()
    if link is None:
        return Step("interface", title, FAILED, say("No active network interface was found."),
                    [say("{interface} is disabled or disconnected.", interface=i.title) for i in every
                     if not i.up and i.kind in ("ethernet", "wifi")],
                    say("The cable is unplugged, the Wi-Fi is off or the network card is disabled."),
                    fix=say("Connect the cable or join the Wi-Fi network, then check that the network card is "
                            "enabled in the system settings."))
    evidence = [say("{interface}: {addresses}.", interface=link.title, addresses=listed(link.addresses))]
    if link.mac:
        evidence.append(say("Hardware address {mac}, MTU {mtu}.", mac=link.mac, mtu=link.mtu or "-"))
    if link.speed_mbps:
        evidence.append(say("Speed of the link: {speed} Mbit/s.", speed=link.speed_mbps))
    evidence.append(say("Gateway: {gateways}. DNS: {dns}.", gateways=listed(link.gateways),
                        dns=listed(bench.resolvers)))
    data = {"interface": link.title, "addresses": [str(a) for a in link.addresses]}

    def step(verdict: Verdict, result: Message, why: Message | None = None, fix: Message | None = None) -> Step:
        return Step("interface", title, verdict, result, evidence, why, fix=fix, data=data)
    if not link.up:
        return step(FAILED, say("The interface {interface} is down.", interface=link.title),
                    say("The cable is unplugged, the port of the switch is disabled, or the card is disabled."),
                    say("Check the cable and the port of the switch, then the card in the system settings."))
    usable = [a for a in link.addresses if not a.ip.is_link_local]
    automatic = any(a.version == 4 and a.ip.is_link_local for a in link.addresses)
    if not usable:
        return step(FAILED, say("This computer only has an address that it gave itself.") if automatic else
                    say("The interface has no usable address."),
                    say("No DHCP server answered: it is stopped, out of addresses, or on another VLAN."),
                    say("Check the DHCP server and the VLAN of the port, then request a new address."))
    for a in usable:
        net = a.network
        if a.version == 4 and net.prefixlen < 31 and a.ip in (net.network_address, net.broadcast_address):
            return step(FAILED, say("{address} designates a whole network, not a computer.", address=a),
                        say("The address or the mask was typed wrong."),
                        say("Correct the address or the mask in the network settings of this computer."))
    if automatic and all(a.version == 6 for a in usable):
        return step(NOTICE, say("This computer has an IPv6 address, but it gave itself its IPv4 address."),
                    say("No DHCP server answered. The destinations without IPv6 cannot be reached."),
                    say("Check the DHCP server, unless this network only uses IPv6."))
    if shared := _overlap(link, every):
        return step(NOTICE, shared, say("The system chooses one of them for each destination, which can make the "
                                        "behaviour irregular."),
                    say("Keep one of the two connections, or give them different metrics or addresses."))
    if link.kind == "ethernet" and link.speed_mbps and link.speed_mbps < 1000:
        return step(NOTICE, say("The cable link runs at {speed} Mbit/s only.", speed=link.speed_mbps),
                    say("A damaged cable, a pair without contact or an old port limits the negotiation."),
                    say("Try another cable, then another port of the switch."))
    return step(OK, say("The interface {interface} is active and has an address.", interface=link.title))


def _overlap(link: Interface, every: Iterable[Interface]) -> Message | None:
    for other in every:
        if other.up and other.index != link.index and other.kind != "loopback":
            for a in other.networks():
                for b in link.networks():
                    if a.version != b.version or a.is_link_local or not a.overlaps(b):
                        continue
                    if a == b:
                        return say("{interface} and {other} are both connected to {network}.", interface=link.title,
                                   other=other.title, network=b)
                    return say("The networks {network} of {interface} and {second} of {other} overlap.", network=b,
                               interface=link.title, second=a, other=other.title)
    return None


def describe(bench: Bench, link: Interface) -> dict[str, Any]:
    """What should stay the same on a site. The speed of a radio link changes all the time, so it is left out."""
    return {"interface": link.name,
            "networks": sorted({str(a.network) for a in link.addresses if not a.ip.is_link_local}),
            "gateways": sorted(map(str, link.gateways)), "dns": [str(d) for d in bench.resolvers],
            "mtu": link.mtu, "speed": None if link.kind == "wifi" else link.speed_mbps}


def record_reference(bench: Bench, ws: Workspace) -> dict[str, Any]:
    """Keep the present configuration as the expected one. The next diagnostics compare with it."""
    link = bench.interface
    if link is None or not link.up or all(a.ip.is_link_local for a in link.addresses):
        raise RuxError("This computer has no active interface with an address, so there is no configuration to "
                       "record.")
    found = describe(bench, link) | {"at": utc_now()}
    ws.set_setting("network_reference", found)
    return found


def reference(bench: Bench, ws: Workspace | None) -> Step | None:
    """Compare the configuration with the one recorded when everything worked."""
    link, known = bench.interface, (ws.setting("network_reference") if ws is not None else None)
    if link is None or not known:
        return None
    step = partial(Step, "reference", say("Comparison with the reference configuration"))
    now, date = describe(bench, link), str(known.get("at", ""))[:10]
    if known.get("interface") != now["interface"]:
        return step(UNKNOWN, say("The reference of {date} was recorded on another interface, {interface}.",
                                 date=date, interface=known.get("interface", "-")))
    labels = {"networks": N_("Networks"), "gateways": N_("Gateways"), "dns": N_("DNS servers"), "mtu": N_("MTU"),
              "speed": N_("Speed")}
    changed = [k for k in labels if k in known and known[k] != now[k]]
    if not changed:
        return step(OK, say("The configuration is the one recorded on {date}.", date=date))
    return step(NOTICE, say("The configuration differs from the one recorded on {date}.", date=date),
                [say("{setting}: {after}, expected {before}.", setting=say(labels[k]), after=_text(now[k]),
                     before=_text(known[k])) for k in changed],
                say("Another DHCP server answered, the provider changed the IPv6 network, or somebody changed "
                    "the settings."),
                fix=say("Compare with the settings expected on this site. If the new ones are right, record them "
                        "as the reference."), data={"changed": changed})


def _text(value: Any) -> Any:
    return listed(value) if isinstance(value, list) else value or "-"


def _damage(kind: str) -> tuple[Message, Message | None]:
    """What usually explains the errors of a card, and what to do."""
    if kind == "ethernet":
        return (say("A cable, a connector or a duplex mismatch damages the frames."),
                say("Replace the cable, then compare the speed and duplex settings on both sides."))
    if kind == "wifi":
        return (say("The radio signal is weak or disturbed, or the driver counts what it refuses."),
                say("Move closer to the access point, then measure again."))
    return say("This interface has no cable of its own: its driver counts what it refuses."), None


def errors(bench: Bench, seconds: float = 2.0) -> Step:
    step, link = partial(Step, "errors", say("Errors counted by the network card")), bench.interface
    before = bench.net.counters(link) if link is not None else None
    if before is None or link is None:
        return step(UNKNOWN, say("This system gives no counter for this interface."))
    started = time.monotonic()
    if bench.cancel.wait(seconds):
        bench.cancel.check()
    after, elapsed = bench.net.counters(link) or before, max(0.1, time.monotonic() - started)

    def grown(*counters: str) -> int:
        """A counter that went back to zero says nothing."""
        return sum(max(0, getattr(after, k) - getattr(before, k)) for k in counters)
    rate = [round(grown(k) * 8 / elapsed / 1e6, 2) for k in ("rx_bytes", "tx_bytes")]
    recent, total = grown("rx_errors", "tx_errors"), after.rx_errors + after.tx_errors
    evidence = [say("Errors since the start: {errors}. Packets dropped: {dropped}.", errors=total,
                    dropped=after.rx_dropped + after.tx_dropped),
                say("Current throughput: {rx} Mbit/s received, {tx} Mbit/s sent.", rx=rate[0], tx=rate[1]),
                *(say("Counter {name}: {value}.", name=k, value=v) for k, v in after.extra.items() if v)]
    data = {"rx_mbps": rate[0], "tx_mbps": rate[1], "errors": total, "recent": recent}
    why, fix = _damage(link.kind)
    if recent:
        verdict = FAILED if link.kind == "ethernet" else NOTICE
        return step(verdict, say("New errors during the measurement: {count}.", count=recent), evidence, why, None,
                    fix, data)
    if link.speed_mbps and max(rate) > 0.8 * link.speed_mbps:
        return step(NOTICE, say("The link is almost full."), evidence,
                    say("A transfer in progress uses the available throughput."),
                    fix=say("Find the program that transfers data, then measure again."), data=data)
    # More than one damaged frame in a thousand, for frames of 1500 bytes.
    if total > 100 and total * 1_500_000 > after.rx_bytes + after.tx_bytes:
        return step(NOTICE, say("The card counted many errors since its start: {count}.", count=total), evidence,
                    why, say("Repeat this check during a transfer, to see whether the errors continue."), fix, data)
    return step(OK, say("No new error during the measurement."), evidence, data=data)


def own_address(bench: Bench) -> Step:
    """Look for another device that answers for the address of this computer."""
    step, link = partial(Step, "own-address", say("Uniqueness of the address of this computer")), bench.interface
    own = [a.ip for a in (link.addresses if link else ()) if a.version == 4 and not a.ip.is_link_local]
    if link is None or not own:
        return step(UNKNOWN, say("This interface has no IPv4 address to verify."), [],
                    say("The system itself verifies that an IPv6 address is unique before it uses it."))
    if link.mac is None:
        return step(UNKNOWN, say("{interface} has no hardware addresses, so a duplicate cannot be seen.",
                                 interface=link.title))
    if not bench.sees_twins:
        return step(UNKNOWN, say("This test needs the right to send ARP requests directly."),
                    following=say("Look for an address conflict in the event log of the system."))
    cards = {i.mac for i in bench.net.interfaces()}      # Another card of this computer can also answer.
    for ip in own:
        macs, error = hardware_of(bench, ip)
        if error:
            return step(UNKNOWN, say("The ARP request could not be sent."), [system_says(error)])
        if others := [m for m in macs if m not in cards]:
            return step(FAILED, say("Another device also uses the address {ip}.", ip=ip),
                        [owner(m) for m in others],
                        say("A fixed address was given twice, or it belongs to the range of the DHCP server."),
                        fix=say("Give another address to one of the two devices."), data={"macs": others})
    return step(OK, say("No other device answers for {ip}.", ip=listed(own)))


# The local network

def gateway(bench: Bench, needed: bool = False, hops: Sequence[IP] = ()) -> Step:
    """The next routers of this computer, or the ones of a destination. `needed` makes their absence a failure."""
    link = bench.interface
    chosen = list(hops) or [g for g in (link.gateways if link else ()) if not g.is_unspecified]
    if link is None or not chosen:
        return _no_gateway(bench, needed)
    bench.allowed.addresses.update(chosen)
    steps = [_router(bench, ip) for ip in chosen]
    worst = min(steps, key=lambda s: (FAILED, NOTICE, UNKNOWN, OK).index(s.verdict))
    if worst.verdict is FAILED and any(s.verdict is not FAILED for s in steps):
        worst.verdict = NOTICE       # The destinations of the other gateway still work.
    worst.evidence = [e for s in steps for e in s.evidence]
    return worst


def _no_gateway(bench: Bench, needed: bool) -> Step:
    step = partial(Step, "gateway", say("Gateway"))
    # The system tells how it would reach the Internet, even if a VPN replaced the default route. Nothing is sent.
    if way := next((r for a in SOMEWHERE if (r := bench.route(ip_address(a))) is not None), None):
        used = next((i.title for i in bench.net.interfaces() if i.index == way.interface), "-")
        return step(OK, say("The way out of this computer is {interface}.", interface=used), [
            say("Router: {gateway}.", gateway=way.gateway) if way.gateway else
            say("A tunnel or a direct link does not need the address of a router.")])
    return step(FAILED if needed else NOTICE, say("No gateway is configured."), [],
                say("This computer can only reach its own network. The DHCP server gave no gateway, or the "
                    "network is isolated on purpose."),
                fix=say("To reach other networks, check the gateway given by the DHCP server or typed in the "
                        "settings."))


def _router(bench: Bench, ip: IP) -> Step:
    bench = bench.towards(ip)
    link, found = bench.interface, bench.ping(ip)
    assert link is not None
    near = bench.on_link(ip) or ip.is_link_local
    evidence, error = [ping_text(found)], ""
    macs: list[str] = []
    if not found.received:
        macs, error = hardware_of(bench, ip)
        evidence += [owner(m) for m in macs]
    present = bool(found.received or macs)

    def step(verdict: Verdict, result: Message, why: Message | None = None, fix: Message | None = None) -> Step:
        return Step("gateway", say("Gateway"), verdict, result, evidence, why, fix=fix, data={"ping": found.data()})
    if not present and (error or link.mac is None):
        evidence += [system_says(error)] if error else []
        return step(UNKNOWN, say("The gateway {ip} does not answer echo requests.", ip=ip),
                    say("Nothing else proves its presence on this kind of link. This alone is not a problem."))
    # A provider can give a single address and a router outside: the mask of 32 bits then says it.
    if not near and any(a.version == ip.version and a.network.prefixlen < a.max_prefixlen for a in link.addresses):
        evidence.append(say("{interface}: {addresses}.", interface=link.title, addresses=listed(link.addresses)))
        return step(NOTICE if present else FAILED,
                    say("The gateway {ip} is outside the network of this computer.", ip=ip),
                    say("The mask or the address of the gateway is wrong."),
                    say("Correct the mask or the gateway in the network configuration."))
    if not present:
        return step(FAILED, say("The gateway {ip} does not answer on the local network.", ip=ip),
                    say("The router is off, or this port belongs to another VLAN."),
                    say("Check the router and the port of the switch to which it is connected."))
    if macs:
        return step(OK, say("The gateway {ip} is present, and does not answer echo requests.", ip=ip) if found.sent
                    else say("The gateway {ip} is present on the local network.", ip=ip))
    if found.loss:
        return step(NOTICE, say("The gateway {ip} answers, but {loss} % of the packets are lost.", ip=ip,
                                loss=round(found.loss)),
                    say("The Wi-Fi signal is weak, a cable is damaged, or the router limits its answers."),
                    say("On Wi-Fi, move closer to the access point. On cable, replace the cable."))
    return step(OK, say("The gateway {ip} answers.", ip=ip))


def hardware_of(bench: Bench, ip: IP) -> tuple[list[str], str]:
    """Hardware addresses, or the reason why nobody could be asked."""
    try:
        return list(bench.owners(ip)), ""
    except OSError as exc:
        return [], exc.strerror or str(exc)


def ping_text(found: Ping) -> Message:
    if found.error and not found.sent:
        return say("{ip}: no echo request could be sent ({error}).", ip=found.ip, error=found.error)
    if not found.received:
        return say("{ip}: no answer to one echo request.", ip=found.ip) if found.sent == 1 else \
            say("{ip}: no answer to {sent} echo requests.", ip=found.ip, sent=found.sent)
    return say("{ip}: {received} of {sent} answers, {average} ms on average, {jitter} ms of jitter.",
               ip=found.ip, received=len(found.received), sent=found.sent, average=round(found.average, 1),
               jitter=round(found.jitter, 1))


def neighbour(bench: Bench, ip: IP, ws: Workspace | None = None, unique: bool = False) -> Step | None:
    """Who answers for an address of the local link. `unique` asks whether only one device does."""
    bench = bench.towards(ip)
    link = bench.interface
    if link is None or not bench.on_link(ip) or bench.is_local(ip):
        return None
    step = partial(Step, "neighbour", say("Owner of the address {ip}", ip=ip))
    if link.mac is None:
        return step(UNKNOWN, say("{interface} has no hardware addresses, so the owner of {ip} cannot be asked.",
                                 interface=link.title, ip=ip))
    macs, error = hardware_of(bench, ip)
    if error:
        return step(UNKNOWN, say("The local network could not be asked about {ip}.", ip=ip),
                    [system_says(error)])
    evidence, data = [owner(m) for m in macs], {"macs": macs}
    if not macs:
        return step(FAILED, say("Nobody answers for {ip} on the local network.", ip=ip), [],
                    say("The device is off, disconnected, on another VLAN, or it changed its address."),
                    say("Look for the hardware address of the device in the table of the switch."),
                    say("Check the power supply and the cable of the device."))
    if len(macs) > 1:
        return step(FAILED, say("{count} hardware addresses answer for {ip}.", count=len(macs), ip=ip), evidence,
                    say("Two devices use the same address, and the traffic goes to one or the other. A router "
                        "that answers for others, or a device with two network cards, can also explain it."),
                    fix=say("Find both devices from their hardware address, then change the address of one of "
                            "them."), data=data)
    alone = bench.sees_twins and ip.version == 4
    if not alone:
        evidence.append(say("This computer only sees one answer, so a second device is not excluded."))
    # Only the present holder is expected. A former one that comes back is as strange as an unknown device.
    expected = sorted({a.mac for d in devices(ws, ip) for a in d.addresses
                       if a.current and a.ip == str(ip) and a.mac})
    if expected and macs[0] not in expected:
        evidence.append(say("The inventory expects {mac}.", mac=listed(expected, 3)))
        evidence += [say("In the inventory, {mac} belongs to {name}.", mac=macs[0], name=d.title)
                     for d in devices(ws, mac=macs[0])[:1]]
        return step(NOTICE, say("Another hardware address now answers for {ip}.", ip=ip), evidence,
                    say("The address was given to another device, or the device has a new network card. A phone "
                        "can also change its hardware address by itself."),
                    say("Look for the expected device under another address."), data=data)
    if unique and not alone:
        return step(UNKNOWN, say("At least one device answers for {ip}.", ip=ip), evidence,
                    following=say("Repeat this check with administrator rights on Linux, or read the log of the "
                                  "router."), data=data)
    return step(OK, say("One device answers for {ip}.", ip=ip), evidence, data=data)


# Names

def _ask(bench: Bench, server: IP, name: str, kind: int = dnswire.A, attempts: int = 2) -> names.Answer:
    answer = names.ask(bench, server, name, kind, attempts)
    if answer.milliseconds is not None and answer.milliseconds > SLOW_DNS_MS:
        # The first question can wait for other servers. Only the second one measures this server.
        again = names.ask(bench, server, name, kind, 1).milliseconds
        answer.milliseconds = min(answer.milliseconds, again or answer.milliseconds)
    return answer


def _answer(answer: names.Answer) -> Message:
    if answer.milliseconds is None:
        return say("{server}: no answer for {name} ({status}).", server=answer.server, name=answer.name,
                   status=answer.status)
    return say("{server}: {name} gives {values} in {ms} ms.", server=answer.server, name=answer.name,
               values=listed(answer.values) if answer.values else say("no address") if answer.ok else answer.status,
               ms=round(answer.milliseconds, 1))


def _withheld(bench: Bench, name: str) -> list[Message]:
    return [say("{server} is public and was not asked about this internal name.", server=s) for s in bench.resolvers
            if not bench.may_ask(s, name)]


def _obtained(bench: Bench, name: str) -> tuple[list[str] | None, Message]:
    """What the programs of this computer obtain, None when they were not asked, and the sentence that says it."""
    try:
        found, error = bench.system_names(name)
    except TargetDenied as exc:
        return None, exc.message
    if found:
        return found, say("The programs of this computer obtain {values}.", values=listed(found))
    return [], say("The programs of this computer obtain no address: {error}.", error=error)


# Result, hypothesis and possible fix, for the two steps that ask the DNS servers.
_NO_SERVER = (say("No DNS server is configured."), say("Addresses work, names do not."),
              say("Check the DNS option of the DHCP server, or the fixed configuration."))
_SILENCE = (say("The server is stopped, a firewall blocks the port 53, or the way to the server is cut."),
            say("Restart the DNS service, or use another server of the site."))


def _some_silent(answers: Sequence[names.Answer]) -> tuple[Message, Message, Message] | None:
    """The same three sentences, when servers stay silent among others that answer."""
    silent = list(dict.fromkeys(a.server for a in answers if a.milliseconds is None))
    if not silent:
        return None
    why = say("The programs wait for this server before they ask the next one.") if answers[0].server in silent \
        else say("The programs only ask it when another one fails, and would then wait for nothing.")
    return (say("No answer from {servers}.", servers=listed(silent)), why,
            say("Repair this server or remove it from the configuration."))


def dns_servers(bench: Bench, name: str, needed: bool = True) -> Step:
    """Each server is asked separately about a name that exists."""
    asked = [s for s in bench.resolvers if bench.may_ask(s, name)]
    answers = [_ask(bench, s, name) for s in asked]
    evidence = [_answer(a) for a in answers] + _withheld(bench, name)

    def step(verdict: Verdict, result: Message, why: Message | None = None, fix: Message | None = None) -> Step:
        return Step("dns", say("DNS servers"), verdict, result, evidence, why, fix=fix, data={
            "servers": [{"server": str(a.server), "status": a.status, "ms": a.milliseconds} for a in answers]})
    if not bench.resolvers:
        return step(FAILED if needed else NOTICE, *_NO_SERVER)
    if not answers:
        return step(UNKNOWN, say("Only public servers are configured."))
    alive = [a for a in answers if a.milliseconds is not None]
    if not alive:
        obtained, sentence = _obtained(bench, name)
        evidence.append(sentence)
        if obtained:
            return step(NOTICE, say("The DNS servers ignore this check, but the names are resolved."),
                        say("The system uses encrypted DNS, another server or its cache."))
        return step(FAILED, say("No DNS server answers."), *_SILENCE)
    if silent := _some_silent(answers):
        return step(NOTICE, *silent)
    if refused := [a for a in alive if a.status in ("SERVFAIL", "REFUSED")]:
        return step(NOTICE, say("{server} refuses to answer.", server=refused[0].server),
                    say("The server does not accept this computer, or it cannot reach the servers it asks."),
                    say("Check the clients allowed by this server and its own access to the network."))
    if ignorant := [a for a in alive if not a.values and a.status in ("NOERROR", "NXDOMAIN")]:
        return step(NOTICE, say("{server} does not know {name}, a public name that exists.",
                                server=ignorant[0].server, name=name),
                    say("This server only knows internal names, filters this one, or has no access to the "
                        "Internet."),
                    say("On an isolated network this is normal. Elsewhere, check the servers that this one asks."))
    # The domain "invalid" never exists (RFC 6761). A server that knows it invents its answers.
    invented = [_ask(bench, s, f"rux-{secrets.token_hex(4)}.invalid", attempts=1) for s in asked]
    if invented := [a for a in invented if a.values]:
        evidence += [_answer(a) for a in invented]
        return step(NOTICE, say("{server} gives an address to a name that does not exist.",
                                server=invented[0].server),
                    say("The provider, or the portal of a public network, redirects the unknown names."),
                    say("Accept the conditions of this network, or use another DNS server."))
    slowest = max(a.milliseconds or 0 for a in alive)
    if slowest > SLOW_DNS_MS:
        return step(NOTICE, say("A DNS answer takes {ms} ms, even the second time.", ms=round(slowest)),
                    say("Every new page waits for this answer."),
                    say("Check the load of the server and the quality of the connection to it."))
    return step(OK, say("The DNS servers answer."))


def resolution(bench: Bench, name: str, exists: bool = False) -> Step:
    """Compare the answers of each server with what the programs of this computer obtain.

    `exists` is set for a public name whose absence can only come from the servers.
    """
    answers: list[names.Answer] = []
    for server in bench.resolvers:
        if bench.may_ask(server, name):
            answers.append(_ask(bench, server, name))
            if answers[-1].milliseconds is not None:      # A silent server would only cost the same delay again.
                answers.append(_ask(bench, server, name, dnswire.AAAA))
    system, sentence = _obtained(bench, name)
    local = bench.hosts_file(name)
    evidence = [_answer(a) for a in answers if a.values or a.kind == dnswire.A]
    evidence += [*_withheld(bench, name), sentence]
    if local:
        evidence.append(say("The hosts file of this computer gives {values} to this name.", values=listed(local)))
    published = {v for a in answers for v in a.values}
    chosen = sorted(set(system or ()) or set(local) or published, key=sort_ip)

    def step(verdict: Verdict, result: Message, why: Message | None = None, following: Message | None = None,
             fix: Message | None = None) -> Step:
        return Step("resolution", say("Resolution of {name}", name=name), verdict, result, evidence, why, following,
                    fix, {"name": name, "addresses": chosen})
    if not chosen:
        return step(*_unresolved(bench, name, exists, answers))
    if system == []:
        return step(FAILED, say("The programs of this computer do not obtain the address of {name}.", name=name),
                    say("The name service of the system is stopped, asks other servers, waits for a silent one, or "
                        "remembers an old absence."),
                    fix=say("Clear the DNS cache of this computer, then restart its name service."))
    if _contradict(answers):
        return step(NOTICE, say("The DNS servers give different answers for {name}.", name=name),
                    say("The result depends on the server that is asked first."),
                    fix=say("Synchronise the zones, or configure servers that know the same names."))
    if published and not set(chosen) & published and not _same_name(name, socket.gethostname()) \
            and any(is_private(ip_address(v)) for v in (*chosen, *published)):
        return step(NOTICE, say("This computer does not use the address given by the DNS servers."),
                    say("The hosts file takes precedence.") if set(local) & set(chosen) else
                    say("A VPN or an old entry of the cache takes precedence."),
                    fix=say("Check the hosts file, then clear the DNS cache of this computer."))
    if silent := _some_silent(answers):
        result, why, fix = silent
        return step(NOTICE, result, why, fix=fix)
    if not exists and (same := _wildcard(bench, name, answers)):
        evidence.append(same)
    return step(OK, say("{name} designates {values}.", name=name, values=listed(chosen)))


def _contradict(answers: list[names.Answer]) -> bool:
    """A public name often has other addresses on each server. A private or missing one is a contradiction."""
    for kind in (dnswire.A, dnswire.AAAA):
        given = {frozenset(a.values) for a in answers if a.kind == kind and a.milliseconds is not None}
        if len(given) > 1 and (frozenset() in given or any(is_private(ip_address(v)) for g in given for v in g)):
            return True
    return False


def _unresolved(bench: Bench, name: str, exists: bool, answers: list[names.Answer]
                ) -> tuple[Verdict, Message, Message | None, Message | None, Message]:
    """Verdict, result, hypothesis, next check and possible fix when nothing gives an address."""
    status, plain = {a.status for a in answers if a.milliseconds is not None}, name.rstrip(".").casefold()
    if not bench.resolvers:
        result, why, fix = _NO_SERVER
        return FAILED, result, why, None, fix
    if not answers:
        return (UNKNOWN, say("No private DNS server can be asked about {name}.", name=name), None, None,
                say("Use the address of the device, or configure the DNS server of this network."))
    if not status:
        return FAILED, say("No DNS server answers for {name}.", name=name), _SILENCE[0], None, _SILENCE[1]
    if "TRUNCATED" in status:
        return (UNKNOWN, say("The answer about {name} is too long for this check.", name=name), None, None,
                say("Use the address of the device."))
    if exists:
        return (FAILED, say("The public name {name} gives no address.", name=name),
                say("The DNS servers have no access to the Internet, only know internal names, or filter this "
                    "one."), None, say("Check the access of the DNS servers to the Internet, then their filters."))
    if not status & {"NOERROR", "NXDOMAIN"}:
        return (FAILED, say("The DNS servers refuse to look for {name}.", name=name),
                say("The server does not accept this computer, or it cannot reach the servers it asks."), None,
                say("Check the clients allowed by this server and its own access to the network."))
    result = say("The name {name} does not exist.", name=name) if "NXDOMAIN" in status else \
        say("The name {name} gives no address.", name=name)
    fix = say("Check the spelling, then the zone on the DNS server.")
    if plain.endswith(".local"):
        return (FAILED, result,
                say("The devices announce the names in .local themselves, on their own network. This one is off or "
                    "elsewhere, or this computer ignores these announcements."), None,
                say("Use the address of the device, or a name of the DNS server."))
    return (FAILED, result, say("The name is misspelled, or its record is missing on the server."),
            None if "." in plain else
            say("Try the complete name: the system adds its own DNS suffix to a short one."), fix)


def _wildcard(bench: Bench, name: str, answers: list[names.Answer]) -> Message | None:
    """An invented name of the same domain tells whether a misspelled one would also give this address."""
    domain = name.rstrip(".").partition(".")[2]
    source = next((a for a in answers if a.values), None)
    if source is None or not domain:
        return None
    found = _ask(bench, source.server, f"rux-{secrets.token_hex(4)}.{domain}", source.kind, 1)
    if not set(found.values) & set(source.values):
        return None
    return say("Every name of {domain} gives this address, even an invented one.", domain=domain)


# DHCP

def dhcp(bench: Bench, ws: Workspace | None = None, seconds: float = DHCP_SECONDS) -> Step:
    """Ask who gives addresses. No address is requested afterwards."""
    step, link = partial(Step, "dhcp", say("DHCP servers of the local network")), bench.interface
    if link is None or not link.mac:
        return step(UNKNOWN, say("This interface does not use DHCP."))
    try:
        offers = bench.offers(seconds)
    except OSError as exc:
        return step(UNKNOWN, say("The question to the DHCP servers could not be sent."),
                    [system_says(exc.strerror or exc)],
                    say("The UDP port 68 needs administrator rights, and another program can reserve it."),
                    say('The server used by this computer is shown by "ipconfig /all" on Windows and by '
                        '"networkctl status" or "nmcli device show" on Linux.'))
    data = {"offers": [o.options | {"server": s, "address": str(o.offered)} for s, o in offers.items()]}
    own = [a for a in link.addresses if isinstance(a, IPv4Interface) and not a.ip.is_link_local]
    if not offers:
        addressed = any(not a.ip.is_link_local for a in link.addresses)      # IPv6 is enough for some networks.
        return step(UNKNOWN if addressed else FAILED, say("No DHCP server answered."), [],
                    say("The addresses of this network are fixed or only IPv6, or the server is stopped, full or "
                        "on another VLAN."),
                    fix=say("If the addresses should be automatic, check the DHCP service and its remaining "
                            "addresses."), data=data)
    evidence = [_offer(ws, link, server, offer) for server, offer in offers.items()]
    if len(offers) >= MAX_SERVERS:
        evidence.append(say("The check stopped after {count} servers.", count=MAX_SERVERS))
    whose = say("Find to whom each server belongs before changing anything.")
    settings = {tuple(tuple(o.options.get(k, ())) for k in ("mask", "gateways", "dns")) for o in offers.values()}
    if len(settings) > 1:
        return step(NOTICE, say("The DHCP servers give different settings."), evidence,
                    say("A device receives the settings of the server that answers first. A router or an access "
                        "point connected by its LAN port often explains the second one."), whose,
                    say("Keep the servers planned for this network and disable the DHCP service of the other one."),
                    data)
    server, offer = next(iter(offers.items()))
    given = _network(offer)
    mine = next((a for a in own if offer.offered in a.network or (given is not None and a.ip in given)), None)
    if own and mine is None:
        return step(NOTICE, say("{server} gives addresses of another network than the one of this computer.",
                                server=server), evidence,
                    say("This computer has a fixed address, or this server belongs to another network."), whose,
                    data=data)
    if mine is not None and given is not None and mine.netmask != given.netmask:
        return step(NOTICE, say("{server} gives the mask {mask}, and this computer uses {own}.", server=server,
                                mask=given.netmask, own=mine.netmask), evidence,
                    say("The settings of this computer are fixed, or come from another server. With a wrong mask, "
                        "a part of the network cannot be reached."), whose,
                    say("Give the same mask to this computer and to the DHCP server."), data)
    routers, used = set(offer.options.get("gateways", ())), {str(g) for g in link.gateways if g.version == 4}
    if own and routers and used and not routers & used:
        return step(NOTICE, say("{server} gives another gateway than the one of this computer.", server=server),
                    evidence, say("The settings of this computer are fixed, or come from another server."), whose,
                    data=data)
    if len(offers) > 1:
        return step(NOTICE, say("Several DHCP servers answer: {servers}.", servers=listed(offers)), evidence,
                    say("Two redundant servers with the same settings are normal, when both are planned."),
                    say("Check that every server belongs to the plan of this network."), data=data)
    return step(OK, say("One DHCP server answers: {server}.", server=server), evidence, data=data)


def _network(offer: dhcpwire.DhcpMessage) -> IPv4Network | None:
    """The network of an offered address, unless its mask is missing or absurd."""
    try:
        return IPv4Network(f"{offer.offered}/{''.join(offer.options.get('mask', ()))}", strict=False)
    except ValueError:
        return None


def _offer(ws: Workspace | None, link: Interface, server: str, offer: dhcpwire.DhcpMessage) -> Message:
    known, lease = devices(ws, ip_address(server)), offer.options.get("lease")
    who = f"{server} ({known[0].title})" if known and known[0].title != server else server
    return say("{server} offers {address}, mask {mask}, gateway {gateways}, DNS {dns}, lease {lease}.",
               server=say("{server}, the gateway of this computer,", server=who)
               if ip_address(server) in link.gateways else who, address=offer.offered,
               mask=listed(offer.options.get("mask", ())), gateways=listed(offer.options.get("gateways", ())),
               dns=listed(offer.options.get("dns", ())),
               lease=say("unlimited") if lease == dhcpwire.FOREVER else
               say("{minutes} min", minutes=lease // 60) if lease else "-")
