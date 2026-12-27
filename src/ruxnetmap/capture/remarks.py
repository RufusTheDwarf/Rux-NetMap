"""What deserves to be read in an analysis: what was measured, what it can mean, and what to check next.

The result only repeats the counters. The hypothesis never names a culprit: the same packets often have an
ordinary explanation, and the text gives it too.
"""
from __future__ import annotations

from collections.abc import Callable, Iterable, Iterator
from ipaddress import ip_address
from typing import Any

from ruxnetmap.capture.dissect import EXPIRED, REDIRECT, TOO_BIG
from ruxnetmap.capture.model import Analysis, Conversation, Observation, Weight
from ruxnetmap.core.i18n import N_, Message
from ruxnetmap.scope.plan import is_private

INFO, CHECK = Weight.INFO, Weight.CHECK
Remarks = Iterator[Observation]
say = Message.of
SHOWN = 8                                # lines of evidence, the lists of the analysis give the others
SWEEP = 20                               # addresses without answer asked by one card
SLOW_MS = 100
OLD_TLS = frozenset({"SSLv3", "TLSv1", "TLSv1.1"})
# Protocols that send everything as it is. The first ones always carry a password.
LOGINS = frozenset({"Telnet", "FTP", "POP3", "IMAP"})
CLEAR = LOGINS | {"HTTP", "HTTP proxy", "LDAP", "VNC", "TFTP"}


def counted(count: int, one: str, many: str, **values: Any) -> Message:
    return Message.of(one if count == 1 else many, count=count, **values)


def percent(part: int, whole: int) -> float:
    return round(100 * part / whole, 1 if part * 10 >= whole else 2) if whole else 0.0


def listed(items: Iterable[str], limit: int = SHOWN) -> str:
    items = list(dict.fromkeys(items))
    return ", ".join(items[:limit]) + (", …" if len(items) > limit else "")


def _pair(c: Conversation) -> dict[str, Any]:
    return {"client": c.a, "server": c.b, "port": c.b_port}


def _ends(found: list[Conversation]) -> list[str]:
    return list(dict.fromkeys(ip for c in found[:SHOWN] for ip in (c.a, c.b)))


def _ports(found: list[Conversation]) -> list[Message]:
    """One line for each client and server, the most insistent first."""
    tried: dict[tuple[str, str], dict[str, int]] = {}
    for c in found:
        ports = tried.setdefault((c.a, c.b), {})
        ports[str(c.b_port)] = ports.get(str(c.b_port), 0) + max(1, c.openings)
    order = sorted(tried.items(), key=lambda i: -sum(i[1].values()))
    return [say("{client} to {server}, port {port}", client=a, server=b, port=listed(ports, 5))
            for (a, b), ports in order[:SHOWN]]


def _parts(found: list[Conversation], count: Callable[[Conversation], int]) -> list[Message]:
    text = N_("{client} to {server}, port {port}: {count} of {total}")
    return [say(text, **_pair(c), count=count(c), total=c.segments) for c in found[:SHOWN]]


# The capture itself

def capture(a: Analysis) -> Remarks:
    if a.lost:
        yield Observation(
            "capture-lost", CHECK,
            counted(a.lost, N_("The capture program lost one packet."),
                    N_("The capture program lost {count} packets.")),
            say("The computer was too slow for this traffic. The holes, and a part of the packets sent again, can "
                "come from the capture and not from the network."),
            say("Capture again with a filter, or keep only the beginning of the packets."))
    if a.copies >= 10 and a.copies * 50 >= a.packets:
        yield Observation(
            "copies", INFO,
            counted(a.copies, N_("One packet was captured twice."), N_("{count} packets were captured twice.")),
            say("The same packet crosses the capture point two times, which is usual on a mirror port or on a "
                "router. These copies are not counted as packets sent again."))
    if a.tcp.one_way:
        found = [c for c in a.conversations if c.state == "one-way"]
        yield Observation(
            "tcp-one-way", CHECK,
            counted(a.tcp.one_way, N_("One connection shows one direction only."),
                    N_("{count} connections show one direction only.")),
            say("The answers take another path, or this capture point does not see them. Nothing can be said about "
                "the delays and the losses of these connections."),
            say("Capture on one of the two devices, or on a mirror port that copies both directions."),
            _ports(found), _ends(found))


# Connections

def openings(a: Analysis) -> Remarks:
    silent = [c for c in a.conversations if c.state == "silent"]
    if a.tcp.silent:
        yield Observation(
            "tcp-silent", CHECK,
            counted(a.tcp.silent, N_("One connection received no answer."),
                    N_("{count} connections received no answer.")),
            say("A filter drops the requests, the device is absent, or its answers take a path that this capture "
                "does not see."),
            say("Test the same port from the network of the server. If it answers there, look for a filter on the "
                "way."),
            _ports(silent), _ends(silent))
    refused = [c for c in a.conversations if c.state == "refused"]
    if a.tcp.refused:
        yield Observation(
            "tcp-refused", INFO,
            counted(a.tcp.refused, N_("One connection was refused."), N_("{count} connections were refused.")),
            say("The device is present and no program listens on this port, or a filter refuses the connection."),
            None, _ports(refused), _ends(refused))
    slow = [s for s in a.listeners if s.opening.count >= 3 and s.opening.median >= SLOW_MS
            and is_private(ip_address(s.ip))]
    if slow:
        yield Observation(
            "tcp-slow", CHECK,
            counted(len(slow), N_("One server of a private network opens its connections slowly."),
                    N_("{count} servers of private networks open their connections slowly.")),
            say("The path contains a VPN, a long distance or a radio link, or the server is overloaded."),
            say("Compare with the time of an echo request to the same server."),
            [say("{server}, port {port}: {ms} ms for half of the connections", server=s.ip, port=s.port,
                 ms=s.opening.median) for s in slow[:SHOWN]], [s.ip for s in slow[:SHOWN]])


def losses(a: Analysis) -> Remarks:
    tcp = a.tcp
    if tcp.resent >= 5:
        share = percent(tcp.resent, tcp.segments)
        found = sorted((c for c in a.conversations if c.resent), key=lambda c: -c.resent)
        yield Observation(
            "tcp-resent", CHECK if share >= 1 else INFO,
            say("{count} of the {total} TCP segments with data were sent again ({percent}%).", count=tcp.resent,
                total=tcp.segments, percent=share),
            say("Packets are lost or confirmed too late. A weak radio signal, a saturated link, a damaged cable "
                "and an overloaded device give the same result. Below 1%, this is ordinary on Wi-Fi and on the "
                "Internet."),
            say("Compare the conversations concerned. If they share a device or a path, start there, and read the "
                "error counters of its port."),
            _parts(found, lambda c: c.resent), _ends(found))
    if tcp.disordered >= 5 and tcp.disordered * 100 >= tcp.segments:
        found = sorted((c for c in a.conversations if c.disordered), key=lambda c: -c.disordered)
        yield Observation(
            "tcp-disordered", INFO,
            say("{count} of the {total} TCP segments with data arrived out of order ({percent}%).",
                count=tcp.disordered, total=tcp.segments, percent=percent(tcp.disordered, tcp.segments)),
            say("The packets share several paths, for example an aggregate of links, or several processors handle "
                "them. This slows TCP down when it is frequent."),
            None, _parts(found, lambda c: c.disordered), _ends(found))
    if tcp.missing and not a.lost:
        yield Observation(
            "tcp-missing", INFO,
            counted(tcp.missing, N_("The numbering of TCP has one hole."),
                    N_("The numbering of TCP has {count} holes.")),
            say("These packets were lost before they reached the capture point, or the capture program could not "
                "keep them."))
    if tcp.zero_windows:
        found = [c for c in a.conversations if c.zero_windows]
        yield Observation(
            "tcp-window", CHECK,
            counted(tcp.zero_windows, N_("Once, a device asked the other one to stop sending."),
                    N_("{count} times, a device asked the other one to stop sending.")),
            say("Its program reads the data too slowly. The network is not the cause of this delay."),
            say("Look at the load of the device that receives, and at the disk where it writes."),
            [say("{client} to {server}, port {port}: {count}", **_pair(c), count=c.zero_windows)
             for c in found[:SHOWN]], _ends(found))


# Names and addresses

def dns(a: Analysis) -> Remarks:
    silent = [s for s in a.dns if s.silent]
    if silent:
        yield Observation(
            "dns-silent", CHECK,
            counted(sum(s.silent for s in silent), N_("One DNS question received no answer."),
                    N_("{count} DNS questions received no answer.")),
            say("The server is unreachable or overloaded, or a filter drops the questions. A program waits several "
                "seconds before it tries another server."),
            say("Ask the same server from another device."),
            [say("{server}: {count} of {total} questions", server=s.ip, count=s.silent, total=s.questions)
             for s in silent[:SHOWN]], [s.ip for s in silent[:SHOWN]])
    failed = [(s.ip, code, count) for s in a.dns for code, count in s.errors.items() if code != "NXDOMAIN"]
    if failed:
        names = [n.name for n in a.dns_names if n.errors.keys() - {"NXDOMAIN"}]
        yield Observation(
            "dns-errors", CHECK,
            counted(sum(count for *_, count in failed), N_("The DNS answered one question with an error."),
                    N_("The DNS answered {count} questions with an error.")),
            say("SERVFAIL means that the server did not obtain the answer, often because of the servers of the "
                "domain or of a wrong DNSSEC signature. REFUSED means that it does not serve this client."),
            say("Names concerned: {names}", names=listed(names)) if names else None,
            [say("{server}, {code}: {count}", server=ip, code=code, count=count)
             for ip, code, count in failed[:SHOWN]], [ip for ip, *_ in failed[:SHOWN]])
    absent = [n for n in a.dns_names if n.errors.get("NXDOMAIN")]
    if absent:
        yield Observation(
            "dns-absent", INFO,
            counted(len(absent), N_("One name asked to the DNS servers does not exist."),
                    N_("{count} names asked to the DNS servers do not exist.")),
            say("A few of them are ordinary: computers complete short names with their search domains. A frequent "
                "one often shows a setting that still names a removed device."),
            None, [say("{name}: {count}", name=n.name, count=n.errors["NXDOMAIN"]) for n in absent[:SHOWN]])
    slow = [s for s in a.dns if s.delay.count >= 5 and s.delay.median >= SLOW_MS]
    if slow:
        yield Observation(
            "dns-slow", CHECK, say("Half of the DNS answers take more than {limit} ms.", limit=SLOW_MS),
            say("Each page and each connection waits for them. The server is far away or overloaded, or it asks a "
                "slow server in turn."),
            say("Compare with another DNS server."),
            [say("{server}: {ms} ms for half of the answers, {p95} ms for the slowest twentieth", server=s.ip,
                 ms=s.delay.median, p95=s.delay.p95) for s in slow[:SHOWN]], [s.ip for s in slow[:SHOWN]])


def dhcp(a: Analysis) -> Remarks:
    active = [s for s in a.dhcp if s.offers or s.acks or s.naks]
    if len(active) > 1:
        same = len({(s.mask, *s.gateways, "", *s.dns) for s in active}) == 1
        yield Observation(
            "dhcp-several", CHECK,
            say("Several DHCP servers answer: {servers}.", servers=listed(s.ip for s in active)),
            say("Two redundant servers with the same settings are normal, when both are planned.") if same else
            say("A device receives the settings of the server that answers first. A router or an access point "
                "connected by its LAN port often explains the second one."),
            say("Find to whom each server belongs before changing anything."),
            [say("{server} ({mac}): gateway {gateways}, DNS {dns}", server=s.ip, mac=s.mac or "-",
                 gateways=listed(s.gateways) or "-", dns=listed(s.dns) or "-") for s in active[:SHOWN]],
            [s.ip for s in active[:SHOWN]])
    refused = [s for s in a.dhcp if s.naks]
    if refused:
        yield Observation(
            "dhcp-refused", INFO,
            counted(sum(s.naks for s in refused), N_("A DHCP server refused one address."),
                    N_("DHCP servers refused {count} addresses.")),
            say("A device asked for the address it had on another network, or for one that was given to somebody "
                "else. It then asks for a new one."),
            None, [say("{server}: {count}", server=s.ip, count=s.naks) for s in refused[:SHOWN]])
    declined = [(x.mac, ip) for x in a.leases for ip in x.declined]
    if declined:
        yield Observation(
            "dhcp-declined", CHECK,
            counted(len(declined), N_("One address given by the DHCP server was already used by another device."),
                    N_("{count} addresses given by the DHCP server were already used by another device.")),
            say("A device has a fixed address inside the range of the DHCP server."),
            say("Find the device that uses this address, then exclude the address from the range or reserve it."),
            [say("{ip}, refused by {mac}", ip=ip, mac=mac) for mac, ip in declined[:SHOWN]],
            [ip for _, ip in declined[:SHOWN]])
    silent = [x for x in a.leases if x.silent]
    if silent:
        yield Observation(
            "dhcp-silent", CHECK,
            counted(len(silent), N_("One device asked for an address and received no answer."),
                    N_("{count} devices asked for an address and received no answer.")),
            say("The DHCP server is stopped, has no free address, or is on another VLAN without a relay."),
            say("Check the DHCP service and its remaining addresses."),
            [say("{mac} ({name}): {count}", mac=x.mac, name=x.name or "-", count=x.requests)
             for x in silent[:SHOWN]])


def resolution(a: Analysis) -> Remarks:
    for claim in a.arp.claims[:SHOWN]:
        macs = ", ".join(claim.macs)
        if claim.together:
            yield Observation(
                "address-shared", CHECK,
                say("Several network cards use the address {ip}: {macs}.", ip=claim.ip, macs=macs),
                say("Two devices can have the same address. A redundant pair, an aggregate of links or a router "
                    "that answers for others gives the same result."),
                say("Find both cards on the switch. If they are two devices, change the address of one of them."),
                addresses=[claim.ip])
        else:
            yield Observation(
                "address-moved", INFO,
                say("The address {ip} went from one network card to another: {macs}.", ip=claim.ip, macs=macs),
                say("The DHCP server gave it to another device, or a redundant service moved to its second "
                    "machine."),
                addresses=[claim.ip])
    asked: dict[str, list[str]] = {}
    for request in a.arp.silent:
        asked.setdefault(request.by, []).append(request.ip)
    curious = {mac: ips for mac, ips in asked.items() if len(ips) >= SWEEP}
    if curious:
        yield Observation(
            "arp-sweep", CHECK,
            counted(len(curious), N_("One network card looks for many addresses that do not answer."),
                    N_("{count} network cards look for many addresses that do not answer.")),
            say("An inventory or a monitoring tool does this, and so does a program that looks for other computers "
                "to attack."),
            say("Identify the device and the program that sends these requests."),
            [say("{mac}: {count} addresses, such as {ips}", mac=mac, count=len(ips), ips=listed(ips, 3))
             for mac, ips in list(curious.items())[:SHOWN]])
    absent = [r for r in a.arp.silent if r.by not in curious]
    if absent:
        yield Observation(
            "arp-silent", INFO,
            counted(len({r.ip for r in absent}), N_("One address of the local link was asked and did not answer."),
                    N_("{count} addresses of the local link were asked and did not answer.")),
            say("These devices are switched off or removed, and others still look for them. An old printer or an "
                "old server in the settings of a computer is a usual reason."),
            None, [say("{ip}, asked by {mac}: {count}", ip=r.ip, mac=r.by, count=r.count) for r in absent[:SHOWN]])
    routers = [r for r in a.routers if r.announces]
    if len(routers) > 1:
        yield Observation(
            "ipv6-routers", CHECK,
            say("{count} devices announce themselves as IPv6 routers.", count=len(routers)),
            say("Two redundant routers are normal, when both are planned. A computer that shares its connection, "
                "or a router connected by mistake, also does this and attracts the traffic of the others."),
            say("Find to whom each router belongs before changing anything."),
            [say("{mac}: {prefixes}", mac=r.mac, prefixes=listed(r.prefixes) or "-") for r in routers[:SHOWN]])


# Path and links

_PATH = {
    TOO_BIG: ("icmp-size", INFO, N_("Routers announced that packets are too large for the path."),
              N_("The sender adapts the size of its packets, which is the normal behaviour. If a filter blocks "
                 "these messages elsewhere, transfers freeze after a few packets.")),
    REDIRECT: ("icmp-redirect", CHECK, N_("Routers announced a shorter way to some devices."),
               N_("Two routers share a segment and the devices only know one of them. An attacker can also send "
                  "these messages, so most systems ignore them.")),
    EXPIRED: ("icmp-expired", CHECK, N_("Packets were destroyed because they crossed too many routers."),
              N_("A route measurement (traceroute) causes them on purpose. Otherwise two routers send the same "
                 "packets to each other."))}


def errors(a: Analysis) -> Remarks:
    for problem, (name, weight, result, hypothesis) in _PATH.items():
        found = [e for e in a.icmp if e.problem == problem][:SHOWN]
        if found:
            yield Observation(
                name, weight, Message(result), Message(hypothesis), None,
                [say("{by}, about {target}, size accepted {mtu}: {count}" if e.mtu else
                     "{by}, about {target}: {count}", by=e.by, target=e.target or "-", mtu=e.mtu, count=e.count)
                 for e in found], [e.by for e in found])
    others = [e for e in a.icmp if e.problem not in _PATH]
    if others:
        yield Observation(
            "icmp-errors", INFO,
            counted(sum(e.count for e in others), N_("One packet was refused with an ICMP error."),
                    N_("{count} packets were refused with an ICMP error.")),
            say("Each message gives the reason of the device or of the router that sent it."), None,
            [say("{by}, about {target}: {problem}", by=e.by, problem=Message(e.problem),
                 target=f"{e.target} {e.proto} {e.port}" if e.port else e.target or "-") for e in others[:SHOWN]],
            [e.by for e in others[:SHOWN]])


def link(a: Analysis) -> Remarks:
    for tree in a.trees[:SHOWN]:
        where = say("VLAN {vlan}", vlan=tree.vlan) if tree.vlan else say("the untagged network")
        if len(tree.roots) > 1:
            yield Observation(
                "stp-roots", CHECK,
                say("The spanning tree of {where} had several roots: {roots}.", where=where,
                    roots=listed(tree.roots)),
                say("A switch joined or left the network, or two parts of the network could not hear each other "
                    "for a moment. Every change interrupts the traffic."),
                say("Set the priority of the switch that must be the root."))
        if tree.changes:
            yield Observation(
                "stp-changes", CHECK if tree.changes > 2 else INFO,
                say("The spanning tree of {where} announced a change of topology: {count}.", where=where,
                    count=tree.changes),
                say("A port of a switch went up or down. Each time, the switches forget the addresses they learned "
                    "and send the traffic everywhere for a moment."),
                say("Look for an unstable port, and declare the ports of the computers as edge ports."))
    heard = len({n.chassis for n in a.neighbours})
    if heard > 2:
        yield Observation(
            "neighbours-several", INFO,
            say("{count} devices announce themselves on this link over LLDP or CDP.", count=heard),
            say("These announcements stop at the first switch. A switch that lets them pass, a hub or a mirror "
                "port explains several of them."), None,
            [say("{name}, port {port}", name=n.title, port=n.port_title) for n in a.neighbours[:SHOWN]])
    rate = a.broadcast / a.seconds if a.seconds else 0
    if a.broadcast >= 100 and (rate >= 200 or a.broadcast * 2 >= a.packets):
        yield Observation(
            "broadcast", CHECK if rate >= 200 else INFO,
            say("{percent}% of the packets were sent to every device or to a group, {rate} per second.",
                percent=percent(a.broadcast, a.packets), rate=round(rate, 1)),
            say("Every device of the network receives them and must read them. A loop between two switches "
                "multiplies them without end.") if rate >= 200 else
            say("On an ordinary port of a switch, a computer only receives its own traffic and these packets, so "
                "their part is large."))
    if a.fragments:
        yield Observation(
            "fragments", INFO,
            counted(a.fragments, N_("One packet is a fragment."), N_("{count} packets are fragments.")),
            say("A program sends more data at once than the link accepts, often for DNS, a VPN or telephony. The "
                "loss of one fragment loses the whole message, and many filters refuse them."))


# Protection

def protection(a: Analysis) -> Remarks:
    old = [s for s in a.listeners if OLD_TLS & set(s.versions)]
    if old:
        yield Observation(
            "tls-old", CHECK,
            counted(len(old), N_("One server negotiated an old version of TLS."),
                    N_("{count} servers negotiated an old version of TLS.")),
            say("These versions have known weaknesses, and current programs refuse them. The server or its client "
                "is old, or was never configured again."),
            say("Update the server, or disable the versions older than TLS 1.2."),
            [say("{server}, port {port}: {versions}", server=s.ip, port=s.port, versions=listed(s.versions))
             for s in old[:SHOWN]], [s.ip for s in old[:SHOWN]])
    clear = sorted((s for s in a.listeners if s.service in CLEAR), key=lambda s: s.service not in LOGINS)
    if clear:
        yield Observation(
            "clear-text", CHECK if clear[0].service in LOGINS else INFO,
            say("Servers answer with protocols without encryption: {names}.",
                names=listed(s.service for s in clear)),
            say("Every device on the path can read these exchanges, with the passwords that some of them contain."),
            say("Use the encrypted form of each protocol where a password or private data is sent."),
            [say("{server}, port {port}: {service}, according to the port" if s.guessed else
                 "{server}, port {port}: {service}", server=s.ip, port=s.port, service=s.service)
             for s in clear[:SHOWN]], [s.ip for s in clear[:SHOWN]])
    if a.malformed:
        yield Observation(
            "malformed", INFO,
            counted(sum(a.malformed.values()), N_("One packet does not respect its protocol."),
                    N_("{count} packets do not respect their protocol.")),
            say("Another protocol uses the same port, or the program that sent them has a defect."),
            None, [say("{name}: {count}", name=name, count=count) for name, count in a.malformed.items()])


TOPICS: tuple[Callable[[Analysis], Remarks], ...] = (
    capture, resolution, dhcp, dns, openings, losses, errors, link, protection)


def remarks(a: Analysis) -> list[Observation]:
    """Everything worth reading: what needs a check first, then in the order of the layers."""
    return sorted((o for topic in TOPICS for o in topic(a)), key=lambda o: o.weight is not CHECK)
