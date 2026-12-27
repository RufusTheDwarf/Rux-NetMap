"""An anonymous copy of the records of a report.

Nothing is copied by default. A value stays when its field only holds public words or numbers, is
rewritten when it is a name or an address, and becomes a stable pseudonym in every other case. A
field added later to the engine is therefore hidden until somebody decides that it is harmless.
What a file brought is trusted less than what this program observed: its words can be anything.
"""
from __future__ import annotations

import re
from collections.abc import Iterable, Iterator
from dataclasses import fields, is_dataclass, replace
from ipaddress import ip_address, ip_interface
from typing import Any

from ruxnetmap import config
from ruxnetmap.core import words
from ruxnetmap.core.i18n import Message, _
from ruxnetmap.core.inventory import Address, Device, Presence, Service, Value
from ruxnetmap.core.model import IP
from ruxnetmap.core.tasks import Cancel
from ruxnetmap.core.text import clean, clean_block
from ruxnetmap.diagnostics.model import Diagnosis, Step
from ruxnetmap.diagnostics.throughput import Direction
from ruxnetmap.interop import IMPORTS
from ruxnetmap.reporting import Options
from ruxnetmap.reporting.collect import Records
from ruxnetmap.reporting.pseudonyms import PLACE, ZONE, Identity, Pseudonyms, protocols
from ruxnetmap.reporting.renumber import Net, Plan, enclosing
from ruxnetmap.reporting.terms import TOOLS
from ruxnetmap.scope.plan import Scope, ScopeEntry
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.findings import Finding
from ruxnetmap.storage.inventory import ManualLink
from ruxnetmap.storage.runs import Run
from ruxnetmap.topology.graph import Edge, Graph, Node, segment_id

# How each field is written in the copy.
#   keep      public words, in which an address or the name of a device can still hide
#   version   the same, but a number that looks like an unknown address is the version of a program
#   address   addresses and names only
#   place     a sentence about addresses and names, often written by a system: what it quotes is hidden
#   name      the names of some hosts
#   port      the name of a port of a switch
# Any other word is the kind of pseudonym. A field that is not listed becomes a "text".

ATTRIBUTES: dict[str, str] = {
    **dict.fromkeys((
        "type", "vendor", "nic_vendor", "criticality", "vlan", "approved", "role", "ttl", "distance", "nic.role",
        "nic.platform", "maker.type", "mdns.service", "upnp.type", "upnp.server", "http.server", "smb.dialects",
        "smb.signing", "smb1.signing", "nmap.devicetype", "uptime", "snmp.capability", "lldp.capability",
        "cdp.capability"), "keep"),
    **dict.fromkeys(("model", "os", "firmware", "nmap.osmatch", "os.cpe", "hardware.cpe", "snmp.objectid"),
                    "version"),
    **dict.fromkeys(("gateway", "gateway.address", "interface.address", "interface.mac", "nic.remote",
                     "arp.conflict"), "address"),
    "alias.hostname": "name", "domain": "domain", "workgroup": "workgroup", "owner": "person", "contact": "person",
    "location": "location", "notes": "note", "serial": "serial", "asset": "asset", "ssh.hostkey": "key",
    "snmp.engine": "identifier", "upnp.udn": "identifier", "ipv6.identifier": "identifier"}
# The ones that stay even when a file gives them.
PRODUCT = frozenset({"type", "vendor", "nic_vendor", "model", "os", "firmware", "criticality", "vlan", "approved"})

# Values inserted in the sentences of the engine, by their name.
VALUES: dict[str, str] = {
    **dict.fromkeys((
        "service", "status", "method", "ciphers", "source", "date", "days", "dialects", "state", "type", "ports",
        "count", "silent", "vendor", "protocol", "algorithm", "algorithms", "layers", "key", "kind", "cve", "cves",
        "distribution", "condition", "setting", "sent", "received", "average", "jitter", "loss", "ms", "minutes",
        "mtu", "speed", "size", "ttl", "rx", "tx", "errors", "dropped", "start", "end", "limit", "total",
        "category", "cvss_version", "published", "modified", "kev", "ransomware", "description", "reference",
        "url", "link", "path", "value", "level", "rate", "line", "number", "bits", "signature", "mask", "lease",
        "today", "percent"), "keep"),
    **dict.fromkeys(("version", "versions", "os", "software", "product", "minimum", "fixed"), "version"),
    **dict.fromkeys(("name", "names", "host", "device"), "name"),
    **dict.fromkeys((
        "ip", "vantage", "address", "addresses", "gateway", "gateways", "network", "networks", "server", "servers",
        "router", "routers", "dns", "values", "mac", "macs", "own", "allowed", "reason", "error", "problem",
        "detail", "ips", "second", "page", "command"), "place"),
    **dict.fromkeys(("text", "title", "realm"), "text"),
    "port": "port", "interface": "interface", "other": "interface", "policy": "policy", "subject": "subject",
    "issuer": "issuer", "domain": "domain",
    "fingerprint": "fingerprint", "old": "fingerprint", "new": "fingerprint", "note": "note"}

DETAILS: dict[str, str] = {
    **dict.fromkeys((
        "http_status", "http_auth", "http_server", "hsts", "ssh_protocol", "ssh_algorithms", "ssh_weak",
        "rdp_layers", "vnc_security", "dns_recursion", "open_access", "ftp_anonymous", "starttls",
        "closed_silently", "unrecognised", "identified_at", "other_identification"), "keep"),
    "banner": "text", "http_title": "text", "http_realm": "text"}
CERTIFICATE = {"subject": "subject", "issuer": "issuer", "serial": "serial", "sha256": "fingerprint"}
CERTIFICATE_KEPT = ("key", "bits", "signature", "self_signed", "authority")
TLS = ("source", "negotiated", "cipher", "cipher_bits", "versions", "untested", "weak_ciphers")
OPTIONS = ("arp", "dns", "icmp", "identify", "max_seconds", "mdns", "netbios", "rate", "snmp", "ssdp", "tcp_ping",
           "tcp_ports", "timeout_ms", "tls", "traceroute", "upnp_description", "workers")
NMAP = ("tcp", "udp", "versions", "os", "scripts", "raw", "elevated", "host_minutes")


def anonymise(found: Records, options: Options, cancel: Cancel | None = None) -> tuple[Records, Options]:
    mask = Mask(found, cancel)
    copy = mask.records(found)
    # The title and the comment were typed for this very report: they stay, without the values they repeat.
    return copy, replace(options, author="", title=mask.typed(clean(options.title, 160)),
                         comment=mask.typed(clean_block(options.comment, 8000)))


class Mask(Pseudonyms):
    """The records of one report, copied field by field."""

    def __init__(self, found: Records, cancel: Cancel | None = None):
        self.cancel = cancel or Cancel()
        texts = "\n".join(_texts(found))
        everyone = [*found.devices, *found.gone]
        certain = [*(a.ip for d in everyone for a in d.addresses), *(r.vantage for r in found.runs),
                   *(ip for d in everyone for s in d.services for ip in s.addresses)]
        detected = [s for d in everyone for s in d.services if not _foreign(s.source, s.method)]
        super().__init__(
            Plan(_networks(found, texts), _addresses("\n".join(certain)), _addresses(texts)), texts,
            {d.id: list(_names(d)) for d in everyone}, site=found.name,
            hosts=[*_certified(everyone), *(n.title for n in found.graph.nodes.values() if n.kind == "endpoint"),
                   *_asked(found.diagnostic)],
            domains=[v.value for d in everyone for k in ("domain", "workgroup") if (v := d.values.get(k))],
            services=[s.name for s in detected], products=[cpe for s in detected for cpe in s.cpe],
            identities=_identities(found, everyone))
        self.label("site", found.name)
        self.label("site", found.description)

    # Sentences

    def message(self, message: Message, device: str = "") -> Message:
        """The sentence belongs to the program, its values do not."""
        if message.values:
            return Message(message.text, {k: self._value(k, v, message.values, device)
                                          for k, v in message.values.items()})
        return Message(self.rewrite(message.text, "place"))          # Sometimes written by the system.

    def _value(self, key: str, value: Any, others: dict[str, Any], device: str) -> Any:
        if isinstance(value, Message):
            return self.message(value, device)
        if isinstance(value, list):
            return [self._value(key, item, others, device) for item in value]
        if not isinstance(value, str):
            return value
        how = VALUES.get(key, "text")
        if key in ("subject", "before", "after"):       # Words of the history and of the comparisons.
            if "setting" in others or PLACE.fullmatch(value):
                how = "place"
            elif re.fullmatch(r"(tcp|udp)/\d+", value) or value in words.ATTRIBUTES:
                how = "keep"
        return self.rewrite(value, how, device)

    def _deep(self, value: Any) -> Any:
        """A harmless value with its lists, for example the algorithms of a server."""
        if isinstance(value, dict):
            return {k: self._deep(v) for k, v in value.items()}
        if isinstance(value, (list, tuple)):
            return [self._deep(v) for v in value]
        return self.rewrite(value, "keep") if isinstance(value, str) else value

    # Records

    def records(self, found: Records) -> Records:
        devices = [self.device(d) for d in found.devices]
        scope = Scope(tuple(map(self.entry, found.scope.entries)))
        return Records(
            "", _("Anonymous network"), "", found.at, devices, [self.device(d) for d in found.gone], scope,
            coverage=[replace(c, entry=self.entry(c.entry), devices={self.devices[d] for d in c.devices})
                      for c in found.coverage],
            runs=[self.run(r) for r in found.runs], ports=found.ports, blind={self.devices[d] for d in found.blind},
            findings=[self.finding(f) for f in found.findings],
            reach={(self.devices[d], key): far for (d, key), far in found.reach.items()},
            graph=self.graph(found.graph, {d.id: d for d in devices}, scope),
            links=[self.link(x) for x in found.links],
            policies=[(self.label("policy", name), kind, enabled) for name, kind, enabled in found.policies],
            disabled=found.disabled, doubles=found.doubles, age=found.age, outdated=found.outdated,
            feeds=[replace(f, name="", source="") for f in found.feeds],
            problem=self.message(found.problem) if found.problem else None,
            diagnostic=self.diagnostic(found.diagnostic) if found.diagnostic else None,
            diagnosed_at=found.diagnosed_at, synthetic=found.synthetic)      # Not the positions on the map.

    def entry(self, entry: ScopeEntry) -> ScopeEntry:
        return replace(entry, network=self.plan.network(entry.network), label=self.label("segment", entry.label))

    def device(self, device: Device) -> Device:
        self.cancel.check()
        new, note = self.devices[device.id], device.presence_note
        # A scan writes its reasons there, such as "no-response", and the operator writes anything.
        absent = device.presence in (Presence.NOT_OBSERVED, Presence.UNREACHABLE)
        if not (absent and re.fullmatch(r"[a-z-]+(, [a-z-]+)*", note)):
            note = self.label("note", note)
        return replace(
            device, id=new, presence_note=note, tags=tuple(self.label("tag", x) for x in device.tags), marks=set(),
            values={self.known_attribute(k): self.attribute(k, v, new) for k, v in device.values.items()},
            addresses=[self.location(a) for a in device.addresses],
            services=[self.service(s) for s in device.services])

    def known_attribute(self, name: str) -> str:
        """An imported file can give any name to its attributes."""
        return name if name in words.ATTRIBUTES or name in ATTRIBUTES else self.label("attribute", name)

    def attribute(self, name: str, value: Value, device: str) -> Value:
        how = ATTRIBUTES.get(name, "text")
        if _foreign(value.source, value.method) and how in ("keep", "version") and name not in PRODUCT:
            how = "text"
        # A device has one pseudonym, whatever the number of names it announced. The registry of the IEEE is public.
        text = device if name in ("hostname", "alias") else value.value if value.source == "ieee" else \
            self.rewrite(value.value, how)
        source, method = _origin(value.source, value.method)
        return replace(value, value=text, source=source, method=method, raw_evidence="[]")

    def location(self, address: Address) -> Address:
        return replace(address, ip=self.rewrite(address.ip, "address"), mac=self.rewrite(address.mac, "address"))

    def service(self, service: Service) -> Service:
        details = {k: self._deep(v) if how == "keep" else self.label(how, str(v))
                   for k, how in DETAILS.items() if (v := service.details.get(k)) is not None}
        name, cpe = service.name, service.cpe
        if _foreign(service.source, service.method):
            name, cpe = name if name in protocols() else self.label("service", name), ()
        source, method = _origin(service.source, service.method)
        return replace(
            service, name=name, cpe=cpe, product=self.rewrite(service.product, "version"),
            version=self.rewrite(service.version, "version"), extra="", details=details, source=source,
            method=method, tunnel=service.tunnel if service.tunnel in ("ssl", "tls") else "",
            addresses=tuple(self.rewrite(a, "address") for a in service.addresses),
            tls=self.tls(service.tls) if service.tls else None)

    def tls(self, tls: dict[str, Any]) -> dict[str, Any]:
        out: dict[str, Any] = {k: self._deep(tls[k]) for k in TLS if k in tls}
        if "trust" in tls:
            out["trust"] = self.rewrite(str(tls["trust"]), "place")
        if found := tls.get("certificate"):
            out["certificate"] = {
                **{k: self.label(how, str(found[k])) for k, how in CERTIFICATE.items() if found.get(k)},
                **{k: found[k] for k in CERTIFICATE_KEPT if k in found},
                # The exact second of issue would find the certificate again in the public logs.
                **{k: f"{str(found[k])[:10]}T00:00:00.000Z" for k in ("not_before", "not_after") if found.get(k)},
                "common_name": self.name(str(found.get("common_name") or "")),
                "names": [self.name(str(n)) for n in found.get("names") or ()]}
        return out

    def finding(self, finding: Finding) -> Finding:
        self.cancel.check()
        device = finding.device_id or ""
        public = ("description", "reference") if finding.rule == "cve" else ()
        params = {k: v if k in public else self._value(k, v, finding.params, device)
                  for k, v in finding.params.items()}
        product = finding.rule in ("cve", "cve-packaged", "end-of-support", "support-ending")
        return replace(
            finding, device_id=self.devices.get(device), params=params, note=self.label("note", finding.note),
            subject=self.rewrite(finding.subject, "version") if product else
            self._value("subject", finding.subject, {}, device),
            evidence=[self.message(Message.load(e), device).dump() for e in finding.evidence])

    def run(self, run: Run) -> Run:
        options = {k: run.options[k] for k in OPTIONS if k in run.options}
        if run.options.get("format") in IMPORTS:
            options["format"] = run.options["format"]
        if isinstance(nmap := run.options.get("nmap"), dict):
            options["nmap"] = {k: nmap[k] for k in NMAP if k in nmap}
        coverage: dict[str, Any] = {"probed": self.plan.sample(run.probed).dump()}
        if commands := run.coverage.get("commands"):
            coverage["commands"] = [self.command(str(c)) for c in commands]
        return replace(
            run, uid="", label=self.label("scan" if run.kind == "scan" else "file", run.label),
            interface=self.rewrite(run.interface, "interface"),
            vantage=self.rewrite(run.vantage, "address"), targets=self.plan.sample(run.targets), coverage=coverage,
            options=options, notices=[self.message(n) for n in run.notices],
            tools={name: version if re.fullmatch(r"v?\d[\w.+~-]*", version := str(found)) else ""
                   for name, found in run.tools.items() if name == config.APP or name in TOOLS})

    def link(self, link: ManualLink) -> ManualLink:
        return replace(link, a=self.devices.get(link.a, ""), b=self.devices.get(link.b, ""),
                       a_port=self.port(link.a_port), b_port=self.port(link.b_port),
                       note=self.label("note", link.note))

    def port(self, text: str) -> str:
        """A port, or the addresses that a device has in a network."""
        return ", ".join(self.rewrite(part, "port") for part in text.split(", "))

    def graph(self, graph: Graph, devices: dict[str, Device], scope: Scope) -> Graph:
        nodes: dict[str, Node] = {}
        ids: dict[str, str] = {}
        for key, node in graph.nodes.items():
            new = self.node(node, devices, scope, len(ids))
            ids[key], nodes[new.id] = new.id, new
        edges = [Edge(ids[e.a], ids[e.b], e.layer, e.certainty, self.port(e.a_port), self.port(e.b_port),
                      [self.message(m) for m in e.evidence], e.seen_at, e.link_id) for e in graph.edges]
        return Graph(nodes, edges, [self.message(n) for n in graph.notes])

    def node(self, node: Node, devices: dict[str, Device], scope: Scope, number: int) -> Node:
        note = self.message(node.note) if node.note else None
        if node.device is not None:
            device = devices[self.devices[node.device.id]]
            return replace(node, id=device.id, title=device.title, subtitle=device.ip, device=device, note=note)
        if node.network is not None:
            network = self.plan.network(node.network)
            entry = next((e for e in scope.entries if e.network == network and not e.excluded), None)
            parts = (entry.label, f"VLAN {entry.vlan}" if entry.vlan else "") if entry else ()
            return replace(node, id=segment_id(network), title=str(network), network=network, note=note,
                           subtitle=", ".join(filter(None, parts)))
        title = self.port(node.title) if node.kind == "junction" else self.rewrite(node.title, "address")
        return replace(node, id=f"{node.kind}:{number}", title=title, note=note,
                       subtitle=self.rewrite(node.subtitle, "version"))

    def diagnostic(self, found: Diagnosis) -> Diagnosis:
        def copy(text: Message | None) -> Message | None:
            return None if text is None else self.message(text)

        target = self.target(found.target)      # First: this name is then known in every sentence.
        return replace(
            found, title=self.message(found.title), target=target, conclusion=copy(found.conclusion),
            steps=[replace(s, title=self.message(s.title), result=self.message(s.result),
                           evidence=[self.message(e) for e in s.evidence], hypothesis=copy(s.hypothesis),
                           following=copy(s.following), fix=copy(s.fix), data=_figures(s)) for s in found.steps])

    def target(self, text: str) -> str:
        """What the operator typed: an address, a name, with or without a port, or a page."""
        if "://" in text or PLACE.search(text):
            return self.rewrite(text, "place")
        name, separator, port = text.partition(":")
        return self.name(name) + separator + port


def _figures(step: Step) -> dict[str, Any]:
    """The numbers of a throughput test. Its other data name a device, a card or a program."""
    def harmless(value: Any) -> bool:
        return isinstance(value, (int, float)) or (isinstance(value, list) and all(map(harmless, value)))

    if step.id != "throughput":
        return {}
    way = {k: v for k, v in step.data.items() if k == "direction" and v in tuple(Direction)}
    return way | {k: v for k, v in step.data.items() if harmless(v)}


def _foreign(source: str, method: str) -> bool:
    """Whether a file said it, and not a scan of this program or its operator."""
    return source == "import" or ", imported" in method


def _origin(source: str, method: str) -> tuple[str, str]:
    """An imported file can put any text in these fields. Only the words of the program stay."""
    if source == "import":
        return source, ""                      # The method is the name of the file.
    base, mark, _rest = method.partition(", imported")
    if not mark:
        return source, method
    return source if source in words.SOURCES else "import", (base if base in words.METHODS else "inventory") + mark


# Reading the originals

def _names(device: Device) -> Iterator[str]:
    """Every name that a source gave to a device, not only the one that was retained."""
    for attribute in ("alias", "hostname", "alias.hostname"):
        if value := device.values.get(attribute):
            yield value.value
            yield from (str(claim.get("value", "")) for claim in value.evidence)


def _certified(devices: list[Device]) -> Iterator[str]:
    """The names written in the certificates, which can be the only trace of a domain."""
    for service in (s for d in devices for s in d.services if s.tls):
        found = (service.tls or {}).get("certificate") or {}
        yield from map(str, filter(None, (found.get("common_name"), *(found.get("names") or ()))))


def _identities(found: Records, devices: list[Device]) -> Iterator[Identity]:
    """Who and where: people, organisations and places, whose words can be repeated by any other text."""
    def words(text: str) -> list[str]:
        return re.findall(r"[^\W\d_]{2,}", text)

    def proper(text: str) -> list[str]:
        """The words with a capital. The others are ordinary ones in a sentence."""
        return [w for w in words(text) if w[0].isupper()]

    for name in ("owner", "contact", "location"):
        for value in (d.values[name].value for d in devices if name in d.values):
            yield ATTRIBUTES[name], value, words(value)
    for service in (s for d in devices for s in d.services if s.tls):
        certificate = (service.tls or {}).get("certificate") or {}
        for value in re.findall(r"\b(?:O|OU|L)=([^,=]+)", str(certificate.get("subject") or "")):
            yield "organisation", value, words(value)
    yield from (("tag", tag, words(tag)) for d in devices for tag in d.tags)
    yield from (("segment", e.label, proper(e.label)) for e in found.scope.entries)
    yield from (("scan", r.label, proper(r.label)) for r in found.runs if r.kind == "scan")
    yield "site", found.description, proper(found.description)
    for d in devices:
        yield "note", d.get("notes"), proper(d.get("notes"))
        yield "name", d.get("alias"), proper(d.get("alias"))


def _asked(diagnostic: Diagnosis | None) -> list[str]:
    """The host that a diagnostic was about. The inventory can ignore it."""
    target = re.sub(r"^\w+://", "", diagnostic.target) if diagnostic else ""
    return [] if not target or PLACE.search(target) else [re.split(r"[/:]", target)[0]]


def _texts(value: Any) -> Iterator[str]:
    """Every text inside the records, whatever its depth."""
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            if key != "probed":                # Ranges, which only count for the networks.
                yield from _texts(key)
                yield from _texts(item)
    elif isinstance(value, (list, tuple, set)):
        for item in value:
            yield from _texts(item)
    elif isinstance(value, Graph):
        for node in value.nodes.values():      # Their devices are already in the inventory.
            yield from _texts((node.id, node.title, node.subtitle, node.note))
        yield from _texts((value.edges, value.notes))
    elif is_dataclass(value) and not isinstance(value, (type, AddressSet)):
        for part in fields(value):
            yield from _texts(getattr(value, part.name))
    elif value is not None and not isinstance(value, (int, float, AddressSet)):
        yield str(value)


def _addresses(texts: str) -> Iterator[IP]:
    for match in PLACE.finditer(texts):
        if match["ip"]:
            try:
                found = ip_interface(ZONE.sub("", match["ip"]))
            except ValueError:
                continue                       # A time or a version.
            if "/" not in match["ip"] or found.ip != found.network.network_address:
                yield found.ip


def _networks(found: Records, texts: str) -> Iterable[Net]:
    """The networks that give its structure to the plan: declared, observed, or read in a text."""
    known: set[Net] = {e.network for e in found.scope.entries}
    known |= {n.network for n in found.graph.nodes.values() if n.network is not None}
    for run in found.runs:
        for low, high in (*run.targets.dump(), *run.probed.dump()):
            known.add(enclosing(ip_address(low), ip_address(high)))
    for match in PLACE.finditer(texts):
        if match["ip"] and "/" in match["ip"]:
            try:
                known.add(ip_interface(ZONE.sub("", match["ip"])).network)
            except ValueError:
                continue
    return {n for n in known if 0 < n.prefixlen < n.max_prefixlen}
