"""What was seen: devices, map and exposed services."""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import TYPE_CHECKING

from ruxnetmap.core.i18n import _, plural
from ruxnetmap.core.inventory import Device, Service
from ruxnetmap.core.model import Severity
from ruxnetmap.reporting import drawing
from ruxnetmap.reporting import terms as t
from ruxnetmap.reporting.model import Block, Cell, Column, Figure, Row, Span, Table, Text
from ruxnetmap.reporting.ranking import REACHES
from ruxnetmap.topology.graph import Certainty, Layer, unplaced

if TYPE_CHECKING:
    from ruxnetmap.reporting.audit import Audit

NOTES = 12          # remarks of the map written one by one


# Inventory

def inventory(a: Audit) -> list[Block]:
    devices = a.f.devices
    if not devices:
        return [Text(_("No device is known in this workspace yet."))]
    kinds = Counter(d.type for d in devices)
    high = max(kinds.values())
    blocks: list[Block] = [
        Text(_("Addresses and open ports are observed. The type, the maker and the system are deduced from what a "
               "device announces: in italics when the deduction is uncertain.")),
        Text(t.unseen(devices)),
        Table("types", _("Devices by type"), (Column("type", _("Type")), Column("devices", _("Devices"), "bar")), [
            Row((Span(_(k.label), value=k.value), t.bar(n, high)))
            for k, n in sorted(kinds.items(), key=lambda x: (-x[1], x[0]))], narrow=True),
        Table("devices", _("Devices"), (
            Column("name", _("Device")), Column("type", _("Type"), under=True),
            Column("address", _("Address"), "id"), Column("hardware", _("Hardware address"), "id", under=True),
            Column("product", _("Maker and model")), Column("system", _("System")),
            Column("ports", _("Open ports"), "number"), Column("state", _("State"), "id", True),
            Column("risk", _("Highest severity"), "id"), Column("cves", _("CVE to check"), "number")), [
                Row((a.device(d.id, whole=True), t.deduced(d.values.get("type"), _(d.type.label), d.type),
                     "\n".join(d.ips),
                     "\n".join(d.macs), _product(d), t.deduced(d.values.get("os")), len(d.open_services),
                     t.presence(d.presence), t.severity(Severity(d.risk)) if d.risk else "",
                     len(a.cves[d.id]) or None)) for d in devices],
            note=_("The severity comes from the findings. The vulnerabilities published for the announced versions "
                   "are counted apart, because they are not established.")
            if any(a.cves.values()) else "")]
    if a.f.gone:
        blocks.append(Text(plural(
            len(a.f.gone),
            "{count} device was removed or declared out of service by the operator. It is not listed.",
            "{count} devices were removed or declared out of service by the operator. They are not listed."),
            "note"))
    return blocks


def _product(device: Device) -> Cell:
    maker, model = device.values.get("vendor"), device.values.get("model")
    if model is not None and (maker is None or maker.value.casefold() in model.value.casefold()):
        return t.deduced(model)
    if maker is None:
        card = device.get("nic_vendor")
        return Span(_("Network card: {name}", name=card), "muted") if card else ""
    if model is None:
        return t.deduced(maker)
    return t.deduced(min(maker, model, key=lambda v: v.score), f"{maker.value} {model.value}")


# Topology

def topology(a: Audit) -> list[Block]:
    graph = a.f.graph
    if not graph.nodes:
        return [Text(_("There is nothing to draw yet."))]
    blocks: list[Block] = [
        Text(_("A solid line was observed. A dashed line is a deduction. The software never invents a cable: a "
               "device without evidence of its position is only attached to its network."))]
    maps = list(drawing.networks(a.f))
    for number, (svg, description) in enumerate(maps, 1):
        a.cancel.check()
        title = _("Networks and their devices, {number} of {total}", number=number, total=len(maps)) \
            if len(maps) > 1 else _("Networks and their devices")
        blocks.append(Figure(f"map-{number}", title, svg, description))
    cables = sum(e.layer in (Layer.PHYSICAL, Layer.DECLARED) for e in graph.edges)
    if cables:
        blocks.append(Figure("cables", _("Known cables and radio links"), drawing.cables(a.f),
                             plural(cables, "Drawing of {count} link.", "Drawing of {count} links.")))
        if lost := len(unplaced(graph)):
            blocks.append(Text(plural(lost, "The physical position of {count} device is unknown.",
                                      "The physical position of {count} devices is unknown."), "note"))
    else:
        blocks.append(Text(_("No switch published its neighbours or its table of addresses, so the cables are "
                             "unknown."), "note"))
    links = [e for e in graph.edges if e.layer is not Layer.MEMBERSHIP]
    if links:
        blocks.append(Table("links", _("Links and routes"), (
            Column("a", _("From")), Column("a_port", _("Port"), "id", under=True), Column("b", _("To")),
            Column("b_port", _("Port"), "id", under=True), Column("kind", _("Kind"), "id"),
            Column("certainty", _("Certainty"), under=True), Column("evidence", _("Evidence"))), [
                Row((_end(a, e.a), e.a_port, _end(a, e.b), e.b_port, Span(_(e.layer.label), value=e.layer.value),
                     Span(_(e.certainty.label), "" if e.certainty is Certainty.CONFIRMED else "guess",
                          value=e.certainty.value), " ".join(map(str, e.evidence)))) for e in links]))
    remarks = list(dict.fromkeys(str(n) for n in (
        *graph.notes, *(n.note for n in graph.nodes.values() if n.kind != "junction")) if n is not None))
    blocks += [Text(text, "note") for text in remarks[:NOTES]]
    if len(remarks) > NOTES:
        blocks.append(Text(plural(len(remarks) - NOTES, "{count} other remark is not written here.",
                                  "{count} other remarks are not written here."), "note"))
    return blocks


def _end(a: Audit, node_id: str) -> Span:
    node = a.f.graph.nodes.get(node_id)
    return a.device(node_id) if node_id in a.known else Span(node.title if node else node_id)


# Exposed services

def services(a: Audit) -> list[Block]:
    offered: dict[tuple[str, int, str], list[tuple[Device, Service]]] = defaultdict(list)
    for device in a.f.devices:
        for service in device.open_services:
            offered[service.proto, service.port, service.name].append((device, service))
    if not offered:
        return [Text(_("No open port was observed."))]
    high = max(map(len, offered.values()))
    rows = []
    for (proto, port, _name), pairs in sorted(offered.items(), key=lambda x: (-len(x[1]), x[0])):
        best = max((s for _d, s in pairs), key=lambda s: s.score)
        software = sorted({s.software for _d, s in pairs if s.software})
        reach = Counter(_(REACHES[a.f.reach.get((d.id, s.key), "")]) for d, s in pairs)
        rows.append(Row((f"{proto}/{port}", t.program(best), t.bar(len(pairs), high),
                         t.shortened(software),
                         t.shares(Counter(t.encryption(s) for _d, s in pairs)), t.shares(reach),
                         a.devices(d.id for d, _s in pairs))))
    blocks: list[Block] = [
        Text(_("An open port is not a weakness by itself. The exposure tells from where a connection was accepted: "
               "the network of the device, another network through a router, or a public address.")),
        Table("services", _("Open ports"), (
            Column("port", _("Port"), "id"), Column("service", _("Service")),
            Column("devices", _("Devices"), "bar"), Column("software", _("Programs")),
            Column("encrypted", _("Encrypted"), "id"), Column("reach", _("Exposure"), "id"),
            Column("where", _("Where"))), rows)]
    certificates = [(d, s, s.tls, c) for d in a.f.devices for s in d.open_services
                    if s.tls and (c := s.tls.get("certificate"))]
    if certificates:
        certificates.sort(key=lambda x: (x[3].get("not_after") or "", a.numbers[x[0].id], x[1].port))
        blocks.append(Table("certificates", _("Certificates"), (
            Column("until", _("Valid until"), "id"), Column("device", _("Device")), Column("port", _("Port"), "id"),
            Column("subject", _("Issued to"), "long"), Column("issuer", _("Issued by"), "long"),
            Column("key", _("Key"), "id"), Column("versions", _("TLS versions accepted"))), [
                Row((t.when(c.get("not_after"), day=True), a.device(d.id), s.key, str(c.get("subject") or "-"),
                     _("Itself") if c.get("self_signed") else str(c.get("issuer") or "-"),
                     " ".join(str(x) for x in (c.get("key"), c.get("bits")) if x),
                     ", ".join(tls.get("versions") or ()) or _("Not tested"))) for d, s, tls, c in certificates]))
    return blocks
