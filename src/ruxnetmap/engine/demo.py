"""A complete network that does not exist, to discover the program without scanning anything.

The devices are described in `data/demo.toml`. They go through the same storage, correlation, audit
and topology as real observations. The workspace is marked as synthetic: it says so everywhere, and
no scan can start from it.
"""
from __future__ import annotations

import tomllib
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address, ip_interface
from typing import Any

from ruxnetmap.config import DATA
from ruxnetmap.core.evidence import score
from ruxnetmap.core.i18n import _
from ruxnetmap.core.model import Hop, HostRecord, LinkFact, PortState, ServiceFact
from ruxnetmap.core.text import iso
from ruxnetmap.engine.digest import digest
from ruxnetmap.scope.plan import ScopeEntry
from ruxnetmap.scope.targets import AddressSet
from ruxnetmap.storage.workspace import Workspace, Workspaces

DOMAIN = "atelier.example"
TESTED = "1-1024,1883,3000,3306,3389,5000-5001,5432,5900,6379,8006,8080,9090,9100"
# Attributes that a managed device gives by SNMP or LLDP. The others come from the services.
MANAGED = {"snmp.capability": ("snmp", "ipForwarding", 90), "lldp.capability": ("lldp", "system capabilities", 95),
           "role": ("local system", "routing table", 100), "http.title": ("http", "tcp/80", 60),
           "mdns.service": ("mdns", "service announcement", 90), "model": ("mdns", "txt record", 80),
           "vendor": ("snmp", "entity", 95), "workgroup": ("netbios", "node status", 75),
           "smb.dialects": ("nmap", "smb-protocols", 90)}


def create(stores: Workspaces, now: datetime | None = None) -> Workspace:
    """Build the demonstration as a new workspace, with its history."""
    data = tomllib.loads((DATA / "demo.toml").read_text("utf-8"))
    now = now or datetime.now(UTC)
    ws = stores.create(_("Demonstration"), _("Synthetic network: no device of this workspace exists."),
                       [ScopeEntry.parse(s["network"], label=s["label"], vlan=s["vlan"]) for s in data["segment"]])
    ws.db.set_meta("synthetic", True)
    policy = dict(data["policy"])
    ws.save_policy(policy.pop("name"), policy)
    networks = AddressSet.of(*(s["network"] for s in data["segment"]))
    for number, days in enumerate(data["scans"]):
        moment = now - timedelta(days=days, minutes=20)
        run = ws.runs.start(
            "scan",
            profile="audit",
            interface="Ethernet",
            vantage=data["vantage"],
            targets=networks,
            tools={"Demonstration": "1"},
            started_at=iso(moment),
            label=_("Synthetic scan {number}", number=number + 1),
        )
        present = [d for d in data["device"] if d.get("since", 0) <= number and number not in d.get("absent", ())]
        seen = moment + timedelta(minutes=2)
        records = [r for d in present for r in _records(d, number, seen, now, data["vantage"])]
        ws.runs.save(run, records)
        ws.runs.save_links(run, _links(present, number, iso(seen)))
        ws.runs.finish(run, "completed", coverage={"probed": networks.dump()},
                       finished_at=iso(moment + timedelta(minutes=6)))
        digest(ws, run)
    _decisions(ws, data["device"], iso(now - timedelta(days=data["scans"][0], hours=-3)))
    return ws


def _address(device: dict[str, Any], number: int) -> list[str]:
    """The addresses at this scan. A lease can change between two of them."""
    moves = [
        ip for scan, ip in sorted(device.get("moves", {}).items(), key=lambda m: int(m[0])) if int(scan) <= number
    ]
    return [moves[-1]] if moves else device["ips"]


def _records(device: dict[str, Any], number: int, seen: datetime, now: datetime,
             vantage: str) -> list[HostRecord]:
    at, home = iso(seen), ip_interface(vantage).network
    found = []
    for ip in _address(device, number):
        near = ip_address(ip) in home
        record = HostRecord(ip_address(ip), device["mac"], "up", "arp-reply" if near else "echo-reply",
                            0.4 if near else 0.9, at)
        if device["name"]:
            record.add("hostname", f"{device['name']}.{DOMAIN}", "dns", "ptr", score("hostname", "dns", "ptr"), at)
        if system := device.get("os"):
            text, source, method = system
            record.add("os", text, source, method, score("os", source, method, 70), at)
        for name in ("model", "serial"):
            if name in device:
                record.add(name, device[name], "snmp", "entity", score(name, "snmp", "entity"), at)
        for name, value in device.get("facts", {}).items():
            source, method, trust = MANAGED[name]
            for item in value if isinstance(value, list) else [value]:
                record.add(name, item, source, method, trust, at)
        record.ports = {"tcp": TESTED, "tcp.rest": "closed"}
        record.services = _services(device, number, seen, now)
        if not near:
            record.hops = [Hop(1, str(next(home.hosts())), 0.4), Hop(2, ip, 0.9)]
        found.append(record)
    return found


def _services(device: dict[str, Any], number: int, seen: datetime, now: datetime) -> list[ServiceFact]:
    lines = {line.split()[0]: line for line in device.get("services", ())}
    for scan, changed in device.get("later", {}).items():
        if int(scan) <= number:
            lines |= {line.split()[0]: line for line in changed}
    found = []
    for line in lines.values():
        port, name, *software = line.split()
        version = software[-1] if len(software) > 1 or (software and software[0][:1].isdigit()) else ""
        product = " ".join(software[:-1] if version else software)
        service = ServiceFact("tcp", int(port), PortState.OPEN, "nmap", "service detection", 95 if product else 85,
                              iso(seen), name=name, product=product, version=version)
        tls = device.get("tls")
        if tls and tls["port"] == int(port):
            service.tunnel, service.tls = "ssl", _certificate(device, tls, now)
        found.append(service)
    return found


def _certificate(device: dict[str, Any], tls: dict[str, Any], now: datetime) -> dict[str, Any]:
    name = f"{device['name']}.{DOMAIN}"
    old = tls["days"] < 0
    return {
        "source": "tls",
        "negotiated": "TLSv1.2" if old else "TLSv1.3",
        "versions": ["TLSv1", "TLSv1.1", "TLSv1.2"] if old else ["TLSv1.2", "TLSv1.3"],
        "trust": "certificate has expired" if old else "trusted",
        "certificate": {
            "subject": f"CN={name}",
            "issuer": f"CN={tls['issuer']}",
            "common_name": name,
            "names": [name],
            "not_before": iso(now - timedelta(days=300)),
            "not_after": iso(now + timedelta(days=tls["days"], hours=6)),
            "key": "RSA",
            "bits": 2048,
            "signature": "sha256WithRSAEncryption",
            "self_signed": False,
            "authority": False,
        },
    }


def _links(present: list[dict[str, Any]], number: int, at: str) -> list[LinkFact]:
    """Neighbours announced by LLDP, and addresses learned by the switches."""
    places = {d["name"]: _address(d, number)[0] for d in present if d["name"]}
    found = []
    for device in present:
        parent, port, own, how = device.get("link") or ("", "", "", "")
        if parent not in places:
            continue
        if how == "lldp":
            found.append(
                LinkFact(
                    "physical",
                    f"ip:{places[parent]}",
                    f"mac:{device['mac']}",
                    "lldp",
                    "remote table",
                    95,
                    at,
                    port,
                    own,
                    {"name": device["name"]},
                )
            )
        else:
            found.append(LinkFact("forwarding", f"ip:{places[parent]}", f"mac:{device['mac']}", "snmp",
                                  "forwarding table", 70, at, port))
    return found


def _decisions(ws: Workspace, described: list[dict[str, Any]], at: str) -> None:
    """What an administrator would have entered after the first scan."""
    by_mac = {mac: d.id for d in ws.inventory.devices(everything=True) for mac in d.macs}
    for item in described:
        device = by_mac.get(item["mac"])
        if device is None:
            continue
        for attribute, value in item.get("manual", {}).items():
            ws.inventory.set_manual(device, attribute, value)
        if item.get("tags"):
            ws.inventory.set_tags(device, item["tags"])
        if item["name"]:
            ws.inventory.set_manual(device, "approved", "yes")
    ws.db.execute("UPDATE changes SET at = ? WHERE kind = 'manual'", (at,))
    ws.db.execute("UPDATE manual SET at = ?", (at,))
    from ruxnetmap.audit.engine import evaluate
    evaluate(ws)
