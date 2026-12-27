"""The inventory as one self-contained document.

The same structure is used for the snapshots, the JSON export and the reports, so that any
two of them can be compared, even when they come from different computers.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import TYPE_CHECKING, Any

from ruxnetmap import config
from ruxnetmap.core.errors import ImportRejected
from ruxnetmap.core.inventory import Device
from ruxnetmap.core.model import PortState
from ruxnetmap.core.text import utc_now

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace

FORMAT = "rux-netmap-inventory"
SCHEMA = 2


def build(ws: Workspace, run_id: int | None = None, *, removed: bool = False) -> dict[str, Any]:
    """Everything needed to read, compare or import the inventory later."""
    runs = ws.runs.recent(1, finished=True) if run_id is None else [ws.runs.get(run_id)]
    run = runs[0] if runs else None
    return {
        "format": FORMAT, "schema_version": SCHEMA,
        "generator": {"name": config.APP, "version": config.VERSION},
        "generated_at": utc_now(),
        "workspace": {"id": ws.id, "name": ws.name, "description": ws.description},
        "scope": [{"network": str(e.network), "label": e.label, "excluded": e.excluded, "vlan": e.vlan}
                  for e in ws.scope().entries],
        "scan": {"id": run.id, "profile": run.profile or run.kind, "status": run.status,
                 "started_at": run.started_at, "finished_at": run.finished_at, "interface": run.interface,
                 "vantage": run.vantage, "tested": run.probed.dump(), "tools": run.tools} if run else None,
        "devices": [device(d) for d in ws.inventory.devices(everything=removed)],
        "links": [{"a": m.a, "b": m.b, "a_port": m.a_port, "b_port": m.b_port, "kind": m.kind, "note": m.note}
                  for m in ws.inventory.manual_links()],
        "findings": [{"id": f.id, "rule": f.rule, "device": f.device_id, "service": f.service, "subject": f.subject,
                      "severity": str(f.severity), "score": f.score, "status": str(f.status), "params": f.params,
                      "evidence": f.evidence, "note": f.note, "first_seen": f.first_seen, "last_seen": f.last_seen}
                     for f in ws.findings.select(open_only=True)],
    }


def device(d: Device) -> dict[str, Any]:
    return {
        "id": d.id, "name": d.name, "presence": str(d.presence), "presence_since": d.presence_since,
        "note": d.presence_note, "first_seen": d.first_seen, "last_seen": d.last_seen, "latency_ms": d.latency_ms,
        "tags": list(d.tags),
        "values": {name: {"value": v.value, "level": str(v.level), "score": v.score, "source": v.source,
                          "method": v.method, "seen_at": v.seen_at, "manual": v.manual}
                   for name, v in sorted(d.values.items())},
        "addresses": [{"ip": a.ip, "mac": a.mac, "first_seen": a.first_seen, "last_seen": a.last_seen,
                       "current": a.current} for a in d.addresses],
        "services": [{"protocol": s.proto, "port": s.port, "state": str(s.state), "name": s.name,
                      "product": s.product, "version": s.version, "extra": s.extra, "tunnel": s.tunnel,
                      "cpe": list(s.cpe), "tls": s.tls, "details": s.details, "source": s.source,
                      "method": s.method, "score": s.score, "first_seen": s.first_seen, "last_seen": s.last_seen}
                     for s in d.services],
    }


def read(path: Path) -> dict[str, Any]:
    """An inventory exported earlier, on this computer or on another one."""
    if path.stat().st_size > config.MAX_IMPORT_BYTES:
        raise ImportRejected('"{name}" is larger than the accepted limit.', name=path.name)
    try:
        data = json.loads(path.read_text("utf-8-sig"))
    except (ValueError, RecursionError) as exc:
        raise ImportRejected('"{name}" is not an inventory exported by Rux-NetMap.', name=path.name) from exc
    return check(data, path.name)


def check(data: Any, name: str = "") -> dict[str, Any]:
    """Validate a document read from a file before anything uses it."""
    problem = ImportRejected('"{name}" is not an inventory exported by Rux-NetMap.', name=name or "document")
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise problem
    if not isinstance(data.get("schema_version"), int) or data["schema_version"] > SCHEMA:
        raise ImportRejected('"{name}" was exported by a newer version of Rux-NetMap.', name=name or "document")
    devices = data.get("devices")
    if not isinstance(devices, list) or not isinstance(data.get("generated_at"), str):
        raise problem
    for item in devices:
        if not isinstance(item, dict) or not isinstance(item.get("id"), str):
            raise problem
        for key, kind in (("values", dict), ("addresses", list), ("services", list), ("tags", list)):
            if not isinstance(item.setdefault(key, kind()), kind):
                raise problem
        if not all(isinstance(v, dict) and isinstance(v.get("value"), str) for v in item["values"].values()) \
                or not all(isinstance(a, dict) for a in item["addresses"]) \
                or not all(isinstance(s, dict) and isinstance(s.get("port"), int) for s in item["services"]):
            raise problem
    for key in ("findings", "links", "scope"):
        if not isinstance(data.setdefault(key, []), list) or not all(isinstance(i, dict) for i in data[key]):
            raise problem
    return data


def value(item: dict[str, Any], attribute: str) -> str:
    found = item["values"].get(attribute)
    return str(found["value"]) if found else ""


def title(item: dict[str, Any]) -> str:
    current = [a for a in item["addresses"] if a.get("current", True)]
    return str(value(item, "alias") or value(item, "hostname").rstrip(".") or item.get("name")
               or next((a["ip"] for a in current if a.get("ip")), "")
               or next((a["mac"] for a in current if a.get("mac")), "") or item["id"][:8])


def open_services(item: dict[str, Any]) -> dict[str, dict[str, Any]]:
    return {f"{s.get('protocol', 'tcp')}/{s['port']}": s for s in item["services"]
            if s.get("state", "open") == PortState.OPEN}
