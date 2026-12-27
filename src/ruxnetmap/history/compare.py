"""Compare two inventories: snapshots of one workspace, or files exported elsewhere."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any

from ruxnetmap.core.inventory import Presence, sort_ip
from ruxnetmap.core.mac import is_local
from ruxnetmap.history.changes import describe, nature
from ruxnetmap.history.document import open_services, title, value

# What an operator wants to be told about. Internal attributes are left out.
COMPARED = ("hostname", "type", "vendor", "model", "os", "firmware", "serial", "location", "owner", "criticality",
            "vlan")
ABSENT = (Presence.NOT_OBSERVED, Presence.UNREACHABLE)


@dataclass(frozen=True, slots=True)
class Difference:
    kind: str
    subject: str = ""
    before: str = ""
    after: str = ""
    detail: str = ""

    @property
    def nature(self) -> str:
        return nature(self.kind)

    def __str__(self) -> str:
        return describe(self.kind, self.subject, self.before, self.after)


@dataclass(slots=True)
class DeviceDifference:
    id: str
    title: str
    ip: str
    status: str                      # new, returned, missing, changed
    presence: str
    differences: list[Difference] = field(default_factory=list)


@dataclass(slots=True)
class Comparison:
    before: dict[str, Any]           # date, workspace and scan of each side
    after: dict[str, Any]
    devices: list[DeviceDifference] = field(default_factory=list)
    unchanged: int = 0
    notices: list[str] = field(default_factory=list)

    def of(self, status: str) -> list[DeviceDifference]:
        return [d for d in self.devices if d.status == status]

    def count(self, kind: str) -> int:
        return sum(d.kind == kind for device in self.devices for d in device.differences)

    @property
    def empty(self) -> bool:
        return not self.devices


def compare(old: dict[str, Any], new: dict[str, Any]) -> Comparison:
    result = Comparison(_side(old), _side(new))
    pairs, lost, added = _pair(old, new)
    old_findings, new_findings = _findings(old), _findings(new)
    for before, after in pairs:
        differences = _differences(before, after)
        differences += _finding_differences(old_findings[before["id"]], new_findings[after["id"]])
        was, now = (Presence(d.get("presence", "observed")) for d in (before, after))
        status = "changed"
        if was is not now and now in ABSENT and was not in ABSENT:
            status = "missing"
        elif was in ABSENT and now is Presence.OBSERVED:
            status = "returned"
        elif was is not now:
            differences.insert(0, Difference("value.changed", "presence", was, now))
        if differences or status != "changed":
            result.devices.append(_entry(after, status, now, differences))
        else:
            result.unchanged += 1
    for item in added:
        services = sorted(open_services(item).items(), key=_port)
        found = [Difference("service.opened", key, "", _service(s)) for key, s in services]
        result.devices.append(_entry(item, "new", item.get("presence", ""),
                                     found + _finding_differences({}, new_findings[item["id"]])))
    for item in lost:
        # The later document does not contain it at all: it was removed, or never imported there.
        result.devices.append(_entry(item, "missing", Presence.REMOVED, []))
    order = {"new": 0, "returned": 1, "missing": 2, "changed": 3}
    result.devices.sort(key=lambda d: (order[d.status], sort_ip(d.ip)))
    return result


def _side(document: dict[str, Any]) -> dict[str, Any]:
    scan = document.get("scan") or {}
    return {"at": document["generated_at"], "workspace": (document.get("workspace") or {}).get("name", ""),
            "profile": scan.get("profile", ""), "tested": scan.get("tested", []),
            "devices": len(document["devices"])}


def _entry(item: dict[str, Any], status: str, presence: str, differences: list[Difference]) -> DeviceDifference:
    ips = sorted((a["ip"] for a in item["addresses"] if a.get("ip") and a.get("current", True)), key=sort_ip)
    return DeviceDifference(item["id"], title(item), ips[0] if ips else "", status, str(presence), differences)


def _pair(old: dict[str, Any], new: dict[str, Any]) -> tuple[list[tuple[dict, dict]], list[dict], list[dict]]:
    """Associate the devices of both documents, by identifier, then by what identifies them best."""
    left, right = {d["id"]: d for d in old["devices"]}, {d["id"]: d for d in new["devices"]}
    pairs = [(left.pop(i), right.pop(i)) for i in list(left) if i in right]
    for keys in (_hardware, _names, _ips):
        index: dict[str, list[str]] = defaultdict(list)
        for i, item in right.items():
            for key in keys(item):
                index[key].append(i)
        for i, item in list(left.items()):
            found = {j for key in keys(item) for j in index.get(key, ()) if j in right}
            # An ambiguous correspondence is not a correspondence.
            if len(found) == 1:
                pairs.append((left.pop(i), right.pop(found.pop())))
    return pairs, list(left.values()), list(right.values())


def _hardware(item: dict[str, Any]) -> set[str]:
    return {a["mac"] for a in item["addresses"] if a.get("mac") and not is_local(a["mac"])}


def _names(item: dict[str, Any]) -> set[str]:
    name = (value(item, "alias") or value(item, "hostname")).rstrip(".").casefold()
    return {name} if name else set()


def _ips(item: dict[str, Any]) -> set[str]:
    return {a["ip"] for a in item["addresses"] if a.get("ip") and a.get("current", True)}


def _port(item: tuple[str, Any]) -> tuple[str, int]:
    proto, _, port = item[0].partition("/")
    return proto, int(port)


def _service(service: dict[str, Any]) -> str:
    software = " ".join(str(service.get(k) or "") for k in ("product", "version")).strip()
    return " ".join(filter(None, (str(service.get("name") or ""), software)))


def _differences(old: dict[str, Any], new: dict[str, Any]) -> list[Difference]:
    found = [Difference("value.changed", name, value(old, name), value(new, name)) for name in COMPARED
             if value(old, name) != value(new, name)]
    before, after = _ips(old), _ips(new)
    found += [Difference("address.added", ip, "", ip) for ip in sorted(after - before, key=sort_ip)]
    found += [Difference("address.removed", ip, ip, "") for ip in sorted(before - after, key=sort_ip)]
    was, now = open_services(old), open_services(new)
    for key, service in sorted(now.items(), key=_port):
        if key not in was:
            found.append(Difference("service.opened", key, "", _service(service)))
            continue
        if _service(was[key]) != _service(service):
            found.append(Difference("service.changed", key, _service(was[key]), _service(service)))
        one, two = (((s.get("tls") or {}).get("certificate") or {}) for s in (was[key], service))
        if one.get("sha256") and two.get("sha256") and one["sha256"] != two["sha256"]:
            found.append(Difference("certificate.changed", key, one["sha256"], two["sha256"],
                                    str(two.get("not_after") or "")))
    for key, service in sorted(was.items(), key=_port):
        if key not in now:
            found.append(Difference("service.closed", key, _service(service), ""))
    return found


def _findings(document: dict[str, Any]) -> dict[str, dict[tuple, dict[str, Any]]]:
    found: dict[str, dict[tuple, dict[str, Any]]] = defaultdict(dict)
    for item in document["findings"]:
        found[str(item.get("device"))][item.get("rule"), item.get("service"), item.get("subject")] = item
    return found


def _finding_differences(old: dict[tuple, dict[str, Any]], new: dict[tuple, dict[str, Any]]) -> list[Difference]:
    from ruxnetmap.audit.rules import RULES

    def text(item: dict[str, Any]) -> str:
        rule = RULES.get(str(item.get("rule")))
        params = item.get("params")
        return rule.text("title", params if isinstance(params, dict) else {}) if rule else str(item.get("rule"))
    return ([Difference("finding.new", k[1] or "", "", text(v), str(v.get("severity"))) for k, v in new.items()
             if k not in old]
            + [Difference("finding.resolved", k[1] or "", text(v), "", str(v.get("severity")))
               for k, v in old.items() if k not in new])
