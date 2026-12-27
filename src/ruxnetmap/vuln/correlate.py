"""Turn assessments into findings, with the public figures that help to order the work."""
from __future__ import annotations

from collections.abc import Iterable, Iterator
from typing import Any

from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import Device, Service
from ruxnetmap.core.model import Severity
from ruxnetmap.storage.findings import Finding
from ruxnetmap.vuln.assess import Assessment, Assessor, Component, State, components
from ruxnetmap.vuln.database import Cve, VulnDB


def correlate(vulns: VulnDB, devices: Iterable[Device]) -> Iterator[Finding]:
    judge = Assessor(vulns)
    known: dict[str, Cve] = {}
    for device in devices:
        for component, service in components(device):
            assessments = judge.assess(component)
            missing = [a.cve for a in assessments if a.cve not in known]
            known.update(vulns.cves(missing) if missing else {})
            unknown = [a for a in assessments if a.state is State.INSUFFICIENT]
            if unknown:
                yield _packaged(device, service, component, unknown, known)
            for assessment in assessments:
                if assessment.state is State.POTENTIAL:
                    yield _finding(device, service, component, assessment, known.get(assessment.cve))


def _finding(device: Device, service: Service | None, component: Component, item: Assessment,
             cve: Cve | None) -> Finding:
    params: dict[str, Any] = {"cve": item.cve, "product": component.label, "description": "", "fixed": item.fixed,
                              "condition": item.condition}
    severity, evidence = Severity.INFO, list(item.reasons)
    if cve is not None:
        severity = cve.severity
        params |= {"description": cve.summary, "cvss": cve.score, "cvss_version": cve.cvss, "epss": cve.epss,
                   "percentile": cve.percentile, "published": cve.published[:10], "modified": cve.modified[:10],
                   "reference": cve.references[0][0] if cve.references else cve.url}
        if cve.kev:
            # Exploitation has been observed: the theoretical score is no longer the best guide.
            severity = max(severity, Severity.HIGH, key=lambda s: s.rank)
            params |= {"kev": cve.kev["added"], "ransomware": cve.kev["ransomware"]}
            evidence.append(Message.of("Listed by the CISA as exploited since {date}.", date=cve.kev["added"]))
    return Finding("cve", "vulnerability", severity, item.score, device.id, service.key if service else "",
                   item.cve, params, [m.dump() for m in evidence], "vulnerability data",
                   last_seen=service.last_seen if service else device.last_seen)


def _packaged(device: Device, service: Service | None, component: Component, items: list[Assessment],
              known: dict[str, Cve]) -> Finding:
    exploited = sorted(a.cve for a in items if (c := known.get(a.cve)) and c.kev)
    evidence = [Message.of("{service} announces {product}.", service=service.key if service else device.title,
                           product=component.evidence)]
    if exploited:
        evidence.append(Message.of("Listed by the CISA as exploited among them: {cves}.",
                                   cves=", ".join(exploited[:6])))
    params = {"product": component.label, "distribution": component.distribution, "count": len(items),
              "cves": sorted((a.cve for a in items), reverse=True)[:200], "exploited": exploited}
    return Finding("cve-packaged", "vulnerability", Severity.INFO, max(a.score for a in items), device.id,
                   service.key if service else "", component.names[0][2], params, [m.dump() for m in evidence],
                   "vulnerability data", last_seen=service.last_seen if service else device.last_seen)
