"""Small builders to describe what a scan would have observed."""
from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fakes import IP
from ruxnetmap.core.evidence import score
from ruxnetmap.core.model import HostRecord, PortState, ServiceFact
from ruxnetmap.core.text import iso
from ruxnetmap.intel.correlate import Correlator
from ruxnetmap.scope.targets import AddressSet

START = datetime(2026, 6, 1, 8, 0, tzinfo=UTC)


class Timeline:
    """Successive runs, one per day unless told otherwise."""

    def __init__(self, workspace, network="192.168.42.0/24"):
        self.ws, self.network, self.day = workspace, AddressSet.of(network), 0
        self.last = 0

    @property
    def now(self):
        return iso(START + timedelta(days=self.day))

    def host(self, ip=None, mac=None, name=None, *, state="up", reason="echo-reply", latency=1.0, method="ptr",
             source="dns", services=(), tested=None, rest="closed", **facts):
        record = HostRecord(IP(ip) if ip else None, mac, state, reason, latency, self.now)
        if name:
            record.add("hostname", name, source, method, score("hostname", source, method))
        for attribute, value in facts.items():
            for item in value if isinstance(value, (list, tuple)) else [value]:
                record.add(attribute.replace("__", "."), item, "test", "given", 90)
        for service in services:
            record.services.append(service)
        if tested:
            record.ports = {"tcp": tested, "tcp.rest": rest}
        return record

    def tcp(self, port, name="", product="", version="", *, state="open", score=95, **options):
        return ServiceFact("tcp", port, PortState(state), "nmap", "probed" if score >= 55 else "table", score,
                           self.now, name=name, product=product, version=version, **options)

    def run(self, *records, probed=True, days=1, vantage=""):
        run = self.ws.runs.start("scan", profile="standard", targets=self.network, started_at=self.now,
                                 vantage=vantage)
        self.ws.runs.save(run, records)
        self.ws.runs.finish(run, "completed", finished_at=self.now,
                            coverage={"probed": self.network.dump()} if probed else {})
        summary = Correlator(self.ws).apply(run)
        self.day += days
        self.last = run
        return summary

    def devices(self):
        return self.ws.inventory.devices()

    def only(self):
        device, = self.devices()
        return device

    def kinds(self, run=None):
        return sorted(c.kind for c in self.ws.inventory.changes(run_id=run or self.last))
