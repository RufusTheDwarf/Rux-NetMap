"""What follows every run, whether it was scanned, imported or recovered."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from ruxnetmap.audit.engine import evaluate
from ruxnetmap.core.i18n import Message
from ruxnetmap.history.document import build
from ruxnetmap.intel.correlate import Correlator, Summary

if TYPE_CHECKING:
    from ruxnetmap.storage.workspace import Workspace


@dataclass(slots=True)
class Digest:
    summary: Summary
    findings: dict[str, Any] = field(default_factory=dict)
    snapshot: int | None = None

    @property
    def notices(self) -> list[Message]:
        return [*self.summary.notices, *self.findings.get("notices", ())]


def digest(ws: Workspace, run_id: int) -> Digest:
    """Update the inventory, evaluate it again, then keep a copy to compare with later."""
    summary = Correlator(ws).apply(run_id)
    findings = evaluate(ws, run_id)
    snapshot = ws.snapshots.save(build(ws, run_id), run_id=run_id)
    ws.snapshots.prune(int(ws.setting("keep_snapshots")))
    return Digest(summary, findings, snapshot)
