"""One verified fact after the other: what was measured, and what it suggests."""
from __future__ import annotations

from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

from ruxnetmap.core.i18n import N_, Message


class Verdict(StrEnum):
    OK = "ok"
    NOTICE = "notice"          # unusual, does not explain a failure by itself
    FAILED = "failed"
    UNKNOWN = "unknown"        # the test could not be done, or proves nothing

    @property
    def label(self) -> str:
        return {"ok": N_("Works"), "notice": N_("To check"), "failed": N_("Problem"),
                "unknown": N_("Undetermined")}[self.value]


OK, NOTICE, FAILED, UNKNOWN = Verdict.OK, Verdict.NOTICE, Verdict.FAILED, Verdict.UNKNOWN
say = Message.of
Form = Callable[[Message], Any]


@dataclass(slots=True)
class Step:
    """The result is observed. The hypothesis is an interpretation, and is always presented as such."""
    id: str
    title: Message
    verdict: Verdict
    result: Message
    evidence: list[Message] = field(default_factory=list)
    hypothesis: Message | None = None
    following: Message | None = None     # what to check next
    fix: Message | None = None
    data: dict[str, Any] = field(default_factory=dict)

    def dump(self, form: Form = Message.dump) -> dict[str, Any]:
        """Ready for JSON. The texts keep their values apart, `form=str` gives them in the current language."""
        found: dict[str, Any] = {"id": self.id, "title": form(self.title), "verdict": str(self.verdict),
                                 "result": form(self.result), "evidence": [form(e) for e in self.evidence]}
        for name in ("hypothesis", "following", "fix"):
            if (text := getattr(self, name)) is not None:
                found[name] = form(text)
        return found | ({"data": self.data} if self.data else {})

    @classmethod
    def load(cls, data: dict[str, Any]) -> Step:
        def text(name: str) -> Message | None:
            return Message.load(data[name]) if name in data else None
        return cls(data["id"], Message.load(data["title"]), Verdict(data["verdict"]), Message.load(data["result"]),
                   [Message.load(e) for e in data.get("evidence", ())], text("hypothesis"), text("following"),
                   text("fix"), data.get("data", {}))


def telling(steps: Iterable[Step]) -> list[Step]:
    """The steps that can explain a problem.

    What the inventory remembers is a context, neither a problem nor a success. A router that refuses the echo
    requests explains nothing when a connection crosses it, as many firewalls want. Only the names and the verdicts
    of the steps count here, because an anonymous copy has no data left.
    """
    found = [s for s in steps if s.id != "memory"]
    crossed = any(s.id in ("port", "ports", "moved", "internet") and s.verdict in (OK, NOTICE) for s in found)
    return [s for s in found if not (crossed and s.id == "echo" and s.verdict is FAILED)]


def decisive(steps: Iterable[Step]) -> Step | None:
    """The first problem in the order of the layers explains the ones that follow.

    A search made after it can find where the device or the service went, which explains even more.
    """
    useful = telling(steps)
    return next((s for s in useful if s.id in ("elsewhere", "moved") and s.verdict is NOTICE), None) or \
        next((s for v in (FAILED, NOTICE) for s in useful if s.verdict is v), None)


@dataclass(slots=True)
class Diagnosis:
    scenario: str
    title: Message
    target: str
    steps: list[Step] = field(default_factory=list)
    conclusion: Message | None = None
    verdict: Verdict = UNKNOWN

    @property
    def cause(self) -> Step | None:
        """The step that gives the conclusion, if there is a problem."""
        return decisive(self.steps)

    def dump(self, form: Form = Message.dump) -> dict[str, Any]:
        return {"scenario": self.scenario, "title": form(self.title), "target": self.target,
                "verdict": str(self.verdict), "steps": [s.dump(form) for s in self.steps],
                "conclusion": form(self.conclusion) if self.conclusion else None}

    @classmethod
    def load(cls, data: dict[str, Any]) -> Diagnosis:
        """Read a dump, or a line of `Workspace.diagnostics`."""
        return cls(data["scenario"], Message.load(data["title"]), data.get("target", ""),
                   [Step.load(s) for s in data["steps"]],
                   Message.load(data["conclusion"]) if data.get("conclusion") else None, Verdict(data["verdict"]))
