"""One verified fact, with its evidence, what it may mean and what to do next."""
from __future__ import annotations

from collections.abc import Iterable
from typing import Any

from PySide6.QtGui import QPainter
from PySide6.QtWidgets import QWidget

from ruxnetmap.core.i18n import _
from ruxnetmap.diagnostics.model import Step, Verdict
from ruxnetmap.ui import icons
from ruxnetmap.ui.icons import MARKS
from ruxnetmap.ui.theme import color, theme
from ruxnetmap.ui.widgets import KeyValues, Label, column, row


class Fact(QWidget):
    """What was observed comes first. What is only supposed is announced as such."""

    def __init__(self, title: Any, mark: tuple[str, str], *, state: tuple[str, str] = ("", ""), result: Any = None,
                 evidence: Iterable[Any] = (), hypothesis: Any = None, following: Any = None, fix: Any = None,
                 rail: bool = False):
        super().__init__()
        self.mark, self.rail = mark, rail
        head = row(Label(title, bold=True, wrap=True, select=True), Label(state[0], tone=state[1]), gap=16)
        head.setStretch(0, 1)
        content = column(head, margins=(40, 10, 16, 11), gap=3)
        if result is not None:
            content.addWidget(Label(result, wrap=True, select=True))
        for text in evidence:
            content.addWidget(Label(text, tone="muted", size=-0.5, wrap=True, select=True))
        pairs = [(name, text) for name, text in ((_("Hypothesis"), hypothesis), (_("Next check"), following),
                                                 (_("Possible fix"), fix)) if text is not None]
        if pairs:
            content.addSpacing(3)
            content.addWidget(KeyValues(pairs, width=96))
        self.setLayout(content)
        self.setAccessibleName(". ".join(str(t) for t in (title, state[0], result) if t))

    def paintEvent(self, event) -> None:
        t, painter = theme(), QPainter(self)
        painter.fillRect(0, self.height() - 1, self.width(), 1, color(t.line, 130))
        if self.rail:
            painter.fillRect(20, 0, 1, self.height(), color(t.line))
            painter.fillRect(11, 9, 20, 20, color(t.panel))
        icons.draw(painter, self.mark[0], 12, 10, 17, getattr(t, self.mark[1]), width=1.8)


class StepView(Fact):
    """One check of a diagnostic, linked to the previous one."""

    def __init__(self, step: Step):
        tone = {Verdict.OK: "accent", Verdict.FAILED: "alert", Verdict.NOTICE: "warn"}.get(step.verdict, "muted")
        super().__init__(step.title, MARKS[step.verdict], state=(_(step.verdict.label), tone), result=step.result,
                         evidence=step.evidence, hypothesis=step.hypothesis, following=step.following, fix=step.fix,
                         rail=True)
        self.step = step
