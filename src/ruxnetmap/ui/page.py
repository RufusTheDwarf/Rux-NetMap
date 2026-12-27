"""Common behaviour of the pages of the main window."""
from __future__ import annotations

from typing import Any

from PySide6.QtWidgets import QWidget

from ruxnetmap.ui.session import Session


class Page(QWidget):
    """A page is updated when it is visible, and remembers that it must be when it is not."""
    id = ""
    title = ""
    icon = ""
    with_panel = True          # the panel of the selected device stays beside this page
    with_search = False        # the search of the window applies to this page

    def __init__(self, session: Session):
        super().__init__()
        self.session = session
        self._stale = True
        session.data_changed.connect(self._changed)
        session.workspace_changed.connect(self._changed)

    def _changed(self) -> None:
        self._stale = True
        if self.isVisible():
            self._update()

    def _update(self) -> None:
        if self._stale:
            self._stale = False
            self.refresh()

    def showEvent(self, event) -> None:
        super().showEvent(event)
        self._update()

    def refresh(self) -> None:
        """Display `session.data` again."""

    def receive(self, argument: Any) -> None:
        """Another part of the window opened this page for a precise reason: a search, a device, a finding."""
