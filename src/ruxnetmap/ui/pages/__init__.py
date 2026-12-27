"""The pages of the main window, in the order of the navigation."""
from __future__ import annotations

from ruxnetmap.ui.page import Page
from ruxnetmap.ui.pages.dashboard import Dashboard
from ruxnetmap.ui.pages.devices import Devices
from ruxnetmap.ui.pages.diagnostics import Diagnostics
from ruxnetmap.ui.pages.discovery import Discovery
from ruxnetmap.ui.pages.history import History
from ruxnetmap.ui.pages.reports import Reports
from ruxnetmap.ui.pages.security import Security
from ruxnetmap.ui.pages.services import Services
from ruxnetmap.ui.pages.settings import Settings
from ruxnetmap.ui.pages.topology import Topology
from ruxnetmap.ui.pages.traffic import Traffic

PAGES: list[type[Page]] = [Dashboard, Discovery, Topology, Devices, Services, Security, Diagnostics, Traffic,
                           History, Reports, Settings]
