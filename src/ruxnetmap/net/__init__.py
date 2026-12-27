"""Operating system adapters. Each one reads the native tables of its platform."""
from __future__ import annotations

import sys

from ruxnetmap.net.base import NetBackend


def native_backend() -> NetBackend:
    """Adapter for the current system. Raises OSError when the platform is not supported."""
    if sys.platform == "win32":
        from ruxnetmap.net.windows import WindowsNet
        return WindowsNet()
    if sys.platform.startswith("linux"):
        from ruxnetmap.net.linux import LinuxNet
        return LinuxNet()
    raise OSError(f"Active network functions are not available on {sys.platform}. "
                  "Imports, reports and offline workspaces still work.")
