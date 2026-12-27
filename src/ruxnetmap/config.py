"""Product identity, filesystem locations and hard limits shared by every front end."""
from __future__ import annotations

import os
import sys
from pathlib import Path

from ruxnetmap import __version__

APP = "Rux-NetMap"
AUTHOR = "Onlyrutsuu"
VERSION = __version__
PROJECT_URL = "https://github.com/RufusTheDwarf/Rux-NetMap"

PACKAGE = Path(__file__).resolve().parent
DATA = PACKAGE / "data"

# Scan limits. A plan can lower them, never raise them.
MAX_TARGETS = 65_536
DEFAULT_MAX_TARGETS = 4_096
MAX_WORKERS = 128
DEFAULT_WORKERS = 32
MAX_RATE = 2_000
DEFAULT_RATE = 200
MIN_TIMEOUT_MS = 100
MAX_TIMEOUT_MS = 5_000
DEFAULT_TIMEOUT_MS = 650
MAX_SCAN_SECONDS = 24 * 3600
DEFAULT_SCAN_SECONDS = 2 * 3600

# Limits applied to files supplied by the user or produced by external tools.
MAX_XML_BYTES = 1 << 30
MAX_IMPORT_BYTES = 256 << 20
MAX_CAPTURE_BYTES = 2 << 30
MAX_FEED_BYTES = 8 << 30          # vulnerability data once decompressed


def data_dir() -> Path:
    """Per-user storage. RUX_HOME redirects it, for tests and portable installs."""
    if override := os.environ.get("RUX_HOME"):
        return Path(override).expanduser()
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA")
        return (Path(base) if base else Path.home() / "AppData" / "Local") / "RUX"
    base = os.environ.get("XDG_DATA_HOME")
    return (Path(base) if base else Path.home() / ".local" / "share") / "RUX"
