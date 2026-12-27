"""What this process, or one tool started by it, may do with raw packets.

The application itself never needs elevated rights. When a method does, only the tool
that uses it is elevated, for one run, after an explicit request of the operator.
"""
from __future__ import annotations

import os
import struct
import sys
from dataclasses import dataclass
from pathlib import Path

from ruxnetmap.core.process import find_tool
from ruxnetmap.core.text import clean

CAP_NET_ADMIN, CAP_NET_RAW = 12, 13


@dataclass(frozen=True, slots=True)
class PacketDriver:
    """The library that gives access to raw packets on this system."""
    name: str
    version: str = ""
    admin_only: bool = False

    def __str__(self) -> str:
        return f"{self.name} {self.version}".strip()


def is_admin() -> bool:
    if sys.platform == "win32":
        import ctypes
        try:
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except OSError:
            return False
    return os.geteuid() == 0


def has_capability(number: int) -> bool:
    """Effective Linux capability of this process."""
    try:
        with open("/proc/self/status", encoding="ascii") as status:
            line = next(x for x in status if x.startswith("CapEff:"))
    except (OSError, StopIteration):
        return False
    return bool(int(line.split()[1], 16) >> number & 1)


def file_capabilities(path: Path) -> int:
    """Permitted capabilities granted to a program by its file, as a bit mask."""
    if not sys.platform.startswith("linux"):
        return 0
    try:
        raw = os.getxattr(path, "security.capability")
    except OSError:
        return 0
    # struct vfs_cap_data: magic and flags, then pairs of permitted and inheritable sets.
    if len(raw) < 12:
        return 0
    return struct.unpack_from("<I", raw, 4)[0]


def npcap() -> PacketDriver | None:
    if sys.platform != "win32":
        return None
    import winreg

    def read(key: str, name: str) -> object:
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
                return winreg.QueryValueEx(handle, name)[0]
        except OSError:
            return None

    service = r"SYSTEM\CurrentControlSet\Services\npcap"
    if read(service, "ImagePath") is None:
        return None
    uninstall = r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\NpcapInst"
    return PacketDriver("Npcap", clean(read(uninstall, "DisplayVersion"), 40),
                        read(rf"{service}\Parameters", "AdminOnly") == 1)


def raw_packets(tool: Path) -> bool:
    """True when this tool can send raw packets with the current rights."""
    if sys.platform == "win32":
        driver = npcap()
        return driver is not None and (not driver.admin_only or is_admin())
    if is_admin():
        return not sys.platform.startswith("linux") or has_capability(CAP_NET_RAW)
    return bool(file_capabilities(tool) >> CAP_NET_RAW & 1)


def elevation() -> Path | None:
    """Program able to ask the operator for elevated rights for a single command."""
    if not sys.platform.startswith("linux") or is_admin():
        return None
    if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
        return None   # Without a graphical session, polkit has no way to ask.
    return find_tool("pkexec")
