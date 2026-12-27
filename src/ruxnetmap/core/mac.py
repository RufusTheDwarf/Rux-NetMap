"""MAC address parsing and the properties that matter for identity."""
from __future__ import annotations

import re

_HEX = re.compile(r"[0-9A-Fa-f]{12}")

# Addresses shared by design between several routers. They identify a service, not a device.
_VIRTUAL_ROUTER = (
    ("00005E0001", "VRRP IPv4"), ("00005E0002", "VRRP IPv6"), ("00000C07AC", "HSRP"),
    ("00000C9FF", "HSRP v2"), ("0007B4", "GLBP"),
)


def parse_mac(value: str | bytes | None) -> str | None:
    """Canonical upper-case form, or None if the value cannot identify one interface."""
    if value is None:
        return None
    raw = value.hex() if isinstance(value, bytes) else re.sub(r"[\s:.\-]", "", str(value))
    if not _HEX.fullmatch(raw):
        return None
    octets = bytes.fromhex(raw)
    if octets[0] & 1 or not any(octets):
        return None
    return octets.hex(":").upper()


def is_local(mac: str) -> bool:
    """Locally administered: randomised, assigned by a hypervisor, or set by hand."""
    return bool(int(mac[:2], 16) & 2)


def virtual_router(mac: str) -> str | None:
    raw = mac.replace(":", "")
    return next((label for prefix, label in _VIRTUAL_ROUTER if raw.startswith(prefix)), None)


def from_eui64(ip) -> str | None:
    """MAC embedded in an IPv6 interface identifier built from EUI-64, if any."""
    raw = ip.packed[8:]
    if raw[3:5] != b"\xff\xfe":
        return None
    return parse_mac(bytes([raw[0] ^ 2]) + raw[1:3] + raw[5:])
