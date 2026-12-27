"""DHCP messages (RFC 2131 and 2132): enough to ask who offers addresses, and to read captures."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from ipaddress import IPv4Address
from typing import Any

from ruxnetmap.core.text import clean

MAGIC = b"\x63\x82\x53\x63"
TYPES = {1: "DISCOVER", 2: "OFFER", 3: "REQUEST", 4: "DECLINE", 5: "ACK", 6: "NAK", 7: "RELEASE", 8: "INFORM",
         9: "FORCERENEW"}
_ADDRESSES = {1: "mask", 3: "gateways", 6: "dns", 28: "broadcast", 42: "ntp", 50: "requested", 54: "server"}
_TEXTS = {12: "hostname", 15: "domain", 60: "vendor_class", 66: "tftp", 67: "boot_file"}
_SECONDS = {51: "lease", 58: "renewal", 59: "rebinding"}
FOREVER = 0xFFFFFFFF          # lease that never ends


class DhcpError(ValueError):
    pass


@dataclass(slots=True)
class DhcpMessage:
    request: bool
    kind: str
    ident: int
    mac: str
    client: IPv4Address       # address the client already uses
    offered: IPv4Address      # address given by the server
    relay: IPv4Address
    options: dict[str, Any] = field(default_factory=dict)

    @property
    def server(self) -> str:
        return next(iter(self.options.get("server", ())), "")


def discover(mac: str, ident: int) -> bytes:
    """Ask every server for an offer. Nothing is reserved until a REQUEST is sent, and none ever is.

    Without client identifier, a server recognises this computer by its hardware address and offers
    the address it already has, instead of setting another one aside.
    """
    hardware = bytes.fromhex(mac.replace(":", ""))
    header = struct.pack("!BBBBIHH", 1, 1, 6, 0, ident, 0, 0x8000)
    # Message type, then the wanted parameters: mask, gateway, DNS, domain, NTP and lease time.
    options = b"\x35\x01\x01\x37\x06\x01\x03\x06\x0f\x2a\x33\xff"
    return (header + bytes(16) + hardware.ljust(16, b"\0") + bytes(192) + MAGIC + options).ljust(300, b"\0")


def decode(data: bytes) -> DhcpMessage:
    if len(data) < 240 or data[236:240] != MAGIC or data[0] not in (1, 2):
        raise DhcpError("This is not a DHCP message.")
    size = min(data[2], 16)
    raw = _options(data)
    found: dict[str, Any] = {}
    for code, value in raw.items():
        if code in _ADDRESSES and value and len(value) % 4 == 0:
            found[_ADDRESSES[code]] = [str(IPv4Address(value[i:i + 4])) for i in range(0, len(value), 4)][:16]
        elif code in _TEXTS:
            found[_TEXTS[code]] = clean(value.decode("utf-8", "replace"), 253)
        elif code in _SECONDS and len(value) == 4:
            found[_SECONDS[code]] = int.from_bytes(value)
        elif code == 55:
            found["wanted"] = list(value[:64])
    # Without a type, the message belongs to BOOTP, the ancestor of DHCP.
    kind = TYPES.get(raw[53][0], f"TYPE{raw[53][0]}") if raw.get(53) else "BOOTP"
    return DhcpMessage(data[0] == 1, kind, int.from_bytes(data[4:8]), data[28:28 + size].hex(":").upper(),
                       IPv4Address(data[12:16]), IPv4Address(data[16:20]), IPv4Address(data[24:28]), found)


def _options(data: bytes) -> dict[int, bytes]:
    out: dict[int, bytes] = {}
    offset = 240
    while offset < len(data):
        code = data[offset]
        if code == 0:
            offset += 1
            continue
        if code == 255 or offset + 2 > len(data):
            break
        end = offset + 2 + data[offset + 1]
        if end > len(data):
            break
        # A long value can be split between several options of the same code (RFC 3396).
        out[code] = out.get(code, b"") + data[offset + 2:end]
        offset = end
    return out
