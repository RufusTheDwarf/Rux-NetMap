"""Sockets tied to the interface chosen in the plan."""
from __future__ import annotations

import socket
import struct
import sys

from ruxnetmap.core.model import IP
from ruxnetmap.net.base import Interface

_IP_UNICAST_IF = 31 if sys.platform == "win32" else 50
_IPV6_UNICAST_IF = 31 if sys.platform == "win32" else 76


def family(ip: IP) -> socket.AddressFamily:
    return socket.AF_INET if ip.version == 4 else socket.AF_INET6


def source_for(interface: Interface, ip: IP) -> IP | None:
    """Address of the interface that should appear as the source for this destination."""
    own = [a for a in interface.addresses if a.version == ip.version]
    same = [a for a in own if ip in a.network]
    if same:
        return same[0].ip
    usable = [a for a in own if not a.ip.is_link_local]
    return usable[0].ip if usable else None


def attach(sock: socket.socket, interface: Interface | None, ip: IP, *, port: int = 0,
           bind: bool = True) -> None:
    """Send through the chosen interface only. On-link traffic gets TTL 1 so it cannot be routed."""
    v4 = ip.version == 4
    if interface is None:
        return
    if v4:
        # Both platforms expect the interface index in network byte order.
        sock.setsockopt(socket.IPPROTO_IP, _IP_UNICAST_IF, struct.pack("!I", interface.index))
    else:
        order = "=I" if sys.platform == "win32" else "!I"
        sock.setsockopt(socket.IPPROTO_IPV6, _IPV6_UNICAST_IF, struct.pack(order, interface.index))
    if sys.platform.startswith("linux"):
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_BINDTODEVICE, interface.name.encode() + b"\0")
        except OSError:
            pass  # Refused to unprivileged users before Linux 5.7. IP_UNICAST_IF still applies.
    if interface.network_of(ip) is not None:
        if v4:
            sock.setsockopt(socket.IPPROTO_IP, socket.IP_TTL, 1)
        else:
            sock.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_UNICAST_HOPS, 1)
    source = source_for(interface, ip)
    if bind and source is not None:
        sock.bind(endpoint(source, port, interface))


def endpoint(ip: IP, port: int, interface: Interface | None = None) -> tuple:
    if ip.version == 4:
        return (str(ip), port)
    zone = interface.index if interface is not None and ip.is_link_local else 0
    return (str(ip), port, 0, zone)
