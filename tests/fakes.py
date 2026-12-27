"""In-memory network adapter: no probe leaves the process during the unit tests."""
from __future__ import annotations

from ipaddress import ip_address, ip_interface, ip_network

from ruxnetmap.net.base import Counters, Echo, Interface, Neighbor, Route


def IP(text):
    return ip_address(text)


ETH = Interface(index=7, name="eth-test", label="Ethernet test", mac="00:50:56:00:00:20",
                addresses=(ip_interface("192.168.42.20/24"),), gateways=(IP("192.168.42.1"),),
                dns=(IP("192.168.42.1"),), mtu=1500, speed_mbps=1000, guid="{lan-a}", network_id="profile-a",
                native=987654321)


class FakeNet:
    platform = "test"
    resolves_directly = True

    def __init__(self, *interfaces):
        self.nics = interfaces or (ETH,)
        self.macs, self.echoes, self.names = {}, {}, {}
        self.table = []
        self.extra_routes = []
        self.nodes = []
        self.calls = []

    def interfaces(self):
        return self.nics

    def neighbors(self):
        return tuple(self.table)

    def routes(self):
        found = list(self.extra_routes)
        for nic in self.nics:
            found += [Route(net, None, nic.index, a.ip) for a in nic.addresses for net in [a.network]]
            found += [Route(ip_network("0.0.0.0/0"), g, nic.index) for g in nic.gateways if g.version == 4]
        return tuple(sorted(found, key=lambda r: -r.network.prefixlen))

    def route_to(self, ip, interface=None):
        return next((r for r in self.routes() if ip.version == r.network.version and ip in r.network
                     and (interface is None or r.interface == interface.index)), None)

    def echo(self, ip, timeout_ms, *, interface=None, ttl=64, size=32, dont_fragment=False):
        self.calls.append(("icmp", str(ip)))
        value = self.echoes.get(str(ip))
        return value if isinstance(value, Echo) or value is None else Echo("reply", ip, float(value), 64)

    def multicast_echo(self, interface, timeout_ms):
        self.calls.append(("echo-all", interface.name))
        return tuple(self.nodes)

    def resolve(self, interface, ip, timeout_ms):
        self.calls.append(("arp", str(ip)))
        value = self.macs.get(str(ip), ())
        return (value,) if isinstance(value, str) else tuple(value)

    def dns_servers(self):
        return tuple(d for i in self.nics for d in i.dns)

    def cached_name(self, ip):
        self.calls.append(("cache", str(ip)))
        return self.names.get(str(ip))

    def counters(self, interface):
        return Counters(0, 0, 0, 0, 0, 0)

    def learn(self, ip, mac, state="reachable", router=False):
        self.table.append(Neighbor(IP(ip), mac, self.nics[0].index, state, router))
