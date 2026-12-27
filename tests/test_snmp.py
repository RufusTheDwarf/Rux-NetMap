"""Tables of network equipment: what they mean, from a real agent, a synthetic switch, or a hostile device."""
from __future__ import annotations

import asyncio
import bisect
import dataclasses
import logging
import random
import re
import select
import socket
import sys
import threading
import time
from contextlib import contextmanager
from importlib.util import find_spec
from ipaddress import ip_network
from pathlib import Path
from types import SimpleNamespace

import pytest

from fakes import ETH, IP, FakeNet
from ruxnetmap.core import secrets as store_module
from ruxnetmap.core.errors import ImportRejected, RuxError, StopScan, TargetDenied
from ruxnetmap.core.evidence import IMPORTED, SHARED
from ruxnetmap.core.i18n import Message
from ruxnetmap.core.inventory import DeviceType, Presence
from ruxnetmap.core.journal import Issues
from ruxnetmap.core.model import HostRecord, PortState
from ruxnetmap.core.secrets import SecretStore
from ruxnetmap.core.tasks import Cancel, RateLimiter
from ruxnetmap.diagnostics.bench import Bench
from ruxnetmap.discovery import snmp
from ruxnetmap.discovery.context import Context
from ruxnetmap.discovery.mib import MAX_ROWS, OIDS, SCALARS, TABLES, Walk, interpret, spread
from ruxnetmap.discovery.mib.equipment import MAX_NEIGHBOURS, MAX_PORTS
from ruxnetmap.discovery.mib.names import MAKERS, describe, maker, serial
from ruxnetmap.discovery.mib.objects import BYTES, CARDS, LABELS, LIMITS, REPLACES
from ruxnetmap.discovery.snmp import SnmpAccess
from ruxnetmap.engine.prepare import prepare
from ruxnetmap.engine.profiles import recipe
from ruxnetmap.engine.scan import Scan
from ruxnetmap.interop import recognise, snmpwalk
from ruxnetmap.interop.snmpwalk import import_walk, load_walk, matches
from ruxnetmap.interop.source import Source
from ruxnetmap.scope.plan import Consent, Guard, Options, ScanPlan, Scope, ScopeEntry, make_plan
from ruxnetmap.scope.targets import AddressSet, parse_targets
from ruxnetmap.storage.workspace import Workspaces
from ruxnetmap.topology.graph import Certainty, Layer, build
from scenario import Timeline

FIXTURES = Path(__file__).parent / "fixtures"
NOW = "2026-06-01T08:00:00.000Z"
SWITCH, ROUTER, CORE = "00:1C:58:00:00:02", "48:8F:5A:00:00:01", "00:1C:58:00:00:C0"
SERVER, PRINTER, CAMERA = "00:50:B6:00:00:10", "00:80:77:00:00:20", "3C:EF:8C:00:00:30"
AUTH, PRIV, COMMUNITY = "synthetic-authentication", "synthetic-encryption", "synthetic-community"
live = pytest.mark.skipif(find_spec("pysnmp") is None, reason="needs the optional package pysnmp")


@pytest.fixture(autouse=True)
def secrets_in_memory(monkeypatch):
    """No test reads or writes the credential store of the computer."""
    monkeypatch.setattr(store_module, "_session", {})
    monkeypatch.setattr(store_module, "_system", lambda: (_ for _ in ()).throw(RuxError("no store in the tests.")))


@pytest.fixture
def ws(tmp_path):
    found = Workspaces(tmp_path / "data").create("Lab", scope=[ScopeEntry.parse("192.168.42.0/24")])
    yield found
    found.close()


@pytest.fixture
def t(ws):
    return Timeline(ws)


def raw(mac):
    return bytes.fromhex(mac.replace(":", ""))


def facts(record, attribute):
    return [f.value for f in record.facts if f.attribute == attribute]


class Tables(Walk):
    """Rows of a synthetic equipment, by the official names of the objects."""

    def put(self, name, value, *index):
        assert self.add((*OIDS[name], *(index or (0,))), value)
        return self

    def system(self, name, description="", kind=9, uptime=8_640_000):
        self.put("sysName", name.encode()).put("sysDescr", description.encode())
        return self.put("sysObjectID", (1, 3, 6, 1, 4, 1, kind, 1)).put("sysUpTime", uptime)

    def port(self, index, name, kind=6, mac=None, up=True, **columns):
        self.put("ifDescr", name.encode(), index).put("ifName", name.encode(), index).put("ifType", kind, index)
        self.put("ifOperStatus", 1 if up else 2, index).put("ifAdminStatus", 1, index)
        if mac:
            self.put("ifPhysAddress", raw(mac), index)
        for column, value in columns.items():
            self.put(column, value, index)
        return self

    def address(self, ip, length, index):
        mask = ip_network(f"0.0.0.0/{length}").netmask.packed
        return self.put("ipAdEntIfIndex", index, *IP(ip).packed).put("ipAdEntNetMask", mask, *IP(ip).packed)

    def arp(self, index, ip, mac):
        return self.put("ipNetToMediaPhysAddress", raw(mac), index, *IP(ip).packed)

    def lldp(self, port, mac, name="", remote=b"", described=b"", ip="", roles=b"", number=1, kind=5):
        index = (0, port, number)
        self.put("lldpRemChassisIdSubtype", 4, *index).put("lldpRemChassisId", raw(mac), *index)
        self.put("lldpRemPortIdSubtype", kind, *index).put("lldpRemPortId", remote, *index)
        self.put("lldpRemSysName", name.encode(), *index).put("lldpRemSysDesc", described, *index)
        self.put("lldpRemSysCapEnabled", roles, *index)
        if ip:
            self.put("lldpRemManAddrIfSubtype", 2, *index, 1, 4, *IP(ip).packed)
        return self

    def cdp(self, port, name, remote=b"", platform=b"", ip="", roles=0, version=b""):
        self.put("cdpCacheDeviceId", name.encode(), port, 1).put("cdpCacheDevicePort", remote, port, 1)
        self.put("cdpCachePlatform", platform, port, 1).put("cdpCacheVersion", version, port, 1)
        self.put("cdpCacheCapabilities", roles.to_bytes(4), port, 1)
        if ip:
            self.put("cdpCacheAddressType", 1, port, 1).put("cdpCacheAddress", IP(ip).packed, port, 1)
        return self

    def learned(self, slot, mac, vlan=0, state=3):
        name, index = ("dot1qTpFdb", (vlan, *raw(mac))) if vlan else ("dot1dTpFdb", tuple(raw(mac)))
        return self.put(f"{name}Port", slot, *index).put(f"{name}Status", state, *index)


def access_switch():
    """Twenty-four ports, two of them joined towards the core, and what a small office connects to them."""
    s = Tables().system("sw-1", "Cisco IOS Software, C2960X Software (C2960X-UNIVERSALK9-M), Version 15.2(7)E4, "
                                "RELEASE SOFTWARE (fc2)")
    for n in range(1, 25):
        s.port(10_100 + n, f"GigabitEthernet1/0/{n}", mac=f"00:1C:58:00:01:{n:02X}", ifHighSpeed=1000, ifMtu=1500)
        s.put("ifName", f"Gi1/0/{n}".encode(), 10_100 + n).put("dot1dBasePortIfIndex", 10_100 + n, n)
        s.put("dot1qPvid", 10, n)
        s.put("lldpLocPortIdSubtype", 5, n).put("lldpLocPortId", f"Gi1/0/{n}".encode(), n)
    s.port(5_001, "Po1", kind=53).put("dot1dBasePortIfIndex", 5_001, 65)
    s.put("ifStackStatus", 1, 5_001, 10_123).put("ifStackStatus", 1, 5_001, 10_124)
    s.port(10, "Vlan10", kind=53, mac=SWITCH).address("192.168.42.2", 24, 10)
    s.put("dot1dBaseBridgeAddress", raw("00:1C:58:00:01:00")).put("dot1dBaseNumPorts", 24)
    s.put("dot1qVlanStaticName", b"Office", 10).put("dot1qVlanStaticName", b"Servers", 20)
    s.put("ifAlias", b"Uplink to the core", 10_124)
    for n in (23, 24):
        s.lldp(n, CORE, "core-1", f"TenGigabitEthernet1/0/{n - 22}".encode(), b"Cisco IOS Software, Catalyst L3 "
               b"Switch Software (CAT9K_IOSXE), Version 17.9.4a", "192.168.42.3", b"\x28")
        s.cdp(10_100 + n, "core-1.lab.test", f"TenGigabitEthernet1/0/{n - 22}".encode(), b"cisco C9300-48P",
              "192.168.42.3", 0x29)
    s.cdp(10_105, "SEP0004F2000005", b"Port 1", b"Cisco IP Phone 8841", roles=0x90)
    s.learned(1, SERVER, 20).learned(8, PRINTER, 10).learned(8, CAMERA, 10).learned(5, "00:04:F2:00:00:05", 10)
    s.learned(65, ROUTER, 10).learned(65, ROUTER, 20).learned(65, CORE, 10)
    for n in range(200):
        s.learned(65, f"00:0A:F7:00:02:{n:02X}", 10)
    return s


# Objects and values

def test_every_object_that_is_read_is_known_and_used():
    asked = [*SCALARS, *(name for table in TABLES for name in table)]
    assert set(asked) == set(OIDS) and len(asked) == len(set(asked))
    assert {*REPLACES, *REPLACES.values(), *BYTES, *CARDS, *LABELS, *LIMITS} <= set(OIDS)
    assert all(f"{name}Subtype" in OIDS for name in CARDS)
    # No object is the beginning of another one, otherwise a row could be read as a part of the wrong column.
    assert not [(a, b) for a in OIDS.values() for b in OIDS.values() if a != b and b[:len(a)] == a]


def test_a_reading_can_be_written_as_snmpwalk_does_and_read_again():
    first = access_switch().put("sysContact", b'say "hi" \\ C:\\').put("sysLocation", "Büro ☃\n2".encode())
    again = load_walk(first.lines())
    assert again.columns == first.columns
    assert all(line.startswith(".1.") and "\n" not in line for line in first.lines())


# A real agent and a real LLDP daemon, recorded in the laboratory

@pytest.mark.parametrize("name", ["snmpwalk-lab-agent.txt", "snmpwalk-lab-agent-untyped.txt"])
def test_the_tables_of_a_real_agent_are_understood_with_or_without_types(name):
    found = interpret(load_walk(FIXTURES / name), IP("192.168.60.2"), NOW)
    said = {f.attribute: f.value for f in found.record.facts}
    assert {k: said[k] for k in ("hostname", "location", "contact", "os", "model", "vendor", "snmp.objectid",
                                 "snmp.engine", "interface.address", "interface.mac")} == {
        "hostname": "sw-core", "location": "Lab rack 1", "contact": "root", "os": "Cisco IOS 15.0(2)SE11",
        "model": "C2960", "vendor": "Cisco", "snmp.objectid": "1.3.6.1.4.1.9.1.716",
        "snmp.engine": "80001f88800bbba92ebb3e306b00000000", "interface.address": "192.168.60.2/24",
        "interface.mac": "00:1C:58:4C:60:02"}
    port = next(f.detail for f in found.record.facts if f.value == "eth0")
    assert (port["speed_mbps"], port["mtu"], port["state"]) == (10_000, 1500, "up")     # ifSpeed says 4.29 Gbit/s
    assert found.resolved == {IP("192.168.60.1"): "48:8F:5A:00:50:02"}
    route, = found.links
    assert (route.kind, route.remote, route.detail["networks"]) == ("route", "ip:192.168.60.1", ["0.0.0.0/0"])
    assert "snmp.capability" not in said and "loopback" not in str(said)
    assert 0 < (time.mktime(time.strptime(NOW[:16], "%Y-%m-%dT%H:%M"))
                - time.mktime(time.strptime(said["uptime"][:16], "%Y-%m-%d %H:%M"))) < 3 * 3600


def test_the_neighbour_announced_by_a_real_daemon_becomes_a_cable():
    found = interpret(load_walk(FIXTURES / "snmpwalk-lldpd.txt"), None, NOW)
    link, = found.links
    assert found.record.mac == "00:1C:58:4C:60:02" and facts(found.record, "lldp.capability") == ["bridge"]
    assert (link.kind, link.local, link.local_port, link.remote, link.remote_port) == (
        "physical", "mac:00:1C:58:4C:60:02", "cable0", "mac:48:8F:5A:00:50:02", "cable1")
    assert link.detail["also"] == ["ip:192.168.60.1", "name:gw-lab"]
    other, = found.neighbours
    assert (str(other.ip), facts(other, "hostname"), facts(other, "os"), facts(other, "model")) == (
        "192.168.60.1", ["gw-lab"], ["MikroTik RouterOS 7.16"], ["CCR2004-1G-12S+2XS"])
    assert sorted(facts(other, "lldp.capability")) == ["bridge", "router"]


# Names

@pytest.mark.parametrize(("text", "kind", "expected"), [
    ("Cisco Internetwork Operating System Software IOS (tm) C2950 Software (C2950-I6Q4L2-M), Version 12.1(22)EA13, "
     "RELEASE", (), ("Cisco IOS 12.1(22)EA13", "C2950", "")),
    ("Cisco IOS Software [Gibraltar], Catalyst L3 Switch Software (CAT9K_IOSXE), Version 16.12.4, RELEASE", (),
     ("Cisco IOS XE 16.12.4", "", "")),
    # The number of the IOS part of this router is not a version of IOS XE.
    ("Cisco IOS Software, ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 15.5(3)S5, RELEASE", (),
     ("Cisco IOS XE", "", "")),
    ("Juniper Networks, Inc. ex2300-48t Ethernet Switch, kernel JUNOS 18.4R2.7, Build date: 2019", (),
     ("Junos 18.4R2.7", "ex2300-48t", "")),
    ("ProCurve J9145A 2910al-24G Switch, revision W.15.14.0014, ROM W.14.06", (),
     ("", "J9145A 2910al-24G", "W.15.14.0014")),
    ("Linux ubuntu-gw 5.15.0-91-generic #101-Ubuntu SMP x86_64", (), ("Linux 5.15.0-91-generic (Ubuntu)", "", "")),
    ("Linux debian-gw 6.1.0 #1 SMP x86_64", (), ("Linux 6.1.0", "", "")),       # Its name is not its system.
    ("Hardware: Intel64 - Software: Windows Version 6.3 (Build 17763 Multiprocessor Free)",
     (1, 3, 6, 1, 4, 1, 311, 1, 1, 3, 1, 2), ("Windows Server (build 17763)", "", "")),
    ("US-24-250W, 6.5.28.14491, Linux 3.6.5", (), ("", "US-24-250W", "6.5.28.14491")),
    ("UAP-AC-Pro-Gen2, 6.0.21.13673", (), ("", "UAP-AC-Pro-Gen2", "6.0.21.13673")),
    ("SonicWALL TZ 370 (SonicOS 7.0.1-5145)", (), ("SonicOS 7.0.1-5145", "TZ 370", "")),
    ("HP ETHERNET MULTI-ENVIRONMENT,ROM none,JETDIRECT,JD153", (), ("", "", "")), ("", (), ("", "", ""))])
def test_a_description_only_gives_what_it_really_names(text, kind, expected):
    assert describe(text, kind) == expected


def test_the_manufacturer_comes_from_the_longest_known_number():
    assert maker((1, 3, 6, 1, 4, 1, 9, 1, 716)) == "Cisco"
    assert maker((1, 3, 6, 1, 4, 1, 11, 2, 3, 7, 11, 1)) == "HPE"
    assert maker((1, 3, 6, 1, 4, 1, 11, 2, 3, 9, 1)) == "HP"
    assert maker((1, 3, 6, 1, 4, 1, 8072, 3, 2, 10)) == maker((1, 3, 6, 1, 2, 1)) == maker(()) == ""
    assert len({name.casefold() for name in MAKERS.values()}) == len(set(MAKERS.values()))


@pytest.mark.parametrize("text", ["", "N/A", "0000000000", "123456789", "To be filled by O.E.M.", "Not Specified",
                                  "ABCDEFG", "12345", "Default string"])
def test_a_serial_number_that_nobody_filled_is_not_an_identity(text):
    assert serial(text) == "" and serial("FOC1234X56Y") == "FOC1234X56Y"


# A synthetic switch

def test_the_cables_of_a_switch_have_the_names_that_people_use():
    found = interpret(access_switch(), IP("192.168.42.2"), NOW)
    cables = {(x.source, x.local_port, x.remote_port, x.remote) for x in found.links if x.kind == "physical"}
    assert cables == {
        *((source, f"Gi1/0/{n}", f"Te1/0/{n - 22}", f"mac:{CORE}") for n in (23, 24) for source in ("lldp", "cdp")),
        ("cdp", "Gi1/0/5", "Port 1", "mac:00:04:F2:00:00:05")}
    core = next(r for r in found.neighbours if r.reason == "cdp-neighbour" and r.ip)
    assert facts(core, "model") == ["C9300-48P"] and facts(core, "cdp.capability") == ["router", "switch", "igmp"]
    assert {f.detail["port"] for f in core.facts} <= {"Gi1/0/23", "Gi1/0/24"}


def test_learned_addresses_have_their_port_and_their_vlan():
    found = interpret(access_switch(), IP("192.168.42.2"), NOW)
    behind = {x.remote[4:]: (x.local_port, x.detail) for x in found.links if x.kind == "forwarding"}
    assert behind[SERVER] == ("Gi1/0/1", {"vlan": 20, "vlan_name": "Servers"})
    assert found.vlans[SERVER] == 20 and ROUTER not in found.vlans       # The router is in both VLANs.
    # The aggregate is one uplink: its addresses go with the cable announced on one of its members.
    assert behind[CORE] == ("Gi1/0/23", {"vlan": 10, "vlan_name": "Office", "learned_on": "Po1"})
    port = next(f.detail for f in found.record.facts if f.value == "Gi1/0/24")
    assert (port["alias"], port["aggregate"], port["vlan"]) == ("Uplink to the core", "Po1", 10)
    assert facts(found.record, "vlan.name") == ["10 Office", "20 Servers"]
    assert facts(found.record, "snmp.capability") == ["bridge"]


@pytest.mark.parametrize(("state", "slot"), [(4, 1), (5, 1), (2, 1), (1, 1), (3, 0)])
def test_an_address_that_was_not_learned_on_a_port_places_nothing(state, slot):
    walk = Tables().port(1, "Gi1/0/1").put("dot1dBasePortIfIndex", 1, 1).learned(slot, SERVER, state=state)
    assert not interpret(walk, IP("192.168.42.2"), NOW).links


def test_a_table_shared_by_several_vlans_does_not_give_one():
    walk = Tables().learned(1, SERVER, 7).put("dot1qVlanFdbId", 7, 0, 10).put("dot1qVlanFdbId", 7, 0, 20)
    assert interpret(walk, IP("192.168.42.2"), NOW).links[0].detail is None
    walk = Tables().learned(1, SERVER, 7).put("dot1qVlanFdbId", 7, 0, 30)
    assert interpret(walk, IP("192.168.42.2"), NOW).links[0].detail == {"vlan": 30}
    assert interpret(Tables().learned(1, SERVER, 7), IP("192.168.42.2"), NOW).links[0].detail is None


@pytest.mark.parametrize("table", ["dot1dTpFdbPort", "dot1qTpFdbPort"])
def test_one_address_in_an_unfinished_table_does_not_prove_that_the_device_is_alone(table):
    walk = Tables().learned(1, SERVER).learned(2, PRINTER).learned(2, CAMERA)
    whole = interpret(walk, IP("192.168.42.2"), NOW).links
    walk.unfinished[table] = "cut"
    assert [x.local_port for x in whole] == ["1", "2", "2"]
    assert [x.local_port for x in interpret(walk, IP("192.168.42.2"), NOW).links] == ["2", "2"]


def test_lldp_ports_are_found_by_name_description_card_or_number():
    walk = Tables().port(3, "eth3", mac="00:1C:58:00:01:03").port(4, "GigabitEthernet0/4").port(5, "eth5")
    walk.put("dot1dBasePortIfIndex", 5, 9)
    walk.put("lldpLocPortIdSubtype", 3, 1).put("lldpLocPortId", raw("00:1C:58:00:01:03"), 1)       # a card
    walk.put("lldpLocPortIdSubtype", 7, 2).put("lldpLocPortId", b"77", 2).put("lldpLocPortDesc", b"Gi0/4", 2)
    walk.put("lldpLocPortIdSubtype", 7, 3).put("lldpLocPortId", b"5", 3)                           # an index
    for slot in (1, 2, 3, 9, 12):
        walk.lldp(slot, CORE, "core-1", b"1")
    links = interpret(walk, IP("192.168.42.2"), NOW).links
    assert [x.local_port for x in links] == ["eth3", "Gi0/4", "eth5", "eth5", "12"]


def test_the_number_of_an_lldp_port_is_the_one_of_the_bridge_or_of_the_interface():
    """LLDP-MIB, LldpPortNumber. The name given there is only used when nothing designates an interface."""
    walk = Tables().port(1_001, "1:1").port(1_002, "1:2").port(2, "mgmt").lldp(2, CORE, "core-1", b"1")
    walk.put("lldpLocPortIdSubtype", 5, 2).put("lldpLocPortId", b"Port 2", 2)
    assert interpret(walk, IP("192.168.42.2"), NOW).links[0].local_port == "mgmt"
    walk.put("dot1dBasePortIfIndex", 1_002, 2)
    assert interpret(walk, IP("192.168.42.2"), NOW).links[0].local_port == "1:2"
    assert interpret(walk.lldp(7, CORE, "core-1", b"1").put("lldpLocPortId", b"Port 7", 7), IP("192.168.42.2"),
                     NOW).links[1].local_port == "Port 7"


@pytest.mark.parametrize(("layers", "announced", "expected"), [
    ([(511, 510)], 510, "ge-0/0/1"), ([(511, 510)], None, "ge-0/0/1"),          # a unit over its port
    ([(511, 600), (600, 510), (600, 512)], 512, "ge-0/0/2"),                    # a unit over two ports joined
    ([(511, 600), (600, 510), (600, 512)], None, "ae0"),
    ([(511, 510), (510, 511)], None, "ge-0/0/1")])                              # a stack that turns in circles
def test_addresses_learned_on_a_logical_interface_belong_to_the_port_below_it(layers, announced, expected):
    """Junos learns the addresses on ge-0/0/1.0 and announces the cable on ge-0/0/1. It is one port."""
    walk = Tables().port(510, "ge-0/0/1").port(512, "ge-0/0/2").port(511, "ge-0/0/1.0", kind=53)
    walk.port(600, "ae0", kind=161).put("dot1dBasePortIfIndex", 511, 1).learned(1, SERVER)
    for higher, below in layers:
        walk.put("ifStackStatus", 1, higher, below)
    if announced:
        walk.lldp(announced, CORE, "core-1", b"ge-0/0/9").put("lldpLocPortIdSubtype", 7, announced)
        walk.put("lldpLocPortId", str(announced).encode(), announced)
    links = interpret(walk, IP("192.168.42.2"), NOW).links
    assert {x.local_port for x in links} == {expected}
    assert [x.detail for x in links if x.kind == "forwarding"] == [{"learned_on": "ge-0/0/1.0"}]


def test_a_router_is_recognised_by_its_networks_and_not_by_one_flag():
    walk = Tables().put("ipForwarding", 1).port(1, "lan", mac=ROUTER).address("192.168.42.1", 24, 1)
    assert "router" not in facts(interpret(walk, IP("192.168.42.1"), NOW).record, "snmp.capability")
    walk.port(2, "servers").address("10.9.0.1", 26, 2)
    found = interpret(walk, IP("192.168.42.1"), NOW)
    assert facts(found.record, "snmp.capability") == ["router"]
    assert {str(n) for n in found.networks} == {"192.168.42.0/24", "10.9.0.0/26"}


def test_the_hardware_inventory_describes_the_box_and_the_members_of_a_stack():
    walk = Tables()
    for index, kind, model, number in ((1, 11, b"", b""), (1001, 3, b"WS-C2960X-24TS-L", b"FOC1111A1AA"),
                                       (1002, 9, b"PWR", b"PSU0000001"),
                                       (2001, 3, b"WS-C2960X-48TS-L", b"FOC2222B2BB")):
        walk.put("entPhysicalClass", kind, index).put("entPhysicalModelName", model, index)
        walk.put("entPhysicalSerialNum", number, index).put("entPhysicalMfgName", b"cisco", index)
    walk.put("entPhysicalSoftwareRev", b"15.2(7)E4", 1001)
    record = interpret(walk, IP("192.168.42.2"), NOW).record
    assert [facts(record, k) for k in ("vendor", "model", "serial", "firmware")] == [
        ["Cisco"], ["WS-C2960X-24TS-L"], ["FOC1111A1AA"], ["15.2(7)E4"]]
    stack = next(f.detail for f in record.facts if f.attribute == "serial")
    assert stack == {"stack": ["FOC1111A1AA", "FOC2222B2BB"]}


def test_routes_are_grouped_by_next_hop():
    walk = Tables()
    for third in range(100):
        walk.put("inetCidrRouteType", 4, 1, 4, 10, 0, third, 0, 24, 2, 0, 0, 1, 4, 192, 168, 42, 9)
    walk.put("inetCidrRouteType", 3, 1, 4, 192, 168, 42, 0, 24, 2, 0, 0, 1, 4, 0, 0, 0, 0)       # its own network
    link, = interpret(walk, IP("192.168.42.1"), NOW).links
    assert (link.remote, link.detail["count"], len(link.detail["networks"])) == ("ip:192.168.42.9", 100, 60)


def test_a_router_of_the_internet_is_not_asked_for_all_its_routes():
    walk = Tables()
    for n in range(3_000):
        walk.add((*OIDS["inetCidrRouteType"], 1, 4, 10, n >> 8, n & 255, 0, 24, 2, 0, 0, 1, 4, 192, 168, 42, 9), 4)
    found = interpret(walk, IP("192.168.42.1"), NOW)
    assert found.links[0].detail["count"] == found.cut["inetCidrRouteType"] == LIMITS["inetCidrRouteType"] < 3_000


# Hostile devices

def test_random_tables_never_escape_the_interpretation():
    source, names = random.Random(11), list(OIDS)
    values = [lambda: source.randbytes(source.randrange(24)), lambda: source.randrange(-5, 1 << 33),
              lambda: tuple(source.randrange(1 << 32) for _ in range(source.randrange(14))),
              lambda: source.choice(["up(1)", "x" * 300, "00 1C ", "1.2.3.4", "\x1b[31m", "(12) 0:0:0:0.12"]),
              lambda: source.choice(["²", "٣", "SEP00²0", "Version ²", "(²)", "7", "eth0"]).encode()]
    for _ in range(300):
        walk = Walk()
        for _ in range(source.randrange(120)):
            size = source.choice((0, 1, 2, 3, 4, 5, 6, 7, 8, 13, 19, 40))
            index = tuple(source.choice((0, 1, 2, 4, 10, 255, 256, 4094, 1 << 31)) for _ in range(size))
            walk.add((*OIDS[source.choice(names)], *index), source.choice(values)())
        found = interpret(walk, source.choice((None, IP("192.168.42.2"))), NOW)
        spread(found, {}, lambda ip: True)
        load_walk(walk.lines())


def test_a_port_numbered_with_unusual_digits_is_a_text():
    walk = Tables().port(2, "eth2").lldp(7, CORE, "core-1", "²".encode())
    walk.put("lldpLocPortIdSubtype", 7, 7).put("lldpLocPortId", "²".encode(), 7)
    link, = interpret(walk, IP("192.168.42.2"), NOW).links
    assert (link.local_port, link.remote_port) == ("²", "²")


def test_a_hostile_text_cannot_forge_a_line_nor_a_huge_segment():
    walk = Tables().put("sysName", b"sw\n\x1b[2Jroot\xe2\x80\xaegnp.exe" + b"x" * 9000)
    walk.address("192.168.42.2", 24, 1)
    walk.put("ipAdEntIfIndex", 1, 10, 0, 0, 1).put("ipAdEntNetMask", b"\0\0\0\0", 10, 0, 0, 1)
    walk.put("ipAdEntIfIndex", 1, 10, 0, 0, 2).put("ipAdEntNetMask", b"\xff\x00\xff\x00", 10, 0, 0, 2)
    record = interpret(walk, IP("192.168.42.2"), NOW).record
    name, = facts(record, "hostname")
    assert name.isprintable() and len(name) <= 255 and name.startswith("sw [2Jroot")
    assert set(facts(record, "interface.address")) == {"192.168.42.2/24", "10.0.0.1/32", "10.0.0.2/32"}


def test_huge_tables_are_cut_reported_and_read_in_a_few_seconds():
    walk, started = Tables(), time.perf_counter()
    for n in range(MAX_ROWS + 50):
        card = (0, 10, n >> 16, n >> 8 & 255, n & 255, 1)
        walk.add((*OIDS["dot1dTpFdbPort"], *card), n % 48 + 1)
        walk.add((*OIDS["ifDescr"], n), b"port %d" % n)
        walk.add((*OIDS["lldpRemChassisId"], 0, 1, n), bytes(card))
        walk.add((*OIDS["lldpRemChassisIdSubtype"], 0, 1, n), 4)
        walk.add((*OIDS["ifStackStatus"], 1, n), 1)
    found = interpret(walk, IP("192.168.42.2"), NOW)
    assert time.perf_counter() - started < 12
    assert {k: found.cut[k] for k in ("dot1dTpFdbPort", "ifDescr", "lldpRemChassisId")} == {
        "dot1dTpFdbPort": MAX_ROWS, "ifDescr": MAX_PORTS, "lldpRemChassisId": MAX_NEIGHBOURS}
    assert sum(x.kind == "forwarding" for x in found.links) == MAX_ROWS
    assert len(facts(found.record, "interface")) == MAX_PORTS


# Files of snmpwalk

def test_every_notation_of_a_value_is_read():
    engine = "80001f88800bbba92ebb3e306b00000000"
    walk = load_walk("""\
Created directory: /var/lib/snmp/cert_indexes
iso.3.6.1.2.1.1.1.0 = STRING: "Two lines, a \\"word\\"
.1.3.6.1.2.1.1.5.0 = STRING: \\"not a new row\\""
.1.3.6.1.2.1.1.2.0 = OID: iso.3.6.1.4.1.9.1.716
1.3.6.1.2.1.1.3.0 = Timeticks: (240262) 0:40:02.62
.1.3.6.1.2.1.1.5.0 = Wrong Type (should be INTEGER): STRING: sw 19" rack
.1.3.6.1.2.1.1.6.0 = Hex-STRING: 42 C3 BC 72 6F
.1.3.6.1.6.3.10.2.1.1.0 = Hex-STRING: 80 00 1F 88 80 0B BB A9 2E BB 3E 30 6B 00 00 00   [.........>0k...]
00   [.]
.1.3.6.1.2.1.2.2.1.2.1 = STRING: eth0
.1.3.6.1.2.1.2.2.1.4.1 = INTEGER: 1500 octets
.1.3.6.1.2.1.2.2.1.6.1 = STRING: 0:1c:58:4c:60:2
.1.3.6.1.2.1.2.2.1.8.1 = INTEGER: up(1)
.1.3.6.1.2.1.2.2.1.7.1 up
.1.3.6.1.2.1.31.1.1.1.18.1 = ""
.1.3.6.1.2.1.4.20.1.3.10.0.0.1 = IpAddress: 255.255.255.0
.1.0.8802.1.1.2.1.3.6.0 = BITS: 28 bridge(2) router(4)
.1.3.6.1.2.1.99.1.0 = No Such Object available on this agent at this OID
.1.3.6.1.2.1.17.1.1.0 = No more variables left in this MIB View (It is past the end of the MIB tree)
""".splitlines())
    assert walk.text("sysDescr") == 'Two lines, a "word" .1.3.6.1.2.1.1.5.0 = STRING: "not a new row"'
    assert (walk.text("sysName"), walk.text("sysLocation")) == ('sw 19" rack', "Büro")
    assert walk.value("sysObjectID") == (1, 3, 6, 1, 4, 1, 9, 1, 716) and walk.number("sysUpTime") == 240262
    assert walk.value("snmpEngineID").hex() == engine and walk.number("ifMtu", (1,)) == 1500
    assert walk.number("ifOperStatus", (1,)) == walk.number("ifAdminStatus", (1,)) == 1
    assert walk.value("ipAdEntNetMask", (10, 0, 0, 1)) == b"\xff\xff\xff\0" and walk.value("ifAlias", (1,)) == ""
    assert not walk.rows("dot1dBaseBridgeAddress")
    found = interpret(walk, IP("10.0.0.1"), NOW).record
    assert facts(found, "lldp.capability") == ["bridge", "router"]
    assert next(f.detail["mac"] for f in found.facts if f.attribute == "interface") == "00:1C:58:4C:60:02"


def test_the_kinds_of_hardware_added_after_the_first_versions_have_their_number():
    """energyObject and battery come from RFC 6933, storageDrive from RFC 8348."""
    kinds = ("chassis", "stack", "cpu", "energyObject", "battery", "storageDrive")
    walk = load_walk([f".1.3.6.1.2.1.47.1.1.1.1.5.{n} = {kind}" for n, kind in enumerate(kinds)])
    assert list(walk.numbers("entPhysicalClass").values()) == [3, 11, 12, 13, 14, 15]


def test_bytes_replaced_with_dots_never_become_a_false_address(ws, tmp_path):
    """The option -Oa writes 00 1C 58 4C 60 02 as "..XL`.", whose six characters are also a plausible address."""
    path = tmp_path / "walk.txt"
    path.write_text('.1.3.6.1.2.1.1.5.0 = STRING: "sw.lab"\n.1.3.6.1.2.1.2.2.1.6.2 = STRING: "..XL`."\n'
                    '.1.0.8802.1.1.2.1.4.1.1.4.0.1.1 = INTEGER: 4\n'
                    '.1.0.8802.1.1.2.1.4.1.1.5.0.1.1 = STRING: "H.Z.P."\n'
                    '.1.0.8802.1.1.2.1.4.1.1.6.0.1.1 = INTEGER: 5\n'
                    '.1.0.8802.1.1.2.1.4.1.1.7.0.1.1 = STRING: "ge.0.1"\n')
    walk = load_walk(path)
    assert walk.text("sysName") == "sw.lab" and walk.text("lldpRemPortId", (0, 1, 1)) == "ge.0.1"
    assert not walk.rows("ifPhysAddress") and not walk.rows("lldpRemChassisId")
    done = import_walk(ws, path, address="192.168.42.2")
    assert any("-Oa" in str(n) for n in done.notices) and ws.inventory.find("192.168.42.2").macs == []


@pytest.mark.parametrize("encode", [
    lambda text: text.replace("\n", "\r\n").encode(), lambda text: text.replace("\n", "\r\r\n").encode(),
    lambda text: text.replace("\n", "\r\n").encode("utf-16"), lambda text: ("\ufeff" + text).encode(),
    lambda text: "".join(f"    {line}\n" for line in text.splitlines()).encode(),
    lambda text: f"PS C:\\> snmpwalk -On -v3 sw .1\r\n{text}PS C:\\> Stop-Transcript\r\n".encode("utf-16"),
    lambda text: ("Cannot find module (IF-MIB): At line 0 in (none)\n" * 40 + text).encode()],
    ids=["crlf", "crcrlf", "powershell", "utf-8 with mark", "pasted", "transcript", "without MIB"])
def test_the_same_walk_is_read_whatever_wrote_it(tmp_path, encode):
    """What a redirection of Windows, a copy from a page or the errors of the program change in a file."""
    path, text = tmp_path / "walk.txt", (FIXTURES / "snmpwalk-lab-agent.txt").read_text()
    path.write_bytes(encode(text))
    assert recognise(path) == "snmpwalk" and load_walk(path).columns == load_walk(text.splitlines()).columns


def interrupted(lines, message, early=3_000):
    """The file of `snmpwalk > file 2>&1`: errors are written at once, and the rows when 4 096 bytes are ready."""
    text = "\n".join(lines) + "\n"
    place = len(text) - early
    return [*(text[:place] + message + "\n" + text[place:]).splitlines()]


@pytest.mark.parametrize("early", range(3_000, 3_120, 7))
def test_a_message_that_cuts_a_row_is_found_and_the_row_is_whole(early):
    """Net-SNMP 5.9 wrote exactly this, for a silence in the middle of a walk."""
    lines, table = list(access_switch().lines()), "." + ".".join(map(str, OIDS["dot1qTpFdbPort"]))
    end = next(n for n, line in enumerate(lines) if line.startswith(table))
    whole, message = load_walk(lines[:end + 90]), "Timeout: No Response from 192.168.42.2:161"
    file = snmpwalk._parse(interrupted(lines[:end + 90], message, early))
    assert message in str(file.notices[0]) and file.stopped == message
    # The table where it stopped is left out, and nothing else changes.
    whole.forget(["dot1qTpFdbPort"])
    assert file.walk.columns == whole.columns


def test_a_walk_that_stopped_after_the_tables_or_before_another_walk_only_loses_what_is_incomplete():
    lines, stop = list(access_switch().lines()), "Timeout: No Response from 192.168.42.2"
    system = [x for x in lines if x.startswith(".1.3.6.1.2.1.1.")]
    names = [x for x in lines if x.startswith(".1.3.6.1.2.1.31.1.1.1.1.")]
    # The silence came in a table that is not read: the last one that is read is complete.
    walk = load_walk([*system, *names, ".1.3.6.1.2.1.55.1.1.0 = INTEGER: 1", stop])
    assert len(walk.rows("ifName")) == len(names)
    # Then the administrator continued in the same file, from another place.
    walk = load_walk([*system, *names[:4], stop, *system, *(x for x in lines if x.startswith(".1.0.8802."))])
    assert not walk.rows("ifName") and walk.rows("lldpRemChassisId") and walk.text("sysName") == "sw-1"


def test_what_follows_a_complete_value_does_not_belong_to_it():
    prompt = ["admin@jump:~$ exit", 'logout "now"']
    walk = load_walk([".1.3.6.1.2.1.2.2.1.4.1 = INTEGER: 1500", *prompt,
                      ".1.3.6.1.2.1.1.2.0 = OID: .1.3.6", *prompt, '.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"', *prompt])
    assert walk.text("sysName") == "sw-1"
    assert walk.number("ifMtu", (1,)) == 1500 and walk.value("sysObjectID") == (1, 3, 6)
    refused = ["Error in packet.", "Reason: (genError) A general failure occured",
               "Failed object: .1.3.6.1.2.1.1.6.0", ""]
    file = snmpwalk._parse(['.1.3.6.1.2.1.1.5.0 = STRING: sw-1', *refused])
    assert file.walk.text("sysName") == "sw-1" and file.stopped == "Error in packet."


def test_a_quotation_mark_that_is_never_closed_does_not_swallow_the_file():
    lines = ['.1.3.6.1.2.1.1.1.0 = STRING: "open', *["noise"] * 5000, '.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"']
    walk = load_walk(lines)
    assert walk.text("sysName") == "sw-1" and len(walk.text("sysDescr", limit=99_999)) < 5000


def test_a_value_made_of_spaces_or_a_line_without_end_does_not_stop_the_reader(tmp_path):
    started = time.perf_counter()
    row = ".1.3.6.1.2.1.2.2.1.6.{} = Hex-STRING: 00 1C 58 00 00 01" + " " * 4_000 + "x"
    walk = load_walk([row.format(n) for n in range(1, 400)])
    assert len(walk.rows("ifPhysAddress")) == 399 and walk.value("ifPhysAddress", (7,)) == raw("00:1C:58:00:00:01")
    path = tmp_path / "walk.txt"
    path.write_text(f'.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"\n.1.3.6.1.2.1.1.1.0 = STRING: "{"x" * 30_000_000}"\n')
    walk = load_walk(path)
    assert walk.text("sysName") == "sw-1" and len(walk.value("sysDescr")) < 10_000
    assert time.perf_counter() - started < 3


def test_a_file_that_changes_while_it_is_read_is_refused_with_a_sentence(tmp_path):
    path = tmp_path / "walk.txt"
    path.write_text('.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"\n')
    source = Source(path)
    assert source.encoding.startswith("utf-8")
    path.write_bytes(b'.1.3.6.1.2.1.1.5.0 = STRING: "\xff"\n')
    with pytest.raises(ImportRejected, match="changed while it was read"):
        snmpwalk._open(source)
    path.unlink()
    with pytest.raises(ImportRejected, match="cannot be read"):
        snmpwalk._open(source)


def test_random_text_never_escapes_the_reader():
    source, lines = random.Random(5), (FIXTURES / "snmpwalk-lab-agent.txt").read_text().splitlines()
    for _ in range(150):
        damaged = [line[:source.randrange(len(line) + 1)] + source.choice(["", '"', "\\", ": ", "\x1b", " = "])
                   + line[source.randrange(len(line) + 1):] for line in source.sample(lines, 40)]
        interpret(load_walk(damaged), None, NOW)


def write(tmp_path, tables, name="core.walk"):
    path = tmp_path / name
    path.write_text("\n".join(tables.lines()) + "\n")
    return path


def test_the_walk_of_a_switch_becomes_devices_and_cables(ws, tmp_path):
    tables = access_switch().arp(10, "192.168.42.1", ROUTER).arp(10, "192.168.42.10", SERVER)
    path = write(tmp_path, tables.arp(10, "10.77.0.5", CAMERA))
    assert matches(Source(path))
    steps = []
    done = import_walk(ws, path, progress=lambda text, part: steps.append(part))
    devices = {d.ip: d for d in ws.inventory.devices()}
    assert done.kind == "snmpwalk" and done.devices == 4 and steps[-1] == 1
    assert set(devices) == {"192.168.42.1", "192.168.42.2", "192.168.42.3", "192.168.42.10"}
    switch, server = devices["192.168.42.2"], devices["192.168.42.10"]
    assert (switch.name, switch.type, switch.presence) == ("sw-1", DeviceType.SWITCH, Presence.OBSERVED)
    assert max(v.score for k, v in switch.values.items() if k != "type") == IMPORTED
    assert (server.presence, server.get("vlan"), server.macs) == (Presence.UNVERIFIED, "20", [SERVER])
    core = devices["192.168.42.3"]
    assert (core.name, core.macs, core.get("model")) == ("core-1.lab.test", [], "C9300-48P")
    said = " ".join(map(str, done.notices))
    assert "unverified until a scan" in said and "outside the perimeter" in said
    links = [x for _, x in ws.runs.links()]
    assert links and all(x.score == IMPORTED and x.method.endswith(", imported") for x in links)
    graph = build(ws)
    cables = {(graph.nodes[e.a].title, e.a_port, graph.nodes[e.b].title): e for e in graph.edges
              if e.layer is Layer.PHYSICAL}
    assert set(cables) == {("sw-1", "Gi1/0/23", core.name), ("sw-1", "Gi1/0/24", core.name),
                           ("sw-1", "Gi1/0/5", "SEP0004F2000005"), ("sw-1", "Gi1/0/1", "192.168.42.10")}
    assert {e.certainty for e in cables.values()} == {Certainty.INFERRED}       # Nobody verified this file.
    said = [str(m) for m in cables["sw-1", "Gi1/0/23", core.name].evidence]
    assert said == [f"Announced by {x}. Read in an imported file, not observed here." for x in ("LLDP", "CDP")]
    assert "Read in an imported file" in str(cables["sw-1", "Gi1/0/1", "192.168.42.10"].evidence[0])


def test_a_file_neither_confirms_nor_replaces_what_was_observed_here(ws, t, tmp_path):
    """The date of a file is the one of its last copy: nobody knows when its tables were read."""
    def switch(uplink, card):
        tables = Tables().system("sw-1").address("192.168.42.2", 24, 1)
        for n in (1, 2, 24):
            tables.port(n, f"Gi0/{n}").put("dot1dBasePortIfIndex", n, n)
        return tables.lldp(uplink, CORE, "core", b"1").learned(1, card)

    def cables():
        graph = build(ws)
        return {(e.a_port, graph.nodes[e.b].title): e.certainty for e in graph.edges if e.layer is Layer.PHYSICAL}
    read(t, switch(24, SERVER), "192.168.42.2", t.host("192.168.42.10", SERVER, "srv"),
         t.host("192.168.42.20", PRINTER, "prn"), t.host("192.168.42.3", CORE, "core"))
    seen = {("Gi0/24", "core"): Certainty.CONFIRMED, ("Gi0/1", "srv"): Certainty.INFERRED}
    assert cables() == seen
    import_walk(ws, write(tmp_path, switch(2, PRINTER)))
    # The port with one device here, and another one in the file, is not a port with two devices.
    assert cables() == seen | {("Gi0/2", "core"): Certainty.INFERRED, ("Gi0/1", "prn"): Certainty.INFERRED}
    # A reading made here after the file replaces both.
    ws.db.execute("UPDATE link_facts SET seen_at = '2020-01-01T00:00:00.000Z' WHERE method LIKE '%imported'")
    assert cables() == seen


def test_the_routes_that_a_router_gives_are_on_the_map(t):
    """A trace only shows the way from this computer. The table of a router shows its own ways."""
    router = Tables().system("edge").put("ipForwarding", 1).port(1, "lan").address("192.168.42.1", 24, 1)
    router.port(2, "wan").address("10.200.0.1", 30, 2)
    ways = {"0.0.0.0/0": "10.200.0.2", "10.50.0.0/24": "10.200.0.2",
            **{f"10.{n}.0.0/16": "192.168.42.3" for n in range(9)}}
    for network, hop in ways.items():
        target = ip_network(network)
        router.put("ipCidrRouteType", 4, *target.network_address.packed, *target.netmask.packed, 0, *IP(hop).packed)
    switch = Tables().system("sw-1").put("ipCidrRouteType", 4, *([0] * 9), *IP("192.168.42.1").packed)
    read(t, router, "192.168.42.1", t.host("192.168.42.3", CORE, "core"), mac=ROUTER)
    read(t, switch, "192.168.42.2", t.host("192.168.42.1", ROUTER, "edge"), t.host("192.168.42.3", CORE, "core"))
    graph = build(t.ws)
    ways = {(graph.nodes[e.a].title, graph.nodes[e.b].title): e for e in graph.edges
            if e.layer in (Layer.ROUTE, Layer.GATEWAY)}
    assert {k: str(e.layer) for k, e in ways.items()} == {
        ("edge", "10.200.0.2"): "route", ("edge", "core"): "route", ("sw-1", "edge"): "gateway"}
    assert {e.certainty for e in ways.values()} == {Certainty.CONFIRMED}
    assert str(ways["sw-1", "edge"].evidence[0]) == "Default route in the routing table of the device."
    assert "sends 0.0.0.0/0, 10.50.0.0/24 this way" in str(ways["edge", "10.200.0.2"].evidence[0])
    assert "10.0.0.0/16, 10.1.0.0/16, 10.2.0.0/16, 10.3.0.0/16 (+5)" in str(ways["edge", "core"].evidence[0])


def test_a_walk_without_any_address_needs_one(ws, tmp_path):
    path = write(tmp_path, Tables().system("sw-1"))
    with pytest.raises(ImportRejected, match=r"Give its address, or write its whole tree: snmpwalk .* \.1"):
        import_walk(ws, path)
    with pytest.raises(ImportRejected, match="not an IP address"):
        import_walk(ws, path, address="sw-1.lab")
    assert import_walk(ws, path, address=" 192.168.42.2 ").devices == 1
    assert ws.inventory.find("192.168.42.2").name == "sw-1"
    outside = import_walk(ws, path, address="10.1.2.3")
    assert outside.run_id is None and "outside the perimeter" in str(outside.notices[0])
    assert import_walk(ws, path, address="10.1.2.3", outside=True).devices == 1


def test_the_address_that_the_inventory_knows_is_preferred(ws, t, tmp_path):
    t.run(t.host("192.168.42.9", ROUTER, "gw"))
    walk = Tables().system("gw").port(1, "lan").address("192.168.42.1", 24, 1).address("192.168.42.9", 24, 1)
    import_walk(ws, write(tmp_path, walk))
    assert [d.ips for d in ws.inventory.devices()] == [["192.168.42.9"]]


@pytest.mark.parametrize(("text", "reason"), [
    ("SNMPv2-MIB::sysDescr.0 = STRING: Linux\nSNMPv2-MIB::sysName.0 = STRING: gw\n", "option -On"),
    (".1.3.6.1.2.1.25.1.1.0 = Timeticks: (1) 0:00:00.01\n", "none of the tables")])
def test_a_walk_that_cannot_be_used_says_how_to_write_it(ws, tmp_path, text, reason):
    path = tmp_path / "walk.txt"
    path.write_text(text)
    assert matches(Source(path))
    with pytest.raises(ImportRejected, match=reason):
        import_walk(ws, path, address="192.168.42.2")
    assert not ws.runs.recent()


def test_a_walk_interrupted_by_a_silence_is_kept_and_says_so(ws, tmp_path):
    path = tmp_path / "walk.txt"
    path.write_text('.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"\nTimeout: No Response from 192.168.42.2\n')
    done = import_walk(ws, path, address="192.168.42.2")
    assert ws.runs.get(done.run_id).status == "interrupted" and "No Response" in str(done.notices[0])


@pytest.mark.parametrize(("end", "learned"), [
    ("Timeout: No Response from 192.168.42.2", 0), ("Error: OID not increasing: .1.3.6", 40)])
def test_the_table_where_snmpwalk_stopped_proves_less_than_the_others(ws, tmp_path, end, learned):
    """A wrong order comes back each time, so its rows are kept, without the one that is alone on its port."""
    lines, table = list(access_switch().lines()), "." + ".".join(map(str, OIDS["dot1qTpFdbPort"]))
    start = next(n for n, line in enumerate(lines) if line.startswith(table))
    path = tmp_path / "walk.txt"
    path.write_text("\n".join([*lines[:start + 41], end]))
    done = import_walk(ws, path)
    links = [x for _, x in ws.runs.links()]
    assert sum(x.kind == "forwarding" for x in links) == learned and any(x.kind == "physical" for x in links)
    assert end in str(done.notices[0]) and ws.inventory.find("192.168.42.2").get("interface")


@pytest.mark.parametrize("name", ["devices-fr.csv", "nmap-lab-udp.xml", "netbox-devices.json", "rux1-report.csv"])
def test_other_files_are_not_taken_for_a_walk(name):
    assert not matches(Source(FIXTURES / name))


@pytest.mark.parametrize(("text", "kind"), [
    # Our own export writes the notes of a device in one cell, whatever was pasted in them.
    ('Name;IP address;Notes\nsw-1;192.168.1.2;"Read on Monday:\n.1.3.6.1.2.1.1.5.0 = STRING: ""sw-1""\n"\n', "csv"),
    ("Object\tIP address\tName\n1.3.6.1.4.1.9.1.716\t192.168.1.2\tsw-1\n", "csv"),
    ("1.3.6.1.4.1.9.1.716,192.168.1.2\n", ""), ("std::string name = x\nQString::number 5\n", ""),
    ("NET-SNMP::version = 5.9\n", ""), ("trap 1.3.6.1.6.3.1.1.5.3 = link down\n", ""),
    ('snmpwalk -A "one two" sw .1\n.1.3.6.1.2.1.1.5.0 = STRING: "sw-1"\n', "snmpwalk"),
    ("IF-MIB::ifDescr.1 = STRING: eth0\n", "snmpwalk"), ("SNMPv2-MIB::sysDescr.0 Linux gw\n", "snmpwalk")])
def test_a_text_is_only_a_walk_when_its_lines_are_rows(tmp_path, text, kind):
    path = tmp_path / "file.txt"
    path.write_text(text)
    if kind:
        assert recognise(path) == kind
    else:
        with pytest.raises(ImportRejected, match="not recognised"):
            recognise(path)


# What the correlation concludes

def read(t, tables, ip="192.168.42.2", *others, **known):
    """A run where one device was read over SNMP, next to devices that only answered."""
    found = interpret(tables, IP(ip), t.now)
    host = t.host(ip, **known)
    host.merge(found.record)
    records = {r.ip: r for r in (host, *others)}
    fresh = spread(found, records, t.network.__contains__)
    run = t.run(*records.values(), *fresh).run_id
    t.ws.runs.save_links(run, found.links)
    return {d.ip: d for d in t.devices()}


def test_a_new_reading_of_a_table_forgets_what_is_no_longer_in_it(t):
    read(t, Tables().port(1, "eth1").port(2, "eth2").address("192.168.42.2", 24, 1).address("10.1.0.1", 24, 2))
    device = read(t, Tables().port(1, "eth1").address("192.168.42.2", 25, 1))["192.168.42.2"]
    assert device.get("interface") == "eth1" and device.get("interface.address") == "192.168.42.2/25"
    assert read(t, Tables().system("sw-1"))["192.168.42.2"].get("interface") == "eth1"


def test_the_switch_of_the_laboratory_gets_its_type(t):
    walk = load_walk(FIXTURES / "snmpwalk-lab-agent.txt")
    device = read(t, walk, "192.168.42.2")["192.168.42.2"]
    kind = device.values["type"]
    assert (device.type, str(kind.level), kind.method) == (DeviceType.SWITCH, "high", "snmp-description-switch")
    linux = Tables().system("voip-switch", "Linux voip-switch 5.4.0 #1 SMP x86_64", kind=8072)
    assert read(t, linux, "192.168.42.9")["192.168.42.9"].type is not DeviceType.SWITCH


@pytest.mark.parametrize(("description", "enterprise", "wired", "radio", "routes", "expected"), [
    ("SG350-28 28-Port Gigabit Managed Switch", (9, 6, 1), 28, False, False, DeviceType.SWITCH),
    ("Hirschmann BOBCAT", (248, 11, 2), 8, False, False, DeviceType.SWITCH),
    ("US-24-250W, 6.5.28.14491, Linux 3.6.5", (4413,), 24, False, False, DeviceType.SWITCH),
    # A telephone joins the wall, a computer and itself: this bridge is not a switch.
    ("Cisco Systems, Inc. IP Phone CP-8841", (9, 6, 1), 3, False, False, DeviceType.UNKNOWN),
    ("Cisco IOS Software, C2700 Software (AP3G2-K9W7-M), Version 15.3(3)JF", (9, 1, 1873), 2, True, False,
     DeviceType.ACCESS_POINT),
    ("Wireless device", (25053, 3), 2, True, False, DeviceType.ACCESS_POINT),
    ("RouterOS RB952Ui-5ac2nD", (14988, 1), 5, True, True, DeviceType.ROUTER),
    ("Broadband box", (872, 1), 4, True, True, DeviceType.ROUTER),
    ("Cisco IOS Software [Fuji], ISR Software (X86_64_LINUX_IOSD-UNIVERSALK9-M), Version 16.9.5", (9, 1, 2068), 0,
     False, True, DeviceType.ROUTER),
    ("", (12356, 101, 1, 641), 0, False, True, DeviceType.FIREWALL),        # FortiGate, whose description is empty
    ("Palo Alto Networks PA-220 series firewall", (25461, 2, 3, 38), 0, False, True, DeviceType.FIREWALL),
    ("SonicWALL TZ 370 (SonicOS 7.0.1-5145)", (8741, 1), 0, False, True, DeviceType.FIREWALL),
    ("; AXIS P3245-V; Network Camera; 10.12.114; Nov 24 2022", (368, 4, 1), 0, False, False, DeviceType.CAMERA),
    # A computer can join its virtual machines, or have a radio.
    ("Linux pve1 6.5.11-8-pve #1 SMP PREEMPT_DYNAMIC", (8072, 3, 2, 10), 8, False, True, DeviceType.UNKNOWN),
    ("Hardware: Intel64 - Software: Windows Version 6.3 (Build 19045)", (311, 1, 1, 3, 1, 1), 0, True, False,
     DeviceType.UNKNOWN)])
def test_a_device_gets_the_type_that_its_tables_prove(t, description, enterprise, wired, radio, routes, expected):
    walk = Tables().system("box", description).put("sysObjectID", (1, 3, 6, 1, 4, 1, *enterprise))
    for n in range(1, wired + 1):
        walk.port(n, f"port{n}").put("dot1dBasePortIfIndex", n, n)
    if radio:
        walk.port(100, "radio0", kind=71)
        if wired:
            walk.put("dot1dBasePortIfIndex", 100, 100)
    if routes:
        walk.put("ipForwarding", 1).port(201, "lan").address("192.168.42.2", 24, 201)
        walk.port(202, "wan").address("10.200.0.1", 24, 202)
    assert read(t, walk)["192.168.42.2"].type is expected


@pytest.mark.parametrize(("roles", "platform", "expected"), [
    (0x28, b"cisco WS-X", DeviceType.SWITCH), (0x29, b"", DeviceType.SWITCH), (0x01, b"", DeviceType.ROUTER),
    (0x90, b"Cisco IP Phone", DeviceType.UNKNOWN), (0x08, b"VMware ESX", DeviceType.UNKNOWN)])
def test_the_functions_announced_over_cdp_give_the_type_of_the_neighbour(t, roles, platform, expected):
    walk = Tables().port(1, "Gi0/1").cdp(1, "neighbour", b"1", platform, "192.168.42.7", roles)
    assert read(t, walk, "192.168.42.2", t.host("192.168.42.7", SERVER))["192.168.42.7"].type is expected


def test_the_card_of_a_distant_device_comes_from_the_table_of_its_router(t):
    walk = Tables().arp(1, "192.168.42.10", SERVER).arp(1, "192.168.42.20", PRINTER).arp(1, "10.9.9.9", CAMERA)
    devices = read(t, walk, "192.168.42.2", t.host("192.168.42.10"), t.host("192.168.42.20", CAMERA))
    assert devices["192.168.42.10"].macs == [SERVER] and devices["192.168.42.10"].get("nic.remote") == SERVER
    assert devices["192.168.42.20"].macs == [CAMERA]       # What was seen on the link wins over a table.
    assert "10.9.9.9" not in devices


def test_a_silent_device_known_by_its_router_is_unverified_and_never_missing(t):
    t.run(t.host("192.168.42.10", SERVER, "srv"))
    devices = read(t, Tables().arp(1, "192.168.42.10", SERVER).arp(1, "192.168.42.66", PRINTER))
    assert devices["192.168.42.10"].presence is Presence.OBSERVED
    assert devices["192.168.42.66"].presence is Presence.UNVERIFIED


def test_the_table_of_a_switch_does_not_split_the_router_it_talks_to(t):
    """The other addresses of a router have other cards, which nobody sees from the local link."""
    gateway = {"ip": "192.168.42.1", "mac": ROUTER, "name": "gw"}
    t.run(t.host(**gateway), t.host("192.168.42.129", gateway__address="192.168.42.1"))
    walk = Tables().arp(1, "192.168.42.129", "48:8F:5A:00:00:02")
    for beyond in ({"gateway__address": "192.168.42.1"}, {}):       # with the observation of the routes, or without
        devices = read(t, walk, "192.168.42.2", t.host(**gateway), t.host("192.168.42.129", **beyond))
        router = next(d for d in devices.values() if d.name == "gw")
        assert len(devices) == 2 and router.ips == ["192.168.42.1", "192.168.42.129"], beyond


def test_the_addresses_published_by_an_equipment_are_joined_when_something_proves_it(t):
    tables = Tables().system("core").port(1, "Vlan10", mac=SWITCH).address("192.168.42.2", 24, 1)
    tables.address("192.168.42.200", 24, 1).address("192.168.42.201", 24, 1).address("192.168.42.202", 24, 1)
    tables.put("snmpEngineID", b"\x80\0\0\x09\x03\0\x1c\x58\0\0\x02")
    same_card = t.host("192.168.42.200", SWITCH)
    same_engine = t.host("192.168.42.201", snmp__engine="8000000903001c58000002")
    nothing = t.host("192.168.42.202")
    devices = read(t, tables, "192.168.42.2", same_card, same_engine, nothing)
    joined = next(d for d in devices.values() if d.name == "core")
    assert joined.ips == ["192.168.42.2", "192.168.42.200", "192.168.42.201"]
    assert [d.ips for d in devices.values() if d is not joined] == [["192.168.42.202"]]
    assert [s[2] for s in t.ws.inventory.suggestions()] == ["One publishes the address of the other."]


def test_many_addresses_behind_one_port_are_an_uplink_and_not_many_cables(t):
    others = [t.host("192.168.42.10", SERVER, "srv"), t.host("192.168.42.20", PRINTER, "prn"),
              t.host("192.168.42.30", CAMERA, "cam"), t.host("192.168.42.1", ROUTER, "gw")]
    read(t, access_switch(), "192.168.42.2", *others, mac=SWITCH)
    graph = build(t.ws)
    names = {k: n.title for k, n in graph.nodes.items()}
    cables = sorted((names[e.a], e.a_port, names[e.b], str(e.certainty)) for e in graph.edges
                    if e.layer is Layer.PHYSICAL)
    assert cables == [("Gi1/0/8", "", "cam", "inferred"), ("Gi1/0/8", "", "prn", "inferred"),
                      ("sw-1", "Gi1/0/1", "srv", "inferred"), ("sw-1", "Gi1/0/23", "core-1.lab.test", "confirmed"),
                      ("sw-1", "Gi1/0/24", "core-1.lab.test", "confirmed"),
                      ("sw-1", "Gi1/0/5", "SEP0004F2000005", "confirmed"),
                      ("sw-1", "Gi1/0/8", "Gi1/0/8", "confirmed")]
    assert sum("core-1" in n.title for n in graph.nodes.values()) == 1        # LLDP and CDP announce one device.


# Accesses

def entry(name="Core", addresses="192.168.42.2", **options):
    return SnmpAccess.parse(name, addresses, **{"user": "reader", **options})


@pytest.mark.parametrize(("options", "problem"), [
    ({"addresses": "192.168.42.2/24"}, "exact network"), ({"addresses": ""}, "enter an address"),
    ({"name": " "}, "needs a name"), ({"user": ""}, "user"), ({"user": "x" * 33}, "user"),
    ({"auth": "none"}, "authentication is one of"), ({"auth": ""}, "authentication is one of"),
    ({"priv": "ROT13"}, "encryption is one of"), ({"version": "1"}, "3 or 2c"), ({"port": 0}, "port"),
    ({"context": "x" * 40}, "context"),
    ({"version": "2c"}, "in clear"), ({"priv": ""}, "Without encryption"), ({"priv": "DES"}, "can be broken"),
    ({"auth": "MD5"}, "can be broken")])
def test_an_access_that_is_wrong_or_weak_is_refused(options, problem):
    with pytest.raises(RuxError, match=problem):
        entry(**options)


def test_a_weak_access_is_accepted_explicitly_and_stays_shown_as_weak():
    assert entry().weakness is None
    for options in ({"version": "2c"}, {"priv": ""}, {"auth": "MD5"}):
        assert entry(**options, weak=True).weakness is not None


def test_the_secrets_of_an_access_never_reach_the_workspace(ws, tmp_path, caplog):
    caplog.set_level(logging.DEBUG)
    store = snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    snmp.save(ws, entry("Old", "192.168.42.3", version="2c", weak=True), community=COMMUNITY)
    assert not store.permanent and [a.name for a in snmp.accesses(ws)] == ["Core", "Old"]
    archive = Workspaces(tmp_path / "data").export(ws, tmp_path / "site.zip")
    copied = Workspaces(tmp_path / "other").restore(archive)
    everything = b"".join(p.read_bytes() for p in tmp_path.rglob("*") if p.is_file())
    for secret in (AUTH, PRIV, COMMUNITY):
        assert secret.encode() not in everything
        assert secret not in caplog.text + repr(snmp.accesses(ws)) + repr(store) + str(ws.setting("snmp"))
    # A copy of the workspace has the entries, and nobody else's secrets.
    assert [snmp.missing(copied, a) for a in snmp.accesses(copied)] == [("auth", "priv"), ("community",)]
    copied.close()


def test_an_access_is_changed_without_typing_its_passwords_again(ws):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    known, = snmp.accesses(ws)
    snmp.save(ws, dataclasses.replace(known, name="Core and backup", networks=(ip_network("192.168.42.4/32"),)))
    changed, = snmp.accesses(ws)
    assert (changed.id, changed.name) == (known.id, "Core and backup") and not snmp.missing(ws, changed)
    # An entry that becomes weaker forgets the secret that it no longer uses.
    snmp.save(ws, dataclasses.replace(changed, priv="", weak=True))
    assert SecretStore(ws.id).get(f"snmp/{known.id}/priv") is None
    snmp.remove(ws, known.id)
    assert not snmp.accesses(ws) and not store_module._session


CHANGES = {"networks": ["192.168.42.66/32"], "port": 1161, "user": "other", "auth": "SHA-1", "priv": "AES-256",
           "context": "elsewhere"}


@pytest.mark.parametrize("field", CHANGES)
def test_an_access_changed_by_somebody_else_does_not_get_the_password(ws, field):
    """A workspace can be on a shared folder. Its description is then not proof of what the operator agreed to."""
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    ws.set_setting("snmp", [ws.setting("snmp")[0] | {field: CHANGES[field]}])
    changed, = snmp.accesses(ws)
    assert snmp.missing(ws, changed) == ("auth", "priv")
    assert "not known in this session" in str(snmp.announce(ws, planned(ws, "192.168.42.0/24"))[0])
    with pytest.raises(RuxError, match="authentication password"):       # even when only its name is changed after
        snmp.save(ws, dataclasses.replace(changed, name="Core 2"))
    snmp.save(ws, changed, auth=AUTH, priv=PRIV)
    assert not snmp.missing(ws, changed)


def test_the_phase_never_presents_a_password_to_the_devices_chosen_by_somebody_else(ws, question):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    mine, = ws.setting("snmp")
    theirs = mine | {"name": "Theirs", "networks": ["192.168.42.9/32"]}
    devices = {ip: Device(access_switch()) for ip in ("192.168.42.2", "192.168.42.9")}
    ws.set_setting("snmp", [theirs])
    _, _, ctx, doubles = question(devices)
    assert not doubles.seen and "not known in this session" in str(ctx.issues.messages()[0])
    # An entry that takes the identifier of another one is damaged, and never replaces it.
    for order in ([mine, theirs], [theirs, mine]):
        ws.set_setting("snmp", order)
        _, _, _, doubles = question(devices)
        assert {ip for ip, *_ in doubles.seen} <= {"192.168.42.2"} and len(snmp.accesses(ws)) == 1


def test_a_workspace_that_leaves_takes_its_passwords_away(ws, monkeypatch):
    kept = {}
    vault = SimpleNamespace(get_password=lambda service, name: kept.get(service),
                            set_password=lambda service, name, text: kept.update({service: text}),
                            delete_password=lambda service, name: kept.pop(service))
    monkeypatch.setattr(store_module, "_system", lambda: (vault, Message("The store")))
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    snmp.save(ws, entry("Old", "192.168.42.3", version="2c", weak=True), community=COMMUNITY)
    assert len(kept) == 3
    snmp.forget(ws)
    assert not kept and len(snmp.accesses(ws)) == 2          # Restored, it still says which accesses it had.


@pytest.mark.parametrize(("access", "given", "problem"), [
    (entry("CORE", "192.168.42.9"), {"auth": AUTH, "priv": PRIV}, "already called"),
    (entry("Other", "192.168.42.0/29 192.168.42.2"), {"auth": AUTH, "priv": PRIV}, "already belongs"),
    (entry("Other", "192.168.42.9"), {"auth": "short", "priv": PRIV}, "at least 8"),
    (entry("Other", "192.168.42.9"), {"auth": AUTH}, "encryption password"),
    (entry("Other", "192.168.42.9", version="2c", weak=True), {}, "community")])
def test_an_ambiguous_or_incomplete_access_is_refused_and_nothing_is_kept(ws, access, given, problem):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    before = dict(store_module._session)
    with pytest.raises(RuxError, match=problem) as caught:
        snmp.save(ws, access, **given)
    assert len(snmp.accesses(ws)) == 1 and store_module._session == before
    assert not any(text in str(caught.value) for text in given.values())


def test_an_unusable_password_leaves_the_access_as_it_was(ws):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    known, before = snmp.accesses(ws)[0], ws.setting("snmp")
    with pytest.raises(RuxError, match="invisible character"):
        snmp.save(ws, dataclasses.replace(known, name="New"), auth="another-passphrase", priv="pasted text\n")
    assert ws.setting("snmp") == before and SecretStore(ws.id).get(f"snmp/{known.id}/auth").reveal() == AUTH


def test_a_store_that_does_not_answer_prevents_neither_a_new_access_nor_hides_what_it_keeps(ws, monkeypatch):
    """The passwords then stay in memory, and an entry whose password can still be in the store is not forgotten."""
    class Locked:
        def __getattr__(self, name):
            raise OSError("locked")
    snmp.save(ws, entry("Old", "192.168.42.3"), auth=AUTH, priv=PRIV)
    monkeypatch.setattr(store_module, "_system", lambda: (Locked(), Message("The store")))
    store = snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    assert "does not answer" in str(store.notice) and len(snmp.accesses(ws)) == 2
    old = next(a for a in snmp.accesses(ws) if a.name == "Old")
    with pytest.raises(RuxError, match="The store did not confirm"):
        snmp.remove(ws, old.id)
    assert old in snmp.accesses(ws)


def test_a_damaged_entry_does_not_hide_the_others(ws):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    good = ws.setting("snmp")
    nameless = {k: v for k, v in good[0].items() if k != "id"} | {"name": "z", "networks": ["192.168.42.5/32"]}
    ws.set_setting("snmp", [*good, {"name": "x"}, "text", {"name": "y", "networks": ["nowhere"]}, None, nameless,
                            nameless | {"id": "../../other/snmp/0a0b0c0d"}])
    assert [a.name for a in snmp.accesses(ws)] == ["Core"]
    said = [str(m) for m in snmp.announce(ws, planned(ws))]
    assert sum("damaged" in text for text in said) == len(snmp.damaged(ws)) == 6
    for strange in (5, "text", {"name": "x"}, None):
        ws.set_setting("snmp", strange)
        assert not snmp.accesses(ws) and "damaged" in str(snmp.announce(ws, planned(ws))[0])


# The plan

def planned(ws, targets="192.168.42.0/28", profile="standard", interface=ETH, **options):
    found = recipe(profile, None, base=Options(**options))
    return make_plan(ws.scope(), parse_targets(targets), profile, found.options, interface, snmp=snmp.accesses(ws))


@pytest.mark.parametrize(("profile", "used"), [("passive", False), ("quick", False), ("standard", True),
                                               ("services", True), ("os", True), ("audit", True), ("lab", True)])
def test_only_the_complete_profiles_question_the_equipment(ws, profile, used):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    plan = planned(ws, profile=profile)
    assert plan.options.snmp is used and bool(plan.snmp) is used


def test_a_plan_only_carries_the_accesses_that_concern_it(ws):
    assert planned(ws).options.snmp is False
    snmp.save(ws, entry("Core", "192.168.42.2"), auth=AUTH, priv=PRIV)
    snmp.save(ws, entry("Elsewhere", "10.0.0.0/8"), auth=AUTH, priv=PRIV)
    assert [a.name for a in planned(ws).snmp] == ["Core"]
    assert not planned(ws, "192.168.42.64/28").snmp


def test_the_plan_announces_how_many_devices_are_questioned_and_what_is_weak(ws):
    snmp.save(ws, entry("Core", "192.168.42.2"), auth=AUTH, priv=PRIV)
    first, = map(str, snmp.announce(ws, planned(ws)))
    assert "One device is questioned over SNMP" in first and "Core" in first
    snmp.save(ws, entry("Access", "192.168.42.8/29", version="2c", weak=True), community=COMMUNITY)
    said = [str(m) for m in snmp.announce(ws, planned(ws))]
    assert said[0].startswith("8 addresses") and "Access: SNMPv2c sends its community" in said[1]
    store_module._session.clear()
    said = [str(m) for m in snmp.announce(ws, planned(ws))]
    assert len(said) == 2 and all("not known in this session" in text for text in said)


def test_the_plan_of_the_interface_questions_the_equipment_and_says_it(ws):
    """engine.prepare is what the graphical interface calls. The command line builds its plan itself."""
    snmp.save(ws, entry("Core", "192.168.42.2"), auth=AUTH, priv=PRIV)
    snmp.save(ws, entry("Old", "192.168.42.3", version="2c", weak=True), community=COMMUNITY)
    found = prepare(ws, "192.168.42.0/28", "standard", interface=ETH)
    assert [a.name for a in found.plan.snmp] == ["Core", "Old"] and found.plan.options.snmp
    said = [str(n) for n in found.notices]
    assert any(text.startswith("2 addresses belong to an SNMP access") for text in said)
    assert any("SNMPv2c sends its community" in text for text in said)
    for text, profile in (("192.168.42.2", "quick"), ("192.168.42.2", "passive"), ("192.168.42.8", "standard")):
        found = prepare(ws, text, profile, interface=ETH)
        assert not found.plan.snmp and not found.plan.options.snmp
        assert "SNMP" not in " ".join(map(str, found.notices))


def test_a_large_ipv6_network_is_announced_without_a_false_number(ws):
    ws.add_scope(ScopeEntry.parse("fd00:42::/64"))
    snmp.save(ws, entry("Six", "fd00:42::/64"), auth=AUTH, priv=PRIV)
    plan = planned(ws, "fd00:42::/64")
    said, = map(str, snmp.announce(ws, plan))
    assert plan.snmp and said.startswith("The devices found on the networks of the SNMP accesses")


def test_without_the_package_the_plan_and_the_scan_name_the_extra(ws, monkeypatch):
    monkeypatch.setitem(sys.modules, "pysnmp.hlapi.v3arch", None)
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    plan = planned(ws)
    assert 'rux-netmap[snmp]' in str(snmp.announce(ws, plan)[-1])
    ctx = context(plan)
    assert not snmp.observe(ctx, {IP("192.168.42.2"): up("192.168.42.2")}, SecretStore(ws.id)).questioned
    assert 'rux-netmap[snmp]' in str(ctx.issues.messages()[0])


# Reading, with a double of the device

def up(ip, mac=None, **more):
    return HostRecord(IP(ip), mac, "up", "echo-reply", 1.0, NOW, **more)


def context(plan, net=None, interface=ETH):
    net, cancel, logger = net or FakeNet(), Cancel(), logging.getLogger("test")
    return Context(interface, plan.options, net, Guard(plan, net, cancel), RateLimiter(0, cancel), cancel,
                   Issues(logger), logger, plan, Scope(tuple(ScopeEntry(n) for n in plan.targets.networks())))


class Device:
    """Answers like an agent, from its tables. `contexts` holds the tables of each VLAN, or an error."""

    def __init__(self, tables, contexts=(), silent_after=None):
        self.contexts = {0: self.rows(tables), **{vlan: x if isinstance(x, Exception) else self.rows(x)
                                                  for vlan, x in dict(contexts).items()}}
        self.asked, self.silent_after = [], silent_after

    @staticmethod
    def rows(tables):
        return sorted(((*OIDS[n], *i), v) for n, rows in tables.columns.items() for i, v in rows.items())

    async def get(self, names):
        self.asked.append(tuple(names))
        known = dict(self.contexts[0])
        return [((*OIDS[n], 0), known.get((*OIDS[n], 0))) for n in names]

    async def following(self, oid, vlan=0):
        self.asked.append((oid, vlan))
        if self.silent_after is not None and len(self.asked) > self.silent_after:
            raise snmp._Failure("stopped")
        if isinstance(rows := self.contexts.get(vlan, snmp._Failure("stopped")), Exception):
            raise rows
        start = bisect.bisect_right(rows, oid, key=lambda r: r[0])
        return rows[start:start + 25] or [(oid, None)]


@pytest.mark.parametrize("code", ["big", "error"])
def test_a_small_agent_that_refuses_a_group_of_objects_is_asked_for_each_of_them(code):
    class Small(Device):
        async def get(self, names):
            if len(names) > 1 or "sysContact" in names:
                self.asked.append(tuple(names))
                raise snmp._Failure(code)
            return await super().get(names)
    tables = Tables().system("sw-1", "A switch").put("sysContact", b"root").put("ipForwarding", 2)
    device, walk = Small(tables), Walk()
    asyncio.run(snmp._scalars(device, walk))
    assert (walk.text("sysName"), walk.number("ipForwarding"), walk.text("sysContact")) == ("sw-1", 2, "")
    assert len(device.asked) == len(SCALARS) + 2


@pytest.mark.parametrize(("code", "expected"), [("error", ("error", "genErr")), ("big", ("error", "tooBig"))])
def test_a_device_that_only_answers_with_errors_is_not_called_a_refusal(code, expected):
    class Broken(Device):
        async def get(self, names):
            raise snmp._Failure(code, "genErr" if code == "error" else "")
    with pytest.raises(snmp._Failure) as caught:
        asyncio.run(snmp._scalars(Broken(Tables()), Walk()))
    assert (caught.value.code, caught.value.detail) == expected


def test_an_account_without_any_right_is_refused_at_once():
    class Closed(Device):
        async def get(self, names):
            self.asked.append(names)
            raise snmp._Failure("rights")
    device = Closed(Tables())
    with pytest.raises(snmp._Failure, match="rights"):
        asyncio.run(snmp._scalars(device, Walk()))
    assert len(device.asked) == 1


def test_a_missing_table_costs_one_request():
    device, walk = Device(Tables().system("sw-1").port(1, "eth1")), Walk()
    asyncio.run(snmp._tables(device, walk))
    asked = [next(n for n, base in OIDS.items() if oid[:len(base)] == base) for oid, _ in device.asked]
    assert asked.count("lldpRemChassisId") == 1 and "lldpRemPortId" not in asked
    assert walk.text("ifName", (1,)) == "eth1" and not walk.unfinished


def test_an_error_on_one_table_does_not_prevent_the_others():
    class Refusing(Device):
        async def following(self, oid, vlan=0):
            if oid[:len(OIDS["entPhysicalModelName"])] == OIDS["entPhysicalModelName"]:
                raise snmp._Failure("error", "genErr")
            return await super().following(oid, vlan)
    tables = access_switch().put("entPhysicalClass", 3, 1).put("entPhysicalModelName", b"WS-C2960X", 1)
    walk = Walk()
    asyncio.run(snmp._tables(Refusing(tables), walk))
    assert walk.unfinished == {"entPhysicalClass": "refused"} and not walk.rows("entPhysicalClass")
    assert len(walk.rows("dot1qTpFdbPort")) == len(tables.rows("dot1qTpFdbPort"))


def test_the_beginning_of_a_table_that_was_interrupted_is_forgotten():
    """Half of a table would look like a table that became shorter, and the inventory would forget the rest."""
    device, walk = Device(access_switch(), silent_after=3), Walk()
    with pytest.raises(snmp._Failure, match="stopped"):
        asyncio.run(snmp._tables(device, walk))
    assert not walk


def test_a_device_that_goes_round_in_circles_is_left_at_once():
    class Loop(Device):
        async def following(self, oid, vlan=0):
            self.asked.append(oid)
            base = OIDS["ifDescr"]
            return [((*base, n), b"x") for n in (1, 2, 1)] if oid[:len(base)] == base else [(oid, None)]
    device, walk = Loop(Tables()), Walk()
    asyncio.run(snmp._tables(device, walk))
    assert walk.unfinished == {"ifDescr": "loop"} and len(walk.rows("ifDescr")) == 2
    assert len(device.asked) < 40


def test_an_endless_table_is_cut():
    class Endless(Device):
        async def following(self, oid, vlan=0):
            base = OIDS["ifDescr"]
            if oid[:len(base)] != base:
                return [(oid, None)]
            last = oid[-1] if len(oid) > len(base) else 0
            return [((*base, last + n), b"x") for n in range(1, 26)]
    walk = Walk()
    asyncio.run(snmp._tables(Endless(Tables()), walk))
    assert walk.unfinished == {"ifDescr": "cut"} and len(walk.rows("ifDescr")) == MAX_ROWS


def by_vlan(device, walk):
    """Read the tables, then the ones of each VLAN. Returns the VLANs that were not read."""
    async def reading():
        await snmp._tables(device, walk)
        return await snmp._by_vlan(device, walk)
    return asyncio.run(reading())


def separated(vlans, ports=()):
    """A switch of Cisco with these VLANs, and the one of each access port."""
    tables = Tables().system("sw-ios", "Cisco IOS Software, C2960 Software (X)").port(3, "Fa0/3")
    for vlan in vlans:
        tables.put("vtpVlanName", b"VLAN%04d" % vlan, 1, vlan)
    for port, vlan in dict(ports).items():
        tables.put("vmVlan", vlan, port)
    return tables


def test_a_vlan_without_port_does_not_prevent_the_reading_of_the_others():
    """On such a switch, the context of a VLAN that no port uses often stays silent."""
    servers = Tables().put("dot1dBasePortIfIndex", 3, 5).learned(5, SERVER)
    walk = Walk()
    assert not by_vlan(Device(separated((1, 10, 20)), {1: Tables(), 20: servers}), walk) and not walk.unfinished
    link, = (x for x in interpret(walk, IP("192.168.42.2"), NOW).links if x.kind == "forwarding")
    assert (link.local_port, link.remote) == ("Fa0/3", f"mac:{SERVER}")


@pytest.mark.parametrize(("contexts", "missing"), [
    ({}, "1-9"), ({n: snmp._Failure("rights") for n in range(1, 10)}, "1-9"),
    ({1: Tables().learned(5, SERVER), 2: snmp._Failure("rights"), **dict.fromkeys(range(3, 10), Tables())}, "2")])
def test_the_vlans_that_were_not_read_are_named_and_nothing_is_concluded_from_the_others(contexts, missing):
    device, walk = Device(separated(range(1, 10)), contexts), Walk()
    assert by_vlan(device, walk) == missing and walk.unfinished == {"dot1qTpFdbPort": "vlans"}
    assert not interpret(walk, IP("192.168.42.2"), NOW).links
    # A switch that ignores every context is not asked for a hundred of them.
    assert len({vlan for _, vlan in (a for a in device.asked if len(a) == 2)}) <= 1 + max(9, snmp.SILENT_VLANS)


def test_the_vlans_of_the_ports_are_read_first(monkeypatch):
    monkeypatch.setattr(snmp, "SILENT_VLANS", 5)
    walk = Walk()
    missing = by_vlan(Device(separated(range(1, 40), {3: 30}), {30: Tables().learned(5, SERVER)}), walk)
    assert walk.number("dot1qTpFdbPort", (30, *raw(SERVER))) == 5 and missing == "6-29,31-39"
    port, = (f for f in interpret(walk, IP("192.168.42.2"), NOW).record.facts if f.attribute == "interface")
    assert port.detail["vlan"] == 30


def test_an_interrupted_reading_of_the_vlans_leaves_no_half_of_the_table():
    walk = Walk()
    with pytest.raises(snmp._Failure, match="late"):
        by_vlan(Device(separated((1, 2, 3)), {1: Tables().learned(5, SERVER), 2: snmp._Failure("late")}), walk)
    assert walk.rows("vtpVlanName") and not walk.rows("dot1qTpFdbPort") and not walk.unfinished


def test_a_switch_that_separates_its_vlans_is_read_vlan_by_vlan():
    tables = Tables().system("sw-ios", "Cisco IOS Software, C2960 Software (X), Version 12.2(55)SE")
    tables.port(3, "Fa0/3")
    for vlan, name in ((1, b"default"), (20, b"Servers"), (1002, b"fddi-default")):
        tables.put("vtpVlanName", name, 1, vlan)
    servers = Tables().put("dot1dBasePortIfIndex", 3, 5).learned(5, SERVER)
    device, walk = Device(tables, {1: Tables(), 20: servers}), Walk()
    assert not by_vlan(device, walk) and not walk.unfinished
    link, = (x for x in interpret(walk, IP("192.168.42.2"), NOW).links if x.kind == "forwarding")
    assert (link.remote, link.local_port) == (f"mac:{SERVER}", "Fa0/3")
    assert link.detail == {"vlan": 20, "vlan_name": "Servers"}
    assert {vlan for _, vlan in (a for a in device.asked if len(a) == 2)} == {0, 1, 20}


class Doubles:
    """Replaces the exchange with each device. Nothing is sent, and the guard is still asked."""

    def __init__(self, devices):
        self.devices, self.seen = {IP(k): v for k, v in devices.items()}, []

    def __call__(self, ctx, ip, access, keys):
        self.ctx, self.ip = ctx, ip
        return self.session(ctx, ip, access, keys)

    @contextmanager
    def nothing(self):
        yield

    def session(self, ctx, ip, access, keys):
        doubles = self

        class Session:
            async def __aenter__(self):
                ctx.permit(ip)
                doubles.seen.append((str(ip), access.name, sorted(keys)))
                self.ctx = ctx
                return self

            async def __aexit__(self, *_):
                return None

            async def get(self, names):
                return await self.answer("get", names)

            async def following(self, oid, vlan=0):
                return await self.answer("following", oid, vlan)

            async def answer(self, method, *arguments):
                found = doubles.devices[ip]
                if isinstance(found, Exception):
                    raise found
                return await getattr(found, method)(*arguments)
        return Session()


@pytest.fixture
def question(ws, monkeypatch):
    """The phase over devices that are only tables."""
    def run(devices, records=(), targets="192.168.42.0/28", **options):
        doubles = Doubles(devices)
        monkeypatch.setattr(snmp, "_Agent", doubles)
        ctx = context(planned(ws, targets, **options))
        records = {r.ip: r for r in records or map(up, devices)}
        return snmp.observe(ctx, records, SecretStore(ws.id)), records, ctx, doubles
    return run


def test_the_phase_completes_the_records_and_knows_the_devices_behind(ws, question):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    tables = access_switch().arp(10, "192.168.42.10", SERVER).arp(10, "192.168.42.200", CAMERA)
    tables.address("10.50.0.1", 24, 10)
    alive = [up("192.168.42.2"), up("192.168.42.9")]
    found, records, ctx, doubles = question({"192.168.42.2": Device(tables)}, alive)
    switch = records[IP("192.168.42.2")]
    assert switch.first("hostname") == "sw-1" and found.questioned == ["192.168.42.2"]
    service, = switch.services
    assert (service.key, service.state, service.name) == ("udp/161", PortState.OPEN, "snmp")
    assert service.extra == "SNMPv3"
    fresh = {str(r.ip): r for r in found.records}
    assert set(fresh) == {"192.168.42.3", "192.168.42.10"}      # .200 is outside the plan, .9 was not concerned.
    assert facts(fresh["192.168.42.10"], "vlan") == ["20"] and fresh["192.168.42.10"].state == "unknown"
    assert load_walk(found.texts["snmp-192.168.42.2.txt"].splitlines()).columns == tables.columns
    said, = map(str, ctx.issues.messages())
    assert "10.50.0.0/24" in said and "not scanned" in said
    assert doubles.seen[0] == ("192.168.42.2", "Core", ["auth", "priv"])


def test_one_device_with_two_addresses_is_read_once_and_always_by_the_same(ws, question):
    snmp.save(ws, entry(addresses="192.168.42.0/28"), auth=AUTH, priv=PRIV)
    tables = access_switch().put("snmpEngineID", b"\x80\0\0\x09\x03\0\x1c\x58\0\0\x02")
    devices = {ip: Device(tables) for ip in ("192.168.42.12", "192.168.42.2")}
    found, records, _, _ = question(devices)
    assert set(found.questioned) == set(devices) and list(found.texts) == ["snmp-192.168.42.2.txt"]
    assert {x.local for x in found.links} == {"ip:192.168.42.2"}
    assert {records[IP(ip)].first("snmp.engine") for ip in devices} == {"8000000903001c58000002"}


def test_a_device_named_by_an_access_is_questioned_even_when_it_ignored_the_discovery(ws, question):
    """A protected switch often ignores everything, except SNMP. A whole network is never questioned blindly."""
    snmp.save(ws, entry(addresses="192.168.42.2 192.168.42.4 192.168.42.8/29 192.168.42.77"), auth=AUTH, priv=PRIV)
    devices = {"192.168.42.2": Device(access_switch()), "192.168.42.4": snmp._Failure("silent"),
               "192.168.42.9": Device(Tables().system("sw-2").port(1, "eth1"))}
    found, records, ctx, doubles = question(devices, [up("192.168.42.9")])
    assert {ip for ip, *_ in doubles.seen} == set(devices) and set(records) == {IP("192.168.42.9")}
    switch = next(r for r in found.records if str(r.ip) == "192.168.42.2")
    assert (switch.state, switch.reason, switch.first("hostname")) == ("up", "snmp-answer", "sw-1")
    assert not [r for r in found.records if str(r.ip) == "192.168.42.4"]
    assert "192.168.42.4: no answer" in str(ctx.issues.messages()[-1])


def test_a_refusal_without_encryption_says_what_is_missing(ws, question):
    """Net-SNMP does not report the level of security: it only refuses the rights."""
    snmp.save(ws, entry(priv="", weak=True), auth=AUTH)
    _, _, ctx, _ = question({"192.168.42.2": snmp._Failure("rights")})
    assert "without encryption" in str(ctx.issues.messages()[0])


def test_an_account_that_reads_no_table_is_told(ws, question):
    """The usual example of Net-SNMP only opens the description of the computer."""
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    found, _, ctx, _ = question({"192.168.42.2": Device(Tables().system("sw-1"))})
    said, = map(str, ctx.issues.messages())
    assert found.questioned and "none of its tables" in said


def test_the_most_precise_access_is_the_only_one_presented(ws, question):
    snmp.save(ws, entry("Site", "192.168.42.0/24"), auth=AUTH, priv=PRIV)
    snmp.save(ws, entry("Core", "192.168.42.2", version="2c", weak=True), community=COMMUNITY)
    devices = {"192.168.42.2": snmp._Failure("community"), "192.168.42.3": snmp._Failure("password")}
    _, _, ctx, doubles = question(devices)
    assert sorted(doubles.seen) == [("192.168.42.2", "Core", ["community"]),
                                    ("192.168.42.3", "Site", ["auth", "priv"])]
    assert len(ctx.issues.messages()) == 2


def test_each_failure_has_one_notice_that_names_the_devices(ws, question):
    snmp.save(ws, entry(addresses="192.168.42.0/28"), auth=AUTH, priv=PRIV)
    devices = {f"192.168.42.{n}": snmp._Failure("silent") for n in range(2, 13)}
    devices |= {"192.168.42.13": snmp._Failure("user"), "192.168.42.14": ValueError(f"cannot parse {AUTH}")}
    found, _, ctx, _ = question(devices)
    said = sorted(map(str, ctx.issues.messages()))
    assert len(said) == 3 and not found.questioned and AUTH not in " ".join(said)
    assert "192.168.42.2, 192.168.42.3" in " ".join(said) and "(+3)" in " ".join(said)
    assert any("does not know the user" in text for text in said) and any("ValueError" in text for text in said)


def test_the_tables_that_were_too_long_or_refused_are_named(ws, question, monkeypatch):
    monkeypatch.setattr("ruxnetmap.discovery.mib.equipment.MAX_PORTS", 20)
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    tables = access_switch()
    for vlan in (1, 2):
        tables.put("vtpVlanName", b"VLAN", 1, vlan)
    del tables.columns["dot1qTpFdbPort"]
    found, records, ctx, _ = question({"192.168.42.2": Device(tables, {1: snmp._Failure("rights"), 2: Tables()})})
    said = "\n".join(map(str, ctx.issues.messages()))
    assert "only their first rows were kept (ifDescr: 20)" in said and "were not read: 1." in said
    assert len(facts(records[IP("192.168.42.2")], "interface")) == 20 and found.questioned


def test_a_device_that_becomes_silent_keeps_what_it_said(ws, question):
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    found, records, ctx, _ = question({"192.168.42.2": Device(access_switch(), silent_after=9)})
    assert found.questioned and records[IP("192.168.42.2")].first("hostname") == "sw-1"
    assert "stopped answering during the reading" in str(ctx.issues.messages()[0])


def test_a_defect_during_the_reading_is_not_presented_as_a_silence(ws, question):
    class Strange(Device):
        async def following(self, oid, vlan=0):
            raise KeyError(AUTH)
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    found, _, ctx, _ = question({"192.168.42.2": Strange(access_switch())})
    said, = map(str, ctx.issues.messages())
    assert found.questioned and "not usable (KeyError)" in said and AUTH not in said


def test_tables_that_cannot_be_understood_do_not_stop_the_scan(ws, question, monkeypatch, caplog):
    def fragile(walk, ip, now):
        if walk.text("sysName") == "strange":
            raise ValueError(f"unexpected {AUTH}")
        return interpret(walk, ip, now)
    monkeypatch.setattr(snmp, "interpret", fragile)
    snmp.save(ws, entry(addresses="192.168.42.0/28"), auth=AUTH, priv=PRIV)
    found, records, ctx, _ = question({"192.168.42.2": Device(access_switch()), "192.168.42.9": Device(
        Tables().system("strange").port(1, "eth1"))})
    said = "\n".join(map(str, ctx.issues.messages()))
    assert found.questioned == ["192.168.42.2"] and "192.168.42.9: the answer is not usable (ValueError)" in said
    assert records[IP("192.168.42.2")].first("hostname") == "sw-1" and len(found.texts) == 1
    assert "ValueError in fragile" in caplog.text and AUTH not in said + caplog.text


def test_a_device_whose_tables_fail_does_not_get_an_advice_about_its_rights(ws, question):
    class Failing(Device):
        async def following(self, oid, vlan=0):
            raise snmp._Failure("error", "genErr")
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    _, _, ctx, _ = question({"192.168.42.2": Failing(access_switch())})
    said, = map(str, ctx.issues.messages())
    assert "with an error when some tables are read" in said and "(+" in said and "rights" not in said


def test_an_answer_that_does_not_belong_to_the_request_is_named(ws):
    """The library gives a plain text for it, where every other problem is an object."""
    agent = snmp._Agent(context(planned(ws)), IP("192.168.42.2"), entry(), {})
    failure = agent._explained("badResponse")
    assert (failure.code, failure.detail) == ("other", "badResponse")


@pytest.mark.parametrize(("oid", "code"), [
    ("1.3.6.1.6.3.12.1.5.0", "context"), ("1.3.6.1.6.3.11.2.1.3.0", "other")])
def test_the_report_of_an_agent_that_does_not_know_the_context_is_understood(ws, oid, code):
    errind = pytest.importorskip("pysnmp.proto.errind")
    agent = snmp._Agent(context(planned(ws)), IP("192.168.42.2"), entry(), {})
    failure = agent._explained(errind.ReportPduReceived(oid))
    assert failure.code == code and (oid in failure.detail) == (code == "other")


def test_an_answer_without_any_row_only_concerns_one_table(ws):
    """RFC 3416: the agent removes the rows that do not fit, so nothing remains when a single one is too long."""
    errind = pytest.importorskip("pysnmp.proto.errind")
    agent = snmp._Agent(context(planned(ws)), IP("192.168.42.2"), entry(), {})
    assert agent._explained(errind.emptyResponse).code in snmp._REFUSED


def test_every_failure_has_a_sentence_without_any_secret(ws):
    access = entry()
    for code, text in {**snmp._PROBLEMS, **snmp._PARTIAL}.items():
        names = {k for k in ("detail", "auth", "priv", "seconds", "size") if f"{{{k}}}" in text}
        assert text.endswith(".") and text.count("{") == len(names), code
        assert "user" not in names and access.user not in str(Message.of(text, **dict.fromkeys(names, "x")))


def test_a_scan_places_the_devices_on_the_ports_of_the_switch(ws, monkeypatch):
    """From the confirmed plan to the map, with everything in memory."""
    snmp.save(ws, entry(), auth=AUTH, priv=PRIV)
    net = FakeNet()
    net.macs = {"192.168.42.1": ROUTER, "192.168.42.2": SWITCH, "192.168.42.10": SERVER}
    net.echoes = dict.fromkeys(net.macs, 0.5)
    monkeypatch.setattr(snmp, "_Agent", Doubles({"192.168.42.2": Device(access_switch())}))
    monkeypatch.setattr("ruxnetmap.discovery.services.scan", lambda *_: None)
    plan = planned(ws, mdns=False, ssdp=False, netbios=False, dns=False, rate=2000, identify=False, tls=False)
    phases = []
    outcome = Scan(ws, Consent(plan, accepted=True), net, logger=logging.getLogger("test"),
                   on_progress=lambda p: phases.append((str(p.phase), p.fraction))).run()
    assert outcome.status == "completed", outcome.reason
    assert [f for _, f in phases] == sorted(f for _, f in phases) and "Network equipment" in dict(phases)
    run = ws.runs.get(outcome.run_id)
    assert run.coverage["snmp"] == ["192.168.42.2"] and run.options["snmp"] is True
    assert [a[1:3] for a in ws.runs.artifacts(run.id)] == [("snmpwalk", "snmp-192.168.42.2.txt")]
    devices = {d.ip: d for d in ws.inventory.devices()}
    assert devices["192.168.42.2"].type is DeviceType.SWITCH and devices["192.168.42.10"].get("vlan") == "20"
    graph = build(ws)
    assert {(e.a_port, graph.nodes[e.b].title) for e in graph.edges if e.layer is Layer.PHYSICAL} >= {
        ("Gi1/0/23", "core-1.lab.test"), ("Gi1/0/1", "192.168.42.10")}


# Real exchanges with an agent of this process, on the loopback

@contextmanager
def agent(tables, contexts=(), loop=()):
    """An agent of the library itself, with one SNMPv3 user and one community. Yields its port and its log.

    `loop` gives the row that wrongly follows another one.
    """
    from pysnmp.carrier.asyncio.dgram import udp
    from pysnmp.entity import config, engine
    from pysnmp.entity.rfc3413 import cmdrsp
    from pysnmp.entity.rfc3413 import context as places
    from pysnmp.proto import rfc1902, rfc1905
    from pysnmp.smi import instrum
    log, ready, stop = [], [], threading.Event()

    def typed(value):
        if isinstance(value, int):
            return rfc1902.Integer32(value) if value < 1 << 31 else rfc1902.Counter64(value)
        return rfc1902.ObjectIdentifier(value) if isinstance(value, tuple) else rfc1902.OctetString(value)

    class Rows(instrum.AbstractMibInstrumController):
        def __init__(self, source):
            self.rows = Device.rows(source)

        def read_variables(self, *asked, **_):
            log.append("get")
            known = dict(self.rows)
            return [(n, typed(known[tuple(n)]) if tuple(n) in known else rfc1905.noSuchObject) for n, _ in asked]

        def read_next_variables(self, *asked, **_):
            log.append("next")
            found = []
            for name, _ in asked:
                after = dict(loop).get(tuple(name))
                place = bisect.bisect_right(self.rows, tuple(name), key=lambda r: r[0]) if after is None else \
                    bisect.bisect_left(self.rows, after, key=lambda r: r[0])
                found.append((rfc1902.ObjectName(self.rows[place][0]), typed(self.rows[place][1]))
                             if place < len(self.rows) else (name, rfc1905.endOfMibView))
            return found

        def write_variables(self, *asked, **_):
            log.append("set")
            return asked

    async def serve():
        core = engine.SnmpEngine()
        wire = udp.UdpAsyncioTransport().open_server_mode(("127.0.0.1", 0))
        config.add_transport(core, udp.DOMAIN_NAME, wire)
        config.add_v3_user(core, "reader", config.USM_AUTH_HMAC192_SHA256, AUTH, config.USM_PRIV_CFB128_AES, PRIV)
        config.add_vacm_user(core, 3, "reader", "authPriv", (1,), (1,))
        config.add_v1_system(core, "area", COMMUNITY)
        config.add_vacm_user(core, 2, "area", "noAuthNoPriv", (1,), (1,))
        place = places.SnmpContext(core)
        place.unregister_context_name(b"")
        for name, source in {"": tables, **dict(contexts)}.items():
            place.register_context_name(name.encode(), Rows(source))
        for responder in (cmdrsp.GetCommandResponder, cmdrsp.NextCommandResponder, cmdrsp.BulkCommandResponder,
                          cmdrsp.SetCommandResponder):
            responder(core, place)
        while wire.transport is None:
            await asyncio.sleep(0.01)
        ready.append(wire.transport.get_extra_info("sockname")[1])
        while not stop.is_set():
            await asyncio.sleep(0.02)
        core.close_dispatcher()

    thread = threading.Thread(target=lambda: asyncio.run(serve()), daemon=True)
    thread.start()
    while not ready and thread.is_alive():
        time.sleep(0.01)
    try:
        yield ready[0], log
    finally:
        stop.set()
        thread.join(5)


def loopback(ws, port, secrets=(), **options):
    """Question 127.0.0.1 with the real library, the real sockets and the guard of a plan."""
    access = entry("Local", "127.0.0.1", port=port, **options)
    given = {"auth": AUTH, "priv": PRIV, "community": COMMUNITY} | dict(secrets)
    snmp.save(ws, access, **{kind: given[kind] for kind in access.secrets})
    plan = ScanPlan("standard", AddressSet.of("127.0.0.0/8"), Options(snmp=True), snmp=snmp.accesses(ws))
    ctx = context(plan, interface=None)
    records = {IP("127.0.0.1"): up("127.0.0.1")}
    found = snmp.observe(ctx, records, SecretStore(ws.id))
    # The network of the synthetic switch is not the loopback, which is another subject.
    said = [text for text in map(str, ctx.issues.messages()) if "not in the perimeter" not in text]
    return found, records[IP("127.0.0.1")], said


@pytest.fixture
def quick(monkeypatch):
    monkeypatch.setattr(snmp, "WAIT", 0.5)
    monkeypatch.setattr(snmp, "RETRIES", 0)


@contextmanager
def network(port, lost=()):
    """The way between the phase and an agent. It keeps the datagrams of the requests, and loses some of them."""
    asked, stop = [], threading.Event()
    here, there = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    here.bind(("127.0.0.1", 0))
    there.connect(("127.0.0.1", port))

    def carry():
        client = None
        while not stop.is_set():
            for sock in select.select([here, there], [], [], 0.05)[0]:
                if sock is here:
                    data, client = here.recvfrom(65_535)
                    asked.append(data)
                    if len(asked) not in lost:
                        there.send(data)
                else:
                    here.sendto(there.recv(65_535), client)
    thread = threading.Thread(target=carry, daemon=True)
    thread.start()
    try:
        yield here.getsockname()[1], asked
    finally:
        stop.set()
        thread.join(2)
        here.close()
        there.close()


@contextmanager
def device_that(answer, **options):
    """A device over SNMPv2c that says anything: `answer` gets the names that are asked, and gives rows or bytes."""
    from pyasn1.codec.ber import decoder, encoder
    from pysnmp.proto import api
    model, stop = api.PROTOCOL_MODULES[api.SNMP_VERSION_2C], threading.Event()
    server, other = (socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(2))
    server.bind(("127.0.0.1", 0))
    server.settimeout(0.05)
    other.bind(("127.0.0.2", 0))

    def written(request, rows):
        message = model.apiMessage.get_response(request)
        model.apiPDU.set_varbinds(model.apiMessage.get_pdu(message), rows)
        return encoder.encode(message)

    def serve():
        while not stop.is_set():
            try:
                data, client = server.recvfrom(65_535)
            except OSError:
                continue
            request, _ = decoder.decode(data, asn1Spec=model.Message())
            names = [tuple(name) for name, _ in model.apiPDU.get_varbinds(model.apiMessage.get_pdu(request))]
            said = answer(names, model)
            (other if options.get("elsewhere") else server).sendto(
                said if isinstance(said, bytes) else written(request, said), client)
    thread = threading.Thread(target=serve, daemon=True)
    thread.start()
    try:
        yield server.getsockname()[1]
    finally:
        stop.set()
        thread.join(2)
        server.close()
        other.close()


def described(names, model):
    """The answer about the device itself, or nothing when a table is asked."""
    return [(name, model.OctetString(b"box")) for name in names] if names[0][-1] == 0 else None


@live
def test_a_real_exchange_reads_every_table_and_never_writes(ws):
    tables = access_switch().put("snmpEngineID", b"\x80\0\0\x09\x03\0\x1c\x58\0\0\x02")
    tables.put("ifHCInOctets", 1 << 40, 10_101)
    with agent(tables) as (port, log):
        found, record, said = loopback(ws, port)
    assert not said and found.questioned == ["127.0.0.1"] and set(log) <= {"get", "next"}
    assert load_walk(found.texts["snmp-127.0.0.1.txt"].splitlines()).columns == tables.columns
    assert record.first("hostname") == "sw-1" and sum(x.kind == "forwarding" for x in found.links) > 200
    assert next(f.detail["rx_bytes"] for f in record.facts if f.value == "Gi1/0/1") == 1 << 40


@live
@pytest.mark.parametrize(("secrets", "options", "expected"), [
    ({"auth": "another-passphrase"}, {}, "authentication password is wrong, or its algorithm is not SHA-256"),
    ({"priv": "another-passphrase"}, {}, "encryption password is wrong, or its algorithm is not AES-128"),
    ({}, {"auth": "SHA-1"}, "authentication password is wrong, or its algorithm is not SHA-1"),
    ({}, {"priv": "AES-256"}, "encryption password is wrong, or its algorithm is not AES-256"),
    ({}, {"user": "nobody"}, "does not know the user"),
    ({}, {"priv": "", "weak": True}, "does not accept this level of security"),
    ({"community": "another-community"}, {"version": "2c", "weak": True}, "or the community is wrong"),
    ({}, {"context": "nowhere"}, "context probably does not exist")])
def test_each_failure_is_told_apart_and_repeats_no_secret(ws, quick, secrets, options, expected):
    with agent(access_switch()) as (port, _):
        found, record, said = loopback(ws, port, secrets, **options)
    assert len(said) == 1 and not found.questioned and not record.services
    assert re.search(expected, said[0]), said[0]
    assert not any(x in said[0] for x in (AUTH, PRIV, COMMUNITY, "another-", "reader", "nobody"))


@live
def test_a_refused_account_is_presented_only_once(ws, monkeypatch):
    """Some equipment locks an account, or an address, after a few refusals."""
    monkeypatch.setattr(snmp, "WAIT", 0.5)
    with agent(access_switch()) as (port, _), network(port) as (way, asked):
        _, _, said = loopback(ws, way, {"auth": "another-passphrase"})
    assert "authentication password is wrong" in said[0]
    assert len(asked) == 2                          # who are you, then the account


@live
def test_a_lost_datagram_is_sent_again(ws, monkeypatch):
    monkeypatch.setattr(snmp, "WAIT", 0.5)
    with agent(access_switch()) as (port, _), network(port, lost=(1, 3, 9)) as (way, _):
        found, _, said = loopback(ws, way)
    assert not said and len(found.links) > 200


@live
def test_the_guard_is_asked_again_before_a_request_is_repeated(ws, monkeypatch):
    """The interface or the route can change while the first answer is awaited."""
    checks = []

    def check(guard, ip):
        checks.append(ip)
        if len(checks) > 2:
            raise TargetDenied("Refused {ip}.", ip=ip)
    monkeypatch.setattr(snmp, "WAIT", 0.3)
    monkeypatch.setattr(Guard, "check", check)
    with agent(access_switch()) as (port, log), network(port, lost=range(9)) as (way, asked):
        _, _, said = loopback(ws, way)
    assert said == ["Refused 127.0.0.1."] and len(asked) == 1 and not log


@live
def test_a_clock_that_is_set_back_does_not_block_the_reading(ws, quick, monkeypatch):
    """The library counts the time with the clock of the computer."""
    module = pytest.importorskip("pysnmp.carrier.asyncio.dispatch")
    now = iter(range(1 << 30, 0, -1))
    monkeypatch.setattr(module, "time", lambda: float(next(now)))
    monkeypatch.setattr(snmp, "WAIT", 0.2)
    monkeypatch.setattr(snmp, "SECONDS", 6.0)
    with agent(access_switch()) as (port, _), network(port, lost=range(9)) as (way, _):
        started = time.perf_counter()
        _, _, said = loopback(ws, way)
    assert "no answer" in said[0] and time.perf_counter() - started < 4


@live
@pytest.mark.parametrize("noise", [b"\x30\x03\x02\x01\x01", b"\x30\x80" * 9_000, b"HTTP/1.1 400 Bad Request\r\n"])
def test_an_answer_that_cannot_be_read_is_not_called_a_silence(ws, quick, noise):
    with device_that(lambda names, model: noise) as port:
        found, _, said = loopback(ws, port, version="2c", weak=True)
    assert not found.questioned and "answers, and its answers cannot be read" in said[0] and len(said) == 1


@live
def test_an_answer_that_comes_from_another_address_is_ignored(ws, quick):
    with device_that(described, elsewhere=True) as port:
        found, record, said = loopback(ws, port, version="2c", weak=True)
    assert not found.questioned and not record.facts and "no answer" in said[0]


@live
def test_a_device_that_says_anything_costs_a_few_lines_and_nothing_else(ws, quick, monkeypatch):
    """A value of 60 kB in each row, wrong types, and a table that never ends."""
    monkeypatch.setattr(snmp, "SECONDS", 3.0)

    def answer(names, model):
        (*base, last), kinds = names[0], (model.OctetString, model.Integer, model.TimeTicks)
        if (rows := described(names, model)) is not None:
            return rows
        if tuple(names[0]) == OIDS["ifDescr"]:
            return [((*names[0], 1), model.OctetString(b"x" * 60_000))]
        if tuple(base) == OIDS["ifDescr"]:
            return [((*names[0], 0, 7), model.IpAddress("192.0.2.1"))]
        return [((*names[0], last), kinds[last % 3](7))]
    with device_that(answer) as port:
        found, record, said = loopback(ws, port, version="2c", weak=True)
    text = found.texts["snmp-127.0.0.1.txt"]
    assert found.questioned and record.first("hostname") == "box" and max(map(len, text.splitlines())) < 5_000
    assert any("was stopped after 3 seconds" in x for x in said) and all(len(x) < 600 for x in said)


@live
def test_a_closed_port_is_known_without_waiting(ws):
    started = time.perf_counter()
    _, _, said = loopback(ws, 9)
    assert "port is closed" in said[0] and time.perf_counter() - started < snmp.WAIT


@live
def test_a_request_that_this_computer_cannot_send_is_explained(ws, monkeypatch):
    @contextmanager
    def udp(line, ip, port, timeout=None):
        raise OSError(101, "Network is unreachable")
        yield
    monkeypatch.setattr(Context, "udp", udp)
    found, _, said = loopback(ws, 9)
    assert not found.questioned and "cannot send requests to the device (Network is unreachable)" in said[0]


@live
def test_a_community_is_never_an_authoritative_source(ws):
    with agent(access_switch()) as (port, _):
        found, record, said = loopback(ws, port, version="2c", weak=True)
    assert not said and found.links and record.services[0].extra == "SNMPv2c"
    assert max(f.score for f in record.facts) == SHARED


@live
def test_a_real_device_that_loops_or_separates_its_vlans(ws):
    circle = {(*OIDS["ifAlias"], 10_124): (*OIDS["ifAlias"], 10_124)}
    with agent(access_switch(), loop=circle) as (port, _):
        found, _, said = loopback(ws, port)
    assert "starts again from its beginning" in said[0] and "ifAlias" in said[0] and found.links
    tables = Tables().system("sw-ios").port(3, "Fa0/3").put("vtpVlanName", b"Servers", 1, 20)
    servers = Tables().put("dot1dBasePortIfIndex", 3, 5).learned(5, SERVER)
    with agent(tables, {"vlan-20": servers}) as (port, _):
        snmp.remove(ws, snmp.accesses(ws)[0].id)
        found, _, said = loopback(ws, port)
    link, = found.links
    assert not said and (link.local_port, link.remote, link.detail["vlan"]) == ("Fa0/3", f"mac:{SERVER}", 20)


@live
def test_a_refused_context_explains_what_to_allow(ws, quick):
    tables = Tables().system("sw-ios").port(3, "Fa0/3").put("vtpVlanName", b"Servers", 1, 20)
    with agent(tables) as (port, _):
        found, _, said = loopback(ws, port)
    assert found.questioned and "VLAN by VLAN" in said[0]


@live
def test_nothing_leaves_without_the_agreement_of_the_guard(ws, monkeypatch):
    def refuse(guard, ip):
        raise TargetDenied("Refused {ip}.", ip=ip)
    with agent(access_switch()) as (port, log):
        monkeypatch.setattr(Guard, "check", refuse)
        found, record, said = loopback(ws, port)
    assert not log and not found.questioned and not record.facts and said == ["Refused 127.0.0.1."]


@live
def test_a_device_that_sends_without_end_is_left(ws, monkeypatch):
    monkeypatch.setattr(snmp, "BYTES", 6_000)
    with agent(access_switch()) as (port, log):
        found, record, said = loopback(ws, port)
    assert "stopped after 0 MB" in said[0] and len(log) < 400          # 1 850 when nothing stops it
    assert found.questioned and record.first("hostname") == "sw-1" and not found.links


@live
def test_a_datagram_that_comes_after_the_end_does_not_reach_the_console(ws, caplog):
    async def work(session, reading):
        await snmp._contact(session, reading)
        wire = session._engine.transport_dispatcher.get_transport(session.api.UdpTransportTarget.TRANSPORT_DOMAIN)
        for datagram in (b"", b"\x30\x00", b"\x30" * 500):
            wire.datagram_received(datagram, ("127.0.0.1", port))
    with agent(access_switch()) as (port, _):
        snmp.save(ws, entry("Local", "127.0.0.1", port=port), auth=AUTH, priv=PRIV)
        access, = snmp.accesses(ws)
        reading = snmp._Reading(IP("127.0.0.1"), access)
        plan = ScanPlan("standard", AddressSet.of("127.0.0.0/8"), Options(snmp=True), snmp=(access,))
        keys = {access: {k: SecretStore(ws.id).get(f"snmp/{access.id}/{k}") for k in access.secrets}}
        snmp._each(context(plan, interface=None), [reading], keys, work, 1, lambda done, ip: None)
    assert reading.walk.text("sysName") == "sw-1" and reading.failure is None and not reading.partial
    assert not [r for r in caplog.records if r.name == "asyncio"]


@live
def test_a_stop_interrupts_the_reading_and_keeps_what_was_read(ws, monkeypatch):
    calls = []
    original = snmp._Agent.following

    async def following(self, oid, vlan=0):
        calls.append(oid)
        if len(calls) == 4:
            self.ctx.cancel.set("Stopped by the operator.")
        return await original(self, oid, vlan)
    monkeypatch.setattr(snmp._Agent, "following", following)
    with agent(access_switch()) as (port, _):
        found, record, _ = loopback(ws, port)
    assert len(calls) <= 5 and record.first("hostname") == "sw-1" and found.questioned


@live
def test_an_access_is_tried_on_one_device_before_it_is_recorded(ws, quick):
    here, bench = IP("127.0.0.1"), Bench(FakeNet(), None, ws.scope())
    with agent(access_switch()) as (port, _):
        access = entry("Local", "127.0.0.0/30", port=port)
        with pytest.raises(TargetDenied, match="not part of this diagnostic"):
            snmp.trial(bench, ws, access, here, auth=AUTH, priv=PRIV)
        bench.target(here)
        found = snmp.trial(bench, ws, access, here, auth=AUTH, priv=PRIV)
        assert (found.name, found.interfaces, found.problem) == ("sw-1", 26, None) and "C2960X" in found.description
        assert not snmp.accesses(ws) and not store_module._session and not ws.runs.recent()
        snmp.save(ws, access, auth=AUTH, priv=PRIV)
        assert snmp.trial(bench, ws, snmp.accesses(ws)[0], here) == found            # with the recorded passwords
        wrong = snmp.trial(bench, ws, access, here, priv="another-passphrase")       # one of them is typed again
        assert not wrong.name and "encryption password is wrong" in str(wrong.problem)
        assert "another" not in repr(wrong) and not snmp.missing(ws, access)


@live
def test_a_trial_says_what_the_account_does_not_allow_and_asks_for_what_is_missing(ws, quick):
    here, bench = IP("127.0.0.1"), Bench(FakeNet(), None, ws.scope())
    bench.target(here)
    with agent(Tables().system("sw-1", "A switch")) as (port, _):
        access = entry("Local", "127.0.0.1", port=port)
        found = snmp.trial(bench, ws, access, here, auth=AUTH, priv=PRIV)
        assert (found.name, found.interfaces) == ("sw-1", 0) and "none of its tables" in str(found.problem)
        with pytest.raises(RuxError, match="encryption password"):
            snmp.trial(bench, ws, access, here, auth=AUTH)
        with pytest.raises(RuxError, match="not one of the addresses"):
            snmp.trial(bench, ws, access, IP("127.0.0.2"), auth=AUTH, priv=PRIV)
        bench.cancel.set("Stopped by the operator.")
        with pytest.raises(StopScan):
            snmp.trial(bench, ws, access, here, auth=AUTH, priv=PRIV)


@live
@pytest.mark.parametrize("version", ["2c", "3"])
def test_random_answers_never_stop_the_phase(ws, quick, version, caplog):
    """A device can answer anything. The library may refuse it, and the scan goes on."""
    source, stop = random.Random(3), threading.Event()
    server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    server.bind(("127.0.0.1", 0))
    server.settimeout(0.1)

    def noise():
        while not stop.is_set():
            try:
                asked, sender = server.recvfrom(4096)
            except OSError:
                continue
            answer = bytearray(asked)
            for _ in range(source.randrange(1, 6)):
                answer[source.randrange(len(answer))] = source.randrange(256)
            server.sendto(bytes(answer) if source.random() < 0.7 else source.randbytes(200), sender)
    thread = threading.Thread(target=noise, daemon=True)
    thread.start()
    try:
        extra = {"version": "2c", "weak": True} if version == "2c" else {}
        found, _, said = loopback(ws, server.getsockname()[1], **extra)
    finally:
        stop.set()
        thread.join(2)
        server.close()
    assert len(said) == 1 and not found.questioned and not [r for r in caplog.records if r.name == "asyncio"]
