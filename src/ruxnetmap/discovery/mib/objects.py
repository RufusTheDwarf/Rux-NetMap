"""The objects that are read, by their official name.

The numbers come from RFC 2863, 3411, 3418, 3805, 4188, 4292, 4293, 4363 and 6933, from IEEE 802.1AB for LLDP, and
from the modules that Cisco publishes for CDP, VTP and the VLAN of the ports.
"""
from __future__ import annotations

MAX_ROWS = 20_000            # of one column. A usual access switch learns up to 16 000 addresses
# A router of the Internet has a million routes, and reading them occupies its processor.
LIMITS = {"inetCidrRouteType": 2_000, "ipCidrRouteType": 2_000}

_OBJECTS: dict[str, dict[str, int]] = {
    "1.3.6.1.2.1.1": {"sysDescr": 1, "sysObjectID": 2, "sysUpTime": 3, "sysContact": 4, "sysName": 5,
                      "sysLocation": 6},
    "1.3.6.1.6.3.10.2.1": {"snmpEngineID": 1, "snmpEngineTime": 3},
    "1.3.6.1.2.1.2.2.1": {"ifDescr": 2, "ifType": 3, "ifMtu": 4, "ifSpeed": 5, "ifPhysAddress": 6,
                          "ifAdminStatus": 7, "ifOperStatus": 8, "ifInOctets": 10, "ifInDiscards": 13,
                          "ifInErrors": 14, "ifOutOctets": 16, "ifOutDiscards": 19, "ifOutErrors": 20},
    "1.3.6.1.2.1.31.1.1.1": {"ifName": 1, "ifHCInOctets": 6, "ifHCOutOctets": 10, "ifHighSpeed": 15, "ifAlias": 18},
    "1.3.6.1.2.1.31.1.2.1": {"ifStackStatus": 3},
    "1.3.6.1.2.1.4": {"ipForwarding": 1},
    "1.3.6.1.2.1.4.20.1": {"ipAdEntIfIndex": 2, "ipAdEntNetMask": 3},
    "1.3.6.1.2.1.4.22.1": {"ipNetToMediaPhysAddress": 2, "ipNetToMediaType": 4},
    "1.3.6.1.2.1.4.24.4.1": {"ipCidrRouteType": 6},
    "1.3.6.1.2.1.4.24.7.1": {"inetCidrRouteType": 8},
    "1.3.6.1.2.1.4.34.1": {"ipAddressIfIndex": 3, "ipAddressType": 4, "ipAddressPrefix": 5},
    "1.3.6.1.2.1.4.35.1": {"ipNetToPhysicalPhysAddress": 4, "ipNetToPhysicalType": 6, "ipNetToPhysicalState": 7},
    "1.3.6.1.2.1.17.1": {"dot1dBaseBridgeAddress": 1, "dot1dBaseNumPorts": 2},
    "1.3.6.1.2.1.17.1.4.1": {"dot1dBasePortIfIndex": 2},
    "1.3.6.1.2.1.17.4.3.1": {"dot1dTpFdbPort": 2, "dot1dTpFdbStatus": 3},
    "1.3.6.1.2.1.17.7.1.2.2.1": {"dot1qTpFdbPort": 2, "dot1qTpFdbStatus": 3},
    "1.3.6.1.2.1.17.7.1.4.2.1": {"dot1qVlanFdbId": 3},
    "1.3.6.1.2.1.17.7.1.4.3.1": {"dot1qVlanStaticName": 1},
    "1.3.6.1.2.1.17.7.1.4.5.1": {"dot1qPvid": 1},
    "1.3.6.1.2.1.43.5.1.1": {"prtGeneralConfigChanges": 1, "prtGeneralSerialNumber": 17},
    "1.3.6.1.2.1.47.1.1.1.1": {"entPhysicalClass": 5, "entPhysicalFirmwareRev": 9, "entPhysicalSoftwareRev": 10,
                               "entPhysicalSerialNum": 11, "entPhysicalMfgName": 12, "entPhysicalModelName": 13},
    "1.0.8802.1.1.2.1.3": {"lldpLocChassisIdSubtype": 1, "lldpLocChassisId": 2, "lldpLocSysCapEnabled": 6},
    "1.0.8802.1.1.2.1.3.7.1": {"lldpLocPortIdSubtype": 2, "lldpLocPortId": 3, "lldpLocPortDesc": 4},
    "1.0.8802.1.1.2.1.4.1.1": {"lldpRemChassisIdSubtype": 4, "lldpRemChassisId": 5, "lldpRemPortIdSubtype": 6,
                               "lldpRemPortId": 7, "lldpRemPortDesc": 8, "lldpRemSysName": 9, "lldpRemSysDesc": 10,
                               "lldpRemSysCapEnabled": 12},
    "1.0.8802.1.1.2.1.4.2.1": {"lldpRemManAddrIfSubtype": 3},
    "1.3.6.1.4.1.9.9.23.1.2.1.1": {"cdpCacheAddressType": 3, "cdpCacheAddress": 4, "cdpCacheVersion": 5,
                                   "cdpCacheDeviceId": 6, "cdpCacheDevicePort": 7, "cdpCachePlatform": 8,
                                   "cdpCacheCapabilities": 9},
    "1.3.6.1.4.1.9.9.46.1.3.1.1": {"vtpVlanName": 4},
    "1.3.6.1.4.1.9.9.68.1.2.2.1": {"vmVlan": 2},
}
OIDS: dict[str, tuple[int, ...]] = {name: (*map(int, parent.split(".")), number)
                                    for parent, names in _OBJECTS.items() for name, number in names.items()}

SCALARS = ("sysDescr", "sysObjectID", "sysUpTime", "sysContact", "sysName", "sysLocation", "snmpEngineID",
           "snmpEngineTime", "ipForwarding", "dot1dBaseBridgeAddress", "dot1dBaseNumPorts",
           "lldpLocChassisIdSubtype", "lldpLocChassisId", "lldpLocSysCapEnabled")
# Tables, in the order of their interest when time is short. When its first column is empty, the equipment does not
# have the table and its other columns are not asked.
TABLES: tuple[tuple[str, ...], ...] = (
    ("ifDescr", "ifName", "ifAlias", "ifType", "ifOperStatus", "ifAdminStatus", "ifHighSpeed", "ifSpeed", "ifMtu",
     "ifPhysAddress"),
    ("ifStackStatus",),
    ("ipAdEntIfIndex", "ipAdEntNetMask"),
    ("ipAddressIfIndex", "ipAddressType", "ipAddressPrefix"),
    ("lldpRemChassisId", "lldpRemChassisIdSubtype", "lldpRemPortId", "lldpRemPortIdSubtype", "lldpRemPortDesc",
     "lldpRemSysName", "lldpRemSysDesc", "lldpRemSysCapEnabled", "lldpRemManAddrIfSubtype", "lldpLocPortId",
     "lldpLocPortIdSubtype", "lldpLocPortDesc"),
    ("cdpCacheDeviceId", "cdpCacheDevicePort", "cdpCachePlatform", "cdpCacheAddressType", "cdpCacheAddress",
     "cdpCacheCapabilities", "cdpCacheVersion"),
    ("entPhysicalClass", "entPhysicalModelName", "entPhysicalSerialNum", "entPhysicalMfgName",
     "entPhysicalSoftwareRev", "entPhysicalFirmwareRev"),
    ("prtGeneralConfigChanges", "prtGeneralSerialNumber"),
    ("dot1dBasePortIfIndex",),
    ("dot1qVlanStaticName",),
    ("vtpVlanName",),
    ("dot1qVlanFdbId",),
    ("dot1qPvid",),
    ("vmVlan",),
    ("ipNetToPhysicalPhysAddress", "ipNetToPhysicalType", "ipNetToPhysicalState"),
    ("ipNetToMediaPhysAddress", "ipNetToMediaType"),
    ("dot1qTpFdbPort", "dot1qTpFdbStatus"),
    ("dot1dTpFdbPort", "dot1dTpFdbStatus"),
    ("inetCidrRouteType",),
    ("ipCidrRouteType",),
    ("ifHCInOctets", "ifHCOutOctets"),
    ("ifInOctets", "ifOutOctets"),
    ("ifInErrors", "ifOutErrors", "ifInDiscards", "ifOutDiscards"),
)
# An old table is only read when the one that replaced it is empty.
REPLACES = {"ipCidrRouteType": "inetCidrRouteType", "ifInOctets": "ifHCInOctets"}

# Columns made of bytes, and the ones that hold a hardware address when the column of their kind has this value.
BYTES = frozenset({"snmpEngineID", "ifPhysAddress", "dot1dBaseBridgeAddress", "ipNetToMediaPhysAddress",
                   "ipNetToPhysicalPhysAddress", "cdpCacheAddress", "cdpCacheCapabilities", "lldpLocSysCapEnabled",
                   "lldpRemSysCapEnabled"})
CARDS = {"lldpLocChassisId": 4, "lldpRemChassisId": 4, "lldpLocPortId": 3, "lldpRemPortId": 3}

# Names that a computer with the MIB files writes in place of the numbers, in their order from 1.
_CHASSIS = "chassisComponent interfaceAlias portComponent macAddress networkAddress interfaceName local"
_PORT = "interfaceAlias portComponent macAddress networkAddress interfaceName agentCircuitId local"
LABELS: dict[str, dict[str, int]] = {name: {label: n for n, label in enumerate(labels.split(), 1)}
                                     for name, labels in {
    "ifAdminStatus": "up down testing",
    "ifOperStatus": "up down testing unknown dormant notPresent lowerLayerDown",
    "ifStackStatus": "active notInService notReady",
    "ipForwarding": "forwarding notForwarding",
    "ipAddressType": "unicast anycast broadcast",
    "ipNetToMediaType": "other invalid dynamic static",
    "ipNetToPhysicalType": "other invalid dynamic static local",
    "ipNetToPhysicalState": "reachable stale delay probe invalid unknown incomplete",
    "ipCidrRouteType": "other reject local remote",
    "inetCidrRouteType": "other reject local remote blackhole",
    "dot1dTpFdbStatus": "other invalid learned self mgmt",
    "dot1qTpFdbStatus": "other invalid learned self mgmt",
    "entPhysicalClass": "other unknown chassis backplane container powerSupply fan sensor module port stack cpu "
                        "energyObject battery storageDrive",
    "lldpLocChassisIdSubtype": _CHASSIS, "lldpRemChassisIdSubtype": _CHASSIS,
    "lldpLocPortIdSubtype": _PORT, "lldpRemPortIdSubtype": _PORT,
}.items()}
