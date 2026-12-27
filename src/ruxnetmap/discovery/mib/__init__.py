"""What the tables of network equipment mean, for a device questioned now and for a file written by snmpwalk.

Everything here is the declaration of one device about itself and its neighbours: it is bounded, cleaned, and never
completed by a supposition. Nothing here sends a packet.
"""
from ruxnetmap.discovery.mib.equipment import Equipment, interpret, own_addresses, spread, vlan_names
from ruxnetmap.discovery.mib.objects import MAX_ROWS, OIDS, REPLACES, SCALARS, TABLES
from ruxnetmap.discovery.mib.values import Oid, Value, Walk

__all__ = ["MAX_ROWS", "OIDS", "REPLACES", "SCALARS", "TABLES", "Equipment", "Oid", "Value", "Walk", "interpret",
           "own_addresses", "spread", "vlan_names"]
