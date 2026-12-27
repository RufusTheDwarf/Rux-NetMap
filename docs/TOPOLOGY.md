<h1 align="center">Topology // A Map That Says How It Knows</h1>

Many network maps draw a cable between two devices because they share a subnet. Rux-NetMap never does. Every relation has a
layer, a certainty and its evidence, and a device whose position is unknown is displayed as such.

<h2 align="center">Layers // Different Questions, Different Lines</h2>

| Layer | Question | Sources |
|---|---|---|
| Physical link | Which port is connected to which device? | LLDP, CDP, forwarding tables of the switches (SNMP) |
| Segment member | Which subnet does this address belong to? | ARP, Neighbor Discovery, interfaces of the routers, perimeter |
| Gateway | Where does this computer send distant traffic? | Routing table of the computer |
| Observed route | Which routers forward the packets? | Traceroute, routing tables (SNMP) |
| Declared link | What did the administrator draw? | You |

<h2 align="center">Certainty // Confirmed, Inferred, Declared</h2>

| Certainty | Line | Example |
|---|---|---|
| Confirmed | Solid | The switch and the server announce each other with their ports |
| Inferred | Dashed | One hardware address only was learned behind a port. An unmanaged switch can exist between them |
| Declared | Dotted | A link drawn by the operator, not verified |

Select a link to read its evidence. A reading replaces the previous reading of the same table, so a cable that was moved does
not appear twice. When both ends announce the same cable, one line is drawn with both ports.

<h2 align="center">Forwarding Tables // Careful Deductions</h2>

A switch knows the hardware addresses received by each port. Rux-NetMap uses this table with three rules:

1. a port where LLDP or CDP announced a neighbour is an uplink: the devices learned there are elsewhere, so nothing is drawn;
2. a port with one single address gives an inferred link;
3. a port with several addresses gives a junction: another switch, an access point or a hypervisor stands there. The path
   between the junction and each device is marked as unknown.

<h2 align="center">Segments // Real or Conventional Size</h2>

The size of a subnet is read on an interface, or declared in the perimeter. When it is unknown, Rux-NetMap groups the
addresses by /24 for IPv4 and /64 for IPv6, and marks the segment as assumed.

<h2 align="center">Views // One Network, Three Drawings</h2>

| View | Content |
|---|---|
| Segments | Each subnet is a bar, each device hangs from it, and the routers connect the bars |
| Cables | The tree of the physical links, with the port names, then the devices whose position is unknown |
| Groups | Devices sorted by type, vendor, VLAN or subnet |

The placement is calculated and does not depend on chance: the same inventory gives the same map. A device moved by hand
keeps its place, until you ask for the automatic placement again.

A search dims the other devices without hiding them. An unknown device is always visible, with a question mark.

<h2 align="center">Exports // SVG, PNG, GraphML, DOT</h2>

| Format | Use |
|---|---|
| SVG | Documentation and printing. The file contains its title block: workspace, perimeter, point of view, date |
| PNG | Presentations and tickets |
| GraphML | Gephi, yEd and other graph programs, with every attribute and the positions |
| DOT | Graphviz |

The exports contain the certainty and the evidence of each relation, so the information is not lost outside the program.

<h2 align="center">Limits // What a Computer Cannot See</h2>

- Without a managed switch, LLDP, CDP or your own declaration, no cable can be known. The map says so.
- Wi-Fi associations are read only when the access point publishes them.
- An unmanaged switch is invisible. It can only be suspected.
- The routes are those of the packets sent from this computer. The way back can be different.
