<h1 align="center">User Guide // From an Empty Window to a Known Network</h1>

This guide follows the graphical interface. Each function also exists in a terminal: see [CLI.md](CLI.md). The pictures show
the demonstration, a synthetic network that you can open with **Workspace, Open the demonstration**. None of its devices
exists.

<h2 align="center">First Start // Workspace and Perimeter</h2>

A **workspace** holds one network or one customer, in its own database. Its **perimeter** is the list of the networks that you
are allowed to contact. Rux-NetMap never contacts anything else.

1. Choose **New workspace** and give it a name.
2. Accept the network suggested for this computer, or write yours: one network, range or address per line, followed by a name
   if you want. `192.168.10.0/24 Offices` and `10.20.0.0/16 vlan 20` are both understood.
3. Write in **Exclusions** what must never be contacted, such as a fragile controller.
4. Confirm that you are authorised to scan these networks.

![Topology of the demonstration network](images/topology-dark.png)

<h2 align="center">Discovery // Read the Plan, Then Start It</h2>

Open **Discovery** (Ctrl+2). On the left, choose what to scan and how. Without a target, the whole perimeter is scanned. A
list of targets can be read from a text file. On the right, the plan is updated while you type: exact addresses, tools, needed
rights, traffic, limits, risks, and the command that Nmap will execute.

Nothing leaves the computer before you press the button. When a method can disturb fragile equipment, a second agreement is
asked.

| Profile | When to use it |
|---|---|
| Passive Inventory | To look without sending anything |
| Quick Discovery | To know who is there, in a few seconds |
| Standard Inventory | For the usual inventory |
| Service Identification | Before a vulnerability review |
| OS Identification | When the systems matter |
| Defensive Configuration Audit | To verify the security settings |
| Authorized Lab Diagnostics | To choose every option yourself |

A scan can be stopped at any time. What was already found is kept. [DISCOVERY.md](DISCOVERY.md) describes each method.

<h2 align="center">Devices // The Inventory</h2>

The table can be sorted, its columns can be chosen with a right click on their titles, and the selection can be copied to a
spreadsheet. The panel on the right describes the selected device:

| Section | Content |
|---|---|
| Summary | Type, vendor, model, system, addresses, open services |
| Identity | Every value with its confidence. Correct one of them here: your correction always wins |
| Services | Ports, software, certificates |
| Relations | Cables, segments and gateways, with their evidence |
| History | What changed on this device |
| Findings | What the audit found |
| Notes | Name, location, owner, criticality, tags, notes |
| Sources | Who said what, when, and how much it can be trusted |

A device seen under two identities is proposed for a merge. You decide.

![Inventory of the demonstration network, with the panel of one device](images/devices-dark.png)

<h2 align="center">Search // The Same Language Everywhere</h2>

The search applies to the devices, the services and the map.

| Example | Finds |
|---|---|
| `nas` | Names, addresses, vendors and models that contain this word |
| `vendor:Synology port:443` | Both conditions |
| `type:server status:online` | Servers observed during the last scan |
| `network:192.168.10.0/24 -type:printer` | A network without its printers |
| `service:ssh version:unknown` | SSH servers whose version is not known |
| `risk:high` | Devices whose most severe open finding is high |

A mistake is explained while you type, and the field proposes the possible words.

<h2 align="center">Topology // Three Views of the Same Network</h2>

**Segments** shows the subnets, **Cables** the physical links, **Groups** the devices by type, vendor, VLAN or subnet.
A solid line is confirmed, a dashed line is deduced, a dotted line was declared by you. Select a line to read its evidence.

- Wheel to zoom, drag to move, `0` to see everything, F11 for the full screen.
- Drag a device to place it. **Arrange automatically** forgets your positions.
- **Declare a link** adds a cable that no tool can see.
- **Export** writes SVG, PNG or GraphML.

Real cables need a source: an SNMPv3 account for your switches (**Settings, Equipment access**), an export of their tables, or
your own declarations. [TOPOLOGY.md](TOPOLOGY.md) explains what each source proves.

<h2 align="center">Security // Findings, Vulnerabilities, Policies</h2>

A **finding** says what was observed, why it matters, and how to correct it. Its severity and its confidence are two different
things. Give each finding a state: under review, confirmed, false positive, accepted risk, planned or resolved. An accepted
risk keeps your reason.

![Security findings of the demonstration network](images/security-light.png)

**Vulnerabilities** are possibilities deduced from the versions. They are counted apart, because a version does not prove a
flaw. Download the public data in **Public data** first. Nothing about your network is sent.

A **policy** describes what you expect: databases only from the server network, no port except 443, a minimal version. The
differences become findings.

<h2 align="center">Diagnostics // When Something Does Not Work</h2>

| Tab | Use |
|---|---|
| Assistant | Choose a symptom. The checks run in the order of a technician and stop where something blocks |
| Single measurements | Latency, path, port, names, certificate, packet size, DHCP servers, port of the switch |
| Kept results | Every diagnostic, ready for a report |
| Monitoring | Devices, services and certificates checked regularly, with local alerts |
| Throughput | iPerf3 between two computers you control |

Monitoring is optional. Nothing is measured before you create a monitor and start the watch, and the watch stops with the
window. An alert is raised once, after several failures, and never during a maintenance window. When this computer loses its
own network, Rux-NetMap says so instead of declaring every device lost.

![Monitoring of the demonstration network](images/monitoring-light.png)

[TROUBLESHOOTING.md](TROUBLESHOOTING.md) describes each symptom and its checks.

<h2 align="center">Traffic // Reading a Capture</h2>

Open a file recorded by Wireshark, tcpdump or a router, or record a short capture on this computer. The page gives the
conversations, the delays, the retransmissions, the DNS and DHCP exchanges and the neighbours announced by LLDP or CDP. What
deserves attention comes first, with the measured fact separated from its possible explanation.

![Analysis of a capture](images/traffic-dark.png)

Only headers and technical metadata are read. Passwords, cookies and documents never enter the analysis. A live capture keeps
the headers only, unless you ask for the complete packets, and its files are deleted after the delay chosen in the settings.

<h2 align="center">History // What Changed</h2>

The **timeline** lists the changes of the network day by day. The **comparison** shows the differences between two scans, or with
an exported file. **Scans** keeps the plan, the coverage and the notices of each one.

A device that did not answer is **not observed**. It is never deleted by itself: you decide that it is removed or
decommissioned.

<h2 align="center">Reports and Files // What Leaves and What Enters</h2>

| Action | Formats |
|---|---|
| Audit report | HTML, PDF, Markdown, JSON, CSV, SVG, GraphML |
| Report of a diagnostic, for the support team | HTML, PDF, Markdown, JSON, CSV |
| Export | JSON, CSV, Markdown pages, NetBox, Graphviz, Gephi, list of targets for Nmap |
| Import | Nmap, NetBox, CSV, JSON, packet captures, tables written by `snmpwalk`, Rux 1.x |

A report can replace names, addresses and notes with pseudonyms before it is shared. An import contacts nothing, executes
nothing and never replaces what you entered by hand.

<h2 align="center">Keyboard // Main Shortcuts</h2>

| Keys | Action |
|---|---|
| Ctrl+1 to Ctrl+0 | Open a page |
| Ctrl+F | Search |
| F5, Shift+F5 | Prepare a scan, stop it |
| F4 | Show or hide the panel of the device |
| F11 | Full screen |
| Ctrl+N, Ctrl+O, Ctrl+E | New workspace, open, change |
| Ctrl+D | Troubleshooting assistant |
| Ctrl+P | Report |

<h2 align="center">Accessibility // Seen, Never Only Heard</h2>

The program makes no sound. Alerts are written in the window and signalled on the taskbar. Every colour is accompanied by a
shape or a word. The size of the texts, the height of the lines and the theme can be changed in **Settings, Appearance**.
