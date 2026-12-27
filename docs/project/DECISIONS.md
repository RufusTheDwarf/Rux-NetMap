<h1 align="center">Decisions // What Was Chosen and Why</h1>

Each entry gives the choice, its reason and what it costs. A decision is changed by adding a new entry, never by erasing an
old one.

<h2 align="center">Foundations // Language and Structure</h2>

**Rewrite the source on a new structure, keep the idea and the identity.** The 1.x code mixed the windows, the Windows
network functions and the results in one flow, for one quick scan of one local network. Persistent inventory, evidence,
several sources and a command line did not fit in it. The useful parts were ported: native resolution on Windows, the
interface index bound to each socket, the export format, the colours, the vendor registry. Cost: the 1.x tests were replaced
and the 1.x results are read through an import.

**Keep Python and PySide6 Widgets.** The network work waits for answers, so the speed of the language does not matter
there. Widgets give fast tables, printing and complete keyboard access on Windows and Linux, under the LGPL. Cost: a
packaged program of more than 100 MB.

**The engine and the command line use the standard library only.** They can be installed on a server, read and audited.
PySide6, pysnmp and keyring stay optional extras. Cost: DNS, mDNS, DHCP, X.509 and capture formats are read by small modules
of the project, each one limited to what is needed and tested with hostile input.

**One engine, two front ends.** A rule about safety or about the network lives in the engine. The interface and the command
line build the same plan and give the same results.

<h2 align="center">Safety // Before a Packet Leaves</h2>

**Perimeter, plan, consent, guard.** The operator declares the networks of a workspace. A frozen plan lists the exact
addresses and methods. A confirmation is valid for one plan and one execution. The guard checks each destination, the route
and the interface before each request. One address outside the perimeter refuses the whole plan instead of being dropped,
because a silent change of targets hides a mistake.

**A new network is reported, never scanned by itself.** A route or a neighbour can reveal it. Adding it is a decision.

**Reviewed scripts only.** The Nmap scripts accepted by the program are listed in the source, and their categories are read
from the installed version at run time. Categories that attack, guess passwords or disturb are refused. External scripts
cannot be used.

**No secret in the database.** SNMP credentials go to the credential store of the system, or stay in memory for the session.

<h2 align="center">Nmap and Npcap // Independent Programs</h2>

**Use the version installed by the operator, never deliver it.** The Nmap Public Source License and the Npcap licence do not
allow a free redistribution inside another product. Rux-NetMap starts Nmap as a separate process with a list of arguments,
reads its public XML output and never reads its data files. Without Nmap, native probes keep the main functions working.

**Native Windows functions instead of raw packets.** SendARP, the ICMP functions and the IP Helper tables work without
administrator rights and without a driver. Cost: a duplicate address cannot be detected directly on Windows without Npcap.

<h2 align="center">Truth // Observations and Conclusions</h2>

**Observations are never modified.** Everything derived from them can be calculated again, so a better rule improves the
past too. An older file imported later takes its place in the history instead of overwriting the present.

**An address does not identify a device.** Identity uses, in order, serial numbers and stable identifiers, hardware
addresses that are neither shared nor random, names, then the address. When a doubt remains, two devices are proposed to the
operator as one, and never merged silently.

**Scores in one table, levels for the reader.** Each source has a documented score. Two independent sources strengthen a
value, a contradiction is displayed as such. 100 is reserved for authoritative sources.

**Types come from readable rules.** Each rule has a weight and an explanation. No rule can decide from an open port alone.
No statistical model is needed, so the same data always gives the same answer.

**A version match is a possibility.** A vulnerability deduced from a version is never confirmed and is counted apart from
the findings. When a distribution maintains the program, its own package data decides, or the answer is "insufficient
information".

<h2 align="center">Storage // SQLite, One File per Workspace</h2>

**Isolation by files.** Two customers never share a database. A workspace is copied, exported or erased as a whole.

**Findings store a rule and its values.** The sentence is written when it is displayed, in the language of the reader, and
improves with the program.

**One inventory document.** Snapshots, JSON exports, reports and comparisons share one structure, so any two of them can be
compared.

<h2 align="center">Interface // An Engineering Drawing</h2>

**The map is a wiring drawing.** Each segment is a bar and each device hangs from it. The placement is calculated, so the
same inventory always gives the same map, and the exported file is identical to the screen. Physical, logical, declared and
deduced relations have different lines at every zoom level. A search dims the other devices and never hides them.

**A title block instead of a status bar.** Workspace, perimeter, point of view, date and activity give its meaning to
everything displayed above them.

**B612 typeface.** It was designed for the screens of aircraft and stays readable at small sizes. Its digits have one
width, so addresses are aligned without a fixed width font.

**Severity is never only a colour.** It is written and drawn with bars. The same rule applies to presence and confidence.

**English in the code, translations in one file.** The English sentence is the key. A script reports what is missing and a
test compares the values of both languages.
