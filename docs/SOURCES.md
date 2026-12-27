<h1 align="center">Sources // What Was Read and What It Is Used For</h1>

Rux-NetMap relies on public documents: standards, manuals, licences and data. This page names them, says where each one
is used in the code, and what was compared with it. Everything was consulted on 2026-12-26, except where another date is
written.

A version, a date or a licence is only written here when it was read in the source. Four words tell how a source was
reached:

| Word | Meaning |
|---|---|
| Read | The page or the file was opened on the site of its publisher |
| Repository | The site could not be reached from the development environment. The same text was read in the public repository of the project, or in a package of Ubuntu 24.04 |
| Extract | Only an extract given by a search engine was seen. It shows that the document exists and what it is about |
| Not verified | Nothing was read on 2026-12-26 |

<h2 align="center">Reference Tools // What They Do Well and What Was Kept</h2>

These programs were studied through their own documentation. Ideas were kept, never code.

| Program | Where it was read | State | Licence |
|---|---|---|---|
| Nmap, Zenmap | [nmap/nmap](https://github.com/nmap/nmap) | 7.993 of 2026-10-23 | Nmap Public Source License 0.95 |
| Wireshark, TShark | [wireshark/wireshark](https://github.com/wireshark/wireshark) | Branch master of 2026-12-26, future version 5.1.0 | GPL version 2, "or later" for most files |
| Angry IP Scanner | [angryip/ipscan](https://github.com/angryip/ipscan) | Branch master of 2026-11-16, version 3.12.2 | GPL version 2 |
| Advanced IP Scanner | Extracts of its site | Not verified | Not verified |
| OpenVAS, Greenbone | [greenbone/openvas-scanner](https://github.com/greenbone/openvas-scanner), [greenbone/docs](https://github.com/greenbone/docs) | Documentation of 2026-12-23 | GPL version 2 for the scanner |
| NetBox | [netbox-community/netbox](https://github.com/netbox-community/netbox) | 4.7.8 of 2026-12-22 | Apache 2.0 |
| LibreNMS | [librenms/librenms](https://github.com/librenms/librenms) | Branch master of 2026-12-26 | GPL version 3 |
| Zabbix | [zabbix/zabbix](https://github.com/zabbix/zabbix), extracts of its manual | Branch master | AGPL version 3 only |
| OpenNMS | [OpenNMS/opennms](https://github.com/OpenNMS/opennms) | Branch develop | AGPL version 3 or later |
| ntopng | [ntop/ntopng](https://github.com/ntop/ntopng) | Branch dev of 2026-12-24 | GPL version 3 |
| arp-scan | [royhills/arp-scan](https://github.com/royhills/arp-scan) | 1.10.0, then 1.10.1 in development | GPL version 3 |
| iPerf3 | [esnet/iperf](https://github.com/esnet/iperf) | 3.22.2 of 2026-12-18 | BSD, three clauses |

**Nmap.** It finds devices, tests ports, and recognises services and systems with its own databases. It gives the reason
of each state, and its manual recommends the XML output to other programs. A result describes one moment: identity,
history and decisions must be kept elsewhere. Kept: the reason behind each state, the difference between closed and
filtered, and the categories of scripts, which decide what can be started.

**Zenmap.** It gives names to sets of Nmap options, shows the command before it starts, and compares saved results. It
remains a viewer of Nmap results, without an inventory that lasts. Kept: the named profiles, and the exact Nmap command
in the plan that precedes the confirmation.

**Wireshark.** It dissects captures in depth, and leaves the capture itself to dumpcap, a small program, so that the
analyser needs no special right. It explains packets: finding which device is new, or what changed on a site, remains
the work of the reader. Kept: the capture in a separate program (`capture/live.py`), and the conditions of the user
guide for the TCP segments sent again, late or missing (`capture/flows.py`).

**TShark.** It does the same in a terminal, with capture filters, display filters, stop conditions and structured
outputs. Its output describes packets and not devices. Kept: a capture always has an end, by duration and by size.
Rux-NetMap reads the files itself, so an analysis needs no other program.

**Angry IP Scanner.** It goes through a range of addresses and shows the columns chosen by the user: name, ports,
hardware address, vendor. It exports CSV, TXT, XML, SQL or a list of addresses. Its source code contains no history, no
inventory and no SNMP. Kept: a list that fills while the scan goes on, and simple exports.

**Advanced IP Scanner.** Its site could not be opened. Extracts describe a free program for Windows 7 to 11, with a
portable edition, which also opens RDP and Radmin sessions and switches computers on and off. Its terms of use were not
seen. It acts on the computers that it finds, which Rux-NetMap never does. Kept: a portable edition that starts without
installation.

**OpenVAS and Greenbone.** The scanner runs a feed of vulnerability tests that is updated continuously. Its Notus part
compares the installed software with one list of vulnerable versions, instead of running one script for each check. The
whole is a server with PostgreSQL and a web interface: the documentation asks for at least 2 processor cores, 4 GB of
memory and 20 GB of disk. Kept: the comparison of the revision of a package with the data of its distribution, limited
to what the network shows (`vuln/assess.py`).

**NetBox.** It describes the intended state of a network, and calls itself its source of truth. It does not talk to the
devices and does not monitor them, and its documentation strongly discourages the automatic import of the observed
state. Kept: an observation never replaces a decision of the administrator, and the files made for NetBox are meant to
be reviewed by a person before their import (`interop/netbox_files.py`).

**LibreNMS.** It finds equipment through ARP tables, LLDP, CDP and OSPF, inside declared networks and without the
excluded addresses. It draws its map from the neighbours or from the learned addresses. It is a monitoring server that
needs SNMP accounts and a first device, and its SNMP scan tries the default accounts on every address of these networks.
Kept: the map made from neighbours and forwarding tables, and networks that are declared first. Here, an account is only
presented to the addresses of its own entry (`discovery/snmp.py`).

**Zabbix.** It watches hosts with or without an agent, relates the problems and sends alerts. According to an extract of
its manual, network discovery works on ranges of addresses and does not find the topology. It is a distributed platform
to install and maintain, not a tool for one visit. Kept: the maintenance periods, during which a change of state raises
no alert (`monitoring/maintenance.py`).

**OpenNMS.** It sends ICMP requests to the included ranges without the excluded ones, merges two nodes that appear to be
the same, and shows the links of LLDP, CDP, bridge tables, OSPF and IS-IS as separate layers. It is also a platform of
permanent monitoring. Kept: layers that are never mixed (`topology/graph.py`), and the records of one device brought
together (`intel/identity.py`). A doubtful merge is proposed, never done.

**ntopng.** It shows the traffic in a browser, from a capture or from NetFlow, sFlow and IPFIX, and finds devices with
ARP, SSDP, mDNS and SNMP. It needs a place where the traffic passes, and some functions belong to commercial editions.
Its documentation explains that a distant address arrives with the hardware address of the router. Kept: this rule,
applied to every capture (`capture/neighbourhood.py`).

**arp-scan.** It asks every IPv4 address of the local link, asks again when nothing answers, and marks the addresses
that answered more than once. Its manual recalls that ARP cannot cross a router. Kept: raw sockets with the single
capability CAP_NET_RAW, one second request, and the search for two owners of one address (`net/linux.py`).

**iPerf3.** It measures the throughput between two computers, with TCP or UDP and in both directions, and writes JSON.
It needs a server at the other end. ESnet distributes no program ready to install, and does not officially support
Windows. Kept: an external program that the operator starts on both sides, after a plan that announces the load
(`diagnostics/throughput.py`).

<h2 align="center">Nmap, Npcap and Captures // Programs Beside the Engine</h2>

| Document | Reached | Use in the code | What was compared |
|---|---|---|---|
| Nmap [reference guide](https://github.com/nmap/nmap/blob/master/docs/refguide.xml) and [definition of the XML output](https://github.com/nmap/nmap/blob/master/docs/nmap.dtd) | Repository | `scanners/nmap.py`, `interop/nmap_report.py` | Every option, element and attribute used by the code exists |
| Nmap [script categories](https://github.com/nmap/nmap/blob/master/docs/scripting.xml) and [script.db](https://github.com/nmap/nmap/blob/master/scripts/script.db) | Repository | `scanners/scripts.py` | 34 reviewed scripts among 619. 32 are in the category `safe`. `ssl-enum-ciphers` (`intrusive`) and `ftp-anon` (`auth`) need a separate confirmation. None is in a refused category |
| [Nmap Public Source License](https://github.com/nmap/nmap/blob/master/LICENSE) | Repository | Nmap is never delivered nor downloaded, and none of its data files is read | Sections 3 and 10 |
| Npcap [licence](https://github.com/nmap/npcap/blob/master/LICENSE), [users' guide](https://github.com/nmap/npcap/blob/master/docs/npcap-guide.xml) and [developer guide](https://github.com/nmap/npcap/blob/master/docs/npcap-devguide.xml) | Repository | `core/privileges.py`, `capture/live.py` | Registry value `AdminOnly`, and the request for rights that Npcap makes itself in this mode |
| Manuals of [dumpcap](https://github.com/wireshark/wireshark/blob/master/doc/man_pages/dumpcap.adoc), [tshark](https://github.com/wireshark/wireshark/blob/master/doc/man_pages/tshark.adoc), [editcap](https://github.com/wireshark/wireshark/blob/master/doc/man_pages/editcap.adoc) and tcpdump 4.99.4 | Repository | `capture/live.py`, `capture/files.py` | Options for the interface, the filter, the duration, the size and the number of files |
| [Wireshark user guide](https://github.com/wireshark/wireshark/blob/master/doc/wsug_src/wsug_advanced.adoc), TCP analysis | Repository | `capture/flows.py` | Conditions of each case: a late segment arrives within the duration of the opening, or 3 ms, and a fast retransmission follows two repeated acknowledgements by less than 20 ms |
| Capture filters, [pcap-filter](https://github.com/the-tcpdump-group/libpcap/blob/master/pcap-filter.manmisc.in) of libpcap 1.11.1 | Repository | `capture/live.py` | `ether proto`, `ether dst` and `ether src`. libpcap is under a BSD licence |
| Display filters, [wireshark-filter](https://github.com/wireshark/wireshark/blob/master/doc/man_pages/wireshark-filter.adoc) | Repository | None | It is another language. A display filter is not accepted for a capture |
| [pcap](https://github.com/IETF-OPSAWG-WG/draft-ietf-opsawg-pcap/blob/master/draft-ietf-opsawg-pcap.md), [pcapng](https://github.com/IETF-OPSAWG-WG/draft-ietf-opsawg-pcap/blob/master/draft-ietf-opsawg-pcapng.md) and [link types](https://github.com/the-tcpdump-group/tcpdump-htdocs/blob/master/linktypes.html) | Repository | `capture/files.py` | First bytes, headers, blocks, options, resolution of the dates, lost packets. The first two are drafts of the IETF, not standards yet |

The section 3 of the Nmap licence considers as derivative a program that reads the data files of Nmap, one that is
designed specifically to execute it and parse its results, and a proprietary installer that contains or downloads it.
The section ends by saying that the licence does not claim to control programs that need none of the rights it grants,
and names those that execute an Nmap already installed by the user. Rux-NetMap is made to stay in this last case. This
is the reading of the project, not a legal opinion.

The free version of Npcap may not be redistributed. It is limited to five computers, except when it only serves Nmap,
Wireshark or Microsoft Defender for Identity. Its last version is 1.90 of 2026-10-21.

<h2 align="center">Internet Standards // Texts of the RFC</h2>

The texts and the index of 2026-12-24 were read on [www.rfc-editor.org](https://www.rfc-editor.org). The formats, limits
and constants of the code were compared with them.

| Subject | RFC | Use in the code |
|---|---|---|
| Private, shared and documentation addresses | [1918], [6598], [3927], [5737], [2544], [1112], [4193], [4291], [3849], [9637] | `scope/plan.py` separates private and public. `reporting/renumber.py` chooses the networks of an anonymous copy |
| ARP and duplicate addresses | [826], [5227] | `net/linux.py`, `diagnostics/bench.py`, `capture/neighbourhood.py` |
| IPv6 neighbours | [4861], [2464] | `discovery/hosts.py` gives the system the time to verify an old neighbour. `discovery/passive.py` reads the hardware address written in some IPv6 addresses |
| ICMP, routes and packet sizes | [791], [792], [8200], [4443], [1191], [8201] | `net/linux.py`, `discovery/path.py`, `diagnostics/bench.py` |
| TCP and lifetime of the packets | [9293], [5082] | `capture/flows.py`. A packet that arrives with a lifetime of 255 crossed no router (`capture/neighbourhood.py`) |
| DNS | [1035], [2782], [3596] | `net/dnswire.py` |
| Multicast DNS and service discovery | [6762], [6763] | `discovery/multicast.py`, `capture/naming.py` |
| Names that never exist on the Internet | [2606], [6761], [8375] | `diagnostics/bench.py`, `diagnostics/network.py`, demonstration data |
| LLMNR | [4795] | Recognised in captures (`capture/naming.py`), never sent |
| NetBIOS | [1001], [1002] | `discovery/names.py`, `capture/dissect.py` |
| DHCP | [2131], [2132], [3396], [3203], [1542] | `net/dhcpwire.py` |
| Certificates | [5280], [9525] | `discovery/x509.py`, `audit/checks.py` |
| TLS | [9846], [5246], [6066], [9325], [10015], [8996], [7568], [6176] | `discovery/services.py`, `capture/dissect.py`, `audit/checks.py` |
| Encryption started on request | [3207], [2595], [4217], [4511] | Mail, FTP and LDAP in `diagnostics/target.py` |
| SSH | [4251], [4253], [9142], [8758], [4344] | `discovery/services.py` |
| HTTP | [9110], [9112], [7617], [7616] | `discovery/services.py`, `capture/dissect.py` |
| QUIC | [9000], [9369] | `capture/sessions.py` |
| VNC and Telnet | [6143], [854] | Greetings recognised by `discovery/services.py` |
| Addresses shared by redundant routers | [9568], [2281] | `core/mac.py` |

Three points can surprise a reader who knows older texts:

- TLS 1.3 is defined by RFC 9846 since July 2026. It replaces RFC 8446. RFC 5246 is only used to read TLS 1.2.
- RFC 9325 was updated in July 2026 by RFC 9852 and RFC 10015. The second one deprecates the key exchanges of TLS 1.2
  that use RSA, or Diffie-Hellman over a finite field.
- The addresses `www.rfc-editor.org/rfc/rfcNNNN` now lead to `www.rfc-editor.org/info/rfcNNNN/`. The links to a section
  still work.

Two protocols are described by their publisher and not by an RFC. The encryption request of PostgreSQL was read in its
[documentation](https://github.com/postgres/postgres/blob/master/doc/src/sgml/protocol.sgml). The one of Remote Desktop
was compared with the reader of Wireshark: the specification of Microsoft was not verified on 2026-12-26.

<h2 align="center">Network Equipment // SNMP, LLDP and CDP</h2>

The 81 object numbers of `discovery/mib/objects.py` were compared with these modules, and all of them are equal.

| Module | Where it was read | What it gives |
|---|---|---|
| SNMPv2-MIB, SNMP-FRAMEWORK-MIB | [3418], [3411] | Name, description, place, contact, identifier of the agent |
| IF-MIB | [2863] | Interfaces, states, speeds, counters |
| IP-MIB, IP-FORWARD-MIB | [4293], [4292] | Addresses, neighbour table, routes |
| BRIDGE-MIB, Q-BRIDGE-MIB | [4188], [4363] | Addresses learned by each port, VLAN |
| ENTITY-MIB, Printer-MIB | [6933], [3805] | Model, serial number, versions |
| LLDP-MIB, revision of 2005-05-06 | [cisco/cisco-mibs](https://github.com/cisco/cisco-mibs/blob/main/v2/LLDP-MIB.my) | Neighbours. The standard IEEE 802.1AB itself was not verified on 2026-12-26 |
| CISCO-CDP-MIB, CISCO-VTP-MIB | [cisco/cisco-mibs](https://github.com/cisco/cisco-mibs/tree/main/v2) | Neighbours, names of the VLAN |

- **Security.** The formats and the algorithms of SNMPv3 come from [3412], [3414], [3416], [3417], [3826] and [7860]. A
  password has at least 8 characters and a user name at most 32. The names of the algorithms, such as `AES-256-C`, are
  the ones of [Net-SNMP](https://github.com/net-snmp/net-snmp/blob/master/snmplib/snmpusm.c). They were compared with
  the ones of pysnmp 7.1.38.
- **Addresses learned by VLAN.** Cisco gives one table for each VLAN. An extract of its page about community string
  indexing confirms the form `community@vlan`. The contexts `vlan-N` of SNMPv3 were only found in its forum.
- **Frames.** The fields of LLDP and CDP read by `capture/dissect.py` were compared with the readers of Wireshark for
  [LLDP](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-lldp.c) and
  [CDP](https://github.com/wireshark/wireshark/blob/master/epan/dissectors/packet-cdp.c). LLDP announces itself every 30
  seconds by default and CDP every 60, which gives the waiting time of `capture/live.py`.
- **Manufacturers.** The 75 numbers of `discovery/mib/names.py` were compared with a copy of the IANA registry,
  contained in the Nmap package of Ubuntu 24.04. The registry itself was not verified on 2026-12-26.

<h2 align="center">UPnP and IEEE // Other Standards Bodies</h2>

| Document | Reached | Use in the code |
|---|---|---|
| UPnP Device Architecture 2.0 of 2020-04-17, [Open Connectivity Foundation](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/) | Extract | `discovery/multicast.py` sends the SSDP search and reads the description. The fields `MAN` and `MX` agree with the extract |
| [IEEE Registration Authority](https://standards.ieee.org/products-programs/regauth/): MA-L, MA-M and MA-S | Extract, and [9542] | `intel/oui.py`. The blocks have prefixes of 24, 28 and 36 bits. The longest prefix that matches gives the vendor |
| IEEE 802.1AB, 802.1D and 802.1Q, TIA-1057 | Not verified | `capture/dissect.py`, compared with the readers of Wireshark |

<h2 align="center">Operating Systems // Windows and Linux</h2>

The site learn.microsoft.com could not be reached. Its pages were read in the repositories that produce them:
[sdk-api](https://github.com/MicrosoftDocs/sdk-api), [win32](https://github.com/MicrosoftDocs/win32) and
[windowsserverdocs](https://github.com/MicrosoftDocs/windowsserverdocs).

| Functions of Windows | Use in the code | What was compared |
|---|---|---|
| `GetAdaptersAddresses`, `GetIfEntry2`, `GetIpForwardTable2`, `GetBestRoute2`, `GetIpNetTable2`, `ResolveIpNetEntry2`, `FreeMibTable` | Interfaces, counters, routes, neighbours and ARP in `net/windows.py` | Structures and their sizes, states, options, error codes |
| `IcmpCreateFile`, `Icmp6CreateFile`, `IcmpSendEcho2Ex`, `Icmp6SendEcho2`, `IcmpCloseHandle` | Echo requests and routes without raw packets in `net/windows.py` | Replies of the 32-bit and 64-bit systems |
| `DnsQuery_W`, `DnsFree` | Names that the system already knows, in `net/windows.py` | The option `DNS_QUERY_NO_WIRE_QUERY`, with which nothing is sent |
| `IP_UNICAST_IF`, `IPV6_UNICAST_IF` | Choice of the interface in `net/sockets.py` | The index has the byte order of the network for IPv4, and of the computer for IPv6 |
| `CREDENTIALW` | Passwords in `core/secrets.py` | A secret has at most 2560 bytes |

| Documents of Linux | Use in the code | What was compared |
|---|---|---|
| Manual pages 6.7: packet(7), arp(7), icmp(7), ip(7), ipv6(7), socket(7) | `net/linux.py`, `net/sockets.py` | Constants, also equal to the headers of the kernel. Raw packets need CAP_NET_RAW. The ICMP sockets for everyone depend on `ping_group_range`, which allows nobody by default |
| netlink(7), rtnetlink(7) | Interfaces, addresses, routes and neighbours in `net/linux.py` | Messages, attributes and states |
| capabilities(7) | `core/privileges.py` | Numbers of CAP_NET_ADMIN and CAP_NET_RAW |
| [systemd-resolved(8)](https://github.com/systemd/systemd/blob/main/man/systemd-resolved.service.xml) | DNS servers in `net/linux.py` | File that lists the servers behind the local relay |
| Packages wireshark-common 4.2.2 and tcpdump 4.99.4 of Ubuntu 24.04 | `capture/live.py` | Group that may capture, and protected folders where tcpdump cannot write |

To know whether the Internet works, a diagnostic requests the page that the system uses itself. For Windows,
`www.msftconnecttest.com/connecttest.txt` comes from the
[questions about NCSI](https://github.com/MicrosoftDocs/windowsserverdocs/blob/main/WindowsServerDocs/networking/ncsi/ncsi-frequently-asked-questions.md)
of Microsoft. For Linux, `connectivity-check.ubuntu.com` comes from the package network-manager-config-connectivity-ubuntu
1.46.0. Both were read on 2026-12-27.

<h2 align="center">Storage, Interface and Files // Libraries and Formats</h2>

| Document | Reached | Use in the code | What was compared |
|---|---|---|---|
| SQLite 3.45.1, package sqlite3-doc | Repository | `storage/database.py` | Public domain. In WAL mode with `synchronous = NORMAL`, a power failure can lose the last transactions and leaves the database consistent. This mode does not work over a network file system. The tables `STRICT` need version 3.37.0 or later |
| Qt for Python, [documentation](https://github.com/pyside/pyside-setup/tree/dev/sources/pyside6/doc) | Repository | `ui/jobs.py` | Signals cross the threads, and widgets stay in the main one |
| [PySide6-Essentials](https://pypi.org/project/PySide6-Essentials/) 6.12.1 of 2026-12-01 | Read | `ui` | LGPL version 3, GPL version 2 or GPL version 3 |
| [pysnmp](https://pypi.org/project/pysnmp/) 7.1.38, [cryptography](https://pypi.org/project/cryptography/) 51.0.1, [keyring](https://pypi.org/project/keyring/) 25.7.0 | Read | `discovery/snmp.py`, `core/secrets.py` | Versions, constants of the algorithms, place of the secrets on Windows |
| PDF, ISO 32000-1, [copy published by Adobe](https://github.com/adobe/dc-acrobat-sdk-docs/blob/master/docs/pdfstandards/PDF32000_2008.pdf) | Repository | `reporting/outline.py` | Section 7.5.6, incremental updates |
| [SVG 1.1](https://www.w3.org/TR/SVG11/) | Read | `topology/export.py` | Every element written by the program exists |
| GraphML | Not verified | `topology/export.py` | Names of the elements compared with the [reader of NetworkX](https://github.com/networkx/networkx/blob/main/networkx/readwrite/graphml.py) |
| DOT, [manual of Graphviz](https://gitlab.com/graphviz/graphviz/-/blob/main/cmd/dot/dot.1) | Repository | `topology/export.py` | Styles of the lines, line breaks in the labels |
| [CycloneDX 1.6](https://github.com/CycloneDX/specification/blob/master/schema/bom-1.6.schema.json), [in-toto](https://github.com/in-toto/attestation/blob/main/spec/v1/statement.md), [SLSA](https://github.com/slsa-framework/slsa/blob/main/spec/build-provenance.md) | Repository | `scripts/sbom.py`, `scripts/package.py` | Fields and types of the inventory and of the provenance, described in [PACKAGING.md](PACKAGING.md) |

<h2 align="center">Vulnerability Data // Publishers, Formats and Limits</h2>

The use of these data is explained in [VULNERABILITY_CORRELATION.md](VULNERABILITY_CORRELATION.md).

| Source | Reached | Use in the code | What was learned |
|---|---|---|---|
| [NVD](https://nvd.nist.gov/vuln/data-feeds), format JSON 2.0 | Extract | `vuln/feeds.py` | One file per year, renewed once a day. The file of the recent changes covers eight days and is renewed every two hours |
| [Copy of the NVD by FKIE](https://github.com/fkie-cad/nvd-json-data-feeds) | Repository | `vuln/feeds.py` | The structure of the data was read here. 454 251 entries on 2026-12-26, one publication each day at 00:00 UTC |
| CVE Program: [record format](https://github.com/CVEProject/cve-schema/blob/main/schema/CVE_Record_Format.json), [versions](https://github.com/CVEProject/cve-schema/blob/main/schema/docs/versions.md), [list](https://github.com/CVEProject/cvelistV5) | Repository | `vuln/feeds.py` | Status of a version, limits of a range, changes inside a range. An identifier has 4 to 19 digits after the year |
| [CISA KEV](https://github.com/cisagov/kev-data) | Repository | `vuln/feeds.py` | Official copy, renewed within minutes of the site, CC0 1.0. The licence gives no right to use the logo of the CISA |
| CVSS, [calculator of FIRST](https://github.com/FIRSTdotorg/cvss-v4-calculator) | Repository | `vuln/assess.py` | Low below 4.0, medium below 7.0, high below 9.0, then critical. According to an extract of the NVD, version 2 has no critical level |
| EPSS, [description of the files](https://github.com/empiricalsec/epss_scores) | Repository | `vuln/feeds.py` | Probability of an exploitation during the next 30 days, with a percentile. The first line gives the version of the model |
| OSV, [description of the data](https://github.com/google/osv.dev/blob/master/docs/data.md) and [schema 1.9.3](https://github.com/ossf/osv-schema/blob/main/docs/schema.md) | Repository | `vuln/feeds.py` | Data made from Debian: CC BY 4.0. From Ubuntu: CC BY-SA 4.0. The program downloads them and never delivers them |
| OSV, archives `Debian/all.zip` and `Ubuntu/all.zip` | Read | `vuln/feeds.py` | Both were renewed on 2026-12-26. The archives of one release, such as `Debian:12`, have not changed since October 2024 |
| [endoflife.date](https://github.com/endoflife-date/endoflife.date) | Repository | `audit/support.py`, `scripts/update_support.py` | MIT. Two dates by version: end of the support, and end of the extended support |
| CPE 2.3, NISTIR 7695 | Extract | `vuln/cpe.py` | Eleven attributes. The intended system is the ninth |
| Debian Policy 4.7.0.0, section 5.6.12 | Repository | `core/versions.py` | Order of two versions: epoch, version, revision. A tilde comes before everything |

<h2 align="center">References of the Audit Rules // What Each One Supports</h2>

Every address written in `src/ruxnetmap/audit/rules.py` was checked. No RFC of this list is obsolete.

| Rules | Reference | What it says |
|---|---|---|
| `cleartext-login` | [4251], section 4.1 | SSH gives a much higher level of security than Telnet and rlogin |
| `cleartext-possible` | [8314] | Mail without encryption is considered obsolete. It does not cover FTP |
| `http-login` | [7617], section 4 | The Basic method sends the password in clear |
| `tls-expired`, `tls-expiring`, `tls-future` | [5280] | Period of validity of a certificate |
| `tls-weak-key` | [NIST SP 800-131A Rev. 2](https://csrc.nist.gov/pubs/sp/800/131/a/r2/final) | Not verified on 2026-12-26. According to an extract, this revision of 2019 is still the current one. The section 4.5 of [9325] gives the same limits: 2048 bits for RSA, 224 for elliptic curves |
| `tls-weak-signature` | [9325], section 4.5 | A certificate must not use SHA-1 or MD5. SHA-256 is recommended |
| `tls-old-version` | [8996], [7568] | TLS 1.0, TLS 1.1 and SSL 3.0 must not be used. SSL 2.0 is prohibited by [6176] |
| `tls-weak-cipher` | [9325] | Suites to refuse and suites to prefer |
| `tls-name` | [9525] | How the name of a service is compared with a certificate |
| `ssh-v1` | [4253], section 5 | Compatibility with the old versions of SSH |
| `ssh-weak` | [9142], [8758] | Key exchanges to remove, and the end of RC4. The weakness of the CBC modes is explained by [4344] |
| `smb1`, `smb-signing`, `rdp-nla` | Microsoft | Three pages read in the repository windowsserverdocs. They describe the protocols, the risks and the settings |
| `vnc-open` | [6143], section 7.2.1 | The security type None asks for nothing |
| `ftp-anonymous` | [1635] | How anonymous FTP works |
| `dns-open` | [5358] | Attacks amplified by servers that answer everyone |
| `industrial` | [NIST SP 800-82 Rev. 3](https://csrc.nist.gov/pubs/sp/800/82/r3/final) | Not verified on 2026-12-26. Extracts confirm the address and the title. According to others, read on 2026-12-27, many protocols of this field have no authentication, and DNP3 has an optional one |
| `upnp-gateway` | [Open Connectivity Foundation](https://openconnectivity.org/developer/specifications/upnp-resources/upnp/) | Not verified on 2026-12-26. An extract confirms the address and the title |
| `netbios` | [1002] | The protocol. It says nothing about its risks today |
| `duplicate-ip` | [5227] | Detection of an address used twice |
| `dns-mismatch` | [1912], section 2.1 | The PTR and A records must match |
| `several-dhcp` | [2131] | A client can receive offers from several servers and chooses one |
| `hostkey-changed` | [4251], section 4.1 | A client compares the host key with the one it saved |

<h2 align="center">Fonts and Data // What Is Delivered With the Program</h2>

- **B612 and B612 Mono 1.008.** The five files are identical, byte for byte, to the ones of the collection
  [google/fonts](https://github.com/google/fonts/tree/main/ofl/b612), under the SIL Open Font License 1.1. According to
  [polarsys/b612](https://github.com/polarsys/b612), the typeface was designed for the screens of aircraft cockpits, and
  is also available under the EPL 2.0 and the EDL 1.0. All its digits have the same width, which was measured in the
  files.
- **IEEE prefixes.** `data/oui.csv` holds 51 805 prefixes: 38 591 MA-L, 6 295 MA-M and 6 919 MA-S. They come from the
  [hardware database of systemd](https://github.com/systemd/systemd/blob/main/hwdb.d/20-OUI.hwdb), in its state of
  2026-03-13. On 2026-12-26, this file had 54 357 prefixes: 2 552 more, none removed, and 206 with another name.
- **End of support dates.** `data/support.json` was made by `scripts/update_support.py` from the public files of
  endoflife.date, read on 2026-12-23. It covers 21 products.

The licences and the digests of the files are in [THIRD_PARTY_NOTICES.md](../THIRD_PARTY_NOTICES.md).

<h2 align="center">Not Verified // What Is Missing and When to Look Again</h2>

The development environment only reaches a short list of sites. These ones were not opened on 2026-12-26:
learn.microsoft.com, nmap.org, npcap.com, wireshark.org, tcpdump.org, nvd.nist.gov, csrc.nist.gov, cve.org, cisa.gov,
first.org, osv.dev, endoflife.date, openconnectivity.org, standards.ieee.org, iana.org, sqlite.org, doc.qt.io,
advanced-ip-scanner.com, zabbix.com and the sites of the other reference tools. What this page says about them comes
from their repositories, or from an extract when it is written so. Open the pages marked as extracts before you quote
them.

The files of the NVD were never downloaded from their own address, so their structure and their division by year are
known through the copy of FKIE, which has one file for each year since 1999.

| When | What to check |
|---|---|
| Each version of Rux-NetMap | `data/oui.csv` and `data/support.json`, which age, and the versions in the notices |
| A new version of Nmap | Its licence, `script.db`, the XML definition, and how it names the version of Samba: 4.6.2 in the version 7.94, and only 4 in the versions 7.991 and later |
| A new version of Npcap | Its licence and its limit of five computers, the registry values |
| A new version of Wireshark | The options of dumpcap and tshark, the conditions of the TCP analysis |
| A new version of iPerf3 | Its published defects, which decide the version recommended by `diagnostics/throughput.py` |
| A new version of NetBox | The import forms and the REST fields, read in the version 4.7.8 |
| A new version of Windows | The build numbers of `scanners/scripts.py` |
| pcapng becomes an RFC | `capture/files.py` |
| NIST publishes SP 800-131A Rev. 3 or SP 800-82 Rev. 4, which are drafts | The rules `tls-weak-key` and `industrial` |
| Once a year | The index of the RFC, for the standards that were replaced. The addresses, formats and licences of the public data. The model of EPSS |

[791]: https://www.rfc-editor.org/rfc/rfc791
[792]: https://www.rfc-editor.org/rfc/rfc792
[826]: https://www.rfc-editor.org/rfc/rfc826
[854]: https://www.rfc-editor.org/rfc/rfc854
[1001]: https://www.rfc-editor.org/rfc/rfc1001
[1002]: https://www.rfc-editor.org/rfc/rfc1002
[1035]: https://www.rfc-editor.org/rfc/rfc1035
[1112]: https://www.rfc-editor.org/rfc/rfc1112
[1191]: https://www.rfc-editor.org/rfc/rfc1191
[1542]: https://www.rfc-editor.org/rfc/rfc1542
[1635]: https://www.rfc-editor.org/rfc/rfc1635
[1912]: https://www.rfc-editor.org/rfc/rfc1912
[1918]: https://www.rfc-editor.org/rfc/rfc1918
[2131]: https://www.rfc-editor.org/rfc/rfc2131
[2132]: https://www.rfc-editor.org/rfc/rfc2132
[2281]: https://www.rfc-editor.org/rfc/rfc2281
[2464]: https://www.rfc-editor.org/rfc/rfc2464
[2544]: https://www.rfc-editor.org/rfc/rfc2544
[2595]: https://www.rfc-editor.org/rfc/rfc2595
[2606]: https://www.rfc-editor.org/rfc/rfc2606
[2782]: https://www.rfc-editor.org/rfc/rfc2782
[2863]: https://www.rfc-editor.org/rfc/rfc2863
[3203]: https://www.rfc-editor.org/rfc/rfc3203
[3207]: https://www.rfc-editor.org/rfc/rfc3207
[3396]: https://www.rfc-editor.org/rfc/rfc3396
[3411]: https://www.rfc-editor.org/rfc/rfc3411
[3412]: https://www.rfc-editor.org/rfc/rfc3412
[3414]: https://www.rfc-editor.org/rfc/rfc3414
[3416]: https://www.rfc-editor.org/rfc/rfc3416
[3417]: https://www.rfc-editor.org/rfc/rfc3417
[3418]: https://www.rfc-editor.org/rfc/rfc3418
[3596]: https://www.rfc-editor.org/rfc/rfc3596
[3805]: https://www.rfc-editor.org/rfc/rfc3805
[3826]: https://www.rfc-editor.org/rfc/rfc3826
[3849]: https://www.rfc-editor.org/rfc/rfc3849
[3927]: https://www.rfc-editor.org/rfc/rfc3927
[4188]: https://www.rfc-editor.org/rfc/rfc4188
[4193]: https://www.rfc-editor.org/rfc/rfc4193
[4217]: https://www.rfc-editor.org/rfc/rfc4217
[4251]: https://www.rfc-editor.org/rfc/rfc4251
[4253]: https://www.rfc-editor.org/rfc/rfc4253
[4291]: https://www.rfc-editor.org/rfc/rfc4291
[4292]: https://www.rfc-editor.org/rfc/rfc4292
[4293]: https://www.rfc-editor.org/rfc/rfc4293
[4344]: https://www.rfc-editor.org/rfc/rfc4344
[4363]: https://www.rfc-editor.org/rfc/rfc4363
[4443]: https://www.rfc-editor.org/rfc/rfc4443
[4511]: https://www.rfc-editor.org/rfc/rfc4511
[4795]: https://www.rfc-editor.org/rfc/rfc4795
[4861]: https://www.rfc-editor.org/rfc/rfc4861
[5082]: https://www.rfc-editor.org/rfc/rfc5082
[5227]: https://www.rfc-editor.org/rfc/rfc5227
[5246]: https://www.rfc-editor.org/rfc/rfc5246
[5280]: https://www.rfc-editor.org/rfc/rfc5280
[5358]: https://www.rfc-editor.org/rfc/rfc5358
[5737]: https://www.rfc-editor.org/rfc/rfc5737
[6066]: https://www.rfc-editor.org/rfc/rfc6066
[6143]: https://www.rfc-editor.org/rfc/rfc6143
[6176]: https://www.rfc-editor.org/rfc/rfc6176
[6598]: https://www.rfc-editor.org/rfc/rfc6598
[6761]: https://www.rfc-editor.org/rfc/rfc6761
[6762]: https://www.rfc-editor.org/rfc/rfc6762
[6763]: https://www.rfc-editor.org/rfc/rfc6763
[6933]: https://www.rfc-editor.org/rfc/rfc6933
[7568]: https://www.rfc-editor.org/rfc/rfc7568
[7616]: https://www.rfc-editor.org/rfc/rfc7616
[7617]: https://www.rfc-editor.org/rfc/rfc7617
[7860]: https://www.rfc-editor.org/rfc/rfc7860
[8200]: https://www.rfc-editor.org/rfc/rfc8200
[8201]: https://www.rfc-editor.org/rfc/rfc8201
[8314]: https://www.rfc-editor.org/rfc/rfc8314
[8375]: https://www.rfc-editor.org/rfc/rfc8375
[8758]: https://www.rfc-editor.org/rfc/rfc8758
[8996]: https://www.rfc-editor.org/rfc/rfc8996
[9000]: https://www.rfc-editor.org/rfc/rfc9000
[9110]: https://www.rfc-editor.org/rfc/rfc9110
[9112]: https://www.rfc-editor.org/rfc/rfc9112
[9142]: https://www.rfc-editor.org/rfc/rfc9142
[9293]: https://www.rfc-editor.org/rfc/rfc9293
[9325]: https://www.rfc-editor.org/rfc/rfc9325
[9369]: https://www.rfc-editor.org/rfc/rfc9369
[9525]: https://www.rfc-editor.org/rfc/rfc9525
[9542]: https://www.rfc-editor.org/rfc/rfc9542
[9568]: https://www.rfc-editor.org/rfc/rfc9568
[9637]: https://www.rfc-editor.org/rfc/rfc9637
[9846]: https://www.rfc-editor.org/rfc/rfc9846
[10015]: https://www.rfc-editor.org/rfc/rfc10015
