<h1 align="center">Limitations // What Rux-NetMap Cannot Tell</h1>

A tool is reliable when its limits are known. This page gathers them.

<h2 align="center">Status // Tested and Not Tested</h2>

| Subject | State |
|---|---|
| Linux x86_64 | Developed and tested, with a real laboratory of network namespaces |
| Windows 11 x64 | Written and covered by unit tests with a simulated system. Not yet run on a real computer in version 2 |
| macOS, ARM64 | Not supported. The code was never run there |
| Large networks | Measured with synthetic data up to 10 000 devices, see [PERFORMANCE.md](PERFORMANCE.md) |
| Real equipment | Switches, printers and phones were simulated. Real ones can answer differently |

<h2 align="center">Discovery // Silence Proves Nothing</h2>

- A device that does not answer can be switched off, filtered or protected. Behind a router, a firewall can hide it completely.
- On a Wi-Fi network with client isolation, the other devices are invisible.
- An IPv6 subnet is too large to be tested. Only the neighbours already known or that answer a multicast request are found.
- A phone changes its hardware address on each network. It can appear as a new device.
- Without administrator rights, UDP ports and system signatures are not tested.

<h2 align="center">Identification // Probable Is Not Certain</h2>

- The maker of the network card is not always the maker of the device.
- A device can lie in its announcements, or be badly configured.
- The exact model is given only when a source announces it.
- A type deduced from a few clues can be wrong. Correct it: your value is kept.

<h2 align="center">Topology // What Cannot Be Seen</h2>

- No cable is known without a managed switch, a neighbour announcement or your declaration.
- An unmanaged switch is invisible.
- A route is the one of the packets sent from this computer. The return path can be different.

<h2 align="center">Security // Not a Penetration Test</h2>

- The audit reads what is visible from the network. It does not read the configuration of the devices.
- A vulnerability deduced from a version is a possibility. The absence of a result is not a proof of security.
- Corrections of Red Hat, SUSE, Alpine and others are not compared. Their packages give "insufficient information".
- The support dates come from a public list with its own mistakes and delays.

<h2 align="center">Diagnostics and Monitoring // One Point of View</h2>

- Every measurement is made from this computer. Another place of the network can give another result.
- On Windows, an address used by two devices cannot be proven without a packet driver.
- The monitoring runs only while the program runs. It does not replace a monitoring server.
- A capture on a switched network contains the traffic of this computer and the broadcasts, unless the switch copies a port.

<h2 align="center">Data // Protection and Formats</h2>

- The databases are not encrypted by the program. Use the encryption of the disk.
- Without a credential store in the session, the SNMP passwords stay in memory and are asked again at the next start.
- The files for NetBox follow its documentation. No real NetBox was available to accept them.
