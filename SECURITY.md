<h1 align="center">Security // Report a Vulnerability</h1>

<h2 align="center">Report // In Private, on GitHub</h2>

Do not describe a vulnerability in a public issue, a discussion or a pull request.

1. Open the tab **Security** of the
   [repository](https://github.com/RufusTheDwarf/Rux-NetMap/security/advisories/new) and choose **Report a vulnerability**.
2. Give the version (`ruxnetmap --version`), the system, what an attacker needs and obtains, and the shortest way to
   reproduce it.
3. Use synthetic data. Never send a capture, an inventory or a report of a real network: replace the addresses and the names.
   `ruxnetmap report --anonymous` does it for a report.

If this button is not available, open an issue that only asks for a private contact.

This project has one author, so no delay is guaranteed. Please keep the problem private until a corrected version is
published. The published notice mentions your name if you wish. There is no reward programme.

<h2 align="center">Versions // What Is Corrected</h2>

| Version | Security corrections |
|---|---|
| 2.0, in preparation | Yes |
| 1.0 and 1.1 (`RUX.exe`) | No. Version 2 replaces them |

The packages contain Python, Qt, OpenSSL and other libraries. A vulnerability in one of them can require new packages even
when the code of Rux-NetMap does not change: report it too, if this program really uses the part concerned. The inventory
of each package (`.cdx.json`) gives the exact versions.

<h2 align="center">Scope // What Counts as a Vulnerability</h2>

Rux-NetMap reads what unknown devices and files send, starts other programs and keeps sensitive data. These problems are the
most important:

- a packet sent outside the confirmed plan, or a scan without confirmation;
- an answer of a device, a file, a capture or a workspace archive that executes code, writes outside its folder, exhausts
  the computer, or forges a document, a log or a report;
- an external program started with arguments that the operator did not choose, or found in an unsafe folder;
- a secret written in the database, a log, a report or an export;
- data of the inventory sent to another computer;
- a package, a dependency or a workflow of this repository that could be replaced or altered.

These are not vulnerabilities of Rux-NetMap:

- the weaknesses that it finds on your network, and those of Nmap, Npcap, Wireshark or iPerf3, which belong to their authors;
- what a person who already controls your session can do, such as reading the workspaces of this account;
- the warning of Windows about programs without signature: see [docs/INSTALLATION.md](docs/INSTALLATION.md);
- a wrong identification or a missing device: open an ordinary issue.

[docs/SECURITY_MODEL.md](docs/SECURITY_MODEL.md) describes the protections and their limits.

<h2 align="center">Use // Your Responsibility</h2>

Only scan networks that you own or that you are authorised to test in writing. The program asks for this confirmation, but
it cannot verify it.
