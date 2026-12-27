<h1 align="center">Changelog // What Changed in Each Version</h1>

<h2 align="center">2.0.0 // Unreleased</h2>

The sources were written again. Version 2 keeps the idea and the identity of RUX, its registry of hardware addresses and
its native functions of Windows. Everything else is new, so this is not an update of version 1 but another program: its
files, its data, its commands and its language are different. The present number is 2.0.0rc1, a preview.

### Added

- **Linux**, besides Windows, and a **command line** with the functions of the interface, JSON documents and stable exit
  codes.
- **Workspaces.** Each network or customer has its own database, with backups, exports and restoration.
- **Perimeter, plan and confirmation.** Nothing outside the declared networks is contacted. The exact addresses and methods
  are displayed before a scan, and each destination is checked again before each request. Networks behind a router and the
  neighbours of an IPv6 subnet can be scanned.
- **Seven scan profiles**, from a passive inventory to a configuration audit. Nmap is used when it is installed, with
  reviewed scripts only.
- **More sources**: IPv6 Neighbor Discovery, mDNS, SSDP, NetBIOS, TLS, SSH and HTTP.
- **A lasting inventory.** Each value keeps its source, its method, its date and its confidence. A device is recognised when
  its address changes, and a contradiction is displayed instead of hidden.
- **Maps** of the segments and of the known links, a **timeline**, and the **comparison** of two dates or two files.
- **Defensive audit**: findings with their evidence, policies, end of support dates, and public vulnerability data kept on
  the computer.
- **Diagnostics** that start from a symptom, analysis of capture files, and an optional monitoring.
- **Reports** in HTML, PDF, Markdown, JSON and CSV. **Imports** from Nmap, NetBox, CSV and RUX 1.x. **Exports** for NetBox,
  spreadsheets, wikis and graph software.
- **Packages**: an installer for one user, portable archives for Windows and Linux, a Python wheel, SHA-256 sums, an
  inventory of the components and the provenance of each build.

### Changed

- The code and its messages are written in English, and French is a translation. Version 1 was in French only.
- The map draws the segments and their relations. In version 1 it was a grid with one box per address.
- The limits are wider: 4096 addresses by default and 65 536 at most, instead of 256, with a limit of packets per second.
- Two TCP ports were tested. The list now depends on the profile.
- The JSON and CSV exports have another structure. The files of version 1 can be imported.
- Qt 6.12.1 replaces Qt 6.10.3, whose support has ended.

### Corrected

- On Windows, a local network was refused when the system described its next hop with an empty address. This correction was
  written after version 1.1.0 and never published.

### Removed and Renamed

| Version 1 | Version 2 |
|---|---|
| `RUX.exe`, a single file | `Rux-NetMap.exe` and `ruxnetmap.exe`, in one folder with their libraries |
| `RUX.exe --self-test` | `ruxnetmap doctor` |
| Python project `rux-lan-inventory`, command `rux` | Project `rux-netmap`, commands `rux-netmap` and `ruxnetmap` |
| Modules `agents`, `core`, `data`, `gui`, `skills` | Package `ruxnetmap` |
| `%LOCALAPPDATA%\RUX\inventory.sqlite3` | One folder per workspace. The old file is neither changed nor used, and can be imported |
| `%LOCALAPPDATA%\RUX\rux.log` | `%LOCALAPPDATA%\RUX\logs\rux.log` |

The single file was abandoned because it extracts its libraries at each start, because antivirus programs distrust it, and
because the licence of Qt asks that its libraries can be replaced.

### Known Limits

- The packages of Windows are not signed: see [docs/PACKAGING.md](docs/PACKAGING.md).
- This version was developed on Linux. The Windows part must be tried on a real computer before the publication.

<h2 align="center">1.1.0 // 25 November 2026</h2>

- Map of the addresses of the scanned range, with the details of the selected device.
- Documentation of the download for Windows.

<h2 align="center">1.0.0 // 24 November 2026</h2>

First version, for Windows: discovery of one local IPv4 network of 256 addresses at most with ARP and ICMP, names, makers,
ports 80 and 443, memory of the first and last dates, exports in CSV and JSON.
