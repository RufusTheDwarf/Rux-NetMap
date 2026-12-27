<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/header/header-light.svg" />
    <img src="assets/header/header.svg" width="100%" alt="Rux-NetMap, Network Engineering Workstation" />
  </picture>
</p>

<h1 align="center">Rux-NetMap // Network Engineering Workstation</h1>

<p align="center">
  <a href="https://github.com/RufusTheDwarf/Rux-NetMap/releases"><img alt="Published release" src="https://img.shields.io/github/v/release/RufusTheDwarf/Rux-NetMap?label=release&amp;color=14675e&amp;style=flat" /></a>
  <a href="https://github.com/RufusTheDwarf/Rux-NetMap/actions/workflows/tests.yml"><img alt="Tests" src="https://github.com/RufusTheDwarf/Rux-NetMap/actions/workflows/tests.yml/badge.svg?branch=main" /></a>
  <img alt="Python 3.11 to 3.14" src="https://img.shields.io/badge/python-3.11%20to%203.14-315163?style=flat" />
  <img alt="Windows and Linux" src="https://img.shields.io/badge/system-Windows%20%7C%20Linux-315163?style=flat" />
  <a href="LICENSE"><img alt="MIT licence" src="https://img.shields.io/badge/licence-MIT-315163?style=flat" /></a>
</p>

Rux-NetMap discovers the devices of a network, identifies them, draws how they are connected, and keeps their history. It
verifies the security settings that can be seen from the network, helps to find the cause of a failure, and writes reports. It
runs on your computer, without account, cloud or telemetry, in a window or in a terminal, in English and in French.

It is made for the people who are responsible for a network: a homelab, a small company, a school, a workshop, a customer.

> **Version 2 is in preparation.** The sources of this branch are version 2.0.0rc1. The published release is still 1.1.0, an
> older and much smaller program for Windows. See the [changelog](CHANGELOG.md).

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/topology-light.png" />
    <img src="docs/images/topology-dark.png" width="100%" alt="The Cables view: a core switch, two access switches and their devices. Solid lines are confirmed links, dashed lines are deduced ones. Eleven devices are listed as physical position unknown." />
  </picture>
</p>
<p align="center"><sub>The real interface with the demonstration network. None of these devices exists.</sub></p>

<h2 align="center">Functions // What It Does</h2>

| Function | Content |
|---|---|
| **Discovery** | ARP, IPv6 Neighbor Discovery, ICMP, DNS, mDNS, SSDP, NetBIOS, SNMPv3, traceroute, and Nmap when it is installed. Seven profiles, from a passive reading to a configuration audit |
| **Identification** | Vendor, model, system and type, each one with its source, its date and its confidence. 22 types from readable rules |
| **Inventory** | One sheet per device that survives a change of address. Notes, tags, owners, corrections by hand |
| **Topology** | Physical links, segments and routes, from LLDP, CDP, forwarding tables and your declarations. SVG, PNG and GraphML exports |
| **Security** | Cleartext protocols, certificates, old versions, exposed services, end of support, your own policies. Published vulnerabilities compared offline |
| **Diagnostics** | Eleven symptoms with their sequence of checks, single measurements, throughput with iPerf3, optional monitoring |
| **Traffic** | Analysis of captures: conversations, delays, retransmissions, DNS, DHCP, neighbours. Headers only, never the content |
| **History** | Timeline and comparison of two moments, or of two files |
| **Reports** | HTML, PDF, Markdown, JSON and CSV, complete or anonymous |
| **Files** | Imports from Nmap, NetBox, CSV, JSON, captures and `snmpwalk`. Exports for NetBox, Graphviz, Gephi and spreadsheets |

<h2 align="center">Honesty // It Says How It Knows</h2>

Many tools show a guess like a fact. Here, every value answers the question "how do you know?".

- A link is **confirmed**, **inferred** or **declared by you**, with a different line. A device whose cable is unknown is listed as
  such, never attached to a switch for the beauty of the drawing.
- A value is confirmed, of high confidence, probable, of low confidence, unknown or **conflicting**. The claims that lost stay
  visible.
- No device type is ever decided from one open port. No vulnerability is declared from a version alone.
- A device that does not answer is "not observed". It is not deleted, and it is not "offline" if nobody asked it.

<h2 align="center">Safety // Nothing Leaves Without You</h2>

1. You declare the networks that you are allowed to contact. Everything else is refused.
2. Each scan shows its exact plan first: addresses, methods, traffic, risks, and the command given to Nmap.
3. Your confirmation is valid for this plan, once. Each destination is checked again before each request.

There is no exploitation, no password guessing, no default community string and no evasion. A new network is reported, never
scanned by itself. The complete list of what the program sends, and to whom, is in the
[security model](docs/SECURITY_MODEL.md).

<h2 align="center">Installation // From the Sources</h2>

Until version 2 is published, install it from this repository. Python 3.11 or later is needed.

```bash
git clone https://github.com/RufusTheDwarf/Rux-NetMap.git
cd Rux-NetMap
python -m venv .venv
.venv/bin/pip install ".[all]"
.venv/bin/rux-netmap
```

On Windows the programs are in `.venv\Scripts`. The command line alone needs no dependency: `pip install .` is enough on a
server. [INSTALLATION.md](docs/INSTALLATION.md) describes the packages, their verification and the optional programs.

Nmap and Npcap are never delivered nor downloaded, because of their licences. Rux-NetMap uses the version that you installed,
and works without it.

<h2 align="center">First Steps // Window or Terminal</h2>

In the window, choose **Look at a demonstration** to discover the program without a network, or **New workspace** for yours.

```bash
ruxnetmap doctor
```

```bash
ruxnetmap workspace create Office --scope 192.168.1.0/24
```

```bash
ruxnetmap discover --profile standard
```

```bash
ruxnetmap findings
```

```bash
ruxnetmap report audit.html
```

Every command accepts `--json` for scripts, and has a stable exit code. The [command line guide](docs/CLI.md) and the
[user guide](docs/USER_GUIDE.md) show the rest.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="docs/images/dashboard-light.png" />
    <img src="docs/images/dashboard-dark.png" width="100%" alt="The dashboard: devices observed, open services, findings, recent changes, certificates to renew, perimeter tested, then charts and lists." />
  </picture>
</p>

<h2 align="center">Architecture // One Engine, Two Front Ends</h2>

```mermaid
flowchart LR
  you([You]) --> scope[Perimeter and plan] --> guard[Guard]
  guard --> probes[Native probes, Nmap, SNMP]
  files[Imports and captures] --> runs
  probes --> runs[(Observations, never modified)]
  runs --> correlation[Identity and correlation] --> inventory[(Inventory)]
  inventory --> audit[Audit and vulnerabilities]
  inventory --> map[Topology]
  inventory & audit & map --> front[Window, command line, reports]
```

The engine and the command line only use the standard library of Python. The interface uses Qt. Each workspace is one SQLite
database, so two customers never share a file. See [ARCHITECTURE.md](docs/ARCHITECTURE.md).

<h2 align="center">Compatibility // What Was Really Tested</h2>

| System | State |
|---|---|
| Linux x86_64 | Developed and tested, with real packets in an isolated laboratory |
| Windows 11 x64 | Native functions written and covered by unit tests. Not yet run on a real computer in version 2 |
| macOS, ARM64 | Not supported |

Other limits are gathered in [LIMITATIONS.md](docs/LIMITATIONS.md). Read them before you rely on a result.

<h2 align="center">Documentation // Where to Read More</h2>

| Subject | Pages |
|---|---|
| Use | [User guide](docs/USER_GUIDE.md), [command line](docs/CLI.md), [troubleshooting](docs/TROUBLESHOOTING.md), [installation](docs/INSTALLATION.md) |
| Understand | [Discovery](docs/DISCOVERY.md), [fingerprinting](docs/FINGERPRINTING.md), [topology](docs/TOPOLOGY.md), [vulnerabilities](docs/VULNERABILITY_CORRELATION.md), [sources](docs/SOURCES.md) |
| Trust | [Security model](docs/SECURITY_MODEL.md), [limitations](docs/LIMITATIONS.md), [performance](docs/PERFORMANCE.md) |
| Develop | [Architecture](docs/ARCHITECTURE.md), [test lab](docs/TEST_LAB.md), [packaging](docs/PACKAGING.md), [decisions](docs/project/DECISIONS.md) |
| [Project plan](docs/project/MASTER_PLAN.md) | What is done, what was interrupted and what remains |

<h2 align="center">Test Lab // Practise Without Risk</h2>

The repository contains a complete simulated company: fourteen devices, three segments, a firewall and prepared problems. It
runs in one container without any network access.

```bash
docker compose -f lab/compose.yaml run --rm lab
```

[TEST_LAB.md](docs/TEST_LAB.md) describes it. The tests of the project use the same laboratory.

<h2 align="center">Roadmap // What Comes Next</h2>

- Validation on real Windows computers, then the publication of version 2.
- More switches and routers verified with their real tables.
- Signed packages for Windows.

<h2 align="center">Contributing // Reports and Changes</h2>

A device that is badly identified is a useful report: give what the **Sources** section shows, without your real names and
addresses. Read [CONTRIBUTING.md](CONTRIBUTING.md) before a change, and [SECURITY.md](SECURITY.md) to report a vulnerability in
private.

<h2 align="center">Licence // MIT</h2>

Rux-NetMap is written by **Onlyrutsuu** and distributed under the [MIT licence](LICENSE). The components delivered with it keep
their own licences, listed in the [third party notices](THIRD_PARTY_NOTICES.md). Thank you to the authors of Nmap, Wireshark,
Qt, Python, SQLite and B612, and to the people who maintain the public registries and vulnerability data.

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: light)" srcset="assets/header/footer-light.svg" />
    <img src="assets/header/footer.svg" width="100%" alt="Rux-NetMap by Onlyrutsuu" />
  </picture>
</p>
