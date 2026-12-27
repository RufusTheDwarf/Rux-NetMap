<h1 align="center">Security Model // Protecting the Network and Its Operator</h1>

Rux-NetMap observes networks that belong to its operator, or for which they have a permission. This page describes the risks
taken into account and how the program answers them.

<h2 align="center">Principles // Local, Explicit, Reversible</h2>

- **Local first.** No account, no telemetry, no automatic connection to a remote service. The inventory never leaves the
  computer without an export made by the operator.
- **Nothing active without a decision.** No scan starts with the program. Monitoring and data updates are disabled until you
  enable them.
- **Observation only.** The program changes no firewall, no device and no setting of the computer.
- **No offensive function.** No exploitation, no password guessing, no default community string, no evasion of a protection.

<h2 align="center">Before a Packet // Four Barriers</h2>

```mermaid
flowchart LR
  request[Request] --> scope{Perimeter}
  scope -- one address outside --> refused[Refused]
  scope --> plan[Frozen plan]
  plan --> consent{Confirmation}
  consent -- used or refused --> refused
  consent --> guard{Guard, before each destination}
  guard -- interface or route changed --> stopped[Stopped]
  guard --> packet[Packet]
```

1. **Perimeter.** Each workspace declares its networks and exclusions. A public network needs an acknowledgement. One address
   outside refuses the whole plan. A DNS name is resolved first, and its addresses are checked like the others.
2. **Plan.** Addresses, methods, ports, scripts, rate and time limit are fixed and displayed.
3. **Confirmation.** It is valid for one plan and one execution. Methods that can disturb equipment need a second one. If the
   perimeter changes between the confirmation and the start, the plan is refused.
4. **Guard.** Before each destination, it verifies that the address belongs to the plan, that the interface still has the
   same configuration, and that the route has not been diverted, for example by a VPN.

A new subnet discovered during a scan is reported. It is never added or scanned by itself.

<h2 align="center">Untrusted Data // Everything a Device Says</h2>

A device controls its name, its banners, its certificate and its web page. It can try to attack the program that reads them.

| Risk | Answer |
|---|---|
| Hostile XML (entities, external references, enormous documents) | Streaming parser that refuses them, with limits on size, depth, nodes and text |
| Malformed packets and certificates | Small parsers that check each length, tested with truncated and random input |
| Control characters, terminal sequences, reversed text | Removed before storage |
| Code in a name displayed by a report or a window | HTML is escaped, and the interface displays plain text only |
| Formulas in a CSV file | Cells that start like a formula are neutralised |
| Compressed files that expand without end | Limit on the expanded size |
| Redirections and remote addresses announced by a device | Never followed. A UPnP description is read only on the device itself |
| Arguments of an external program | List of arguments, absolute path, no shell, reduced environment |

<h2 align="center">Rights // As Few as Possible</h2>

The interface runs as a normal user. Functions that need more rights are listed by `ruxnetmap doctor`, with their consequence
when they are missing. On Linux, a capability on one program is enough, and only if you want it. Rux-NetMap never asks to
run its whole interface as administrator, and never disables a firewall or an antivirus.

<h2 align="center">Data // What Is Stored</h2>

| Data | Place |
|---|---|
| Observations, inventory, findings, history | One SQLite database per workspace, in your user folder |
| SNMP credentials | Credential store of the system, or memory for one session. Never in the database, a log or an export |
| Captures | Only when you start or import one, with a retention that you choose |
| Public vulnerability data | One separate database that contains nothing about your network |

The folder is readable by your account only. The databases are not encrypted: use the encryption of the disk to protect a
computer that can be lost. A report can be made anonymous before it is shared.

<h2 align="center">Network Use of the Program Itself // Complete List</h2>

| Destination | When | Content |
|---|---|---|
| Addresses of the plan | During a confirmed scan or diagnostic | The probes described in [DISCOVERY.md](DISCOVERY.md) |
| Private DNS servers of the computer | Same | Names and addresses of the plan |
| Publishers of vulnerability data | When you ask, or on the schedule that you enabled | Download of complete public files. No product, version or address of your inventory is sent |

Public DNS servers are never asked about private addresses.

<h2 align="center">Reporting a Problem // Private First</h2>

A vulnerability in Rux-NetMap should be reported through the private security advisories of the GitHub repository. See
[SECURITY.md](../SECURITY.md).
