<h1 align="center">Architecture // How Rux-NetMap Is Built</h1>

Rux-NetMap is one engine with two front ends. The engine observes, stores, correlates and evaluates. The command line and
the graphical interface only ask questions and display answers: neither contains a rule about the network.

<h2 align="center">Data Flow // From a Packet to a Report</h2>

```mermaid
flowchart LR
  subgraph sources [Sources]
    native[Native probes]
    nmap[Nmap]
    snmp[SNMPv3]
    files[Imports and captures]
    operator[Operator]
  end
  native & nmap & snmp & files --> records[Host records and links]
  records --> runs[(Runs, never modified)]
  runs --> correlator[Identity and correlation]
  operator --> inventory
  correlator --> inventory[(Inventory)]
  inventory --> audit[Audit, policies, vulnerabilities]
  audit --> findings[(Findings)]
  inventory --> snapshots[(Snapshots)]
  inventory & findings --> views[Interface, command line, reports, exports]
  snapshots --> comparison[Comparison and timeline] --> views
```

Two kinds of data never mix:

- **Observations** are what one source said at one moment: `HostRecord`, `Fact`, `ServiceFact`, `LinkFact`
  (`core/model.py`). They are stored with their run and never modified.
- **Derived data** is what the correlation concludes: `Device`, `Value`, `Service` (`core/inventory.py`), findings and the
  topology. It can be computed again at any time with `Correlator.rebuild()`. Decisions of the operator are kept apart and
  always win.

<h2 align="center">Packages // Who Does What</h2>

| Package | Role | May import |
|---|---|---|
| `core` | Model, evidence, messages, text hygiene, tasks, processes, search language | standard library |
| `net` | Native network functions of Windows and Linux, wire formats | `core` |
| `scope` | Perimeter, targets, plan, consent, guard | `core`, `net` |
| `discovery` | Native probes: ARP, NDP, ICMP, TCP, DNS, mDNS, SSDP, NetBIOS, TLS, HTTP, SSH, SNMP | `core`, `net`, `scope`, `intel` |
| `scanners` | Nmap: detection, arguments, supervision, XML | `core`, `scope`, `discovery` |
| `intel` | Vendors, operating systems, classification, identity, correlation | `core`, `storage` |
| `storage` | Workspaces, SQLite, runs, inventory, findings, snapshots | `core`, `scope` |
| `topology` | Graph with layers and certainties, layout, SVG, GraphML, DOT | `core`, `storage` |
| `audit` | Rules, checks, policies, support dates | `core`, `intel`, `storage`, `vuln` |
| `vuln` | Local copy of the public data, version matching, assessments | `core`, `storage` |
| `history` | Inventory document, comparison, sentences for changes | `core`, `storage` |
| `diagnostics` | Checks one after the other, symptoms, throughput | `core`, `net`, `scope`, `discovery`, `intel`, `history` |
| `capture` | Reading and analysing captures, live capture | `core`, `net`, `storage` |
| `monitoring` | Opt-in periodic checks and local alerts | `diagnostics` and what it uses, `storage` |
| `interop` | Imports and exports | the engine |
| `reporting` | Audit and diagnostic reports | the engine |
| `engine` | Profiles, execution of a scan, what follows every run | everything above |
| `cli`, `ui` | Front ends | the engine, never each other |

<h2 align="center">A Scan // Step by Step</h2>

1. The operator declares a **scope** in a workspace: networks, exclusions, and an acknowledgement for public addresses.
2. `scope.targets.parse_targets` reads the request, `engine.profiles.recipe` turns a profile into options for this
   computer, and `scope.plan.make_plan` freezes a `ScanPlan`. One target outside the scope refuses the whole plan.
3. The front end displays the plan. The confirmation creates a `Consent`, valid for this plan and one execution.
4. `engine.scan.Scan.run` executes the phases in a worker thread. Each probe asks the `Guard` before each destination: the
   address must belong to the plan and leave by the confirmed interface, which must not have changed.
5. Records are saved during the scan. `engine.digest.digest` then updates the inventory, evaluates the findings and keeps a
   snapshot. A process that dies leaves a run that `engine.scan.recover` closes at the next start.

<h2 align="center">Evidence // Why a Value Is Shown</h2>

A `Fact` has an attribute, a value, a source, a method, a score from 0 to 100 and a date. `core/evidence.py` holds the
scores in one table. `intel/resolve.py` chooses between contradictory claims and keeps them all, so the interface can
answer "how do you know?". Levels are derived from the score: confirmed (100), high (85), probable (55), low (20), and
"conflicting" when two reliable sources disagree.

The type of a device comes from the rules of `intel/rules.toml`. Each rule has a weight and an explanation, and no rule
that relies on an open port alone can decide.

<h2 align="center">Storage // One Database per Workspace</h2>

A workspace is a folder with its own SQLite database: two customers never share a file. Migrations are numbered SQL files
applied in a transaction, with a backup before each one. The vulnerability database is separate, public, and shared.

<h2 align="center">Concurrency // Threads and Cancellation</h2>

`core.tasks.bounded_map` limits the number of simultaneous probes and `RateLimiter` their rate. A `Cancel` object carries
the reason of a stop and the global deadline. The interface runs every long operation in a worker thread and receives
progress through signals. SQLite connections belong to one thread.

<h2 align="center">Front Ends // Same Rules Everywhere</h2>

The command line and the graphical interface build the same plan, ask for the same consent and call the same engine. A
safety rule lives in `scope` or `engine`, never in a front end.
