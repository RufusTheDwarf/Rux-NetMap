<h1 align="center">Task Register // Every Task and Its Proof</h1>

The paths are relative to `src/ruxnetmap`, the tests to `tests`. A task is done when its tests pass and when it was tried through the
program itself. [NEXT_ACTIONS.md](NEXT_ACTIONS.md) tells where the work stopped.

<h2 align="center">Foundations // Priority 0</h2>

| Id | Objective | State | Files | Needs | Tests | Result and blockers |
|---|---|---|---|---|---|---|
| F1 | Audit of version 1, choice of the structure | Done | [DECISIONS.md](DECISIONS.md) | | | Version 1 read, its results can be imported |
| F2 | Values with source, method, date, score and level | Done | `core/model.py`, `core/evidence.py` | F1 | `test_core.py` | |
| F3 | Perimeter, plan, agreement, guard | Done | `scope/`, `core/tasks.py` | F2 | `test_scope.py`, `test_engine.py` | One address outside refuses the plan |
| F4 | Storage, migrations, backups, isolation | Done | `storage/` | F2 | `test_storage.py` | One SQLite file per workspace |
| F5 | Access to the network of Windows and Linux | Done | `net/` | F3 | `test_windows.py`, `test_discovery.py` | Windows tested through structures and simulated functions, never on a Windows computer |
| F6 | Native discovery | Works, last corrections interrupted | `discovery/` | F3, F5 | `test_discovery.py`, `test_lab.py` | Tried in the laboratory |
| F7 | Nmap | Works, last corrections interrupted | `scanners/`, `core/safexml.py`, `core/process.py` | F3 | `test_nmap.py`, `test_lab.py` | Nmap 7.94 and 7.80 output read, several versions of the format accepted |
| F8 | Identification, classification, duplicates | Done | `intel/` | F2, F6 | `test_intel.py`, `test_unverified.py`, `test_order.py` | 22 types, readable rules in TOML |
| F9 | Topology | Done | `topology/` | F8 | `test_topology.py` | Confirmed, inferred, declared |
| F10 | Interface | Done | `ui/`, `brand.py` | F4, F8 | `test_gui.py` | Tried on Linux with a virtual display |
| F11 | Search language | Done | `core/query.py` | F8 | `test_query.py` | Closed list of fields, nothing is evaluated |

<h2 align="center">Professional Functions // Priority 1</h2>

| Id | Objective | State | Files | Needs | Tests | Result and blockers |
|---|---|---|---|---|---|---|
| P1 | Diagnostics and assistant | Works, last corrections interrupted | `diagnostics/` | F6 | `test_diagnostics.py` | Eleven symptoms, facts apart from hypotheses |
| P2 | Audit rules, policies, treatment of findings | Works, last corrections interrupted | `audit/`, `storage/findings.py` | F8 | `test_audit.py` | 43 rules, seven states |
| P3 | Vulnerability data and correlation | Works, last corrections interrupted | `vuln/` | F8 | `test_vuln.py` | Real data of NVD, CISA, FIRST and OSV imported once, 517 MB |
| P4 | History, comparison, timeline | Done | `history/` | F4, F8 | `test_history.py` | |
| P5 | Reports | Works, last corrections interrupted | `reporting/` | F9, P2, P3, P4 | `test_reporting.py` | PDF written without external program |
| P6 | Command line | Works, last corrections interrupted | `cli/` | all | `test_cli.py` | Same plan and same rules as the interface |
| P7 | Workspaces, anonymous copies | Done | `storage/workspace.py`, `reporting/privacy.py` | F4 | `test_storage.py`, `test_reporting.py` | |

<h2 align="center">Extensions // Priority 2</h2>

| Id | Objective | State | Files | Needs | Tests | Result and blockers |
|---|---|---|---|---|---|---|
| E1 | SNMPv3, LLDP, CDP, forwarding tables, protected accounts | Works, last corrections interrupted | `discovery/snmp.py`, `discovery/mib/`, `core/secrets.py` | F6 | `test_snmp.py`, `test_secrets.py` | Tried with the agent of the laboratory, no real switch available |
| E2 | Capture files and controlled recording | Works, last corrections interrupted | `capture/` | F3 | `test_capture.py` | Compared with TShark |
| E3 | Throughput with iPerf3 | Done | `diagnostics/throughput.py` | F3 | `test_throughput.py` | Tried in the laboratory |
| E4 | Light monitoring | Done | `monitoring/` | P1 | `test_monitoring.py` | Opt-in, with maintenance periods |
| E5 | Imports and exports | Done | `interop/` | F8 | `test_interop.py` | NetBox files never loaded in a real NetBox |

<h2 align="center">Distribution // Priority 3</h2>

| Id | Objective | State | Files | Needs | Tests | Result and blockers |
|---|---|---|---|---|---|---|
| D1 | Laboratory | Done | `lab/` | F6 | `test_lab.py` | 14 synthetic devices, 3 segments, without root on the host when Docker is used |
| D2 | Demonstration without network | Done | `engine/demo.py`, `data/demo.toml` | F8 | `test_demo.py` | 37 invented devices |
| D3 | Performance | Page to write | `scripts/benchmark.py` | F8, F10 | | Measured up to 10 000 devices |
| D4 | Packages for Linux | Done | `scripts/package.py`, `packaging/linux/` | all | `test_packaging.py` | Needs glibc 2.38 or later |
| D5 | Packages for Windows | To verify | `scripts/package.py`, `packaging/windows/`, `.github/workflows/windows.yml` | all | `test_packaging.py` | **Blocked here**: needs Windows. The workflow has never run |
| D6 | Icons and headers | Choice to make | `assets/` | | `test_assets.py` | Six proposals. The icon in use has not been replaced |
| D7 | Documentation | One page is missing | `docs/`, `README.md` | all | `test_docs.py` | |
| D8 | Website | Done | `website/` | D2, D7 | `test_docs.py` | Not published |
| D9 | Translation into French | Interface only | `locale/fr.json` | all | to write | Vocabulary in [FRENCH.md](FRENCH.md) |
| D10 | Commits, pull request, release | Waiting for the owner | [NEXT_ACTIONS.md](NEXT_ACTIONS.md) | all | | **Blocked here**: only the owner can sign |
