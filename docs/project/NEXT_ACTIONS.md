<h1 align="center">Next Actions // Where the Work Stopped and What Remains</h1>

<h2 align="center">State // 27 December 2026</h2>

The work was stopped before its end, on request. This is a snapshot, not a release.

- **Interrupted during their last corrections, and not reviewed since**: `cli/`, `reporting/`, `capture/`, `discovery/`, `diagnostics/`,
  `vuln/`, `audit/`, `net/` and `scanners/`.
- **Tests on Linux**: the only failures concern `docs/CLI.md`, which does not follow the last commands, and the missing page on performance.
- **Windows**: never run there. The Windows version of Python ran the program under Wine 9, and a scan of the laboratory found 12 devices,
  with three functions that Wine lacks replaced for the trial. 26 tests fail in these conditions, some because of Wine, others because
  they expect the paths, the fonts or the credential store of Linux.
- **French**: only the interface is translated.

To finish, in this order: review the interrupted corrections, describe the last commands in `docs/CLI.md`, write the page on performance with
`scripts/benchmark.py 10 100 1000 10000`, read targets from a file in the command line (`engine.prepare.read_targets`), translate the texts
listed by `scripts/update_texts.py` with the vocabulary of [FRENCH.md](FRENCH.md), correct the tests that fail with Windows, then review the
whole code, run the laboratory and make the packages.

<h2 align="center">Owner // Decisions and Actions Nobody Else Can Do</h2>

1. **Commit with your signature.** The snapshot was signed with the key of the session that made it, because it has no access to yours.
   Create a branch from `a63e30e`, restore the files of this one, and commit them with `git commit -S`.
2. **Run the program on Windows 11.** Start with `ruxnetmap doctor`, then a Quick Discovery of a network that you administer, a map, a
   report and a diagnostic. The Windows functions are covered by tests with the real structures of the system, but were never run there.
3. **Run the workflows** `tests.yml`, `linux.yml` and `windows.yml` on GitHub. They have never run.
4. **Choose the icon.** Six proposals are in [assets](../../assets/README.md), with the recommendation "nodes". The icon of version 1
   stays in use until you choose.
5. **Open pull request 3 or close it.** Its two commits are the base of this work, so they are included.
6. **Publish.** Description, topics, homepage and social picture of the repository, then the release and the website.

<h2 align="center">Next Developer // Work That Would Help Most</h2>

| Subject | Why | Where to begin |
|---|---|---|
| Try SNMP on real switches of several makers | Only the agent of the laboratory was read | `discovery/mib/`, [DISCOVERY.md](../DISCOVERY.md) |
| Load the exported files in a real NetBox | The format follows its documentation, and was never loaded | `interop/netbox_files.py` |
| Update the registry of hardware addresses | The file of 13 March 2026 lacks recent prefixes | `scripts/update_support.py` |
| Raw frames on Windows | Duplicate addresses are only seen indirectly without Npcap | `net/windows.py` |
| ARM64 and macOS | Not supported because never tested | `net/base.py` |

<h2 align="center">Resume // First Commands</h2>

```bash
python -m venv .venv && .venv/bin/pip install -e ".[all,dev]"
```

```bash
.venv/bin/ruff check . && .venv/bin/mypy && .venv/bin/python -m pytest -n 4
```

```bash
.venv/bin/rux-netmap
```

Then read [ARCHITECTURE.md](../ARCHITECTURE.md).
