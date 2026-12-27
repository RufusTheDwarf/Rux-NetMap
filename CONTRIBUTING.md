<h1 align="center">Contributing // Rules of the Code Base</h1>

<h2 align="center">Setup // From a Clone to a Green Run</h2>

```bash
python -m venv .venv
.venv/bin/pip install -e ".[all,dev]"
```

```bash
.venv/bin/ruff check src tests lab scripts
```

```bash
.venv/bin/mypy
```

```bash
.venv/bin/python -m pytest -n 4
```

On Windows the programs are in `.venv\Scripts`. The three checks must pass before a change is proposed. The tests never
contact a real network: they use an in-memory adapter (`tests/fakes.py`), the loopback address, or the isolated
laboratory of `lab/`.

<h2 align="center">Code // Style</h2>

- Python 3.11 or later, `from __future__ import annotations`, lines of 116 characters at most, checked by ruff and mypy.
- The engine and the command line depend on the standard library only. PySide6, pysnmp and keyring stay optional: import
  them where they are used, and say which extra is missing when they are absent.
- Each module starts with a sentence that says what it does. Other docstrings and comments explain what the code cannot
  say: a reason, a standard, a limit. No comment repeats the code.
- Prefer a function to a class, and a dataclass with slots to a dictionary, when the content is known.
- No placeholder, no `TODO`, no dead option. A feature that is not finished is not reachable.
- Correct the cause of an error. Never silence an exception without saying why it is harmless.

<h2 align="center">Truth // What the Software May Say</h2>

- Every datum keeps its source, its method, its date and its score. A guess is shown as a guess.
- A closed door is not an absence: "not observed", "unreachable", "removed" and "decommissioned" are different states.
- An open port is never a vulnerability by itself, and no device type is ever decided from one port.
- A limit that was reached (size, time, number) is always reported to the operator.

<h2 align="center">Safety // Never Negotiable</h2>

- No packet leaves without a plan accepted by the operator and a check by the guard. A new subnet is reported, never
  scanned by itself.
- No exploitation, no password guessing, no default community string, no evasion.
- External programs are started with a list of arguments, through `core.process.run_tool`, never through a shell.
- Everything that comes from a device, a file or a program is untrusted: clean the text (`core.text.clean`), bound the
  size, parse XML with `core.safexml`, never evaluate it.
- Secrets go to the credential store of the system or stay in memory. They never reach SQLite, a log or an export.
- Nothing about the inventory is sent to a third party. Downloads of public data are explicit.

<h2 align="center">Texts // One Language in the Code</h2>

The code and its messages are written in simple English. The English text is the key of the translation
(`src/ruxnetmap/locale/fr.json`), so it must be a literal, and its values are inserted by name:

```python
_("{ip} does not answer.", ip=ip)                    # displayed now
Message.of("{ip} does not answer.", ip=ip)           # stored or raised, translated when it is displayed
plural(count, "{count} device", "{count} devices")   # the right form for a number
```

- Sentence case, active voice, a full stop at the end of sentences. No emoji, no em or en dash, no exclamation mark.
- A message says what happened and what to do. It never blames the user.
- `RuxError` and its subclasses carry a message meant for the operator. Other exceptions are defects.

<h2 align="center">Tests // Proof</h2>

- A test has a name that states a behaviour, and fails when this behaviour is broken.
- A corrected defect comes with the test that would have caught it.
- Parsers are tested with valid, truncated, contradictory and hostile input.
- Fixtures are synthetic. No capture, scan result or name of a real network enters the repository.

<h2 align="center">Commits // History</h2>

Atomic commits, messages in English, imperative mood, signed by their author. No commit is made by a tool in the name of
somebody else.
