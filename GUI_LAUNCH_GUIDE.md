# GUI LAUNCH GUIDE — BugBounty-Hunter Operator Console (Windows)

**The verified launch path, in one command.** Read this once; afterwards the
console is one double-click or one line of PowerShell away.

---

## Why `bbh gui` failed before (and still does)

The repository is **not packaged as an installed distribution** — there is no
`pyproject.toml`, `setup.py` or `setup.cfg`, and no console script is
registered anywhere on this machine. In this environment:

```powershell
bbh gui        # → 'bbh' is not recognized as a command  (the failure the operator saw)
```

Two separate facts, both diagnosed on 2026-10-27 in this repository:

1. **No `bbh` command exists.** The application's entry point is the Python
   module `bugbounty` (`bugbounty/__main__.py` → `bugbounty.cli.main`), so the
   supported invocation is `python -m bugbounty gui`.
2. **`python -m bugbounty` only resolves from the repository root** (the CWD is
   what puts the package on `sys.path`). From any subdirectory it fails with
   `No module named bugbounty`.

The launcher below fixes both: it resolves the project root from its own
location and **delegates to the application's own entry point** — it is not a
second server.

---

## Prerequisites

| Requirement | What this environment has | How to check |
|---|---|---|
| Python 3.10+ (3.14 verified) | `python` on PATH → 3.14.7 | `python --version` |
| The repository, anywhere on disk | `<project-root>` | the folder contains `bugbounty/` and `config/` |
| Dependencies | none to install for the GUI: the console is stdlib + the project's own code | see below if advised otherwise |
| A browser (any modern one) | present on this machine | — |

No installation step is required for the GUI itself. If you maintain a virtual
environment for this project, put it in `.venv\` — the launcher prefers it
automatically and never overrides it.

---

## The canonical launch command (Windows PowerShell)

From the project directory:

```powershell
powershell -ExecutionPolicy Bypass -File .\gui.ps1
```

or, to open the console yourself in a browser, without auto-opening one:

```powershell
.\gui.ps1 --no-browser
```

Common variants (all arguments are passed straight through to the application):

```powershell
.\gui.ps1 --port 8080                 # a specific port (default 7431)
.\gui.ps1 --no-browser --port 8080    # headless-style start, you open the URL
.\gui.ps1 --data-dir D:\bbh\evidence  # a different persisted data directory
.\gui.ps1 --check                     # run the startup security checks and exit
```

Double-click equivalent: **`gui.cmd`** (the same delegation for `cmd.exe`).

---

## What you will see

```
project root : <project-root>
interpreter  : python (PATH)
data dir     : <project-root>\data
GUI URL      : http://127.0.0.1:7431/  (override with --port)
studio route : http://127.0.0.1:7431/#/studio  (Operations -> Campaign Studio)

BugBounty-Hunter operator GUI 5.14.0
listening on http://127.0.0.1:7431 (loopback only)
static bundle: ...\bugbounty\gui\static
data dir:      ...\data
security check: no network client or subprocess import in bugbounty/gui (0 violations)
```

- **GUI URL:** http://127.0.0.1:7431/ (loopback only; any other bind host is refused)
- **Campaign Studio:** http://127.0.0.1:7431/#/studio — sidebar **Operations → Campaign Studio**
- **Data directory:** `config/settings.json` → `data_dir` (`data` by default), resolved to an absolute path at startup. The launcher prints it. Nothing silently falls back to a different tree.
- **Stop the server:** `Ctrl+C` in the PowerShell window, or close the window.

---

## The Operator Console — the screen to keep open

```
http://127.0.0.1:7431/#/console     (sidebar Overview → "Operator Console")
```

One page, all from durable state: the services with their true states and
prerequisites, the durable task queue with its retry and repair counters, the
bots as the journal recorded them, the recent events, the pending operator
requests grouped by what they are, the recovery and repair history, the
prepared campaigns, and the controls table marking the one target-facing
control. It polls every 5 seconds and never invents activity.

The operational lifecycle demo (offline, isolated, no target request) is
reproducible with:

```powershell
python tools\operator_lifecycle_demo.py
```

## The Campaign Studio route

The Campaign Studio is the operator workflow page (report:
`PRODUCTIZATION_REPORT_2026-10-27.md`):

1. Pick a program from the persisted records.
2. Read its **current published scope** (HackerOne's public scope API — the program authority, never a target).
3. Pick a selectable asset and a registered capability; the inputs its contract requires are fields.
4. Prepare a fresh campaign root with its dossier, scope evidence and stage record.
5. Review the one consolidated operation proposal.
6. Supply the two references only you can record; the envelope is issued **from them**.
7. Give the fingerprint-bound final approval.
8. Execute — the only step that can issue a target request.

A selected preparation survives a refresh and a restart; its URL is
`#/studio/<programId>/<slug>`.

---

## Common startup errors, and what they mean

| Symptom | Cause | Fix |
|---|---|---|
| `'bbh' is not recognized…` | the distribution is not installed — there is no console script | use `gui.ps1` / `gui.cmd`, or `python -m bugbounty gui` from the repository root |
| `No module named bugbounty` | the command was run from a subdirectory | run from the repository root, or use `gui.ps1` (it resolves the root itself) |
| The launcher prints `ERROR: this interpreter cannot import the BugBounty-Hunter package` | the chosen interpreter cannot see the repository | use the repository-root launcher, or create `.venv\` with an interpreter that can (the launcher prefers it automatically) |
| `gunicon … address already in use` / `OSError: [WinError 10048]` | the port is taken | `.\gui.ps1 --port 8080` |
| The scope section says "could not be read" | HackerOne's public API was unreachable at that moment | retry with **Read current published scope**; preparation stays blocked rather than falling back to the stale local copy |
| The studio page shows no programs | the data directory in use has no `programs/` records | launch with `--data-dir` pointing at the tree that holds them (the launcher prints which tree it uses) |

---

## What the launch never does

- It sends no request toward any bug-bounty target. The one outbound read the
  console performs is the program-authority scope lookup, and only when you
  click it.
- It issues no authorization and mints no envelope. The two references and the
  final approval are the operator's; the GUI's `issue_operation` refuses
  without them, and execution before the final approval is refused with
  `requests_made: 0`.
- It starts no model-provider call: model advisory is disabled by default.
