# BugBounty-Hunter

A scope-driven, authorization-gated bug bounty research platform with deterministic safety controls, evidence admission, and reproducible audit trails.

**Research Preview — not production ready; no real-world vulnerability discovery is claimed.**

> **تخيل أنك صاحب الشركة التي ستدمرها، هناك عائلات ستتضرر وليس فقط الشركة**
>
> *Imagine you are the owner of the company you would destroy; there are families that will be harmed, not just the company.*

This is the project's guiding principle. Read [ETHICS.md](ETHICS.md) before using or contributing to the software.

## What this project is / is not

**It is** an authorized, scope-driven bug bounty research platform:

- The scope model is declarative and fail-closed: a request is authorized only against the program's own published scope, and an unknown or ambiguous scope refuses rather than guesses.
- Execution requires explicit human approval and a campaign-bound authorization envelope that names the exact target, method, capability, request ceiling, and expiry.
- The platform records durable evidence, admits only provenance-bearing observations into research semantics, and produces reproducible audit trails.
- It ships a CLI, a loopback-only Operator Console / Campaign Studio GUI, and an offline acceptance toolchain.

**It is not:**

- an autonomous attack tool,
- a scanning service or a mass-exploitation framework,
- a replacement for reading a program's policy,
- legal advice.

Nothing in this repository is a finding, a candidate, or a claim of a real-world vulnerability. The `data/` and `.scope_evidence/` directories contain only clearly labelled **synthetic fixtures**.

## Safety architecture

The safety properties are enforced in code, not by convention:

- **Fail-closed scope validation** — `scope_validator.py` (`ScopeValidator`) requires a loaded program scope, refuses anything outside it (including unknown or ambiguous shapes), and canonicalizes targets before comparison.
- **Sixteen-gate execution authorization** — `agent/campaign_manager.py` runs sixteen ordered gates before a request can be issued; the first failing gate stops execution. The gates cover integrity, program/scope/target binding, capability registration, approval, envelope binding, expiry, budget, safety policy, replay token, execution route, and the remaining execution preconditions.
- **Approval gate** — `agent/approval_gate.py` and the campaign lifecycle record human approval references bound to the exact operation; a generic "approve" cannot stand in for an exact approval.
- **Authorization envelopes with capability-bound ceilings** — `agent/campaign_authorization_envelope.py` issues and validates campaign envelopes; `agent/authorized_operation_capabilities.py` is the capability registry that fixes each capability's operation class, allowed methods, maximum request count, credential policy, redirect policy, evidence contract, and prohibitions.
- **Bounded controlled execution** — `agent/controlled_execution.py` and `agent/live_validation.py` execute one authorized request at a time through the frozen Phase 31 runner, with no retry/redirect expansion and a one-shot request budget.
- **No redirect following** — the HTTP adapters (`agent/http_get_evidence_adapter.py`, `agent/http_mutation_evidence_adapter.py`) always pass `allow_redirects=False`; a redirect is never followed.
- **Rate limits** — `PerDomainRateLimiter` in `agent/http_get_evidence_adapter.py` paces requests per domain; rate limits are part of the envelope and the capability contract.
- **Credential policy is explicit** — capabilities declare a credential policy; most evidence-collection capabilities carry `CredentialPolicy.NONE`, and credentialed capabilities accept only operator-supplied reference identifiers resolved from the operator's local credential store (never inlined values).
- **Evidence admission** — `agent/controlled_evidence.py`, `agent/provenance_aware_evidence_admission.py`, and `agent/external_controlled_evidence_admission.py` require provenance-bearing observations before evidence enters research semantics; unroutable or tampered records are quarantined or refused.
- **Phase 31 invariants** — six frozen artifacts (authorization, scope gate, live validation, controlled execution, mission control, HTTP GET evidence adapter) are pinned by SHA-256 in `tools/phase31_frozen_fingerprints.json` and checked by `tools/check_phase31_frozen_fingerprints.py` (6/6).
- **Campaign Studio / Operator Console** — `bugbounty/gui/` serves a loopback-only operator interface; `bugbounty/cli/` exposes the same workflow from the command line.

The acceptance matrix in `tools/verify_program_acceptance.py` mechanically evaluates these guarantees and reports PASS / FAIL / SKIPPED / BLOCKED rather than treating a skip as a pass.

## Quick start

Requirements: Python 3.10+ (development and verification used CPython 3.14.7 on Windows with Git Bash). The Python code is platform-neutral; the launchers (`gui.ps1`, `gui.cmd`) target Windows.

```bash
python -m venv .venv
# Windows:
.venv/Scripts/python -m pip install -r requirements.txt
# POSIX:
# .venv/bin/python -m pip install -r requirements.txt

python -m bugbounty --version      # BugBounty-Hunter 5.14.0
python -m bugbounty --help
```

The repository is not packaged as an installed distribution, so there is no `bbh` console script on `PATH`. `python -m bugbounty` is the supported entry point; the CLI documentation uses `bbh` as shorthand for it.

Launch the loopback-only Operator Console (Windows PowerShell):

```powershell
powershell -ExecutionPolicy Bypass -File .\gui.ps1
# open http://127.0.0.1:7431/  (Campaign Studio: http://127.0.0.1:7431/#/studio)
```

Start here depending on what you need:

- [RESTORE.md](RESTORE.md) — the complete restore, test, and acceptance procedure.
- [CLI_GUIDE.md](CLI_GUIDE.md) — every CLI command, its code source, and what it refuses to do.
- [PROJECT_OPERATOR_RUNBOOK.md](PROJECT_OPERATOR_RUNBOOK.md) — the operator workflow, gates, and state model.
- [GUI_LAUNCH_GUIDE.md](GUI_LAUNCH_GUIDE.md) — the verified GUI launch path and startup diagnostics.

## Testing and acceptance

The test suite is offline: no target is contacted. Loopback fixtures are local and carry socket guards.

```bash
# Windows with Smart App Control blocking hypothesis's native module:
export PYTEST_ADDOPTS="-p no:hypothesispytest"

# Full suite
python -m pytest -q

# Invariants and acceptance tooling
python tools/check_phase31_frozen_fingerprints.py              # 6/6
python tools/memory_integrity_validator.py                     # 0 errors / 0 warnings / 0 info
python tools/verify_program_acceptance.py --only A8 --secret-scan .
python tools/verify_program_acceptance.py --vcs-base master \
    --secret-scan . --full-suite-log <pytest.log>
```

A9 (ownership) and D2 (gate integrity) are evaluated from Git against an empty baseline branch named `master`. The release history keeps an empty root commit as that baseline; if you clone without local branches, recreate it once with:

```bash
git branch master $(git rev-list --max-parents=0 HEAD)
```

The suite intentionally skips a documented set of tests rather than fabricating evidence:

- tests whose pinned historical artifacts are **not distributed** (the synthetic evidence contract in `tests/fixtures/operator_evidence_contract.json` names each path and reason);
- live/optional-dependency tests (for example the GUI tests when `flask` is not installed) and the Git-dependent checks when run from a plain `git archive` without refs.

Observed on the release tree with `python -m pytest -q`: **8443 passed, 284 skipped, 0 failed, 0 errors** (plus 32 subtests passed; ~21 minutes on the verification host, CPython 3.14.7/Windows). See [CHANGELOG.md](CHANGELOG.md) for the summary and [RESTORE.md](RESTORE.md) for the full acceptance procedure.

## Repository layout

| Path | Contents |
|---|---|
| `agent/` | Research engine: scope gates, campaign lifecycle, authorization envelope, Guardian, evidence admission, differential and multi-class analysis, acquisition adapters, credential boundary, semantic contracts. |
| `bugbounty/` | CLI (`bugbounty/cli/`), loopback Operator Console / Campaign Studio (`bugbounty/gui/`), run supervisor and Hermes operator bridge. |
| `ingestion/` | HackerOne and Bugcrowd program/scope ingestion adapters and transport. |
| `models/`, `state/` | Program, scope, finding and task models; file-backed repositories and checkpoints. |
| `config/` | Settings loader and validation configuration. |
| `tools/` | Acceptance and validation tooling (`verify_program_acceptance.py`, `verify_vcs_baseline.py`, `memory_integrity_validator.py`, `check_phase31_frozen_fingerprints.py`), deterministic benchmark fixtures, and the test-exercised runners. |
| `tests/` | Pytest suite (unit, integration, boundary and offline acceptance tests). |
| `docs/` | Engineering architecture and capability records, program plan/status/ownership documents, and engineering reports retained in the public release. |
| `prompts/` | Operator prompt kernel and phase modules (with `operator_prompt.md`). |
| `data/`, `.scope_evidence/` | Synthetic fixtures only. |
| `patches/` | Reviewed, separately applied patch files. |

Documentation map:

- Start: [RESTORE.md](RESTORE.md), [CLI_GUIDE.md](CLI_GUIDE.md), [PROJECT_OPERATOR_RUNBOOK.md](PROJECT_OPERATOR_RUNBOOK.md), [GUI_LAUNCH_GUIDE.md](GUI_LAUNCH_GUIDE.md).
- Project memory and architecture: [PROJECT_MEMORY.md](PROJECT_MEMORY.md), [PROJECT_ARCHITECTURE.md](PROJECT_ARCHITECTURE.md), [PROJECT_RUNTIME_PATHS.md](PROJECT_RUNTIME_PATHS.md).
- Engineering records: [docs/engineering/](docs/engineering/), [docs/reports/](docs/reports/), [docs/program/](docs/program/).
- Acceptance evidence: [docs/reports/W6_FINAL_ACCEPTANCE_2026-11-29.md](docs/reports/W6_FINAL_ACCEPTANCE_2026-11-29.md) and the [artifacts/](artifacts/) acceptance matrix.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Contributions that weaken the safety gates, add bypasses, or conflict with [ETHICS.md](ETHICS.md) are not accepted.

- Report security issues in **this project** privately per [SECURITY.md](SECURITY.md) — not in public issues.
- Community expectations: [CODE_OF_CONDUCT.md](CODE_OF_CONDUCT.md).
- Release notes: [CHANGELOG.md](CHANGELOG.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). Copyright 2026 BugBounty-Hunter contributors.

## Responsible use and legal disclaimer

Use this software only on systems you own or are explicitly authorized to test, and follow the target program's policy and all applicable law. The built-in safety controls (scope validation, approval gates, authorization envelopes, budget and rate limits, evidence gates) are non-negotiable and must not be disabled, bypassed, or weakened. The software is provided "as is", without warranty of any kind. You are solely responsible for your use of the software and for ensuring that it complies with program rules and applicable law. Never test assets without explicit authorization. See [ETHICS.md](ETHICS.md).
