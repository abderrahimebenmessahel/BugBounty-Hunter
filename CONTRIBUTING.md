# Contributing to BugBounty-Hunter

Thank you for considering a contribution. This project is a safety-gated
research platform, so contributions are reviewed against both correctness and
the project's non-negotiable safety and ethics invariants.

**Read [ETHICS.md](ETHICS.md) first.** Contributions that conflict with it —
or that weaken, bypass, or remove any safety gate — are not accepted.

## Development setup

Requirements: Python 3.10+ (the recorded verification environment is CPython
3.14.7 on Windows with Git Bash), Git, and the pinned requirements.

```bash
python -m venv .venv
# Windows: .venv/Scripts/python -m pip install -r requirements.txt
# POSIX:   .venv/bin/python -m pip install -r requirements.txt

export PYTEST_ADDOPTS="-p no:hypothesispytest"   # Windows + Smart App Control
python -m pytest -q
```

The suite is offline. Do not run it against a live target.

## Non-negotiable safety invariants

1. **Never weaken authorization, scope, approval, or envelope gates.** Do not
   reorder, short-circuit, relax, or skip any of the sixteen gates in
   `agent/campaign_manager.py`, the scope validator (`scope_validator.py`), the
   approval gate (`agent/approval_gate.py`), the authorization envelope
   validation (`agent/campaign_authorization_envelope.py`), or the capability
   ceilings in `agent/authorized_operation_capabilities.py`.
2. **Never add a bypass.** No debug switch, environment flag, "test mode",
   alternate transport, or convenience path that reaches execution without the
   full gate sequence.
3. **Keep the six frozen Phase 31 artifacts untouched.** Their SHA-256 hashes
   are pinned in `tools/phase31_frozen_fingerprints.json`; a change is a hard
   stop unless it follows the documented, explicit re-baseline audit process.
4. **Never commit real credentials, cookies, tokens, keys, session data, or
   real target evidence.** Use synthetic fixtures only (`data/` and
   `.scope_evidence/` are synthetic-only; see `data/README_SYNTHETIC_FIXTURES.md`).
5. **Never add live-target tests to the automated suite or CI.** The suite is
   offline by design; loopback fixtures are the only network activity allowed
   and must carry socket guards.
6. **Never modify tests or acceptance checks merely to make them pass.** A
   skip is not a pass; a weakened assertion is a regression.

## Documentation is checked mechanically

- `tests/test_operator_runbook_accuracy.py` checks `PROJECT_OPERATOR_RUNBOOK.md`
  and `CLI_GUIDE.md` against the real CLI parser. If you change the CLI, update
  these documents with it.
- `tools/memory_integrity_validator.py` validates `PROJECT_MEMORY.md`,
  `PROJECT_ARCHITECTURE.md`, and `PROJECT_RUNTIME_PATHS.md` for structure,
  headers, and cross-references. Keep them valid (`0 errors / 0 warnings /
  0 info`).
- `tools/verify_program_acceptance.py` and `tools/verify_vcs_baseline.py`
  evaluate the acceptance matrix and the ownership/gate-integrity checks.

## Pull-request checklist

Before you open a pull request, confirm:

- [ ] The full test suite passes: `python -m pytest -q` (0 failed, 0 errors).
- [ ] `python tools/check_phase31_frozen_fingerprints.py` reports 6/6.
- [ ] `python tools/memory_integrity_validator.py` reports 0 issues.
- [ ] `python tools/verify_program_acceptance.py --only A8 --secret-scan .`
      reports 0 raw credential findings.
- [ ] No real secrets, personal data, target evidence, or operator-local paths
      are included; all fixtures are synthetic and labelled.
- [ ] No live target requests were made by tests or CI.
- [ ] Safety gates are intact — no gate was weakened, bypassed, or removed.
- [ ] Documentation is updated to match the change, and the mechanical
      documentation checks still pass.
- [ ] The change is consistent with [ETHICS.md](ETHICS.md) and the project's
      guiding principle:

  > **تخيل أنك صاحب الشركة التي ستدمرها، هناك عائلات ستتضرر وليس فقط الشركة**
  >
  > *Imagine you are the owner of the company you would destroy; there are families that will be harmed, not just the company.*

## How to contribute

- Open an issue using the templates for bug reports and feature requests.
- Report vulnerabilities in the project privately per [SECURITY.md](SECURITY.md).
- Keep pull requests focused and explain the safety impact of the change.
- By contributing, you agree that your contributions are licensed under the
  [Apache License, Version 2.0](LICENSE).
