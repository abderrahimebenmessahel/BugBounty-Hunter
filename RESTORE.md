# Restore and verify the sanitized baseline

This repository is the **sanitized** baseline. The operator's real evidence
tree is not present in any commit or ref; it is not distributed.
No untracked file from the original machine is required.

## Supported procedure

Tested on CPython **3.14.7** (Windows, Git Bash).

```bash
# 1. Restore exactly the committed bytes (no working-tree injection).
git archive --format=tar HEAD | tar -x -C /tmp/bbh-restore
cd /tmp/bbh-restore

# 2. Dependencies (pinned in requirements.txt).
python -m venv .venv
.venv/Scripts/python -m pip install -r requirements.txt      # Windows
# .venv/bin/python -m pip install -r requirements.txt        # POSIX

# 3. On Windows, hypothesis's native module is blocked by Smart App Control.
export PYTEST_ADDOPTS="-p no:hypothesispytest"

# 4. Gate checks.
python tools/check_phase31_frozen_fingerprints.py            # 6/6
python tools/memory_integrity_validator.py                   # 0 issues
python tools/verify_program_acceptance.py --only A8 --secret-scan .

# 5. Full suite.
python -m pytest -q
```

The suite is offline: no target is contacted. The only loopback activity is
the suite's own local fixtures, and those tests carry socket guards.

## Fixtures

`data/` and `.scope_evidence/` contain only **synthetic fixtures**; see
`data/README_SYNTHETIC_FIXTURES.md`. Tests that need a historical operator-local
artifact skip with an explicit reason from
`tests/fixtures/operator_evidence_contract.json` — the file names the exact
missing path and why a synthetic substitute would fabricate the evidence.
When you supply that artifact, the test runs normally.

## Acceptance matrix (checkout with git history)

A9 (ownership) and D2 (gate integrity) are delegated to the dedicated
evaluator and need a git checkout, not a plain archive:

```bash
python tools/verify_vcs_baseline.py --base master --json
python tools/verify_program_acceptance.py --vcs-base master \
    --secret-scan . --full-suite-log <pytest.log>
```

In this repository `master` is the sanitized source baseline and the
remediation commit is its child. `git archive` restores the same tree without
refs, which is why the one git-dependent unit test skips there.

## What this baseline does NOT claim

* It is not production-ready.
* It does not contain, and must not be used to infer, any real vulnerability,
  candidate or confirmed finding.
* It does not authorize a live campaign. Execution remains blocked on the
  operator inputs listed in `docs/reports/W6_FROZEN_BASELINE_ACCEPTANCE_2026-11-30.md`
  §9 and on a second distinct principal for independent reproduction.
