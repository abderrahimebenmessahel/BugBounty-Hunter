# BASELINE_TEST_RESULTS

Measured 2026-11-29 on the canonical checkout
`<project-root>`.

Environment:

```
Python 3.14.7 (tags/v3.14.7:823f032) [MSC v.1944 64 bit (AMD64)]
Windows-11-10.0.26200-SP0
pytest config: pytest.ini → testpaths = tests, pythonpath = .
```

---

## 1. Gate: Phase 31 frozen fingerprints

```
$ python tools/check_phase31_frozen_fingerprints.py
PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest
exit 0
```

**PASS — 6/6.** The six frozen artifacts are byte-identical to the pinned
manifest `tools/phase31_frozen_fingerprints.json`.

## 2. Gate: memory integrity validator

```
$ python tools/memory_integrity_validator.py
Files checked: 3
Total issues: 0 (Errors: 0, Warnings: 0, Info: 0)
ALL CHECKS PASSED - Memory integrity validated
exit 0
```

**PASS — 0 issues (0 errors / 0 warnings / 0 info).**

## 3. Focused integration tests

```
$ PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
    tests/test_task_scheduler.py \
    tests/test_supervisor_bounded_recovery.py \
    tests/test_supervisor_launch_integration.py \
    tests/test_phase31_frozen_fingerprints.py \
    tests/test_phase31_local_end_to_end.py \
    tests/test_hermes_bridge_gui.py
86 passed in 41.51s
```

**PASS — 86/86.**

## 4. Full regression

```
$ PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q
8180 passed, 6 skipped, 35 warnings, 32 subtests passed in 1659.53s (0:27:39)
PYTEST_EXIT=0
```

Log: `.baseline_2026-11-29_full.log`

| Metric | Value |
|---|---|
| Collected | 8186 |
| Passed | **8180** |
| Failed | **0** |
| Errors | **0** |
| Skipped | 6 |
| Subtests passed | 32 |
| Warnings | 35 |
| Wall clock | 27 min 39 s |
| Exit code | 0 |

**0 failures and 0 errors. There are no pre-existing test failures on this
checkout at this commit + working-tree state.**

### The 6 skips

Conditional, by design. 23 test files contain skip markers; the 6 that fired
are fixture/platform/dependency conditional, e.g.:

- `tests/test_bridge_security_audit.py` — ACL inspection requires `icacls` /
  Windows ACL availability.
- `tests/test_authenticated_browser_session.py`, `tests/test_browser_discovery.py`
  — optional browser backend absent.
- `tests/test_appstore_duplicate_campaign.py` — live preparation root absent.
- `tests/test_campaign_ledger_reconciliation.py` — no matching campaign on this
  checkout.
- `tests/test_autonomous_launch_gui.py` — fixture plan parked nothing gated.

None indicates a failing capability. None is a substitute for a passing test.

---

## 5. Environment constraints discovered (not test failures)

| Constraint | Evidence | Handling |
|---|---|---|
| `pytest-timeout` is **not installed** | `python -m pytest --timeout=600` → `error: unrecognized arguments: --timeout`, exit before running | First baseline attempt ran **nothing**. Do not pass `--timeout`. Recorded as `BLOCKERS.md` B-3. |
| `hypothesis` native module blocked by Windows Smart App Control | every run fails at collection without the workaround | `PYTEST_ADDOPTS="-p no:hypothesispytest"` is mandatory (`BLOCKERS.md` B-4) |
| `find` over the repo root is impractically slow | full-tree `find` exceeded 120 s twice (thousands of loose root artifacts) | use targeted `ls` / `git ls-files` / Glob |

### Methodology note

The first full-suite attempt **exited 0 while running zero tests** because
`--timeout` was rejected and the shell chain swallowed the error. The exit code
was not evidence. The result was only accepted after reading the log and
confirming the summary line. The same discipline applies to every gate below:
**a passing command is the evidence, not an exit code.**

---

## 6. What this baseline does NOT establish

- It does not establish that any **new** capability works; it establishes the
  starting point against which new work is measured.
- It does not exercise live network paths. The suite is offline/loopback by
  design (`tests/conftest.py`).
- It does not cover the 6 skipped cases.
- It does not validate the untracked-file hazard: 4,989 untracked files mean
  this exact tree state is not reproducible from version control
  (`BLOCKERS.md` B-1).

## 7. Regression rule for the program

For the remainder of the program, a change is acceptable only if:

1. focused tests pass, **and**
2. the full suite still reports **0 failed / 0 errors**, and
3. Phase 31 remains 6/6, and
4. the memory validator remains 0 issues.

Any delta from 8180/6/0 must be explained item by item, with the pre-existing
versus introduced distinction stated explicitly.

---

## 8. Stage 2 results (after the integration work)

Measured 2026-11-29, after every change in this program. Same environment,
same command, same workarounds.

```
$ PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q
8376 passed, 6 skipped, 35 warnings, 32 subtests passed in 1587.19s (0:26:27)
PYTEST_EXIT=0
```

Log: `.full_2026-11-29_final.log`

| Metric | Baseline | Final | Delta |
|---|---|---|---|
| Collected | 8186 | 8382 | +196 |
| Passed | 8180 | **8376** | **+196** |
| Failed | 0 | **0** | 0 |
| Errors | 0 | **0** | 0 |
| Skipped | 6 | 6 | 0 |
| Warnings | 35 | 35 | **0** |
| Subtests passed | 32 | 32 | 0 |

**No new failures, no new errors, no new warnings, no new skips.**

### Attribution of the +196

| Source | Tests |
|---|---|
| This program (Model 1) | **37** |
| Other participants (W2 / W4 / W6 additions collected by the same run) | 159 |

Model 1's 37: `test_test_state_readiness.py` 22,
`test_no_private_broker.py` 5, `test_cli_campaign_list_truthfulness.py` 6,
plus 4 added cases in existing files (`test_supervisor_launch_integration.py`,
`test_autonomous_launch_gui.py` ×1 each, `test_campaign_studio_controls.py` ×2).

The 159 from other participants are **not** an integration claim: those files
are present in the tree and collected by the suite, but W2/W4/W6 have not been
integrated by this program (see `INTEGRATION_QUEUE.md`).

### Focused results along the way

| Run | Result |
|---|---|
| Focused integration suite (13 files) | **232 passed** in 253.89s |
| `test_supervisor_launch_integration.py` | 10 passed |
| `test_autonomous_launch_gui.py -k "pause_survives or pause_resume_stop"` | 2 passed |
| `test_campaign_studio_controls.py` | 14 passed |
| `test_test_state_readiness.py` | 22 passed |
| `test_no_private_broker.py` | 5 passed |
| `test_cli_campaign_list_truthfulness.py` | 6 passed |
| `test_operator_runbook_accuracy.py` + 2 CLI files | 30 passed |
| `test_acquisition_contracts.py` (Model 4) | 19 passed |

### Gates re-run after the final change

```
PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest     (exit 0)
MEMORY INTEGRITY: Total issues: 0 (Errors: 0, Warnings: 0, Info: 0)  (exit 0)
```

### Scope of this result

Unchanged from §6: no live network path is exercised, the 6 skips are
conditional, and the untracked-file hazard (B-1) still means this exact tree
state is not reproducible from version control.
