# FOUNDATION_READY

Published 2026-11-29. The parallel engineering foundation is established.
Stage 1 is complete and its gates are green.

---

## 1. Workspace location and ownership protocol

**No worktrees.** They are prohibited for this repository, with evidence.

- Canonical checkout (the only writable workspace):
  `<project-root>`
- Why worktrees are unusable: HEAD tracks **112 files**, of which 104 are
  `data/`. Tracked file counts: `agent/` **0**, `ingestion/` **0**, `models/`
  **0**, `state/` **0**, `config/` **0**. A worktree would contain no engine and
  no effective tests. It would also drop **2,834 lines** of uncommitted operator
  work across 4 files (`bugbounty/gui/api.py` +2,473,
  `bugbounty/hermes_bridge/{daemon,state}.py`, `tests/test_hermes_bridge_gui.py`).
  `4,989` files are untracked.
- A stale second worktree exists at
  `<local-worktree>`. It holds only those
  112 tracked files. **Read-only evidence; do not edit.**
- Isolation is therefore enforced by **per-path ownership + serialized
  integration**: `docs/program/OWNERSHIP.md` §2 (write sets), §3
  (integrity-critical files), §4 (protocol).

## 2. Shared documents

All under `docs/program/`:

| Document | Purpose |
|---|---|
| `PROGRAM_PLAN.md` | Objective, ground truth, workstreams, sequencing, definition of done |
| `SHARED_ENGINEERING_CHARTER.md` | **The charter.** Ten binding articles, incl. all nine required commitments |
| `OWNERSHIP.md` | Worktree prohibition, per-path write sets, integrity-critical list, serialization |
| `INTEGRATION_QUEUE.md` | Append-only claims/handoffs, fixed integration order |
| `INTERFACE_CONTRACTS.md` | **v1 interface skeleton** (six contract areas; reuse-before-invent) |
| `STATUS.md` | Truthful snapshot |
| `BLOCKERS.md` | B-1…B-7 with evidence and smallest unblock |
| `ACCEPTANCE_CRITERIA.md` | A1–A10, B1–B7, C1–C8, D1–D4, E1–E3, F1–F9 |
| `BASELINE_TEST_RESULTS.md` | Exact commands, counts, skips, constraints |

## 3. Baseline results (measured, not asserted)

```
python tools/check_phase31_frozen_fingerprints.py
  → PASSED: 6 artifacts match SHA-256 manifest                     (exit 0)

python tools/memory_integrity_validator.py
  → Files checked: 3 / Total issues: 0 (0/0/0)                     (exit 0)

PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q <focused 6 files>
  → 86 passed in 41.51s

PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q
  → 8180 passed, 6 skipped, 35 warnings, 32 subtests passed
    in 1659.53s (27:39), PYTEST_EXIT=0
```

**8186 collected = 8180 passed + 6 skipped. 0 failed, 0 errors. No
pre-existing test failures on this tree state.**

Environment constraints (not failures): `pytest-timeout` absent (do **not** pass
`--timeout`); `hypothesis` blocked by Smart App Control (always set
`PYTEST_ADDOPTS="-p no:hypothesispytest"`).

> Method note: the first full-suite attempt exited 0 having run **zero** tests
> because `--timeout` was rejected. Exit codes are not evidence here; the log
> summary line is.

## 4. Interface skeleton

`docs/program/INTERFACE_CONTRACTS.md` — v1, coordination scope only.

| Area | v1 status |
|---|---|
| C1 Principal / session reference | PARTIAL — shape defined (`bbh-principal-ref-v1`); no module yet |
| C2 Resource / ownership reference | **SATISFIED BY EXISTING CODE** — `EnvelopeOperationRequest`, `CampaignAuthorizationEnvelope`, `validate_campaign_envelope()` |
| C3 Evidence provenance | EXISTS — Model 2 completes (`bbh-evidence-prov-v1`) |
| C4 Semantic attestation | EXISTS — Model 2 completes (`bbh-semantic-att-v1`) |
| C5 Hypothesis / comparison reference | EXISTS — Model 3; also adopts `operation_fingerprint()` verbatim |
| C6 Test-state readiness | **MISSING** — Model 2 creates `agent/test_state_readiness.py` (`bbh-test-state-v1`) |

Adoption rule: reuse before invent. Existing contracts are adopted by
reference, not re-created. New types must carry a version token in the style of
`bbh-guardian-v1` / `dfp-v1`.

## 5. Tasks that may start immediately

| Workstream | Owner | May start now | Write set |
|---|---|---|---|
| W2 Semantic evidence & test-state | Model 2 | **YES** | `OWNERSHIP.md` §2 Model 2 |
| W4 Browser / API acquisition | Model 4 | **YES** | `OWNERSHIP.md` §2 Model 4 |
| W5 Safety / recovery / performance | Model 5 | **YES** | `OWNERSHIP.md` §2 Model 5 |
| W6 Benchmarks / acceptance harness | Model 6 | **YES** (harness + source-analysis baseline; final acceptance later) | `OWNERSHIP.md` §2 Model 6 |
| W1 Scheduler & Studio integration | Model 1 | **YES — already in progress** | `OWNERSHIP.md` §2 Model 1 |
| W3 Hypothesis / comparison / chaining | Model 3 | **NO** | — |

### The hard gate

> **Model 3 starts only after `SEMANTIC_CONTRACTS_READY`.**

`SEMANTIC_CONTRACTS_READY` means: C3, C4 and C6 are implemented in code, their
tests pass offline, and the handoff is recorded in `INTEGRATION_QUEUE.md`.
Model 3's comparison and chaining references are typed by C4; starting earlier
guarantees rework and risks two competing semantic vocabularies.

## 6. Rules every participant inherits

1. Work only in the canonical checkout; no worktrees.
2. Write only inside your write set; read anything.
3. Claim before editing; integrate serially.
4. Handoff = interface **plus** tests.
5. Never edit the six frozen Phase 31 artifacts.
6. Never weaken `guardian.py`, `campaign_manager.py`, or
   `campaign_preparation.py` ordering.
7. Preserve the 4 modified files and all untracked work.
8. `PYTEST_ADDOPTS="-p no:hypothesispytest"` on every run.
9. Report blockers in `BLOCKERS.md`; do not hide a failure.
10. No fabricated evidence, principals, credentials, approvals, or findings.

---

**The foundation is ready. Parallel work may begin.**

FOUNDATION_READY
