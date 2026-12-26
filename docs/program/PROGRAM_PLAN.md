# PROGRAM_PLAN — authenticated research integration

Adopted 2026-11-29. Objective, workstreams, sequencing, and definition of done.

---

## 1. Objective

Make the **canonical, authenticated research path** a first-class, truthful,
restart-safe capability reachable from Campaign Studio, with no private broker
and no parallel engine.

Concretely, the program delivers:

1. **A verified canonical chain.** Campaign Studio → Supervisor → Planner →
   Scheduler → Guardian → approval → execution → evidence, traced end to end
   in source and proven by offline tests.
2. **An authenticated-research integration surface** built from existing
   contracts: opaque principal/session handles, exact operation fingerprints,
   scope + network policy + rate limits + budgets + stop conditions, durable
   approvals/checkpoints/evidence references, restart recovery, and distinct
   isolated principals.
3. **Studio and Operator Console integration** for authenticated research,
   test-state readiness, consolidated approvals, and truthful lifecycle states.
4. **Evidence that no private broker is required.**
5. **One bounded, operator-approved authenticated campaign** prepared through
   Campaign Studio — prepared, not executed, unless an exact operator approval
   and valid test state exist.

Non-goal: any new vulnerability research, any live target contact, any change
to the frozen Phase 31 artifacts.

---

## 2. Ground truth the plan is built on

Source: `docs/engineering/PRODUCTION_ARCHITECTURE_MAP.md` (verified 2026-11-19
against HEAD `0903a52` plus uncommitted repairs).

The canonical durable loop already exists as **Call chain A**:

```
GUI/CLI
  → run_supervisor/state.write_launch_request
  → run_supervisor/daemon._start_launched_campaigns
  → agent/autonomous_launch.prepare_launch_plan / launch_from_plan
  → agent/campaign_scheduler.CampaignScheduler (claim → launch → run)
  → agent/autonomous_launch.ProductionCollaborators.execute_target_facing
  → agent/campaign_preparation.execute_authorized_operation   (shared driver)
  → agent/guardian.Guardian.register_envelope + check_authorization
  → agent/campaign_manager.CampaignManager.execute            (sixteen gates)
  → agent/campaign_lifecycle.BoundedCampaignCoordinator
  → frozen runner → redacted retention → Observation
  → CampaignScheduler._absorb → coverage state
```

and the single-operation path as **Call chain B**:

```
gui/api.py::_execute → _execute_studio
  → campaign_preparation.load_prepared
  → execution_approval_valid (fingerprint-bound)
  → resolve_live_runner
  → campaign_preparation.execute_authorized_operation   (same chain as A)
```

`bugbounty/cli/commands/gui.py` already states the architectural claim the
program must substantiate: *"No separate frontend server, no database, no
broker."*

**Program stance:** the chain exists. The work is to *prove* it, *extend* it to
authenticated research, and *surface* it truthfully in Studio — not to build a
second one.

---

## 3. Workstreams

| # | Workstream | Owner | Deliverable |
|---|---|---|---|
| W1 | Scheduler & Studio integration | Model 1 | Canonical integration surface; Studio/Console wiring; lifecycle truthfulness |
| W2 | Semantic evidence & test-state | Model 2 | Completed semantic attestation contract; `test_state_readiness` module; readiness gate |
| W3 | Hypothesis / comparison / chaining | Model 3 | Stable hypothesis + comparison references consumed by W1 |
| W4 | Browser / API acquisition | Model 4 | Acquisition adapters behind the canonical driver; principal isolation |
| W5 | Safety / recovery / performance | Model 5 | Guardian integrity; recovery/restart proofs; bounded cost |
| W6 | Benchmarks, source analysis, acceptance, verification | Model 6 | Independent acceptance suite; baseline + final reports |

W1 additionally owns the coordination artifacts in `docs/program/`.

---

## 4. Sequencing

```
Stage 1  Foundation (Model 1)                    ← complete when FOUNDATION_READY.md exists
           worktree adjudication → NO WORKTREES
           charter, ownership, queue, contracts skeleton
           baseline: focused + full + Phase 31 + memory validator
           v1 interface skeleton
              │
              ├── W2, W4, W5 may start immediately
              │
Stage 2  SEMANTIC_CONTRACTS_READY (Model 2)
              │   gate: contracts implemented + tested + recorded in queue
              │
              ├── W3 starts (hypothesis/comparison/chaining)
              │
Stage 3  Integration, fixed order:
           1. W2 semantic evidence + test-state
           2. W4 browser/API acquisition
           3. W3 hypothesis/comparison/chaining
           4. W5 safety/recovery/performance
           5. W6 independent acceptance
         Focused tests after every merge; defect fixed before next merge.
              │
Stage 4  P0 acceptance → prepare ONE bounded operator-approved
         authenticated campaign through Campaign Studio.
```

**Hard gate:** W3 does not start before `SEMANTIC_CONTRACTS_READY`. W3's
comparison and chaining references are typed by W2's contracts; starting
earlier guarantees rework and risks two competing semantic vocabularies.

**Parallelism that is safe at Stage 1:** W2 (semantic/evidence/test-state),
W4 (acquisition adapters), W5 (safety/recovery). W1 proceeds concurrently on
its own write set. W6 can build the acceptance harness and the source-analysis
baseline concurrently.

---

## 5. Definition of done

### P0 acceptance (program-level)

1. `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q` — no **new**
   failures versus `BASELINE_TEST_RESULTS.md`.
2. `python tools/check_phase31_frozen_fingerprints.py` — 6/6, exit 0.
3. `python tools/memory_integrity_validator.py` — 0 issues, exit 0.
4. An offline test proving Studio → … → evidence reaches
   `execute_authorized_operation` with a real envelope and a shadowed runner.
5. An offline restart test proving an interrupted campaign resumes without
   re-executing a consumed operation.
6. An offline test proving no private broker is required for the chain.
7. `STATUS.md`, `BLOCKERS.md`, `INTEGRATION_QUEUE.md` current and honest.

### Final campaign preparation

One campaign prepared through Campaign Studio, with: exact scope, distinct
isolated principals, an exact operation fingerprint, a budget, rate limits,
stop conditions, and a pending fingerprint-bound approval. **Not executed**
unless the operator's exact approval and valid test state are present.

---

## 6. Explicit non-goals and stop points

- No autonomous program-exhaustion transition.
- No candidate → confirmed promotion without a durable, supported second pass
  under a distinct authority.
- No live contact in Stage 1–3.
- No modification of the six frozen Phase 31 artifacts.
- No model-assist path may widen a boundary.
