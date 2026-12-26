# PRODUCTION PATH REPORT — 2026-11-29

Authenticated research integration: what was traced, what changed, what was
proven, and what remains. Every claim below cites a command result or a test.

Companion documents: `docs/program/` (plan, charter, ownership, queue,
contracts, status, blockers, acceptance, baseline) and
`docs/program/OPERATOR_CAMPAIGN_PACKET.md` (the prepared campaign).

---

## 1. Worktree adjudication — negative, with evidence

`git worktree` is **unusable** for this repository.

| Measurement | Value |
|---|---|
| Tracked files at HEAD `0903a52` | 112 |
| Tracked files under `agent/` | **0** |
| Tracked under `ingestion/`, `models/`, `state/`, `config/` | 0, 0, 0, 0 |
| Uncommitted modified tracked files | 4 (`bugbounty/gui/api.py` +2,473, `hermes_bridge/{daemon,state}.py`, `tests/test_hermes_bridge_gui.py`) |
| Uncommitted lines | **+2,834 / −61** |
| Untracked files | **4,989** |

A worktree of HEAD would contain no scheduler, no engine, and 2 of 368 test
files — and would omit 2,834 lines of in-progress operator work. Isolation is
therefore enforced by per-path ownership plus serialized integration
(`docs/program/OWNERSHIP.md`).

**Consequence recorded as B-1:** almost the entire system has no version-control
safety net. Every edit to an untracked file was preceded by a timestamped
backup in this program.

---

## 2. The canonical chain, as traced

**Call chain A — durable autonomous campaign (the production loop):**

```
GUI/CLI
 → bugbounty/run_supervisor/state.write_launch_request        (atomic JSON)
 → daemon._start_launched_campaigns                            (move = claim)
 → agent/autonomous_launch.prepare_launch_plan / launch_from_plan
 → agent/campaign_scheduler.CampaignScheduler                  (worker.json lease)
 → agent/autonomous_launch.ProductionCollaborators.execute_target_facing
 → agent/campaign_preparation.execute_authorized_operation     (shared driver)
 → agent/guardian.register_envelope + check_authorization
 → agent/campaign_manager.execute                              (sixteen gates)
 → agent/campaign_lifecycle.BoundedCampaignCoordinator         (persist-before-issue)
 → frozen runner → redacted retention → Observation
 → CampaignScheduler._absorb → coverage state
```

**Call chain B — single Studio operation:**

```
gui/api.py::_execute → _execute_studio
  → campaign_preparation.load_prepared
  → execution_approval_valid                (fingerprint-bound final approval)
  → validate_root_current_scope             (re-checked before EVERY execution)
  → resolve_live_runner
  → campaign_preparation.execute_authorized_operation   (same chain as A)
```

**The integration surface is exactly five methods** on
`SchedulerCollaborators` (`agent/campaign_scheduler.py:603`): `offline_research`,
`prepare`, `ensure_fresh_issuance`, `execute_target_facing`, `raise_input`. The
scheduler calls nothing else on it — verified by the absence of any `getattr`/
`hasattr` on collaborators. The base class is deliberately inert:
`ensure_fresh_issuance` returns `{"refreshed": False, …}` so an unwired
deployment **parks** rather than executes.

---

## 3. Defects repaired (each proven by reverting the fix)

### D-1 — the initial launch ignored its tick bound

`CampaignScheduler.launch` ends with `run(max_iterations=tick)`.
`launch_from_plan` called `launch(plan)` **without** tick, so the first pass fell
back to the module-wide bound (200) and then ran a second bounded pass: one
supervisor tick could execute up to `max_iterations + tick` iterations instead of
`tick`.

The pre-existing assertion `iterations <= CAMPAIGN_TICK_ITERATIONS * 4` could not
catch it, because a campaign that parks at the operator boundary stops early.

Fix: `scheduler.launch(dict(plan), tick=tick)`.
Proof: reverting makes the new test fail with
`an unbounded scheduler run escaped during the launch: [None, 8]`.

### D-2 — an operator's PAUSE was refused for want of an execution collaborator

`_launch_pause` / `_launch_resume` built their scheduler through
`production_collaborators_for`, which returns `None` when the program record is
unreadable. A pause calls no collaborator and reaches no target, yet it was
refused `403 PRODUCTION_COLLABORATORS_UNAVAILABLE` — *"no approved operation was
resumed"* — while `launch_stop` kept working. Refusing the safe direction of
control is anti-safety.

Fix: both use a bare `CampaignScheduler`, as `launch_stop` already did.
Proof: reverting reproduces the exact `403`.

### D-3 — the authenticated path was unreachable from Campaign Studio

`campaign_preparation.prepare_campaign` and `issue_operation` both accept
`credential_reference`, and `_credential_reference_for` already decides per
capability whether it may be carried. The Studio route passed it to **neither**,
so an `AUTHORIZED_INPUT_ONLY` capability reached issuance with an empty
reference and refused. The authenticated path was unreachable from the Studio
even though every layer beneath supported it.

Fix: both handlers pass it.
Proof (measured, offline):

| Case | Result |
|---|---|
| auth capability + `credential-ref-main` | **ISSUED** `env-32b53743779078d1`, dossier records it |
| auth capability + no reference | refused — *"AUTHORIZED_INPUT_ONLY requires a bounded opaque credential reference"* |
| auth capability + `operator-cred-main` | refused by the same boundary (unsanctioned shape) |

### GAP-B — `bbh campaign list`/`show` were blind to autonomous campaigns

`list` read only the campaign-manager registry, so it printed "No campaigns
found" while an autonomous campaign was running; `show` then refused ids `list`
had printed. Fix: both stores are reported with a `source` label, and `show`
resolves what `list` prints. 6 tests.

---

## 4. New capability delivered

### C6 test-state readiness — `bbh-test-state-v1`

`agent/test_state_readiness.py` (465 lines), 22 tests.

- Tri-state precondition: `True` / `False` / **`None` = unknown**, and unknown
  is never ready.
- `__post_init__` **re-derives** the verdict and refuses an overclaim, so a
  caller cannot hand-build a ready state.
- A `satisfied=True` precondition must name what established it (`evidence_id`)
  — "I checked and it is fine" is not an evaluation.
- Bound to the same `operation_fingerprint` the operator's approval binds, so
  approval and readiness go stale together; expiry refuses; a tampered stored
  record refuses on load.
- Secret-shape guard that **admits** hex digest references (otherwise it would
  reject every legitimate evidence reference) and refuses pasted credentials.
- `readiness_summary(None)` reports *never evaluated*, never "ready".

### A7 no-private-broker proof

`tests/test_no_private_broker.py`, 5 tests:

1. no canonical chain module imports a broker, queue or database client;
2. the state half of the chain owns no transport at all;
3. the chain has **exactly one** transport seam (`campaign_preparation`) — the
   anti-drift assertion;
4. that seam keeps its injectable opener (`self._opener or
   urllib.request.urlopen`);
5. the cross-process protocol module is pure stdlib and files
   (`write_launch_request` / `list_launch_requests` / `take_launch_request` /
   `read_supervisor_status`).

---

## 5. The prepared campaign

`camp-c775ef653886d683` — Whatnot `52975`,
`controlled_authenticated_endpoint_observation`,
`https://live-service.whatnot.com/graphql`, budget **1 request**.

- Prepared through `GuiApi.perform_action(prepare_campaign)` — the Studio route.
- **0 network attempts** (socket guard observed zero), scope taken from the
  operator's cached evidence.
- All 11 preparation stages `ok`.
- **No** `envelope.json`, `live_authorization.json`, or `issued_context.json`
  created; issuance with no references refuses.
- **0** credential-shaped strings in every produced artifact.

Parked at exactly three operator inputs: a `credential-ref-…`, an approval
reference, and a distinct authorization reference. Full packet:
`docs/program/OPERATOR_CAMPAIGN_PACKET.md`.

---

## 6. Merge history and conflicts

There is **no git merge history**: the engine is untracked (B-1), so nothing can
be merged. What follows is the integration record.

| Workstream | Handoff | Integrated | Reason |
|---|---|---|---|
| W2 semantic contracts | claim filed, in progress | **no** | not delivered yet |
| W4 acquisition | 5 modules present, 1 of 6 test files | **no** | incomplete handoff (B-8) **and** ordered after W2 |
| W3 chaining | none | **no** | gated on `SEMANTIC_CONTRACTS_READY` |
| W5 safety | none | **no** | not delivered |
| W6 acceptance | claim filed, in progress | **no** | not delivered |

**Conflicts resolved: 0.** No two participants wrote the same path. The one
coordination question — who owns `agent/test_state_readiness.py` — was resolved
by amendment A-1 *before* Model 2's claim, and Model 2's claim explicitly agrees
with it (contract types there, execution-path module here). That is the
protocol working as intended.

---

## 7. Verification

| Gate | Result |
|---|---|
| Focused integration suite (13 files) | **232 passed** |
| Phase 31 frozen artifacts | **PASSED 6/6** |
| Memory integrity validator | **0 issues (0/0/0)** |
| Full regression, baseline | **8180 passed, 6 skipped, 0 failed** |
| Full regression, mid-run (includes W4/W6 additions) | **8229 passed, 6 skipped, 0 failed** |
| Full regression, final | **8376 passed, 6 skipped, 0 failed, 0 errors**, 0 new warnings (baseline 8180; 37 tests added by this program, 159 by other participants) |
| Secret scan of produced artifacts | **0 hits** |

Environment constraints (not failures): `pytest-timeout` is absent — `--timeout`
makes pytest exit **before running anything** while the shell can still report
success, so exit codes are never treated as evidence here; `hypothesis` is
blocked by Windows Smart App Control, so `PYTEST_ADDOPTS` must carry
`-p no:hypothesispytest`.

---

## 8. Remaining blockers

| ID | Severity | Blocker |
|---|---|---|
| B-1 | P0 | 4,989 untracked files — no version-control safety net |
| B-3 | P2 | `pytest-timeout` absent |
| B-4 | P2 | `hypothesis` blocked by Smart App Control (operator-only fix) |
| B-5 | P1 | Candidate → independently confirmed is not wired |
| B-6 | P1 | No fresh second authorization context for independent verification |
| B-7 | P1 | Execution requires an exact operator approval that does not exist |
| B-8 | P1 | W4 handoff incomplete (5 of 6 test files absent) |
| B-9 | P1 | C6 readiness implemented but not yet an execution gate (needs C1) |
| B-10 | P1 | The staged campaign needs three operator inputs |

Resolved this program: B-0 (worktrees), B-2 (no test-state module), D-1, D-2,
D-3, GAP-B.

---

## 9. What this report does not claim

- It does not claim any vulnerability, candidate, or finding. None was produced;
  no live request was made.
- It does not claim the authenticated two-principal differential works. C1 does
  not exist yet, so a distinct isolated second principal cannot be expressed.
- It does not claim the full pipeline is exhaustively tested. Line coverage was
  not measured.
- It does not claim W4/W6 are integrated. They are not, for the reasons above.
