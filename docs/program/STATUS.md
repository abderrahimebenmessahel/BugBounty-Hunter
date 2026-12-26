# STATUS

Last updated: 2026-11-29 (Stage 1).

Truthful snapshot. "Done" means implemented **and** proven by a passing
command. Anything else is stated as it is.

---

## Stage 1 — Foundation

| Item | State | Evidence |
|---|---|---|
| Worktree safety adjudicated | **DONE — worktrees prohibited** | `OWNERSHIP.md` §0: 112 tracked files; `agent/` tracked count = 0; 4 modified files (+2,834 loc); 4,989 untracked |
| Ownership protocol established | **DONE** | `OWNERSHIP.md` §2 per-path write sets; §4 serialization |
| Shared charter | **DONE** | `SHARED_ENGINEERING_CHARTER.md` |
| Program plan | **DONE** | `PROGRAM_PLAN.md` |
| Integration queue + fixed order | **DONE** | `INTEGRATION_QUEUE.md` |
| Acceptance criteria | **DONE** | `ACCEPTANCE_CRITERIA.md` (A1–A10, B1–B7, C1–C8, D1–D4, E1–E3, F1–F9) |
| Blockers register | **DONE** | `BLOCKERS.md` B-1…B-7 |
| Interface skeleton v1 | **DONE (skeleton scope)** | `INTERFACE_CONTRACTS.md` v1 — coordination outline only; Model 2 completes |
| Phase 31 frozen fingerprints | **PASS 6/6** | `python tools/check_phase31_frozen_fingerprints.py` → `PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest` |
| Memory integrity validator | **PASS 0 issues** | `python tools/memory_integrity_validator.py` → `Files checked: 3 / Total issues: 0` |
| Focused integration tests | **PASS 86** | `tests/test_task_scheduler.py tests/test_supervisor_bounded_recovery.py tests/test_supervisor_launch_integration.py tests/test_phase31_frozen_fingerprints.py tests/test_phase31_local_end_to_end.py tests/test_hermes_bridge_gui.py` → `86 passed in 41.51s` |
| Full regression (baseline) | **PASS — 8180 passed, 6 skipped, 0 failed, 0 errors** | `8180 passed, 6 skipped, 35 warnings, 32 subtests passed in 1659.53s`, exit 0; log `.baseline_2026-11-29_full.log` |
| Full regression (final, after all changes) | **PASS — 8376 passed, 6 skipped, 0 failed, 0 errors, 0 new warnings** | `8376 passed, 6 skipped, 35 warnings, 32 subtests passed in 1587.19s`, exit 0; log `.full_2026-11-29_final.log`; attribution in `BASELINE_TEST_RESULTS.md` §8 (37 tests this program, 159 other participants) |

**Stage 1 gates are green.** First baseline attempt exited 0 while running zero
tests (`--timeout` unsupported); the result above is from the corrected run and
was confirmed from the log summary line, not from an exit code.

---

## Stage 2 — Canonical integration (in progress)

| Item | State |
|---|---|
| Canonical chain traced in source | **DONE** — Call chains A and B, every hop's file:line recorded |
| Defect D-1 (unbounded initial launch) | **FIXED + regression test** (proof: reverting gives `[None, 8]`) |
| Defect D-2 (pause refused for want of an executor) | **FIXED + regression test** (proof: reverting gives `403 PRODUCTION_COLLABORATORS_UNAVAILABLE` on a pause) |
| Defect D-3 (authenticated path unreachable from Studio) | **FIXED + tests** — Studio now prepares *and* issues a credential-gated operation |
| C6 test-state readiness (`bbh-test-state-v1`) | **IMPLEMENTED** — `agent/test_state_readiness.py`, 22 tests |
| A7 no-private-broker proof | **IMPLEMENTED** — `tests/test_no_private_broker.py`, 5 tests |
| GAP-B CLI list/show blind to autonomous campaigns | **FIXED + 6 tests** |
| One bounded campaign prepared through Studio | **DONE** — `camp-c775ef653886d683`; see `OPERATOR_CAMPAIGN_PACKET.md` |
| C8 readiness gate on execution | **BLOCKED** — needs C1 principal references (W2 in progress) |
| C1 authenticated-research surface (principal/session) | **IN PROGRESS — Model 2** (`agent/semantic_contracts.py` claimed) |
| Two-principal differential campaign | **BLOCKED** — needs C1 + a second operator authority |
| W4 browser/API acquisition integration | **REJECTED as handoff** — 5 of 6 test files absent; see queue |

### Defects repaired (both proven by reverting the fix)

**D-1 — `launch_from_plan` ignored its tick bound.**
`CampaignScheduler.launch` already ends with `run(max_iterations=tick)`.
`launch_from_plan` called `launch(plan)` with no tick, so the initial pass fell
back to the module-wide bound (200) and then ran a second, separately bounded
pass: one supervisor tick could execute up to `max_iterations + tick`
iterations instead of `tick`. The existing assertion
`iterations <= CAMPAIGN_TICK_ITERATIONS * 4` could not catch it, because a
campaign that parks at the operator boundary stops early and never approaches
the larger bound.
Proof: reverting the fix makes the new test fail with
`an unbounded scheduler run escaped during the launch: [None, 8]`.

**D-2 — an operator's PAUSE was refused for want of an execution collaborator.**
`_launch_pause` / `_launch_resume` built their scheduler through
`production_collaborators_for`, which returns `None` when the program record
cannot be read. A pause calls no collaborator and reaches no target, yet it was
refused `403 PRODUCTION_COLLABORATORS_UNAVAILABLE` with the reason "no approved
operation was resumed" — while `launch_stop` kept working. Refusing the safe
direction of control is anti-safety.
Proof: reverting the handlers makes the new test fail with exactly that `403`.

### Why C8 is not wired yet (honest stop point)

Gating execution on readiness requires a `principal_ref` per operation. Studio
has no principal reference surface: `GET /api/sessions` lists *campaign*
sessions, and `PrincipalRef` (`agent/auth_differential.py:196`) is an offline
differential concept with no Studio presence. Wiring a gate that demands a
principal reference would refuse every existing prepared campaign, so it would
break currently-passing flows rather than add safety. C8 therefore waits on C1.

C6 and the Studio authenticated path are nonetheless usable today: the module
is complete and tested, and the Studio can prepare and issue a credential-gated
operation once the operator supplies a sanctioned `credential-ref-…`.

---

## Handoffs received

| Workstream | Status |
|---|---|
| W2 semantic evidence / test-state | **IN PROGRESS (Model 2)** — `agent/semantic_contracts.py`, `agent/evidence_vault.py` and three test files claimed; respects the A-1 split (C6 contract types there, execution-path module here). No handoff yet. |
| W4 browser / API acquisition | **REJECTED as handoff** — 5 modules present (4,589 lines) but 5 of 6 claimed test files are absent. Not integrated; also ordered after W2. |
| W3 hypothesis / comparison / chaining | Not started — correctly gated on `SEMANTIC_CONTRACTS_READY`. |
| W5 safety / recovery / performance | No handoff. |
| W6 independent acceptance | **IN PROGRESS (Model 6)** — benchmark/source-analysis/acceptance harness claimed; loopback-only by its own terms. |

No participant's work has been merged into the canonical chain. Nothing is
claimed to have been.

### Trace: established facts

- **Call chain A** (durable autonomous campaign) is production-wired:
  `run_supervisor/state.write_launch_request` → `daemon._start_launched_campaigns`
  → `agent/autonomous_launch.prepare_launch_plan / launch_from_plan` →
  `CampaignScheduler` → `ProductionCollaborators.execute_target_facing` →
  `campaign_preparation.execute_authorized_operation` →
  `Guardian.register_envelope/check_authorization` → `CampaignManager.execute`
  (sixteen gates) → `campaign_lifecycle.BoundedCampaignCoordinator` → frozen
  runner → redacted retention → `Observation` → `CampaignScheduler._absorb`.
- **Call chain B** (single Studio operation) exists:
  `gui/api.py::_execute` → `_execute_studio`, which re-validates current scope
  immediately before every target-facing execution.
- `SchedulerCollaborators` (`agent/campaign_scheduler.py:603`) is a plain class
  with **zero fields and exactly five** duck-typed hooks: `offline_research`,
  `prepare`, `ensure_fresh_issuance`, `execute_target_facing`, `raise_input`.
  The scheduler calls no other collaborator method (verified: no `getattr`/
  `hasattr` on collaborators anywhere in the scheduler).
- Production wiring is `ProductionCollaborators` (`agent/autonomous_launch.py:268`),
  constructed at four sites in that module. The base class is deliberately inert:
  `ensure_fresh_issuance` returns `{"refreshed": False, ...}` so an unwired
  deployment parks rather than executes.
- The GUI action surface is `POST /api/actions` with 18 declared actions, each
  classified `LOCAL_STATE_CHANGE` / `HUMAN_DECISION` / `AUTHORIZED_INPUT` /
  `TARGET_FACING`.
- **The broker claim is now substantiated mechanically** (`tests/test_no_private_broker.py`):
  no chain module imports a broker/queue/database client; the state half of the
  chain owns no transport; there is exactly one transport seam
  (`campaign_preparation`, with an injectable opener).

### Not yet established

- Whether every Studio lifecycle state maps to a real cause end to end (the
  `CampaignStatus` enum has 8 values; each needs a rendering assertion).
- Whether restart safety holds for a **prepared-but-unexecuted** operation
  specifically. `test_supervisor_launch_integration.py` proves restart safety
  for *executed* work (an interrupted campaign resumes from checkpoint without
  duplicating); preparation durability has no equivalent test.
- CLI parity for autonomous campaigns: recon found `bbh campaign list`/`show`
  read only `CampaignManager` and are blind to durable autonomous campaigns
  (GAP-B), and there is no CLI for `answer_input`/`record_approval`/`pause`/
  `resume`/`stop` against the scheduler (GAP-A). Both are in Model 1's write
  set and unstarted.


---

### 2026-11-29 · W6 independent acceptance (appended by Model 6)

* Matrix: **36 PASS / 4 BLOCKED (A4, A9, D2, E1) / 1 MANUAL (A10) / 0 FAIL**.
* Full suite: **8481 passed, 7 skipped, 0 failed, 0 errors** (baseline
  8180/6/0; delta +301 passed, +1 skip; 39 of the new passes are W6's).
* Benchmark: 37 cases / 6 apps; observation precision **0.857** (12 TP / 2 FP),
  recall **1.000**, reproduction **1.000** (30/30), deterministic, 46/46 planned
  requests, 32 files / 35,207 bytes state per pass.
* Source analysis: Semgrep 1.187.0 executed locally on a 19-line corpus
  (3 findings → 3 runtime requirements, all `unverified_hypothesis`); CodeQL
  absent; whole-repo Semgrep not performed (333 s for 19 lines).
* A4 is **BLOCKED**: the Studio route refuses on the project's own `url_assets`
  scope evidence and the refusal escapes unshaped — filed as **B-8/B-9**.
* Campaign deliverable: **NOT PREPARED** (no operator approval; prerequisites
  P-1…P-6 in the report).
* Report: `docs/reports/W6_FINAL_ACCEPTANCE_2026-11-29.md`.

---

### 2026-11-29 · W3 hypothesis / comparison / chaining (appended by Model 3)

* **HANDED_OFF**. Gate honoured: started only after
  `SEMANTIC_CONTRACTS_READY.md` (Model 2).
* New: `agent/hypothesis_ledger.py` (`bbh-hypothesis-ledger-v1`),
  `agent/adaptive_planner.py` (`bbh-adaptive-plan-v1`),
  `agent/chain_validation.py` (`bbh-chain-validation-v1`),
  `agent/hypothesis_advisory.py` (`bbh-hypothesis-advisory-v1`).
  Modified additively: `agent/comparison_registry.py` (comparator packs +
  `bbh-comparison-ref-v1` emission).
* Seven required proofs pass against a real loopback vulnerable/fixed peer
  (`tests/fixtures/w3_authorization_app.py`); the fixed peer produces no
  candidate, a generic 200 and a nonce-only response produce none, an
  unresolved or model hop stays hypothetical, an inconclusive result selects a
  different strategy, an executed action is not rescheduled after restart, and
  a model suggestion cannot promote itself.
* Focused **81 passed**; integration **711 passed**; full suite
  **8627 passed / 7 skipped / 0 failed** (`.baseline_2026-11-29_w3_final.log`);
  Phase 31 **6/6**; memory validator **0/0/0**; A8 scan **0**; live requests
  **0** (loopback only).
* Four self-review defects fixed with tests (append-only history, executed-index
  consistency, denied-baseline expectation, candidate comparison references).
* Not integrated: scheduler/Studio wiring is Model 1's write set; the
  integration contract is `W3_INTEGRATION_CONTRACT.md`
  (`bbh-w3-runtime-integration-v1`).
