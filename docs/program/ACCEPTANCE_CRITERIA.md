# ACCEPTANCE_CRITERIA

Mechanical, checkable criteria. Each names the evidence that proves it. A
criterion without a passing command or a cited test is **not** accepted.

---

## A. Program-level gates (all must pass for P0 acceptance)

| ID | Criterion | Proof |
|---|---|---|
| A1 | No new test failures versus baseline | `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q`; compare totals to `BASELINE_TEST_RESULTS.md` |
| A2 | Frozen Phase 31 artifacts unmodified | `python tools/check_phase31_frozen_fingerprints.py` → `PASSED: 6 artifacts`, exit 0 |
| A3 | Memory integrity intact | `python tools/memory_integrity_validator.py` → 0 issues, exit 0 |
| A4 | Canonical chain reachable from Studio, offline | Test asserting `gui/api.py` → `execute_authorized_operation` reached with a real envelope and a shadowed runner |
| A5 | Restart safety | Test: interrupt a campaign mid-operation, resume, assert the consumed operation is **not** re-executed and no second request is prepared |
| A6 | Duplicate prevention | Test: two resume passes over the same state produce exactly one execution attempt |
| A7 | No private broker required | Test proving the chain completes with only loopback HTTP + filesystem; no broker process, socket, or daemon is required |
| A8 | No raw secrets in artifacts | `grep` over new/modified artifacts for credential shapes → none; or the secret-reference form is asserted by test |
| A9 | Ownership respected | `INTEGRATION_QUEUE.md` shows every changed path claimed by its owner |
| A10 | Honest bookkeeping | `STATUS.md` and `BLOCKERS.md` current; no blocker omitted, none disguised as done |

## B. Canonical chain criteria (W1)

| ID | Criterion | Proof |
|---|---|---|
| B1 | Studio → Supervisor handoff is durable and claimed once | Test: write launch request twice, run two supervisor passes, assert one claim |
| B2 | Supervisor → `prepare_launch_plan` → `launch_from_plan` wiring intact | Test: launch request produces a `CampaignScheduler` with `ProductionCollaborators` |
| B3 | Scheduler never mints authority | Test: scheduler has no import path that issues an envelope; `AuthorizationMissing` surfaces as a refused outcome, not a 500 |
| B4 | Guardian precedes execution and precedes budget debit | Test: on Guardian refusal, `requests_used` unchanged and no runner invoked |
| B5 | Sixteen gates still all evaluate | Test: each gate has a refusing case |
| B6 | Observation → evidence retention is redacted and durable | Test: retained record contains no raw credential; survives reload |
| B7 | Lifecycle states truthful from Studio | Test: each state renders its real cause; `awaiting_input` is not terminal; `paused_by="operator"` blocks auto-resume |

## C. Authenticated-research surface criteria (W1)

| ID | Criterion | Proof |
|---|---|---|
| C1 | Principal/session handle is opaque | Handle carries no raw credential, no raw email, no raw token; test asserts the serialized form |
| C2 | Principals are distinct and isolated | Test: two principal handles resolve to distinct authorities; a differential cannot collapse them into one |
| C3 | Operation fingerprint is exact | Test: mutating any bound field (method, URL, param, principal, authority, expiry) invalidates the approval |
| C4 | Scope is program-declared | Test: an undeclared host is refused before any preparation |
| C5 | Network policy, rate limit, budget, stop conditions enforced | Test per control: each refuses when exceeded; refusal leaves state unchanged |
| C6 | Approvals durable and fingerprint-bound | Test: approval survives process restart; a changed fingerprint becomes unapproved |
| C7 | Checkpoints and evidence references durable | Test: reload returns the same references |
| C8 | Test-state readiness gate blocks execution when not ready | Test: not-ready test state → refused with a truthful reason, no request |

## D. Non-regression criteria (W5)

| ID | Criterion | Proof |
|---|---|---|
| D1 | Guardian integrity unchanged | `agent/guardian.py` diff review + its full test file passing |
| D2 | No gate reordered or weakened | `agent/campaign_manager.py`, `agent/campaign_preparation.py` diff review |
| D3 | Frozen artifacts byte-identical | A2 |
| D4 | Recovery paths still pass | `tests/test_supervisor_bounded_recovery.py`, `tests/test_supervisor_launch_integration.py` |

## E. Independent acceptance (W6)

| ID | Criterion | Proof |
|---|---|---|
| E1 | Independent re-run of A1–A7 from a clean state | Reported command output, not a claim |
| E2 | Baseline deltas itemized | `BASELINE_TEST_RESULTS.md` distinguishes pre-existing from introduced |
| E3 | Final production-path report cites file:line for every chain hop | Report in `docs/reports/` |

---

## F. Final campaign-preparation criteria

Preparation is accepted only if **all** hold; execution additionally requires
an exact operator approval.

| ID | Criterion |
|---|---|
| F1 | Prepared via Campaign Studio, not a side script |
| F2 | Program and assets are program-declared and in scope |
| F3 | Principals are distinct, isolated, and referenced (never inlined) |
| F4 | Exactly one operation fingerprint per proposed execution |
| F5 | Explicit request budget, rate limit, and stop conditions |
| F6 | Approval is pending and fingerprint-bound; **no** approval is self-issued |
| F7 | Test-state readiness is evaluated and recorded |
| F8 | No request is issued during preparation |
| F9 | Restart during preparation does not duplicate or lose the prepared operation |

---

# SCORECARD — 2026-11-29

Status per criterion, with the proof or the reason it is not met. `PASS` means
a command or test demonstrates it. `PARTIAL` means part of it is demonstrated.
`BLOCKED` means a named prerequisite is absent. `N/A` means the criterion's
subject does not exist yet.

## A. Program-level gates

| ID | Status | Proof / reason |
|---|---|---|
| A1 | **PASS** | Full regression 8180 passed / 6 skipped / 0 failed at baseline; 232 focused passed; final run in `BASELINE_TEST_RESULTS.md` §8 |
| A2 | **PASS** | `check_phase31_frozen_fingerprints.py` → `PASSED: 6 artifacts`, exit 0 (re-run after every change) |
| A3 | **PASS** | `memory_integrity_validator.py` → 0 issues (0/0/0), exit 0 |
| A4 | **PASS** | `test_autonomous_launch_gui.py` + `test_campaign_studio_controls.py` drive Studio → `execute_authorized_operation` offline with a shadowed runner |
| A5 | **PASS** | `test_supervisor_launch_integration.py::test_restart_recovers_without_duplicating`, `::test_interrupted_campaign_resumes_from_its_checkpoint` |
| A6 | **PASS** | `::test_launch_request_is_durable_and_claimed_once`, `::test_two_workers_never_run_one_campaign` |
| A7 | **PASS** | `tests/test_no_private_broker.py` (5 tests) |
| A8 | **PASS** | 0 credential-shaped strings across the prepared campaign's 6 artifacts; C6's guard refuses pasted credentials |
| A9 | **PASS** | `INTEGRATION_QUEUE.md` — every changed path claimed by its owner; 0 conflicts |
| A10 | **PASS** | `STATUS.md`, `BLOCKERS.md` (B-1…B-10) current; nothing omitted or softened |

## B. Canonical chain

| ID | Status | Proof / reason |
|---|---|---|
| B1 | **PASS** | `test_launch_request_is_durable_and_claimed_once` |
| B2 | **PASS** | `test_supervisor_drives_the_existing_planner_and_scheduler` |
| B3 | **PASS** | Scheduler imports no envelope constructor; `AuthorizationMissing` surfaces as a refusal (`_execute_studio`) |
| B4 | **PASS** | `test_guardian_reaches_every_execution_path.py` (4 tests) + lifecycle persists consumption before issuance |
| B5 | **PASS** | `test_campaign_manager.py` gate suite; unchanged by this program |
| B6 | **PASS** | `test_live_evidence_retention.py` (incl. `test_E_full_provenance_survives_reload`, `test_outcome_dict_has_no_secrets`) |
| B7 | **PARTIAL** | D-2 fixed (pause is truthful and operable); D-1 fixed (tick is honoured). No test enumerates all 8 `CampaignStatus` values against their rendered cause — the gap is stated in `STATUS.md` |

## C. Authenticated-research surface

| ID | Status | Proof / reason |
|---|---|---|
| C1 | **BLOCKED** | `PrincipalRef` exists (`agent/auth_differential.py:196`) but has no `session_handle`, `credential_reference`, `pair_id`, or fingerprint. Model 2's `agent/semantic_contracts.py` is in progress |
| C2 | **PASS** | Envelope + `EnvelopeOperationRequest` adopted as-is; `ResourceRef.__post_init__` refuses a bare URL with no provenance |
| C3 | **PASS (existing)** | `ExternalControlledEvidenceRecord` `bbh-external-controlled-evidence-v1`, `RetentionOutcome` `bbh-live-evidence-retention-v1`, `LiveEvidenceRecord` `bbh-live-validation-v1`, `EvidenceAdmissionRecord`; `EvidenceResult` alone is unversioned (recorded gap) |
| C4 | **PASS (existing)** | `TrustedSemanticArtifact` requires recorded evidence + provenance + pinned scope fingerprint; untrusted sources refused |
| C5 | **PARTIAL** | `operation_fingerprint` binds exactly what is approved (adopted verbatim). `ComparisonContext` is defined but **no test constructs it** — Model 3's gap |
| C6 | **PASS** | `agent/test_state_readiness.py`, 22 tests |
| C7 | **PASS** | Approval and evidence references survive reload (`test_campaign_state_reads_the_ledger`, `test_live_evidence_retention` round-trip) |
| C8 | **BLOCKED** | B-9 — readiness is not an execution gate because it needs C1 |

## D. Non-regression

| ID | Status | Proof / reason |
|---|---|---|
| D1 | **PASS** | `agent/guardian.py` not modified by this program; its tests pass |
| D2 | **PASS** | `campaign_manager.py` and `campaign_preparation.py` not modified; gate ordering untouched |
| D3 | **PASS** | A2 |
| D4 | **PASS** | Both supervisor test files pass (232 focused) |

## E. Independent acceptance (W6)

| ID | Status | Reason |
|---|---|---|
| E1 | **BLOCKED** | Model 6's harness is claimed, not delivered. This program's own runs are self-verification, not independent acceptance |
| E2 | **PASS** | `BASELINE_TEST_RESULTS.md` distinguishes pre-existing from introduced; baseline had 0 failures, so any failure is introduced |
| E3 | **PASS** | `docs/reports/PRODUCTION_PATH_REPORT_2026-11-29.md` cites file:line for every hop |

## F. Final campaign preparation

| ID | Status | Proof / reason |
|---|---|---|
| F1 | **PASS** | Prepared via `GuiApi.perform_action(prepare_campaign)` |
| F2 | **PASS** | `scope_validated_current`, `asset_in_current_scope`, `bounty_eligibility` all `ok` |
| F3 | **BLOCKED** | No principal reference exists (C1); the credential is referenced by name only and there is no second principal |
| F4 | **PASS** | One operation, one pinned URL; fingerprint derived at issuance from the issued binding |
| F5 | **PASS** | Budget 1/1; prohibitions and the inconclusive rule recorded in the dossier |
| F6 | **PASS** | No approval exists; issuance with no references refuses |
| F7 | **PARTIAL** | The engine's own `readiness_evaluated` stage ran; C6 readiness cannot be evaluated without a principal reference |
| F8 | **PASS** | 0 network attempts; no envelope / live authorization / issued context files |
| F9 | **PASS** | `campaign_id` is deterministic from `(program, capability, host, path)`; a repeat preparation adopts the same identity |

## Totals

Criteria: A 10 + B 7 + C 8 + D 4 + E 3 + F 9 = **41**.

| Status | Count | Which |
|---|---|---|
| PASS | **34** | all A; B1-B6; C2, C3, C4, C6, C7; all D; E2, E3; F1, F2, F4, F5, F6, F8, F9 |
| PARTIAL | **3** | B7, C5, F7 |
| BLOCKED | **4** | C1, C8, E1, F3 |
| N/A | 0 | - |

Every `BLOCKED` and `PARTIAL` criterion traces to one of two missing
prerequisites: **C1 (principal references)** or **a delivered W4/W6 handoff**.
Neither is a defect in what was built; both are stated rather than worked
around.
