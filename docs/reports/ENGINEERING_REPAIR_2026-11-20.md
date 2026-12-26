# Engineering repair report — 2026-11-20

Companion to `ENGINEERING_AUDIT_2026-11-20.md`. This pass connects the existing
platform rather than replacing it. No frozen Phase 31 artifact changed, no
authorization or approval was invented, and no live target request was made.

## 1. G1 — real independent reproduction executor

**Root cause:** `controlled_verification.py` is an isolated simulator and no
production component executed a candidate recipe under independent authority.

**Implemented:** `agent/independent_reproduction.py` consumes an actual
candidate and recipe. Every recipe step gets a fresh one-request prepared root,
then follows the existing services:

`prepare_campaign` → `issue_operation` → `record_execution_approval` →
`execution_approval_valid` → `execute_authorized_operation`.

The operator must supply distinct second-pass approval, authorization and
final-approval references. Original references and original authorization IDs
are refused. Credential handling uses only the existing opaque reference names;
no value is accepted or persisted. Non-GET recipes, missing inputs, invalid
approvals, reused roots, missing evidence and unavailable comparators fail as
`BLOCKED` rather than being guessed or promoted.

The executor persists `SUPPORTED`, `REFUTED`, `INCONCLUSIVE` and `BLOCKED`
records with per-step root, authorization, derived response facts and request
counts. `SUPPORTED` means the candidate's normalized observation was reproduced;
it is not a bounty-grade vulnerability verdict.

## 2. G2 — exact recipe and deterministic comparison

- `agent/response_observation.py` now retains `normalized_body_digest` alongside
  the raw digest, computed over the same bounded preview after replacing only
  CSP nonce values. No additional body material is retained.
- `agent/campaign_scheduler.py::_observation_snapshot` now carries normalized
  digests and exact `target_inputs` (including the asset hostname) while
  excluding secret-shaped input names. Missing required inputs block execution.
- `agent/candidate_finding.py` includes those inputs and a
  `principal_differential_v1` comparator only when two real observations share
  target/capability and differ in status, normalized digest or length. Identical
  normalized observations and unsupported capabilities have no comparator and
  cannot be promoted.

Comparator outcomes are strict: every original differential field differing
again is `SUPPORTED`; every such field becoming identical is `REFUTED`; denial
or partial/missing evidence is `INCONCLUSIVE`. The original evidence alone is
never accepted as independent proof.

## 3. G3 — scheduler verification lifecycle

`SchedulerState` now serializes `verification_requests` and
`verification_outcomes`, with matching report fields. `_analyze_chains` creates
inert pending intent for each candidate. `start_verification` records operator
approval without running anything. The supervisor's `_advance_verification`
executes one approved attempt through the real path and merges its durable
outcome idempotently.

Merge checks finding/campaign/program/recipe binding and requires distinct
roots, real requests, non-original authorization and retained observation
digests before accepting `SUPPORTED` or `REFUTED`. It preserves existing
candidates, appends outcomes, and marks conflicting terminal outcomes for
operator review instead of flapping status. Only a supported outcome creates a
single `confirmed_finding` observation and updates candidate/asset state.
Confirmation is monotonic against later unrelated observations.

Recovery merges a durable interrupted outcome without reissuing requests. If no
outcome exists, the attempt is honestly `BLOCKED` and needs a fresh approved
attempt. A scope-handle defect found by the loopback guard was fixed: scheduler
advance now resolves cached scope using `handle_for_program` rather than falling
through to an unintended control-plane fetch.

## 4. G4 — Operator Console and Campaign Studio lifecycle

The existing `launch_campaign` remains the single real start. New integration:

- `launch_readiness`: cached-scope-only preflight using the same planner, with
  eligible/excluded assets, budgets, blockers, supervisor state and the separate
  independent-reproduction prerequisite. No implicit scope fetch.
- `launch_candidate`: allowlisted candidate + verification-outcome JSON bundle;
  no raw body preview or arbitrary observation detail. The Studio downloads it
  as an actual JSON file.
- `launch_start_verification`: durable operator intent only; the supervisor
  performs any execution later.
- Launch state now includes candidates, verification records, differential
  facts, recent events and `paused_by`.
- The Studio shows readiness, observations, relationships, chains, candidates,
  recipes, verification outcomes, resource consumption and recent events. Its
  approval form now supplies issuance approval, authorization and final
  approval references. Polling continues through running/waiting states and
  stops only at terminal states; controls are gated by actual state.
- `#/studio/campaign/<id>` opens the same live controller. Operator Console
  cards summarize launched campaigns and link to it; run-store inputs are not
  cross-posted to scheduler handlers.
- Existing root-first credential issuance was corrected for second principals,
  with the campaign plan retained only as a legacy fallback for older roots.

The action catalogue intentionally grows by one action and the launch route
count from four to six. Contract tests were updated accordingly; missing
candidate IDs return 404.

## 5. Evidence produced so far

`tests/test_independent_reproduction.py` has **9 passing tests** covering real
loopback supported/refuted/inconclusive/blocked outcomes, GUI intent/export,
restart/idempotence, conflict preservation, cached-scope readiness, console
aggregation and credential-leak/loopback assertions. It executes real HTTPS
requests through the production runner, not a mocked transport.

The focused compatibility selection passed 442 tests plus the corrected action
catalogue test separately (443 selected tests in total). It includes candidates,
chains, scheduler, GUI, authentication, Guardian, credential transport, secret
canaries and scope shapes. A full regression is running; its exact result and
the independent review verdict belong in the verification report.

## 6. Changed files

- `agent/independent_reproduction.py` (new)
- `agent/candidate_finding.py`
- `agent/response_observation.py`
- `agent/campaign_scheduler.py`
- `agent/autonomous_launch.py`
- `agent/operator_console.py`
- `bugbounty/gui/api.py`
- `bugbounty/gui/static/js/views/campaign-studio.js`
- `bugbounty/gui/static/js/views/console.js`
- `bugbounty/gui/static/js/router.js`
- `tests/test_independent_reproduction.py` (new)
- API-contract tests for launch routes/actions

## 7. Unresolved limitations

- There is no real Booking.com candidate to reproduce and all original
  envelopes are expired. A fresh exact-target envelope, distinct second context,
  current final approval and resolvable credential references remain operator
  prerequisites. This task did not create them.
- `principal_differential_v1` is the first comparator. Other candidate shapes
  without deterministic comparison remain `BLOCKED`; they are not promoted.
- Older candidates lacking exact target inputs are also `BLOCKED`, never
  reconstructed by guessing.
- Offline loopback evidence establishes IMPLEMENTED/INTEGRATED/TESTED, not
  real-program LIVE_VERIFIED or an independently reproduced vulnerability.
- The independent reviewer has not yet returned its verdict; the final full
  regression and any review fixes are recorded in the verification report.

## 8. Independent-review findings and their resolution

The first independent reviewer returned **DO-NOT-SHIP** on nine integration
defects. All were repaired with production-path tests:

1. **Supervisor wake-up:** `launch_start_verification` now writes a durable
   `orchestration/verification_requests/<id>.json` task. The supervisor's new
   `_advance_verification_requests` claims the campaign lease and advances only
   that task—never `resume_campaign` or unrelated work. Awaiting/terminal
   campaigns can advance verification, while operator pause,
   stopped/failed/blocked states and another live worker leave it pending.
   `RunSupervisor` accepts optional fixture-only credential-store injection;
   production defaults remain unchanged. The supported test now uses
   `RunSupervisor.run_once` and take-once evidence, plus an operator-pause case.
2. **Derivation timing:** `_ensure_verification_requests` also runs after new
   candidates are appended, with a scheduler derivation test.
3. **Evidence validation:** supported/refuted merge now checks schema, distinct
   nonempty auth IDs, issued target/capability, pre-execution approval binding,
   one-request ledgers, exact response observations, and recomputes the verdict
   from those records. Fabricated, shared-authority and tampered outcomes fail.
4. **Reference independence:** all three references are pairwise distinct and
   disjoint from the union of original references; cross-role reuse and
   incomplete original provenance fail before any request.
5. **Normalization:** raw digests are never a normalization fallback. Missing
   original normalized evidence blocks; missing reproduction normalization is
   inconclusive. Single-quoted and unquoted CSP nonces normalize correctly.
6. **Intent-only GUI:** a bare scheduler records approval, so missing/corrupt
   scope cache cannot trigger a control-plane fetch, with a negative test.
7. **Retries:** finished non-supporting attempts can be explicitly retried with
   new attempt-numbered requests and fresh independence snapshots; a blocked
   attempt then succeeds through `RunSupervisor`.
8. **Conflicts:** supported-after-refuted preserves `refuted` plus
   `verification_review_required` and emits no confirmation observation or
   coverage transition. Confirmation is also deduplicated by finding ID.
9. **Export:** recursive URL-query and secret-value scrubbing covers candidate
   and verification steps; canaries prove no signed URL or nested secret value
   reaches the downloaded bundle.

The post-execution approval check was corrected separately: consumption changes
the envelope fingerprint, so recovery verifies the recorded approval against the
issued context's pre-execution binding instead of recomputing the changed
envelope. The regression file now has **19 passing tests** and the focused
compatibility set has **453 passing tests**. The final full-suite result and
re-review verdict are recorded in the verification report.

## 9. Crash reconciliation, exact binding, GUI retry and provenance closure

The next reviewer found four more defects, now repaired:

1. **Crash-safe handoffs:** every supervisor pass calls
   `_reconcile_verification_requests`. Approved-but-unqueued tasks are recreated
   from durable scheduler state. Running/taken attempts advance directly:
   existing outcomes merge without replay, while an interrupted attempt with no
   outcome becomes `BLOCKED` instead of executing again. Tests cover a crash
   between approval and task persistence, taken-with-outcome, and
   taken-without-outcome.
2. **Exact task binding:** `_advance_verification` now accepts
   `verification_request_id` and validates campaign/finding binding before doing
   work. A two-candidate reverse-approval-order test proves the named request,
   not the first approved request, executes.
3. **GUI retry:** `latestVerificationRequest` selects the highest attempt and
   `retryableVerificationOutcome` exposes a Retry form only for finished
   non-supported outcomes. A Node test executes the actual helper with two
   attempts; supported results are not retryable.
4. **Original provenance completeness:** `_original_reference_snapshot` requires
   every cited original authorization to map to recoverable approval,
   authorization and final-approval records. Requests carry
   `original_reference_provenance_complete`; approval and execution both fail
   closed when it is false. Deleting an original approval record now blocks
   instead of producing an empty reusable reference set.

The reproduction file now has **25 passing tests** and the focused compatibility
set has **459 passing tests**. Final full regression: **7988 passed / 5 skipped /
0 failed**, 32 subtests passed, exit 0, 915.10s. The final independent reviewer
returned **“No unresolved critical defects… SHIP.”**

## 10. Live-acceptance repairs and review addendum — 2026-11-21

The real Booking.com acceptance (`camp-discovery-8a4e52bc7712`) exercised the
integrated path with two approved requests. Its normalized bounded evidence was
indistinguishable and produced no candidate. Source review against that durable
evidence then found integration defects that earlier fixtures had not covered.
All repairs below stay on the existing scheduler/composer/driver path; no frozen
artifact changed and no additional target request was used for verification.

1. **Operation-specific planning and roots.** Differential plans contain both
   principal operations plus their offline hypothesis. Prepared roots are keyed
   by operation fingerprint and manager IDs include operation identity, so the
   principals cannot overwrite each other's root, ledger, or one-shot replay
   state. Required inputs initially make BOTH operations class-2 preparation;
   the existing answer/resume path makes them target-facing only after the
   operator supplies the reference. This preserves the established input-form
   contract instead of labeling an unresolved action class 3.
2. **Demonstrated-chain retention.** Supported edges now receive a separate
   bounded exploration pass, and demonstrated chains occupy the bounded result
   before hypotheses. A 70-hypothesis production-shaped regression proves that
   a real pair survives both budget and result-cap competition. Increasing the
   cap was deliberately not used as a workaround.
3. **Traversal orientation and continuity.** Directed edges walk only forward;
   only the symmetric principal-differential relation may walk backward. Each
   walked edge retains its actual orientation, adjacent transitions must connect,
   and directed/symmetric deduplication uses the corresponding path identity.
   A↔B is one comparison, not two candidates.
4. **Truthful principal support and candidates.** Principal support now requires
   a contract that declares distinct principals, distinct authorization IDs and
   opaque credential references, one exact target/capability, complete normalized
   evidence, and at least one differing response field. Non-differential
   capabilities and normalized-identical pairs stay hypothetical with specific
   reasons. `derive_candidate_finding` refuses a principal-differential chain
   without `principal_differential_v1`; verification intent and approval enforce
   the same comparator on the exact request snapshot.
5. **Actual Guardian and Solver journaling.** The shared driver accepts an
   optional observer and forwards the one real Guardian verdict. Production
   launch/resume/rebuild and independent reproduction connect that observer to
   the existing SchedulerBots journal. New approved rate deferrals are queued
   until the atomic state write succeeds, then produce one Guardian event and
   one Solver detect/diagnose/recovery sequence with durable read-back. The
   pop-before-record flush is reentrancy-safe; polling creates no duplicates and
   observer failure cannot alter authority.
6. **Fresh deferral identity.** A new operation or expired retry receives a new
   deadline based on its own park record; an unexpired retry remains quiet. A
   three-operation same-asset/same-capability test proves increasing deadlines,
   one journal cycle per operation, no polling duplicates, and eventual
   execution. An expired mapping can no longer erase a fresh deferral or
   suppress its repair record.
7. **Fixtures aligned to production contracts.** Older root fixtures now use
   operation fingerprints, and differential fixtures include the normalized
   evidence their own documentation describes. No production fallback was added
   for incomplete synthetic objects or raw-digest-only evidence.

The stopped campaign remains historical evidence and was not rewritten. A
read-only replay through the repaired code classifies its pair as hypothetical
and normalized-indistinguishable, with no demonstrated chain or candidate. The
full live-acceptance account is `docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`.
Exact focused/full verification and the final independent verdict are recorded
in the verification addendum.
