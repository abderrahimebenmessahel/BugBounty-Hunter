# Current Project State

**Updated:** 2026-11-21  
**Branch / HEAD:** `master` / `0903a528a395312990507ec71b986ff75156c165`  
**Working tree:** the 2026-11-19 and 2026-11-20 repairs are uncommitted, as are
pre-existing operator Console/GUI changes. No destructive cleanup, reset,
commit, or history rewrite was performed. Git tracks only 112 files; absence of
a source-file diff in `git diff` does not mean the file is unchanged.

## Start here

1. **Capability inventory and exact statuses:** `docs/engineering/PROJECT_CAPABILITY_REGISTRY.md`
2. **Change history and superseded fixes:** `docs/engineering/PROJECT_CHANGE_LEDGER.md`
3. **Source-linked production map:** `docs/engineering/PRODUCTION_ARCHITECTURE_MAP.md`
4. **Operator procedure:** `docs/OPERATOR_RUNBOOK.md`
5. **Current handoff:** this file, updated at the end of each engineering task.

Latest three chronological reports:

- `docs/reports/ENGINEERING_AUDIT_2026-11-20.md`
- `docs/reports/ENGINEERING_REPAIR_2026-11-20.md`
- `docs/reports/ENGINEERING_VERIFICATION_2026-11-20.md`
- `docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`

The repair and verification reports carry 2026-11-21 acceptance addenda. The
previous audit/repair/verification series (2026-11-19) remains preserved.

## Current architecture entry points

- **Autonomous campaign:** Operator Console/Campaign Studio → durable launch
  request → `bugbounty/run_supervisor/daemon.py` →
  `agent/autonomous_launch.py` → `agent/campaign_scheduler.py` → production
  collaborators → `agent/campaign_preparation.py::execute_authorized_operation`.
- **Independent reproduction:** candidate + exact recipe → pending operator
  intent → distinct second-pass approval → supervisor advance →
  `agent/independent_reproduction.py` → fresh prepared roots and final approval
  → the same shared driver/frozen runner → durable outcome merge.
- **Operator Console:** `agent/operator_console.py` summarizes launched
  campaigns and links to `#/studio/campaign/<id>`; that route opens the same
  live controller. Run-store and CampaignManager workflows remain separate.
- **Campaign Studio:** readiness and launch, observations, relationships,
  candidates, recipes, verification outcomes and allowlisted JSON export.

## Recently completed work (2026-11-20)

- Implemented genuine second-pass reproduction for `principal_differential_v1`:
  fresh roots and one-request budgets, distinct operator-approved second
  context, final approval, real shared-driver/frozen-runner execution, and
  `SUPPORTED`/`REFUTED`/`INCONCLUSIVE`/`BLOCKED` outcomes. The simulator is not
  used.
- Added exact target inputs and normalized CSP-nonce-safe comparison to new
  candidate recipes; unsupported/incomplete candidates are blocked, not guessed.
- Added durable verification intent/outcome state, idempotent merge, recovery,
  candidate/status persistence and monotonic confirmation. Conflicting terminal
  outcomes require operator review instead of silently downgrading.
- Completed the console/studio lifecycle: cached-scope readiness, continuous
  polling, all three issuance/final approval references, candidate and
  verification panels, actual JSON export and launched-campaign deep links.
- Corrected root-first credential issuance for second principals with a legacy
  campaign-plan fallback, and scheduler scope-cache handle resolution.
- Added `tests/test_independent_reproduction.py`: **25 real loopback tests**.

## Live acceptance and final repairs (2026-11-21)

- Completed Booking.com campaign `camp-discovery-8a4e52bc7712`: two approved
  observations on `account.booking.com`, distinct roots/manager campaigns and
  authorization IDs. Raw digests differed; normalized bounded evidence was
  identical. **No candidate and no reproduction attempt.** Campaign stopped with
  a truthful final report.
- Protected demonstrated chains from hypothetical exploration/result caps;
  enforced directed-path continuity, principal capability contracts, distinct
  opaque principals, normalized response support, and exact verification-snapshot
  comparators.
- Wired actual Guardian verdicts and durable approved-rate Solver recoveries to
  the existing bot journal. Later operations receive fresh deadlines and one
  repair cycle each, without polling duplicates.
- Final independent review: **SHIP**. Reproduction suite now **29 tests**; no
  real vulnerability or real-program independent verification is claimed.

## Campaign 2 execution and incidents (2026-11-21)

- Adopted `camp-coverage-6249f9310ee0` through Campaign Studio and selected
  `1996.merchandise.booking.com`, the only planner-eligible host with no previous
  request. Current scope permits testing but marks it not bounty-eligible.
- Added two fresh principal observations under distinct roots/manager campaigns;
  both were 403/118 bytes with identical raw and normalized digests. **No
  candidate or reproduction attempt.** Campaign stopped at 9 total requests
  (7 historical + 2 new); broader pending work was not approved.
- Restarted stale GUI/supervisor processes with their normal launchers, repaired
  the per-asset budget selection loop, and converted legacy missing principal
  inputs into durable input requests with no-approval attempt recovery.
- Incident/integration verification: **148 passed**, 280.18s. Frozen Phase 31
  remains 6/6 and canonical memory 0/0.
- Reports: `CAMPAIGN2_EXECUTION_2026-11-21.md`,
  `CAMPAIGN2_INCIDENT_REPAIR_2026-11-21.md`,
  `CAMPAIGN2_VULNERABILITY_RESEARCH_2026-11-21.md`, and
  `CAMPAIGN2_NEXT_READINESS_2026-11-21.md` under `docs/reports/`.

## Verification status

- Focused compatibility/integration set: **715 passed**, 364.04s.
- Independent-reproduction end-to-end: **29 passed** using real authenticated
  loopback execution through the production driver.
- Final full regression: **8003 passed / 5 skipped / 0 failed**, 32 subtests
  passed, 35 warnings, exit 0, 926.88s.
- Phase 31 frozen artifacts: **6/6 match** before and after; no re-pin.
- Memory integrity: **0 errors / 0 warnings**.
- Independent code review after iterative findings and repairs: **SHIP**.
- Campaign 2 incident/integration set: **148 passed**, 280.18s.
- Live verification: four authorized Booking.com observations are durably
  retained across Campaigns 1 and 2. Both principal pairs are normalized-
  indistinguishable, so there is no candidate and no reproduction outcome. No
  real vulnerability is claimed or independently reproduced against a real
  program.

## Unresolved issues and blockers

1. **No real candidate exists for the Booking.com campaign and all original
   envelopes are expired.** Fresh exact-target authorization, a distinct second
   context and current final approval are required. Earlier indistinguishable
   responses are not candidates to promote.
2. **Independent reproduction is comparator-bounded.** Only
   `principal_differential_v1` is operational. Other candidate shapes without a
   deterministic comparator or exact inputs remain `BLOCKED`, never promoted.
3. **No autonomous program-exhaustion transition.** Run-level demotion occurs
   only on a later operator-requested run; changing it is a policy decision.
4. **Historical scope records:** 138 explicit-v1 plus nine versionless records
   were not batch-migrated. Re-ingest a selected program from its authority
   with explicit semantics rather than silently rewriting historical evidence.
5. **Report vocabulary remains strict:** supported reproduction of a normalized
   observation is not automatically a bounty-grade vulnerability verdict.

## Exact next recommended action

**Do not reproduce either normalized-identical principal pair or bulk-approve
pending queues.** All 48 planner-eligible hosts now have at least one request;
zero untouched hosts remain. On the next campaign, refresh scope and select a
new evidence-backed capability on an in-scope asset with fresh exact approval,
authorization, final approval, budget and authorized credential references.
Reproduce only a genuine candidate under a distinct second-pass context. See
`docs/reports/CAMPAIGN2_NEXT_READINESS_2026-11-21.md` and
`docs/OPERATOR_RUNBOOK.md`; real-program `INDEPENDENTLY_VERIFIED` remains
unproven.

## Exact verification commands

Run from the repository root:

```bash
# Real independent-reproduction integration (29 tests)
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_independent_reproduction.py -q

# Focused compatibility/integration set (715 tests)
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_independent_reproduction.py \
  tests/test_engineering_audit_repairs_2026_11_19.py \
  tests/test_candidate_finding.py tests/test_platform_finds_real_vulnerability.py \
  tests/test_chain_discovery.py tests/test_chain_composer.py \
  tests/test_chain_builder.py tests/test_autonomous_campaign.py \
  tests/test_autonomous_launch_gui.py tests/test_bounded_live_campaign_view.py \
  tests/test_campaign_studio_controls.py tests/test_campaign_studio_workflow.py \
  tests/test_operator_console.py tests/test_operator_gui.py \
  tests/test_orchestration_integration.py tests/test_integrated_authentication.py \
  tests/test_differential_cycle_no_stubs.py \
  tests/test_principal_differential_authorization_context.py \
  tests/test_phase31_local_end_to_end.py \
  tests/test_guardian_reaches_every_execution_path.py \
  tests/test_credential_transport_matrix.py tests/test_secret_canary_containment.py \
  tests/test_scope_path_shapes.py tests/test_principal_pair_planning.py \
  tests/test_campaign_manager.py tests/test_campaign_lifecycle.py \
  tests/test_supervisor_launch_integration.py tests/test_supervisor_bounded_recovery.py \
  tests/test_capability_input_forms.py tests/test_automatic_issuance_refresh.py \
  -q --tb=short

# Full regression
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests -q --tb=short

# Integrity and frozen boundaries
python tools/memory_integrity_validator.py
python tools/check_phase31_frozen_fingerprints.py
```

The `PYTEST_ADDOPTS` setting is required on this Windows host because Smart App
Control blocks hypothesis's native extension; it is an environment workaround,
not a test modification.

## Multi-class unified campaign handoff (2026-11-24)

The existing `comprehensive` campaign is now the single multi-class workflow;
no second campaign engine was added. **Stage A** performs applicability-driven
per-asset research through the same approval, Guardian, scope, budget and Phase
31 path. **Stage B** performs incremental and final campaign-wide correlation
using durable evidence fingerprints. Family coverage distinguishes completed,
pending, awaiting-operator, inconclusive, failed and hypothesis-only work.

Durable family evidence is atomic, bounded, provenance-bearing and
reload-validated. Raw bodies, snippets, credentials and URL query values are
excluded from family artifacts and public views. Exact operation/evidence
parentage, normalized content deltas and real second contexts are required
before candidates or verification are created. Only `principal_differential_v1`
currently supports independent reproduction; other candidates expose
`verification_blocked`, not a Start control or a vulnerability verdict.

Campaign Studio and Operator Console expose Stage A/Stage B progress, family
coverage, blockers, chains, candidates, verification eligibility and separate
verification request accounting. CORS and traversal need attested input/transport
contracts; POST/mutation/race/GraphQL-mutation/BOPLA/blind-SSRF remain blocked or
offline rather than being reported as completed coverage.

Current integration reports are `MULTI_CLASS_ENGINEERING_AUDIT.md`,
`MULTI_CLASS_ENGINEERING_REPAIR.md`, and
`MULTI_CLASS_ENGINEERING_VERIFICATION.md`. Real-program vulnerability discovery
and real-program independent verification remain unproven; all integration proof
uses caller-owned loopback fixtures and no live target requests.

Additional focused commands:

```bash
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest \
  tests/test_multi_class_research.py \
  tests/test_multi_class_end_to_end.py \
  tests/test_multi_class_security_repairs.py \
  tests/test_comparator_chain_security_repairs.py -q --tb=short
```

Full-suite result and exact log are recorded in
`MULTI_CLASS_ENGINEERING_VERIFICATION.md`.

## Real-program acceptance handoff (2026-11-25/26)

One real Whatnot campaign ran through the actual Campaign Studio and a private
supervisor: `camp-comprehensive-e7c486245644`, comprehensive mode, 7/8 effective
requests. Seven exact fingerprint-bound GETs were approved and executed with
retained response evidence. Three follow-on operations remain pending. Final
state is `awaiting_input`; all four assets are `waiting_for_input`, Stage A has
0 completed/30 family rows, Stage B is complete with **0 candidates**, and no
verification request or outcome exists.

The run found and repaired seven production defects: polling erased Studio forms;
404/302 evidence could become candidate/family conclusions; stale candidates and
Stage-B counts survived reconciliation; empty reflection derivation crashed;
durable input requests duplicated; recovery/exhaustion overclaimed assessed
assets; HTTP-error family rows read `not_indicated`. Focused acceptance:
**171 passed**; definitive full regression **8,112 passed, 5 skipped, 32
subtests**. Frozen fingerprints 6/6 and memory integrity 0/0.

This is **not** a vulnerability result. Every executed response was 404/302 and
did not establish application semantics. Remaining external decisions are a
second principal, credential reference, exact workflow/OpenAPI/endpoint paths,
fetch input, one optional budget increase, and the conditional `www.whatnot.com`
review. Full report: `OPERATIONAL_ACCEPTANCE_2026-11-25.md`.

## Booking evidence-first sprint (2026-11-27)

Whatnot’s 19 questions were triaged as 0 auto-derivable, 17 operator-required and
2 low-value; its state remains resumable at 7/8 with 0 candidates. Booking.com
(`1078`) was selected for its active bounty, 49 eligible assets and existing
two-principal credential references. Five exact GETs executed: two redirects,
two 200 responses from `account.booking.com`, and one authenticated request that
still returned a login redirect. Normalized body content was identical across
the duplicate-binding pair.

Booking is parked at 5/24 with 1 observation-level candidate, 0 verification
requests/outcomes, 197 pending inputs and 146 pending approvals. Three defects
were repaired: answers have their own atomic durable journal, exact approvals
have one too (both survive stale supervisor writes), and OpenAPI no longer
auto-plans a placeholder path. Focused tests passed 43/34/48; definitive full
regression **8,115 passed, 5 skipped, 32 subtests**; Phase31 6/6 and memory 0/0.
SolverBot passed 10 controlled fault tests and correctly requires the operator
for authorization faults; it did not autonomously edit code. Highest gap:
evidence-grounded endpoint/parameter discovery with provenance. Full report:
`RESEARCH_SPRINT_2026-11-27.md`.
