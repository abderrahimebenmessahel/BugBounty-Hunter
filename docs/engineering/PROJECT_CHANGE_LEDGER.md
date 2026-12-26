# Project Change Ledger

**Purpose:** durable record of significant engineering changes, their evidence,
and superseded attempts. Created 2026-11-19. Earlier history remains in
`PROJECT_MEMORY.md`, the dated operator reports, and the Phase 31 manifest
audit trail; this ledger does not replace or erase them.

## Ledger conventions

- **Status:** `VERIFIED`, `PARTIAL`, `BLOCKED`, `SUPERSEDED`, or `RESOLVED`.
- “Full regression” is a current command result, not a count copied from an
  older report.
- Frozen Phase 31 impact is stated for every entry. This 2026-11-19 repair
  pass changed no frozen artifact and required no re-pin.
- Historical reconstruction is limited to changes with durable reports or
  manifest records; it is not represented as an exhaustive ledger of all
  earlier work.

## Current repair pass — verification anchor

- Baseline before changes: **7919 passed / 5 skipped / 0 failed**, 963.13s.
- Focused post-review integration set: **459 passed**, 304.84s.
- Independent-reproduction end-to-end: **25 passed** using real authenticated
  loopback execution through the production driver.
- Final full regression after all fixes: **7988 passed / 5 skipped / 0
  failed**, 32 subtests passed, 35 warnings, exit 0, 915.10s.
- Frozen Phase 31: **6/6 match** before and after.
- Memory validator: **0 errors / 0 warnings**.
- Commands and log names are in `ENGINEERING_VERIFICATION_2026-11-19.md`.

## Live-acceptance repair pass — verification anchor 2026-11-21

- Real authorized acceptance: **2 requests**, distinct prepared roots/manager
  campaigns/authorizations, **0 candidates**, **0 reproduction attempts**.
- Real independent-reproduction integration: **29 passed**.
- Comprehensive focused integration: **715 passed**, 364.04s.
- Final full regression: **8003 passed / 5 skipped / 0 failed**, 32 subtests
  passed, 35 warnings, exit 0, 926.88s.
- Frozen Phase 31: **6/6 match**, no re-pin. Memory: **0 errors / 0 warnings**.
- Independent read-only review after all repair rounds: **SHIP**.
- Commands/log names and the intermediate 7999/5/2 run are preserved in
  `ENGINEERING_VERIFICATION_2026-11-20.md` §9 and
  `LIVE_ACCEPTANCE_2026-11-21.md`.

---

## CHG-2026-11-15-01 — Cookie transport channel (Option A)

- **Root cause:** the frozen adapter accepted only Authorization/Bearer-shaped
  credentials, so the operator's own session-cookie accounts could not be used.
- **Previous behavior:** cookie-authenticated requests were refused before the
  network.
- **Changed files:** `agent/http_get_evidence_adapter.py`,
  `tools/phase31_frozen_fingerprints.json`, credential transport tests.
- **Fix:** accept the fixed Cookie header and redact its full value; preserve
  construction-time foreign-header refusal.
- **Tests / regression:** `tests/test_integrated_authentication.py` (12),
  `tests/test_credential_transport_matrix.py`; report regression 7872/0.
- **Frozen impact:** deliberate re-pin with reason and operator Option A
  approval recorded in the manifest.
- **Status:** `VERIFIED`; redaction later strengthened by CHG-2026-11-17-01
  and CHG-2026-11-18-03.

## CHG-2026-11-16-01 — Integrated-authentication rehearsal isolation

- **Root cause:** two rehearsal suites replaced `socket.socket` without
  restoring it; a fixture read a module global instead of the class attribute.
- **Previous behavior:** later loopback suites failed at setup; the auth
  fixture could report success for anonymous requests.
- **Changed files:** `tests/test_insightly_driver_rehearsal.py`,
  `tests/test_insightly_tenant_differential_rehearsal.py`,
  `tests/fixtures/multi_scheme_auth_app.py`.
- **Fix:** restore socket state and make the fixture use the actual class
  credential table.
- **Tests / regression:** full suite caught both; 7872/0 after repair.
- **Frozen impact:** none.
- **Status:** `VERIFIED`.

## CHG-2026-11-17-01 — Cookie-component redaction

- **Root cause:** only the joined Cookie header was redacted; a target could
  echo an individual consent/session component into retained evidence.
- **Previous behavior:** a cookie component survived in a durable Booking.com
  artifact.
- **Changed files:** `agent/http_get_evidence_adapter.py`,
  `tests/test_credential_transport_matrix.py`, frozen manifest.
- **Fix:** split cookies on `;`, redact every `name=value` pair and component
  value; redact the already-leaked artifact with a disclosed note.
- **Tests / regression:** component and durable-artifact tests; full leak scan.
- **Frozen impact:** audited re-pin, reason recorded.
- **Status:** `SUPERSEDED` in part by CHG-2026-11-18-03 (short-value evidence
  preservation and percent-decoded forms); the component requirement remains.

## CHG-2026-11-17-02 — Path-scoped authorization defect recorded, initially not fixed

- **Root cause:** the adapter/validator reduced candidates to hostnames, and v1
  wildcard semantics made published path/wildcard assets unreachable.
- **Previous behavior:** published authenticated Booking.com surfaces could
  not be authorized even where the program declared them.
- **Changed files:** none in this record; the differential record deliberately
  left the authorization-basis decision to the operator.
- **Tests / evidence:** measured verdict table in
  `docs/principal-differential-booking-2026-11-17.md` Finding 2.
- **Frozen impact:** none at this stage.
- **Status:** `SUPERSEDED` by CHG-2026-11-18-01.

## CHG-2026-11-18-01 — Four scope shapes and path exclusions

- **Root cause:** no path-aware URL validation; path-shaped exclusions were
  treated as ambiguous wildcards capable of blocking the entire program.
- **Previous behavior:** valid path-scoped assets could not be honored; a
  narrow exclusion could over-block.
- **Changed files:** `scope_validator.py`, frozen adapter, program 1078 scope,
  `tests/test_scope_path_shapes.py`, manifest.
- **Fix:** additive `validate_url` path shapes and narrow path-prefix
  exclusions; preserve hostname-only `validate` contract; refresh 1078 at v2
  while preserving the pre-v2 record.
- **Tests / regression:** 43 shape tests including negatives; full suite caught
  an indentation defect in the first pin (141 failures) before the corrected
  pin passed.
- **Frozen impact:** deliberate re-pins with reasons, including the superseded
  defective first pin preserved in the manifest audit trail.
- **Approval:** operator-sanctioned scope-shape fix; no scope was widened beyond
  the published authority.
- **Status:** `VERIFIED`.

## CHG-2026-11-18-02 — Semantics-version plumbing (partial)

- **Root cause:** ingestion stamped no semantics version, so records loaded as
  legacy v1 and read wildcards as literals.
- **Previous behavior:** callers could not state how the scope had been read.
- **Changed files:** `ingestion/hackerone_scope_adapter.py`,
  `ingestion/hackerone_adapter.py`.
- **Fix:** merge functions accept an explicit version.
- **Tests / regression:** scope suites passed, but the live adapter caller was
  still unstated and its version check referenced an unimported constant.
- **Frozen impact:** none.
- **Status:** `SUPERSEDED` by CHG-2026-11-19-D1, which completed the caller
  and repaired the latent NameError.

## CHG-2026-11-18-03 — Evidence-preserving cookie redaction

- **Root cause:** redacting any bare component value replaced one-character
  values everywhere (for example `14px` became `[REDACTED]4px`); a
  percent-decoded component could still survive.
- **Previous behavior:** evidence could be mangled, and a decoded consent id
  could remain durable.
- **Changed files:** `agent/http_get_evidence_adapter.py`,
  `tests/test_credential_transport_matrix.py`, frozen manifest.
- **Fix:** always redact `name=value`; redact bare values only at ≥12 chars;
  cover percent-decoded forms.
- **Tests / regression:** 17 transport tests, leak scan over 45,554 artifacts,
  full suite green.
- **Frozen impact:** two audited re-pins with reasons on 2026-11-18.
- **Status:** `VERIFIED`.

## CHG-2026-11-18-04 — Guardian on the shared driver

- **Root cause:** Guardian participated in the orchestrator cycle but not every
  caller of the shared execution driver.
- **Previous behavior:** scheduler/supervisor/GUI execution could reach the
  manager without the shared-driver Guardian check.
- **Changed files:** `agent/campaign_preparation.py`,
  `tests/test_guardian_reaches_every_execution_path.py`.
- **Fix:** register/check Guardian before manager execution and before debit;
  stopped Guardian consumes zero requests.
- **Tests / regression:** focused Guardian tests and full suite green.
- **Frozen impact:** none (the caller-side driver is outside the six-file
  frozen set).
- **Status:** `VERIFIED`, with the run-scoped-vs-operation-scoped precision
  recorded in the capability registry.

---

## CHG-2026-11-19-A1 — Compose chains instead of swallowing TypeError

- **Issue / root cause:** `_composed_chains` used `dict(CandidateEdge)` and
  `dict(EdgeValidation)` on dataclasses; the exception was swallowed.
- **Previous behavior:** every pass returned no composed chains; no candidate
  findings were ever derived. Two live journal TypeErrors prove it.
- **Changed files:** `agent/campaign_scheduler.py`.
- **Fix:** use each record's `to_dict`, matching the state-store conversion.
- **Tests:** `test_engineering_audit_repairs_2026_11_19.py` end-to-end chain
  test, including production assignment; V1/V2/V3.
- **Frozen impact / approval:** none / no live approval required.
- **Status:** `VERIFIED` offline; not live-verified.

## CHG-2026-11-19-A2 — Make distinct-principal evidence supportable

- **Issue / root cause:** `principal_differential` was absent from EdgeType;
  generator, typed graph, and validator disagreed. `_knowledge_records` also
  dropped observation detail and the live runner spells authority `auth_id`.
- **Previous behavior:** 0 of 29,802 live edges supported; fresh live
  observations were anonymous to the differential rule.
- **Changed files:** `agent/vuln_chain.py`, `agent/chain_discovery.py`,
  `agent/campaign_scheduler.py`.
- **Fix:** add the edge type; validate both executed observations and distinct
  authority inside the validator; carry observation detail; accept both
  `authorization_id` and `auth_id` spellings.
- **Tests:** both field spellings, same-authority and non-observation
  negatives; V1/V2/V3.
- **Frozen impact / approval:** none / no live approval required.
- **Status:** `VERIFIED` offline; no live finding claimed.

## CHG-2026-11-19-A3 — Preserve candidates and composed chains

- **Issue / root cause:** `to_dict` omitted `candidate_findings`; production
  callers overwrote composed chains with the function return;
  `_chains_from_dicts` reset every chain to `status="hypothesis"`.
- **Previous behavior:** candidates would not survive persistence; composed
  chains and their demonstrated status disappeared on production assignment.
- **Changed files:** `agent/campaign_scheduler.py`, `agent/vuln_chain.py`.
- **Fix:** serialize candidates; append composed chains to the actual return
  list; preserve status through the dedup round trip.
- **Tests:** production-assignment and persistence tests in V1; chain suites;
  V2/V3.
- **Frozen impact / approval:** none / no live approval required.
- **Status:** `VERIFIED` offline.

## CHG-2026-11-19-A4 — Remove recorder and composer defects

- **Issue / root cause:** the candidate recorder called nonexistent
  `bots.exploit_result`; the composer called `_walk` twice per branch.
- **Previous behavior:** first candidate derivation would crash after deriving;
  the walk explored paths twice and consumed its budget twice.
- **Changed files:** `agent/campaign_scheduler.py`, `agent/chain_composer.py`.
- **Fix:** use `exploit_done` with durable string fields; remove duplicate
  recursion; align comments with observation-started one-hop chains.
- **Tests:** end-to-end candidate test; direct `_walk` test proving each path
  is recorded once; V1/V2/V3.
- **Frozen impact / approval:** none / no live approval required.
- **Status:** `VERIFIED` offline. Independent verification remains `BLOCKED`
  by missing real reproduction integration, not marked repaired.

## CHG-2026-11-19-B1 — Evidence-driven within-asset selection

- **Issue / root cause:** `_next_action` ignored evidence; all selection
  reasons repeated a plan-order literal.
- **Previous behavior:** derived follow-ups waited behind unrelated first-pass
  actions; the record could not explain why an action was chosen.
- **Changed files:** `agent/campaign_scheduler.py`.
- **Fix:** prefer evidence-derived actions within an asset and execution class;
  include all five derivation provenance keys; record the evidence reason;
  preserve cross-asset plan order and all attempted/parked/deferred/ceiling
  exclusions.
- **Tests:** within-asset preference, cross-asset boundary, every provenance
  key and empty-summary fallback; V1/V2/V3.
- **Frozen impact / approval:** none / no live approval required.
- **Status:** `VERIFIED` offline. No autonomous program-switch policy added.

## CHG-2026-11-19-C1C3 — Bridge ACL gate correctness

- **Issue / root cause:** unavailable ACL inspection read as clean;
  GENERIC_WRITE was missing; DENY ACEs were counted as writers; `checked` was
  initially added without being set on success (independent review finding).
- **Previous behavior:** the daemon could start with an unverified boundary or
  refuse for a nonexistent writer.
- **Changed files:** `bugbounty/hermes_bridge/perms.py`, `daemon.py`.
- **Fix:** refuse unverifiable Windows boundaries; include GENERIC_WRITE;
  ignore deny/audit ACEs; set `checked=True` after successful inspection;
  preserve the established “not scoped” foreign-writer message.
- **Tests:** mask/DENY/unavailable/success-checked tests plus existing bridge
  security suite; V1/V2/V3.
- **Frozen impact / approval:** none / ACL remediation remains operator action.
- **Status:** `VERIFIED`.

## CHG-2026-11-19-C4 — Safe input-queue redaction

- **Issue / root cause:** unlocked whole-queue rewrite could destroy a GUI
  append; fixed temp name; failed rewrite returned a false success count;
  unavailable lock initially degraded to an unsafe rewrite; torn lines could
  advance the consumption cursor.
- **Previous behavior:** operator input could be lost or falsely reported as
  masked.
- **Changed files:** `bugbounty/hermes_bridge/state.py`, `daemon.py`.
- **Fix:** cross-process lock around append/read/reset/rewrite; unique temp
  names; zero on failed or unlocked rewrite; pending cursor advances only over
  complete dict records.
- **Tests:** concurrent appender, failed replace, unavailable lock, temp
  cleanup, torn-tail replay; existing redaction/bridge suites; V1/V2/V3.
- **Frozen impact / approval:** none / no operator approval required.
- **Status:** `VERIFIED`.

## CHG-2026-11-19-C5C10 — GUI execution and truthful outcomes

- **Issues / root causes:** durable start request written before preflight;
  missing slug guard; unreadable envelope counted as already issued; key
  fragments could reach console output; settings None crashed research;
  AuthorizationMissing became a 500; the front end would toast a refused start
  as recorded.
- **Changed files:** `bugbounty/gui/api.py`,
  `bugbounty/gui/static/js/views/autonomous-run.js`,
  `bugbounty/hermes_bridge/daemon.py`,
  `tests/test_operator_runtime_end_to_end.py`.
- **Fix:** preflight before durable write; no request on refusal and matching
  view refusal; slug/settings guards; fail-closed envelope idempotence;
  redact displayed key fragments; surface AuthorizationMissing as refusal.
- **Tests:** V1 route/view/credential tests; runtime end-to-end refusal test;
  V2/V3.
- **Frozen impact / approval:** none / no new live action authorized.
- **Status:** `VERIFIED`.

## CHG-2026-11-19-D1 — Complete live ingestion semantics statement

- **Issue / root cause:** the live adapter passed no version, and its merge
  check referenced an unimported constant.
- **Previous behavior:** fresh ingestion silently loaded as v1; the first
  explicit-version call would have raised NameError.
- **Changed files:** `ingestion/hackerone_adapter.py`.
- **Fix:** import the constant and state `SCOPE_SEMANTICS_WILDCARD_V2` at the
  platform's structured HackerOne read.
- **Tests:** merge with v2, source call-site pin, explicit v1 ValueError;
  V1/V2/V3.
- **Frozen impact / approval:** none / historical records and legacy reingest
  tool deliberately unchanged.
- **Status:** `VERIFIED`.

## CHG-2026-11-19-D2 — Dated scope census comment and architecture pin

- **Issue / root cause:** scope_validator's comment still said “54 of 81”
  while the measured census was 138 explicit-v1 records of 221 files.
- **Changed files:** `scope_validator.py` (comment only),
  `tests/test_phase23_graphql.py` (dated pin update and rationale).
- **Fix:** record the measured census/date without changing scope behavior.
- **Tests:** phase-23 fingerprint test and full suite.
- **Frozen impact / approval:** no Phase 31 impact; the separate phase-23 pin
  was deliberately updated with a documented reason, not silently weakened.
- **Status:** `VERIFIED`.

## CHG-2026-11-19-MEM — Durable engineering memory

- **Issue / root cause:** no capability registry/change ledger/current-state
  handoff existed; canonical docs stopped before November's work.
- **Changed files:** `docs/engineering/*`, `docs/reports/ENGINEERING_*`,
  canonical project documents.
- **Fix:** preserve historical docs while adding a source-linked architecture
  map, multidimensional capability statuses, the change chain, and exact next
  actions/test commands.
- **Tests:** V5 memory validator and final report review.
- **Frozen impact / approval:** none / no historical evidence deleted.
- **Status:** `VERIFIED` when the final verification report is saved.

---

## CHG-2026-11-20-G1 — Real independent reproduction executor

- **Issue / root cause:** the only verification executor was an isolated
  simulator; no real second authorization context executed a candidate recipe.
- **Changed files:** new `agent/independent_reproduction.py`,
  `agent/candidate_finding.py`, `agent/response_observation.py`, scheduler.
- **Fix:** fresh root and one-request budget per recipe step, distinct
  operator-approved second context, final approval, real shared-driver/frozen
  runner, normalized deterministic comparison and durable four-state outcomes.
- **Tests:** `tests/test_independent_reproduction.py` (9) plus focused/full
  regression; frozen **6/6**, no re-pin.
- **Status:** `VERIFIED` offline for `principal_differential_v1`; real-program
  live verification remains blocked by fresh authority and a real candidate.

## CHG-2026-11-20-G2 — Exact recipes and CSP-normalized differential evidence

- **Issue / root cause:** recipes lacked exact target inputs and a
  machine-readable comparator; raw nonce differences could mimic a differential.
- **Changed files:** `agent/candidate_finding.py`,
  `agent/response_observation.py`, `agent/campaign_scheduler.py`.
- **Fix:** carry exact target inputs/hostname, exclude secret-shaped inputs,
  retain normalized digest, and emit a comparator only when normalized response
  facts actually differ. Missing comparator or inputs blocks.
- **Tests:** supported/refuted/inconclusive and no-comparator cases; no real
  vulnerability is inferred from a difference alone.
- **Status:** `VERIFIED` offline.

## CHG-2026-11-20-G3 — Durable verification lifecycle and confirmation

- **Issue / root cause:** no scheduler verification state, merge or restart-safe
  confirmation existed.
- **Changed files:** `agent/campaign_scheduler.py`, `agent/autonomous_launch.py`.
- **Fix:** verification intent, supervisor advance, append-only outcomes,
  recipe/authorization binding, idempotent merge, recovery without duplicate
  requests, and monotonic confirmation. Conflicting outcomes require review.
- **Tests:** persistence/reload, repeated merge, interrupted outcome, conflict
  and unrelated-observation preservation. Scope cache now resolves by handle.
- **Status:** `VERIFIED` offline; only `SUPPORTED` can create CONFIRMED_FINDING.

## CHG-2026-11-20-G4 — Operator Console and Campaign Studio lifecycle

- **Issue / root cause:** candidate and verification data were absent from the
  live GUI, polling stopped early, first-time approval lacked two references,
  and no allowlisted export existed.
- **Changed files:** `bugbounty/gui/api.py`, `campaign-studio.js`, `console.js`,
  `router.js`, `agent/operator_console.py`, API-contract tests.
- **Fix:** cached-scope readiness, continuous polling, all three approval refs,
  candidate/verification panels, actual JSON export, launched-campaign cards and
  `#/studio/campaign/<id>` deep links. Root-first credential issuance has a
  legacy plan fallback; no parallel GUI execution engine was created.
- **Tests:** 9 reproduction tests plus **443 focused** and **7972 full** passing.
- **Status:** `VERIFIED` offline. Operator launch runbook:
  `docs/OPERATOR_RUNBOOK.md`.

## CHG-2026-11-21-A1 — Live-acceptance evidence, chaining, and observability closure

- **Issue / root cause:** the real acceptance exposed operation-root/manager-ID
  collisions, demonstrated-chain starvation, disconnected reverse walks,
  comparatorless principal candidates, unsupported capability contracts, missing
  normalized support checks, stale request-snapshot approval, missing Guardian/
  Solver journal forwarding, and permanent/stale rate-deferral identity.
- **Changed files:** `agent/campaign_planner.py`, `agent/autonomous_launch.py`,
  `agent/campaign_preparation.py`, `agent/campaign_manager.py`,
  `agent/campaign_lifecycle.py`, `agent/campaign_scheduler.py`,
  `agent/chain_composer.py`, `agent/chain_discovery.py`,
  `agent/candidate_finding.py`, `agent/independent_reproduction.py`,
  `agent/scheduler_bots.py`, and focused regression modules.
- **Fix:** operation-specific roots/IDs and preparation-first principal plans;
  protected supported exploration and demonstrated result slots; walked
  orientation/continuity; contract/normalized-comparator gates on edges,
  candidates and exact verification snapshots; actual Guardian verdict
  observation; post-persist, reentrancy-safe Solver/Guardian rate records;
  fresh per-operation deferral deadlines. No parallel engine or authority
  widening was introduced.
- **Tests / evidence:** **29 reproduction**, **715 focused**, **8003 full** pass;
  two real Booking.com observations replayed as normalized-indistinguishable
  with no candidate; frozen 6/6, memory 0/0, reviewer SHIP. See
  `ENGINEERING_REPAIR_2026-11-20.md` §10 and
  `LIVE_ACCEPTANCE_2026-11-21.md`.
- **Frozen impact / approval:** none / no re-pin. Only the two explicitly
  approved live operations ran; no additional target traffic was used for tests.
- **Status:** `VERIFIED` offline and live-observation-verified. No vulnerability
  or real-program independent verification is claimed.

## Deliberately unresolved / operator decisions

1. **Real-program independent verification:** `BLOCKED` until a real candidate,
   fresh exact-target envelope, distinct second context and current final
   approval exist. The executor is implemented and offline-tested; no real
   vulnerability is claimed.
2. **Program exhaustion transition:** no autonomous program switch; a policy
   decision, not silently introduced by a repair.
3. **Live Booking.com acceptance:** stopped after two authorized observations;
   normalized bounded evidence was indistinguishable, so there is no candidate
   and no reproduction question. Other planned operations remain unapproved and
   unexecuted; new work needs fresh exact authority.
4. **Historical v1 records:** no batch migration; re-ingest from the authority
   with explicit semantics is the sanctioned path when a program is selected.
5. **Frozen artifacts:** unchanged by the 2026-11-19 and 2026-11-20 passes.

## CHG-2026-11-24-A1 — Unified multi-class research and evidence chaining

- **Issue / root cause:** the production scheduler primarily exercised principal
  differentials while other registered analyzers were disconnected,
  indicator-only or blocked. There was no durable two-stage family workflow,
  safe family-evidence contract, or global cross-family correlation protocol.
- **Changed files:** new `agent/multi_class_research.py` and
  `agent/campaign_identity.py`; existing planner, scheduler, preparation,
  evidence, chaining, reproduction, supervisor, GUI/CLI and focused test modules.
- **Fix:** comprehensive Stage A per-asset family research and Stage B global
  correlation on the existing production path; applicability and blocker states;
  atomic digest-validated family evidence; exact evidence-parent chains;
  normalized principal comparison; outcome/recipe/reference binding; verified
  ledger/genesis recovery; current-scope and destination validation; truthful
  no-wire/interrupted accounting; safe public projections and verification
  eligibility.
- **Evidence:** real loopback duplicate → behavioral variation → reflection
  operations form a genuine two-hop cross-family evidence chain through the real
  Phase 31 path, with restart persistence, zero-request Guardian refusal, secret
  canaries and negative isolation cases. Full commands/results are in
  `MULTI_CLASS_ENGINEERING_VERIFICATION.md`.
- **Frozen impact / approval:** none / no re-pin. No live target requests and no
  running-campaign state, approvals, journals or execution artifacts were
  modified by the engineering work.
- **Status:** `IMPLEMENTED` and offline `TESTED`; live `NOT LIVE_VERIFIED`.
  Only `principal_differential_v1` has independent reproduction. Other families
  retain explicit blockers and no vulnerability verdict is inferred.

## CHG-2026-11-25-A1 — Real-program acceptance evidence hardening

- **Issue / root cause:** a real comprehensive Whatnot run exposed seven
  production defects that fixtures had not: polling erased approval forms; HTTP
  error responses could become candidates, complete families or read
  `not_indicated`; stale candidates survived rule tightening; empty reflection
  derivation crashed; durable input requests duplicated; recovery/exhaustion
  marked assets assessed while parks remained; Stage-B candidate count was stale.
- **Changed files:** `bugbounty/gui/static/js/views/campaign-studio.js`,
  `agent/candidate_finding.py`, `agent/multi_class_research.py`,
  `agent/reflection_context_follow_up.py`, `agent/campaign_scheduler.py`; focused
  tests in the Studio, candidate, multi-class, principal-pair and autonomous
  campaign suites.
- **Fix:** poll-safe operator forms; one HTTP-error comparability boundary for
  candidate/family/status decisions; candidate and Stage-B reconciliation;
  per-asset reflection capacity with clean empty results; durable input-ID
  dedup; recovery closes only its exact operation and parked assets remain
  waiting; stale projections reconcile on resume.
- **Live evidence:** Whatnot `52975`, seven exact approved GETs, 7/8 requests,
  23 observations, 30 family rows, 0 candidates, 0 verification outcomes, all
  assets `waiting_for_input`. Responses were 404/302; no vulnerability.
- **Frozen impact / approval:** frozen Phase 31 artifacts unchanged and 6/6
  fingerprints match. No out-of-scope, destructive, mutation or invented
  credential/principal action was added.
- **Status:** production repairs `IMPLEMENTED`; real GET slice
  `LIVE_VERIFIED`; vulnerability discovery `NOT ESTABLISHED`; independent
  verification `NOT REACHED`. Full evidence: `OPERATIONAL_ACCEPTANCE_2026-11-25.md`.

## CHG-2026-11-27-A1 — Evidence-first Booking sprint and answer durability

- **Issue / root cause:** the GUI answer/approval paths and supervisor both write
  campaign state; a successful answer **and** an issued approval returned success
  and were then erased by a stale supervisor snapshot. A campaign-level credential
  answer also exposed a generic OpenAPI placeholder path being prepared as though
  it were a real endpoint.
- **Changed files:** `agent/campaign_scheduler.py` (durable
  `input_answers/<request_id>.json` and `approvals_recorded/<fingerprint>.json`,
  replay on load, no persist during replay), `agent/campaign_preparation.py`
  (OpenAPI target path has no default), focused tests in
  `test_multi_class_security_repairs.py`, `test_capability_input_forms.py` and
  `test_supervisor_launch_integration.py`.
- **Program activity:** Whatnot triaged and preserved resumable; Booking.com
  `1078` launched through Campaign Studio, 5/24 exact GETs executed across
  `booking.com`, `secure.booking.com`, `account.booking.com`; one 366,802-byte
  HTML 200 and one duplicate-binding 200; one observation-level candidate; zero
  verification outcomes.
- **Solver evidence:** controlled suite 10 passed plus an isolated scheduler-bot
  journal for transient and expired-authorization scenarios. Solver refuses
  automatic authorization repair and does not edit code.
- **Frozen impact / approval:** Phase 31 6/6 fingerprints matched; exact
  approvals, scope, rate, budget and secret boundaries unchanged. No target
  request outside explicit approvals.
- **Status:** repairs `IMPLEMENTED` and locally `TESTED`; real execution
  `LIVE_VERIFIED` for the exercised slice; vulnerability discovery `NOT
  ESTABLISHED`; independent verification `NOT REACHED`. Report:
  `RESEARCH_SPRINT_2026-11-27.md`.
