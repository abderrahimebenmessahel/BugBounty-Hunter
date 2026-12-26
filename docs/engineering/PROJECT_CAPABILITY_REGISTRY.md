# Project Capability Registry

**Canonical capability inventory.** Created 2026-11-19 during the engineering
recovery described in `docs/reports/ENGINEERING_AUDIT_2026-11-19.md`. This file
is the first place to check before rebuilding or re-auditing a capability.
Historical reports are evidence, not proof of current behavior; verify against
current source and rerun the listed tests before changing a status.

## Status rules

Statuses are deliberately separate:

- **Implementation:** `IMPLEMENTED`, `PARTIAL`, `SUPERSEDED`, or `UNKNOWN`.
- **Production integration:** `INTEGRATED`, `PARTIAL`, `NOT INTEGRATED`, or
  `SUPERSEDED`. “Integrated” means reachable from a real production entry
  point, not merely importable.
- **Offline verification:** `TESTED` with a reproducible command and current
  result, `PARTIAL`, or `UNVERIFIED`.
- **Live evidence:** `LIVE_VERIFIED` only when durable target-side records
  exist, `NOT LIVE_VERIFIED`, or `BLOCKED`. A passing local fixture is never
  promoted to live evidence.
- **Independent verification:** `INDEPENDENTLY_VERIFIED` only for an actual
  independent execution/review named here; otherwise
  `NOT INDEPENDENTLY_VERIFIED`. Code review is not target-vulnerability
  confirmation.

## Reusable verification commands

Run from the repository root. `PYTEST_ADDOPTS` is required on this Windows
host because Smart App Control blocks hypothesis's native extension.

- **V1 — repair regressions:**
  `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests/test_engineering_audit_repairs_2026_11_19.py -q`
  → **41 passed**, 2026-11-19.
- **V2 — focused integration set:** the exact command in
  `docs/engineering/CURRENT_PROJECT_STATE.md` → **715 passed**, 364.04s,
  2026-11-21.
- **V3 — full regression:**
  `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests -q --tb=short`.
  Final result after live-acceptance repairs: **8003 passed / 5 skipped / 0
  failed**, 32 subtests passed, 35 warnings, exit 0, 926.88s, 2026-11-21.
- **V4 — frozen artifacts:** `python tools/check_phase31_frozen_fingerprints.py`
  → **6/6 match**, 2026-11-21.
- **V5 — memory integrity:** `python tools/memory_integrity_validator.py`
  → **0 errors / 0 warnings**, 2026-11-21.
- **V6 — scope and credential spot checks:**
  `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests/test_scope_path_shapes.py tests/test_credential_transport_matrix.py -q`
  → **60 passed** during the audit.
- **V7 — real independent reproduction:**
  `PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest tests/test_independent_reproduction.py -q`
  → **29 passed**, real authenticated loopback through the production driver,
  including normalized-identical originals, exact request-snapshot validation,
  and Guardian ALLOW/REFUSED journaling, 2026-11-21.

Current live-acceptance evidence is Booking.com campaign
`camp-discovery-8a4e52bc7712`: two approved requests on
`https://account.booking.com/`, distinct roots/manager campaigns/authorizations,
raw-digest differences but one normalized bounded digest, **0 candidates** and
**0 reproduction attempts**. The campaign is stopped; see
`docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`. This is live observation evidence,
not a vulnerability or real-program independent verification.

Historical durable live evidence for the autonomous path is the Booking.com
campaign `camp-comprehensive-e02551cca4b5`:
`data/autonomous_campaigns/camp-comprehensive-e02551cca4b5/state.json`,
`data/campaign_manager/camp-comprehensive-e02551cca4b5/events.jsonl`, and
`data/orchestration/events/camp-comprehensive-e02551cca4b5.jsonl`. It contains
325,622 campaign events, 29,802 candidate edges, and two recorded composition
TypeErrors. The campaign is parked on an envelope that expired 2026-11-09;
this task issued no target requests.

---

## CAP-01 — Campaign Studio and campaign lifecycle

- **Purpose:** prepare, issue, approve, execute, inspect, and durably complete
  campaigns through one operator workflow.
- **Implementation:** `agent/campaign_preparation.py`,
  `agent/campaign_manager.py`, `agent/campaign_lifecycle.py`,
  `bugbounty/gui/api.py`, `bugbounty/gui/static/js/views/campaign-studio.js`.
- **Production entry / call chain:** GUI action dispatch → `_execute` →
  `_execute_studio` → `campaign_preparation.execute_authorized_operation` →
  Guardian → `CampaignManager.execute` → bounded lifecycle coordinator →
  frozen runner. Durable campaigns additionally use CAP-07.
- **Dependencies:** Phase 31 authorization, scope, capability registry,
  credential lease when required, durable campaign stores.
- **Tests / latest result:** `tests/test_campaign_studio_workflow.py`,
  `tests/test_campaign_manager.py`, `tests/test_campaign_lifecycle.py`,
  `tests/test_operator_runtime_end_to_end.py`; included in V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for historical studio operations,
  `NOT LIVE_VERIFIED` for this repair pass; independent
  `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** no new envelope or target request was authorized here;
  expired live authority is not renewed automatically.
- **Evidence / fixes:** audit §3; repair C-5/C-6/C-7/C-9/C-10;
  `docs/principal-differential-booking-2026-11-17.md`.

## CAP-02 — ReconBot

- **Purpose:** reconnaissance planning and recon-stage recording.
- **Implementation:** `agent/recon_bot.py` (orchestrator class),
  `agent/scheduler_bots.py` (`SchedulerBots.recon`/`recon_done`, stage
  records), `agent/campaign_target_selection.py`, discovery modules.
- **Production entry / call chain:** orchestrator `run_program` invokes the
  ReconBot class. The autonomous scheduler records its own recon stages via
  `SchedulerBots`; it does not instantiate ReconBot for every stage.
- **Tests:** `tests/test_guardian_participation_in_execution.py`, orchestrator
  and autonomous-campaign suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` with
  the class/stage distinction above; offline `TESTED`; live
  `LIVE_VERIFIED` as recorded recon stages in the campaign journal;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** do not infer that the scheduler's `recon` label means a
  separate ReconBot process ran.
- **Evidence:** architecture audit §3; live orchestration journal.

## CAP-03 — ExploitBot

- **Purpose:** generate the authorized test plan and drive the orchestrator's
  exploit stage; record exploit-stage preparation/execution in campaigns.
- **Implementation:** `agent/exploit_bot.py`,
  `agent/scheduler_bots.py`, `agent/campaign_scheduler.py`.
- **Production entry / call chain:** orchestrator →
  `ExploitBot.generate_test_plan` → `validate_candidate` → manager gates.
  Autonomous campaigns use production collaborators and the shared driver;
  `SchedulerBots.exploit*` records the scheduler's exploit stages.
- **Tests:** `tests/test_guardian_participation_in_execution.py`,
  `tests/test_guardian_reaches_every_execution_path.py`, campaign suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` as historical exploit-stage records;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** exploit is not an authority-granting role and does not
  bypass Guardian or the capability ceiling.
- **Evidence / fixes:** the candidate-derived record now uses real
  `exploit_done` kwargs; repair §4/§11 addendum.

## CAP-04 — SolverBot

- **Purpose:** classify failures and support bounded repair/recovery.
- **Implementation:** `agent/solver_bot.py`, `agent/self_repair.py`,
  `agent/scheduler_bots.py` (`repair`).
- **Production entry / call chain:** orchestrator/self-repair →
  `SolverBot.diagnose`; scheduler recovery → `SchedulerBots.repair` →
  SolverBot classification → scheduler-owned re-arm/reissue/recovery. A new
  approved rate deferral reaches this path only after its atomic checkpoint;
  polling and successful operations do not fabricate Solver activity.
- **Tests:** `tests/test_solver_bot_campaign_time_failures.py`,
  `tests/test_stale_ledger_snapshot_recovery.py`, recovery suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` as recorded solver/recovery stages;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** repair is bounded and cannot rewrite authority to make a
  campaign succeed.
- **Evidence:** architecture audit §3 and live orchestration journal.

## CAP-05 — Guardian

- **Purpose:** independent authorization boundary and stop/refusal role.
- **Implementation:** `agent/guardian.py`,
  `agent/campaign_preparation.py::execute_authorized_operation`,
  `agent/orchestrator.py`; `agent/scheduler_bots.py` forwards the actual shared-
  driver verdict to the existing orchestration journal without a second check.
- **Production entry / call chain:** orchestrator holds a run-scoped Guardian;
  shared driver calls `register_envelope` and `check_authorization` before
  `CampaignManager.execute` and before the budget debit. Scheduler,
  supervisor, and GUI all reach the shared driver.
- **Tests:** `tests/test_guardian_reaches_every_execution_path.py`,
  `tests/test_guardian_participation_in_execution.py`; V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for authorization checks/refusals;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** no production caller currently threads a run-scoped
  Guardian into the shared driver; scheduler/supervisor/GUI use an
  operation-scoped Guardian and their own stop mechanisms. This precision is
  intentional and recorded in audit §3.
- **Evidence:** driver refusal consumes zero requests; live Guardian events.

## CAP-06 — Master Orchestrator

- **Purpose:** staged run workflow for the supervisor's `run` family.
- **Implementation:** `agent/orchestrator.py`, `agent/run_service.py`,
  `bugbounty/run_supervisor/daemon.py::_start_run`.
- **Production entry / call chain:** durable start request → supervisor →
  `run_program_workflow` → `Orchestrator.run_program` → recon/exploit/solver/
  guardian stages → manager. This is separate from the scheduler's shared
  driver.
- **Tests:** `tests/test_orchestrator*.py`,
  `tests/test_operator_runtime_end_to_end.py`, autonomous-run suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for historical run workflows;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** orchestrator and scheduler are two issuance paths; do not
  assume run-scoped Guardian state crosses between them.

## CAP-07 — Scheduler and run supervisor

- **Purpose:** deterministic planning, action selection, bounded campaign
  ticks, durable launch claims, leases, and restart recovery.
- **Implementation:** `agent/campaign_planner.py`,
  `agent/campaign_scheduler.py`, `agent/autonomous_launch.py`,
  `bugbounty/run_supervisor/{daemon,state}.py`.
- **Production entry / call chain:** GUI/CLI → durable `LaunchRequest` →
  `RunSupervisor.run_once` → `prepare_launch_plan`/`launch_from_plan` →
  `CampaignScheduler.launch/run` → `_iterate` → `_next_action` → gates →
  production collaborators → shared driver.
- **Tests:** `tests/test_supervisor_launch_integration.py`,
  `tests/test_autonomous_campaign.py`, `tests/test_autonomous_run_integration.py`,
  `tests/test_evidence_follow_up_derivation.py`, V1/V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for 121,200 historical iterations;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** no autonomous “program exhausted, switch program”
  transition; run-level demotion happens on the next operator-requested run.
- **Evidence / fixes:** B-1 adds within-asset evidence preference and truthful
  selection reasons; A-1/A-2/A-3 repair the research chain.

## CAP-08 — Scope ingestion and ScopeValidator

- **Purpose:** preserve the program authority's published eligibility and
  authorize only declared hosts/URLs/path shapes.
- **Implementation:** `scope_validator.py`, `models/scope.py`,
  `ingestion/hackerone_adapter.py`, `ingestion/hackerone_scope_adapter.py`.
- **Production entry / call chain:** HackerOne control-plane read → merge with
  explicit semantics version → persisted program scope → validator → live
  scope gate/shared driver. `validate_url` handles domain, subdomain, path,
  and path-under-subdomain; `validate` retains hostname-only behavior.
- **Tests:** `tests/test_scope_path_shapes.py` (43),
  `tests/test_wildcard_scope_semantics.py`, `tests/test_scope.py`, V1 D-1 tests.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for the refreshed Booking.com scope;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** 138 explicit-v1 records plus nine versionless records are
  historical authorization material and were not batch-migrated. The legacy
  reingest tool remains unchanged because its contract permits only a
  timestamp change.
- **Evidence / fixes:** 2026-11-17 Finding 2 resolved by the 2026-11-18 scope
  work; D-1 completed the live ingestion caller and its missing import on
  2026-11-19.

## CAP-09 — Phase 31 authorization and frozen artifacts

- **Purpose:** immutable execution core, envelope validation, approval binding,
  bounded budgets, and fail-closed live execution.
- **Implementation:** `agent/controlled_execution.py`,
  `agent/http_get_evidence_adapter.py`, `agent/live_authorization.py`,
  `agent/live_scope_gate.py`, `agent/live_validation.py`,
  `agent/mission_control.py`; manifest `tools/phase31_frozen_fingerprints.json`.
- **Production entry / call chain:** prepared operation → live authorization
  validation → approval binding → Guardian → gates/debit → frozen runner →
  retained evidence.
- **Tests:** `tests/test_integrated_authentication.py`,
  `tests/test_credential_transport_matrix.py`, V4.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for prior authorized requests;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** any change requires the explicit operator decision and an
  audited re-pin with old/new digests and reason. No artifact changed in this
  pass; no re-pin was requested or performed.
- **Evidence:** V4 output and manifest audit trail.

## CAP-10 — Credential storage, leases, and transport

- **Purpose:** keep secrets outside the repository, bind them to the correct
  program/principal, and expose only one-take transport material.
- **Implementation:** `agent/credential_reference_store.py`,
  `agent/credential_resolution.py`, `agent/credential_source_production.py`,
  `agent/authenticated_execution_context.py`; store `~/.bbh/credentials`.
- **Production entry / call chain:** credential reference → program-bound
  store load → one-take bindings → authenticated execution context → fixed
  `Authorization` or `Cookie` header → redaction set.
- **Tests:** `tests/test_credential_transport_matrix.py`,
  `tests/test_basic_auth_transport_channel.py`,
  `tests/test_integrated_authentication.py`, secret-canary suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for Bearer/Basic/Cookie and two
  principals; independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** foreign header names are refused at construction; no
  credential value may enter reports, state, journals, or durable evidence.
- **Evidence:** 45,554-artifact leak scan reported 2026-11-18; no secret was
  read or printed by this repair pass.

## CAP-11 — HTTP evidence adapters

- **Purpose:** issue the single authorized request and return bounded,
  redacted, provenance-bearing evidence.
- **Implementation:** frozen `agent/http_get_evidence_adapter.py`, live runner
  in `agent/live_validation.py`, caller-side driver in
  `agent/campaign_preparation.py`.
- **Production entry / call chain:** driver → authenticated permit → adapter
  URL validation including path scope → request → retained observation.
- **Tests:** `tests/test_credential_transport_matrix.py`,
  `tests/test_integrated_authentication.py`, `tests/test_phase23_graphql.py`.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED`; independent
  `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** frozen; redaction and transport changes require re-pin.
- **Evidence:** V4 6/6 after this pass.

## CAP-12 — Evidence capture, retention, and redaction

- **Purpose:** persist derived observations and bounded evidence without
  storing credential material or silently losing useful evidence.
- **Implementation:** `agent/controlled_evidence.py`,
  `agent/response_observation.py`, `agent/campaign_preparation.py`,
  `agent/secret_redaction.py`, `bugbounty/hermes_bridge/state.py` for the
  operator console's separate input queue.
- **Production entry / call chain:** runner result → redaction → retention →
  observation record → scheduler absorption/reclassification → report. The
  separate console queue refuses append/reset/rewrite when its cross-process
  lock cannot be acquired and never advances past a torn record.
- **Tests:** `tests/test_live_evidence_retention.py`,
  `tests/test_response_observation.py`, `tests/test_secret_canary_containment.py`,
  `tests/test_operator_input_redaction.py`, V1 queue tests.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for retained campaign observations;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** evidence retention is bounded and may omit raw bodies;
  `INCONCLUSIVE` is not a negative finding.
- **Evidence / fixes:** cookie-component redaction and ≥12-character value
  floor from 2026-11-18; C-4 closes the console queue rewrite race.

## CAP-13 — Reconnaissance and intelligence

- **Purpose:** discover eligible assets, targets, behaviors, and useful
  research inputs from published scope and retained evidence.
- **Implementation:** `agent/campaign_target_selection.py`,
  `agent/attack_surface_intelligence.py`, `agent/dynamic_discovery.py`,
  `agent/behavioral_input_discovery.py`, `agent/evidence_input_correlation.py`.
- **Production entry / call chain:** planner/scheduler → offline discovery →
  ranked asset/action plan → retained response observations → follow-up
  derivation.
- **Tests:** target-selection, discovery, evidence-follow-up suites; V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for discovery-derived campaign work;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** model-assisted suggestions are advisory and cannot expand
  scope or authority.

## CAP-14 — Observations and behavioral analysis

- **Purpose:** convert retained responses into derived facts and derive
  behavior-anchored follow-ups rather than rerunning identical operations.
- **Implementation:** `agent/response_observation.py`,
  `agent/behavioral_follow_up.py`, scheduler derivation passes.
- **Production entry / call chain:** retained observation → behavioral anchor
  → derived validation action appended to the asset plan → normal approval/
  issuance/execution path. B-1 now prefers that derived work within the same
  asset and execution class.
- **Tests:** `tests/test_behavioral_follow_up.py`,
  `tests/test_behavioral_derivation_reaches_a_parked_campaign.py`, V1/V2.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for 19 historical derivations;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** derivations run on resume/idle/settlement paths; evidence
  preference does not reorder across assets.

## CAP-15 — Hypothesis generation and reclassification

- **Purpose:** retain honest hypotheses and repair observation kinds when
  retained evidence supports a different reading.
- **Implementation:** `agent/vulnerability_hypothesis.py`,
  `agent/chain_hypothesis.py`, scheduler `_reclassify_retained_observations`
  and `_honest_asset_state`.
- **Production entry / call chain:** offline research/retained response →
  hypothesis/observation → reclassification on resume/idle → follow-up and
  coverage-state inputs.
- **Tests:** `tests/test_hypothesis_verification.py` (unit only),
  `tests/test_stale_ledger_snapshot_recovery.py`, scheduler suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` for
  generation/reclassification; offline `TESTED`; live `LIVE_VERIFIED` for 36
  historical reclassifications; independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** `hypothesis_verification.verify_hypothesis` itself has no
  production caller; see CAP-16/CAP-20.

## CAP-16 — Verification intelligence and verification plans

- **Purpose:** convert a candidate plus evidence into an executable-looking
  verification plan document.
- **Implementation:** `agent/verification_intelligence.py`,
  `agent/evidence_acquisition_planner.py`, `agent/hypothesis_verification.py`.
- **Production entry / call chain:** no production caller. The only current
  consumers are their unit tests and the isolated controlled-verification
  module.
- **Tests:** `tests/test_verification_intelligence.py`,
  `tests/test_hypothesis_verification.py`,
  `tests/test_phase35_evidence_acquisition.py`.
- **Statuses:** implementation `IMPLEMENTED`; integration `NOT INTEGRATED`;
  offline `TESTED` in isolation only; live `NOT LIVE_VERIFIED`; independent
  `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** a verification-plan document is not independent execution.
  This remains a named integration gap, not a repaired capability.
- **Evidence / fixes:** audit A-4/B-1; deliberately not wired to manufacture
  confirmations.

## CAP-17 — Differential testing

- **Purpose:** compare baseline/probe and distinct-principal outcomes while
  normalizing irrelevant differences such as per-response nonces.
- **Implementation:** `agent/principal_differential.py`,
  `agent/differential_follow_up.py`, `agent/duplicate_parameter_differential.py`,
  `agent/response_observation.py`, scheduler comparison/derivation passes.
- **Production entry / call chain:** retained observation(s) → comparison →
  `differential_delta` → swapped/reflection/behavioral follow-up → normal
  gates. Distinct-principal observations now also support CAP-19 chains.
- **Tests:** `tests/test_principal_differential.py`,
  `tests/test_differential_cycle_no_stubs.py`,
  `tests/test_value_differential.py`, V1 both auth field spellings.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for 16 deltas and the honest
  INDISTINGUISHABLE Booking.com results, including two new 2026-11-20/21
  observations; independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** a response difference is not a vulnerability verdict. Raw
  digest-only differences, including CSP nonces, do not establish a normalized
  differential or a reproduction candidate.
- **Evidence:** `docs/principal-differential-booking-2026-11-17.md` and
  `docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`.

## CAP-18 — Candidate findings

- **Purpose:** turn a fully demonstrated chain into a durable candidate with
  evidence and a reproduction recipe, without calling it a verified finding.
- **Implementation:** `agent/candidate_finding.py`,
  `agent/campaign_scheduler.py::_candidate_findings_for`,
  `SchedulerState.candidate_findings` (now serialized).
- **Production entry / call chain:** demonstrated composed chain →
  `derive_candidate_finding` → deduplicated state candidates → report.
  Candidates require every transition demonstrated and named evidence refs;
  new findings append to existing ones across repeated analysis passes.
  One-hop demonstrated chains require retained, cost-bearing observations on
  BOTH endpoints; every demonstrated hop requires source evidence, with only
  actual assets exempt. Candidate derivation independently rejects
  unexecuted or incomplete records, foreign authorizations, and malformed or
  secret-shaped credential references. Approved IDs bind through each
  operation root's issued_context.json, and the recipe snapshot normalizes
  launch/recovery metadata without raw bodies. Principal-differential candidates
  additionally require distinct opaque credential references and a real
  `principal_differential_v1` normalized comparison; verification approval
  validates the exact request snapshot, not merely the current candidate.
- **Tests:** `tests/test_candidate_finding.py`; V1 end-to-end candidate,
  cap-competition, normalized-identical, persistence, and stale-request tests;
  V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` after
  this repair; offline `TESTED`; live `NOT LIVE_VERIFIED` (the repaired path
  has not run against a target); independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** candidate means reproduction recipe, never a confirmed
  vulnerability. No real campaign candidate is claimed from the new code.
- **Evidence / fixes:** audit A-1/A-2/A-3; review fixes preserve composed
  chains and their `demonstrated` status through the actual caller. The 2026
  acceptance repairs protect demonstrated slots and refuse comparatorless
  principal candidates; no real candidate is claimed.

## CAP-19 — Vulnerability chaining

- **Purpose:** compose multi-hop and distinct-principal evidence paths from
  campaign knowledge with a typed, deterministic vocabulary.
- **Implementation:** `agent/chain_discovery.py`, `agent/chain_composer.py`,
  `agent/vuln_chain.py`, `agent/chain_builder.py`, scheduler `_analyze_chains`.
- **Production entry / call chain:** observations/hypotheses → knowledge
  records including authorization detail → generated/validated edges →
  composition → dedup with status preserved → durable `state.chains` and
  report. One-hop composition is restricted to actual observation pairs;
  hypothesis-started or mixed-kind one-hop chains cannot become candidates.
  Supported edges have a separate bounded exploration pass and demonstrated
  chains fill result slots first. Directed edges walk only forward; symmetric
  principal pairs preserve walked orientation, enforce continuity, and dedup
  as one comparison. Principal support is contract- and comparator-gated.
- **Tests:** `tests/test_chain_discovery.py`, `tests/test_chain_composer.py`,
  `tests/test_chain_builder.py`, V1 production-assignment, cap-competition,
  reverse-walk, same-credential, unrelated-capability, and walk tests.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` after
  this repair; offline `TESTED`; live `NOT LIVE_VERIFIED` for composed chains;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** rejected and hypothetical edges remain visible as such;
  composition does not create authority or a finding.
- **Evidence / fixes:** two live TypeError records prove the old crash; the
  repair's fixtures prove composition only offline.

## CAP-20 — Independent verification

- **Purpose:** independently reproduce a candidate's exact recipe and record
  supported, refuted, inconclusive, or blocked outcomes.
- **Implementation:** `agent/independent_reproduction.py`,
  `agent/candidate_finding.py` comparator schema,
  `agent/response_observation.py` normalized digests, and scheduler
  verification intent/outcome/merge methods. The isolated
  `controlled_verification.py` simulator is deliberately NOT the executor.
- **Production entry / call chain:** candidate → pending operator intent →
  distinct second-pass approval → supervisor `_advance_verification` → fresh
  `prepare_campaign` per step → `issue_operation` →
  `record_execution_approval` → `execution_approval_valid` →
  `execute_authorized_operation` → durable outcome and idempotent merge.
- **Dependencies:** a real persisted candidate with exact target inputs and a
  deterministic comparator; a fresh exact-target envelope; distinct second
  approval/authorization/final-approval references; resolvable authorized
  credential references; and retained normalized response evidence.
- **Tests / latest result:** `tests/test_independent_reproduction.py` —
  **29 passed** using real authenticated HTTPS loopback through the production
  driver, covering supported/refuted/inconclusive/blocked outcomes, restart,
  idempotence, conflict preservation, GUI intent/export, console aggregation,
  normalized-identical originals, exact request-snapshot validation, Guardian
  ALLOW/REFUSED journaling, cached scope and credential-leak/loopback assertions.
- **Statuses:** implementation `IMPLEMENTED` for `principal_differential_v1`;
  integration `INTEGRATED`; offline `TESTED`; live `BLOCKED` by missing real
  candidate and fresh second authorization context; independent
  `NOT INDEPENDENTLY_VERIFIED` against a real program.
- **Limitations / exact next requirement:** other candidate shapes have no
  comparator and remain `BLOCKED`; older incomplete recipes are not guessed.
  Booking.com has no real candidate and all original envelopes are expired.
  `SUPPORTED` means an independently reproduced normalized observation, not
  automatically a bounty-grade vulnerability verdict.
- **Evidence:** `docs/reports/ENGINEERING_VERIFICATION_2026-11-20.md`,
  `docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`, and
  `docs/OPERATOR_RUNBOOK.md`. The current normalized-identical pair is not
  eligible for reproduction; real-program independent verification is unproven.

## CAP-21 — Reporting

- **Purpose:** publish truthful campaign state, observations, chains,
  candidates, approvals, budgets, and unresolved limits.
- **Implementation:** scheduler final report builder,
  `agent/operator_dashboard.py`, `agent/operator_console.py`, GUI report
  routes/views.
- **Production entry / call chain:** durable scheduler state → report →
  GUI/CLI; candidates and composed chains are included through the repaired
  return/persistence path.
- **Tests:** `tests/test_autonomous_campaign.py`, GUI/console suites, V1/V2.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for historical reports and the stopped
  2026-11-21 acceptance report; independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** no report may turn `PARTIAL`, `INCONCLUSIVE`, or a
  candidate into a confirmed finding. The acceptance report and console both
  preserve zero candidates and zero reproduction outcomes.
- **Evidence:** `data/autonomous_campaigns/camp-discovery-8a4e52bc7712/report.json`
  and `docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`.

## CAP-22 — Budget and rate limiting

- **Purpose:** enforce envelope, campaign, per-asset, capability, and time
  bounds without silently refunding or double-debiting.
- **Implementation:** `agent/campaign_authorization_envelope.py`,
  `agent/campaign_lifecycle.py`, `agent/campaign_manager.py`, scheduler
  `_gate`, `_rate_allows`, `_ceiling_reached`.
- **Production entry / call chain:** Guardian → manager gates → coordinator
  debit/persist → runner; scheduler ceilings and rate windows before the
  driver.
- **Tests:** `tests/test_campaign_authorization_envelope.py`,
  `tests/test_operator_pause_vs_rate_window.py`, `tests/test_restart_safe_rate_time.py`,
  campaign budget suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for 47,940 rate-window and 1,082
  budget events; independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** approval alone is not a budget override; capability
  ceilings remain hard limits.

## CAP-23 — Pause, stop, resume, recovery, and terminal outcomes

- **Purpose:** make waiting states durable, preserve operator pause, recover
  interrupted work safely, and prevent duplicate workers.
- **Implementation:** scheduler `pause/stop/resume`, `_resume_parked`, worker
  lease functions; supervisor recovery passes and lease renewal.
- **Production entry / call chain:** operator/durable stop or pause →
  scheduler/supervisor state → recovery/re-arm → resume → honest terminal or
  waiting state. Lease takeover stops the older worker.
- **Tests:** `tests/test_operator_pause_vs_rate_window.py`,
  `tests/test_supervisor_launch_integration.py`,
  `tests/test_blocked_park_does_not_starve_campaign.py`, V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for 858 resumptions;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** waiting for operator input/approval is not terminal and is
  not a finding.

## CAP-24 — GUI and CLI integration

- **Purpose:** expose the same production services through operator-safe
  routes and commands, not a parallel execution engine.
- **Implementation:** `bugbounty/gui/{api,runtime,server}.py`,
  `bugbounty/cli/main.py`, `bugbounty/cli/commands/*.py`, static views.
- **Production entry / call chain:** `python -m bugbounty gui` or CLI command →
  route/command → durable request or shared production service. GUI start
  preflight now runs before the durable write; the view renders refusal.
- **Tests:** `tests/test_operator_gui.py`, `tests/test_hermes_bridge_gui.py`,
  `tests/test_autonomous_launch_gui.py`,
  `tests/test_operator_runtime_end_to_end.py`, V1/V2/V3.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `LIVE_VERIFIED` for historical operator workflows;
  independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** loopback-only provider probes are not target requests;
  view-contract changes remain operator-visible decisions.

## CAP-25 — Memory and integrity validation

- **Purpose:** preserve canonical project memory, frozen-code fingerprints,
  and current handoff state.
- **Implementation:** `tools/memory_integrity_validator.py` (three canonical
  Markdown files), `tools/check_phase31_frozen_fingerprints.py` (six frozen
  Python artifacts), this registry, the change ledger, and current-state file.
- **Production entry / call chain:** operator/agent runs validators after
  changes; failures block closure.
- **Tests:** `tests/test_memory_integrity_validator.py`, V4/V5.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` as a
  manual governance gate; offline `TESTED`; live `NOT LIVE_VERIFIED` (not
  applicable); independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** memory validation covers structure/consistency of three
  Markdown files, not truth of every statement or integrity of every source
  file; the frozen manifest is the separate code-integrity boundary.

## CAP-26 — Hermes operator console bridge

- **Purpose:** drive the operator's agent session over a file protocol with
  ACL scoping, redacted output, and safe input transport.
- **Implementation:** `bugbounty/hermes_bridge/{daemon,state,perms,runtime}.py`,
  GUI Hermes routes and `hermes-operator.js`.
- **Production entry / call chain:** GUI → start/input/stop files → daemon →
  provider child; PTY output → redaction → `output.log`; queue append/reset/
  rewrite use a cross-process lock and refuse with a retryable error when it
  is unavailable. Real cross-process contention is regression-tested.
- **Tests:** `tests/test_hermes_bridge_gui.py`,
  `tests/test_bridge_security_audit.py`, `tests/test_operator_input_redaction.py`,
  V1 lock/credential tests.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED`;
  offline `TESTED`; live `NOT LIVE_VERIFIED` in this pass (no console child
  was launched); independent `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** Windows ACL inspection is fail-closed when it cannot run;
  non-Windows has no equivalent ACL check. `--api-key` remains the supported
  provider override and is documented as a same-user process-list exposure;
  no durable state/log receives the key or its displayed fragments.
- **Evidence / fixes:** C-1 through C-4 and C-8; review addendum.

## CAP-27 — Advisory model layer

- **Purpose:** optional local-model suggestions and per-bot advisory adapters
  without giving models authority over deterministic state.
- **Implementation:** `agent/model_providers.py`, `agent/bot_model_adapters.py`,
  `agent/model_gateway.py`, scheduler model-assist seam.
- **Production entry / call chain:** configuration → local provider detection →
  bounded/advisory suggestion → deterministic validation; no model is
  required for the campaign to run.
- **Tests:** `tests/test_bot_model_adapters.py`, model-provider and
  autonomous-campaign suites.
- **Statuses:** implementation `IMPLEMENTED`; integration `INTEGRATED` as an
  optional advisory seam; offline `TESTED`; live `LIVE_VERIFIED` only for
  recorded suggestion events, not for suggestion truth; independent
  `NOT INDEPENDENTLY_VERIFIED`.
- **Limitations:** model output cannot alter scope, policy, authorization,
  budget, approval state, or finding status.

## CAP-28 — Unified multi-class research and evidence chaining

- **Purpose:** exercise every applicable implemented capability through one
  comprehensive campaign and correlate all useful evidence globally without
  inventing findings.
- **Implementation:** `agent/multi_class_research.py`, family metadata in
  `agent/campaign_planner.py`, Stage A/Stage B state in
  `agent/campaign_scheduler.py`, safe evidence in
  `agent/campaign_preparation.py` and `agent/response_observation.py`, typed
  chaining in `agent/chain_discovery.py` and `agent/chain_composer.py`.
- **Production entry / call chain:** Operator Console → Campaign Studio
  comprehensive launch → durable supervisor → scheduler Stage A → existing
  Guardian/approval/budget/frozen execution → durable family evidence → Stage B
  global correlation → candidates → comparator-gated independent reproduction.
- **Evidence contract:** atomic, bounded, digest-validated family records with
  program/asset/operation/authorization provenance. Raw bodies, snippets,
  credentials and URL query values are excluded. Negative and inconclusive
  evidence remains available but cannot support demonstrated transitions.
- **Tests:** `tests/test_multi_class_research.py`,
  `tests/test_multi_class_end_to_end.py`,
  `tests/test_multi_class_security_repairs.py`, and
  `tests/test_comparator_chain_security_repairs.py`.
- **Statuses:** implementation `IMPLEMENTED`; production integration
  `INTEGRATED` for applicable GET-based observations; offline `TESTED`; live
  `NOT LIVE_VERIFIED`; independent `INDEPENDENTLY_VERIFIED` only for the existing
  principal-differential loopback path, not for all families.
- **Limitations:** only `principal_differential_v1` has real second-context
  reproduction. CORS and traversal require attested input/transport. POST,
  mutation, race, GraphQL mutation, BOPLA and blind SSRF remain blocked or
  offline. No all-family live vulnerability or independent verification is
  claimed.

## CAP-29 — Real-program acceptance and evidence-quality hardening

- **Purpose:** select, authorize, execute, retain and report a real HackerOne
  program through the actual Studio/Console without inventing authority or
  overstating completed coverage.
- **Implementation:** real isolated GUI/supervisor; existing comprehensive
  scheduler and Phase 31 path; new HTTP-error comparability gates in
  `agent/candidate_finding.py`, `agent/multi_class_research.py` and
  `agent/campaign_scheduler.py`; poll-safe Studio forms; resume-time
  reconciliation for candidates, Stage B counts, duplicate inputs and parked
  asset rollups; fixed reflection ceiling/empty-result handling.
- **Production entry:** Campaign Studio → live scope read → comprehensive launch
  → exact fingerprint approvals → real GET operations → evidence retention →
  Stage A/B → truthful parked report.
- **Live evidence:** Whatnot `52975`, campaign
  `camp-comprehensive-e7c486245644`, 7/8 requests, seven executed exact GETs,
  23 observations, 0 current candidates, 0 verification outcomes, all assets
  `waiting_for_input`.
- **Tests:** `tests/test_campaign_studio_controls.py`,
  `tests/test_candidate_finding.py`, `tests/test_multi_class_research.py`,
  `tests/test_multi_class_security_repairs.py`,
  `tests/test_principal_pair_planning.py`,
  `tests/test_autonomous_campaign.py`.
- **Statuses:** real operational execution `LIVE_VERIFIED` for the exercised
  GET-only slice; evidence correctness `TESTED`; vulnerability discovery
  `NOT ESTABLISHED`; independent verification `NOT REACHED`.
- **Limitations:** 404/302 responses did not establish application behaviour;
  second principal, credentials, workflow paths and fetch URL remain external
  decisions. This is under-tested, not a security conclusion.

## CAP-30 — Evidence-first program selection and durable operator answers

- **Purpose:** continue a parked campaign honestly, select a better-conditioned
  program, and complete an evidence-first real research slice without inventing
  prerequisites.
- **Implementation:** `agent/campaign_scheduler.py` journals validated operator
  answers and exact approvals independently of state and replays them on load;
  `agent/campaign_preparation.py` no longer supplies an OpenAPI path default.
- **Production entry:** Campaign Studio live scope/readiness/launch, Operator
  Console monitoring, exact fingerprint approvals, one-request Phase 31 GETs.
- **Tests:** `test_operator_answer_survives_a_stale_supervisor_write`,
  `test_planner_does_not_invent_an_openapi_target_path`,
  `test_solver_bot_campaign_time_failures.py`, plus the scheduler/capability
  focused suites.
- **Statuses:** answer durability and no-default OpenAPI path `IMPLEMENTED` and
  `TESTED`; Booking slice `LIVE_VERIFIED`; vulnerability `NOT ESTABLISHED`;
  independent verification `NOT REACHED`.
- **Limitations:** planner still lacks evidence-grounded endpoint/parameter
  discovery and may use generic example query keys; the observation-level
  candidate is verification-blocked. Credential session validity must be proven
  before dependent multi-principal testing.
