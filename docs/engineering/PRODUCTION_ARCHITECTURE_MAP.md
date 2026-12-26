# Production Architecture Map

**Source-linked map of the current tree.** Last verified 2026-11-19 against
HEAD `0903a528a395312990507ec71b986ff75156c165` plus the uncommitted repairs
recorded in `PROJECT_CHANGE_LEDGER.md`. Function names are intentional anchors
because line numbers change. The older repository map in
`PROJECT_ARCHITECTURE.md` §6 is a historical snapshot; this document covers
the current Campaign Studio/autonomous-campaign generation.

## 1. Module boundaries

| Boundary | Current responsibility | Source |
|---|---|---|
| `agent/` | Deterministic campaign engine, authorization, scheduler, evidence, chaining, reporting | `agent/campaign_scheduler.py`, `agent/campaign_preparation.py`, `agent/orchestrator.py` |
| `bugbounty/cli/` | Thin command entry points over the same services | `bugbounty/cli/main.py`, `bugbounty/cli/commands/campaign.py` |
| `bugbounty/gui/` | Loopback HTTP routes and static views; no independent campaign engine | `bugbounty/gui/api.py`, `bugbounty/gui/runtime.py` |
| `bugbounty/run_supervisor/` | Durable run/launch protocols and bounded worker passes | `bugbounty/run_supervisor/daemon.py`, `state.py` |
| `bugbounty/hermes_bridge/` | Separate operator-agent file bridge; not part of campaign execution | `bugbounty/hermes_bridge/daemon.py`, `state.py`, `perms.py` |
| `ingestion/` | HackerOne/Bugcrowd control-plane transports and scope normalization | `ingestion/hackerone_adapter.py`, `hackerone_scope_adapter.py` |
| `models/`, `state/` | Domain records and repository implementations | `models/scope.py`, `state/program_repository.py`, `state/workflow_repository.py` |
| `tools/` | Governance, validation, sanctioned re-pin/reconciliation utilities | `tools/check_phase31_frozen_fingerprints.py`, `tools/memory_integrity_validator.py` |
| `tests/` | Offline regression/integration fixtures; loopback-only by default | `tests/conftest.py` |

## 2. Production entry points

1. **GUI:** `bugbounty/gui/api.py::dispatch` resolves the route table and calls
   `GuiApi` handlers. Campaign actions include `launch_campaign`,
   `prepare_campaign`, `issue_operation`, `approve_operation`, `execute`, and
   `run_start`.
2. **CLI:** `python -m bugbounty` → `bugbounty/cli/main.py` → command modules.
   `bugbounty/cli/commands/campaign.py::cmd_campaign_launch` prepares a launch,
   writes the same durable request used by the GUI, and runs bounded supervisor
   passes.
3. **Supervisor:** `bugbounty/run_supervisor/daemon.py::run_forever` →
   `run_once`, which processes stops, answered runs, interrupted runs, start
   requests, launched campaigns, lease renewals, and resumptions.
4. **Orchestrator run family:** `RunSupervisor._start_run` →
   `run_program_workflow` → `agent/orchestrator.py::Orchestrator.run_program`.
   This is separate from the scheduler's shared-driver path.
5. **Hermes console:** `bugbounty/hermes_bridge/daemon.py::main` verifies the
   bridge trust boundary before starting the file-protocol daemon. It is not
   an entry point to campaign execution.

## 3. Call chain A — durable autonomous campaign (the production loop)

```
GUI/CLI
  │  bugbounty/gui/api.py launch handlers / cli campaign launch
  ▼
bugbounty/run_supervisor/state.py::write_launch_request
  ▼
bugbounty/run_supervisor/daemon.py::_start_launched_campaigns
  │  takes the durable request once
  ▼
agent/autonomous_launch.py::prepare_launch_plan / launch_from_plan
  │  plan → ProductionCollaborators → CampaignScheduler
  ▼
agent/campaign_scheduler.py::claim_campaign → launch → run
  │  worker.json lease; bounded iterations
  ▼
CampaignScheduler._iterate
  ├─ lease-takeover check
  ├─ idle-path recovery/derivation
  ├─ _resume_parked
  ├─ _next_action → action_selected with a truthful reason
  ├─ budget/rate/capability gates
  ▼
ProductionCollaborators.execute_target_facing
  ▼
agent/campaign_preparation.py::execute_authorized_operation   (shared driver)
  ├─ load_prepared / runner resolution / live authorization
  ├─ Guardian.register_envelope + check_authorization
  ├─ CampaignManager.select_target / execute
  ▼
agent/campaign_manager.py::execute → sixteen gates
  ▼
agent/campaign_lifecycle.py::BoundedCampaignCoordinator.execute_authorized_campaign
  │  envelope consumption persisted BEFORE issuance
  ▼
frozen runner → redacted retention → Observation
  ▼
CampaignScheduler._absorb → action_completed / coverage state
```

Key sources: `bugbounty/run_supervisor/daemon.py`,
`agent/autonomous_launch.py`, `agent/campaign_scheduler.py`,
`agent/campaign_preparation.py`, `agent/campaign_manager.py`,
`agent/campaign_lifecycle.py`. Integration evidence:
`tests/test_supervisor_launch_integration.py`,
`tests/test_guardian_reaches_every_execution_path.py`, and the 2026-11-19
focused/full regression results.

## 4. Call chain B — Campaign Studio single operation

```
bugbounty/gui/api.py::_execute → _execute_studio
  ├─ _studio_root (slug shape guard)
  ├─ campaign_preparation.load_prepared
  ├─ execution_approval_valid (fingerprint-bound final approval)
  ├─ resolve_live_runner
  ▼
campaign_preparation.execute_authorized_operation
  └─ the same Guardian → manager → lifecycle → frozen-runner chain as A
```

`AuthorizationMissing` is surfaced as a refused outcome, not an unhandled 500.
See `bugbounty/gui/api.py::_execute_studio` and
`tests/test_campaign_studio_workflow.py`.

## 5. Call chain C — orchestrator run

```
RunSupervisor._start_run
  ▼
run_program_workflow
  ▼
agent/orchestrator.py::run_program
  ├─ run-scoped Guardian envelope/authorization checks
  ├─ ReconBot
  ├─ ExploitBot.generate_test_plan / validate_candidate
  ├─ manager gates/execution
  └─ SolverBot diagnosis and bounded recovery
```

The orchestrator does not call the shared driver. In the scheduler path,
`agent/scheduler_bots.py` records recon/exploit/solver/guardian **stage
labels**; the bot classes' direct production role is primarily the
orchestrator cycle. This distinction is explicit in
`docs/reports/ENGINEERING_AUDIT_2026-11-19.md` §3.

## 6. Evidence → hypothesis → chain → candidate → report

```
runner/retained evidence
  ▼
agent/response_observation.py (derived response facts)
  ▼
SchedulerState.observations + hypotheses
  ▼
CampaignScheduler._knowledge_records
  │  includes observation.detail, including authorization_id or live auth_id
  ▼
agent/chain_discovery.py::generate_candidate_edges
  ▼
validate_candidate_edge
  │  depends_on → observation, or principal_differential with two executed
  │  observations under distinct authorities, may be supported
  ▼
CampaignScheduler._composed_chains
  │  dataclass.to_dict serialization; compose_chains executes once per path
  ▼
agent/chain_composer.py::compose_chains
  ▼
_analyze_chains local chain list → deduplicate
  │  _chains_from_dicts preserves status="demonstrated"
  ▼
state.chains = _analyze_chains(...)       (all production callers)
  ├─ demonstrated chain → derive_candidate_finding
  ├─ state.candidate_findings serialized by to_dict
  └─ final report includes chains and candidates
```

Sources: `agent/campaign_scheduler.py`, `agent/chain_discovery.py`,
`agent/chain_composer.py`, `agent/vuln_chain.py`,
`agent/candidate_finding.py`. Offline proof:
`tests/test_engineering_audit_repairs_2026_11_19.py` parametrizes
`authorization_id`/`auth_id`, performs the production assignment, and asserts
candidate persistence. **Stop point:** candidate → real independent execution
is not wired; see §10.

## 7. State transitions

### Campaign/run state

The supervisor's durable states are defined and consumed in
`agent/campaign_scheduler.py`, `agent/run_lifecycle.py`, and
`bugbounty/run_supervisor/daemon.py`: running, waiting for operator input or
approval, paused/rate-deferred, stopped, completed, blocked, budget exhausted,
failed. Waiting is not terminal. `paused_by="operator"` prevents automatic
resumption; lease renewal continues for parked campaigns.

### Asset coverage

`agent/campaign_scheduler.py::CoverageState` distinguishes
`ASSESSED_NO_SUPPORTED_FINDING`, `TESTED_INCONCLUSIVE`,
`CANDIDATE_REQUIRES_EVIDENCE`, `CONFIRMED_FINDING`, `BLOCKED_SCOPE_POLICY`,
and `DEFERRED_BUDGET`, alongside partial/waiting states. `_absorb` changes
coverage from observation kinds; `_honest_asset_state` requires interpretable
evidence before claiming an assessed negative.

### Candidate states

`agent/candidate_finding.py` supports candidate/confirmed/refuted vocabulary,
but current derivation emits only `status="candidate"` and
`independently_validated=False`. No current production producer upgrades this
to confirmed.

## 8. Authorization boundaries

- **Scope:** `scope_validator.py` and `agent/live_scope_gate.py` admit only
  program-declared assets. HackerOne ingestion states semantics v2 explicitly
  in `ingestion/hackerone_adapter.py`.
- **Envelope and approval:** `agent/campaign_authorization_envelope.py`,
  `agent/live_authorization.py`, and campaign preparation bind exact operation
  identity, authority, expiry, methods, and budget.
- **Guardian before debit:** `agent/campaign_preparation.py` performs the
  Guardian check before `CampaignManager.execute`; the lifecycle coordinator
  persists consumption before the runner.
- **Frozen runner:** six files are pinned by
  `tools/phase31_frozen_fingerprints.json`; `V4` verifies 6/6. This repair
  changed none of them.
- **Credentials:** references resolve through `~/.bbh/credentials`; only fixed
  Authorization/Cookie transport shapes are accepted by
  `agent/credential_resolution.py`. Values never belong in repository state.
- **Models:** `agent/model_providers.py` and scheduler model-assist paths are
  advisory only; they cannot expand any boundary above.

## 9. Cross-process and persistence boundaries

| Concern | Mechanism | Source / path |
|---|---|---|
| GUI ↔ supervisor | Durable JSON requests claimed once | `bugbounty/run_supervisor/state.py`; `data/orchestration/launch_requests/`, run requests |
| Worker ownership | `worker.json` lease, pid/freshness/takeover check | `agent/campaign_scheduler.py::claim_campaign` and `_iterate` |
| Campaign state | Atomic `state.json`, hash-chained `events.jsonl`, final `report.json` | `data/autonomous_campaigns/<id>/`, `data/campaign_manager/<id>/` |
| Bot events | Orchestration JSONL journal | `data/orchestration/events/<campaign_id>.jsonl` |
| Workflow records | Repository JSON documents | `state/workflow_repository.py`; `data/workflows/` (not `state/workflows/`) |
| Credentials | Operator-owned external store | `agent/credential_reference_store.py`; `~/.bbh/credentials/` |
| Hermes GUI ↔ daemon | Start/input/stop files plus cross-process queue lock | `bugbounty/hermes_bridge/state.py::_queue_file_lock` |
| Bridge trust | ACL inspection; Windows inspection failure refuses startup | `bugbounty/hermes_bridge/perms.py`, `daemon.py::main` |

## 10. Failure, recovery, and explicit stop points

- **Parked operations:** `_resume_parked` resumes approved/input-answered work;
  resolved parks close; independent work continues elsewhere.
- **Crash/restart:** supervisor recovery passes and scheduler `resume` re-read
  durable state, absorb ledger executions, reclassify observations, and re-arm
  approved work without repeating operation identities.
- **Takeover:** a fresh lease held by another live worker produces
  `campaign_taken_over` and stops the older worker.
- **Guardian refusal:** returns before budget consumption and before a request.
- **Redaction/queue failure:** the Hermes queue rewrite returns zero and never
  claims masking; an unavailable cross-process lock prevents append, reset,
  and rewrite, with a retryable GUI/daemon refusal. Torn records stay pending.
- **Research stop point:** no autonomous program-exhaustion transition exists.
  `agent/program_candidate_selection.py` demotes previous blocking outcomes
  only when the operator next requests a run.
- **Verification stop point:** `agent/controlled_verification.py` remains an
  isolated simulation and is not used. Real independent reproduction now runs
  through `agent/independent_reproduction.py` for
  `principal_differential_v1`, but remains `BLOCKED` for unsupported candidate
  shapes and for any real campaign without a fresh second authorization
  context. Only a durable supported second pass can create CONFIRMED_FINDING.

## 11. Extension points

- **Capabilities:** `agent/authorized_operation_capabilities.py` and
  `agent/campaign_planner.py`; contract ceilings remain hard constraints.
- **Scheduler collaborators:** `agent/campaign_scheduler.py::SchedulerCollaborators`
  and `agent/autonomous_launch.py::ProductionCollaborators`. Production wiring
  must use the latter; the default inert collaborator is not a live executor.
- **Scope evidence:** `agent/campaign_preparation.py::ScopeEvidence` and the
  injected scope-source seam used by Studio/launch tests.
- **Model assistance:** `model_provider` is optional and validated downstream.
- **Persistence:** `SchedulerState.to_dict/from_dict` must remain symmetric;
  candidate findings and chain status are explicit regression-covered fields.

## 12. Verification and further reading

- Capability evidence/statuses: `docs/engineering/PROJECT_CAPABILITY_REGISTRY.md`.
- Change chain: `docs/engineering/PROJECT_CHANGE_LEDGER.md`.
- Current handoff: `docs/engineering/CURRENT_PROJECT_STATE.md`.
- Audit/repair/verification reports:
  `docs/reports/ENGINEERING_AUDIT_2026-11-19.md`,
  `docs/reports/ENGINEERING_REPAIR_2026-11-19.md`,
  `docs/reports/ENGINEERING_VERIFICATION_2026-11-19.md`.
- Older canonical history remains preserved in `PROJECT_MEMORY.md`,
  `PROJECT_ARCHITECTURE.md`, and `PROJECT_RUNTIME_PATHS.md`.

## 13. Independent reproduction and Operator Console (2026-11-20)

```
candidate + exact recipe
  ▼
CampaignScheduler._ensure_verification_requests   (inert intent only)
  ▼
operator supplies distinct second-pass approval/authorization/final approval
  ▼
CampaignScheduler.start_verification              (persist intent, no run)
  ▼
supervisor tick → CampaignScheduler._advance_verification
  ▼
agent/independent_reproduction.py
  ├─ prepare_campaign: fresh root, exact target_inputs, one-request budget
  ├─ issue_operation: distinct second authorization
  ├─ record_execution_approval + execution_approval_valid
  ├─ execute_authorized_operation: Guardian → gates → frozen runner
  └─ retained normalized response facts
  ▼
SUPPORTED | REFUTED | INCONCLUSIVE | BLOCKED
  ▼
idempotent scheduler merge → candidate + report + one confirmation if supported
```

The simulator is not a caller. Merge refuses supported/refuted records without
real requests, distinct roots, non-original authorization and retained
observation digests. A normalized observation is not automatically a
bounty-grade vulnerability. Other candidate shapes are blocked until a
deterministic comparator exists.

**Operator Console path:** `#/console` cards summarize
`autonomous_campaigns/<id>/state.json` and link to
`#/studio/campaign/<id>`, which is the existing launch controller. Readiness
uses cached scope only. The studio exposes evidence, relationships, candidates,
recipes, verification outcomes and allowlisted JSON export; it does not execute
verification in the request handler. The supervisor performs all target work.

Sources: `agent/independent_reproduction.py`, `agent/campaign_scheduler.py`,
`bugbounty/gui/api.py`, `bugbounty/gui/static/js/views/campaign-studio.js`,
`agent/operator_console.py`, and `tests/test_independent_reproduction.py`.

## 14. Live-acceptance evidence and observability path (2026-11-21)

```
CampaignPlanner: principal A preparation + offline hypothesis + principal B preparation
  ▼  operator resolves each required reference; input resume makes it target-facing
ProductionCollaborators: operation_fingerprint → distinct prepared root
  ▼  CampaignManager/Lifecycle: operation_identity → distinct manager ledger
execute_authorized_operation: actual Guardian verdict → gates → one frozen-runner GET
  ├─ optional guardian_verdict_observer → SchedulerBots → orchestration journal
  └─ retained response facts (status, bounded length, raw + normalized digest)
  ▼
chain_discovery: contract + distinct auth IDs + distinct opaque credential refs
                 + exact target + complete normalized evidence + actual difference
  ▼
chain_composer: supported-only bounded pass, then full bounded pass
                demonstrated-first slots; directed continuity; symmetric dedup
  ▼
candidate_finding: demonstrated chain + principal_differential_v1 required
  ▼
verification intent/start: exact request['candidate'] comparator required
  ▼
independent reproduction only for a real candidate under fresh second authority
```

A normalized-identical pair stops before candidate creation. Unsupported
capabilities, missing normalization, same-credential reuse, and stale/unsupported
request snapshots cannot borrow support from another stage.

For an approved rate deferral, `_resume_parked` records a new per-operation
notice and fresh deadline. `_persist` atomically writes state, then a
reentrancy-safe flush records Guardian plus Solver detect/diagnose/recovery;
Solver's validator reads the durable key. Existing unexpired retries stay quiet,
while later operations and expired retries receive fresh state and one cycle.

Live anchor: `camp-discovery-8a4e52bc7712` used two approved requests and stopped
with zero candidates/reproduction outcomes. Its historical state was not
rewritten; a read-only replay through this repaired path returns a hypothetical
normalized-indistinguishable relation. See
`docs/reports/LIVE_ACCEPTANCE_2026-11-21.md`.

## 15. Unified multi-class research path (2026-11-24)

```
Operator Console / Campaign Studio (comprehensive)
  ▼  durable launch + RunSupervisor
CampaignPlanner: applicability + family + research-stage metadata
  ▼
CampaignScheduler Stage A: per-asset family coverage and exact operation IDs
  ▼  no bulk execution and no candidate early stop
existing preparation → approval → issuance → Guardian → 16 gates → frozen GET
  ├─ current scope and destination validation
  ├─ response observation + parameter discovery
  └─ atomic bounded family evidence with operation/authorization provenance
  ▼
CampaignScheduler Stage B: global incremental/final evidence correlation
  ├─ typed evidence-derivation / principal / data-flow relationships
  ├─ bounded per-rule candidate generation and durable fingerprints
  └─ demonstrated chains only from cost-bearing provenance-complete evidence
  ▼
candidate finding with verification eligibility
  ├─ principal_differential_v1 → fresh independent second context
  └─ other candidates → verification_blocked, not a vulnerability verdict
```

Family coverage distinguishes `pending`, `awaiting_operator`, `completed`,
`inconclusive`, `failed`, `unsupported` and `hypothesis_only`; `final` correlation
means Stage A is quiescent, not that every family was tested. Negative and
inconclusive evidence survives restarts but cannot demonstrate a transition.
Family artifacts and response records are schema/digest validated; raw bodies,
snippets, credentials and URL query values are excluded. Outcome recovery is
bound to exact recipes, operation identity, approved references and executing
ledger events.

Canonical reports: `MULTI_CLASS_ENGINEERING_AUDIT.md`,
`MULTI_CLASS_ENGINEERING_REPAIR.md`, and
`MULTI_CLASS_ENGINEERING_VERIFICATION.md`.

## 16. Real-program acceptance and evidence-quality boundary (2026-11-25/26)

```
private Config/Data → real Campaign Studio → live public scope refresh
  ▼
comprehensive plan (4 selectable assets, 8-request effective ceiling)
  ▼
exact fingerprint approvals × 7 → Phase 31 GETs → retained response evidence
  ▼
Stage A family projection → Stage B correlation
  ├─ status 0 / HTTP ≥400 ⇒ inconclusive (no candidate, no family completion)
  ├─ pending parks ⇒ asset waiting_for_input (never assessed)
  └─ resume ⇒ reconcile candidates, Stage-B counts, duplicate inputs, coverage
```

The live Whatnot operation ledger, screenshots and bot journal are durable under
`reports/operational-acceptance-2026-11-25/`. The run executed seven read-only
GETs and retained evidence but established no vulnerability: every response was
404/302, zero candidates survived, and independent verification was not reached.
The full operator-facing result is `OPERATIONAL_ACCEPTANCE_2026-11-25.md`.
