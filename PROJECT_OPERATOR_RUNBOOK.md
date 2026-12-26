# PROJECT_OPERATOR_RUNBOOK.md

**Canonical operator runbook for BugBounty-Hunter 5.14.0**
Status: COMPLETE — code-derived, verified against the interpreter on 2026-09-19
Companion documents: [CLI_GUIDE.md](CLI_GUIDE.md) (command syntax tables),
[CAMPAIGN_AUTONOMY_MODEL.md](CAMPAIGN_AUTONOMY_MODEL.md) (bounded campaign autonomy),
[CAMPAIGN_MANAGER_ARCHITECTURE.md](CAMPAIGN_MANAGER_ARCHITECTURE.md)
(operator CLI + dashboard layer over the bounded campaign engine)

Every statement in this runbook is derived from source. Where a commonly
assumed command does not exist it is marked **NOT IMPLEMENTED** and the closest
real entry point is named. Nothing here is authorization to touch a target.

---

## PART I — THE 36 OPERATOR QUESTIONS

### 1. What is BugBounty-Hunter?

A **human-controlled vulnerability research pipeline**, not an attack tool. It
ingests bug bounty program policies, pins their scope, builds research tasks,
generates bounded security test cases, executes only what a human has approved
*and* an independent gate has authorized, and assesses the resulting evidence
into deterministic verdicts. The CLI is `bbh`; the package is `bugbounty/`
(`bugbounty/cli/main.py:67` `main()`).

### 2. What is the canonical pipeline?

```
ingest → analyze → plan tasks → human approval → authorization gate
     → generate test cases → per-test-case approval → controlled execution
     → evidence → assessment → evidence insight → replan or stop
```

The persisted workflow state machine backs this
(`agent/workflow_orchestration.py`, `WorkflowState`):

```
created → analyzed → planned → awaiting_approval → approved → executing
                       → execution_failed / blocked
     executing → evidence_collected → assessed → completed
     completed → analyzed   (via replan_from_evidence)
```

Verbatim states, in order: `created`, `analyzed`, `planned`,
`awaiting_approval`, `approved`, `blocked`, `executing`, `execution_failed`,
`evidence_collected`, `assessed`, `completed`.

### 3. What command starts each major workflow?

| Stage | Command |
|---|---|
| Program + scope acquisition | `bbh ingest --platform hackerone --max N --request-budget B` |
| Analysis / planning / approval queue | automatic at ingest, then `bbh workflow approve …` |
| Bootstrap-evidence planning | `bbh workflow hunt WORKFLOW_ID --target URL` |
| Parameter-discovery planning | `bbh workflow hunt WORKFLOW_ID --plan-parameter-discovery` |
| Test case generation | `bbh workflow generate-tests WORKFLOW_ID` |
| Execution | `bbh workflow execute-tests WORKFLOW_ID [--test-case-id ID]` |
| Assessment | `bbh workflow assess WORKFLOW_ID` |
| Evidence insight / replan | `bbh workflow generate-evidence-insight WORKFLOW_ID` then `bbh workflow replan WORKFLOW_ID` |

### 4. Which CLI is the canonical entry point?

`python -m bugbounty …` (prog name `bbh`, `bugbounty/cli/main.py:21`
`build_parser()`, version string `BugBounty-Hunter 5.14.0` at
`bugbounty/cli/main.py:54`). Three top-level subcommands: `workflow`,
`ingest`, and `campaign`. The `workflow` subcommand has exactly 16
sub-commands:
`list`, `show`, `brief`, `tasks`, `evidence`, `hunt`, `approve`, `reject`,
`authorize`, `generate-tests`, `execute-tests`, `assess`,
`generate-evidence-insight`, `approve-test-case`, `reject-test-case`,
`replan` (`bugbounty/cli/commands/workflow.py:1080` `build_workflow_parser()`).
The `campaign` subcommand has exactly 19 sub-commands:
`list`, `show`, `start`, `run`, `discover`, `targets`, `select`, `plan`,
`approval`, `authorization`, `envelope`, `execute`, `pause`, `resume`,
`close`, `replay`, `audit`, `export`, `dashboard`
(`bugbounty/cli/commands/campaign.py:497` `build_campaign_parser()`). Every
`campaign` verb is a thin wrapper over the bounded campaign engine in
`agent/campaign_lifecycle.py`; see PART II §*Campaign* below. No `campaign`
verb issues a request: `campaign execute` verifies the gates and advances the
envelope boundary, and the request itself stays with the Phase 31 route
(§34).

### 5. Which commands are read-only?

`workflow list`, `workflow show`, `workflow brief`, `workflow tasks`,
`workflow evidence`, and `workflow hunt --present`. They read
`data/workflows/*.json` through `WorkflowRepository` and produce output. They
write nothing and emit no network traffic. `workflow hunt --select-candidate`
computes a selection and returns it; it does not persist the workflow
(`bugbounty/cli/commands/workflow.py:274-288`).

The read-only `campaign` verbs are `campaign list`, `campaign show`,
`campaign targets`, `campaign replay`, `campaign audit`, `campaign export`,
and `campaign dashboard`. They read the persisted campaign registry and the
append-only campaign ledger and produce output; they write nothing except
`--out` targets the operator names explicitly, and they emit no network
traffic. `campaign targets` ranks candidates offline and reports why each was
accepted or refused; it selects nothing.

### 6. Which commands can perform network activity?

**Two, and only two.**

1. `bbh ingest` — HTTP to the Bugcrowd or HackerOne API (program + scope
   transports). `--request-budget` is a hard ceiling on total HTTP attempts
   for HackerOne across both transports; unbounded if omitted
   (`bugbounty/cli/commands/ingest.py:186`).
2. `bbh workflow execute-tests` — HTTP **to the in-scope target**, through
   `WorkflowOrchestrator.execute_security_test_cases()`
   (`agent/workflow_orchestration.py:2188`) → `ControlledExecutionGate`
   validation → `ControlledEvidenceExecutor` → `HttpHeadEvidenceAdapter`.

No other CLI command can send a packet. `generate-tests`, `assess`, and
`generate-evidence-insight` may call the configured AI provider (an API key
outbound to the model endpoint, never to a target).

`bbh campaign execute` is **not** on this list and is deliberately not a
network command. It runs the sixteen verification gates, advances and
persists the envelope boundary and budget, and reports
`authorized_for_phase31`; the live request is issued by the caller's Phase 31
`LiveValidationRunner` through the frozen controlled chain
(`agent/live_validation.py`), which this CLI never constructs. "Authorized"
in that output means every gate permitted execution — it never means a packet
was sent (§34).

### 7. Which commands can create evidence?

`bbh workflow execute-tests` — the only command that produces
`EvidenceResult` records (`workflow.test_case_evidence_results`) and retained
observed-link evidence under `data/campaign/observed_links/`. `generate-evidence-insight`
creates an *insight* (an analysis of stored evidence), not new evidence.

### 8. Which commands can create research requirements?

Not a CLI verb. Research requirements and evidence-gap requirements are
produced internally by the intelligence pipeline
(`WorkflowOrchestrator.generate_vulnerability_intelligence` / 
`generate_reasoning_intelligence` / `generate_research_strategies`,
`agent/workflow_orchestration.py:3040-3215`) and by the campaign layer's
`request_missing_authorization`, which surfaces the capability's pinned
`evidence_requirement_id` and `evidence_contract`
(`agent/campaign_lifecycle.py:547`).

### 9. Which commands can create campaign plans?

`bbh workflow hunt --present` produces offline hunting and high-value
candidate plans (`agent/hunting_planner.py`, `agent/highvalue_planner.py`).
The campaign layer's `BoundedCampaignCoordinator.build_campaign_plan()`
(`agent/campaign_lifecycle.py:483`) delegates to
`agent.research_campaign_planning.build_campaign` and stamps every plan with
`execution_authorized: False` as a structural constant.

### 10. Which commands can create SecurityTestCases?

`bbh workflow generate-tests` → `WorkflowOrchestrator.generate_security_test_cases()`
(`agent/workflow_orchestration.py:3215`). Generated cases are **proposals**:
each carries a `TestCaseValidationStatus` and requires a separate per-case
human decision before any of them may execute.

### 11. Which commands can request approval?

`bbh workflow approve` and `bbh workflow reject` (task-level,
`DecisionType.APPROVED`/`REJECTED`, require `--reviewer` and `--rationale`);
`bbh workflow approve-test-case` / `reject-test-case` (per-test-case). In the
campaign layer, `request_missing_approval()` **prepares** the exact approval
packet and records `approval_recorded: False` — the engine never records the
decision itself (`agent/campaign_lifecycle.py:518`).

### 12. Which commands can execute?

`bbh workflow execute-tests` — and it can only do so after:
the workflow is in `EXECUTING` (produced by `authorize`), at least one
`VALID` test case exists, the per-test-case human approval exists for
AI-generated cases, `ControlledExecutionGate` validates each request, and
duplicate-fingerprint suppression passes. A missing approval or a failed gate
produces a **fail-closed blocked result, never an alternate request path**
(`bugbounty/cli/commands/workflow.py:617`, `CLI_GUIDE.md §8E`).

### 13. What exactly is Phase31?

The **live controlled-execution layer**: six artifacts that together hold the
mission, authorization, scope-gate, live-validation, controlled-execution and
HTTP evidence-adapter machinery used by campaign experiments.

| Artifact | Role |
|---|---|
| `agent/mission_control.py` | mission state load/persist, repeat-execution protection |
| `agent/live_authorization.py` | the finite per-request-set `LiveAuthorization` object |
| `agent/live_scope_gate.py` | scope validation on the live path |
| `agent/live_validation.py` | `LiveValidationRunner` — the real GET/HEAD evidence executor |
| `agent/controlled_execution.py` | `ControlledExecutionGate`, `ControlledEvidenceExecutor` |
| `agent/http_get_evidence_adapter.py` | the real outbound GET evidence adapter |

**No CLI command invokes Phase31.** The CLI's execution path is V6.1
(`execute_security_test_cases` → `ControlledEvidenceExecutor` →
`HttpHeadEvidenceAdapter`, which is a *separate* module). Phase31 is entered
only by campaign tooling that constructs a `LiveValidationRunner` and passes
it to `BoundedCampaignCoordinator.execute_authorized_campaign(live_runner=…)`
(`agent/campaign_lifecycle.py:621`). The runner is supplied by the caller; the
coordinator contains no execution machinery of its own.

### 14. What is frozen?

The six Phase31 artifacts above, pinned by SHA-256 in
`tools/phase31_frozen_fingerprints.json` and verified by:

```
python tools/check_phase31_frozen_fingerprints.py
→ PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest
```

They must not be edited. Any change requires regenerating the manifest
deliberately, in the open, with a recorded rationale — never silently.

### 15. What is historical-only?

Program and scope records in `data/programs/` (23 programs), retained
observed-link evidence in `data/campaign/observed_links/*.json`, and accepted
analytical imports (e.g. the Nextcloud historical reconstruction). Historical
evidence **informs ranking and gap analysis; it is never current
authorization**. `inspect_retained_evidence()` reads it as read-only input
(`agent/campaign_target_selection.py`); no retained record can turn into a
permitted request.

### 16. What is synthetic-only?

Test fixtures and locally generated campaign artifacts produced under
`tests/`, scratch scripts, and synthetic observed-link files. A synthetic
record may carry a `synthetic_marker`; the campaign layer treats it the same
as any other evidence — informative, never authorizing
(`tests/test_campaign_lifecycle.py::TestSyntheticAndRealIsolation`).

### 17. What is real-evidence capable?

Only two paths: `bbh workflow execute-tests` (V6.1 controlled pipeline), and
the Phase31 live path under a finite `LiveAuthorization`
(`data/campaign/live_authorization.json`, currently program 800
community.ui.com, `max_requests 1`, capability `http_get_evidence`,
expiration 1789765235). The campaign layer's real path additionally requires a
`CampaignAuthorizationEnvelope` — of which **zero exist on disk today**.

### 18. What is AI allowed to do?

Produce analysis outputs: `AnalysisResult`, hypotheses, reasoning insights,
research strategies, **proposed** security test cases, evidence insights, and
deterministic vulnerability assessments computed **from declared evidence**.
It may rank research targets by documented criteria. Every AI output is a
proposal that a human gate or a deterministic validator decides upon.

### 19. What is AI forbidden from doing?

Be an authority source. Specifically it cannot: approve or reject a task,
authorize an operation, issue or mint a `CampaignAuthorizationEnvelope`,
select a target without a deterministic rule, mark anything `CONFIRMED`
without trusted provenance (`HTTP_HEAD_CHECK`/`HTTP_GET_EVIDENCE_CHECK`) and an
independent test case, expand or reinterpret scope, guess wildcard meaning,
or send any request. Mechanically enforced: neither
`agent/campaign_lifecycle.py` nor `agent/campaign_target_selection.py` names
the issuance functions, and no module in the campaign layer imports a network
primitive (proven by `inspect.getsource` in
`tests/test_campaign_lifecycle.py::TestAIBoundary`).

### 20. Where is the human approval boundary?

At `awaiting_approval` → `approved` (`bbh workflow approve|reject`, requiring
`--reviewer` and `--rationale`, recorded in `task_decision`), and again at
each AI-generated test case (`approve-test-case|reject-test-case`). In the
campaign layer the boundary is `request_missing_approval()`: the engine
prepares the packet and stops; `approval_recorded` stays `False` until a human
acts. **Approval never mints authorization** — see 21.

### 21. Where is independent authorization enforced?

At `approved` → `executing`, via `bbh workflow authorize` →
`WorkflowOrchestrator.authorize_task()` (`agent/workflow_orchestration.py:1785`)
through the authorization gate, which produces the `BoundedResearchPlan` and
`ControlledResearchRequest`. A separate finite `LiveAuthorization` is required
for the Phase31 path. For campaigns, a `CampaignAuthorizationEnvelope` must be
issued **outside the campaign engine** through
`envelope_issuance_authority(authorization_reference=…, approval_binding=…,
issued_by=…)` and then *received* (`receive_envelope`). The issuance authority
requires both a recorded authorization reference and an approval binding and
refuses identical values, so the engine cannot self-issue.

### 22. How are program/scope/snapshot bindings preserved?

Every workflow record carries `program_id`; every test case carries
`program_id`, and cross-program selection is blocked
(`execute_security_test_cases` raises `Cross-program test case selection
blocked`). Scope is normalized by `models/scope.py` +
`scope_validator.py` (`ScopeMatch`, `SCOPE_SEMANTICS_LEGACY` /
`SCOPE_SEMANTICS_WILDCARD_V2`). The campaign layer fingerprints scope with
`scope_fingerprint()` (SHA-256 of `scope.to_dict()`, 64 hex,
`agent/phase64_campaign_integrity.py`) and the envelope binds
`program_id`, `scope_fingerprint` and `snapshot_id` — all three are checked on
every operation, and any mismatch refuses.

### 23. How is evidence retained?

Observed links are persisted to `data/campaign/observed_links/*.json` with
keys `authorization_id`, `bounded_plan_id`, `controlled_request_id`,
`mission_id`, `observations[]`, `program_id`, `scope_fingerprint`,
`source_result_digest`, `source_result_id` — enough to replay a request's
provenance without re-issuing it. Campaign sessions are persisted atomically
(mkstemp → fsync → `os.replace`) to `data/campaigns/<campaign_id>.json`.

### 24. How is provenance validated?

`agent/provenance.py` tokens plus the trust policy
(`agent/trust_gate.py`, `ConfirmationTrustPolicy`): `CONFIRMED` requires
trusted provenance (`HTTP_HEAD_CHECK` / `HTTP_GET_EVIDENCE_CHECK`) **and** an
independent test case. AI-proposed markers are validated against declared
exposure, not inferred. Provenance tokens are sha256[:16] fingerprints.

### 25. How does NEEDS_MORE_EVIDENCE work?

`bbh workflow assess` produces a `VulnerabilityAssessmentStatus`. One of the
five outcomes is `needs_more_evidence` — explicitly **not** a dead end. The
loop continues: `generate-evidence-insight` derives a persisted insight from
the stored evidence, then `replan` returns the workflow from `completed` to
`analyzed` so the intelligence pipeline re-runs with the new evidence
(`agent/workflow_orchestration.py:2599` `replan_from_evidence`). Re-run
`generate-tests` afterwards.

### 26. How does re-planning work?

`bbh workflow replan WORKFLOW_ID` — requires existing evidence insights,
creates **no tasks, approvals, authorizations or requests**, and reports the
unprocessed evidence-insight IDs that the next planning pass must consume
(`bugbounty/cli/commands/workflow.py:1018`). In the campaign layer,
`replan_campaign` re-runs discovery and ranking against updated completions
and refusals; a target already completed or refused is never re-selected.

### 27. How does campaign selection work?

`BoundedCampaignCoordinator` (LEVEL 1 RESEARCH → LEVEL 4) composes:
`discover_campaign_targets(program, scope_validator)` enumerates **only**
targets already present in the persisted scope (wildcards are rules, never
expanded; non-concrete asset types are refused) →
`inspect_retained_evidence()` reads retained evidence read-only →
`rank_campaign_targets()` applies the documented criteria
(`in_scope_positive_match`, `capability_compatible`,
`evidence_available_for_target`, `no_prior_completed_equivalent_operation`,
`no_prior_refusal_blocking_operation`, `within_envelope_request_budget`,
`target_isolation_single_hostname`, `highest_missing_type_coverage`) →
`select_campaign_target()` runs `validate_campaign_envelope()` first and
chooses inside it. The rule is `deterministic_criteria_ranking` — no AI, no
guessing.

### 28. How does a campaign stop?

At any of: envelope absent (`stopping_conditions =
("no_authorization_envelope",)`), envelope expired, budget exhausted,
per-operation bound exceeded, target outside envelope, capability/method/
credential-policy/redirect-policy/program/scope/snapshot mismatch, safety
conflict, tamper detection, or `close_campaign(stop_reason=…)`. Every refusal
returns a structured `EnvelopeRefusal` reason code — 22 in total — never prose.
**The engine does not negotiate with the boundary.**

### 29. How can the operator inspect state?

`bbh workflow list|show|brief|tasks|evidence`, `bbh workflow hunt --present`,
plus the local integrity tools:
`python tools/check_phase31_frozen_fingerprints.py` and
`python tools/memory_integrity_validator.py`. For campaigns:
`CampaignSessionStore.load(campaign_id)` reads the persisted session.

### 30. How does a fresh process replay the state?

Every workflow and campaign session is a JSON document on disk. A fresh
interpreter calls `BoundedCampaignCoordinator.resume_campaign(campaign_id)`,
which loads the session, verifies its **replay token** — `sess-<sha256[:16]>`
over the session material excluding the token itself — and refuses on any
mismatch (a stored token that no longer matches its material is proof of
offline tampering, not a refresh). A corrupt session file is refused rather
than guessed at, because guessing at consumed budget is unsafe.

### 31. How is a new campaign started from zero?

`bbh ingest` → `bbh workflow hunt …` for the workflow path. For the bounded
campaign path there is **no CLI subcommand** (see NOT IMPLEMENTED below); the
entry point is the Python API:

```python
from agent.campaign_lifecycle import (BoundedCampaignCoordinator,
    FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE)
coordinator = BoundedCampaignCoordinator(
    programs_dir="data/programs",
    observed_links_dir="data/campaign/observed_links",
    campaigns_dir="data/campaigns",
    scope_validator=ScopeValidator())
session = coordinator.start_campaign(
    program_id="264", capability_id=FIRST_CAMPAIGN_CAPABILITY,
    objective=FIRST_CAMPAIGN_OBJECTIVE)
```

`FIRST_CAMPAIGN_OBJECTIVE = "duplicate_parameter_semantics"`,
`FIRST_CAMPAIGN_CAPABILITY = "controlled_duplicate_parameter_observation"`.

### 32. How is a historical campaign replayed?

`coordinator.resume_campaign(campaign_id)` — restores autonomy level,
selection record, approval/authorization requests and consumed budget exactly.
Retained observed-link evidence is replayed read-only by
`inspect_evidence(program_id)`; no request is re-issued.

### 33. How is a synthetic campaign run?

Point the coordinator at a fixture program directory and a fixture
observed-links directory, run discovery/selection, and never supply an
envelope. The campaign then stops at LEVEL 3 APPROVAL_READY with
`no_authorization_envelope`. Synthetic evidence can inform ranking; it cannot
authorize anything.

### 34. How is a real controlled campaign run?

Two surfaces reach the same engine: the Python API and the `bbh campaign` CLI.
The CLI verbs are the operator-facing surface; each maps onto one existing
deterministic API and adds no authority of its own.

```
bbh campaign start PROGRAM_ID            → create + persist the campaign
bbh campaign discover CAMP_ID            → offline target discovery
bbh campaign targets CAMP_ID             → rank, with per-candidate reasons
bbh campaign select CAMP_ID [URL]        → the deterministic rule selects
bbh campaign plan CAMP_ID                → the offline campaign plan
bbh campaign approval CAMP_ID            → prepare / record the approval act
bbh campaign authorization CAMP_ID       → prepare the authorization requirement
bbh campaign envelope CAMP_ID --file F   → receive an envelope issued off-band
bbh campaign execute CAMP_ID             → sixteen gates, then envelope advance
bbh campaign replay CAMP_ID              → verify + replay the ledger
bbh campaign audit / export CAMP_ID      → the deterministic audit trail
```

As Python:
discover and select → `request_missing_approval` → human approval recorded
out-of-band → `request_missing_authorization` → an authorization authority
issues the envelope → `receive_envelope(envelope)` →
`execute_authorized_campaign(program_id, target_url, capability_id, method,
request_count, live_runner=<LiveValidationRunner>)`. The envelope boundary and
budget are validated, advanced and **persisted before any request is issued**,
so a crash cannot silently refund budget. The one-shot execution ledger
independently refuses a repeat.

`bbh campaign execute` stops at the first gate that fails and makes no request
either way. When every gate passes it reports `authorized_for_phase31: true`
and `requests_made: 0`, because the Phase 31 `LiveValidationRunner` — the only
object the frozen route accepts — is constructed by the caller's Phase 31
pipeline from `MissionState` + `ControlledResearchRequest` +
`ControlledEvidenceExecutor`, a chain the campaign manager must never build.
This is the honest semantics of §7 of the task: "attempt execution only if
every existing authorization/approval/security gate permits it."

### 34b. How is a fully orchestrated autonomous campaign launched?

The normal workflow is *select a program, choose a campaign mode, start* —
the platform does the research planning. `campaign launch` and the GUI's
*Launch a campaign* panel drive the same service:

```
bbh campaign launch PROGRAM_ID          → plan + adaptive loop, one command
    [--mode discovery|coverage|chain_discovery|comprehensive]
    [--report] [--model-assist] [--data-dir DIR] [--json]
```

What the platform does by itself: it reads the program's **current** published
scope through the program authority, enumerates only the assets that scope
authorizes (fail-closed: restricted, wildcard, out-of-scope and unpublished
assets are excluded with reasons), selects and ranks the registered
capabilities per asset with published explainable factors, derives the
request budgets from the strictest applicable source, runs the adaptive
offline loop, prepares the exact operations, accumulates evidence across
assets, builds campaign-wide candidate chains, and writes the reproducible
report. A mode is a scheduling policy — when to stop, whether to cover every
asset — never an authorization change.

What it still asks you for, and only then: a research input the capability's
declared form carries no documented default for, and the approval of one
exact operation bound by its fingerprint. No request is issued by the launch:
the operator's two out-of-band references still drive the existing issuance
seam, and the execution path is still the Phase 31 caller-side driver with
all sixteen gates.

```
# The durable campaign state, its report, and live controls:
GET /api/launch/{id}            GET /api/launch/{id}/report
POST /api/actions launch_answer_input | launch_approve | launch_pause |
     launch_resume | launch_stop
```

### 34c. What does the launch do now that a supervisor drives it?

The launch is a **durable supervisor task**, not one long request. Clicking
Start (or running `bbh campaign launch`) writes a launch request under the
run supervisor's own protocol; the supervisor — the process `bbh gui` already
spawns — claims it on its next pass and drives the campaign in bounded
ticks, so the GUI stays responsive and the research survives a restart.

```
queued → running → waiting_for_input | waiting_for_approval | paused
        → completed | blocked | budget_exhausted | stopped | failed
```

* **Pause / Resume / Stop** park, continue, or terminate the durable
  campaign; the state and the report stay readable after any of them.
* **An input or an approval** resumes the campaign from its checkpoint —
  never repeating completed work — while independent offline research
  continues.
* **A crashed worker** is detected (its lease names its process) and its
  campaign is retaken by the next worker instead of blocking recovery.
* **A rate window** defers an approved operation durably; the recorded
  approval stands and the request is made when the window passes.
* **Equivalent operations** (same inputs in a different order) are never
  repeated; a genuinely distinct, evidence-backed follow-up — a different
  objective, validation stage, dependency set or input profile — is
  scheduled, subject to the capability contract's own request ceiling and
  the campaign budgets.
* **Candidate relationships** discovered across assets are proposed, each
  deterministically validated; unsupported ones stay hypotheses with their
  missing links recorded, and a follow-up validation is scheduled only
  when an eligible registered capability can address it and the cost is
  justified. Model readings, when enabled, are advisory only.

### 34a. How is an autonomous run started, and how does it ask me something?

The one-click run lives in the operator GUI (System → Autonomous Run), and
the CLI reaches the same engine. The GUI does not choose a program and does
not drive the orchestrator: it records a start request, and the **run
supervisor** — a separate process spawned by `bbh gui` — selects the
candidate from the stored program records and runs it through the same
`Orchestrator.run_program` that the CLI uses.

```
bbh campaign run PROGRAM_ID            → the whole lifecycle in one command
bbh campaign runs                       → the recorded runs and their state
bbh campaign answer REQUEST_ID --value VALUE [--run-id RUN_ID]
                                        → answer a pending operator question
```

A run is a sequence of named stages — campaign, discovery, classification,
approval, authorization, selection, execution, assessment — and each stage
records its completion. If a stage needs something only the operator has,
the run **pauses** at a durable checkpoint: it records a typed input
request, names it on the run, and returns `awaiting_input`. That is not a
terminal outcome, so the run continues once the answer arrives.

The rules the answer follows:

* It is validated against the request's own rules. An invalid answer is
  refused with an explanation and the request stays pending, so it can be
  corrected against the same request.
* It is correlated with its run. An answer for one run can never resume
  another.
* It is **information, not authority**. Recording an approval reference
  authorises no request: the authorization envelope is still required, and
  the sixteen gates still decide whether anything may be requested.
* A secret is never accepted here. Use the project's own secure
  configuration; answer with the *name* of the configuration entry.

`bbh campaign run` resumes a paused run rather than restarting it, and the
run's record, its event journal and its input requests are all durable, so
a refresh, a reconnect or a restart recovers the same run.

### 35. How is a campaign safely terminated?

`bbh campaign close CAMP_ID --reason …`, or
`coordinator.close_campaign(stop_reason="operator_halt")` (LEVEL 4 only), or
simply never issue the envelope — the campaign then halts at the approval
boundary with zero requests. Expiration and budget exhaustion also terminate
automatically. A closed campaign is terminal: `CLOSED` is derived from the
`closed` ledger event, so every later verb that would mutate state is refused
by the terminal guard, which replays the ledger rather than trusting the
record alone.

### 36. What should never be manually bypassed?

1. The `CampaignAuthorizationEnvelope` boundary — all 12 operation checks.
2. The authorization gate (`authorize_task`) and the finite `LiveAuthorization`.
3. Per-test-case human approval for AI-generated cases.
4. The request budget, per-operation bound, and pre-execution budget persistence.
5. The frozen Phase31 fingerprints.
6. The replay-token / tamper check on persisted sessions.
7. The capability registry — an unregistered capability is refused everywhere.
8. The scope gate: exact-match target authorization, no hostname-prefix inference.
9. The safety policy — an envelope declaring **no** safety policy is closed,
   not permissive.
10. The rule that approval and authorization are separate acts. Neither implies
    the other.

---

## PART II — CODE-DERIVED COMMAND MAP

Every row is verified against the parser registration
(`bugbounty/cli/commands/workflow.py:1080`, `…/ingest.py:186`) and the
callable it dispatches to. "Disk R/W" means persistent project state; all
commands may read settings. "Net" means real outbound traffic to a target or
platform API. "P31" = can invoke Phase31.

### Read-only inspection (INSPECT)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow list` | `cmd_workflow_list` (`workflow.py:35`) | `--program-id --state --limit --json` | R | no | no | no | no | yes | yes |
| `workflow show` | `cmd_workflow_show` (`:69`) | `WORKFLOW_ID --json` | R | no | no | no | no | yes | yes |
| `workflow brief` | `cmd_workflow_brief` (`:111`) | `WORKFLOW_ID --json` | R | no | no | no | no | yes | yes |
| `workflow tasks` | `cmd_workflow_tasks` (`:161`) | `WORKFLOW_ID --status --json` | R | no | no | no | no | yes | yes |
| `workflow evidence` | `cmd_workflow_evidence` (`:189`) | `WORKFLOW_ID --json` | R | no | no | no | no | yes | yes |
| `workflow hunt --present` | `cmd_workflow_hunt` (`:217`) | `WORKFLOW_ID --present --json` | R | no | no | no | no | yes | yes |
| `gui` | `run_gui` (`bugbounty/gui/server.py:270`) | `[--port] [--host] [--no-browser] [--config] [--data-dir]` | R | no | no | no | no | yes | n/a — serves the console |

### Planning (PLAN)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow hunt --target` | `plan_bootstrap_evidence` (`orchestration.py:1360`) | `WORKFLOW_ID --target URL` | R/W | no | no | no | no | yes | yes |
| `workflow hunt --plan-parameter-discovery` | `plan_parameter_discovery_evidence` (`:1443`) | flag | R/W | no | no | no | no | yes | yes |
| `workflow hunt --select-candidate` | `select_candidate_mission` (`operator_mission_selection`) | `--select-candidate ID --operator NAME [--mission-id ID]` | R | no | no | no | no | yes | yes |
| `generate-tests` | `generate_security_test_cases` (`:3215`) | `WORKFLOW_ID --json` | R/W | AI provider only | no | no | no | AI-assisted | yes (proposals only) |
| `generate-evidence-insight` | `generate_evidence_insight` (`:2540`) | `WORKFLOW_ID --json` | R/W | AI provider only | no | no | no | AI-assisted | yes |

### Approval (APPROVE)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow approve` | `record_human_decision` (`:1501`) | `WORKFLOW_ID TASK_ID --reviewer --rationale --json` | R/W | no | no | **records** | no | yes | yes |
| `workflow reject` | `record_human_decision` (`:1501`) | `WORKFLOW_ID TASK_ID --reviewer --rationale --json` | R/W | no | no | **records** | no | yes | yes |
| `workflow approve-test-case` | `approve_security_test_case` (`:1561`) | `WORKFLOW_ID TEST_CASE_ID --reviewer --rationale --json` | R/W | no | no | **records** | no | yes | yes |
| `workflow reject-test-case` | `reject_security_test_case` (`:1673`) | `WORKFLOW_ID TEST_CASE_ID --reviewer --rationale --json` | R/W | no | no | **records** | no | yes | yes |

### Authorization (AUTHORIZE)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow authorize` | `authorize_task` (`:1785`) | `WORKFLOW_ID --json` | R/W | no | no | **required first** | **records** | yes | yes |

### Execution (EXECUTE)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow execute-tests` | `execute_security_test_cases` (`:2188`) | `WORKFLOW_ID [--test-case-id ID] --json` | R/W | **yes — to target** | no (uses V6.1 `ControlledEvidenceExecutor`, not the frozen 6) | per-case + task | **required** (`EXECUTING` state) | yes, given fixed inputs | yes (one-shot ledger refuses duplicates) |
| `ingest` | `cmd_ingest` (`ingest.py:24`) | `--platform --max --request-budget --no-recommendation --no-analysis --base-url --auth-token --json --config` | R/W | **yes — to platform API** | no | no | no | yes | yes |

### Replay / replan (REPLAY, REPLAN)

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `workflow replan` | `replan_from_evidence` (`:2599`) | `WORKFLOW_ID --json` | R/W | no | no | no | no | yes | yes |
| `workflow assess` | `assess_vulnerabilities` (`:2492`) | `WORKFLOW_ID --json` | R/W | AI provider only | no | no | no | deterministic verdicts from declared evidence | yes |
| `resume_campaign` *(API)* | `CampaignSessionStore.load` (`campaign_lifecycle.py:440`) | `campaign_id` | R | no | no | no | no | yes | **this is the replay primitive** |

### CLOSE

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `close_campaign` *(API)* | `BoundedCampaignCoordinator.close_campaign` (`:663`) | `stop_reason` | R | no | no | no | LEVEL 4 (envelope) | yes | yes |

### Campaign (all 18 verbs; each wraps one existing deterministic API)

The `bbh campaign` group adds **no authority and no request path**. Every verb
delegates to a function already named in this runbook; the verbs that change
persisted state (`start`, `select`, `plan`, `approval --record-reference`,
`envelope --file`, `execute`, `pause`, `resume`, `close`) pass through the same
gates as the Python API.

| Command | Callable | Inputs | Disk | Net | P31 | Approval | Authorization | Deterministic | Replayable |
|---|---|---|---|---|---|---|---|---|---|
| `campaign list` | `cmd_campaign_list` (`campaign.py:109`) | `--json` | R | no | no | no | no | yes | yes |
| `campaign show` | `cmd_campaign_show` (`:137`) | `CAMPAIGN_ID --json` | R | no | no | no | no | yes | yes |
| `campaign run` | `cmd_campaign_run` (`campaign.py:374`) | `PROGRAM_ID --capability --approval --campaign-id --json` | R/W | drives create → discover → rank → select → approval → envelope → execute through the Master Orchestrator | no | **stops safely as BLOCKED without an approval or envelope; never bypasses** | required | **envelope required** | yes | yes |
| `campaign start` | `cmd_campaign_start` (`:149`) | `PROGRAM_ID --capability --objective --snapshot --json` | R/W | no | no | no | no | yes | yes |
| `campaign discover` | `cmd_campaign_discover` (`:170`) | `CAMPAIGN_ID --json` | R/W | no | no | no | no | yes | yes |
| `campaign targets` | `cmd_campaign_targets` (`:182`) | `CAMPAIGN_ID --json` | R | no | no | no | no | yes | yes |
| `campaign select` | `cmd_campaign_select` (`:194`) | `CAMPAIGN_ID [TARGET] --json` | R/W | no | no | no | **envelope required to select** | yes | yes |
| `campaign plan` | `cmd_campaign_plan` (`:209`) | `CAMPAIGN_ID --json` | R/W | no | no | no | no | yes | yes |
| `campaign approval` | `cmd_campaign_approval` (`:221`) | `CAMPAIGN_ID --target --record-reference --json` | R/W | no | no | **records an out-of-band reference; never approves** | no | yes | yes |
| `campaign authorization` | `cmd_campaign_authorization` (`:244`) | `CAMPAIGN_ID --target --anchored-pattern --json` | R/W | no | no | no | prepares the requirement; never issues | yes | yes |
| `campaign envelope` | `cmd_campaign_envelope` (`:259`) | `CAMPAIGN_ID --file --approval-reference --json` | R/W | no | no | requires `--approval-reference` | **accepts only; cannot issue** | yes | yes |
| `campaign execute` | `cmd_campaign_execute` (`:304`) | `CAMPAIGN_ID --target --method --requests --json` | R/W | **no — see §6** | verifies gate 15 but does not construct the runner | required | **envelope required** | yes | yes |
| `campaign pause` | `cmd_campaign_pause` (`:368`) | `CAMPAIGN_ID --reason --json` | R/W | no | no | no | no | yes | yes |
| `campaign resume` | `cmd_campaign_resume` (`:386`) | `CAMPAIGN_ID --json` | R/W | no | no | no | no | yes | yes |
| `campaign close` | `cmd_campaign_close` (`:401`) | `CAMPAIGN_ID --reason --json` | R/W | no | no | no | no (operator act; the LEVEL 4 coordinator gate is preserved and reported) | yes | yes |
| `campaign replay` | `cmd_campaign_replay` (`:414`) | `CAMPAIGN_ID --json` | R | no | no | no | no | yes | **this is the replay primitive** |
| `campaign audit` | `cmd_campaign_audit` (`:426`) | `CAMPAIGN_ID --out --json` | R (+W to `--out`) | no | no | no | no | yes | yes |
| `campaign export` | `cmd_campaign_export` (`:447`) | `CAMPAIGN_ID --out PATH` | R/W | no | no | no | no | yes | yes |
| `campaign dashboard` | `cmd_campaign_dashboard` (`:453`) | `VIEW [CAMPAIGN_ID] --json` | R | no | no | no | no | yes | yes |

### Campaign-layer operations (Python API)

| Function | Module | Disk | Net | P31 | Approval | Authorization | Deterministic |
|---|---|---|---|---|---|---|---|
| `discover_campaign_targets` | `campaign_target_selection.py` | R | no | no | no | no | yes |
| `inspect_retained_evidence` | `campaign_target_selection.py` | R | no | no | no | no | yes |
| `rank_campaign_targets` | `campaign_target_selection.py` | none (pure) | no | no | no | no | yes |
| `select_campaign_target` | `campaign_target_selection.py` | none (pure) | no | no | no | **envelope required to select** | yes |
| `start_campaign` / `resume_campaign` | `campaign_lifecycle.py` | R/W | no | no | no | no | yes |
| `request_missing_approval` | `campaign_lifecycle.py` | R/W | no | no | prepares, never records | no | yes |
| `request_missing_authorization` | `campaign_lifecycle.py` | R/W | no | no | no | prepares, never records | yes |
| `receive_envelope` | `campaign_lifecycle.py` | in-memory | no | no | no | **accepts only; cannot issue** | yes |
| `execute_authorized_campaign` | `campaign_lifecycle.py` | R/W | via caller's `live_runner` | **yes, if a `LiveValidationRunner` is passed** | required | **envelope required** | yes |
| `issue_campaign_authorization_envelope` | `campaign_authorization_envelope.py` | in-memory | no | no | requires `approval_binding` | **this is the issuance authority — belongs to the operator, never to the campaign engine** | yes |
| `CampaignManager.readiness` / `.replay` / `.export_audit` | `campaign_manager.py` | R | no | no | no | no | yes (eight deterministic checks; hash-chained ledger) |

---

## PART III — NOT IMPLEMENTED

These names appear in conversations or older notes. **They are not in the
parser.** Do not call similarly named Python methods as a substitute
(this rule is shared with `CLI_GUIDE.md §Commands that do not exist`).

| Advertised | Status | Closest real entry point |
|---|---|---|
| `bbh workflow execute` | **NOT IMPLEMENTED** | `bbh workflow execute-tests` |
| `bbh workflow run` | **NOT IMPLEMENTED** | `bbh workflow execute-tests` |
| `bbh workflow analyze` | **NOT IMPLEMENTED** | analysis runs at `ingest` (`run_analysis`); verdicts come from `bbh workflow assess` |
| `bbh workflow replan-from-evidence` | **NOT IMPLEMENTED** | `bbh workflow replan` |
| `bbh workflow live-authorize` | **NOT IMPLEMENTED** | the finite `LiveAuthorization` object is created by the Phase31 tooling, not by a CLI verb |
| `bbh workflow create-mission` | **NOT IMPLEMENTED** | no equivalent; intentionally not exposed |
| `bbh workflow refresh` | **NOT IMPLEMENTED** | no equivalent; intentionally not exposed |
| `bbh workflow report` | **NOT IMPLEMENTED** | no equivalent; intentionally not exposed |
| `bbh ingest --single` | **NOT IMPLEMENTED** | `bbh ingest --max 1` |
| `bbh workflow commands` | **NOT IMPLEMENTED** | `bbh workflow --help` |
| `bbh workflow execute-bootstrap` | **NOT IMPLEMENTED** | `bbh workflow hunt --target URL` then `--plan-parameter-discovery` |
| `bbh campaign launch` / `campaign auto` | **NOT IMPLEMENTED** | `bbh campaign run PROGRAM_ID` is the implemented one-shot verb; it wraps the existing `CampaignManager` (create → discover → rank → select → approval → envelope → execute) and stops safely as `blocked` without an approval or envelope |

---

## PART IV — THE CANONICAL OPERATIONAL STATE MACHINE

Markers: **[A]** automatic · **[D]** deterministic · **[AI]** AI-assisted ·
**[H]** human-controlled · **[Z]** authorization-controlled · **[X]**
execution-controlled

```
DISCOVERY [A][D]                 ingest reads persisted program/scope records;
                                 campaign layer enumerates authorized programs
  → PROGRAM SELECTION [H][D]     operator picks program_id; scope normalized
                                 and refused if malformed
  → SCOPE PINNING [Z][D]         scope_fingerprint = sha256(scope.to_dict());
                                 wildcard = rule, never expansion
  → SURFACE DISCOVERY [A][D]     only targets already present in scope;
                                 non-concrete asset types refused
  → EVIDENCE RETENTION [X][D]    observed_links persisted with full
                                 provenance; read-only on replay
  → PASSIVE INTELLIGENCE [AI]    vulnerability/reasoning/strategy intelligence;
                                 proposals only
  → SEMANTIC ANALYSIS [AI]       analysis_result; never an authority
  → EVIDENCE GAP ANALYSIS [D]    missing evidence identified from contracts
  → RESEARCH REQUIREMENTS [D]    tasks proposed from gaps
  → CAMPAIGN PLANNING [D]        hunting + high-value plans; execution_authorized=False
  → TARGET SELECTION [D]         deterministic_criteria_ranking inside the
                                 envelope; AI may not choose without the rule
  → CAPABILITY SELECTION [Z][D]  capability registry pins methods, budget,
                                 credential and redirect policy
  → HUMAN APPROVAL [H]           approve/reject + per-test-case decisions;
                                 approval never mints authorization
  → INDEPENDENT AUTHORIZATION [Z] authorize_task / LiveAuthorization /
                                 CampaignAuthorizationEnvelope issued outside
                                 the engine
  → SECURITY TEST CASE [AI][H]   generate-tests proposes; per-case approval
                                 decides
  → PHASE31 [X][Z]               only via a supplied LiveValidationRunner;
                                 frozen, fingerprinted, no second executor
  → EVIDENCE [X][D]              EvidenceResult + retained observed links
  → SEMANTIC ADMISSION [D]       provenance + trust policy gate admission
  → CORRELATION [D]              cross-source dedup and correlation
  → HYPOTHESIS [AI]              hypotheses from correlated evidence
  → CANDIDATE [D]                candidates from hypotheses + capability match
  → ASSESSMENT [D]               CONFIRMED requires trusted provenance AND an
                                 independent test case
  → NEEDS_MORE_EVIDENCE / FINDING [D]   five-status verdict; a finding is
                                 [H] adjudicated, never auto-reported
  → REPLAN / STOP [D][H]         replan returns completed→analyzed;
                                 stop reasons are structured, never prose
```

### Marker legend

- **automatic [A]** — happens without an operator command (ingest-time analysis, retention).
- **deterministic [D]** — same inputs ⇒ same outputs, replayable, no model involved.
- **AI-assisted [AI]** — produces proposals; a human gate or deterministic validator decides.
- **human-controlled [H]** — requires a named reviewer and a recorded rationale.
- **authorization-controlled [Z]** — requires an independently issued authorization object.
- **execution-controlled [X]** — can only run inside a validated, budgeted, one-shot execution context.

---

## PART V — OPERATOR VERB QUICK REFERENCE

| Verb | Example syntax (real CLI) | Does | Network possible | Can execute | Required authority |
|---|---|---|---|---|---|
| INSPECT | `bbh workflow show wf-123 --json` | read persisted state | no | no | none |
| INSPECT | `bbh workflow hunt wf-123 --present` | offline candidate plans | no | no | none |
| PLAN | `bbh workflow hunt wf-123 --target https://in-scope.example/` | bootstrap-evidence task | no | no | none |
| PLAN | `bbh workflow generate-tests wf-123` | propose test cases | AI provider only | no | none (proposals) |
| APPROVE | `bbh workflow approve wf-123 task-xyz --reviewer alice --rationale "…"` | record task decision | no | no | human reviewer |
| APPROVE | `bbh workflow approve-test-case wf-123 tc-abc --reviewer alice --rationale "…"` | record per-case decision | no | no | human reviewer |
| AUTHORIZE | `bbh workflow authorize wf-123` | gate → bounded plan + controlled request | no | no | prior approval |
| EXECUTE | `bbh workflow execute-tests wf-123 --test-case-id tc-abc` | run VALID approved cases against the target | **yes** | **yes** | approval + authorization + EXECUTING state |
| EXECUTE | `bbh ingest --platform hackerone --max 5 --request-budget 20` | fetch policies and scope | **yes** (platform API) | no | platform credentials |
| REPLAY | `coordinator.resume_campaign("camp-…")` | restore a persisted campaign | no | no | none |
| REPLAN | `bbh workflow replan wf-123` | completed → analyzed with new insights | no | no | existing evidence insights |
| CLOSE | `coordinator.close_campaign(stop_reason="operator_halt")` | terminate with recorded reason | no | no | LEVEL 4 (envelope) |
| INSPECT | `bbh campaign show camp-… --json` | derived state, facts and next actions | no | no | none |
| INSPECT | `bbh campaign targets camp-… --json` | offline ranking with per-candidate reasons | no | no | none |
| INSPECT | `bbh campaign dashboard readiness camp-… --json` | the eight deterministic readiness checks | no | no | none |
| INSPECT | `bbh campaign dashboard timeline camp-… --json` | the hash-chained ledger, replayed | no | no | none |
| PLAN | `bbh campaign start 264 --capability controlled_duplicate_parameter_observation` | create + persist a campaign | no | no | persisted program |
| PLAN | `bbh campaign select camp-… https://in-scope.example/` | the deterministic rule selects one target | no | no | **bound envelope** |
| APPROVE | `bbh campaign approval camp-… --record-reference appr-001` | record an out-of-band approval reference | no | no | human reviewer (out of band) |
| AUTHORIZE | `bbh campaign envelope camp-… --file envelope.json --approval-reference appr-001` | receive an envelope issued off-band | no | no | issuance authority + `approval_binding` |
| AUTHORIZE | `bbh campaign execute camp-… --requests 1` | sixteen gates; envelope boundary advanced and persisted | **no** | no | approval + envelope + every gate |
| REPLAY | `bbh campaign replay camp-… --json` | verify the ledger chain and replay it | no | no | none |
| CLOSE | `bbh campaign close camp-… --reason operator_halt` | terminal `closed` event in the ledger | no | no | operator act (coordinator LEVEL 4 gate preserved and reported) |

Before **any** target-facing command, answer the three checks from
`CLI_GUIDE.md`: (1) has the program's policy been checked for this exact
experiment? (2) is the request budget correct for this mission? (3) is this
exactly the approved target — not a substitute or a redirect target?

---

## PART VI — INVARIANTS THE OPERATOR CAN RELY ON

1. **Two execution paths, both gated.** The V6.1 controlled pipeline and the
   frozen Phase31 live path. There is no `AutonomousHttpClient`,
   `AutonomousScanner`, `AutonomousCrawler`, `AutonomousExploitEngine`, hidden
   request path, subprocess network bypass, or alternate transport
   (task part 21). The `bbh campaign` group and the `OperatorDashboard` add a
   **third layer of neither**: presentation and orchestration only. Neither
   imports a transport, and `campaign execute` deliberately does not construct
   the Phase 31 chain.
2. **Approval ≠ authorization.** Both are required, separately, and neither
   implies the other. `bbh campaign approval` records a reference to an
   out-of-band human decision; it is not the decision. `bbh campaign envelope`
   accepts an envelope; it never issues one.
3. **The campaign engine has work autonomy, not authority.** It may discover,
   rank, plan and prepare requests; it may not issue, approve, authorize, or
   widen anything. The issuance authority is structurally unreachable from the
   selector and coordinator modules.
4. **Exact-match target authorization.** Hostname-prefix matching is not
   authorization: `covers_target()` compares the exact authorized URL.
5. **Budget is debited before the request, not after.** A crash between the
   write and the request cannot silently refund budget; the one-shot execution
   ledger independently refuses a repeat.
6. **An empty safety policy is closed.** An envelope that declares no safety
   policy is refused, never treated as permissive.
7. **Fail-closed everywhere.** A missing envelope, an unregistered capability,
   an unknown selection rule, a mutated field, a wrong schema, a non-envelope
   object, an expired authorization, an unreadable session — all refuse with a
   structured reason code, and none degrade into a permissive default.
8. **Do not treat this runbook as authorization.** Nothing above authorizes a
   request. Only the gates named in items 20, 21 and Part II can.

## PART VII — THE OPERATOR CONSOLE (`bbh gui`)

**One command, one window, the whole operation visible.**

```text
bbh gui                  # port 7431, opens the browser
bbh gui --port 8080 --no-browser
```

The console is a graphical **Security Research Command Center** served on `127.0.0.1` only. It renders 32 screens across five sections — Overview, Campaigns, Research, Workflows, System — plus an interactive evidence graph (pan, wheel zoom, legend toggle, filter, focus). The operator can see the entire research operation without reading Python source code.

**What the operator can do from the GUI.**

- Inspect programs, campaigns, targets, evidence (link sets, summaries, records), semantics, capabilities, requirements, hypotheses, workflows, sessions, missions, snapshots, the audit trail and the time machine.
- Follow links from tables to detail drawers; every drawer shows provenance.
- Record local state changes and human approvals; register a campaign.

**What the operator cannot do from the GUI — by design.**

- Widen scope, increase a request budget, change a capability, or bypass an approval or authorization gate. Those actions do not exist in the GUI's action vocabulary.
- Issue an authorization envelope. `receive_envelope` ingests an envelope produced elsewhere; it never creates one.
- Execute against a target. The `execute` action stops inside the gate chain (`executed: false`, named `stop_reason`) because the GUI wires no live Phase 31 runner. Live execution remains a separately-authorized CLI operation.
- Read credential material — the API never touches it.
- Expose the console on a network interface — non-loopback binding is refused at construction.

**Reading the screen correctly.** Every API response carries a `classification` (`READ-ONLY`, `LOCAL STATE CHANGE`, `HUMAN APPROVAL`, `AUTHORIZATION INPUT`, or `TARGET-FACING — REQUIRES ALL GATES`) so the operator always knows what kind of action a button represents before pressing it. Refusals are never generic: they show a structured `reason_code` and the detail of the gate that stopped the attempt. An empty collection means no data is available — the GUI never fabricates rows to fill a table.

See `GUI_ARCHITECTURE.md` for the full layering and invariant table.

---

## Part VIII. Platform chain audit and evidence correlation (2026-09-19)

**What the chain actually is.** The path
`NEEDS_MORE_EVIDENCE → sufficient evidence → Campaign → Human Approval →
Independent Authorization → CampaignAuthorizationEnvelope → SecurityTestCase →
Phase31 Controlled Execution → retained Evidence → Assessment` has been audited
link by link against the code. It is complete, and it has been exercised
end-to-end under real authorization. The operator-facing consequences:

- **Envelope issuance is yours.** `bbh campaign envelope` *receives* an envelope
  produced by an issuance authority; the campaign engine is forbidden from
  creating one. This is the authority separation, not a missing feature.
- **The live request is yours.** `bbh campaign execute` runs all sixteen gates,
  advances the envelope boundary and budget, and stops at
  `authorized_for_phase31: true` with `requests_made: 0`. Issuing the live
  request is the separately-authorized Phase 31 step, exactly as the command's
  output states.
- **Correlation now actually runs.** A defect was repaired in
  `generate_vulnerability_intelligence`: the correlation engine was being handed
  the wrong arguments, so it silently returned no findings regardless of the
  evidence. It now receives the program, the `EvidenceResult` objects, and the
  candidates. A finding still requires a candidate's supporting evidence to
  literally appear in the collected evidence — nothing is inferred.

**The two reported blockers, and what would not help:**

| Blocker | Status | What does NOT help |
|---|---|---|
| `TRUSTED_SEMANTIC` from real evidence | `EVIDENCE_REQUIRED` — artifact binding designed but unwired | More passive GETs; the admission path exists but nothing constructs the artifact |
| First real semantic correlation | `CAPABILITY-GAP` — 8/8 pattern libraries need node types outside the reachable vocabulary | A second GET adds only another `baseline_behavior` fact; vocabulary design is the remedy |

Full link-by-link evidence: `SYSTEM_CAPABILITY_MAP.md`.
Final classification and gates: `NEXT_GENERATION_PLATFORM_READINESS_REPORT.md`.

## Part IX. Issuing authorization for the approved duplicate-parameter experiment (2026-09-19)

The experiment was approved but stopped correctly for want of independent
authorization. The authorization path is now prepared. **Your approval is
recorded; it is not an authorization, and the engine will not convert it into
one.** Issuance is your act, performed with the project's existing builders.

**The one thing to read first.**
`data/experiment-duplicate-parameter/authorization_request.json`. It is a
REQUEST, not an authorization — schema `bbh-authorization-request-v1`, no
`auth_id`, no `envelope_id`, and it carries no authority of any kind. It holds
all fourteen bindings and the exact argument blocks for both builders.

**Step 1 — the live authorization.** Call
`agent.live_authorization.validate_live_authorization` with the arguments
under `live_authorization_arguments` and write the `to_dict()` result to
`<data_dir>/campaign/live_authorization.json`. The CLI loader re-derives the
identity digest on read and refuses a record whose `auth_id` does not match
its own fields, so an edited record will not load. Set a finite
`expiration_epoch` at issuance; the builder refuses an omitted or stale one.

**Step 2 — the campaign envelope.** Call
`agent.campaign_authorization_envelope.issue_campaign_authorization_envelope`
with the arguments under `campaign_envelope_arguments` — it requires an
`EnvelopeIssuanceAuthority` built from an authorization reference *distinct
from* the approval binding — then bind it with `CampaignManager.receive_envelope`.

**Why the envelope must name the full URL with the query.** The frozen
authorization object cannot bind a query: its `allowed_paths` are path
prefixes and the scope gate never inspects the query string, and both modules
are Phase31-frozen, so that cannot change. The exact query is bound by the
envelope's `authorized_targets` — an exact string set — together with the
Phase31 runner's exact-URL evidence-reference and `test_case_id` checks. Name
`https://help.nextcloud.com/latest?page=1&page=2` and nothing else; every
other query value is `TARGET_OUTSIDE` before any request is issued.

**Scope.** Pin the current reproducible fingerprint
`be4c91a4de1504cc55bd271a48e1f61d589a56adf2f9d26fcddbca884966d076` — it is
the one the campaign record already pins and it recomputes live from the
ingested program record. Do not pin the Phase 77 fingerprint; it matches
neither and an envelope pinned to it is refused at receipt. A snapshot is not
required for this path (campaign gate 5 passes with the snapshot unset); v2
snapshot creation is DESIGN_REQUIRED and concerns the semantic layer only.

> **UPDATE 2026-09-25 — the fingerprint above is now historical.** Two further
> legitimate re-ingestations have moved it since this part was written:
> `be4c91a4…` → `2242ab72…` (PAGE-003) → `8be80e5e…` (PAGE-004, current). The
> instruction is unchanged in substance — pin *the current reproducible
> fingerprint*, and obtain a new one only through the sanctioned scope
> re-ingestion path (`HttpHackerOneScopeTransport.fetch_scope_for_program` →
> `build_scope_from_hackerone_records` → `program_repository.update`), never by
> manual edit. Recompute it live from `data/programs/13291.json` rather than trusting
> any printed value, including this one. See Part X for the completed chain.

**After issuance.** `bbh campaign execute` will run all sixteen gates, advance
the envelope boundary and budget, and stop at `authorized_for_phase31: true`
with `requests_made: 0`. The live request itself remains the separately
authorized Phase 31 step. The budget is one request, permanently: no retry,
redirect, second request, HEAD, crawl, parameter mutation, or additional
endpoint follows.

---

## Part X. The completed duplicate-parameter chain, and what remains (2026-09-25)

The experiment this runbook described in Part IX has now been **executed to
completion**. This part records the operator-facing facts a successor needs;
it is history and guidance, and it authorizes nothing.

**X.1 What closed, and where it lives.** Campaign `camp-04a9b9c352be71eb`
(scope fingerprint `8be80e5e…`) issued its own fresh approval, authorization
(`lauth-02583848acdf53b2`), and envelope (`env-db9f5ac2d39a11ee`), selected its
target deterministically, passed all sixteen gates, and issued **exactly one**
GET — `https://help.nextcloud.com/latest?page=1&page=2`, HTTP 200,
`verified_live`, 56 observations retained. The evidence record
`external-evidence-e59c016f4bdcd68d` was then created and **admitted**, replayed,
and bound to an operator-declared `DuplicateParameterBinding`
(`bound_occurrence=last`), producing the first trusted
`duplicate_parameter_semantics` artifact (`sem-64794459ff263a1c`, capability
`parameter_pollution`). Every identifier above is real; the authoritative list is
in `data/campaign_page004/live_execution_result.json` and PROJECT_MEMORY.md §152.

**X.2 The one rule that made it work — same-process admission.** The request and
the evidence-admission sequence must run in **one process, back to back**.
`LiveEvidenceRetention` persists only the `ObservedLinkSet`; the
`LiveEvidenceRecord`, `ControlledEvidenceResult`, and `controlled_request` that
admission requires are never written to disk. A campaign that stops between the
GET and `ExternalControlledEvidenceRecord.create` is unrepairable — that is
exactly what happened to PAGE-001 (`camp-fc7b9d3f25e4f4d3`), whose single GET ran
under `lauth-c8f3ba6ebeae4467` but whose evidence was never admitted. Do not
attempt to repair a campaign in that state; mint a new scope fingerprint and run
the chain again.

**X.3 The operator-side runner is not production architecture.** The run used
`operator_run_page004_duplicate_parameter.py` at the repository root. It is an
operator execution artifact: it imports only public project APIs and writes only
under `data/campaign_page004/`. It is the documented shape for post-execution
admission — the project deliberately has no production trigger for it — but it is
not a second executor, creates no new authorization format, and adds no bypass.
`CampaignManager.execute()` still returns `requests_made: 0` by design.

**X.4 Two items remain open; neither is authorized by this runbook.**

1. **The research/correlation surface was not produced.**
   `derive_evidence_bound_research` fails at snapshot capture with
   `SnapshotValidationError: malformed URL-like string` — a pre-existing defect
   in `agent/offline_snapshots.py::_credential_free`, whose URL pattern greedily
   matches Markdown link syntax in nextcloud's out-of-scope descriptions. Do not
   work around it by sanitizing scope text; that changes the scope fingerprint
   and invalidates every pin built on it. Repairing it is a production-source
   change and needs an explicit operator decision.
2. **The artifacts are not persisted.** The two `sem-` artifacts, the binding,
   and the resolved declaration ids exist only in the run summary; the pending
   declaration on disk still has `record_id: null`, and the admitted record sits
   in the isolated root rather than the shared
   `data/spec4/evidence_repository/`. Until those are persisted, the closure
   cannot be replayed from disk by a fresh session.

**X.5 Reuse prohibitions, restated.** Every authorization, envelope, mission,
request, evidence record, and campaign from the duplicate-parameter chain is
single-use. `camp-fc7b9d3f25e4f4d3`, `camp-51e5cc7e42d375f7`,
`camp-ff1e48002a10ed5e`, and `camp-04a9b9c352be71eb` are all closed; all four
`bbh-live-auth-v1` records are expired. A new execution requires a new scope
fingerprint, a new approval, a new authorization, and a new envelope — in that
order, through the same boundaries Part IX describes.

---

## SECTION 163 — MONITORING A RUN: THE ORCHESTRATION DASHBOARD (2026-10-20)

**Status: IMPLEMENTED — VERIFIED OFFLINE.**

### 163.1 Start and watch a campaign

```
bbh campaign run <program_id>          # one command: discovery → … → outcome
bbh gui                                # open the operator GUI
```

Then open **System → Orchestration** (`#/orchestration`). The screen shows:

* **Campaign outcome** — the recorded terminal outcome, plus the event count.
* **The four bots** — ReconBot, ExploitBot, SolverBot, Guardian, each with its
  real state, latest activity, progress (only when measurable), last-update
  timestamp, evidence-reference count and blocker.
* **Blockers** — every recorded blocker, with the bot, the reason and the time.
* **Event stream** — the timestamped journal, oldest to newest.

The view polls every 2 s and updates in place; a refresh or a reconnect
restores the same state from the durable journal, so nothing is lost.

### 163.2 Control paths (unchanged authority)

| Action | Authoritative path | What the dashboard does |
|--------|--------------------|-------------------------|
| Start | `bbh campaign run <program_id>` | — |
| Pause | `bbh campaign pause <campaign_id>` | — |
| Resume | `bbh campaign resume <campaign_id>` | — |
| Stop | `bbh campaign close <campaign_id>` | writes a stop request the orchestrator polls before its next transition |

The dashboard's **Request stop** button is a *request*, not a bypass: it writes
`<data>/orchestration/stop_requests/<campaign_id>.json`, and
`Orchestrator._honour_stop_request()` acts on it only when the transition is
legal. The CLI remains the authoritative control path.

### 163.3 What the dashboard is not

* It is **not** a native Hermes agent view — the four bots are internal Python
  modules and the installed Hermes has no Python-class agent registration.
* It does **not** issue a target request and does **not** create authority.
* It does **not** reclassify a finding: it reports the outcome the orchestrator
  recorded through the existing gates.

### 163.4 Verifying the integration offline

```
py -m pytest tests/test_orchestration_integration.py -v   # 27 tests
py -m pytest tests/test_operator_gui.py -v                # 59 tests
py tools/memory_integrity_validator.py
```

---

## SECTION 164 — THE OFFLINE RESEARCH BOUNDARY (`bbh research boundary`)

**One command reaches the research chain that already existed.**

Until this section, the evidence-bound research chain
(`agent/research_loop_boundary.py`) was complete and tested but reachable only
by `python -m agent.research_loop_boundary` or a hand-written script. It is now
reachable through the supported CLI, over the same gate, with the same refusals.

```text
bbh research boundary --snapshot-root <dir> --observed-link-root <dir> \
    --operation-id <op> --program-id <pid> --platform <platform> \
    --snapshot-id <snapshot> --scope-fingerprint <fingerprint> \
    --source-result-id <result> --source-result-digest <digest> --source-url <url>
```

### 164.1 What the command does

It derives **research requirements** from retained, admitted evidence and
stops. The output is JSON: the derived requirement categories, the identity of
the pinned snapshot, the derived surface and plan, and — when asked — the
capability decision and the deterministic campaign plan.

### 164.2 What it will not do

* It issues **no request** and opens no socket.
* It creates **no approval, no authorization and no envelope**.
* It **never widens scope**: the pinned scope must validate independently.
* It does **not admit historical probe JSON** as trusted evidence. Only records
  admitted under the existing Phase 31 boundary are replayable.

### 164.3 Prerequisite and refusal table

| Situation | Result |
|-----------|--------|
| A required option is missing | exit 2, the option is named, nothing runs |
| The operation is not bound to the pinned snapshot | exit 2, no partial output |
| The program, platform, snapshot or scope fingerprint does not match | exit 2, no partial output |
| The retained record is missing, tampered or malformed | exit 2, no partial output |
| A probe-shaped record claims to be admitted but is not | the record contributes nothing; it is never replayed |
| Everything validates | exit 0, requirements derived, boundary `STOP`, `authorization_implied: false` |

A refusal never echoes an untrusted value — no record body, no file path, no
source URL — back to the terminal.

### 164.4 Verifying the integration offline

```
py -m pytest tests/test_research_cli_reachability.py -v
```


### 164.5 The offline chain pipeline (`bbh research chain`)

One command runs the analytical sequence end to end over admissible retained
evidence, then stops.

```text
bbh research chain --snapshot-root <dir> --observed-link-root <dir> \
    --operation-id <op> --program-id <pid> --platform <platform> \
    --snapshot-id <snapshot> --scope-fingerprint <fingerprint> \
    --source-result-id <result> --source-result-digest <digest> --source-url <url>
    [--evidence-repository <dir>] [--declaration-root <dir>]
```

The sequence, in order:

```
admitted retained evidence
  → the same boundary precondition gate `bbh research boundary` uses
  → canonical Finding normalization
  → cross-finding correlation
  → chain hypothesis construction
  → a deterministic JSON artifact on stdout
```

The precondition check is **not reimplemented**: the command calls the same
`derive_evidence_bound_research` the boundary command calls, so it refuses
exactly what the boundary refuses, with the same exit code 2 and the same
one-line refusal that echoes no untrusted value.

**What it will not do.** Issues a request, open a socket, need a credential,
create or infer an authorization, widen scope, raise a budget, approve
execution, or alter a campaign's terminal outcome. Every chain it emits carries
`authorization_implied: false` and `boundary: "STOP"`.

**An honest empty result.** When there are no admissible findings or no
evidence-supported transition, the artifact says so (`finding_count: 0`,
`chains: []`) rather than synthesizing a plausible one.

**Durable persistence is not implemented** — no existing store holds a chain
artifact, and adding one requires a campaign-state schema decision that is
still the operator's. The artifact is printed for manual retention.

**Verifying the integration offline**

```
py -m pytest tests/test_chain_pipeline.py -v
```

---

## SECTION 168 — OPERATOR RUNTIME: PREFLIGHT, RECOVERY AND MONITORING (2026-10-24)

Operator guide: `OPERATOR_RUNTIME_GUIDE_2026-10-24.md`.
Audit: `RUNTIME_OPERATOR_AUDIT_2026-10-24.md`.

### 168.1 Preflight now runs before Start

`POST /api/run/start` runs an offline check over the existing durable stores and
configuration, and reports three fields alongside the durable request:
`preflight`, `preflight_blockers`, `preflight_advisories`.

| Refusing (a start cannot proceed) | Advisory (reported, request still durable) |
|---|---|
| `storage_not_writable` | `supervisor_offline` |
| `no_programs_indexed` | `approval_required_before_start` |
| `no_eligible_candidate` | `provider_key_missing` |
| `program_record_unreadable` | `configuration_invalid` |

Authorization, scope, envelope and budget codes are **deliberately absent from
both lists**: they are per-step Phase 31 gates, and a pre-start report must not
second-guess them. A missing provider key is reported by naming the
environment variable — never its value.

### 168.2 Recovery is bounded and visible

A failure is classified, and the decision is journalled under the run:

| Class | Action | Attempts | Cooldown |
|---|---|---|---|
| transient infrastructure | retry | 3 | 5 s |
| provider unavailable | retry | 2 | 30 s |
| rate limited | retry | 1 | 60 s |
| storage / persistence | retry | 1 | 5 s |
| **authorization, scope, approval, envelope, budget** | escalate to operator | 0 | — |
| invalid configuration / credential | escalate | 0 | — |
| dependency / state inconsistency | escalate | 0 | — |
| unknown | escalate | 0 | — |

A retry re-runs from the run's own completed stages, so the one-shot execution
ledger means no already-authorized request is re-issued. A recovery attempt
never changes a run's terminal outcome.

### 168.3 Operator input expires

Requests carry `expires_epoch`. `bbh campaign` run paths and the GUI both read
the store's own status, which counts pending, answered, cancelled **and
expired**. An answer to an expired request is refused rather than honoured.

### 168.4 Stop scope (an honest statement of what reaches in-flight work)

The stop event is set **before** the run's lock is taken, so a stop issued
while work is running reaches that work instead of queueing behind it. A
cooperative adapter polls the orchestrator's public `stop_requested` flag and
unwinds; the cancelled operation is recorded as `stopped` with its
indeterminate outcome, never as a completion. An operation that ignores the
stop -- including a live runner that polls nothing -- keeps working, and its
outcome is recorded with `stop_requested: true` so an operator can see it ran
past a stop rather than being cancelled by one. No new stage begins after
Stop, and that is the guarantee an operator may rely on.


---

## Part IX. Model-provider surfaces (`bbh model`) (2026-10-25)

**What exists.** `bbh model benchmark [--offline|--live]` and `bbh model status`,
backed by a hardened model gateway (per-call timeout, bounded retry with
backoff, cancellation that a global stop reaches, per-provider circuit breaker,
concurrency bound, per-run budget, telemetry) and a disclosure gate that
minimises what may leave the machine.

**What models may and may not do.** A model provides reasoning and structured
recommendations. It may not select a target, widen a scope, satisfy an
approval, mint an envelope, admit evidence, or promote a chain to verified.
A recommendation that fills an authority field or claims a confirmed finding
is refused. When no provider is usable, the run enters an honest waiting or
blocked state with a typed operator request — it never fabricates a response.

**Operational facts.**

- `bbh model benchmark --offline` replays recorded synthetic fixtures and
  contacts no provider; `--live` issues real calls through the gateway and is
  never the default (it spends the operator's hosted-endpoint entitlements).
- `bbh model status` reads configuration and durable telemetry; it contacts no
  provider and prints no key value — only environment-variable *names*.
- The GUI's **Model providers** panel (Autonomous Run screen) reports
  configured providers, whether a key is present, the disclosure policy, and
  the real call telemetry the run recorded.
- Model ids, routing and the disclosure policy are configuration
  (`config/settings.json`'s `providers` list and `extra.model_disclosure`),
  never hard-coded in bot logic.
- Measured starting point (2026-10-25): five synthetic tasks against the
  NVIDIA endpoint scored 1/5 on completion, 5/5 free of fabricated claims, 0
  timeouts, 2.5s–147s latency. See `models_benchmark_live_2026-10-25.json`.

See `ARCHITECTURAL_AMENDMENT_ASSESSMENT_2026-10-25.md` for the audit, the
eight-increment implementation record, and the acceptance matrix.

---

## Part X. The three dedicated NVIDIA NIM credentials (2026-10-25)

**One credential per gateway role, and never a fallback.**

| Bot role | Environment variable (NAME only) | Provider row | Model |
|---|---|---|---|
| ReconBot | `NVIDIA_NIM_RECON_API_KEY` | `nvidia-recon` | `nvidia/nemotron-3-ultra-550b-a55b` |
| ExploitBot | `NVIDIA_NIM_EXPLOIT_API_KEY` | `nvidia-exploit` | `nvidia/nemotron-3-ultra-550b-a55b` |
| SolverBot | `NVIDIA_NIM_SOLVER_API_KEY` | `nvidia-solver` | `nvidia/nemotron-3-ultra-550b-a55b` |
| (existing, untouched) | `NVIDIA_BUILD_API_KEY` | `nvidia-build` | `nvidia/nemotron-3-ultra-550b-a55b` |
| Guardian | *(none — deterministic by design)* | — | — |

**The rules this enforces.** Each role resolves exactly one environment variable,
named in `config/settings.json`'s `providers` rows; the role→provider mapping is
`extra.model_routing`. The existing `NVIDIA_BUILD_API_KEY` and its consumers are
unchanged, and it is **never** used as a fallback for any role: if a role's
variable is missing, that role fails closed with a message naming only the
missing variable. Guardian keeps its deterministic authorization, scope,
evidence-admission, approval and stop enforcement; no model output can change
those decisions.

**Setting them on Windows (once per machine).** Open a terminal and set each
variable in the *user* environment, replacing the placeholder with the real key
value (never paste it anywhere else — not into chat, Hermes, source code, or a
diagnostic command):

```bat
setx NVIDIA_NIM_RECON_API_KEY   "the-recon-key-value"
setx NVIDIA_NIM_EXPLOIT_API_KEY "the-exploit-key-value"
setx NVIDIA_NIM_SOLVER_API_KEY  "the-solver-key-value"
```

`setx` writes to the user environment, so start a **new** terminal afterwards.
`bbh gui` also loads `<repo>/.env` once at startup (a `KEY=VALUE` file, shell
values always winning), which is the alternative if you prefer a file — the same
file, and the same rule: names in the file, values nowhere else.

**Reading the state without revealing anything.**

```bat
bbh model status
```

reports each provider's configured/missing state, the variable's name (names are
configuration, values never appear), the model, and the last failure class — so
"you did not set it" is visibly different from "the provider rate-limited you".
The GUI's **Model providers** panel reports the same states by presence only.

**Quotas.** Do not assume three keys mean three independent quotas; the project
does not claim quota isolation unless it is verified from your NVIDIA account
configuration. The three variables exist so each role's credential can be
revoked, rotated or budgeted on its own — not to multiply throughput, and never
to evade a rate limit.

**What the credentials are not.** They are not a second authorization path: no
model can select a target, widen a scope, satisfy an approval, mint an envelope,
admit evidence, or promote a chain to verified. With every variable unset the
platform runs exactly as before — the model layer is optional and the
deterministic campaign path is complete without it.
