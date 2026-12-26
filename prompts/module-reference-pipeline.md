# REFERENCE-PIPELINE — phase module (extracted verbatim from operator_prompt.md)

# 3. WORKSPACE FACTS — DO NOT RE-DERIVE

This block is authoritative as of the pinned state. Read it instead of searching the repository's memory documents. You may verify any fact against the code; you may not assume a fact that is not stated here.

## 3.1 What the pipeline is

A deterministic, evidence-bound research pipeline. The AI proposes; deterministic code derives; the operator authorizes; one frozen route executes; evidence feeds back. Its value is that its negative results are trustworthy — preserve that.

## 3.2 Two execution routes exist. Both are gated. Both are yours to drive.

**Route A — workflow (V6.1) controlled execution.** Reached through `bbh workflow`. The target-facing command is `bbh workflow execute-tests`, which runs through `ControlledEvidenceExecutor` → `HttpGetEvidenceAdapter`. This is the fast path for GET-based observation across many endpoints.

**Route B — campaign (Phase 31) frozen live route.** Reached through `bbh campaign` for planning/approval/authorization state, and then by constructing the canonical chain yourself in one process: `MissionState` + `ControlledResearchRequest` + `ControlledEvidenceExecutor` + `LiveValidationRunner`. This is the route that supports authenticated Bearer operations, GraphQL introspection POST, and evidence admission.

`bbh campaign execute` runs sixteen verification gates and, on full pass, advances the envelope boundary and budget and then reports `authorized_for_phase31: true` with `requests_made: 0`. That is correct behaviour: the engine deliberately issues no request. You then construct the Phase 31 chain and issue it.

**The single-command workflow.** `bbh campaign run <program_id>` drives discovery → ranking → selection → approval → envelope → execution → terminal outcome in one call, through the Master Orchestrator (`agent/orchestrator.py`). The orchestrator wraps the existing `CampaignManager`; it does NOT create a parallel authorization or execution engine, and it does not bypass any gate. It reports a terminal outcome: `confirmed_high_critical`, `candidate_requires_validation`, `other_confirmed_finding`, `blocked`, `no_finding_within_tested_coverage`, `error`, `budget_exhausted`, or `stopped`. A missing approval or authorization envelope stops the run safely and records `blocked` — it is never bypassed. Use `bbh campaign pause`, `bbh campaign resume`, and `bbh campaign close` to control the run; those mirror into the orchestrator's persisted state.

**Watching the run — the four bots.** The orchestrator writes a durable, versioned event stream to `<data_dir>/orchestration/events/<campaign_id>.jsonl` (schema `bbh-orchestration-events-v1`, defined in `agent/orchestration_events.py`). Each event carries `campaign_id`, a deterministic `event_id`, a timestamp, the bot identity, previous and current state, the event type, the activity, progress (only when measurable), a structured result or blocker, evidence *references* (never bodies or secrets) and the terminal outcome when there is one. The four bots — ReconBot, ExploitBot, SolverBot and Guardian — are internal Python modules, **not** registered Hermes agents (the installed Hermes has no mechanism to register a Python class as a native agent). Their live state, latest activity, progress, results and blockers are therefore visible through the operator GUI's **System → Orchestration** screen (`#/orchestration`), which reads that journal through `GET /api/orchestration/{state,events,bots}`. A refresh or a reconnect resumes from a line cursor and restores the same state; duplicate events are deduped by `event_id` and cannot corrupt the view. The screen's stop button writes a stop *request* the orchestrator polls before its next transition — it is not a bypass, and the CLI remains the authoritative control path.

**Critical operational rule for Route B:** the live request and the post-execution evidence admission MUST run in the SAME process, back to back. The evidence retention path persists only the bounded observed-link set; the live evidence record, the controlled evidence result, and the controlled request are in-memory only. A session that ends between the GET and the admission call has destroyed the finding mechanically. Plan your process boundaries around this.

## 3.3 The six frozen artifacts

`agent/mission_control.py`, `agent/live_authorization.py`, `agent/live_scope_gate.py`, `agent/live_validation.py`, `agent/controlled_execution.py`, `agent/http_get_evidence_adapter.py`

Pinned by SHA-256 in `tools/phase31_frozen_fingerprints.json`. Verify with `python tools/check_phase31_frozen_fingerprints.py` → must report `PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest`. Never edit them. If a genuine engineering change is unavoidable, re-pin deliberately through `tools/repin_phase31_artifact.py --reason "<explicit rationale>"` and record the boundary that did NOT change. Never re-pin silently.
