# Engineering audit — 2026-11-20

## 1. Baseline and recovered state

- Branch `master`, HEAD `0903a528a395312990507ec71b986ff75156c165`; existing
  modifications to `bugbounty/gui/api.py`, `hermes_bridge/daemon.py`,
  `hermes_bridge/state.py`, and `tests/test_hermes_bridge_gui.py` are preserved.
- Fresh full regression before this task: **7963 passed / 5 skipped / 0 failed**,
  32 subtests passed, 35 warnings, exit 0, 1029.54s.
- Phase 31 frozen check: **6/6 match**. Memory validator: **0/0**.
- The 2026-11-19 candidate path is offline-verified: supported relationships,
  chain composition, durable candidate findings and production-shaped recipes
  are present. No live vulnerability or independent confirmation was claimed.

Sources: `docs/engineering/CURRENT_PROJECT_STATE.md`,
`PROJECT_CAPABILITY_REGISTRY.md`, `PRODUCTION_ARCHITECTURE_MAP.md`, and the three
2026-11-19 engineering reports. This audit does not repeat their repaired items.

## 2. Production path that already exists

`launch_campaign` is already a real one-action campaign start:
`bugbounty/gui/api.py::_launch_campaign` → durable `LaunchRequest` →
`RunSupervisor._start_launch` → `autonomous_launch.launch_from_plan` →
`CampaignScheduler`. Pause/resume/stop use that same durable scheduler state.

Evidence flows through observations → hypotheses → supported/rejected edges →
composed chains → persistent candidate findings and report. The frozen runner,
Guardian, issuance, approval, budget, credential and retention boundaries are in
place. The existing `controlled_verification.py` is an isolated simulator and
must not be connected as proof.

## 3. Genuine remaining gaps

### G1 — No real independent reproduction executor

No production component consumes a candidate recipe and re-executes it under a
distinct operator-approved authorization context. `controlled_verification`
performs no request and always returns empty evidence. `verification_intelligence`
and `hypothesis_verification` have no production caller.

Required: fresh root per recipe request, exact target-input recovery, explicit
final-approval validation, the existing shared driver/frozen runner, a
contract-specific deterministic comparator, and durable
`SUPPORTED`/`REFUTED`/`INCONCLUSIVE`/`BLOCKED` outcomes. Original campaign
ceilings and attempt history must not be weakened; reproduction gets its own
fresh authorized roots and budget.

### G2 — Candidate recipes are not complete enough for every real execution

The recipe currently groups steps by asset and carries URL, method, capability,
authorization and credential-reference name, but not exact `target_inputs` or a
machine-readable comparator. `ProductionCollaborators.execute_target_facing`
now retains resolved inputs and top-level response observations; those facts
must be preserved into new candidates. Candidates without enough information
must be `BLOCKED`, never completed by guessing.

A principal-differential comparator also needs normalization so an irrelevant
per-response CSP nonce cannot become a false confirmation. Other candidate
shapes without a deterministic comparator remain blocked.

### G3 — No durable verification lifecycle or finding-state merge

Scheduler state lacks verification requests/outcomes and their serializers,
report projections and idempotent merge. Required properties: append-only
outcomes, recipe-digest binding, approved authorization binding, no duplicate
confirmed observation on retry/reload, no later blocked/inconclusive outcome
silently downgrading a confirmed result, and monotonic asset confirmation.
Only a valid independent `SUPPORTED` result may produce `CONFIRMED_FINDING`.
`REFUTED` requires an actual deterministic falsification, not a transport
failure or missing evidence.

### G4 — Operator Console does not expose the complete lifecycle

The real launch path exists, but the current console/studio surface has these
concrete gaps:

- `autonomous_launch.campaign_state` omits candidate findings and verification
  data; the JS views omit candidates/recipes and verification outcomes.
- `pollQueuedOnce` stops when a campaign first exists instead of continuing to
  a terminal state.
- The default approval form supplies only final approval; first-time issuance
  also needs `issuance_approval_reference` and `authorization_reference`.
- The pre-start card does not combine cached-scope provenance, readiness,
  blockers, eligible/excluded assets, budgets and supervisor status.
- No allowlisted candidate/reproduction JSON export exists. The full report is
  not a guaranteed secret-free bundle and must not be relabeled as one.
- Console run-store and scheduler input protocols are different and must not be
  cross-posted. Generic CampaignManager/orchestrator controls are not substitutes
  for Campaign Studio's scheduler controls.

The canonical implementation will remain the existing Campaign Studio launch
view backed by the same scheduler, with the Operator Console aggregating and
linking that state. No second orchestration engine or GUI-only workflow will be
created.

### G5 — Real-program readiness remains operator-blocked

For the Booking.com campaign there is no real candidate to reproduce, all
original envelopes are expired, no distinct second authorization context or
current final approval exists, and no independent reproduction record exists.
Earlier two-principal results were INDISTINGUISHABLE and are not candidates to
promote retroactively. No live request is authorized by this task.

## 4. Implementation plan

1. Extend new candidate recipes with exact target inputs, normalized response
   facts and a deterministic comparator where the evidence supports one;
   otherwise record an explicit blocked reason.
2. Add a caller-side independent-reproduction executor using existing
   `prepare_campaign` → `issue_operation` → `record_execution_approval` →
   `execution_approval_valid` → `execute_authorized_operation`, with a fresh
   root and one-request budget per recipe step and disjoint second-pass
   authorization references. Never call the simulator.
3. Add scheduler verification requests/outcomes and a supervisor-driven advance
   path. GUI approval stores intent only; the scheduler executes through the
   production loop and merges real retained outcomes idempotently.
4. Add console/studio readiness, continuous status, findings, verification and
   allowlisted export surfaces using the existing production read model.
5. Prove with real loopback HTTPS execution and separate synthetic approval/
   authorization contexts, plus negative, recovery, persistence, GUI and
   credential-leak tests. Then run focused/full regression and independent
   review before updating durable memory.

## 5. Deliberate boundaries

- No new live HackerOne request, authorization, credential, scope change,
  envelope, second context, approval, or vulnerability claim is invented.
- The six frozen Phase 31 artifacts remain untouched; no re-pin is planned.
- `CONFIRMED_FINDING` will mean the candidate's own evidence-backed observation
  was independently reproduced under the approved comparator. It will not be
  relabeled as proof of a bounty-grade vulnerability.
- Real-program `LIVE_VERIFIED` and `INDEPENDENTLY_VERIFIED` remain separate
  statuses and cannot be claimed until a real candidate and second-pass durable
  evidence exist under fresh operator authorization.
