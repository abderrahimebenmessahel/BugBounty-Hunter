# Engineering audit — 2026-11-19

**Scope of this document.** Written before any code modification, per the master
directive. Every finding below was verified against the current working tree at
HEAD `0903a528a395312990507ec71b986ff75156c165` (branch `master`) — by direct
code reads, by reproduction, or from the platform's own durable records. Claims
inherited from subagent discovery that I did not re-verify are marked.

**The standard applied.** "Is a reported state a truthful consequence, or a
missing invocation?" — a capability that exists but is never invoked by a
production entry point is reported here as unwired, not as working.

---

## 1. Executive summary

The platform's *execution* half is genuinely integrated and proven: one shared
driver (`execute_authorized_operation`) carries scheduler, supervisor and GUI
traffic through Guardian before the budget debit; pause/park/resume/lease/
takeover are durable and tested; scope authorization now honours the four
published asset shapes; credential transport and redaction hold under a
45,548-artifact leak scan. The full regression baseline is
**7919 passed / 5 skipped / 0 failed** (this session, 16 min), Phase 31 frozen
artifacts **6/6 match**, memory-integrity validator **0 errors / 0 warnings**.

The *research-intelligence* half is not integrated. The single most important
discovery of this audit:

> **The candidate-finding path has been dead since it was wired.** The one
> function that turns the campaign's evidence graph into candidate findings
> crashes on every invocation, the crash is swallowed by design, and the live
> Booking.com campaign's own journal proves it ran that way. Two further
> defects (an edge-vocabulary disagreement and a serialization omission) would
> have independently prevented any candidate from ever being produced or kept.
> This — not missing evidence, not missing authorization — is the root cause
> of "no `CONFIRMED_FINDING` in 325,622 events", and it is fixable offline.

Secondary themes: the operator report's claim "the ingestion path can state how
the scope was read" is only half-true (the live adapter caller still states
nothing, so fresh ingests still read as v1); the uncommitted hermes-console
work has real but bounded defects (a fail-open in its trust-boundary gate, a
cross-process redaction race that can destroy operator input, a durable
start-request that a "refusing" preflight does not actually refuse); and action
selection is confirmed plan-order-driven with a decorative `why` string.

Counts: **17 genuine defects** (4 critical/high chain-integrity, 6
security/data-integrity, 4 correctness, 3 documentation/truthfulness), plus
2 named design gaps recorded as operator decisions.

---

## 2. Repository baseline

| Fact | Value |
|---|---|
| HEAD | `0903a52` ("Console: model-agnostic status bar") |
| Branch | `master` |
| Tracked modifications (protected, audited) | `bugbounty/gui/api.py` (+2126), `bugbounty/hermes_bridge/daemon.py` (+124), `bugbounty/hermes_bridge/state.py` (+91), `tests/test_hermes_bridge_gui.py` (+29) |
| Untracked entries | ~4,420 (mostly root scratch: `.final*.log`, `_tmp*` dirs, ~217 one-off operator scripts); all stale per filesystem census |
| Git coverage | 112 tracked files — the provenance baseline commit deliberately tracks data records, not source; almost all source is untracked |
| Full regression (this session, before changes) | **7919 passed, 5 skipped, 0 failed, 32 subtests passed**, 963 s (`python -m pytest tests -q`; `PYTEST_ADDOPTS=-p no:hypothesispytest` required — Windows App Control blocks hypothesis's native extension; environment restriction, not a code defect) |
| Phase 31 frozen check | `PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest` |
| Memory integrity validator | `Files checked: 3 ... ALL CHECKS PASSED` |
| Live campaign (evidence base) | `data/autonomous_campaigns/camp-comprehensive-e02551cca4b5` (Booking.com, program 1078): 325,622 journal events, 121,200 iterations, 29,802 candidate edges, 188 chains, parked on an envelope that expired 2026-11-09 |

No pre-existing test failures exist to attribute. All 4 modified tracked files
pass in the baseline run.

---

## 3. Architecture and production call chains — what is actually wired

Verified by direct trace (chain A is the production loop):

1. **Chain A (durable campaigns):** GUI/CLI write a durable `LaunchRequest` →
   `run_supervisor/daemon.py:493 run_forever → 483 run_once` (claim → plan →
   `autonomous_launch.launch_from_plan:792` → `ProductionCollaborators` →
   `CampaignScheduler.claim_campaign:634` (durable `worker.json` lease) →
   `scheduler.run:1257 → _iterate:1859 → _next_action:2717 →` approved-op
   resumption `→ execute_target_facing:457 →` **shared driver**
   `campaign_preparation.execute_authorized_operation:2376`).
2. **Chain B (studio single operation):** `gui/api.py _execute:4305 →
   _execute_studio:4328` → same shared driver.
3. **Chain C (orchestrator runs):** `daemon._start_run:813 → orchestrator.run_program`
   with its own run-scoped Guardian; **does not** call the shared driver.

**Confirmed claims** (operator report 2026-11-18): Guardian check at
`campaign_preparation.py:2548-2580` runs before `manager.execute:2595` and the
debit at `campaign_lifecycle.py:828-833`; a refusal returns `requests_consumed:
0`. The journal (`campaign_journal.py`, `<data_dir>/campaign_manager/<id>/events.jsonl`)
holds every event class the report cites. Pause/lease/takeover recovery matches
`tests/test_operator_pause_vs_rate_window.py`.

**Precision caveat (not a defect, recorded for honesty):** no production
caller passes a run-scoped Guardian into the shared driver; on the
scheduler/supervisor/GUI paths the driver constructs a fresh operation-scoped
Guardian each call, and operator stop propagates via the scheduler's own
`stop()` mechanism, not Guardian state. The orchestrator path alone carries a
run-scoped Guardian. The mechanical claim ("every path consults a Guardian
before the debit") holds; a run-scoped stop does not flow through Guardian on
the scheduler paths.

**Bot naming caveat:** in the scheduler path, recon/exploit/solver/guardian are
stage labels recorded by `agent/scheduler_bots.py`; the `ExploitBot`/`ReconBot`/
`SolverBot` classes execute only inside the orchestrator cycle (chain C). The
journal's bot states are truthful records of the scheduler's own stages.

---

## 4. Category A — the candidate→verification chain is dead (root causes, in causal order)

The intended production path:
`observation → _absorb (scheduler:3255) → _analyze_chains (scheduler:4023) →
generate_candidate_edges → validate_candidate_edge → _composed_chains (4007) →
compose_chains → _candidate_findings_for (3915) → candidate finding →
(independent verification — never reached)`.

### A-1 (CRITICAL) — composition crashes every pass; crash is swallowed

`agent/campaign_scheduler.py:4007-4009`:

```python
return compose_chains(
    edges=[dict(e) for e in edges],
    validations=[dict(v) for v in validations], ...
```

`edges` is the raw `List[CandidateEdge]` returned by
`chain_discovery.generate_candidate_edges:310` (dataclasses, not dicts — the
state-store conversion at `:4173-4175` correctly uses `.to_dict()`, but the
composer call at `:4182` receives the dataclasses themselves). `dict(e)` raises
`TypeError: 'CandidateEdge' object is not iterable` — **reproduced directly** —
and the `except Exception` at `:4016-4021` converts it into a Guardian activity
note and `return []`. Consequence: `compose_chains` has never executed; at
`:4183` `composed` is always empty; `_candidate_findings_for` has never run.

**Live proof** (not inferred): the campaign's orchestration journal
`data/orchestration/events/camp-comprehensive-e02551cca4b5.jsonl` contains, twice
(epochs 1794663227 / 1794787971, i.e. 2026-11-14 and 2026-11-16 — the only two
passes that ran after the composer was wired 2026-11-13):

```
chain composition refused: TypeError ('CandidateEdge' object is not iterable)
```

**This is why the live campaign has zero candidate findings** — the state
census shows `candidate_findings` absent from `state.json`, 0 observations of
kind `finding_candidate`/`confirmed_finding`, and 0 assets in
`candidate_finding_requires_more_evidence`. The operator report's phrasing
"every candidate stopped at `candidate_finding_requires_more_evidence`" is
narrative imprecision: **no candidate was ever produced at all**. Neither state
was reached because neither was reachable.

### A-2 (HIGH) — the edge vocabulary can never be satisfied

Even without A-1, no edge the generator emits can ever reach `supported`:

- `validate_candidate_edge` grants `supported` only when
  `target.kind == "observation" and edge.relationship == "depends_on"`
  (`chain_discovery.py:648-649`).
- The generator emits: `enables` (Rule 1, `:358`), `depends_on` (Rule 2,
  `:396/:418` — only when a record declares a dependency), `reads` (Rule 3,
  `:518`), `principal_differential` (Rule 2b, `:479`).
- The validator treats every record as a `vulnerability_hypothesis` node
  (`:597-607`), and `_PERMITTED_EDGES` (`vuln_chain.py:57-62`) forbids `reads`
  from that node type → **all 19,011 live `reads` edges rejected**.
- `enables` can never be `demonstrated` (it is not `depends_on`) → all 10,791
  live `enables` edges stuck `hypothetical`.
- Rule 2b — added specifically to fix the zero-supported census (comment at
  `:444-447`) — emits `relationship="principal_differential"`, which **is not a
  member of `EdgeType`** (`vuln_chain.py:36-50`), so every such edge is
  rejected at the first vocabulary check (`:592-596`). Dead on arrival.

**Live census** (state.json, verified): 29,802 edges = 19,011 `reads` + 10,791
`enables` + 0 `depends_on`; validations = 19,011 `rejected` + 10,791
`hypothetical` + **0 `supported`**. The strongest evidence the campaign
actually produced — 47 executed `controlled_principal_differential_observation`
capabilities and 16 recorded `differential_delta` events — is precisely the
evidence Rule 2b was written to chain, and the vocabulary refuses it.

### A-3 (MEDIUM) — candidate findings would not survive persistence

`SchedulerState.to_dict` (`campaign_scheduler.py:322-360`) omits
`candidate_findings`, while `from_dict` reads it (`:424-425`) and the report
writer emits it (`:5066-5067`). A candidate produced in iteration *n* would be
silently dropped at the next persist/reload. Latent today only because A-1
prevents any candidate from existing.

### A-4 (HIGH, design) — the independent-verification layer is an unwired island

`verification_intelligence.create_verification_plan` (`:242`),
`controlled_verification.create_and_execute_verification` (`:222`), and
`hypothesis_verification.verify_hypothesis` (`:486`) have **zero production
callers** (exhaustive grep over `agent/`, `bugbounty/`, `tests/`; only their own
unit tests). Additionally `controlled_verification.execute_request` (`:164-207`)
is a declared simulation — it performs no verification, always returns empty
evidence — so wiring it as-is could only manufacture unearned confirmations.
The scheduler's `CONFIRMED_FINDING` transition (`:3298-3305`) has no producer
anywhere: no module creates an observation with kind `confirmed_finding`.

**Repair position for this task:** fix A-1/A-2/A-3 so the path
evidence→chain→candidate is real and durable, prove it end-to-end offline, and
leave *autonomous live re-execution* of a candidate (which needs fresh
authorization envelopes) as a documented operator decision. Building fake
independent verification would violate the truthful-state standard.

---

## 5. Category B — action selection is plan-order-driven (confirmed, and where the fix plugs in)

Verified at `agent/campaign_scheduler.py`:

- The only selection `why` is a hardcoded literal (`:1961-1965`):
  `"highest-priority unscheduled action for the next eligible asset in plan order"`.
- `_next_action` (`:2717-2839`) walks assets in plan order and partitions each
  asset's actions **in list order** (`:2770-2799`), returning the first
  (`:2816-2819`). No observation, reclassification, differential result,
  behavioral candidate or chain edge is consulted at selection time.
- `priority` is written by derivations (`:4819/:4905`) but never read; the
  planner's static weights (`campaign_planner.py:320/:649-702`) fix plan order
  at build time.
- Evidence DOES enter the plan — behavioral follow-ups
  (`behavioral_follow_up.py:71`, scheduler `:4449`), reflection-context
  follow-ups from differential results (`reflection_context_follow_up.py:108`,
  scheduler `:4413`), reclassification (`:1588-1704`) — but every derived
  action is **appended at the end** of its asset's list, and the derivation
  passes run only when the campaign is idle or resuming (`:1901-1944`,
  `:1302-1329`). The live campaign's 19 `behavioral_follow_up_derived` and 36
  `observation_reclassified` events are real; they change *what work exists*,
  never *what runs next while work is flowing*.
- `derive_follow_up_pass` already ranks candidate edges by evidence confidence
  (`:4658`), but only within the idle-path derivation.

**Operator report verdict: CONFIRMED.** The named ranking capabilities
(`create_verification_plan`, `verify_hypothesis`) have zero production callers
(see A-4). The precise integration point for a bounded evidence preference is
the partition/return block `:2816-2819` plus a truthful `why` at `:1961-1965`.

**Design gap (operator report §5, confirmed):** no scheduler path marks a
program's research paths exhausted and transitions to another program. The only
adjacent mechanism is run-level demotion (`program_candidate_selection.py:65-69,
338-345`), consumed only when the operator issues a start request. Recorded as
a deliberate no-change (§10).

---

## 6. Category C — the uncommitted hermes-console work: real defects in new code

The 4 modified tracked files are coherent, feature-complete work (console
bridge hardening: ACL trust boundary, input redaction at rest, provider
injection, session-source pinning; plus the GUI's campaign-studio/launch
surface). They are protected and their tests pass — but the audit found
genuine defects in them:

| ID | Severity | Location | Defect |
|---|---|---|---|
| C-1 | MEDIUM | `hermes_bridge/perms.py:178-194` + `daemon.py:840` | The daemon comment says "fail closed", but when inspection is **unavailable** (non-Windows, icacls missing, unreadable descriptor) the report is `available=False, operator_scoped=True` and the daemon **starts anyway**. A security gate that silently degrades into no gate. |
| C-2 | MEDIUM | `perms.py:50-56` | `_WRITE_MASKS` misses `GENERIC_WRITE` (`0x40000000`) and the letter form `GW`; an ACE granting only generic write is not counted → a real foreign writer is missed. |
| C-3 | LOW-MED | `perms.py:148-167` | ACE **type** is never read: a `D;…` (DENY) ACE with a write mask is counted as a writer → false-positive foreign writer, spurious exit 3. |
| C-4 | MEDIUM | `state.py:454-496` | `redact_consumed_inputs` reads the whole queue, writes a fixed-name temp (`:481`), `os.replace`s the whole file — with **no cross-process lock** (the new `_QUEUE_WRITE_LOCK` is process-local; the GUI appends from another process, `api.py:2673`). An input appended between read and replace is silently destroyed; `PermissionError` is swallowed and `rewritten` is returned regardless, so the daemon logs "masked N … at rest" (`daemon.py:548-550`) even when plaintext survived. |
| C-5 | MEDIUM | `gui/api.py:3356-3389` | `_run_start` writes the durable start request (`:3356`) **before** the preflight (`:3364-3367`) and never removes it on a refusing result — the supervisor will still claim and run it. "Preflight_blocking" does not refuse. |
| C-6 | LOW | `gui/api.py:4134-4139` | `_research_run` re-implements slug→path handling **without** the traversal guard `_studio_root` has (`:3596-3601`): `../`-style slugs read `<arbitrary root>/prepared_campaign.json`. |
| C-7 | LOW | `gui/api.py:3938-3956` | `_launch_approve` idempotence: an `issued_context.json` with a missing/unreadable `envelope.json` still sets `already_issued=True` (fail-open) — approval recorded against a dead envelope. |
| C-8 | LOW | `daemon.py:402-404, 286-296` | The nous agent key is passed on the child's **argv** (readable by same-user process listings for the session's lifetime; Hermes seeds `api_key` from env first per its own parser docs); the invented `HERMES_NOUS_AGENT_KEY/_ACCESS_TOKEN/_BASE_URL` env names have **no consumer** in the installed agent and only spread the secret into grandchildren. Bounded: nothing durable receives the key (verified — notes, logs and queue are clean). |
| C-9 | LOW | `gui/api.py:4147` | `_settings().extra` — `_settings()` returns `None` on config failure → `AttributeError` → 500. |
| C-10 | LOW | `gui/api.py:4384-4389` | `_execute_studio` catches only `IssuanceRefusal`; an `AuthorizationMissing` from the driver's credential-lease path escapes as a 500 instead of a refused outcome. |

Test-coverage context: untracked suites `tests/test_bridge_security_audit.py`
and `tests/test_operator_input_redaction.py` cover part of this surface; the
redaction concurrency test that exists does not actually exercise the race
(it joins the rewriter before starting the appender), so C-4 is untested-and-real.

---

## 7. Category D — scope ingestion still stamps v1 by default (the claim was half-fixed)

The operator report's fix ("the ingestion path can state how the scope was
read") made the *functions* accept a semantics version — but **the platform's
own live caller still states nothing**:

- `ingestion/hackerone_adapter.py:198` calls
  `self._merge_scope_into_program(program_record, scope_data)` with no
  `semantics_version` → nothing stamped → `Scope.semantics_version` defaults to
  `SCOPE_SEMANTICS_LEGACY = 1` at load (`models/scope.py:210/:36`). Fresh
  ingests through the platform's own path still read wildcards as literals.
- Same for `tools/reingest_program_scope.py:127-128` and the unstated ingest
  tools (three of the nine key-less program records — 22962, 52975, 92627 —
  are their direct output).
- Census (verified): **138 of 221** program records explicitly v1; 9 with scope
  but no key (resolve to v1); 67 scope-less; **7 at v2** (1078, 13291, 48043,
  59176, 69982, 73506, 8156).

The fix's intent is already operator-sanctioned in the report ("the caller
states how the scope was read instead of the default deciding silently"); the
repair completes it at the live caller for the platform's own structured
HackerOne reads. Batch-migration of the 138 historical v1 records is **not**
attempted — those are historical authorization material and an operator
decision (§10).

Minor: the census comment at `scope_validator.py:123-126` ("54 of the 81
persisted program records still carry semantics_version 1") is stale — reality
is 138 of 221 (147 counting the key-less). Argument stands; number does not.

---

## 8. Category E — documentation and truthful-state defects

- **E-1:** the canonical memory docs are stale: `PROJECT_MEMORY.md` "Last
  Updated 2026-10-31", `PROJECT_ARCHITECTURE.md`/`PROJECT_RUNTIME_PATHS.md`
  2026-10-29 — zero "2026-11" mentions, so the credential-transport, path-shape,
  guardian-driver and scope work of November is outside canonical memory
  (per the docs' own sync discipline). `docs/engineering/` was empty; no
  capability registry or change ledger existed. The Repository Map section
  predates `bugbounty/gui/`, `run_supervisor/`, `hermes_bridge/` and ~100
  newer agent modules.
- **E-2:** `PROJECT_RUNTIME_PATHS.md:374` claims `WorkflowRepository.list() →
  state/workflows/*.json`; the real location is `data/workflows/*.json`
  (`config/settings.py:12`, `bugbounty/cli/utils.py:30-34`). Also
  `~/.bbh/credentials` — the live credential store (`agent/credential_reference_store.py:51`,
  8 refs on disk) — is documented nowhere.
- **E-3 (truthfulness):** several new GUI handlers make loopback calls
  (model-provider availability probe `agent/model_providers.py:145`; live
  HackerOne scope refresh) while responding `network_requests_made_by_this_view: 0`
  (`gui/api.py:3607+, 4127, 1487+, 4206+`). The zero is false on those paths.
  Recorded for the repair where cheap; a full accounting redesign is not
  attempted (§10).
- **E-4:** the Phase 31 manifest's 2026-09-25 audit entry still reads
  "PENDING human ratification" for the X-HackerOne-Research channel while later
  entries were ratified; the manifest itself is unsigned/self-referential, and
  `memory_integrity_validator.py` covers only 3 markdown files — the code
  integrity surface is the 6-file frozen manifest, nothing else. Recorded;
  no change attempted beyond documentation (§10).

---

## 9. Previously solved issues — still solved (spot-verified)

- Scope path shapes: `scope_validator.validate_url` honours the four shapes;
  `tests/test_scope_path_shapes.py` 43/43 re-run green; the four Booking.com
  verdicts re-executed offline and matched exactly.
- Credential transport: header set `{Authorization, Cookie}`;
  `CredentialTransportMaterial` refuses foreign headers at construction
  (`agent/credential_resolution.py:437-519` — note: the report placed it in
  `credential_boundary.py`; that file holds the Phase 18.2C capability store,
  a different mechanism); cookie-component redaction with the ≥12-char floor;
  `tests/test_credential_transport_matrix.py` 17/17 re-run green.
- Guardian pre-debit, journal durability, supervisor lease/renewal/takeover,
  operator-pause precedence — all re-verified by trace and by the baseline
  regression.
- Frozen Phase 31: 6/6 match; the 2026-11-18 re-pins (four that day) each
  carry a recorded reason; the adapter file mtime precedes the manifest mtime,
  sequence consistent.

## 10. Superseded / corrected historical claims

1. "Every candidate stopped at `candidate_finding_requires_more_evidence`"
   (operator report 2026-11-18 §7) → **superseded**: no candidate was ever
   produced; the state is unreachable from live execution (A-1/A-2/A-4).
2. "The ingestion path can state how the scope was read" as a completed fix →
   **partial**: capability added, live caller still silent (D-1).
3. `CredentialTransportMaterial` in `credential_boundary.py` → actually
   `agent/credential_resolution.py:437`.
4. The 2026-11-16-era census comment in `scope_validator.py:123` → stale.

---

## 11. Prioritized repair plan (all targets non-frozen — no Phase 31 re-pin required)

| Priority | Item | Files | Test plan |
|---|---|---|---|
| P0 | A-1 composer crash: pass `e.to_dict()/v.to_dict()` | `agent/campaign_scheduler.py:4007-4009` | scheduler-level test driving `_analyze_chains` with real `CandidateEdge` objects (the seam with zero coverage today) |
| P0 | A-2 vocabulary: admit `principal_differential` as a legal, supportable edge (both sides real observations under distinct authorizations) | `agent/vuln_chain.py` (EdgeType + permitted table), `agent/chain_discovery.py:648` (demonstrated rule) | validation tests incl. negatives (same principal ⇒ not supported; non-observation ⇒ not supported); composer consumed end-to-end |
| P0 | A-3 persistence: add `candidate_findings` to `to_dict` | `agent/campaign_scheduler.py:322-360` | persist/reload roundtrip test |
| P1 | A-4-lite: candidate findings surface durably in the campaign report | report writer path | end-to-end offline fixture: demonstrated chain → candidate finding → survives reload → appears in report |
| P1 | C-1/C-2/C-3 perms gate | `hermes_bridge/perms.py`, `daemon.py` (fail-closed with explicit operator override affordance), mask set, DENY skip | ACL-table unit tests (deny ACE, generic-write ACE, unavailable inspection) |
| P1 | C-4 redaction race + honest log | `hermes_bridge/state.py`, `daemon.py` | true concurrent append-during-redaction test (the existing one does not exercise it) |
| P1 | C-5 preflight-before-durable-write | `gui/api.py` | refusal ⇒ no claimable request file |
| P2 | C-6 slug guard, C-7 envelope-present idempotence, C-9 settings guard, C-10 AuthorizationMissing surface | `gui/api.py` | focused tests each |
| P2 | C-8 credential argv → env handoff (verify installed Hermes' env name), drop dead env trio, mask key echo in output log | `hermes_bridge/daemon.py` | redaction-of-echo test; no behavior change when env handoff unavailable |
| P2 | D-1 ingestion states v2 at the live adapter caller | `ingestion/hackerone_adapter.py:198` (+ reingest tool) | ingestion test asserting stamped v2; negative: explicit v1 request still honored |
| P2 | B-1 bounded evidence-driven selection + truthful `why` | `agent/campaign_scheduler.py` `_next_action`/`run` | ordering tests: evidence-derived follow-up outranks plan-order peer; determinism preserved; `why` cites the evidence |
| P3 | D-2 stale census comment; E-2 workflows path; E-3 zero-network counter on loopback paths | `scope_validator.py`, docs, `gui/api.py` | as applicable |
| P3 | E-1 durable memory: build `docs/engineering/` registry + ledger + state, update canonical docs | new files | memory validator 0/0 |

## 12. Items deliberately NOT changed, and why

1. **No autonomous program-exhaustion transition.** A real policy change to
   research behaviour; the run-level demotion exists and the operator report
   names the gap. Operator decision.
2. **No autonomous live re-execution for independent verification.** Requires
   new authorization envelopes; this task authorizes no live requests. The
   path is repaired to the point where the campaign *can* state a candidate;
   the escalation is designed and documented, not executed.
3. **No batch migration of the 138 v1 program records.** Historical
   authorization material; the going-forward fix is at the ingestion caller.
4. **No Phase 31 re-pin.** No frozen artifact is touched by the plan above
   (frozen set: `controlled_execution.py`, `http_get_evidence_adapter.py`,
   `live_authorization.py`, `live_scope_gate.py`, `live_validation.py`,
   `mission_control.py` — none appear in §11).
5. **No git hygiene operations** (committing the 112-file baseline, adding
   untracked source, scratch cleanup). Operator's call; the 4 modified files
   stay uncommitted-but-protected.
6. **No campaign state edits** on the live Booking.com campaign; it stays
   parked pending an envelope the operator must re-issue.

## 13. Test baseline reference

- Command: `python -m pytest tests -q` with `PYTEST_ADDOPTS=-p no:hypothesispytest`.
- Baseline (pre-repair, this session): **7919 passed, 5 skipped, 0 failed**,
  32 subtests passed, 963 s. Log: `.baseline_regression_2026-11-18.log` at repo root.
- Focused baselines re-run during audit: `test_scope_path_shapes.py` 43/43,
  `test_credential_transport_matrix.py` 17/17, frozen check 6/6, memory
  validator 0/0.
