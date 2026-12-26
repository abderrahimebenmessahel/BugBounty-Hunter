# W3_INTEGRATION_CONTRACT — for the Runtime Lead (Model 1)

Contract token: `bbh-w3-runtime-integration-v1`.

Status: **HANDED OFF** with the W3 implementation. This document is the
integration contract; no scheduler, Studio, CLI or `data/` path has been
edited by Model 3.

The ledger is a **planning and claim store**, not an evidence schema. It holds
references to evidence and derives a hypothesis's status from outcomes; it
never becomes the evidence record itself. Model 2's `bbh-evidence-prov-v1`
provenance records, the `bbh-semantic-att-v1` attestations and the vault remain
the only carriers of what was observed.

---

## 1. What W3 adds, and where it belongs

| Piece | Module | Canonical hook |
|---|---|---|
| Durable hypothesis ledger | `agent/hypothesis_ledger.py` | `offline_research` (read/seed), `execute_target_facing` (record outcome) |
| Adaptive planner | `agent/adaptive_planner.py` | `prepare` (choose the next experiment) |
| Comparator packs | `agent/comparison_registry.py` (extension) | after retention, before recording an outcome |
| Chain validation | `agent/chain_validation.py` | research/reporting step; before any candidate is published |
| Bounded advisory | `agent/hypothesis_advisory.py` | `offline_research` only |

The canonical chain is unchanged:

```
CampaignScheduler
  → ProductionCollaborators.offline_research   ← ledger + advisory
  → ProductionCollaborators.prepare             ← planner selection + exact operation
  → ProductionCollaborators.ensure_fresh_issuance
  → ProductionCollaborators.execute_target_facing
      → campaign_preparation.execute_authorized_operation  (unchanged)
      → Guardian (unchanged) → CampaignManager 16 gates (unchanged)
      → frozen runner → retention
      → comparator pack → ledger.record_outcome
  → ProductionCollaborators.raise_input         ← BLOCKED outcomes only
```

W3 introduces **no** scheduler, runner, envelope minter, gate stack or state
store of its own.

---

## 2. Ordered integration sequence

### 2.1 Offline research (no request)

```python
ledger = HypothesisLedger.load(campaign_dir / "hypotheses")

# Optional, bounded, evidence-only; never authoritative.
context = build_advisory_context(
    program_id=program_id, evidence_index=evidence_index,
    records=ledger.records(), max_items=16, max_bytes=8192)
batch = advise(context=context, provider=operator_configured_provider)
for suggestion in batch.suggestions:
    adopt_suggestion(suggestion, ledger=ledger, context=context)
    # -> a HYPOTHESIS record with no evidence and an unknown
    #    operator_authorization precondition
```

Then expose the plan without executing it:

```python
decision = select_next_experiment(
    ledger, budget=PlannerBudget(remaining_requests=budget_left),
    program_id=program_id)
```

`decision.selected is None` is a normal outcome and `decision.considered`
explains every row.

### 2.2 Prepare

Take `decision.selected` (an `ExperimentAction`). It is a **proposal**:

- `requires_operator_authorization` is `True`;
- `operation_fingerprint` is empty until the canonical path binds it. Bind it
  with the existing `agent.campaign_scheduler.operation_fingerprint(asset,
  action)` — do **not** compute a second fingerprint format;
- pass the action's `capability_id`, `request_cost` and
  `authorization_requirements` into the existing preparation surface;
- the existing approval binding (as today) is what authorizes execution.

The planner does not authorize, prepare, or issue anything.

### 2.3 Execute and grade

After retention produced the observations for the operation:

```python
pack = evaluate_comparison_pack(
    baseline=..., variant=..., control_baseline=..., control_variant=...,
    expectation=action_expectation,          # declared on the hypothesis
    context=comparison_context)              # threads the two authorities

outcome = OutcomeRecord(
    outcome=...,                             # mapping below
    evidence_ids=...,                        # pack reference / observation ids
    operation_fingerprint=canonical_opfp,    # dedup key
    comparator=pack.comparator,
    observed_epoch=int(time.time()),
    reason=pack.reason)
ledger.record_outcome(hypothesis_id, outcome)
```

Outcome mapping (deterministic; do not invent a sixth):

| Pack classification | OutcomeKind | Evidence ids |
|---|---|---|
| `candidate_difference` | `DELTA` | `reference.left_evidence_id`, `reference.right_evidence_id` |
| `expected_behaviour` | `SAME` | the two observation ids |
| `no_security_difference` | `SAME` | the two observation ids |
| `inconclusive` | `INCONCLUSIVE` | the observation ids (optional) |
| `invalid` | `FAILED` | none; record the reason |
| no execution (missing authority/test state) | `BLOCKED` | none |

`FAILED` is not a refutation: the ledger keeps the hypothesis a hypothesis.
A generic 200 (`inconclusive`) never becomes a candidate.

### 2.4 Reproduce

A `DELTA` outcome proposes `strategy=reproduce` on the next plan. Route the
reproduction through the existing `agent/independent_reproduction.py` path
(distinct approval and authorization references; the original authorizations
are never reused). Its outcome shape supplies:

```python
reproduction = {
    "status": outcome["status"],                       # SUPPORTED / ...
    "outcome_id": outcome["outcome_id"],
    "independent_execution": outcome["independent_execution"],
    "original_authorization_ids": outcome["original_authorization_ids"],
    "reproduction_authorization_ids": outcome["reproduction_authorization_ids"],
    "comparator": {"id": ..., "fields": [...]},
    "control": {"verdict": pack.control.verdict},
}
```

The control verdict must come from the reproduction's own pack evaluation;
a reproduction without a passing control cannot promote.

### 2.5 Chain and candidate

Chains are assembled by the existing `chain_discovery` / `chain_composer`.
Before anything is published:

```python
validation = validate_chain(chain_hypothesis, evidence=evidence_index,
                            reproduction=reproduction)
if validation.eligible_for_candidate:
    reference = candidate_reference(validation, chain_hypothesis)
```

`evidence_index` entries carry: `authority` (one of
`EvidenceAuthority`), `status` (`supported` / `rejected` /
`hypothetical`), `capability_id`, `normalized_delta`, `semantic_delta`,
`requires_normalized_delta`, and optionally `comparison_id`,
`model_provenance`. Evidence that does not resolve stays unresolved; do not
fill a missing reference with prose.

### 2.6 Studio surface

Render the truthful state, not a score:

- ledger rows: `claim`, derived `status`, `next_action()`, blocking
  preconditions, `missing_test_state`;
- planner decision: `reason`, `selected` (proposal) and every `considered`
  row with its skip/block reason;
- chain: `level`, `promotion_blockers`, `unresolved_transitions`, and
  `reproduction_reference` when present.

No UI action may fabricate an outcome, an attestation, a verification
reference or an authorization.

### 2.7 Operator input

`BLOCKED` outcomes (`NextStrategy.REQUEST_AUTHORITY`) and unknown
preconditions map to the existing `raise_input` path. They are operator
requests, not experiments; the planner reports them as `blocked` rows and
never schedules them.

---

## 3. Inputs the Runtime Lead must supply

| Input | Why | Honest default |
|---|---|---|
| canonical `opfp-` fingerprint | dedup + approval binding | empty until prepared |
| evidence index entry per retained observation | chain validation | missing → unresolved |
| public semantic classification per observation | comparator pack | missing → `INVALID` |
| comparison context (two principals / two authorizations) | prevent principal collapse | absent → context checks skipped only where unset; observations still must carry the two refs |
| expectation per hypothesis (`owner_scoped`, `identical_expected`, `variant_denied`) | a comparison needs a claim | absent → `INVALID` |
| negative control observations (same principal, two authorizations) | attribute the delta | absent → `INVALID` |
| reproduction outcome (real, distinct authorizations) | top rung only | absent → chain stops at `demonstrated_chain` |

---

## 4. Invariants the integration must preserve

1. **No request from W3 code.** `select_next_experiment` returns a proposal;
   `validate_chain`, `evaluate_comparison_pack` and `advise` read evidence and
   never contact a target.
2. **No second fingerprint.** Use `operation_fingerprint(asset, action)`.
3. **One outcome per operation.** `HypothesisLedger.record_outcome` refuses a
   duplicate operation fingerprint globally. Do not bypass it with a direct
   file write.
4. **No status assertion.** The ledger derives status; a caller cannot write
   `supported`/`refuted` into a record.
5. **No candidate below a demonstrated chain.** `candidate_reference` raises.
6. **No confirmation from W3.** The top rung is a finding
   (`FindingClass.FINDING`); confirmation remains the assessment verdict under
   the confirmation trust policy.
7. **Model output is not authority.** Only `adopt_suggestion` consumes a
   suggestion, and it creates a hypothesis with no evidence. A
   `model_inference` authority can never support a hop.
8. **No frozen artifact, Guardian, `campaign_manager` or
   `campaign_preparation` change is required or permitted** for this
   integration.
9. **No `data/` writes in tests.** The ledger takes a `root: Path`; tests use
   `tmp_path`.

---

## 5. Refusal table (what the integration will see)

| Condition | Result | Source |
|---|---|---|
| capability not in the canonical catalogue | plan row `skipped` | planner |
| no registered comparator | plan row `skipped` | planner |
| capability's comparator contract incomplete (reflection/redirect) | comparison `INVALID` + missing evidence named | packs |
| operation fingerprint already recorded | plan row `skipped` | planner + ledger |
| precondition `False`/`None` | plan row `blocked` + named precondition | planner |
| budget cannot cover cost | plan row `skipped` | planner |
| `INCONCLUSIVE` and the "alternative" repeats the executed capability/comparator | plan row `skipped` | planner |
| expectation absent | comparison `INVALID` | packs |
| application provenance missing/model-derived | comparison `INVALID` | packs |
| negative control differs | comparison `INCONCLUSIVE` | packs |
| variant 2xx but not owner-specific content | comparison `INCONCLUSIVE` | packs |
| hop evidence unresolved / non-supporting authority / not supported / no delta | hop `hypothetical` | chain validation |
| reproduction reused an authorization, has no control, or did not execute | chain stays `demonstrated_chain` + blocker | chain validation |
| candidate requested below demonstrated | `ChainValidationError` | chain validation |
| advisory reply asserts status/authorization/confirmation | suggestion rejected with reason | advisory |
| advisory suggestion cites evidence outside the context | suggestion rejected | advisory |

---

## 6. Offline acceptance for the integration

The integration is accepted when, with no network beyond loopback:

1. a prepared campaign records exactly one outcome per canonical `opfp-`, and
   a restart re-reads it without re-scheduling the operation;
2. an `INCONCLUSIVE` tick selects a different capability/comparator and
   records why the repeat was refused;
3. a `DELTA` tick proposes reproduction and, after the real second-context
   outcome, the chain reaches `demonstrated_chain` /
   `independently_reproduced_finding` only with disjoint authorizations;
4. a generic/empty response and a nonce-only response both leave the hypothesis
   `inconclusive`/`refuted` with **no** candidate reference;
5. a model suggestion appears as a `hypothesis` row and never as a chain hop;
6. Studio renders each row's real reason (no score-only row);
7. the six frozen Phase 31 artifacts still match, and the memory validator
   remains 0 issues.

W3's own tests already demonstrate 1–5 against the loopback fixture
(`tests/test_w3_vulnerable_fixed_fixtures.py`); the integration must reproduce
them through the scheduler, not through the test helpers.

---

## 7. Requests to the Runtime Lead (not performed by W3)

1. Load/save the ledger under the campaign's durable directory and include its
   path in the campaign state projection.
2. Map the five collaborator hooks (§1) onto the ledger/planner; keep
   `ensure_fresh_issuance` untouched.
3. Bind the canonical `opfp-` to the selected action before preparation, and
   record it as the outcome's `operation_fingerprint`.
4. Surface the planner's `considered` rows and the chain's
   `promotion_blockers` in Studio/CLI instead of a bare status.
5. Route `BLOCKED`/unknown-precondition rows to `raise_input` with the
   precondition name and the missing authority — never to a request.
6. Keep `agent/comparison_registry.py`'s new names importable from the
   existing module path; they are additive and the old functions are
   unchanged.

---

## 8. Open decisions for the operator

- Whether the scheduler's offline research should seed hypotheses from
  capability contracts automatically, or only from operator-declared questions.
  W3 supports both; the ledger requires a falsification condition either way.
- Which provider (if any) should back `AdvisoryProvider`. The default is
  offline and deterministic; W3 makes no model choice.
- Whether the campaign's evidence index should label loopback fixture
  observations `trusted_test_fixture` (as the W3 tests do) or keep a separate
  rehearsal namespace. The authority value is the caller's to declare.
