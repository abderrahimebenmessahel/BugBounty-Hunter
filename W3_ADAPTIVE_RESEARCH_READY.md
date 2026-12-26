# W3_ADAPTIVE_RESEARCH_READY

Published 2026-11-29 by **Model 3** (W3 — hypothesis / comparison / chaining).
Started only after `SEMANTIC_CONTRACTS_READY.md` existed (Stage 2 gate).

**No live target request was made.** Every request in the W3 tests went to a
loopback fixture on `127.0.0.1`. No authority, principal, credential,
approval or finding was synthesized. No frozen Phase 31 artifact was touched.

---

## 1. Schema tokens

| Area | Token | Module |
|---|---|---|
| Hypothesis record | `bbh-hypothesis-record-v1` | `agent/hypothesis_ledger.py` |
| Hypothesis ledger document | `bbh-hypothesis-ledger-v1` | same |
| Adaptive plan / action | `bbh-adaptive-plan-v1` / `bbh-adaptive-action-v1` | `agent/adaptive_planner.py` |
| Comparator pack result | `bbh-comparator-pack-result-v1` | `agent/comparison_registry.py` (extension) |
| Chain validation | `bbh-chain-validation-v1` | `agent/chain_validation.py` |
| Advisory context / suggestion / batch | `bbh-hypothesis-advisory-v1` | `agent/hypothesis_advisory.py` |

Adopted by reference (not recreated): Model 2's `bbh-hypothesis-ref-v1`,
`bbh-comparison-ref-v1`, `bbh-candidate-ref-v1`,
`bbh-public-semantic-classification-v1`; the existing
`bbh-chain-hypothesis-v1`; `agent.finding_class_policy.FindingClass`; the
canonical `opfp-` operation fingerprint.

---

## 2. Public interfaces

### 2.1 Durable hypothesis ledger — `agent.hypothesis_ledger`

```python
HypothesisRecord(hypothesis_id, program_id, claim, family, capability_id,
                 supporting_evidence, contradicting_evidence,
                 attestation_ids, preconditions, missing_test_state,
                 alternative_explanations, falsification_conditions,
                 information_gain, request_cost, authorization_requirements,
                 next_actions, outcome_history)
  .status                     # derived; never asserted
  .next_action()              # observe, or the action for the last outcome
  .with_outcome(outcome)      # new revision, evidence folded in
  .to_reference()             # Model 2's bbh-hypothesis-ref-v1 view

OutcomeRecord(outcome, evidence_ids, operation_fingerprint, comparator,
              observed_epoch, reason)
Precondition(name, satisfied: bool | None, evidence_id, detail)
NextAction(outcome, strategy, capability_id, comparator, rationale,
           max_requests, requires_authorization)
HypothesisLedger.load(root) / .add(record) / .record_outcome(id, outcome)
                     / .save() / .get(id) / .records() / .is_executed(key)
```

Invariants enforced by construction:

- identity is derived from `(program, claim, family, capability)` — the
  question, not one revision; a different claim is a different record;
- every record must state its **falsification conditions** and **alternative
  explanations**; a claim cannot start with a promotion word; free text that
  redaction would change is refused;
- a `DELTA`/`SAME` outcome must name the evidence references it rests on;
- status: no outcome → `hypothesis`; `DELTA` → `supported`; `SAME` →
  `refuted`; `INCONCLUSIVE`/`BLOCKED` → that; `FAILED` → stays `hypothesis`
  (an execution that produced no evidence cannot refute anything);
- `to_reference()` publishes `supported`/`refuted` only when the attestation
  ids Model 2's contract requires are present; otherwise it publishes
  `inconclusive` rather than inventing them;
- atomic write-through on every mutation; the document and every record carry
  a recomputed SHA-256-domain fingerprint, and a tampered file refuses to load;
- **exactly-once outcomes**: an operation fingerprint is recorded once, for one
  hypothesis. The ledger is the duplicate-prevention key.

### 2.2 Deterministic adaptive planner — `agent.adaptive_planner`

```python
PlannerBudget(remaining_requests, max_cost_per_action=0)
ExperimentAction(action_id, hypothesis_id, program_id, capability_id,
                 strategy, comparator, expected_information_gain,
                 request_cost, authorization_requirements,
                 requires_operator_authorization=True,
                 operation_fingerprint, dedup_key)
PlannerDecision(decision_id, program_id, selected, considered, reason,
                budget_remaining, no_request_issued=True)
select_next_experiment(ledger, *, budget, program_id="",
                       capability_available=None, comparator_available=None)
```

Selection order: actionable state → tri-state preconditions → capability
registered → comparator gradeable → not already executed → budget → rank by
**information gain per request** (integer), then hypothesis id, strategy rank,
action id. `SAME` retires the exact operation; `BLOCKED` asks the operator;
`FAILED` asks for repair; `INCONCLUSIVE` selects a genuinely different
capability/comparator; `DELTA` proposes a second-context reproduction. A
reproduction is proposed once; after it is recorded the record retires.

No model is consulted. `no_request_issued` is fixed `True`.

### 2.3 Comparator packs — `agent.comparison_registry` (extension)

```python
ComparisonExpectation        # owner_scoped | identical_expected | variant_denied
ComparatorPack               # comparator + impact + evidence contract
COMPARATOR_PACKS, pack_for, application_provenance_valid
compare_negative_control(left, right)
evaluate_comparison_pack(*, baseline, variant, control_baseline,
                         control_variant, expectation, context=None)
ComparisonPackResult(classification, expectation, comparator, impact,
                     treatment, control, ownership,
                     eligible_for_reproduction, second_context_requirement,
                     reason, reference)   # reference is bbh-comparison-ref-v1
```

A comparison is graded only when all of the following hold:

1. one capability and one canonical target;
2. valid **application provenance** on all four observations (a model,
   inferred, simulated or placeholder probe is not evidence);
3. a **declared expectation** — a digest difference alone is meaningless;
4. each observation's public semantic classification **describes its own
   status, length and markers** (re-validated; a resource claim cannot turn a
   bounded generic envelope into owner-specific content);
5. a **negative control** — two observations of ONE principal, two distinct
   authorizations, normalized-identical; if the control itself differs, the
   treatment difference is not attributable to the compared dimension.

Registered complete packs: `principal_differential_v1`,
`parameter_variant_v1`. `reflection_context_v1` and `redirect_target_v1` are
**not registered**: their evidence contracts are incomplete and a comparison
that needs them is refused with the missing evidence named. No new comparator
is added without its evidence contract.

### 2.4 Chain validation — `agent.chain_validation`

```python
RelationshipLevel            # hypothetical_relationship | supported_relationship
                             # | demonstrated_chain | independently_reproduced_finding
EvidenceAuthority            # retained_observation | verified_live |
                             # trusted_test_fixture | model_inference |
                             # textual_similarity | shared_family_label | unknown
HopValidation, ChainValidation
validate_chain(hypothesis, *, evidence, reproduction=None)
candidate_reference(validation, hypothesis)   # bbh-candidate-ref-v1
finding_class_for(level)
```

For each hop the validator resolves every `transition_evidence` reference and
decides:

- a missing reference stays in `unresolved_transitions`;
- a non-supporting authority (model inference, textual similarity, shared
  family label) never supports a transition, even when its `status` says
  `supported`; a model-originated record is forced to `model_inference`;
- evidence whose deterministic validation status is not `supported` does not
  support a transition;
- evidence that carries neither a normalized content delta nor a declared
  semantic delta is knowing, not a transition;
- `requires_normalized_delta` refuses a raw-digest/length-only "delta".

Chain level: any hypothetical hop → hypothetical; all hops supported but one
declared inferred → supported relationship; every hop observed + supported →
demonstrated chain; plus a reproduction outcome that actually executed under
**disjoint** authorizations, names its verification reference, has a passing
control and a normalized/declared-semantic comparator → independently
reproduced finding.

`candidate_reference` refuses anything below a demonstrated chain, always
publishes status `candidate`, and sets `independently_validated` only from the
top rung. There is no `confirmed` value to set: confirmation is an assessment
verdict under the confirmation trust policy.

### 2.5 Bounded model assistance — `agent.hypothesis_advisory`

```python
AdvisoryContext, AdvisorySuggestion, AdvisoryBatch
build_advisory_context(*, program_id, evidence_index, records=(),
                       max_items=16, max_bytes=8192)
advise(*, context, provider=None, max_suggestions=8)
adopt_suggestion(suggestion, *, ledger, context)
DeterministicAdvisoryProvider   # offline default, no network
AdvisoryProvider                # optional caller-supplied adapter
```

The context carries only evidence ids, capability ids, authorities, statuses,
normalized-delta booleans and public semantic classes; it never carries a
body, a header value, a query value, a credential or a raw URL. It is bounded
by item count and serialized bytes. Every suggestion records provider, model
and the digest of the exact prompt. A reply that asserts `status`,
`authorization`, `verified`, `confirmed`, `demonstrated`,
`independently_validated` (or the other keys in `FORBIDDEN_ADVISORY_KEYS`) is
refused. Adoption creates a hypothesis record with **no supporting evidence,
no outcome history and the derived status `hypothesis`**; its
`operator_authorization` precondition is unknown, so the planner refuses to
schedule it until an operator supplies authority.

---

## 3. The four chain levels, stated precisely

| Level | What it requires | Finding class |
|---|---|---|
| hypothetical relationship | a proposed hop; no resolving evidence, or non-supporting authority | `hypothesis` |
| supported relationship | every hop's evidence resolves and is validated supported, but a hop is inferred | `candidate` |
| demonstrated chain | ≥2 hops, every one observed + supported by the campaign's own evidence | `finding` |
| independently reproduced finding | demonstrated + a genuinely independent second-context execution | `finding` |

`independently_reproduced_finding` is deliberately **not** `confirmed`: the
confirmation trust policy owns that verdict.

No promotion path exists from textual similarity, a shared-family label, a
model suggestion or a high confidence number. A model-originated hop stays
hypothetical until the hop's evidence reference is replaced by real evidence
and re-validated.

---

## 4. Required proofs — measured

| Required proof | Test |
|---|---|
| a genuine authorization defect becomes a supported chain and a reproduced candidate | `tests/test_w3_vulnerable_fixed_fixtures.py::test_a_real_authorization_defect_becomes_a_demonstrated_reproduced_candidate`; fixed peer: `::test_the_fixed_peer_does_not_produce_the_candidate` |
| an empty/generic response does not become a finding | `::test_an_empty_or_generic_response_does_not_become_a_finding` |
| normalized-identical content does not become a candidate | `::test_normalized_identical_content_does_not_become_a_candidate`; `tests/test_comparator_packs.py::test_normalized_identical_content_is_not_a_candidate` |
| unsupported hops remain unresolved | `::test_unsupported_or_model_hops_remain_unresolved`; `tests/test_chain_validation.py` (unresolved, model, textual, shared-family, rejected, no-delta) |
| alternative strategies are selected after an inconclusive result | `::test_an_inconclusive_result_selects_an_alternative_strategy`; `tests/test_adaptive_planner.py` (incl. a repeat dressed as an alternative) |
| duplicate work is not scheduled after restart | `::test_a_restart_does_not_reschedule_executed_work`; `tests/test_adaptive_planner.py::test_an_executed_action_is_not_scheduled_after_restart` |
| a model suggestion cannot promote itself into a demonstrated relationship | `::test_a_model_suggestion_cannot_promote_a_real_observation`; `tests/test_hypothesis_advisory.py` |

Fixture peer: `tests/fixtures/w3_authorization_app.py` — a real HTTP server on
`127.0.0.1` with `vulnerable` and `fixed` modes. The vulnerable mode returns
Alice's account and billing records to Bob; the fixed mode answers 403. All
observations are produced by the project's own
`capture_response_observation`, so the tests exercise the real retention path
and the real classifiers.

Measured commands:

```text
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_hypothesis_ledger.py tests/test_adaptive_planner.py \
  tests/test_comparator_packs.py tests/test_chain_validation.py \
  tests/test_hypothesis_advisory.py tests/test_w3_vulnerable_fixed_fixtures.py
→ 81 passed (real loopback requests in every fixture proof; 0 non-loopback)
```

Integration (existing modules this work extends or consumes):

```text
tests/test_comparison_registry.py tests/test_comparator_chain_security_repairs.py
tests/test_candidate_finding.py tests/test_chain_hypothesis.py
tests/test_chain_composer.py tests/test_chain_discovery.py
tests/test_chain_pipeline.py tests/test_chain_artifacts.py
tests/test_candidate_edge_compaction.py
→ 216 passed

tests/test_principal_differential.py … tests/test_finding_normalization.py
→ 387 passed, 1 pre-existing collection warning

tests/test_semantic_contracts.py tests/test_evidence_vault.py
tests/test_test_state_readiness_contract.py tests/test_test_state_readiness.py
tests/test_phase71_link_quality.py tests/test_cross_finding_correlation.py
tests/test_vulnerability_intelligence.py
→ 168 passed
```

Gates: Phase 31 `6 artifacts match SHA-256 manifest` (exit 0); memory
validator `3 files / 0 issues` (exit 0).

Full regression: **8627 passed, 7 skipped, 0 failed, 0 errors**, exit 0, in
1199.99s (`.baseline_2026-11-29_w3_final.log`). The previous W6 final was 8481
passed / 7 skipped; the delta is +146 passed and 0 new failures (81 are W3's;
the rest are other participants' landed tests).

### Defects found by review of this workstream and fixed (each with a test)

1. **A re-added older revision could erase recorded outcomes.** The ledger's
   `add()` accepted any revision with the same identity, so an older record
   re-added would drop outcome history and negative knowledge. Now the
   outcome history is append-only (a strict prefix must survive) and evidence
   / attestation references may not be dropped. Tests:
   `test_an_append_only_history_cannot_drop_a_recorded_outcome`,
   `test_a_revision_cannot_drop_recorded_evidence`.
2. **The executed-operation index was not cross-checked on load.** A document
   could record an operation as executed with no outcome, or an outcome with
   no executed entry, and still load if its fingerprint was consistent. Both
   directions are now refused at load. Test:
   `test_load_refuses_an_executed_index_without_its_outcome`.
3. **A denied baseline could produce an "expected denial".** Under
   `variant_denied`, a baseline that was itself 403 made the expectation
   vacuous. It is now `INVALID` with that reason. Test:
   `test_a_denied_baseline_has_no_permitted_side_to_compare`.
4. **`candidate_reference` dropped the comparison references.** It collected
   evidence ids but always emitted an empty `comparison_ids`. The caller can
   now pass the comparator references the chain rests on. Test:
   `test_the_candidate_carries_the_comparison_references_it_rests_on`.

---

## 5. Design decisions worth keeping

- **Expectation first.** A comparator answer is not a security answer. A
  comparison is graded against what the hypothesis declared must be true
  (`owner_scoped`, `identical_expected`, `variant_denied`). No expectation →
  `INVALID`.
- **Negative control mandatory.** Two requests from one principal. A target
  that cannot repeat itself cannot support a differential.
- **Semantic classifications are re-validated against their own facts.** A
  caller cannot attach an owner-specific classification to a 403 or to a
  bounded "no results" envelope; the pack downgrades the claim.
- **Identical content can be the defect, but only semantically.** Under
  `owner_scoped`, Bob receiving content indistinguishable from Alice's
  owner-specific resource is a candidate — because the expectation and the
  classification say so, and the control held. It is not a digest-difference
  rule; that path stays closed.
- **The ledger derives status; callers never set it.** `FAILED` is not a
  refutation, and `verified_live ≠ COMPLETED` remains mechanical: only
  `DELTA`/`SAME` with evidence references move a hypothesis.
- **Policy lives in the record.** The next action per outcome is a fixed
  table on the hypothesis, not a planner preference; a campaign cannot answer
  an inconvenient outcome with a strategy it never declared.
- **Two dedup keys, one rule.** The canonical `opfp-` when the preparation
  path has bound it; otherwise the planner's content-addressed `act-` id. Both
  are recorded once.
- **Model output is data, never authority.** The advisory module has no code
  path from a suggestion to an authorization, status, candidate or execution
  decision.

---

## 6. Known limitations and honest gaps

1. **Not wired into the scheduler/Studio.** W3 publishes the contracts and
   implementations; `agent/campaign_scheduler.py`,
   `agent/autonomous_launch.py` and `bugbounty/gui/api.py` remain Model 1's
   and are untouched. The integration contract is
   `W3_INTEGRATION_CONTRACT.md`.
2. **The comparator registry is closed.** Reflection and redirect comparators
   are not registered; their evidence contracts are incomplete and both are
   refused with the missing evidence named. Adding one is a contract change,
   not a configuration entry.
3. **Chain assembly still comes from the existing discovery/composer.** W3
   validates chains; it does not mine them. `chain_discovery` and
   `chain_composer` keep their behaviour.
4. **The top rung is not `confirmed`.** An independently reproduced finding
   is a `FindingClass.FINDING`. Confirmation remains an assessment verdict
   under the confirmation trust policy.
5. **The reproduction evidence in the fixture proof is fixture-scoped.** The
   authorizations are synthetic loopback ids labelled `trusted_test_fixture`.
   A production reproduction must go through
   `agent/independent_reproduction.py` with distinct operator approvals and
   authorizations.
6. **The advisory provider is optional and unconfigured by default.** The
   deterministic offline provider is the tested path; a real model adapter is
   caller-supplied and its output is still bounded and non-authoritative.
7. **Ledger files are plain JSON with a fingerprint, not a signed ledger.**
   Tamper is detected, not prevented. Confidentiality depends on the
   filesystem, exactly as Model 2's vault states for its own namespace.
