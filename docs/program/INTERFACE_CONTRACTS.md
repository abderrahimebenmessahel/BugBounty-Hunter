# INTERFACE_CONTRACTS v1 — coordination skeleton

**Status: v1 SKELETON.** This is a coordination outline, not the complete
semantic implementation. It names the six contract areas, points at the
existing code that already satisfies each, and marks precisely what is
missing and who completes it.

Rule: **reuse before invent.** Where a contract already exists in `agent/`,
the program adopts it by reference. A new type is justified only where nothing
exists, and must declare a version string the way the existing modules do
(`bbh-guardian-v1`, `dfp-v1`).

Versioning convention observed in the codebase:

| Existing token | Where |
|---|---|
| `bbh-guardian-v1` | `agent/guardian.py:29` (`GUARDIAN_SCHEMA_VERSION`) |
| `dfp-v1` | `agent/differential_execution_readiness.py:227` |
| `bbh-scheduled-operation-v1` | `agent/campaign_scheduler.py:587` (fingerprint domain tag) |

---

## C1 · Principal / session reference

**Purpose.** Name a research principal without carrying its secret, such that
two principals are provably distinct and a differential cannot collapse them.

**Status: PARTIAL — a minimal `PrincipalRef` already exists and must be
extended, not replaced. Owner: Model 2; consumed by Model 1.**

What exists (**adopt these; do not re-invent**):

| Existing element | Location | What it gives us |
|---|---|---|
| `PrincipalRef` | `agent/auth_differential.py:196` — *"Opaque, conceptual authorization subject."* | `principal_ref: str`, `auth_state: AuthenticationState`. **Already refuses empty refs and secret-shaped identity refs**, and forces `"unauthenticated"` for the unauthenticated state (`:211-234`) |
| `DifferentialSide` | `agent/auth_differential.py:319` | `role`, `auth_state`, `principal_ref`, `credential_ref`, observed outcome/content |
| `CrossPrincipalObservation` | `agent/auth_differential.py:819` | pair id + role + principal ref + resource ref + expected/observed outcome |
| `PrincipalValidation` | `agent/credential_validation.py:63` | whether a credential actually yields an *effective* principal (`effective` at `:74`) |
| `AuthenticatedBrowserSession.principal_id` | `agent/authenticated_browser_session.py:68` | `"principal-" + sha256(principal_reference)[:16]` — opaque handle derived from a reference, never the secret |
| Pair attachment namespace | `agent/differential_execution_readiness.py:280,287` | `ATTACHMENT_NAMESPACE = "authorization_differential"`, closed key set `{differential_pair_id, role}` |
| Secret-shape rejection | `agent/differential_execution_readiness.py:290,299` | `_SECRET_SHAPED`, `_reject_secret_shaped()` |

**v1 required shape** — the *delta* on `PrincipalRef`, not a new peer type:

```
PrincipalSessionReference            schema = "bbh-principal-ref-v1"
  principal_ref         : str    existing field; OPAQUE, non-secret
  auth_state            : AuthenticationState   existing field
  session_handle        : str    NEW — per-session, opaque, non-secret
  credential_reference  : str    reference into the operator store
                                 (existing field name is `credential_ref`)
  program_id            : str    NEW — cross-check against the envelope
  role                  : str    "baseline" | "variant" | "single"
  pair_id               : str    "" unless a differential; existing namespace key
  issued_epoch          : int    NEW
  expires_epoch         : int    NEW
  fingerprint           : str    NEW — sha256, domain-tagged
```

Invariants (each must have a test):

- No raw credential, email, token, or cookie anywhere in the serialized form.
  `PrincipalRef`'s existing secret-shape refusal is the precedent to extend.
- Two references with different `principal_ref` are distinct authorities; a
  differential requires one non-empty shared `pair_id` and `role != "single"`.
- `fingerprint` is recomputed on load; a stored mismatch refuses — matching
  `CampaignAuthorizationEnvelope` at
  `agent/campaign_authorization_envelope.py:267-272`.

**Known gap.** `PrincipalRef`, `DifferentialSide` and `CrossPrincipalObservation`
have **no** `to_dict`/`from_dict` and **no** schema version. Adding them is
Model 2's work; the version token above is the contract.

---

## C2 · Resource and ownership reference

**Purpose.** Identify what is being tested and who owns it.

**Status: SATISFIED BY EXISTING CODE — adopt by reference, do not duplicate.**

| Existing element | Location | Contract |
|---|---|---|
| `EnvelopeOperationRequest` | `agent/campaign_authorization_envelope.py:537` | `program_id`, `scope_fingerprint`, `snapshot_id`, `target_url`, `capability_id`, `method`, `request_count`, `credential_policy`, `redirect_policy`, `safety_restrictions` |
| `CampaignAuthorizationEnvelope` | `:179` | Adds `authorized_targets`, `target_selection_rule`, `allowed_capabilities`, `allowed_methods`, bounds, `expiration_epoch`, `authorization_provenance`, `approval_binding`, `operation_identity`, `fingerprint` |
| `validate_campaign_envelope()` | `:552` | The single entry point; returns nothing on success (success ≠ permission to execute) |
| Scope gates | `scope_validator.py`, `agent/live_scope_gate.py` | Program-declared assets only |

**v1 decision.** The "resource and ownership reference" **is**
`EnvelopeOperationRequest` + `CampaignAuthorizationEnvelope`. No new type is
introduced. The scope/ownership identity is `(program_id, scope_fingerprint,
snapshot_id, target_url)`; ownership of the *right to test* is
`authorization_provenance` + `approval_binding`, and they must be distinct
recorded references — structurally enforced at
`agent/campaign_authorization_envelope.py:157-160`.

**Second, independent model that must NOT be conflated.** `agent/auth_differential.py`
already carries a richer *offline* resource/ownership model, and its
provenance gate is stricter than anything v1 proposed:

| Type | Location | Contract |
|---|---|---|
| `ResourceRef` | `agent/auth_differential.py:238` | `program_id`, `url`, `provenance_kind`, `provenance_ref`. `__post_init__` (`:252-271`) **refuses a bare URL with no provenance** — the gate to reuse |
| `ResourceProvenanceKind` | `:129` | exactly three members: `OBSERVED_SOURCE_EVIDENCE`, `DISCOVERED_PARAMETER`, `HUMAN_BASELINE_DECLARATION` — **no AI-invented member** |
| `AuthorizationRelationship` | `:589` | `principal_ref` + `resource_ref` + expected outcome + `relationship_source` + `access_basis` |
| `CrossPrincipalMatrix` | `:663` | the four-state A→A, B→B, A→B, B→A matrix; rejects same principals, cross-program resources, and incomplete entries |

**The two models are currently unlinked** — no field or test bridges
`ResourceRef` to `EnvelopeOperationRequest`. This is a real integration gap:
the envelope governs *what may execute*, `ResourceRef` governs *what may be
asserted about ownership*. v1 requires both to appear on an authenticated
research operation, with `ResourceRef.provenance_ref` naming the evidence that
established the resource. Model 2 owns the bridge.

---

## C3 · Evidence provenance

**Purpose.** Every retained observation must state where it came from and how
it was produced, without carrying secrets.

**Status: EXISTS — Model 2 owns completion.**

Existing modules (owner: Model 2):

`agent/controlled_evidence.py`, `agent/external_controlled_evidence_admission.py`,
`agent/provenance_aware_evidence_admission.py`,
`agent/trusted_evidence_ingestion.py`, `agent/provenance_identity.py`,
`agent/live_evidence_retention.py`, `agent/response_observation.py`,
`agent/post_transport_response_interpretation.py`.

The concrete contracts already in code — **adopt these names**:

| Contract | Location | Version token |
|---|---|---|
| `EvidenceResult` | `agent/controlled_evidence.py:312` | **none** (gap) |
| `ProvenanceToken` | `ingestion/transport.py:57` | **none**; factory-only construction (`:299`) |
| `ProvenanceClassification` | `ingestion/transport.py:30` | four-tier trust enum |
| `ExternalControlledEvidenceRecord` | `agent/external_controlled_evidence_admission.py:89` | `bbh-external-controlled-evidence-v1` |
| `RetentionOutcome` | `agent/live_evidence_retention.py:85` | `bbh-live-evidence-retention-v1` |
| `LiveEvidenceRecord` | `agent/live_validation.py:66` | `bbh-live-validation-v1` |
| `EvidenceAdmissionRecord` | `agent/provenance_aware_evidence_admission.py:319` | `provenance-aware-evidence-admission-v1` |
| `HumanAcquisitionResult` | `agent/trusted_evidence_ingestion.py:57` | Phase-44 schema |

Durable, versioned, replay-verifiable provenance therefore exists **only when
an `EvidenceResult` is wrapped** by one of the versioned records above.
`EvidenceResult` alone carries no schema and no fingerprint. That is the gap
Model 2 closes.

**v1 required shape** (the reference a retained record must expose; v1 is a
*view* over the versioned records above, not a replacement):

```
EvidenceProvenanceReference          schema = "bbh-evidence-prov-v1"
  evidence_id           : str
  operation_fingerprint : str    ties to C5; an observation with no
                                 operation is not admissible as execution evidence
  principal_ref         : str    C1 reference, never the authority value
  observed_epoch        : int
  transport             : str    e.g. "http"
  provenance_class      : str    ProvenanceClassification value
  retention_schema      : str    which versioned record retained it
  retention_status      : str    must distinguish a retained live observation
                                 from a recorded-but-not-live one
  redaction             : str    "suppressed" | "full" | "unauthenticated"
  source_reference      : str    reference into retained bytes, not the bytes
```

**Critical invariant (already a known defect class in this project).**
`verified_live ≠ COMPLETED`. A record must never be credited as evidence of a
live observation unless it actually retained a live observation. Check
retention **before** crediting.

---

## C4 · Semantic attestation

**Purpose.** State what an observation *means* in a controlled vocabulary, so
that downstream hypothesis/comparison logic is not string-matching prose.

**Status: EXISTS — Model 2 owns completion and is the gating handoff for
Model 3.**

Existing modules (owner: Model 2):

`agent/semantic_vocabulary_contract.py`, `agent/semantic_evidence_binding.py`,
`agent/semantic_capability_decision.py`,
`agent/trusted_capability_semantics.py`, `agent/trusted_semantic_producers.py`,
`agent/trusted_semantic_sources.py`, `agent/operator_semantic_declaration.py`.

**v1 required shape** — the vocabulary already defines the contract; the
attestation *is* an existing type:

| Contract | Location | Version token |
|---|---|---|
| `TrustedSemanticArtifact` | `agent/trusted_capability_semantics.py:55` — *"Opaque semantic reference, never a payload, authority, or credential."* | none on the type; `bbh-trusted-capability-semantics-v1` feeds `artifact_id` |
| `SemanticTypeContract` | `agent/semantic_vocabulary_contract.py:95` | `bbh-semantic-vocabulary-contract-v1` + `derivation_rule_version` |
| `SemanticEvidenceBinding` | `agent/semantic_evidence_binding.py:461` | `bbh-semantic-evidence-binding-v1` (byte-compared on load, `:476-489`) |
| `StructuralObservationDescriptor` | `agent/trusted_semantic_producers.py:125` | `bbh-trusted-semantic-producers-v1` |
| `DeclaredDuplicateBinding` | `agent/operator_semantic_declaration.py:85` | `bbh-operator-semantic-declaration-v1` |
| `SemanticSourcePolicy` | `agent/trusted_semantic_sources.py:24` | none |

`TrustedSemanticArtifact` already enforces the two invariants v1 would
otherwise have to invent: `__post_init__` (`:68-76`) requires non-empty
evidence and provenance, admits only `RECORDED_EVIDENCE` or
`TRUSTED_TEST_FIXTURE` as source, requires `status == RECORDED`, and pins a
`scope_fingerprint` for recorded evidence.

**v1 therefore adds only the operator/producer distinction as a required
field pair**, rather than a new attestation type:

```
SemanticAttestation                  schema = "bbh-semantic-att-v1"
  artifact_id           : str    TrustedSemanticArtifact.artifact_id
  evidence_ids          : tuple  its source_evidence_ids
  vocabulary_type       : str    SemanticTypeContract.semantic_type
  derivation_rule_version : str
  producer              : str    "trusted_producer" | "operator_declaration"
  producer_authority    : str    SemanticSourcePolicy.reason
  confidence            : str    "observed" | "derived" | "inferred"
```

Invariants:

- An attestation from a non-admitted source is refused, not down-weighted
  (existing `SemanticSourcePolicy.admitted`).
- An operator-declared semantic is distinguishable from a producer-derived one.
- `confidence` is never silently upgraded.
- **No producer may emit `principal_pair` or `resource_relationship`**:
  `PRODUCER_REACHABLE_TYPES` excludes them and the vocabulary classifies both
  `D_HUMAN_DECLARED` (`agent/trusted_semantic_producers.py:103-105`,
  `agent/semantic_vocabulary_contract.py:920-980`). Those two therefore must
  come from an operator declaration — a fact the integration must respect, not
  work around.

**Gate.** `SEMANTIC_CONTRACTS_READY` requires C4 implemented + tested and
recorded in `INTEGRATION_QUEUE.md`. **Model 3 does not start before this.**

---

## C5 · Hypothesis and comparison references

**Purpose.** Refer to a hypothesis and to a comparison between observations by
stable identity.

**Status: EXISTS — Model 3 owns; BLOCKED on C4.**

Existing modules (owner: Model 3):
`agent/vulnerability_hypothesis.py`, `agent/hypothesis_verification.py`,
`agent/hypothesis_provenance_verification.py`, `agent/comparison_registry.py`,
`agent/chain_*.py`, `agent/vuln_chain.py`, `agent/candidate_finding.py`.

**v1 required shape** — existing types, with their real version status:

| Contract | Location | Version token |
|---|---|---|
| `VulnerabilityHypothesis` | `agent/vulnerability_hypothesis.py:39` | **none** |
| `HypothesisVerificationResult` | `agent/hypothesis_verification.py:41` | **none, and no `to_dict` at all** |
| `HypothesisProvenanceVerification` | `agent/hypothesis_provenance_verification.py:66` | `bbh-hypothesis-provenance-verification-v1` |
| `ComparisonContext` | `agent/comparison_registry.py:35` | **none** |
| `ComparisonResult` | `agent/comparison_registry.py:49` | **none**; comparator ids `principal_differential_v1`, `parameter_variant_v1`, normalisation tag `csp_nonce_v1` |
| `ComparatorDefinition` | `agent/comparison_registry.py:83` | **none** |
| `ChainHypothesis` / `ChainStep` | `agent/chain_hypothesis.py:163` / `:97` | `bbh-chain-hypothesis-v1` |
| `ChainPipelineResult` | `agent/chain_pipeline.py:75` | `bbh-chain-pipeline-v1` |
| `CorrelatedFinding`, `FindingRelationship`, `CrossFindingCorrelation` | `agent/evidence_correlation.py:46,238,297` | **none** |

Two structural facts the integration must honour:

1. `ChainHypothesis.__post_init__` (`:182-209`) requires **≥2 steps**, unique
   step ids, **distinct findings**, `authorization_implied == False` and
   `boundary == "STOP"`. A chain is never a licence to execute.
2. `ComparisonResult.meaningful` (`:59-61`) requires verdict `DELTA` **and** a
   non-empty changed-field list. A bare "different" with no named field is not
   a comparison result.

**v1 required shape** — the two references the scheduler consumes, expressed
over the existing types rather than replacing them:

```
HypothesisReference                  schema = "bbh-hypothesis-ref-v1"
  hypothesis_id         : str    VulnerabilityHypothesis.hypothesis_id
  claim                 : str    title + description
  capability_id         : str
  supporting_evidence   : tuple  supporting_evidence / source_references
  attestation_ids       : tuple  C4 artifact ids
  status                : str    "hypothesis" | "supported" | "refuted" | "inconclusive"

ComparisonReference                  schema = "bbh-comparison-ref-v1"
  comparison_id         : str
  left_evidence_id      : str
  right_evidence_id     : str
  comparator            : str    ComparisonResult.comparator
  fields                : tuple  ComparisonResult.fields (required when verdict is DELTA)
  outcome               : str    ComparisonResult.verdict
  confounds             : tuple  e.g. temporal drift
```

**Known gap.** `ComparisonContext` is defined but **no test constructs it**
(`grep ComparisonContext tests` → zero); `test_comparison_registry.py` exercises
`compare_observations` with plain mappings only. The principal-pair comparator
therefore has no test proving two distinct authorities are threaded through the
typed context. Model 3 owns closing this.

**Operation fingerprint (already implemented — adopt as-is).**
`agent/campaign_scheduler.py:582` `operation_fingerprint(asset, action)` binds
exactly what the operator approves:

```
"bbh-scheduled-operation-v1" | asset | capability_id
  | json(resolved_inputs, sort_keys=True)
  | objective | expected_cost_requests
  [+ research_stage | sorted(dependencies)]   # only when research_stage set
→ "opfp-" + sha256(...)[:16]
```

A change to **any** bound component changes the fingerprint and therefore
invalidates the approval. Legacy fingerprints are intentionally byte-identical;
do not change this domain tag.

---

## C6 · Test-state readiness

**Purpose.** Decide, before execution, whether the *test state* is valid enough
for the observation to mean anything (e.g. principal provisioned, session
fresh, precondition the capability assumes is actually true).

**Status: MISSING — Model 2 creates `agent/test_state_readiness.py`. This is
the only contract area with no existing implementation.**

Closest existing analogue, to be used as the pattern (not as the module):
`agent/differential_execution_readiness.py` — it declares a version
(`dfp-v1`), computes a fingerprint over the exact decision inputs, fails
closed, and states blocker verdicts honestly (`PARTIALLY RESOLVED` rather than
`RESOLVED`).

**v1 required shape:**

```
TestStateReadiness                   schema = "bbh-test-state-v1"
  readiness_id          : str
  operation_fingerprint : str      C5 — readiness is per-operation, not global
  principal_handle      : str      C1
  preconditions         : tuple[PreconditionResult, ...]
  ready                 : bool
  blocking_reasons      : tuple[str, ...]   empty iff ready
  evaluated_epoch       : int
  expires_epoch         : int
  fingerprint           : str      over the above

PreconditionResult
  name        : str
  satisfied   : bool | None       None = UNKNOWN, never treated as True
  evidence_id : str               what proved it ("" if unknown)
  detail      : str
```

Invariants (each requires a test):

- `ready` is `True` **iff** every precondition `satisfied is True`. A single
  `None` makes the result not ready, with a blocking reason naming it.
- Readiness is bound to `operation_fingerprint`; a changed fingerprint makes a
  cached readiness stale and unusable.
- Readiness is evaluated, never asserted by the caller.
- Expired readiness refuses.

---

## Integration surface (Model 1) — how these contracts are consumed

The scheduler reaches the outside world through exactly five collaborator
methods (`agent/campaign_scheduler.py:603`, base class = inert stubs;
production subclass `ProductionCollaborators` at
`agent/autonomous_launch.py:268`):

| Method | Returns | Contract use |
|---|---|---|
| `offline_research(asset, action, context)` | `StepResult` | C4/C5 — hypothesis derivation, no request |
| `prepare(asset, action, context)` | `PreparationOutcome` | C2 + C6 — exact operation prepared; readiness evaluated |
| `ensure_fresh_issuance(asset, action, context)` | `dict` | C2 — issuance/refresh; **not** a minting path |
| `execute_target_facing(asset, action, context)` | `StepResult` | C2 + C3 — Guardian-gated execution, evidence retention |
| `raise_input(*, asset, action, question, reason, input_type, sensitivity, component, metadata)` | `str` (request id) | operator input, not authority |

**Non-negotiable.** No contract above may be used to widen a boundary. The
`ensure_fresh_issuance` default returns `{"refreshed": False, ...}` precisely
so that an unwired deployment parks rather than executes. `EnvelopeIssuanceAuthority`
(`agent/campaign_authorization_envelope.py:132`) can only be constructed from
two already-recorded, distinct references, which is the structural enforcement
of "the envelope is created outside the autonomous selector".

---

## Completion ownership

| Contract | Owner | Gate |
|---|---|---|
| C1 principal/session | Model 2 (extend `PrincipalRef`) + Model 1 (consumption) | v1 fields published |
| C2 resource/ownership | **existing** — envelope + `ResourceRef`; Model 2 bridges them | bridge test |
| C3 evidence provenance | Model 2 | part of `SEMANTIC_CONTRACTS_READY` |
| C4 semantic attestation | Model 2 | `SEMANTIC_CONTRACTS_READY` |
| C5 hypothesis/comparison | Model 3 | **after** `SEMANTIC_CONTRACTS_READY` |
| C6 test-state readiness | **Model 1, reassigned 2026-11-29** (`OWNERSHIP.md` §6) | focused tests |
| Integration surface | Model 1 | focused tests |

### Reassignment note (2026-11-29)

C6 was assigned to Model 2 with C1/C3/C4. No W2 handoff has arrived, and C6
gates execution on the canonical path that Model 1 owns, so C6 is reassigned to
Model 1 for this program run. Model 2 retains C1/C3/C4 and may supersede C6's
implementation provided it keeps the v1 contract and its tests. The
reassignment is recorded in `OWNERSHIP.md` §6 so the write-set table stays
authoritative.
