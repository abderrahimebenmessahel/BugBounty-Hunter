# SEMANTIC CONTRACT INTEGRATION GUIDE

For the Runtime (Model 1), Discovery (Model 4) and Research Intelligence
(Model 3) workstreams.  Companion to `SEMANTIC_CONTRACTS_READY.md`.

**Rule zero: these contracts describe; they never authorize.**  A
`SemanticEvidenceRecord`, an attestation, a readiness object or a vault
reference grants nothing.  Authorization stays with the envelope, the Guardian
and `CampaignManager`.  No code below issues a request.

---

## 1. Runtime / Scheduler (Model 1)

### 1.1 Principal reference

The existing `PrincipalRef` is adopted; do not replace it.

```python
from agent.semantic_contracts import (
    AuthState, PrincipalRole, PrincipalSessionReference, validate_principal_pair,
)

baseline = PrincipalSessionReference.from_principal_ref(
    existing_principal_ref,                  # agent.auth_differential.PrincipalRef
    session_handle="session-<opaque>",
    credential_reference="credential-ref-<operator-store-key>",
    program_id=envelope.program_id,          # cross-check only
    role=PrincipalRole.BASELINE,
    pair_id="pair-<id>",
    issued_epoch=issued,
    expires_epoch=envelope.expiration_epoch,
    tenant_handle="",                        # opaque, optional
)
variant = ...                                # role=VARIANT, same pair_id
validate_principal_pair(baseline, variant)   # refuses same principal/authority
```

- `session_handle` and `credential_reference` are **references**, never values.
- An unauthenticated side must use the reserved `"unauthenticated"` and carries
  no session/credential/epochs.
- `to_public_dict()` is the only form for logs/reports; it omits both.

### 1.2 Resource ↔ operation bridge (C2)

`agent/auth_differential.ResourceRef` and `CampaignAuthorizationEnvelope` were
unlinked.  Bridge them; do not re-implement either gate.

```python
from agent.semantic_contracts import (
    ResourceOwnership, ResourceState, bridge_resource_to_operation,
)

binding = bridge_resource_to_operation(
    resource=resource_ref,                   # program_id, url, provenance_kind,
                                             # provenance_ref
    operation=envelope_request,              # program_id, scope_fingerprint,
                                             # snapshot_id, target_url,
                                             # capability_id, method
    operation_fingerprint=opfp,              # agent.campaign_scheduler.operation_fingerprint(...)
    resource_type="account",
    ownership=ResourceOwnership.OWNER_SPECIFIC,
    populated_state=ResourceState.POPULATED,
    principal_ref=baseline.principal_ref,
    evidence_id=observation_id,              # what established the resource
)
```

The bridge refuses cross-program, cross-route, unapproved-provenance and
non-canonical fingerprints.  It does not validate methods/capabilities — that
is the envelope's job.

### 1.3 Observation → provenance

```python
from agent.semantic_contracts import (
    AcquisitionContext, AcquisitionMode, AdapterStatus,
    provenance_from_response_observation,
)

acquisition = AcquisitionContext(
    acquisition_mode=AcquisitionMode.CONTROLLED_OPERATION,
    capability_id=capability_id,
    authorization_reference=authorization_reference,
    approval_reference=approval_reference,
    operation_fingerprint=opfp,
    observed_epoch=observed_epoch,
)
outcome = provenance_from_response_observation(
    observation_record,
    principal_ref=baseline.principal_ref,
    acquisition=acquisition,
    operation_fingerprint=opfp,
    tenant_handle="",
)
if outcome.status is AdapterStatus.QUARANTINED:
    # Readable, but NOT execution evidence. Never credit it.
    record = outcome.legacy_view
else:
    provenance = outcome.provenance
    assert provenance.is_execution_evidence in (True, False)  # check, don't assume
```

**Do not** upgrade a `RECORDED` response observation to `VERIFIED_LIVE`.  Only
`provenance_from_external_record` (admitted Phase 31 record) produces
`VERIFIED_LIVE`, and it requires the exact operation fingerprint.

Pass `expected_program_id=...` (all adapters) and
`expected_scope_fingerprint=...` (external records) to bind the adaptation to
your own context.  A record admitted for another program or scope is
quarantined rather than re-homed.

### 1.4 Readiness

- Execution path: `agent/test_state_readiness.evaluate_test_state` (Model 1's
  module) is the gate.
- Contract invariants: `agent.semantic_contracts.TestStateReadiness` and its
  pure evaluator are the executable statement of `bbh-test-state-v1`.
- A readiness is per-operation; a changed `operation_fingerprint` makes it
  `stale`; an expired readiness refuses.
- An empty review is `inconclusive`, **never** an authorization refutation.
- Operator-owned existing resources use
  `ResourceProvisioning.OPERATOR_OWNED_EXISTING`; an approved creation needs
  `AUTHORIZED_CREATION_APPROVED` **and** a non-empty `provisioning_reference`.
  When neither exists, emit `blocked_by_test_state` with the reason; do not
  report "authorization refuted".

### 1.5 Public projection

Persist/log only `to_public_dict()` of the record.  Never serialize
`credential_reference`, `session_handle`, `source_reference`, or an
authorization/approval reference into a report, journal or model context.

---

## 2. Discovery / Acquisition (Model 4)

### 2.1 Existing surface adapter

```python
from agent.semantic_contracts import AdapterStatus, adapt_application_surface

outcome = adapt_application_surface(
    surface,                                  # ApplicationSurface or bbh-application-surface-v1 dict
    evidence_id=evidence_id,
    operation_fingerprint=opfp,               # optional
    program_id=program_id,
)
if outcome.status is AdapterStatus.CONVERTED:
    routes = outcome.routes                  # query-value-free, program-scoped
    workflows = outcome.workflows            # field names only; no predecessor invented
    resources = outcome.resources            # ownership/state UNKNOWN by design
```

- Routes carry scheme, host, path and **key names** only.  Values never enter a
  contract.  Credential-shaped query keys are dropped.
- `resources` are `UNKNOWN/UNKNOWN/UNKNOWN`: a surface does not prove who owns
  a path or whether it is populated.  Do not feed them to a readiness gate as
  if they were populated.
- Workflow positions are evidence-derived; absence of a predecessor is not
  evidence there is none.

### 2.2 New acquisition modules (OpenAPI, GraphQL, browser journeys)

Emit `bbh-application-surface-v1` and call the adapter, **or** construct the
contract types directly:

```python
from agent.semantic_contracts import (
    ApplicationRouteReference, WorkflowPositionReference, canonical_route,
)

route = ApplicationRouteReference(
    route_id="route-<derived>",
    program_id=program_id,
    asset=asset,
    method="GET",
    canonical_route=canonical_route(raw_url),   # strips every value
    path=...,
    query_keys=...,
    resource_type="application_endpoint",
    source_evidence_id=evidence_id,
    endpoint_kind="openapi_operation",
    operation_fingerprint="",                   # only when one exact operation exists
)
```

- A browser action is a `WorkflowPositionReference` only if the evidence names
  the action path and field names; a JS filename, a route label or an AI
  statement is not a capability.
- Never assert `owner_specific` / `populated` from a URL shape, a name, a
  filename or a UI label.  Those are attestations backed by evidence.

---

## 3. Research Intelligence (Model 3)

C5 references are published; the hypothesis/comparison/chain implementations
remain Model 3's.

### 3.1 Attestation

```python
from agent.semantic_contracts import attestation_from_trusted_artifact

attestation = attestation_from_trusted_artifact(trusted_semantic_artifact)
```

- The artifact must be `status == recorded`, from `recorded_evidence` or
  `trusted_test_fixture`, with a pinned scope.
- `principal_pair` and `resource_relationship` are human-declared: they arrive
  as `producer=operator_declaration`, `confidence=derived`.  A deterministic
  producer cannot emit them.
- Confidence is derived from the source; a caller may restate it but never
  upgrade it.

The five distinctions are explicit claims:

```python
from agent.semantic_contracts import (
    claims_from_public_classification, state_transition_claim,
)

claims = claims_from_public_classification(
    classification,                       # a PublicSemanticClassification
    evidence_id=evidence_id,
    program_id=program_id,
)
transition = state_transition_claim(
    evidence_id=evidence_id, program_id=program_id,
    from_position="wfpos-before", to_position="wfpos-after",
)
```

- `claims_from_public_classification` never emits `allowed` or `private`;
  those assertions require an operator declaration.  Do not "derive" them from
  a 200 response or from a missing public page.
- A transition claim requires two distinct positions; it is `derived` from
  recorded evidence, not a licence to advance the workflow.

### 3.2 References

```python
from agent.semantic_contracts import (
    CandidateReference, CandidateStatus, ComparisonOutcome, ComparisonReference,
    HypothesisReference, HypothesisStatus,
)

hypothesis = HypothesisReference(
    hypothesis_id="hyp-<derived>",
    claim="...",                            # prose; no body/credential material
    capability_id=capability_id,
    supporting_evidence=(evidence_id,),
    attestation_ids=(attestation.artifact_id,),
    status=HypothesisStatus.HYPOTHESIS,     # supported/refuted require evidence
)
comparison = ComparisonReference(
    comparison_id="cmp-<derived>",
    left_evidence_id=left,
    right_evidence_id=right,
    comparator="parameter_variant_v1",
    fields=("normalized_body_digest",),     # required when outcome is DIFFERENT
    outcome=ComparisonOutcome.SAME,
    confounds=("temporal_drift",),
)
candidate = CandidateReference(
    candidate_id="cand-<derived>",
    hypothesis_id=hypothesis.hypothesis_id,
    comparison_ids=(comparison.comparison_id,),
    evidence_ids=(evidence_id,),
    status=CandidateStatus.CANDIDATE,       # there is no "confirmed" value
    independently_validated=False,
)
```

- `ComparisonReference(outcome=DIFFERENT, fields=())` is refused: a bare
  "different" is not a comparison result.
- A candidate never becomes "confirmed" by construction.  Independent
  validation is a boolean **plus** a verification reference from a distinct
  authority; otherwise the program's B-5/B-6 blockers still apply.
- Use `classify_comparison` to distinguish a meaningful semantic difference
  from a superficial raw delta before forming a hypothesis.  A raw digest
  change with identical normalized content is `superficial_delta`; a change is
  `meaningful_difference` only with a named semantic dimension; anything else
  is `inconclusive`.

### 3.3 Public record

```python
from agent.semantic_contracts import (
    SemanticEvidenceRecord, claims_from_public_classification,
    classify_public_response,
)

classification = classify_public_response(
    status_code=status, body_length=length, resource=resource)
record = SemanticEvidenceRecord(
    provenance=provenance,
    attestations=(attestation,),
    claims=claims_from_public_classification(
        classification, evidence_id=provenance.evidence_id,
        program_id=provenance.program_id),
    resource=resource,
    route=route,
    classification=classification,
)
public = record.to_public_dict()            # the only form for reports/model context
```

Every attestation must name the record's `evidence_id`; cross-program
attestations/resources/routes are refused.  `from_dict()` recomputes every
fingerprint and refuses a tampered record.

---

## 4. Restricted evidence vault

Use only when a field-level attestation cannot prove the fact (dispute review,
false-positive audit).  Prefer the public record.

```python
from agent.evidence_vault import (
    AccessorKind, EvidenceVault, FileVaultBackend, VaultPolicy,
    VaultPurpose, VaultRedactionClass,
)

# Production must inject an APPROVED SealProvider. The default fails closed.
vault = EvidenceVault(FileVaultBackend(
    approved_root,                           # absolute; outside the repository
    seal=approved_seal_provider,
    policy=VaultPolicy(max_retention_seconds=3600, max_payload_bytes=256*1024),
))
reference = vault.store(
    program_id=program_id, principal_ref=principal_ref, tenant_handle=tenant,
    payload=restricted_bytes, redaction_class=VaultRedactionClass.FIELD_LEVEL,
    purpose=VaultPurpose.DISPUTE_REVIEW, now=now, retention_seconds=900,
)
payload = vault.read(
    reference, program_id=program_id, principal_ref=principal_ref,
    tenant_handle=tenant, accessor_kind=AccessorKind.OPERATOR,
    accessor_id="operator-1", purpose=VaultPurpose.DISPUTE_REVIEW, now=now,
)
```

- Never put vault content into a public record, a report, a journal, a log, a
  model prompt or an event payload.  A public record carries `VaultReference`
  metadata only.
- `AccessorKind.MODEL` is refused by default; do not add a model path to vault
  content.
- On `VaultUnavailable`, treat the semantic as still unproven.  Do not fall back
  to raw storage elsewhere.
- Purge expired entries; short retention is part of the design.

---

## 5. Anti-patterns (each is a contract refusal or a review finding)

| Anti-pattern | Why it fails |
|---|---|
| Put a raw URL with query values in a route | `canonical_route` strips values; a raw URL is not a contract identity |
| Use a principal email / token / cookie as `principal_ref` | secret-shape and email refusal |
| Treat `satisfied=None` as ready | readiness derives `ready=False` and names it |
| Mark a `COMPLETED` evidence result `verified_live` | retention is checked first; recorded ≠ live |
| Emit `principal_pair` from a deterministic producer | human-declared type; operator declaration required |
| Upgrade fixture/inferred confidence to `observed` | confidence may never be upgraded |
| Build `CandidateReference(status="confirmed")` | the status does not exist |
| `ComparisonReference(outcome=DIFFERENT, fields=())` | a bare difference is not a result |
| Report an empty review as "authorization refuted" | `authorization_refuted` is always `False` for a test-state outcome |
| Claim `allowed` from a 2xx, or `private` from a missing public page | those two assertions require an operator declaration |
| Claim a state transition with one position or two equal positions | `SemanticClaim` requires two distinct positions |
| Store raw evidence in `data/` or a public artifact | restricted tier is the only home; default fail-closed |
| Let a model read vault content | refused by default; explicit operator policy only |

---

## 6. Verification commands

```text
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_semantic_contracts.py \
  tests/test_evidence_vault.py \
  tests/test_test_state_readiness_contract.py
python tools/check_phase31_frozen_fingerprints.py
python tools/memory_integrity_validator.py
```

No live target contact is part of any test.
