# SEMANTIC_CONTRACTS_READY

Published 2026-11-29 by **Model 2** (W2 — semantic evidence and test-state).
The Stage 2 gate is satisfied: C1, C3 and C4 are implemented in code with
offline tests, C2's missing bridge is implemented, C5's reference types are
published for Model 3, and the C6 contract is published for Model 1's
execution-path module.

**No live target request was made. No frozen Phase 31 artifact was touched.**

---

## 1. Schema versions

Every contract carries its own token in the project's existing style.  A stored
fingerprint is recomputed on load; a mismatch refuses rather than degrading.

| Area | Schema token | Module |
|---|---|---|
| Composite record | `bbh-semantic-contracts-v1` | `agent/semantic_contracts.py` |
| C1 principal / session / tenant | `bbh-principal-ref-v1` | same |
| C2 semantic resource | `bbh-resource-ref-v1` | same |
| C2 resource↔operation bridge | `bbh-resource-binding-v1` | same |
| Application route | `bbh-app-route-ref-v1` | same |
| Operation reference | `bbh-operation-ref-v1` | same |
| Workflow position | `bbh-workflow-position-ref-v1` | same |
| C3 evidence provenance | `bbh-evidence-prov-v1` | same |
| C4 semantic attestation | `bbh-semantic-att-v1` | same |
| C4 controlled claims (five distinctions) | `bbh-semantic-claim-v1` | same |
| C5 hypothesis reference | `bbh-hypothesis-ref-v1` | same |
| C5 comparison reference | `bbh-comparison-ref-v1` | same |
| C5 candidate reference | `bbh-candidate-ref-v1` | same |
| C6 test-state readiness | `bbh-test-state-v1` | contract here; execution path `agent/test_state_readiness.py` (Model 1) |
| Public classification | `bbh-public-semantic-classification-v1` | `agent/semantic_contracts.py` |
| Comparison classification | `bbh-comparison-classification-v1` | same |
| Restricted evidence vault | `bbh-evidence-vault-v1` | `agent/evidence_vault.py` |

Adopted existing types (not re-created): `PrincipalRef`, `ResourceRef`,
`ResourceProvenanceKind`, `CampaignAuthorizationEnvelope`,
`EnvelopeOperationRequest`, `TrustedSemanticArtifact`, `SemanticTypeContract`,
`SemanticSourcePolicy`, `ResponseObservation`, `ExternalControlledEvidenceRecord`,
`RetentionOutcome`, `EvidenceResult`, `HumanAcquisitionResult`,
`ApplicationSurface`, and `operation_fingerprint()`'s `opfp-` domain.

---

## 2. Public interfaces

### C1 — `agent.semantic_contracts`

```python
PrincipalSessionReference            # principal_ref, auth_state, session_handle,
                                     # credential_reference, program_id, role,
                                     # pair_id, issued/expires, tenant_handle
  .from_principal_ref(existing, ...) # versioned view over the existing type
  .to_dict() / .from_dict() / .to_public_dict()
validate_principal_pair(baseline, variant)
effectiveness_from_principal_validation(validation, *, evidence_id)
```

Invariants enforced: opaque, non-secret handles; an unauthenticated reference
carries no session/credential/epochs; a differential requires two distinct
authenticated principals, opposite roles, one shared `pair_id`, and two distinct
credential references; the fingerprint is recomputed on load.

### C2 — resource and envelope bridge

```python
ResourceReference                    # resource_type, ownership, populated_state,
                                     # provisioning, source_reference
derive_resource_id(program_id, resource_type, source_reference, principal_ref)
ResourceOperationBinding
bridge_resource_to_operation(resource=..., operation=..., operation_fingerprint=...,
                             resource_type=..., ownership=..., populated_state=...,
                             principal_ref=..., evidence_id=...)
```

The bridge proves *identity only*: same program; same scheme/host/path; every
resource query key present on the operation; one of the three authorized
provenance kinds; a canonical `opfp-` operation fingerprint.  It does not
re-implement any envelope or Guardian gate.

### C3 — evidence provenance and acquisition

```python
AcquisitionContext                   # mode, capability, authorization/approval refs,
                                     # operation fingerprint, observed epoch
EvidenceProvenanceReference          # evidence_id, program_id, operation fingerprint,
                                     # principal, transport, provenance_class,
                                     # retention_schema/status, redaction,
                                     # source_reference, acquisition
  .is_execution_evidence             # True only for verified-live / retained + operation
provenance_from_response_observation(record, *, principal_ref, acquisition, ...)
provenance_from_external_record(record, *, principal_ref, acquisition, ...)
provenance_from_retention_outcome(outcome, *, principal_ref, acquisition, ...)
provenance_from_evidence_result(result, *, principal_ref, acquisition, ...)
provenance_from_human_acquisition(result, *, principal_ref, acquisition, ...)
```

### C4 — semantic attestation

```python
SemanticAttestation                  # artifact_id, evidence_ids, vocabulary_type,
                                     # derivation_rule_version, producer,
                                     # producer_authority, confidence, program_id
attestation_from_trusted_artifact(artifact, confidence=None)
```

The projection adds only the producer/confidence distinction required by the
contract.  It refuses an invalid/untrusted artifact, an unknown vocabulary
type, an AI/model authority, and any confidence upgrade.  `principal_pair` and
`resource_relationship` are human-declared: a deterministic producer cannot
emit them, and their confidence is `derived`, never `observed`.

The five distinctions the attestation model must express are explicit in
`SemanticClaim` (`bbh-semantic-claim-v1`):

| Distinction | Assertions | Who may assert it |
|---|---|---|
| `populated_empty` | `populated`, `empty` | structural classifier (`derived`) |
| `visibility` | `public`, `private` | `public`: structural; `private`: operator declaration only |
| `ownership_specificity` | `owner_specific`, `generic` | structural classifier (`derived`) |
| `access_decision` | `allowed`, `denied` | `denied`: structural; `allowed`: operator declaration only |
| `state_transition` | `transition_observed` (+ distinct `from_position`/`to_position`) | recorded workflow transition (`derived`) |

`claims_from_public_classification()` emits only what the public classifier
proves: it never claims `allowed` (a 2xx is not proof of authorization) or
`private` (the absence of a public declaration is not proof of privacy).
`state_transition_claim()` is the explicit observed-transition constructor.
A claim is bound to the record's evidence and program, and a dimension/assertion
mismatch or an AI authority is refused.

### C5 — references only (Model 3 owns the implementations)

```python
HypothesisReference                  # supported/refuted require evidence + attestation
ComparisonReference                  # outcome=different requires named fields
CandidateReference                   # no "confirmed" status exists; independent
                                     # validation requires a verification reference
```

### C6 — readiness contract and pure evaluator

```python
PreconditionResult
TestStateReadiness                   # ready is computed; caller assertion refused
TestStateRequirements
PrincipalTestState
evaluate_test_state_readiness(...)
empty_review_readiness(...)          # INCONCLUSIVE, authorization_refuted == False
blocked_by_test_state(...)           # explicit blocked_by_test_state
```

**Ownership note (amendment A-1).** `agent/test_state_readiness.py` is Model 1's
execution-path module and was landed concurrently.  This module publishes the
same `bbh-test-state-v1` contract and a pure reference evaluator; it does **not**
edit or replace Model 1's module.  See §5 for the interoperability rule.

### Public semantic layer

```python
classify_public_response(*, status_code, body_length, structural_markers,
                         resource=None, principal_ref="", access_decision="unknown")
classify_comparison(*, left, right, normalized_content_equal,
                    changed_semantic_dimensions=(), changed_fields=())
```

`classify_public_response` distinguishes exactly:

| State | Meaning | `meaningful` | `authorization_refuted` |
|---|---|---|---|
| `populated_owner_specific` | a populated resource owned by this principal | **True** | False |
| `populated_generic` | populated but not tied to an owning principal | False | False |
| `public_content` | public by declaration | False | False |
| `access_denied` | 401/403 or an explicit denial marker | False | False |
| `empty` | no content | False | False |
| `generic_negative` | 4xx or a small negative envelope | False | False |
| `inconclusive` | sanitized facts do not decide | False | False |

`classify_comparison` returns `superficial_delta` when normalized content is
identical, `meaningful_difference` only when a *named semantic dimension*
changed, and `inconclusive` otherwise.  A raw digest change alone never earns a
meaningful verdict.

---

## 3. Two-tier evidence architecture

**Tier 1 (public).** `to_public_dict()` on every contract.  It excludes session
handles, credential references, source references, authorization/approval
references, raw bodies and query values.  Routes are canonical: scheme, host,
path and *key names* only, values dropped, credential-shaped keys removed.
`VaultReference.to_public_dict()` excludes the payload digest and seal backend id.

**Tier 2 (restricted).** `agent/evidence_vault.py`:

```python
SealProvider (Protocol)              # approved sealing backend, injected
NullSealProvider                     # default: every operation raises; nothing stored
VaultPolicy                          # max retention, max payload, model access off
VaultEntry / VaultReference
FileVaultBackend                     # namespaced filesystem + injected seal provider
EvidenceVault
  .store(...) -> VaultReference
  .read(reference, program_id=..., principal_ref=..., tenant_handle=...,
        accessor_kind=..., accessor_id=..., purpose=..., now=...)
  .metadata(...) / .purge_expired(...) / .access_log(...)
```

- **No custom cryptography.**  The module implements no cipher.  Production must
  inject an approved provider (OS keystore/DPAPI/KMS/etc.).  The default
  `NullSealProvider` fails closed: `store` and `read` raise `VaultUnavailable`.
- **Field-level attestations are preferred.**  The vault is the exception path
  for a dispute/audit proof that a redacted attestation cannot carry.
- **Isolation.**  Entries are namespaced by program and principal and carry a
  tenant handle; a read with any different program, principal or tenant is
  refused and logged.
- **Short retention.**  Every entry expires; `purge_expired()` removes it.
- **Audit.**  Store, grant, denial, metadata read and purge append a record to
  `access.jsonl`; the log carries references, never content.
- **Model access.**  `AccessorKind.MODEL` is refused unless an explicit
  `VaultPolicy(allow_model_access=True, model_access_reference=...)` records an
  operator authorization.  Default is refused.
- **Fail closed.**  No approved provider, an unwritable root, an audit write
  failure, a provider-identity change, a digest/size mismatch, a tampered
  reference or an expired entry all refuse.  Nothing is returned on refusal.

**Honest limitation.** On Windows the directory mode is not an ACL guarantee;
confidentiality depends on the injected seal provider.  The audit log is an
append-only metadata log, not a tamper-evident hash chain.

---

## 4. Migration notes — historical records

Adapters are **views**; no stored artifact is rewritten.

| Input | Result |
|---|---|
| `bbh-response-observation-v1` with verified payload digest | `CONVERTED`, `retention_status=recorded` — **not** `verified_live` |
| Pre-digest legacy observation | `QUARANTINED`, reason `legacy_unsigned_observation`; a sanitized view is readable (digest, markers, lengths) and never admissible as execution evidence |
| Unknown observation schema | `QUARANTINED`, reason `unsupported_observation_schema` |
| Admitted `bbh-external-controlled-evidence-v1` + exact operation | `CONVERTED`, `verified_live`; `is_execution_evidence=True` |
| External record without its operation, tampered, non-GET, or not admitted | `QUARANTINED` with the specific reason |
| `bbh-live-evidence-retention-v1` retained / failed | `retained` / `not_retained` |
| Unversioned `EvidenceResult` | `CONVERTED` as `recorded`, `retention_schema="unversioned"`; never execution evidence |
| Phase 44 human acquisition | `CONVERTED` as `recorded`, `architecture_only` |
| `bbh-application-surface-v1` | routes (values stripped), workflow positions, resources with `UNKNOWN` ownership/state |
| Surface without a schema / unknown schema | `QUARANTINED`, reason `unsupported_surface_schema` |

The known defect class is now mechanical: `verified_live ≠ COMPLETED`.
`EvidenceProvenanceReference.is_execution_evidence` is `False` for every
recorded/legacy/failed record, and `VERIFIED_LIVE` structurally requires
execution-authorized provenance, an operation fingerprint and an authorization
reference.

---

## 5. C6 interoperability (read this before wiring readiness)

Two implementations of `bbh-test-state-v1` now exist by design of amendment A-1:

| Implementation | Role |
|---|---|
| `agent/test_state_readiness.py` (Model 1) | **execution-path authority**; the scheduler/Studio gate consumes this |
| `agent/semantic_contracts.TestStateReadiness` (Model 2) | published contract + pure reference evaluator used by the W2 contract tests |

Rules:

1. The execution path uses Model 1's module.  Do not substitute the contract
   module for the gate.
2. The two share the schema token and the same decision inputs
   (`operation_fingerprint`, `principal_ref`, tri-state preconditions,
   evaluated/expires epochs, derived `ready`, blocking reasons, fingerprint).
3. Persist and reload with the **owning** implementation's serializer.  The
   two serializers are not byte-identical: Model 1's `precondition.name` is a
   free string and its blocking-reason text/readiness-id length are its own
   formatting; Model 2's adds `additional_principals` and uses enum names.
   Do not load one implementation's record into the other without an explicit
   field mapping.
4. Model 2's evaluator is the executable statement of the contract invariants:
   `ready` iff every precondition is `True`; one `None` blocks and is named;
   readiness is operation-bound; expired/stale refuses; an empty review is
   `inconclusive` and `authorization_refuted` is always `False`.

---

## 6. Tests — measured results

All offline; the suite's loopback-only network guard is active.

```text
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_semantic_contracts.py \
  tests/test_evidence_vault.py \
  tests/test_test_state_readiness_contract.py
→ 86 passed in 1.75s
```

```text
PYTEST_ADDOPTS="-p no:hypothesispytest" python -m pytest -q \
  tests/test_semantic_vocabulary_contract.py \
  tests/test_phase36_trusted_semantics.py \
  tests/test_phase45_trusted_semantic_sources.py \
  tests/test_phase47_external_controlled_evidence.py \
  tests/test_live_evidence_retention.py \
  tests/test_evidence_correlation.py \
  tests/test_application_surface_provenance.py \
  tests/test_controlled_evidence.py \
  tests/test_provenance_aware_evidence_admission.py \
  tests/test_phase44_trusted_evidence_ingestion.py \
  tests/test_semantic_capability_decision.py \
  tests/test_trusted_semantic_producers.py
→ 347 passed, 2 warnings in 17.37s
```

```text
python tools/check_phase31_frozen_fingerprints.py
→ PHASE31_FROZEN_CHECK PASSED: 6 artifacts match SHA-256 manifest   (exit 0)

python tools/memory_integrity_validator.py
→ Files checked: 3 / Total issues: 0 (0/0/0)                        (exit 0)
```

Required proofs, and the test that demonstrates each:

| Proof | Test |
|---|---|
| populated owner-specific resource produces meaningful evidence | `TestPublicSemanticLayer::test_populated_owner_specific_is_meaningful`; `TestBaselineClassification` |
| the five attestation distinctions are explicit and controlled | `TestAttestationClaims::test_classifier_claims_cover_the_five_distinctions`; `test_observed_state_transition_is_explicit`; `test_allowed_and_private_require_an_operator_declaration` |
| empty / generic responses stay inconclusive | `test_empty_and_generic_are_inconclusive_never_refutation`; `test_empty_baseline_blocks_readiness_without_refutation` |
| cross-principal and cross-tenant data cannot leak through public projections | `TestProjectionIsolation::test_cross_principal_and_cross_tenant_do_not_leak`; `test_cross_program_attestation_is_refused`; vault `test_program_principal_tenant_isolation` |
| vault failure is fail-closed | `TestFailClosed::test_unconfigured_seal_provider_refuses_everything`; `test_provider_loss_after_store_fails_closed`; `test_policy_bounds_are_enforced` |
| restart/reload preserves provenance and semantics | `test_reload_preserves_provenance_and_semantics`; `test_reload_preserves_readiness_and_tamper_is_refused` |
| historical records readable or explicitly quarantined | `TestProvenanceAdapters::test_legacy_and_unknown_observations_are_quarantined_readably`; `test_unsupported_surface_schema_is_quarantined` |
| no secret canary in durable public artifacts | `test_public_artifacts_never_carry_the_secret_canary`; vault `test_round_trip_and_no_plaintext_at_rest`; `test_access_log_holds_references_not_content` |

---

## 7. Known limitations and honest gaps

1. **No production seal provider is shipped.**  That is deliberate: the module
   must not invent cryptography.  Until an approved provider is injected, the
   vault is closed (fail-closed).  This is a deployment prerequisite, not a
   silent stub.
2. **C6 has two implementations** (see §5).  Model 1's is the execution
   authority.  This is a documented consequence of amendment A-1, not an
   accidental duplicate.
3. **Not wired into the scheduler/Studio.**  Model 1 consumes these contracts;
   W2 does not edit the canonical scheduler, Campaign Studio or the comparison
   registry.
4. **`adapt_application_surface` cannot infer ownership or populated state.**
   It emits `UNKNOWN`; a readiness gate must not treat that as `GENERIC` or
   `EMPTY`.
5. **A derived response observation is `recorded`, never `verified_live`**, even
   when its payload digest verifies.  Only an already-admitted controlled
   external record (or a live retention outcome) is execution evidence.
6. **Hypothesis claims are prose.**  The contract caps and scans them, but a
   producer must still keep private response bodies out; the scanner is a guard
   rail, not a proof.
7. **The vault audit log is append-only metadata, not a hash-chained ledger.**
   Making it tamper-evident is a separate design decision.

---

## 8. Handoff

- Handoff recorded in `docs/program/INTEGRATION_QUEUE.md` (Model 2 ·
  `HANDED_OFF`).
- Integration order: **W2 is first**.  Focused tests re-run after merge, then
  Phase 31 fingerprints, then the next handoff.
- Consumer guide: `SEMANTIC_CONTRACT_INTEGRATION_GUIDE.md` (Runtime, Discovery,
  Research Intelligence).

SEMANTIC_CONTRACTS_READY
