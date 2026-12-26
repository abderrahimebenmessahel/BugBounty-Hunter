"""Phase 18.5: Offline Composition Façade for the Authorization Differential
Engine.

Smallest deterministic OFFLINE integration layer composing the verified
Phase 18.1A/18.1B/18.2/18.3/18.4 components. It is ADDITIVE by construction:
no production module imports any Phase 18 module (verified by audit), and
this module modifies no gate, validator, adapter, transport, or assessment
code.

What the façade adds over the individual phases — a single in-process unit
that wires the composition contract end-to-end and keeps every phase's
invariant intact when the pieces are used together:

  attach (B4, 18.4 contract) -> register/validate (18.1A/18.1B + 18.3 gate
  ledger over attested approval/scope/trust) -> budget under a session guard
  (B2, 18.4 SingleSessionPairBudget driven through the orchestrator) ->
  fingerprint selection (B3: legacy production fingerprint semantics
  untouched; dfp-v1 namespaced fingerprint for differential artifacts) ->
  evidence correlation (18.3 sibling binding) -> observation-only comparison
  -> response-safety policy decision (B1: suppression mode for
  credential-carrying requests; redaction remains formally BLOCKED).

What it does NOT do (unchanged from 18.3/18.4):
  - no execution, no sockets, no requests, no DNS
  - no credential resolution (18.2 store stays metadata-only; the binder
    never consumes one-shot capabilities)
  - no ProvenanceToken minting, never EXECUTION_AUTHORIZED, no transport
    registration, no parallel trust root
  - no assessment changes, no vulnerability verdicts (observation-only)
  - no AI participation (attachments reference only model-validated specs;
    RelationshipSource has no AI member)
  - no enumeration (no API creates resources, principals, or candidates)

Subordination: the façade treats human approval, scope validation, and
execution trust as caller ATTESTATIONS recorded in the 18.3 gate ledger —
it never self-certifies them and never replaces AuthorizationGate /
ScopeValidator / ControlledExecutionGate. The future live path remains
behind the existing trust root with credential resolution LAST.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Mapping, Optional, Tuple

from agent.auth_differential import (
    AuthorizationDifferentialSpec,
    DifferentialRole,
)
from agent.credential_boundary import (
    CredentialCapabilityStore,
)
from agent.differential_orchestration import (
    DifferentialOrchestrationError,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialOrchestrator,
    SideSubmissionStatus,
)
from agent.differential_execution_readiness import (
    ATTACHMENT_NAMESPACE,
    EvidenceMode,
    SingleSessionPairBudget,
    attach_to_test_parameters,
    compute_differential_fingerprint,
    extract_attachment,
    filter_response_evidence,
    policy_for_request,
    suppressed_exception_text,
    validate_attachment,
)


class DifferentialIntegrationError(DifferentialOrchestrationError):
    """Composition-layer failure (fail-closed; never carries secret material)."""


@dataclass(frozen=True)
class CompositionResult:
    """Result of composing one validated differential spec into the façade."""

    differential_pair_id: str
    parent_test_case_id: str
    attached_test_parameters_baseline: dict
    attached_test_parameters_variant: dict
    fingerprint_baseline: str
    fingerprint_variant: str
    evidence_mode_if_credential_carrying: EvidenceMode


class DifferentialComposition:
    """Single offline composition unit: 18.1A/18.1B model + 18.2 credential
    binding + 18.3 orchestration + 18.4 readiness, wired together once.

    The orchestrator operates with the session-guarded budget so every
    register/claim/release flow is additionally protected by the 18.2-style
    single-session, no-replacement, fail-closed guard.
    """

    def __init__(
        self,
        credential_store: Optional[CredentialCapabilityStore] = None,
        max_pairs: int = 1,
    ):
        self._budget = SingleSessionPairBudget(max_pairs=max_pairs)
        self._orchestrator = OfflineDifferentialOrchestrator(
            budget=self._budget,  # duck-typed: full surface parity (18.5A audit)
            credential_binder=None,  # binder constructed per composition below
        )
        self._credential_store = credential_store
        self._compositions: Dict[str, CompositionResult] = {}

    # -- stage 1: attachment (B4) ---------------------------------------------

    def compose(
        self,
        spec: AuthorizationDifferentialSpec,
        test_parameters: Optional[dict] = None,
        matrix=None,
        gate_results: Optional[Mapping[str, bool]] = None,
        gate_reasons: Optional[Mapping[str, str]] = None,
    ) -> CompositionResult:
        """Attach the spec to test parameters (reference-only namespace),
        validate the pair through the orchestrator's gate ledger, and derive
        the dfp-v1 fingerprints + evidence policy. Fail-closed end to end."""
        test_parameters = dict(test_parameters or {})
        pair_id = spec.differential_pair_id

        attached_baseline = attach_to_test_parameters(
            test_parameters, spec, DifferentialRole.BASELINE)
        attached_variant = attach_to_test_parameters(
            test_parameters, spec, DifferentialRole.VARIANT)

        for role, attached in ((DifferentialRole.BASELINE, attached_baseline),
                               (DifferentialRole.VARIANT, attached_variant)):
            ok, reason = validate_attachment(
                extract_attachment(attached), expected_spec=spec)
            if not ok:
                raise DifferentialIntegrationError(
                    f"attachment validation failed ({role.value}): {reason}")

        # Register through the orchestrator under the session guard. The
        # credential binder (metadata-only, never resolves) is installed only
        # when a store was supplied AND a side carries a credential_ref.
        if self._credential_store is not None:
            from agent.differential_orchestration import DifferentialCredentialBinder
            self._orchestrator._binder = DifferentialCredentialBinder(
                self._credential_store)

        with self._budget.session() as guarded:
            pair = self._orchestrator.register_pair(
                spec, matrix=matrix, gate_results=gate_results,
                gate_reasons=gate_reasons)
        if pair.status != DifferentialPairStatus.REGISTERED:
            raise DifferentialIntegrationError(
                f"pair registration failed: {pair.rejected_reason or 'unknown'}")

        any_credential = bool(spec.baseline.credential_ref or spec.variant.credential_ref)
        result = CompositionResult(
            differential_pair_id=pair_id,
            parent_test_case_id=spec.parent_test_case_id,
            attached_test_parameters_baseline=attached_baseline,
            attached_test_parameters_variant=attached_variant,
            fingerprint_baseline=compute_differential_fingerprint(
                spec, DifferentialRole.BASELINE),
            fingerprint_variant=compute_differential_fingerprint(
                spec, DifferentialRole.VARIANT),
            evidence_mode_if_credential_carrying=policy_for_request(any_credential),
        )
        self._compositions[pair_id] = result
        return result

    # -- stage 2: correlated evidence submission (18.3 binding) ----------------

    def submit_side_evidence(
        self,
        evidence: DifferentialSiblingEvidence,
    ) -> Tuple[SideSubmissionStatus, str]:
        """Submit one sibling evidence record through the orchestrator (spec
        binding + budget slot claim + completeness check)."""
        with self._budget.session():
            return self._orchestrator.submit_side_evidence(evidence)

    def compare(self, differential_pair_id: str):
        """Observation-only comparison of a COMPLETE pair."""
        return self._orchestrator.compare(differential_pair_id)

    # -- stage 2.5: B4 attachment emission bridge (offline, additive) ----------

    def emit_attachment_for_test_case(
        self,
        differential_pair_id: str,
        role: DifferentialRole,
        test_case_id: str,
    ) -> dict:
        """B4 emission bridge: produce the namespaced test_parameters entry a
        REAL SecurityTestCase would carry for this validated pair side.

        Safety properties (Phase 18.6 audit):
        - the pair must have been composed through the full gate ledger
          (unknown/uncomposed pair id -> DifferentialIntegrationError), so an
          attachment can only ever reference state that already passed
          18.1A/18.1B validation — the generator-side AI-injection surface is
          structurally empty;
        - the emitted dict contains ONLY differential_pair_id + role
          (reference-only; no URL, principal, credential, expectation, or
          execution data);
        - test_case_id is checked against the composed spec's parent
          (cross-test attachment reuse rejected);
        - the orchestrator's pair must still be REGISTERED or COMPLETE
          (rejected pairs cannot emit).
        This is an OFFLINE emission helper: it constructs the dict; attaching
        it into a production SecurityTestCase remains a future generator-phase
        step.
        """
        composition = self._compositions.get(differential_pair_id)
        if composition is None:
            raise DifferentialIntegrationError(
                "cannot emit attachment for an uncomposed differential pair")
        if composition.parent_test_case_id != test_case_id:
            raise DifferentialIntegrationError(
                "cross-test attachment emission rejected (test_case_id does "
                "not match the composed parent test case)")
        pair = self._orchestrator.pair(differential_pair_id)
        if pair is None or pair.status not in (
                DifferentialPairStatus.REGISTERED, DifferentialPairStatus.COMPLETE):
            raise DifferentialIntegrationError(
                "cannot emit attachment for a pair that is not REGISTERED or "
                "COMPLETE")
        expected_role_ref = (
            composition.attached_test_parameters_baseline if role is DifferentialRole.BASELINE
            else composition.attached_test_parameters_variant)
        return dict(expected_role_ref[ATTACHMENT_NAMESPACE])

    # -- stage 3: response-safety policy application (B1) -----------------------

    def apply_evidence_policy(
        self,
        differential_pair_id: str,
        evidence_lines: List[str],
    ) -> Tuple[List[str], str]:
        """Apply the credential-carrying evidence policy derived at compose()
        time to adapter-shaped evidence lines. Suppression is by channel; no
        regex redaction is relied upon (redaction remains BLOCKED)."""
        composition = self._compositions.get(differential_pair_id)
        if composition is None:
            raise DifferentialIntegrationError(
                "unknown differential pair for evidence policy application")
        if composition.evidence_mode_if_credential_carrying is EvidenceMode.SUPPRESSED_EVIDENCE:
            return filter_response_evidence(
                evidence_lines, EvidenceMode.SUPPRESSED_EVIDENCE)
        return filter_response_evidence(evidence_lines, EvidenceMode.FULL_EVIDENCE)

    # -- introspection ----------------------------------------------------------

    def composition(self, differential_pair_id: str) -> Optional[CompositionResult]:
        return self._compositions.get(differential_pair_id)

    def orchestrator(self) -> OfflineDifferentialOrchestrator:
        return self._orchestrator

    def budget(self) -> SingleSessionPairBudget:
        return self._budget
