"""Phase 21.3: Operator-Controlled Validation Runner — the minimal, safe
mechanism through which the HUMAN operator supplies the real inputs required
for the first controlled real-target validation, and triggers execution.

Mission compliance (Phase 21.3 §4/§5/§6/§7/§9/§10):
- Credentials NEVER pass through chat, AI, logs, disk, or this runner's
  output. Token values are read interactively via getpass and live only
  inside the HUMAN_SUPPLIED credential lifecycle (BIND → RESOLVE → USE →
  DISPOSE). All console output and the persisted record contain only
  credential_ref values.
- human_approval is an EXPLICIT operator confirmation at runtime (a typed
  exact phrase) — never a constant, never inferred from a phase instruction.
- The authorization reference and the B4 DNS-posture acceptance are typed
  explicit operator confirmations.
- Expectations are operator-confirmed declarations (never status inference).
- The repository identity (owner/repo) is operator-declared (never
  enumerated, probed, or inferred).
- Exactly TWO target requests maximum: the dispatcher's own pair budget
  enforces this structurally; the core adds an independent count guard.
- GET only; allow_redirects=False; no retries (dispatcher semantics).
- dispose_credential_records is invoked after evidence capture.
- The core (execute_validation) is dependency-injectable (transport) so the
  offline test suite proves every fail-closed path without any network; the
  interactive main() supplies the human inputs.

Usage (interactive terminal, project root):
    python run_validation_213.py
"""

from __future__ import annotations

import getpass
import json
import sys
from pathlib import Path
from typing import Callable, Dict, Optional

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agent.auth_differential import (
    AccessBasis,
    AuthenticationState,
    AuthorizationDifferentialSpec,
    AuthorizationOutcome,
    ContentEvidenceClass,
    DifferentialDimensions,
    DifferentialRole,
    DifferentialSide,
    ResourceProvenanceKind,
    ResourceRef,
)
from agent.credential_boundary import (
    CredentialCapability,
    CredentialCapabilityStore,
    CredentialType,
)
from agent.credential_source_production import HumanSuppliedCredentialSource
from agent.differential_assessment import DifferentialVerdictStatus
from agent.differential_orchestration import (
    DifferentialCredentialBinder,
    DifferentialPairStatus,
    DifferentialSiblingEvidence,
    OfflineDifferentialOrchestrator,
)
from agent.differential_target_authorization import (
    ScopeDerivedTargetAuthorization,
    dispose_credential_records,
)
from agent.live_differential_dispatch import (
    ControlledDifferentialDispatcher,
    evaluate_exposure_marker_at_boundary,
)
from agent.workflow_differential_assessment import WorkflowDifferentialAssessor
from agent.vulnerability_hypothesis import VulnerabilityHypothesis
from agent.vulnerability_intelligence import VulnerabilityCategory
from models.program import Program
from scope_validator import AuthorizationResult, ScopeValidator

PROGRAM_ID = "1894"            # persisted program record id (github)
PROGRAM_HANDLE = "github"
HOST = "api.github.com"
APPROVAL_PHRASE = "I APPROVE THE CONTROLLED TWO-REQUEST VALIDATION"
B4_PHRASE = "I ACCEPT THE DNS POSTURE FOR THIS VALIDATION"
MAX_TARGET_REQUESTS = 2        # independent guard on top of the pair budget

_RUNNER_ABORT = 2
_RUNNER_GUARD = 3
_RUNNER_OK = 0


class _Abort(Exception):
    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


# =============================================================================
# Core gated pipeline (dependency-injectable; offline-testable)
# =============================================================================

def execute_validation(inputs: Dict, transport: Optional[Callable] = None) -> Dict:
    """Run the fully-gated two-request controlled validation.

    inputs (ALL operator-supplied, never fabricated):
      owner, repo, authorization_reference, human_approval (bool),
      expectation_baseline ("allow"), expectation_variant ("deny"),
      exposure_marker (Optional[str]), b4_accepted (bool),
      principal_a, principal_b, token_a, token_b, final_execute (bool)

    Returns a SAFE record dict (no secrets) with keys: status, ledger,
    witness/requests, assessment, disposal.
    """
    record: Dict = {"status": "aborted"}

    # ---- load program scope ---------------------------------------------------
    record_path = Path(f"data/validation-p21/programs/{PROGRAM_ID}.json")
    if not record_path.exists():
        raise _Abort(f"program record missing: {record_path}")
    program = Program.from_dict(json.loads(record_path.read_text(encoding="utf-8")))
    if program.scope is None:
        raise _Abort("program scope missing")
    scope_validator = ScopeValidator()
    scope_validator.load_scope(program.scope)
    if scope_validator.validate(PROGRAM_ID, HOST) is not AuthorizationResult.AUTHORIZED:
        raise _Abort(f"{HOST} not authorized under loaded scope")

    owner = str(inputs.get("owner", "")).strip()
    repo = str(inputs.get("repo", "")).strip()
    if not owner or not repo or "/" in owner or "/" in repo:
        raise _Abort("invalid owner/repo declaration")
    resource_url = f"https://api.github.com/repos/{owner}/{repo}"

    auth_ref = str(inputs.get("authorization_reference", "")).strip()
    if not auth_ref or auth_ref == "P21-HUMAN-AUTHORIZATION-PENDING":
        raise _Abort("a real authorization reference is required")
    if inputs.get("human_approval") is not True:
        raise _Abort("human approval not given (fail-closed)")
    if str(inputs.get("expectation_baseline")) != "allow" or \
            str(inputs.get("expectation_variant")) != "deny":
        raise _Abort("declared expectations must be confirmed as allow/deny")
    if inputs.get("b4_accepted") is not True:
        raise _Abort("B4 DNS posture not accepted (fail-closed)")

    marker = inputs.get("exposure_marker") or None

    principal_a = str(inputs.get("principal_a", "")).strip()
    principal_b = str(inputs.get("principal_b", "")).strip()
    if not principal_a or not principal_b or principal_a == principal_b:
        raise _Abort("two distinct owned principals are required")
    if principal_a.strip().lower() == "unauthenticated":
        raise _Abort("invalid principal")
    token_a = inputs.get("token_a")
    token_b = inputs.get("token_b")
    if not token_a or not token_b:
        raise _Abort("both tokens required")

    # ---- pair construction (identical dimensions; only auth differs) ----------
    tc_id = f"p213-{PROGRAM_HANDLE}-diff-0001"
    resource_ref = ResourceRef(
        program_id=PROGRAM_ID, url=resource_url,
        provenance_kind=ResourceProvenanceKind.HUMAN_BASELINE_DECLARATION,
        provenance_ref=f"p213-operator-declaration:{owner}/{repo}")
    dims = DifferentialDimensions(
        program_id=PROGRAM_ID, operation_category="http_get_evidence_check",
        test_profile="authorization_differential", method="GET",
        url=resource_url, resource_ref=resource_ref)
    cred_a = f"p213-cred-ref-{principal_a[:24]}"
    cred_b = f"p213-cred-ref-{principal_b[:24]}"
    spec = AuthorizationDifferentialSpec(
        parent_test_case_id=tc_id, dimensions=dims,
        baseline=DifferentialSide(
            role=DifferentialRole.BASELINE,
            auth_state=AuthenticationState.AUTHENTICATED,
            principal_ref=principal_a, credential_ref=cred_a),
        variant=DifferentialSide(
            role=DifferentialRole.VARIANT,
            auth_state=AuthenticationState.AUTHENTICATED,
            principal_ref=principal_b, credential_ref=cred_b))

    store = CredentialCapabilityStore()
    store.bind(CredentialCapability(
        credential_ref=cred_a, program_id=PROGRAM_ID, test_case_id=tc_id,
        principal_ref=principal_a, credential_type=CredentialType.BEARER_TOKEN))
    store.bind(CredentialCapability(
        credential_ref=cred_b, program_id=PROGRAM_ID, test_case_id=tc_id,
        principal_ref=principal_b, credential_type=CredentialType.BEARER_TOKEN))

    orchestrator = OfflineDifferentialOrchestrator(
        credential_binder=DifferentialCredentialBinder(store))
    pair = orchestrator.register_pair(spec, gate_results={
        "human_approval": True,          # attested by the exact-phrase approval
        "scope_validation": True,
        "execution_trust": True,
    })
    if pair.status is not DifferentialPairStatus.REGISTERED:
        raise _Abort(f"pair registration failed: {pair.rejected_reason}")
    pair_id = pair.differential_pair_id

    # ---- target authorization (the ONLY bridge) -------------------------------
    bridge = ScopeDerivedTargetAuthorization(
        scope_validator, enable_real_targets=True,
        authorization_reference=auth_ref)
    target = bridge.authorize_spec_target(spec)
    if target.host != HOST:
        raise _Abort("derived host mismatch")
    dispatcher = bridge.build_scoped_dispatcher(target, store, max_pairs=1,
                                                transport=transport)
    dispatcher.install_source(HumanSuppliedCredentialSource(
        {cred_a: token_a, cred_b: token_b}))

    ledger = {
        "program_id": PROGRAM_ID, "program_handle": PROGRAM_HANDLE,
        "asset": HOST, "resource_reference": resource_url,
        "differential_pair_id": pair_id, "test_case_id": tc_id,
        "roles": ["baseline", "variant"],
        "principal_refs": [principal_a, principal_b],
        "credential_refs": [cred_a, cred_b],
        "operation_category": "http_get_evidence_check", "method": "GET",
        "declared_expectation": {"baseline": "allow", "variant": "deny"},
        "authorization_reference": auth_ref, "human_approval": True,
        "b4_accepted": True, "exposure_marker_declared": bool(marker),
        "max_target_requests": MAX_TARGET_REQUESTS,
    }

    if inputs.get("final_execute") is not True:
        dispose_credential_records(store, [cred_a, cred_b])
        record.update({"status": "aborted_at_final_confirmation",
                       "ledger": ledger})
        return record

    # ---- EXECUTION: exactly one GET per side -----------------------------------
    from agent.credential_resolution import (
        ExecutionCredentialContext, GateCertification)
    cert = GateCertification(
        human_approval=True, scope_validation=True, differential_validation=True,
        authorization_expectation=True, execution_trust=True,
        pair_budget_slot=True, credential_binding=True)

    def ctx(cred, principal, role):
        return ExecutionCredentialContext(
            program_id=PROGRAM_ID, test_case_id=tc_id,
            principal_ref=principal, credential_ref=cred,
            operation_category="http_get_evidence_check",
            resource_url=resource_url, differential_pair_id=pair_id,
            role=role).certify_gates(cert)

    witness = dispatcher.execute_pair(
        ctx(cred_a, principal_a, "baseline"),
        ctx(cred_b, principal_b, "variant"),
        cert,
        expected_outcomes={"baseline": AuthorizationOutcome.ALLOW,
                           "variant": AuthorizationOutcome.DENY})

    if len(witness.requests) > MAX_TARGET_REQUESTS:
        dispose_credential_records(store, [cred_a, cred_b])
        raise _Abort("request-count guard exceeded")

    # containment scan BEFORE disposal (tokens still in local scope)
    witness_blob = json.dumps(witness.to_safe_dict())
    if token_a in witness_blob or token_b in witness_blob:
        dispose_credential_records(store, [cred_a, cred_b])
        raise _Abort("credential material detected outside the boundary (STOP)")

    # ---- STEP 17: credential disposal ------------------------------------------
    dispose_credential_records(store, [cred_a, cred_b])
    disposal_ok = (store.status_of(cred_a) is None
                   and store.status_of(cred_b) is None)

    # ---- Phase 19.4 marker evaluation AT the sanitized boundary -----------------
    baseline_req = witness.requests[0]
    variant_req = witness.requests[1]
    marker_match = evaluate_exposure_marker_at_boundary(
        marker, variant_req.evidence_lines, DifferentialRole.VARIANT,
        "http_get_evidence_check")

    # ---- evidence correlation through the Phase 18.3 orchestrator ---------------
    baseline_ev = DifferentialSiblingEvidence(
        differential_pair_id=pair_id, role=DifferentialRole.BASELINE,
        test_case_id=tc_id, program_id=PROGRAM_ID,
        operation_category="http_get_evidence_check", result_status="completed",
        principal_ref=principal_a, resource_url=resource_url,
        observed_outcome=baseline_req.outcome)
    variant_ev = DifferentialSiblingEvidence(
        differential_pair_id=pair_id, role=DifferentialRole.VARIANT,
        test_case_id=tc_id, program_id=PROGRAM_ID,
        operation_category="http_get_evidence_check", result_status="completed",
        principal_ref=principal_b, resource_url=resource_url,
        observed_outcome=variant_req.outcome,
        observed_content=(ContentEvidenceClass.RESOURCE_EXPOSURE_MARKER_MATCH
                          if marker_match else ContentEvidenceClass.NO_CONTENT_EVIDENCE))
    orchestrator.submit_side_evidence(baseline_ev)
    orchestrator.submit_side_evidence(variant_ev)
    final_pair = orchestrator.pair(pair_id)

    # ---- STEP 18: deterministic assessment (Phase 19.3 adapter) ------------------
    hypothesis = VulnerabilityHypothesis(
        hypothesis_id=f"p213-hyp-{pair_id[:12]}", program_id=PROGRAM_ID,
        category=VulnerabilityCategory.IDOR,
        title="P21.3 controlled differential", description="pipeline validation")
    assessor = WorkflowDifferentialAssessor()
    result, assessment = assessor.process_pair(
        final_pair, hypothesis,
        declared_basis=AccessBasis.OWNER,
        exposure_marker=marker,
        declared_variant_test_case_id=tc_id,
        declared_expected_outcome=AuthorizationOutcome.DENY)

    requests_safe = [
        {"role": r.role, "method": r.method, "host": r.host, "path": r.path,
         "status": r.status, "outcome": r.outcome.value,
         "evidence_lines": list(r.evidence_lines),
         "error_category": r.error_category}
        for r in witness.requests]

    record.update({
        "status": "completed",
        "ledger": ledger,
        "requests": requests_safe,
        "budget_state": witness.budget_state,
        "credential_disposal_ok": disposal_ok,
        "ai_calls": witness.ai_calls,
        "external_network_contacted": witness.external_network_contacted,
        "marker_match_observed": marker_match,
        "assessment_produced": bool(result.produced),
        "assessment_status": (assessment.status.value
                              if assessment is not None else result.status),
        "assessment_id": (assessment.assessment_id
                          if assessment is not None else ""),
        "requires_human_review": (assessment.requires_human_review
                                  if assessment is not None else True),
        "assessment_rationale": (assessment.rationale
                                 if assessment is not None else result.reason),
    })
    return record


# =============================================================================
# Interactive operator input (never AI; never chat-pasted credentials)
# =============================================================================

def _confirm(prompt: str, expected: str) -> bool:
    try:
        answer = input(f"\n{prompt}\n> ")
    except EOFError:
        return False
    return answer.strip() == expected


def collect_inputs() -> Dict:
    print("=" * 70)
    print("PHASE 21.3 — CONTROLLED TWO-REQUEST VALIDATION RUNNER")
    print("Program: GitHub Security Bug Bounty | Asset: api.github.com")
    print("Max target requests: 2 (GET only, no redirects, no retries)")
    print("=" * 70)

    print("\nSTEP 3 — resource declaration (operator-owned private repository)")
    owner = input("Repository OWNER (your account A username): ").strip()
    repo = input("Repository NAME (private repo owned by A): ").strip()

    auth_ref = input("\nSTEP 5 — authorization reference: ").strip()

    human_approval = _confirm(
        f"STEP 6 — type exactly to approve:\n  {APPROVAL_PHRASE}", APPROVAL_PHRASE)

    print("\nSTEP 7 — declared expectations (confirm the declared frame):")
    exp_base = "allow" if _confirm(
        "BASELINE (A reads A's repo) expected ALLOW — type 'CONFIRM'", "CONFIRM") else ""
    exp_var = "deny" if _confirm(
        "VARIANT (B reads A's repo) expected DENY — type 'CONFIRM'", "CONFIRM") else ""

    marker = input(
        "\nSTEP 8 — optional exposure marker (Enter to skip; ceiling=POTENTIAL): "
    ).strip()

    print("\nSTEP 9 — DNS posture: hostname-based scope validation; TLS verified;"
          "\n  no IP pinning; vendor-controlled DNS; redirects disabled.")
    b4 = _confirm(f"Type exactly to accept:\n  {B4_PHRASE}", B4_PHRASE)

    print("\nSTEP 4 — operator principals (both accounts must be YOURS)")
    principal_a = input("Account A principal_ref (e.g. your GitHub username A): ").strip()
    principal_b = input("Account B principal_ref (e.g. your GitHub username B): ").strip()
    token_a = getpass.getpass("TOKEN A (input hidden): ")
    token_b = getpass.getpass("TOKEN B (input hidden): ")

    return {
        "owner": owner, "repo": repo,
        "authorization_reference": auth_ref,
        "human_approval": human_approval,
        "expectation_baseline": exp_base, "expectation_variant": exp_var,
        "exposure_marker": marker, "b4_accepted": b4,
        "principal_a": principal_a, "principal_b": principal_b,
        "token_a": token_a, "token_b": token_b,
        "final_execute": True,
    }


def main() -> int:
    try:
        inputs = collect_inputs()
    except (EOFError, KeyboardInterrupt):
        print("\n[ABORT] input stream closed (fail-closed)")
        return _RUNNER_ABORT
    try:
        record = execute_validation(inputs)
    except _Abort as abort:
        print(f"\n[ABORT] {abort.reason}")
        return _RUNNER_ABORT

    print("\nFINAL PREFLIGHT/EXECUTION RECORD (safe metadata only):")
    print(json.dumps(record, indent=1)[:4000])
    out_path = Path("data/validation-p21/p213_execution_record.json")
    out_path.write_text(json.dumps(record, indent=1), encoding="utf-8")
    print(f"\nsafe execution record: {out_path}")
    print("DONE. The assessment requires human review. No submission was made.")
    return _RUNNER_OK


if __name__ == "__main__":
    raise SystemExit(main())
