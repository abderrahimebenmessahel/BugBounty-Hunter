"""Real independent reproduction of a candidate finding's recipe.

This is deliberately NOT agent.controlled_verification.  That older module is a
simulator.  This module prepares fresh one-request roots and drives the existing
issuance, final-approval, Guardian, manager-gate, frozen-runner and retention
path for every reproduction step.  A result is evidence only when those real
steps executed and the candidate's own deterministic comparator accepts them.

Authority is never invented: the operator supplies distinct approval,
authorization and final-approval references for the second pass.  Original
references and original authorization ids are refused.  No credential value is
accepted or persisted; only the existing opaque reference names are used.

Statuses are SUPPORTED, REFUTED, INCONCLUSIVE and BLOCKED.  SUPPORTED means the
candidate's own observation was independently reproduced.  It is not, by itself,
a bounty-grade vulnerability verdict.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

from agent.campaign_preparation import (
    PreparationRefusal, IssuanceRefusal, execute_authorized_operation,
    execution_approval_valid, issue_operation, prepare_campaign,
    record_execution_approval)
from agent.credential_boundary import (
    CredentialBoundaryError, validate_opaque_credential_reference)
from agent.response_observation import load_response_observations
from agent.secret_redaction import redact_secrets

REQUEST_SCHEMA = "bbh-independent-reproduction-request-v1"
OUTCOME_SCHEMA = "bbh-independent-reproduction-outcome-v1"
SUPPORTED = "SUPPORTED"
REFUTED = "REFUTED"
INCONCLUSIVE = "INCONCLUSIVE"
BLOCKED = "BLOCKED"
OUTCOMES = frozenset({SUPPORTED, REFUTED, INCONCLUSIVE, BLOCKED})


def _digest(value: str, length: int = 20) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def _canonical(value: Any) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False)


def recipe_digest(candidate: Mapping[str, Any]) -> str:
    """Bind a reproduction request to the exact evidence and recipe."""
    material = {
        "finding_id": str(candidate.get("finding_id", "")),
        "program_id": str(candidate.get("program_id", "")),
        "evidence": candidate.get("evidence") or [],
        "comparison": candidate.get("comparison") or {},
        "reproduction": candidate.get("reproduction") or {},
    }
    return _digest(_canonical(material), 64)


def _utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def verification_request_for_candidate(
        *, campaign_id: str, candidate: Mapping[str, Any],
        original_references: Optional[Mapping[str, Sequence[str]]] = None,
        attempt_nonce: str = "", attempt: int = 1,
        original_reference_provenance_complete: Optional[bool] = None
        ) -> Dict[str, Any]:
    """Create intent only.  No authority or execution is created here."""
    finding_id = str(candidate.get("finding_id", ""))
    digest = recipe_digest(candidate)
    attempt = max(1, int(attempt))
    identity = "%s|%s|attempt-%d|%s" % (
        campaign_id, finding_id, attempt, attempt_nonce)
    request_id = "ver-" + _digest(identity, 20)
    from agent.campaign_preparation import _operator_reference
    references = {
        name: sorted({_operator_reference(item, name)
                      for item in values if str(item)})
        for name, values in (original_references or {}).items()}
    return {
        "schema_version": REQUEST_SCHEMA,
        "verification_request_id": request_id,
        "attempt": attempt,
        "campaign_id": str(campaign_id),
        "program_id": str(candidate.get("program_id", "")),
        "finding_id": finding_id,
        "recipe_digest": digest,
        "status": "pending_operator",
        "created_utc": _utc_now(),
        "candidate": dict(candidate),
        "original_authorization_ids": sorted({
            str(a) for a in candidate.get("authorizations_used") or ()
            if str(a)}),
        "original_references": references,
        "original_reference_provenance_complete": (
            original_reference_provenance_complete
            if original_reference_provenance_complete is not None
            else all(references.get(name)
                     for name in ("approval_reference",
                                  "authorization_reference",
                                  "final_approval_reference"))),
    }


def _blocked(request: Mapping[str, Any], reason: str, *,
             steps: Optional[Sequence[Mapping[str, Any]]] = None,
             current_epoch: Optional[int] = None,
             requests_executed: int = 0) -> Dict[str, Any]:
    return _outcome(request, BLOCKED, reason=reason, steps=steps or (),
                    current_epoch=current_epoch,
                    requests_executed=requests_executed)


def _outcome(request: Mapping[str, Any], status: str, *, reason: str = "",
             steps: Sequence[Mapping[str, Any]], current_epoch: Optional[int],
             requests_executed: int) -> Dict[str, Any]:
    if status not in OUTCOMES:
        raise ValueError("unknown reproduction outcome")
    epoch = int(current_epoch if current_epoch is not None else time.time())
    step_payload = [dict(step) for step in steps]
    outcome_id = "vout-" + _digest(_canonical({
        "request": request.get("verification_request_id", ""),
        "recipe": request.get("recipe_digest", ""),
        "status": status,
        "steps": step_payload,
        "epoch": epoch,
    }), 24)
    return {
        "schema_version": OUTCOME_SCHEMA,
        "outcome_id": outcome_id,
        "verification_request_id": str(
            request.get("verification_request_id", "")),
        "campaign_id": str(request.get("campaign_id", "")),
        "program_id": str(request.get("program_id", "")),
        "finding_id": str(request.get("finding_id", "")),
        "recipe_digest": str(request.get("recipe_digest", "")),
        "status": status,
        "reason": redact_secrets(str(reason))[:500],
        "comparator": dict((request.get("candidate") or {}).get(
            "comparison") or {}),
        "original_authorization_ids": sorted({
            str(a) for a in request.get("original_authorization_ids") or ()
            if str(a)}),
        "reproduction_authorization_ids": sorted({
            str(step.get("auth_id", "")) for step in step_payload
            if str(step.get("auth_id", ""))}),
        "requests_executed": int(requests_executed),
        "steps": step_payload,
        "created_epoch": epoch,
        "created_utc": _utc_now(),
        "independent_execution": bool(requests_executed > 0),
        "notes": ("SUPPORTED means the candidate's normalized observation was "
                  "independently reproduced; it is not a vulnerability verdict"),
    }


def _steps_for(candidate: Mapping[str, Any]) -> List[Dict[str, Any]]:
    steps: List[Dict[str, Any]] = []
    for group in (candidate.get("reproduction", {}) or {}).get("steps") or ():
        asset = str(group.get("asset", ""))
        for request in group.get("requests") or ():
            step = dict(request)
            step["asset"] = str(step.get("asset", "") or asset)
            steps.append(step)
    return steps


def _response_for(outcome: Mapping[str, Any], root: Path) -> Dict[str, Any]:
    response = outcome.get("response_observation") or {}
    if not response:
        discovered = outcome.get("discovered_parameters") or {}
        if isinstance(discovered, Mapping):
            response = discovered.get("response_observation") or {}
    if not response:
        records = load_response_observations(root)
        response = records[-1] if records else {}
    if hasattr(response, "to_dict"):
        response = response.to_dict()
    if not isinstance(response, Mapping):
        return {}
    # Allowlisted derived facts only: no body preview or credential material.
    return {
        "target_url": str(response.get("target_url", "")),
        "authorization_id": str(response.get("authorization_id", "")),
        "status_code": int(response.get("status_code", 0) or 0),
        "body_digest": str(response.get("body_digest", "")),
        "normalized_body_digest": str(
            response.get("normalized_body_digest", "")),
        "body_length": int(response.get("body_length", 0) or 0),
        "observation_digest": str(response.get("observation_digest", "")),
    }


def _normalized_comparison_refusal(candidate: Mapping[str, Any]) -> str:
    """Why a legacy or malformed principal comparator cannot establish support."""
    comparison = candidate.get("comparison") or {}
    fields = {str(field) for field in comparison.get("fields") or ()}
    if "normalized_body_digest" not in fields:
        return ("the comparison is legacy or malformed: it does not require a "
                "normalized body content delta")
    evidence = candidate.get("evidence") or ()
    normalized = [str(item.get("normalized_body_digest", "") or "").strip()
                  for item in evidence]
    if any(not value for value in normalized):
        return ("original normalized evidence is missing; raw digests cannot "
                "establish an independent normalized comparison")
    if len(set(normalized)) < 2:
        return ("the original normalized body content has no differential; "
                "status, raw digest, or body length differences are insufficient")
    return ""


def _compare(candidate: Mapping[str, Any], request: Mapping[str, Any],
             steps: Sequence[Mapping[str, Any]],
             current_epoch: Optional[int], requests_executed: int) -> Dict[str, Any]:
    comparison = candidate.get("comparison") or {}
    fields = [str(field) for field in comparison.get("fields") or ()]
    comparison_refusal = _normalized_comparison_refusal(candidate)
    if comparison_refusal:
        return _outcome(request, BLOCKED, reason=comparison_refusal,
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    if any(int(step["response"].get("status_code", 0) or 0) in (401, 403)
           for step in steps):
        return _outcome(request, INCONCLUSIVE,
                        reason="a reproduction response was denied; denial is "
                               "not proof of either support or refutation",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    if any(int(step["response"].get("status_code", 0) or 0) == 0 or
           int(step["response"].get("status_code", 0) or 0) >= 400
           for step in steps):
        return _outcome(request, INCONCLUSIVE,
                        reason="a transport, rate-limit or HTTP error response "
                               "is not comparable application evidence",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    if any(not step["response"].get("body_digest")
           for step in steps):
        return _outcome(request, INCONCLUSIVE,
                        reason="a reproduction step retained no comparable "
                               "body digest",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    if any(not step["response"].get("normalized_body_digest")
           for step in steps):
        return _outcome(request, INCONCLUSIVE,
                        reason="a reproduction step lacks normalized evidence; "
                               "a raw digest is not a normalization substitute",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    field_values = {
        "response_status": [step["response"]["status_code"] for step in steps],
        "normalized_body_digest": [
            step["response"]["normalized_body_digest"] for step in steps],
        "body_length": [step["response"]["body_length"] for step in steps],
    }
    differences = [len({str(value) for value in field_values[field]}) > 1
                   for field in fields]
    normalized_delta = len({
        str(value) for value in field_values["normalized_body_digest"]}) > 1
    if differences and all(differences) and normalized_delta:
        return _outcome(request, SUPPORTED,
                        reason="every field that established the original "
                               "normalized differential differed again under "
                               "the independent authorization context",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    if differences and not any(differences):
        return _outcome(request, REFUTED,
                        reason="every field that established the original "
                               "normalized differential was identical on "
                               "independent reproduction",
                        steps=steps, current_epoch=current_epoch,
                        requests_executed=requests_executed)
    return _outcome(request, INCONCLUSIVE,
                    reason="only part of the original normalized differential "
                           "was reproduced",
                    steps=steps, current_epoch=current_epoch,
                    requests_executed=requests_executed)


def execute_candidate_reproduction(
        *, request: Mapping[str, Any], data_dir: Path,
        program: Mapping[str, Any], scope_evidence: Any,
        approval_reference: str, authorization_reference: str,
        final_approval_reference: str,
        current_epoch: Optional[int] = None,
        credential_store_dir: Optional[Path] = None,
        guardian_verdict_observer: Any = None) -> Dict[str, Any]:
    """Execute one approved independent reproduction attempt.

    Every recipe request gets a fresh root and a one-request budget.  Any
    precondition failure returns BLOCKED before any target request is made.
    """
    data_dir = Path(data_dir)
    candidate = dict(request.get("candidate") or {})
    epoch = int(current_epoch if current_epoch is not None else time.time())
    approval = str(approval_reference or "").strip()
    authorization = str(authorization_reference or "").strip()
    final = str(final_approval_reference or "").strip()
    original = request.get("original_references") or {}
    supplied = {"approval_reference": approval,
                "authorization_reference": authorization,
                "final_approval_reference": final}
    if not all(supplied.values()):
        return _blocked(request, "all three operator references are required",
                        current_epoch=epoch)
    required_original = {"approval_reference", "authorization_reference",
                         "final_approval_reference"}
    if request.get("original_reference_provenance_complete") is False or any(
            name not in original or not original[name]
            for name in required_original):
        return _blocked(request,
                        "original-reference provenance is incomplete; "
                        "independence cannot be established",
                        current_epoch=epoch)
    original_union = {
        str(value) for values in original.values() for value in values
        if str(value)}
    supplied_values = list(supplied.values())
    if len(set(supplied_values)) != len(supplied_values):
        return _blocked(request,
                        "approval, authorization and final-approval references "
                        "must be pairwise distinct",
                        current_epoch=epoch)
    reused = sorted(set(supplied_values) & original_union)
    if reused:
        return _blocked(request,
                        "a supplied reference was already used by an original "
                        "operation in some role; cross-role reuse is not an "
                        "independent context",
                        current_epoch=epoch)
    comparison = candidate.get("comparison") or {}
    if comparison.get("type") != "principal_differential_v1":
        return _blocked(request,
                        str(comparison.get("reason", "")
                            or "no deterministic comparator is available",
                        ), current_epoch=epoch)
    comparison_refusal = _normalized_comparison_refusal(candidate)
    if comparison_refusal:
        return _blocked(request, comparison_refusal, current_epoch=epoch)
    steps = _steps_for(candidate)
    if len(steps) < 2:
        return _blocked(request, "the recipe has fewer than two executable "
                                 "requests", current_epoch=epoch)
    if any(str(step.get("method", "GET")).upper() != "GET" for step in steps):
        return _blocked(request, "the existing reproduction transport is "
                                 "GET-only", current_epoch=epoch)
    credential_references = {str(step.get("credential_reference", "") or "")
                             for step in steps}
    if len(credential_references) < 2:
        return _blocked(request, "a principal differential requires distinct "
                                 "credential references on both sides",
                        current_epoch=epoch)
    try:
        for reference in credential_references:
            if reference:
                validate_opaque_credential_reference(reference)
    except CredentialBoundaryError:
        return _blocked(request, "a recipe credential reference is not an "
                                 "approved opaque identifier",
                        current_epoch=epoch)

    executed: List[Dict[str, Any]] = []
    requests_executed = 0
    try:
        for index, step in enumerate(steps):
            capability = str(step.get("capability_id", ""))
            expected_url = str(step.get("target_url", ""))
            if capability != str(comparison.get("capability_id", "")) or \
                    expected_url != str(comparison.get("target_url", "")):
                return _blocked(request,
                                "a recipe step does not match the comparator's "
                                "exact target and capability",
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            reference = str(step.get("credential_reference", "") or "")
            inputs = dict(step.get("target_inputs") or {})
            prepared = prepare_campaign(
                data_dir=data_dir, program=program,
                program_path=data_dir / "programs" /
                ("%s.json" % request.get("program_id", "")),
                evidence=scope_evidence, capability_id=capability,
                target_inputs=inputs, max_total_requests=1,
                per_operation_max_requests=1, current_epoch=epoch,
                credential_reference=reference,
                operation_identity=str(request.get(
                    "verification_request_id", "")))
            if prepared.blocked:
                reason = "; ".join(stage.reason for stage in prepared.stages
                                   if stage.status == "blocked")
                return _blocked(request,
                                "reproduction preparation refused: %s" % reason,
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            if prepared.target_url != expected_url:
                return _blocked(request,
                                "prepared target does not match the exact "
                                "recipe URL; no request was made",
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            from agent.autonomous_launch import validate_root_current_scope
            validate_root_current_scope(
                root=Path(prepared.root), program=program,
                evidence=scope_evidence, asset=str(prepared.hostname))
            root = Path(prepared.root)
            if any(Path(existing["root"]) == root for existing in executed):
                return _blocked(request, "a reproduction root was reused",
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            issued = issue_operation(
                root, approval_reference=approval,
                authorization_reference=authorization, issued_epoch=epoch,
                credential_reference=reference)
            auth_id = str(issued.get("auth_id", ""))
            original_ids = set(request.get("original_authorization_ids") or ())
            if auth_id in original_ids:
                return _blocked(request,
                                "the reproduction authorization is not "
                                "independent of the original execution",
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            record_execution_approval(
                root, approval_reference=final)
            valid, reason = execution_approval_valid(root)
            if not valid:
                return _blocked(request,
                                "the reproduction final approval is invalid: "
                                + reason,
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            outcome = execute_authorized_operation(
                root, current_epoch=epoch, credential_reference=reference,
                credential_store_dir=credential_store_dir,
                guardian_verdict_observer=(
                    lambda verdict, capability_id=capability,
                    asset=str(step.get("asset", "") or inputs.get(
                        "hostname", "")):
                    guardian_verdict_observer(
                        verdict, asset=asset, capability_id=capability_id,
                        fingerprint=str(request.get(
                            "verification_request_id", "")))
                    if guardian_verdict_observer is not None else None))
            made = int(outcome.get("requests_made", 0) or 0)
            if not outcome.get("executed") or made <= 0:
                return _blocked(request,
                                "the shared driver refused or did not execute "
                                "a reproduction request: %s"
                                % outcome.get("stop_reason", "no execution"),
                                steps=executed, current_epoch=epoch,
                                requests_executed=requests_executed)
            requests_executed += made
            response = _response_for(outcome, root)
            executed.append({
                "step": index + 1,
                "root": str(root),
                "auth_id": auth_id,
                "capability_id": capability,
                "target_url": expected_url,
                "method": "GET",
                "credential_reference": reference,
                "requests_made": made,
                "response": response,
                "runner_status": str(outcome.get("runner_status", "")),
            })
    except (PreparationRefusal, IssuanceRefusal, OSError, ValueError,
            RuntimeError) as exc:
        return _blocked(request,
                        "reproduction execution was refused: %s" % exc,
                        steps=executed, current_epoch=epoch,
                        requests_executed=requests_executed)
    if len({step["auth_id"] for step in executed}) != len(executed):
        return _blocked(request, "reproduction steps did not retain distinct "
                                 "authorization contexts",
                        steps=executed, current_epoch=epoch,
                        requests_executed=requests_executed)
    return _compare(candidate, request, executed, epoch, requests_executed)


def persist_outcome(data_dir: Path, outcome: Mapping[str, Any]) -> Path:
    """Atomically persist one allowlisted outcome record."""
    root = Path(data_dir) / "independent_reproduction"
    root.mkdir(parents=True, exist_ok=True)
    path = root / ("%s.json" % outcome.get("outcome_id", ""))
    temporary = path.with_name(path.name + ".tmp")
    temporary.write_text(json.dumps(outcome, indent=2, sort_keys=True,
                                    ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)
    return path


def execute_and_persist_candidate_reproduction(**kwargs: Any) -> Dict[str, Any]:
    data_dir = Path(kwargs["data_dir"])
    request = kwargs["request"]
    outcome = execute_candidate_reproduction(**kwargs)
    outcome["record_path"] = str(persist_outcome(data_dir, outcome))
    return outcome
