"""Phase 29.1: Bootstrap Evidence Engine (hunting loop entry point).

Makes the FIRST human-selected, explicitly in-scope target reachable as
an executable bootstrap task through EXISTING mechanisms only:

    human-selected target
        → fail-closed program/scope validation (read-only consult)
        → StrategyTaskTranslator.create_bootstrap_evidence_task()
            (existing deterministic task producer)
        → existing approval / authorization pipeline
        → existing controlled execution
        → existing automatic SOURCE_FACT extraction

HARD BOUNDARIES (all structurally enforced):
- NO second HTTP client. This module performs ZERO network I/O — it
  imports no transport library at all. The only HTTP request ever
  involved is the one the EXISTING HttpGetEvidenceAdapter sends, after
  existing human approval + authorization + ControlledExecutionGate.
- NO second ScopeValidator IMPLEMENTATION. The read-only planning-time
  consult instantiates the EXISTING scope_validator.ScopeValidator with
  ONLY this program's scope (fresh instance per call → cross-program
  safe, no shared mutable state). A consult can only REJECT; it can
  never authorize — the authoritative enforcement remains the existing
  AuthorizationGate + adapter double-validation at authorization and
  execution time.
- NO provenance minting. This module never touches
  PROVENANCE_TOKEN_FACTORY or any transport. The bootstrap task enters
  the workflow as a PROPOSED ResearchTask (enforced by
  ResearchTask.__post_init__) and requires the full existing approval
  pipeline before anything executes.
- NO credentials. No credential parameter, field, or storage exists.
- NO new budget. The bootstrap task executes under the existing
  per-domain rate limiter / ControlledExecutionGate semantics
  ("Maximum one HTTP GET request per approved task" is a translator
  restriction carried on the task itself).
- DETERMINISTIC. Task identity comes from the existing translator's
  deterministic ID (md5 of bootstrap:{program_id}:{target_url});
  repeated planning with the same target is idempotent (task-level
  dedup via the orchestrator's existing _deduplicate_tasks).
"""

from __future__ import annotations

from dataclasses import replace
import hashlib
import json
from typing import Optional
from urllib.parse import urlparse

from agent.strategy_task_translation import StrategyTaskTranslator
from models.program import Program
from models.scope import ScopeMatch, canonicalize_scope_target
from scope_validator import AuthorizationResult, ScopeValidator

__all__ = [
    "BootstrapPlanningError",
    "DEFAULT_BOOTSTRAP_RATIONALE",
    "validate_bootstrap_target",
    "build_bootstrap_task",
]

DEFAULT_BOOTSTRAP_RATIONALE = (
    "Bootstrap evidence collection for parameter discovery")


class BootstrapPlanningError(ValueError):
    """Fail-closed rejection of a bootstrap planning request.

    Raised for: missing/invalid program context, unsupported scheme,
    malformed target URL, embedded credentials in URL, or a target that
    does not positively match the program's loaded scope. Rejection at
    planning time is conservative defense-in-depth; the authoritative
    scope/authorization/provenance enforcement remains the existing
    runtime gates.
    """


def validate_bootstrap_target(program: Program, target_url: str) -> ScopeMatch:
    """Fail-closed pre-flight validation of a human-selected target.

    Returns one immutable ScopeMatch for the supplied target; it is evidence
    of scope coverage, never execution authority or target generation.

    Raises BootstrapPlanningError on any failure. Pure function; zero
    network; read-only scope consult (fresh ScopeValidator instance with
    ONLY this program's scope).
    """
    # --- program context guards ------------------------------------------
    if not isinstance(program, Program):
        raise BootstrapPlanningError(
            f"program must be a Program, got {type(program).__name__}")
    if not program.program_id or not program.program_id.strip():
        raise BootstrapPlanningError("program.program_id is required")
    if program.scope is None:
        raise BootstrapPlanningError(
            f"program {program.program_id} has no loaded scope; "
            "fail-closed: cannot validate a bootstrap target without scope")

    # --- target shape guards ----------------------------------------------
    if not isinstance(target_url, str) or not target_url.strip():
        raise BootstrapPlanningError("target_url must be a non-empty string")
    url = target_url.strip()
    parsed = urlparse(url)
    if parsed.scheme.lower() not in ("http", "https"):
        raise BootstrapPlanningError(
            f"target_url must use http or https scheme, got scheme="
            f"{parsed.scheme!r}")
    if not parsed.netloc:
        raise BootstrapPlanningError(
            "target_url is malformed (no network location)")
    if parsed.username or parsed.password:
        raise BootstrapPlanningError(
            "target_url must not embed credentials (userinfo rejected)")
    hostname = parsed.hostname
    if not hostname:
        raise BootstrapPlanningError(
            "target_url is malformed (no resolvable hostname component)")

    # --- read-only scope consult (existing validator, fresh instance) -----
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    match = validator.match(
        program.program_id,
        url if program.scope.semantics_version >= 2 else hostname,
        require_url=program.scope.semantics_version >= 2,
    )
    if validator.get_scope(program.program_id) is None:
        raise BootstrapPlanningError(
            f"scope for program {program.program_id} could not be loaded "
            "for validation; fail-closed")
    if match is None:
        raise BootstrapPlanningError(
            f"target {hostname!r} is not authorized under program "
            f"{program.program_id} scope; "
            "fail-closed")
    # Legacy matching is preserved, but bootstrap's proof always records the
    # one concrete URL that the operator actually supplied.
    if not match.target_url:
        canonical = canonicalize_scope_target(url, require_url=True)
        snapshot = hashlib.sha256(json.dumps(program.scope.to_dict(), sort_keys=True,
                                              separators=(",", ":")).encode("utf-8")).hexdigest()
        match = replace(match, scope_snapshot_fingerprint=snapshot,
                        hostname=canonical.hostname, target_url=canonical.target_url,
                        scheme=canonical.scheme, path=canonical.path,
                        port=canonical.port)
    return match


def build_bootstrap_task(
    program: Program,
    target_url: str,
    rationale: str = DEFAULT_BOOTSTRAP_RATIONALE,
    translator: Optional[StrategyTaskTranslator] = None,
):
    """Validate the target, then DELEGATE to the existing translator.

    Task construction is entirely the existing
    StrategyTaskTranslator.create_bootstrap_evidence_task behavior:
    deterministic task ID, ResearchTask in PROPOSED status,
    HTTP_GET_EVIDENCE_CHECK category, approval requirements, scope
    constraints, and metadata semantics — nothing is copied or
    reimplemented here.
    """
    validate_bootstrap_target(program, target_url)
    translator = translator or StrategyTaskTranslator()
    return translator.create_bootstrap_evidence_task(
        program=program,
        target_url=target_url,
        rationale=rationale,
    )
