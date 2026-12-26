"""The autonomous campaign launch service: planner + scheduler + the engine.

One entry point for the normal operator workflow:

    choose a program, choose a campaign mode, launch.

Everything the platform owns -- asset enumeration, capability selection,
budgets, the adaptive loop, evidence accumulation, campaign-wide chaining,
the final report -- comes from ``agent.campaign_planner`` and
``agent.campaign_scheduler``.  Everything that touches the authorization
boundary comes from the **existing** engine, unchanged:

* ``prepare_campaign`` (the campaign preparation service) assembles the
  exact operation, its dossier and its fresh root -- offline;
* the operator supplies the two out-of-band references through the existing
  issuance seam, and their final approval is bound to the exact operation
  fingerprint through ``record_execution_approval``;
* ``execute_authorized_operation`` drives the one authorized request
  through the sixteen gates and the frozen Phase 31 runner.

This service adds no gate and mints no authority: the collaborator it hands
the scheduler can *refuse* at every step, and its execution path is the
same caller-side driver the Campaign Studio uses.
"""

from __future__ import annotations

import hashlib
import json
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.campaign_planner import (
    CAMPAIGN_MODES, CampaignMode, build_campaign_plan, mode_policy)
from agent.campaign_preparation import (
    PreparationRefusal, ScopeEvidence, capability_option,
    evaluate_assets, execute_authorized_operation, handle_for_program,
    load_program_record, prepare_campaign)
from agent.campaign_scheduler import (
    AuthorizationMissing, CampaignScheduler, OperatorInputRequired,
    PreparationOutcome, SchedulerCollaborators, StepResult,
    operation_fingerprint)
from agent.authorized_operation_capabilities import CAPABILITY_INDEX

LAUNCH_SCHEMA_VERSION = "bbh-autonomous-launch-v1"

#: How many entries each large collection contributes to the LIVE view.
#:
#: The live view is what the Operator Console renders on every refresh, and
#: the durable record is not a view: ``camp-comprehensive-e02551cca4b5``
#: carries 22,569 candidate edges (21.4 MB) beside a 53 MB ``report.json``,
#: so returning the whole record made one console view cost ~162 MB of decode
#: for a dashboard that shows a handful of counts.  The TRUE totals are
#: always reported alongside (see ``campaign_state``), so a bounded view never
#: turns a count into a cap.
#:
#: The operator's actionable queues (input requests, approvals) are NEVER
#: truncated: a cap that hid a pending approval would silently stop the
#: campaign's own progress.
LIVE_VIEW_LIMIT = 64

#: Collections whose entries the live view caps at ``LIVE_VIEW_LIMIT``.
BOUNDED_VIEW_COLLECTIONS = (
    "coverage", "observations", "hypotheses", "chains",
    "candidate_relationships", "follow_up_proposals",
    "unresolved_transitions")


def _discovery_artifact_agrees(record_path: Any, parameters: List[Any],
                               count: int) -> bool:
    """Do the returned parameters match the artifact they came from?

    The discovery artifact on disk is the record of record; the returned
    list is a convenience for consumers that do not want to re-read it.  When
    the two disagree, the caller records the disagreement explicitly rather
    than picking one silently -- a campaign may never present a count it
    cannot substantiate from the artifact it names.
    """
    if not record_path or not isinstance(record_path, str):
        return False
    try:
        payload = json.loads(Path(record_path).read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return False
    on_disk = list(payload.get("parameters") or [])
    if len(on_disk) != len(parameters):
        return False
    for left, right in zip(on_disk, parameters):
        if dict(left) != dict(right):
            return False
    return len(on_disk) == count or count == 0


def _retention_status_of(retention: Any) -> str:
    """The retention result's status word, through both shapes.

    The execution outcome carries the retention SERIALIZED
    (``retention.to_dict()`` — a plain dict whose ``status`` is the
    string value), while some call sites hold the live object whose
    ``status`` is the enum.  Reading only one shape is the defect that
    classified every retained observation as inconclusive at run time.
    """
    if isinstance(retention, Mapping):
        return str(retention.get("status", "") or "")
    if retention is None:
        return ""
    status = getattr(retention, "status", None)
    if status is None:
        return ""
    return str(getattr(status, "value", status) or "")


class LaunchRefusal(RuntimeError):
    """The launch could not start; the reason names what is missing."""


ISSUANCE_REFERENCES_SCHEMA = "bbh-issuance-references-v1"


def _references_path(data_dir: Path, campaign_id: str) -> Path:
    return Path(data_dir) / "autonomous_campaigns" / campaign_id / \
        "issuance_references.json"


def record_issuance_references(*, data_dir: Path, campaign_id: str,
                               fingerprint: str,
                               references: Mapping[str, Any]) -> Dict[str, Any]:
    """Record the operator's references for ONE exact approved operation.

    The operator's issuance is the source of authority; this is a durable
    echo of it, written by the issuance path itself so the campaign's
    automatic refresh can rest on the same authority the operator already
    granted.  The entry is bound to the operation fingerprint and to the
    operation identity the issuance named, and a refresh is only ever
    attempted for a root whose prepared identity matches -- a recorded
    reference never covers a different operation.

    Returns the recorded entry (or the existing one when the fingerprint
    was already recorded, so re-issuance never overwrites the operator's
    original record).
    """
    if not campaign_id or not fingerprint:
        return {}
    path = _references_path(data_dir, campaign_id)
    store: Dict[str, Any] = {}
    try:
        store = json.loads(path.read_text(encoding="utf-8"))
        if not isinstance(store, dict):
            store = {}
    except (OSError, ValueError):
        store = {}
    recorded = dict(store.get("references") or {})
    entry = dict(references or {})
    entry["recorded_epoch"] = int(time.time())
    previous = recorded.get(fingerprint)
    if previous is None:
        recorded[fingerprint] = entry
        store = {"schema_version": ISSUANCE_REFERENCES_SCHEMA,
                 "campaign_id": campaign_id,
                 "references": recorded}
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(store, indent=2, sort_keys=True),
                        encoding="utf-8")
        return entry
    return dict(previous)


def issuance_references_for(*, data_dir: Path, campaign_id: str,
                            fingerprint: str) -> Optional[Dict[str, Any]]:
    """The operator's recorded references for one exact operation, or None."""
    if not campaign_id or not fingerprint:
        return None
    try:
        store = json.loads(_references_path(data_dir, campaign_id)
                           .read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    if not isinstance(store, dict):
        return None
    entry = dict((store.get("references") or {}).get(fingerprint) or {})
    return entry or None


def research_provider_for(data_dir: Path,
                          plan: Optional[Mapping[str, Any]] = None
                          ) -> Any:
    """The campaign's model provider, or None.

    The gate is doubly deterministic: the PLAN must have been launched
    with model assist, AND the operator's settings must enable model
    assist.  The provider is a detected local model only (never a remote
    one without explicit configuration); anything unavailable reads as
    None, and the campaign runs its deterministic path untouched.
    """
    if plan is not None and not bool(plan.get("model_assist")):
        return None
    try:
        from bugbounty.cli.utils import load_settings
        settings = load_settings()
    except Exception:  # noqa: BLE001 - no config is a no-model run
        return None
    research = (getattr(settings, "extra", None) or {}).get("research") or {}
    if not research.get("model_assist_enabled"):
        return None
    try:
        from agent.model_providers import OllamaProvider
        provider = OllamaProvider(
            model=str(research.get("model") or "qwen2.5:3b-instruct"),
            base_url=str(research.get("ollama_url") or ""))
        if provider.available():
            return provider
    except Exception:  # noqa: BLE001 - an unavailable model is no model
        return None
    return None


def _scope_assets_digest(evidence: ScopeEvidence) -> str:
    rows = sorted(({
        "asset": str(item.asset), "asset_type": str(item.asset_type),
        "eligible_for_bounty": bool(item.eligible_for_bounty),
        "instruction": str(item.instruction),
    } for item in evidence.assets), key=lambda row: (
        row["asset"], row["asset_type"], row["instruction"]))
    raw = json.dumps(rows, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


#: The scope-coverage bases that may authorize an execution.
#:
#: ``all`` is the live authority read: every published structured-scope asset,
#: fully paginated (``HackerOnePublicScopeSource.fetch`` only reports
#: ``complete=True`` once pagination finishes, and never sets anything but
#: ``all``).
#:
#: ``url_assets`` is the declared shape of a URL-class extract: the project's
#: own offline evidence artifact and reader produce it
#: (``tests/fixtures/nextcloud_scope_evidence_2026-10-27.json``), and
#: ``campaign_preparation.evaluate_assets`` already interprets it precisely --
#: a *non-URL* asset that is absent from a ``url_assets`` extract may not be
#: read as removed, because the extract never covered its class.
#:
#: Accepting it for execution is therefore NOT a widening: a URL asset that is
#: present and selectable in a URL-class extract is covered by that extract,
#: and every execution in this workflow pins a URL asset (a non-URL stored row
#: is already refused by ``evaluate_assets``).  What it can never do is
#: authorize a non-URL asset or stand in for a basis it did not declare, which
#: the explicit check below enforces.  Any other coverage value -- including a
#: future partial/incomplete base -- stays refused, because it has no declared
#: meaning here.
_EXECUTABLE_SCOPE_COVERAGE = frozenset({"all", "url_assets"})


def validate_root_current_scope(*, root: Path,
                                program: Mapping[str, Any],
                                evidence: ScopeEvidence,
                                asset: str) -> None:
    """Refuse durable-root reuse when current scope cannot reauthorize it."""
    coverage = str(evidence.coverage or "")
    if not evidence.complete or evidence.error or \
            coverage not in _EXECUTABLE_SCOPE_COVERAGE:
        raise AuthorizationMissing(
            "current full-coverage scope evidence is unavailable; the prepared "
            "operation remains blocked and no request is issued "
            "(declared coverage: %r; complete=%r%s)"
            % (coverage, bool(evidence.complete),
               "; error: %s" % evidence.error if evidence.error else ""))
    age = evidence.age_seconds()
    if age is None or age > 90 * 86400:
        raise AuthorizationMissing(
            "scope evidence is missing a valid retrieval time or exceeds the "
            "90-day execution freshness bound; refresh the program authority "
            "before preparing and approving a fresh operation")
    if str(evidence.program_id) != str(program.get("program_id", "")):
        raise AuthorizationMissing(
            "the current scope evidence belongs to a different program")
    row = next((candidate for candidate in evaluate_assets(program, evidence)
                if candidate.asset == asset), None)
    if row is None or not row.selectable:
        raise AuthorizationMissing(
            "the prepared asset is no longer eligible under current scope; "
            "fresh scope review is required and no request is issued")
    # ``url_assets`` needs no extra narrowing here, and deliberately has none:
    # ``evaluate_assets`` has already established that this asset is present in
    # the current evidence and that its effective type is a URL
    # (``CandidateRow.asset_type`` comes from the current evidence when it has
    # the value, and a non-URL type is refused as "not a URL asset").  A
    # URL-class extract that contains this URL asset therefore covers exactly
    # the asset being executed, so accepting the base widens nothing.  Adding a
    # second, unreachable check would be safety theatre; the property is pinned
    # by tests instead
    # (``test_a_url_assets_extract_cannot_authorize_a_non_url_asset``).
    evidence_path = Path(root) / "authoritative_scope_evidence.json"
    try:
        original = ScopeEvidence.from_dict(json.loads(
            evidence_path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        raise AuthorizationMissing(
            "the prepared root's scope evidence is unreadable; fresh preparation "
            "and exact-operation approval are required") from None
    if _scope_assets_digest(original) != _scope_assets_digest(evidence):
        raise AuthorizationMissing(
            "current scope membership or instructions changed since preparation; "
            "fresh preparation and exact-operation approval are required before "
            "issuance refresh or execution")


class ProductionCollaborators(SchedulerCollaborators):
    """The real services, wired so the engine's gates stay in force.

    * ``offline_research`` derives a hypothesis from the capability's own
      contract through the existing research roles -- deterministic, no
      request;
    * ``prepare`` runs the existing preparation pipeline into a fresh root,
      and refuses (without issuing anything) when a stage is blocked;
    * ``execute_target_facing`` calls the existing caller-side driver, which
      re-validates the operator's issuance and fingerprint-bound approval
      before the sixteen gates, and refuses closed otherwise.
    """

    def __init__(self, *, data_dir: Path, program: Mapping[str, Any],
                 evidence: ScopeEvidence, approval_reference: str = "",
                 authorization_reference: str = "",
                 final_approval_reference: str = "",
                 current_epoch: Optional[int] = None,
                 campaign_id: str = "",
                 guardian_verdict_observer: Any = None) -> None:
        self.data_dir = Path(data_dir)
        self.campaign_id = campaign_id or ""
        self.program = dict(program)
        self.evidence = evidence
        self.approval_reference = approval_reference or ""
        self.authorization_reference = authorization_reference or ""
        self.final_approval_reference = final_approval_reference or ""
        self.current_epoch = current_epoch
        self.guardian_verdict_observer = guardian_verdict_observer
        self._scheduler_bots: Any = None
        #: ``(asset, operation_fingerprint)`` -> the prepared root.  A principal
        #: differential has two actions on the SAME asset/capability; keying by
        #: capability alone overwrites the first principal's root with the
        #: second's, so identity must be operation-specific.
        self.roots: Dict[Tuple[str, str], str] = {}

    # -- class 1: offline research ------------------------------------------

    def offline_research(self, asset: str, action: Mapping[str, Any],
                         context: Mapping[str, Any]) -> StepResult:
        from agent.research_roles import ResearchRole, run_role

        capability_id = str(action.get("capability_id", ""))
        contract = CAPABILITY_INDEX.get(capability_id)
        # The hypothesis is derived from the capability's WHOLE contract, not
        # only what it establishes: the mechanism, preconditions, support and
        # rejection conditions all come from the contract's own evidence and
        # approval terms, so a capability that establishes a workflow state is
        # hypothesised with a workflow test rather than another capability's
        # duplicate-key one.
        capability_context = {
            "capability_id": capability_id,
            "establishes": list(getattr(contract, "establishes", ()) or ()),
        }
        if contract is not None:
            capability_context.update(contract.to_dict())
        output = run_role(ResearchRole.HYPOTHESIS.value, {
            "task_id": "task-hypothesis-%s" % capability_id,
            "capability": capability_context,
            "target_url": "https://%s%s" % (
                asset, action.get("resolved_inputs", {}).get("target_path",
                                                             "/")),
            # Existing retained evidence informs the hypothesis context.  It is
            # normalized family evidence only, never raw response material.
            "retained_family_evidence": list(
                context.get("asset_family_evidence") or ()),
        }, None)
        hypotheses = list(output.hypotheses or ())
        if not hypotheses:
            return StepResult(
                kind="inconclusive",
                statement="the %s contract establishes nothing observable "
                          "for %s" % (capability_id, asset),
                provenance="capability contract")
        first = dict(hypotheses[0])
        return StepResult(
            kind="hypothesis" if first.get("status") != "empty" else
            "inconclusive",
            statement=str(first.get("statement", "")),
            confidence="hypothesis",
            provenance=str(first.get("provenance", "capability contract")),
            detail={"mechanism": first.get("mechanism", ""),
                    "preconditions": list(first.get("preconditions") or ()),
                    "rejects_if": list(first.get("rejects_if") or ()),
                    "depends_on": [str(v) for v in
                                   action.get("dependencies") or ()],
                    "vulnerability_families": [
                        str(v) for v in action.get("vulnerability_families") or ()],
                    "research_stage": str(action.get("research_stage", "")),
                    "evidence_context": {
                        "observation_count": len(context.get(
                            "asset_family_evidence") or ()),
                        "families": sorted({
                            str(result.get("family", ""))
                            for item in context.get("asset_family_evidence") or ()
                            for result in (item.get("family_evidence") or {})
                            .get("results", ())})},
                    "hypothesis_id": first.get("hypothesis_id", "")})

    # -- class 2: preparation -------------------------------------------------

    def prepare(self, asset: str, action: Mapping[str, Any],
                context: Mapping[str, Any]) -> PreparationOutcome:
        capability_id = str(action.get("capability_id", ""))
        inputs = dict(action.get("resolved_inputs") or {})
        inputs["hostname"] = asset
        option = capability_option(capability_id)
        missing_inputs = [name for name in (
            getattr(option, "required_inputs", ()) or ())
            if not str(inputs.get(name, "")).strip()]
        try:
            prepared = prepare_campaign(
                data_dir=self.data_dir,
                program=self.program,
                program_path=Path(self._program_path()),
                evidence=self.evidence,
                capability_id=capability_id,
                target_inputs=inputs,
                current_epoch=self.current_epoch,
                credential_reference=str(
                    context.get("credential_reference", "") or ""),
                operation_identity=operation_fingerprint(asset, action),
                evidence_dependencies=tuple(
                    str(v) for v in action.get("dependencies") or ()),
                research_stage=str(action.get("research_stage", "")),
                behavior_class=str(action.get("behavior_class", "")),
                application_provenance=dict(
                    (action.get("selection_factors") or {}).get(
                        "application_provenance") or {}))
        except PreparationRefusal as refusal:
            return PreparationOutcome(
                ok=False, refusal=refusal.reason,
                detail={"missing_inputs": missing_inputs})
        if prepared.blocked:
            stage = next((s for s in prepared.stages if s.status == "blocked"),
                         None)
            return PreparationOutcome(
                ok=False,
                refusal=stage.reason if stage is not None else
                "preparation stopped at a blocked stage",
                detail={"missing_inputs": missing_inputs})
        self.roots[(asset, operation_fingerprint(asset, action))] = prepared.root
        return PreparationOutcome(
            ok=True,
            operation_fingerprint=operation_fingerprint(asset, action),
            detail={"root": prepared.root, "campaign_id": prepared.campaign_id,
                    "target_url": prepared.target_url,
                    "capability_id": capability_id,
                    "target_inputs": dict(inputs),
                    "method": "GET",
                    "expected_cost_requests": int(action.get(
                        "expected_cost_requests", 1) or 1),
                    "evidence_dependencies": [
                        str(v) for v in action.get("dependencies") or ()],
                    "credential_reference": str(
                        context.get("credential_reference", "") or "")})

    # -- class 3: the operator-gated execution path ---------------------------

    def _resolve_root(self, asset: str, action: Mapping[str, Any],
                      context: Mapping[str, Any]) -> Optional[str]:
        """The prepared root this operation's issuance and execution use.

        ONE resolution, shared by the automatic issuance seam and the
        execution path, so the two can never diverge: the session's
        prepared root first, then the durable approval record's root (the
        prepare step may have run in another process), then an offline
        re-preparation that propagates its fresh root back into the
        durable record.  Preparation issues no request and creates no
        authority; a base collaborator's no-root detail never overwrites a
        real one.
        """
        operation_key = operation_fingerprint(asset, action)
        root = self.roots.get((asset, operation_key))
        if not root:
            # The durable approval record carries the root the issuance
            # bound: prefer it over re-preparation.  Re-preparing when a
            # live, envelope-bound root exists would diverge the roots --
            # the fresh root has no envelope, the operation parks for an
            # issuance that already happened, and the loop never ends.
            approved_operation = dict(context.get("approved_operation")
                                      or {})
            durable_root = str(approved_operation.get("root") or "")
            if durable_root and (
                    Path(durable_root) / "prepared_campaign.json").is_file():
                # A root whose session registered no target candidates cannot
                # execute (its preparation predates a scope repair, for
                # instance): it is superseded by a fresh preparation rather
                # than preferred.
                #
                # The candidate count is read from the campaign's append-only
                # LEDGER, not from ``campaigns/<id>.json``.  That copy stopped
                # being maintained: on the live Booking.com tree it disagreed
                # with the ledger about what had executed, and using it here
                # discards live roots -- which re-prepares them WITHOUT an
                # envelope and parks the campaign for an issuance that already
                # happened.
                usable = False
                try:
                    issued_context = json.loads(
                        (Path(durable_root) / "issued_context.json")
                        .read_text(encoding="utf-8"))
                    from agent.campaign_preparation import (
                        read_authoritative_campaign_state)
                    authoritative = read_authoritative_campaign_state(
                        Path(durable_root),
                        str(issued_context.get("campaign_id", "")))
                    usable = bool(authoritative.get("target_count")
                                 or authoritative.get("selected_target"))
                except (OSError, ValueError):
                    usable = False
                if usable:
                    root = durable_root
                    self.roots[(asset, operation_key)] = root
        if not root:
            # The prepared root is a durable fact of the operation, but
            # the prepare step may have run in another process (an
            # operator resume across a restart, a supervisor takeover).
            # Preparation is offline and creates no authority: re-run it
            # for the exact approved action -- the approval's fingerprint
            # binds to the action, not to this process's memory -- rather
            # than consuming the operator's approved operation with a
            # fabricated-looking inconclusive that never touched the wire.
            prepared = self.prepare(asset, action, context)
            if prepared.ok:
                root = self.roots.get((asset, operation_key))
                # Propagate the fresh root into the durable approval record:
                # the context's approved_operation IS the record's operation
                # dict (passed by reference), so the issuance seam and the
                # next approve call find the live root instead of a stale
                # preparation that predates a scope repair.
                approved_operation = context.get("approved_operation")
                if isinstance(approved_operation, Mapping):
                    try:
                        approved_operation["root"] = str(root)
                    except Exception:  # noqa: BLE001 - the run proceeds
                        pass
        if root:
            validate_root_current_scope(
                root=Path(root), program=self.program,
                evidence=self.evidence, asset=asset)
        return root or None

    def ensure_fresh_issuance(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> Dict[str, Any]:
        """Issue (or refresh) the envelope BEFORE a derived operation runs.

        This is the campaign's automatic issuance-on-derivation seam.  It
        resolves the SAME root the execution will use and hands the
        recorded operator references to the preparation service's refresh
        seam, which:

        * leaves a live envelope standing (it never replaces authority
          that already covers the operation);
        * refuses a recorded issuance that names a different operation;
        * runs the operator's references through the existing issuance
          authority, so the Phase 31 validations and the binding guard
          all run again in full.

        The references come from the operator's own recorded issuance --
        first the campaign's fingerprint-bound record of what the operator
        approved, then this root's own audit-trail record.  When neither
        exists the honest answer is "a genuine issuance is required": the
        operator supplies the references, and this seam grants nothing
        else.
        """
        from agent.campaign_preparation import (
            recorded_issuance, refresh_recorded_issuance)
        root = self._resolve_root(asset, action, context)
        if not root:
            return {"refreshed": False,
                    "reason": "no prepared campaign root exists for this "
                              "operation"}
        validate_root_current_scope(
            root=Path(root), program=self.program,
            evidence=self.evidence, asset=asset)
        references = issuance_references_for(
            data_dir=self.data_dir, campaign_id=self.campaign_id,
            fingerprint=operation_fingerprint(asset, action))
        if references is None:
            recorded = recorded_issuance(root)
            if recorded.get("approval_reference") and \
                    recorded.get("authorization_reference"):
                references = {
                    "approval_reference":
                        recorded["approval_reference"],
                    "authorization_reference":
                        recorded["authorization_reference"],
                    "final_approval_reference":
                        recorded.get("final_approval_reference", ""),
                    "identity": dict(recorded)}
        return refresh_recorded_issuance(root, references=references)

    def _observe_guardian_verdict(self, verdict: Any, *, asset: str,
                                  capability_id: str, fingerprint: str) -> None:
        if self.guardian_verdict_observer is not None:
            self.guardian_verdict_observer(
                verdict, asset=asset, capability_id=capability_id,
                fingerprint=fingerprint)
            return
        if not self.campaign_id:
            return
        if self._scheduler_bots is None:
            from agent.scheduler_bots import SchedulerBots
            self._scheduler_bots = SchedulerBots(
                self.data_dir, self.campaign_id)
        self._scheduler_bots.guardian_verdict(
            verdict, asset=asset, capability_id=capability_id,
            fingerprint=fingerprint)

    def execute_target_facing(self, asset: str, action: Mapping[str, Any],
                              context: Mapping[str, Any]) -> StepResult:
        capability_id = str(action.get("capability_id", ""))
        root = self._resolve_root(asset, action, context)
        if not root:
            return StepResult(
                kind="inconclusive",
                statement="no prepared campaign root exists for this "
                          "operation; nothing was executed",
                provenance="scheduler execution gate",
                detail={"execution_class":
                        "class_3_target_facing_execution"})
        validate_root_current_scope(
            root=Path(root), program=self.program,
            evidence=self.evidence, asset=asset)
        if not (Path(root) / "issued_context.json").is_file():
            # The approval is recorded but the envelope was never issued:
            # the honest state is "awaiting the operator's two out-of-band
            # references", not a crash and not a fabricated inconclusive.
            raise AuthorizationMissing(
                "the operation is approved but not yet authorized: issue "
                "the envelope through the existing issuance seam (the "
                "operator's two out-of-band references) to permit execution")
        # Program-policy research identification: when the program's own
        # policy requires an identifying header on every request, the
        # handle must be on record before the operation runs.  It is
        # operator identity (not a secret), recorded once at the tree
        # level; a program that requires it without a recorded handle
        # parks the operation for that specific input.
        handle = _resolve_research_handle(self.data_dir)
        if not handle and _policy_requires_research_header(self.program):
            raise OperatorInputRequired(
                question=("the %s policy requires a research identification "
                          "header (X-HackerOne-Research) on every request; "
                          "provide your HackerOne username"
                          % self.program.get("name", "program")),
                reason=("the policy states reports from testing without "
                        "the header may be disqualified, so the operation "
                        "waits for the operator's handle"),
                metadata={"asset": asset})
        if capability_id == "controlled_browser_discovery":
            from agent.browser_discovery import (
                execute_authorized_browser_discovery)
            # Guardian participates in the same decision point as Phase 31:
            # the browser journey is target-facing and must pass the shared
            # envelope/stop check before a browser process starts.
            try:
                from agent.campaign_authorization_envelope import (
                    CampaignAuthorizationEnvelope)
                from agent.campaign_preparation import _manager_for
                from agent.guardian import Guardian, GuardianDecision
                root_path = Path(root)
                issued = json.loads((root_path / "issued_context.json")
                                    .read_text(encoding="utf-8"))
                envelope = CampaignAuthorizationEnvelope.from_dict(
                    json.loads((root_path / "envelope.json").read_text(
                        encoding="utf-8")))
                manager = _manager_for(root_path, self.current_epoch
                                       or int(time.time()))
                guardian = Guardian(manager)
                guardian.register_envelope(
                    str(issued.get("campaign_id", "")), envelope)
                verdict = guardian.check_authorization(
                    campaign_id=str(issued.get("campaign_id", "")),
                    target_url=str(issued.get("target_url", "")),
                    method="GET", capability_id=capability_id,
                    request_count=1, envelope=envelope,
                    program_id=str(self.program.get("program_id", "")))
                self._observe_guardian_verdict(
                    verdict, asset=asset, capability_id=capability_id,
                    fingerprint=str(context.get("fingerprint", "") or ""))
                if getattr(verdict, "verdict", None) == \
                        GuardianDecision.REJECT:
                    return StepResult(
                        kind="inconclusive",
                        statement="Guardian refused the browser journey: %s"
                                  % getattr(verdict, "detail", ""),
                        provenance="shared-driver Guardian verdict",
                        detail={"execution_class":
                                "class_3_target_facing_execution",
                                "guardian_refused": True})
            except Exception as exc:  # noqa: BLE001 - refusal, not bypass
                return StepResult(
                    kind="inconclusive",
                    statement="Guardian could not review the browser "
                              "journey: %s" % type(exc).__name__,
                    provenance="shared-driver Guardian verdict",
                    detail={"execution_class":
                            "class_3_target_facing_execution",
                            "guardian_unavailable": True})
            from urllib.parse import urlsplit as _urlsplit
            first_party_hosts = set()
            for asset_row in getattr(self.evidence, "assets", ()) or ():
                raw = str(getattr(asset_row, "asset", "") or "")
                if not raw or "*" in raw:
                    continue
                parsed = _urlsplit(raw if "://" in raw else "//" + raw)
                host = (parsed.hostname or "").lower()
                if host:
                    first_party_hosts.add(host)
            browser = execute_authorized_browser_discovery(
                Path(root), current_epoch=self.current_epoch,
                max_network_requests=context.get("campaign_remaining"),
                # Browser subrequests are bounded by the journey's own
                # approved network bound and the campaign total; the
                # per-asset Phase 31 operation budget is not the right unit
                # for one JavaScript application load.
                asset_remaining=None,
                first_party_hosts=tuple(sorted(first_party_hosts)))
            if not browser.get("executed"):
                return StepResult(
                    kind="inconclusive",
                    statement="the authorized browser journey did not run: %s"
                              % browser.get("stop_reason", "browser_failed"),
                    provenance="authorized isolated browser journey",
                    detail={"execution_class":
                            "class_3_target_facing_execution",
                            "stop_reason": str(browser.get("stop_reason", "")),
                            "detail": str(browser.get("detail", "")),
                            "browser_journey": browser.get(
                                "browser_journey")})
            action_provenance = dict(
                (action.get("selection_factors") or {}).get(
                    "application_provenance") or {})
            return StepResult(
                kind="observation",
                statement="the approved isolated browser journey loaded the "
                          "application and retained %s same-origin "
                          "request(s) with value-free provenance"
                          % int(browser.get("requests_made", 0) or 0),
                confidence="observed",
                request_cost=1,
                provenance="authorized isolated browser journey",
                detail={"execution_class":
                        "class_3_target_facing_execution",
                        "runner_status": "browser_journey_completed",
                        "application_surface": browser.get(
                            "application_surface"),
                        "browser_journey": browser.get("browser_journey"),
                        "network_requests_made": int(
                            browser.get("requests_made", 0) or 0),
                        "request_id": browser.get("request_id", ""),
                        "authorization_id": browser.get(
                            "authorization_id", ""),
                        "application_provenance": action_provenance,
                        "raw_body_retained": False,
                        "credentials_retained": False})
        outcome = execute_authorized_operation(
            Path(root), current_epoch=self.current_epoch,
            policy_research_handle=handle or "",
            credential_reference=str(
                context.get("credential_reference", "") or ""),
            guardian_verdict_observer=lambda verdict:
                self._observe_guardian_verdict(
                    verdict, asset=asset, capability_id=capability_id,
                    fingerprint=str(context.get("fingerprint", "") or "")))
        audit = outcome.get("audit")
        audit_detail = (audit if isinstance(audit, Mapping) else
                        {"audit": str(audit)[:400]}) if audit else {}
        if not outcome.get("executed"):
            stop_reason = str(outcome.get("stop_reason", ""))
            if stop_reason.startswith("execution_route_"):
                # The operation never reached the wire: the authorization
                # route itself refused (an expired envelope, a missing
                # runner).  The approval stands; the operation re-parks so
                # the operator's re-issuance can resume it -- recording an
                # inconclusive observation here would consume the approved
                # operation without it ever having run.
                raise AuthorizationMissing(
                    "the engine's authorization route refused the "
                    "operation: %s (%s) -- re-issue the envelope to resume"
                    % (stop_reason, outcome.get("detail", "")))
            return StepResult(
                kind="inconclusive",
                statement="the engine's own gates refused the operation: %s"
                          % outcome.get("stop_reason", "a gate refused"),
                provenance="campaign engine gates",
                detail={"stop_reason": stop_reason,
                        "detail": outcome.get("detail", ""),
                        **audit_detail})
        status = str(outcome.get("runner_status", ""))
        discovered = outcome.get("discovered_parameters") or {}
        # The top-level response observation is the canonical derived record;
        # parameter discovery is optional and must not be the only way these
        # facts reach the candidate snapshot.  The credential reference is the
        # opaque NAME supplied by the execution context, never its material.
        robs = outcome.get("response_observation")
        if not robs and isinstance(discovered, dict):
            robs = discovered.get("response_observation")
        discovery_detail = {
            "credential_reference": str(
                context.get("credential_reference", "") or ""),
            "depends_on": [str(v) for v in action.get("dependencies") or ()],
            "vulnerability_families": [
                str(v) for v in action.get("vulnerability_families") or ()],
            "research_stage": str(action.get("research_stage", "")),}
        if outcome.get("family_evidence"):
            discovery_detail["family_evidence"] = dict(
                outcome["family_evidence"])
        if robs:
            discovery_detail["response_observation"] = robs
        # The exact inputs this request carried, so a derived follow-up
        # can verify it targets the same key and path rather than
        # assuming it.
        discovery_detail["resolved_inputs"] = {
            str(k): str(v) for k, v in dict(
                action.get("resolved_inputs") or {}).items()}
        if discovered:
            # The parameters travel with the count, so the observation detail
            # can never report a nonzero count beside an empty list -- the
            # state the live Booking.com campaign carried before 2026-11-11.
            # They are also VALIDATED against the artifact the record names:
            # if the two disagree, the discrepancy is recorded explicitly
            # rather than silently resolved in favour of either side.
            parameters = list(discovered.get("parameters") or [])
            count = int(discovered.get("count", 0) or 0)
            discovery_detail.update({
                "discovered_parameters": parameters[:16],
                "discovered_parameter_count": len(parameters),
                "response_body_digest": str(
                    discovered.get("response_body_digest", "")),
                "response_body_preview_retained": False,
                "discovery_record": discovered.get("record", ""),
                "discovery_artifact_verified": _discovery_artifact_agrees(
                    discovered.get("record"), parameters, count),
                "discovery_schema_version":
                    str(discovered.get("schema_version", "")),
                "discovery_target_url":
                    str(discovered.get("target_url", "")),
            })
            if len(parameters) < count:
                discovery_detail["discovered_parameter_count_truncated"] = {
                    "recorded_count": count, "carried": len(parameters)}
            if discovered.get("fetch_analysis"):
                discovery_detail["fetch_analysis"] =                     discovered["fetch_analysis"]
        if outcome.get("application_surface"):
            surface = dict(outcome["application_surface"])
            discovery_detail["application_surface"] = {
                "record": str(surface.get("record", "")),
                "digest": str(surface.get("digest", "")),
                "endpoint_count": int(surface.get("endpoint_count", 0) or 0),
                "parameter_count": int(surface.get("parameter_count", 0) or 0),
                "schema_version": str(surface.get("schema_version", "")),
            }
        # The durable provenance of this operation's own inputs.  A candidate
        # cannot be promoted from an observation whose request had no
        # application-derived provenance.
        action_provenance = dict(
            (action.get("selection_factors") or {}).get(
                "application_provenance") or {})
        if action_provenance:
            discovery_detail["application_provenance"] = action_provenance
        if outcome.get("family_analysis_error"):
            return StepResult(
                kind="inconclusive",
                statement=("the authorized request ran, but family analysis "
                           "or persistence failed: %s; no completed family "
                           "test is claimed" % outcome["family_analysis_error"]),
                provenance="authorized execution with family-analysis failure",
                request_cost=int(outcome.get("requests_made", 1) or 1),
                detail={"runner_status": status, "supported": False,
                        "family_analysis_error": outcome[
                            "family_analysis_error"],
                        **discovery_detail, **audit_detail})
        # Evidence retention is the success signal: the runner's own
        # status label ("verified_live") is not in the COMPLETED/SUCCESS
        # vocabulary, so checking it first would misclassify a retained
        # observation as inconclusive -- the 2026-10-31 live-run defect.
        # The outcome carries the retention SERIALIZED; _retention_status_of
        # reads it through both the dict and the live-object shapes.
        retained = _retention_status_of(outcome.get("retention")) == "retained"
        if (not retained) and status and \
                status.upper() not in ("COMPLETED", "SUCCESS"):
            # The request went out even when the outcome is inconclusive:
            # the budget counts it (the transport debited its own bucket).
            return StepResult(
                kind="inconclusive",
                statement="the authorized request completed with status %s"
                          % status,
                provenance="authorized execution",
                request_cost=int(outcome.get("requests_made", 1) or 1),
                detail={"runner_status": status, **discovery_detail,
                        **audit_detail})
        recorded = outcome.get("recorded") or {}
        if not recorded:
            return StepResult(
                kind="negative",
                statement="the request ran but no evidence was retained; "
                          "recorded as a negative result",
                provenance="authorized execution",
                request_cost=1,
                detail={"runner_status": status})
        # The capability's semantic was actually observed: the observation
        # supports the hypothesis it validates.  The chain layer's
        # KnowledgeRecord picks this up to upgrade the edge confidence.
        return StepResult(
            kind="observation",
            statement="the authorized request retained %s evidence "
                      "artefact(s)" % recorded.get("evidence_count", 0),
            confidence="observed",
            request_cost=int(outcome.get("requests_made", 1) or 1),
            provenance="authorized execution",
            detail={"evidence": recorded.get("reference", {}),
                    "runner_status": status,
                    "supported": True,
                    "data_object": capability_id,
                    **discovery_detail, **audit_detail})

    # -- helpers ---------------------------------------------------------------

    def _program_path(self) -> str:
        import agent.campaign_preparation as preparation
        return str(Path(self.data_dir) / "programs" /
                   ("%s.json" % self.program.get("program_id", "")))


# ---------------------------------------------------------------------------
# The launch service
# ---------------------------------------------------------------------------


def read_program(data_dir: Path, program_id: str) -> Tuple[Mapping[str, Any],
                                                           Path]:
    """One persisted program record, or a refusal that names it."""
    try:
        return load_program_record(Path(data_dir) / "programs", program_id)
    except PreparationRefusal as exc:
        raise LaunchRefusal(str(exc)) from exc


def read_scope_evidence(data_dir: Path, program: Mapping[str, Any],
                        handle: str = "") -> ScopeEvidence:
    """The program's current published scope.

    The cached evidence read by the studio route is preferred when present
    (it is the same record the authority published); otherwise the authority
    is read through the existing source.  A failure fails closed: the caller
    gets ``complete=False`` and the plan refuses target-facing work.
    """
    import agent.campaign_preparation as preparation

    cached = (Path(data_dir) / "studio" / "scope_evidence"
              / ("%s.json" % (handle or program.get("program_id", ""))))
    if cached.is_file():
        try:
            return dataclasses_replace_handle(
                preparation.ScopeEvidence.from_dict(
                    json.loads(cached.read_text(encoding="utf-8"))), handle,
                program_id=str(program.get("program_id", "")))
        except (OSError, ValueError):
            pass
    handle = handle or handle_for_program(program)
    if not handle:
        return ScopeEvidence(
            program_id=str(program.get("program_id", "")), handle="",
            team="", offers_bounties=False, retrieved_utc="", source="",
            assets=(), complete=False,
            error="the program record names no HackerOne policy URL, so its "
                  "current published scope cannot be read")
    evidence = preparation.HackerOnePublicScopeSource().fetch(handle)
    return dataclasses_replace_handle(
        evidence, handle, program_id=str(program.get("program_id", "")))


def dataclasses_replace_handle(evidence: ScopeEvidence,
                               handle: str,
                               program_id: str = "") -> ScopeEvidence:
    import dataclasses
    return dataclasses.replace(
        evidence, handle=handle,
        **({"program_id": program_id} if program_id else {}))


def _sync_stored_scope(data_dir: Path, program: Mapping[str, Any],
                       program_path, evidence: Any) -> None:
    """Refresh the program record's stored scope snapshot from the
    authority's current published scope.

    The stored snapshot is a local cache; the authority is the truth.
    A stale snapshot made the candidate registration refuse the assets
    the authority had ADDED (the discovery reads the record's scope),
    so a launch whose evidence is complete and different first brings
    the cache to the authority's state.  The update is additive and
    verbatim: the evidence's eligible assets become the stored in-scope
    rows with their own types and instructions; anything the record
    declared out of scope stays declared out of scope.  A write failure
    is non-fatal: the launch proceeds on the fresh evidence and the
    next launch retries the sync.
    """
    import json as _json
    from datetime import datetime, timezone

    def _model_asset_type(h1_type: str) -> str:
        """The authority's asset type, as the model's own AssetType.

        The authority's H1 type strings ("WILDCARD", "API", ...) are not
        the model's values, and a row carrying one crashes the campaign
        engine's registration.  Both row builders below depend on this, so
        it is defined once, before them: defining it after the first use
        made the whole sync raise NameError, which the surrounding
        ``except`` swallowed -- so the cache refresh silently never ran.
        """
        t = str(h1_type or "").strip().lower()
        if t in ("url", "domain", "subdomain", "ip", "ip_range",
                 "path", "api_endpoint", "mobile_app", "other"):
            return t
        if t in ("wildcard", "api", "google_play_app_id",
                 "apple_store_app_id", "source_code", "cidr",
                 "smart_contract", "other_x"):
            return "other"
        return "other"

    try:
        # A partial extract (URL assets only, for instance) is not the
        # authority's full state: syncing from it would SHRINK the stored
        # snapshot and erase rows the extract simply did not cover.  Only
        # a full-coverage read may refresh the cache.
        if str(getattr(evidence, "coverage", "") or "") != "all":
            return
        record_path = Path(program_path)
        stored = dict(program.get("scope") or {})
        current_rows = [
            {"value": str(a.get("value", "")),
             "asset_type": str(a.get("asset_type", "")).strip().lower(),
             "authoritative_value": str(a.get("authoritative_value", ""))}
            for a in (stored.get("in_scope") or ())]
        fresh_rows_check = [
            {"value": str(a.asset),
             "asset_type": _model_asset_type(a.asset_type),
             "authoritative_value": ""}
            for a in evidence.assets]
        if sorted(json.dumps(r, sort_keys=True)
                  for r in current_rows) ==                 sorted(json.dumps(r, sort_keys=True)
                       for r in fresh_rows_check):
            return
        # The stored row schema is ScopeAsset's own (value, asset_type,
        # description, authoritative_value), and asset_type must be one
        # of the model's own AssetType values -- the authority's H1 type
        # strings ("WILDCARD", "API", ...) are not, and a row carrying
        # one crashes the campaign engine's registration.
        # The authority's published in-scope list, not its bounty filter:
        # `eligible_for_bounty` ranks a row first, it never decides whether
        # the row is in scope, so filtering by it dropped in-scope-but-
        # unpaid assets and made the validator refuse them.  Restrictions
        # are `evaluate_assets`' job; this sync records what the authority
        # published.
        stored["in_scope"] = [
            {"value": str(a.asset),
             "asset_type": _model_asset_type(a.asset_type),
             "description": "", "authoritative_value": ""}
            for a in evidence.assets]
        stored["last_validated"] = datetime.now(
            timezone.utc).isoformat()
        record = _json.loads(record_path.read_text(encoding="utf-8"))
        record["scope"] = stored
        record["last_reviewed"] = datetime.now(timezone.utc).isoformat()
        record_path.write_text(_json.dumps(record, indent=2,
                                           sort_keys=True),
                               encoding="utf-8")
    except Exception:  # noqa: BLE001 - the launch proceeds either way
        return


def prepare_launch_plan(*, data_dir: Path, program_id: str,
                        mode: str = CampaignMode.COVERAGE,
                        operator_policy: Optional[Mapping[str, Any]] = None,
                        model_assist: bool = False
                        ) -> Tuple[Optional[Dict[str, Any]],
                                   Optional[Dict[str, Any]]]:
    """Build the automatic plan, or the structured refusal that blocks it.

    This is the cheap half of a launch: it reads the program record and the
    program's current published scope (the cached evidence the scope route
    keeps, or the authority itself) and produces the plan.  A supervisor
    can call it without holding a long-running request open.
    """
    if mode not in CAMPAIGN_MODES:
        return None, {"blocked": True,
                      "error": "unknown campaign mode %r (one of: %s)"
                               % (mode, ", ".join(CAMPAIGN_MODES))}
    try:
        program, _program_path = read_program(data_dir, program_id)
    except LaunchRefusal as exc:
        return None, {"blocked": True, "error": str(exc)}
    handle = handle_for_program(program)
    evidence = read_scope_evidence(data_dir, program, handle=handle)
    if not evidence.complete or evidence.error:
        return None, {"blocked": True,
                      "error": evidence.error or
                      "the current published scope could not be read",
                      "scope_complete": False}
    _sync_stored_scope(data_dir, program, _program_path, evidence)
    plan = build_campaign_plan(program=program, evidence=evidence,
                               mode=mode, operator_policy=operator_policy,
                               model_assist=model_assist).to_dict()
    return plan, None


def launch_from_plan(*, data_dir: Path, plan: Mapping[str, Any],
                     program: Mapping[str, Any],
                     evidence: ScopeEvidence,
                     collaborators: Optional[SchedulerCollaborators] = None,
                     stop_event: Any = None,
                     tick: Optional[int] = None,
                     current_epoch: Optional[int] = None,
                     worker_id: str = "",
                     owner_pid: int = 0,
                     ) -> Tuple[str, Any]:
    """Start (or adopt) the durable campaign for a plan, bounded.

    ``tick`` bounds this call's iterations so a supervisor yields control
    and resumes on its next pass; ``worker_id`` claims the campaign lease
    so two workers never run the same campaign concurrently.  Returns the
    durable campaign id and its state.
    """
    campaign_id = campaign_id_for(
        str(plan.get("program_id", "")), str(plan.get("mode", "")),
        research_protocol=str(plan.get("research_protocol", "")))
    if collaborators is None:
        collaborators = ProductionCollaborators(
            data_dir=Path(data_dir), program=program, evidence=evidence,
            current_epoch=current_epoch, campaign_id=campaign_id)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=data_dir,
                                  collaborators=collaborators,
                                  stop_event=stop_event,
                                  model_provider=research_provider_for(
                                      Path(data_dir), plan))
    if worker_id:
        refused = scheduler.claim_campaign(worker_id, owner_pid=owner_pid)
        if refused:
            raise LaunchRefusal(refused)
    # ``CampaignScheduler.launch`` already ends with ``run(max_iterations=tick)``,
    # so the bound has to be handed to *it*.  Omitting it made the initial call
    # fall back to the scheduler's module-wide bound (200) and then run a
    # second, separately bounded pass, so one supervisor tick could execute up
    # to ``max_iterations + tick`` iterations instead of ``tick`` -- the
    # opposite of the bounded pass the supervisor relies on to yield control.
    state = scheduler.launch(dict(plan), tick=tick)
    return campaign_id, state


def durable_campaigns(data_dir: Path) -> List[Dict[str, Any]]:
    """Every durable campaign in this tree with its current status.

    This is what a supervisor resumes and what the console reads: a
    campaign waiting for the operator or parked by a rate window is not
    terminal, so it appears here until it finishes.

    Each row carries the operator's PENDING input requests -- the
    credential, approval or budget authorization the campaign is waiting
    on -- because the console is where the operator sees them and fills
    them.  Without them on the row, a campaign parked for the operator
    looks exactly like one that is merely running, and the field the
    operator must fill is not where they are looking.
    """
    root = Path(data_dir) / "autonomous_campaigns"
    if not root.is_dir():
        return []
    out: List[Dict[str, Any]] = []
    for path in sorted(root.glob("*/state.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        pending = [
            {"request_id": str(r.get("request_id", "")),
             "question_kind": str(r.get("question_kind", "")),
             "asset": str(r.get("asset", "")),
             "capability_id": str(r.get("capability_id", "")),
             "status": str(r.get("status", ""))}
            for r in (payload.get("input_requests") or [])
            if str(r.get("status", "")) == "pending"]
        out.append({"campaign_id": str(payload.get("campaign_id", "")),
                    "program_id": str(payload.get("program_id", "")),
                    "mode": str(payload.get("mode", "")),
                    "pending_input_requests": pending,
                    "status": str(payload.get("status", "")),
                    "paused_by": str(payload.get("paused_by", "") or ""),
                    "terminal_reason": str(payload.get("terminal_reason", "")),
                    "iterations": int(payload.get("iterations", 0) or 0),
                    "updated_utc": str(payload.get("updated_utc", "")),
                    "state_path": str(path)})
    return out


def resume_campaign(*, data_dir: Path, campaign_id: str,
                    worker_id: str = "", tick: Optional[int] = None,
                    stop_event: Any = None,
                    collaborators: Optional[SchedulerCollaborators] = None,
                    owner_pid: int = 0,
                    ) -> Optional[Dict[str, Any]]:
    """Resume one durable campaign from its last checkpoint, bounded.

    Returns the campaign's status payload, or ``None`` when the campaign
    does not exist.  A lease held by another live worker refuses the
    resume rather than running the campaign twice.
    """
    from agent.campaign_scheduler import CampaignStatus
    _PARKED_STATUSES = (CampaignStatus.AWAITING_INPUT.value,
                        CampaignStatus.AWAITING_APPROVAL.value)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=data_dir,
                                  collaborators=collaborators,
                                  stop_event=stop_event)
    state = scheduler.load_state()
    if state is None:
        return None
    scheduler.model_provider = research_provider_for(
        Path(data_dir), dict(state.plan) if state.plan else None)
    if worker_id:
        refused = scheduler.claim_campaign(worker_id, owner_pid=owner_pid)
        if refused:
            return {"campaign_id": campaign_id,
                    "status": "held_by_another_worker",
                    "detail": refused}
    if collaborators is None:
        # Rebuild the REAL execution collaborators for every resume, including
        # a completed campaign that may reopen for evidence-derived work.  A
        # rebuild failure is resumable, never a license to consume approved
        # operations through no-op default collaborators.
        try:
            program, _path = read_program(data_dir, state.program_id)
            handle = handle_for_program(program)
            evidence = read_scope_evidence(data_dir, program, handle=handle)
            scheduler.collaborators = ProductionCollaborators(
                data_dir=Path(data_dir), program=program, evidence=evidence,
                campaign_id=campaign_id)
        except (LaunchRefusal, OSError, ValueError) as exc:
            return {"campaign_id": campaign_id, "status": "blocked",
                    "error": ("production execution collaborators could not "
                              "be rebuilt: %s; no operation was resumed"
                              % type(exc).__name__)}
    if state.status in _PARKED_STATUSES or             state.status == CampaignStatus.PAUSED.value:
        state = scheduler.resume(max_iterations=tick)
    else:
        state = scheduler.run(max_iterations=tick)
    return {"campaign_id": campaign_id, "status": state.status,
            "terminal_reason": state.terminal_reason,
            "iterations": state.iterations}


def _resolve_research_handle(data_dir: Path) -> str:
    """The operator's recorded research identification handle, if any."""
    path = Path(data_dir) / "operator_identity.json"
    if not path.is_file():
        return ""
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return ""
    return str(payload.get("hackerone_research_handle", "") or "").strip()


def _policy_requires_research_header(program: Mapping[str, Any]) -> bool:
    """Does the program's own policy require a research identification
    header?  A targeted read of the program record's policy text for the
    header name the platform defines -- not a general policy parser."""
    import json as _json
    notes = program.get("notes")
    if not isinstance(notes, str):
        return False
    return "X-HackerOne-Research" in notes


def production_collaborators_for(*, data_dir: Path, campaign_id: str,
                                 fingerprint: str = "",
                                 current_epoch: Optional[int] = None
                                 ) -> Optional[ProductionCollaborators]:
    """Rebuild the production collaborators for one durable campaign.

    The prepared roots live in the durable approval records (the prepare
    step recorded each root), so a NEW server process can adopt a campaign
    launched by an earlier one and execute its approved operations through
    the real Phase 31 caller-side driver.
    """
    scheduler = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=Path(data_dir))
    state = scheduler.load_state()
    if state is None:
        return None
    try:
        program, _path = read_program(data_dir, state.program_id)
    except LaunchRefusal:
        return None
    handle = handle_for_program(program)
    evidence = read_scope_evidence(data_dir, program, handle=handle)
    collaborators = ProductionCollaborators(
        data_dir=Path(data_dir), program=program, evidence=evidence,
        current_epoch=current_epoch, campaign_id=str(campaign_id))
    for approval in state.approvals:
        operation = dict(approval.get("operation") or {})
        root = str(operation.get("root", ""))
        asset = str(operation.get("asset", "") or approval.get("asset", ""))
        capability = str(operation.get("capability_id", "")
                         or approval.get("capability_id", ""))
        if root and asset and capability:
            # Approval fingerprints are operation identities, so two principal
            # actions on one asset/capability cannot overwrite each other.
            collaborators.roots[(asset, str(approval.get("fingerprint", "")))] = root
    return collaborators


def campaign_id_for(program_id: str, mode: str,
                    research_protocol: str = "") -> str:
    """A deterministic, launch-stable campaign id.

    The legacy two-argument identity is unchanged.  A new research protocol is
    part of the identity so an older durable campaign cannot be silently
    adopted as a different Stage A/Stage B research contract.
    """
    import hashlib
    material = "%s|%s" % (program_id, mode)
    if research_protocol:
        material += "|" + str(research_protocol)
    digest = hashlib.sha256(material.encode("utf-8")).hexdigest()[:12]
    return "camp-%s-%s" % (mode, digest)


def launch_campaign(*, data_dir: Path, program_id: str,
                    mode: str = CampaignMode.COVERAGE,
                    operator_policy: Optional[Mapping[str, Any]] = None,
                    model_assist: bool = False,
                    collaborators: Optional[SchedulerCollaborators] = None,
                    stop_event: Any = None,
                    current_epoch: Optional[int] = None
                    ) -> Dict[str, Any]:
    """Launch one autonomous campaign for one program.

    Returns the durable plan summary, the campaign status and whatever the
    campaign established.  A refusal is returned, not raised, so the GUI can
    show it beside the launch screen instead of failing a request.
    """
    if mode not in CAMPAIGN_MODES:
        return {"ok": False, "blocked": True,
                "error": "unknown campaign mode %r (one of: %s)"
                         % (mode, ", ".join(CAMPAIGN_MODES))}
    try:
        program, program_path = read_program(data_dir, program_id)
    except LaunchRefusal as exc:
        return {"ok": False, "blocked": True, "error": str(exc)}
    handle = handle_for_program(program)
    evidence = read_scope_evidence(data_dir, program, handle=handle)
    if not evidence.complete or evidence.error:
        # Fail closed for target-facing work: no plan is built from a scope
        # that could not be established.
        return {"ok": False, "blocked": True,
                "error": evidence.error or
                "the current published scope could not be read",
                "scope_complete": False}
    plan = build_campaign_plan(program=program, evidence=evidence,
                               mode=mode, operator_policy=operator_policy,
                               model_assist=model_assist).to_dict()
    campaign_id = campaign_id_for(
        str(program.get("program_id", "")), mode,
        research_protocol=str(plan.get("research_protocol", "")))
    if collaborators is None:
        collaborators = ProductionCollaborators(
            data_dir=Path(data_dir), program=program, evidence=evidence,
            current_epoch=current_epoch, campaign_id=campaign_id)
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=data_dir,
                                  collaborators=collaborators,
                                  stop_event=stop_event,
                                  model_provider=research_provider_for(
                                      Path(data_dir), plan))
    state = scheduler.launch(plan)
    report = scheduler.report()
    return {
        "ok": state.status not in ("blocked",),
        "campaign_id": campaign_id,
        "mode": mode,
        "status": state.status,
        "terminal_reason": state.terminal_reason,
        # A plain dict on the wire: the GUI and the CLI both cross JSON,
        # and a callable object in the payload would make the server's
        # serializer fail AFTER the dispatch succeeded -- a closed
        # connection the browser reports as "Failed to fetch", which is
        # exactly the defect this shape prevents.
        "plan_summary": _summary(plan),
        "pending_input_requests": [
            dict(r) for r in (report or {}).get(
                "pending_operator_requests", [])],
        "pending_approvals": [
            dict(a) for a in (report or {}).get("pending_approvals", [])],
        "unresolved": [dict(u) for u in (report or {}).get("unresolved", [])],
        "hypotheses": [dict(h) for h in state.hypotheses],
        "chains": [dict(c) for c in state.chains],
        "report": report,
    }


def _summary(plan: Mapping[str, Any]) -> Dict[str, Any]:
    budget = plan.get("budget") or {}
    return {
        "program_id": plan.get("program_id", ""),
        "program_name": plan.get("program_name", ""),
        "mode": plan.get("mode", ""),
        "mode_policy": dict(plan.get("mode_policy") or {}),
        "research_protocol": str(plan.get("research_protocol", "")),
        "planned_family_coverage": sorted({
            str(family)
            for asset in plan.get("assets") or ()
            for action in asset.get("actions") or ()
            for family in action.get("vulnerability_families") or ()}),
        "scope_validated": bool(plan.get("scope_complete")),
        "eligible_asset_count": len(plan.get("assets") or ()),
        "excluded_asset_count": len(plan.get("excluded_assets") or ()),
        "planned_capability_coverage": sorted({
            str(a.get("capability_id", ""))
            for asset in plan.get("assets") or ()
            for a in asset.get("actions") or ()}),
        "planned_action_count": sum(len(a.get("actions") or ())
                                    for a in plan.get("assets") or ()),
        "effective_limits": {
            "campaign_total_requests": budget.get(
                "campaign_total_requests", 0),
            "per_asset_requests": budget.get("per_asset_requests", 0),
            "per_action_requests": budget.get("per_action_requests", 0),
            "requests_per_window": budget.get("requests_per_window", 0),
            "window_seconds": budget.get("window_seconds", 0),
        },
        "unknown_limits": [dict(u) for u in
                           budget.get("unknown_limits") or ()],
        "model_assist": bool(plan.get("model_assist")),
        "blockers": list(plan.get("blockers") or ()),
        "notes": list(plan.get("notes") or ()),
    }


def campaign_state(data_dir: Path, campaign_id: str, *,
                   view_limit: int = LIVE_VIEW_LIMIT,
                   include_report: bool = False) -> Optional[
        Mapping[str, Any]]:
    """The durable state of one launched campaign, for the live view.

    The live view is BOUNDED, because the full record is not a view.  The
    live ``camp-comprehensive-e02551cca4b5`` carries 22,569 candidate edges
    (21.4 MB) and a 53 MB ``report.json``; the Operator Console renders this
    payload on every refresh, so returning it whole made one console view
    cost ~162 MB of decode and re-serialization -- for a dashboard that
    shows a handful of counts.

    Three rules keep a bounded view honest:

    * the TRUE totals are always reported (``totals``), so a count never
      becomes a cap: a console that shows "64 of 22569" is correct, and a
      CLI that reports a count reports the real one;
    * every bounded collection is reported as bounded (``bounded`` names
       the ones that were truncated), so a truncated list is never mistaken
       for a complete one;
    * the campaign report is NOT embedded by default: it is available
      through this call when the caller asks for it, because an operator
      choosing to export the report is making a different request from a
      console refreshing.

    ``include_report`` is that explicit request.
    """
    scheduler = CampaignScheduler(campaign_id=campaign_id, data_dir=data_dir)
    state = scheduler.load_state()
    if state is None:
        return None
    # ``view_limit <= 0`` means "carry the whole collection", which is the
    # explicit opt-out for a caller that genuinely wants it all (an export,
    # not a console refresh).  The live default is ``LIVE_VIEW_LIMIT``.
    limit = int(view_limit)
    cap = limit if limit > 0 else None
    from agent.multi_class_research import public_evidence_projection
    edges = [{"edge": dict(e), "validation": dict(v)}
             for e, v in zip(state.candidate_edges, state.edge_validations)]
    collections = {
        "coverage": [c.to_dict() for c in state.coverage],
        "family_coverage": [dict(v) for v in state.family_coverage],
        "observations": [public_evidence_projection(o.to_dict())
                         for o in state.observations],
        "hypotheses": [dict(h) for h in state.hypotheses],
        "chains": [dict(c) for c in state.chains],
        "candidate_relationships": edges,
        "candidate_findings": [dict(f) for f in state.candidate_findings],
        "verification_requests": [dict(r) for r in
                                  state.verification_requests],
        "verification_outcomes": [dict(o) for o in
                                  state.verification_outcomes],
        "differential_results": [dict(d) for d in
                                 state.differential_results],
        "recent_events": [dict(e) for e in
                          (state.events[-limit:] if limit > 0
                           else state.events)],
        "follow_up_proposals": [dict(p) for p in state.follow_up_proposals],
        "unresolved_transitions": [dict(u) for u in
                                   state.unresolved_transitions],
        # These two are the operator's actionable queues: a cap that hides a
        # pending approval or an unanswered input request would stop the
        # campaign's own progress, so they are never truncated.
        "input_requests": [dict(r) for r in state.input_requests],
        "approvals": [dict(a) for a in state.approvals],
    }
    totals = {name: len(items) for name, items in collections.items()}
    bounded: List[str] = []
    for name in ("coverage", "family_coverage", "observations", "hypotheses",
                 "chains", "candidate_relationships", "follow_up_proposals",
                 "unresolved_transitions"):
        if cap is not None and len(collections[name]) > cap:
            collections[name] = collections[name][:cap]
            bounded.append(name)
    payload: Dict[str, Any] = {
        "schema_version": LAUNCH_SCHEMA_VERSION,
        "campaign_id": state.campaign_id,
        "program_id": state.program_id,
        "mode": state.mode,
        "status": state.status,
        "plan": dict(state.plan),
        "plan_summary": _summary(state.plan),
        "terminal_reason": state.terminal_reason,
        "iterations": state.iterations,
        "paused_by": state.paused_by,
        "differential_summary": dict(state.differential_summary),
        "research_protocol": str(state.plan.get("research_protocol", "")),
        "research_state": dict(state.research_state),
        "budgets": dict(state.budgets),
        "totals": dict(totals, **{
            "events": len(state.events),
            "events_compacted": bool(state.events_compacted),
            "attempts": len(state.attempts),
            "parked": len(state.parked),
        }),
        "view_limit": limit,
        "bounded": list(bounded),
    }
    payload.update(collections)
    # W3 request 1: the adaptive-research ledger's durable location and shape
    # are part of the campaign state projection, so the operator (and a
    # restarted process) can see WHERE the hypothesis record lives without
    # guessing a path.  It is a read-only projection: the ledger itself stays
    # the authority and this view never re-derives a status.
    from agent import adaptive_research_runtime as _adaptive
    payload["adaptive_research"] = _adaptive.ledger_projection(
        Path(data_dir) / "autonomous_campaigns" / str(campaign_id))
    if include_report:
        payload["report"] = scheduler.report()
        payload["report_included"] = True
    else:
        payload["report"] = None
        payload["report_included"] = False
        payload["report_available"] = scheduler.report_path().is_file()
    return public_evidence_projection(payload)
