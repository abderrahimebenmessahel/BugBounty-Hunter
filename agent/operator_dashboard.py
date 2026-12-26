"""Operator dashboard: read-only presentation over the campaign manager.

This module renders views.  It is a presentation layer and nothing else:

* it never sends an HTTP request, opens a socket, or spawns a subprocess;
* it never creates, widens or re-issues an authorization envelope;
* it never records an approval, never debits a budget, never selects a target;
* it holds no security state of its own.  Every value it returns is derived
  from persisted records by :class:`~agent.campaign_manager.CampaignManager`.

Every UI input is treated as untrusted: campaign ids, target urls and
capability ids are resolved against the persisted canonical records before
anything is displayed, and a value that does not resolve is shown as
``UNAVAILABLE`` rather than being inferred.

AI-sourced content is always labelled ``NON-AUTHORITATIVE``.  Deterministic
content is labelled by its origin.  The two are never collapsed, and an AI
statement is never displayed where an authorization fact would be expected.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Mapping, MutableMapping, Optional, \
    Sequence, Tuple

from agent.campaign_manager import (
    CampaignManager, CampaignState, DerivedState, ReadinessCheck,
    compute_readiness, derive_state,
)

DASHBOARD_SCHEMA_VERSION = "bbh-operator-dashboard-v1"

#: The three target concepts the explorer must never conflate.
TARGET_CONCEPTS: Tuple[str, ...] = ("IN_SCOPE", "EVIDENCE_SUPPORTED", "AUTHORIZED")

#: Provenance labels that are never merged.
PROVENANCE_LABELS: Tuple[str, ...] = (
    "AI-PROPOSED", "AI-DERIVED", "DETERMINISTIC", "TRUSTED_EVIDENCE",
    "HUMAN APPROVED", "AUTHORIZED", "EXECUTED",
)

_NON_AUTHORITATIVE: Tuple[str, ...] = ("AI-PROPOSED", "AI-DERIVED")


@dataclass(frozen=True)
class ViewRow:
    """One row of any dashboard view.  ``unavailable`` beats invention."""

    label: str
    value: str
    provenance: str
    unavailable: bool = False

    def to_dict(self) -> dict:
        return {"label": self.label, "value": self.value,
                "provenance": self.provenance,
                "non_authoritative": self.provenance in _NON_AUTHORITATIVE,
                "unavailable": self.unavailable}


def _unavailable(label: str, reason: str = "not present in persisted records",
                 provenance: str = "DETERMINISTIC") -> ViewRow:
    return ViewRow(label, reason, provenance, unavailable=True)


def _row(label: str, value: Any, provenance: str = "DETERMINISTIC") -> ViewRow:
    return ViewRow(label, "" if value is None else str(value), provenance)


def _state_bucket(state: CampaignState) -> str:
    """Mission-control grouping of the 19 states into 9 operator buckets."""
    if state is CampaignState.FAILED_CLOSED:
        return "failed-closed"
    if state is CampaignState.CLOSED:
        return "completed"
    if state is CampaignState.EXPIRED:
        return "expired"
    if state in (CampaignState.BLOCKED, CampaignState.BUDGET_EXHAUSTED):
        return "blocked"
    if state is CampaignState.AWAITING_APPROVAL:
        return "awaiting approval"
    if state in (CampaignState.AWAITING_AUTHORIZATION, CampaignState.AUTHORIZED):
        return "awaiting authorization"
    if state in (CampaignState.EXECUTING, CampaignState.EVIDENCE_RETAINED):
        return "executing"
    if state is CampaignState.NEEDS_MORE_EVIDENCE:
        return "needs-more-evidence"
    return "active"


class OperatorDashboard:
    """Read-only views over one campaign manager.

    Constructed with a manager; every method returns plain data (or rows) that
    a terminal, HTML or JSON renderer can consume.  Nothing here mutates a
    campaign, and nothing here can: the manager exposes no mutation method to
    this class because the dashboard only calls its read methods.

    Every view payload carries ``network_requests_made_by_this_view: 0`` and
    ``authority_created_by_this_view: 0``.  The decorator below makes those
    declarations structural rather than per-view, so a new view cannot forget
    them and a reader can always hold the presentation layer to its own claim.
    """

    def __init__(self, manager: CampaignManager) -> None:
        self._manager = manager

    @staticmethod
    def _view(method):
        """Attach the presentation layer's two standing declarations."""

        def wrapper(*args, **kwargs):
            payload = method(*args, **kwargs)
            if isinstance(payload, MutableMapping):
                payload.setdefault("network_requests_made_by_this_view", 0)
                payload.setdefault("authority_created_by_this_view", 0)
            return payload

        wrapper.__name__ = method.__name__
        wrapper.__doc__ = method.__doc__
        return wrapper

    # -- 9. Mission control ---------------------------------------------

    @_view
    def mission_control(self) -> Mapping[str, object]:
        """The main operator view: every campaign grouped by state bucket."""
        rows = self._manager.list_campaigns()
        buckets: Dict[str, List[Mapping[str, object]]] = {}
        for row in rows:
            buckets.setdefault(_state_bucket(CampaignState(row["state"])), []).append(row)
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "mission_control",
            "campaign_count": len(rows),
            "buckets": [
                {"bucket": bucket,
                 "campaigns": buckets.get(bucket, []),
                 "count": len(buckets.get(bucket, []))}
                for bucket in ("active", "blocked", "awaiting approval",
                               "awaiting authorization", "executing",
                               "needs-more-evidence", "completed", "expired",
                               "failed-closed")
            ],
        }

    # -- 10. Campaign detail --------------------------------------------

    @_view
    def campaign_detail(self, campaign_id: str) -> Mapping[str, object]:
        """Identity, objective, target, evidence, approval, authorization."""
        inspection = self._manager.inspect_campaign(campaign_id)
        record = inspection["record"]
        session = inspection["session"]
        derived: Mapping[str, object] = inspection["derived_state"]

        envelope_payload = session.get("envelope")
        envelope_rows: List[ViewRow] = []
        if envelope_payload:
            envelope_rows = [
                _row("envelope state", "received"),
                _row("authorization reference",
                     envelope_payload.get("authorization_provenance")),
                _row("expiration", envelope_payload.get("expiration_epoch")),
                _row("request budget",
                     "%s of %s consumed"
                     % (envelope_payload.get("requests_consumed"),
                        envelope_payload.get("max_total_requests"))),
                _row("authorized targets",
                     ", ".join(envelope_payload.get("authorized_targets", []))),
                _row("authorized methods",
                     ", ".join(envelope_payload.get("allowed_methods", []))),
                _row("safety policy",
                     ", ".join(envelope_payload.get("safety_policy", [])) or
                     "(none declared - closed)"),
            ]
        else:
            envelope_rows = [_unavailable("envelope state",
                                          "no authorization envelope received")]

        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "campaign_detail",
            "campaign_id": campaign_id,
            "identity": [
                _row("campaign ID", record.get("campaign_id")),
                _row("program ID", record.get("program_id")),
                _row("snapshot ID", record.get("snapshot_id") or "(unset)"),
                _row("scope fingerprint", record.get("scope_fingerprint")),
                _row("campaign fingerprint", record.get("campaign_fingerprint")),
            ],
            "objective": [
                _row("capability", record.get("capability_id")),
                _row("semantic objective", record.get("objective")),
            ],
            "target": self._target_rows(campaign_id, inspection),
            "evidence": [
                _row("retained evidence references",
                     len(session.get("evidence", ()))),
                _row("semantic artifacts",
                     len(session.get("semantic_artifacts", ()))),
                _row("research requirements",
                     ", ".join(session.get("research_requirements", ()))
                     or "(none open)"),
                _row("evidence gaps",
                     derived.get("blocker") or "(none)"),
            ],
            "approval": [
                _row("required approval", "human approval for the exact operation"),
                _row("approval state",
                     "recorded" if record.get("approval_reference")
                     else "not_recorded"),
                _row("approval reference",
                     record.get("approval_reference") or "(not supplied)"),
            ],
            "authorization": envelope_rows,
            "state": derived,
            "readiness": inspection["readiness"],
        }

    def _target_rows(self, campaign_id: str,
                     inspection: Mapping[str, object]) -> List[ViewRow]:
        session: Mapping[str, object] = inspection["session"]
        selection = session.get("selection")
        selected = selection.get("selected") if selection else None
        if selected:
            rows = [
                _row("selected target", selected.get("target_url")),
                _row("selection rule",
                     selection.get("selection_rule") if selection else None),
            ]
        else:
            rows = [
                _unavailable("selected target", "no deterministic selection"),
                _row("selection rule",
                     selection.get("selection_rule") if selection else None),
            ]
        scope_result = selected.get("authorization_result") if selected else None
        rows.append(_row("scope validation result", scope_result or "unknown"))
        evidence_count = 0
        try:
            summary = self._manager.inspect_evidence(
                inspection["record"].get("program_id"))
            evidence_count = summary.observed_link_count
        except Exception:
            evidence_count = 0
        rows.append(_row("target suitability evidence",
                         "%d retained observation(s)" % evidence_count))
        return rows

    # -- 11. Approval center --------------------------------------------

    @_view
    def approval_center(self) -> Mapping[str, object]:
        """Pending approvals, with the exact operation being decided."""
        rows = self._manager.list_campaigns()
        pending: List[Mapping[str, object]] = []
        for row in rows:
            if row.get("state") != CampaignState.AWAITING_APPROVAL.value:
                continue
            campaign_id = row.get("campaign_id", "")
            try:
                inspection = self._manager.inspect_campaign(campaign_id)
            except Exception as exc:
                pending.append({"campaign_id": campaign_id,
                                "unavailable": True, "reason": str(exc)})
                continue
            record = inspection["record"]
            session = inspection["session"]
            request = session.get("approval_request") or {}
            capability_id = record.get("capability_id", "")
            from agent.authorized_operation_capabilities import CAPABILITY_INDEX
            capability = CAPABILITY_INDEX.get(capability_id)
            pending.append({
                "campaign_id": campaign_id,
                "program_id": record.get("program_id"),
                "capability": capability_id,
                "objective": record.get("objective"),
                "exact_target": request.get("target_url")
                                 or record.get("selected_target") or "(unset)",
                "exact_operation": request.get("operation_class", ""),
                "methods": list(request.get("methods", [])),
                "request_budget": request.get("max_requests", ""),
                "required_evidence": list(request.get("approval_requirements", [])),
                "risks_and_safety_restrictions":
                    list(capability.forbidden) if capability else [],
                "provenance": "the capability contract pins these requirements "
                              "verbatim; the engine records no decision",
                "expiration": "the capability contract requires a finite "
                              "authorization expiration",
                "approval_state": "pending human decision",
                "non_authoritative": False,
            })
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "approval_center",
            "pending_approvals": pending,
            "note": ("this view displays pending decisions; the approval "
                     "action itself calls the existing approval boundary and "
                     "is not available from the dashboard"),
        }

    # -- 12. Authorization center ---------------------------------------

    @_view
    def authorization_center(self, campaign_id: str) -> Mapping[str, object]:
        """Approval and authorization, always shown as distinct concepts.

        Two states are presented without ever merging them.  With an
        envelope received, the full authorized operation is shown so the
        operator can review exactly what was granted.  With no envelope --
        the prepared campaign -- the *proposed* operation is read from the
        preparation artifact this tree's operator-side tool persisted
        (``prepared_campaign.json``), shown as a proposal with its missing
        operator inputs named explicitly.  A proposal is never dressed up
        as an authorization: every row it contributes is labelled
        ``PROPOSED`` and the missing-input rows are the only place an
        approval or authorization reference could ever appear -- they do
        not, because none exists.
        """
        inspection = self._manager.inspect_campaign(campaign_id)
        record = inspection["record"]
        session = inspection["session"]
        envelope_payload = session.get("envelope")
        rows = [
            _row("approval status",
                 "recorded" if record.get("approval_reference")
                 else "not_recorded", "HUMAN APPROVED" if
                 record.get("approval_reference") else "DETERMINISTIC"),
            _row("independent authorization status",
                 "received" if envelope_payload else "missing"),
        ]
        if envelope_payload:
            rows.extend([
                _row("requested envelope",
                     "prepared by the engine; issued outside it"),
                _row("envelope received", envelope_payload.get("envelope_id")),
                _row("envelope expired",
                     "no" if envelope_payload.get("expiration_epoch")
                     else "unknown"),
                _row("envelope budget",
                     "%s of %s consumed"
                     % (envelope_payload.get("requests_consumed"),
                        envelope_payload.get("max_total_requests"))),
                _row("per-operation request bound",
                     envelope_payload.get("per_operation_max_requests")),
                _row("credential policy",
                     envelope_payload.get("credential_policy")),
                _row("redirect policy",
                     envelope_payload.get("redirect_policy")),
                _row("expiration_epoch",
                     envelope_payload.get("expiration_epoch")),
                _row("operation identity",
                     envelope_payload.get("operation_identity")),
                _row("authorization provenance",
                     envelope_payload.get("authorization_provenance")),
                _row("target selection rule",
                     envelope_payload.get("target_selection_rule")),
                _row("authorized targets",
                     ", ".join(envelope_payload.get("authorized_targets", []))),
                _row("authorized methods",
                     ", ".join(envelope_payload.get("allowed_methods", []))),
                _row("safety policy",
                     ", ".join(envelope_payload.get("safety_policy", []))),
            ])
        else:
            rows.extend([
                _unavailable("requested envelope", "not yet prepared"),
                _unavailable("envelope received", "no authorization envelope"),
                _unavailable("envelope budget", "no authorization envelope"),
                _unavailable("per-operation request bound",
                             "no authorization envelope"),
                _unavailable("credential policy",
                             "no authorization envelope"),
                _unavailable("redirect policy",
                             "no authorization envelope"),
                _unavailable("expiration_epoch",
                             "no authorization envelope"),
                _unavailable("operation identity",
                             "no authorization envelope"),
                _unavailable("authorized targets", "no authorization envelope"),
                _unavailable("authorized methods", "no authorization envelope"),
                _unavailable("safety policy", "no authorization envelope"),
            ])
            # The prepared operation, read from this tree's preparation
            # artifact and shown as a proposal with its blockers.
            proposal = self._prepared_proposal()
            if proposal is None:
                rows.append(_unavailable(
                    "proposed operation",
                    "no preparation artifact in this tree; prepare the "
                    "campaign first"))
            else:
                target = proposal.get("target") or {}
                capability = proposal.get("capability") or {}
                budget = proposal.get("budget") or {}
                program = proposal.get("program") or {}
                rows.extend([
                    _row("proposed program",
                         "%s (id %s)" % (program.get("name"),
                                         program.get("id")), "PROPOSED"),
                    _row("proposed target", target.get("url"), "PROPOSED"),
                    _row("proposed capability",
                         capability.get("capability_id"), "PROPOSED"),
                    _row("proposed methods",
                         ", ".join(capability.get("methods") or []), "PROPOSED"),
                    _row("proposed budget",
                         "%s total / %s per operation"
                         % (budget.get("max_total_requests"),
                            budget.get("per_operation_max_requests")),
                         "PROPOSED"),
                    _row("proposed credential policy",
                         capability.get("credential_policy"), "PROPOSED"),
                    _row("proposed redirect policy",
                         capability.get("redirect_policy"), "PROPOSED"),
                    _row("proposed expiry", proposal.get("expiry"), "PROPOSED"),
                    _row("proposed objective",
                         proposal.get("objective"), "PROPOSED"),
                    _row("scope evidence (current)",
                         proposal.get("scope_evidence_summary") or
                         "see the preparation artifact", "PROPOSED"),
                    _row("missing operator input",
                         "approval reference (recorded out of band; the "
                         "engine never invents one)", "PROPOSED"),
                    _row("missing operator input",
                         "authorization reference, distinct from the "
                         "approval binding", "PROPOSED"),
                    _row("issuance path",
                         "bbh campaign envelope <campaign_id> --file "
                         "envelope.json (the authority that issues the "
                         "envelope remains outside this GUI)", "PROPOSED"),
                ])
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "authorization_center",
            "campaign_id": campaign_id,
            "rows": [r.to_dict() for r in rows],
            # The flat fields the GUI's authorization card renders directly.
            "envelope_id": (envelope_payload or {}).get("envelope_id", ""),
            "authorized": bool(envelope_payload),
            "capability_id": record.get("capability_id"),
            "scope_pinned_to": record.get("scope_fingerprint"),
            "target_url": record.get("selected_target") or "",
            "max_total_requests": (envelope_payload or {}).get(
                "max_total_requests", 0),
            "expires_at": (envelope_payload or {}).get("expiration_epoch"),
            "may_prepare_request": True,
            "may_issue_authorization": False,
            "note": ("the dashboard prepares a request; the authority that "
                     "issues an envelope remains outside the campaign engine"),
        }

    def _prepared_proposal(self) -> Optional[Mapping[str, object]]:
        """This tree's preparation artifact, or None.  A read-only read of a
        file the operator-side preparation tool wrote; nothing is inferred
        when it is absent, and no reference it could carry is displayed."""
        import json
        from pathlib import Path
        artifact = self._manager.tree_root / "prepared_campaign.json"
        if not artifact.is_file():
            return None
        try:
            payload = json.loads(artifact.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            return None
        dossier = payload.get("dossier") if isinstance(payload, Mapping) \
            else None
        if not isinstance(dossier, Mapping):
            return None
        evidence = payload.get("scope_evidence") or {}
        dossier = dict(dossier)
        dossier["scope_evidence_summary"] = (
            "HackerOne public GraphQL, retrieved %s; asset %s in current "
            "published scope: %s" % (
                evidence.get("retrieved_utc", "unknown"),
                (dossier.get("target") or {}).get("url", "").split("/")[2],
                (dossier.get("target") or {}).get("in_current_published_scope"))
            if evidence else None)
        return dossier

    # -- 13. Target explorer --------------------------------------------

    @_view
    def target_explorer(self, campaign_id: str) -> Mapping[str, object]:
        """All discovered targets with the three concepts kept distinct."""
        inspection = self._manager.inspect_campaign(campaign_id)
        record = inspection["record"]
        session = inspection["session"]
        discovery = self._manager.discover_targets(campaign_id)
        decision = self._manager.rank_targets(campaign_id)
        envelope_payload = session.get("envelope")
        authorized = frozenset(envelope_payload.get("authorized_targets", ())) \
            if envelope_payload else frozenset()
        selected_url = record.get("selected_target") or ""

        evidence_urls: frozenset = frozenset()
        try:
            summary = self._manager.inspect_evidence(record["program_id"])
            evidence_urls = frozenset(summary.target_urls)
        except Exception:
            evidence_urls = frozenset()

        rows = []
        for candidate in decision.candidates:
            rows.append({
                "target_url": candidate.target_url,
                "target_type": "https endpoint",
                "scope_status": "IN_SCOPE",
                "evidence_supported":
                    "EVIDENCE_SUPPORTED" if any(
                        url.startswith(candidate.target_url.rstrip("/") + "/")
                        or url == candidate.target_url for url in evidence_urls)
                    else "no retained evidence",
                "authorized": "AUTHORIZED" if candidate.target_url in authorized
                              else "not authorized",
                "deterministic_ranking_factors": [r.to_dict() for r in candidate.reasons],
                "rank": candidate.rank,
                "score": candidate.score,
                "selection_status":
                    "selected" if candidate.target_url == selected_url
                    else "candidate",
                "rejection_reason": "",
            })
        for rejected in decision.rejected:
            reason = next((r.value for r in rejected.reasons if not r.satisfied), "")
            rows.append({
                "target_url": rejected.target_url,
                "target_type": "https endpoint",
                "scope_status": "IN_SCOPE",
                "evidence_supported": "not assessed",
                "authorized": "not authorized",
                "deterministic_ranking_factors": [r.to_dict() for r in rejected.reasons],
                "rank": rejected.rank,
                "score": rejected.score,
                "selection_status": "rejected",
                "rejection_reason": reason,
            })
        for rej in discovery.rejected:
            rows.append({
                "target_url": rej.scope_source_value,
                "target_type": rej.scope_source_type,
                "scope_status": "refused at discovery",
                "evidence_supported": "not assessed",
                "authorized": "not authorized",
                "deterministic_ranking_factors": [],
                "rank": 0,
                "score": 0,
                "selection_status": "refused",
                "rejection_reason": rej.reason_code,
            })
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "target_explorer",
            "campaign_id": campaign_id,
            "discovery_id": discovery.discovery_id,
            "targets": rows,
            "concepts": list(TARGET_CONCEPTS),
            "note": ("IN_SCOPE, EVIDENCE_SUPPORTED and AUTHORIZED are three "
                     "different concepts; in-scope is never displayed as "
                     "authorized"),
        }

    # -- 14. Evidence explorer ------------------------------------------

    @_view
    def evidence_explorer(self, campaign_id: str, *,
                          program_filter: Optional[str] = None,
                          origin_filter: Optional[str] = None,
                          requirement_filter: Optional[str] = None
                          ) -> Mapping[str, object]:
        """Retained evidence, filterable, with origin always labelled."""
        inspection = self._manager.inspect_campaign(campaign_id)
        record = inspection["record"]
        session = inspection["session"]
        program_id = program_filter or record["program_id"]
        if program_id != record["program_id"]:
            # A UI may not point this view at another program's evidence.
            return {
                "schema_version": DASHBOARD_SCHEMA_VERSION,
                "view": "evidence_explorer",
                "campaign_id": campaign_id,
                "refused": True,
                "reason": "cross-program evidence request refused",
                "program_id": record["program_id"],
            }
        summary = self._manager.inspect_evidence(program_id)
        requirements = list(session.get("research_requirements", ()))
        if requirement_filter:
            requirements = [r for r in requirements if requirement_filter in r]

        rows = []
        for url in summary.target_urls:
            rows.append({
                "target_url": url,
                "program_id": summary.program_id,
                "source": "retained observed-link store",
                "evidence_origin": "retained_http_response",
                "semantic_type": "baseline_behavior",
                "requirement": next((r for r in requirements if r), ""),
                "scope_fingerprint": record["scope_fingerprint"],
                "snapshot": record["snapshot_id"] or "(unset)",
                "historical": True,
                "origin_label": "HISTORICAL/RECONSTRUCTED - never current "
                                "authorization",
            })
        for artifact in session.get("semantic_artifacts", ()):
            payload = dict(artifact) if isinstance(artifact, Mapping) else {}
            rows.append({
                "target_url": payload.get("target_url", ""),
                "program_id": summary.program_id,
                "source": payload.get("source_reference_id", ""),
                "evidence_origin": payload.get("evidence_origin",
                                               "structured_application_evidence"),
                "semantic_type": payload.get("semantic_type", ""),
                "requirement": "",
                "scope_fingerprint": record["scope_fingerprint"],
                "snapshot": record["snapshot_id"] or "(unset)",
                "historical": False,
                "origin_label": "TRUSTED_EVIDENCE",
            })
        if origin_filter:
            rows = [r for r in rows if origin_filter in r["evidence_origin"]]
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "evidence_explorer",
            "campaign_id": campaign_id,
            "program_id": program_id,
            "observed_link_count": summary.observed_link_count,
            "source_result_ids": list(summary.source_result_ids),
            "evidence": rows,
            "gaps": [b for b in [inspection["derived_state"]["blocker"]] if b],
        }

    # -- 15. Evidence graph ---------------------------------------------

    @_view
    def evidence_graph(self, campaign_id: str) -> Mapping[str, object]:
        """Read-only graph over persisted relationships.  None invented."""
        inspection = self._manager.inspect_campaign(campaign_id)
        record = inspection["record"]
        session = inspection["session"]
        program_id = record["program_id"]
        nodes: List[Mapping[str, object]] = []
        edges: List[Mapping[str, object]] = []

        def node(kind: str, identity: str, **extra: Any) -> None:
            nodes.append({"kind": kind, "id": identity, **extra})

        node("Program", program_id)
        node("Scope", record["scope_fingerprint"] or "(unset)")
        node("Snapshot", record["snapshot_id"] or "(unset)")
        node("Campaign", campaign_id)
        edges.append({"source": program_id, "target": campaign_id,
                      "relation": "owns"})
        edges.append({"source": program_id,
                      "target": record["scope_fingerprint"] or "(unset)",
                      "relation": "declares"})
        if record.get("snapshot_id"):
            edges.append({"source": program_id, "target": record["snapshot_id"],
                          "relation": "snapshotted_at"})
        if session.get("envelope"):
            envelope_id = session["envelope"].get("envelope_id", "")
            node("Authorization", envelope_id)
            edges.append({"source": envelope_id, "target": campaign_id,
                          "relation": "bounds"})
        if record.get("approval_reference"):
            node("Approval", record["approval_reference"])
            edges.append({"source": record["approval_reference"],
                          "target": campaign_id, "relation": "approved"})
        selection = session.get("selection")
        selected = selection.get("selected") if selection else None
        if selected:
            target_url = selected.get("target_url", "")
            node("Target", target_url)
            edges.append({"source": campaign_id, "target": target_url,
                          "relation": "selected"})
        for evidence in session.get("evidence", ()):
            payload = dict(evidence) if isinstance(evidence, Mapping) else {}
            identity = payload.get("evidence_id") or payload.get("result_id") \
                or payload.get("source_result_id") or ""
            if not identity:
                continue
            node("Evidence", identity)
            edges.append({"source": identity,
                          "target": selected.get("target_url", "") if selected
                          else campaign_id,
                          "relation": "retained_for"})
        # Relationship classes that are NOT persisted for this campaign are
        # shown as unavailable, never inferred from shape or text.
        unavailable: List[str] = []
        for kind in ("Observation", "Endpoint", "Host", "Path", "Parameter",
                     "Semantic Artifact", "Research Requirement", "Hypothesis",
                     "Candidate", "Execution", "Finding"):
            if not any(n["kind"] == kind for n in nodes):
                unavailable.append(kind)
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "evidence_graph",
            "campaign_id": campaign_id,
            "nodes": nodes,
            "edges": edges,
            "unavailable_node_kinds": unavailable,
            "note": ("edges come from persisted records only; a relationship "
                     "that is not on disk is shown as unavailable, never "
                     "inferred"),
        }

    # -- 16. Timeline + replay ------------------------------------------

    @_view
    def timeline(self, campaign_id: str) -> Mapping[str, object]:
        """Every recorded campaign event, in order, with replay status."""
        try:
            events = tuple(self._manager.replay(campaign_id).get("events", ()))
            chain_status = "VERIFIED"
            failure = ""
        except Exception as exc:
            events = ()
            chain_status = "FAILED_CLOSED"
            failure = str(exc)
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "timeline",
            "campaign_id": campaign_id,
            "chain_status": chain_status,
            "failure": failure,
            "events": events,
            "replay_note": ("replay uses the existing deterministic replay "
                            "mechanism; a failed chain is shown as "
                            "FAILED_CLOSED and is never reconstructed "
                            "heuristically"),
        }

    # -- 17. Research loop (NEEDS_MORE_EVIDENCE) ------------------------

    @_view
    def research_loop(self, campaign_id: str) -> Mapping[str, object]:
        """Evidence -> Gap -> Requirement -> Approval -> Authorization loop."""
        inspection = self._manager.inspect_campaign(campaign_id)
        session = inspection["session"]
        derived: Mapping[str, object] = inspection["derived_state"]
        requirements = list(session.get("research_requirements", ()))
        stages = [
            {"stage": "Evidence",
             "state": "present" if session.get("evidence") else "absent",
             "detail": "%d retained reference(s)" % len(session.get("evidence", ()))},
            {"stage": "Gap",
             "state": "present" if derived.get("blocker") else "absent",
             "detail": derived.get("blocker") or "no open blocker"},
            {"stage": "Requirement",
             "state": "present" if requirements else "absent",
             "detail": ", ".join(requirements) or "(none open)"},
            {"stage": "Research Task",
             "state": "present" if session.get("approval_request") else "absent",
             "detail": "approval packet prepared" if session.get("approval_request")
             else "not prepared"},
            {"stage": "Approval",
             "state": "recorded" if inspection["record"].get("approval_reference")
             else "pending",
             "detail": inspection["record"].get("approval_reference")
             or "awaiting human decision"},
            {"stage": "Authorization",
             "state": "received" if session.get("envelope") else "missing",
             "detail": (session.get("envelope") or {}).get("envelope_id", "")
             if session.get("envelope") else "awaiting independent issuance"},
        ]
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "research_loop",
            "campaign_id": campaign_id,
            "stages": stages,
            "why_the_campaign_stopped": derived.get("blocker")
            or "the campaign has not stopped",
            "deterministic_explanation": derived.get("evidence", []),
            "note": ("stopping reasons are deterministic facts such as "
                     "'duplicate_parameter_semantics unavailable'; an "
                     "unsupported probability statement is never shown"),
        }

    # -- 18. AI reasoning panel -----------------------------------------

    @_view
    def ai_reasoning(self, campaign_id: str) -> Mapping[str, object]:
        """AI-sourced content, always labelled NON-AUTHORITATIVE."""
        inspection = self._manager.inspect_campaign(campaign_id)
        session = inspection["session"]
        rows: List[ViewRow] = []
        artifacts = session.get("semantic_artifacts", ())
        for artifact in artifacts:
            payload = dict(artifact) if isinstance(artifact, Mapping) else {}
            rows.append(_row("analysis", payload.get("observed_summary",
                                                     payload.get("reason", "")),
                             "AI-DERIVED"))
            rows.append(_row("provenance", payload.get("provenance_reference", ""),
                             "TRUSTED_EVIDENCE"))
            rows.append(_row("evidence reference",
                             payload.get("source_reference_id", ""),
                             "TRUSTED_EVIDENCE"))
        if not rows:
            rows = [_unavailable("analysis",
                                 "no AI-derived content is persisted for this "
                                 "campaign", "AI-PROPOSED")]
        rows.append(_row("authorization status",
                         "received" if session.get("envelope") else "missing",
                         "AUTHORIZED" if session.get("envelope") else
                         "DETERMINISTIC"))
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "ai_reasoning",
            "campaign_id": campaign_id,
            "rows": [r.to_dict() for r in rows],
            "labels": list(PROVENANCE_LABELS),
            "note": ("AI content is NON-AUTHORITATIVE and is never displayed "
                     "where an authorization fact would be expected"),
        }

    # -- 19. Capability matrix ------------------------------------------

    @_view
    def capability_matrix(self, campaign_id: Optional[str] = None
                          ) -> Mapping[str, object]:
        """The capability registry, with this campaign's readiness column."""
        from agent.authorized_operation_capabilities import (
            CAPABILITIES, CAPABILITY_INDEX, validate_capabilities)
        readiness = "registry self-check: %d violation(s)" % len(
            validate_capabilities())
        campaign_capability = ""
        available_evidence: Tuple[str, ...] = ()
        if campaign_id:
            try:
                inspection = self._manager.inspect_campaign(campaign_id)
                campaign_capability = inspection["record"].get("capability_id", "")
                artifacts = inspection["session"].get("semantic_artifacts", ())
                available_evidence = tuple(
                    str(a.get("semantic_type", "")) for a in artifacts
                    if isinstance(a, Mapping))
            except Exception:
                campaign_capability = ""
        rows = []
        for capability in CAPABILITIES:
            establishes = tuple(capability.establishes)
            missing = tuple(t for t in establishes if t not in available_evidence)
            rows.append({
                "capability": capability.capability_id,
                "objective": ", ".join(establishes),
                "required_semantics": list(establishes),
                "available_evidence": [t for t in establishes
                                       if t in available_evidence],
                "missing_evidence": list(missing),
                "approval_requirement": list(capability.approval_requirements),
                "authorization_requirement":
                    list(capability.authorization_requirements),
                "execution_route": "Phase 31 LiveValidationRunner (frozen)",
                "current_readiness": "THIS CAMPAIGN" if
                capability.capability_id == campaign_capability else
                ("EVIDENCE-REQUIRED" if missing else "CONTRACTED"),
                "non_authoritative": False,
            })
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "capability_matrix",
            "capabilities": rows,
            "registry_readiness": readiness,
            "note": ("capability definitions are the existing registry; this "
                     "view never duplicates them"),
        }

    # -- 20. Campaign readiness -----------------------------------------

    @_view
    def campaign_readiness(self, campaign_id: str,
                           live_runner_available: bool = False
                           ) -> Mapping[str, object]:
        """Eight deterministic checks.  UNKNOWN is never promoted to PASS."""
        inspection = self._manager.inspect_campaign(campaign_id)
        checks = self._manager.readiness(campaign_id, live_runner_available)
        unknown = [c.name for c in checks if c.result == "UNKNOWN"]
        failed = [c.name for c in checks if c.result == "FAIL"]
        return {
            "schema_version": DASHBOARD_SCHEMA_VERSION,
            "view": "campaign_readiness",
            "campaign_id": campaign_id,
            "checks": [c.to_dict() for c in checks],
            "unknown": unknown,
            "failed": failed,
            "overall": "PASS" if not unknown and not failed else
                       ("FAIL" if failed else "UNKNOWN"),
            "note": ("an UNKNOWN result is reported as UNKNOWN and is never "
                     "converted into PASS"),
        }


def validate_dashboard_contract() -> Tuple[str, ...]:
    """Self-check: the dashboard introduces no execution or authority path."""
    violations: List[str] = []
    import inspect
    source = inspect.getsource(OperatorDashboard)
    for forbidden in ("requests.get", "urllib.request.urlopen",
                      "http.client.HTTPConnection", "socket.socket",
                      "subprocess.Popen", "issue_campaign_authorization_envelope",
                      "envelope_issuance_authority",
                      "AutonomousHttpClient", "AutonomousScanner",
                      "AutonomousCrawler", "AutonomousExploitEngine"):
        if forbidden in source:
            violations.append("OperatorDashboard must not reference " + forbidden)
    # The dashboard must only call read-only manager methods.
    for mutation in ("create_campaign", "start_campaign", "select_target",
                     "build_plan", "request_approval", "receive_envelope",
                     "execute", "pause", "close", "record_approval_reference"):
        # Inspect the *call sites*: a method whose name merely appears in a
        # docstring is not a call.
        body = source[source.index("class OperatorDashboard"):]
        if ("self._manager." + mutation + "(") in body:
            violations.append("OperatorDashboard must not call " + mutation)
    if len(TARGET_CONCEPTS) != 3:
        violations.append("the three target concepts must stay distinct")
    if len(set(PROVENANCE_LABELS)) != len(PROVENANCE_LABELS):
        violations.append("provenance labels must never collapse")
    return tuple(violations)
