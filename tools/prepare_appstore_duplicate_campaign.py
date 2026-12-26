"""Prepare the first authorized live campaign: an app-store duplicate-key observation.

Program 13291 (nextcloud), asset ``apps.nextcloud.com``, capability
``controlled_duplicate_parameter_observation``.

WHY THIS CANDIDATE.  The reported help.nextcloud.com candidate was
re-evaluated and **rejected for this capability**: the current published
scope (verified 2026-10-27 through HackerOne's own public GraphQL, evidence
saved by ``tools/fetch_authoritative_scope.py`` into the campaign root)
instructs that newly discovered vulnerabilities on that Discourse asset be
submitted to the Discourse program and that the asset be used only for
reporting missing security updates.  A duplicate-query-key observation on
``/latest`` is a Discourse behaviour, so that target cannot carry this
capability's objective.  The app store is a first-party Nextcloud asset whose
server-side handling of the exact query key is **verifiable offline**: the
published source (github.com/nextcloud/appstore) shows ``CategoryAppListView``
reading ``request.GET.get("search")`` (Django QueryDict binds the *last*
occurrence of a duplicated key) and echoing the bound value into the
server-rendered page (result set, empty-result message, and preserved links).
No live probing is needed to know the observation is establishable.

WHAT THIS SCRIPT DOES, AND WHAT IT REFUSES TO DO.

``prepare()`` is safe to run offline at any time.  It creates a fresh
campaign root (the deterministic campaign id for this identity collides with
the closed historical page004 campaign ``camp-f0b62e65f16da87d``, which the
main registry still holds, so the established fresh-root pattern applies),
records the campaign, and persists the dossier and the authoritative scope
evidence.  It issues no authority, no envelope and no request; it imports no
network primitive.

``issue()`` performs the issuance that the v3 page004 pattern established:
the human ``LiveAuthorization``, the approval binding, the envelope minted
from the issuance authority, its receipt and the deterministic selection.
It **requires the operator's two references** -- ``approval_reference`` and
``authorization_reference`` -- as explicit arguments and refuses to run
without them.  This script never invents, defaults or substitutes an approval
reference, an authorization reference or an operator identity, and it is not
run by importing the module for any other purpose: ``python
tools/prepare_appstore_duplicate_campaign.py`` performs ``prepare()`` only.
"""

from __future__ import annotations

import json
import shutil
import sys
import time
from pathlib import Path
from typing import Any, Dict, Mapping, Optional

#: The tool lives in tools/ but imports from the repository root.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from scope_validator import ScopeValidator

from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.campaign_authorization_envelope import (
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_manager import CampaignManager, _deterministic_campaign_id
from agent.live_authorization import (
    CredentialPolicy, RedirectPolicy, validate_live_authorization)

# ---------------------------------------------------------------------------
# The exact proposed operation.  Every value here is an input the operator is
# asked to approve; none is derived from or fabricated as authority.
# ---------------------------------------------------------------------------

PROGRAM_ID = "13291"
PROGRAM_NAME = "nextcloud"
PROGRAM_HANDLE = "nextcloud"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TEST_CASE_ID = ("duplicate-parameter-get-search-apps-nextcloud-com-"
                "appstore-duplicate-v1")

HOSTNAME = "apps.nextcloud.com"
ALLOWED_PATHS = ("/",)

#: The exact key and the exact duplicated values the operator approves.
SEARCH_KEY = "search"
FIRST_OCCURRENCE = "notes"
SECOND_OCCURRENCE = "files"
AUTHORIZED_TARGETS = (
    "https://apps.nextcloud.com/?search=%s&search=%s"
    % (FIRST_OCCURRENCE, SECOND_OCCURRENCE),
)

#: One request: the capability's own max_requests, and the request budget the
#: objective technically needs (the duplicated key is observed in one GET).
MAX_TOTAL_REQUESTS = 1
PER_OPERATION_MAX_REQUESTS = 1

#: A fresh root, separate from every previous campaign workspace (the
#: page004 v1-v4 roots and the main ``data/`` tree).
ROOT = Path("data/campaign_appstore/duplicate_v1")

#: The authoritative current-scope evidence this dossier relies on, as
#: fetched by ``tools/fetch_authoritative_scope.py``.
SCOPE_EVIDENCE_SOURCE = Path(".scope_evidence/nextcloud.json")

CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]

EXPIRY_SECONDS = 3600  # one hour, the pattern the v2/v3 issuances used

#: The envelope's safety policy is the capability's own prohibitions PLUS
#: prohibitions specific to this observation.  The campaign gate refuses an
#: envelope whose safety policy is exactly the capability's prohibition set
#: (a self-conflicting operation), so the entries below must add at least one
#: prohibition the capability does not already declare.  Both are the
#: operator's rules for this observation, not relaxations.
SAFETY_POLICY = tuple(sorted(set(CAPABILITY.forbidden) | {
    # The catalogue changes over time; content that moves between two reads
    # is temporal drift, not duplicate-parameter semantics.
    "must not treat catalogue ordering changing between reads as "
    "duplicate-parameter semantics",
    # The duplicated key must not become an input into any other parameter.
    "must not use the duplicated key to inject values into any other "
    "parameter of the application",
}))


class IssuanceRefused(RuntimeError):
    """Issuance refused because a required operator input is absent."""


# ---------------------------------------------------------------------------
# The dossier
# ---------------------------------------------------------------------------

def _authoritative_scope() -> Optional[Mapping[str, Any]]:
    """The saved current-scope evidence, if it has been fetched."""
    if not SCOPE_EVIDENCE_SOURCE.is_file():
        return None
    try:
        return json.loads(SCOPE_EVIDENCE_SOURCE.read_text(encoding="utf-8"))
    except ValueError:
        return None


def _stored_scope_urls() -> list:
    program = json.loads(Path("data/programs/%s.json" % PROGRAM_ID)
                         .read_text(encoding="utf-8"))
    scope = program.get("scope") or {}
    return [a.get("value") for a in scope.get("in_scope") or []
            if isinstance(a, dict) and a.get("asset_type") == "url"]


def _current_scope_rows() -> list:
    evidence = _authoritative_scope()
    if not evidence:
        return []
    team = ((evidence.get("response") or {}).get("data") or {}).get("team") or {}
    edges = (team.get("structured_scopes") or {}).get("edges") or []
    rows = []
    for edge in edges:
        node = edge.get("node") or {}
        if node.get("asset_type") != "URL":
            continue
        rows.append({
            "asset": node.get("asset_identifier"),
            "eligible_for_bounty": bool(node.get("eligible_for_bounty")),
            "instruction": (node.get("instruction") or "").strip(),
        })
    return rows


def dossier() -> Dict[str, Any]:
    """The candidate dossier: every field the operator must approve."""
    current_rows = _current_scope_rows()
    current_map = {row["asset"]: row for row in current_rows}
    stored_urls = _stored_scope_urls()
    asset = current_map.get(HOSTNAME)
    evidence = _authoritative_scope() or {}
    return {
        "program": {
            "name": PROGRAM_NAME,
            "id": PROGRAM_ID,
            "platform": "hackerone",
            "policy_url": "https://hackerone.com/%s" % PROGRAM_HANDLE,
            "offers_bounties_current": (((evidence.get("response") or {})
                                         .get("data") or {}).get("team") or {}
                                        ).get("offers_bounties"),
            "asset_eligible_for_bounty_current": (
                asset.get("eligible_for_bounty") if asset else None),
            "asset_instruction_current": (asset.get("instruction")
                                          if asset else None),
            "stored_record_has_bounty": False,
            "stored_record_last_reviewed": "2026-09-26T00:57:19+00:00",
        },
        "target": {
            "url": AUTHORIZED_TARGETS[0],
            "hostname": HOSTNAME,
            "path": "/",
            "query_key": SEARCH_KEY,
            "first_occurrence": FIRST_OCCURRENCE,
            "second_occurrence": SECOND_OCCURRENCE,
            "in_stored_snapshot": HOSTNAME in stored_urls,
            "in_current_published_scope": HOSTNAME in current_map,
            "current_published_url_assets": len(current_rows),
            "stored_url_assets": len(stored_urls),
            "scope_comparison": {
                "in_current_not_stored": sorted(
                    set(current_map) - set(stored_urls)),
                "in_stored_not_current": sorted(
                    set(stored_urls) - set(current_map)),
            },
        },
        "capability": {
            "capability_id": CAPABILITY_ID,
            "source": "agent/authorized_operation_capabilities.py",
            "methods": list(CAPABILITY.methods),
            "max_requests": CAPABILITY.max_requests,
            "credential_policy": CAPABILITY.credential_policy.value,
            "redirect_policy": CAPABILITY.redirect_policy.value,
            "establishes": list(CAPABILITY.establishes),
            "evidence_contract": list(CAPABILITY.evidence_contract),
            "fail_closed_conditions": list(CAPABILITY.fail_closed_conditions),
            "forbidden": list(CAPABILITY.forbidden),
        },
        "budget": {
            "max_total_requests": MAX_TOTAL_REQUESTS,
            "per_operation_max_requests": PER_OPERATION_MAX_REQUESTS,
        },
        "objective": (
            "Observe which occurrence of the duplicated 'search' key the "
            "server binds on the app-store listing page, by issuing one "
            "approved GET containing the duplicate."
        ),
        "success_criteria": (
            "The server-rendered response reveals exactly one bound "
            "occurrence: the preserved search filter in the rendered links "
            "and/or the result set (or the empty-result message) name either "
            "'%s' or '%s', never both ambiguously."
            % (FIRST_OCCURRENCE, SECOND_OCCURRENCE)
        ),
        "predicted_source_verified_outcome": (
            "github.com/nextcloud/appstore CategoryAppListView reads "
            "request.GET.get('search'); a Django QueryDict binds the last "
            "occurrence of a duplicated key, so the bound value is predicted "
            "to be '%s'." % SECOND_OCCURRENCE
        ),
        "inconclusive_when": (
            "the response is a redirect (refused by policy), a non-200 error "
            "page that names neither value, or a page where both values "
            "appear indistinguishably; the campaign then records an honest "
            "inconclusive outcome and spends no further request"
        ),
        "prohibited": list(CAPABILITY.forbidden) + [
            "must not request any other app-store path or query key",
        ],
        "expiry": "issued + %d seconds (operator decision at issuance)"
                  % EXPIRY_SECONDS,
    }


# ---------------------------------------------------------------------------
# Preparation (offline; no authority)
# ---------------------------------------------------------------------------

def prepare(root: Optional[Path] = None,
            current_epoch: Optional[int] = None) -> Dict[str, Any]:
    """Create the fresh campaign root and record the prepared campaign.

    No approval reference, no envelope, no authority, no request.  The step
    is idempotent: a second call refreshes this root's derived artifacts
    (dossier, scope evidence) and leaves the persisted campaign record, its
    ledger and any already-received envelope exactly as they are.
    """
    root = Path(root) if root else ROOT
    root.mkdir(parents=True, exist_ok=True)
    now = current_epoch if current_epoch is not None else int(time.time())

    # A self-contained root: the pinned program snapshot the scope fingerprint
    # was derived from travels with the campaign, so the CLI and GUI can be
    # pointed at this tree (--data-dir) without reaching the shared store.
    programs = root / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    shutil.copyfile(Path("data/programs") / ("%s.json" % PROGRAM_ID),
                    programs / ("%s.json" % PROGRAM_ID))

    if SCOPE_EVIDENCE_SOURCE.is_file():
        shutil.copyfile(
            SCOPE_EVIDENCE_SOURCE,
            root / "authoritative_scope_hackerone_graphql.json")

    manager = CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: now)

    # The deterministic id for this identity, shown against the main tree's
    # registry to document why the fresh root is required (read-only proof).
    scope_fingerprint = _scope_fingerprint_for_identity()
    main_registry_id = _deterministic_campaign_id(
        PROGRAM_ID, CAPABILITY_ID, scope_fingerprint)

    existing = root / "prepared_campaign.json"
    campaign_id = None
    if existing.is_file():
        try:
            campaign_id = json.loads(
                existing.read_text(encoding="utf-8")).get("campaign_id")
        except (OSError, ValueError):
            campaign_id = None
    if campaign_id:
        # Idempotent re-preparation: the persisted record is reused exactly.
        record = manager.inspect_campaign(campaign_id)["record"]
    else:
        record = manager.create_campaign(
            program_id=PROGRAM_ID, capability_id=CAPABILITY_ID,
            objective="duplicate_parameter_semantics", snapshot_id="")
        record = manager.inspect_campaign(record.campaign_id)["record"]

    payload = {
        "prepared_epoch": now,
        "campaign_id": record["campaign_id"],
        "program_id": PROGRAM_ID,
        "capability_id": CAPABILITY_ID,
        "objective": record["objective"],
        "scope_fingerprint": record["scope_fingerprint"],
        "deterministic_campaign_id": main_registry_id,
        "fresh_root": str(root),
        "fresh_root_required_because": (
            "the deterministic campaign id for (program, capability, scope "
            "fingerprint) is already registered in the main data tree "
            "(data/campaigns/%s.json, the closed historical page004 "
            "campaign), and create_campaign refuses to overwrite a closed "
            "or exhausted campaign" % main_registry_id),
        "authorization_state": "none: no approval reference and no envelope "
                               "exist; the two operator-supplied references "
                               "are the missing inputs",
        "scope_evidence": _scope_evidence_summary(),
        "dossier": dossier(),
    }
    (root / "prepared_campaign.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return payload


def _scope_fingerprint_for_identity() -> str:
    """The scope fingerprint the deterministic campaign id is derived from,
    read through the real discovery path (an isolated throwaway tree)."""
    import tempfile
    probe_root = Path(tempfile.mkdtemp(prefix="appstore_identity_"))
    probe = CampaignManager(
        programs_dir=str(Path("data/programs")),
        observed_links_dir=str(probe_root / "observed_links"),
        campaigns_dir=str(probe_root / "campaigns"),
        registry_dir=str(probe_root / "campaign_manager"),
        scope_validator=ScopeValidator())
    record = probe.create_campaign(
        program_id=PROGRAM_ID, capability_id=CAPABILITY_ID,
        objective="duplicate_parameter_semantics", snapshot_id="")
    return record.scope_fingerprint


def _scope_evidence_summary() -> Dict[str, Any]:
    """The authoritative scope evidence's essentials, for the dossier."""
    evidence = _authoritative_scope() or {}
    if not evidence:
        return {}
    rows = {row["asset"]: row for row in _current_scope_rows()}
    asset = rows.get(HOSTNAME) or {}
    return {
        "source": evidence.get("source", "HackerOne public GraphQL"),
        "retrieved_utc": evidence.get("retrieved_utc"),
        "asset": HOSTNAME,
        "in_current_published_scope": HOSTNAME in rows,
        "eligible_for_bounty_current": asset.get("eligible_for_bounty"),
        "instruction": asset.get("instruction", ""),
        "offers_bounties": evidence.get("offers_bounties"),
    }


# ---------------------------------------------------------------------------
# Issuance (requires the operator's two references)
# ---------------------------------------------------------------------------

def issue(*, approval_reference: str, authorization_reference: str,
          root: Optional[Path] = None,
          issued_epoch: Optional[int] = None,
          expiration_seconds: int = EXPIRY_SECONDS) -> Dict[str, Any]:
    """Issue the live authorization and envelope for the prepared campaign.

    Both references must be supplied by the operator out of band.  This
    function substitutes nothing: no default reference, no placeholder, no
    previously used value.
    """
    approval = (approval_reference or "").strip()
    authorization = (authorization_reference or "").strip()
    if not approval:
        raise IssuanceRefused(
            "approval_reference is required: the operator's recorded "
            "approval binding, supplied out of band; this tool never "
            "fabricates one")
    if not authorization:
        raise IssuanceRefused(
            "authorization_reference is required: the operator's recorded "
            "authorization, distinct from the approval binding; this tool "
            "never fabricates one")
    if approval == authorization:
        raise IssuanceRefused(
            "the approval binding and the authorization reference must be "
            "distinct; the issuance authority refuses them being equal")

    root = Path(root) if root else ROOT
    prepared_path = root / "prepared_campaign.json"
    if not prepared_path.is_file():
        raise IssuanceRefused(
            "no prepared campaign at %s: run prepare() first" % prepared_path)
    prepared = json.loads(prepared_path.read_text(encoding="utf-8"))
    campaign_id = prepared["campaign_id"]

    issued = issued_epoch if issued_epoch is not None else int(time.time())
    expires = issued + expiration_seconds

    manager = CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: issued)

    # (a) The human live authorization, built AND validated by the existing
    # Phase 31 path; it fails closed on any absent or ambiguous field.
    auth = validate_live_authorization(
        PROGRAM_ID,
        TEST_CASE_ID,
        CAPABILITY_ID,
        HOSTNAME,
        authorization,
        allowed_paths=ALLOWED_PATHS,
        ports=frozenset({443}),
        permitted_methods=frozenset(set(CAPABILITY.methods)),
        max_requests=MAX_TOTAL_REQUESTS,
        redirect_policy=CAPABILITY.redirect_policy,
        credential_policy=CAPABILITY.credential_policy,
        credential_reference=None,
        human_approval_recorded=True,
        expiration_epoch=expires,
        current_epoch=issued,
    )

    # (b) The approval reference the operator recorded out of band; binding
    # it is not an approval mechanism and grants nothing by itself.
    record = manager.record_approval_reference(campaign_id, approval)

    # (c) The envelope, minted FROM an issuance authority whose operation
    # identity derives from the two references; the authority is constructed
    # first and the authorization reference is never passed to the issuer
    # directly.
    scope_fingerprint = manager.inspect_campaign(campaign_id)["record"][
        "scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference=authorization,
        approval_binding=approval,
        issued_by="human-operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority,
        program_id=PROGRAM_ID,
        scope_fingerprint=scope_fingerprint,
        snapshot_id="",
        authorized_targets=AUTHORIZED_TARGETS,
        allowed_capabilities=(CAPABILITY_ID,),
        max_total_requests=MAX_TOTAL_REQUESTS,
        per_operation_max_requests=PER_OPERATION_MAX_REQUESTS,
        expiration_epoch=expires,
        issued_epoch=issued,
        target_selection_rule="explicit_target_set",
        allowed_methods=tuple(CAPABILITY.methods),
        credential_policy=CAPABILITY.credential_policy.value,
        redirect_policy=CAPABILITY.redirect_policy.value,
        safety_policy=SAFETY_POLICY,
    )

    # (d) Receive it through the supported path: receive_envelope validates
    # the envelope against the campaign's program and scope, binds it to the
    # session and appends the envelope_received event.  It does not create,
    # widen or re-budget anything.
    session_record = manager.receive_envelope(
        campaign_id, envelope, approval_reference=approval)

    # (e) Deterministic selection inside the received envelope.
    manager.select_target(campaign_id)

    (root / "live_authorization.json").write_text(
        json.dumps(auth.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")
    (root / "envelope.json").write_text(
        json.dumps(envelope.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")

    issued_payload = {
        "campaign_id": campaign_id,
        "envelope_id": envelope.envelope_id,
        "envelope_fingerprint": envelope.fingerprint,
        "auth_id": auth.auth_id,
        "operation_identity": authority.operation_identity_reference(),
        "scope_fingerprint": scope_fingerprint,
        "max_total_requests": envelope.max_total_requests,
        "per_operation_max_requests": envelope.per_operation_max_requests,
        "authorized_targets": list(envelope.authorized_targets),
        "allowed_methods": list(envelope.allowed_methods),
        "credential_policy": envelope.credential_policy,
        "redirect_policy": envelope.redirect_policy,
        "issued_epoch": issued,
        "expiration_epoch": expires,
        # The two references are recorded as supplied for the audit trail;
        # they are the operator's, not this tool's.
        "approval_reference_supplied": approval,
        "authorization_reference_supplied": authorization,
        "note": ("issued from the operator-supplied references; the engine "
                 "received and validated the envelope and created no "
                 "authority of its own"),
    }
    (root / "issued_context.json").write_text(
        json.dumps(issued_payload, indent=2, sort_keys=True), encoding="utf-8")
    return issued_payload


if __name__ == "__main__":  # pragma: no cover - preparation entry point
    prepared = prepare()
    print("Prepared campaign (no authority, no envelope, no request):")
    print("  campaign id:      %s" % prepared["campaign_id"])
    print("  scope fingerprint: %s" % prepared["scope_fingerprint"])
    print("  fresh root:       %s" % prepared["fresh_root"])
    print("  deterministic id collides with: %s"
          % prepared["deterministic_campaign_id"])
    print("  authorization state: %s" % prepared["authorization_state"])
    print()
    print("Issuance is NOT performed by this entry point.  It requires the "
          "operator's two distinct references, supplied out of band:")
    print("  python -c \"import sys; sys.path.insert(0,'tools'); "
          "from prepare_appstore_duplicate_campaign import issue; "
          "print(issue(approval_reference='<APPROVAL-REFERENCE>', "
          "authorization_reference='<AUTHORIZATION-REFERENCE>'))\"")
    raise SystemExit(0)
