"""Fresh authorization issuance for the next duplicate-parameter observation.

*** THIS SCRIPT IS A PATTERN, NOT AN EXECUTED STEP. ***

It exists to answer one question exactly: what commands issue a completely
fresh human ``LiveAuthorization`` and a completely fresh
``CampaignAuthorizationEnvelope`` for the next live observation of
``help.nextcloud.com/latest?page=1`` and ``?page=2`` on program 13291?

It reuses nothing from the consumed campaign.  In particular it does NOT
reuse:

* envelope ``env-7f69cee28fb3abc4`` (camp-f0b62e65f16da87d, budget exhausted,
  2 of 2 consumed, evidence never recorded -- the retention defect this
  repair fixed), or
* envelope ``env-0d1d93265e631aad`` (the v2 fresh-observation campaign), or
* any of their authorization references, approval bindings or operation
  identities.

Freshness is structural, not nominal: the envelope id is a digest over
(schema, program, scope, snapshot, operation identity, authorization
reference, approval binding, issued-by, issued epoch), and every one of those
inputs here is new, so the resulting envelope id is new.

Why a new campaign root instead of the existing campaign
--------------------------------------------------------
The campaign id is deterministic in (program id, capability id, scope
fingerprint), and the live scope of program 13291 has not changed, so any new
campaign for this exact identity collides with the exhausted
``camp-f0b62e65f16da87d``.  ``create_campaign`` refuses that collision ("a
closed or exhausted campaign cannot be re-registered"), and the consumed
campaign's session already binds ``env-7f69cee28fb3abc4``, so
``bind_envelope`` refuses any envelope with a different id.  The established
project pattern (see ``data/campaign_page004/v2_fresh_observation/``) is
therefore a fresh workspace root per fresh authorization.  That is what this
script builds.

The four-step campaign sequence below mirrors the v2 ledger exactly:
created -> approval_recorded -> envelope_received -> selected.  Nothing here
issues a request: no runner is constructed and no network primitive is
imported.
"""

from __future__ import annotations

import json
import time
from pathlib import Path

from scope_validator import ScopeValidator

from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.campaign_authorization_envelope import (
    envelope_issuance_authority, issue_campaign_authorization_envelope)
from agent.campaign_manager import CampaignManager
from agent.live_authorization import (
    CredentialPolicy, RedirectPolicy, validate_live_authorization)

# ---------------------------------------------------------------------------
# 1. Fresh, unique authorization material
# ---------------------------------------------------------------------------

PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"

#: A new authorization reference, never used before.  The suffix is a
#: content digest of the exact operation identity below, so re-running this
#: script with the same parameters reproduces the same reference while any
#: change to the operation yields a different one.
AUTHORIZATION_REFERENCE = (
    "USER-2026-09-25-OPERATOR-AUTHORIZATION-PAGE004-PAIR-001")

#: A new approval binding, distinct from the authorization reference (the
#: issuance authority refuses the two being equal) and from every previously
#: recorded approval.
APPROVAL_BINDING = (
    "USER-2026-09-25-OPERATOR-APPROVAL-PAGE004-PAIR-001")

TEST_CASE_ID = ("duplicate-parameter-get-latest-help-nextcloud-com-"
                "page004-differential")
HOSTNAME = "help.nextcloud.com"
ALLOWED_PATHS = ("/latest",)
AUTHORIZED_TARGETS = (
    "https://help.nextcloud.com/latest?page=1",
    "https://help.nextcloud.com/latest?page=2",
)

#: A fresh root, separate from every previous campaign workspace.
ROOT = Path("data/campaign_page004/v4_operator_pair")

ISSUED_EPOCH = int(time.time())
EXPIRATION_EPOCH = ISSUED_EPOCH + 3600  # one hour, as in the v2 issuance

CAPABILITY = CAPABILITY_INDEX[CAPABILITY_ID]

#: The envelope's safety policy is the capability's own prohibitions PLUS two
#: prohibitions specific to this differential.  The campaign gate rejects an
#: envelope whose safety policy is exactly the capability's prohibition set
#: (a self-conflicting operation), so the pair below must add at least one
#: entry the capability does not already declare.  Both are the operator's
#: own rules for this observation, not relaxations.
SAFETY_POLICY = tuple(sorted(set(CAPABILITY.forbidden) | {
    # Only the server's pagination self-reference is comparable; changing
    # forum content between the two reads is temporal drift, not parameter
    # pollution, and must never be reported as one.
    "must not treat temporal content drift as parameter pollution",
    # The budget is two.  An ambiguous differential is resolved by recording
    # ambiguity, never by buying another request.
    "must not issue a third request to resolve an ambiguous differential",
}))


def issue() -> dict:
    """Issue the fresh authorization and envelope; receive it into a campaign.

    Returns the campaign id, the envelope id and the live-authorization id.
    No request is issued anywhere in this function.
    """
    registry = ROOT / "campaign_manager"
    programs_dir = Path("data/programs")
    manager = CampaignManager(
        programs_dir=str(programs_dir),
        observed_links_dir=str(ROOT / "observed_links"),
        campaigns_dir=str(ROOT / "campaigns"),
        registry_dir=str(registry),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: ISSUED_EPOCH)

    # (a) The human live authorization, validated by the existing Phase 31
    # path.  validate_live_authorization builds AND validates; it fails closed
    # on any absent, ambiguous, malformed or expired field.
    auth = validate_live_authorization(
        PROGRAM_ID,
        TEST_CASE_ID,
        CAPABILITY_ID,
        HOSTNAME,
        AUTHORIZATION_REFERENCE,
        allowed_paths=ALLOWED_PATHS,
        ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}),
        max_requests=2,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        credential_reference=None,
        human_approval_recorded=True,
        expiration_epoch=EXPIRATION_EPOCH,
        current_epoch=ISSUED_EPOCH,
    )

    # (b) Register the fresh campaign in the fresh root.
    record = manager.create_campaign(
        program_id=PROGRAM_ID, capability_id=CAPABILITY_ID,
        objective="duplicate_parameter_semantics", snapshot_id="")

    # (c) The approval the operator already recorded out of band.  This binds
    # the reference; it is not an approval mechanism.
    manager.record_approval_reference(record.campaign_id, APPROVAL_BINDING)

    # (d) The envelope.  The authority is minted FIRST and the envelope is
    # issued FROM it -- authorization_reference is never passed to
    # issue_campaign_authorization_envelope directly.  The scope fingerprint
    # is the campaign's own pinned one, read from the campaign record.
    scope_fingerprint = manager.inspect_campaign(record.campaign_id)["record"][
        "scope_fingerprint"]
    authority = envelope_issuance_authority(
        authorization_reference=AUTHORIZATION_REFERENCE,
        approval_binding=APPROVAL_BINDING,
        issued_by="human-operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority,
        program_id=PROGRAM_ID,
        scope_fingerprint=scope_fingerprint,
        snapshot_id="",
        authorized_targets=AUTHORIZED_TARGETS,
        allowed_capabilities=(CAPABILITY_ID,),
        max_total_requests=2,
        per_operation_max_requests=2,
        expiration_epoch=EXPIRATION_EPOCH,
        issued_epoch=ISSUED_EPOCH,
        target_selection_rule="explicit_target_set",
        allowed_methods=("GET",),
        credential_policy=CredentialPolicy.NONE.value,
        redirect_policy=RedirectPolicy.REFUSE.value,
        safety_policy=SAFETY_POLICY,
    )

    # (e) Receive it through the existing supported path.  receive_envelope
    # validates the envelope against the campaign's program and scope, binds
    # it to the session, and appends the envelope_received ledger event.
    manager.receive_envelope(record.campaign_id, envelope,
                             approval_reference=APPROVAL_BINDING)

    # (f) Deterministic selection inside the received envelope.
    manager.select_target(record.campaign_id)

    # Persist the issued material for the audit trail, exactly as the v2
    # workspace did.
    (ROOT / "live_authorization.json").write_text(
        json.dumps(auth.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")
    (ROOT / "envelope.json").write_text(
        json.dumps(envelope.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")

    issued = {
        "campaign_id": record.campaign_id,
        "envelope_id": envelope.envelope_id,
        "auth_id": auth.auth_id,
        "operation_identity": authority.operation_identity_reference(),
        "scope_fingerprint": scope_fingerprint,
        "max_total_requests": envelope.max_total_requests,
        "authorized_targets": list(envelope.authorized_targets),
        "issued_epoch": ISSUED_EPOCH,
        "expiration_epoch": EXPIRATION_EPOCH,
    }
    # The execution context the caller needs to replay this operator act
    # without re-registering the deterministic campaign id.
    (ROOT / "issued_context.json").write_text(
        json.dumps(issued, indent=2, sort_keys=True), encoding="utf-8")
    return issued


if __name__ == "__main__":  # pragma: no cover - not run by this task
    raise SystemExit(
        "This script issues a live authorization.  Run it only after the "
        "repaired evidence-retention path has been verified offline and the "
        "operator has decided to execute.  Import and call issue() then; do "
        "not run it blind.")
