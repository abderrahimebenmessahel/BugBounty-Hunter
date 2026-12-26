"""Offline coverage for envelope-named exact targets on wildcard-covered hosts.

``_envelope_named_candidates`` admits an exact target the envelope names only
when the target's hostname is positively proven in scope.  Discovery proves
hostnames for *literal* scope assets only -- a wildcard (``*.example.com``) is
never expanded into a concrete host, correctly.  A program that reaches a host
solely through a wildcard therefore needs the scope validator's own positive
match as the hostname proof; this file covers that path and its fail-closed
edges directly against the selection function.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from agent.campaign_authorization_envelope import (  # noqa: E402
    issue_campaign_authorization_envelope, envelope_issuance_authority)
from agent.campaign_target_selection import (  # noqa: E402
    RetainedEvidenceSummary, TargetDiscovery, _envelope_named_candidates,
    select_campaign_target)
from models.program import Platform, Program, ProgramStatus  # noqa: E402
from models.scope import (AssetType, Scope, ScopeAsset,  # noqa: E402
                          SCOPE_SEMANTICS_LEGACY, SCOPE_SEMANTICS_WILDCARD_V2)
from scope_validator import ScopeValidator  # noqa: E402

PROGRAM_ID = "p-wildcard"


def _scope(in_scope, out_scope=(), *, semantics=SCOPE_SEMANTICS_WILDCARD_V2):
    return Scope(PROGRAM_ID,
                 [ScopeAsset(v, AssetType.DOMAIN) for v in in_scope],
                 [ScopeAsset(v, AssetType.DOMAIN) for v in out_scope],
                 semantics_version=semantics)


def _program(in_scope, out_scope=(), *, semantics=SCOPE_SEMANTICS_WILDCARD_V2):
    return Program(program_id=PROGRAM_ID, name="wildcard", platform=Platform.HACKERONE,
                   status=ProgramStatus.ACTIVE, scope=_scope(in_scope, out_scope,
                                                             semantics=semantics))


def _discovery(program, validator):
    from agent.campaign_target_selection import discover_campaign_targets
    return discover_campaign_targets(program, validator)


def _envelope(targets, scope_fingerprint):
    authority = envelope_issuance_authority(
        authorization_reference="ref-envelope-wildcard-001",
        approval_binding="approval-001", issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id=PROGRAM_ID,
        scope_fingerprint=scope_fingerprint, snapshot_id="",
        authorized_targets=tuple(targets),
        allowed_capabilities=("controlled_authenticated_endpoint_observation",),
        max_total_requests=1, per_operation_max_requests=1,
        expiration_epoch=2 ** 31, issued_epoch=1,
        target_selection_rule="explicit_target_set",
        allowed_methods=("GET",), credential_policy="authorized_input_only",
        redirect_policy="refuse", safety_policy="read only")


def _evidence():
    return RetainedEvidenceSummary(PROGRAM_ID, (), 0, (), ())


def test_a_wildcard_covered_host_is_admissible_when_the_validator_matches():
    program = _program(("*.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    # Discovery correctly refuses to expand the wildcard into a host.
    assert discovery.targets == ()
    envelope = _envelope(("https://api.example.com/v9/projects/prj-own",),
                         discovery.scope_fingerprint)

    added = _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator)

    assert len(added) == 1
    chosen = added[0]
    assert chosen.target_url == "https://api.example.com/v9/projects/prj-own"
    assert chosen.hostname == "api.example.com"
    assert chosen.authorization_result == "authorized"
    reasons = {r.criterion: r for r in chosen.reasons}
    assert reasons["in_scope_positive_match"].satisfied is True
    assert reasons["envelope_named_exact_target"].satisfied is True


def test_a_wildcard_covered_host_is_omitted_without_the_validator():
    program = _program(("*.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.example.com/v9/projects/prj-own",),
                         discovery.scope_fingerprint)

    # No validator supplied: nothing is invented, fail-closed.
    assert _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation") == ()


def test_an_out_of_scope_host_is_never_admitted():
    program = _program(("*.example.com",), ("*.evil.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.evil.example.com/v1/secret",),
                         discovery.scope_fingerprint)

    assert _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator) == ()


def test_an_unrelated_host_is_never_admitted():
    program = _program(("*.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.other.test/v1/x",),
                         discovery.scope_fingerprint)

    assert _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator) == ()


def test_legacy_semantics_still_fail_closed_for_wildcard_hosts():
    program = _program(("*.example.com",), semantics=SCOPE_SEMANTICS_LEGACY)
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.example.com/v1/x",),
                         discovery.scope_fingerprint)

    # Under legacy semantics a wildcard never matches a concrete host, so the
    # hostname proof is absent and nothing is admitted.
    assert _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator) == ()


def test_a_literal_asset_host_still_prefers_its_discovery_proof():
    program = _program(("api.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    assert len(discovery.targets) == 1
    envelope = _envelope(("https://api.example.com/v1/x",),
                         discovery.scope_fingerprint)

    added = _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator)
    assert len(added) == 1
    # The proof is discovery's literal asset, so its value is the literal
    # hostname rather than a wildcard asset value.
    match = next(r for r in added[0].reasons
                 if r.criterion == "in_scope_positive_match")
    assert match.satisfied is True
    assert match.value == "authorized"


def test_an_unloaded_validator_admits_nothing():
    program = _program(("*.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.example.com/v1/x",),
                         discovery.scope_fingerprint)

    fresh = ScopeValidator()  # no scope loaded for this program
    assert _envelope_named_candidates(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=fresh) == ()


def test_select_campaign_target_selects_the_envelope_target_on_a_wildcard():
    program = _program(("*.example.com",))
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    discovery = _discovery(program, validator)
    envelope = _envelope(("https://api.example.com/v9/projects/prj-own",),
                         discovery.scope_fingerprint)

    decision = select_campaign_target(
        envelope, discovery, _evidence(),
        capability_id="controlled_authenticated_endpoint_observation",
        scope_validator=validator)
    assert decision.selected is not None
    assert decision.selected.target_url == \
        "https://api.example.com/v9/projects/prj-own"
    assert decision.selected.hostname == "api.example.com"
