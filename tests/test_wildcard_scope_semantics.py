"""Offline adversarial coverage for approved version-2 wildcard scope rules."""
from dataclasses import replace

import pytest

from agent.baseline_observation import (ExactScopeAssetSelection,
    create_baseline_observation_intent, scope_snapshot_fingerprint,
    build_baseline_security_test_case)
from agent.hunting_bootstrap import BootstrapPlanningError, validate_bootstrap_target
from agent.security_test_case import TestCaseValidationStatus
from models.program import Platform, Program, ProgramStatus
from models.scope import AssetType, Scope, ScopeAsset, SCOPE_SEMANTICS_WILDCARD_V2
from scope_validator import AuthorizationResult, ScopeValidator


def _scope(*, in_scope=("*.example.com",), out_scope=()):
    return Scope("p", [ScopeAsset(v, AssetType.DOMAIN) for v in in_scope],
                 [ScopeAsset(v, AssetType.DOMAIN) for v in out_scope],
                 semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)


def _validator(**kwargs):
    validator = ScopeValidator(); validator.load_scope(_scope(**kwargs)); return validator


@pytest.mark.parametrize("host", ["a.example.com", "a.b.example.com", "A.Example.Com."])
def test_wildcard_matches_only_concrete_subdomains(host):
    assert _validator().validate("p", host) is AuthorizationResult.AUTHORIZED


@pytest.mark.parametrize("host", ["example.com", "evil-example.com", "example.com.evil.com"])
def test_wildcard_rejects_apex_and_suffix_confusion(host):
    assert _validator().validate("p", host) is AuthorizationResult.NOT_AUTHORIZED


@pytest.mark.parametrize("pattern", ["example*.com", "*example.com", "staging*.example.com",
                                      "foo.*.example.com", "https://*.example.com", "*.example.com:443"])
def test_malformed_or_url_shaped_wildcards_never_authorize(pattern):
    assert _validator(in_scope=(pattern,)).validate("p", "a.example.com") is AuthorizationResult.NOT_AUTHORIZED


def test_exact_exclusion_overrides_wildcard_and_malformed_exclusion_is_not_a_glob():
    validator = _validator(in_scope=("*.hyperpure.com",),
                           out_scope=("dev.hyperpure.com", "devapi.hyperpure.com", "devpod.hyperpure.com"))
    for host in ("dev.hyperpure.com", "devapi.hyperpure.com", "devpod.hyperpure.com"):
        assert validator.validate("p", host) is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("p", "api.hyperpure.com") is AuthorizationResult.AUTHORIZED
    malformed = _validator(in_scope=("*.runnr.in",), out_scope=("staging*.runnr.in",))
    assert malformed.validate("p", "staging.runnr.in") is AuthorizationResult.NOT_AUTHORIZED
    assert malformed.validate("p", "api.runnr.in") is AuthorizationResult.NOT_AUTHORIZED


@pytest.mark.parametrize("host", ["münich.example.com", "192.0.2.1", "[2001:db8::1]", "a..example.com"])
def test_non_dns_or_unicode_hosts_fail_closed(host):
    assert _validator().validate("p", host) is AuthorizationResult.NOT_AUTHORIZED


def test_overlapping_rules_choose_most_specific_and_ties_fail_closed():
    specific = _validator(in_scope=("*.example.com", "*.sub.example.com"))
    match = specific.match("p", "a.sub.example.com")
    assert match and match.matched_asset_value == "*.sub.example.com"
    tied = _validator(in_scope=("*.example.com", "*.example.com"))
    assert tied.match("p", "a.example.com") is None


def _program():
    scope = _scope()
    scope.source = "HackerOne"
    return Program("p", "Wildcard test", Platform.HACKERONE, ProgramStatus.ACTIVE,
                   "https://example.invalid", scope=scope)


def test_bootstrap_returns_one_concrete_scope_match_without_generation():
    match = validate_bootstrap_target(_program(), "https://Foo.Example.com:443/path")
    assert match.match_kind == "wildcard_subdomain"
    assert match.hostname == "foo.example.com"
    assert match.target_url == "https://foo.example.com/path"
    assert match.matched_asset_value == "*.example.com"
    with pytest.raises(BootstrapPlanningError):
        validate_bootstrap_target(_program(), "https://example.com/")


def test_scope_match_binds_baseline_and_security_test_case():
    program = _program(); validator = ScopeValidator(); validator.load_scope(program.scope)
    target = "https://foo.example.com/asset"
    match = validator.match("p", target, require_url=True)
    assert match is not None
    selection = ExactScopeAssetSelection("p", "*.example.com", "domain", target, "/asset",
                                         "operator-record", "selection-event", match)
    intent = create_baseline_observation_intent(program, selection, validator,
                                                scope_snapshot_fingerprint(program.scope))
    case = build_baseline_security_test_case(intent)
    assert case.scope_match == match
    assert case.validation_status is TestCaseValidationStatus.VALID
    with pytest.raises(Exception):
        create_baseline_observation_intent(program, replace(selection,
            target_url="https://evil.example.com/asset"), validator,
            scope_snapshot_fingerprint(program.scope))
    with pytest.raises(Exception):
        create_baseline_observation_intent(program, replace(selection,
            scope_match=replace(match, hostname="evil.example.com")), validator,
            scope_snapshot_fingerprint(program.scope))
