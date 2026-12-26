"""Offline regression for concrete URL assets versus apex URL exclusions."""
import json
from pathlib import Path

import pytest

from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import AuthorizationResult, ScopeValidator


def _validator(in_values, out_values, program="lemlist-fixture"):
    scope = Scope(program,
        [ScopeAsset(value, AssetType.URL) for value in in_values],
        [ScopeAsset(value, AssetType.URL) for value in out_values])
    validator = ScopeValidator(); validator.load_scope(scope)
    return validator


@pytest.mark.parametrize("included,apex", [
    ("app.lemwarm.com", "lemwarm.com"),
    ("app.taplio.com", "taplio.com"),
    ("app.tweethunter.io", "tweethunter.io"),
])
def test_explicit_url_asset_outranks_only_broader_apex_url_record(included, apex):
    validator = _validator((included,), (apex,))
    assert validator.validate("lemlist-fixture", included) is AuthorizationResult.AUTHORIZED
    assert validator.validate("lemlist-fixture", apex) is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("lemlist-fixture", "evil" + included) is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("lemlist-fixture", included + ".evil.io") is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("lemlist-fixture", "foo." + included) is AuthorizationResult.NOT_AUTHORIZED


def test_exact_exclusion_remains_authoritative_and_domain_behavior_is_unchanged():
    validator = _validator(("app.lemwarm.com",), ("app.lemwarm.com",))
    assert validator.validate("lemlist-fixture", "app.lemwarm.com") is AuthorizationResult.NOT_AUTHORIZED
    domain_scope = Scope("domain", [ScopeAsset("example.test", AssetType.DOMAIN)],
                         [ScopeAsset("blocked.example.test", AssetType.DOMAIN)])
    domain_validator = ScopeValidator(); domain_validator.load_scope(domain_scope)
    assert domain_validator.validate("domain", "www.example.test") is AuthorizationResult.AUTHORIZED
    assert domain_validator.validate("domain", "blocked.example.test") is AuthorizationResult.NOT_AUTHORIZED


def test_persisted_lemlist_assets_have_the_same_precise_results():
    raw = json.loads(Path("data/programs/44045.json").read_text(encoding="utf-8"))
    scope = Scope.from_dict(raw["scope"])
    validator = ScopeValidator(); validator.load_scope(scope)
    assert validator.validate(scope.program_id, "app.lemwarm.com") is AuthorizationResult.AUTHORIZED
    assert validator.validate(scope.program_id, "app.taplio.com") is AuthorizationResult.AUTHORIZED
    assert validator.validate(scope.program_id, "app.tweethunter.io") is AuthorizationResult.AUTHORIZED
    assert validator.validate(scope.program_id, "foo.app.lemwarm.com") is AuthorizationResult.NOT_AUTHORIZED


def test_cross_program_isolation():
    validator = _validator(("app.lemwarm.com",), ("lemwarm.com",), program="one")
    assert validator.validate("two", "app.lemwarm.com") is AuthorizationResult.MISSING_SCOPE
