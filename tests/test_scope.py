"""Tests for scope validation: in-scope, out-of-scope, and missing scope."""

import pytest
from models.scope import Scope, ScopeAsset, AssetType
from scope_validator import ScopeValidator, AuthorizationResult


@pytest.fixture
def validator() -> ScopeValidator:
    return ScopeValidator()


@pytest.fixture
def sample_scope() -> Scope:
    return Scope(
        program_id="prog-001",
        in_scope=[
            ScopeAsset(value="example.com", asset_type=AssetType.DOMAIN),
            ScopeAsset(value="api.example.com", asset_type=AssetType.API_ENDPOINT),
        ],
        out_of_scope=[
            ScopeAsset(value="staging.example.com", asset_type=AssetType.DOMAIN),
        ],
    )


class TestScopeValidation:
    def test_in_scope_domain(self, validator, sample_scope):
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "example.com")
        assert result == AuthorizationResult.AUTHORIZED

    def test_in_scope_subdomain(self, validator, sample_scope):
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "www.example.com")
        assert result == AuthorizationResult.AUTHORIZED

    def test_in_scope_exact_api(self, validator, sample_scope):
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "api.example.com")
        assert result == AuthorizationResult.AUTHORIZED

    def test_out_of_scope_rejected(self, validator, sample_scope):
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "staging.example.com")
        assert result == AuthorizationResult.NOT_AUTHORIZED

    def test_unknown_asset_rejected(self, validator, sample_scope):
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "totally-different.com")
        assert result == AuthorizationResult.NOT_AUTHORIZED

    def test_missing_scope_returns_missing(self, validator):
        result = validator.validate("no-such-program", "anything.com")
        assert result == AuthorizationResult.MISSING_SCOPE

    def test_empty_scope_still_fail_closed(self, validator):
        empty = Scope(program_id="empty-prog")
        validator.load_scope(empty)
        result = validator.validate("empty-prog", "anything.com")
        assert result == AuthorizationResult.NOT_AUTHORIZED

    def test_suffix_collision_rejected(self, validator, sample_scope):
        # "evilexample.com" merely ends with the string "example.com";
        # it is not a subdomain of it and must be denied (fail-closed).
        validator.load_scope(sample_scope)
        result = validator.validate("prog-001", "evilexample.com")
        assert result == AuthorizationResult.NOT_AUTHORIZED
