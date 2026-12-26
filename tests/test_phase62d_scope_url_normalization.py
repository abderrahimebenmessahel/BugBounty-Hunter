"""Offline regression coverage for HackerOne root-URL scope normalization."""

import pytest

from ingestion.hackerone_adapter import HackerOneIngestionAdapter
from ingestion.hackerone_scope_adapter import (
    build_scope_from_hackerone_records,
    normalize_hackerone_scope_asset,
)
from models.scope import AssetType, Scope, ScopeAsset, SCOPE_SEMANTICS_WILDCARD_V2
from scope_validator import AuthorizationResult, ScopeValidator


@pytest.mark.parametrize("raw,hostname", [
    ("https://api.myntra.com", "api.myntra.com"),
    ("https://payments.myntra.com", "payments.myntra.com"),
])
def test_hackerone_root_url_assets_normalize_and_preserve_authoritative_value(raw, hostname):
    value, authoritative = normalize_hackerone_scope_asset(raw, AssetType.URL)
    assert value == hostname
    assert authoritative == raw


def test_hostname_and_wildcard_are_not_rewritten():
    assert normalize_hackerone_scope_asset("api.example.com", AssetType.URL) == ("api.example.com", "")
    assert normalize_hackerone_scope_asset("*.example.com", AssetType.DOMAIN) == ("*.example.com", "")


@pytest.mark.parametrize("raw", [
    "https://api.example.com/path",
    "https://api.example.com:8443/",
    "https://api.example.com/?page=1",
    "https://api.example.com/#fragment",
])
def test_url_components_remain_exact_and_are_never_host_normalized(raw):
    assert normalize_hackerone_scope_asset(raw, AssetType.URL) == (raw, "")


@pytest.mark.parametrize("raw", ["https://", "https://*.example.com/"])
def test_malformed_url_shaped_assets_are_rejected(raw):
    with pytest.raises(ValueError, match="malformed"):
        normalize_hackerone_scope_asset(raw, AssetType.URL)


def test_normalized_root_asset_admits_only_hostname_or_exact_root_url():
    raw = "https://api.myntra.com"
    value, authoritative = normalize_hackerone_scope_asset(raw, AssetType.URL)
    scope = Scope(program_id="myntra", semantics_version=SCOPE_SEMANTICS_WILDCARD_V2,
                  in_scope=[ScopeAsset(value, AssetType.URL,
                                       authoritative_value=authoritative)])
    validator = ScopeValidator(); validator.load_scope(scope)
    assert validator.validate("myntra", "api.myntra.com") is AuthorizationResult.AUTHORIZED
    assert validator.validate("myntra", "https://api.myntra.com/") is AuthorizationResult.AUTHORIZED
    assert validator.validate("myntra", "https://api.myntra.com/private") is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("myntra", "https://api.myntra.com:8443/") is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("myntra", "https://api.myntra.com/?q=1") is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("myntra", "https://api.myntra.com/#fragment") is AuthorizationResult.NOT_AUTHORIZED
    assert validator.validate("myntra", "api.myntra.com.evil.test") is AuthorizationResult.NOT_AUTHORIZED


def test_exclusion_remains_first_class_for_normalized_root_asset():
    raw = "https://api.myntra.com"
    value, authoritative = normalize_hackerone_scope_asset(raw, AssetType.URL)
    asset = ScopeAsset(value, AssetType.URL, authoritative_value=authoritative)
    scope = Scope(program_id="myntra", semantics_version=SCOPE_SEMANTICS_WILDCARD_V2,
                  in_scope=[asset], out_of_scope=[asset])
    validator = ScopeValidator(); validator.load_scope(scope)
    assert validator.validate("myntra", "api.myntra.com") is AuthorizationResult.NOT_AUTHORIZED


def test_both_hackerone_ingestion_paths_persist_normalized_value_and_provenance():
    record = {"asset_identifier": "https://api.myntra.com", "asset_type": "url",
              "eligible_for_submission": True, "instruction": "authoritative scope"}
    built = build_scope_from_hackerone_records([record], "myntra", "myntra")
    merged = HackerOneIngestionAdapter._merge_scope_into_program(
        None, {"program_id": "myntra", "handle": "myntra"}, [record])
    for scope_data in (built, merged["scope"]):
        asset = scope_data["in_scope"][0]
        assert asset["value"] == "api.myntra.com"
        assert asset["authoritative_value"] == "https://api.myntra.com"
        restored = Scope.from_dict(scope_data).in_scope[0]
        assert restored.value == "api.myntra.com"
        assert restored.authoritative_value == "https://api.myntra.com"


@pytest.mark.parametrize("malformed", [
    "https://*.hackerone-user-content.com/",
    "https://*.example.com",
    "https://",
])
def test_un_normalizable_url_assets_are_dropped_not_raised(malformed):
    """A single wildcard/empty URL scope asset must not abort ingestion.

    HackerOne programs legitimately declare wildcard-subdomain URL scopes.
    The normalizer still refuses to broaden them, but the ingestion paths
    drop the asset and record it verbatim instead of raising out of the
    transport generator (which previously aborted the whole run).
    """
    good = {"asset_identifier": "https://api.myntra.com", "asset_type": "url",
            "eligible_for_submission": True, "instruction": "authoritative scope"}
    bad = {"asset_identifier": malformed, "asset_type": "url",
           "eligible_for_submission": True, "instruction": "wildcard scope"}

    built = build_scope_from_hackerone_records([bad, good], "myntra", "myntra")
    merged = HackerOneIngestionAdapter._merge_scope_into_program(
        None, {"program_id": "myntra", "handle": "myntra"}, [bad, good])

    for scope_data in (built, merged["scope"]):
        # The good asset survives and keeps its authoritative provenance.
        assert len(scope_data["in_scope"]) == 1
        asset = scope_data["in_scope"][0]
        assert asset["value"] == "api.myntra.com"
        assert asset["authoritative_value"] == "https://api.myntra.com"
        # The malformed asset is preserved verbatim in notes, never broadened.
        assert malformed in scope_data["notes"]
        assert malformed not in scope_data["in_scope"]
        assert malformed not in scope_data["out_of_scope"]
        # And the resulting scope still round-trips through the model.
        Scope.from_dict(scope_data)

