"""The scope model understands four asset shapes, and only those four.

The operator's requirement, stated as a requirement rather than as a
Booking.com exception:

* a whole domain -- ``example.com``
* a subdomain -- ``api.example.com``
* a specific path -- ``example.com/account/*``
* a specific path under a subdomain -- ``api.example.com/v3.1/*``

and, with negative tests proving it: **the fix must not, by accident, allow a
path or a host the program never authorised.**

The four shapes are declared two ways, and both are honoured:

1. the model's own ``AssetType.PATH`` / ``AssetType.API_ENDPOINT`` vocabulary;
2. the value's declaration form -- a program publishes a path with a trailing
   wildcard (``example.com/account/*``), and Booking.com publishes its own
   booking-management surface exactly that way.

The reason the second route needs a WILDCARD and not merely "a value with a
slash" is measured, not assumed: across the 3,270 persisted in-scope assets,
330 values carry a slash and are NOT scope declarations -- ``N/A - Not
Coinbase owned or operated``, ``github.com/coinbase/cb-mpc``,
``54.175.255.192/27``, ``airtable.js SDK (https://www.npmjs.com/package/
airtable)``.  Treating "has a slash" as "declares a path" would have
authorised a GitHub repository and a sentence.  Only the declaration form is
honoured, so a reference stays a reference.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Sequence, Tuple

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from models.scope import (  # noqa: E402
    AssetType, Scope, ScopeAsset)
from scope_validator import ScopeValidator, _path_prefix_base  # noqa: E402


def _scope(assets: Sequence[Tuple[str, str]], *,
           version: int = 2,
           out_of_scope: Sequence[Tuple[str, str]] = ()) -> Scope:
    return Scope(
        program_id="shape-fixture",
        semantics_version=version,
        in_scope=tuple(ScopeAsset(value=value, asset_type=AssetType(kind))
                       for value, kind in assets),
        out_of_scope=tuple(ScopeAsset(value=value, asset_type=AssetType(kind))
                           for value, kind in out_of_scope),
        allowed_types=(), restrictions=(), testing_limitations=(),
        notes="", source="test", last_validated="")


def _validator(assets: Sequence[Tuple[str, str]], *,
               version: int = 2,
               out_of_scope: Sequence[Tuple[str, str]] = ()) -> ScopeValidator:
    validator = ScopeValidator()
    validator.load_scope(_scope(assets, version=version,
                                out_of_scope=out_of_scope))
    return validator


# -- 1. the recogniser tells the shapes apart ------------------------------- #


@pytest.mark.parametrize("value,kind,expected_path", [
    ("example.com", "domain", None),
    ("api.example.com", "subdomain", None),
    ("example.com/account/*", "other", "/account"),
    ("api.example.com/v3.1/*", "subdomain", "/v3.1"),
    ("example.com/account", "path", "/account"),
    ("*.example.com/account/*", "other", "/account"),
])
def test_the_recogniser_separates_the_four_shapes(value, kind,
                                                   expected_path) -> None:
    asset = ScopeAsset(value=value, asset_type=AssetType(kind))
    base = _path_prefix_base(asset)
    if expected_path is None:
        assert base is None, (value, kind, base)
    else:
        assert base is not None, (value, kind)
        assert base[3] == expected_path, (value, kind, base)


@pytest.mark.parametrize("value", [
    "N/A - Not Coinbase owned or operated",
    "github.com/coinbase/cb-mpc",
    "54.175.255.192/27",
    "airtable.js SDK (https://www.npmjs.com/package/airtable)",
    "https://www.npmjs.com/package/@airtable/mcp-cli",
    "https://github.com/x402-foundation/",
])
def test_a_reference_is_not_a_path_declaration(value) -> None:
    """A value that merely CONTAINS a slash declares no path.

    These are the shapes the persisted programs actually carry: a sentence, a
    repository, a CIDR range, a sentence with a URL in it.  Honouring any of
    them as a scope would authorise surfaces the program never granted.
    """
    for kind in ("other", "domain", "subdomain", "url"):
        asset = ScopeAsset(value=value, asset_type=AssetType(kind))
        assert _path_prefix_base(asset) is None, (value, kind)


# -- 2. a path on a domain --------------------------------------------------- #


def test_a_path_on_a_domain_authorises_only_that_path() -> None:
    validator = _validator([("bank.example.com/account/*", "other")])
    for url in ("https://bank.example.com/account/",
                "https://bank.example.com/account/x",
                "https://bank.example.com/account/a/b"):
        assert validator.validate_url("shape-fixture", url).value == "authorized", url


@pytest.mark.parametrize("url", [
    "https://bank.example.com/",            # the host itself
    "https://bank.example.com/other",        # a sibling path
    "https://bank.example.com/accounting",   # a prefix, not the path
    "https://bank.example.com/account/../etc",  # traversal out of the path
    "https://bank.example.com/account%2f..%2fetc",
    "https://api.bank.example.com/account/x",   # a subdomain
    "https://evil.example.com/account/x",        # another host
    "https://bank.example.com.evil.com/account/x",
    "http://bank.example.com/account/x",        # the wrong scheme
    "https://bank.example.com:444/account/x",   # an unexpected port
    "https://user@bank.example.com/account/x",   # userinfo
])
def test_a_path_on_a_domain_authorises_nothing_else(url) -> None:
    validator = _validator([("bank.example.com/account/*", "other")])
    assert validator.validate_url("shape-fixture", url).value != "authorized", url


# -- 3. a path on a subdomain ------------------------------------------------ #


def test_a_path_on_a_subdomain_authorises_only_that_path() -> None:
    validator = _validator([("api.bank.example.com/v3.1/*", "subdomain")])
    for url in ("https://api.bank.example.com/v3.1/",
                "https://api.bank.example.com/v3.1/thing",
                "https://api.bank.example.com/v3.1/a/b"):
        assert validator.validate_url("shape-fixture", url).value == "authorized", url


@pytest.mark.parametrize("url", [
    "https://api.bank.example.com/",
    "https://api.bank.example.com/v3.1_private/x",   # a prefix, not the path
    "https://api.bank.example.com/v3.1/../../etc",
    "https://bank.example.com/v3.1/x",               # the parent host
    "https://other.example.com/v3.1/x",
    "http://api.bank.example.com/v3.1/x",
])
def test_a_path_on_a_subdomain_authorises_nothing_else(url) -> None:
    validator = _validator([("api.bank.example.com/v3.1/*", "subdomain")])
    assert validator.validate_url("shape-fixture", url).value != "authorized", url


# -- 4. a path under a wildcard subdomain pattern --------------------------- #


def test_a_path_under_a_wildcard_subdomain_pattern() -> None:
    validator = _validator([("*.bank.example.com/account/*", "other")])
    for url in ("https://a.bank.example.com/account/x",
                "https://a.b.bank.example.com/account/x"):
        assert validator.validate_url("shape-fixture", url).value == "authorized", url


@pytest.mark.parametrize("url", [
    "https://bank.example.com/account/x",   # the bare parent is not covered
    "https://evil.com/account/x",
    "https://a.bank.example.com/",          # the host without the path
    "https://a.bank.example.com/other",
])
def test_a_wildcard_subdomain_path_authorises_nothing_else(url) -> None:
    validator = _validator([("*.bank.example.com/account/*", "other")])
    assert validator.validate_url("shape-fixture", url).value != "authorized", url


# -- 5. the host shapes are untouched ---------------------------------------- #


def test_a_whole_domain_and_a_subdomain_keep_their_path_blind_contract() -> None:
    """A host asset authorises any path on its host, exactly as before.

    The fix adds a shape; it does not narrow the two that already existed.
    """
    validator = _validator([("bank.example.com", "domain")])
    for url in ("https://bank.example.com/",
                "https://bank.example.com/anything/at/all"):
        assert validator.validate_url("shape-fixture", url).value == "authorized", url
    # ... and the hostname-only call is unchanged, because a hostname has no
    # path to misconstrue.
    assert validator.validate("shape-fixture", "bank.example.com").value == \
        "authorized"


def test_the_hostname_only_call_is_unchanged_for_every_existing_shape() -> None:
    """``validate`` keeps its answers -- callers must not have to change."""
    validator = _validator([("bank.example.com", "domain"),
                             ("api.bank.example.com", "subdomain"),
                             ("*.bank.example.com", "domain")])
    assert validator.validate("shape-fixture", "bank.example.com").value == \
        "authorized"
    assert validator.validate("shape-fixture", "api.bank.example.com").value == \
        "authorized"
    assert validator.validate("shape-fixture", "other.example.com").value == \
        "not_authorized"


def test_a_domain_asset_still_covers_its_subdomains() -> None:
    """A DOMAIN asset keeps its pre-existing domain->subdomain contract.

    This is NOT changed by the fix, and it is recorded here because it is easy
    to misread: a domain asset is broader than a subdomain asset.  The path
    fix adds a SHAPE; it does not narrow the two that already existed.
    """
    validator = _validator([("bank.example.com", "domain")])
    assert validator.validate_url("shape-fixture",
                                  "https://api.bank.example.com/anything").value \
        == "authorized"
    assert validator.validate_url("shape-fixture",
                                  "https://other.example.com/x").value != \
        "authorized"


def test_a_path_asset_does_not_shrink_a_host_asset() -> None:
    """Adding a path asset does not narrow what a host asset already allowed.

    The path and the host are independent declarations: each authorises what
    its own shape says, and neither cancels the other.
    """
    validator = _validator([("bank.example.com", "domain"),
                             ("api.bank.example.com/account/*", "other")])
    # the path asset authorises its own path on the subdomain
    assert validator.validate_url("shape-fixture",
                                  "https://api.bank.example.com/account/x").value \
        == "authorized"
    # the domain asset still covers the whole domain, its own paths included
    assert validator.validate_url("shape-fixture",
                                  "https://bank.example.com/anything").value \
        == "authorized"


# -- 6. the exclusion still wins --------------------------------------------- #


def test_an_out_of_scope_exclusion_still_beats_an_in_scope_path() -> None:
    validator = _validator(
        [("bank.example.com/account/*", "other")],
        out_of_scope=[("bank.example.com/account/private", "path")])
    assert validator.validate_url(
        "shape-fixture",
        "https://bank.example.com/account/private/x").value != "authorized"
    assert validator.validate_url(
        "shape-fixture",
        "https://bank.example.com/account/public/x").value == "authorized"


def test_a_wildcard_looking_exclusion_blocks_rather_than_weakens() -> None:
    """An exclusion the matcher cannot read blocks the whole program.

    The existing contract: a wildcard-looking exclusion that is not the
    single-leading-label grammar is never silently weakened into a non-match.
    It blocks instead, so the record must be clarified before anything under
    it is authorised.  The fix keeps that rule, and a path-shaped exclusion is
    now READABLE rather than ambiguous -- so this case is about the
    still-ambiguous forms, not about paths.
    """
    validator = _validator(
        [("bank.example.com/account/*", "other")],
        out_of_scope=[("*.*.example.com/secret/*", "other")])
    assert validator.validate_url(
        "shape-fixture",
        "https://bank.example.com/account/x").value != "authorized"


# -- 7. the real program, end to end ----------------------------------------- #


def test_booking_coms_recorded_scope_is_honoured_exactly_as_persisted() -> None:
    """The real record, refreshed from the program's own published scope.

    Booking.com publishes its scope as a WILDCARD: ``*.booking.com``, eligible
    for submission.  The record the platform held was read under version 1,
    where a wildcard matches as a literal -- so the wildcard authorized
    nothing, and the account surface the operator's accounts live on was
    unreachable.  The record was refreshed from HackerOne's published scope on
    2026-11-18 and read under version 2, which honours the published grammar.

    The published EXCLUSIONS are honoured exactly: ``www.booking.com/bbmanage/*``
    and ``secure.booking.com/company/*`` are published as NOT eligible for
    submission, so they stay out -- the platform does not treat a published
    path as automatically allowed, and it does not stretch a published domain
    into a published host either.
    """
    import json
    program_path = PROJECT_ROOT / "data" / "programs" / "1078.json"
    if not program_path.is_file():
        pytest.skip("the persisted Booking.com record is not present")
    payload = json.loads(program_path.read_text(encoding="utf-8"))
    scope = Scope(**payload["scope"])
    validator = ScopeValidator()
    validator.load_scope(scope)

    # The published wildcard covers the account surface ...
    assert validator.validate_url(
        "1078", "https://www.booking.com/mytrip.html").value == "authorized"
    assert validator.validate_url(
        "1078", "https://www.booking.com/").value == "authorized"
    # ... and the published hosts.
    assert validator.validate_url(
        "1078", "https://secure.booking.com/x").value == "authorized"
    assert validator.validate_url(
        "1078", "https://booking.com/x").value == "authorized"
    assert validator.validate_url(
        "1078", "https://flights.booking.com/x").value == "authorized"

    # ... and the published EXCLUSIONS stay excluded.
    assert validator.validate_url(
        "1078", "https://www.booking.com/bbmanage/index.html").value != \
        "authorized"
    assert validator.validate_url(
        "1078", "https://www.booking.com/bbmanage/data/x.json").value != \
        "authorized"
    assert validator.validate_url(
        "1078", "https://secure.booking.com/company/x").value != "authorized"

    # ... and a host the program never published stays out.
    assert validator.validate_url(
        "1078", "https://not-booking.com/x").value != "authorized"
    assert validator.validate_url(
        "1078", "https://evil.example.com/bbmanage/index.html").value != \
        "authorized"