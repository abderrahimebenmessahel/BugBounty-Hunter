"""The v1 scope path matches a URL by its HOST, never by its text.

The finding: version 1 keeps historical TEXT matching, and for a
non-URL asset (``asset_type: other``) it compared the candidate's raw
string.  A URL's PATH component could therefore impersonate a scope
entry: ``https://evil.example/.com.tinder`` suffix-matched the in-scope
asset ``com.tinder``, so an out-of-scope host with a crafted path passed
the scope gate.

Reachability established before fixing: ``ScopeValidator.match`` is
called with a full URL and ``require_url=True`` by
``agent/baseline_observation.py`` (the selected target), and with hosts
by ``agent/dynamic_discovery.py``; 54 of the 81 persisted program records
carry ``semantics_version: 1`` with 387 ``other``-typed assets.  The live
per-request Phase 31 gate (``agent/live_scope_gate.py``) refuses on a
hostname mismatch independently, so this was a LATENT hardening gap
rather than a live authorization bypass — which is exactly why it had to
be fixed rather than left as a known-but-harmless note.

The fix canonicalizes and matches the hostname when a URL is required,
which is what version 2 already does and is strictly more fail-closed.
Version 2's behaviour is unchanged (the control below).

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from models.scope import Scope, ScopeAsset, AssetType  # noqa: E402
from scope_validator import ScopeValidator  # noqa: E402


def _validator(assets, *, version: int) -> ScopeValidator:
    validator = ScopeValidator()
    validator.load_scope(Scope(
        program_id="102",
        in_scope=list(assets),
        out_of_scope=[],
        restrictions=[],
        semantics_version=version))
    return validator


def _other(value: str) -> ScopeAsset:
    return ScopeAsset(value=value, asset_type=AssetType.OTHER)


def _url(value: str) -> ScopeAsset:
    return ScopeAsset(value=value, asset_type=AssetType.URL)


def test_a_crafted_path_cannot_impersonate_a_v1_scope_entry() -> None:
    """The finding: an out-of-scope host whose PATH carries the scope
    entry's value must not match."""
    validator = _validator([_other("com.tinder")], version=1)
    assert validator.match(
        "102", "https://evil.example/.com.tinder",
        require_url=True) is None
    assert validator.match(
        "102", "https://evil.example/coin.com.tinder",
        require_url=True) is None


def test_the_legitimate_url_still_matches_by_its_host() -> None:
    """The fix must not weaken legitimate matching: the in-scope host
    still matches, and so does its path."""
    validator = _validator([_other("com.tinder")], version=1)
    assert validator.match(
        "102", "https://com.tinder/api", require_url=True) is not None
    assert validator.match(
        "102", "https://com.tinder/", require_url=True) is not None


def test_suffix_and_userinfo_confusion_are_refused() -> None:
    validator = _validator([_other("com.tinder")], version=1)
    for candidate in ("https://com.tinder.evil.example/",
                      "https://com.tinder@evil.example/path",
                      "https://evil.example:8443/.com.tinder"):
        assert validator.match("102", candidate,
                               require_url=True) is None, candidate


def test_version_two_is_the_unchanged_control() -> None:
    """The same three decisions at v2, so the fix is provably the
    convergence of v1 onto v2's already-correct behaviour."""
    for version, expected in ((1, None), (2, None)):
        validator = _validator([_other("com.tinder")], version=version)
        assert validator.match(
            "102", "https://evil.example/.com.tinder",
            require_url=True) is expected, version
    for version in (1, 2):
        validator = _validator([_other("com.tinder")], version=version)
        assert validator.match(
            "102", "https://com.tinder/api", require_url=True) is not None, \
            version


def test_a_url_typed_asset_matches_by_host_at_v1() -> None:
    """A URL asset is a concrete authoritative record: matching is by
    hostname, not by the asset's literal string."""
    validator = _validator([_url("com.tinder")], version=1)
    assert validator.match(
        "102", "https://com.tinder/api", require_url=True) is not None
    assert validator.match(
        "102", "https://evil.example/.com.tinder",
        require_url=True) is None


def test_a_bare_host_candidate_is_not_broadened() -> None:
    """``require_url`` asks for a URL; a bare host that is not the scope
    entry fails closed rather than matching by text."""
    validator = _validator([_other("com.tinder")], version=1)
    assert validator.match(
        "102", "evil.example", require_url=True) is None
