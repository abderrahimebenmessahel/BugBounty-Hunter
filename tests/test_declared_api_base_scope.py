"""Declared-API-base scope semantics.

A path-bearing URL asset is only treated as an API *base* (same-host,
same-scheme, same-port path prefix) when ingestion explicitly recorded it as
one.  An unmarked path-bearing URL stays an inert literal that authorizes
nothing beyond its exact string, so the fail-closed contract is unchanged for
every other program.
"""
import unittest

from agent.scope_migration import migrate_hackerone_scope
from models.program import Program, ProgramStatus
from models.scope import (
    Scope, ScopeAsset, AssetType, SCOPE_SEMANTICS_WILDCARD_V2,
)
from scope_validator import ScopeValidator, _path_under, _url_base_prefix

PROGRAM = "99999"


def _validator(in_scope, out_of_scope=()):
    """Build a validator the way real ingestion does: through migration.

    A bare root URL asset is only reduced to its hostname by
    migrate_hackerone_scope, so constructing Scope directly would not
    reproduce the production matching path.
    """
    program = Program(PROGRAM, "example", status=ProgramStatus.ACTIVE,
                      scope=Scope(PROGRAM, in_scope=list(in_scope),
                                  out_of_scope=list(out_of_scope),
                                  semantics_version=SCOPE_SEMANTICS_WILDCARD_V2))
    migrated = migrate_hackerone_scope(program)
    validator = ScopeValidator()
    validator.load_scope(migrated.scope)
    return validator


class TestUrlBasePrefixRecognition(unittest.TestCase):
    def test_versioned_api_base_is_recognised(self):
        self.assertEqual(
            _url_base_prefix("http://api.example.com/v3.1/"),
            ("api.example.com", ("http", "https"), None, "/v3.1"))

    def test_bare_root_is_not_a_base(self):
        for value in ("https://api.example.com", "https://api.example.com/"):
            self.assertIsNone(_url_base_prefix(value))

    def test_non_url_is_not_a_base(self):
        for value in ("api.example.com", "*.example.com", "", "ftp://x/y"):
            self.assertIsNone(_url_base_prefix(value))

    def test_wildcard_userinfo_query_fragment_are_not_bases(self):
        for value in ("https://*.example.com/v3/", "https://user:pw@example.com/v3/",
                      "https://example.com/v3/?x=1", "https://example.com/v3/#f"):
            self.assertIsNone(_url_base_prefix(value))

    def test_port_is_pinned(self):
        self.assertEqual(_url_base_prefix("https://example.com:8443/v2/")[2], 8443)


class TestPathUnder(unittest.TestCase):
    def test_prefix_itself_and_children_match(self):
        self.assertTrue(_path_under("/v3.1", "/v3.1"))
        self.assertTrue(_path_under("/v3.1/Users", "/v3.1"))
        self.assertTrue(_path_under("/v3.1/Users/123", "/v3.1"))

    def test_sibling_and_parent_do_not_match(self):
        self.assertFalse(_path_under("/v3.0/Users", "/v3.1"))
        self.assertFalse(_path_under("/", "/v3.1"))
        self.assertFalse(_path_under("/v3", "/v3.1"))

    def test_boundary_is_respected(self):
        # "/v3.1x" is not under "/v3.1".
        self.assertFalse(_path_under("/v3.1evil", "/v3.1"))

    def test_traversal_and_backslash_never_match(self):
        self.assertFalse(_path_under("/v3.1/../v3.0/x", "/v3.1"))
        self.assertFalse(_path_under("/v3.1\\x", "/v3.1"))


class TestMarkedBaseAuthorizes(unittest.TestCase):
    def setUp(self):
        self.validator = _validator([
            ScopeAsset("http://api.example.com/v3.1/", AssetType.URL,
                       is_url_base=True)])

    def test_declared_endpoints_are_authorized(self):
        for url in ("http://api.example.com/v3.1/Users/Me",
                    "https://api.example.com/v3.1/Contacts/1",
                    "http://api.example.com/v3.1/"):
            self.assertIsNotNone(self.validator.match(PROGRAM, url, require_url=True))

    def test_other_host_is_not_authorized(self):
        self.assertIsNone(
            self.validator.match(PROGRAM, "https://api.evil.com/v3.1/Users",
                                 require_url=True))

    def test_other_port_is_not_authorized(self):
        self.assertIsNone(
            self.validator.match(PROGRAM, "https://api.example.com:8443/v3.1/Users",
                                 require_url=True))

    def test_outside_path_is_not_authorized(self):
        for url in ("https://api.example.com/v3.0/Users",
                    "https://api.example.com/v3.1evil/Users",
                    "https://api.example.com/Users",
                    "https://api.example.com/"):
            self.assertIsNone(self.validator.match(PROGRAM, url, require_url=True))

    def test_traversal_is_not_authorized(self):
        self.assertIsNone(
            self.validator.match(PROGRAM, "https://api.example.com/v3.1/../v3.0/Users",
                                 require_url=True))

    def test_host_suffix_is_not_authorized(self):
        self.assertIsNone(
            self.validator.match(PROGRAM, "https://api.example.com.evil/v3.1/Users",
                                 require_url=True))


class TestUnmarkedPathBearingUrlStaysLiteral(unittest.TestCase):
    """The fail-closed contract for unmarked path-bearing URLs is preserved."""

    def test_unmarked_path_url_authorizes_nothing(self):
        # Mirrors the program-8156 contract: a scheme-bearing root URL asset
        # authorizes only its own exact root, and an unmarked path-bearing URL
        # authorizes nothing beyond its literal string.
        validator = _validator([
            ScopeAsset("https://api.example.com", AssetType.URL),
            ScopeAsset("https://api.example.com/path", AssetType.URL)])
        self.assertIsNotNone(
            validator.match(PROGRAM, "https://api.example.com/", require_url=True))
        for url in ("https://api.example.com/path",
                    "https://api.example.com/path/x",
                    "https://api.example.com:8443/path",
                    "https://api.example.com?x=1",
                    "https://api.example.com/#fragment",
                    "https://api.example.com.evil/"):
            self.assertIsNone(validator.match(PROGRAM, url, require_url=True))

    def test_unmarked_out_of_scope_base_does_not_block_children(self):
        # A bare hostname authorizes the whole host.  An unmarked path-bearing
        # exclusion stays literal: it excludes only its exact string, never a
        # subtree it never claimed.
        validator = _validator(
            [ScopeAsset("api.example.com", AssetType.URL)],
            out_of_scope=[ScopeAsset("https://api.example.com/blocked", AssetType.URL)])
        self.assertIsNotNone(
            validator.match(PROGRAM, "https://api.example.com/blocked/x",
                            require_url=True))


class TestScopeAssetSerialization(unittest.TestCase):
    def test_marker_round_trips(self):
        asset = ScopeAsset("http://api.example.com/v3.1/", AssetType.URL,
                           is_url_base=True)
        restored = ScopeAsset.from_dict(asset.to_dict())
        self.assertTrue(restored.is_url_base)

    def test_marker_defaults_false_for_legacy_records(self):
        restored = ScopeAsset.from_dict(
            {"value": "https://api.example.com/path", "asset_type": "url"})
        self.assertFalse(restored.is_url_base)


if __name__ == "__main__":
    unittest.main()
