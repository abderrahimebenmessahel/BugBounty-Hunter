"""V2 slice tests: Program model scope/restrictions extension.

All data is synthetic/local. Verifies:
- scope serialization/deserialization
- restrictions serialization/deserialization
- backward compatibility with old V1 Program records
- the embedded scope is the same system ScopeValidator uses
"""

from models.program import Program, Platform, ProgramStatus, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import AuthorizationResult, ScopeValidator


def make_scope(program_id: str = "prog-v2") -> Scope:
    return Scope(
        program_id=program_id,
        in_scope=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
        ],
        out_of_scope=[ScopeAsset("staging.example.com", AssetType.DOMAIN)],
        source="local mock data",
    )


# A record exactly as V1 Program.to_dict() emitted it: no "scope" and no
# "restrictions" keys. V2 must still load it unchanged.
V1_RECORD = {
    "program_id": "legacy-001",
    "name": "Legacy Program",
    "platform": "bugcrowd",
    "status": "active",
    "reward": {
        "currency": "USD",
        "min_reward": 50.0,
        "max_reward": 2000.0,
        "has_bounty": True,
    },
    "url": "https://mock.example/legacy",
    "last_reviewed": "2026-01-15T00:00:00+00:00",
    "notes": "record written by V1",
}


class TestV1BackwardCompatibility:
    def test_old_v1_record_loads(self):
        program = Program.from_dict(dict(V1_RECORD))
        assert program.program_id == "legacy-001"
        assert program.platform == Platform.BUGCROWD
        assert program.status == ProgramStatus.ACTIVE
        assert program.reward == RewardInfo("USD", 50.0, 2000.0, True)
        assert program.url == "https://mock.example/legacy"
        assert program.last_reviewed == "2026-01-15T00:00:00+00:00"

    def test_v1_record_defaults_scope_and_restrictions(self):
        program = Program.from_dict(dict(V1_RECORD))
        assert program.scope is None
        assert program.restrictions == []

    def test_new_program_has_no_scope_and_no_restrictions(self):
        program = Program(program_id="p1", name="P1")
        assert program.scope is None
        assert program.restrictions == []

    def test_explicit_scope_null_round_trip(self):
        # A V2 record of a program without scope writes "scope": null;
        # reloading must keep it None rather than inventing an empty scope.
        program = Program(program_id="p2", name="No Scope")
        restored = Program.from_json(program.to_json())
        assert restored.scope is None
        assert restored.restrictions == []


class TestScopeSerialization:
    def test_scope_round_trip_preserves_assets(self):
        program = Program(
            program_id="p3",
            name="With Scope",
            platform=Platform.BUGCROWD,
            scope=make_scope("p3"),
        )
        restored = Program.from_json(program.to_json())

        assert restored.scope == program.scope
        assert restored.scope.in_scope[0].value == "example.com"
        assert restored.scope.in_scope[0].asset_type == AssetType.DOMAIN
        assert restored.scope.out_of_scope[0].value == "staging.example.com"

    def test_from_dict_coerces_scope_dict(self):
        program = Program.from_dict(
            {
                "program_id": "p4",
                "name": "Coerce",
                "scope": {
                    "program_id": "p4",
                    "in_scope": [{"value": "example.com", "asset_type": "domain"}],
                    "out_of_scope": [],
                },
            }
        )
        assert isinstance(program.scope, Scope)
        assert program.scope.in_scope[0].asset_type == AssetType.DOMAIN

    def test_constructor_coerces_scope_dict(self):
        program = Program(
            program_id="p5",
            name="Ctor",
            scope={"program_id": "p5", "in_scope": [], "out_of_scope": []},
        )
        assert isinstance(program.scope, Scope)
        assert program.scope.in_scope == []


class TestRestrictionsSerialization:
    def test_restrictions_round_trip(self):
        program = Program(
            program_id="p6",
            name="Restricted",
            restrictions=["No automated scanning", "Business hours only"],
        )
        restored = Program.from_json(program.to_json())
        assert restored.restrictions == ["No automated scanning", "Business hours only"]

    def test_restrictions_absent_defaults_empty(self):
        program = Program.from_dict({"program_id": "p7", "name": "None"})
        assert program.restrictions == []

    def test_v1_record_survives_full_json_round_trip(self):
        program = Program.from_dict(dict(V1_RECORD))
        restored = Program.from_json(program.to_json())
        assert restored == program


class TestEmbeddedScopeIntegration:
    def test_embedded_scope_works_with_scope_validator(self):
        program = Program(program_id="p8", name="Validated", scope=make_scope("p8"))
        # Round-trip first: the scope must remain usable after persistence.
        restored = Program.from_json(program.to_json())

        validator = ScopeValidator()
        validator.load_scope(restored.scope)

        assert validator.validate("p8", "example.com") == AuthorizationResult.AUTHORIZED
        assert validator.validate("p8", "www.example.com") == AuthorizationResult.AUTHORIZED
        assert (
            validator.validate("p8", "staging.example.com")
            == AuthorizationResult.NOT_AUTHORIZED
        )
        assert validator.validate("p8", "unknown.net") == AuthorizationResult.NOT_AUTHORIZED
        assert validator.validate("missing", "example.com") == AuthorizationResult.MISSING_SCOPE
