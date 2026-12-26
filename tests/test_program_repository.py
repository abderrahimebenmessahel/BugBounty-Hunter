"""ProgramRepository tests: local, file-backed Program storage.

All data is synthetic. No network access.
"""

import json

import pytest

from models.program import Platform, Program, ProgramStatus, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset
from state.program_repository import (
    DuplicateProgramError,
    ProgramNotFoundError,
    ProgramRepository,
)


def make_program(program_id: str, *, has_bounty: bool = True, **overrides) -> Program:
    defaults = dict(
        program_id=program_id,
        name=f"Program {program_id}",
        platform=Platform.BUGCROWD,
        status=ProgramStatus.ACTIVE,
        reward=RewardInfo(min_reward=100.0, max_reward=5000.0, has_bounty=has_bounty),
        url=f"https://mock.example/{program_id}",
        notes="synthetic mock program",
        scope=Scope(
            program_id=program_id,
            in_scope=[
                ScopeAsset("example.com", AssetType.DOMAIN),
                ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
            ],
            out_of_scope=[ScopeAsset("staging.example.com", AssetType.DOMAIN)],
            source="local mock data",
        ),
        restrictions=["No automated scanning"],
    )
    defaults.update(overrides)
    return Program(**defaults)


@pytest.fixture
def repo(tmp_project):
    return ProgramRepository(tmp_project / "programs")


class TestCreateAndGet:
    def test_create_and_get_round_trip(self, repo):
        program = make_program("alpha")
        repo.create(program)

        loaded = repo.get("alpha")
        assert loaded == program
        assert loaded.scope == program.scope
        assert loaded.restrictions == ["No automated scanning"]

    def test_get_missing_returns_none(self, repo):
        assert repo.get("no-such-program") is None

    def test_create_duplicate_raises_and_preserves_original(self, repo):
        repo.create(make_program("dup"))

        with pytest.raises(DuplicateProgramError):
            repo.create(make_program("dup", name="Conflicting"))

        # The rejected create must not overwrite the stored record.
        assert repo.get("dup").name == "Program dup"

    def test_persisted_record_is_valid_json(self, repo, tmp_project):
        repo.create(make_program("json-rec"))
        raw = json.loads(
            (tmp_project / "programs" / "json-rec.json").read_text(encoding="utf-8")
        )
        assert raw["program_id"] == "json-rec"
        assert raw["platform"] == "bugcrowd"
        assert raw["scope"]["in_scope"][0]["value"] == "example.com"
        assert raw["restrictions"] == ["No automated scanning"]


class TestUpdate:
    def test_update_persists_changes(self, repo):
        program = make_program("up-1")
        repo.create(program)

        program.status = ProgramStatus.PAUSED
        program.notes = "reviewed and paused"
        repo.update(program)

        reloaded = repo.get("up-1")
        assert reloaded.status == ProgramStatus.PAUSED
        assert reloaded.notes == "reviewed and paused"
        assert reloaded.last_reviewed is not None

    def test_update_missing_raises(self, repo):
        with pytest.raises(ProgramNotFoundError):
            repo.update(make_program("ghost"))


class TestListAndFind:
    def test_empty_repository_list(self, repo):
        assert repo.list() == []

    def test_empty_repository_find(self, repo):
        assert repo.find(lambda p: True) == []

    def test_list_returns_all_in_id_order(self, repo):
        for pid in ("gamma", "alpha", "beta"):
            repo.create(make_program(pid))
        assert [p.program_id for p in repo.list()] == ["alpha", "beta", "gamma"]

    def test_find_filters_deterministically(self, repo):
        repo.create(make_program("b-1"))
        repo.create(make_program("b-2"))
        repo.create(make_program("n-1", has_bounty=False))

        bounty_ids = [p.program_id for p in repo.find(lambda p: p.reward.has_bounty)]
        assert bounty_ids == ["b-1", "b-2"]

    def test_find_preserves_id_order_across_matches(self, repo):
        for pid in ("m-3", "m-1", "m-2"):
            repo.create(make_program(pid))
        found = [
            p.program_id
            for p in repo.find(lambda p: p.platform == Platform.BUGCROWD)
        ]
        assert found == ["m-1", "m-2", "m-3"]


class TestBackwardCompatibility:
    def test_loads_legacy_v1_record(self, repo, tmp_project):
        # A record exactly as V1 wrote it: no "scope"/"restrictions" keys.
        legacy = {
            "program_id": "legacy-1",
            "name": "Legacy",
            "platform": "bugcrowd",
            "status": "active",
            "reward": {
                "currency": "USD",
                "min_reward": 50.0,
                "max_reward": 500.0,
                "has_bounty": True,
            },
            "url": "https://mock.example/legacy",
            "last_reviewed": "2026-01-15T00:00:00+00:00",
            "notes": "v1 record",
        }
        (tmp_project / "programs" / "legacy-1.json").write_text(
            json.dumps(legacy), encoding="utf-8"
        )

        loaded = repo.get("legacy-1")
        assert loaded is not None
        assert loaded.name == "Legacy"
        assert loaded.scope is None
        assert loaded.restrictions == []
        assert loaded in repo.list()
