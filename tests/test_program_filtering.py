"""Tests for program filters.

All data is synthetic/local. No network access.
"""

import pytest

from models.program import Program, ProgramStatus, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset
from filters import (
    active_only,
    bounty_only,
    has_asset_type,
    has_web_asset_type,
    has_api_asset_type,
    minimum_score,
    compose,
)


def make_program(
    program_id: str,
    *,
    status: ProgramStatus = ProgramStatus.ACTIVE,
    has_bounty: bool = True,
    min_reward: float | None = 100.0,
    max_reward: float | None = 5000.0,
    scope_assets: list[ScopeAsset] | None = None,
) -> Program:
    scope = None
    if scope_assets is not None:
        scope = Scope(
            program_id=program_id,
            in_scope=scope_assets,
            out_of_scope=[],
            source="local mock data",
        )
    return Program(
        program_id=program_id,
        name=f"Program {program_id}",
        status=status,
        reward=RewardInfo(
            min_reward=min_reward, max_reward=max_reward, has_bounty=has_bounty
        ),
        scope=scope,
    )


def test_active_only():
    programs = [
        make_program("p1", status=ProgramStatus.ACTIVE),
        make_program("p2", status=ProgramStatus.PAUSED),
        make_program("p3", status=ProgramStatus.ACTIVE),
    ]
    filtered = active_only(programs)
    assert [p.program_id for p in filtered] == ["p1", "p3"]
    # order sorted by id
    assert filtered[0].program_id == "p1"
    assert filtered[1].program_id == "p3"


def test_bounty_only():
    programs = [
        make_program("p1", has_bounty=True),
        make_program("p2", has_bounty=False),
        make_program("p3", has_bounty=True),
    ]
    filtered = bounty_only(programs)
    assert [p.program_id for p in filtered] == ["p1", "p3"]


def test_has_asset_type_domain():
    programs = [
        make_program(
            "p1",
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "p2",
            scope_assets=[ScopeAsset("10.0.0.1", AssetType.IP)],
        ),
        make_program(
            "p3",
            scope_assets=[ScopeAsset("sub.example.com", AssetType.SUBDOMAIN)],
        ),
        make_program("p4", scope_assets=None),  # no scope
    ]
    filtered = has_asset_type(programs, AssetType.DOMAIN)
    assert [p.program_id for p in filtered] == ["p1"]
    filtered_sub = has_asset_type(programs, AssetType.SUBDOMAIN)
    assert [p.program_id for p in filtered_sub] == ["p3"]
    filtered_ip = has_asset_type(programs, AssetType.IP)
    assert [p.program_id for p in filtered_ip] == ["p2"]


def test_has_web_asset_type():
    programs = [
        make_program(
            "p1",
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "p2",
            scope_assets=[ScopeAsset("sub.example.com", AssetType.SUBDOMAIN)],
        ),
        make_program(
            "p3",
            scope_assets=[ScopeAsset("api.example.com", AssetType.API_ENDPOINT)],
        ),
        make_program("p4", scope_assets=None),
    ]
    filtered = has_web_asset_type(programs)
    assert [p.program_id for p in filtered] == ["p1", "p2"]


def test_has_api_asset_type():
    programs = [
        make_program(
            "p1",
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "p2",
            scope_assets=[ScopeAsset("api.example.com", AssetType.API_ENDPOINT)],
        ),
        make_program(
            "p3",
            scope_assets=[ScopeAsset("sub.api.example.com", AssetType.SUBDOMAIN)],
        ),
        make_program("p4", scope_assets=None),
    ]
    filtered = has_api_asset_type(programs)
    assert [p.program_id for p in filtered] == ["p2"]


def test_minimum_score():
    # We'll need to know scores; we can craft programs with known scores.
    # Simpler: use the scoring factors to compute.
    # We'll create three programs with known approximate scores.
    prog_low = make_program(
        "low",
        status=ProgramStatus.PAUSED,  # 5
        has_bounty=False,  # 0
        min_reward=None,
        max_reward=None,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],  # asset_types 5, scope_completeness 8, restrictions 15 => total 33
    )
    prog_medium = make_program(
        "med",
        status=ProgramStatus.ACTIVE,  #20
        has_bounty=True,  #20
        min_reward=100.0,
        max_reward=500.0,  # reward_quality 10
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],  # asset_types 5, scope_completeness 8, restrictions 15 => total 78
    )
    prog_high = make_program(
        "high",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        min_reward=100.0,
        max_reward=5000.0,
        scope_assets=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
        ],  # asset_types 15, scope_completeness 14, restrictions 15 => total 94
    )
    programs = [prog_low, prog_medium, prog_high]
    # threshold 70 should include med (78) and high (94)
    filtered = minimum_score(programs, 70)
    ids = [p.program_id for p in filtered]
    assert set(ids) == {"med", "high"}
    # order sorted by program_id
    assert ids == ["high", "med"]  # alphabetical
    # threshold 95 should include none (max 94)
    filtered_high = minimum_score(programs, 95)
    assert [p.program_id for p in filtered_high] == []
    # threshold 0 should include all
    filtered_all = minimum_score(programs, 0)
    assert [p.program_id for p in filtered_all] == sorted(["high", "low", "med"])
    assert filtered_all == sorted(filtered_all, key=lambda p: p.program_id)


def test_empty_repository():
    assert active_only([]) == []
    assert bounty_only([]) == []
    assert has_asset_type([], AssetType.DOMAIN) == []
    assert has_web_asset_type([]) == []
    assert has_api_asset_type([]) == []
    assert minimum_score([], 50) == []


def test_no_matches():
    programs = [
        make_program("p1", status=ProgramStatus.PAUSED, has_bounty=False),
        make_program("p2", status=ProgramStatus.PAUSED, has_bounty=False),
        make_program("p3", status=ProgramStatus.PAUSED, has_bounty=False, scope_assets=None),
    ]
    assert active_only(programs) == []
    assert bounty_only(programs) == []
    assert has_asset_type(programs, AssetType.DOMAIN) == []
    assert has_web_asset_type(programs) == []
    assert has_api_asset_type(programs) == []
    assert minimum_score(programs, 90) == []


def test_invalid_min_score():
    programs = [make_program("p1")]
    with pytest.raises(ValueError):
        minimum_score(programs, -1)
    with pytest.raises(ValueError):
        minimum_score(programs, 101)


def test_invalid_asset_type():
    programs = [make_program("p1")]
    with pytest.raises(TypeError):
        has_asset_type(programs, "DOMAIN")  # string instead of enum


def test_composition():
    programs = [
        make_program(
            "a",
            status=ProgramStatus.ACTIVE,
            has_bounty=True,
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "b",
            status=ProgramStatus.ACTIVE,
            has_bounty=False,
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "c",
            status=ProgramStatus.PAUSED,
            has_bounty=True,
            scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
        ),
        make_program(
            "d",
            status=ProgramStatus.ACTIVE,
            has_bounty=False,  # changed to False so that active+bounty fails
            scope_assets=[ScopeAsset("10.0.0.1", AssetType.IP)],
        ),
    ]
    # active + bounty + web domain
    filtered = compose(active_only, bounty_only, has_web_asset_type)(programs)
    assert [p.program_id for p in filtered] == ["a"]
    # active + bounty + ip asset
    filtered2 = compose(active_only, bounty_only, lambda lst: has_asset_type(lst, AssetType.IP))(programs)
    assert [p.program_id for p in filtered2] == []  # none have ip and bounty and active
    # active + bounty (no web requirement)
    filtered3 = compose(active_only, bounty_only)(programs)
    assert [p.program_id for p in filtered3] == ["a"]


if __name__ == "__main__":
    pytest.main([__file__, "-v"])