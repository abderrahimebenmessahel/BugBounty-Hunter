"""Tests for the program recommendation engine.

All data is synthetic/local. No network access.
"""

import pytest

from models.program import Program, ProgramStatus, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset
from recommendation import ProgramRecommender, Recommendation


def make_program(
    program_id: str,
    *,
    status: ProgramStatus = ProgramStatus.ACTIVE,
    has_bounty: bool = True,
    min_reward: float | None = 100.0,
    max_reward: float | None = 5000.0,
    scope_assets: list[ScopeAsset] | None = None,
    program_restrictions: list[str] | None = None,
) -> Program:
    """Helper to create a test program."""
    scope = None
    if scope_assets is not None:
        scope = Scope(
            program_id=program_id,
            in_scope=scope_assets,
            out_of_scope=[],
            source="local mock data",
            restrictions=[],
        )
    return Program(
        program_id=program_id,
        name=f"Program {program_id}",
        status=status,
        reward=RewardInfo(
            min_reward=min_reward, max_reward=max_reward, has_bounty=has_bounty
        ),
        scope=scope,
        restrictions=program_restrictions or [],
    )


def test_recommender_empty_input():
    """Test recommender with empty input."""
    recommender = ProgramRecommender()
    assert recommender.recommend([]) == []


def test_recommender_single_program():
    """Test recommender with single program."""
    recommender = ProgramRecommender()
    program = make_program("single")
    recommendations = recommender.recommend([program])
    
    assert len(recommendations) == 1
    rec = recommendations[0]
    assert rec.program_id == "single"
    assert rec.rank == 1
    assert 0 <= rec.score <= 100
    assert isinstance(rec.reasons, list)
    assert len(rec.reasons) > 0


def test_recommender_multiple_programs_different_scores():
    """Test recommender orders by score descending."""
    recommender = ProgramRecommender()
    
    # Low score program (paused, no bounty, minimal scope)
    prog_low = make_program(
        "low",
        status=ProgramStatus.PAUSED,  # 5
        has_bounty=False,  # 0
        min_reward=None,
        max_reward=None,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],  # asset_types 5, scope_completeness 8, restrictions 15 => ~33
    )
    
    # High score program (active, bounty, good scope)
    prog_high = make_program(
        "high",
        status=ProgramStatus.ACTIVE,  # 20
        has_bounty=True,  # 20
        min_reward=100.0,
        max_reward=5000.0,  # reward_quality 10
        scope_assets=[  # asset_types 15, scope_completeness 14, restrictions 15 => ~74
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
        ],
    )
    
    programs = [prog_low, prog_high]
    recommendations = recommender.recommend(programs)
    
    assert len(recommendations) == 2
    # High score should be rank 1
    assert recommendations[0].program_id == "high"
    assert recommendations[0].rank == 1
    assert recommendations[0].score > recommendations[1].score
    # Low score should be rank 2
    assert recommendations[1].program_id == "low"
    assert recommendations[1].rank == 2


def test_recommender_tie_breaking_by_program_id():
    """Test recommender breaks ties by program_id (ascending)."""
    recommender = ProgramRecommender()
    
    # Create two programs with identical scores
    prog_b = make_program(
        "b-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        min_reward=100.0,
        max_reward=500.0,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
    )
    
    prog_a = make_program(
        "a-program",
        status=ProgramStatus.ACTIVE,
        has_bounty=True,
        min_reward=100.0,
        max_reward=500.0,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],
    )
    
    # a-program should come before b-program due to alphabetical tie-breaking
    programs = [prog_b, prog_a]  # Reverse order to test sorting
    recommendations = recommender.recommend(programs)
    
    assert len(recommendations) == 2
    assert recommendations[0].program_id == "a-program"
    assert recommendations[0].rank == 1
    assert recommendations[1].program_id == "b-program"
    assert recommendations[1].rank == 2
    # Scores should be identical
    assert recommendations[0].score == recommendations[1].score


def test_recommender_deterministic_ordering():
    """Test that same input always produces same output."""
    recommender = ProgramRecommender()
    
    programs = [
        make_program("zebra", status=ProgramStatus.PAUSED),
        make_program("alpha", status=ProgramStatus.ACTIVE, has_bounty=False),
        make_program("beta", status=ProgramStatus.ACTIVE, has_bounty=True),
    ]
    
    # Run multiple times
    result1 = recommender.recommend(programs)
    result2 = recommender.recommend(programs)
    result3 = recommender.recommend(programs)
    
    # All results should be identical
    assert result1 == result2 == result3
    
    # Should be ordered: beta (highest), zebra, alpha (lowest)
    # beta: active(20) + bounty(20) + reward_quality(0) + asset_types(5) + scope_completeness(8) + restrictions(15) = 68
    # zebra: paused(5) + bounty(20) + reward_quality(0) + asset_types(5) + scope_completeness(8) + restrictions(15) = 53
    # alpha: active(20) + bounty(0) + reward_quality(0) + asset_types(5) + scope_completeness(8) + restrictions(15) = 48
    assert len(result1) == 3
    assert result1[0].program_id == "beta"
    assert result1[1].program_id == "zebra"
    assert result1[2].program_id == "alpha"


def test_recommender_filters():
    """Test recommender with various filters."""
    recommender = ProgramRecommender()
    
    programs = [
        make_program("active-bounty", status=ProgramStatus.ACTIVE, has_bounty=True),
        make_program("active-no-bounty", status=ProgramStatus.ACTIVE, has_bounty=False),
        make_program("paused-bounty", status=ProgramStatus.PAUSED, has_bounty=True),
        make_program("paused-no-bounty", status=ProgramStatus.PAUSED, has_bounty=False),
    ]
    
    # Test active_only
    active_recs = recommender.recommend(programs, active_only=True)
    assert len(active_recs) == 2
    assert {r.program_id for r in active_recs} == {"active-bounty", "active-no-bounty"}
    
    # Test bounty_only
    bounty_recs = recommender.recommend(programs, bounty_only=True)
    assert len(bounty_recs) == 2
    assert {r.program_id for r in bounty_recs} == {"active-bounty", "paused-bounty"}
    
    # Test has_web_asset_type
    web_prog = make_program(
        "web-prog",
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)]
    )
    noweb_prog = make_program(
        "noweb-prog",
        scope_assets=[ScopeAsset("api.example.com", AssetType.API_ENDPOINT)]
    )
    mixed_programs = [web_prog, noweb_prog]
    web_recs = recommender.recommend(mixed_programs, has_web_asset_type=True)
    assert len(web_recs) == 1
    assert web_recs[0].program_id == "web-prog"


def test_recommender_minimum_score():
    """Test recommender with minimum score filter."""
    recommender = ProgramRecommender()
    
    # Create programs with known score ranges
    prog_low = make_program(
        "low",
        status=ProgramStatus.PAUSED,  # 5
        has_bounty=False,  # 0
        min_reward=None,
        max_reward=None,
        scope_assets=[ScopeAsset("example.com", AssetType.DOMAIN)],  # ~33
    )
    
    prog_high = make_program(
        "high",
        status=ProgramStatus.ACTIVE,  # 20
        has_bounty=True,  # 20
        min_reward=50.0,
        max_reward=500.0,  # reward_quality 5
        scope_assets=[  # asset_types 10, scope_completeness 14, restrictions 15 => ~84
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
        ],
    )
    
    programs = [prog_low, prog_high]
    
    # With high threshold, only high should pass
    high_recs = recommender.recommend(programs, minimum_score=80)
    assert len(high_recs) == 1
    assert high_recs[0].program_id == "high"
    
    # With low threshold, both should pass
    all_recs = recommender.recommend(programs, minimum_score=0)
    assert len(all_recs) == 2
    assert {r.program_id for r in all_recs} == {"low", "high"}
    
    # With threshold between, only high should pass
    medium_recs = recommender.recommend(programs, minimum_score=50)
    assert len(medium_recs) == 1
    assert medium_recs[0].program_id == "high"


def test_recommender_limit():
    """Test recommender limit parameter."""
    recommender = ProgramRecommender()
    
    programs = [
        make_program("prog-a", status=ProgramStatus.ACTIVE, has_bounty=True),
        make_program("prog-b", status=ProgramStatus.ACTIVE, has_bounty=True),
        make_program("prog-c", status=ProgramStatus.ACTIVE, has_bounty=True),
        make_program("prog-d", status=ProgramStatus.ACTIVE, has_bounty=True),
    ]
    
    # Limit to 2
    limited = recommender.recommend(programs, limit=2)
    assert len(limited) == 2
    assert limited[0].rank == 1
    assert limited[1].rank == 2
    
    # Should still be ordered by score then program_id
    # All have same score, so should be a,b,c,d -> limited to a,b
    assert limited[0].program_id == "prog-a"
    assert limited[1].program_id == "prog-b"


def test_recommender_no_matches():
    """Test recommender when filters eliminate all programs."""
    recommender = ProgramRecommender()
    
    programs = [
        make_program("p1", status=ProgramStatus.PAUSED, has_bounty=False),
        make_program("p2", status=ProgramStatus.PAUSED, has_bounty=False),
    ]
    
    # Ask for active programs only - none should match
    active_recs = recommender.recommend(programs, active_only=True)
    assert active_recs == []
    
    # Ask for bounty programs only - none should match
    bounty_recs = recommender.recommend(programs, bounty_only=True)
    assert bounty_recs == []


def test_recommender_immutable_input():
    """Test that input programs are not mutated."""
    recommender = ProgramRecommender()
    
    program = make_program("test")
    original_name = program.name
    original_status = program.status
    original_reward = program.reward
    
    # Get recommendations (should not mutate input)
    recommender.recommend([program])
    
    # Input should be unchanged
    assert program.name == original_name
    assert program.status == original_status
    assert program.reward == original_reward


def test_recommender_invalid_asset_type():
    """Test recommender with invalid asset type."""
    recommender = ProgramRecommender()
    program = make_program("test")
    
    # Invalid asset type string should return empty recommendations
    recs = recommender.recommend(programs=[program], has_asset_type="INVALID_TYPE")
    assert recs == []


def test_recommender_explanations_present():
    """Test that recommendations include explanations."""
    recommender = ProgramRecommender()
    program = make_program("explained")
    
    recommendations = recommender.recommend([program])
    assert len(recommendations) == 1
    
    rec = recommendations[0]
    assert isinstance(rec.reasons, list)
    assert len(rec.reasons) == 6  # Should have all 6 factors
    for reason in rec.reasons:
        assert isinstance(reason, str)
        assert len(reason) > 0


if __name__ == "__main__":
    pytest.main([__file__, "-v"])