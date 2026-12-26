"""OpportunityScorer tests: deterministic, explainable, bounded.

All data is synthetic. No network access, no LLM.
"""

import pytest

from models.program import Program, ProgramStatus, RewardInfo
from models.scope import AssetType, Scope, ScopeAsset, ScopeRestriction
from scoring import OpportunityScorer, ScoreFactor


def build_scope(
    program_id: str = "score-1",
    in_scope: list[ScopeAsset] | None = None,
    scope_restrictions: list[ScopeRestriction] | None = None,
) -> Scope:
    return Scope(
        program_id=program_id,
        in_scope=in_scope if in_scope is not None else [],
        out_of_scope=[],
        restrictions=scope_restrictions or [],
        source="local mock data",
    )


def build_program(
    program_id: str = "score-1",
    *,
    status: ProgramStatus = ProgramStatus.ACTIVE,
    has_bounty: bool = True,
    min_reward: float | None = 100.0,
    max_reward: float | None = 5000.0,
    scope: Scope | None = None,
    with_scope: bool = True,
    program_restrictions: list[str] | None = None,
) -> Program:
    if scope is None and with_scope:
        scope = build_scope(program_id)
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


def rich_scope(program_id: str) -> Scope:
    # 6 in-scope assets across 5 useful types -> full scope_completeness (20)
    # and full asset_types (15).
    return build_scope(
        program_id,
        in_scope=[
            ScopeAsset("example.com", AssetType.DOMAIN),
            ScopeAsset("www.example.com", AssetType.SUBDOMAIN),
            ScopeAsset("https://app.example.com", AssetType.URL),
            ScopeAsset("/v2/", AssetType.PATH),
            ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
            ScopeAsset("10.0.0.1", AssetType.IP),
        ],
    )


@pytest.fixture
def scorer() -> OpportunityScorer:
    return OpportunityScorer()


class TestDeterminism:
    def test_same_program_same_score(self, scorer):
        program = build_program("det-1", scope=rich_scope("det-1"))
        assert scorer.score(program) == scorer.score(program)

    def test_identical_programs_identical_scores(self, scorer):
        first = scorer.score(build_program("id-a", scope=rich_scope("id-a")))
        second = scorer.score(build_program("id-b", scope=rich_scope("id-b")))
        assert first.total == second.total
        assert first.factors == second.factors

    def test_score_is_stable_across_repeated_calls(self, scorer):
        program = build_program("det-2", with_scope=False)
        totals = {scorer.score(program).total for _ in range(5)}
        assert len(totals) == 1


class TestBounds:
    def test_rich_program_scores_exactly_100(self, scorer):
        program = build_program("rich-1", scope=rich_scope("rich-1"))
        result = scorer.score(program)
        assert result.total == 100
        assert result.max_total == 100
        assert result.normalized == 100.0

    def test_empty_program_scores_exactly_0(self, scorer):
        # All defaults: unknown status, no bounty, no rewards, no scope.
        result = scorer.score(Program(program_id="empty-1", name="Empty"))
        assert result.total == 0
        assert result.normalized == 0.0
        assert all(f.points == 0 for f in result.factors)

    @pytest.mark.parametrize(
        "program_id",
        ["mid-1", "mid-2", "mid-3", "mid-4"],
    )
    def test_total_always_bounded_and_sum_of_factors(self, scorer, program_id):
        variants = [
            build_program(program_id, status=ProgramStatus.PAUSED),
            build_program(program_id, has_bounty=False, min_reward=None, max_reward=None),
            build_program(program_id, scope=build_scope(program_id, in_scope=[ScopeAsset("a.example.com", AssetType.DOMAIN)])),
            build_program(program_id, program_restrictions=["r1", "r2", "r3"]),
        ]
        for program in variants:
            result = scorer.score(program)
            assert 0 <= result.total <= 100
            assert result.total == sum(f.points for f in result.factors)
            assert result.max_total == 100


class TestStatusFactor:
    def test_active_gets_full_points(self, scorer):
        result = scorer.score(build_program("st-a"))
        assert result.factor("status").points == 20

    def test_paused_gets_partial(self, scorer):
        result = scorer.score(build_program("st-p", status=ProgramStatus.PAUSED))
        assert result.factor("status").points == 5

    def test_closed_and_unknown_get_zero(self, scorer):
        closed = scorer.score(build_program("st-c", status=ProgramStatus.CLOSED))
        unknown = scorer.score(build_program("st-u", status=ProgramStatus.UNKNOWN))
        assert closed.factor("status").points == 0
        assert unknown.factor("status").points == 0

    def test_status_only_changes_total_by_status_delta(self, scorer):
        active = scorer.score(build_program("st-1")).total
        paused = scorer.score(build_program("st-1", status=ProgramStatus.PAUSED)).total
        assert active - paused == 15


class TestBountyFactor:
    def test_bounty_off_loses_bounty_points(self, scorer):
        with_bounty = scorer.score(build_program("b-1")).total
        without = scorer.score(
            build_program("b-1", has_bounty=False, min_reward=None, max_reward=None)
        ).total
        # Disabling bounties also makes reward_quality "not applicable" (-10).
        assert with_bounty - without == 30

    def test_bounty_reason_states_availability(self, scorer):
        yes = scorer.score(build_program("b-2")).factor("bounty_availability")
        no = scorer.score(
            build_program("b-2", has_bounty=False, min_reward=None, max_reward=None)
        ).factor("bounty_availability")
        assert yes.points == 20 and "offered" in yes.reason
        assert no.points == 0 and "no monetary bounties" in no.reason


class TestRewardQualityFactor:
    def test_full_reward_info(self, scorer):
        result = scorer.score(build_program("rq-1"))
        assert result.factor("reward_quality").points == 10

    def test_partial_reward_info(self, scorer):
        result = scorer.score(build_program("rq-2", max_reward=None))
        assert result.factor("reward_quality").points == 5

    def test_missing_reward_info(self, scorer):
        result = scorer.score(
            build_program("rq-3", min_reward=None, max_reward=None)
        )
        assert result.factor("reward_quality").points == 0

    def test_not_applicable_without_bounty(self, scorer):
        result = scorer.score(
            build_program("rq-4", has_bounty=False, min_reward=None, max_reward=None)
        )
        factor = result.factor("reward_quality")
        assert factor.points == 0
        assert "not applicable" in factor.reason


class TestAssetTypesFactor:
    def test_no_useful_types_scores_zero(self, scorer):
        scope = build_scope(
            "at-0",
            in_scope=[
                ScopeAsset("10.0.0.0/24", AssetType.IP_RANGE),
                ScopeAsset("mobile-app", AssetType.MOBILE_APP),
            ],
        )
        result = scorer.score(build_program("at-0", scope=scope))
        assert result.factor("asset_types").points == 0

    def test_type_buckets(self, scorer):
        one = build_scope("at-1", in_scope=[ScopeAsset("a.example.com", AssetType.DOMAIN)])
        two = build_scope(
            "at-2",
            in_scope=[
                ScopeAsset("a.example.com", AssetType.DOMAIN),
                ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
            ],
        )
        three = build_scope(
            "at-3",
            in_scope=[
                ScopeAsset("a.example.com", AssetType.DOMAIN),
                ScopeAsset("b.example.com", AssetType.SUBDOMAIN),
                ScopeAsset("api.example.com", AssetType.API_ENDPOINT),
            ],
        )
        assert scorer.score(build_program("at-1", scope=one)).factor("asset_types").points == 5
        assert scorer.score(build_program("at-2", scope=two)).factor("asset_types").points == 10
        assert scorer.score(build_program("at-3", scope=three)).factor("asset_types").points == 15

    def test_duplicate_types_count_once(self, scorer):
        scope = build_scope(
            "at-4",
            in_scope=[
                ScopeAsset("a.example.com", AssetType.DOMAIN),
                ScopeAsset("b.example.com", AssetType.DOMAIN),
                ScopeAsset("c.example.com", AssetType.DOMAIN),
            ],
        )
        result = scorer.score(build_program("at-4", scope=scope))
        assert result.factor("asset_types").points == 5


class TestScopeCompletenessFactor:
    def test_missing_scope_scores_zero(self, scorer):
        result = scorer.score(build_program("sc-0", with_scope=False))
        factor = result.factor("scope_completeness")
        assert factor.points == 0
        assert "no scope recorded" in factor.reason

    def test_size_buckets(self, scorer):
        def assets(n: int) -> list[ScopeAsset]:
            return [
                ScopeAsset(f"host{i}.example.com", AssetType.SUBDOMAIN)
                for i in range(n)
            ]

        cases = {0: 0, 1: 8, 2: 8, 3: 14, 5: 14, 6: 20, 9: 20}
        for count, expected in cases.items():
            scope = build_scope(f"sc-{count}", in_scope=assets(count))
            result = scorer.score(build_program(f"sc-{count}", scope=scope))
            assert result.factor("scope_completeness").points == expected, (
                f"{count} assets should score {expected}"
            )


class TestRestrictionsFactor:
    def test_scope_present_no_restrictions_scores_full(self, scorer):
        result = scorer.score(build_program("rs-0"))
        assert result.factor("restrictions").points == 15

    def test_restriction_buckets(self, scorer):
        def with_restrictions(n: int) -> Program:
            pid = f"rs-{n}"
            return build_program(
                pid,
                scope=build_scope(
                    pid,
                    scope_restrictions=[ScopeRestriction.OTHER for _ in range(n)],
                ),
            )

        cases = {1: 10, 2: 10, 3: 5, 4: 5, 5: 0, 7: 0}
        for count, expected in cases.items():
            result = scorer.score(with_restrictions(count))
            assert result.factor("restrictions").points == expected, (
                f"{count} restrictions should score {expected}"
            )

    def test_program_level_restrictions_count(self, scorer):
        result = scorer.score(
            build_program("rs-p", program_restrictions=["No automated scanning"])
        )
        assert result.factor("restrictions").points == 10

    def test_missing_scope_without_restrictions_is_unknown(self, scorer):
        result = scorer.score(build_program("rs-u", with_scope=False))
        factor = result.factor("restrictions")
        assert factor.points == 0
        assert "unknown" in factor.reason


class TestExplanations:
    def test_every_factor_has_non_empty_reason(self, scorer):
        result = scorer.score(build_program("ex-1"))
        assert len(result.factors) == 6
        for factor in result.factors:
            assert factor.reason
            assert 0 <= factor.points <= factor.max_points

    def test_explain_lines_match_factors(self, scorer):
        result = scorer.score(build_program("ex-2"))
        lines = result.explain()
        assert len(lines) == len(result.factors)
        for line, factor in zip(lines, result.factors):
            assert line.startswith(factor.name)
            assert f"{factor.points}/{factor.max_points}" in line
            assert factor.reason in line

    def test_factor_names_are_unique(self, scorer):
        result = scorer.score(build_program("ex-3"))
        names = [f.name for f in result.factors]
        assert len(names) == len(set(names))
