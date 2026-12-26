"""Deterministic, explainable opportunity scoring for Program records.

The score is a pure function of the local Program record — no LLM, no
network data, no external statistics. The same Program always produces
exactly the same score.

Factors and fixed weights (total = 100):

  status               0-20   active=20, paused=5, closed/unknown=0
  bounty_availability  0-20   reward.has_bounty=20, else 0
  reward_quality       0-10   min_reward set +5, max_reward set +5
                              (only counted when bounties are offered)
  asset_types          0-15   distinct useful asset types among in-scope
                              assets: 0 -> 0, 1 -> 5, 2 -> 10, 3+ -> 15.
                              Useful types: domain, subdomain, url, path,
                              api_endpoint (web/API-focused by design).
  scope_completeness   0-20   in-scope asset count buckets:
                              0 -> 0, 1-2 -> 8, 3-5 -> 14, 6+ -> 20;
                              no scope recorded -> 0
  restrictions         0-15   documented restrictions (program-level plus
                              scope-level): 0 -> 15, 1-2 -> 10, 3-4 -> 5,
                              5+ -> 0. When no scope is recorded and no
                              restrictions are listed, exposure is unknown
                              and the factor scores 0 (conservative).

Every factor carries a human-readable reason. ``OpportunityScore.explain()``
returns one formatted line per factor.
"""

from __future__ import annotations

from dataclasses import dataclass

from models.program import Program, ProgramStatus
from models.scope import AssetType, Scope

# Asset types this tooling can actually work with; others (IP ranges,
# mobile apps, ...) earn nothing in the asset_types factor by design.
USEFUL_ASSET_TYPES = frozenset(
    {
        AssetType.DOMAIN,
        AssetType.SUBDOMAIN,
        AssetType.URL,
        AssetType.PATH,
        AssetType.API_ENDPOINT,
    }
)

_FACTOR_NAMES = (
    "status",
    "bounty_availability",
    "reward_quality",
    "asset_types",
    "scope_completeness",
    "restrictions",
)


@dataclass(frozen=True)
class ScoreFactor:
    name: str
    points: int
    max_points: int
    reason: str


@dataclass(frozen=True)
class OpportunityScore:
    program_id: str
    total: int
    max_total: int
    factors: tuple[ScoreFactor, ...]

    @property
    def normalized(self) -> float:
        """Score as a percentage of the maximum (0.0-100.0)."""
        if self.max_total == 0:
            return 0.0
        return round(100.0 * self.total / self.max_total, 1)

    def factor(self, name: str) -> ScoreFactor:
        for factor in self.factors:
            if factor.name == name:
                return factor
        raise KeyError(name)

    def explain(self) -> list[str]:
        """One human-readable line per factor."""
        return [f"{f.name}: {f.points}/{f.max_points} - {f.reason}" for f in self.factors]


class OpportunityScorer:
    """Computes deterministic, explainable opportunity scores."""

    def score(self, program: Program) -> OpportunityScore:
        factors = (
            self._status_factor(program),
            self._bounty_factor(program),
            self._reward_quality_factor(program),
            self._asset_types_factor(program),
            self._scope_completeness_factor(program),
            self._restrictions_factor(program),
        )
        total = sum(f.points for f in factors)
        max_total = sum(f.max_points for f in factors)
        return OpportunityScore(
            program_id=program.program_id,
            total=total,
            max_total=max_total,
            factors=factors,
        )

    # -- factors ---------------------------------------------------------

    def _status_factor(self, program: Program) -> ScoreFactor:
        if program.status == ProgramStatus.ACTIVE:
            return ScoreFactor("status", 20, 20, "program is active")
        if program.status == ProgramStatus.PAUSED:
            return ScoreFactor("status", 5, 20, "program is paused")
        return ScoreFactor(
            "status", 0, 20, f"program status is '{program.status.value}'"
        )

    def _bounty_factor(self, program: Program) -> ScoreFactor:
        if program.reward.has_bounty:
            return ScoreFactor("bounty_availability", 20, 20, "monetary bounties offered")
        return ScoreFactor("bounty_availability", 0, 20, "no monetary bounties offered")

    def _reward_quality_factor(self, program: Program) -> ScoreFactor:
        reward = program.reward
        if not reward.has_bounty:
            return ScoreFactor(
                "reward_quality", 0, 10, "not applicable - no bounties offered"
            )
        points = 0
        notes = []
        if reward.min_reward is not None:
            points += 5
            notes.append("minimum reward documented")
        else:
            notes.append("minimum reward missing")
        if reward.max_reward is not None:
            points += 5
            notes.append("maximum reward documented")
        else:
            notes.append("maximum reward missing")
        return ScoreFactor("reward_quality", points, 10, "; ".join(notes))

    def _asset_types_factor(self, program: Program) -> ScoreFactor:
        useful = {
            asset.asset_type
            for asset in program.scope.in_scope
            if asset.asset_type in USEFUL_ASSET_TYPES
        } if program.scope else set()
        count = len(useful)
        if count == 0:
            reason = "no useful asset types in scope"
            points = 0
        elif count == 1:
            reason = "1 useful asset type in scope"
            points = 5
        elif count == 2:
            reason = "2 useful asset types in scope"
            points = 10
        else:
            reason = f"{count} useful asset types in scope"
            points = 15
        return ScoreFactor("asset_types", points, 15, reason)

    def _scope_completeness_factor(self, program: Program) -> ScoreFactor:
        count = len(program.scope.in_scope) if program.scope else 0
        if program.scope is None:
            return ScoreFactor("scope_completeness", 0, 20, "no scope recorded")
        if count == 0:
            return ScoreFactor("scope_completeness", 0, 20, "scope records 0 in-scope assets")
        if count <= 2:
            return ScoreFactor(
                "scope_completeness", 8, 20, f"{count} in-scope assets (small scope)"
            )
        if count <= 5:
            return ScoreFactor(
                "scope_completeness", 14, 20, f"{count} in-scope assets (medium scope)"
            )
        return ScoreFactor(
            "scope_completeness", 20, 20, f"{count} in-scope assets (broad scope)"
        )

    def _restrictions_factor(self, program: Program) -> ScoreFactor:
        program_level = len(program.restrictions)
        scope_level = len(program.scope.restrictions) if program.scope else 0
        total = program_level + scope_level

        if program.scope is None and total == 0:
            return ScoreFactor(
                "restrictions",
                0,
                15,
                "no scope recorded; restriction exposure unknown",
            )
        if total == 0:
            return ScoreFactor("restrictions", 15, 15, "no restrictions documented")
        detail = f"{total} restriction(s) documented ({program_level} program-level, {scope_level} scope-level)"
        if total <= 2:
            return ScoreFactor("restrictions", 10, 15, detail)
        if total <= 4:
            return ScoreFactor("restrictions", 5, 15, detail)
        return ScoreFactor("restrictions", 0, 15, f"{detail} - heavily restricted")
