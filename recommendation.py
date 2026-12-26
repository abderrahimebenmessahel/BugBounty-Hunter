"""Deterministic program recommendation engine.

Recommends programs based on opportunity scores and optional filters.
Same input programs + same criteria = identical ordering and result.
"""

from __future__ import annotations

from dataclasses import dataclass, asdict
from typing import List, Optional
import json

from models.program import Program
from scoring import OpportunityScorer
from filters import (
    active_only as active_only_filter,
    bounty_only as bounty_only_filter,
    has_asset_type,
    has_web_asset_type as has_web_asset_type_filter,
    has_api_asset_type as has_api_asset_type_filter,
    minimum_score as minimum_score_filter,
    compose,
)


@dataclass(frozen=True)
class Recommendation:
    """A program recommendation with score and explanation."""
    program_id: str
    score: float
    rank: int
    reasons: List[str]

    def to_dict(self) -> dict:
        """Return a dictionary representation of the recommendation."""
        return asdict(self)

    def to_json(self) -> str:
        """Return JSON representation of the recommendation."""
        return json.dumps(self.to_dict(), indent=2, ensure_ascii=False)

    @classmethod
    def from_dict(cls, data: dict) -> Recommendation:
        """Reconstruct a Recommendation from its dictionary representation."""
        return cls(**data)

    @classmethod
    def from_json(cls, json_str: str) -> Recommendation:
        """Reconstruct a Recommendation from its JSON representation."""
        return cls.from_dict(json.loads(json_str))


class ProgramRecommender:
    """Deterministic program recommendation engine.

    Recommends programs by scoring them with OpportunityScorer,
    optionally filtering, then ranking by score (descending) and
    program_id (ascending) for tie-breaking.
    """

    def __init__(self):
        self.scorer = OpportunityScorer()

    def recommend(
        self,
        programs: List[Program],
        *,
        active_only: bool = False,
        bounty_only: bool = False,
        has_asset_type: Optional[str] = None,
        has_web_asset_type: bool = False,
        has_api_asset_type: bool = False,
        minimum_score: Optional[float] = None,
        limit: Optional[int] = None,
    ) -> List[Recommendation]:
        """Get program recommendations.

        Args:
            programs: List of Program objects to recommend from
            active_only: Only recommend active programs
            bounty_only: Only recommend programs with bounties
            has_asset_type: AssetType enum value string to require
            has_web_asset_type: Require web asset type (domain/subdomain)
            has_api_asset_type: Require API endpoint asset type
            minimum_score: Minimum opportunity score (0-100)
            limit: Maximum number of recommendations to return

        Returns:
            List of Recommendation objects, ranked by score (desc) then program_id (asc)
        """
        # Start with the input programs (don't mutate)
        filtered_programs = list(programs)

        # Build filter composition
        filter_functions = []
        if active_only:
            filter_functions.append(active_only_filter)
        if bounty_only:
            filter_functions.append(bounty_only_filter)
        if has_asset_type is not None:
            from models.scope import AssetType
            try:
                asset_type_enum = AssetType(has_asset_type)
                filter_functions.append(lambda progs: has_asset_type(progs, asset_type_enum))
            except ValueError:
                # Invalid asset type - return empty list
                return []
        if has_web_asset_type:
            filter_functions.append(has_web_asset_type_filter)
        if has_api_asset_type:
            filter_functions.append(has_api_asset_type_filter)
        if minimum_score is not None:
            filter_functions.append(lambda progs: minimum_score_filter(progs, minimum_score))

        # Apply filters if any
        if filter_functions:
            filtered_programs = compose(*filter_functions)(filtered_programs)

        # Score all remaining programs
        scored_programs = []
        for program in filtered_programs:
            score_result = self.scorer.score(program)
            scored_programs.append((program, score_result.total))

        # Sort by score (descending), then by program_id (ascending) for tie-breaking
        scored_programs.sort(key=lambda x: (-x[1], x[0].program_id))

        # Apply limit if specified
        if limit is not None:
            scored_programs = scored_programs[:limit]

        # Build recommendations with rank and explanations
        recommendations = []
        for rank, (program, score) in enumerate(scored_programs, start=1):
            score_result = self.scorer.score(program)
            reasons = score_result.explain()
            recommendations.append(
                Recommendation(
                    program_id=program.program_id,
                    score=score_result.normalized,
                    rank=rank,
                    reasons=reasons,
                )
            )

        return recommendations