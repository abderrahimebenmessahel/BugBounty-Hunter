"""Deterministic program filters.

All functions accept an iterable of Program objects and return a new list
containing only the programs that match the given criteria, in deterministic
order (ascending program_id). The functions do not mutate the input.

Available filters:
- active_only
- bounty_only
- has_asset_type (generic)
- has_web_asset_type (domain or subdomain)
- has_api_asset_type (api_endpoint)
- minimum_score

Filters can be composed by chaining, e.g.:
    minimum_score(bounty_only(active_only(programs)), 80)
"""

from __future__ import annotations

from typing import Iterable, List

from models.program import Program, ProgramStatus
from models.scope import AssetType
from scoring import OpportunityScorer


def _sorted_by_id(programs: Iterable[Program]) -> List[Program]:
    """Return a new list sorted by program_id (ascending)."""
    return sorted(list(programs), key=lambda p: p.program_id)


def active_only(programs: Iterable[Program]) -> List[Program]:
    """Return only programs with status == ACTIVE."""
    return _sorted_by_id(
        p for p in programs if p.status == ProgramStatus.ACTIVE
    )


def bounty_only(programs: Iterable[Program]) -> List[Program]:
    """Return only programs that offer monetary bounties."""
    return _sorted_by_id(
        p for p in programs if p.reward.has_bounty
    )


def has_asset_type(programs: Iterable[Program], asset_type: AssetType) -> List[Program]:
    """Return only programs that have at least one in-scope asset of the given type.

    Raises TypeError if asset_type is not an AssetType enum member.
    """
    if not isinstance(asset_type, AssetType):
        raise TypeError("asset_type must be an AssetType enum member")
    def _has_type(p: Program) -> bool:
        if p.scope is None:
            return False
        return any(asset.asset_type == asset_type for asset in p.scope.in_scope)
    return _sorted_by_id(p for p in programs if _has_type(p))


def has_web_asset_type(programs: Iterable[Program]) -> List[Program]:
    """Return only programs that have at least one in-scope domain or subdomain."""
    def _has_web(p: Program) -> bool:
        if p.scope is None:
            return False
        return any(
            asset.asset_type in (AssetType.DOMAIN, AssetType.SUBDOMAIN)
            for asset in p.scope.in_scope
        )
    return _sorted_by_id(p for p in programs if _has_web(p))


def has_api_asset_type(programs: Iterable[Program]) -> List[Program]:
    """Return only programs that have at least one in-scope API endpoint."""
    def _has_api(p: Program) -> bool:
        if p.scope is None:
            return False
        return any(
            asset.asset_type == AssetType.API_ENDPOINT
            for asset in p.scope.in_scope
        )
    return _sorted_by_id(p for p in programs if _has_api(p))


def minimum_score(programs: Iterable[Program], min_score: float) -> List[Program]:
    """Return only programs whose opportunity score >= min_score.

    Args:
        programs: iterable of Program objects.
        min_score: minimum score (inclusive) between 0 and 100.

    Raises:
        ValueError: if min_score is not between 0 and 100 inclusive.
    """
    if not (0 <= min_score <= 100):
        raise ValueError("min_score must be between 0 and 100 inclusive")
    scorer = OpportunityScorer()
    def _meets(p: Program) -> bool:
        return scorer.score(p).total >= min_score
    return _sorted_by_id(p for p in programs if _meets(p))


# Convenience: alias for composing filters
def compose(*filters):
    """Return a function that applies all given filters in sequence.

    Example:
        active_bounty = compose(active_only, bounty_only)
        result = active_bounty(programs)
    """
    def _applied(programs):
        result = programs
        for f in filters:
            result = f(result)
        return result
    return _applied