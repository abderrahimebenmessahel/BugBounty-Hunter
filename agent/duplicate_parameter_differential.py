"""Controlled duplicate-parameter differential: the pure comparison half.

PHASE 10 of the operator task.  This module contains NO network code and issues
NO request.  It is the deterministic comparator that a controlled differential
pair feeds once a fresh human authorization envelope exists.

Preserved properties (spec sections 0, 19, 24 and the operator task):

* OBSERVATION != SEMANTIC DECLARATION != VULNERABILITY.  Nothing here classifies
  a vulnerability.  The outcome vocabulary says which duplicate occurrence a
  server bound, nothing more.
* A single GET is never a vulnerability.  With only one side of the pair the
  comparator returns ``indeterminate`` rather than guessing.
* The declaration is never inferred from a response.  Where the measured
  effective binding disagrees with an existing operator declaration, the
  comparator reports the disagreement; it does NOT rewrite the declaration
  (rewriting would let a response mint the semantic the declaration gate exists
  to guard).
* Topic content is deliberately NOT compared.  Two retained observations of the
  same duplicate URL differ only because new topics were posted between the two
  executions (verified: topic ids 249795/249798 appear only in the later set,
  above the earlier set's maximum of 249732).  Content comparison would
  false-positive on temporal drift; only the server's own pagination
  self-reference is compared, because that is a structural statement by the
  server about which page it believes it served.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum
from typing import Mapping, Optional, Sequence, Tuple

__all__ = (
    "DuplicateParameterDifferentialOutcome",
    "DuplicateParameterDifferentialResult",
    "PaginationSelfReference",
    "extract_pagination_self_reference",
    "assess_duplicate_parameter_differential",
)


class DuplicateParameterDifferentialOutcome(str, Enum):
    """Which duplicate occurrence the server bound.  Not a vulnerability."""

    FIRST_OCCURRENCE_EFFECTIVE = "first_occurrence_effective"
    LAST_OCCURRENCE_EFFECTIVE = "last_occurrence_effective"
    AMBIGUOUS_BINDING = "ambiguous_binding"
    INDETERMINATE = "indeterminate"


_BOUND_OCCURRENCE_TO_OUTCOME = {
    "first": DuplicateParameterDifferentialOutcome.FIRST_OCCURRENCE_EFFECTIVE,
    "last": DuplicateParameterDifferentialOutcome.LAST_OCCURRENCE_EFFECTIVE,
}


@dataclass(frozen=True)
class PaginationSelfReference:
    """The server's own statement of which page of a paginated resource it
    returned.  Structural only: page numbers carried by canonical/prev/next
    pagination links, never topic or document content."""

    page_numbers: Tuple[int, ...] = ()
    present: bool = False

    def effective_page(self) -> Optional[int]:
        """The page the server says it served.

        A well-formed paginated response exposes exactly one self-referencing
        page number (its canonical page).  More than one distinct self-referent
        is itself the ambiguity under test, so it is not collapsed to a mean.
        """
        distinct = tuple(sorted(set(self.page_numbers)))
        if len(distinct) != 1:
            return None
        return distinct[0]


_PAGE_RE = re.compile(r"[?&]page=(\d+)")


def extract_pagination_self_reference(href_values: Sequence[str],
                                      self_path: str,
                                      ) -> PaginationSelfReference:
    """Pull the page numbers out of pagination hrefs that point at ``self_path``.

    ``self_path`` is the path of the resource under test (for example
    ``/latest``).  Only hrefs whose path equals ``self_path`` count, so a
    paginated *different* resource linked from the page cannot masquerade as
    the server's statement about this one.  Bare ``?page`` hrefs (query value
    stripped by the observation pipeline) carry no number and contribute
    nothing, which is why the retained evidence alone is insufficient and the
    differential pair must capture hrefs with their values intact.
    """
    if not self_path or not isinstance(self_path, str):
        return PaginationSelfReference()
    if not self_path.startswith("/"):
        return PaginationSelfReference()
    numbers = []
    seen = set()
    for href in href_values or ():
        if not isinstance(href, str):
            continue
        rest = href.split("#", 1)[0]
        # Accept both absolute URLs and bare paths; only the path is compared so
        # a paginated *different* host or resource cannot masquerade as the
        # server's statement about this one.
        if "://" in rest:
            rest = rest.split("://", 1)[1]
            if "/" in rest:
                rest = "/" + rest.split("/", 1)[1]
            else:
                rest = "/"
        path = rest.split("?", 1)[0]
        if path != self_path:
            continue
        for match in _PAGE_RE.finditer(href):
            value = int(match.group(1))
            if value not in seen:
                seen.add(value)
                numbers.append(value)
    if not numbers:
        return PaginationSelfReference(present=False)
    return PaginationSelfReference(page_numbers=tuple(numbers), present=True)


@dataclass(frozen=True)
class DuplicateParameterDifferentialResult:
    """One controlled duplicate-parameter differential verdict.

    ``requires_human_review`` is unconditionally True: the outcome is an
    observation of server binding behaviour, and the security consequence is
    decided by a human from the retained evidence, never by this comparator.
    """

    outcome: DuplicateParameterDifferentialOutcome
    reason: str
    duplicate_effective_page: Optional[int] = None
    baseline_first_page: Optional[int] = None
    baseline_last_page: Optional[int] = None
    declared_bound_occurrence: str = ""
    declaration_agreement: str = ""
    requires_human_review: bool = True

    def to_dict(self) -> dict:
        return {
            "outcome": self.outcome.value,
            "reason": self.reason,
            "duplicate_effective_page": self.duplicate_effective_page,
            "baseline_first_page": self.baseline_first_page,
            "baseline_last_page": self.baseline_last_page,
            "declared_bound_occurrence": self.declared_bound_occurrence,
            "declaration_agreement": self.declaration_agreement,
            "requires_human_review": self.requires_human_review,
            "vocabulary_note": ("this outcome names the bound duplicate "
                                "occurrence only; it is not a vulnerability "
                                "classification"),
        }


def assess_duplicate_parameter_differential(
        *,
        duplicate_self: PaginationSelfReference,
        baseline_first_self: Optional[PaginationSelfReference] = None,
        baseline_last_self: Optional[PaginationSelfReference] = None,
        declared_bound_occurrence: str = "",
        ) -> DuplicateParameterDifferentialResult:
    """Compare one duplicate request against its two baselines.

    The pair is complete only with BOTH baselines: the duplicate response must
    be identifiable as serving either the first submitted value or the last
    submitted value, which requires a reference observation of each.  With any
    side missing the result is ``indeterminate`` — a single GET establishes
    nothing, per the operator task's explicit rule.
    """
    if not isinstance(duplicate_self, PaginationSelfReference):
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.INDETERMINATE,
            reason="duplicate side is not a pagination self-reference")

    duplicate_page = duplicate_self.effective_page()
    if duplicate_page is None:
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.INDETERMINATE,
            reason=("duplicate side exposes no single self-referencing page "
                    "number; a single GET with no comparable structure "
                    "establishes nothing"))

    if baseline_first_self is None or baseline_last_self is None:
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.INDETERMINATE,
            duplicate_effective_page=duplicate_page,
            reason=("baseline side missing: the differential pair is "
                    "incomplete, so no binding can be measured"))

    first_page = baseline_first_self.effective_page()
    last_page = baseline_last_self.effective_page()
    if first_page is None or last_page is None:
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.INDETERMINATE,
            duplicate_effective_page=duplicate_page,
            reason=("a baseline exposes no single self-referencing page "
                    "number, so it cannot anchor the comparison"))

    if first_page == last_page:
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.INDETERMINATE,
            duplicate_effective_page=duplicate_page,
            baseline_first_page=first_page,
            baseline_last_page=last_page,
            reason=("the two baselines report the same page, so first and "
                    "last occurrences are not distinguishable in this pair"))

    matches_first = duplicate_page == first_page
    matches_last = duplicate_page == last_page
    if matches_first and matches_last:
        # Unreachable while first_page != last_page, kept fail-closed.
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.AMBIGUOUS_BINDING,
            duplicate_effective_page=duplicate_page,
            baseline_first_page=first_page,
            baseline_last_page=last_page,
            reason="duplicate response matches both distinct baselines")

    if matches_first:
        outcome = DuplicateParameterDifferentialOutcome.FIRST_OCCURRENCE_EFFECTIVE
        reason = ("duplicate response's self-referenced page equals the "
                  "first-occurrence baseline page")
    elif matches_last:
        outcome = DuplicateParameterDifferentialOutcome.LAST_OCCURRENCE_EFFECTIVE
        reason = ("duplicate response's self-referenced page equals the "
                  "last-occurrence baseline page")
    else:
        return DuplicateParameterDifferentialResult(
            outcome=DuplicateParameterDifferentialOutcome.AMBIGUOUS_BINDING,
            duplicate_effective_page=duplicate_page,
            baseline_first_page=first_page,
            baseline_last_page=last_page,
            reason=("duplicate response's self-referenced page matches "
                    "neither baseline; the server's duplicate handling is "
                    "not explained by first- or last-wins"))

    agreement = ""
    if declared_bound_occurrence:
        expected = _BOUND_OCCURRENCE_TO_OUTCOME.get(declared_bound_occurrence)
        if expected is None:
            agreement = "declared_occurrence_unrecognized"
        elif expected == outcome:
            agreement = "declaration_confirmed_by_differential"
        else:
            agreement = "declaration_contradicted_by_differential"
        # Deliberately no rewrite: the declaration is an operator record.  A
        # contradiction is reported for a human to correct through the
        # declaration store, never applied here.

    return DuplicateParameterDifferentialResult(
        outcome=outcome,
        reason=reason,
        duplicate_effective_page=duplicate_page,
        baseline_first_page=first_page,
        baseline_last_page=last_page,
        declared_bound_occurrence=declared_bound_occurrence,
        declaration_agreement=agreement)
