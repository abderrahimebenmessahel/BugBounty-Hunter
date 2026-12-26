"""Unified comparator fabric: SAME, DELTA, inconclusive, invalid."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.comparison_registry import (  # noqa: E402
    DELTA, INCONCLUSIVE, INVALID, SAME, compare_observations,
    comparison_eligibility)


def _obs(*, capability="controlled_principal_object_observation",
         digest="a" * 64, status=200, auth="lauth-a", ref="ref-a",
         length=100, raw="r" * 64, markers=("html_document",),
         provenance=True, target="https://app.test/account/1",
         content_type="text/html"):
    return {
        "capability_id": capability,
        "target_url": target,
        "normalized_body_digest": digest,
        "body_digest": raw,
        "body_length": length,
        "response_status": status,
        "status_code": status,
        "authorization_id": auth,
        "credential_reference": ref,
        "structural_markers": list(markers),
        "content_type": content_type,
        "application_provenance": (
            {"source_evidence": "req-1",
             "extraction_method": "authorized_operation",
             "confidence": 1.0,
             "eligibility_reason": "the application named this input"}
            if provenance else {}),
    }


def test_raw_length_digest_and_redirect_only_changes_are_same() -> None:
    left = _obs(digest="a" * 64, length=100, raw="r" * 64)
    right = _obs(digest="a" * 64, length=101, raw="s" * 64,
                 auth="lauth-b", ref="ref-b")
    result = compare_observations(left, right)
    assert result.verdict == SAME
    assert result.meaningful is False
    assert result.fields == ()


def test_a_normalized_content_delta_is_a_delta() -> None:
    left = _obs(digest="a" * 64, auth="lauth-a", ref="ref-a")
    right = _obs(digest="b" * 64, auth="lauth-b", ref="ref-b")
    result = compare_observations(left, right)
    assert result.verdict == DELTA
    assert result.fields == ("normalized_body_digest",)
    assert result.to_dict()["type"] == "principal_differential_v1"
    assert result.eligible_for_reproduction is True


def test_a_denial_or_missing_status_is_inconclusive() -> None:
    left = _obs(auth="lauth-a", ref="ref-a")
    right = _obs(status=403, auth="lauth-b", ref="ref-b")
    assert compare_observations(left, right).verdict == INCONCLUSIVE
    left["response_status"] = 0
    left["status_code"] = 0
    assert compare_observations(left, right).verdict == INVALID


def test_missing_provenance_or_comparator_is_invalid() -> None:
    left = _obs(provenance=False, auth="lauth-a", ref="ref-a")
    right = _obs(digest="b" * 64, auth="lauth-b", ref="ref-b")
    assert compare_observations(left, right).verdict == INVALID
    left = _obs(capability="controlled_reflection_context_observation")
    right = _obs(capability="controlled_reflection_context_observation",
                 digest="b" * 64)
    assert compare_observations(left, right).verdict == INVALID


def test_principal_comparator_requires_distinct_authorizations_and_refs() -> None:
    left = _obs(auth="lauth-a", ref="ref-a")
    right = _obs(digest="b" * 64, auth="lauth-a", ref="ref-a")
    assert compare_observations(left, right).verdict == INVALID
    right = _obs(digest="b" * 64, auth="lauth-b", ref="ref-b")
    assert compare_observations(left, right).verdict == DELTA


def test_parameter_variant_comparator_does_not_require_principals() -> None:
    left = _obs(capability="controlled_evidence_parameter_observation",
                digest="a" * 64, auth="", ref="", target="https://app.test/x?q")
    right = _obs(capability="controlled_evidence_parameter_observation",
                 digest="b" * 64, auth="", ref="",
                 target="https://app.test/x?q")
    result = compare_observations(left, right)
    assert result.verdict == DELTA
    assert result.to_dict()["type"] == "parameter_variant_v1"
    assert comparison_eligibility(result, left["capability_id"])["eligible"]
    same = _obs(capability="controlled_evidence_parameter_observation",
                digest="a" * 64, auth="", ref="",
                target="https://app.test/x?q")
    assert compare_observations(left, same).verdict == SAME
    assert comparison_eligibility(
        compare_observations(left, same), left["capability_id"])[
            "status"] == "non_security_observation"
