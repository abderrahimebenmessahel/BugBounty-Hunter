"""C6 — test-state readiness (``bbh-test-state-v1``).

These tests prove the four invariants of ``agent/test_state_readiness.py`` that
the charter requires, each by exercising the refusal it produces:

* unknown is never ready (``None`` is not coerced to ``True``);
* readiness is evaluated, never asserted (a hand-built overclaim refuses);
* readiness is bound to one exact operation (stale refuses, tamper refuses);
* a satisfied precondition must name what established it.

Plus the integration point that matters most: the readiness is keyed by the
*same* operation fingerprint the operator's approval is bound to
(``agent.campaign_scheduler.operation_fingerprint``), so the two cannot drift.

No network, no credentials, no I/O.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import operation_fingerprint  # noqa: E402
from agent.test_state_readiness import (  # noqa: E402
    MAX_TTL_SECONDS, TEST_STATE_SCHEMA_VERSION, PreconditionResult,
    TestStateError, TestStateReadiness, evaluate_test_state,
    readiness_summary)

NOW = 1_800_000_000
HEX_DIGEST = "a" * 64  # digest-shaped evidence reference

ACTION = {"capability_id": "controlled_public_surface_observation",
          "resolved_inputs": {"target_path": "/api/public"},
          "objective": "observe the public surface",
          "expected_cost_requests": 1}
OPFP = operation_fingerprint("app.example.com", ACTION)


def satisfied(name: str = "principal_provisioned") -> PreconditionResult:
    return PreconditionResult(name=name, satisfied=True, evidence_id=HEX_DIGEST,
                              detail="established from retained evidence")


def test_a_fully_established_state_is_ready() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied("principal_provisioned"),
                       satisfied("session_fresh")],
        evaluated_epoch=NOW, ttl_seconds=600)

    assert readiness.ready is True
    assert readiness.blocking_reasons == ()
    assert readiness.schema_version == TEST_STATE_SCHEMA_VERSION
    assert readiness.fingerprint.startswith("tsr-")
    assert readiness.readiness_id.startswith("tsr-id-")
    assert readiness.unknown_preconditions() == ()

    permitted, reason = readiness.permits_execution(
        operation_fingerprint=OPFP, now_epoch=NOW + 1)
    assert permitted is True and reason == ""


def test_unknown_is_not_ready_and_is_never_coerced_to_true() -> None:
    """The central honesty rule: an unevaluated precondition blocks."""
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied("principal_provisioned"),
                       PreconditionResult(name="session_fresh", satisfied=None)],
        evaluated_epoch=NOW, ttl_seconds=600)

    assert readiness.ready is False
    assert readiness.unknown_preconditions() == ("session_fresh",)
    assert any("UNKNOWN" in r and "session_fresh" in r
               for r in readiness.blocking_reasons)
    permitted, reason = readiness.permits_execution(
        operation_fingerprint=OPFP, now_epoch=NOW + 1)
    assert permitted is False
    assert "session_fresh" in reason


def test_a_false_precondition_blocks_with_a_named_reason() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[PreconditionResult(name="session_fresh",
                                          satisfied=False,
                                          detail="the session expired")],
        evaluated_epoch=NOW)
    assert readiness.ready is False
    assert readiness.blocking_reasons == ("session_fresh: not satisfied",)


def test_an_empty_evaluation_is_refused_not_vacuously_ready() -> None:
    with pytest.raises(TestStateError, match="no preconditions"):
        evaluate_test_state(operation_fingerprint=OPFP,
                            principal_ref="principal-abc123",
                            preconditions=[], evaluated_epoch=NOW)


def test_a_satisfied_precondition_must_name_what_established_it() -> None:
    """'I checked and it is fine' is not an evaluation."""
    with pytest.raises(TestStateError, match="no evidence_id"):
        PreconditionResult(name="session_fresh", satisfied=True)


def test_a_hand_built_readiness_cannot_overclaim_its_inputs() -> None:
    """Direct construction must re-derive the verdict, not trust the caller."""
    result = PreconditionResult(name="session_fresh", satisfied=False)
    with pytest.raises(TestStateError, match="overclaim"):
        TestStateReadiness(
            readiness_id="tsr-id-forged",
            operation_fingerprint=OPFP,
            principal_ref="principal-abc123",
            preconditions=(result,),
            ready=True,                       # the lie
            blocking_reasons=(),
            evaluated_epoch=NOW, expires_epoch=NOW + 600)


def test_duplicate_precondition_names_are_refused() -> None:
    with pytest.raises(TestStateError, match="duplicate"):
        evaluate_test_state(
            operation_fingerprint=OPFP, principal_ref="principal-abc123",
            preconditions=[satisfied("session_fresh"),
                           satisfied("session_fresh")],
            evaluated_epoch=NOW)


def test_a_readiness_is_bound_to_one_exact_operation() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW)

    other_opfp = operation_fingerprint(
        "app.example.com", {**ACTION, "resolved_inputs": {"target_path": "/x"}})
    assert other_opfp != OPFP

    assert readiness.is_stale(other_opfp) is True
    permitted, reason = readiness.permits_execution(
        operation_fingerprint=other_opfp, now_epoch=NOW + 1)
    assert permitted is False
    assert "not" in reason and other_opfp in reason


def test_an_expired_readiness_refuses() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW, ttl_seconds=60)
    permitted, reason = readiness.permits_execution(
        operation_fingerprint=OPFP, now_epoch=NOW + 60)
    assert permitted is False
    assert "expired" in reason


def test_a_tampered_readiness_record_refuses_on_load() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW)
    payload = readiness.to_dict()
    payload["expires_epoch"] = readiness.expires_epoch + 10_000  # tamper

    with pytest.raises(TestStateError, match="fingerprint mismatch"):
        TestStateReadiness.from_dict(payload)


def test_a_readiness_survives_a_round_trip_unchanged() -> None:
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied("principal_provisioned"),
                       PreconditionResult(name="session_fresh",
                                          satisfied=False)],
        evaluated_epoch=NOW, ttl_seconds=300)

    reloaded = TestStateReadiness.from_dict(readiness.to_dict())
    assert reloaded == readiness
    assert reloaded.fingerprint == readiness.fingerprint
    assert reloaded.blocking_reasons == readiness.blocking_reasons


def test_evaluation_is_deterministic() -> None:
    kwargs = dict(operation_fingerprint=OPFP,
                  principal_ref="principal-abc123",
                  preconditions=[satisfied()], evaluated_epoch=NOW,
                  ttl_seconds=600)
    first = evaluate_test_state(**kwargs)
    second = evaluate_test_state(**kwargs)
    assert first == second
    assert first.readiness_id == second.readiness_id


def test_a_zero_or_negative_ttl_is_refused() -> None:
    with pytest.raises(TestStateError, match="ttl_seconds must be positive"):
        evaluate_test_state(operation_fingerprint=OPFP,
                            principal_ref="principal-abc123",
                            preconditions=[satisfied()],
                            evaluated_epoch=NOW, ttl_seconds=0)


def test_a_readiness_must_expire_after_it_was_evaluated() -> None:
    """Direct construction cannot smuggle in a non-positive horizon."""
    with pytest.raises(TestStateError, match="expire after"):
        TestStateReadiness(
            readiness_id="tsr-id-x", operation_fingerprint=OPFP,
            principal_ref="principal-abc123",
            preconditions=(satisfied(),), ready=True, blocking_reasons=(),
            evaluated_epoch=NOW, expires_epoch=NOW)


def test_the_horizon_ceiling_is_enforced() -> None:
    with pytest.raises(TestStateError, match="ceiling"):
        evaluate_test_state(operation_fingerprint=OPFP,
                            principal_ref="principal-abc123",
                            preconditions=[satisfied()],
                            evaluated_epoch=NOW,
                            ttl_seconds=MAX_TTL_SECONDS + 1)


def test_a_credential_shaped_principal_reference_is_refused() -> None:
    """The record stores an opaque reference; a pasted bearer token refuses."""
    with pytest.raises(TestStateError, match="credential"):
        evaluate_test_state(
            operation_fingerprint=OPFP,
            # Assembled at run time so no credential-shaped literal ships in
            # the artifact: the value only has to LOOK like a bearer token for
            # the guard to refuse it.
            principal_ref=" ".join(("Bearer", "eyJhbGciOiJIUzI1NiJ9.eyJzdWIi")),
            preconditions=[satisfied()], evaluated_epoch=NOW)


def test_a_credential_shaped_evidence_reference_is_refused() -> None:
    with pytest.raises(TestStateError, match="credential"):
        PreconditionResult(name="session_fresh", satisfied=True,
                           evidence_id="-".join(("sk", "live",
                                                 "abcdefghijklmnop")))


def test_a_digest_shaped_reference_is_admitted() -> None:
    """The guard must not refuse the references this project actually stores."""
    result = PreconditionResult(name="session_fresh", satisfied=True,
                                evidence_id=HEX_DIGEST)
    assert result.evidence_id == HEX_DIGEST


def test_a_never_evaluated_state_is_not_reported_as_ready() -> None:
    summary = readiness_summary(None)
    assert summary["evaluated"] is False
    assert summary["ready"] is False
    assert summary["blocking_reasons"] == ["test state: NEVER EVALUATED"]


def test_the_summary_carries_no_precondition_details() -> None:
    """The GUI projection exposes the verdict, not the evidence text."""
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW)
    summary = readiness_summary(readiness)
    assert summary["ready"] is True
    assert "preconditions" not in summary


def test_the_schema_version_is_published() -> None:
    assert TEST_STATE_SCHEMA_VERSION == "bbh-test-state-v1"
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW)
    assert readiness.to_dict()["schema_version"] == "bbh-test-state-v1"


def test_the_readiness_binds_the_operator_approval_fingerprint() -> None:
    """C6 and C5 must key the same operation identity.

    The readiness is bound to ``operation_fingerprint``, the same value the
    operator's approval binds.  Changing any approved field therefore
    invalidates *both* together -- there is no window where an approval is
    stale but the test state is still considered fresh.
    """
    readiness = evaluate_test_state(
        operation_fingerprint=OPFP, principal_ref="principal-abc123",
        preconditions=[satisfied()], evaluated_epoch=NOW)

    changed_cost = {**ACTION, "expected_cost_requests": 2}
    assert operation_fingerprint("app.example.com", changed_cost) != OPFP
    assert readiness.permits_execution(
        operation_fingerprint=operation_fingerprint("app.example.com",
                                                    changed_cost),
        now_epoch=NOW + 1)[0] is False

    changed_principal = readiness.permits_execution(
        operation_fingerprint=OPFP, now_epoch=NOW + 1)
    assert changed_principal[0] is True
