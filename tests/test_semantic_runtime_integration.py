"""W2 semantic contracts at the canonical runtime seams.

These tests are the integration evidence for Stage 3 of the integration run:

* principals are built through W2's only constructor and a pair must be two
  genuinely distinct authorities;
* readiness uses Model 1's execution-authority module, is bound to the exact
  operation the operator's approval binds, and an unknown precondition blocks;
* a completed operation can never be declared ``verified_live``;
* the public projection carries neither a session handle nor a credential
  reference;
* the Studio execution path blocks truthfully on a declared, not-ready test
  state, executes when it is ready, and reports an undeclared state as
  *not evaluated* rather than as ready.

The vault's fail-closed default is proven by W2's own tests
(`tests/test_evidence_vault.py::test_unconfigured_seal_provider_refuses_everything`,
`::test_repository_root_is_refused`, `::test_model_access_is_refused_by_default`)
and is deliberately not duplicated here.

Offline: a socket guard makes any real connection fail.
"""

from __future__ import annotations

import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.campaign_preparation as cp  # noqa: E402
from agent import semantic_runtime as sr  # noqa: E402
from agent.campaign_scheduler import operation_fingerprint  # noqa: E402

# Reuse the A4 harness rather than duplicating it, so the two suites cannot
# drift apart.
from tests.test_program_acceptance import (  # noqa: E402
    APPROVAL_REF, AUTH_REF, FINAL_REF, _api, _cached_scope, _prepare, _tree)

_REAL_SOCKET = socket.socket


class _NoNetwork:
    def __enter__(self):
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        raise RuntimeError("a real socket was attempted")


@pytest.fixture(autouse=True)
def _offline():
    with _NoNetwork():
        yield


NOW = 1_800_000_000
ACTION = {"capability_id": "controlled_authenticated_endpoint_observation",
          "resolved_inputs": {"target_path": "/graphql"},
          "objective": "observe", "expected_cost_requests": 1}
OPFP = operation_fingerprint("live-service.whatnot.com", ACTION)

PROVISIONED = {"name": "principal_provisioned", "satisfied": True,
               "evidence_id": "b" * 64}


# ---------------------------------------------------------------------------
# Module-level invariants
# ---------------------------------------------------------------------------


def test_the_runtime_self_check_is_clean():
    assert sr.validate_semantic_runtime() == ()


def test_a_principal_pair_must_be_two_distinct_authorities():
    spec = {"principal_ref": "principal-a", "auth_state": "authenticated",
            "session_handle": "session-a",
            "credential_reference": "credential-ref-a"}
    with pytest.raises(sr.SemanticRuntimeError) as exc:
        sr.principal_pair(baseline=spec, variant=dict(spec), program_id="52975",
                          pair_id="pair-1", now_epoch=NOW, ttl_seconds=600)
    assert "collapse" in str(exc.value) or "distinct" in str(exc.value)


def test_a_pair_needs_a_pair_id():
    spec_b = {"principal_ref": "principal-b", "auth_state": "authenticated",
              "session_handle": "session-b",
              "credential_reference": "credential-ref-b"}
    with pytest.raises(sr.SemanticRuntimeError) as exc:
        sr.principal_pair(
            baseline={"principal_ref": "principal-a",
                      "auth_state": "authenticated",
                      "session_handle": "session-a",
                      "credential_reference": "credential-ref-a"},
            variant=spec_b, program_id="52975", pair_id="",
            now_epoch=NOW, ttl_seconds=600)
    assert "pair_id" in str(exc.value)


def test_a_public_principal_projection_omits_the_session_and_credential():
    pair = sr.principal_pair(
        baseline={"principal_ref": "principal-a",
                  "auth_state": "authenticated",
                  "session_handle": "session-secretish-a",
                  "credential_reference": "credential-ref-a"},
        variant={"principal_ref": "principal-b",
                 "auth_state": "authenticated",
                 "session_handle": "session-secretish-b",
                 "credential_reference": "credential-ref-b"},
        program_id="52975", pair_id="pair-1", now_epoch=NOW, ttl_seconds=600)
    projection = pair.public()
    rendered = repr(projection)
    assert "session-secretish" not in rendered
    assert "credential-ref" not in rendered
    for side in ("baseline", "variant"):
        row = projection[side]
        assert "session_handle" not in row
        assert "credential_reference" not in row
        assert "source_reference" not in row
        assert row["principal_ref"]


def test_readiness_binds_the_exact_operation_and_an_unknown_blocks():
    readiness, summary = sr.readiness_for_operation(
        operation_fingerprint=OPFP, principal_ref="principal-a",
        preconditions=[PROVISIONED, {"name": "resource_populated",
                                     "satisfied": None}],
        now_epoch=NOW)
    assert readiness.ready is False
    assert "resource_populated" in readiness.unknown_preconditions()
    assert summary["ready"] is False
    assert any("UNKNOWN" in reason for reason in summary["blocking_reasons"])
    # Bound to this operation and this principal only.
    assert readiness.operation_fingerprint == OPFP
    ok, why = readiness.permits_execution(operation_fingerprint="opfp-other",
                                          now_epoch=NOW)
    assert ok is False and "opfp-other" in why
    # The public projection never carries the precondition evidence text.
    assert "preconditions" not in summary


def test_a_completed_operation_cannot_be_claimed_verified_live():
    """`verified_live` is a provenance claim, not a result status."""

    class _ValidationOnly:
        is_execution_evidence = False
        provenance_class = type("C", (), {"value": "validation_only"})()

    with pytest.raises(sr.SemanticRuntimeError) as exc:
        sr.assert_live_evidence_claim(_ValidationOnly(),
                                      claimed="verified_live")
    assert "cannot be claimed as verified_live" in str(exc.value)
    # A weaker claim is honest and therefore allowed.
    sr.assert_live_evidence_claim(_ValidationOnly(), claimed="recorded")
    with pytest.raises(sr.SemanticRuntimeError):
        sr.assert_live_evidence_claim(_ValidationOnly(), claimed="vibes")


# ---------------------------------------------------------------------------
# Studio execution path
# ---------------------------------------------------------------------------


def _approved(tmp_path):
    """A prepared, issued and approved campaign with usable current scope.

    The cached scope is seeded full-coverage so the execution gate is satisfied
    and these tests exercise the SEMANTIC layer rather than re-testing scope.
    """
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir, coverage="all")
    prepared = _prepare(api)
    slug = prepared["slug"]
    api.perform_action({}, {"action": "issue_operation", "slug": slug,
                            "approval_reference": APPROVAL_REF,
                            "authorization_reference": AUTH_REF})
    api.perform_action({}, {"action": "approve_operation", "slug": slug,
                            "approval_reference": FINAL_REF})
    return api, slug


PRINCIPAL = {"principal_ref": "principal-a", "auth_state": "authenticated",
             "session_handle": "session-a",
             "credential_reference": "credential-ref-a"}


def test_an_undeclared_test_state_is_reported_as_not_evaluated(
        tmp_path, monkeypatch):
    from agent.live_validation import LiveValidationRunner

    api, slug = _approved(tmp_path)

    def _shadowed_run(self, target, method, mission_state=None,
                      controlled_request=None, evidence_executor=None):
        self.requests_made += 1
        return "completed", None, None

    monkeypatch.setattr(LiveValidationRunner, "run", _shadowed_run)

    result = dict(api.perform_action({}, {"action": "execute",
                                          "slug": slug})["result"])
    semantic = result["semantic"]
    assert semantic["declared"] is False
    assert semantic["readiness"]["evaluated"] is False
    assert semantic["readiness"]["ready"] is False
    assert "never evaluated" in semantic["readiness"]["detail"]
    # Legacy behaviour is preserved: no declaration means no new gate.
    assert result["executed"] is True


def test_a_not_ready_test_state_blocks_before_any_request(tmp_path, monkeypatch):
    api, slug = _approved(tmp_path)
    calls = []
    real = cp.execute_authorized_operation
    monkeypatch.setattr(
        cp, "execute_authorized_operation",
        lambda *a, **kw: (calls.append(1), real(*a, **kw))[1])

    result = dict(api.perform_action({}, {
        "action": "execute", "slug": slug,
        "principals": {"baseline": PRINCIPAL},
        "test_state": {"preconditions": [
            PROVISIONED,
            {"name": "resource_populated", "satisfied": None},
        ]},
    })["result"])

    assert calls == [], "a not-ready test state must stop before the driver"
    assert result["executed"] is False
    assert result["requests_made"] == 0
    assert result["stop_reason"] == "blocked_by_test_state"
    assert result["missing_authority"]["category"] == "TEST_STATE"
    assert "resource_populated" in result["detail"]
    assert result["semantic"]["blocked"] is True


def test_a_ready_test_state_lets_the_canonical_path_execute(
        tmp_path, monkeypatch):
    from agent.live_validation import LiveValidationRunner

    api, slug = _approved(tmp_path)

    def _shadowed_run(self, target, method, mission_state=None,
                      controlled_request=None, evidence_executor=None):
        self.requests_made += 1
        return "completed", None, None

    monkeypatch.setattr(LiveValidationRunner, "run", _shadowed_run)

    result = dict(api.perform_action({}, {
        "action": "execute", "slug": slug,
        "principals": {"baseline": PRINCIPAL},
        "test_state": {"preconditions": [PROVISIONED]},
    })["result"])

    assert result["executed"] is True, result.get("stop_reason")
    assert result["requests_made"] == 1
    semantic = result["semantic"]
    assert semantic["blocked"] is False
    assert semantic["readiness"]["ready"] is True
    assert semantic["readiness"]["evaluated"] is True
    # The readiness is bound to the SAME identity the approval is bound to.
    assert semantic["operation_fingerprint"].startswith("approval-")
    # And the public projection carries no credential material.
    assert "credential-ref" not in repr(semantic)


def test_a_same_principal_pair_is_refused_before_any_request(
        tmp_path, monkeypatch):
    api, slug = _approved(tmp_path)
    calls = []
    real = cp.execute_authorized_operation
    monkeypatch.setattr(
        cp, "execute_authorized_operation",
        lambda *a, **kw: (calls.append(1), real(*a, **kw))[1])

    body = {"action": "execute", "slug": slug,
            "principals": {"baseline": PRINCIPAL, "variant": dict(PRINCIPAL),
                           "pair_id": "pair-1"},
            "test_state": {"preconditions": [PROVISIONED]}}
    with pytest.raises(Exception) as exc:
        api.perform_action({}, body)
    assert calls == []
    message = str(exc.value).lower()
    assert "collapse" in message or "distinct" in message or "refused" in message


def test_a_test_state_without_a_principal_is_refused(tmp_path, monkeypatch):
    api, slug = _approved(tmp_path)
    calls = []
    real = cp.execute_authorized_operation
    monkeypatch.setattr(
        cp, "execute_authorized_operation",
        lambda *a, **kw: (calls.append(1), real(*a, **kw))[1])

    with pytest.raises(Exception) as exc:
        api.perform_action({}, {
            "action": "execute", "slug": slug,
            "test_state": {"preconditions": [PROVISIONED]}})
    assert calls == []
    assert "principal" in str(exc.value).lower()
