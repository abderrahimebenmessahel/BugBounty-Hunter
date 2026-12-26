"""A principal reference is classified on one endpoint before reuse."""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.credential_validation import (  # noqa: E402
    AUTHENTICATED_EFFECTIVE, CANONICAL_REDIRECT,
    INVALID_OR_EXPIRED_SESSION, NO_CREDENTIAL_REFERENCE, PUBLIC_RESPONSE,
    classify_principal_response)


def test_an_expired_or_invalid_session_is_not_an_effective_principal() -> None:
    for status in (401, 403):
        result = classify_principal_response(
            reference="credential-ref-a",
            endpoint="https://account.example.test/", status_code=status)
        assert result.outcome == INVALID_OR_EXPIRED_SESSION
        assert result.effective is False
    redirect = classify_principal_response(
        reference="credential-ref-a",
        endpoint="https://secure.example.test/", status_code=302,
        redirect_target="https://www.example.test/login?next=%2Faccount",
        target_host="secure.example.test")
    assert redirect.outcome == INVALID_OR_EXPIRED_SESSION
    assert redirect.effective is False


def test_a_same_host_canonical_redirect_is_not_authentication() -> None:
    result = classify_principal_response(
        reference="credential-ref-a",
        endpoint="https://example.test/", status_code=301,
        redirect_target="https://www.example.test/",
        target_host="example.test")
    assert result.outcome == CANONICAL_REDIRECT
    assert result.effective is False


def test_a_public_200_is_not_authentication() -> None:
    result = classify_principal_response(
        reference="credential-ref-a",
        endpoint="https://account.example.test/", status_code=200,
        body_preview="<html><form><input name=email>Sign in</form></html>")
    assert result.outcome == PUBLIC_RESPONSE
    assert result.effective is False


def test_only_a_positive_authenticated_marker_is_effective() -> None:
    result = classify_principal_response(
        reference="credential-ref-a",
        endpoint="https://account.example.test/", status_code=200,
        body_preview="<html>My account · Sign out</html>")
    assert result.outcome == AUTHENTICATED_EFFECTIVE
    assert result.effective is True
    assert "credential-ref-a" in result.to_dict()["reference"]
    assert "password" not in str(result.to_dict()).lower()


def test_no_reference_has_no_authentication_claim() -> None:
    result = classify_principal_response(
        reference="", endpoint="https://account.example.test/",
        status_code=200, body_preview="My account")
    assert result.outcome == NO_CREDENTIAL_REFERENCE
    assert result.effective is False
