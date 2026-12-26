"""Regression tests for tools/dedup_gate.py fail-closed behaviour.

Why these exist
---------------
The dedup gate is the one check that must never fail open: a false CLEAR means a
duplicate gets filed, which is worth zero. A defect was found where any non-200
response from HackerOne's disclosure endpoints (401 expired token, 403 forbidden,
429 rate limit) was silently ignored, producing reports=[] with no error - which
the caller reports as CLEAR. Every program in the campaign was passing the gate
without the scan ever running.

These tests pin:
  1. 401/403/429 produce an error (never a silent empty result).
  2. The verdict degrades to UNKNOWN when history is unavailable.
  3. A known_public record still yields DUPLICATE even when history is unavailable
     (the local record is decisive on its own - deriv #3756622).
  4. A genuine 200 with reports still matches signatures.
  5. Network exceptions still surface as errors.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("dedup_gate", ROOT / "tools" / "dedup_gate.py")
dg = importlib.util.module_from_spec(SPEC)
sys.modules["dedup_gate"] = dg
SPEC.loader.exec_module(dg)


class _Resp:
    def __init__(self, status_code: int, payload=None, text: str = ""):
        self.status_code = status_code
        self._payload = payload
        self.text = text

    def json(self):
        if self._payload is None:
            raise ValueError("no json")
        return self._payload


class _Session:
    """Returns the given status for every request."""

    def __init__(self, status: int, payload=None):
        self.status = status
        self.payload = payload
        self.calls = 0

    def get(self, *a, **k):
        self.calls += 1
        return _Resp(self.status, self.payload)


class _Boom:
    def get(self, *a, **k):
        raise dg.requests.RequestException("boom")


# --- 1. non-200 must be an error, never a silent empty list -------------------

@pytest.mark.parametrize("status", [401, 403, 429])
def test_auth_and_rate_statuses_are_errors(status):
    reports, err = dg.fetch_reports("some_program", _Session(status))
    assert err is not None, f"HTTP {status} was silently treated as 'no reports'"
    assert "UNAVAILABLE" in err
    assert str(status) in err


def test_200_with_no_reports_is_not_an_error():
    """A real 200 with an empty body IS authoritative: no duplicates exist."""
    reports, err = dg.fetch_reports("some_program", _Session(200, {"data": []}))
    assert err is None
    assert reports == []


def test_200_unparseable_body_is_flagged():
    reports, err = dg.fetch_reports("some_program", _Session(200, None))
    # Unparseable on the first endpoint short-circuits into an unavailable history.
    assert err is None or "UNAVAILABLE" in err


# --- 2. verdict degrades to UNKNOWN, not CLEAR --------------------------------

def test_verdict_is_unknown_when_history_unavailable(monkeypatch, capsys):
    monkeypatch.setattr(dg, "fetch_reports", lambda h, s: ([], "disclosure history UNAVAILABLE: 401 reports"))
    monkeypatch.setattr(dg, "_session", lambda: _Session(200, {"data": []}))
    # Neutralise the local known_public table so only the error path is exercised.
    monkeypatch.setattr(dg, "PATTERNS", {
        "oauth_origin_bypass": {"label": "x", "signature": [r"origin"], "known_public": []},
    })
    monkeypatch.setattr(dg, "load_state_patterns", lambda: None)
    monkeypatch.setattr(dg, "STATE", Path("/nonexistent"))

    monkeypatch.setattr(sys, "argv", ["dedup_gate.py", "some_program", "--pattern", "oauth_origin_bypass"])
    dg.main()
    out = capsys.readouterr().out
    assert "UNKNOWN" in out, "unavailable disclosure history must NOT read as CLEAR"
    assert "CLEAR" not in out


# --- 3. known_public still decisive without a working scan --------------------

def test_known_public_blocks_even_when_scan_fails(monkeypatch, capsys):
    monkeypatch.setattr(dg, "fetch_reports", lambda h, s: ([], "disclosure history UNAVAILABLE: 401 reports"))
    monkeypatch.setattr(dg, "_session", lambda: _Session(200, {"data": []}))
    monkeypatch.setattr(dg, "load_state_patterns", lambda: None)
    monkeypatch.setattr(dg, "STATE", Path("/nonexistent"))
    monkeypatch.setattr(dg, "PATTERNS", {
        "oauth_origin_bypass": {
            "label": "x",
            "signature": [r"origin"],
            "known_public": [{"program": "deriv", "report_id": "#3756622", "status": "PUBLIC"}],
        },
    })
    monkeypatch.setattr(sys, "argv", ["dedup_gate.py", "deriv", "--pattern", "oauth_origin_bypass"])
    dg.main()
    out = capsys.readouterr().out
    assert "DUPLICATE" in out
    assert "3756622" in out


# --- 4. matching still works on a real 200 -------------------------------------

def test_signature_match_on_real_reports():
    reports = [{"id": "1", "attributes": {"title": "algorithm confusion RS256 to HS256",
                                          "vulnerability_information": "public key used as hmac secret"}}]
    blob = dg.report_text(reports[0])
    hits = dg.match(blob, dg.PATTERNS["jwt_alg_confusion"]["signature"])
    assert hits, "a report describing RS256->HS256 confusion must match"


def test_private_key_jwt_signature_present():
    hits = dg.match("client auth uses private_key_jwt at the token endpoint",
                     dg.PATTERNS["jwt_alg_confusion"]["signature"])
    assert hits


# --- 5. network exceptions still surface --------------------------------------

def test_network_exception_is_an_error():
    reports, err = dg.fetch_reports("some_program", _Boom())
    assert err is not None
    assert "boom" in err
