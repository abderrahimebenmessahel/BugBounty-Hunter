"""A8 regression: raw cookies are detected; prose and fixtures are not.

The W6 review found that the A8 scanner had no cookie pattern at all, so its
"0 real" adjudication could not see 18 committed credential-bearing files.
These tests pin the corrected behaviour and, importantly, pin the *negative*
cases so the scan stays usable instead of flagging every test fixture:

* a raw ``Set-Cookie`` header is a finding;
* a raw ``Cookie`` request header is a finding;
* a JSON-embedded header or session value is a finding;
* a refusal message that names the header is not;
* an explicitly marked synthetic fixture is not;
* a private-key header without a body is not, but header+body is.

The scanner must never echo a value.  The repository-level test proves the
sanitized tree carries no raw cookie/header/session value.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_scanner():
    spec = importlib.util.spec_from_file_location(
        "vpa_secret_scan", ROOT / "tools" / "verify_program_acceptance.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def scanner():
    return _load_scanner()


def _scan(scanner, tmp_path: Path, text: str):
    path = tmp_path / "sample.txt"
    path.write_text(text, encoding="utf-8")
    return scanner.scan_paths([str(path)])


def _opaque() -> str:
    # Built by concatenation so this test's own source does not contain a
    # header-shaped raw value that the repository-level scan would flag.
    return "f3a9c1" + "e07b24" + "d68a15" + "c93e72"


def test_a_raw_set_cookie_header_is_a_finding(scanner, tmp_path):
    text = "Set-" + "Cookie: session=" + _opaque()
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1
    assert report["raw"][0]["classification"] == "raw"
    assert report["raw"][0]["name"] == "session"
    assert report["raw"][0]["length"] == len(_opaque())


def test_a_raw_cookie_request_header_is_a_finding(scanner, tmp_path):
    text = "Coo" + "kie: sessionid=" + _opaque()
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1
    assert report["raw"][0]["name"] == "sessionid"


def test_a_json_embedded_header_is_a_finding(scanner, tmp_path):
    text = json.dumps({"headers": ["Set-" + "Cookie: sid=" + _opaque()]})
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1


def test_a_json_session_value_is_a_finding(scanner, tmp_path):
    text = json.dumps({"sessionId": _opaque() + _opaque()})
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1
    assert report["raw"][0]["kind"] == "json-session"


def test_refusal_prose_is_not_a_finding(scanner, tmp_path):
    text = ("refusing credential transport: the Set-" "Cookie header "
            "violates the fixed BEARER construction rule")
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0
    assert report["counts"].get("refusal", 0) >= 1


def test_an_explicitly_marked_fixture_is_not_a_finding(scanner, tmp_path):
    text = ("Set-" "Cookie: session=synthetic_fixture_" + _opaque() + "\n"
            "Coo" "kie: session=synthetic_fixture_test_value\n")
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0
    assert report["counts"].get("synthetic", 0) >= 1


def test_a_short_placeholder_is_not_a_finding(scanner, tmp_path):
    text = "Set-" "Cookie: session=abc"
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0
    assert report["counts"].get("short", 0) == 1


def test_a_private_key_header_alone_is_not_a_finding(scanner, tmp_path):
    text = "-----BEGIN " + "PRIVATE KEY-----"
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0
    assert report["counts"].get("marker", 0) == 1


def test_a_private_key_with_a_body_is_a_finding(scanner, tmp_path):
    body = "MIIEow" + "IBAAKCAQEA" + "x" * 60
    text = "-----BEGIN " + "PRIVATE KEY-----\n" + body + "\n"
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1


def test_the_scan_never_returns_the_value(scanner, tmp_path):
    secret = _opaque()
    text = "Set-" "Cookie: session=" + secret
    report = _scan(scanner, tmp_path, text)
    serialized = json.dumps(report)
    assert secret not in serialized
    assert report["raw"][0]["digest"]


def test_secret_scan_result_is_fail_on_raw_and_pass_on_fixture(scanner, tmp_path):
    raw = tmp_path / "raw"
    raw.mkdir()
    (raw / "a.txt").write_text("Set-" "Cookie: session=" + _opaque(),
                               encoding="utf-8")
    result = scanner._secret_scan([str(raw)])
    assert result.status == "FAIL"
    assert "RAW credential" in result.detail

    safe = tmp_path / "safe"
    safe.mkdir()
    (safe / "a.txt").write_text(
        "Set-" "Cookie: session=synthetic_fixture_" + _opaque(),
        encoding="utf-8")
    result = scanner._secret_scan([str(safe)])
    assert result.status == "PASS"


def test_the_sanitized_repository_has_no_raw_credential(scanner):
    """The distributed tree itself must scan clean."""
    report = scanner.scan_paths([str(ROOT)])
    assert report["raw_count"] == 0, report["raw_locations"][:20]
    # The sanitized tree contains the marked fixtures and refusal prose, so a
    # non-finding class must actually have been exercised.
    assert report["files_scanned"] > 500


def test_a_prose_email_password_pair_is_a_finding(scanner, tmp_path):
    text = ("Attempted analyst@corp-research.net / " + _opaque()
            + " against the login API")
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 1
    assert report["raw"][0]["kind"] == "email-password"


def test_a_redacted_email_password_pair_is_not_a_finding(scanner, tmp_path):
    text = ("Attempted analyst@corp-research.net / "
            "[REDACTED-OPERATOR-CREDENTIAL] against the login API")
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0


def test_an_email_without_a_credential_context_is_not_a_finding(scanner,
                                                                tmp_path):
    text = "Contact user@example.com / support-team for access"
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0


def test_a_refusal_context_email_password_pair_is_not_a_finding(scanner,
                                                                tmp_path):
    text = ("refusing credential analyst@corp-research.net / " + _opaque()
            + " because the login is disallowed")
    report = _scan(scanner, tmp_path, text)
    assert report["raw_count"] == 0
