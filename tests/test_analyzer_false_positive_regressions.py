"""The two measured analyzer false positives, fixed and pinned.

W6's benchmark reported two precision defects and left them visible rather than
excusing them:

1. **`misleading-reflect-json`** — a JSON API echoes the marker; the reflection
   analyzer reports `reflected=True` with `context="unknown"`, and the consumer
   promoted that to `indicator_observed`.  There is no HTML/JS sink, so it is
   not an XSS indicator.
2. **`misleading-sqli-access-denied`** — a generic `Access denied` message on a
   200 response matched the MySQL `permission_error` signature.  An application
   says "Access denied" for its *own* authorization failure, so the phrase is
   not SQL evidence without a corroborating SQL-specific token.

These tests prove the false positives are rejected **and** that genuine
indicators remain detectable — a fix that also suppressed real findings would
be worse than the defect.

Offline, no network, no I/O.
"""

from __future__ import annotations

import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.multi_class_research import analyze_family_evidence  # noqa: E402
from agent.sqli_error_based_profile import analyze_sqli_error  # noqa: E402
from agent.xss_reflection_analyzer import analyze_reflection  # noqa: E402

MARKER = "zz<mk>zz"


def _reflection_result(body: str, marker: str = MARKER) -> dict:
    action = {"capability_id": "controlled_reflection_context_observation",
              "resolved_inputs": {"marker_value": marker}}
    rows = analyze_family_evidence(action=action, body=body,
                                   response_headers={"content-type": "application/json"})
    for row in rows:
        if row.get("family") == "xss_reflection":
            return row
    raise AssertionError("no xss_reflection row: %r" % (rows,))


# ---------------------------------------------------------------------------
# FP-1: reflection without an HTML/JS sink
# ---------------------------------------------------------------------------


def test_a_marker_echoed_into_json_is_not_an_xss_indicator():
    """The measured false positive: reflected, but no sink."""
    body = '{"echo": "%s"}' % MARKER
    observation = analyze_reflection(body, MARKER)
    # The analyzer still reports the reflection truthfully ...
    assert observation.reflected is True
    assert observation.context == "unknown"

    row = _reflection_result(body)
    # ... but the consumer no longer promotes it to a security indicator.
    assert row["status"] == "not_indicated", row
    assert row["facts"]["reflected"] is True
    assert row["facts"]["sink_context"] is False
    assert "not an XSS indicator" in row["reason"]


def test_a_marker_in_html_text_is_still_an_indicator():
    row = _reflection_result("<div>before %s after</div>" % MARKER)
    assert row["status"] == "indicator_observed", row
    assert row["facts"]["sink_context"] is True
    assert row["facts"]["context"] == "html_text"


def test_a_marker_in_an_html_attribute_is_still_an_indicator():
    row = _reflection_result('<a title="%s">link</a>' % MARKER)
    assert row["facts"]["sink_context"] is True
    assert row["status"] == "indicator_observed", row


def test_a_marker_in_a_script_block_is_still_an_indicator():
    row = _reflection_result("<script>var v = '%s';</script>" % MARKER)
    assert row["facts"]["context"] == "script_context"
    assert row["status"] == "indicator_observed", row


def test_an_absent_marker_is_not_indicated():
    row = _reflection_result("<div>nothing here</div>")
    assert row["status"] == "not_indicated"
    assert row["facts"]["reflected"] is False


# ---------------------------------------------------------------------------
# FP-2: a generic "Access denied" is not a SQL error
# ---------------------------------------------------------------------------


def test_a_generic_access_denied_is_not_a_sql_error_indicator():
    """The measured false positive: ordinary authorization wording."""
    observation = analyze_sqli_error('{"error": "Access denied"}', MARKER)
    assert observation.indicator_detected is False
    # The matched phrase stays visible rather than being erased ...
    assert observation.matched_signature_category == "permission_error"
    assert observation.matched_text.lower() == "access denied"
    assert observation.confidence == 0.0
    # ... together with the reason it was not promoted.
    assert "no SQL-specific corroboration" in observation.context_evidence


def test_a_corroborated_permission_error_is_still_detectable():
    """SQLSTATE in the same body makes the phrase SQL evidence."""
    observation = analyze_sqli_error(
        "Access denied for user 'app'; SQLSTATE[42000]", MARKER)
    assert observation.indicator_detected is True
    assert observation.matched_signature_category == "permission_error"
    assert observation.confidence > 0.0


def test_a_canonical_mysql_syntax_error_is_still_detectable():
    observation = analyze_sqli_error(
        "You have an error in your SQL syntax; near 'SELECT' at line 1", MARKER)
    assert observation.indicator_detected is True
    assert observation.matched_signature_category == "syntax_error"


def test_a_postgres_syntax_error_is_still_detectable():
    observation = analyze_sqli_error(
        "ERROR: syntax error at or near \"WHERE\" at character 42", MARKER)
    assert observation.indicator_detected is True


def test_an_unknown_column_error_is_still_detectable():
    observation = analyze_sqli_error(
        "Unknown column 'x' in 'field list'", MARKER)
    assert observation.indicator_detected is True
    assert observation.matched_signature_category == "type_mismatch"


def test_a_driver_qualified_denial_is_corroborated():
    observation = analyze_sqli_error(
        "psycopg2.errors.InsufficientPrivilege: permission denied for table x",
        MARKER)
    assert observation.indicator_detected is True


def test_the_fix_does_not_promote_an_unrelated_body():
    observation = analyze_sqli_error(
        "the request could not be completed because the session expired",
        MARKER)
    assert observation.indicator_detected is False
    assert observation.matched_signature_category == "unknown"
