"""Tests for the W6 acceptance benchmark and its fixture corpus.

These tests pin four properties:

1. the ground truth is internally consistent and every probe it names exists;
2. the fixtures are deterministic and the vuln/fixed pairs differ only in the
   measured behaviour;
3. the benchmark reports what the real analyzers emit, including their false
   positives -- the harness must not silently excuse an emitted indicator;
4. the report carries no fixture credential and writes only into the caller's
   temporary directory.

They do not assert a precision number.  A future analyzer fix will change the
number, and a test that pinned it would invite tuning rather than measurement.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from tools.acceptance_benchmark import (
    PROBE_PLANNED_REQUESTS, REFLECTION_MARKER, coverage_assertions,
    run_benchmark, validate_benchmark_contract,
)
from tools.benchmark_fixtures import (
    APPS, APPS_BY_ID, CASES, FixtureServer, SYNTHETIC_PRINCIPALS,
    validate_ground_truth,
)


@pytest.fixture(scope="module")
def report(tmp_path_factory):
    output = tmp_path_factory.mktemp("w6-benchmark")
    result = run_benchmark(output_dir=str(output), passes=2)
    # Prove the report is JSON-serializable exactly as written to disk.
    json.dumps(result, sort_keys=True)
    return result


def test_ground_truth_is_internally_consistent():
    assert validate_ground_truth() == ()
    assert validate_benchmark_contract() == ()


def test_every_case_names_a_registered_probe_and_wstg_class():
    for case in CASES:
        assert case.wstg.startswith("WSTG-")
        if case.layer != "coverage":
            assert case.probe in PROBE_PLANNED_REQUESTS
            assert case.app_id in APPS_BY_ID


def test_the_corpus_covers_the_required_application_shapes():
    kinds = {app.kind for app in APPS}
    assert {"spa", "rest", "negative", "misleading"} <= kinds
    # A vulnerable/fixed pair for both the SPA and the REST API.
    pairs = {(app.kind, app.mode) for app in APPS}
    assert ("spa", "vulnerable") in pairs and ("spa", "fixed") in pairs
    assert ("rest", "vulnerable") in pairs and ("rest", "fixed") in pairs
    # The misleading app is present as a distinct corpus member.
    assert any(app.kind == "misleading" for app in APPS)


def test_fixture_responses_are_deterministic():
    """Two requests to the same fixture produce the same status and body."""
    app = APPS_BY_ID["spa-vulnerable"]
    with FixtureServer(app) as server:
        import requests
        first = requests.get(server.base_url + "/search",
                             params={"q": REFLECTION_MARKER}, timeout=5)
        second = requests.get(server.base_url + "/search",
                              params={"q": REFLECTION_MARKER}, timeout=5)
        assert first.status_code == second.status_code == 200
        assert first.text == second.text
        assert first.headers.get("Server") == "fixture"


def test_vulnerable_and_fixed_reflection_differ_in_encoding_only():
    import requests
    with FixtureServer(APPS_BY_ID["spa-vulnerable"]) as vuln, \
            FixtureServer(APPS_BY_ID["spa-fixed"]) as fixed:
        raw = requests.get(vuln.base_url + "/search",
                           params={"q": REFLECTION_MARKER}, timeout=5).text
        encoded = requests.get(fixed.base_url + "/search",
                               params={"q": REFLECTION_MARKER}, timeout=5).text
    assert REFLECTION_MARKER in raw
    assert REFLECTION_MARKER not in encoded
    assert "&lt;" in encoded


def test_vulnerable_and_fixed_object_access_differ_in_authorization_only():
    import requests
    headers = {"Authorization": "Bearer " + "fixture-token-b"}
    with FixtureServer(APPS_BY_ID["rest-vulnerable"]) as vuln, \
            FixtureServer(APPS_BY_ID["rest-fixed"]) as fixed:
        allowed = requests.get(vuln.base_url + "/api/items/101",
                               headers=headers, timeout=5)
        denied = requests.get(fixed.base_url + "/api/items/101",
                              headers=headers, timeout=5)
    assert allowed.status_code == 200
    assert denied.status_code == 404
    assert "FIXTURE-ACCT-101-OWNER-A-MARKER" in allowed.text
    assert "FIXTURE-ACCT-101-OWNER-A-MARKER" not in denied.text


def test_no_fixture_token_reaches_the_report(report):
    serialized = json.dumps(report, sort_keys=True)
    for token in SYNTHETIC_PRINCIPALS:
        assert token not in serialized
    assert "Bearer " not in serialized


def test_report_shape_and_metrics_are_bounded(report):
    metrics = report["metrics"]
    assert metrics["cases"] == len(CASES)
    assert 0.0 <= metrics["overall_observation"]["observation_precision"] <= 1.0
    assert metrics["signals"]["candidate_promotions"] == 0
    assert metrics["capability_utilization"]["exercised_count"] >= 6
    # The plan is a floor, not a target; overshoot must stay visible.
    assert metrics["request_efficiency"]["ratio"] <= 1.5
    assert metrics["state_growth"]["total_files"] > 0
    assert metrics["state_growth"]["total_bytes"] < 512 * 1024
    assert report["deterministic"] is True


def test_two_passes_reproduce_every_outcome(report):
    reproduction = report["reproduction"]
    assert reproduction["outcome_compared"] > 0
    assert reproduction["outcome_reproduction_rate"] == 1.0
    assert reproduction["observation_reproduction_rate"] == 1.0


def test_false_positives_stay_visible(report):
    """An emitted indicator never becomes a pass by renaming the expectation.

    Whenever the real analyzer emits an indicator on a case the ground truth
    declares negative, the case must be marked unmatched and must appear in
    the report's non-security signal inventory.
    """
    cases = (report["metrics"]["family_cases"]
             + report["metrics"]["oracle_cases"])
    negatives = [row for row in cases
                 if row["expected"] in ("not_indicated", "no_finding")]
    false_positives = [row for row in negatives
                       if row["observed"] == "indicator_observed"]
    for row in false_positives:
        assert row["matched"] is False
    listed = {entry["case_id"]
              for entry in report["metrics"]["signals"]["non_security"]}
    for row in false_positives:
        assert row["case_id"] in listed
    # The two analyzer-layer over-broad matches were measured as false
    # positives, and the integration run repaired them at their owning layer:
    #   * a JSON-reflected marker is no longer an XSS indicator (no HTML/JS
    #     sink context), and
    #   * a generic "Access denied" is no longer a SQL error signature without
    #     SQL-specific corroboration.
    # The deliberate corpus update this assertion asks for is therefore: these
    # two cases must now be measured as CORRECTLY REJECTED, and must still be
    # present in the corpus -- a case that vanished from the report would be a
    # silent removal, which is the thing this test exists to prevent.
    repaired = {"misleading-reflect-json", "misleading-sqli-access-denied"}
    present = {row["case_id"] for row in cases}
    assert repaired <= present, sorted(repaired - present)
    assert not (repaired & {row["case_id"] for row in false_positives}), (
        "the repaired false positives are being emitted as indicators again")
    by_id = {row["case_id"]: row for row in cases}
    for case_id in repaired:
        row = by_id[case_id]
        assert row["expected"] in ("not_indicated", "no_finding")
        assert row["observed"] != "indicator_observed", row


def test_coverage_claims_come_from_the_production_analyzer():
    assertions = coverage_assertions()
    assert assertions["cors_misconfiguration"]["production_status"] == "unsupported"
    assert assertions["path_traversal"]["production_status"] == "unsupported"
    assert "Origin" in assertions["cors_misconfiguration"]["reason"]
    assert assertions["path_traversal"]["reason"]


def test_applicable_but_untested_is_declared(report):
    untested = report["metrics"]["applicable_but_untested"]
    assert untested
    for entry in untested:
        assert entry["reason"]
        assert entry["wstg"].startswith("WSTG-")
