"""A skipped evidence test can never be reported as PASS.

W6's canonical runner treated `pytest exit 0` as success.  A test that skipped
(exit 0, no failure) therefore produced PASS.  The corrected runner classifies
`skipped > 0` as SKIPPED, and an all-skipped full-suite log as SKIPPED rather
than A1 PASS.

These tests exercise the real subprocess path for `_pytest` (a temporary test
file) and the real log parser for `_full_suite`, plus the canonical matrix row.
"""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_matrix():
    spec = importlib.util.spec_from_file_location(
        "vpa_skip_integrity", ROOT / "tools" / "verify_program_acceptance.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def matrix():
    return _load_matrix()


def _write(tmp_path: Path, name: str, body: str) -> Path:
    path = tmp_path / name
    path.write_text(body, encoding="utf-8")
    return path


def test_an_all_skipped_file_is_skipped_not_passed(matrix, tmp_path):
    path = _write(tmp_path, "test_all_skipped.py", (
        "import pytest\n"
        "@pytest.mark.skip(reason='fixture contract absent')\n"
        "def test_evidence():\n"
        "    assert False\n"))
    result = matrix._pytest([str(path)])
    assert result.status == "SKIPPED", result
    assert "skipped=1" in result.detail


def test_a_mixed_pass_and_skip_is_skipped_not_passed(matrix, tmp_path):
    path = _write(tmp_path, "test_mixed.py", (
        "import pytest\n"
        "def test_one():\n"
        "    assert True\n"
        "@pytest.mark.skip(reason='fixture contract absent')\n"
        "def test_two():\n"
        "    assert False\n"))
    result = matrix._pytest([str(path)])
    assert result.status == "SKIPPED", result
    assert "passed=1" in result.detail and "skipped=1" in result.detail


def test_a_real_pass_is_still_passed(matrix, tmp_path):
    path = _write(tmp_path, "test_pass.py", (
        "def test_one():\n"
        "    assert True\n"))
    result = matrix._pytest([str(path)])
    assert result.status == "PASS", result
    assert "passed=1" in result.detail


def test_a_failure_is_still_failed(matrix, tmp_path):
    path = _write(tmp_path, "test_fail.py", (
        "def test_one():\n"
        "    assert False\n"))
    result = matrix._pytest([str(path)])
    assert result.status == "FAIL", result


def test_an_all_skipped_suite_log_is_not_a1_pass(matrix, tmp_path):
    log = _write(tmp_path, "skipped.log", "1 skipped in 0.01s\n")
    a1, _e2 = matrix._full_suite(str(log))
    assert a1.status == "SKIPPED", a1
    assert "skipped=1" in a1.detail


def test_an_empty_run_is_blocked_not_passed(matrix, tmp_path):
    log = _write(tmp_path, "empty.log",
                 "0 passed, 0 skipped, 0 failed, 0 errors in 0.01s\n")
    a1, _e2 = matrix._full_suite(str(log))
    assert a1.status == "BLOCKED", a1


def test_a_suite_with_real_passes_and_some_skips_still_passes_a1(matrix,
                                                                 tmp_path):
    # A1 is the "no new failures" criterion; the 286 expected contract skips
    # do not make it fail.  The evidence-specific criteria are the ones that
    # must report SKIPPED when their selected tests skip.
    log = _write(tmp_path, "mixed.log",
                 "10 passed, 3 skipped, 0 failed, 0 errors in 0.10s\n")
    a1, _e2 = matrix._full_suite(str(log))
    assert a1.status == "PASS", a1


def test_the_canonical_matrix_never_turns_a_skip_into_a_pass(matrix,
                                                              tmp_path):
    log = _write(tmp_path, "skipped.log", "2 skipped in 0.01s\n")
    report = matrix.evaluate(run=True, only=["A1"],
                             full_suite_log=str(log))
    row = {entry["id"]: entry for entry in report["criteria"]}["A1"]
    assert row["status"] == "SKIPPED", row
    assert "PASS" not in row["status"]
