"""A9/D2 must be delegated to the falsifiable evaluator, never hard-coded.

The W6 matrix declared both rows ``blocked`` because the engine was untracked.
The remediation delegates them to ``tools/verify_vcs_baseline.py``.  These
tests prove the delegation is real and fail-closed:

* the matrix's method is ``vcs`` for both rows;
* an evaluator FAIL is copied as FAIL (the matrix does not reinterpret it);
* an absent evaluator is BLOCKED, never PASS.
"""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]


def _load_matrix():
    spec = importlib.util.spec_from_file_location(
        "vpa_delegation", ROOT / "tools" / "verify_program_acceptance.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def matrix():
    return _load_matrix()


def test_a9_and_d2_are_delegated_not_blocked(matrix):
    report = matrix.evaluate(run=False, only=["A9", "D2"])
    rows = {row["id"]: row for row in report["criteria"]}
    assert rows["A9"]["method"] == "vcs"
    assert rows["D2"]["method"] == "vcs"


def test_the_matrix_copies_an_evaluator_failure(matrix, monkeypatch):
    payload = {
        "schema_version": "bbh-vcs-baseline-v1",
        "base": "base-rev",
        "head": "HEAD",
        "criteria": [
            {"criterion": "A9", "status": "FAIL",
             "detail": "1 unattributable path: data/operator-only.json"},
            {"criterion": "D2", "status": "PASS", "detail": "ok"},
        ],
        "accepted": 1,
    }

    def fake_run(argv, *, timeout=1800):
        return (1, json.dumps(payload))

    monkeypatch.setattr(matrix, "_run", fake_run)
    result = matrix._vcs("A9", "base-rev")
    assert result.status == "FAIL"
    assert "unattributable" in result.detail
    assert result.evidence == "base=base-rev head=HEAD"


def test_a_missing_evaluator_is_blocked(matrix, monkeypatch, tmp_path):
    monkeypatch.setattr(matrix, "_PROJECT_ROOT", tmp_path)
    result = matrix._vcs("D2", "base-rev")
    assert result.status == "BLOCKED"
    assert "absent" in result.detail


def test_an_evaluator_without_the_criterion_is_blocked(matrix, monkeypatch):
    payload = {
        "schema_version": "bbh-vcs-baseline-v1",
        "base": "base-rev",
        "head": "HEAD",
        "criteria": [{"criterion": "A9", "status": "PASS", "detail": "ok"}],
        "accepted": 1,
    }
    monkeypatch.setattr(matrix, "_run",
                        lambda argv, *, timeout=1800: (0, json.dumps(payload)))
    result = matrix._vcs("D2", "base-rev")
    assert result.status == "BLOCKED"
