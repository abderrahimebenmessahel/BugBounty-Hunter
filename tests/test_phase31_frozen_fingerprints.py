"""Regression tests for the fail-closed Phase 31 fingerprint pre-check."""

import importlib.util
import json
from pathlib import Path


TOOL_PATH = Path(__file__).resolve().parents[1] / "tools" / "check_phase31_frozen_fingerprints.py"
SPEC = importlib.util.spec_from_file_location("phase31_fingerprint_check", TOOL_PATH)
CHECKER = importlib.util.module_from_spec(SPEC)
assert SPEC and SPEC.loader
SPEC.loader.exec_module(CHECKER)


def _manifest(tmp_path: Path, artifacts: dict[str, str]) -> Path:
    path = tmp_path / "manifest.json"
    path.write_text(json.dumps({
        "schema_version": 1,
        "phase": "31",
        "algorithm": "sha256",
        "artifacts": artifacts,
    }), encoding="utf-8")
    return path


def test_repository_phase31_fingerprints_match_manifest():
    root = Path(__file__).resolve().parents[1]
    assert CHECKER.check(root, root / "tools" / "phase31_frozen_fingerprints.json") == []


def test_check_reports_path_expected_and_actual_on_tamper(tmp_path):
    target = tmp_path / "agent" / "frozen.py"
    target.parent.mkdir()
    target.write_text("before", encoding="utf-8")
    manifest = _manifest(tmp_path, {"agent/frozen.py": CHECKER.sha256(target)})
    target.write_text("after", encoding="utf-8")

    failures = CHECKER.check(tmp_path, manifest)

    assert len(failures) == 1
    assert failures[0].startswith("MISMATCH file=agent/frozen.py expected=")
    assert " actual=" in failures[0]


def test_check_fails_closed_when_frozen_file_is_missing(tmp_path):
    manifest = _manifest(tmp_path, {"agent/missing.py": "A" * 64})

    assert CHECKER.check(tmp_path, manifest) == [
        "MISSING file=agent/missing.py expected=" + "A" * 64 + " actual=<missing>"
    ]
