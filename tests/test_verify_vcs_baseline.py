"""The A9/D2 verifier must be an evaluation, not a rubber stamp.

Each check is exercised in both directions:

* the real baseline attributes every changed path and loses no gate symbol, and
* a synthetic unattributable path, or a removed gate symbol, makes the same
  check FAIL.

Without the failing direction the check would only prove that the tool can
return "PASS", which is exactly the tuning this program forbids.

Offline and git-free: only the pure helpers are used here, so these tests run
on any checkout.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from tools import verify_vcs_baseline as vcs  # noqa: E402


# ---------------------------------------------------------------------------
# A9 — ownership
# ---------------------------------------------------------------------------


def test_the_ownership_registry_parses_the_document():
    registry = vcs.ownership_registry(PROJECT_ROOT)
    assert len(registry) > 50, registry
    # A few entries that must be there, from three different workstreams.
    assert "agent/guardian.py" in registry
    assert "agent/campaign_scheduler.py" in registry
    assert "agent/chain_discovery.py" in registry
    assert "agent/cdp_client.py" in registry


def test_the_baseline_amendment_is_in_the_registry():
    """A-2 added the paths the workstream tables never enumerated."""
    registry = vcs.ownership_registry(PROJECT_ROOT)
    for entry in ("models", "state", "config", "tools", "scope_validator.py",
                  "pytest.ini", "requirements.txt", "README.md"):
        assert entry in registry, entry


def test_an_explicit_glob_beats_the_domain_default():
    """Model 6's tools globs must own those files, not the tools/ default."""
    registry = vcs.ownership_registry(PROJECT_ROOT)
    owner = vcs.attribute("tools/verify_program_acceptance.py", registry)
    # The file matches two Model 6 globs (*accept* and *verif*); either is a
    # specific claim and neither may fall to the tools/ default.
    assert owner in ("tools/*accept*", "tools/*verif*"), owner
    # A tools file outside every glob falls to the documented default.
    other = vcs.attribute("tools/box_authorize_observation_live_run.py",
                          registry)
    assert other == "tools", other


def test_a_mid_pattern_glob_matches():
    assert vcs._matches("tools/acceptance_benchmark.py", "tools/*accept*")
    assert vcs._matches("agent/chain_discovery.py", "agent/chain_*.py")
    assert not vcs._matches("agent/cdp_client.py", "agent/chain_*.py")


def test_shared_paths_are_attributable_to_everyone():
    registry = vcs.ownership_registry(PROJECT_ROOT)
    for path in ("tests/test_anything.py", "docs/program/STATUS.md",
                 "patches/0001-worker-lease-fencing.patch"):
        assert vcs.attribute(path, registry) == "shared", path


def test_a_handoff_document_maps_to_its_authoring_workstream():
    registry = vcs.ownership_registry(PROJECT_ROOT)
    assert vcs.attribute("SEMANTIC_CONTRACTS_READY.md", registry) == "handoff:W2"
    assert vcs.attribute("W3_INTEGRATION_CONTRACT.md", registry) == "handoff:W3"


def test_an_agent_path_defaults_to_model_1_by_the_omission_clause():
    registry = vcs.ownership_registry(PROJECT_ROOT)
    owner = vcs.attribute("agent/some_unlisted_module.py", registry)
    assert "omission clause" in owner, owner


def test_an_unattributable_path_is_rejected():
    """The failing direction: a path nothing documents must not be swallowed."""
    registry = vcs.ownership_registry(PROJECT_ROOT)
    for path in ("scratch_notes.txt", "_tmp_something.py",
                 "random/dir/file.py", "some/new/package/module.py"):
        assert vcs.attribute(path, registry) == "", path


def test_a9_fails_when_one_path_is_unattributable(monkeypatch):
    """Driving evaluate_a9 with a poisoned changed-path list must FAIL."""
    poisoned = ["agent/guardian.py", "tests/test_x.py", "scratch_notes.txt",
                "random/dir/file.py"]
    monkeypatch.setattr(vcs, "changed_paths", lambda *a, **k: poisoned)
    report = vcs.evaluate_a9(PROJECT_ROOT, "master")
    assert report["status"] == "FAIL"
    assert sorted(report["unattributed"]) == ["random/dir/file.py",
                                              "scratch_notes.txt"]
    assert "unattributable" in report["detail"]


def test_a9_passes_on_the_real_changed_set(monkeypatch):
    monkeypatch.setattr(
        vcs, "changed_paths",
        lambda *a, **k: ["agent/guardian.py", "tests/test_x.py",
                         "docs/program/STATUS.md", "scope_validator.py"])
    report = vcs.evaluate_a9(PROJECT_ROOT, "master")
    assert report["status"] == "PASS", report
    assert report["unattributed"] == []


# ---------------------------------------------------------------------------
# D2 — frozen equality and gate symbols
# ---------------------------------------------------------------------------


def test_the_six_frozen_artifacts_still_match_the_manifest():
    report = vcs.frozen_status(PROJECT_ROOT)
    assert report["checked"] == 6, report
    assert report["mismatches"] == [], report["mismatches"]


def test_every_gate_symbol_is_present_in_the_baseline():
    texts = {}
    for relative in vcs.GATE_SYMBOLS:
        texts[relative] = (PROJECT_ROOT / relative).read_text(encoding="utf-8")
    assert vcs.missing_symbols(texts) == []


def test_d2_fails_when_a_gate_symbol_is_removed():
    """The failing direction: deleting a gate's symbol must be detected."""
    texts = {}
    for relative in vcs.GATE_SYMBOLS:
        texts[relative] = (PROJECT_ROOT / relative).read_text(encoding="utf-8")
    # Simulate removing the Guardian's authorization check entirely: every
    # occurrence of the symbol goes, as a deleted gate would.
    texts["agent/guardian.py"] = texts["agent/guardian.py"].replace(
        "check_authorization", "_removed_authorization")
    missing = vcs.missing_symbols(texts)
    assert any("agent/guardian.py" in row and "check_authorization" in row
               for row in missing), missing


def test_d2_fails_when_a_whole_integrity_file_is_absent():
    texts = {}
    for relative in vcs.GATE_SYMBOLS:
        texts[relative] = (PROJECT_ROOT / relative).read_text(encoding="utf-8")
    texts.pop("scope_validator.py")
    missing = vcs.missing_symbols(texts)
    assert "scope_validator.py: file absent" in missing


def test_d2_reports_accurately_on_the_real_baseline():
    if not (PROJECT_ROOT / ".git").exists():
        pytest.skip(
            "a plain git archive has no refs; run this test in a checkout "
            "where the baseline ref exists")
    report = vcs.evaluate_d2(PROJECT_ROOT, "master")
    assert report["status"] == "PASS", report
    # The check must never claim a semantic historical comparison.
    assert "STRUCTURAL" in report["detail"]
    assert report["frozen_mismatches"] == []
    assert report["missing_symbols"] == []
    assert report["gate_symbols_checked"] >= 15


def test_the_report_is_json_serialisable():
    if not (PROJECT_ROOT / ".git").exists():
        pytest.skip(
            "a plain git archive has no refs; run this test in a checkout "
            "where the baseline ref exists")
    report = vcs.evaluate_a9(PROJECT_ROOT, "master")
    json.dumps(report)  # must not raise
