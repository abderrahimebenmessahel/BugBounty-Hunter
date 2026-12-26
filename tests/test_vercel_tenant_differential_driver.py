"""Offline dress rehearsal of the Vercel differential driver.

Proves, with no network and no real credential, that the driver:

1. refuses to start without both operator tokens;
2. skips a cell whose placeholders have no declared own identifier on the
   required side, rather than guessing one;
3. stops at the budget cap instead of exceeding it;
4. stops live testing the moment a boundary crossing is observed;
5. reports no finding when every lawfully executable boundary cell is denied.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

DRIVER_PATH = ROOT / "tools" / "vercel_tenant_differential_driver.py"
INVENTORY = ROOT / "data" / "campaign_vercel" / "documented_endpoint_inventory.json"


def _load_driver():
    import importlib.util
    spec = importlib.util.spec_from_file_location(
        "vercel_tenant_differential_driver", DRIVER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(autouse=True)
def _clear_real_vercel_env(monkeypatch):
    """The operator's real VERCEL_* variables are set globally; clear them so
    each test's declared state alone drives the driver."""
    for name in list(os.environ):
        if name.startswith("VERCEL_"):
            monkeypatch.delenv(name, raising=False)


@pytest.fixture
def driver(tmp_path, monkeypatch):
    module = _load_driver()
    monkeypatch.setattr(module, "ROOT", tmp_path)
    # Point the driver at the real acquired inventory (read-only).
    monkeypatch.setattr(module, "INVENTORY", INVENTORY)
    return module


class _FakeRunner:
    """Stands in for the live runner; records the cells it was asked to run."""

    def __init__(self, outcomes):
        self.outcomes = list(outcomes)   # exit codes, one per executed cell
        self.cells = []

    def main(self):
        self.cells.append(dict(os.environ).copy())
        return self.outcomes.pop(0) if self.outcomes else 1


def _tokens(monkeypatch):
    monkeypatch.setenv("VERCEL_TOKEN_A", "SYNTHETIC-A")
    monkeypatch.setenv("VERCEL_TOKEN_B", "SYNTHETIC-B")
    monkeypatch.setenv("VERCEL_IDENTIFIER_SOURCE", "operator's own dashboards")


def _identifiers(monkeypatch, *, project=True, deployment=True, team=True):
    if project:
        monkeypatch.setenv("VERCEL_PROJECT_A_ID", "prj-a")
        monkeypatch.setenv("VERCEL_PROJECT_B_ID", "prj-b")
    if deployment:
        monkeypatch.setenv("VERCEL_DEPLOYMENT_A_ID", "dpl-a")
        monkeypatch.setenv("VERCEL_DEPLOYMENT_B_ID", "dpl-b")
    if team:
        monkeypatch.setenv("VERCEL_TEAM_A_ID", "team-a")
        monkeypatch.setenv("VERCEL_TEAM_B_ID", "team-b")


def test_driver_refuses_to_start_without_both_tokens(driver, monkeypatch):
    monkeypatch.delenv("VERCEL_TOKEN_A", raising=False)
    monkeypatch.delenv("VERCEL_TOKEN_B", raising=False)
    with pytest.raises(SystemExit, match="VERCEL_TOKEN_A is not set"):
        driver.main()


def test_driver_requires_the_identifier_source_declaration(driver, monkeypatch):
    _tokens(monkeypatch)
    monkeypatch.delenv("VERCEL_IDENTIFIER_SOURCE", raising=False)
    with pytest.raises(SystemExit, match="VERCEL_IDENTIFIER_SOURCE"):
        driver.main()


def test_driver_skips_a_cell_with_no_declared_identifier(driver, monkeypatch):
    _tokens(monkeypatch)
    _identifiers(monkeypatch, project=False, deployment=False, team=False)
    # Every executed cell is denied, so no crossing is ever claimed.
    fake = _FakeRunner([1, 1, 1, 1, 1, 1])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    assert driver.main() == 0
    # No identifier-bearing template may run: each is skipped, never guessed.
    for cell in fake.cells:
        assert "{" not in cell["VERCEL_ENDPOINT_TEMPLATE"],             "a template with placeholders must not run without identifiers"
    ledger = json.loads((driver.ROOT / "data" / "campaign_vercel"
                         / "differential_ledger.json").read_text(encoding="utf-8"))
    skipped = [r for r in ledger["cells"]
               if r["outcome"] == "skipped_no_declared_identifier"]
    assert skipped, "identifier-bearing templates must be recorded as skipped"
    for entry in skipped:
        assert entry["requests"] == 0


def test_driver_stops_at_the_budget_cap(driver, monkeypatch):
    _tokens(monkeypatch)
    _identifiers(monkeypatch)
    monkeypatch.setenv("VERCEL_BUDGET_REMAINING", "1")
    fake = _FakeRunner([0])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    assert driver.main() == 0
    assert len(fake.cells) == 1, "exactly one cell runs under a cap of one"
    ledger = json.loads((driver.ROOT / "data" / "campaign_vercel"
                         / "differential_ledger.json").read_text(encoding="utf-8"))
    assert ledger["consumed_requests"] == 1
    assert any(r["outcome"] == "skipped_budget_cap" for r in ledger["cells"])


def test_driver_stops_when_a_boundary_crossing_is_observed(driver, monkeypatch):
    _tokens(monkeypatch)
    _identifiers(monkeypatch)
    # First control cell succeeds, then the very first boundary cell succeeds
    # too -- the crossing -- and live testing must stop there.
    fake = _FakeRunner([0, 0])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    assert driver.main() == 1
    assert len(fake.cells) == 2, "the crossing stops the matrix immediately"
    assert fake.cells[0]["VERCEL_PRINCIPAL"] == "A"
    assert fake.cells[0]["VERCEL_RESOURCE"] == "A"
    assert fake.cells[1]["VERCEL_PRINCIPAL"] == "A"
    assert fake.cells[1]["VERCEL_RESOURCE"] == "B"
    assert fake.cells[1]["VERCEL_ENDPOINT_TEMPLATE"] == \
        driver.PRIORITY[0], "highest-value template runs first"


def test_driver_reports_no_finding_when_the_boundary_holds(driver, monkeypatch):
    _tokens(monkeypatch)
    _identifiers(monkeypatch)
    monkeypatch.setenv("VERCEL_BUDGET_REMAINING", "2")
    # Control succeeds, boundary is denied: no crossing, no finding.
    fake = _FakeRunner([0, 1])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    assert driver.main() == 0
    ledger = json.loads((driver.ROOT / "data" / "campaign_vercel"
                         / "differential_ledger.json").read_text(encoding="utf-8"))
    executed = [r for r in ledger["cells"] if r["outcome"] == "executed"]
    assert len(executed) == 2
    assert executed[0]["cross_side"] is False
    assert executed[0]["exit_code"] == 0
    assert executed[1]["cross_side"] is True
    assert executed[1]["exit_code"] != 0
    assert ledger["consumed_requests"] == 2
    rest = ledger["cells"][2:]
    assert rest, "the cap must halt the remaining cells"
    assert all(r["outcome"] in ("skipped_budget_cap",
                               "skipped_no_cross_side_resource",
                               "skipped_no_declared_identifier")
               for r in rest), "the cap halts the rest"


def test_a_template_without_placeholders_runs_only_its_control(
        driver, monkeypatch):
    """A listing template has no identifier to aim at side B, so its only
    meaningful cell is the control; a cross-side cell would be an A->A read
    mis-scored as a crossing."""
    _tokens(monkeypatch)
    _identifiers(monkeypatch)
    monkeypatch.setenv("VERCEL_BUDGET_REMAINING", "4")
    monkeypatch.setattr(driver, "PRIORITY",
                        ("/v9/projects/{project_id}", "/v9/projects"))
    monkeypatch.setattr(
        driver, "_documented_templates",
        lambda: {"/v9/projects/{project_id}": ["get"],
                 "/v9/projects": ["get"]})
    fake = _FakeRunner([0, 1, 0])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    assert driver.main() == 0
    assert len(fake.cells) == 3
    assert fake.cells[0]["VERCEL_ENDPOINT_TEMPLATE"] == "/v9/projects/{project_id}"
    assert fake.cells[0]["VERCEL_RESOURCE"] == "A"
    assert fake.cells[1]["VERCEL_ENDPOINT_TEMPLATE"] == "/v9/projects/{project_id}"
    assert fake.cells[1]["VERCEL_RESOURCE"] == "B"
    # The placeholder-free listing runs as a control only -- never as a
    # cross-side cell, even though the fake returned success for it.
    assert fake.cells[2]["VERCEL_ENDPOINT_TEMPLATE"] == "/v9/projects"
    assert fake.cells[2]["VERCEL_RESOURCE"] == "A"


def test_driver_never_passes_a_token_into_a_cell_record(driver, monkeypatch):
    _tokens(monkeypatch)
    _identifiers(monkeypatch)
    monkeypatch.setenv("VERCEL_BUDGET_REMAINING", "1")
    fake = _FakeRunner([0])
    monkeypatch.setattr(driver, "_load_runner", lambda: fake)

    driver.main()
    ledger_text = (driver.ROOT / "data" / "campaign_vercel"
                   / "differential_ledger.json").read_text(encoding="utf-8")
    assert "SYNTHETIC-A" not in ledger_text
    assert "SYNTHETIC-B" not in ledger_text
