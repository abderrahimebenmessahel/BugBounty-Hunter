"""W6 acceptance: the gate matrix and the Studio-to-driver end-to-end proof.

``test_a4_studio_execute_reaches_the_shared_driver`` is the A4 evidence: the
Campaign Studio HTTP API prepares, issues and approves a real campaign, and its
``execute`` action reaches ``campaign_preparation.execute_authorized_operation``
-- the one shared driver -- with a real envelope and a runner whose network call
is the only thing replaced.  A socket guard makes any real connection fail.

The remaining tests pin the gate tool itself: every criterion is declared once,
a blocker can never be read as a pass, a seeded secret is caught, and the
full-suite log parser distinguishes a clean run from a failing one.
"""

from __future__ import annotations

import json
import shutil
import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.campaign_preparation as cp  # noqa: E402
from bugbounty.gui import runtime  # noqa: E402
from bugbounty.gui.api import GuiApi  # noqa: E402
from tools.verify_program_acceptance import (  # noqa: E402
    CRITERIA, _parse_full_suite, _secret_scan, evaluate,
)

PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TARGET_HOST = "apps.nextcloud.com"
TARGET_URL = "https://apps.nextcloud.com/?search=notes&search=files"
HISTORICAL_CAMPAIGN_ID = "camp-b55a9dacd5395e13"

APPROVAL_REF = "SYNTHETIC-ACCEPTANCE-APPROVAL-0001"
AUTH_REF = "SYNTHETIC-ACCEPTANCE-AUTHORIZATION-0002"
FINAL_REF = "SYNTHETIC-ACCEPTANCE-FINAL-APPROVAL-0003"

_REAL_SOCKET = socket.socket


class _NoNetwork:
    def __enter__(self):
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        raise RuntimeError("A4: a real socket was attempted")


@pytest.fixture(autouse=True)
def _offline():
    with _NoNetwork():
        yield


def _fixture_evidence(*, coverage: str = "url_assets",
                      complete: bool = True,
                      error: str = "") -> cp.ScopeEvidence:
    payload = json.loads((PROJECT_ROOT / "tests" / "fixtures" /
                          "nextcloud_scope_evidence_2026-10-27.json")
                         .read_text(encoding="utf-8"))
    assets = tuple(cp.AssetEvidence(a["asset"], "URL",
                                    a["eligible_for_bounty"],
                                    a["instruction"])
                   for a in payload["url_assets"])
    return cp.ScopeEvidence(
        program_id=PROGRAM_ID, handle="nextcloud", team=payload["team"],
        offers_bounties=payload["offers_bounties"],
        retrieved_utc=payload["retrieved_utc"],
        source="fixture: HackerOne public GraphQL", assets=assets,
        coverage=coverage, complete=complete, error=error)


def _cached_scope(tree: Path, *, coverage: str, complete: bool = True,
                  error: str = "") -> None:
    """Seed the cached current-scope evidence the execution route re-reads.

    ``coverage="url_assets"`` is the shape the project's own fixture uses.
    Since the G-1 repair it is a *declared* basis that authorizes a URL asset
    it actually contains.  ``coverage="all"`` is the full-coverage authority
    shape.  ``complete=False`` models an authority read that did not finish:
    that is the case which must still refuse, and it refuses in a structured
    operator shape rather than by raising.
    """
    cache = tree / "studio" / "scope_evidence"
    cache.mkdir(parents=True, exist_ok=True)
    (cache / "nextcloud.json").write_text(
        json.dumps(_fixture_evidence(coverage=coverage, complete=complete,
                                     error=error).to_dict(),
                   indent=1, sort_keys=True),
        encoding="utf-8")


class _FixtureScopeSource:
    def fetch(self, handle: str) -> cp.ScopeEvidence:
        if handle == "nextcloud":
            return _fixture_evidence()
        return cp.ScopeEvidence(
            program_id="", handle=handle, team=handle.title(),
            offers_bounties=True, retrieved_utc="2026-10-27T00:00:00+00:00",
            source="fixture", assets=(), coverage="url_assets")


def _tree(tmp_path: Path) -> Path:
    root = tmp_path / "data"
    programs = root / "programs"
    programs.mkdir(parents=True)
    shutil.copyfile(PROJECT_ROOT / "data" / "programs" / "13291.json",
                    programs / "13291.json")
    campaigns = root / "campaigns"
    registry = root / "campaign_manager"
    campaigns.mkdir(parents=True)
    registry.mkdir(parents=True)
    source = PROJECT_ROOT / "data" / "campaign_manager" / \
        HISTORICAL_CAMPAIGN_ID / "record.json"
    target_dir = registry / HISTORICAL_CAMPAIGN_ID
    target_dir.mkdir(parents=True)
    shutil.copyfile(source, target_dir / "record.json")
    shutil.copyfile(PROJECT_ROOT / "data" / "campaigns" /
                    ("%s.json" % HISTORICAL_CAMPAIGN_ID),
                    campaigns / ("%s.json" % HISTORICAL_CAMPAIGN_ID))
    return root


def _api(tree: Path) -> GuiApi:
    return GuiApi(runtime.build_backends(data_dir=str(tree),
                                         scope_source=_FixtureScopeSource()))


def _prepare(api: GuiApi) -> dict:
    body = api.perform_action({}, {
        "action": "prepare_campaign", "program_id": PROGRAM_ID,
        "capability_id": CAPABILITY_ID, "hostname": TARGET_HOST,
        "query_key": "search", "first_value": "notes",
        "second_value": "files", "target_path": "/"})
    return dict(body["result"])


def test_a4_studio_execution_with_an_incomplete_scope_is_a_structured_refusal(
        tmp_path, monkeypatch):
    """The truthful state after the G-1/G-2 repair: refused, and SHAPED.

    Originally this test pinned ``coverage="url_assets"`` as refused *and*
    escaping as a bare ``AuthorizationMissing``.  Both halves changed by design
    in the integration run (recorded in ``INTEGRATION_QUEUE.md``):

    * ``url_assets`` is a declared coverage basis, so it now authorizes a URL
      asset it actually contains
      (``test_a4_url_assets_scope_reaches_the_driver`` in
      ``test_studio_scope_refusal_and_coverage.py``);
    * a scope refusal is projected as ``missing_authority`` instead of
      escaping.

    What must still hold -- asserted here -- is that evidence that is genuinely
    insufficient (an authority read that did not finish) is refused BEFORE the
    driver, and the operator receives a structured remediation.
    """
    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir, coverage="url_assets", complete=False,
                  error="the published scope is longer than the bounded read")
    prepared = _prepare(api)
    slug = prepared["slug"]
    api.perform_action({}, {"action": "issue_operation", "slug": slug,
                            "approval_reference": APPROVAL_REF,
                            "authorization_reference": AUTH_REF})
    api.perform_action({}, {"action": "approve_operation", "slug": slug,
                            "approval_reference": FINAL_REF})

    calls = []
    real_driver = cp.execute_authorized_operation
    monkeypatch.setattr(
        cp, "execute_authorized_operation",
        lambda *a, **kw: (calls.append(1), real_driver(*a, **kw))[1])

    body = api.perform_action({}, {"action": "execute", "slug": slug})
    result = dict(body["result"])
    assert calls == [], \
        "the driver must not be reached without usable scope evidence"
    assert result["executed"] is False
    assert result["requests_made"] == 0
    assert result["stop_reason"] == "scope_evidence_unavailable"
    assert result["missing_authority"]["category"] == "SCOPE_EVIDENCE"
    assert result["missing_authority"]["remediation"]


def test_a4_the_gui_wiring_reaches_the_driver_with_full_coverage_evidence(
        tmp_path, monkeypatch):
    """The A4 wiring proof, with an explicitly synthetic full-coverage read.

    This test demonstrates that ``gui/api.py::_execute_studio`` does reach the
    one shared driver with a real envelope and a shadowed runner.  It does not
    claim the deployable path is unblocked: that needs a real full-coverage
    authority read, which the refusal test above shows is absent offline.
    """
    from agent.live_validation import LiveValidationRunner

    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir, coverage="all")
    prepared = _prepare(api)
    slug = prepared["slug"]
    api.perform_action({}, {"action": "issue_operation", "slug": slug,
                            "approval_reference": APPROVAL_REF,
                            "authorization_reference": AUTH_REF})
    api.perform_action({}, {"action": "approve_operation", "slug": slug,
                            "approval_reference": FINAL_REF})

    recorded = []

    def _shadowed_run(self, target, method, mission_state=None,
                      controlled_request=None, evidence_executor=None):
        recorded.append((target, method))
        self.requests_made += 1
        return "completed", None, None

    monkeypatch.setattr(LiveValidationRunner, "run", _shadowed_run)

    calls = []
    real_driver = cp.execute_authorized_operation

    def _spy(*args, **kwargs):
        calls.append(1)
        return real_driver(*args, **kwargs)

    monkeypatch.setattr(cp, "execute_authorized_operation", _spy)

    body = api.perform_action({}, {"action": "execute", "slug": slug})
    result = dict(body["result"])

    assert calls, "the GUI never reached execute_authorized_operation"
    assert result["executed"] is True, result.get("stop_reason")
    assert result["requests_made"] == 1
    assert recorded == [(TARGET_URL, "GET")]


# ---------------------------------------------------------------------------
# G-1: a declared URL-class scope basis authorizes a URL asset
# ---------------------------------------------------------------------------


def test_a4_url_assets_scope_reaches_the_driver(tmp_path, monkeypatch):
    """A ``url_assets`` extract now authorizes the URL asset it contains.

    Before the G-1 repair the execution gate required ``coverage == "all"``,
    so a program whose evidence is the project's own URL-class extract could
    never execute even with a valid envelope and a final approval.  The repair
    accepts that base for exactly the assets it observes, and refuses
    everything it does not.
    """
    from agent.live_validation import LiveValidationRunner

    api = _api(_tree(tmp_path))
    _cached_scope(api.b.data_dir, coverage="url_assets")
    prepared = _prepare(api)
    slug = prepared["slug"]
    api.perform_action({}, {"action": "issue_operation", "slug": slug,
                            "approval_reference": APPROVAL_REF,
                            "authorization_reference": AUTH_REF})
    api.perform_action({}, {"action": "approve_operation", "slug": slug,
                            "approval_reference": FINAL_REF})

    recorded = []

    def _shadowed_run(self, target, method, mission_state=None,
                      controlled_request=None, evidence_executor=None):
        recorded.append((target, method))
        self.requests_made += 1
        return "completed", None, None

    monkeypatch.setattr(LiveValidationRunner, "run", _shadowed_run)

    calls = []
    real_driver = cp.execute_authorized_operation

    def _spy(*args, **kwargs):
        calls.append(1)
        return real_driver(*args, **kwargs)

    monkeypatch.setattr(cp, "execute_authorized_operation", _spy)

    body = api.perform_action({}, {"action": "execute", "slug": slug})
    result = dict(body["result"])

    assert calls, "the GUI never reached execute_authorized_operation"
    assert result["executed"] is True, result.get("stop_reason")
    assert result["requests_made"] == 1
    assert recorded == [(TARGET_URL, "GET")]


def _gate_program() -> dict:
    return {"program_id": PROGRAM_ID,
            "name": "Nextcloud",
            "scope": {"program_id": PROGRAM_ID,
                      "in_scope": [{"value": TARGET_HOST,
                                    "asset_type": "url",
                                    "description": ""}],
                      "out_of_scope": []}}


def _gate_evidence(*, coverage: str, asset_type: str,
                   complete: bool = True, program_id: str = PROGRAM_ID,
                   retrieved_utc: str = "2026-11-20T00:00:00+00:00"
                   ) -> cp.ScopeEvidence:
    return cp.ScopeEvidence(
        program_id=program_id, handle="nextcloud", team="Nextcloud",
        offers_bounties=True, retrieved_utc=retrieved_utc,
        source="fixture", complete=complete,
        assets=(cp.AssetEvidence(TARGET_HOST, asset_type, True, ""),),
        coverage=coverage)


def test_a_url_assets_extract_cannot_authorize_a_non_url_asset(tmp_path):
    """The narrowing: the base authorizes only what its class covers.

    The refusal comes from ``evaluate_assets``, which treats the *current
    evidence* as authoritative for the effective asset type and refuses any
    non-URL type.  That is exactly why accepting ``url_assets`` widens
    nothing: a URL-class extract can only ever reach a URL asset.
    """
    from agent.autonomous_launch import (AuthorizationMissing,
                                         validate_root_current_scope)

    with pytest.raises(AuthorizationMissing) as exc:
        validate_root_current_scope(
            root=tmp_path, program=_gate_program(),
            evidence=_gate_evidence(coverage="url_assets",
                                    asset_type="source_code"),
            asset=TARGET_HOST)
    message = str(exc.value)
    assert "not a URL asset" in message or "no longer eligible" in message
    assert "fresh scope review" in message or "no request is issued" in message


def test_an_unrecognized_coverage_basis_is_refused(tmp_path):
    """A coverage value with no declared meaning is never an authorization."""
    from agent.autonomous_launch import (AuthorizationMissing,
                                         validate_root_current_scope)

    for basis in ("endpoints_only", "", "partial"):
        with pytest.raises(AuthorizationMissing) as exc:
            validate_root_current_scope(
                root=tmp_path, program=_gate_program(),
                evidence=_gate_evidence(coverage=basis, asset_type="URL"),
                asset=TARGET_HOST)
        assert "current full-coverage scope evidence is unavailable" \
            in str(exc.value), basis


def test_incomplete_evidence_is_never_an_authorization(tmp_path):
    """``complete=False`` refuses on every basis, including url_assets."""
    from agent.autonomous_launch import (AuthorizationMissing,
                                         validate_root_current_scope)

    for basis in ("url_assets", "all"):
        with pytest.raises(AuthorizationMissing):
            validate_root_current_scope(
                root=tmp_path, program=_gate_program(),
                evidence=_gate_evidence(coverage=basis, asset_type="URL",
                                        complete=False),
                asset=TARGET_HOST)


def test_stale_evidence_is_still_refused_under_url_assets(tmp_path):
    """The 90-day freshness bound is unchanged by the coverage repair."""
    from agent.autonomous_launch import (AuthorizationMissing,
                                         validate_root_current_scope)

    with pytest.raises(AuthorizationMissing) as exc:
        validate_root_current_scope(
            root=tmp_path, program=_gate_program(),
            evidence=_gate_evidence(coverage="url_assets", asset_type="URL",
                                    retrieved_utc="2020-01-01T00:00:00+00:00"),
            asset=TARGET_HOST)
    assert "freshness bound" in str(exc.value)


def test_a_url_assets_extract_from_another_program_is_refused(tmp_path):
    """Program identity is checked before coverage basis matters."""
    from agent.autonomous_launch import (AuthorizationMissing,
                                         validate_root_current_scope)

    with pytest.raises(AuthorizationMissing) as exc:
        validate_root_current_scope(
            root=tmp_path, program=_gate_program(),
            evidence=_gate_evidence(coverage="url_assets", asset_type="URL",
                                    program_id="999999"),
            asset=TARGET_HOST)
    assert "different program" in str(exc.value)


EXPECTED_IDS = (
    ["A%d" % n for n in range(1, 11)]
    + ["B%d" % n for n in range(1, 8)]
    + ["C%d" % n for n in range(1, 9)]
    + ["D%d" % n for n in range(1, 5)]
    + ["E%d" % n for n in range(1, 4)]
    + ["F%d" % n for n in range(1, 10)]
)


def test_the_matrix_declares_every_criterion_exactly_once():
    ids = [criterion.id for criterion in CRITERIA]
    assert len(ids) == len(set(ids)), "duplicate criterion id"
    assert sorted(ids) == sorted(EXPECTED_IDS)


def test_every_declaration_names_an_owner_and_an_evidence_mode():
    for criterion in CRITERIA:
        assert criterion.owner in ("W1", "W2", "W5", "W6")
        assert criterion.method in (
            "command", "pytest", "full_suite_log", "structure", "secret_scan",
            "aggregate", "manual", "blocked", "vcs")
        if criterion.method in ("command", "pytest", "structure"):
            assert criterion.evidence, criterion.id
        if criterion.method in ("blocked", "manual", "vcs"):
            assert criterion.prerequisite or criterion.note, criterion.id


def test_a_blocker_is_never_reported_as_accepted():
    report = evaluate(run=True, only=["A1", "A8", "A10"])
    statuses = {entry["id"]: entry["status"] for entry in report["criteria"]}
    # A1 without a supplied log and A8 without paths are blocked, not passed.
    assert statuses["A1"] == "BLOCKED"
    assert statuses["A8"] == "BLOCKED"
    assert statuses["A10"] == "MANUAL"
    assert "PASS" not in statuses.values()


def test_declarations_only_mode_claims_nothing():
    report = evaluate(run=False)
    for entry in report["criteria"]:
        assert entry["status"] in ("DECLARED", "BLOCKED", "MANUAL")
    assert "Not prepared" in report["campaign_deliverable"]


def test_the_phase31_and_memory_gates_run_and_pass():
    report = evaluate(run=True, only=["A2", "A3"])
    statuses = {entry["id"]: entry["status"] for entry in report["criteria"]}
    assert statuses == {"A2": "PASS", "A3": "PASS"}


def test_full_suite_log_parser_distinguishes_clean_from_failing():
    clean = _parse_full_suite("8180 passed, 6 skipped, 35 warnings in 1.0s")
    assert clean == {"passed": 8180, "skipped": 6, "failed": 0, "errors": 0,
                     "summary": ["8180 passed, 6 skipped, 35 warnings in 1.0s"]}
    failing = _parse_full_suite("8179 passed, 1 failed, 6 skipped in 2s")
    assert failing["failed"] == 1
    assert failing["passed"] == 8179


def test_the_secret_scan_catches_a_seeded_credential(tmp_path):
    clean = tmp_path / "clean"
    clean.mkdir()
    (clean / "report.md").write_text("no credentials here\n", encoding="utf-8")
    assert _secret_scan([str(clean)]).status == "PASS"

    dirty = tmp_path / "dirty"
    dirty.mkdir()
    # The credential shape is assembled at runtime so no credential-shaped
    # literal lives in this source file (the A8 scan reads it).
    seeded = "Bearer " + ("a" * 24)
    (dirty / "leak.md").write_text(
        'authorization = "%s"\n' % seeded, encoding="utf-8")
    result = _secret_scan([str(dirty)])
    assert result.status == "FAIL"
    # The location is reported; the value is not.
    assert "leak.md" in result.detail
    assert seeded not in result.detail
