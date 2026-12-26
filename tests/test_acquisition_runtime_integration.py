"""W4 acquisition at the preparation/discovery seams.

Integration evidence for Stage 4:

* a bundle's surface record is persisted where the **existing** reader finds
  it, and is idempotent by digest;
* a wrong schema or a missing digest is refused at the boundary;
* a completed discovery is visible to the next pass and keyed by scope;
* ``workflow_plan.json`` selects the workflow entry while the default path is
  untouched;
* provenance and candidate/action fingerprints are projected for W2/W3, with
  the non-public ``source_reference`` omitted;
* the blocked classes stay blocked, and Schemathesis is never a dispatcher.

No browser is launched and no target is contacted: the dispatch test replaces
both W4 entry points and asserts which one was chosen.
"""

from __future__ import annotations

import json
import socket
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

import agent.acquisition_contracts as ac  # noqa: E402
import agent.acquisition_runtime as ar  # noqa: E402
from agent.application_surface import load_application_surfaces  # noqa: E402

from tests.test_acquisition_contracts import _candidate  # noqa: E402

_REAL_SOCKET = socket.socket


class _NoNetwork:
    def __enter__(self):
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        raise RuntimeError("a real socket was attempted")


@pytest.fixture(autouse=True)
def _offline():
    with _NoNetwork():
        yield


def _bundle(route: str = "/api/items", asset: str = "app.test"):
    candidate = _candidate(route=route, asset=asset)
    return ac.AcquisitionBundle.from_candidates(
        program_id="prog", asset=asset, source_kind="browser_journey",
        source_reference="retained:sha256:" + "c" * 64,
        candidates=(candidate,))


def test_the_runtime_self_check_is_clean():
    assert ar.validate_acquisition_runtime() == ()


def test_a_persisted_bundle_is_accepted_by_the_existing_reader(tmp_path):
    """The record lands exactly where the EXISTING reader globs for it."""
    data_dir = tmp_path / "data"
    root = data_dir / "campaign_studio" / "camp-slug"
    root.mkdir(parents=True)
    bundle = _bundle()
    path = ar.persist_bundle(root, bundle)
    assert path.parent == root / "application_surfaces"
    assert path.is_file()

    found = load_application_surfaces(
        data_dir=data_dir, program_id="prog", assets=["app.test"])
    assert "app.test" in found, found
    assert len(found["app.test"]) == 1
    record = found["app.test"][0]
    assert record["schema_version"] == ar.SURFACE_RECORD_SCHEMA
    assert record["record"] == str(path)
    # A different program sees nothing.
    assert load_application_surfaces(
        data_dir=data_dir, program_id="other", assets=["app.test"]) == {}


def test_persisting_the_same_bundle_twice_is_idempotent(tmp_path):
    bundle = _bundle()
    first = ar.persist_bundle(tmp_path, bundle)
    second = ar.persist_bundle(tmp_path, bundle)
    assert first == second
    assert len(list(ar.surface_directory(tmp_path).glob("*.json"))) == 1


def test_two_different_bundles_do_not_overwrite_each_other(tmp_path):
    one = ar.persist_bundle(tmp_path, _bundle(route="/api/one"))
    two = ar.persist_bundle(tmp_path, _bundle(route="/api/two"))
    assert one != two
    assert len(list(ar.surface_directory(tmp_path).glob("*.json"))) == 2


def test_a_record_with_the_wrong_schema_is_refused(tmp_path):
    class _Wrong:
        def to_surface_record(self):
            return {"schema_version": "bbh-something-else",
                    "program_id": "prog", "surface_id": "x"}

    with pytest.raises(ar.AcquisitionRuntimeError) as exc:
        ar.persist_bundle(tmp_path, _Wrong())
    assert "only accepts" in str(exc.value)


def test_a_record_without_a_digest_is_refused(tmp_path):
    class _NoDigest:
        def to_surface_record(self):
            return {"schema_version": ar.SURFACE_RECORD_SCHEMA,
                    "program_id": "prog"}

    with pytest.raises(ar.AcquisitionRuntimeError) as exc:
        ar.persist_bundle(tmp_path, _NoDigest())
    assert "digest" in str(exc.value)


def test_a_non_bundle_is_refused(tmp_path):
    with pytest.raises(ar.AcquisitionRuntimeError):
        ar.persist_bundle(tmp_path, {"not": "a bundle"})


def test_a_completed_discovery_is_visible_to_the_next_pass(tmp_path):
    bundle = _bundle()
    assert ar.completed_discovery(tmp_path, kind="browser_journey",
                                  program_id="prog", asset="app.test",
                                  scope="s1") is None
    marker = ar.mark_discovery(tmp_path, kind="browser_journey",
                               program_id="prog", asset="app.test",
                               scope="s1", bundle=bundle)
    assert marker["result_digest"]
    seen = ar.completed_discovery(tmp_path, kind="browser_journey",
                                  program_id="prog", asset="app.test",
                                  scope="s1")
    assert seen is not None and seen["result_digest"] == marker["result_digest"]


def test_a_different_scope_is_a_different_discovery(tmp_path):
    bundle = _bundle()
    ar.mark_discovery(tmp_path, kind="browser_journey", program_id="prog",
                      asset="app.test", scope="s1", bundle=bundle)
    assert ar.completed_discovery(tmp_path, kind="browser_journey",
                                  program_id="prog", asset="app.test",
                                  scope="s2") is None


def test_a_different_kind_is_a_different_discovery(tmp_path):
    bundle = _bundle()
    ar.mark_discovery(tmp_path, kind="browser_journey", program_id="prog",
                      asset="app.test", scope="s1", bundle=bundle)
    assert ar.completed_discovery(tmp_path, kind="openapi_document",
                                  program_id="prog", asset="app.test",
                                  scope="s1") is None


def test_workflow_plan_selects_the_workflow_entry(tmp_path, monkeypatch):
    """The dispatch is W4's, and the default path stays the journey."""
    import agent.browser_discovery as bd

    calls = []

    monkeypatch.setattr(bd, "execute_authorized_browser_acquisition",
                        bd.execute_authorized_browser_acquisition)
    import agent.browser_workflow as bw

    monkeypatch.setattr(bw, "execute_authorized_browser_workflow",
                        lambda root, **kw: (calls.append("workflow"),
                                            {"bundle": None})[1])
    monkeypatch.setattr(bd, "execute_authorized_browser_discovery",
                        lambda root, **kw: (calls.append("journey"),
                                            {"journey": True})[1])

    (tmp_path / "workflow_plan.json").write_text("{}", encoding="utf-8")
    ar.run_acquisition(tmp_path)
    assert calls == ["workflow"]

    (tmp_path / "workflow_plan.json").unlink()
    ar.run_acquisition(tmp_path)
    assert calls == ["workflow", "journey"]


def _imports(path: Path) -> set:
    """The module names a file imports (AST, not substring)."""
    import ast

    tree = ast.parse(path.read_text(encoding="utf-8"))
    names = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                names.add(alias.name)
        elif isinstance(node, ast.ImportFrom) and node.module:
            names.add(node.module)
    return names


def test_the_planner_is_never_a_dispatcher():
    """Schemathesis plans describe; they never execute and never dispatch."""
    import agent.schemathesis_planning as sp

    source = Path(sp.__file__).read_text(encoding="utf-8")
    assert "NOT_ADOPTED_AS_DISPATCHER" in source
    assert '"executable": False' in source or "'executable': False" in source
    imported = _imports(Path(sp.__file__))
    for forbidden in ("agent.browser_discovery", "agent.browser_workflow",
                      "urllib.request", "http.client", "requests", "httpx",
                      "aiohttp", "socket"):
        assert forbidden not in imported, forbidden


def test_the_blocked_classes_stay_blocked():
    """Write-class execution is expressible but never permitted here."""
    for execution_class in (ac.ExecutionClass.TEST_DATA_SUBMISSION,
                            ac.ExecutionClass.STATE_CHANGING,
                            ac.ExecutionClass.WRITE_OPERATION,
                            ac.ExecutionClass.MUTATION):
        contract = ac.execution_contract(
            execution_class, method="POST", target="https://app.test/api")
        assert contract.permitted is False, execution_class
        assert contract.to_dict()["blocker"]["code"]
        with pytest.raises(Exception):
            ac.require_permitted(contract)


def test_the_document_adapter_owns_no_transport():
    """A remote $ref cannot be fetched: the adapter has no transport at all."""
    import agent.openapi_acquisition as oa

    imported = _imports(Path(oa.__file__))
    for forbidden in ("urllib.request", "http.client", "requests", "httpx",
                      "aiohttp", "socket"):
        assert forbidden not in imported, forbidden


def test_provenance_projection_omits_the_source_reference():
    bundle = _bundle()
    rows = ar.provenance_projection(bundle)
    assert rows, "the bundle's candidates must project"
    for row in rows:
        assert "source_reference" not in row
        assert row["kind"]
        assert row["candidate_id"]


def test_candidate_fingerprints_are_reported_including_absent():
    bundle = _bundle()
    rows = ar.candidate_fingerprints(bundle)
    assert rows
    for row in rows:
        assert row["candidate_id"]
        assert row["dedupe_key"]
        # Absent is reported as None, never silently dropped.
        assert "action_fingerprint" in row
    assert ar.refused_projection(bundle) == () or isinstance(
        ar.refused_projection(bundle), tuple)


def test_a_completed_discovery_is_not_dispatched_again(tmp_path, monkeypatch):
    """The checkpoint is consulted BEFORE dispatch: no second pass."""
    import agent.browser_discovery as bd

    calls = []
    monkeypatch.setattr(
        bd, "execute_authorized_browser_acquisition",
        lambda root, **kw: calls.append(kw) or {"journey": True})

    bundle = _bundle()
    ar.mark_discovery(tmp_path, kind="browser_journey", program_id="prog",
                      asset="app.test", scope="scope-1", bundle=bundle)

    result = ar.run_acquisition(tmp_path, kind="browser_journey",
                                program_id="prog", asset="app.test",
                                scope="scope-1")
    assert result["dispatched"] is False
    assert result["skipped"] is True
    assert result["marker"]["result_digest"]
    assert calls == [], "a completed discovery must not be dispatched again"

    # A different scope is a different discovery and IS dispatched.
    again = ar.run_acquisition(tmp_path, kind="browser_journey",
                               program_id="prog", asset="app.test",
                               scope="scope-2")
    assert again["dispatched"] is True
    assert len(calls) == 1


def test_run_acquisition_persists_and_marks_a_bundle(tmp_path, monkeypatch):
    import agent.browser_discovery as bd

    bundle = _bundle()
    monkeypatch.setattr(bd, "execute_authorized_browser_acquisition",
                        lambda root, **kw: {"bundle": bundle})

    result = ar.run_acquisition(tmp_path, kind="browser_journey",
                                program_id="prog", asset="app.test",
                                scope="scope-1")
    assert result["dispatched"] is True
    assert result["persisted"] and Path(result["persisted"]).is_file()
    assert result["marked"]["result_digest"]
    # The pass is now visible to the next caller.
    assert ar.completed_discovery(tmp_path, kind="browser_journey",
                                  program_id="prog", asset="app.test",
                                  scope="scope-1") is not None


def test_the_surface_record_is_a_structural_surface_not_a_raw_capture(tmp_path):
    """The record is a canonical surface: route templates, not raw URLs.

    A query *parameter* may legitimately be named (``/api/items?q`` is the
    parameter's location, not a captured value), but the record must carry no
    retained response body and no credential-shaped value.
    """
    bundle = _bundle(route="/api/items")
    record = bundle.to_surface_record()
    rendered = json.dumps(record)
    for forbidden in ("eyJ", "Bearer ", "password", "set-cookie", "Set-Cookie"):
        assert forbidden not in rendered, forbidden
    # Every endpoint is an absolute canonical URL template.
    for endpoint in record.get("endpoints") or ():
        url = str(endpoint.get("url") or endpoint.get("endpoint") or "")
        assert url.startswith("http"), endpoint
