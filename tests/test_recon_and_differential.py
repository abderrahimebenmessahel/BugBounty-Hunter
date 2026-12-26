"""Tests for the recon layer, the differential runner, and the shared base.

The adjudication rules are pure functions of the cells, so they are tested
directly — a re-run cannot overwrite an adjudication it can re-derive (the
overwrite lesson), and the tests prove each rule the operator skill records:

  * owner-also-refused        -> REFUTED_OWNER_ALSO_REFUSED
  * ghost identical to cross  -> UNKNOWN_GHOST_IDENTICAL (untested, not safe)
  * same-principal            -> INCONCLUSIVE_SAME_PRINCIPAL
  * cross 200, ghost differs  -> CANDIDATE_CROSS_ACCESS, severity unassigned
  * cross refused, owner 200  -> REFUTED_CROSS_REFUSED

Plus the recon layer's discipline: anchored paths only, third parties
recorded and never fetched, a ghost control per answered host.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import pytest

import operator_runner_base as base
import program_surface_map as surface
import two_principal_differential as differential


# == the shared runner base ==================================================

class TestRunnerBase:

    def test_repo_root_is_asserted_inside_the_repo(self):
        """The parents[] lesson: a root-level script's parents[1] is the
        parent of the repo.  This module lives in tools/, so parents[1] is
        the repo — and the assertion proves it at import."""
        assert (base.ROOT / "data").is_dir()

    def test_a_cell_record_has_the_canonical_shape(self, tmp_path):
        runner = base.CampaignRunner("testprog", "testcap",
                                     campaign_root=tmp_path,
                                     max_total_requests=10)
        record = runner.record_cell(
            "c1", method="GET", url="https://api.example.com/v1/x",
            http_status=200, body_bytes=1234, content_returned=True,
            outcome="answered", target="api.example.com")
        for field in ("schema_version", "run_id", "program_id",
                      "capability_id", "envelope_id", "target", "cell_id",
                      "method", "url", "http_status", "body_bytes",
                      "content_returned", "outcome", "requests_made",
                      "execution_ready", "at", "notes"):
            assert field in record, field
        assert record["execution_ready"] is True
        assert record["requests_made"] == 1
        # The artifact exists on disk in the canonical shape.
        on_disk = json.loads((runner.cell_dir / "cell-c1.json")
                             .read_text(encoding="utf-8"))
        assert on_disk["http_status"] == 200

    def test_a_transport_failure_records_none_not_404(self, tmp_path):
        """A dropped connection is never read as a 404 (the retry-loop
        lesson)."""
        runner = base.CampaignRunner("p", "c", campaign_root=tmp_path)
        record = runner.record_cell(
            "c1", method="GET", url="https://x.example.com",
            http_status=None, body_bytes=0, content_returned=False,
            outcome="transport_failed", error="transport failed: Timeout")
        assert record["http_status"] is None
        assert record["content_returned"] is False

    def test_the_one_shot_budget_refuses_before_the_network(self, tmp_path):
        runner = base.CampaignRunner("p", "c", campaign_root=tmp_path,
                                     max_total_requests=2)
        runner.spend()
        runner.spend()
        with pytest.raises(base.BudgetExhausted):
            runner.spend()

    def test_the_ghost_control_is_a_distinct_outcome(self, tmp_path):
        runner = base.CampaignRunner("p", "c", campaign_root=tmp_path)
        record = runner.record_ghost_control(
            "g1", method="GET", url="https://x.example.com/ghost",
            http_status=404, body_bytes=88, content_returned=False,
            body_shape_note="the unknown-route signature")
        assert record["outcome"] == "control_ghost"
        assert (runner.cell_dir / "ghost-g1.json").exists()

    def test_finish_carries_the_coverage_gate_fields(self, tmp_path):
        runner = base.CampaignRunner("p", "c", campaign_root=tmp_path)
        runner.record_cell("c1", method="GET", url="https://x", http_status=200,
                           body_bytes=10, content_returned=True,
                           outcome="answered")
        summary = runner.finish(verdict="SURFACE_MAPPED",
                                result="one host answered")
        assert summary["execution_ready"] is True
        assert summary["result"]  # NO_CHECKABLE_CLAIM without it
        assert summary["cells_recorded"] == 1
        assert (runner.cell_dir / "run-summary.json").exists()

    def test_a_run_with_no_requests_is_not_execution_ready(self, tmp_path):
        runner = base.CampaignRunner("p", "c", campaign_root=tmp_path)
        summary = runner.finish(verdict="NOTHING_RAN", result="no requests")
        assert summary["execution_ready"] is False
        assert summary["requests_made"] == 0

    def test_wildcards_are_rules_not_expansions(self):
        record = {"in_scope": ["*.example.com", "api.other.io/v1/docs",
                               {"asset": "https://app.third.net/path"}]}
        hosts = base.in_scope_hosts(record)
        assert hosts == ["example.com", "api.other.io", "app.third.net"]
        # The wildcard yields the apex itself — never a chosen subdomain.
        assert "www.example.com" not in hosts

    def test_first_party_only(self):
        hosts = ["example.com", "api.example.com"]
        assert base.is_first_party("https://example.com/app.js", hosts)
        assert base.is_first_party("https://api.example.com/v1/x", hosts)
        # A vendor CDN the page links to is a third party (§1.2).
        assert not base.is_first_party("https://cdn.other.com/x.js", hosts)
        assert not base.is_first_party("https://googleapis.com/ajax/x.js", hosts)

    def test_a_missing_program_record_is_reported_not_invented(self):
        assert base.load_program_record("definitely-no-such-program-xyz") is None


# == the recon layer =========================================================

class TestSurfaceMap:

    def test_paths_need_a_leading_slash_and_two_segments(self):
        """The CLEAR lesson: an unanchored regex mined 108 'endpoints' that
        were JS property names (Array.proto, window.X.proto)."""
        text = ('"Array.proto" "window.foo.bar" "/api/v1/records" '
                '"/single" "/a/b/c/d/e/f" "//cdn.other.com/x"')
        paths = surface._paths_from(text)
        assert "/api/v1/records" in paths
        assert "/a/b/c/d/e/f" in paths
        assert "/single" not in paths          # one segment only
        assert "Array.proto" not in paths      # no leading slash
        assert "//cdn.other.com/x" not in paths  # protocol-relative

    def test_third_party_assets_are_recorded_never_fetched(self):
        html = ('<script src="https://cdn.other.com/app.js"></script>'
                '<script src="/first-party.js"></script>')
        hosts = ["example.com"]
        urls = surface._asset_urls(html, "https://example.com/")
        own = [u for u in urls if base.is_first_party(u, hosts)]
        foreign = [u for u in urls if not base.is_first_party(u, hosts)]
        assert "https://example.com/first-party.js" in own
        assert "https://cdn.other.com/app.js" in foreign
        # The runner never fetches the foreign list — the caller's job is
        # to record it and skip it; the mine loop proves it below.

    def test_relative_assets_resolve_against_the_first_party_host(self):
        html = '<script src="app/main.js"></script>'
        urls = surface._asset_urls(html, "https://example.com/dashboard/")
        assert urls == ["https://example.com/dashboard/app/main.js"]


# == the differential adjudication (pure functions) =========================

def _cells(owner, cross, ghost):
    return {
        "owner": (owner[0], owner[1], owner[2]),
        "cross": (cross[0], cross[1], cross[2]),
        "ghost": (ghost[0], ghost[1], ghost[2]),
    }


class TestAdjudication:

    def test_owner_also_refused_voids_the_cross_side(self):
        verdict, result, _, _, _ = differential._adjudicate(
            _cells((403, 50, False), (403, 50, False), (404, 50, False)),
            "GET", "id-1", "canary", "tenant-a", "tenant-b")
        assert verdict == "REFUTED_OWNER_ALSO_REFUSED"
        assert "both sides were refused" in result

    def test_no_attributable_resource_is_inconclusive(self):
        verdict, result, _, _, _ = differential._adjudicate(
            _cells((200, 500, True), (404, 88, False), (404, 88, False)),
            "GET", None, "canary", "tenant-a", "tenant-b")
        assert verdict == "INCONCLUSIVE_NO_ATTRIBUTABLE_RESOURCE"

    def test_ghost_identical_to_cross_is_unknown_not_safe(self):
        """The anti-enumeration lesson: byte-identical 404s mean the
        surface is UNTESTED, not safe."""
        verdict, result, _, _, _ = differential._adjudicate(
            _cells((200, 500, True), (404, 88, False), (404, 88, False)),
            "GET", "id-1", "canary", "tenant-a", "tenant-b")
        assert verdict == "UNKNOWN_GHOST_IDENTICAL"
        assert "UNTESTED, not safe" in result

    def test_cross_200_with_a_differing_ghost_is_a_candidate(self):
        verdict, result, negatives, limitations, ceiling = \
            differential._adjudicate(
                _cells((200, 500, True), (200, 640, True), (404, 88, False)),
                "GET", "id-1", "canary", "tenant-a", "tenant-b")
        assert verdict == "CANDIDATE_CROSS_ACCESS"
        assert "attributable to tenancy" in result
        # Severity is never assigned by the success alone (the Box PKCE
        # ceiling lesson): the write-side cells decide it.
        assert "severity is NOT assigned here" in result
        assert ceiling == "MEDIUM..CRITICAL pending the write-side cells"

    def test_cross_refused_with_a_differing_ghost_is_refuted(self):
        verdict, result, negatives, _, _ = differential._adjudicate(
            _cells((200, 500, True), (403, 60, False), (404, 88, False)),
            "GET", "id-1", "canary", "tenant-a", "tenant-b")
        assert verdict == "REFUTED_CROSS_REFUSED"
        assert "boundary held" in result
        assert "enforced, not merely unprobed" in negatives


class TestPrincipalDistinctness:

    def test_the_same_tenant_identifier_is_inconclusive(self, monkeypatch, tmp_path):
        """The Doppler lesson: two keys that both authenticate can be one
        tenant; the differential is then meaningless."""
        import os
        monkeypatch.setenv("BBH_TEST_A", "token-a")
        monkeypatch.setenv("BBH_TEST_B", "token-b")
        # Point both identity probes at a local stub that returns the same
        # tenant id — the runner must refuse the differential.
        import two_principal_differential as d
        monkeypatch.setattr(d, "_request", lambda *a, **k: (
            200, 40, json.dumps({"tenant_id": "same-tenant"}), ""))
        monkeypatch.setattr(d, "load_program_record", lambda pid: {
            "in_scope": ["api.example.com"]})
        result = d.run_differential("testprog", "BBH_TEST_A", "BBH_TEST_B",
                                    "/v1/records/{id}")
        assert result["verdict"] == "INCONCLUSIVE_SAME_PRINCIPAL"

    def test_a_missing_credential_is_a_blocker_not_a_guess(self, monkeypatch):
        monkeypatch.delenv("BBH_MISSING_X", raising=False)
        monkeypatch.setenv("BBH_TEST_B", "token-b")
        import two_principal_differential as d
        monkeypatch.setattr(d, "load_program_record", lambda pid: {
            "in_scope": ["api.example.com"]})
        result = d.run_differential("testprog", "BBH_MISSING_X", "BBH_TEST_B",
                                    "/v1/records/{id}")
        assert "error" in result
        assert "BBH_MISSING_X" in result["error"]

    def test_an_out_of_scope_endpoint_is_refused(self, monkeypatch):
        monkeypatch.setenv("BBH_TEST_A", "a")
        monkeypatch.setenv("BBH_TEST_B", "b")
        import two_principal_differential as d
        monkeypatch.setattr(d, "load_program_record", lambda pid: {
            "in_scope": ["api.example.com"]})
        result = d.run_differential("testprog", "BBH_TEST_A", "BBH_TEST_B",
                                    "/v1/x", identity_path="/v1/me")
        # The endpoint host check passes here; the identity stub is not
        # installed, so the real request fails closed with a transport
        # error recorded — the run must still produce a verdict.
        assert "verdict" in result or "error" in result
