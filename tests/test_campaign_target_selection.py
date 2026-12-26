"""Tests for bounded campaign target discovery and selection (task parts 5-8).

All offline.  Discovery reads only persisted program/scope records; selection
is a pure function of its inputs.  No network, no credentials, no requests.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, envelope_issuance_authority,
    issue_campaign_authorization_envelope)
from agent.campaign_target_selection import (
    DiscoveryRefusal, RankedCandidate, RetainedEvidenceSummary,
    TargetDiscovery, TargetSelectionDecision, discover_campaign_targets,
    inspect_retained_evidence, rank_campaign_targets, select_campaign_target,
    validate_target_selection_contract)

CAP = "controlled_duplicate_parameter_observation"
SCOPE = "a" * 64
NOW = 1_000_000_000
LATER = 2_000_000_000


def _program(program_id="264", assets=()):
    scope = Scope(program_id=program_id, in_scope=list(assets),
                  out_of_scope=(), allowed_types=set(), restrictions=(),
                  testing_limitations=(), notes="", source="test",
                  last_validated="", semantics_version=1)
    return Program(program_id=program_id, name="test", platform=None,
                   status=None, reward=None, url="https://example.test",
                   last_reviewed="", notes="", scope=scope,
                   restrictions=())


def _validator(program):
    validator = ScopeValidator()
    validator.load_scope(program.scope)
    return validator


def _asset(value, asset_type=AssetType.URL):
    return ScopeAsset(value=value, asset_type=asset_type, description="",
                      authoritative_value="")


def _summary(program_id, urls=(), count=0):
    return RetainedEvidenceSummary(program_id, tuple(urls), count, (), ())


def _envelope(targets):
    authority = envelope_issuance_authority(
        authorization_reference="USER-TEST-AUTH-001",
        approval_binding="appr-001", issued_by="operator")
    return issue_campaign_authorization_envelope(
        authority=authority, program_id="264", scope_fingerprint=SCOPE,
        snapshot_id="snap-1", authorized_targets=tuple(targets),
        allowed_capabilities=(CAP,), max_total_requests=2,
        per_operation_max_requests=1, expiration_epoch=LATER, issued_epoch=NOW,
        safety_policy=("no_scope_expansion",))


class TestDiscovery:
    def test_a_concrete_url_asset_becomes_a_target(self):
        program = _program(assets=[_asset("about.gitlab.com")])
        discovery = discover_campaign_targets(program, _validator(program))
        assert len(discovery.targets) == 1
        assert discovery.targets[0].target_url == "https://about.gitlab.com/"
        assert discovery.targets[0].authorization_result == "authorized"

    def test_a_bare_hostname_becomes_an_https_target(self):
        program = _program(assets=[_asset("docs.gitlab.com",
                                          AssetType.DOMAIN)])
        discovery = discover_campaign_targets(program, _validator(program))
        assert len(discovery.targets) == 1
        assert discovery.targets[0].target_url == "https://docs.gitlab.com/"

    def test_a_path_pinned_url_whose_host_root_is_unscoped_is_refused(self):
        # A URL asset authorizes only its exact URL, never its bare hostname.
        # Discovery emits the host root and the runtime gate authorizes that
        # root by hostname, so a path-pinned asset on an unscoped host must be
        # refused rather than emitted as a phantom authorized target the
        # runtime gate would later block.
        program = _program(assets=[_asset("https://23andme.org/education")])
        discovery = discover_campaign_targets(program, _validator(program))
        assert discovery.targets == ()
        assert any(r.reason_code ==
                   DiscoveryRefusal.HOST_ROOT_NOT_AUTHORIZED.value
                   for r in discovery.rejected)

    def test_a_path_pinned_url_whose_host_root_is_scoped_becomes_a_target(self):
        # When scope also declares the host, the emitted root is real and the
        # target is admitted; the path-pinned asset dedupes to the same root.
        program = _program(assets=[_asset("23andme.org"),
                                   _asset("https://23andme.org/education")])
        discovery = discover_campaign_targets(program, _validator(program))
        assert [t.target_url for t in discovery.targets] == \
            ["https://23andme.org/"]
        assert all(t.authorization_result == "authorized"
                   for t in discovery.targets)

    def test_a_wildcard_is_a_rule_not_a_target(self):
        program = _program(assets=[_asset("*.gitlab.org")])
        discovery = discover_campaign_targets(program, _validator(program))
        assert discovery.targets == ()
        assert any(r.reason_code == DiscoveryRefusal.WILDCARD_ASSET.value
                   for r in discovery.rejected)

    def test_a_non_concrete_asset_is_not_a_target(self):
        program = _program(assets=[_asset("com.example.app",
                                          AssetType.MOBILE_APP)])
        discovery = discover_campaign_targets(program, _validator(program))
        assert discovery.targets == ()
        assert any(r.reason_code == DiscoveryRefusal.NOT_CONCRETE.value
                   for r in discovery.rejected)

    def test_a_program_without_scope_discovers_nothing(self):
        program = Program(program_id="1", name="empty", platform=None,
                          status=None, reward=None, url="", last_reviewed="",
                          notes="", scope=None, restrictions=())
        discovery = discover_campaign_targets(program, ScopeValidator())
        assert discovery.targets == ()
        assert DiscoveryRefusal.NO_SCOPE.value in discovery.refusal_summary

    def test_an_empty_scope_discovers_nothing(self):
        program = _program(assets=[])
        discovery = discover_campaign_targets(program, _validator(program))
        assert discovery.targets == ()
        assert DiscoveryRefusal.EMPTY_SCOPE.value in discovery.refusal_summary

    def test_discovery_is_confined_to_one_program(self):
        program = _program(program_id="264", assets=[_asset("a.test")])
        program.scope.program_id = "999"
        with pytest.raises(ValueError):
            discover_campaign_targets(program, _validator(program))

    def test_targets_are_deterministically_ordered(self):
        assets = [_asset("z.test"), _asset("a.test"),
                  _asset("m.test")]
        program = _program(assets=assets)
        first = discover_campaign_targets(program, _validator(program))
        second = discover_campaign_targets(program, _validator(program))
        assert [t.target_url for t in first.targets] == \
            [t.target_url for t in second.targets]
        assert [t.target_url for t in first.targets] == sorted(
            t.target_url for t in first.targets)
        assert first.discovery_id == second.discovery_id

    def test_discovery_against_real_program_data(self):
        payload = json.loads(
            Path("data/programs/264.json").read_text(encoding="utf-8"))
        program = Program.from_dict(payload)
        discovery = discover_campaign_targets(program, ScopeValidator())
        assert discovery.targets, "GitLab scope must yield concrete targets"
        assert all(t.program_id == "264" for t in discovery.targets)
        # The real GitLab scope declares wildcards: they must be refused, and
        # never expanded into invented hosts.
        assert discovery.refusal_summary.get(
            DiscoveryRefusal.WILDCARD_ASSET.value, 0) >= 1
        assert not any("*" in t.hostname for t in discovery.targets)


class TestRetainedEvidenceInspection:
    def test_an_absent_store_is_an_empty_summary(self, tmp_path):
        summary = inspect_retained_evidence(tmp_path / "nothing", "264")
        assert summary.observed_link_count == 0
        assert summary.target_urls == ()

    def test_the_real_store_is_read_only_and_filtered_by_program(self, tmp_path):
        source = Path("data/campaign/observed_links")
        if not source.is_dir():
            pytest.skip("no retained observed-link store on this checkout")
        summary = inspect_retained_evidence(source, "800")
        assert summary.program_id == "800"
        assert summary.observed_link_count >= 1
        assert all(u.startswith("https://") for u in summary.target_urls)
        # Evidence for another program must never leak in.
        other = inspect_retained_evidence(source, "264")
        assert set(other.target_urls) & set(summary.target_urls) == set() \
            or other.program_id == summary.program_id

    def test_a_foreign_programs_evidence_is_not_used(self, tmp_path):
        store = tmp_path / "links"
        store.mkdir()
        (store / "one.json").write_text(json.dumps({
            "program_id": "999", "observations": [
                {"observed_url": "https://foreign.test/x"}],
            "source_result_id": "r1", "scope_fingerprint": "f1"}),
            encoding="utf-8")
        summary = inspect_retained_evidence(store, "264")
        assert summary.target_urls == ()
        assert summary.observed_link_count == 0

    def test_a_corrupt_record_is_skipped_not_fatal(self, tmp_path):
        store = tmp_path / "links"
        store.mkdir()
        (store / "broken.json").write_text("{not json", encoding="utf-8")
        (store / "good.json").write_text(json.dumps({
            "program_id": "264", "observations": [
                {"observed_url": "https://good.test/x"}]}),
            encoding="utf-8")
        summary = inspect_retained_evidence(store, "264")
        assert summary.target_urls == ("https://good.test/x",)


class TestDeterministicRanking:
    def test_ranking_is_a_pure_function(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("264", urls=("https://a.test/x",))
        first = rank_campaign_targets(discovery, summary, capability_id=CAP)
        second = rank_campaign_targets(discovery, summary, capability_id=CAP)
        assert [c.target_url for c in first] == [c.target_url for c in second]
        assert [c.rank for c in first] == [1, 2]

    def test_a_target_with_evidence_outranks_one_without(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("264", urls=("https://b.test/x",))
        ranked = rank_campaign_targets(discovery, summary, capability_id=CAP)
        assert ranked[0].target_url == "https://b.test/"
        assert ranked[0].score > ranked[1].score

    def test_a_prior_completion_excludes_the_target(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("264")
        ranked = rank_campaign_targets(discovery, summary, capability_id=CAP,
                                       prior_completions=("https://a.test/",))
        assert [c.target_url for c in ranked] == ["https://b.test/"]

    def test_a_prior_refusal_excludes_the_target(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("264")
        ranked = rank_campaign_targets(discovery, summary, capability_id=CAP,
                                       prior_refusals=("https://a.test/",))
        assert [c.target_url for c in ranked] == ["https://b.test/"]

    def test_foreign_evidence_is_refused(self):
        program = _program(assets=[_asset("a.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("999")
        with pytest.raises(ValueError):
            rank_campaign_targets(discovery, summary, capability_id=CAP)

    def test_reasons_are_structured_not_prose(self):
        program = _program(assets=[_asset("a.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        summary = _summary("264", urls=("https://a.test/x",))
        ranked = rank_campaign_targets(discovery, summary, capability_id=CAP)
        for reason in ranked[0].reasons:
            assert isinstance(reason.criterion, str)
            assert isinstance(reason.value, str)
            assert isinstance(reason.satisfied, bool)

    def test_selection_contract_is_self_checked(self):
        assert validate_target_selection_contract() == ()


class TestSelectionInsideAnEnvelope:
    def test_selection_records_candidate_rejected_selected_and_rule(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(("https://b.test/",))
        decision = select_campaign_target(envelope, discovery,
                                          _summary("264"), capability_id=CAP,
                                          current_epoch=NOW + 1)
        assert isinstance(decision, TargetSelectionDecision)
        assert decision.selection_rule == "deterministic_criteria_ranking"
        assert decision.envelope_id == envelope.envelope_id
        assert len(decision.candidates) == 2
        assert decision.selected is not None
        assert decision.selected.target_url == "https://b.test/"
        assert any(r.target_url == "https://a.test/" for r in decision.rejected)

    def test_a_target_outside_the_envelope_is_rejected_never_reconsidered(self):
        program = _program(assets=[_asset("a.test"),
                                   _asset("b.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(("https://a.test/",))
        decision = select_campaign_target(envelope, discovery,
                                          _summary("264", urls=("https://b.test/x",)),
                                          capability_id=CAP, current_epoch=NOW + 1)
        # b.test has more evidence but is outside the envelope: it must lose.
        assert decision.selected.target_url == "https://a.test/"
        rejected = {r.target_url: r for r in decision.rejected}
        assert "https://b.test/" in rejected
        boundary = [r for r in rejected["https://b.test/"].reasons
                    if r.criterion == "envelope_boundary"]
        assert boundary and not boundary[0].satisfied
        assert "not authorized by the envelope" in boundary[0].value

    def test_selection_is_reproducible(self):
        program = _program(assets=[_asset("a.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(("https://a.test/",))
        first = select_campaign_target(envelope, discovery, _summary("264"),
                                       capability_id=CAP, current_epoch=NOW + 1)
        second = select_campaign_target(envelope, discovery, _summary("264"),
                                        capability_id=CAP, current_epoch=NOW + 1)
        assert first.selection_id == second.selection_id
        assert first.selected.target_url == second.selected.target_url

    def test_a_program_mismatch_refuses_selection(self):
        program = _program(program_id="264", assets=[_asset("a.test")])
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(("https://a.test/",))
        from agent.campaign_authorization_envelope import EnvelopeError
        with pytest.raises(EnvelopeError):
            select_campaign_target(envelope, discovery,
                                   _summary("999", urls=("https://a.test/x",)),
                                   capability_id=CAP, current_epoch=NOW + 1)

    def test_no_candidates_yields_no_selection(self):
        program = _program(assets=[])
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(("https://a.test/",))
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        assert decision.selected is None
        assert decision.candidates == ()


class TestExactTargetNamedByAnEnvelope:
    """The envelope/selector universe gap and its repair.

    ``discover_campaign_targets`` canonicalizes every scope asset to a host
    root, so its candidate universe structurally cannot contain a URL with a
    path or a query.  An operator-issued envelope that pins an exact deep URL
    therefore names a target the selector cannot enumerate: before the repair
    every enumerated candidate fell outside the envelope and selection
    returned ``None`` while the exact authorized target sat unreachable.
    """

    def _setup(self, assets, envelope_targets):
        program = _program(assets=assets)
        discovery = discover_campaign_targets(program, _validator(program))
        envelope = _envelope(tuple(envelope_targets))
        return program, discovery, envelope

    def test_an_envelope_named_deep_target_is_selectable(self):
        # Scope declares the host; the envelope pins the exact deep URL.
        # Neither fact alone is sufficient: discovery cannot produce the URL,
        # and the envelope cannot authorize a host scope never matched.
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://help.example.test/latest?page=1&page=2"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        assert decision.selected is not None
        assert decision.selected.target_url == \
            "https://help.example.test/latest?page=1&page=2"
        assert decision.selected.hostname == "help.example.test"
        named = [r for r in decision.selected.reasons
                 if r.criterion == "envelope_named_exact_target"]
        assert named and named[0].satisfied

    def test_the_exact_target_is_carried_in_the_persisted_record(self):
        # The selection record is what readiness gate TARGET_SCOPE_VALID reads
        # back; the scope-match proof must survive the round trip.
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://help.example.test/latest?page=1&page=2"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        payload = decision.to_dict()
        assert payload["selected"]["authorization_result"] == "authorized"
        assert payload["selected"]["target_url"] == \
            "https://help.example.test/latest?page=1&page=2"

    def test_an_envelope_target_whose_host_is_not_scope_proven_is_refused(
            self):
        # Fail-closed: the envelope names a host scope never matched, so no
        # candidate is admitted and nothing is invented.
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://unproven.example.test/latest?page=1&page=2"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        assert decision.selected is None
        assert not any("unproven.example.test" in c.target_url
                       for c in decision.candidates)

    def test_a_mixed_envelope_admits_only_the_scope_proven_target(self):
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://unproven.example.test/x",
             "https://help.example.test/latest?page=1&page=2"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        assert decision.selected is not None
        assert decision.selected.target_url == \
            "https://help.example.test/latest?page=1&page=2"
        assert not any("unproven.example.test" in c.target_url
                       for c in decision.candidates)

    def test_an_envelope_named_root_url_does_not_duplicate_the_discovered_one(
            self):
        # A target discovery already enumerated must not appear twice; the
        # envelope simply validates the existing candidate.
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://help.example.test/"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        urls = [c.target_url for c in decision.candidates]
        assert urls.count("https://help.example.test/") == 1
        assert decision.selected.target_url == "https://help.example.test/"

    def test_an_envelope_named_target_respects_prior_completions(self):
        # Replay stays one-shot: an already-executed exact target must not be
        # re-selected, even though the envelope still names it.
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://help.example.test/latest?page=1&page=2"])
        done = ("https://help.example.test/latest?page=1&page=2",)
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP,
                                          prior_completions=done,
                                          current_epoch=NOW + 1)
        assert decision.selected is None

    def test_an_envelope_named_target_respects_prior_refusals(self):
        _, discovery, envelope = self._setup(
            [_asset("help.example.test")],
            ["https://help.example.test/latest?page=1&page=2"])
        refused = ("https://help.example.test/latest?page=1&page=2",)
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP,
                                          prior_refusals=refused,
                                          current_epoch=NOW + 1)
        assert decision.selected is None

    def test_envelope_named_and_discovered_candidates_share_one_ranking(self):
        # Merged candidates are re-ranked deterministically by score then URL,
        # with no duplicate ranks and no gaps.
        _, discovery, envelope = self._setup(
            [_asset("a.test"), _asset("help.example.test")],
            ["https://help.example.test/latest?page=1&page=2"])
        decision = select_campaign_target(envelope, discovery,
                                          _summary("264", urls=("https://a.test/x",)),
                                          capability_id=CAP, current_epoch=NOW + 1)
        ranks = sorted(c.rank for c in decision.candidates)
        assert ranks == list(range(1, len(decision.candidates) + 1))
        assert len({c.target_url for c in decision.candidates}) == \
            len(decision.candidates)
        assert decision.selected.target_url == \
            "https://help.example.test/latest?page=1&page=2"

    def test_the_selector_cannot_widen_an_envelope_to_an_unnamed_target(self):
        # A discovered host the envelope does not name is still rejected; the
        # deep-target adapter never grants envelope authority by host.
        _, discovery, envelope = self._setup(
            [_asset("a.test"), _asset("b.test")],
            ["https://b.test/deep?p=1"])
        decision = select_campaign_target(envelope, discovery, _summary("264"),
                                          capability_id=CAP, current_epoch=NOW + 1)
        assert decision.selected.target_url == "https://b.test/deep?p=1"
        rejected = {r.target_url: r for r in decision.rejected}
        assert "https://a.test/" in rejected
        boundary = [r for r in rejected["https://a.test/"].reasons
                    if r.criterion == "envelope_boundary"]
        assert boundary and not boundary[0].satisfied
