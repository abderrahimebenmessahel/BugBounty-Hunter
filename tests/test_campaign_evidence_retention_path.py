"""Focused offline tests for the campaign evidence-retention/admission path.

These exist to prove one specific thing: after an authorized live execution
has consumed budget and the Phase 31 chain has run its trusted retention
stage, the campaign session can -- and must -- end up carrying a reference to
the retained observation, while a request that produced no trusted evidence
can never be made to look as though it did.

The history that motivates this file is concrete: campaign
``camp-b55a9dacd5395e13`` reached ``requests_consumed = 2`` with
``evidence = []``.  The budget was debited and persisted, the retention stage
produced a ``RetentionOutcome``, and nothing on the campaign accepted it --
``CampaignSession.evidence`` had no writer, so every campaign in the project
carried an empty evidence tuple.  This file tests the writer, and the
separation between request execution, trusted evidence, and any later
semantic or vulnerability claim.

Everything here is offline.  A socket guard proves no test needs the network;
the retained record is built and persisted by the same store classes the
production path uses, but no request is ever issued.
"""

from __future__ import annotations

import hashlib
import json
import socket
from pathlib import Path

import pytest

from models.program import Program
from models.scope import AssetType, Scope, ScopeAsset
from scope_validator import ScopeValidator

from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, envelope_issuance_authority,
    issue_campaign_authorization_envelope)
from agent.campaign_lifecycle import (
    EVIDENCE_REFERENCE_SCHEMA, FIRST_CAMPAIGN_CAPABILITY, FIRST_CAMPAIGN_OBJECTIVE,
    EvidenceRetentionError)
from agent.campaign_manager import (
    CampaignManager, CampaignState, compute_readiness, derive_state)
from agent.live_evidence_retention import (
    RETENTION_SCHEMA_VERSION, RetentionOutcome, RetentionStatus)
from agent.observed_links import (
    ObservedLinkObservation, ObservedLinkSet, ObservedLinkStore)

CAP = FIRST_CAMPAIGN_CAPABILITY
OBJECTIVE = FIRST_CAMPAIGN_OBJECTIVE
NOW = 1_000_000_000
LATER = 2_000_000_000

TARGET = "https://about.gitlab.com/"
TARGET_HOST = "about.gitlab.com"
MISSION = "mission-gitlab-0001"
AUTHZ = "lauth-gitlab-0001"
SOURCE_RESULT_ID = "res-gitlab-latest-page1"
SOURCE_RESULT_DIGEST = hashlib.sha256(
    SOURCE_RESULT_ID.encode("utf-8")).hexdigest()
SOURCE_URL_DIGEST = hashlib.sha256(TARGET.encode("utf-8")).hexdigest()

_NETWORK_CALLS = []
_REAL_SOCKET = socket.socket


class _SocketGuard:
    """Replace socket.socket so any network attempt is recorded and raises."""

    def __enter__(self):
        _NETWORK_CALLS.clear()
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = _REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        _NETWORK_CALLS.append((args, kwargs))
        raise RuntimeError("network is blocked by the test socket guard")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield
    assert not _NETWORK_CALLS, \
        "an evidence-retention test issued a network call: %r" % (
            _NETWORK_CALLS[:1],)


# ---------------------------------------------------------------------------
# Fixtures: a real authorized campaign plus a genuinely persisted record
# ---------------------------------------------------------------------------


def _program(program_id="264", assets=(TARGET_HOST,)):
    scope = Scope(
        program_id=program_id,
        in_scope=tuple(ScopeAsset(a, AssetType.URL) for a in assets),
        out_of_scope=(), allowed_types=set(), restrictions=(),
        testing_limitations=(), notes="", source="test",
        last_validated="", semantics_version=1)
    return Program(program_id=program_id, name="test", platform=None,
                   status=None, reward=None, url="https://example.test",
                   last_reviewed="", notes="", scope=scope, restrictions=())


def _program_payload(program):
    return {
        "program_id": program.program_id, "name": program.name,
        "platform": None, "status": None, "reward": None,
        "url": program.url, "last_reviewed": "", "notes": "",
        "scope": program.scope.to_dict(), "restrictions": [],
    }


class _Harness:
    """One offline campaign with its own stores and a persisted record."""

    def __init__(self, tmp_path, program_id="264"):
        self.tmp = tmp_path
        self.program = _program(program_id)
        programs_dir = tmp_path / "programs"
        programs_dir.mkdir(exist_ok=True)
        (programs_dir / (self.program.program_id + ".json")).write_text(
            json.dumps(_program_payload(self.program)), encoding="utf-8")
        self.links_dir = tmp_path / "links"
        self.registry = tmp_path / "campaign_manager"
        self.registry.mkdir(exist_ok=True)
        self.manager = CampaignManager(
            programs_dir=str(programs_dir),
            observed_links_dir=str(self.links_dir),
            campaigns_dir=str(tmp_path / "campaigns"),
            registry_dir=str(self.registry),
            scope_validator=ScopeValidator(),
            current_epoch=lambda: NOW)
        self.record = self.manager.create_campaign(
            program_id=self.program.program_id, capability_id=CAP,
            objective=OBJECTIVE, snapshot_id="")
        self.manager.start_campaign(self.record.campaign_id)
        self.manager.discover_targets(self.record.campaign_id)
        self.session = self.manager._coordinator.resume_campaign(
            self.record.campaign_id)
        self.scope_fingerprint = self.session.scope_fingerprint

    def receive_envelope(self, targets=(TARGET,), max_total=2):
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id=self.program.program_id,
            scope_fingerprint=self.scope_fingerprint, snapshot_id="",
            authorized_targets=tuple(targets), allowed_capabilities=(CAP,),
            max_total_requests=max_total, per_operation_max_requests=1,
            expiration_epoch=LATER, issued_epoch=NOW,
            safety_policy=("no_scope_expansion",))
        self.manager.receive_envelope(self.record.campaign_id, envelope,
                                      approval_reference="appr-001")
        return envelope

    def select(self):
        self.manager.select_target(self.record.campaign_id)

    def store(self):
        return ObservedLinkStore(str(self.links_dir))

    def persist_record(self, observed_urls, source_result_id=SOURCE_RESULT_ID,
                       source_result_digest=SOURCE_RESULT_DIGEST,
                       mission_id=MISSION, authorization_id=AUTHZ):
        """Persist a genuine ObservedLinkSet the same way the producer does."""
        observations = tuple(
            ObservedLinkObservation(
                observed_url=url,
                link_kind="html_href",
                program_id=self.program.program_id,
                scope_fingerprint=self.scope_fingerprint,
                source_result_id=source_result_id,
                source_result_digest=source_result_digest,
                source_url_digest=SOURCE_URL_DIGEST,
                controlled_request_id="req-gitlab-0001",
                bounded_plan_id="plan-gitlab-0001",
                mission_id=mission_id,
                authorization_id=authorization_id,
                observation_index=index)
            for index, url in enumerate(observed_urls))
        link_set = ObservedLinkSet(
            program_id=self.program.program_id,
            scope_fingerprint=self.scope_fingerprint,
            source_result_id=source_result_id,
            source_result_digest=source_result_digest,
            source_url_digest=SOURCE_URL_DIGEST,
            controlled_request_id="req-gitlab-0001",
            bounded_plan_id="plan-gitlab-0001",
            mission_id=mission_id,
            authorization_id=authorization_id,
            source_url_canonical=TARGET,
            observations=observations)
        path = self.store().save(link_set)
        return link_set, path

    def outcome(self, *, status=RetentionStatus.RETAINED,
                observed_urls=None, program_id=None,
                scope_fingerprint=None, persisted_path=None,
                observation_count=None, source_result_digest=SOURCE_RESULT_DIGEST,
                source_result_id=SOURCE_RESULT_ID,
                authorization_id=AUTHZ):
        """Build a RetentionOutcome whose identity fields match the record."""
        urls = observed_urls if observed_urls is not None else [
            "https://about.gitlab.com/docs/", TARGET]
        link_set, path = self.persist_record(
            urls, source_result_id=source_result_id,
            source_result_digest=source_result_digest)
        return RetentionOutcome(
            schema_version=RETENTION_SCHEMA_VERSION,
            status=status,
            rationale="bounded carrier consumed in-process" if status
            is RetentionStatus.RETAINED else "not retained",
            program_id=program_id or self.program.program_id,
            mission_id=MISSION,
            authorization_id=authorization_id,
            source_result_id=link_set.source_result_id,
            source_result_digest=source_result_digest,
            scope_fingerprint=scope_fingerprint or self.scope_fingerprint,
            observation_count=observation_count
            if observation_count is not None else len(link_set.observations),
            persisted_path=persisted_path if persisted_path is not None else path)


@pytest.fixture
def harness(tmp_path):
    h = _Harness(tmp_path)
    h.receive_envelope()
    h.select()
    return h


# ---------------------------------------------------------------------------
# (a) + (b): a retained outcome is recorded on the session
# ---------------------------------------------------------------------------


def test_a_retained_outcome_produces_an_evidence_reference(harness):
    """A successful retention lands as a reference on the session."""
    outcome = harness.outcome()
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, outcome)
    assert len(updated.evidence) == 1
    reference = updated.evidence[0]
    assert reference["schema_version"] == EVIDENCE_REFERENCE_SCHEMA
    assert reference["reference_kind"] == "retained_observed_link_set"
    assert reference["status"] == "retained"
    assert reference["source_result_id"] == SOURCE_RESULT_ID
    assert reference["source_result_digest"] == SOURCE_RESULT_DIGEST
    assert reference["program_id"] == harness.program.program_id
    assert reference["scope_fingerprint"] == harness.scope_fingerprint
    # The reference points at a record that really is on disk.
    assert Path(reference["persisted_path"]).is_file()


def test_b_the_session_and_the_ledger_both_record_it(harness):
    outcome = harness.outcome()
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, outcome)
    # The session persisted to disk carries the reference.
    reloaded = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert reloaded.evidence == updated.evidence
    # The ledger has an evidence_retained event naming the source result.
    events = harness.manager._ledger(harness.record.campaign_id).replay()
    retained = [e for e in events if e.kind == "evidence_retained"]
    assert len(retained) == 1
    assert retained[0].detail["source_result_id"] == SOURCE_RESULT_ID
    # A fresh process replaying the session sees the same evidence.
    fresh = CampaignManager(
        programs_dir=str(harness.tmp / "programs"),
        observed_links_dir=str(harness.links_dir),
        campaigns_dir=str(harness.tmp / "campaigns"),
        registry_dir=str(harness.registry),
        scope_validator=ScopeValidator(),
        current_epoch=lambda: NOW)
    session = fresh._coordinator.resume_campaign(harness.record.campaign_id)
    assert len(session.evidence) == 1


def test_b2_the_full_execution_chain_records_the_reference(harness):
    """The whole path: execute() debits budget through the Phase 31 route,
    the runner's retention stage produces the outcome, and the session ends
    up carrying the reference.  No request is issued (socket guard active)."""
    from agent.live_authorization import CredentialPolicy, LiveAuthorization
    from agent.live_validation import LiveValidationRunner

    auth = LiveAuthorization(
        auth_id="lauth-gitlab-retention-0001",
        program_id=harness.program.program_id,
        test_case_id="tc-evidence-retention-path",
        capability=CAP,
        hostname="about.gitlab.com",
        scheme="https",
        ports=frozenset({443}),
        allowed_paths=("/",),
        permitted_methods=frozenset({"GET"}),
        max_requests=1,
        redirect_policy=__import__(
            "agent.live_authorization", fromlist=["RedirectPolicy"]
        ).RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE,
        human_approval_recorded=True,
        authorization_reference="USER-TEST-AUTH-001",
        expiration_epoch=LATER,
        credential_reference=None)
    # A genuine Phase 31 runner whose run() cannot reach the network; the
    # instance attribute shadows the class method so gate 15 still sees the
    # exact frozen type.
    runner = LiveValidationRunner(auth)
    runner.run = lambda *a, **kw: ("completed", None, None)

    outcome = harness.manager.execute(
        harness.record.campaign_id, target_url=TARGET, method="GET",
        request_count=1, live_runner=runner)
    assert outcome["executed"] is False
    assert outcome["authorized_for_phase31"] is True
    assert outcome["requests_consumed"] == 1

    # The execution debited budget and recorded no evidence; the outstanding
    # retention is what the state machine now reports.
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert session.requests_consumed == 1
    assert session.evidence == ()
    record = harness.manager._require_record(harness.record.campaign_id)
    state = derive_state(record, session, current_epoch=NOW)
    assert state.state is CampaignState.EXECUTING

    # The caller's retention stage runs, hands the outcome in, and the
    # session records it.
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, harness.outcome())
    assert len(updated.evidence) == 1
    assert updated.requests_consumed == 1


# ---------------------------------------------------------------------------
# (c): requests_consumed and evidence are separate concepts
# ---------------------------------------------------------------------------


def test_c_consumed_budget_and_evidence_are_independent(harness):
    """Consuming budget writes evidence nowhere; recording evidence moves
    no budget.  The two facts are persisted separately and read separately."""
    outcome = harness.outcome()

    # Recording evidence does not touch requests_consumed or the envelope.
    before = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, outcome)
    assert updated.requests_consumed == before.requests_consumed == 0
    assert updated.max_total_requests == before.max_total_requests
    assert dict(updated.envelope) == dict(before.envelope)
    assert updated.evidence != before.evidence

    # Simulate the budget side the way the execution path does, then record a
    # second reference: the two counts must move independently.
    coordinator = harness.manager._coordinator
    coordinator.resume_campaign(harness.record.campaign_id)
    advanced = CampaignAuthorizationEnvelope.from_dict(
        updated.envelope).with_consumed(1)
    coordinator.receive_envelope(advanced)
    coordinator._persist(
        coordinator._session, envelope=advanced.to_dict(),
        requests_consumed=advanced.requests_consumed)
    session = coordinator.resume_campaign(harness.record.campaign_id)
    assert session.requests_consumed == 1
    assert len(session.evidence) == 1

    outcome2 = harness.outcome(
        observed_urls=["https://about.gitlab.com/blog/"],
        source_result_id="res-gitlab-latest-page2",
        source_result_digest=hashlib.sha256(
            b"res-gitlab-latest-page2").hexdigest())
    updated2 = harness.manager.record_retained_evidence(
        harness.record.campaign_id, outcome2)
    assert updated2.requests_consumed == 1           # budget untouched
    assert len(updated2.evidence) == 2               # evidence grew
    assert updated2.evidence[0]["source_result_id"] == SOURCE_RESULT_ID
    assert updated2.evidence[1]["source_result_id"] == "res-gitlab-latest-page2"


def test_c2_the_state_machine_keeps_them_apart(harness):
    """derive_state reports an executed-but-unretained campaign as EXECUTING,
    not as evidence retained, and only EVIDENCE_RETAINED once recorded."""
    record = harness.manager._require_record(harness.record.campaign_id)
    coordinator = harness.manager._coordinator

    coordinator.resume_campaign(harness.record.campaign_id)
    envelope = CampaignAuthorizationEnvelope.from_dict(
        coordinator._session.envelope).with_consumed(2)
    coordinator.receive_envelope(envelope)
    coordinator._persist(coordinator._session, envelope=envelope.to_dict(),
                         requests_consumed=2)
    session = coordinator.resume_campaign(harness.record.campaign_id)

    state = derive_state(record, session, current_epoch=NOW)
    # Before retention: the outstanding evidence outranks the exhausted
    # budget -- the historical defect reported budget_exhausted here and
    # recommended closing the campaign while its evidence was unretained.
    assert state.state is CampaignState.EXECUTING
    assert "evidence not yet retained" in " ".join(state.evidence)
    assert "2 request(s) executed" in " ".join(state.evidence)
    assert "retain the evidence and reassess" in state.next_actions

    harness.manager.record_retained_evidence(harness.record.campaign_id,
                                             harness.outcome())
    session = coordinator.resume_campaign(harness.record.campaign_id)
    state = derive_state(record, session, current_epoch=NOW)
    # After retention the budget is honestly exhausted, but the derived state
    # now reports what was obtained rather than hiding it.
    assert state.state is CampaignState.BUDGET_EXHAUSTED
    assert "1 evidence reference(s) retained" in " ".join(state.evidence)
    assert state.blocker == "budget_exhausted"


def test_c3_readiness_counts_evidence_not_requests(harness):
    """TARGET_EVIDENCE_AVAILABLE counts retained references, and a campaign
    that consumed budget without retaining any still fails it."""
    record = harness.manager._require_record(harness.record.campaign_id)
    coordinator = harness.manager._coordinator
    coordinator.resume_campaign(harness.record.campaign_id)
    envelope = CampaignAuthorizationEnvelope.from_dict(
        coordinator._session.envelope).with_consumed(1)
    coordinator.receive_envelope(envelope)
    coordinator._persist(coordinator._session, envelope=envelope.to_dict(),
                         requests_consumed=1)
    session = coordinator.resume_campaign(harness.record.campaign_id)
    checks = dict((c.name, c) for c in
                  compute_readiness(record, session, current_epoch=NOW))
    assert checks["TARGET_EVIDENCE_AVAILABLE"].result == "FAIL"

    harness.manager.record_retained_evidence(harness.record.campaign_id,
                                             harness.outcome())
    session = coordinator.resume_campaign(harness.record.campaign_id)
    checks = dict((c.name, c) for c in
                  compute_readiness(record, session, current_epoch=NOW))
    assert checks["TARGET_EVIDENCE_AVAILABLE"].result == "PASS"


# ---------------------------------------------------------------------------
# (d) + (e): fail-closed; nothing is fabricated from a consumed request
# ---------------------------------------------------------------------------


def test_d_a_non_retained_outcome_is_refused(harness):
    """A request that produced no trusted evidence cannot be recorded."""
    for status in (RetentionStatus.NOT_APPLICABLE, RetentionStatus.FAILED):
        outcome = harness.outcome(status=status)
        with pytest.raises(EvidenceRetentionError) as exc:
            harness.manager.record_retained_evidence(
                harness.record.campaign_id, outcome)
        assert "not trusted evidence" in str(exc.value)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert session.evidence == ()


def test_d2_a_missing_persisted_record_is_refused(harness):
    """The reference must name a record that actually exists."""
    outcome = harness.outcome()
    Path(outcome.persisted_path).unlink()
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, outcome)
    assert "no persisted observed-link set" in str(exc.value)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert session.evidence == ()


def test_d3_a_count_that_does_not_match_the_record_is_refused(harness):
    outcome = harness.outcome(observation_count=99)
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, outcome)
    assert "does not match" in str(exc.value)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert session.evidence == ()


def test_d4_cross_program_and_cross_scope_outcomes_are_refused(harness, tmp_path):
    other = _Harness(tmp_path, program_id="999")
    other.receive_envelope()
    other.select()
    # Same campaign id shape, different program: the reference must be refused.
    cross_program = harness.outcome(program_id=other.program.program_id)
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, cross_program)
    assert "does not belong to campaign" in str(exc.value)

    cross_scope = harness.outcome(scope_fingerprint="0" * 64)
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, cross_scope)
    assert "scope does not match" in str(exc.value)


def test_d5_a_path_outside_the_store_is_refused(harness, tmp_path):
    """The persisted path must be the store's own location for that record."""
    outcome = harness.outcome(persisted_path=str(tmp_path / "elsewhere.json"))
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, outcome)
    assert "not this campaign's store location" in str(exc.value)


def test_d6_an_outcome_whose_store_belongs_to_another_campaign_is_refused(harness):
    """A record persisted under a foreign program/scope is not admissible,
    even when the outcome's own fields claim this campaign."""
    foreign = _Harness(harness.tmp, program_id="999")
    link_set, path = foreign.persist_record(
        ["https://about.gitlab.com/foreign/"],
        source_result_id=SOURCE_RESULT_ID,
        source_result_digest=SOURCE_RESULT_DIGEST)
    outcome = RetentionOutcome(
        schema_version=RETENTION_SCHEMA_VERSION,
        status=RetentionStatus.RETAINED,
        rationale="claimed",
        program_id=harness.program.program_id,
        mission_id=MISSION,
        authorization_id=AUTHZ,
        source_result_id=SOURCE_RESULT_ID,
        source_result_digest=SOURCE_RESULT_DIGEST,
        scope_fingerprint=harness.scope_fingerprint,
        observation_count=len(link_set.observations),
        persisted_path=path)
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, outcome)
    assert "does not belong to campaign" in str(exc.value)


def test_d7_recording_twice_is_refused_and_inflates_nothing(harness):
    outcome = harness.outcome()
    harness.manager.record_retained_evidence(harness.record.campaign_id, outcome)
    with pytest.raises(EvidenceRetentionError) as exc:
        harness.manager.record_retained_evidence(
            harness.record.campaign_id, outcome)
    assert "already recorded" in str(exc.value)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert len(session.evidence) == 1


def test_d8_a_malformed_outcome_is_refused(harness):
    for bad in (None, {"status": "retained"}, object()):
        with pytest.raises(EvidenceRetentionError):
            harness.manager.record_retained_evidence(
                harness.record.campaign_id, bad)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    assert session.evidence == ()


def test_e_a_consumed_request_alone_produces_no_evidence(harness):
    """The historical defect: budget consumed, evidence empty.  Nothing in the
    campaign turns a consumed request into evidence; only record_retained_
    evidence writes the tuple, and only for a retained outcome."""
    coordinator = harness.manager._coordinator
    coordinator.resume_campaign(harness.record.campaign_id)
    envelope = CampaignAuthorizationEnvelope.from_dict(
        coordinator._session.envelope).with_consumed(1)
    coordinator.receive_envelope(envelope)
    coordinator._persist(coordinator._session, envelope=envelope.to_dict(),
                         requests_consumed=1)
    session = coordinator.resume_campaign(harness.record.campaign_id)
    assert session.requests_consumed == 1
    assert session.evidence == ()
    # derive_state says exactly what the operator should do next.
    record = harness.manager._require_record(harness.record.campaign_id)
    state = derive_state(record, session, current_epoch=NOW)
    assert state.state is CampaignState.EXECUTING
    assert "retain the evidence and reassess" in state.next_actions


def test_e2_nothing_promotes_an_observation_to_a_finding(harness):
    """An evidence reference is an observation, never a vulnerability claim."""
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, harness.outcome())
    reference = dict(updated.evidence[0])
    for forbidden in ("vulnerability", "confirmed", "severity", "cvss",
                      "finding_class", "verdict"):
        assert forbidden not in reference, \
            "an evidence reference must not carry %r" % forbidden
    assert reference["reference_kind"] == "retained_observed_link_set"


# ---------------------------------------------------------------------------
# (f): authorization and budget semantics are unchanged
# ---------------------------------------------------------------------------


def test_f_retention_requires_an_envelope_bound_campaign(harness):
    """retain_evidence is a LEVEL 4 action; without a received envelope the
    autonomy level is lower and the call is refused."""
    bare = _Harness(harness.tmp, program_id="555")
    outcome = bare.outcome()
    with pytest.raises(Exception) as exc:
        bare.manager.record_retained_evidence(bare.record.campaign_id, outcome)
    assert "retain_evidence" in str(exc.value) or "permitted" in str(exc.value)


def test_f2_budget_and_envelope_material_are_untouched(harness):
    """The before/after guard in the manager proves the repair moved neither."""
    outcome = harness.outcome()
    harness.manager.record_retained_evidence(harness.record.campaign_id, outcome)
    envelope = CampaignAuthorizationEnvelope.from_dict(
        harness.manager._coordinator.resume_campaign(
            harness.record.campaign_id).envelope)
    assert envelope.requests_consumed == 0
    assert envelope.max_total_requests == 2
    assert envelope.authorized_targets == (TARGET,)
    # Receiving a re-issued envelope with a bigger budget is still refused by
    # the unchanged tamper check.
    bigger = issue_campaign_authorization_envelope(
        authority=envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator"),
        program_id=harness.program.program_id,
        scope_fingerprint=harness.scope_fingerprint, snapshot_id="",
        authorized_targets=(TARGET,), allowed_capabilities=(CAP,),
        max_total_requests=3, per_operation_max_requests=1,
        expiration_epoch=LATER, issued_epoch=NOW,
        safety_policy=("no_scope_expansion",))
    assert bigger.envelope_id == envelope.envelope_id  # id ignores budget
    assert bigger.max_total_requests == 3
    with pytest.raises(Exception):
        harness.manager.receive_envelope(harness.record.campaign_id, bigger,
                                         approval_reference="appr-001")


# ---------------------------------------------------------------------------
# (g): no real network request is required
# ---------------------------------------------------------------------------


def test_g0_selection_advances_to_the_second_authorized_target(tmp_path):
    """An envelope naming the differential pair must be able to reach BOTH
    targets.  Without prior_completions the deterministic ranker re-selects
    the first target forever and the second authorized target is unreachable
    -- the reason the historical campaign executed ?page=1 twice."""
    second = "https://about.gitlab.com/other/"

    def two_target_harness(program_id):
        h = _Harness(tmp_path, program_id=program_id)
        authority = envelope_issuance_authority(
            authorization_reference="USER-TEST-AUTH-001",
            approval_binding="appr-001", issued_by="operator")
        envelope = issue_campaign_authorization_envelope(
            authority=authority, program_id=h.program.program_id,
            scope_fingerprint=h.scope_fingerprint, snapshot_id="",
            authorized_targets=(TARGET, second), allowed_capabilities=(CAP,),
            max_total_requests=2, per_operation_max_requests=1,
            expiration_epoch=LATER, issued_epoch=NOW,
            safety_policy=("no_scope_expansion",))
        h.manager.receive_envelope(h.record.campaign_id, envelope,
                                   approval_reference="appr-001")
        return h

    # A campaign with no executions selects the first target.
    fresh = two_target_harness("777")
    assert fresh.manager.select_target(fresh.record.campaign_id).selected.target_url \
        == TARGET

    # After the first target is executed, selection advances to the second.
    spent = two_target_harness("778")
    assert spent.manager.select_target(spent.record.campaign_id).selected.target_url \
        == TARGET
    spent.manager._ledger(spent.record.campaign_id).append(
        kind="executing", recorded_epoch=NOW,
        detail={"target_url": TARGET, "method": "GET", "request_count": 1})
    nxt = spent.manager.select_target(spent.record.campaign_id)
    assert nxt.selected is not None
    assert nxt.selected.target_url == second, \
        "selection must advance past the already-executed target"


def test_g_the_repaired_path_needs_no_network(harness):
    """The autouse socket guard would have raised on any request; reaching
    the assertion proves the whole retain-and-record path is offline."""
    updated = harness.manager.record_retained_evidence(
        harness.record.campaign_id, harness.outcome())
    assert len(updated.evidence) == 1
    # Deriving state, readiness and the ledger replay are offline too.
    record = harness.manager._require_record(harness.record.campaign_id)
    session = harness.manager._coordinator.resume_campaign(
        harness.record.campaign_id)
    derive_state(record, session, current_epoch=NOW)
    compute_readiness(record, session, current_epoch=NOW)
    harness.manager._ledger(harness.record.campaign_id).replay()
    assert _NETWORK_CALLS == []
