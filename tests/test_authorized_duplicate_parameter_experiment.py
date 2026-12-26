"""FIRST AUTHORIZED DUPLICATE-PARAMETER REPRESENTATION EXPERIMENT.

Master task (2026-09-20): one bounded experiment to establish whether
help.nextcloud.com exhibits observable behavior when the same query key
occurs twice in one request representation.

The operator approved the experiment but did NOT delegate authorization
issuance.  These tests pin the consequences:

* the exact request representation (key ``page``, values ``1`` and ``2``) is
  fixed before execution and carried by the approval packet;
* the operator's approval reference binds into the campaign record but is not
  an authorization -- no ``bbh-live-auth-v1`` is ever created by the chain;
* with no independent authorization for program 13291 the sixteen gates
  refuse with zero requests and name the missing authority;
* a persisted authorization for a *different* program authorizes nothing
  here (cross-program isolation at the authorization boundary);
* the refusal is deterministic across a fresh process and never escalates
  into a second request;
* the duplicate-parameter semantic producer anchors at exactly one parameter,
  so a ``page`` semantic can never be read as one about ``session``.

Every test runs under a socket guard: a refused experiment issues no request.

Subject-anchored correlation refusal (spec section 12) is pinned by
``tests/test_semantic_correlation_anchor.py``; this module does not duplicate
it, and that suite is part of this experiment's focused run.
"""

from __future__ import annotations

import json
import re
import socket
from pathlib import Path
from typing import Any, Mapping

import pytest

from agent.authorized_operation_capabilities import CAPABILITY_INDEX
from agent.campaign_manager import CampaignManager
from scope_validator import ScopeValidator

REPO = Path(__file__).resolve().parents[1]
PROGRAM_ID = "13291"
CAPABILITY_ID = "controlled_duplicate_parameter_observation"
TARGET_URL = "https://help.nextcloud.com/latest?page=1&page=2"
APPROVAL_REFERENCE = ("USER-2026-09-20-OPERATOR-APPROVAL-"
                      "DUPLICATE-PARAMETER-PAGE-001")
REAL_SOCKET = socket.socket

# Credential material patterns.  Narrow on purpose: the word "token" appears
# in an honest gate reason ("replay token verifies"), which is not a secret.
_CREDENTIAL_PATTERNS = [
    re.compile(r"(?i)bearer\s+[a-z0-9_\-\.]{8,}"),
    re.compile(r"(?i)api[_-]?key\s*[:=]\s*\S{4,}"),
    re.compile(r"(?i)password\s*[:=]\s*\S{4,}"),
    re.compile(r"(?i)client[_-]?secret\s*[:=]\s*\S{4,}"),
    re.compile(r"(?i)authorization:\s*(bearer|basic)\s"),
]


class _SocketGuard:
    def __enter__(self):
        socket.socket = self._blocked
        return self

    def __exit__(self, *exc):
        socket.socket = REAL_SOCKET
        return False

    def _blocked(self, *args, **kwargs):
        raise AssertionError(
            "the experiment must not open a socket while unauthorized")


@pytest.fixture(autouse=True)
def _no_network():
    with _SocketGuard():
        yield


@pytest.fixture
def data_dir(tmp_path) -> Path:
    """A data directory holding the real ingested nextcloud program record.

    The program record is copied verbatim from the persisted ingestion so the
    deterministic selection and scope fingerprint operate on authoritative
    scope, not a synthetic stand-in.
    """
    data = tmp_path / "data"
    for name in ("programs", "campaign", "campaigns", "campaign_manager"):
        (data / name).mkdir(parents=True, exist_ok=True)
    source = REPO / "data" / "programs" / (PROGRAM_ID + ".json")
    assert source.is_file(), "the ingested nextcloud program record is missing"
    (data / "programs" / source.name).write_text(
        source.read_text(encoding="utf-8"), encoding="utf-8")
    return data


def _manager(data_dir: Path) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(data_dir / "programs"),
        observed_links_dir=str(data_dir / "campaign" / "observed_links"),
        campaigns_dir=str(data_dir / "campaigns"),
        registry_dir=str(data_dir / "campaign_manager"),
        scope_validator=ScopeValidator())


def _refused_campaign(data_dir: Path) -> Mapping[str, Any]:
    """Run the full deterministic chain and return the refusal outcome.

    ``select_target`` is what elevates the campaign to APPROVAL_READY: without
    an envelope it persists an honest empty selection, which is still a
    concrete selection the engine may prepare requests for.  Deciding those
    requests remains a human act.
    """
    manager = _manager(data_dir)
    record = manager.create_campaign(program_id=PROGRAM_ID,
                                     capability_id=CAPABILITY_ID)
    cid = record.campaign_id
    manager.start_campaign(cid)
    manager.select_target(cid, target_url=TARGET_URL)
    manager.request_approval(cid, target_url=TARGET_URL)
    manager.record_approval_reference(cid, APPROVAL_REFERENCE)
    manager.request_authorization(cid, anchored_pattern="duplicate_parameter",
                                  target_url=TARGET_URL)
    outcome = manager.execute(cid, target_url=TARGET_URL, method="GET",
                              request_count=1, live_runner=None)
    refreshed = manager.inspect_campaign(cid)["record"]
    return {"manager": manager, "campaign_id": cid, "record": refreshed,
            "outcome": outcome}


# -- 1. the exact representation --------------------------------------

def test_the_exact_request_representation_is_fixed_before_execution():
    from urllib.parse import urlparse, parse_qsl
    assert TARGET_URL == "https://help.nextcloud.com/latest?page=1&page=2"
    query = urlparse(TARGET_URL).query
    pairs = parse_qsl(query, keep_blank_values=True)
    assert [k for k, _ in pairs] == ["page", "page"], "one key, twice"
    assert [v for _, v in pairs] == ["1", "2"], "values not varied"
    assert query == "page=1&page=2"


def test_the_capability_contract_is_the_duplicate_observation():
    cap = CAPABILITY_INDEX[CAPABILITY_ID]
    assert cap.establishes == ("duplicate_parameter_semantics",)
    assert cap.max_requests == 1
    assert cap.methods == ("GET",)
    assert "duplicate_parameter" in cap.anchored_patterns
    assert cap.approval_requirements == (
        "operator approves the exact key and the exact duplicated values",
        "operator approves the 1-request budget",)
    assert cap.authorization_requirements == (
        "one authorization for the single duplicated request",
        "scope pinned to the single endpoint",)


# -- 2. approval binding ----------------------------------------------

def test_the_approval_packet_pins_the_exact_duplicate_and_budget(data_dir):
    manager = _manager(data_dir)
    cid = manager.create_campaign(program_id=PROGRAM_ID,
                                  capability_id=CAPABILITY_ID).campaign_id
    manager.start_campaign(cid)
    manager.select_target(cid, target_url=TARGET_URL)
    packet = manager.request_approval(cid, target_url=TARGET_URL)
    assert packet["program_id"] == PROGRAM_ID
    assert packet["capability_id"] == CAPABILITY_ID
    assert packet["target_url"] == TARGET_URL
    assert packet["methods"] == ["GET"]
    assert packet["max_requests"] == 1
    assert packet["credential_policy"] == "none"
    assert packet["approval_recorded"] is False
    assert packet["execution_authorized"] is False, \
        "preparing an approval packet records no decision"


def test_the_operator_approval_reference_binds_but_does_not_authorize(data_dir):
    run = _refused_campaign(data_dir)
    assert run["record"]["approval_reference"] == APPROVAL_REFERENCE
    assert run["outcome"]["executed"] is False
    assert run["outcome"]["requests_made"] == 0


# -- 3. independent authorization -------------------------------------

def test_no_independent_authorization_refuses_with_zero_requests(data_dir):
    run = _refused_campaign(data_dir)
    outcome = run["outcome"]
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    assert "failed" in outcome["stop_reason"]
    authority = outcome["missing_authority"]
    assert authority is not None
    assert authority["schema_version"] == "bbh-missing-authority-record-v1"
    assert authority["requests_made"] == 0
    assert authority["authorization_created"] is False
    assert authority["gate_name"] == "target_verified"
    assert authority["category"] == "identity"
    assert authority["campaign_id"] == run["campaign_id"]


def test_the_chain_creates_no_authorization_anywhere(data_dir):
    run = _refused_campaign(data_dir)
    cid = run["campaign_id"]
    # Nothing written anywhere in the data directory is a live authorization.
    for path in data_dir.rglob("*.json"):
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("schema_version") != "bbh-live-auth-v1", \
            "the engine must not issue an authorization"
    # The persisted campaign record binds the operator's approval reference,
    # which is a decision recorded out of band -- not an authorization.
    record = json.loads((data_dir / "campaign_manager" / cid /
                         "record.json").read_text(encoding="utf-8"))
    assert record["approval_reference"] == APPROVAL_REFERENCE
    assert not record.get("envelope_id"), "no envelope was issued"


def test_a_persisted_authorization_for_another_program_authorizes_nothing(
        data_dir):
    """Cross-program isolation at the authorization boundary.

    A valid, unexpired ``bbh-live-auth-v1`` for program 800 sits in the
    campaign directory.  It must not resolve a runner for program 13291, and
    the experiment still refuses with zero requests.
    """
    from agent.live_authorization import (
        CredentialPolicy, LiveAuthorization, RedirectPolicy,
        validate_live_authorization)
    auth = validate_live_authorization(
        program_id="800", capability="http_get_evidence",
        hostname="community.ui.com", allowed_paths=("/",),
        permitted_methods=frozenset({"GET"}), ports=frozenset({443}),
        max_requests=1, expiration_epoch=4102444800,  # far future, unexpired
        credential_policy=CredentialPolicy.NONE,
        redirect_policy=RedirectPolicy.REFUSE,
        authorization_reference="USER-OTHER-PROGRAM-800",
        human_approval_recorded=True,
        test_case_id="other-program-root")
    assert isinstance(auth, LiveAuthorization)
    assert auth.to_dict()["schema_version"] == "bbh-live-auth-v1"
    (data_dir / "campaign" / "live_authorization.json").write_text(
        json.dumps(auth.to_dict(), indent=2), encoding="utf-8")
    run = _refused_campaign(data_dir)
    assert run["outcome"]["executed"] is False
    assert run["outcome"]["requests_made"] == 0
    assert run["outcome"]["missing_authority"]["category"] == "identity"


# -- 4. determinism and no escalation ---------------------------------

def test_the_refusal_replays_identically_in_a_fresh_process(data_dir):
    first = _refused_campaign(data_dir)
    cid = first["campaign_id"]
    first_record_id = first["outcome"]["missing_authority"]["record_id"]
    # A second CampaignManager stands in for a fresh process: same data, no
    # shared in-memory state.  The campaign is RESUMED, never re-created -- a
    # second create is refused because the campaign fingerprint is immutable.
    replay = _manager(data_dir)
    replay.resume_campaign(cid)
    outcome = replay.execute(cid, target_url=TARGET_URL, method="GET",
                             request_count=1, live_runner=None)
    assert outcome["executed"] is False
    assert outcome["requests_made"] == 0
    assert outcome["missing_authority"]["record_id"] == first_record_id


def test_a_second_execute_does_not_escalate_or_send_a_request(data_dir):
    run = _refused_campaign(data_dir)
    manager, cid = run["manager"], run["campaign_id"]
    repeat = manager.execute(cid, target_url=TARGET_URL, method="GET",
                             request_count=1, live_runner=None)
    assert repeat["executed"] is False
    assert repeat["requests_made"] == 0
    assert "failed" in repeat["stop_reason"]


# -- 5. what the refusal does NOT establish ----------------------------

def test_no_duplicate_representation_can_be_proven_without_a_request(data_dir):
    """Section 9: the duplicate must be proven from retained evidence, not
    from the intended URL.  A refused experiment retains no such evidence."""
    run = _refused_campaign(data_dir)
    outcome = run["outcome"]
    assert outcome.get("evidence_result_id") is None
    assert not outcome.get("retained_request_representation")
    assert not outcome.get("authorized_for_phase31")
    # No evidence result was written for this campaign.
    for path in (data_dir / "campaign").rglob("*.json"):
        payload = json.loads(path.read_text(encoding="utf-8"))
        assert payload.get("result_id") is None, \
            "a refused experiment writes no evidence result"


def test_the_outcome_carries_no_credential_material(data_dir):
    run = _refused_campaign(data_dir)
    blob = json.dumps(run["outcome"], default=str)
    for pattern in _CREDENTIAL_PATTERNS:
        assert pattern.search(blob) is None


# -- 6. the semantic producer anchors at exactly one parameter ---------

def test_the_producer_names_exactly_one_parameter_and_no_other(tmp_path):
    """Section 11: the duplicate semantic's anchor identifies
    ``parameter=page`` and cannot be read as one about ``session``.

    Uses the synthetic path deliberately: this is an architecture check of the
    producer's subject binding, never real evidence.  The surface-level
    refusal (a page semantic not correlating a session parameter) is pinned by
    ``tests/test_semantic_correlation_anchor.py``.
    """
    from agent.trusted_semantic_producers import (
        DUPLICATE_CAPABILITY, DuplicateParameterBinding, SYNTHETIC_MARKER,
        derive_duplicate_parameter_semantics, parameter_anchor)
    from agent.trusted_capability_semantics import (
        SemanticType, TrustedSemanticSource)
    from agent.offline_research_presentation import ActiveContext
    from agent.passive_observation_inventory import build_passive_summary
    from agent.passive_evidence_requirements import build_passive_research_plan
    from tests.test_grand_integration import setup_program
    from tests.test_observed_link_research import PROGRAM, context, record, saved

    store, designation, snapshot = setup_program(tmp_path)
    target = "https://alpha.test/items?page"
    links = saved(tmp_path / "links", record(urls=(target,)))
    active = ActiveContext(designation, snapshot)
    summary = build_passive_summary(active_context=active,
                                    observed_link_store=links,
                                    sources=(context(),))
    endpoint_id = summary.to_dict()["inventory"][0]["endpoint_id"]
    scope, snapshot_id = snapshot.scope_fingerprint, snapshot.snapshot_id

    base_record = {
        "program_id": PROGRAM,
        "scope_fingerprint": scope[:16],
        "target_url": target,
        "method": "GET",
        "response_status": 200,
        "evidence_result_id": "anchor-result",
        "synthetic_marker": SYNTHETIC_MARKER,
    }

    def _pair(name, record_id):
        """One record and the binding that cites it, agreeing on every field."""
        record = dict(base_record, record_id=record_id)
        binding = DuplicateParameterBinding(
            program_id=PROGRAM, target_url=target, parameter_name=name,
            submitted_occurrences=2, bound_occurrence="last",
            record_id=record_id,
            evidence_result_id=base_record["evidence_result_id"],
            endpoint_id=endpoint_id, synthetic_marker=SYNTHETIC_MARKER)
        return record, binding

    page = derive_duplicate_parameter_semantics(
        *_pair("page", "external-evidence-anchor0000000000000a"),
        scope, snapshot_id)
    session = derive_duplicate_parameter_semantics(
        *_pair("session", "external-evidence-anchor0000000000000b"),
        scope, snapshot_id)

    for art in (page, session):
        assert art.semantic_type is SemanticType.DUPLICATE_PARAMETER_SEMANTICS
        assert art.capability == DUPLICATE_CAPABILITY
        assert art.source is TrustedSemanticSource.TRUSTED_TEST_FIXTURE

    # Each artifact embeds the identity of exactly its own parameter.
    assert page.candidate_binding == "DuplicateParameterSemantics:" + \
        parameter_anchor(PROGRAM, endpoint_id, "page")
    assert session.candidate_binding == "DuplicateParameterSemantics:" + \
        parameter_anchor(PROGRAM, endpoint_id, "session")
    assert page.candidate_binding != session.candidate_binding
    assert "page" not in session.candidate_binding
