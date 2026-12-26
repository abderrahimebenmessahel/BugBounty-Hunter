"""PART 1 repair contract tests: the verbatim/canonical source-URL split.

These prove the smallest architectural repair of the producer/consumer
contradiction that blocked every query-bearing retained observation:

    producer   records sha256(VERBATIM request URL)
    consumer   required the URL to already equal its sanitized form

``_sanitize_url`` strips query VALUES, so no query-bearing URL could satisfy
both.  The repair keeps the verbatim digest as the provenance binding and adds
the safe canonical representation as a distinct, pinned field, so:

    verbatim URL      -- the exact approved target (provenance binding)
    canonical URL     -- the only form downstream persistence may record
    provenance digest -- sha256(verbatim), unchanged for every record

Requirements covered (PART 1 step 9 a-f):
  a. query-bearing URLs are accepted by the intended research boundary
  b. provenance remains cryptographically bound
  c. malformed or unsafe URLs still fail closed
  d. credential-bearing URLs remain rejected
  e. deterministic replay remains byte-stable
  f. historical evidence remains unchanged
"""

import hashlib
import json
from pathlib import Path

import pytest

from agent.dynamic_discovery import _sanitize_url
from agent.observed_link_consumer import (
    ObservedLinkConsumerError, validate_observed_link_set_for_consumer)
from agent.observed_link_research import (
    ObservedLinkResearchContext, _source_url_is_stably_representable)
from agent.observed_links import (
    ObservedLinkObservation, ObservedLinkSet, ObservedLinkStore,
    build_observed_link_set)
from models.scope import Scope, ScopeAsset
from scope_validator import ScopeValidator

PROGRAM = "repair-a"
HOST = "help.nextcloud.com"
# The exact PAGE-004 V2 target: a query-bearing, duplicate-parameter URL.
VERBATIM = f"https://{HOST}/latest?page=1&page=2"
CANONICAL = _sanitize_url(VERBATIM)
RESULT_ID = "res-page004-v2"
RESULT_KEY = hashlib.sha256(RESULT_ID.encode("utf-8")).hexdigest()

# A historical record exactly like the ones persisted before the repair: no
# canonical field, sealed with sha256(verbatim).
HISTORICAL_DIGEST = hashlib.sha256(VERBATIM.encode("utf-8")).hexdigest()


def _validator(program=PROGRAM, hosts=(HOST,), semantics=2):
    """The validator whose LIVE snapshot fingerprint the records are pinned to.

    Derived, not hardcoded: the record pin and the consumer check must both
    resolve to the same live fingerprint, whatever it happens to be.
    """
    result = ScopeValidator()
    result.load_scope(Scope(program_id=program,
                            in_scope=[ScopeAsset(value=h) for h in hosts],
                            semantics_version=semantics))
    return result


SCOPE_FP = _validator().match(PROGRAM, HOST).scope_snapshot_fingerprint


def _shared(**changes):
    values = dict(
        program_id=PROGRAM, scope_fingerprint=SCOPE_FP,
        source_result_id=RESULT_ID, source_result_digest=RESULT_KEY,
        source_url_digest=HISTORICAL_DIGEST,
        controlled_request_id="req-page004-v2",
        bounded_plan_id="plan-page004-v2",
        mission_id="m-page004-v2",
        authorization_id="lauth-page004-v2",
    )
    values.update(changes)
    return values


def _observation(shared, url, index):
    return ObservedLinkObservation(**shared, observed_url=url,
                                   link_kind="html_href", observation_index=index)


def _structured(**changes):
    """Minimal duck-typed StructuredBodyObservations for the factory."""
    class _S:
        pass
    obj = _S()
    obj.source_result_id = RESULT_ID
    obj.controlled_request_id = "req-page004-v2"
    obj.bounded_plan_id = "plan-page004-v2"
    obj.program_id = PROGRAM
    obj.mission_id = "m-page004-v2"
    obj.authorization_id = "lauth-page004-v2"
    obj.source_url_digest = HISTORICAL_DIGEST
    obj.links = ()
    obj.xhr_references = ()
    for key, value in changes.items():
        setattr(obj, key, value)
    return obj


# --------------------------------------------------------------------------- #
# (a) query-bearing URLs are accepted by the intended research boundary
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("url", [VERBATIM, CANONICAL])
def test_a_query_bearing_url_passes_the_research_context(url):
    ctx = ObservedLinkResearchContext(
        program_id=PROGRAM, expected_source_result_id=RESULT_ID,
        expected_source_result_digest=RESULT_KEY, source_url=url)
    assert ctx.source_url_canonical == CANONICAL


def test_a_query_bearing_url_is_stably_representable():
    assert _source_url_is_stably_representable(VERBATIM)


def test_the_stability_predicate_rejects_fragment_and_secret_query_names():
    assert not _source_url_is_stably_representable(f"https://{HOST}/x#frag")
    assert not _source_url_is_stably_representable(f"https://{HOST}/x?token=secret")
    assert not _source_url_is_stably_representable(f"https://u:p@{HOST}/x")
    assert not _source_url_is_stably_representable(f"ftp://{HOST}/x")


def test_a_historical_query_bearing_record_is_now_consumable():
    """A record sealed before the repair (no canonical field) still verifies."""
    link_set = ObservedLinkSet(
        **_shared(source_url_canonical=""),
        observations=(_observation(_shared(), CANONICAL, 0),))
    fingerprint = validate_observed_link_set_for_consumer(
        link_set, source_url=VERBATIM, program_id=PROGRAM,
        scope_validator=_validator())
    assert fingerprint == SCOPE_FP


def test_a_repaired_record_is_consumable_from_the_verbatim_url():
    link_set = ObservedLinkSet(
        **_shared(source_url_canonical=CANONICAL),
        observations=(_observation(_shared(), CANONICAL, 0),))
    fingerprint = validate_observed_link_set_for_consumer(
        link_set, source_url=VERBATIM, program_id=PROGRAM,
        scope_validator=_validator())
    assert fingerprint == SCOPE_FP


# --------------------------------------------------------------------------- #
# (b) provenance remains cryptographically bound
# --------------------------------------------------------------------------- #

def test_b_a_wrong_query_is_refused():
    """A different query string hashes differently and must be rejected."""
    link_set = ObservedLinkSet(
        **_shared(),
        observations=(_observation(_shared(), CANONICAL, 0),))
    with pytest.raises(ObservedLinkConsumerError, match="provenance mismatch"):
        validate_observed_link_set_for_consumer(
            link_set, source_url=f"https://{HOST}/latest?page=9&page=8",
            program_id=PROGRAM, scope_validator=_validator())


def test_b_a_canonical_field_pin_must_match_the_supplied_url():
    link_set = ObservedLinkSet(
        **_shared(source_url_canonical=f"https://{HOST}/latest?other"),
        observations=(_observation(_shared(), CANONICAL, 0),))
    with pytest.raises(ObservedLinkConsumerError, match="canonical form mismatch"):
        validate_observed_link_set_for_consumer(
            link_set, source_url=VERBATIM, program_id=PROGRAM,
            scope_validator=_validator())


def test_b_digest_is_of_the_verbatim_url_not_the_canonical_form():
    assert HISTORICAL_DIGEST == hashlib.sha256(VERBATIM.encode("utf-8")).hexdigest()
    assert HISTORICAL_DIGEST != hashlib.sha256(CANONICAL.encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- #
# (c) malformed or unsafe URLs still fail closed
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("url", [
    "", "not a url", "https://", f"https://{HOST}/x\\backslash",
    "ftp://{HOST}/x".format(HOST=HOST), f"javascript:alert(1)",
])
def test_c_unsafe_source_urls_fail_closed(url):
    with pytest.raises(ObservedLinkConsumerError):
        ObservedLinkResearchContext(
            program_id=PROGRAM, expected_source_result_id=RESULT_ID,
            expected_source_result_digest=RESULT_KEY, source_url=url)


def test_c_an_unconsumable_url_is_refused_at_the_consumer():
    link_set = ObservedLinkSet(
        **_shared(),
        observations=(_observation(_shared(), CANONICAL, 0),))
    with pytest.raises(ObservedLinkConsumerError):
        validate_observed_link_set_for_consumer(
            link_set, source_url=f"https://evil.test/x", program_id=PROGRAM,
            scope_validator=_validator())


# --------------------------------------------------------------------------- #
# (d) credential-bearing URLs remain rejected
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("url", [
    f"https://user:password@{HOST}/latest?page=1&page=2",
    f"https://{HOST}/latest?token=[REDACTED]",
    f"https://{HOST}/latest?api_key=[REDACTED]",
])
def test_d_credential_urls_are_rejected(url):
    with pytest.raises(ObservedLinkConsumerError):
        ObservedLinkResearchContext(
            program_id=PROGRAM, expected_source_result_id=RESULT_ID,
            expected_source_result_digest=RESULT_KEY, source_url=url)


def test_d_the_canonical_form_never_carries_credentials_or_secret_names():
    assert "@" not in CANONICAL
    assert "password" not in CANONICAL and "token" not in CANONICAL
    # query VALUES are stripped, so no secret VALUE can survive
    assert "=" not in CANONICAL.split("?", 1)[-1]


# --------------------------------------------------------------------------- #
# (e) deterministic replay remains byte-stable
# --------------------------------------------------------------------------- #

def test_e_round_trip_is_byte_stable(tmp_path):
    store = ObservedLinkStore(str(tmp_path))
    link_set = ObservedLinkSet(
        **_shared(source_url_canonical=CANONICAL),
        observations=tuple(
            _observation(_shared(), f"https://{HOST}/t{i}", i) for i in range(3)))
    path = store.save(link_set)
    reloaded = store.load(link_set.source_result_digest)
    assert json.loads(Path(path).read_text()) == json.loads(
        json.dumps(reloaded.to_dict(), sort_keys=True))
    assert reloaded == link_set
    assert reloaded.set_binding_digest == link_set.set_binding_digest


def test_e_canonicalisation_is_deterministic():
    assert _sanitize_url(VERBATIM) == CANONICAL
    assert ObservedLinkResearchContext(
        program_id=PROGRAM, expected_source_result_id=RESULT_ID,
        expected_source_result_digest=RESULT_KEY,
        source_url=VERBATIM).source_url_canonical == CANONICAL


def test_e_build_observed_link_set_carries_the_canonical_form():
    link_set = build_observed_link_set(
        _structured(source_url_canonical=CANONICAL),
        source_result_digest=RESULT_KEY, scope_fingerprint=SCOPE_FP)
    assert link_set.source_url_canonical == CANONICAL


# --------------------------------------------------------------------------- #
# (f) historical evidence remains unchanged
# --------------------------------------------------------------------------- #

def _real_historical_sets():
    """Every persisted ObservedLinkSet on disk, with its seal intact."""
    root = Path(__file__).resolve().parents[1]
    for pattern in ("data/campaign*/observed_links/*.json",
                    "data/experiment*/observed_links/*.json",
                    "data/spec4/observed_links/*.json"):
        for path in root.glob(pattern):
            yield path


@pytest.mark.parametrize("path", [str(p) for p in _real_historical_sets()])
def test_f_every_historical_record_reloads_unchanged(path):
    """No historical record is rewritten: each still seals and reloads."""
    payload = json.loads(Path(path).read_text())
    reloaded = ObservedLinkSet.from_dict(payload)
    assert reloaded.set_binding_digest == payload["set_binding_digest"]
    assert "source_url_canonical" not in payload or payload["source_url_canonical"]


def test_f_the_binding_payload_omits_an_empty_canonical_field():
    """Conditional inclusion keeps every pre-repair seal valid."""
    legacy = ObservedLinkSet(
        **_shared(source_url_canonical=""),
        observations=(_observation(_shared(), CANONICAL, 0),))
    repaired = ObservedLinkSet(
        **_shared(source_url_canonical=CANONICAL),
        observations=(_observation(_shared(), CANONICAL, 0),))
    assert "source_url_canonical" not in legacy._set_binding_payload()
    assert repaired._set_binding_payload()["source_url_canonical"] == CANONICAL
    # and the two seals differ (the new field is bound, not cosmetic)
    assert legacy.set_binding_digest != repaired.set_binding_digest


def test_f_an_invalid_canonical_field_is_refused():
    """A record claiming an unsafe canonical form fails closed, not silently."""
    with pytest.raises(ValueError, match="verbatim safe canonical form"):
        ObservedLinkSet(
            **_shared(source_url_canonical=VERBATIM),  # still has query values
            observations=(_observation(_shared(), CANONICAL, 0),))
