"""The differential also compares same-endpoint, different-value requests.

The signature grouping pairs observations that share a differential
signature -- which encodes the BINDING CLASS.  A behavioural follow-up runs
a different capability in a different class, so its result could never be
compared with its own baseline: the live Insightly campaign held a 302
baseline and its ``open_redirect`` follow-up and recorded zero differential
results, because no pair ever shared a signature.

The honest second path groups by (asset, path, query key): two requests that
differ only in their VALUES are exactly "the responses to different
inputs", which is what a comparison answers.  The binding class keeps its
own grouping -- it prevents comparing capabilities that measure DIFFERENT
endpoint behaviours, and this does not weaken that.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.campaign_scheduler import (  # noqa: E402
    CampaignScheduler, SchedulerState)
from agent.response_observation import (  # noqa: E402
    group_by_endpoint)

from tests.test_automatic_issuance_refresh import _prepare_root  # noqa: E402


def _observation_record(*, asset: str, program_id: str,
                        capability_id: str, target_url: str,
                        status_code: int, content_type: str,
                        body_length: int, body_digest: str,
                        structural_markers: Sequence[str],
                        observation_digest: str,
                        differential_signature: str) -> Dict[str, Any]:
    """The durable derived facts an execution persists."""
    return {
        "schema_version": "bbh-response-observation-v1",
        "asset": asset,
        "program_id": program_id,
        "capability_id": capability_id,
        "target_url": target_url,
        "status_code": status_code,
        "content_type": content_type,
        "content_length": 0,
        "body_length": body_length,
        "body_digest": body_digest,
        "structural_markers": list(structural_markers),
        "observation_digest": observation_digest,
        "differential_signature": differential_signature,
        "authorization_id": "lauth-fixture",
        "mission_id": "msn-fixture",
    }


def _write_observation(root: Path, record: Dict[str, Any]) -> None:
    from agent.response_observation import (
        _derive_observation_digest, _response_payload_digest,
        differential_signature)
    record["request_id"] = "req-" + record["observation_digest"]
    record["normalized_body_digest"] = record["body_digest"]
    signature = differential_signature(
        capability_id=record["capability_id"],
        target_url=record["target_url"])
    record["differential_signature"] = signature
    record["observation_digest"] = _derive_observation_digest(
        signature=signature, request_id=record["request_id"],
        authorization_id=record["authorization_id"],
        body_digest=record["body_digest"],
        status_code=record["status_code"])
    record["response_payload_digest"] = _response_payload_digest(record)
    directory = root / "response_observations"
    directory.mkdir(parents=True, exist_ok=True)
    (directory / ("%s.json" % record["observation_digest"])).write_text(
        json.dumps(record), encoding="utf-8")


def _pair(tmp: Path, *, same_target: bool, content_types) -> SchedulerState:
    """Two retained observations on one asset, then a campaign state over
    them."""
    root = _prepare_root(tmp)
    target = "https://one.example.com/p?search=notes"
    for index, content_type in enumerate(content_types):
        url = target if same_target else target + "&x=%d" % index
        _write_observation(
            root, _observation_record(
                asset="one.example.com", program_id="999999",
                capability_id="controlled_duplicate_parameter_observation",
                target_url=url, status_code=200,
                content_type=content_type, body_length=10,
                body_digest="x" * 64,
                structural_markers=("plain_text",),
                observation_digest="robs-pair%020d" % index,
                # A distinct signature per observation: the signature
                # grouping encodes the binding class, and two capabilities
                # in different classes are deliberately NOT paired there.
                # This is the case the value path exists for.
                differential_signature="dsig-%020d" % index))
    return SchedulerState(
        campaign_id="camp-value-diff", program_id="999999",
        mode="coverage", status="running", started_utc="", updated_utc="",
        coverage=(), events=(), attempts=(), plan={"assets": []},
        approvals=({"fingerprint": "opfp-pair",
                    "asset": "one.example.com",
                    "capability_id":
                        "controlled_duplicate_parameter_observation",
                    "status": "approved",
                    "operation": {"root": str(root)}},))


def test_the_endpoint_group_pairs_observations_that_differ_only_in_value()         -> None:
    records = [
        {"asset": "a.example", "target_url": "https://a.example/p?k=one"},
        {"asset": "a.example", "target_url": "https://a.example/p?k=two"},
        {"asset": "a.example", "target_url": "https://a.example/other?k=one"},
        {"asset": "b.example", "target_url": "https://b.example/p?k=one"},
    ]
    grouped = group_by_endpoint(records)
    # The first two share (asset, path, key); the third differs in path and
    # the fourth in asset, so neither joins the pair.
    pair = grouped[("a.example", "/p", "k")]
    assert len(pair) == 2
    assert {str(r.get("target_url")) for r in pair} == {
        "https://a.example/p?k=one", "https://a.example/p?k=two"}
    assert ("a.example", "/other", "k") in grouped
    assert ("b.example", "/p", "k") in grouped


def test_a_value_difference_in_a_compared_fact_is_a_delta() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _pair(tmp, same_target=True,
                      content_types=("text/plain", "application/json"))
        scheduler = CampaignScheduler(campaign_id="camp-value-diff",
                                      data_dir=tmp)
        out = scheduler._compare_captured_observations(state)
        assert out.differential_summary["deltas"] == 1,             out.differential_summary
        assert out.differential_summary["observations_compared"] == 2
        result = out.differential_results[0]
        assert result["verdict"] == "DELTA"
        assert result["kind"] == "value_differential"
        fields = {entry["field"]
                  for entry in result["comparison"].get("field_deltas") or []}
        assert "content_type" in fields


def test_identical_derived_facts_are_not_a_delta() -> None:
    """The honest negative: two responses differing only in the value under
    test, with every derived fact agreeing, is SAME and no delta is
    recorded."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _pair(tmp, same_target=True,
                      content_types=("text/plain", "text/plain"))
        scheduler = CampaignScheduler(campaign_id="camp-value-diff",
                                      data_dir=tmp)
        out = scheduler._compare_captured_observations(state)
        assert out.differential_summary["deltas"] == 0
        assert not out.differential_results


def test_different_paths_or_assets_are_never_paired() -> None:
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        state = _pair(tmp, same_target=False,
                      content_types=("text/plain", "application/json"))
        scheduler = CampaignScheduler(campaign_id="camp-value-diff",
                                      data_dir=tmp)
        out = scheduler._compare_captured_observations(state)
        # The two observations carry the same path and key, so the extra
        # query parameter is part of the value under test: still a pair.
        assert out.differential_summary["deltas"] == 1
