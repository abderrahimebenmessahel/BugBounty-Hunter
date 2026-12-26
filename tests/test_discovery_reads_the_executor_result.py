"""The body-parameter discovery reads the EXECUTOR's evidence result.

The 2026-11-02 defect: the execution path ran the deterministic
parameter extractors over the RETENTION's evidence object, which is the
observed-link set -- an object whose ``observations`` list is empty by
the time the retention has consumed its in-process carrier.  The
comment directly above even says the body preview must be read from the
executor's record rather than the runner's, and the capture beside it did
exactly that; the discovery below it kept reading the retention instead.

The consequence on the live campaign: every execution produced a durable
response observation with a real 2048-character HTML body (verified by
the observation's own ``body_length`` and ``body_digest``), yet the
campaign studio holds ZERO ``discovered_parameters`` records -- the input
discovery priority had no evidence to derive from at all.

The fix reads the executor's ``last_evidence_result``, whose
``evidence_collected`` carries the bounded body preview the extractors
require, falling back to the runner's evidence only when the executor
carries none.

Offline throughout: no request is issued here.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

BODY = ('<html><body><form action="/submit" method="post">'
        '<input name="email" type="text">'
        '<input name="csrf_token" value="abc">'
        '</form><a href="/docs?version=2">docs</a>'
        '<script>var apiKey = "k1"; var endpoint = "/v3/users";</script>'
        '</body></html>')


class _FakeEvidenceResult:
    """The executor's own evidence result: it carries the body preview."""

    def __init__(self, body: str, result_id: str = "res-fixture") -> None:
        from agent.controlled_execution import ControlledOperationCategory
        from agent.controlled_evidence import EvidenceResultStatus
        self.result_id = result_id
        self.evidence_collected = ["status: 200",
                                   "Body preview (%d chars): %s"
                                   % (len(body), body)]
        self.program_id = "prog-fixture"
        self.operation_category = \
            ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK
        self.status = EvidenceResultStatus.COMPLETED


class _FakeRetention:
    """The retention's evidence object: its carrier is consumed in
    process, so its observations are empty.  This is the object the
    defect read."""

    result_id = "res-fixture"
    evidence_collected: List[str] = []
    program_id = "prog-fixture"
    operation_category = None
    status = None

    def extract(self, *args: Any, **kwargs: Any) -> List[Any]:
        return []


def _prepare(tmp: Path) -> Path:
    from agent.campaign_preparation import prepare_campaign
    program = {
        "program_id": "prog-fixture", "name": "Fixture Program",
        "platform": "hackerone",
        "url": "https://hackerone.com/fixture-program",
        "last_reviewed": "2026-11-02T00:00:00Z", "notes": "fixture",
        "restrictions": ["read only"], "status": "active",
        "reward": {"currency": "USD", "min_reward": None,
                   "max_reward": None, "has_bounty": True},
        "scope": {"program_id": "prog-fixture",
                  "in_scope": [{"value": "example.com",
                                "asset_type": "url", "description": "",
                                "authoritative_value": ""}],
                  "out_of_scope": []},
    }
    from tests.test_automatic_issuance_refresh import _scope_evidence
    programs = tmp / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    program_path = programs / "prog-fixture.json"
    program_path.write_text(json.dumps(program), encoding="utf-8")
    prepared = prepare_campaign(
        data_dir=tmp, program=program, program_path=program_path,
        evidence=_scope_evidence(tmp),
        capability_id="controlled_duplicate_parameter_observation",
        target_inputs={"hostname": "example.com", "query_key": "search",
                       "first_value": "notes", "second_value": "files",
                       "target_path": "/"},
        current_epoch=1_700_000_000)
    assert not prepared.blocked, [s.reason for s in prepared.stages
                                  if s.status == "blocked"]
    return Path(prepared.root)


def test_the_extractors_name_the_parameters_from_the_body() -> None:
    """The fix, proven: the extractors read the executor's body preview
    and name the parameters the application itself passes -- FORM inputs,
    a link query key, and the JavaScript constants -- which is exactly
    the input discovery the parameter-order permutations never were."""
    from agent.campaign_preparation import _discover_body_parameters
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare(tmp)
        result = _discover_body_parameters(
            root, _FakeEvidenceResult(BODY),
            target_url="https://example.com/?search=notes&search=files",
            program_id="prog-fixture", request_id="req-fixture",
            prepared_for_capability="controlled_duplicate_parameter_"
            "observation")
        assert result is not None, "no discovery was derived"
        assert result["count"] > 0
        record = json.loads(Path(result["record"]).read_text(
            encoding="utf-8"))
        names = {p["name"] for p in record["parameters"]}
        # The form inputs and the link query key are named by the
        # application itself: this is the input discovery the
        # parameter-order permutations never was.
        assert "email" in names
        assert "csrf_token" in names
        assert "version" in names
        # The record carries what each extractor contributed, so the
        # provenance of a named parameter is auditable.
        extractors = {p.get("extractor") for p in record["parameters"]}
        assert "html" in extractors
        # The record is durable and carries its provenance.
        assert record["program_id"] == "prog-fixture"
        assert record["target_url"]
        assert record["schema_version"] == "bbh-discovered-parameters-v1"


def test_the_defect_is_reproduced_by_reading_the_retention() -> None:
    """The defect, proven: the same call over the retention's carrier
    yields NOTHING -- which is what the live campaign actually produced
    (zero discovery records across every root)."""
    from agent.campaign_preparation import _discover_body_parameters
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        root = _prepare(tmp)
        result = _discover_body_parameters(
            root, _FakeRetention(),
            target_url="https://example.com/?search=notes&search=files",
            program_id="prog-fixture", request_id="req-fixture",
            prepared_for_capability="controlled_duplicate_parameter_"
            "observation")
        assert result is None
        assert not (root / "discovered_parameters").exists() or \
            not list((root / "discovered_parameters").glob("*.json"))


def test_the_execution_path_passes_the_executors_own_result() -> None:
    """The wiring, proven at the source: the execution path hands the
    extractors the executor's ``last_evidence_result`` and only falls
    back to the runner's evidence when the executor carries none."""
    source = (PROJECT_ROOT / "agent" / "campaign_preparation.py").read_text(
        encoding="utf-8")
    assert ("root, executor_result if executor_result is not None "
            "else evidence,") in source.replace("\n", " ").replace(
        "        ", " ") or \
        "executor_result if executor_result is not None else evidence" \
        in source
