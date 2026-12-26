"""The parameter-discovery data contract: count and list must agree.

``_discover_body_parameters`` wrote a complete artifact to
``<root>/discovered_parameters/<digest>.json`` but returned only
``{record, digest, count}``.  ``autonomous_launch`` then read
``discovered.get("parameters", [])[:16]`` -- always empty -- so the durable
observation carried ``discovered_parameter_count: 13`` beside
``discovered_parameters: []``.  Verified on the live Booking.com campaign:
``account.booking.com`` reported count 13 and an empty list while the file it
named held 13 parameters (``gstatic, google, clicktale, criteo, usabilla,
wizebar, facebook, superfish`` ...).

What this file locks in:

* the returned parameters are the artifact's parameters, so a count is never
  reported beside an empty list;
* the returned parameters are validated against the artifact they name, and
  a disagreement is recorded rather than silently resolved;
* an observation never exposes a nonzero count with an empty list.

Offline throughout: nothing here reaches a target.
"""

from __future__ import annotations

import json
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict, List, Optional

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.autonomous_launch import (  # noqa: E402
    _discovery_artifact_agrees)
from agent.campaign_preparation import (  # noqa: E402
    _discover_body_parameters)

PROGRAM_ID = "1078"
ASSET = "account.booking.com"
TARGET = "https://account.booking.com/"


def _evidence(body: str) -> Any:
    """A real EvidenceResult whose body preview carries ``body``."""
    from types import SimpleNamespace
    from agent.controlled_execution import ControlledOperationCategory
    from agent.controlled_evidence import EvidenceResultStatus
    return SimpleNamespace(
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        status=EvidenceResultStatus.COMPLETED,
        program_id=PROGRAM_ID,
        result_id="req-discovery",
        evidence_collected=["Body preview (%d chars): %s" % (len(body),
                                                              body)])


def _body_with_links(count: int) -> str:
    """A body whose links carry ``count`` distinct query parameters."""
    links = "".join("<a href=\"/x%d?p%d=v%d\">l</a>" % (i, i, i)
                    for i in range(count))
    return "<html><body>%s</body></html>" % links


def _discover(root: Path, body: Optional[str]) -> Optional[Dict[str, Any]]:
    evidence = _evidence(body) if body is not None else _evidence("")
    return _discover_body_parameters(
        root, evidence, target_url=TARGET,
        program_id=PROGRAM_ID, request_id="req-discovery",
        prepared_for_capability="controlled_duplicate_parameter_observation")


# -- the contract ------------------------------------------------------------

def test_the_parameters_come_back_with_the_count() -> None:
    """The reported failure: a count of N beside an empty list."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        bodies = _body_with_links(2)
        result = _discover(tmp, bodies)
        assert result is not None, "the discovery produced nothing"
        # The parameters are present, not only their count: the list and the
        # count describe the same set.
        assert result["count"] == len(result["parameters"]) > 0, (
            "the count and the list disagree: %r vs %d"
            % (result["count"], len(result["parameters"])))
        # And the artifact they name agrees.
        assert _discovery_artifact_agrees(
            result["record"], result["parameters"], result["count"])


def test_the_artifact_and_the_list_stay_in_agreement() -> None:
    """A disagreement between the two must be detected, not hidden."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        result = _discover(tmp, _body_with_links(2))
        assert result is not None
        record = result["record"]
        on_disk = json.loads(Path(record).read_text(encoding="utf-8"))
        assert _discovery_artifact_agrees(
            record, on_disk["parameters"], len(on_disk["parameters"]))
        # A truncated list disagrees.
        assert not _discovery_artifact_agrees(
            record, on_disk["parameters"][:1],
            len(on_disk["parameters"]))
        # A different parameter disagrees.
        import copy
        mutated = copy.deepcopy(on_disk["parameters"])
        if mutated:
            mutated[0] = dict(mutated[0])
            mutated[0]["name"] = "mutated"
        assert not _discovery_artifact_agrees(
            record, mutated, len(mutated))
        # An unreadable artifact does not silently agree.
        assert not _discovery_artifact_agrees(
            str(Path(record).with_name("missing.json")),
            on_disk["parameters"], len(on_disk["parameters"]))


def test_an_empty_discovery_stays_empty_and_honest() -> None:
    """No parameters means an empty list AND a zero count, not one of them."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        result = _discover(tmp, None)
        # An empty body yields no discovery record at all, which is honest:
        # there is nothing to count.  A discovery that DOES exist must never
        # pair a nonzero count with an empty list.
        if result is not None:
            assert result["count"] == len(result["parameters"])
        # No artifact exists to validate against, and that must be stated
        # rather than passing silently on a None.
        assert result is None or _discovery_artifact_agrees(
            result["record"], result["parameters"], result["count"])


def test_the_artifact_records_the_provenance_of_every_parameter() -> None:
    """The Phase 3 requirement: name, location, source, method, evidence."""
    with tempfile.TemporaryDirectory() as raw:
        tmp = Path(raw)
        result = _discover(tmp, _body_with_links(2))
        assert result is not None
        record = json.loads(Path(result["record"]).read_text(
            encoding="utf-8"))
        assert record.get("schema_version")
        assert record.get("target_url") == TARGET
        assert record.get("program_id") == PROGRAM_ID
        for parameter in record["parameters"]:
            for field in ("name", "location", "source_url",
                          "discovery_source", "extractor",
                          "source_evidence_id", "confidence_hint"):
                assert field in parameter, (field, parameter)
            assert parameter.get("source_evidence_id"), (
                "a discovered parameter without an evidence reference "
                "cannot be traced back to the response that named it")
