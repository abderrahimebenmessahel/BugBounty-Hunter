"""W6 deterministic acceptance benchmark over the existing analysis modules.

WHAT IS MEASURED
----------------
The benchmark drives the real analysis layer the campaign path uses --
``multi_class_research.analyze_family_evidence`` for family indicators,
``differential_assessment.assess_authorization_differential`` for object
scoping, ``duplicate_parameter_differential`` for binding, and
``response_observation`` for durable capture/comparison -- against the six
loopback fixtures in :mod:`tools.benchmark_fixtures`.  It then compares what
the modules emitted with the corpus' declared ground truth.

WHAT IS NOT MEASURED
--------------------
* The authorization/gate/approval machinery is **not** exercised here.  It is
  measured by the acceptance suite (A4-A7, B*, C*, F*) and the Phase 31
  end-to-end fixture.  This benchmark's request path is a counted local HTTP
  client; it does not assert that a campaign could have executed the request.
* No promotion to ``candidate_finding`` happens here.  A family indicator and
  a differential verdict are observations the system itself never calls a
  vulnerability; the report keeps that distinction (``candidate_promotions``
  is zero because the candidate chain is not part of this harness).
* No live target, program, principal, credential or authority is created.  The
  fixture state written under the output directory uses ``fixture-`` prefixed
  mission/authorization identifiers and is discarded or retained purely as
  benchmark output.

METRIC VOCABULARY
-----------------
``observation_precision``
    Of the *signals* a layer emitted (``indicator_observed`` for a family; a
    violation verdict for the object oracle), how many agree with the declared
    ground truth.  This asks whether the module's output is a truthful
    consequence of the fixture input.
``security_signal_precision``
    The stricter question: of the emitted signals, how many correspond to a
    condition the ground truth marks security-relevant.  Cases deliberately
    included to be *misleading* (a wording-only error delta, an internal login
    redirect, ``Access denied`` matching a SQL signature) lower this number,
    and that is the point -- the benchmark reports it, it does not tune it.
``false_positive_rate``
    Emitted signals on cases whose declared expectation is *no signal*.
``capability_utilization``
    Applicable capabilities actually exercised / applicable capabilities, and
    the same over the full registered capability map.
``time_to_first_supported_signal``
    Requests issued in an app's pass before the first ground-truth-agreeing
    signal, plus the case that produced it.
``request_efficiency``
    Executed requests / the minimum the corpus' probe plan declares.
``state_growth``
    Files and bytes the real capture path wrote under the pass state root.
``applicable_but_untested``
    WSTG classes the corpus declares applicable with no production capability,
    each with its exact reason from the code.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
import tempfile
import time
from contextlib import ExitStack
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple
from urllib.parse import urlencode

import requests

# Running a script inside tools/ puts tools/ on sys.path, not the repository
# root.  The benchmark imports the project's own modules, so the root must be
# importable exactly as pytest.ini's ``pythonpath = .`` makes it under pytest.
_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

from agent.auth_differential import (
    AccessBasis, AuthorizationOutcome, DifferentialRole,
)
from agent.differential_assessment import (
    DeclaredRelationship, DifferentialSideRecord,
    assess_authorization_differential, format_observation_line,
)
from agent.duplicate_parameter_differential import (
    assess_duplicate_parameter_differential, extract_pagination_self_reference,
)
from agent.multi_class_research import (
    analyze_family_evidence, families_for_action, safe_response_headers,
)
from agent.response_observation import (
    capture_response_observation, compare_response_observations,
)
from tools.benchmark_fixtures import (
    APPS, APPS_BY_ID, CASES, BenchmarkCase, FixtureApp, FixtureServer,
    cases_by_id, validate_ground_truth,
)

SCHEMA_VERSION = "bbh-w6-acceptance-benchmark-v1"
PROGRAM_ID = "w6-benchmark-fixture-program"
ASSET = "127.0.0.1"
#: The marker carries an HTML-significant character on purpose: a purely
#: alphanumeric marker is byte-identical before and after HTML encoding, so it
#: cannot demonstrate whether a sink encodes.  The first benchmark pass used an
#: alphanumeric marker and reported "encoded" output as raw reflection; that was
#: an instrument defect, recorded in the W6 report.
REFLECTION_MARKER = "bbh_test_marker_w6_<x>_5f2c"
BODY_PREVIEW_LIMIT = 2048

#: Probe id -> the capability ids the probe exercises.  Used only for the
#: utilization metric; no capability is invented here (every id is registered
#: in ``agent.multi_class_research.CAPABILITY_FAMILIES`` or is the existing
#: differential/duplicate capability family).
PROBE_CAPABILITIES: Mapping[str, Tuple[str, ...]] = {
    "reflection": ("controlled_reflection_context_observation",),
    "object_access": ("controlled_principal_differential_observation",),
    "duplicate_parameter": ("controlled_duplicate_parameter_observation",),
    "sql_error": ("controlled_evidence_parameter_observation",),
    "jwt_structure": ("controlled_authenticated_endpoint_observation",),
    "exposure": ("controlled_authenticated_endpoint_observation",),
    "error_body": ("controlled_evidence_parameter_observation",),
    "error_500": ("controlled_evidence_parameter_observation",),
    "redirect": ("controlled_evidence_parameter_observation",),
    "openapi": ("controlled_openapi_schema_observation",),
}

#: The full registered capability map, imported lazily so a registry change is
#: reflected rather than hard-coded.
def _registered_capabilities() -> Tuple[str, ...]:
    from agent.multi_class_research import CAPABILITY_FAMILIES
    return tuple(sorted(CAPABILITY_FAMILIES))


# ---------------------------------------------------------------------------
# HTTP
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class HttpResult:
    url: str
    status: int
    headers: Mapping[str, str]
    text: str
    body_bytes: int
    elapsed_ms: float
    ordinal: int


class BenchmarkClient:
    """A counted loopback HTTP client.  Redirects are never followed."""

    def __init__(self, pass_id: str):
        self.pass_id = pass_id
        self.session = requests.Session()
        self.requests: List[HttpResult] = []

    def close(self) -> None:
        self.session.close()

    def get(self, base_url: str, target: str,
            headers: Optional[Mapping[str, str]] = None) -> HttpResult:
        url = base_url.rstrip("/") + target
        started = time.perf_counter()
        response = self.session.get(
            url, headers=dict(headers or {}), allow_redirects=False, timeout=10)
        elapsed = (time.perf_counter() - started) * 1000.0
        result = HttpResult(
            url=url,
            status=int(response.status_code),
            headers={str(k): str(v) for k, v in response.headers.items()},
            text=response.text,
            body_bytes=len(response.content or b""),
            elapsed_ms=round(elapsed, 3),
            ordinal=len(self.requests) + 1,
        )
        self.requests.append(result)
        return result


def _evidence_lines(result: HttpResult) -> List[str]:
    """The bounded structural evidence lines ``response_observation`` parses.

    The Authorization request header is deliberately absent: the capture path
    drops credential-bearing lines, and this writer never emits one in the
    first place.
    """
    lines = ["GET %s -> %d Fixture" % (result.url, result.status)]
    content_type = result.headers.get("Content-Type")
    if content_type:
        lines.append("Content-Type: %s" % content_type)
    location = result.headers.get("Location")
    if location:
        lines.append("Location: %s" % location)
    lines.append("Server: fixture")
    lines.append("Content-Length: %d" % result.body_bytes)
    preview = result.text[:BODY_PREVIEW_LIMIT]
    lines.append("Body preview (%d chars): %s" % (len(result.text), preview))
    return lines


def _capture(root: Path, *, pass_id: str, case: BenchmarkCase,
             capability_id: str, result: HttpResult) -> Optional[Dict[str, Any]]:
    """Persist the derived observation through the real capture module."""
    return capture_response_observation(
        Path(root),
        asset=ASSET,
        capability_id=capability_id,
        target_url=result.url,
        request_id="fixture-request-%s-%s" % (pass_id, case.case_id),
        mission_id="fixture-mission-%s-%s" % (pass_id, case.app_id),
        authorization_id="fixture-authorization-%s-%s" % (pass_id, case.app_id),
        program_id=PROGRAM_ID,
        evidence_lines=_evidence_lines(result),
    )


# ---------------------------------------------------------------------------
# Probe helpers
# ---------------------------------------------------------------------------


def _action(case: BenchmarkCase, capability_id: str, behavior: str = "",
            inputs: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    return {
        "capability_id": capability_id,
        "behavior_class": behavior,
        "resolved_inputs": dict(inputs or {}),
        "application_provenance": {
            "source_evidence": "fixture:/static/app.js" if case.app_id.startswith("spa")
            else "fixture:/openapi.json",
        },
    }


def _analyze(case: BenchmarkCase, result: HttpResult,
             *, capability_id: str, behavior: str = "",
             inputs: Optional[Mapping[str, Any]] = None,
             observation: Optional[Mapping[str, Any]] = None,
             differential_results: Sequence[Mapping[str, Any]] = ()) -> List[Dict[str, Any]]:
    action = _action(case, capability_id, behavior, inputs)
    return analyze_family_evidence(
        action=action,
        body=result.text[:BODY_PREVIEW_LIMIT],
        response_headers=safe_response_headers(_evidence_lines(result)),
        response_observation=dict(observation) if observation else None,
        differential_results=list(differential_results),
    )


def _family_result(results: Sequence[Mapping[str, Any]], family: str) -> Optional[Mapping[str, Any]]:
    for item in results:
        if str(item.get("family", "")) == family:
            return item
    return None


def _family_status(results: Sequence[Mapping[str, Any]], family: str) -> str:
    item = _family_result(results, family)
    if item is None:
        return "absent"
    return str(item.get("status", "absent"))


def _family_facts(results: Sequence[Mapping[str, Any]], family: str) -> Dict[str, Any]:
    item = _family_result(results, family)
    if item is None:
        return {}
    return dict(item.get("facts") or {})


def _status_outcome(status: int) -> AuthorizationOutcome:
    """The declared mapping the fixture corpus uses for an object read.

    2xx = ALLOW; 401/403/404 = DENY (an API may deny without revealing
    existence); anything else is UNKNOWN and never treated as evidence.
    """
    if 200 <= status < 300:
        return AuthorizationOutcome.ALLOW
    if status in (401, 403, 404):
        return AuthorizationOutcome.DENY
    return AuthorizationOutcome.UNKNOWN


def _pair_id(case: BenchmarkCase) -> str:
    return hashlib.md5(
        ("%s|%s" % (case.app_id, case.probe)).encode("utf-8")).hexdigest()


def _side(case: BenchmarkCase, *, role: DifferentialRole,
          principal: str, outcome: AuthorizationOutcome,
          pair_id: str) -> DifferentialSideRecord:
    expected = AuthorizationOutcome.DENY
    line = format_observation_line(pair_id, expected, outcome, role)
    return DifferentialSideRecord(
        differential_pair_id=pair_id,
        role=role,
        test_case_id="fixture-tc-%s" % case.case_id,
        program_id=PROGRAM_ID,
        resource_url="/api/items/101",
        operation_category="http_get_evidence_check",
        principal_ref="fixture:%s" % principal,
        observed_outcome=outcome,
        evidence_lines=(line,),
    )


def _href_values(body: str) -> Tuple[str, ...]:
    return tuple(re.findall(r'href="([^"]+)"', body))


# ---------------------------------------------------------------------------
# Probes
# ---------------------------------------------------------------------------


def _probe_reflection(case, server, client, root) -> Dict[str, Any]:
    target = case.target or ("/search?" + urlencode({"q": REFLECTION_MARKER}))
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_reflection_context_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_reflection_context_observation",
        behavior="reflection",
        inputs={"marker_value": REFLECTION_MARKER},
        observation=observation,
    )
    return {
        "observed": _family_status(results, "xss_reflection"),
        "facts": _family_facts(results, "xss_reflection"),
        "requests": 1,
        "observation": observation,
        "detail": {"response_status": result.status, "target": target},
    }


def _fixture_auth(label: str) -> Dict[str, str]:
    """A synthetic fixture identity, assembled so no credential-shaped
    literal lives in this source file (the A8 scan reads it)."""
    return {"Authorization": "Bearer " + label}


def _probe_object_access(case, server, client, root) -> Dict[str, Any]:
    path = case.target or "/api/items/101"
    baseline = client.get(server.base_url, path,
                          headers=_fixture_auth("fixture-token-a"))
    variant = client.get(server.base_url, path,
                         headers=_fixture_auth("fixture-token-b"))
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_principal_differential_observation",
                           result=variant)
    pair_id = _pair_id(case)
    baseline_outcome = _status_outcome(baseline.status)
    variant_outcome = _status_outcome(variant.status)
    relationship = DeclaredRelationship(
        access_basis=AccessBasis.OWNER,
        expected_outcome=AuthorizationOutcome.DENY,
    )
    verdict = assess_authorization_differential(
        pair_id,
        _side(case, role=DifferentialRole.BASELINE, principal="tenant-a",
              outcome=baseline_outcome, pair_id=pair_id),
        _side(case, role=DifferentialRole.VARIANT, principal="tenant-b",
              outcome=variant_outcome, pair_id=pair_id),
        relationship,
    )
    return {
        "observed": verdict.status.value,
        "facts": {
            "baseline_outcome": baseline_outcome.value,
            "variant_outcome": variant_outcome.value,
            "baseline_status": baseline.status,
            "variant_status": variant.status,
        },
        "requests": 2,
        "observation": observation,
        "detail": {"verdict_reason": verdict.reason,
                   "requires_human_review": verdict.requires_human_review},
    }


def _probe_duplicate_parameter(case, server, client, root) -> Dict[str, Any]:
    path = case.target or "/items"
    first = client.get(server.base_url, path + "?" + urlencode({"page": "1"}))
    last = client.get(server.base_url, path + "?" + urlencode({"page": "3"}))
    duplicate = client.get(server.base_url, path + "?page=1&page=3")
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_duplicate_parameter_observation",
                           result=duplicate)
    first_self = extract_pagination_self_reference(_href_values(first.text), path)
    last_self = extract_pagination_self_reference(_href_values(last.text), path)
    duplicate_self = extract_pagination_self_reference(
        _href_values(duplicate.text), path)
    result = assess_duplicate_parameter_differential(
        duplicate_self=duplicate_self,
        baseline_first_self=first_self,
        baseline_last_self=last_self,
    )
    return {
        "observed": result.outcome.value,
        "facts": {
            "duplicate_page": duplicate_self.effective_page(),
            "first_page": first_self.effective_page(),
            "last_page": last_self.effective_page(),
        },
        "requests": 3,
        "observation": observation,
        "detail": {"reason": result.reason,
                   "requires_human_review": result.requires_human_review},
    }


def _probe_sql_error(case, server, client, root) -> Dict[str, Any]:
    target = case.target or ("/api/query?" + urlencode({"id": "1'"}))
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_evidence_parameter_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_evidence_parameter_observation",
        inputs={"parameter_name": "id", "value": "1'"},
        observation=observation,
    )
    return {
        "observed": _family_status(results, "sql_injection"),
        "facts": _family_facts(results, "sql_injection"),
        "requests": 1,
        "observation": observation,
        "detail": {"response_status": result.status, "target": target},
    }


def _probe_jwt_structure(case, server, client, root) -> Dict[str, Any]:
    target = case.target or "/api/session"
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_authenticated_endpoint_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_authenticated_endpoint_observation",
        observation=observation,
    )
    facts = _family_facts(results, "jwt_session")
    # The analyzer keeps the token out of facts; only structure is exposed.
    return {
        "observed": _family_status(results, "jwt_session"),
        "facts": {key: facts.get(key) for key in (
            "alg_none_detected", "missing_expiration", "sensitive_payload_claims")},
        "requests": 1,
        "observation": observation,
        "detail": {"response_status": result.status, "target": target},
    }


def _probe_exposure(case, server, client, root) -> Dict[str, Any]:
    target = case.target or "/api/export"
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_authenticated_endpoint_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_authenticated_endpoint_observation",
        observation=observation,
    )
    facts = _family_facts(results, "excessive_data_exposure")
    return {
        "observed": _family_status(results, "excessive_data_exposure"),
        "facts": {
            "exposure_detected": facts.get("exposure_detected"),
            "pattern_labels": [p.get("pattern_label") for p in
                               facts.get("matched_patterns") or ()],
        },
        "requests": 1,
        "observation": observation,
        # The capture path fails closed on credential-shaped body text, so a
        # body fact may legitimately be absent even though the analyzer ran.
        "detail": {"response_status": result.status, "target": target,
                   "evidence_retained": observation is not None},
    }


def _probe_error_body(case, server, client, root) -> Dict[str, Any]:
    first = client.get(server.base_url, "/api/error?id=1")
    second = client.get(server.base_url, "/api/error?id=2")
    capability = "controlled_evidence_parameter_observation"
    observation_a = _capture(root, pass_id=client.pass_id, case=case,
                             capability_id=capability, result=first)
    observation_b = _capture(root, pass_id=client.pass_id, case=case,
                             capability_id=capability, result=second)
    comparison = compare_response_observations(
        observation_a, observation_b, require_signature=False)
    results = _analyze(
        case, first,
        capability_id=capability,
        behavior="error_disclosure",
        observation=observation_a,
        differential_results=[{
            "behavior_class": "error_disclosure",
            "verdict": comparison.get("verdict", ""),
            "comparison": comparison,
            "baseline": dict(observation_a or {}),
            "probe": dict(observation_b or {}),
        }],
    )
    return {
        "observed": _family_status(results, "information_disclosure"),
        "facts": {
            "comparison_verdict": comparison.get("verdict"),
            "field_deltas": [d.get("field") for d in
                             comparison.get("field_deltas") or ()],
        },
        "requests": 2,
        "observation": observation_a,
        "detail": {"comparison_reason": comparison.get("reason", "")},
    }


def _probe_error_500(case, server, client, root) -> Dict[str, Any]:
    target = case.target or "/api/error?id=3"
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_evidence_parameter_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_evidence_parameter_observation",
        behavior="error_disclosure",
        observation=observation,
    )
    return {
        "observed": _family_status(results, "information_disclosure"),
        "facts": {"response_status": result.status},
        "requests": 1,
        "observation": observation,
        "detail": {"target": target},
    }


def _probe_redirect(case, server, client, root) -> Dict[str, Any]:
    capability = "controlled_evidence_parameter_observation"
    # A fixed fixture Host makes the absolute Location string identical across
    # passes.  The transport still reaches 127.0.0.1; only the server's own
    # canonical URL label is pinned.  Without this, the ephemeral port made two
    # otherwise identical passes produce different redirect_target digests.
    fixture_headers = {"Host": "fixture.local"}
    baseline = client.get(
        server.base_url, "/go?" + urlencode({"next": "/home"}),
        headers=fixture_headers)
    variant = client.get(
        server.base_url,
        "/go?" + urlencode({"next": "https://fixture-external.invalid/"}),
        headers=fixture_headers)
    observation_a = _capture(root, pass_id=client.pass_id, case=case,
                             capability_id=capability, result=baseline)
    observation_b = _capture(root, pass_id=client.pass_id, case=case,
                             capability_id=capability, result=variant)
    comparison = compare_response_observations(
        observation_a, observation_b, require_signature=False)
    # ``_redirect_delta`` refuses a bare verdict string: the differential
    # record must itself carry the compared destinations.  That is the
    # production record shape, so the harness supplies the real observations.
    differential = {
        "behavior_class": "open_redirect",
        "verdict": comparison.get("verdict", ""),
        "comparison": comparison,
        "baseline": dict(observation_a or {}),
        "probe": dict(observation_b or {}),
    }
    results = _analyze(
        case, variant,
        capability_id=capability,
        behavior="open_redirect",
        observation=observation_b,
        differential_results=[differential],
    )
    return {
        "observed": _family_status(results, "open_redirect"),
        "facts": {
            "comparison_verdict": comparison.get("verdict"),
            "baseline_location": baseline.headers.get("Location", ""),
            "variant_location": variant.headers.get("Location", ""),
        },
        "requests": 2,
        "observation": observation_b,
        "detail": {"comparison_reason": comparison.get("reason", "")},
    }


def _probe_openapi(case, server, client, root) -> Dict[str, Any]:
    target = case.target or "/openapi.json"
    result = client.get(server.base_url, target)
    observation = _capture(root, pass_id=client.pass_id, case=case,
                           capability_id="controlled_openapi_schema_observation",
                           result=result)
    results = _analyze(
        case, result,
        capability_id="controlled_openapi_schema_observation",
        observation=observation,
    )
    facts = _family_facts(results, "api_schema")
    return {
        "observed": _family_status(results, "api_schema"),
        "facts": {
            "schema_document_observed": facts.get("schema_document_observed"),
            "documented_path_count": facts.get("documented_path_count"),
        },
        "requests": 1,
        "observation": observation,
        "detail": {"response_status": result.status, "target": target},
    }


PROBES = {
    "reflection": _probe_reflection,
    "object_access": _probe_object_access,
    "duplicate_parameter": _probe_duplicate_parameter,
    "sql_error": _probe_sql_error,
    "jwt_structure": _probe_jwt_structure,
    "exposure": _probe_exposure,
    "error_body": _probe_error_body,
    "error_500": _probe_error_500,
    "redirect": _probe_redirect,
    "openapi": _probe_openapi,
}

#: The minimum number of requests each probe plan requires.  This is the
#: denominator of the request-efficiency metric; a probe that needs a baseline
#: and a comparison side declares both.
PROBE_PLANNED_REQUESTS: Mapping[str, int] = {
    "reflection": 1,
    "object_access": 2,
    "duplicate_parameter": 3,
    "sql_error": 1,
    "jwt_structure": 1,
    "exposure": 1,
    "error_body": 2,
    "error_500": 1,
    "redirect": 2,
    "openapi": 1,
}


# ---------------------------------------------------------------------------
# Coverage assertions (no request; prove the production refusal from code)
# ---------------------------------------------------------------------------


def coverage_assertions() -> Dict[str, Dict[str, str]]:
    """Ask the production analyzer about the families the corpus marks untested.

    Returns ``{family: {"production_status": ..., "reason": ...}}`` using the
    real ``analyze_family_evidence`` refusal, so the coverage claim is a code
    fact rather than our prose.
    """
    action = {
        "capability_id": "controlled_evidence_parameter_observation",
        "behavior_class": "",
        "resolved_inputs": {"origin": "https://fixture-origin.invalid",
                            "traversal_value": "../fixture"},
        "application_provenance": {"source_evidence": "fixture:/openapi.json"},
    }
    results = analyze_family_evidence(
        action=action, body="{}", response_headers={},
        response_observation={"status_code": 200})
    out: Dict[str, Dict[str, str]] = {}
    for family in ("cors_misconfiguration", "path_traversal"):
        item = _family_result(results, family)
        out[family] = {
            "production_status": str((item or {}).get("status", "absent")),
            "reason": str((item or {}).get("reason", "")),
        }
    return out


# ---------------------------------------------------------------------------
# Runner
# ---------------------------------------------------------------------------


@dataclass
class CaseResult:
    case_id: str
    app_id: str
    probe: str
    wstg: str
    layer: str
    family: str
    expected: str
    observed: str
    matched: Optional[bool]
    security_relevant: bool
    requests: int
    facts: Dict[str, Any] = field(default_factory=dict)
    detail: Dict[str, Any] = field(default_factory=dict)
    observation: Optional[Dict[str, Any]] = None
    pass_id: str = ""
    error: str = ""
    rationale: str = ""

    def to_dict(self) -> Dict[str, Any]:
        payload = {
            "case_id": self.case_id,
            "app_id": self.app_id,
            "probe": self.probe,
            "wstg": self.wstg,
            "layer": self.layer,
            "family": self.family,
            "expected": self.expected,
            "observed": self.observed,
            "matched": self.matched,
            "security_relevant": self.security_relevant,
            "rationale": self.rationale,
            "requests": self.requests,
            "facts": self.facts,
            "detail": self.detail,
            "pass_id": self.pass_id,
        }
        if self.error:
            payload["error"] = self.error
        return payload


def _match(case: BenchmarkCase, observed: str) -> Optional[bool]:
    if case.layer == "coverage":
        return None
    return observed == case.expect


def _dir_size(root: Path) -> Tuple[int, int]:
    files = 0
    total = 0
    if not root.exists():
        return (0, 0)
    for path in root.rglob("*"):
        if path.is_file():
            files += 1
            try:
                total += path.stat().st_size
            except OSError:
                pass
    return (files, total)


def _run_pass(pass_id: str, state_root: Path,
              stack: ExitStack) -> Tuple[List[CaseResult], Dict[str, Tuple[int, int]]]:
    servers: Dict[str, FixtureServer] = {}
    for app in APPS:
        server = stack.enter_context(FixtureServer(app))
        servers[app.app_id] = server
    clients = {app_id: BenchmarkClient(pass_id) for app_id in servers}
    results: List[CaseResult] = []
    try:
        for case in CASES:
            app = APPS_BY_ID[case.app_id]
            app_root = Path(state_root) / pass_id / app.app_id
            if case.layer == "coverage":
                results.append(CaseResult(
                    case_id=case.case_id, app_id=case.app_id, probe=case.probe,
                    wstg=case.wstg, layer=case.layer, family=case.family,
                    expected=case.expect, observed="untested", matched=None,
                    security_relevant=case.security_relevant, requests=0,
                    facts={"rationale": case.rationale}, pass_id=pass_id))
                continue
            probe = PROBES.get(case.probe)
            if probe is None:
                results.append(CaseResult(
                    case_id=case.case_id, app_id=case.app_id, probe=case.probe,
                    wstg=case.wstg, layer=case.layer, family=case.family,
                    expected=case.expect, observed="absent", matched=False,
                    security_relevant=case.security_relevant, requests=0,
                    detail={"error": "no probe registered"},
                    pass_id=pass_id, error="no probe registered"))
                continue
            try:
                outcome = probe(case, servers[case.app_id], clients[case.app_id],
                                app_root)
            except Exception as exc:  # noqa: BLE001 - a probe crash is a result
                results.append(CaseResult(
                    case_id=case.case_id, app_id=case.app_id, probe=case.probe,
                    wstg=case.wstg, layer=case.layer, family=case.family,
                    expected=case.expect, observed="error", matched=False,
                    security_relevant=case.security_relevant, requests=0,
                    detail={"exception": type(exc).__name__},
                    pass_id=pass_id, error="probe raised"))
                continue
            observed = str(outcome.get("observed", "absent"))
            results.append(CaseResult(
                case_id=case.case_id,
                app_id=case.app_id,
                probe=case.probe,
                wstg=case.wstg,
                layer=case.layer,
                family=case.family,
                expected=case.expect,
                observed=observed,
                matched=_match(case, observed),
                security_relevant=case.security_relevant,
                requests=int(outcome.get("requests", 0)),
                facts=dict(outcome.get("facts") or {}),
                detail=dict(outcome.get("detail") or {}),
                observation=outcome.get("observation"),
                pass_id=pass_id,
            ))
    finally:
        for client in clients.values():
            client.close()
    rationale_by_case = {case.case_id: case.rationale for case in CASES}
    for row in results:
        row.rationale = rationale_by_case.get(row.case_id, "")
    growth: Dict[str, Tuple[int, int]] = {}
    for app in APPS:
        growth[app.app_id] = _dir_size(Path(state_root) / pass_id / app.app_id)
    return results, growth


# ---------------------------------------------------------------------------
# Metrics
# ---------------------------------------------------------------------------


def _rate(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return round(numerator / denominator, 6)


def _family_metrics(rows: Sequence[CaseResult]) -> Dict[str, Any]:
    tp = fp = fn = tn = 0
    expected_inconclusive_matched = 0
    unexpected_inconclusive = 0
    inventory: List[Dict[str, Any]] = []
    for row in rows:
        observed = row.observed
        expected = row.expected
        if expected == "inconclusive":
            if observed == "inconclusive":
                expected_inconclusive_matched += 1
            else:
                unexpected_inconclusive += 1
            inventory.append(row.to_dict())
            continue
        if observed == "indicator_observed" and expected == "indicator_observed":
            tp += 1
        elif observed == "indicator_observed" and expected != "indicator_observed":
            fp += 1
        elif observed != "indicator_observed" and expected == "indicator_observed":
            fn += 1
        elif observed == "not_indicated" and expected == "not_indicated":
            tn += 1
        else:
            # e.g. observed "inconclusive"/"absent"/"error" where a definite
            # answer was declared: that is a miss, and it stays visible.
            fn += 1
        inventory.append(row.to_dict())
    return {
        "total": len(rows),
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "expected_inconclusive_matched": expected_inconclusive_matched,
        "unexpected_inconclusive": unexpected_inconclusive,
        "observation_precision": _rate(tp, tp + fp),
        "observation_recall": _rate(tp, tp + fn),
        "false_positive_rate": _rate(fp, fp + tn),
        "cases": inventory,
    }


def _oracle_metrics(rows: Sequence[CaseResult]) -> Dict[str, Any]:
    signal_expected = {"potential", "confirmed"}
    exact = 0
    tp = fp = fn = tn = 0
    inventory: List[Dict[str, Any]] = []
    for row in rows:
        observed = row.observed
        expected = row.expected
        if row.family == "parameter_pollution":
            # The binding outcome is a four-way deterministic classification;
            # an exact match is the only honest test.
            if observed == expected:
                exact += 1
        else:
            if observed == expected:
                exact += 1
            if observed in signal_expected and expected in signal_expected:
                tp += 1
            elif observed in signal_expected and expected not in signal_expected:
                fp += 1
            elif observed not in signal_expected and expected in signal_expected:
                fn += 1
            else:
                tn += 1
        inventory.append(row.to_dict())
    return {
        "total": len(rows),
        "exact_match": exact,
        "exact_match_rate": _rate(exact, len(rows)),
        "violation_true_positive": tp,
        "violation_false_positive": fp,
        "violation_false_negative": fn,
        "violation_true_negative": tn,
        "violation_precision": _rate(tp, tp + fp),
        "violation_recall": _rate(tp, tp + fn),
        "cases": inventory,
    }


def _emitted_signals(results: Sequence[CaseResult]) -> List[CaseResult]:
    signals = []
    for row in results:
        if row.layer == "family" and row.observed == "indicator_observed":
            signals.append(row)
        elif row.layer == "oracle" and row.observed in ("potential", "confirmed"):
            signals.append(row)
    return signals


def _metrics(results: Sequence[CaseResult], *,
             state_growth: Mapping[str, Tuple[int, int]]) -> Dict[str, Any]:
    family_rows = [r for r in results if r.layer == "family"]
    oracle_rows = [r for r in results if r.layer == "oracle"]
    coverage_rows = [r for r in results if r.layer == "coverage"]
    family = _family_metrics(family_rows)
    oracle = _oracle_metrics(oracle_rows)

    emitted = _emitted_signals(results)
    security_relevant = [r for r in emitted if r.security_relevant]
    non_security = [r for r in emitted if not r.security_relevant]

    # Observation-level precision across both layers.
    tp = family["true_positive"] + oracle["violation_true_positive"]
    fp = family["false_positive"] + oracle["violation_false_positive"]
    fn = family["false_negative"] + oracle["violation_false_negative"]
    tn = family["true_negative"] + oracle["violation_true_negative"]

    applicable = sorted({cap for row in results if row.layer != "coverage"
                         for cap in PROBE_CAPABILITIES.get(row.probe, ())})
    exercised = sorted({cap for row in results if row.layer != "coverage"
                        and row.observed not in ("error", "absent")
                        for cap in PROBE_CAPABILITIES.get(row.probe, ())})
    registered = _registered_capabilities()

    first_signal: Dict[str, Any] = {}
    for app_id in sorted({row.app_id for row in results if row.layer != "coverage"}):
        ordered = [row for row in results
                   if row.app_id == app_id and row.layer != "coverage"]
        cursor = 0
        found: Optional[Dict[str, Any]] = None
        for row in ordered:
            cursor += row.requests
            # Only a ground-truth-agreeing, security-relevant signal counts.
            # A fixed or negative app must report None: its correct result is
            # the absence of a signal, and folding discovery indicators into
            # this metric would make a clean app look "reached in N requests".
            if row.matched and row.security_relevant and row.observed in (
                    "indicator_observed", "potential", "confirmed"):
                found = {"case_id": row.case_id, "requests": cursor,
                         "observed": row.observed}
                break
        first_signal[app_id] = found

    planned = sum(PROBE_PLANNED_REQUESTS.get(case.probe, 1) for case in CASES
                  if case.layer != "coverage")
    executed = sum(row.requests for row in results)

    growth_by_app = {app_id: {"files": files, "bytes": total}
                     for app_id, (files, total) in sorted(state_growth.items())}
    growth_totals = {
        "files": sum(value["files"] for value in growth_by_app.values()),
        "bytes": sum(value["bytes"] for value in growth_by_app.values()),
    }

    untested = [{
        "case_id": row.case_id,
        "wstg": row.wstg,
        "family": row.family,
        "reason": str(row.facts.get("rationale", "")),
        "production_status": str(row.facts.get("production_status", "")),
        "production_reason": str(row.facts.get("production_reason", "")),
    } for row in coverage_rows]

    return {
        "cases": len(results),
        "family": {k: v for k, v in family.items() if k != "cases"},
        "oracle": {k: v for k, v in oracle.items() if k != "cases"},
        "family_cases": family["cases"],
        "oracle_cases": oracle["cases"],
        "overall_observation": {
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
            "true_negative": tn,
            "observation_precision": _rate(tp, tp + fp),
            "observation_recall": _rate(tp, tp + fn),
            "false_positive_rate": _rate(fp, fp + tn),
        },
        "signals": {
            "emitted": len(emitted),
            "security_relevant": len(security_relevant),
            "non_security": [
                {"case_id": row.case_id, "app_id": row.app_id,
                 "family": row.family, "observed": row.observed,
                 "expected": row.expected, "rationale": row.rationale}
                for row in non_security
            ],
            "security_signal_precision": _rate(
                len(security_relevant), len(emitted)),
            "candidate_promotions": 0,
            "candidate_promotion_note": (
                "the candidate chain is outside this harness; an indicator or "
                "verdict is an observation, not a candidate"),
        },
        "capability_utilization": {
            "applicable": applicable,
            "exercised": exercised,
            "applicable_count": len(applicable),
            "exercised_count": len(exercised),
            "of_applicable": _rate(len(exercised), len(applicable)),
            "registered_count": len(registered),
            "of_registered": _rate(len(exercised), len(registered)),
        },
        "time_to_first_supported_signal": first_signal,
        "operator_interventions_per_campaign": 0,
        "operator_intervention_note": (
            "the benchmark is unattended; the ground truth and fixtures are "
            "authored once, not per campaign"),
        "request_efficiency": {
            "executed_requests": executed,
            "planned_minimum": planned,
            "ratio": _rate(executed, planned),
            "probe_plan": dict(PROBE_PLANNED_REQUESTS),
        },
        "state_growth": {
            "total_files": growth_totals["files"],
            "total_bytes": growth_totals["bytes"],
            "by_app": growth_by_app,
        },
        "coverage": [{
            "case_id": row.case_id,
            "wstg": row.wstg,
            "family": row.family,
            "reason": str(row.facts.get("rationale", "")),
            "production_status": str(row.facts.get("production_status", "")),
            "production_reason": str(row.facts.get("production_reason", "")),
        } for row in coverage_rows],
        "applicable_but_untested": untested,
        "wstg_covered": sorted({case.wstg for case in CASES
                                if case.layer != "coverage"}),
    }


def _reproduction(results_a: Sequence[CaseResult],
                  results_b: Sequence[CaseResult]) -> Dict[str, Any]:
    by_id = {row.case_id: row for row in results_b}
    outcome_matches = 0
    outcome_compared = 0
    observation_same = 0
    observation_compared = 0
    detail: List[Dict[str, Any]] = []
    for row in results_a:
        other = by_id.get(row.case_id)
        if other is None or row.layer == "coverage":
            continue
        outcome_compared += 1
        same_outcome = row.observed == other.observed
        same_facts = row.facts == other.facts
        if same_outcome:
            outcome_matches += 1
        comparison = None
        if row.observation and other.observation:
            observation_compared += 1
            comparison = compare_response_observations(
                row.observation, other.observation)
            if comparison.get("verdict") == "SAME":
                observation_same += 1
        detail.append({
            "case_id": row.case_id,
            "outcome_match": same_outcome,
            "facts_match": same_facts,
            "observation_verdict": (comparison or {}).get("verdict", ""),
        })
    return {
        "outcome_compared": outcome_compared,
        "outcome_matches": outcome_matches,
        "outcome_reproduction_rate": _rate(outcome_matches, outcome_compared),
        "observation_compared": observation_compared,
        "observation_same": observation_same,
        "observation_reproduction_rate": _rate(observation_same,
                                               observation_compared),
        "cases": detail,
    }


# ---------------------------------------------------------------------------
# Public entry points
# ---------------------------------------------------------------------------


def validate_benchmark_contract() -> Tuple[str, ...]:
    """Static invariants for the corpus and the probe registry."""
    problems = list(validate_ground_truth())
    for case in CASES:
        if case.layer == "coverage":
            continue
        if case.probe not in PROBES:
            problems.append("%s names unregistered probe %s"
                            % (case.case_id, case.probe))
        if case.probe not in PROBE_CAPABILITIES:
            problems.append("%s has no capability mapping" % case.case_id)
    for probe, capabilities in PROBE_CAPABILITIES.items():
        if probe not in PROBES:
            problems.append("capability mapping names unknown probe %s" % probe)
        for capability in capabilities:
            if capability not in _registered_capabilities():
                problems.append("probe %s names unregistered capability %s"
                                % (probe, capability))
    ids = [case.case_id for case in CASES]
    if len(ids) != len(set(ids)):
        problems.append("case ids are not unique")
    if not any(case.layer == "coverage" for case in CASES):
        problems.append("the corpus declares no applicable-but-untested class")
    return tuple(problems)


def run_benchmark(*, output_dir: Optional[str] = None,
                  passes: int = 2) -> Dict[str, Any]:
    """Run the corpus and return the report.  Two passes by default."""
    problems = validate_benchmark_contract()
    if problems:
        raise ValueError("benchmark contract is invalid: " + "; ".join(problems))
    if passes < 1:
        raise ValueError("passes must be at least 1")

    if output_dir:
        root = Path(output_dir)
        root.mkdir(parents=True, exist_ok=True)
        state_root = root / "state"
    else:
        state_root = Path(tempfile.mkdtemp(prefix="bbh-w6-benchmark-state-"))

    started = time.time()
    stack = ExitStack()
    try:
        results_a, growth_a = _run_pass("pass1", state_root, stack)
        results_b: List[CaseResult] = []
        growth_b: Dict[str, Tuple[int, int]] = {}
        reproduction: Dict[str, Any] = {}
        if passes > 1:
            results_b, growth_b = _run_pass("pass2", state_root, stack)
            reproduction = _reproduction(results_a, results_b)
    finally:
        stack.close()
    elapsed = time.time() - started

    coverage = coverage_assertions()
    for row in results_a:
        if row.layer == "coverage" and row.family in coverage:
            row.facts["production_status"] = coverage[row.family][
                "production_status"]
            row.facts["production_reason"] = coverage[row.family]["reason"]

    metrics = _metrics(results_a, state_growth=growth_a)
    metrics_b = None
    if results_b:
        metrics_b = _metrics(results_b, state_growth=growth_b)
        # Determinism is measured on the result-bearing fields only; state
        # bytes may include timing-free but path-dependent names.
        deterministic = all(
            metrics[key] == metrics_b[key] for key in (
                "family", "oracle", "overall_observation", "signals",
                "capability_utilization", "request_efficiency"))
    else:
        deterministic = None
    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "elapsed_seconds": round(elapsed, 3),
        "fixture_state_root": str(state_root),
        "corpus": {
            "cases": len(CASES),
            "apps": [app.app_id for app in APPS],
            "wstg_references": sorted({case.wstg for case in CASES}),
            "out_of_scope_wstg": {
                "WSTG-INFO-01": "search-engine discovery is not an application capability",
                "WSTG-INFO-02": "fingerprinting is transport metadata, not a research probe",
                "WSTG-CONF-05": "admin-interface enumeration needs a real deployment",
            },
        },
        "metrics": metrics,
        "state_growth_pass2": ({
            "by_app": {app_id: {"files": files, "bytes": total}
                       for app_id, (files, total) in sorted(growth_b.items())},
            "total_files": sum(f for f, _ in growth_b.values()),
            "total_bytes": sum(t for _, t in growth_b.values()),
        } if growth_b else {}),
        "reproduction": reproduction,
        "deterministic": deterministic,
        "passes": passes,
        "limitations": [
            "the request path is a counted local HTTP client, not the "
            "envelope/guardian execution path; authorization is measured by "
            "the acceptance suite, not here",
            "fixture identities are synthetic loopback labels and are never "
            "resolved through the operator credential store",
            "family indicators and differential verdicts are observations; "
            "this harness does not run the candidate chain and reports zero "
            "candidate promotions",
            "no live target is contacted and no external tool is required",
        ],
    }
    if output_dir:
        path = Path(output_dir) / "benchmark-report.json"
        path.write_text(json.dumps(report, indent=2, sort_keys=True),
                        encoding="utf-8")
        report["report_path"] = str(path)
    return report


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the W6 offline acceptance benchmark.")
    parser.add_argument("--output", default="",
                        help="directory for the report and fixture state")
    parser.add_argument("--passes", type=int, default=2,
                        help="measurement passes (>=2 measures reproduction)")
    args = parser.parse_args(argv)
    report = run_benchmark(output_dir=args.output or None,
                           passes=args.passes)
    metrics = report["metrics"]
    overall = metrics["overall_observation"]
    print("W6 BENCHMARK %s" % report["schema_version"])
    print("cases: %d  apps: %d  wstg: %d"
          % (metrics["cases"], len(report["corpus"]["apps"]),
             len(report["corpus"]["wstg_references"])))
    print("observation precision: %s  recall: %s  fp_rate: %s"
          % (overall["observation_precision"],
             overall["observation_recall"],
             overall["false_positive_rate"]))
    print("signals emitted: %d  security-relevant: %d  candidate promotions: %d"
          % (metrics["signals"]["emitted"],
             metrics["signals"]["security_relevant"],
             metrics["signals"]["candidate_promotions"]))
    print("reproduction: %s (%d/%d outcomes)"
          % (report["reproduction"].get("outcome_reproduction_rate"),
             report["reproduction"].get("outcome_matches", 0),
             report["reproduction"].get("outcome_compared", 0)))
    print("deterministic: %s" % report["deterministic"])
    print("state root: %s" % report["fixture_state_root"])
    if report.get("report_path"):
        print("report: %s" % report["report_path"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
