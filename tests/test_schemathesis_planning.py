"""Schemathesis evaluation and read-only planning tests.

The evaluation is recorded as data.  The read-only case generator produces one
value-free GET/HEAD description per operation, and the Guardian gate refuses
everything until the real Guardian clears it.  A cleared plan is still only a
plan: ``executable`` stays False and execution belongs to the canonical driver.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.acquisition_contracts import (  # noqa: E402
    BlockerCode, read_only_approval)
from agent.guardian import Guardian  # noqa: E402
from agent.openapi_acquisition import (  # noqa: E402
    load_openapi_document, openapi_to_bundle)
from agent.schemathesis_planning import (  # noqa: E402
    evaluate_schemathesis, generate_read_only_cases, guardian_gate,
    probe_schemathesis)


def _document() -> dict:
    return {
        "openapi": "3.0.3",
        "info": {"title": "Planner Fixture", "version": "1.0.0"},
        "servers": [{"url": "https://app.test/api"}],
        "paths": {
            "/items": {
                "get": {
                    "operationId": "listItems",
                    "parameters": [
                        {"name": "page", "in": "query",
                         "schema": {"type": "integer"}},
                        {"name": "q", "in": "query",
                         "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
                "post": {
                    "operationId": "createItem",
                    "requestBody": {"content": {"application/json": {
                        "schema": {"type": "object", "properties": {
                            "name": {"type": "string"}}}}}},
                    "responses": {"200": {"description": "ok"}},
                },
            },
            "/items/{itemId}": {
                "get": {
                    "operationId": "getItem",
                    "parameters": [
                        {"name": "itemId", "in": "path", "required": True,
                         "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
                "delete": {
                    "operationId": "deleteItem",
                    "parameters": [
                        {"name": "itemId", "in": "path", "required": True,
                         "schema": {"type": "string"}},
                    ],
                    "responses": {"200": {"description": "ok"}},
                },
            },
        },
    }


def _bundle():
    parsed = load_openapi_document(_document())
    return openapi_to_bundle(
        parsed, program_id="prog", asset="app.test",
        asset_hosts=("app.test",), authorization_id="lauth-1",
        approval=read_only_approval("lauth-1"))


# -- the evaluation ---------------------------------------------------------


def test_the_evaluation_is_recorded_and_not_adopted() -> None:
    evaluation = evaluate_schemathesis()
    record = evaluation.to_dict()
    assert record["schema_version"] == "bbh-schemathesis-evaluation-v1"
    assert record["adopted"] is False
    assert record["verdict"] == "NOT_ADOPTED_AS_DISPATCHER"
    assert record["requests_made"] == 0
    joined = " ".join(record["reasons"])
    # The decisive reasons are design constraints, not just an absent package.
    assert "single_boundary_conflict" in joined
    assert "write_by_default" in joined
    assert "values_are_not_provenance" in joined
    assert record["substitute"] == "generate_read_only_cases"
    assert any("GET/HEAD" in item for item in record["safe_scope"])
    assert any("write" in item for item in record["unsupported_scope"])


def test_the_probe_reports_availability_without_importing_the_runner() -> None:
    probe = probe_schemathesis()
    assert set(probe) == {"available", "version", "error"}
    if not probe["available"]:
        # The absence reason is recorded, and the verdict still stands.
        assert evaluate_schemathesis().adopted is False


# -- the read-only case generator ------------------------------------------


def test_one_value_free_read_case_per_read_endpoint() -> None:
    bundle = _bundle()
    plans = generate_read_only_cases(bundle)
    methods = {plan.method for plan in plans}
    assert methods == {"GET"}, methods
    targets = sorted(plan.route_template for plan in plans)
    assert targets == ["/api/items", "/api/items/{id}"], targets
    list_case = next(plan for plan in plans
                     if plan.route_template == "/api/items")
    assert list_case.parameter_names == ("page", "q")
    record = list_case.to_dict()
    assert record["values"] == "<not-generated>"
    assert record["executable"] is False
    assert record["execution_requires"] == \
        "canonical_driver_and_exact_approval"
    # No write operation became a case.
    assert all("save" not in plan.route_template and
               "create" not in plan.route_template for plan in plans)
    assert bundle.blocked  # the writes are refused, not silently dropped


def test_the_case_bound_is_respected() -> None:
    plans = generate_read_only_cases(_bundle(), max_cases=1)
    assert len(plans) == 1
    with pytest.raises(Exception):
        generate_read_only_cases(_bundle(), max_cases=0)


def test_a_bundle_without_read_approval_yields_no_cases() -> None:
    parsed = load_openapi_document(_document())
    bundle = openapi_to_bundle(
        parsed, program_id="prog", asset="app.test",
        asset_hosts=("app.test",), approval=None)
    assert generate_read_only_cases(bundle) == ()


# -- the Guardian gate ------------------------------------------------------


def test_no_guardian_means_no_cleared_plan() -> None:
    plans = generate_read_only_cases(_bundle())
    gate = guardian_gate(plans)
    assert gate.guardian_available is False
    assert gate.cleared == ()
    assert len(gate.refused) == len(plans)
    assert all(item["code"] == BlockerCode.GUARDIAN_UNAVAILABLE
               for item in gate.refused)
    assert gate.to_dict()["execution_performed"] is False


def test_the_real_guardian_refuses_without_an_envelope() -> None:
    plans = generate_read_only_cases(_bundle())
    gate = guardian_gate(plans, guardian=Guardian(),
                         capability_id="controlled_openapi_schema_observation")
    assert gate.guardian_available is True
    assert gate.cleared == ()
    assert len(gate.refused) == len(plans)
    assert all(item["code"] == BlockerCode.GUARDIAN_REFUSED
               for item in gate.refused)


def test_a_cleared_plan_is_still_only_a_plan() -> None:
    class _AllowAll:
        def check_authorization(self, **kwargs):
            return True

    plans = generate_read_only_cases(_bundle())
    gate = guardian_gate(plans, guardian=_AllowAll())
    assert gate.guardian_available is True
    assert len(gate.cleared) == len(plans)
    for plan in gate.cleared:
        assert plan.to_dict()["executable"] is False


def test_a_raising_guardian_is_a_refusal_not_a_crash() -> None:
    class _Broken:
        def check_authorization(self, **kwargs):
            raise RuntimeError("boom")

    plans = generate_read_only_cases(_bundle())
    gate = guardian_gate(plans, guardian=_Broken())
    assert gate.cleared == ()
    assert all(item["code"] == BlockerCode.GUARDIAN_REFUSED
               for item in gate.refused)
    assert all("RuntimeError" in item["detail"] for item in gate.refused)
