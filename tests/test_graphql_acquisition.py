"""GraphQL read-only discovery tests.

A schema artifact and a documented operation document are classified offline.
The semantic distinction between query and mutation is proven three ways: the
schema's own root types, the operation keyword, and the refusal that a mutation
cannot pass a read-only approval.  This adapter exposes no transport, so
"cannot execute" is structural.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from agent.acquisition_contracts import (  # noqa: E402
    BlockerCode, ExecutionClass, approval_with_action, read_only_approval)
from agent.graphql_acquisition import (  # noqa: E402
    GraphQLOperationType, GraphQLReadOnlyViolation, assert_read_only,
    capture_graphql_shape, inventory_from_operation_document,
    inventory_from_schema_artifact, plan_graphql_operations,
    plan_single_operation, schema_publication)


def _schema_artifact() -> dict:
    return {"__schema": {
        "queryType": {"name": "Query"},
        "mutationType": {"name": "Mutation"},
        "subscriptionType": {"name": "Subscription"},
        "types": [
            {"kind": "OBJECT", "name": "Query", "fields": [
                {"name": "me", "args": [], "description": "current user",
                 "type": {"kind": "OBJECT", "name": "User"}},
                {"name": "search", "args": [
                    {"name": "q", "defaultValue": None,
                     "type": {"kind": "NON_NULL",
                              "ofType": {"kind": "SCALAR", "name": "String"}}},
                    {"name": "page", "defaultValue": "1",
                     "type": {"kind": "SCALAR", "name": "Int"}},
                ], "type": {"kind": "OBJECT", "name": "Results"}},
            ]},
            {"kind": "OBJECT", "name": "Mutation", "fields": [
                {"name": "updateItem", "args": [
                    {"name": "input",
                     "type": {"kind": "INPUT_OBJECT", "name": "ItemInput"}},
                ], "type": {"kind": "OBJECT", "name": "Item"}},
                {"name": "deleteItem", "args": [
                    {"name": "id",
                     "type": {"kind": "SCALAR", "name": "ID"}},
                ], "type": {"kind": "SCALAR", "name": "Boolean"}},
            ]},
            {"kind": "OBJECT", "name": "Subscription", "fields": [
                {"name": "itemChanged", "args": [],
                 "type": {"kind": "OBJECT", "name": "Item"}},
            ]},
            {"kind": "INPUT_OBJECT", "name": "ItemInput", "inputFields": [
                {"name": "id", "type": {"kind": "SCALAR", "name": "ID"}},
                {"name": "name", "type": {"kind": "SCALAR", "name": "String"}},
            ]},
        ]}}


# -- schema classification --------------------------------------------------


def test_every_root_field_is_classified_by_its_root_type() -> None:
    inventory = inventory_from_schema_artifact(
        _schema_artifact(), endpoint="https://app.test/graphql",
        source_reference="lauth-schema-1")
    assert inventory.query_type == "Query"
    assert inventory.mutation_type == "Mutation"
    assert inventory.subscription_type == "Subscription"
    kinds = {(op.operation_type.value, op.field_name) for op in
             inventory.operations}
    assert ("query", "me") in kinds
    assert ("query", "search") in kinds
    assert ("mutation", "updateItem") in kinds
    assert ("mutation", "deleteItem") in kinds
    assert ("subscription", "itemChanged") in kinds
    assert len(inventory.query_operations) == 2
    assert len(inventory.mutation_operations) == 2
    assert len(inventory.subscription_operations) == 1
    search = next(op for op in inventory.operations if op.field_name == "search")
    assert search.args[0].name == "q"
    assert search.args[0].type == "String!"
    assert search.args[1].has_default is True
    assert inventory.input_types[0].name == "ItemInput"
    assert ("name", "String") in inventory.input_types[0].fields
    assert inventory.to_dict()["requests_made"] == 0


def test_a_missing_mutation_root_is_a_normal_schema() -> None:
    artifact = _schema_artifact()
    artifact["__schema"]["mutationType"] = None
    artifact["__schema"]["subscriptionType"] = None
    inventory = inventory_from_schema_artifact(
        artifact, endpoint="https://app.test/graphql")
    assert inventory.mutation_type == ""
    assert inventory.mutation_operations == ()
    assert len(inventory.query_operations) == 2


def test_a_malformed_artifact_is_refused() -> None:
    with pytest.raises(Exception):
        inventory_from_schema_artifact({}, endpoint="https://app.test/graphql")
    with pytest.raises(Exception):
        inventory_from_schema_artifact(
            {"__schema": {"queryType": {"name": "Query"}}},
            endpoint="https://app.test/graphql")


# -- the read-only boundary -------------------------------------------------


def test_a_mutation_cannot_execute_under_a_read_only_query_approval() -> None:
    inventory = inventory_from_schema_artifact(
        _schema_artifact(), endpoint="https://app.test/graphql")
    read_approval = read_only_approval("lauth-read-only")
    for mutation in inventory.mutation_operations:
        with pytest.raises(GraphQLReadOnlyViolation) as excinfo:
            assert_read_only(mutation, read_approval)
        assert excinfo.value.code == BlockerCode.MUTATION_BLOCKED
        with pytest.raises(GraphQLReadOnlyViolation):
            plan_single_operation(mutation, read_approval)
    # A subscription is refused even more bluntly.
    subscription = inventory.subscription_operations[0]
    with pytest.raises(GraphQLReadOnlyViolation) as excinfo:
        assert_read_only(subscription, read_approval)
    assert excinfo.value.code == BlockerCode.SUBSCRIPTION_BLOCKED
    # A query passes the read-only check; it is still not executable here.
    query_plan = plan_single_operation(
        inventory.query_operations[0], read_approval)
    assert query_plan["executable"] is False
    assert query_plan["transport"] == "none"
    assert query_plan["requires_execution_capability"]


def test_a_mutation_needs_the_exact_fingerprint_not_a_class_permission() -> None:
    inventory = inventory_from_schema_artifact(
        _schema_artifact(), endpoint="https://app.test/graphql")
    mutation = inventory.mutation_operations[0]
    wrong = approval_with_action("lauth", "gqop-" + "0" * 24)
    with pytest.raises(GraphQLReadOnlyViolation):
        assert_read_only(mutation, wrong)
    exact = approval_with_action("lauth", mutation.operation_fingerprint)
    assert_read_only(mutation, exact)
    # Even a cleared mutation remains a plan, never an execution.
    plan = plan_single_operation(mutation, exact)
    assert plan["executable"] is False
    assert plan["contract"]["permitted"] is True


def test_an_unknown_operation_type_is_never_treated_as_a_read() -> None:
    from agent.graphql_acquisition import GraphQLOperation
    unknown = GraphQLOperation(
        operation_type=GraphQLOperationType.UNKNOWN, field_name="mystery",
        endpoint="https://app.test/graphql")
    with pytest.raises(GraphQLReadOnlyViolation) as excinfo:
        assert_read_only(unknown, read_only_approval("lauth"))
    assert excinfo.value.code == BlockerCode.UNKNOWN_OPERATION_TYPE


# -- bundle publication -----------------------------------------------------


def test_queries_are_planner_ready_and_writes_are_blocked() -> None:
    inventory = inventory_from_schema_artifact(
        _schema_artifact(), endpoint="https://app.test/graphql",
        source_reference="lauth-schema-1")
    bundle = plan_graphql_operations(
        inventory, program_id="prog", asset="app.test",
        request_id="req-graphql", authorization_id="lauth-1",
        approval=read_only_approval("lauth-1"))
    planner = bundle.planner_candidates()
    assert {c.name for c in planner if c.kind == "graphql_operation"} == {
        "me", "search"}
    assert {c.name for c in planner if c.kind == "parameter"} == {"q", "page"}
    writes = [c for c in bundle.candidates
              if c.location == "graphql_mutation"]
    assert {c.name for c in writes} == {"updateItem", "deleteItem"}
    assert all(c.execution.permitted is False for c in writes)
    codes = {b.get("code") for b in bundle.blocked}
    assert BlockerCode.MUTATION_BLOCKED in codes
    assert BlockerCode.SUBSCRIPTION_BLOCKED in codes
    assert bundle.requests_made == 0
    publication = schema_publication(inventory, bundle=bundle)
    assert publication["semantic_type"] == "graphql_input_definition"
    # A schema artifact without an authorization reference is evidence-
    # required, never claimable.
    unauth = plan_graphql_operations(
        inventory, program_id="prog", asset="app.test",
        approval=read_only_approval("lauth-1"))
    assert schema_publication(inventory, bundle=unauth)["status"] == \
        "evidence_required"
    assert schema_publication(inventory, bundle=bundle)["status"] == \
        "claimable"


def test_no_mutation_semantic_is_ever_claimed() -> None:
    inventory = inventory_from_schema_artifact(
        _schema_artifact(), endpoint="https://app.test/graphql",
        source_reference="lauth-schema-1")
    bundle = plan_graphql_operations(
        inventory, program_id="prog", asset="app.test",
        authorization_id="lauth-1", approval=read_only_approval("lauth-1"))
    publication = schema_publication(inventory, bundle=bundle)
    assert publication["semantic_type"] != "graphql_mutation"
    mutation_candidates = [c for c in bundle.candidates
                           if c.location == "graphql_mutation"]
    assert mutation_candidates
    assert all(c.execution.permitted is False
               for c in mutation_candidates)


# -- documented operation documents -----------------------------------------


def test_a_documented_mutation_document_is_classified_and_refused() -> None:
    text = (
        "query Search($q: String!) {\n"
        "  search(q: $q) { id name }\n"
        "}\n"
        "mutation Save($input: ItemInput!) {\n"
        "  updateItem(input: $input) { id }\n"
        "}\n")
    inventory = inventory_from_operation_document(
        text, endpoint="https://app.test/graphql")
    kinds = {(op.operation_type.value, op.field_name) for op in
             inventory.operations}
    assert ("query", "Search") in kinds, kinds
    assert ("mutation", "Save") in kinds, kinds
    query = next(op for op in inventory.operations
                 if op.operation_type is GraphQLOperationType.QUERY)
    mutation = next(op for op in inventory.operations
                    if op.operation_type is GraphQLOperationType.MUTATION)
    assert query.selected_fields[:1] == ("search",)
    assert mutation.selected_fields[:1] == ("updateItem",)
    assert_read_only(query, read_only_approval("lauth"))
    with pytest.raises(GraphQLReadOnlyViolation):
        assert_read_only(mutation, read_only_approval("lauth"))


def test_an_anonymous_shorthand_document_is_a_query() -> None:
    inventory = inventory_from_operation_document(
        "{ me { id } }", endpoint="https://app.test/graphql")
    assert len(inventory.operations) == 1
    assert inventory.operations[0].operation_type is GraphQLOperationType.QUERY
    assert_read_only(inventory.operations[0], read_only_approval("lauth"))


def test_a_documented_mutation_is_blocked_in_the_bundle() -> None:
    text = "mutation Save { updateItem(input: {}) { id } }"
    inventory = inventory_from_operation_document(
        text, endpoint="https://app.test/graphql")
    bundle = plan_graphql_operations(
        inventory, program_id="prog", asset="app.test",
        approval=read_only_approval("lauth-1"))
    assert bundle.planner_candidates() == ()
    assert any(b.get("code") == BlockerCode.MUTATION_BLOCKED
               for b in bundle.blocked)


# -- request-shape capture (used by the browser adapter) --------------------


def test_a_blocked_graphql_request_yields_only_names_and_types() -> None:
    shape = capture_graphql_shape(
        '{"query":"mutation Save($id: ID!, $name: String) '
        '{ updateItem(id: $id) { id name } }",'
        '"variables":{"id":"SECRET-ID","name":"SECRET-NAME"}}',
        "application/json", "https://app.test/graphql?token=SECRET-TOKEN")
    assert shape["graphql"] is True
    assert shape["operation_type"] == "mutation"
    assert shape["operation_name"] == "Save"
    assert "updateItem" in shape["field_names"]
    assert shape["variable_names"] == ["id", "name"]
    serialized = str(shape)
    assert "SECRET-ID" not in serialized
    assert "SECRET-NAME" not in serialized
    assert "SECRET-TOKEN" not in serialized


def test_a_query_shaped_request_is_captured_as_a_query() -> None:
    shape = capture_graphql_shape(
        '{"query":"query Q($q: String!) { search(q: $q) { id } }"}',
        "application/json", "https://app.test/graphql")
    assert shape["operation_type"] == "query"
    assert shape["operation_name"] == "Q"
    assert shape["variable_names"] == ["q"]


def test_a_plain_json_body_is_not_graphql() -> None:
    shape = capture_graphql_shape(
        '{"term":"secret-term"}', "application/json",
        "https://app.test/api/save")
    assert shape["graphql"] is False
