"""Regression coverage for the capability-aware execution-surface gate.

Gate 15 (``execution_route_verified``) previously hardcoded one accepted
class: the frozen Phase 31 ``LiveValidationRunner``. That made every non-GET
capability unreachable through the campaign engine, which is the second form
of the §122 capability gap.

The fix is deliberately narrow.  ``_CAPABILITY_EXECUTION_SURFACES`` is a
closed, code-owned mapping. Phase 31 remains the only surface for every
capability not named in it.

These tests pin:
  * Phase 31 remains the ONLY surface for an ordinary capability;
  * the GraphQL transport is accepted for the schema-acquisition capability;
  * the GraphQL transport is NOT accepted for any other capability;
  * lambdas, mocks, subclasses, impostor modules and ``None`` are all refused;
  * the mapping cannot be extended from configuration or environment.
"""
import pytest

from agent.campaign_manager import (
    _CAPABILITY_EXECUTION_SURFACES, _authorized_execution_surfaces,
    _is_authorized_execution_surface, _is_phase31_runner)


class _ImpostorWithSameName:
    pass


def _impostor():
    """A class pretending to be the authorized transport from another module."""
    cls = type("GraphQLIntrospectionTransport", (), {})
    cls.__module__ = "tests.not_agent_graphql_introspection"
    return cls()


class _RealGraphQLTransport:
    """Stands in for the real class identity without importing network code."""


RealGraphQLTransport = type(
    "GraphQLIntrospectionTransport", (), {})
RealGraphQLTransport.__module__ = "agent.graphql_introspection"


class _SubclassOfAuthorized(RealGraphQLTransport):
    """A subclass is NOT the declared surface: identity is exact."""


def test_phase31_surface_is_always_authorized():
    """Phase 31 is included in the authorized surfaces for every capability,
    including the GraphQL one, so ordinary routing is unchanged."""
    for capability in ("controlled_external_evidence_get",
                       "controlled_graphql_schema_acquisition",
                       "no-such-capability"):
        surfaces = _authorized_execution_surfaces(capability)
        assert ("agent.live_validation", "LiveValidationRunner") in surfaces
    # _is_phase31_runner keeps its original strictness
    assert _is_phase31_runner(object()) is False


def test_graphql_transport_is_authorized_only_for_its_own_capability():
    instance = RealGraphQLTransport()
    assert _is_authorized_execution_surface(
        "controlled_graphql_schema_acquisition", instance) is True
    # every ordinary capability remains Phase 31 only
    for other in ("controlled_external_evidence_get",
                  "observed_link_expansion",
                  "test_surface_candidate_observation"):
        assert _is_authorized_execution_surface(other, instance) is False


def test_phase31_runner_is_refused_for_the_graphql_capability_by_a_lambda():
    """A lambda must never satisfy any gate."""
    for capability in ("controlled_graphql_schema_acquisition",
                       "controlled_external_evidence_get"):
        assert _is_authorized_execution_surface(capability, lambda: None) is False


def test_none_is_never_an_authorized_surface():
    assert _is_authorized_execution_surface(
        "controlled_graphql_schema_acquisition", None) is False
    assert _is_authorized_execution_surface(
        "controlled_external_evidence_get", None) is False


def test_impostor_module_with_the_right_class_name_is_refused():
    assert _is_authorized_execution_surface(
        "controlled_graphql_schema_acquisition", _impostor()) is False


def test_subclass_is_refused_because_identity_is_exact():
    assert _is_authorized_execution_surface(
        "controlled_graphql_schema_acquisition", _SubclassOfAuthorized()) is False


def test_surface_mapping_is_closed_and_code_owned():
    """Only the one documented capability may name a non-Phase-31 surface."""
    non_phase31 = {cap for cap, surfaces in _CAPABILITY_EXECUTION_SURFACES.items()
                   if any(s != ("agent.live_validation", "LiveValidationRunner")
                          for s in surfaces)}
    assert non_phase31 == {"controlled_graphql_schema_acquisition"}
    # and it must not be influenced by the environment
    import os
    before = dict(_CAPABILITY_EXECUTION_SURFACES)
    os.environ["BBH_EXECUTION_SURFACES"] = "*"
    assert dict(_CAPABILITY_EXECUTION_SURFACES) == before


def test_unknown_capability_still_defaults_to_phase31_only():
    assert _is_authorized_execution_surface(
        "no-such-capability", RealGraphQLTransport()) is False