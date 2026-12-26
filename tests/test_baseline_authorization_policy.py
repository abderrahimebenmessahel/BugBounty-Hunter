"""Offline Phase 54 tests: policy decisions cannot become authority."""
from __future__ import annotations
from dataclasses import replace
import pytest
from agent.baseline_authorization_policy import (
    BaselineAuthorizationPolicyError, build_baseline_authorization_policy,
    decide_baseline_authorization_policy,
)
from tests.test_baseline_authorization_eligibility import granted, eligibility


def decision(tmp_path):
    repo, record, values = granted(tmp_path); eligible = eligibility(repo, record, values)
    policy = build_baseline_authorization_policy(eligible, expires_at="2026-09-08T12:02:00+00:00")
    program, intent, case, mission, packet, package = values
    return decide_baseline_authorization_policy(policy=policy, eligibility=eligible, repository=repo,
        program=program, scope_validator=__import__('tests.test_baseline_observation', fromlist=['validator']).validator(program),
        intent=intent, test_case=case, mission=mission, packet=packet, package=package, approval_record=record)


def test_exact_granted_eligibility_produces_deterministic_non_authorizing_pass(tmp_path):
    first, second = decision(tmp_path / 'a'), decision(tmp_path / 'b')
    assert first == second and first.policy_satisfied is True
    assert first.execution_authorized is False and first.request_budget == 1
    assert not hasattr(first, 'live_authorization') and not hasattr(first, 'provenance')


@pytest.mark.parametrize('field,value', [
    ('target_url','https://hackerone.com/other'), ('exact_path','/other'), ('method','POST'),
    ('credential_policy','TOKEN'), ('request_budget',0), ('allow_redirects',True),
    ('allow_query_expansion',True), ('allow_payload',True), ('execution_authorized',True),
    ('expires_at','2026-09-08T12:00:00+00:00'),
])
def test_non_exact_or_expired_policy_fails_closed(tmp_path, field, value):
    repo, record, values = granted(tmp_path); eligible = eligibility(repo, record, values)
    policy = replace(build_baseline_authorization_policy(eligible, expires_at='2026-09-08T12:02:00+00:00'), **{field:value})
    program, intent, case, mission, packet, package = values
    with pytest.raises(BaselineAuthorizationPolicyError):
        decide_baseline_authorization_policy(policy=policy, eligibility=eligible, repository=repo, program=program,
            scope_validator=__import__('tests.test_baseline_observation', fromlist=['validator']).validator(program), intent=intent,
            test_case=case, mission=mission, packet=packet, package=package, approval_record=record)


def test_tampered_eligibility_or_candidate_like_input_fails_closed(tmp_path):
    repo, record, values = granted(tmp_path); eligible = eligibility(repo, record, values)
    policy = build_baseline_authorization_policy(eligible, expires_at='2026-09-08T12:02:00+00:00')
    program, intent, case, mission, packet, package = values
    with pytest.raises(BaselineAuthorizationPolicyError):
        decide_baseline_authorization_policy(policy=policy, eligibility=replace(eligible, eligibility_id='forged'), repository=repo,
            program=program, scope_validator=__import__('tests.test_baseline_observation', fromlist=['validator']).validator(program), intent=intent,
            test_case=case, mission=mission, packet=packet, package=package, approval_record=record)
    source=open(__import__('agent.baseline_authorization_policy',fromlist=['x']).__file__,encoding='utf-8').read()
    for banned in ('LiveAuthorization(', 'ControlledExecutionGate(', 'import requests', 'import httpx', 'import socket'):
        assert banned not in source
