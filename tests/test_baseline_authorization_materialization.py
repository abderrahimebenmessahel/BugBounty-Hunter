"""Offline Phase 55 tests: materialization never becomes authorization."""
from __future__ import annotations
from dataclasses import replace
import pytest
from agent.baseline_authorization_materialization import (BASELINE_FUTURE_CAPABILITY, BaselineMaterializationError, materialize_baseline_authorization_input)
from agent.baseline_authorization_policy import build_baseline_authorization_policy, decide_baseline_authorization_policy
from tests.test_baseline_authorization_eligibility import granted, eligibility
from tests.test_baseline_observation import validator

def materialized(tmp_path):
    repo, record, values=granted(tmp_path); program,intent,case,mission,packet,package=values
    eligible=eligibility(repo,record,values); policy=build_baseline_authorization_policy(eligible,expires_at='2026-09-08T12:02:00+00:00')
    decision=decide_baseline_authorization_policy(policy=policy,eligibility=eligible,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)
    return materialize_baseline_authorization_input(policy=policy,policy_decision=decision,eligibility=eligible,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)

def test_exact_policy_pass_materializes_only_non_authorizing_input(tmp_path):
    first,second=materialized(tmp_path/'a'),materialized(tmp_path/'b')
    assert first==second and first.capability==BASELINE_FUTURE_CAPABILITY
    assert first.execution_authorized is False and first.request_budget==1
    assert (first.target_url,first.exact_path,first.method,first.credential_policy)==('https://hackerone.com/mcp','/mcp','GET','NONE')

def test_bad_capability_or_tampered_policy_decision_fails_closed(tmp_path):
    repo,record,values=granted(tmp_path); program,intent,case,mission,packet,package=values; eligible=eligibility(repo,record,values)
    policy=build_baseline_authorization_policy(eligible,expires_at='2026-09-08T12:02:00+00:00')
    decision=decide_baseline_authorization_policy(policy=policy,eligibility=eligible,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)
    args=dict(policy=policy,policy_decision=decision,eligibility=eligible,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)
    for changed in (dict(capability='candidate'),dict(policy_decision=replace(decision,policy_fingerprint='forged')),dict(policy=replace(policy,request_budget=2))):
        with pytest.raises(BaselineMaterializationError): materialize_baseline_authorization_input(**(args | changed))
    source=open(__import__('agent.baseline_authorization_materialization',fromlist=['x']).__file__,encoding='utf-8').read()
    for banned in ('LiveAuthorization(', 'ControlledExecutionGate(', 'import requests', 'import httpx', 'import socket'):
        assert banned not in source

@pytest.mark.parametrize('field,value', [
    ('target_url','https://hackerone.com/other'), ('exact_path','/other'), ('method','POST'),
    ('asset','https://other.example/mcp'), ('asset_type','url'), ('credential_policy','TOKEN'),
    ('allow_redirects',True), ('allow_query_expansion',True), ('allow_payload',True),
    ('execution_authorized',True), ('expires_at','2026-09-08T12:00:00+00:00'),
])
def test_all_policy_expansions_and_exact_binding_changes_are_rejected(tmp_path,field,value):
    repo,record,values=granted(tmp_path); program,intent,case,mission,packet,package=values; eligible=eligibility(repo,record,values)
    policy=replace(build_baseline_authorization_policy(eligible,expires_at='2026-09-08T12:02:00+00:00'),**{field:value})
    decision=object()
    with pytest.raises(BaselineMaterializationError):
        materialize_baseline_authorization_input(policy=policy,policy_decision=decision,eligibility=eligible,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)
