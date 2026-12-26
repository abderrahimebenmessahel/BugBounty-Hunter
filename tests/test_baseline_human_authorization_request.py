from __future__ import annotations
from dataclasses import replace
import pytest
from agent.baseline_human_authorization_request import (BaselineHumanAuthorizationRequestError,BaselineHumanAuthorizationRequestState,build_baseline_human_authorization_request)
from agent.baseline_live_authorization_compatibility import audit_baseline_live_authorization_compatibility
from tests.test_baseline_authorization_materialization import materialized
from tests.test_baseline_authorization_eligibility import granted,eligibility
from agent.baseline_authorization_policy import build_baseline_authorization_policy,decide_baseline_authorization_policy
from tests.test_baseline_observation import validator

def ready(tmp_path):
    repo,record,values=granted(tmp_path); program,intent,case,mission,packet,package=values; e=eligibility(repo,record,values)
    p=build_baseline_authorization_policy(e,expires_at='2026-09-08T12:02:00+00:00'); d=decide_baseline_authorization_policy(policy=p,eligibility=e,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record)
    m=materialized(tmp_path/'m'); c=audit_baseline_live_authorization_compatibility(m)
    return build_baseline_human_authorization_request(materialization=m,compatibility=c,eligibility=e,policy_decision=d,not_before_epoch=100,expiration_epoch=200,current_epoch=150)
def test_ready_request_is_deterministic_and_not_authorization(tmp_path):
    x,y=ready(tmp_path/'a'),ready(tmp_path/'b'); assert x==y and x.state is BaselineHumanAuthorizationRequestState.AUTHORIZATION_REQUEST_READY
    assert x.human_authorization_required and not x.human_approval_recorded and not x.execution_authorized
@pytest.mark.parametrize('kwargs',[{'not_before_epoch':151},{'expiration_epoch':150},{'expiration_epoch':100},{'current_epoch':'150'}])
def test_temporal_invalid_or_expired_fails_closed(tmp_path,kwargs):
    repo,record,values=granted(tmp_path); program,intent,case,mission,packet,package=values;e=eligibility(repo,record,values);p=build_baseline_authorization_policy(e,expires_at='2026-09-08T12:02:00+00:00');d=decide_baseline_authorization_policy(policy=p,eligibility=e,repository=repo,program=program,scope_validator=validator(program),intent=intent,test_case=case,mission=mission,packet=packet,package=package,approval_record=record);m=materialized(tmp_path/'m');c=audit_baseline_live_authorization_compatibility(m);args=dict(materialization=m,compatibility=c,eligibility=e,policy_decision=d,not_before_epoch=100,expiration_epoch=200,current_epoch=150);args.update(kwargs)
    with pytest.raises(BaselineHumanAuthorizationRequestError):build_baseline_human_authorization_request(**args)
