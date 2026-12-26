import pytest
from agent.research_lifecycle import *
def test_track_plan_lifecycle_and_replanning_are_deterministic():
 t=create_track('p',('o2','o1'),('e1','s1')); p=create_plan('p',(t,),('e1','s1'))
 old,new=replan(p,('e1',)); assert old.state is Lifecycle.INVALIDATED and new and new.replaces==p.plan_id and not new.execution_authorized
 assert create_track('p',('o1','o2'),('s1','e1'))==t
def test_lifecycle_fail_closed():
 t=create_track('p',('o',),('d',))
 with pytest.raises(ValueError): transition_track(t,Lifecycle.ACTIVE,'x')
 with pytest.raises(ValueError): create_plan('p',(t,),(),replaces=None) if False else create_plan('p',(),())
 with pytest.raises(ValueError): create_plan('p',(create_track('other',('o',),('d',)),),())
