"""Fresh-process replay worker; invoked only through guarded pytest."""
import json
import os
from pathlib import Path
from agent.offline_snapshots import OperationBinding, SnapshotStore, _canonical
from agent.passive_observation_inventory import PassiveSummaryStore
from agent.passive_evidence_requirements import PassiveResearchPlanStore
from agent.passive_evidence_satisfaction import EvidenceSatisfactionStore
from agent.observed_links import ObservedLinkStore


def test_retained_satisfaction_restart():
    root = Path(os.environ['ESAT_ROOT'])
    state = EvidenceSatisfactionStore(root/'states').load(os.environ['ESAT_STATE'],
        snapshot_store=SnapshotStore(os.environ['ESAT_SNAPSHOTS']),
        designation=OperationBinding(_canonical(json.loads(os.environ['ESAT_BINDING']))),
        summary_store=PassiveSummaryStore(root/'summaries'),
        source_summary_id=os.environ['ESAT_SOURCE'],
        plan_store=PassiveResearchPlanStore(root/'plans'),
        original_plan_id=os.environ['ESAT_PLAN'],
        evidence_summary_ids=(os.environ['ESAT_EVIDENCE'],),
        observed_link_store=ObservedLinkStore(root/'evidence'))
    assert state.present().endswith('STOP\n')
    (root/'satisfaction-replayed.json').write_bytes(state.payload_json)
