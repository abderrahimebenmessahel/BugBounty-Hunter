"""Regression coverage for source-bound platform parser routing."""
import pytest
from ingestion.ingestion_orchestrator import IngestionOrchestrator
from ingestion.transport import SourceMetadata
from models.program import Platform, Program
from models.scope import Scope
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository

def source(name): return SourceMetadata(name,"2026-01-01T00:00:00Z","fixture")
def hackerone(): return {"program_id":"h1-1","handle":"h1","name":"H1","scope":{"program_id":"h1-1","in_scope":[],"out_of_scope":[]}}
def bugcrowd(): return {"id":"bc-1","attributes":{"name":"BC","code":"bc","status":"open","website":""}}

def test_hackerone_source_uses_existing_hackerone_parser_and_platform():
    parsed=IngestionOrchestrator._parse_record_for_source(hackerone(),source("HackerOne"))
    assert parsed["platform"] == Platform.HACKERONE.value

def test_bugcrowd_source_remains_on_existing_public_parser():
    parsed=IngestionOrchestrator._parse_record_for_source(bugcrowd(),source("Bugcrowd"))
    assert Program.from_dict(parsed).platform is Platform.BUGCROWD

@pytest.mark.parametrize("name",["", "unknown", "hackerone", "BugCrowd"])
def test_unknown_or_ambiguous_source_fails_closed(name):
    with pytest.raises(ValueError): IngestionOrchestrator._parse_record_for_source(hackerone(),source(name))

def test_only_source_attested_legacy_hackerone_platform_is_reconciled(tmp_path):
    repo=ProgramRepository(tmp_path/"programs"); old=Program("h1-legacy","old",Platform.BUGCROWD,scope=Scope("h1-legacy",source="HackerOne")); repo.create(old)
    orch=IngestionOrchestrator(object(),repo,WorkflowRepository(tmp_path/"workflows"))
    incoming=Program("h1-legacy","fresh",Platform.HACKERONE,scope=Scope("h1-legacy",source="HackerOne"))
    assert orch._reconcile_duplicate_program(incoming,source("HackerOne"))
    assert repo.get("h1-legacy").platform is Platform.HACKERONE
