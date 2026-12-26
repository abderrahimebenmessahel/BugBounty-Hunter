"""Phase 64 — Bounded Sequential Evidence Acquisition Campaign (clean).

SELECT → VERIFY → EXECUTE ONE GET → ANALYZE → DECIDE → NEXT PROGRAM.
Max 10 programs / 10 total requests / 1 per program / GET only / NONE auth.
"""
import base64, hashlib, json, os, re, socket, time, traceback
from urllib.parse import urlsplit

import requests

BASE = "https://api.hackerone.com/v1"
CAMPAIGN_ID = "phase64-v2"
MAX_PROGRAMS = 10
MAX_TOTAL_REQUESTS = 10
LEDGER_ROOT = "data/missions"

_allowed = {"api.hackerone.com"}
_orig_gai = socket.getaddrinfo
def _scoped_gai(host, *a, **kw):
    if host not in _allowed:
        raise AssertionError(f"DNS BLOCKED: {host!r} not in {_allowed}")
    return _orig_gai(host, *a, **kw)
socket.getaddrinfo = _scoped_gai

from config.settings import Settings
settings = Settings.load()
h1cfg = settings.hackerone if hasattr(settings, "hackerone") else {}
USERNAME = os.environ["HACKERONE_USERNAME"]
API_TOKEN = os.environ["HACKERONE_API_TOKEN"]
PLATFORM = requests.Session()
PLATFORM.headers.update({"Accept": "application/json",
    "Authorization": "Basic " + base64.b64encode(
        f"{USERNAME}:{API_TOKEN}".encode()).decode()})

from ingestion.hackerone_scope_transport import HttpHackerOneScopeTransport
from ingestion.hackerone_scope_adapter import build_scope_from_hackerone_records
from models.program import Program
from models.scope import Scope, ScopeAsset, AssetType, SCOPE_SEMANTICS_WILDCARD_V2
from scope_validator import ScopeValidator, AuthorizationResult
from state.program_repository import ProgramRepository
from state.workflow_repository import WorkflowRepository
from agent.workflow_orchestration import WorkflowOrchestrator
from agent.approval_gate import DecisionType, AuthorizationDecision
from agent.controlled_execution import (
    ControlledExecutionGate, ControlledOperationCategory, ControlledResearchRequest)
from agent.controlled_evidence import ControlledEvidenceExecutor
from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
from agent.live_validation import LiveValidationRunner
from agent.live_scope_gate import validate_live_request
from agent.research_planning import EvidenceReference, EvidenceType
from agent.live_authorization import (
    validate_live_authorization, CredentialPolicy, RedirectPolicy)
from agent.mission_control import (
    MissionPlan, MissionProvenance, MissionStateEnum, create_live_mission_state,
    derive_mission_id, transition_mission_state, save_mission_state, load_mission_state)
from agent.mission_execution_ledger import MissionExecutionLedger
from agent.phase64_execution_record import Phase64ExecutionStore
from agent.dynamic_discovery import consume_json_observations, separate_candidates
from agent.discovery.normalizer import ParameterNormalizer
from agent.discovery.deduplicator import DeterministicDeduplicator
from agent.discovery.confidence_scorer import ConfidenceScorer
from agent.discovery.prioritizer import CandidatePrioritizer
from agent.phase64_campaign_driver import canonical_campaign_target, program_identity
from agent.phase64_campaign_integrity import (
    AuthenticationState, CampaignState, CampaignStateError, authentication_permits_none,
    issue_application_provenance, scope_fingerprint, validate_application_provenance)

_p60 = json.load(open("_h1_phase60_scopes.json", encoding="utf-8"))
TESTED = {"api.github.com","api.reddit.com","api.wordpress.org","api.myntra.com",
          "api.airbnb.com","openapi.starbucks.com","api.grofers.com","api2.grofers.com",
          "winecellar.zomato.com","blinkit.com","bistro-api.blinkit.com",
          "app.lemlist.com","app.lemcal.com","app.lemwarm.com","app.taplio.com",
          "app.tweethunter.io","gitlab.com"}
api_re = re.compile(r"api[0-9]*\.|/api|openapi|graphql|gql", re.I)

candidates = []
for handle, info in _p60.items():
    if "url_in" not in info: continue
    apis = [u for u in info["url_in"] if api_re.search(u) and u not in TESTED]
    if not apis: continue
    if info.get("wc_malformed"): continue
    score = min(len(info["url_in"]), 25) + len(apis) * 5 - len(info.get("wc_in", [])) * 2
    candidates.append({"handle": handle, "apis": apis, "score": score})
candidates.sort(key=lambda c: -c["score"])
print(f"=== {len(candidates)} ranked candidates ===")
for i, c in enumerate(candidates[:MAX_PROGRAMS]):
    print(f"  #{i+1} {c['handle']:14s} score={c['score']:3d} APIs={c['apis'][:3]}")

def run_one(handle, program_id, api_url, token, prog_repo, wf_repo, campaign_state,
            authentication_state=AuthenticationState.UNKNOWN):
    result = {"handle": handle, "program_id": program_id, "target": api_url,
              "verification": "PENDING", "workflow_id": None, "mission_id": None,
              "auth_id": None, "ledger": None, "http_status": None,
              "classification": None, "useful": False, "candidates": 0,
              "disposition": "PENDING"}
    if not authentication_permits_none(authentication_state):
        campaign_state.reject(program_id, api_url, authentication_state.value)
        result["disposition"] = "AUTHENTICATION_" + authentication_state.value.upper()
        return result
    st = HttpHackerOneScopeTransport(
        base_url=BASE, username=USERNAME, api_token=API_TOKEN,
        timeout=30, per_page=100, max_pages=1, max_retries=0)
    scope_records, t2 = [], None
    for resp in st.fetch_scope_for_program(handle):
        scope_records.extend(resp.records)
        t2 = resp.provenance_token
    if t2 is None or t2.classification.value != "execution_authorized":
        result["disposition"] = "NO_PROVENANCE"; return result
    scope_data = build_scope_from_hackerone_records(
        scope_records, program_id, handle,
        semantics_version=SCOPE_SEMANTICS_WILDCARD_V2)
    prog = Program(program_id=program_id, name=handle, platform="hackerone",
                   status="active", url=f"https://hackerone.com/{handle}",
                   scope=Scope.from_dict(scope_data))
    if prog_repo.get(program_id) is None: prog_repo.create(prog)
    else: prog_repo.update(prog)
    sv = ScopeValidator(); sv.load_scope(prog.scope)
    hostname = urlsplit(api_url).hostname
    sr = sv.validate(program_id, hostname)
    if sr is not AuthorizationResult.AUTHORIZED:
        result["disposition"] = f"SCOPE_{sr.value.upper()}"; return result
    result["verification"] = "PASSED"
    print(f"  scope: {hostname} AUTHORIZED")
    orch = WorkflowOrchestrator()
    # Preserve the execution-authorized token emitted by the exact HackerOne
    # scope acquisition; no campaign path may substitute or drop it.
    wf = orch.create_workflow(prog, generate_recommendation=False,
                              run_analysis=False, provenance_token=t2)
    wf = orch.plan_bootstrap_evidence(wf, api_url)
    task = [t for t in wf.research_tasks
            if t.operation_category.value == "http_get_evidence_check"][-1]
    wf = orch.await_human_approval(wf)
    wf = orch.record_human_decision(wf, task.task_id, DecisionType.APPROVED,
        reviewer="operator",
        rationale=f"Phase 64: single bounded GET to {api_url}")
    wf = orch.authorize_task(wf)
    if wf.state.value != "executing":
        result["disposition"] = f"AUTH_{wf.state.value}"; return result
    wf_repo.create(wf)
    result["workflow_id"] = wf.workflow_id
    print(f"  workflow: {wf.workflow_id} EXECUTING")
    mplan = MissionPlan(
        mission_id=derive_mission_id(program_id, api_url, MissionProvenance.LIVE_REAL),
        program_id=program_id, target_reference=api_url,
        scope_summary=f"{hostname} (in-scope URL asset)",
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": 1},
        stop_conditions=("single request", "any block", "campaign budget"),
        human_selected_by="operator")
    mstate = create_live_mission_state(mplan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED, MissionStateEnum.AUTHORIZED,
                MissionStateEnum.EXECUTABLE):
        mstate = transition_mission_state(mstate, nxt, "Phase 64 campaign")
    save_mission_state(mstate, LEDGER_ROOT)
    mstate = load_mission_state(LEDGER_ROOT, mplan.mission_id)
    result["mission_id"] = mplan.mission_id
    lauth = validate_live_authorization(
        program_id=program_id, test_case_id=f"tc-{handle}-p64",
        capability="http_get_evidence_check", hostname=hostname,
        authorization_reference=f"Phase 64 {CAMPAIGN_ID}: {api_url}",
        allowed_paths=("/",), ports=frozenset({443}),
        permitted_methods=frozenset({"GET"}), max_requests=1,
        redirect_policy=RedirectPolicy.REFUSE,
        credential_policy=CredentialPolicy.NONE, human_approval_recorded=True,
        expiration_epoch=int(time.time()) + 7200, current_epoch=int(time.time()))
    result["auth_id"] = lauth.auth_id
    creq = ControlledResearchRequest(
        request_id=f"p64-{handle}-" + hashlib.sha1(api_url.encode()).hexdigest()[:12],
        bounded_plan_id=wf.bounded_research_plan.task_id,
        program_id=program_id,
        decision=DecisionType.APPROVED, reviewer="operator",
        decision_rationale="Phase 64: single bounded GET",
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale="in-scope; GET only; no credentials",
        title=f"Phase 64 GET: {api_url}", description="bounded campaign GET",
        category="information_gap_investigation", priority="low",
        rationale="Phase 64 campaign",
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=api_url, program_id=program_id, analyst_type="phase64")],
        authorized_scope_summary=f"https://{hostname}",
        applicable_restrictions=["GET only", "no payloads", "1 request"],
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        execution_rationale="Phase 64 bounded campaign GET",
        test_parameters={"check_type": "http_get_evidence", "target_url": api_url,
                         "test_case_id": f"tc-{handle}-p64"},
        provenance_token=wf.provenance_token)
    assert ControlledExecutionGate().validate(creq).value == "valid"
    assert validate_live_request(lauth, api_url, "GET").authorized
    application_provenance = issue_application_provenance(
        campaign_id=CAMPAIGN_ID, program_id=program_id,
        scope_fingerprint_value=scope_fingerprint(prog.scope), acquisition_token=t2,
        workflow_id=wf.workflow_id, task_id=task.task_id, request_id=creq.request_id,
        target_url=api_url, method="GET", authentication_state=authentication_state)
    if not validate_application_provenance(
            application_provenance, campaign_id=CAMPAIGN_ID, program_id=program_id,
            scope_fingerprint_value=scope_fingerprint(prog.scope), workflow_id=wf.workflow_id,
            task_id=task.task_id, request_id=creq.request_id, target_url=api_url,
            method="GET", authentication_state=authentication_state):
        result["disposition"] = "APPLICATION_PROVENANCE_INVALID"; return result
    try:
        campaign_state.reserve(program_id, api_url, application_provenance)
    except CampaignStateError as exc:
        result["disposition"] = str(exc); return result
    ledger = MissionExecutionLedger(LEDGER_ROOT)
    try:
        lclaim = ledger.claim(mstate, lauth, creq)
        result["ledger"] = lclaim.identity_digest[:24]
        print(f"  ledger: {lclaim.identity_digest[:24]} (new)")
    except Exception as le:
        result["ledger"] = f"ALREADY_CLAIMED ({le})"
        result["disposition"] = "LEDGER_DUPLICATE"; return result
    execution_store = Phase64ExecutionStore(LEDGER_ROOT)
    execution_record = execution_store.record_claimed(
        claim=lclaim, workflow=wf, task_id=task.task_id, request=creq,
        mission=mstate, target_url=api_url)
    execution_record = execution_store.record_executing(execution_record)
    executor = ControlledEvidenceExecutor(adapters=[
        HttpGetEvidenceAdapter(scope_validator=sv)])
    runner = LiveValidationRunner(lauth)
    status, lev, laudit = runner.run(api_url, "GET", mission_state=mstate,
                                     controlled_request=creq,
                                     evidence_executor=executor)
    result["http_status"] = None
    result["classification"] = status
    er = executor.last_evidence_result
    if er is not None and er.status.value == "completed":
        execution_record = execution_store.persist_evidence(
            execution_record, er, workflow=wf, request=creq,
            workflow_repository=wf_repo)
        result.update(execution_store.report_entry(execution_record))
        result["disposition"] = er.status.value
        for line in er.evidence_collected:
            if line.startswith("GET ") and " -> " in line:
                try: result["http_status"] = int(line.rsplit(" -> ", 1)[1])
                except ValueError: pass
            elif line.startswith("Response classification:"):
                result["classification"] = line.split(": ", 1)[1][:100]
        print(f"  EXECUTED: HTTP {result['http_status']} | {result['classification'][:80]}")
    else:
        reason = ("runner_no_evidence:%s" % status if er is None
                  else "no_transport_proof:%s" % er.status.value)
        execution_record = execution_store.record_no_transport_proof(
            execution_record, reason)
        result.update(execution_store.report_entry(execution_record))
        result["disposition"] = reason
        print(f"  NO TRANSPORT PROOF: {reason}")
    if er is not None and er.status.value == "completed":
        try:
            retained = executor.retain_bounded_input(
                er, creq, mission_id=mplan.mission_id,
                authorization_id=lauth.auth_id)
            if retained.json_classification == "JSON_OK" and retained.json_observations:
                consumption = consume_json_observations(
                    retained, source_url=api_url, scope_validator=sv,
                    session_id=f"p64-{handle}", principal_id="operator")
                if consumption.accepted:
                    result["useful"] = True
                    result["candidates"] = len(consumption.accepted)
                    cand_result = separate_candidates(
                        consumption.accepted, program_id=program_id,
                        normalizer=ParameterNormalizer(),
                        deduplicator=DeterministicDeduplicator(),
                        scorer=ConfidenceScorer(),
                        prioritizer=CandidatePrioritizer(),
                        session_id=f"p64-{handle}")
                    result["candidates"] = cand_result.get("extracted", 0)
                    result["disposition"] = ("CANDIDATE_PRODUCED" if cand_result.get("extracted")
                                             else "NO_CANDIDATE")
                    print(f"  JSON PIPELINE: {len(consumption.accepted)} accepted, "
                          f"{cand_result.get('extracted', 0)} candidates")
                else:
                    result["disposition"] = "NO_CANDIDATE"
                    print(f"  JSON PIPELINE: 0 accepted")
            else:
                result["disposition"] = f"JSON_{retained.json_classification}"
                print(f"  JSON: {retained.json_classification}")
        except Exception as e:
            result["disposition"] = f"RETENTION_ERROR: {type(e).__name__}"
            print(f"  RETENTION ERROR: {e}")
    return result

campaign_results = []
prog_repo = ProgramRepository("data/programs")
wf_repo = WorkflowRepository("data/workflows")
campaign_state = CampaignState("data/missions/phase64-v2-state.json", CAMPAIGN_ID,
                               MAX_PROGRAMS, MAX_TOTAL_REQUESTS)
try:
    campaign_authentication_state = AuthenticationState(
        os.environ.get("PHASE64_AUTHENTICATION_STATE", AuthenticationState.UNKNOWN.value))
except ValueError:
    campaign_authentication_state = AuthenticationState.UNKNOWN
total_requests = len(campaign_state.data["reservations"])

for ci, cand in enumerate(candidates[:MAX_PROGRAMS]):
    if total_requests >= MAX_TOTAL_REQUESTS:
        print(f"\n=== BUDGET EXHAUSTED: {total_requests}/{MAX_TOTAL_REQUESTS} ===")
        break
    handle = cand["handle"]
    try:
        api_url = canonical_campaign_target(cand["apis"][0])
    except ValueError as exc:
        campaign_results.append({"handle": handle, "disposition": "INVALID_TARGET",
                                 "rejection_reason": str(exc)})
        continue
    print(f"\n{'='*60}")
    print(f"CANDIDATE #{ci+1}: {handle} -> {api_url}")
    print(f"{'='*60}")
    pr = PLATFORM.get(f"{BASE}/hackers/programs/{handle}", timeout=30)
    if pr.status_code != 200:
        print(f"  SKIP: program fetch failed ({pr.status_code})")
        campaign_results.append({"handle": handle, "disposition": "FETCH_FAILED",
                                 "rejection_reason": f"HTTP {pr.status_code}"})
        continue
    try:
        program_id, sub_state = program_identity(pr.json())
    except ValueError as exc:
        campaign_results.append({"handle": handle, "disposition": "INVALID_PROGRAM_RECORD",
                                 "rejection_reason": str(exc)})
        continue
    if sub_state != "open":
        print(f"  SKIP: program not open ({sub_state})")
        campaign_results.append({"handle": handle, "disposition": "NOT_OPEN",
                                 "rejection_reason": f"state={sub_state}"})
        continue
    result = run_one(handle, program_id, api_url, token=None, prog_repo=prog_repo,
                      wf_repo=wf_repo, campaign_state=campaign_state,
                      authentication_state=campaign_authentication_state)
    if result.get("disposition") not in {"PENDING", "SCOPE_NOT_AUTHORIZED"}:
        total_requests = len(campaign_state.data["reservations"])
    campaign_results.append(result)
    print(f"  disposition: {result['disposition']}")
    if result.get("useful"):
        print(f"\n=== USEFUL EVIDENCE — STOPPING CAMPAIGN ===")
        break

print(f"\n{'='*60}")
print(f"=== CAMPAIGN COMPLETE: {total_requests} requests across {len(campaign_results)} programs ===")
print(f"{'='*60}")
for r in campaign_results:
    print(f"  {r.get('handle','?'):14s} HTTP={str(r.get('http_status','—')):4s} "
          f"useful={r.get('useful', False)} disposition={r.get('disposition','?')}")

json.dump(campaign_results, open("_phase64_results.json", "w"), indent=1, default=str)
print("saved _phase64_results.json")
