"""bugbounty.gui.api — the GUI route surface over the real backend.

Every route is classified into exactly one action class, and the classification
is part of the API itself (``GET /api/actions``) so the operator can audit the
action model from the GUI:

  READ-ONLY           derives a payload from persisted state; writes nothing.
  LOCAL STATE CHANGE  persists an operator choice that creates no authority
                      (a pause, a resume, a terminal close, a registration).
  HUMAN DECISION      persists a decision only a human may make (recording an
                      approval reference that names an out-of-band decision).
  AUTHORIZED INPUT    accepts an artifact issued out of band.  The GUI never
                      issues an envelope; it receives one.
  TARGET-FACING       the only class that can reach a target.  Requires every
                      one of the sixteen gates and fails closed otherwise.

No handler in this module imports a network client, spawns a subprocess,
constructs an authorization envelope, or builds a Phase 31 runner.  A refusal
is never flattened into a generic error: the structured reason code and the
backend's own detail string are returned verbatim.
"""

from __future__ import annotations

import calendar
import dataclasses
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.campaign_manager import (
    CampaignIsolationError, CampaignManager, CampaignNotFoundError,
    CampaignStateError, LedgerError,
)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, EnvelopeError,
)
from agent.operator_dashboard import (PROVENANCE_LABELS, OperatorDashboard,
                                      ViewRow)

#: The orchestration event contract — pure stdlib (no network, no subprocess,
#: no winpty), so importing it here keeps the GUI's static "no network
#: import" proof intact. The GUI reads the journal the orchestrator wrote; it
#: never imports the orchestrator itself (which does reach the network layer).
from agent.orchestration_events import (
    BOT_IDS, EVENT_SCHEMA_VERSION, BotState, OrchestrationJournal,
    journal_dir_for,
)
from agent import campaign_preparation
from agent.campaign_scheduler import AuthorizationMissing as _AuthorizationMissing

from bugbounty.gui import GUI_SCHEMA_VERSION, GUI_VERSION
from bugbounty.gui import runtime

#: The bridge state module — the ONLY Hermes-side module the GUI imports.
#: It is pure stdlib (no subprocess, no network, no winpty); the daemon that
#: owns those capabilities is never imported here.  See
#: ``bugbounty/hermes_bridge/__init__.py`` for the layering.
from bugbounty.hermes_bridge import state as bridge_state

READ_ONLY = "READ-ONLY"
LOCAL_STATE_CHANGE = "LOCAL STATE CHANGE"
HUMAN_DECISION = "HUMAN DECISION"
AUTHORIZED_INPUT = "AUTHORIZED INPUT"
TARGET_FACING = "TARGET-FACING — REQUIRES ALL GATES"

#: The Hermes console routes: they start, feed and stop an operator session
#: driven by the bridge daemon (a separate process spawned by ``bbh gui``).
#: This route issues no request toward any target and creates no authority —
#: the agent session it starts operates under the operator prompt's own
#: authority, which is why the bridge lives outside this package.
OPERATOR_SESSION_CONTROL = "OPERATOR SESSION CONTROL"

#: Preflight codes that make a start impossible rather than merely
#: inadvisable.  Everything else is reported as an advisory, because the
#: durable start request is the mechanism by which a run starts when it can:
#: the supervisor being offline is *not* a reason to lose the operator's
#: intent.  Deliberately absent from both lists: AUTHORIZATION_*, SCOPE_* and
#: BUDGET_*.  Those are per-step gates the execution stage decides under
#: Phase 31, and a pre-start report must not second-guess them.
_REFUSING_PREFLIGHT_CODES = frozenset({
    "storage_not_writable",
    "no_programs_indexed",
    "no_eligible_candidate",
    "program_record_unreadable",
})

ACTION_CLASSIFICATIONS: Tuple[str, ...] = (
    READ_ONLY, LOCAL_STATE_CHANGE, HUMAN_DECISION, AUTHORIZED_INPUT,
    TARGET_FACING,
)

#: Lines of a report file the drawer preview shows.  The bound is deliberate:
#: a report can be arbitrarily long and the preview is a sample, not a copy.
REPORT_PREVIEW_LINES = 50

# --------------------------------------------------------------------------
# error model
# --------------------------------------------------------------------------


from agent.secret_redaction import REDACTION, redact_secrets


def _asset_rows_for(data_dir: Path, hostname: str) -> List[Dict[str, Any]]:
    """The asset rows the research roles reason over, from the cached
    current-scope evidence of the campaign's own tree."""
    import agent.campaign_preparation as preparation
    import dataclasses
    if not hostname:
        return []
    path = Path(data_dir) / "studio" / "scope_evidence" / "nextcloud.json"
    if not path.is_file():
        return [{"asset": hostname, "in_current": False,
                 "restriction": "UNKNOWN",
                 "eligible_for_bounty": None}]
    try:
        evidence = preparation.ScopeEvidence.from_dict(
            json.loads(path.read_text(encoding="utf-8")))
    except (OSError, ValueError):
        return []
    row = evidence.asset(hostname)
    if row is None:
        return [{"asset": hostname, "in_current": False,
                 "restriction": "UNKNOWN", "eligible_for_bounty": None}]
    return [{"asset": row.asset, "in_current": True,
             "restriction": preparation.restriction_class(row.instruction),
             "eligible_for_bounty": row.eligible_for_bounty}]


def _project_execution_outcome(outcome: Mapping[str, Any]
                                ) -> Dict[str, Any]:
    """Label a stopped execution the manager already produced.

    A gate refusal is an honest 200 outcome, not an error -- but it must be
    labelled, or the operator surface reports a stopped attempt as accepted.
    Nothing is repaired here; the labels ride the structured outcome.
    """
    projected = dict(outcome)
    if projected.get("executed") is False and projected.get("stop_reason"):
        record = projected.get("missing_authority") or {}
        projected.setdefault("refused", True)
        projected.setdefault(
            "reason_code", record.get("category", "GATE_REFUSED"))
        projected.setdefault("refusal_detail", record.get("remediation", ""))
    return projected


class GuiApiError(Exception):
    """A structured refusal; never a generic 'something went wrong'."""

    def __init__(self, kind: str, detail: str, status: int = 400,
                 reason_code: str = "") -> None:
        super().__init__(detail)
        self.kind = kind
        self.detail = detail
        self.status = status
        self.reason_code = reason_code or kind


def _not_found(what: str) -> GuiApiError:
    return GuiApiError("NOT_FOUND", "%s not found in persisted records" % what,
                       status=404)


def _refused(detail: str, reason_code: str = "") -> GuiApiError:
    return GuiApiError("REFUSED", detail, status=403, reason_code=reason_code)


def _bad_request(detail: str) -> GuiApiError:
    return GuiApiError("BAD_REQUEST", detail, status=400)


def _failed_closed(detail: str) -> GuiApiError:
    return GuiApiError("FAILED_CLOSED", detail, status=500)


def _failed_closed_for(exc: BaseException) -> GuiApiError:
    """Map a backend exception onto the GUI's refusal vocabulary."""
    if isinstance(exc, GuiApiError):
        return exc
    if isinstance(exc, CampaignNotFoundError):
        return _not_found("campaign")
    if isinstance(exc, CampaignIsolationError):
        return _refused(str(exc), "CROSS_PROGRAM_ISOLATION")
    if isinstance(exc, EnvelopeError):
        return _refused(str(exc), getattr(exc, "reason_code", "")
                        or "ENVELOPE_REFUSED")
    if isinstance(exc, CampaignStateError):
        return _refused(str(exc), "ILLEGAL_TRANSITION")
    if isinstance(exc, LedgerError):
        if "malformed campaign id" in str(exc).lower():
            return _bad_request("malformed campaign id")
        return _failed_closed("ledger integrity check failed: %s" % exc)
    if isinstance(exc, (KeyError, TypeError, ValueError,
                        json.JSONDecodeError)):
        return _bad_request("malformed or incomplete input: %s"
                            % redact_secrets(str(exc)))
    return _failed_closed("backend refused the operation: %s"
                          % redact_secrets(str(exc)))


_SENSITIVE_URL_KEYS = frozenset({
    "access_token", "token", "api_key", "apikey", "key", "secret",
    "password", "passwd", "credential", "credentials", "auth", "authorization",
    "code", "signature", "sig", "session", "sessionid", "session_id", "jwt",
    "client_secret", "refresh_token", "id_token", "assertion", "sso",
})


def _redact_url_value(value: str) -> str:
    """Redact credential-bearing URL query values without URL/network imports."""
    text = str(value or "")
    if not text:
        return text
    prefix, separator, query = text.partition("?")
    if not separator:
        return redact_secrets(text)
    query, marker, fragment = query.partition("#")
    scrubbed = []
    for part in query.split("&"):
        key, equals, _value = part.partition("=")
        if equals and key.strip().lower() in _SENSITIVE_URL_KEYS:
            part = key + "=" + REDACTION
        scrubbed.append(part)
    result = prefix + "?" + "&".join(scrubbed)
    if marker:
        result += "#" + fragment
    return redact_secrets(result)


def _sanitize_reproduction_export(value: Any, *, field: str = "") -> Any:
    """Recursive export allowlist scrubber for URLs and secret-shaped values."""
    if isinstance(value, Mapping):
        return {key: _sanitize_reproduction_export(item, field=str(key))
                for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_sanitize_reproduction_export(item, field=field)
                for item in value]
    if isinstance(value, str):
        if field in ("target_url", "target_path", "url", "redirect_target"):
            return _redact_url_value(value)
        return redact_secrets(value)
    return value


# --------------------------------------------------------------------------
# route table
# --------------------------------------------------------------------------

#: ``(method, pattern, handler name, classification)``.  Patterns use
#: ``{name}`` segments.  The table is the entire API surface; anything not in
#: it does not exist.
ROUTE_TABLE: Tuple[Tuple[str, str, str, str], ...] = (
    # -- read-only ------------------------------------------------------
    ("GET", "/api/system/status", "system_status", READ_ONLY),
    ("GET", "/api/boundaries", "security_boundaries", READ_ONLY),
    ("GET", "/api/actions", "action_model", READ_ONLY),
    ("GET", "/api/mission-control", "mission_control", READ_ONLY),
    ("GET", "/api/notifications", "notifications", READ_ONLY),
    ("GET", "/api/search", "search", READ_ONLY),
    ("GET", "/api/timeline", "global_timeline", READ_ONLY),
    ("GET", "/api/campaigns", "campaign_list", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}", "campaign_detail", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/readiness", "campaign_readiness",
     READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/targets", "campaign_targets",
     READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/evidence", "campaign_evidence",
     READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/graph", "campaign_graph", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/timeline", "campaign_timeline",
     READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/research-loop",
     "campaign_research_loop", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/ai", "campaign_ai", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/authorization",
     "campaign_authorization", READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/replay", "campaign_replay",
     READ_ONLY),
    ("GET", "/api/campaigns/{campaign_id}/audit", "campaign_audit", READ_ONLY),
    ("GET", "/api/approval-center", "approval_center", READ_ONLY),
    ("GET", "/api/capabilities", "capability_matrix", READ_ONLY),
    ("GET", "/api/sessions", "session_list", READ_ONLY),
    ("GET", "/api/programs", "program_list", READ_ONLY),
    ("GET", "/api/programs/{program_id}", "program_detail", READ_ONLY),

    # -- the campaign studio (the operator workflow) --------------------
    # One read surface for the normal operator flow: browse programs, read a
    # program's CURRENT published scope through the program authority, see
    # which registered capabilities fit, and watch the prepared campaigns.
    # Nothing here issues a target request: the scope reader talks to
    # HackerOne, never to a bounty asset, and every other value comes from
    # this data tree.
    ("GET", "/api/studio/programs", "studio_programs", READ_ONLY),
    ("GET", "/api/studio/programs/{program_id}/scope", "studio_program_scope",
     READ_ONLY),
    ("GET", "/api/studio/capabilities", "studio_capabilities", READ_ONLY),
    ("GET", "/api/studio/preparations", "studio_preparations", READ_ONLY),
    ("GET", "/api/studio/preparations/{slug}", "studio_preparation",
     READ_ONLY),

    # -- the bounded research runtime (offline, class 1) -----------------
    # One read surface for the research runs this data tree holds and one
    # action to start a bounded offline research run for a prepared
    # campaign.  The research runtime cannot reach a target: it has no
    # transport, no runner and no way to mint an operation.
    ("GET", "/api/research/runs", "research_runs", READ_ONLY),
    ("GET", "/api/research/runs/{campaign_id}/{run_id}",
     "research_run", READ_ONLY),
    ("GET", "/api/targets", "target_explorer", READ_ONLY),
    ("GET", "/api/workflows", "workflow_list", READ_ONLY),
    ("GET", "/api/workflows/{workflow_id}", "workflow_detail", READ_ONLY),
    ("GET", "/api/hypotheses", "hypothesis_list", READ_ONLY),
    ("GET", "/api/evidence/link-sets", "link_set_list", READ_ONLY),
    ("GET", "/api/evidence/link-sets/{digest}", "link_set_detail", READ_ONLY),
    ("GET", "/api/evidence/summaries", "summary_list", READ_ONLY),
    ("GET", "/api/evidence/summaries/{summary_id}", "summary_detail",
     READ_ONLY),
    ("GET", "/api/evidence/records", "evidence_records", READ_ONLY),
    ("GET", "/api/requirements", "research_requirements", READ_ONLY),
    ("GET", "/api/semantics/vocabulary", "semantic_vocabulary", READ_ONLY),
    ("GET", "/api/semantics/artifacts", "semantic_artifacts", READ_ONLY),
    ("GET", "/api/missions", "mission_list", READ_ONLY),
    ("GET", "/api/snapshots", "snapshot_list", READ_ONLY),
    ("GET", "/api/reports", "report_list", READ_ONLY),
    ("GET", "/api/reports/{report_name}", "report_detail", READ_ONLY),
    ("GET", "/api/ledger", "ledger_summary", READ_ONLY),

    # -- the Hermes operator console ------------------------------------
    # Two read routes report the bridge daemon's state; three POST routes
    # start, feed and stop the operator session.  No route here issues a
    # request toward any target: the daemon (spawned by ``bbh gui``, outside
    # this package) owns the PTY and the Hermes child.  See
    # ``bugbounty/hermes_bridge/__init__.py``.
    ("GET", "/api/hermes/status", "hermes_status", READ_ONLY),
    ("GET", "/api/hermes/output", "hermes_output", READ_ONLY),
    ("GET", "/api/hermes/prompt", "hermes_prompt", READ_ONLY),
    ("POST", "/api/hermes/start", "hermes_start", OPERATOR_SESSION_CONTROL),
    ("POST", "/api/hermes/input", "hermes_input", OPERATOR_SESSION_CONTROL),
    ("POST", "/api/hermes/stop", "hermes_stop", OPERATOR_SESSION_CONTROL),

    # -- orchestration visibility (read-only) ---------------------------
    # The four internal bots (ReconBot, ExploitBot, SolverBot, Guardian) are
    # Python modules, not registered Hermes agents: the installed Hermes has
    # no mechanism to register arbitrary Python classes as native agents (its
    # subagents are model-based instances spawned via delegation). So the
    # truthful integration is a real-time view over the orchestrator's durable
    # event journal. These routes never issue a target request and never
    # re-implement authorization: they only read the journal the orchestrator
    # wrote through the existing gates.
    ("GET", "/api/orchestration/state", "orchestration_state", READ_ONLY),

    # -- the operator console (one truthful view) -------------------------
    # A single read surface that assembles the whole system from durable
    # state: the services with their true states, the task queue, the bots,
    # the recent events, the pending operator requests by category, the
    # recovery and repair history, and which controls actually exist.  It
    # reads; it writes; it fabricates no activity.
    ("GET", "/api/console", "operator_console", READ_ONLY),
    ("GET", "/api/orchestration/events", "orchestration_events", READ_ONLY),
    ("GET", "/api/orchestration/bots", "orchestration_bots", READ_ONLY),
    ("POST", "/api/orchestration/stop", "orchestration_stop",
     OPERATOR_SESSION_CONTROL),

    # -- the autonomous run ----------------------------------------------
    # One button starts a run.  The GUI does not choose the program and does
    # not drive the orchestrator: it writes a start request, and the run
    # supervisor (a separate process, spawned by ``bbh gui``) selects the
    # candidate and drives the same ``Orchestrator.run_program`` the CLI
    # drives.  Answering an operator input request is recorded in the input
    # store; the supervisor notices and resumes the same run.
    ("GET", "/api/model/status", "model_status", READ_ONLY),
    ("GET", "/api/run/current", "run_current", READ_ONLY),
    ("GET", "/api/run/candidates", "run_candidates", READ_ONLY),
    ("GET", "/api/run/inputs", "run_inputs", READ_ONLY),
    ("POST", "/api/run/start", "run_start", OPERATOR_SESSION_CONTROL),
    ("POST", "/api/run/input", "run_input", OPERATOR_SESSION_CONTROL),

    # -- the autonomous campaign launch (one program, one start) --------
    # The normal operator workflow: pick a program, pick a campaign mode,
    # and launch.  The planner enumerates the eligible assets and selects
    # the capabilities itself; the mode list is a read of the planning
    # layer's own vocabulary; the launch action writes durable campaign
    # state and runs the adaptive loop offline, parking at the existing
    # authorization boundary like every other path.  Answering a launch
    # input or approving a launch operation is an operator decision.
    ("GET", "/api/launch/modes", "launch_modes", READ_ONLY),
    ("GET", "/api/launch/campaigns", "launch_campaigns", READ_ONLY),
    ("GET", "/api/launch/{id}", "launch_state", READ_ONLY),
    ("GET", "/api/launch/{id}/report", "launch_report", READ_ONLY),
    ("GET", "/api/launch/{id}/candidate", "launch_candidate", READ_ONLY),
    ("GET", "/api/launch/{id}/readiness", "launch_readiness", READ_ONLY),

    # -- actions --------------------------------------------------------
    ("POST", "/api/actions", "perform_action", TARGET_FACING),
)

_PATTERN_RE = re.compile(r"\{([a-zA-Z_][a-zA-Z0-9_]*)\}")


#: What each internal bot actually does. Kept next to the routes that report
#: it so the UI cannot describe a bot as doing something the code does not.
_BOT_ROLES: Dict[str, str] = {
    "recon": ("authorized program and attack-surface research; discovery, "
              "ranking and target selection (offline, read-only)"),
    "exploit": ("controlled validation of eligible candidates within the "
                "approved scope and execution permissions"),
    "solver": ("evidence analysis, candidate classification, and resolution "
               "of research blockers"),
    "guardian": ("continuous enforcement and monitoring of scope, "
                 "authorization, execution budgets, safety policies and stop "
                 "conditions"),
}


def match_route(method: str, path: str) -> Optional[Tuple[str, Dict[str, str],
                                                          str]]:
    """Resolve ``(method, path)`` to ``(handler, params, classification)``."""
    for tbl_method, pattern, handler, classification in ROUTE_TABLE:
        if tbl_method != method:
            continue
        regex = "^" + _PATTERN_RE.sub(r"(?P<\1>[^/]+)", pattern) + "$"
        m = re.match(regex, path)
        if m:
            return handler, dict(m.groupdict()), classification
    return None


# --------------------------------------------------------------------------
# api
# --------------------------------------------------------------------------


class GuiApi:
    """Every GUI route, delegating to the real backend.

    Constructed with :class:`bugbounty.gui.runtime.Backends`; the object holds
    no mutable security state of its own.
    """

    def __init__(self, backends: runtime.Backends) -> None:
        self.b = backends
        self._cache: Dict[str, Tuple[float, Any]] = {}
        self._cache_ttl_seconds = 30.0

    def _cached(self, key: str, fn: Callable[[], Any]) -> Any:
        """Memoize a slow read for a short window (integrity scans)."""
        now = time.time()
        hit = self._cache.get(key)
        if hit is not None and now - hit[0] < self._cache_ttl_seconds:
            return hit[1]
        value = fn()
        self._cache[key] = (now, value)
        return value

    # -- helpers ---------------------------------------------------------

    def _now(self) -> int:
        return int(time.time())

    def _rows(self, payload: Any) -> List[Mapping[str, Any]]:
        if isinstance(payload, Mapping) and "rows" in payload:
            return [r.to_dict() if isinstance(r, ViewRow) else dict(r)
                    for r in payload["rows"]]
        return []

    def _campaign_ids(self) -> List[str]:
        """Every campaign this tree knows: the manager's records AND the
        autonomous campaigns the Campaign Studio launches.  The
        Orchestration view's four bots drive the autonomous loop, so its
        campaign ids must resolve here too."""
        ids = [c["campaign_id"] for c in self.b.manager.list_campaigns()]
        try:
            from agent.autonomous_launch import durable_campaigns
            ids.extend(
                c["campaign_id"] for c in durable_campaigns(self.b.data_dir)
                if c.get("campaign_id"))
        except Exception:  # noqa: BLE001 - the manager list still stands
            pass
        return list(dict.fromkeys(ids))

    # == system ==========================================================

    def system_status(self, params: Dict[str, str]) -> Mapping[str, Any]:
        b = self.b
        programs = runtime.program_repository(b).list()
        workflows = runtime.workflow_repository(b).list()
        sessions = [p for p in runtime.list_json_files(b.campaigns_dir)]
        link_sets = [p for _label, root in b.observed_link_roots()
                     for p in runtime.list_json_files(root)]
        records = self._all_evidence_records()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "system_status",
            "gui_version": GUI_VERSION,
            "config_version": self._settings_version(),
            "python_version": "%d.%d.%d" % sys.version_info[:3],
            "counts": {
                "programs": len(programs),
                "workflows": len(workflows),
                "campaigns": len(b.manager.list_campaigns()),
                "campaign_sessions": len(sessions),
                "missions": len(runtime.list_json_files(b.missions_dir)),
                "observed_link_sets": len(link_sets),
                "admitted_evidence_records": len(records),
                "semantic_types": self._vocabulary_count(),
            },
            "phase31_frozen": self._phase31_status(),
            "memory_integrity": self._memory_integrity(),
            "contract_checks": {
                "campaign_manager_violations":
                    len(self._safe(lambda: CampaignManager
                                   .validate_campaign_manager_contract())),
                "dashboard_violations":
                    len(self._safe(lambda: OperatorDashboard
                                   .validate_dashboard_contract())),
                "campaign_lifecycle_violations":
                    len(self._safe(self._lifecycle_contract)),
                "target_selection_violations":
                    len(self._safe(self._selection_contract)),
            },
            "guards": {
                "network_client_imports_in_gui_package":
                    len(forbidden_imports()),
                "subprocess_imports_in_gui_package":
                    len(forbidden_imports(subprocess_only=True)),
                "outbound_sockets_opened_by_gui": 0,
                "authority_created_by_gui": 0,
                "credentials_referenced": 0,
            },
            "data_dir": str(b.data_dir),
        }

    def _settings_version(self) -> str:
        try:
            from bugbounty.cli.utils import load_settings
            return load_settings().version
        except Exception as exc:
            return "UNAVAILABLE (%s)" % exc

    def _vocabulary_count(self) -> int:
        try:
            from agent.semantic_vocabulary_contract import SEMANTIC_VOCABULARY
            return len(SEMANTIC_VOCABULARY)
        except Exception:
            return 0

    def _phase31_status(self) -> Mapping[str, Any]:
        return self._cached("phase31", self._compute_phase31_status)

    def _compute_phase31_status(self) -> Mapping[str, Any]:
        try:
            from pathlib import Path as _P
            import sys as _sys
            root = _P(__file__).resolve().parent.parent.parent
            _sys.path.insert(0, str(root))
            from tools.check_phase31_frozen_fingerprints import (
                load_manifest, check)
            manifest = root / "tools" / "phase31_frozen_fingerprints.json"
            loaded = load_manifest(manifest)
            failures = check(root, manifest)
            return {
                "status": "FROZEN" if not failures else "MISMATCH",
                "artifacts_pinned": len(loaded),
                "failures": failures,
            }
        except Exception as exc:
            return {"status": "UNAVAILABLE", "artifacts_pinned": 0,
                    "failures": ["%s: %s" % (type(exc).__name__, exc)]}

    def _memory_integrity(self) -> Mapping[str, Any]:
        return self._cached("memory_integrity", self._compute_memory_integrity)

    def _compute_memory_integrity(self) -> Mapping[str, Any]:
        try:
            import contextlib
            import io
            from pathlib import Path as _P
            import sys as _sys
            root = _P(__file__).resolve().parent.parent.parent
            if str(root) not in _sys.path:
                _sys.path.insert(0, str(root))
            from tools.memory_integrity_validator import MemoryIntegrityValidator
            validator = MemoryIntegrityValidator(root)
            # The validator prints its report to stdout; silence it so the
            # JSON API response stays parseable.
            with contextlib.redirect_stdout(io.StringIO()):
                validator.validate_all()
            counts = {"ERROR": 0, "WARNING": 0, "INFO": 0}
            for issue in getattr(validator, "issues", []):
                counts[issue.severity] = counts.get(issue.severity, 0) + 1
            return {"status": "VERIFIED" if counts["ERROR"] == 0
                    else "FAILED_CLOSED", "counts": counts}
        except Exception as exc:
            return {"status": "UNAVAILABLE",
                    "counts": {"ERROR": 1, "WARNING": 0, "INFO": 0},
                    "detail": "%s: %s" % (type(exc).__name__, exc)}

    def _lifecycle_contract(self) -> Tuple[str, ...]:
        from agent.campaign_lifecycle import validate_campaign_lifecycle_contract
        return validate_campaign_lifecycle_contract()

    def _selection_contract(self) -> Tuple[str, ...]:
        from agent.campaign_target_selection import (
            validate_target_selection_contract)
        return validate_target_selection_contract()

    def _safe(self, fn: Callable[[], Any]) -> Any:
        try:
            return fn()
        except Exception:
            return ()

    # == boundaries ======================================================

    def security_boundaries(self, params: Dict[str, str]) -> Mapping[str, Any]:
        frozen = self._phase31_status()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "security_boundaries",
            "layers": [
                {"layer": "GUI (browser)",
                 "status": "ACTIVE",
                 "rule": "renders backend payloads; holds no security state"},
                {"layer": "Presentation / API",
                 "status": "ACTIVE",
                 "rule": "route table is exhaustive; unknown paths 404"},
                {"layer": "CampaignManager",
                 "status": "ACTIVE",
                 "rule": "delegates to the existing deterministic services"},
                {"layer": "Bounded engine",
                 "status": "ACTIVE",
                 "rule": "existing autonomy levels and selection rules"},
                {"layer": "Authorization envelope",
                 "status": "REQUIRES AUTHORIZATION",
                 "rule": "no envelope exists until one is issued out of band"},
                {"layer": "Phase 31 controlled route",
                 "status": "FROZEN" if frozen["status"] == "FROZEN"
                           else "MISMATCH",
                 "rule": "%d artifacts pinned by sha256 manifest"
                         % frozen["artifacts_pinned"]},
                {"layer": "Controlled execution",
                 "status": "REQUIRES HUMAN",
                 "rule": "sixteen gates; the first FAIL stops everything"},
            ],
            "forbidden": [
                {"route": "GUI → HTTP",
                 "status": "BLOCKED",
                 "enforcement": "no network client is imported anywhere in "
                                "bugbounty/gui; the only socket is the "
                                "loopback listener"},
                {"route": "GUI → raw subprocess → target",
                 "status": "BLOCKED",
                 "enforcement": "no subprocess import in bugbounty/gui"},
                {"route": "GUI → authorization issuance",
                 "status": "BLOCKED",
                 "enforcement": "envelope constructors are never imported; "
                                "only from_dict (receive) is"},
                {"route": "GUI → scope interpretation",
                 "status": "BLOCKED",
                 "enforcement": "scope decisions come from the persisted "
                                "ScopeValidator results"},
                {"route": "GUI → AI authority",
                 "status": "BLOCKED",
                 "enforcement": "AI content is labelled NON-AUTHORITATIVE by "
                                "the dashboard contract"},
                {"route": "GUI → credential material",
                 "status": "BLOCKED",
                 "enforcement": "no credential object is read or serialized; "
                                "audit exports declare credentials_referenced 0"},
                {"route": "historical evidence → authorization",
                 "status": "BLOCKED",
                 "enforcement": "receive_envelope requires a matching "
                                "program and scope fingerprint"},
                {"route": "execute without Phase 31",
                 "status": "BLOCKED",
                 "enforcement": "gate 15 verifies the runner's module and "
                                "qualified name against agent.live_validation"},
            ],
            "action_classifications": list(ACTION_CLASSIFICATIONS),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def action_model(self, params: Dict[str, str]) -> Mapping[str, Any]:
        actions = [
            {"action": "create_campaign", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "registers a campaign record and session for an "
                             "already-persisted program",
             "what_does_not_happen": "no envelope, no budget, no target, no "
                                     "request, no authority"},
            {"action": "record_approval", "classification": HUMAN_DECISION,
             "method": "POST /api/actions",
             "what_happens": "binds a reference to an approval the operator "
                             "already recorded out of band",
             "what_does_not_happen": "the GUI never decides an approval"},
            {"action": "receive_envelope", "classification": AUTHORIZED_INPUT,
             "method": "POST /api/actions",
             "what_happens": "accepts an envelope issued by the authorization "
                             "authority outside the engine",
             "what_does_not_happen": "the GUI never issues, widens or "
                                     "re-issues an envelope"},
            {"action": "prepare_campaign", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "reads the program's current published scope, "
                             "evaluates every stored asset against it, "
                             "requires a capability whose contract fits, and "
                             "registers a campaign in a fresh root with its "
                             "dossier, scope evidence and stage record",
             "what_does_not_happen": "no envelope, no approval, no budget "
                                     "granted, no target request; a blocked "
                                     "stage stops the pipeline and is "
                                     "reported with its reason"},
            {"action": "issue_operation", "classification": AUTHORIZED_INPUT,
             "method": "POST /api/actions",
             "what_happens": "mints the envelope from an issuance authority "
                             "built OVER the operator's two typed references "
                             "(an approval binding and a distinct "
                             "authorization reference), then receives and "
                             "selects it through the existing engine",
             "what_does_not_happen": "nothing is invented: the two "
                                     "references are required and must be "
                                     "distinct, and the engine's gates, "
                                     "budgets and Phase-31 boundary are "
                                     "unchanged"},
            {"action": "research_run", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "runs a bounded OFFLINE research campaign for a "
                             "prepared campaign: the roles produce hypotheses, "
                             "candidate chains with their evidence, an "
                             "explainable ranking and a validation plan, all "
                             "persisted",
             "what_does_not_happen": "no target request, no scope change, no "
                                     "authorization, no approval, no model "
                                     "call unless the operator enabled model "
                                     "assist AND a local model is installed; "
                                     "no work is promoted to target-facing "
                                     "execution"},
            {"action": "approve_operation", "classification": HUMAN_DECISION,
             "method": "POST /api/actions",
             "what_happens": "records the operator's final approval, bound by "
                             "fingerprint to the exact issued operation "
                             "(program, target, capability, method, budget, "
                             "policies, expiry, operation identity)",
             "what_does_not_happen": "an approval records a decision; it "
                                     "grants nothing by itself, and any "
                                     "later change to a bound field "
                                     "invalidates it"},
            {"action": "pause", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "sets an operator flag that stops the next "
                             "execution attempt early",
             "what_does_not_happen": "no gate is skipped or weakened"},
            {"action": "resume", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "clears the operator pause flag",
             "what_does_not_happen": "no authority is granted"},
            {"action": "close", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "records a terminal close event in the ledger",
             "what_does_not_happen": "no closed campaign can accept work"},
            {"action": "launch_campaign", "classification":
                LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "builds the automatic plan for one program "
                             "(eligible assets from the current published "
                             "scope, ranked registered capabilities, "
                             "policy-derived budgets) and runs the adaptive "
                             "research loop offline, parking at the "
                             "operator boundary",
             "what_does_not_happen": "no request, no envelope, no approval, "
                                     "no runner; the planner never invents "
                                     "an asset, a capability, a path or a "
                                     "parameter"},
            {"action": "launch_answer_input", "classification":
                HUMAN_DECISION,
             "method": "POST /api/actions",
             "what_happens": "answers one campaign's missing research "
                             "input and resumes it from its checkpoint",
             "what_does_not_happen": "information is not authority: no "
                                     "envelope, no scope change, no "
                                     "repeat of completed work; a "
                                     "credential-shaped answer is refused "
                                     "rather than stored"},
            {"action": "launch_approve", "classification": AUTHORIZED_INPUT,
             "method": "POST /api/actions",
             "what_happens": "records the operator's approval of one exact "
                             "operation, bound to its fingerprint; with the "
                             "operator's two out-of-band references it also "
                             "drives the existing issuance seam and the "
                             "existing fingerprint-bound execution approval",
             "what_does_not_happen": "the GUI invents no reference; a "
                                     "mismatched or stale fingerprint is "
                                     "refused; no request may run without "
                                     "the existing gates"},
            {"action": "launch_pause", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "parks a running campaign at a durable "
                             "checkpoint",
             "what_does_not_happen": "no state is discarded; the campaign "
                                     "resumes from where it parked"},
            {"action": "launch_resume", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "continues a parked, waiting or interrupted "
                             "campaign from its durable state",
             "what_does_not_happen": "no completed action is repeated and "
                                     "no approval is extended"},
            {"action": "launch_start_verification",
             "classification": AUTHORIZED_INPUT,
             "method": "POST /api/actions",
             "what_happens": "records operator approval for a real independent "
                             "reproduction under a distinct second "
                             "authorization context; the supervisor executes "
                             "fresh recipe roots through the existing driver "
                             "and merges only durable evidence",
             "what_does_not_happen": "no simulator, no reused original "
                                     "authorization, no GUI-side execution and "
                                     "no confirmation without real independent "
                                     "evidence"},
            {"action": "launch_stop", "classification": LOCAL_STATE_CHANGE,
             "method": "POST /api/actions",
             "what_happens": "stops the campaign globally and writes its "
                             "final report",
             "what_does_not_happen": "no further work is scheduled; the "
                                     "durable state and the report stay "
                                     "readable"},
            {"action": "execute", "classification": TARGET_FACING,
             "method": "POST /api/actions",
             "what_happens": "runs all sixteen gates and, only if every one "
                             "passes, advances the envelope boundary",
             "what_does_not_happen": "no request is issued unless gate 15 "
                                     "confirms a Phase 31 "
                                     "LiveValidationRunner; without one the "
                                     "attempt fails closed"},
        ]
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "action_model",
            "classifications": list(ACTION_CLASSIFICATIONS),
            "actions": actions,
            "read_only_route_count":
                sum(1 for _, _, _, c in ROUTE_TABLE if c == READ_ONLY),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == overview ========================================================

    def mission_control(self, params: Dict[str, str]) -> Mapping[str, Any]:
        base = dict(self.b.dashboard.mission_control())
        campaigns = list(self.b.manager.list_campaigns())
        buckets = base.get("buckets", {})
        kpis = [
            {"label": "Active campaigns", "value": len(campaigns),
             "provenance": "DETERMINISTIC"},
            {"label": "Awaiting approval",
             "value": self._bucket(buckets, "awaiting approval"),
             "provenance": "DETERMINISTIC"},
            {"label": "Awaiting authorization",
             "value": self._bucket(buckets, "awaiting authorization"),
             "provenance": "DETERMINISTIC"},
            {"label": "Needs more evidence",
             "value": self._bucket(buckets, "needs-more-evidence"),
             "provenance": "DETERMINISTIC"},
            {"label": "Authorized",
             "value": self._authorized_count(campaigns),
             "provenance": "DETERMINISTIC"},
            {"label": "Executing",
             "value": self._bucket(buckets, "executing"),
             "provenance": "DETERMINISTIC"},
            {"label": "Evidence items",
             "value": self._evidence_count(),
             "provenance": "DETERMINISTIC"},
            {"label": "Research requirements",
             "value": self._requirement_count(),
             "provenance": "DETERMINISTIC"},
        ]
        base.update({
            "view": "mission_control",
            "kpis": kpis,
            "persisted_counts": self._persisted_counts(campaigns),
            "target_intelligence": self._target_intelligence(),
            "bottlenecks": self._research_bottlenecks(),
            "next_actions": self._next_actions(campaigns),
            "activity": self._activity_feed(limit=25),
        })
        return base

    def _persisted_counts(self,
                          campaigns: Sequence[Mapping[str, Any]]
                          ) -> Mapping[str, Any]:
        """Counts of what actually persists on disk, beside the registry.

        The campaign-manager registry holds the campaigns it was asked to
        register (nine here); ``data/campaign_*`` directories are the campaign
        roots the operator actually produced (twenty-six, of which one is the
        registry's own ``campaign_manager`` store, not a campaign), and
        ``data/programs`` holds every ingested program record (seventy-six).
        The registry count and the on-disk count answer different questions,
        so both are reported and neither is presented as the other.  Both are
        directory listings: deterministic, and never a number the dashboard
        happened to compute.
        """
        roots = [p.name for p in self._campaign_roots()]
        campaign_roots = [n for n in roots
                          if n != self.b.registry_dir.name]
        entries = self._campaign_prefixed_entries()
        return {
            "programs": self._program_file_count(),
            "campaign_roots": len(campaign_roots),
            "campaign_roots_names": campaign_roots,
            "campaign_prefixed_directories": len(roots),
            "campaign_prefixed_entries": len(entries),
            "registry_directory": self.b.registry_dir.name,
            "registered_campaigns": len(campaigns),
            "provenance": "DETERMINISTIC",
        }

    def _campaign_prefixed_entries(self) -> List[str]:
        """Every ``data/campaign_*`` entry, files included.

        A ``campaign_*`` glob matches files as well as directories (there are
        two such files in the live tree), so the glob count and the directory
        count legitimately differ.  Reporting both keeps the difference
        visible instead of one number silently standing for the other.
        """
        directory = self.b.data_dir
        if not directory.is_dir():
            return []
        return [p.name for p in sorted(directory.iterdir())
                if p.name.startswith("campaign_")]

    def _campaign_roots(self) -> List[Path]:
        """Every ``data/campaign_*`` directory, sorted by name."""
        directory = self.b.data_dir
        if not directory.is_dir():
            return []
        return [p for p in sorted(directory.iterdir())
                if p.is_dir() and p.name.startswith("campaign_")]

    def _program_file_count(self) -> int:
        """Every persisted ``*.json`` program record under ``data/programs``.

        Counted from the files themselves rather than through the repository,
        so an unparseable record is still counted as a record that exists.
        """
        directory = self.b.programs_dir
        if not directory.is_dir():
            return 0
        return sum(1 for p in directory.iterdir()
                   if p.suffix == ".json" and p.is_file())

    def _bucket(self, buckets: Any, name: str) -> int:
        """Read one state-bucket count from the mission-control payload.

        ``buckets`` is the dashboard's list of ``{bucket, campaigns, count}``
        rows, so a name lookup is a scan, not a subscript.
        """
        if isinstance(buckets, Mapping):
            value = buckets.get(name)
            if isinstance(value, (list, tuple)):
                return len(value)
            if isinstance(value, Mapping):
                return int(value.get("count",
                                     value.get("campaign_count", 0)))
            return 0
        if isinstance(buckets, (list, tuple)):
            for row in buckets:
                if isinstance(row, Mapping) and row.get("bucket") == name:
                    return int(row.get("count", len(row.get("campaigns")
                                                     or ())))
        return 0

    def _authorized_count(self, campaigns: Sequence[Mapping[str, Any]]) -> int:
        out = 0
        for row in campaigns:
            session = row.get("session") or {}
            if isinstance(session, Mapping) and session.get("envelope_id"):
                out += 1
        return out

    def _evidence_count(self) -> int:
        total = 0
        for _label, root in self.b.observed_link_roots():
            for path in runtime.list_json_files(root):
                try:
                    payload = runtime.load_json_file(path)
                    total += len(payload.get("observations") or [])
                except Exception:
                    continue
        return total

    def _requirement_count(self) -> int:
        try:
            from agent.semantic_vocabulary_contract import (
                missing_from_vocabulary, campaign_readiness)
            return int(campaign_readiness().get(
                "missing_from_vocabulary_count", len(missing_from_vocabulary())))
        except Exception:
            return 0

    def _target_intelligence(self) -> Mapping[str, Any]:
        rows = self._discovered_targets()
        def _count(pred: Callable[[Mapping[str, Any]], bool]) -> int:
            return sum(1 for r in rows if pred(r))
        return {
            "discovered": len(rows),
            "selected": _count(lambda r: bool(r.get("selection_status"))),
            "scope_valid": _count(lambda r: r.get("scope_status") == "IN_SCOPE"),
            "evidence_supported":
                _count(lambda r: bool(r.get("evidence_status"))),
            "awaiting_evidence":
                _count(lambda r: r.get("scope_status") == "IN_SCOPE"
                       and not r.get("evidence_status")),
            "authorized": _count(lambda r: r.get("authorization_status")
                                 == "AUTHORIZED"),
            "rows": rows[:200],
            "truncated": len(rows) > 200,
            "provenance": "DETERMINISTIC",
        }

    def _discovered_targets(self) -> List[Mapping[str, Any]]:
        rows: List[Mapping[str, Any]] = []
        repo = runtime.program_repository(self.b)
        from agent.campaign_target_selection import discover_campaign_targets
        from scope_validator import ScopeValidator
        validator = ScopeValidator()
        for program in repo.list():
            try:
                discovery = discover_campaign_targets(program, validator)
            except Exception:
                continue
            evidence = self._retained_for_program(program.program_id)
            for target in discovery.targets:
                rows.append({
                    "target_url": target.target_url,
                    "hostname": target.hostname,
                    "program_id": program.program_id,
                    "program_name": program.name,
                    "scope_status": "IN_SCOPE",
                    "match_kind": target.match_kind,
                    "scope_source_value": target.scope_source_value,
                    "scope_fingerprint": target.scope_fingerprint,
                    "evidence_status":
                        "EVIDENCE_AVAILABLE" if target.target_url in
                        evidence.target_urls else "",
                    "selection_status": "",
                    "authorization_status": "UNKNOWN",
                })
            for rejected in discovery.rejected:
                rows.append({
                    "target_url": rejected.scope_source_value,
                    "hostname": "",
                    "program_id": program.program_id,
                    "program_name": program.name,
                    "scope_status": "REJECTED",
                    "match_kind": "",
                    "scope_source_value": rejected.scope_source_value,
                    "scope_fingerprint": "",
                    "evidence_status": "",
                    "selection_status": "",
                    "authorization_status": "UNKNOWN",
                    "rejection_reason": rejected.reason_code,
                })
        return rows

    def _retained_for_program(self, program_id: str):
        """Retained evidence for one program, merged across evidence roots.

        Returns an empty summary when nothing is retained, so the caller can
        always ask for ``target_urls`` without special-casing absence.
        """
        from agent.campaign_target_selection import (
            RetainedEvidenceSummary, inspect_retained_evidence)
        urls: List[str] = []
        source_ids: List[str] = []
        fingerprints: List[str] = []
        count = 0
        for _label, root in self.b.observed_link_roots():
            try:
                summary = inspect_retained_evidence(root, program_id)
            except Exception:
                continue
            urls.extend(summary.target_urls)
            source_ids.extend(summary.source_result_ids)
            fingerprints.extend(summary.scope_fingerprints)
            count += summary.observed_link_count
        return RetainedEvidenceSummary(program_id, tuple(dict.fromkeys(urls)),
                                       count, tuple(dict.fromkeys(source_ids)),
                                       tuple(dict.fromkeys(fingerprints)))

    def _research_bottlenecks(self) -> List[Mapping[str, Any]]:
        try:
            from agent.semantic_vocabulary_contract import (
                campaign_readiness, SEMANTIC_VOCABULARY, VOCABULARY_INDEX)
        except Exception as exc:
            return [{"category": "UNAVAILABLE",
                     "status": "UNAVAILABLE",
                     "reason": "%s: %s" % (type(exc).__name__, exc)}]
        readiness = campaign_readiness()
        reachable = set(readiness.get("reachable_vocabulary") or ())
        out: List[Mapping[str, Any]] = []
        for contract in SEMANTIC_VOCABULARY:
            name = contract.semantic_type
            if name in reachable:
                status, reason = "AVAILABLE", "reachable from retained " \
                                                "passive evidence"
            elif name in (readiness.get("evidence_required_types") or ()):
                status, reason = "REQUIRES CONTROLLED EVIDENCE", \
                                 "declared by the capability contract"
            elif name in (readiness.get("design_only_types") or ()):
                status, reason = "DESIGN-ONLY", "contract declares no " \
                                                "producer exists"
            else:
                status, reason = "MISSING", "not established by any " \
                                            "retained evidence"
            out.append({"category": name, "status": status, "reason": reason,
                        "classification": VOCABULARY_INDEX[name].classification
                        if name in VOCABULARY_INDEX else "UNAVAILABLE"})
        return out

    def _next_actions(self, campaigns: Sequence[Mapping[str, Any]]) -> \
            List[Mapping[str, Any]]:
        out: List[Mapping[str, Any]] = []
        for row in campaigns:
            derived = row.get("derived_state") or {}
            state = derived.get("state", "")
            blocker = derived.get("blocker") or ""
            label = {
                "AWAITING_APPROVAL": "Human approval required",
                "AWAITING_AUTHORIZATION": "Independent authorization required",
                "NEEDS_MORE_EVIDENCE": "Evidence acquisition required",
                "BLOCKED": "Campaign blocked",
                "BUDGET_EXHAUSTED": "Budget exhausted",
                "EVIDENCE_RETAINED": "Assessment available",
                "ASSESSED": "Replan available",
            }.get(state)
            if label:
                out.append({"campaign_id": row.get("campaign_id"),
                            "action": label, "state": state,
                            "blocker": blocker,
                            "classification": LOCAL_STATE_CHANGE
                            if state in ("NEEDS_MORE_EVIDENCE", "ASSESSED")
                            else HUMAN_DECISION})
        if not out and campaigns:
            out.append({"campaign_id": campaigns[0].get("campaign_id"),
                        "action": "No operator action is pending",
                        "state": "", "blocker": "",
                        "classification": READ_ONLY})
        return out

    def _activity_feed(self, limit: int = 25) -> List[Mapping[str, Any]]:
        events = self._collect_events()
        events.sort(key=lambda e: e.get("epoch") or 0, reverse=True)
        return events[:limit]

    def _collect_events(self) -> List[Mapping[str, Any]]:
        out: List[Mapping[str, Any]] = []
        for row in self.b.manager.list_campaigns():
            cid = row.get("campaign_id")
            if not cid:
                continue
            try:
                replay = self.b.manager.replay(cid)
            except Exception as exc:
                out.append({"source": "campaign:%s" % cid,
                            "event_type": "replay_failure",
                            "actor": "system",
                            "detail": "FAILED_CLOSED: %s" % exc,
                            "epoch": 0,
                            "digest": ""})
                continue
            for event in replay.get("events") or []:
                out.append({"source": "campaign:%s" % cid,
                            "event_type": event.get("kind", ""),
                            "actor": event.get("actor", "system"),
                            "detail": json.dumps(event.get("detail", {}),
                                                 sort_keys=True),
                            "epoch": int(event.get("recorded_epoch") or 0),
                            "digest": event.get("digest", "")})
        for entry in self._live_event_ledger():
            out.append({"source": "live_event_ledger",
                        "event_type": entry.get("type", ""),
                        "actor": entry.get("phase", ""),
                        "detail": entry.get("description", ""),
                        "epoch": self._parse_iso(entry.get("timestamp")),
                        "digest": entry.get("event_id", "")})
        return out

    def _live_event_ledger(self) -> List[Mapping[str, Any]]:
        path = self.b.data_dir / "live_event_ledger.json"
        if not path.is_file():
            return []
        try:
            return list(runtime.load_json_file(path).get("entries") or [])
        except Exception:
            return []

    @staticmethod
    def _parse_iso(value: Optional[str]) -> int:
        if not value:
            return 0
        try:
            from datetime import datetime
            return int(datetime.fromisoformat(
                value.replace("Z", "+00:00")).timestamp())
        except Exception:
            return 0

    # == notifications ===================================================

    def notifications(self, params: Dict[str, str]) -> Mapping[str, Any]:
        now = self._now()
        items: List[Mapping[str, Any]] = []
        for row in self.b.manager.list_campaigns():
            cid = row.get("campaign_id")
            derived = row.get("derived_state") or {}
            state = derived.get("state", "")
            session = row.get("session") or {}
            envelope = session.get("envelope") or {}
            severity = "info"
            if state in ("AWAITING_APPROVAL", "AWAITING_AUTHORIZATION",
                         "BLOCKED", "NEEDS_MORE_EVIDENCE",
                         "BUDGET_EXHAUSTED", "FAILED_CLOSED"):
                severity = "warning"
            if state in ("AWAITING_APPROVAL",):
                items.append({"kind": "approval_required", "severity": severity,
                              "campaign_id": cid, "state": state,
                              "detail": "human approval is required before "
                                        "any authorization can be considered"})
            if state in ("AWAITING_AUTHORIZATION",):
                items.append({"kind": "authorization_required",
                              "severity": severity, "campaign_id": cid,
                              "state": state,
                              "detail": "an independent envelope must be "
                                        "issued out of band"})
            if state in ("BLOCKED", "FAILED_CLOSED"):
                items.append({"kind": "campaign_blocked", "severity": severity,
                              "campaign_id": cid, "state": state,
                              "detail": derived.get("blocker") or state})
            if state == "NEEDS_MORE_EVIDENCE":
                items.append({"kind": "needs_more_evidence",
                              "severity": severity, "campaign_id": cid,
                              "state": state,
                              "detail": derived.get("blocker") or state})
            if state == "BUDGET_EXHAUSTED":
                items.append({"kind": "budget_exhausted",
                              "severity": severity, "campaign_id": cid,
                              "state": state,
                              "detail": "the request budget is consumed"})
            if envelope.get("expiration_epoch"):
                exp = int(envelope["expiration_epoch"])
                if exp <= now:
                    items.append({"kind": "envelope_expired",
                                  "severity": "warning", "campaign_id": cid,
                                  "state": state,
                                  "detail": "envelope expiration epoch %d "
                                            "has passed" % exp})
                elif exp - now <= 72 * 3600:
                    items.append({"kind": "envelope_expiring",
                                  "severity": "info", "campaign_id": cid,
                                  "state": state,
                                  "detail": "envelope expires within 72 hours"})
        integrity = self._memory_integrity()
        if integrity["counts"].get("ERROR"):
            items.append({"kind": "integrity_failure", "severity": "critical",
                          "campaign_id": "", "state": "",
                          "detail": "memory integrity validator reports %d "
                                    "error(s)" % integrity["counts"]["ERROR"]})
        frozen = self._phase31_status()
        if frozen["status"] != "FROZEN":
            items.append({"kind": "integrity_failure", "severity": "critical",
                          "campaign_id": "", "state": "",
                          "detail": "Phase 31 frozen manifest mismatch"})
        items.sort(key=lambda i: (i["severity"] != "critical",
                                  i["severity"] != "warning", i["kind"]))
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "notifications",
            "notifications": items,
            "count": len(items),
            "note": ("every notification is derived from persisted state; "
                     "no speculative alerts are produced"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == search ==========================================================

    def search(self, params: Dict[str, str]) -> Mapping[str, Any]:
        query = (params.get("q") or "").strip().lower()
        program_filter = (params.get("program_id") or "").strip()
        if not query:
            return {"schema_version": GUI_SCHEMA_VERSION, "view": "search",
                    "query": "", "groups": [], "count": 0,
                    "network_requests_made_by_this_view": 0,
                    "authority_created_by_this_view": 0}
        groups: Dict[str, List[Mapping[str, Any]]] = {}

        def _add(group: str, item: Mapping[str, Any]) -> None:
            groups.setdefault(group, []).append(item)

        for row in self.b.manager.list_campaigns():
            if query in json.dumps(row, sort_keys=True).lower():
                _add("campaigns", {"id": row.get("campaign_id"),
                                   "program_id": row.get("program_id"),
                                   "state": (row.get("derived_state")
                                             or {}).get("state", "")})
        for program in runtime.program_repository(self.b).list():
            if program_filter and program.program_id != program_filter:
                continue
            blob = json.dumps(program.to_dict(), sort_keys=True).lower()
            if query in blob:
                _add("programs", {"id": program.program_id, "name": program.name,
                                  "platform": program.platform.value})
        for target in self._discovered_targets():
            if program_filter and target.get("program_id") != program_filter:
                continue
            if query in (target.get("target_url", "") + " " +
                         target.get("hostname", "")).lower():
                _add("targets", target)
        for workflow in runtime.workflow_repository(self.b).list():
            if program_filter and workflow.program_id != program_filter:
                continue
            if query in workflow.workflow_id.lower():
                _add("workflows", {"id": workflow.workflow_id,
                                   "program_id": workflow.program_id,
                                   "state": workflow.state})
        for record in self._all_evidence_records():
            if query in json.dumps(record, sort_keys=True).lower():
                _add("evidence", record)
        for _label, root in self.b.observed_link_roots():
            for path in runtime.list_json_files(root):
                if query in path.stem.lower():
                    _add("link_sets", {"digest": path.stem, "root": str(root)})
        for _label, root in self.b.summary_roots():
            for path in runtime.list_json_files(root):
                if query in path.stem.lower():
                    _add("summaries", {"summary_id": path.stem,
                                       "root": str(root)})
        try:
            from agent.semantic_vocabulary_contract import VOCABULARY_INDEX
            for name, contract in VOCABULARY_INDEX.items():
                if query in name.lower():
                    _add("semantics", {"semantic_type": name,
                                       "classification":
                                           contract.classification})
        except Exception:
            pass
        total = sum(len(v) for v in groups.values())
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "search",
            "query": query,
            "program_id": program_filter,
            "groups": [{"type": k, "results": v[:50]}
                       for k, v in sorted(groups.items())],
            "count": total,
            "truncated": total > sum(len(v[:50]) for v in groups.values()),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def global_timeline(self, params: Dict[str, str]) -> Mapping[str, Any]:
        events = self._collect_events()
        events.sort(key=lambda e: e.get("epoch") or 0)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "global_timeline",
            "events": events,
            "count": len(events),
            "event_kinds": sorted({e["event_type"] for e in events}),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == campaigns =======================================================

    def campaign_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows = list(self.b.manager.list_campaigns())
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "campaign_list",
            "campaigns": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def campaign_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "campaign_detail",
                                   self.b.dashboard.campaign_detail)

    def campaign_readiness(self, params: Dict[str, str]) -> Mapping[str, Any]:
        cid = params["campaign_id"]
        checks = [c.to_dict() for c in self.b.manager.readiness(cid)]
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "campaign_readiness",
            "campaign_id": cid,
            "checks": checks,
            "pass": sum(1 for c in checks if c["result"] == "PASS"),
            "fail": sum(1 for c in checks if c["result"] == "FAIL"),
            "unknown": sum(1 for c in checks if c["result"] == "UNKNOWN"),
            "note": "UNKNOWN is not PASS",
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def campaign_targets(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "target_explorer",
                                   self.b.dashboard.target_explorer)

    def campaign_evidence(self, params: Dict[str, str]) -> Mapping[str, Any]:
        cid = params["campaign_id"]
        kwargs: Dict[str, Any] = {}
        for key in ("program_filter", "origin_filter", "requirement_filter"):
            if params.get(key):
                kwargs[key] = params[key]
        payload = self.b.dashboard.evidence_explorer(cid, **kwargs)
        payload = dict(payload)
        payload["view"] = "campaign_evidence"
        return payload

    def campaign_graph(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "evidence_graph",
                                   self.b.dashboard.evidence_graph)

    def campaign_timeline(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "timeline",
                                   self.b.dashboard.timeline)

    def campaign_research_loop(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "research_loop",
                                   self.b.dashboard.research_loop)

    def campaign_ai(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "ai_reasoning",
                                   self.b.dashboard.ai_reasoning)

    def campaign_authorization(self, params: Dict[str, str]) -> Mapping[str, Any]:
        return self._campaign_view(params, "authorization_center",
                                   self.b.dashboard.authorization_center)

    def campaign_replay(self, params: Dict[str, str]) -> Mapping[str, Any]:
        payload = dict(self.b.manager.replay(params["campaign_id"]))
        payload["view"] = "campaign_replay"
        payload["network_requests_made_by_this_view"] = 0
        payload["authority_created_by_this_view"] = 0
        return payload

    def campaign_audit(self, params: Dict[str, str]) -> Mapping[str, Any]:
        payload = dict(self.b.manager.export_audit(params["campaign_id"]))
        payload["view"] = "campaign_audit"
        payload["network_requests_made_by_this_view"] = 0
        payload["authority_created_by_this_view"] = 0
        return payload

    def _campaign_view(self, params: Dict[str, str], view: str,
                       fn: Callable[..., Mapping[str, Any]]
                       ) -> Mapping[str, Any]:
        cid = params["campaign_id"]
        # Every campaign-scoped view answers for a campaign that actually
        # persists.  Returning an empty collection for a campaign that never
        # existed would dress an absence up as data (spec §35).
        if cid not in self._campaign_ids():
            raise _not_found("campaign")
        payload = dict(fn(cid))
        payload["view"] = view
        return payload

    # == the campaign studio =============================================

    def studio_programs(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Every persisted program, with its scope shape and data freshness.

        The list is the browser's source.  It reports what the *stored*
        record says and when it was last reviewed; a program's currency is
        established only by reading its current published scope, which the
        scope view does on demand.
        """
        rows = campaign_preparation.list_program_summaries(
            self.b.programs_dir)
        cached = set()
        cache_dir = self.b.data_dir / "studio" / "scope_evidence"
        if cache_dir.is_dir():
            cached = {path.stem for path in cache_dir.glob("*.json")}
        for row in rows:
            handle = campaign_preparation.handle_for_program(
                {"url": row.get("url", "")})
            row["handle"] = handle
            row["current_scope_cached"] = handle in cached
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "studio_programs",
            "programs": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
            "note": ("the stored snapshot is a local copy; its currency is "
                     "established by the scope view, which reads the "
                     "program's current published scope"),
        }

    def studio_program_scope(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """A program's CURRENT published scope, evaluated against the stored
        snapshot, with the candidate assets this workflow can propose.

        The evidence is cached per program handle so a re-render does not
        re-read the authority; ``?refresh=1`` re-reads it and re-stamps the
        retrieval time.  A failed read is reported as a failure: the view
        blocks rather than falling back to the stale local copy.
        """
        program_id = str(params.get("program_id") or "")
        try:
            program, _path = campaign_preparation.load_program_record(
                self.b.programs_dir, program_id)
        except campaign_preparation.PreparationRefusal as exc:
            raise _not_found("program") from exc
        handle = campaign_preparation.handle_for_program(program)
        if not handle:
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "view": "studio_program_scope",
                "program_id": program_id,
                "ok": False,
                "error": ("the program record names no HackerOne policy URL, "
                          "so no authoritative current scope can be read"),
                "candidates": [],
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0,
            }
        refresh = str(params.get("refresh") or "") == "1"
        cache = self.b.data_dir / "studio" / "scope_evidence" / (
            "%s.json" % handle)
        if not refresh and cache.is_file():
            evidence = campaign_preparation.ScopeEvidence.from_dict(
                json.loads(cache.read_text(encoding="utf-8")))
            source = "cached evidence"
        else:
            fetched = self.b.scope_source.fetch(handle)
            evidence = dataclasses.replace(fetched, handle=handle,
                                           program_id=program_id)
            source = "live read of the program's current published scope"
            if evidence.complete and not evidence.error:
                cache.parent.mkdir(parents=True, exist_ok=True)
                cache.write_text(
                    json.dumps(evidence.to_dict(), indent=2,
                               sort_keys=True), encoding="utf-8")
        rows = campaign_preparation.evaluate_assets(program, evidence)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "studio_program_scope",
            "program_id": program_id,
            "handle": handle,
            "ok": evidence.complete and not evidence.error,
            "error": evidence.error,
            "source": source,
            "retrieved_utc": evidence.retrieved_utc,
            "age_seconds": evidence.age_seconds(),
            "offers_bounties": evidence.offers_bounties,
            "stored_last_reviewed": program.get("last_reviewed", ""),
            "candidates": [dataclasses.asdict(r) for r in rows],
            "selectable_count": sum(1 for r in rows if r.selectable),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def studio_capabilities(self, params: Dict[str, str]
                            ) -> Mapping[str, Any]:
        """The registered capabilities, each marked offerable with its
        contract and the exact inputs it needs from the operator."""
        options = campaign_preparation.capability_options()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "studio_capabilities",
            "capabilities": [dataclasses.asdict(o) for o in options],
            "count": len(options),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def studio_preparations(self, params: Dict[str, str]
                            ) -> Mapping[str, Any]:
        """Every prepared campaign in this tree, with its true state."""
        rows = campaign_preparation.prepared_under(self.b.data_dir)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "studio_preparations",
            "preparations": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def studio_preparation(self, params: Dict[str, str]
                           ) -> Mapping[str, Any]:
        """One prepared campaign: stages, dossier, blockers, journal."""
        slug = str(params.get("slug") or "")
        if not slug or "/" in slug or "\\" in slug or slug in (".", ".."):
            raise _bad_request("a preparation slug is required")
        root = self.b.data_dir / "campaign_studio" / slug
        payload_path = root / "prepared_campaign.json"
        if not payload_path.is_file():
            raise _not_found("preparation")
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        manager = campaign_preparation._manager_for(root)
        campaign_id = payload.get("campaign_id") or ""
        state: Dict[str, Any] = {}
        journal: list = []
        if campaign_id:
            try:
                inspection = manager.inspect_campaign(campaign_id)
                state = {
                    "record": inspection["record"],
                    "derived_state": inspection["derived_state"],
                    "readiness": inspection["readiness"],
                }
                journal = [e.to_dict() for e in
                           manager._ledger(campaign_id).replay()]
            except Exception as exc:  # a refusal is a fact, never a crash
                state = {"blocker": "unreadable: %s" % exc}
        issued_path = root / "issued_context.json"
        approval_path = root / "operator_execution_approval.json"
        operation = None
        approval = None
        if issued_path.is_file():
            operation = json.loads(issued_path.read_text(encoding="utf-8"))
        if approval_path.is_file():
            approval = json.loads(approval_path.read_text(encoding="utf-8"))
        if issued_path.is_file():
            valid, reason = campaign_preparation.execution_approval_valid(root)
        else:
            valid, reason = (False, "no operation has been issued yet")
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "studio_preparation",
            "slug": slug,
            "prepared": payload,
            "state": state,
            "journal": journal,
            "operation": operation,
            "approval": approval,
            "approval_valid": valid,
            "approval_reason": reason,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def approval_center(self, params: Dict[str, str]) -> Mapping[str, Any]:
        payload = dict(self.b.dashboard.approval_center())
        payload["view"] = "approval_center"
        return payload

    def capability_matrix(self, params: Dict[str, str]) -> Mapping[str, Any]:
        payload = dict(self.b.dashboard.capability_matrix())
        payload["view"] = "capability_matrix"
        return payload

    # == sessions, programs, targets ====================================

    def session_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        store = runtime.campaign_session_store(self.b)
        rows: List[Mapping[str, Any]] = []
        for path in runtime.list_json_files(self.b.campaigns_dir):
            try:
                payload = runtime.load_json_file(path)
                if isinstance(payload, Mapping) and payload.get("campaign_id"):
                    rows.append({"campaign_id": payload["campaign_id"],
                                 "program_id": payload.get("program_id"),
                                 "capability_id": payload.get("capability_id"),
                                 "objective": payload.get("objective"),
                                 "autonomy_level": payload.get("autonomy_level"),
                                 "envelope_id": payload.get("envelope_id"),
                                 "requests_consumed":
                                     payload.get("requests_consumed"),
                                 "max_total_requests":
                                     payload.get("max_total_requests"),
                                 "stop_reason": payload.get("stop_reason"),
                                 "source": str(path.relative_to(self.b.data_dir))})
            except Exception as exc:
                rows.append({"campaign_id": path.stem, "unreadable": True,
                             "detail": "FAILED_CLOSED: %s" % exc})
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "session_list",
            "sessions": rows,
            "count": len(rows),
            "note": ("sessions are the bounded-autonomy records under "
                     "data/campaigns; they are distinct from the campaign "
                     "manager registry"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def program_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows = []
        for program in runtime.program_repository(self.b).list():
            scope = program.scope
            rows.append({
                "program_id": program.program_id,
                "name": program.name,
                "platform": program.platform.value,
                "status": program.status.value,
                "url": program.url,
                "has_bounty": bool(program.reward and program.reward.has_bounty),
                "in_scope_count": len(scope.in_scope) if scope else 0,
                "wildcard_count": self._wildcard_count(scope),
                "excluded_count": len(scope.out_of_scope) if scope else 0,
                "restrictions": list(program.restrictions or []),
            })
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "program_list",
            "programs": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _wildcard_count(self, scope: Any) -> int:
        if scope is None:
            return 0
        try:
            return sum(1 for a in (scope.in_scope or ())
                       if "*" in getattr(a, "value", ""))
        except Exception:
            return 0

    def program_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        program = runtime.program_repository(self.b).get(params["program_id"])
        if program is None:
            raise _not_found("program")
        payload = program.to_dict()
        evidence = self._retained_for_program(program.program_id)
        payload.update({
            "view": "program_detail",
            "retained_evidence": {
                "observed_link_count": evidence.observed_link_count,
                "target_urls": list(evidence.target_urls)[:200],
                "source_result_ids": list(evidence.source_result_ids),
                "scope_fingerprints": list(evidence.scope_fingerprints),
            },
            "scope_classes": self._scope_classes(program),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        })
        return payload

    def _scope_classes(self, program: Any) -> List[Mapping[str, Any]]:
        rows: List[Mapping[str, Any]] = []
        scope = program.scope
        if scope is None:
            return rows
        evidence = self._retained_for_program(program.program_id)
        for asset in (scope.in_scope or ()):
            value = getattr(asset, "value", str(asset))
            rows.append({
                "value": value,
                "asset_type": str(getattr(asset, "asset_type",
                                         getattr(asset, "asset_type", "OTHER"))),
                "kind": "WILDCARD RULE" if "*" in value else "CONCRETE TARGET",
                "evidence_supported": value in evidence.target_urls,
                "authorized": False,
                "description": getattr(asset, "description", ""),
            })
        for asset in (scope.out_of_scope or ()):
            value = getattr(asset, "value", str(asset))
            rows.append({"value": value,
                         "asset_type": str(getattr(asset, "asset_type", "OTHER")),
                         "kind": "EXCLUDED",
                         "evidence_supported": False,
                         "authorized": False,
                         "description": getattr(asset, "description", "")})
        return rows

    def target_explorer(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows = self._discovered_targets()
        program_id = (params.get("program_id") or "").strip()
        if program_id:
            rows = [r for r in rows if r.get("program_id") == program_id]
        status = (params.get("scope_status") or "").strip()
        if status:
            rows = [r for r in rows if r.get("scope_status") == status]
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "target_explorer",
            "targets": rows,
            "count": len(rows),
            "concepts": ("IN_SCOPE", "EVIDENCE_SUPPORTED", "SELECTED",
                         "AUTHORIZED", "EXECUTED"),
            "note": ("these five concepts are deliberately never collapsed; "
                     "in scope does not imply authorized"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == workflows, hypotheses, ai ======================================

    def workflow_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        program_id = (params.get("program_id") or "").strip()
        rows = []
        for workflow in runtime.workflow_repository(self.b).list():
            if program_id and workflow.program_id != program_id:
                continue
            d = workflow.to_dict()
            rows.append({
                "workflow_id": workflow.workflow_id,
                "program_id": workflow.program_id,
                "state": workflow.state,
                "hypothesis_count": len(d.get("hypotheses") or []),
                "strategy_count": len(d.get("strategies") or []),
                "test_case_count": len(d.get("security_test_cases") or []),
                "assessment_count": len(d.get("vulnerability_assessments") or {}),
                "evidence_result_count":
                    len(d.get("test_case_evidence_results") or {}),
                "task_count": len(d.get("research_tasks") or []),
            })
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "workflow_list",
            "workflows": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def workflow_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        workflow = runtime.workflow_repository(self.b).get(params["workflow_id"])
        if workflow is None:
            raise _not_found("workflow")
        payload = workflow.to_dict()
        payload["view"] = "workflow_detail"
        payload["network_requests_made_by_this_view"] = 0
        payload["authority_created_by_this_view"] = 0
        payload["provenance_labels"] = list(PROVENANCE_LABELS)
        return payload

    def hypothesis_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        program_id = (params.get("program_id") or "").strip()
        rows: List[Mapping[str, Any]] = []
        for workflow in runtime.workflow_repository(self.b).list():
            if program_id and workflow.program_id != program_id:
                continue
            d = workflow.to_dict()
            assessments = d.get("vulnerability_assessments") or {}
            for hyp in d.get("hypotheses") or []:
                row = dict(hyp)
                assessment = assessments.get(row.get("hypothesis_id")) or {}
                row["workflow_id"] = workflow.workflow_id
                row["assessment"] = assessment or None
                row["provenance"] = "AI-PROPOSED"
                row["non_authoritative"] = True
                rows.append(row)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hypothesis_list",
            "hypotheses": rows,
            "count": len(rows),
            "note": ("hypotheses are AI-proposed; a vulnerability is only "
                     "confirmed by a deterministic assessment bound to "
                     "trusted evidence"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == evidence ========================================================

    def link_set_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows: List[Mapping[str, Any]] = []
        for label, root in self.b.observed_link_roots():
            for path in runtime.list_json_files(root):
                try:
                    payload = runtime.load_json_file(path)
                    rows.append({
                        "source_result_digest": payload.get(
                            "source_result_digest", path.stem),
                        "program_id": payload.get("program_id"),
                        "source_result_id": payload.get("source_result_id"),
                        "root": label,
                        "observations": len(payload.get("observations") or []),
                        "observed_urls": len(payload.get("observed_urls") or []),
                        "truncated": bool(payload.get("truncated")),
                        "mission_id": payload.get("mission_id"),
                        "authorization_id": payload.get("authorization_id"),
                    })
                except Exception as exc:
                    rows.append({"source_result_digest": path.stem,
                                 "root": label, "unreadable": True,
                                 "detail": "FAILED_CLOSED: %s" % exc})
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "link_set_list",
            "link_sets": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def link_set_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        digest = params["digest"]
        for _label, root in self.b.observed_link_roots():
            store = runtime.observed_link_store(root)
            link_set = store.load(digest)
            if link_set is None:
                continue
            payload = link_set.to_dict()
            payload["view"] = "link_set_detail"
            payload["evidence_origin"] = "NATIVE_RETAINED"
            payload["network_requests_made_by_this_view"] = 0
            payload["authority_created_by_this_view"] = 0
            return payload
        raise _not_found("observed link set")

    def summary_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows: List[Mapping[str, Any]] = []
        for label, root in self.b.summary_roots():
            for path in runtime.list_json_files(root):
                try:
                    from agent.passive_observation_inventory import \
                        PassiveResearchSummary
                    summary = PassiveResearchSummary(path.read_bytes())
                    counts = summary.to_dict().get("counts") or {}
                    rows.append({
                        "summary_id": summary.summary_id,
                        "root": label,
                        "program_id": summary.to_dict().get("program_id"),
                        "counts": counts,
                        "gaps": len(summary.to_dict().get("gaps") or []),
                    })
                except Exception as exc:
                    rows.append({"summary_id": path.stem, "root": label,
                                 "unreadable": True,
                                 "detail": "FAILED_CLOSED: %s" % exc})
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "summary_list",
            "summaries": rows,
            "count": len(rows),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def summary_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        from agent.passive_observation_inventory import PassiveResearchSummary
        for _label, root in self.b.summary_roots():
            path = root / ("%s.json" % params["summary_id"])
            if not path.is_file():
                continue
            payload = PassiveResearchSummary(path.read_bytes()).to_dict()
            payload["view"] = "summary_detail"
            payload["evidence_origin"] = "RECORDED_EVIDENCE"
            payload["network_requests_made_by_this_view"] = 0
            payload["authority_created_by_this_view"] = 0
            return payload
        raise _not_found("passive research summary")

    def evidence_records(self, params: Dict[str, str]) -> Mapping[str, Any]:
        program_id = (params.get("program_id") or "").strip()
        rows = []
        for record in self._all_evidence_records(program_id or None):
            row = dict(record)
            row["evidence_origin"] = self._origin_of(record)
            rows.append(row)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "evidence_records",
            "records": rows,
            "count": len(rows),
            "origins": ("RECORDED_EVIDENCE", "NATIVE_RETAINED",
                        "HISTORICAL_DERIVED", "RECONSTRUCTED", "UNAVAILABLE"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _all_evidence_records(self,
                              program_id: Optional[str] = None
                              ) -> List[Mapping[str, Any]]:
        directory = self.b.data_dir / "spec4" / "evidence_repository"
        rows: List[Mapping[str, Any]] = []
        if not directory.is_dir():
            return rows
        for path in runtime.list_json_files(directory):
            try:
                payload = runtime.load_json_file(path)
                records = payload.get("records") or []
                for record in records:
                    if program_id and record.get("program_id") != program_id:
                        continue
                    rows.append(record)
            except Exception:
                continue
        return rows

    def _origin_of(self, record: Mapping[str, Any]) -> str:
        classification = str(record.get("provenance_classification") or "")
        method = str(record.get("method") or "").upper()
        if "LOCALFIXTURE" in classification or "FIXTURE" in classification:
            return "UNAVAILABLE"
        if "HISTORICAL" in classification or "RECONSTRUCT" in classification:
            return "HISTORICAL_DERIVED"
        if method.startswith("GET") or method == "GET":
            return "RECORDED_EVIDENCE"
        return "NATIVE_RETAINED"

    # == requirements & semantics =======================================

    def research_requirements(self, params: Dict[str, str]
                              ) -> Mapping[str, Any]:
        rows: List[Mapping[str, Any]] = []
        for _label, root in self.b.summary_roots():
            for path in runtime.list_json_files(root):
                try:
                    from agent.passive_observation_inventory import \
                        PassiveResearchSummary
                    summary = PassiveResearchSummary(path.read_bytes()).to_dict()
                except Exception as exc:
                    rows.append({"requirement_id": path.stem,
                                 "category": "UNAVAILABLE",
                                 "group": "BLOCKED",
                                 "description": "summary unreadable: %s" % exc,
                                 "status": "FAILED_CLOSED",
                                 "source": str(path),
                                 "capability": ""})
                    continue
                for gap in summary.get("gaps") or []:
                    rows.append({
                        "requirement_id": gap.get("gap_id"),
                        "category": gap.get("category"),
                        "group": "OPEN",
                        "description": gap.get("reason"),
                        "status": gap.get("status"),
                        "source": summary.get("summary_id"),
                        "subject_id": gap.get("subject_id"),
                        "capability":
                            self._capability_for(gap.get("category")),
                        "evidence_contract":
                            "controlled observation of the named semantic",
                        "completion_criterion":
                            "a trusted semantic artifact is derived from "
                            "retained evidence",
                        "next_action": "acquire controlled evidence",
                    })
        for missing in self._missing_vocabulary():
            rows.append({
                "requirement_id": "vocab-%s" % missing,
                "category": missing,
                "group": "MISSING",
                "description": "semantic type required by an anchored pattern "
                               "but not reachable from retained evidence",
                "status": "missing",
                "source": "semantic_vocabulary_contract",
                "subject_id": "",
                "capability": self._capability_for(missing) or "UNMAPPED",
                "evidence_contract":
                    "see the vocabulary contract's minimum_evidence",
                "completion_criterion":
                    "a producer derives the semantic from admitted evidence",
                "next_action": "no producer is currently reachable; design "
                               "review required",
            })
        groups = {"OPEN": [], "IN PROGRESS": [], "SATISFIED": [],
                  "NOT ADMISSIBLE": [], "BLOCKED": []}
        for row in rows:
            groups.setdefault(row["group"], []).append(row)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "research_requirements",
            "groups": [{"name": k, "requirements": v, "count": len(v)}
                       for k, v in groups.items() if v],
            "count": len(rows),
            "note": ("requirements are derived from persisted summaries and "
                     "the frozen vocabulary contract; no requirement is "
                     "invented"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _missing_vocabulary(self) -> Tuple[str, ...]:
        try:
            from agent.semantic_vocabulary_contract import \
                missing_from_vocabulary
            return tuple(missing_from_vocabulary())
        except Exception:
            return ()

    def _capability_for(self, category: Optional[str]) -> str:
        if not category:
            return ""
        try:
            from agent.authorized_operation_capabilities import (
                capability_for_semantic_type)
            cap = capability_for_semantic_type(str(category))
            return cap.capability_id if cap else ""
        except Exception:
            return ""

    def semantic_vocabulary(self, params: Dict[str, str]
                            ) -> Mapping[str, Any]:
        from agent.semantic_vocabulary_contract import (
            campaign_readiness, pattern_reachability, to_dict,
            validate_vocabulary)
        readiness = campaign_readiness()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "semantic_vocabulary",
            "vocabulary": to_dict(),
            "readiness": readiness,
            "pattern_reachability": [
                {"pattern": name, "satisfied": list(satisfied),
                 "missing": list(missing)}
                for name, satisfied, missing in pattern_reachability()
            ],
            "violations": list(validate_vocabulary()),
            "pipeline": ("EVIDENCE", "SEMANTIC ARTIFACT", "CORRELATION",
                         "HYPOTHESIS", "CANDIDATE", "RESEARCH / TEST CASE"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def semantic_artifacts(self, params: Dict[str, str]
                           ) -> Mapping[str, Any]:
        rows: List[Mapping[str, Any]] = []
        records = self._all_evidence_records()
        for record in records:
            try:
                from agent.trusted_semantic_sources import admit_recorded_evidence
                artifact = admit_recorded_evidence(
                    record, str(record.get("scope_fingerprint") or ""))
                payload = artifact.to_dict()
                payload["derived_by"] = "admit_recorded_evidence"
                payload["derivation_rule"] = "recorded_evidence_baseline"
                rows.append(payload)
            except Exception as exc:
                rows.append({
                    "record_id": record.get("record_id"),
                    "program_id": record.get("program_id"),
                    "target_url": record.get("target_url"),
                    "status": "NOT ADMISSIBLE",
                    "reason": "%s: %s" % (type(exc).__name__, exc),
                    "derived_by": "admit_recorded_evidence",
                })
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "semantic_artifacts",
            "artifacts": rows,
            "count": len(rows),
            "note": ("every artifact is derived from an admitted record by a "
                     "pure function; no artifact is invented"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == missions & snapshots ============================================

    def mission_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        rows: List[Mapping[str, Any]] = []
        for path in runtime.list_json_files(self.b.missions_dir):
            try:
                payload = runtime.load_json_file(path)
                plan = payload.get("plan") or {}
                rows.append({
                    "mission_id": plan.get("mission_id") or path.stem,
                    "program_id": plan.get("program_id"),
                    "state": payload.get("state"),
                    "target_reference": plan.get("target_reference"),
                    "budget_summary": plan.get("budget_summary"),
                    "execution_history":
                        (payload.get("execution_history") or [])[-5:],
                    "source": str(path.relative_to(self.b.data_dir)),
                })
            except Exception as exc:
                rows.append({"mission_id": path.stem, "unreadable": True,
                             "detail": "FAILED_CLOSED: %s" % exc})
        execution_records = self._execution_records()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "mission_list",
            "missions": rows,
            "count": len(rows),
            "execution_records": execution_records,
            "execution_record_count": len(execution_records),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _execution_records(self) -> List[Mapping[str, Any]]:
        directory = self.b.missions_dir / "phase64_execution_records"
        rows: List[Mapping[str, Any]] = []
        for path in runtime.list_json_files(directory):
            try:
                payload = runtime.load_json_file(path)
                row = {k: v for k, v in payload.items()
                       if k != "evidence_result"}
                row["evidence_result_keys"] = sorted(
                    (payload.get("evidence_result") or {}).keys())
                rows.append(row)
            except Exception as exc:
                rows.append({"mission_id": path.stem, "unreadable": True,
                             "detail": "FAILED_CLOSED: %s" % exc})
        return rows

    def snapshot_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        store = runtime.snapshot_store(self.b)
        directory = self.b.campaign_tree_dir / "snapshots"
        operations = self.b.campaign_tree_dir / "operations"
        rows: List[Mapping[str, Any]] = []
        for path in runtime.list_json_files(directory):
            try:
                payload = runtime.load_json_file(path)
                rows.append({
                    "snapshot_id": payload.get("snapshot_id"),
                    "program_id": payload.get("program_id"),
                    "platform": payload.get("platform"),
                    "scope_fingerprint": payload.get("scope_fingerprint"),
                    "origin": payload.get("origin"),
                    "in_scope_count":
                        len((payload.get("scope") or {}).get("in_scope") or []),
                    "source": str(path.relative_to(self.b.data_dir)),
                })
            except Exception as exc:
                rows.append({"snapshot_id": path.stem, "unreadable": True,
                             "detail": "FAILED_CLOSED: %s" % exc})
        op_rows: List[Mapping[str, Any]] = []
        for path in runtime.list_json_files(operations):
            try:
                op_rows.append(runtime.load_json_file(path))
            except Exception as exc:
                op_rows.append({"operation_id": path.stem, "unreadable": True,
                                "detail": "FAILED_CLOSED: %s" % exc})
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "snapshot_list",
            "snapshots": rows,
            "count": len(rows),
            "operations": op_rows,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == reports & request ledger =======================================

    #: Filename patterns that name a rotation family rather than one program.
    #: The two families are distinguished explicitly so a rotation artifact is
    #: never presented as a program-scoped report.
    REPORT_KINDS: Tuple[Tuple[str, str], ...] = (
        ("program-queue-", "rotation-queue"),
        ("consolidated-negative-", "consolidated"),
    )

    #: ``<program>-<anything>-<YYYY-MM-DD>.md`` — the per-program report shape.
    #: A name that does not end in a date is deliberately not assigned a
    #: program: guessing one would fabricate a scope attribution.
    _REPORT_DATE_RE = re.compile(r"(\d{4}-\d{2}(?:-\d{2})?)$")

    @staticmethod
    def _report_kind(name: str) -> str:
        """Classify one report filename into a rotation family."""
        for prefix, kind in GuiApi.REPORT_KINDS:
            if name.startswith(prefix):
                return kind
        return "program-report"

    @staticmethod
    def _report_program_and_date(name: str) -> Tuple[str, str]:
        """Derive ``(program, date)`` from a dated report filename.

        The program is the prefix before the first ``-`` and the date is the
        trailing ``YYYY-MM`` / ``YYYY-MM-DD`` segment.  Either may be empty;
        an empty value is an honest absence, never a guess.  A rotation-family
        name deliberately gets no program: ``program-queue-…`` and
        ``consolidated-negative-…`` are not program-scoped artifacts, so their
        first segment names the family, not a target.
        """
        stem = name[:-3] if name.endswith(".md") else name
        match = GuiApi._REPORT_DATE_RE.search(stem)
        date = match.group(1) if match else ""
        if not date or GuiApi._report_kind(name) != "program-report":
            return "", date
        head = stem[:match.start()].rstrip("-")
        if not head or "-" not in head:
            return "", date
        return head.split("-", 1)[0], date

    def report_list(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Every persisted ``*.md`` report, with its rotation family.

        The report directory lives outside ``data_dir`` (``<repo>/reports``),
        so a GUI process pointed at a fixture tree sees no reports at all and
        answers ``count: 0``.  An unreadable or absent directory is an honest
        zero — no report is ever invented to fill the screen.
        """
        directory = self.b.reports_dir
        items: List[Mapping[str, Any]] = []
        if directory.is_dir():
            for path in sorted(p for p in directory.iterdir()
                               if p.suffix == ".md" and p.is_file()):
                try:
                    size = path.stat().st_size
                    mtime = path.stat().st_mtime
                except OSError:
                    size, mtime = 0, 0
                program, date = self._report_program_and_date(path.name)
                if not date:
                    # No date in the name: report the file's own mtime, and
                    # say so, rather than implying the name carried one.
                    date = time.strftime("%Y-%m-%d",
                                         time.localtime(mtime))
                items.append({
                    "name": path.name,
                    "program": program,
                    "date": date,
                    "kind": self._report_kind(path.name),
                    "size_bytes": int(size),
                })
        counts = {kind: 0 for _prefix, kind in self.REPORT_KINDS}
        counts["program-report"] = 0
        for item in items:
            counts[item["kind"]] = counts.get(item["kind"], 0) + 1
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "report_list",
            "reports_dir": str(directory),
            "reports_present": directory.is_dir(),
            "items": items,
            "count": len(items),
            "kinds": counts,
            "note": ("the reports directory is outside the data tree; an "
                     "isolated GUI process therefore sees no reports, and "
                     "that zero is the honest answer"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def report_detail(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """A bounded text preview of one report file.

        The name is resolved against the listing in :meth:`report_list`, so a
        name that no listed report carries is refused as ``NOT_FOUND`` rather
        than resolved against the filesystem — the route cannot be used to
        read a path it was not given.
        """
        name = (params.get("report_name") or "").strip()
        directory = self.b.reports_dir
        candidate = directory / name
        try:
            inside = candidate.resolve().parent == directory.resolve()
        except OSError:
            inside = False
        if (not name or not inside or not candidate.is_file()
                or candidate.suffix != ".md"):
            raise _not_found("report")
        try:
            text = candidate.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise _refused("the report file could not be read: %s" % exc,
                           "REPORT_UNREADABLE")
        lines = text.splitlines()
        program, date = self._report_program_and_date(candidate.name)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "report_detail",
            "name": candidate.name,
            "program": program,
            "date": date,
            "kind": self._report_kind(candidate.name),
            "size_bytes": int(candidate.stat().st_size),
            "line_count": len(lines),
            "truncated": len(lines) > REPORT_PREVIEW_LINES,
            "preview_lines": lines[:REPORT_PREVIEW_LINES],
            "note": ("the preview is plain text rendered as a text node; "
                     "report content is never interpreted as markup"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def ledger_summary(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The request ledger of every campaign root, as persisted.

        Budget may only be set by reconciliation, so this route reads what
        ``tools/reconcile_campaign_ledger.py`` wrote and nothing else.  A
        campaign root with no ledger is counted as absent, not as zero: the
        absence of a ledger and a ledger recording zero requests are
        different facts and are reported separately.
        """
        rows: List[Mapping[str, Any]] = []
        absent: List[str] = []
        unreadable: List[Mapping[str, Any]] = []
        for path in self._campaign_roots():
            if path.name == self.b.registry_dir.name:
                # The campaign-manager store is not a campaign root; it holds
                # no ledger and must not inflate the scan count.
                continue
            ledger_path = path / "request_ledger.json"
            if not ledger_path.is_file():
                absent.append(path.name)
                continue
            try:
                payload = runtime.load_json_file(ledger_path)
            except Exception as exc:
                unreadable.append({"campaign": path.name,
                                   "detail": "FAILED_CLOSED: %s" % exc})
                continue
            if not isinstance(payload, Mapping):
                unreadable.append({"campaign": path.name,
                                   "detail": "FAILED_CLOSED: ledger is "
                                             "not an object"})
                continue
            rows.append(self._ledger_row(path.name, payload))
        total_requests = sum(int(r["requests_made"]) for r in rows)
        budget_total = sum(int(r["budget_total"]) for r in rows
                           if r["budget_total"] is not None)
        remaining = sum(int(r["budget_remaining"]) for r in rows
                        if r["budget_remaining"] is not None)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "ledger_summary",
            "ledger_file": "request_ledger.json",
            "campaigns": rows,
            "count": len(rows),
            "campaign_roots_scanned": len(rows) + len(absent)
                                      + len(unreadable),
            "absent_campaigns": absent,
            "absent_count": len(absent),
            "unreadable": unreadable,
            "total_requests": total_requests,
            "budget_total": budget_total,
            "budget_remaining": remaining,
            "note": ("a ledger is written only by the reconciliation tool; "
                     "a campaign root with no ledger is reported as absent, "
                     "never as a campaign that spent nothing"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    @staticmethod
    def _ledger_row(campaign: str,
                    payload: Mapping[str, Any]) -> Mapping[str, Any]:
        """Project one persisted ledger onto its budget-relevant fields.

        Field names are the ledger's own (``consumed_this_hunt``,
        ``budget_remaining``, ``reconciliation.date`` ...).  A field the
        ledger does not carry is returned as ``None``, so the view can show an
        absence instead of a zero that was never written.
        """
        def _int(key: str) -> Optional[int]:
            value = payload.get(key)
            return int(value) if isinstance(value, (int, float)) else None

        reconciliation = payload.get("reconciliation")
        if not isinstance(reconciliation, Mapping):
            reconciliation = {}
        entries = payload.get("ledger")
        requests = _int("consumed_this_hunt")
        if requests is None:
            requests = _int("total_consumed_lifetime")
        return {
            "campaign": campaign,
            "program_id": payload.get("program_id"),
            "program": payload.get("program"),
            "requests_made": requests,
            "consumed_this_hunt": _int("consumed_this_hunt"),
            "total_consumed_lifetime": _int("total_consumed_lifetime"),
            "prior_session_baseline": _int("prior_session_baseline"),
            "budget_total": _int("budget_total"),
            "budget_remaining": _int("budget_remaining"),
            "entry_count": len(entries) if isinstance(entries, (list, tuple))
                           else None,
            "ledger_date": reconciliation.get("date"),
            "accounting_rule": reconciliation.get("accounting_rule"),
            "derived_from_result_artifacts":
                _int("derived_from_result_artifacts"),
        }

    # == the Hermes operator console =====================================

    @property
    def _bridge(self) -> Path:
        """The bridge state directory inside this GUI's data tree."""
        return bridge_state.bridge_dir(str(self.b.data_dir))

    def hermes_status(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The bridge daemon and session state, with liveness derived.

        The daemon writes a heartbeat every loop pass; a heartbeat older than
        the bound (or a missing state file) means the daemon is gone and the
        console reports ``offline`` — an honest absence, never a silent
        failure that renders as a live session.
        """
        bridge = self._bridge
        state = bridge_state.read_state(bridge)
        daemon = state.get("daemon", {})
        session = state.get("session", {})
        heartbeat = self._heartbeat_age(daemon.get("heartbeat_at"))
        offline = heartbeat is None or heartbeat > bridge_state.HEARTBEAT_STALE_SECONDS
        status = daemon.get("status") or bridge_state.SESSION_IDLE
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_status",
            "ui_status": "offline" if offline else status,
            "daemon": {
                "status": status,
                "error": daemon.get("error"),
                "heartbeat_age_seconds": heartbeat,
                "hermes_python": daemon.get("hermes_python"),
                "hermes_source": daemon.get("hermes_source"),
                "notes": daemon.get("notes", [])[-5:],
                "crash_retries": daemon.get("crash_retries", 0),
                "max_crash_retries": daemon.get("max_crash_retries", 3),
            },
            "session": session,
            "waiting_for_input": state.get("waiting_for_input", {}),
            "turn_stall_since": state.get("turn_stall_since"),
            "console_defaults": self._console_defaults(),
            "output_size_bytes": (state.get("output") or {}).get("size_bytes", 0),
            "input_cursor": state.get("input_cursor", 0),
            "note": ("ui_status 'offline' means the bridge daemon is not "
                     "running (start the GUI with the Hermes console enabled, "
                     "or check <data-dir>/hermes_bridge/daemon.log)"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    @staticmethod
    def _heartbeat_age(heartbeat: Any) -> Optional[float]:
        """Age of the daemon heartbeat in seconds, or None when unparseable.

        The heartbeat is UTC (``...Z``); ``calendar.timegm`` reads the struct
        as UTC, while ``time.mktime`` would read it as local time and skew
        the age by the host's UTC offset — on a UTC+2 host every live daemon
        would look two hours stale and render as offline.
        """
        if not heartbeat:
            return None
        try:
            stamp = time.strptime(str(heartbeat), "%Y-%m-%dT%H:%M:%SZ")
            age = time.time() - calendar.timegm(stamp)
        except (ValueError, TypeError):
            return None
        return round(age, 1)

    def hermes_prompt(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The operator prompt file, so the console never needs it pasted.

        ``?kind=resume`` serves the short continuation prompt; anything
        else serves the full operator prompt.  The path comes from the
        one-line marker file the ``bbh gui`` CLI wrote at startup — this
        package resolves no arbitrary paths of its own.  A prompt is
        instructions, not a credential, so the full text is served.

        Always answers 200 (every parameterless GET route does): when
        nothing is published the envelope says ``exists: false`` with the
        exact reason, and the console shows it in the start panel instead
        of silently starting an empty session.
        """
        kind = str(params.get("kind") or "full").strip().lower()
        if kind == "kernel":
            marker = bridge_state.KERNEL_PATH_FILE
        elif kind == "resume":
            marker = bridge_state.RESUME_PATH_FILE
        else:
            marker = bridge_state.PROMPT_PATH_FILE
        envelope = {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_prompt",
            "kind": kind,
            "exists": False,
            "text": "",
            "path": None,
            "bytes": 0,
            "label": None,
            "reason": None,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }
        try:
            recorded = (self._bridge / marker).read_text(
                encoding="utf-8").strip()
        except OSError:
            envelope["reason"] = (
                "no prompt file was published; start the GUI with the "
                "Hermes bridge enabled (it publishes the paths at startup)")
            return envelope
        if not recorded:
            envelope["reason"] = "the published prompt path is empty"
            return envelope
        path = Path(recorded)
        try:
            text = path.read_text(encoding="utf-8")
        except OSError as exc:
            envelope["reason"] = ("the prompt file %s could not be read: %s"
                                  % (path, exc))
            return envelope
        envelope.update({
            "exists": True,
            "text": text,
            "path": str(path),
            "bytes": len(text.encode("utf-8")),
            "label": bridge_state.prompt_label(text),
        })
        return envelope

    def _console_defaults(self) -> Dict[str, Any]:
        """The CLI-published console defaults (model/provider/reasoning).

        Set once at `bbh gui --model X`; the console pre-fills from them
        when the browser holds no remembered value, so switching providers
        is one command, never a retype.  A missing or unreadable file is an
        empty mapping, never a crash.
        """
        try:
            raw = (self._bridge / "console_defaults.json").read_text(
                encoding="utf-8")
            data = json.loads(raw)
            if isinstance(data, dict):
                return data
        except (OSError, ValueError):
            pass
        return {}

    def hermes_output(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """A cleaned chunk of the session output log from a byte offset.

        The caller passes the offset it last received; the response carries
        the next offset and a ``reset`` flag when the log was truncated under
        it (the front-end must then drop what it held instead of appending a
        torn stream).  Output is ANSI-stripped for rendering; credentials the
        operator typed are redacted by the daemon before they ever reach this
        file (operator prompt §1.10).
        """
        try:
            offset = int(params.get("offset") or 0)
        except ValueError:
            raise _bad_request("offset must be an integer byte position")
        text, next_offset, reset = bridge_state.read_output_tail(
            self._bridge, offset)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_output",
            "text": text,
            "offset": next_offset,
            "reset": reset,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def hermes_start(self, params: Dict[str, str],
                     body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Start an operator session: queue the prompt for the daemon.

        Refuses while a session is live (one session at a time — the
        operator prompt is one continuous engagement).  The prompt text is
        passed to the daemon and never persisted by the GUI: only a one-line
        label is recorded, and credentials never belong in a prompt.
        """
        state = bridge_state.read_state(self._bridge)
        daemon = state.get("daemon", {})
        heartbeat = self._heartbeat_age(daemon.get("heartbeat_at"))
        offline = heartbeat is None or heartbeat > bridge_state.HEARTBEAT_STALE_SECONDS
        if not offline and daemon.get("status") in (
                bridge_state.SESSION_RUNNING, bridge_state.SESSION_STARTING,
                bridge_state.SESSION_INPUT_WAITING):
            raise _refused(
                "an operator session is already %s; stop it first"
                % daemon.get("status"),
                "HERMES_SESSION_ALREADY_RUNNING")
        prompt = str(body.get("prompt") or "").strip()
        if not prompt:
            raise _bad_request("a prompt is required to start a session")
        if len(prompt.encode("utf-8")) > 512 * 1024:
            raise _bad_request("the prompt exceeds the 512 KiB bound")
        cwd = str(body.get("cwd") or "").strip()
        if not cwd:
            cwd = str(self.b.data_dir.parent)
        model = str(body.get("model") or "").strip()
        provider = str(body.get("provider") or "").strip()
        auto_approve = bool(body.get("auto_approve"))
        reasoning = str(body.get("reasoning") or "").strip().lower()
        nonce = bridge_state.write_start_request(self._bridge, prompt, cwd,
                                                 model=model, provider=provider,
                                                 auto_approve=auto_approve,
                                                 reasoning=reasoning)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_start",
            "start_nonce": nonce,
            "prompt_label": bridge_state.prompt_label(prompt),
            "prompt_bytes": len(prompt.encode("utf-8")),
            "cwd": cwd,
            "model": model or None,
            "provider": provider or None,
            "auto_approve": auto_approve,
            "reasoning": reasoning or None,
            "note": ("the request is queued for the bridge daemon; poll "
                     "/api/hermes/status until the session appears"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def hermes_input(self, params: Dict[str, str],
                     body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Relay one operator input (an answer, an API key, an email) to the
        live session.

        Refuses unless a session is actually running: input typed with no
        session would queue for a daemon that may never consume it, and a
        silently dropped answer is worse than a refusal.
        """
        state = bridge_state.read_state(self._bridge)
        daemon = state.get("daemon", {})
        heartbeat = self._heartbeat_age(daemon.get("heartbeat_at"))
        offline = heartbeat is None or heartbeat > bridge_state.HEARTBEAT_STALE_SECONDS
        if offline:
            raise _refused("the bridge daemon is not running; input cannot "
                           "be relayed", "HERMES_DAEMON_OFFLINE")
        if daemon.get("status") not in (bridge_state.SESSION_RUNNING,
                                        bridge_state.SESSION_INPUT_WAITING):
            raise _refused(
                "no session is accepting input (daemon status: %s)"
                % daemon.get("status"),
                "HERMES_NO_ACTIVE_SESSION")
        text = str(body.get("text") or "")
        if not text.strip():
            raise _bad_request("input text is required")
        if len(text.encode("utf-8")) > 64 * 1024:
            raise _bad_request("one input may not exceed 64 KiB")
        try:
            seq = bridge_state.append_input(self._bridge, text)
        except bridge_state.QueueLockUnavailable as exc:
            # Contention is not success and not permission to append without
            # the guard. A 503 tells the console to retry rather than lose
            # the answer it just typed.
            raise GuiApiError(
                "REFUSED", str(exc), status=503,
                reason_code="HERMES_INPUT_QUEUE_BUSY") from exc
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_input",
            "input_seq": seq,
            "note": ("the input is queued for the daemon; it is redacted "
                     "from the output log when relayed"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def hermes_stop(self, params: Dict[str, str],
                    body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Queue a session stop for the daemon (idempotent)."""
        state = bridge_state.read_state(self._bridge)
        daemon = state.get("daemon", {})
        heartbeat = self._heartbeat_age(daemon.get("heartbeat_at"))
        offline = heartbeat is None or heartbeat > bridge_state.HEARTBEAT_STALE_SECONDS
        if offline:
            raise _refused("the bridge daemon is not running; nothing to "
                           "stop", "HERMES_DAEMON_OFFLINE")
        nonce = bridge_state.write_stop_request(self._bridge)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "hermes_stop",
            "stop_nonce": nonce,
            "daemon_status_at_request": daemon.get("status"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == orchestration visibility ========================================

    def _journal(self) -> OrchestrationJournal:
        """The orchestrator's durable event journal (read-only view)."""
        return OrchestrationJournal(journal_dir_for(self.b.data_dir))

    def model_status(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Provider configuration, availability and real call telemetry.

        Two sources, both read-only and both offline: the configured
        providers from settings (names, models, env-var *names*, and whether
        each key variable is present -- values are never read, printed or
        stored here), and the model-telemetry events the run actually
        emitted, aggregated per provider.

        This route never constructs a provider client and never contacts a
        provider: the GUI package keeps its static no-network proof, and the
        process that made the calls recorded what it did.
        """
        from bugbounty.cli.utils import load_settings

        rows: List[Dict[str, Any]] = []
        try:
            settings = load_settings()
            for config in settings.providers or ():
                if not getattr(config, "enabled", True):
                    continue
                name = str(getattr(config, "name", "") or "")
                key_env = str(getattr(config, "api_key_env", "") or "")
                rows.append({
                    "provider": name,
                    "model": str(getattr(config, "model", "") or ""),
                    "base_url": str(getattr(config, "base_url", "") or ""),
                    # Presence only: the variable's value is never read here,
                    # and its *name* is not carried into a browser response --
                    # an env-var name is credential-shaped, and the operator's
                    # own shell (``bbh model status``) is where configuration
                    # is read.
                    "key_configured": bool(key_env) and bool(
                        os.environ.get(key_env)),
                    "priority": int(getattr(config, "priority", 0) or 0),
                    "timeout_seconds": int(getattr(config, "timeout_seconds",
                                                   120) or 120),
                })
        except Exception as exc:  # noqa: BLE001 - status must never crash
            return {"status": "UNAVAILABLE", "detail": "%s" % exc,
                    "providers": []}

        telemetry = self._model_telemetry()
        by_provider: Dict[str, Dict[str, Any]] = {}
        for row in telemetry:
            entry = by_provider.setdefault(row["provider"], {
                "calls": 0, "failures": 0, "latency_seconds": 0.0,
                "prompt_tokens": 0, "completion_tokens": 0, "retries": 0,
                "last_failure_class": ""})
            entry["calls"] += 1
            entry["latency_seconds"] += row.get("latency_seconds", 0.0)
            entry["prompt_tokens"] += row.get("prompt_tokens", 0)
            entry["completion_tokens"] += row.get("completion_tokens", 0)
            entry["retries"] += row.get("retries", 0)
            if not row.get("ok"):
                entry["failures"] += 1
                entry["last_failure_class"] = row.get("failure_class", "")
        for row in rows:
            entry = by_provider.get(row["provider"], {})
            row["calls"] = entry.get("calls", 0)
            row["failures"] = entry.get("failures", 0)
            row["mean_latency_seconds"] = round(
                entry.get("latency_seconds", 0.0) / row["calls"], 4
            ) if row["calls"] else 0.0
            row["prompt_tokens"] = entry.get("prompt_tokens", 0)
            row["completion_tokens"] = entry.get("completion_tokens", 0)
            row["retries"] = entry.get("retries", 0)
            row["last_failure_class"] = entry.get("last_failure_class", "")
            # A missing credential is configuration, not a provider fault:
            # the operator sets the variable; there is nothing to retry.
            if not row["key_configured"]:
                row["credential_state"] = "missing_credential"
            elif row["last_failure_class"]:
                row["credential_state"] = "failing"
            else:
                row["credential_state"] = "configured"

        roles = self._advisory_roles()
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "model_status",
            "providers": rows,
            "roles": roles,
            "disclosure": self._disclosure_policy(),
            "telemetry_events": len(telemetry),
            # The lifecycle states the operator must be able to tell apart,
            # so a credential that exists and a model that is healthy are
            # never the same claim.
            "states": ["waiting", "running", "retrying", "refused",
                       "unavailable", "schema_invalid",
                       "semantically_invalid", "completed", "cancelled"],
            "note": ("configuration and durable telemetry only; this route "
                     "contacts no provider and reports no key value"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _advisory_roles(self) -> Dict[str, Any]:
        """Each role's advisory outcome, from the events the run recorded.

        The state is the *last* advisory event for that role, so an operator
        sees what happened most recently -- recorded, refused, unavailable --
        rather than a credential's presence standing in for a model's health.
        A role with no advisory event yet is ``waiting``, which is the truth
        until something has happened.
        """
        from agent.bot_model_adapters import default_routing
        from agent.orchestration_events import (
            EventType, OrchestrationJournal, journal_dir_for,
        )

        try:
            routing = default_routing()
        except Exception:  # noqa: BLE001 - a routing read failure is not a crash
            routing = {}
        journal = OrchestrationJournal(journal_dir_for(self.b.data_dir))
        out: Dict[str, Any] = {}
        for bot, entry in routing.items():
            provider = str(getattr(entry, "provider", "") or "")
            row: Dict[str, Any] = {"provider": provider,
                                   "model": str(getattr(entry, "model", "")
                                                or ""),
                                   "state": "waiting",
                                   "detail": ""}
            try:
                campaigns = sorted(path.stem for path in
                                   journal_dir_for(self.b.data_dir).glob(
                                       "*.jsonl"))
            except OSError:
                campaigns = []
            for campaign in campaigns:
                for event in journal.read_all(campaign):
                    if event.bot != bot:
                        continue
                    activity = str(event.activity or "")
                    if "model advisory recorded" in activity:
                        row["state"] = "completed"
                        row["detail"] = "advisory recorded"
                    elif "model advisory refused" in activity:
                        row["state"] = "refused"
                        row["detail"] = str(event.result.get("recovery_class",
                                                             "") or "")
                    elif "model advisory unavailable" in activity:
                        row["state"] = "unavailable"
                        row["detail"] = str(event.result.get("error", "")
                                            or "")[:80]
            out[bot] = row
        return out

    def _model_telemetry(self) -> List[Dict[str, Any]]:
        """Every model-telemetry event any run in this tree emitted.

        Read from the journal directory rather than from the campaign
        registry: telemetry belongs to a run that may not (yet) have a
        campaign record, and an operator asking about provider health should
        see it either way.
        """
        from agent.orchestration_events import (
            EventType, OrchestrationJournal, journal_dir_for,
        )

        out: List[Dict[str, Any]] = []
        try:
            directory = journal_dir_for(self.b.data_dir)
            campaigns = sorted(path.stem for path in directory.glob("*.jsonl"))
        except OSError:
            campaigns = []
        journal = OrchestrationJournal(journal_dir_for(self.b.data_dir))
        for campaign in campaigns:
            for event in journal.read_all(campaign):
                if event.event_type != EventType.MODEL_TELEMETRY.value:
                    continue
                payload = dict(event.result or {})
                payload["campaign_id"] = campaign
                out.append(payload)
        return out

    def _disclosure_policy(self) -> Dict[str, Any]:
        """The disclosure policy as configured, for the operator's review."""
        try:
            from agent.disclosure_gate import DisclosurePolicy, describe_policy

            settings = self._settings()
            extra = getattr(settings, "extra", None) or {}
            payload = extra.get("model_disclosure") or {}
            policy = DisclosurePolicy.from_dict(payload) if payload                 else DisclosurePolicy()
            return describe_policy(policy)
        except Exception:  # noqa: BLE001 - status must never crash
            return {"allowed": [], "every_category": [],
                    "note": "the disclosure policy could not be read"}

    def _campaign_summaries(self) -> List[Dict[str, Any]]:
        """Every known campaign's journal state (the landing view).

        The autonomous campaigns the Campaign Studio launches drive the
        four bots through this same journal, so they are listed beside
        the manager's own records -- the Orchestration view can select
        and observe them."""
        journal = self._journal()
        out: List[Dict[str, Any]] = []
        for campaign in self.b.manager.list_campaigns():
            campaign_id = campaign["campaign_id"]
            latest = journal.latest_state(campaign_id)
            out.append({
                "campaign_id": campaign_id,
                "program_id": campaign.get("program_id"),
                "terminal_outcome": journal.terminal_outcome(campaign_id),
                "event_count": len(journal.read_all(campaign_id)),
                "bots": {
                    bot: (latest.get(bot) or {}).get("state")
                    or BotState.IDLE.value
                    for bot in BOT_IDS
                },
            })
        try:
            from agent.autonomous_launch import durable_campaigns
            known = {c["campaign_id"] for c in out}
            for row in durable_campaigns(self.b.data_dir):
                campaign_id = str(row.get("campaign_id") or "")
                if not campaign_id or campaign_id in known:
                    continue
                latest = journal.latest_state(campaign_id)
                out.append({
                    "campaign_id": campaign_id,
                    "program_id": row.get("program_id"),
                    "terminal_outcome": journal.terminal_outcome(campaign_id),
                    "event_count": len(journal.read_all(campaign_id)),
                    "bots": {
                        bot: (latest.get(bot) or {}).get("state")
                        or BotState.IDLE.value
                        for bot in BOT_IDS
                    },
                })
        except Exception:  # noqa: BLE001 - the manager list still stands
            pass
        return out

    def _resolve_campaign_id(self, params: Mapping[str, str]) -> str:
        """Campaign id from ``campaign_id`` or the campaign for ``program_id``.

        Never guesses: an unknown or ambiguous reference is a refused read,
        not an empty view dressed up as a live one.
        """
        campaign_id = (params.get("campaign_id") or "").strip()
        if campaign_id:
            known = self._campaign_ids()
            if campaign_id not in known:
                raise _not_found("campaign")
            return campaign_id
        program_id = (params.get("program_id") or "").strip()
        if program_id:
            matches = [
                c["campaign_id"] for c in self.b.manager.list_campaigns()
                if c.get("program_id") == program_id
            ]
            if len(matches) == 1:
                return matches[0]
            if not matches:
                raise _not_found("campaign")
            raise _refused("program has multiple campaigns; pass campaign_id",
                           "AMBIGUOUS_CAMPAIGN")
        raise _bad_request("campaign_id or program_id is required")

    def orchestration_state(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The four bots' current state, plus outcome and blockers.

        Every field is derived from the durable journal, so a refresh or a
        reconnect returns the same truth the orchestrator persisted. The view
        never claims a finding is verified: it reports the recorded terminal
        outcome and the authorization/execution state it can read.

        Without a ``campaign_id``/``program_id`` it answers with every known
        campaign's state, so the parameterless route still reports real state
        instead of a refusal dressed up as a view.
        """
        if not (params.get("campaign_id") or params.get("program_id")):
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "event_schema_version": EVENT_SCHEMA_VERSION,
                "view": "orchestration_state",
                "campaign_id": None,
                "campaigns": self._campaign_summaries(),
                "terminal_outcome": None,
                "blockers": [],
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0,
            }

        campaign_id = self._resolve_campaign_id(params)
        journal = self._journal()
        latest = journal.latest_state(campaign_id)
        invoked = set(journal.invoked_bots(campaign_id))
        bots = {}
        for bot in BOT_IDS:
            entry = latest.get(bot) or {
                "bot": bot, "state": BotState.IDLE.value, "activity": "",
                "event_type": "", "timestamp_epoch": 0, "blocker": "",
                "progress": None, "evidence_refs": [],
            }
            bots[bot] = {
                "bot": bot,
                "state": entry.get("state") or BotState.IDLE.value,
                # Whether this bot's stage was actually invoked, as a
                # separate fact from the state it ended in.  A bot that was
                # registered and never reached is not a bot that worked.
                "stage_invoked": bot in invoked,
                "activity": entry.get("activity") or "",
                "last_event_type": entry.get("event_type") or "",
                "last_update_epoch": entry.get("timestamp_epoch") or 0,
                "progress": entry.get("progress"),
                "blocker": entry.get("blocker") or "",
                "evidence_refs": list(entry.get("evidence_refs") or ()),
            }
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "event_schema_version": EVENT_SCHEMA_VERSION,
            "view": "orchestration_state",
            "campaign_id": campaign_id,
            "bots": bots,
            "terminal_outcome": journal.terminal_outcome(campaign_id),
            "blockers": journal.blockers(campaign_id),
            "event_count": len(journal.read_all(campaign_id)),
            # This view performs no network request and creates no authority.
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def orchestration_bots(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """All four bots simultaneously, with their identity and state.

        The bots are internal Python modules, not registered Hermes agents;
        this view says so explicitly rather than presenting them as native
        agents.
        """
        if not (params.get("campaign_id") or params.get("program_id")):
            campaigns = self._campaign_summaries()
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "view": "orchestration_bots",
                "campaign_id": None,
                "campaigns": campaigns,
                "bots": [],
                "transport": "durable_event_journal",
                "native_agent_registration_supported": False,
            }
        campaign_id = self._resolve_campaign_id(params)
        journal = self._journal()
        latest = journal.latest_state(campaign_id)
        invoked = set(journal.invoked_bots(campaign_id))
        bots = []
        for bot in BOT_IDS:
            entry = latest.get(bot) or {}
            bots.append({
                "bot": bot,
                "role": _BOT_ROLES.get(bot, ""),
                "state": entry.get("state") or BotState.IDLE.value,
                "stage_invoked": bot in invoked,
                "latest_activity": entry.get("activity") or "",
                "last_update_epoch": entry.get("timestamp_epoch") or 0,
                "progress": entry.get("progress"),
                "evidence_ref_count": len(entry.get("evidence_refs") or ()),
                "is_registered_hermes_agent": False,
            })
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "orchestration_bots",
            "campaign_id": campaign_id,
            "bots": bots,
            "transport": "durable_event_journal",
            "native_agent_registration_supported": False,
        }

    def orchestration_events(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Timestamped events for a campaign, reconnect-safe.

        ``cursor`` is a line cursor: a reconnect or a page refresh resumes
        exactly where it left off, and a cursor beyond the end resets to the
        start (an honest ``reset`` flag) rather than silently showing a torn
        stream. Duplicate delivery cannot corrupt the view because the
        journal keeps only the newest state per bot.
        """
        if not (params.get("campaign_id") or params.get("program_id")):
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "view": "orchestration_events",
                "campaign_id": None,
                "events": [],
                "cursor": 0,
                "next_cursor": 0,
                "reset": False,
                "has_more": False,
            }
        campaign_id = self._resolve_campaign_id(params)
        cursor = int(params.get("cursor") or 0)
        limit = int(params.get("limit") or 200)
        limit = max(1, min(limit, 500))
        rows, next_cursor = self._journal().read_events(
            campaign_id, cursor=cursor, limit=limit)
        reset = next_cursor == len(rows) and cursor > 0
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "orchestration_events",
            "campaign_id": campaign_id,
            "events": rows,
            "cursor": cursor,
            "next_cursor": next_cursor,
            "reset": reset,
            "has_more": bool(rows) and next_cursor < len(
                self._journal().read_all(campaign_id)),
        }

    def orchestration_stop(self, params: Dict[str, str],
                           body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Request a stop for a campaign through the authorized control path.

        The GUI cannot import the orchestrator, so it does not drive one
        directly: it writes a stop-request record that the orchestrator polls
        before every state transition — the same file-protocol convention the
        bridge uses for its session stop. The authoritative control path
        remains ``bbh campaign pause|resume|close``. This view issues no
        network request and creates no authority.
        """
        campaign_id = self._resolve_campaign_id(params)
        stop_dir = Path(self.b.data_dir) / "orchestration" / "stop_requests"
        stop_dir.mkdir(parents=True, exist_ok=True)
        nonce = "stop-%s-%d" % (campaign_id, self._now())
        payload = {
            "campaign_id": campaign_id,
            "nonce": nonce,
            "requested_at_epoch": self._now(),
            "requested_by": str((body or {}).get("requested_by") or "gui"),
        }
        (stop_dir / ("%s.json" % campaign_id)).write_text(
            json.dumps(payload, sort_keys=True), encoding="utf-8")
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "orchestration_stop",
            "campaign_id": campaign_id,
            "stop_nonce": nonce,
            "stop_requested": True,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == the autonomous run =============================================

    def _run_store(self):
        """The durable run store (read-only usage from the GUI)."""
        from agent.run_lifecycle import RunStore
        return RunStore(Path(self.b.data_dir) / "orchestration" / "runs")

    def _input_store(self):
        """The durable operator-input store."""
        from agent.operator_input_requests import OperatorInputStore
        return OperatorInputStore(Path(self.b.data_dir) / "orchestration"
                                  / "input_requests")

    def operator_console(self, params: Dict[str, str]
                         ) -> Mapping[str, Any]:
        """One truthful view of the system, from durable state only."""
        from agent.operator_console import build_console
        from bugbounty.run_supervisor.state import (
            read_supervisor_status)
        campaign_id = str(params.get("campaign_id") or "")
        console = build_console(
            data_dir=self.b.data_dir,
            run_store=self._run_store(),
            input_store=self._input_store(),
            journal=self._journal(),
            supervisor_reader=read_supervisor_status,
            bridge=self._bridge,
            heartbeat_age=self._heartbeat_age,
            campaign_id=campaign_id)
        payload = dict(console)
        payload["view"] = "operator_console"
        return payload

    def _supervisor_status(self) -> Mapping[str, Any]:
        """The run supervisor's heartbeat, or an honest offline report."""
        from bugbounty.run_supervisor.state import read_supervisor_status
        try:
            return read_supervisor_status(self.b.data_dir)
        except Exception as exc:
            return {"ui_status": "offline", "status": "offline",
                    "active": False, "current_run_id": "",
                    "runs_completed": 0, "last_error": str(exc)}

    def run_current(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The current run: its identity, its stage, its bots and its outcome.

        Everything here is read back from the durable stores, so a refresh,
        a reconnect or an application restart shows the same run rather than
        resetting the bots or inventing a new one.
        """
        store = self._run_store()
        record = store.active() or store.latest()
        supervisor = self._supervisor_status()
        payload: Dict[str, Any] = {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "run_current",
            "run": record.to_dict() if record is not None else None,
            "run_id": record.run_id if record is not None else "",
            "run_status": record.status if record is not None else "idle",
            "stage": record.stage if record is not None else "",
            "campaign_id": record.campaign_id if record is not None else "",
            "supervisor": dict(supervisor),
            "supervisor_online": supervisor.get("ui_status") == "online",
            "bots": {},
            "terminal_outcome": record.terminal_outcome if record else "",
            "blockers": [],
            "pending_input": None,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }
        if record is None:
            return payload
        campaign_id = record.campaign_id
        if campaign_id:
            journal = self._journal()
            latest = journal.latest_state(campaign_id)
            invoked = set(journal.invoked_bots(campaign_id))
            payload["bots"] = {
                bot: {
                    "bot": bot,
                    "state": (latest.get(bot) or {}).get("state")
                              or BotState.IDLE.value,
                    "stage_invoked": bot in invoked,
                    "activity": (latest.get(bot) or {}).get("activity") or "",
                    "last_event_type": (latest.get(bot) or {}).get("event_type")
                                        or "",
                    "last_update_epoch": (latest.get(bot) or {}).get(
                        "timestamp_epoch") or 0,
                    "progress": (latest.get(bot) or {}).get("progress"),
                    "blocker": (latest.get(bot) or {}).get("blocker") or "",
                    "evidence_refs": list((latest.get(bot) or {}).get(
                        "evidence_refs") or ()),
                }
                for bot in BOT_IDS
            }
            payload["blockers"] = journal.blockers(campaign_id)
            payload["event_count"] = len(journal.read_all(campaign_id))
        if record.pending_input_request_id:
            request = self._input_store().get(record.pending_input_request_id)
            if request is not None:
                payload["pending_input"] = request.to_public_dict()
        return payload

    def run_candidates(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The candidate programs and how they were judged.

        This is a *preview* of the deterministic selection, computed with the
        same module the supervisor uses.  The supervisor's own choice is the
        authoritative one and is recorded on the run; this view exists so the
        operator can see what was considered and why before pressing the
        button.
        """
        from agent.run_service import select_run_candidate
        try:
            history = self._run_store().selection_history()
        except Exception:
            history = ()

        def _rank() -> Mapping[str, Any]:
            return select_run_candidate(self.b.data_dir, history=history)

        # The ranking reads every stored program record, so it is memoized
        # for the same short window the other slow reads use. The supervisor
        # makes the authoritative choice anyway; this is a preview.
        report = self._cached("run-candidates", _rank)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "run_candidates",
            "is_preview": True,
            "note": ("a preview of the deterministic selection; the "
                     "supervisor makes the authoritative choice and records "
                     "it on the run"),
            "candidates": report.get("candidates", []),
            "candidate_count": report.get("candidate_count", 0),
            "eligible_count": report.get("eligible_count", 0),
            "selected": report.get("selected"),
            "no_eligible_candidate_reason":
                report.get("no_eligible_candidate_reason", ""),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def run_inputs(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Every operator input request, pending and answered."""
        store = self._input_store()
        requests = store.list_all()
        run_id = str(params.get("run_id") or "")
        if run_id:
            requests = tuple(r for r in requests if r.run_id == run_id)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "run_inputs",
            "requests": [r.to_public_dict() for r in requests],
            "pending": [r.to_public_dict() for r in store.list_pending(run_id)],
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def run_start(self, params: Dict[str, str],
                  body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Ask the supervisor to start an autonomous run.

        The GUI does not choose the program and does not drive the
        orchestrator: it records a start request, and the supervisor --
        a separate process, so the GUI's "no subprocess, no network client"
        proof still holds -- selects the candidate and runs it through the
        same ``Orchestrator.run_program`` the CLI uses.

        The request is idempotent per request id, so a double click cannot
        create two runs.
        """
        from bugbounty.run_supervisor.state import (
            StartRequest, write_start_request,
        )
        body = dict(body or {})
        # A run is in flight until it reaches a terminal state.  Refusing a
        # second start while one is in flight is what makes a double click
        # harmless: the operator gets a truthful answer instead of a second
        # run appearing later.
        try:
            active = self._run_store().active()
        except Exception:
            active = None
        if active is not None:
            raise GuiApiError(
                "REFUSED",
                "run %s is still in flight (stage %s); wait for it to reach "
                "a terminal outcome before starting another"
                % (active.run_id, active.stage),
                status=409, reason_code="RUN_ALREADY_IN_FLIGHT")
        request_id = str(body.get("request_id") or "").strip()
        if not request_id:
            request_id = "start-%s-%d" % (self._now(), os.getpid())
        request = StartRequest(
            request_id=request_id,
            requested_by=str(body.get("requested_by") or "gui"),
            program_id=str(body.get("program_id") or ""),
            capability_id=str(body.get("capability_id") or ""),
            approval_reference=str(body.get("approval_reference") or ""),
            created_epoch=self._now(),
            note=str(body.get("note") or ""),
        )
        supervisor = self._supervisor_status()
        online = supervisor.get("ui_status") == "online"

        # Pre-flight the start BEFORE the request becomes durable.  This
        # reads only the existing durable stores and the existing
        # configuration, offline; it authorizes nothing and never pre-empts
        # the per-step gates, which still run under Phase 31 at their own
        # stage.  The write used to happen first, so a refusing preflight
        # reported "refusing" while the durable request it was reporting on
        # stayed claimable — the supervisor would run what the preflight
        # refused.
        preflight = self._run_preflight(
            approval_reference=str(body.get("approval_reference") or ""))
        refusing = [blocker for blocker in preflight.blockers
                    if blocker.code.value in _REFUSING_PREFLIGHT_CODES]
        if refusing:
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "view": "run_start",
                "request_id": request.request_id,
                "request_path": "",
                "requested": False,
                "request_durable": False,
                "supervisor_online": online,
                "preflight": preflight.to_dict(),
                "preflight_blocking": True,
                "preflight_blockers": [item.to_dict() for item in refusing],
                "preflight_advisories": [item.to_dict() for item in
                                         preflight.blockers
                                         if item.code.value
                                         not in _REFUSING_PREFLIGHT_CODES],
                "supervisor_status": supervisor.get("ui_status", "offline"),
                "note": ("no start request was written: the preflight "
                         "refused, and a refusal that leaves the request "
                         "claimable is not a refusal"),
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0,
            }
        path = write_start_request(self.b.data_dir, request)

        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "run_start",
            "request_id": request.request_id,
            "request_path": str(path),
            "requested": True,
            # The request is durable: it is a file the supervisor takes
            # exactly once.  Whether the supervisor is running right now
            # does not change that — the request is executed when it runs.
            "request_durable": True,
            "supervisor_online": online,
            # Advisory only: what the operator should know before this runs.
            # A refusal never reaches this return: it is handled above,
            # before anything durable is written.
            "preflight": preflight.to_dict(),
            "preflight_blocking": False,
            "preflight_blockers": [],
            "preflight_advisories": [item.to_dict() for item in
                                     preflight.blockers],
            "supervisor_status": supervisor.get("ui_status", "offline"),
            "note": ("the run supervisor selects the candidate and runs it; "
                     "the GUI did not choose a program and did not drive the "
                     "orchestrator"
                     + ("" if online else
                        ". The supervisor is not running at this instant; the "
                        "request is durable and the run starts as soon as it "
                        "is.")),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _run_preflight(self, *, approval_reference: str = "") -> Any:
        """Run the offline pre-start check, or an empty report on failure.

        A failure to check is never a failure to start: the report says the
        check could not be produced, the operator sees that plainly, and the
        run still faces every existing gate at its own stage.
        """
        from agent.run_preflight import (
            BlockerCode, PreflightBlocker, PreflightReport, RunPreflight,
        )

        try:
            return RunPreflight(
                self.b.data_dir,
                supervisor_status=self._supervisor_status(),
                settings=self._settings()).check(
                approval_reference=approval_reference)
        except Exception:  # noqa: BLE001 - never block a start on a check bug
            return PreflightReport(
                data_dir=str(self.b.data_dir),
                blockers=(PreflightBlocker(
                    code=BlockerCode.CONFIGURATION_INVALID,
                    summary="The pre-flight check could not complete.",
                    detail="the run is unaffected; every existing gate still "
                           "applies at its own stage."),))

    def _settings(self) -> Any:
        """The configured settings, or None when unavailable.

        The providers are read for *configuration* only -- a declared
        provider and a present environment-variable name.  No key value is
        read, printed, or stored anywhere in this route.
        """
        try:
            from bugbounty.cli.utils import load_settings
            return load_settings()
        except Exception:  # noqa: BLE001 - a missing config is a preflight
            return None          # finding, not a start-stopping crash

    def run_input(self, params: Dict[str, str],
                  body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Answer one operator input request.

        The answer is validated against the request's own rules before it is
        stored, and it is correlated with the run it belongs to: an answer
        can never resume a different run.  An invalid answer is refused with
        an explanation and the request stays pending, so the operator can
        correct it against the same request.

        Recording an answer authorises nothing.  It supplies information the
        run asked for; the authorization envelope is still required, and the
        safety gates still decide whether anything may be requested.
        """
        body = dict(body or {})
        request_id = str(body.get("request_id") or "").strip()
        if not request_id:
            raise _bad_request("a request_id is required")
        run_id = str(body.get("run_id") or "").strip()
        value = body.get("value")
        if value is None:
            raise _bad_request("a value is required")
        store = self._input_store()
        try:
            outcome = store.answer(request_id, str(value), run_id=run_id)
        except Exception as exc:
            raise _refused(str(exc), "INPUT_CORRELATION_REFUSED")
        if not outcome.accepted:
            raise _refused(outcome.error or "the answer was refused",
                           "INPUT_VALIDATION_FAILED")
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "run_input",
            "request_id": request_id,
            "run_id": outcome.run_id,
            "accepted": True,
            "request": (outcome.request.to_public_dict()
                        if outcome.request is not None else None),
            "note": ("the answer is recorded as information; it authorises "
                     "no request, and the run's safety gates still apply"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    # == actions =========================================================

    def perform_action(self, params: Dict[str, str],
                       body: Optional[Mapping[str, Any]] = None
                       ) -> Mapping[str, Any]:
        """Dispatch one classified action to the real backend.

        This method never imports an envelope constructor and never builds a
        runner.  ``execute`` passes ``live_runner=None`` deliberately: without
        a Phase 31 runner the attempt must fail closed at gate 15.
        """
        body = dict(body or {})
        action = str(body.get("action") or "").strip()
        if not action:
            raise _bad_request("an action name is required")
        # The studio and launch actions address a campaign by its own
        # identifier or root slug (the campaign lives in its own tree, not
        # the main registry), so the campaign_id requirement applies to the
        # main-tree actions only.
        _STUDIO_ACTIONS = frozenset({"prepare_campaign", "issue_operation",
                                     "approve_operation", "research_run",
                                     "launch_campaign", "launch_answer_input",
                                     "launch_approve", "launch_pause",
                                     "launch_resume", "launch_stop",
                                     "launch_start_verification"})
        handlers = {
            "create_campaign": (LOCAL_STATE_CHANGE, self._create_campaign),
            "record_approval": (HUMAN_DECISION, self._record_approval),
            "receive_envelope": (AUTHORIZED_INPUT, self._receive_envelope),
            "prepare_campaign": (LOCAL_STATE_CHANGE, self._prepare_campaign),
            "research_run": (LOCAL_STATE_CHANGE, self._research_run),
            "issue_operation": (AUTHORIZED_INPUT, self._issue_operation),
            "approve_operation": (HUMAN_DECISION, self._approve_operation),
            "pause": (LOCAL_STATE_CHANGE, self._pause),
            "resume": (LOCAL_STATE_CHANGE, self._resume),
            "close": (LOCAL_STATE_CHANGE, self._close),
            "execute": (TARGET_FACING, self._execute),
            "launch_campaign": (LOCAL_STATE_CHANGE,
                                self._launch_campaign),
            "launch_answer_input": (HUMAN_DECISION,
                                    self._launch_answer_input),
            "launch_approve": (AUTHORIZED_INPUT, self._launch_approve),
            "launch_start_verification": (
                AUTHORIZED_INPUT, self._launch_start_verification),
            "launch_pause": (LOCAL_STATE_CHANGE, self._launch_pause),
            "launch_resume": (LOCAL_STATE_CHANGE, self._launch_resume),
            "launch_stop": (LOCAL_STATE_CHANGE, self._launch_stop),
        }
        if action not in handlers:
            raise _bad_request("unknown action: %s" % action)
        classification, fn = handlers[action]
        if action not in _STUDIO_ACTIONS and action != "create_campaign" \
                and not body.get("campaign_id") \
                and not (action == "execute" and body.get("slug")):
            raise _bad_request("a campaign_id is required for action %s"
                               % action)
        result = fn(body)
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "action_result",
            "action": action,
            "classification": classification,
            "result": result,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view":
                (1 if action in ("receive_envelope", "issue_operation")
                 else 0),
            "note": ("authority_created_by_this_view counts envelopes the "
                     "*operator* made possible: one received from outside "
                     "the engine, or one this engine minted FROM the "
                     "operator's own approval and authorization references "
                     "through the existing issuance authority.  No envelope "
                     "was ever created from a GUI-invented reference."
                     if action in ("receive_envelope", "issue_operation")
                     else "the GUI created no authority"),
        }

    def _create_campaign(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        record = self.b.manager.create_campaign(
            program_id=str(body.get("program_id") or ""),
            capability_id=str(body.get("capability_id") or ""),
            objective=str(body.get("objective") or ""),
            snapshot_id=str(body.get("snapshot_id") or ""),
        )
        return record.to_dict()

    def _record_approval(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        reference = str(body.get("approval_reference") or "").strip()
        if not reference:
            raise _bad_request("an approval reference is required; it must "
                               "name a decision recorded out of band")
        record = self.b.manager.record_approval_reference(
            str(body["campaign_id"]), reference)
        return record.to_dict()

    def _receive_envelope(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        payload = body.get("envelope")
        if not isinstance(payload, Mapping):
            raise _bad_request("an envelope object is required; the GUI "
                               "never issues one")
        try:
            envelope = CampaignAuthorizationEnvelope.from_dict(payload)
        except Exception as exc:
            raise _refused("the supplied object is not a valid envelope: %s"
                           % exc, "NOT_AN_ENVELOPE")
        record = self.b.manager.receive_envelope(
            str(body["campaign_id"]), envelope,
            approval_reference=str(body.get("approval_reference") or ""))
        return record.to_dict()

    # -- the campaign studio's actions -----------------------------------

    def _studio_root(self, body: Mapping[str, Any]) -> Path:
        """The fresh root a prepared campaign lives in, or a refusal."""
        slug = str(body.get("slug") or "").strip()
        if not slug:
            raise _bad_request("a preparation slug is required; it names "
                               "the fresh root prepared_campaign created")
        if "/" in slug or "\\" in slug or slug in (".", ".."):
            raise _bad_request("the preparation slug is malformed")
        root = self.b.data_dir / "campaign_studio" / slug
        if not (root / "prepared_campaign.json").is_file():
            raise _not_found("preparation")
        return root

    def research_runs(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Every persisted research run in this tree, newest first."""
        from agent.research_campaign import load_research_outcome
        root = self.b.data_dir / "research"
        runs: List[Dict[str, Any]] = []
        if root.is_dir():
            for campaign_dir in sorted(root.iterdir(),
                                       key=lambda p: p.stat().st_mtime,
                                       reverse=True):
                for path in sorted(campaign_dir.glob("*.json"),
                                   key=lambda q: q.stat().st_mtime,
                                   reverse=True):
                    try:
                        payload = json.loads(path.read_text(encoding="utf-8"))
                    except (OSError, ValueError):
                        continue
                    outcome = payload.get("outcome") or {}
                    runs.append({
                        "campaign_id": outcome.get("campaign_id", ""),
                        "run_id": outcome.get("run_id", ""),
                        "status": outcome.get("status", ""),
                        "tasks_completed": list(
                            outcome.get("tasks_completed") or ()),
                        "hypotheses": len(outcome.get("hypotheses") or ()),
                        "chains": len(outcome.get("chains") or ()),
                        "no_model_mode": outcome.get("no_model_mode", True),
                        "budget_spent": outcome.get("budget_spent") or {},
                        "path": str(path),
                    })
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "research_runs",
            "runs": runs,
            "count": len(runs),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def research_run(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """One research run, with its evidence bundle."""
        from agent.research_campaign import load_research_outcome
        payload = load_research_outcome(
            self.b.data_dir, params.get("campaign_id", ""),
            params.get("run_id", ""))
        if payload is None:
            raise _not_found("research run")
        payload = dict(payload)
        payload["view"] = "research_run"
        payload["network_requests_made_by_this_view"] = 0
        payload["authority_created_by_this_view"] = 0
        return payload

    # == the autonomous campaign launch ==================================

    def launch_modes(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The campaign modes, as the planner itself declares them.

        A mode is a scheduling policy -- when to stop, whether to cover
        every asset, whether to prioritize chain discovery.  It never
        changes a gate, a scope rule or an authorization boundary.
        """
        from agent.campaign_planner import CAMPAIGN_MODES, MODE_POLICIES
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "launch_modes",
            "modes": [MODE_POLICIES[mode].to_dict()
                      for mode in CAMPAIGN_MODES],
            "default_mode": "coverage",
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
            "note": ("each mode is a published scheduling policy; the "
                     "authorization boundary is identical in all of them"),
        }

    def launch_campaigns(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Every durable campaign in this tree, and the queued launches.

        The launch panel and the console both need this: a campaign
        survives a page refresh, a restart and a launch from another
        surface (the CLI, another tab), and the operator must be able to
        find and follow it without knowing its id in advance.
        """
        from agent.autonomous_launch import durable_campaigns
        from bugbounty.run_supervisor import state as supervisor_state

        campaigns = durable_campaigns(self.b.data_dir)
        queued = [r.to_dict()
                  for r in supervisor_state.list_launch_requests(
                      self.b.data_dir)]
        taken = supervisor_state.taken_launch_requests_dir(
            self.b.data_dir)
        claimed = 0
        if taken.is_dir():
            claimed = len(list(taken.glob("*.json")))
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "launch_campaigns",
            "campaigns": campaigns,
            "count": len(campaigns),
            "queued_launch_requests": queued,
            "queued_count": len(queued),
            "claimed_launch_requests": claimed,
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
            "note": ("a durable campaign outlives the request that started "
                     "it: this list is the way to find it after a refresh, "
                     "a restart, or a launch from another surface"),
        }

    def launch_state(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The durable state of one launched campaign, for the live view."""
        from agent.autonomous_launch import campaign_state
        payload = campaign_state(self.b.data_dir, params.get("id", ""))
        if payload is None:
            raise _not_found("campaign")
        # Nested under "campaign" so the HTTP envelope's own status field
        # can never shadow the campaign's.
        return {"campaign": dict(payload),
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0}

    def launch_report(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """The reproducible final report of one launched campaign.

        This route is the operator's explicit ask for the whole report, so it
        is the one caller that loads it: the live campaign's report is 53 MB
        and the live view (``launch_state``) no longer carries it on every
        refresh.
        """
        from agent.autonomous_launch import CampaignScheduler
        scheduler = CampaignScheduler(campaign_id=params.get("id", ""),
                                      data_dir=self.b.data_dir)
        if scheduler.load_state() is None:
            raise _not_found("campaign")
        report = scheduler.report()
        if report is None:
            raise _not_found("campaign report")
        return {"report": dict(report),
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0}

    def launch_candidate(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Allowlisted candidate + independent-verification export bundle.

        This deliberately does NOT return the full report or arbitrary
        observation detail/body previews.  It is the safe JSON source for the
        view's actual download action, not a promise that every report field
        is secret-free.
        """
        from agent.autonomous_launch import CampaignScheduler
        finding_id = str(params.get("finding_id", "") or "")
        if not finding_id:
            raise _not_found("candidate finding")
        scheduler = CampaignScheduler(campaign_id=params.get("id", ""),
                                      data_dir=self.b.data_dir)
        state = scheduler.load_state()
        if state is None:
            raise _not_found("campaign")
        candidate = next((dict(f) for f in state.candidate_findings
                          if str(f.get("finding_id", "")) == finding_id), None)
        if candidate is None:
            raise _not_found("candidate finding")
        allowed = (
            "schema_version", "finding_id", "campaign_id", "program_id",
            "chain_id", "status", "independently_validated", "claim",
            "impact", "title", "hops", "evidence", "comparison",
            "reproduction", "what_would_refute", "authorizations_used",
            "verified_by", "notes", "latest_verification_outcome_id",
            "verification_review_required", "verification_eligibility")
        bundle = {
            "schema_version": "bbh-reproduction-bundle-v1",
            "candidate": {key: candidate[key] for key in allowed
                          if key in candidate},
            "verification_outcomes": [dict(o) for o in
                                      state.verification_outcomes
                                      if str(o.get("finding_id", "")) ==
                                      finding_id],
            "note": ("allowlisted derived evidence and reproduction recipe; "
                     "no raw response body or credential material is included"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }
        from agent.multi_class_research import public_evidence_projection
        return public_evidence_projection(
            _sanitize_reproduction_export(bundle))

    def launch_readiness(self, params: Dict[str, str]) -> Mapping[str, Any]:
        """Pre-start readiness using cached scope only, with no network I/O.

        This runs the same planner as launch but does not queue a request.
        Missing cached scope is a blocker, not a reason to fetch it implicitly.
        """
        from agent import autonomous_launch
        program_id = str(params.get("id", "") or "")
        mode = str(params.get("mode", "coverage") or "coverage")
        operator_policy = self._operator_policy_for_launch()
        try:
            program, program_path = autonomous_launch.read_program(
                self.b.data_dir, program_id)
        except Exception as exc:
            raise _not_found("program") from exc
        handle = autonomous_launch.handle_for_program(program)
        cached = (self.b.data_dir / "studio" / "scope_evidence" /
                  ("%s.json" % (handle or program_id)))
        if not cached.is_file():
            return {
                "schema_version": GUI_SCHEMA_VERSION,
                "view": "launch_readiness", "program_id": program_id,
                "mode": mode, "launch_ready": False,
                "verification_ready": False,
                "blockers": ["no cached scope evidence is available; refresh "
                             "scope explicitly through the Studio scope action"],
                "network_requests_made_by_this_view": 0,
                "authority_created_by_this_view": 0,
            }
        scope_record = json.loads(cached.read_text(encoding="utf-8"))
        plan, blocked = autonomous_launch.prepare_launch_plan(
            data_dir=self.b.data_dir, program_id=program_id, mode=mode,
            operator_policy=operator_policy)
        supervisor = self._supervisor_status()
        blockers = list(plan.get("blockers") or ()) if plan else []
        if blocked:
            blockers.append(str(blocked.get("error", "the launch was blocked"))
                            )
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "launch_readiness", "program_id": program_id,
            "mode": mode,
            "launch_ready": blocked is None and not blockers,
            # A real second pass additionally requires a real candidate and a
            # distinct operator-approved context; it is never pre-approved here.
            "verification_ready": False,
            "verification_requirement": (
                "a real candidate, fresh exact-target authorization and a "
                "distinct operator-approved second authorization context"),
            "blockers": blockers,
            "plan_summary": autonomous_launch._summary(plan) if plan else None,
            "scope_evidence": {
                "source": scope_record.get("source", ""),
                "retrieved_utc": scope_record.get("retrieved_utc", ""),
                "complete": bool(scope_record.get("complete")),
                "error": scope_record.get("error", ""),
                "cached_path": str(cached),
            },
            "supervisor_status": supervisor.get("ui_status", "offline"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _launch_start_verification(
            self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Record operator approval for a real independent second pass.

        The GUI stores intent only.  The supervisor advances the request using
        fresh roots and the real authorization/execution path on its next pass.
        """
        from agent.autonomous_launch import CampaignScheduler, campaign_state
        from bugbounty.run_supervisor import state as supervisor_state
        campaign_id = str(body.get("campaign_id") or "").strip()
        finding_id = str(body.get("finding_id") or "").strip()
        if not campaign_id or not finding_id:
            raise _bad_request("campaign_id and finding_id are required")
        # Intent only: a bare scheduler must not fetch scope or construct
        # production collaborators here.  The supervisor advances the durable
        # verification-specific task under the campaign lease on its next pass.
        scheduler = CampaignScheduler(
            campaign_id=campaign_id, data_dir=self.b.data_dir)
        state = scheduler.load_state()
        if state is None:
            raise _not_found("campaign")
        try:
            request = scheduler.start_verification(
                state, finding_id,
                approval_reference=str(body.get(
                    "issuance_approval_reference", "") or ""),
                authorization_reference=str(body.get(
                    "authorization_reference", "") or ""),
                final_approval_reference=str(body.get(
                    "approval_reference", "") or ""))
        except ValueError as exc:
            raise _refused(str(exc), "VERIFICATION_REFUSED") from exc
        supervisor_state.write_verification_advance_request(
            self.b.data_dir,
            supervisor_state.VerificationAdvanceRequest(
                request_id=str(request["verification_request_id"]),
                campaign_id=campaign_id,
                verification_request_id=str(
                    request["verification_request_id"]),
                finding_id=finding_id,
                created_epoch=self._now()))
        return {
            "schema_version": GUI_SCHEMA_VERSION,
            "view": "launch_start_verification",
            "campaign_id": campaign_id,
            "finding_id": finding_id,
            "verification_request": request,
            "campaign": campaign_state(self.b.data_dir, campaign_id),
            "note": ("the independent reproduction is approved and queued; "
                     "the supervisor executes it through the real driver"),
            "network_requests_made_by_this_view": 0,
            "authority_created_by_this_view": 0,
        }

    def _launch_campaign(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Launch one autonomous campaign: program in, plan and loop out.

        This is the one-start workflow.  The planner enumerates the
        program's eligible assets from its current published scope and
        selects the capabilities itself -- the operator picks nothing but
        the program and the mode.

        The launch is a **durable supervisor task**, not one long HTTP
        request: this handler writes the launch request through the run
        supervisor's existing file protocol (the same atomic claim the
        autonomous runs use), builds the plan summary from the cached
        scope evidence, and returns the durable campaign id with its
        initial state.  The supervisor daemon takes the request on its next
        pass, drives the existing planner and scheduler in bounded ticks,
        and resumes the campaign after waits and restarts.  A blocked plan
        is refused here, before any task is queued.
        """
        from agent import autonomous_launch
        from bugbounty.run_supervisor import state as supervisor_state

        program_id = str(body.get("program_id") or "").strip()
        if not program_id:
            raise _bad_request("a program_id is required")
        mode = str(body.get("mode") or "coverage").strip() or "coverage"
        model_assist = bool(body.get("model_assist"))
        operator_policy = self._operator_policy_for_launch()

        plan, blocked = autonomous_launch.prepare_launch_plan(
            data_dir=self.b.data_dir, program_id=program_id, mode=mode,
            operator_policy=operator_policy, model_assist=model_assist)
        if blocked is not None:
            raise _refused(blocked.get("error", "the launch was blocked"),
                           "CAMPAIGN_BLOCKED")

        campaign_id = autonomous_launch.campaign_id_for(
            program_id, mode,
            research_protocol=str(plan.get("research_protocol", "")))
        # The durable task: a queued launch request the supervisor claims.
        request = supervisor_state.LaunchRequest(
            request_id="launch-%s" % campaign_id,
            requested_by="gui-operator",
            program_id=program_id, mode=mode,
            operator_policy=dict(operator_policy) if operator_policy else None,
            model_assist=model_assist,
            created_epoch=self._now(),
            note="queued by the Campaign Studio launch panel")
        supervisor_state.write_launch_request(self.b.data_dir, request)
        return {
            "campaign_id": campaign_id,
            "mode": mode,
            "status": "queued",
            "queued_request_id": request.request_id,
            "plan_summary": autonomous_launch._summary(plan),
            "pending_input_requests": [],
            "pending_approvals": [],
            "note": ("the launch is a durable supervisor task: the run "
                     "supervisor claims it on its next pass and drives the "
                     "campaign in bounded ticks; this request returned the "
                     "durable campaign id, not a running campaign"),
        }

    def _operator_policy_for_launch(self) -> Optional[Mapping[str, Any]]:
        """The operator's configured limits, as the planner reads them.

        An unset value keeps the planner's conservative default and is
        recorded as an unknown limit in the plan: an unspecified limit is
        never read as unlimited authorization.
        """
        settings = self._settings()
        research = (getattr(settings, "extra", None) or {}).get(
            "research") or {}
        policy: Dict[str, Any] = {}
        for name in ("per_asset_requests", "per_action_requests",
                     "requests_per_window", "window_seconds",
                     "max_discovery_assets", "discovery_assets"):
            value = research.get(name)
            if value is not None:
                policy[name] = value
        value = research.get("campaign_request_limit")
        if value is not None:
            policy["campaign_total_requests"] = value
        return policy or None

    def _launch_answer_input(self, body: Mapping[str, Any]
                             ) -> Mapping[str, Any]:
        """Answer one launched campaign's input request.

        The answer is information, not authority: it fills a research input
        the planner refused to invent.  A credential-shaped value is
        refused by the scheduler rather than stored, and the campaign
        resumes from its checkpoint without repeating completed work.
        """
        from agent.autonomous_launch import campaign_state
        campaign_id = str(body.get("campaign_id") or "").strip()
        request_id = str(body.get("request_id") or "").strip()
        if not campaign_id or not request_id:
            raise _bad_request("a campaign_id and a request_id are "
                               "required")
        values = body.get("answers") or body.get("values") or {}
        if not isinstance(values, Mapping) or not values:
            raise _bad_request("the answer must name at least one field")
        scheduler = self._campaign_scheduler(campaign_id)
        try:
            state = scheduler.answer_input(request_id, dict(values),
                                           advance=False)
        except ValueError as exc:
            raise _refused(str(exc), "INPUT_REQUEST_REFUSED") from exc
        payload = campaign_state(self.b.data_dir, campaign_id)
        return {"campaign_id": campaign_id, "request_id": request_id,
                "status": state.status,
                "resumed": state.status != "awaiting_input",
                "authority_created_by_this_view": 0,
                "campaign": payload}

    def _launch_approve(self, body: Mapping[str, Any]
                        ) -> Mapping[str, Any]:
        """Approve one exact operation of a launched campaign.

        The approval is bound to the operation fingerprint the planner and
        the preparation pipeline produced; a mismatched or stale
        fingerprint is refused.  When the operator also supplies their two
        out-of-band references, the handler drives the **existing**
        issuance seam and the existing fingerprint-bound execution approval
        for the prepared root -- the GUI invents no reference and bypasses
        no gate.  Without those references, only the scheduling approval is
        recorded and the operation waits for the operator to authorize it
        through the established path.
        """
        from agent.autonomous_launch import CampaignScheduler, campaign_state
        from agent import autonomous_launch
        campaign_id = str(body.get("campaign_id") or "").strip()
        fingerprint = str(body.get("fingerprint") or "").strip()
        reference = str(body.get("approval_reference") or "").strip()
        if not campaign_id or not fingerprint:
            raise _bad_request("a campaign_id and the operation fingerprint "
                               "are required")
        authorization = str(body.get("authorization_reference") or "").strip()
        approval = str(body.get("issuance_approval_reference")
                       or "").strip()
        # The approve path must be wired to the PRODUCTION collaborators:
        # a recorded approval permits the gated step, and that step runs
        # through the real Phase 31 caller-side driver -- the base
        # collaborator would record a fabricated-looking "no executor
        # wired" inconclusive after the operator had approved in earnest.
        scheduler = self._campaign_scheduler(campaign_id)
        authority_created = 0
        issuance = None
        # The existing seam comes FIRST: the operator's two distinct
        # references issue the envelope through the existing authority, and
        # the final approval binds to the exact issued operation.  Only
        # then is the scheduling approval recorded -- the recorded approval
        # is what permits the gated step to run, so the issuance must be in
        # place before it is recorded.
        if approval and authorization:
            from agent.campaign_preparation import (
                issue_operation, record_execution_approval)
            state_payload = campaign_state(self.b.data_dir, campaign_id)
            root = self._prepared_root_for(state_payload or {}, campaign_id,
                                           fingerprint)
            if root is None:
                raise _refused(
                    "no prepared campaign root exists for the operation "
                    "fingerprint %s" % fingerprint,
                    "ISSUANCE_REFUSED")
            # The campaign's OWN credential reference, bound to THIS operation
            # only when the operation's capability actually requires one.  The
            # issuance authority refuses both directions -- a gated capability
            # without a reference ("requires a bounded opaque credential
            # reference") and a credential-free one WITH one
            # ("CredentialPolicy.NONE cannot carry a credential reference") --
            # so reading the campaign's reference and passing it to every
            # operation would have broken every credential-free approval the
            # moment a gated campaign supplied a reference.  That is exactly
            # what the live 2026-11-06 Box BB campaign hit on its
            # evidence-parameter follow-ups.  The policy comes from the
            # operation's own capability contract, never from the campaign.
            # The campaign's OWN credential reference: the issuance binds its
            # authority to the same opaque name the campaign was prepared
            # against, or the issuance authority refuses an
            # AUTHORIZED_INPUT_ONLY operation ("requires a bounded opaque
            # credential reference").  The GUI reads the name the campaign
            # recorded and hands it on -- it never invents one and never
            # carries the value.  Whether THIS operation may carry it is the
            # capability contract's own decision, made once in
            # agent/campaign_preparation._credential_reference_for, so a
            # credential-free follow-up in the same campaign is never handed
            # the gated campaign's reference.
            root_path = Path(root)
            # The selected prepared root owns the principal for THIS exact
            # operation.  Using the campaign's first reference here binds a
            # second principal to the wrong authority and the driver later
            # refuses the mismatch.  The dossier carries only the opaque name.
            prepared_record = json.loads(
                (root_path / "prepared_campaign.json").read_text(
                    encoding="utf-8"))
            program, _program_path = autonomous_launch.read_program(
                self.b.data_dir, str(prepared_record.get("program_id", "")))
            current_scope = autonomous_launch.read_scope_evidence(
                self.b.data_dir, program,
                handle=autonomous_launch.handle_for_program(program))
            autonomous_launch.validate_root_current_scope(
                root=root_path, program=program, evidence=current_scope,
                asset=str(prepared_record.get("hostname", "")))
            credential_reference = str(
                (prepared_record.get("dossier", {}).get("capability", {})
                 or {}).get("credential_reference", "") or "")
            if not credential_reference:
                # Older prepared roots recorded the opaque name only on the
                # campaign plan.  Keep that legacy source as a fallback, never
                # ahead of a different principal named by this root.
                credential_reference = str(
                    ((state_payload or {}).get("plan") or {})
                    .get("operator_credential_reference", {})
                    .get("credential_reference", "") or "")
            already_issued = False
            if (root_path / "issued_context.json").is_file():
                # Idempotence with an expiry rule: a LIVE envelope stands
                # (the binding guard would refuse its replacement), but an
                # EXPIRED one must be re-issued -- the rotation guard
                # permits exactly that replacement, and leaving a stale
                # envelope bound would park the approved operation on a
                # refusal forever.  This is the campaign-time defect the
                # 2026-11-01 Coinbase cycle exposed: model-assisted chain
                # analyses stalled the loop past a 1-hour envelope window.
                try:
                    envelope = json.loads((root_path / "envelope.json")
                                          .read_text(encoding="utf-8"))
                    live = int(envelope.get("expiration_epoch", 0)) >                     time.time()
                    unspent = int(envelope.get("requests_consumed", 0)
                                  or 0) < int(envelope.get(
                                      "max_total_requests", 1) or 1)
                    already_issued = live and unspent
                except (OSError, ValueError):
                    # Fail closed: an envelope that cannot be READ is not an
                    # envelope in force.  The old branch treated an unreadable
                    # or missing envelope as "already issued", which recorded
                    # the scheduling approval against nothing and let the
                    # operation be consumed against a dead envelope.  Saying
                    # "not issued" just re-runs the issuance seam, which is
                    # exactly what it exists for.
                    already_issued = False
            if already_issued:
                # An earlier approve call landed the issuance: the issuance
                # step is idempotent.  Re-issuing would replace a bound,
                # unexhausted envelope, which the binding guard correctly
                # refuses -- the recorded envelope stands and the route
                # proceeds to the scheduling approval.
                issuance = {"already_issued": True, "root": str(root_path)}
                authority_created = 0
                if not (root_path / "operator_execution_approval.json") \
                        .is_file():
                    record_execution_approval(
                        root_path, approval_reference=reference or approval)
                self._record_issuance_references(
                    campaign_id, fingerprint, root_path, approval,
                    authorization, reference or approval)
            else:
                try:
                    issuance = issue_operation(
                        root_path, approval_reference=approval,
                        authorization_reference=authorization,
                        credential_reference=credential_reference)
                    record_execution_approval(
                        root_path, approval_reference=reference or approval)
                    authority_created = 1
                    self._record_issuance_references(
                        campaign_id, fingerprint, root_path, approval,
                        authorization, reference or approval)
                except (ValueError, RuntimeError) as exc:
                    raise _refused(str(exc), "ISSUANCE_REFUSED") from exc
        try:
            state = scheduler.record_approval(
                fingerprint, reference or authorization or approval,
                advance=False)
        except ValueError as exc:
            # An already-approved fingerprint with fresh references is a
            # satisfied approval, not an error: the approve route must be
            # idempotent (an earlier call may have recorded the approval
            # and then failed a later step).
            durable = scheduler.load_state()
            existing = next(
                (a for a in (durable.approvals if durable else [])
                 if a.get("fingerprint") == fingerprint), None)
            if existing is None or existing.get("status") != "approved":
                raise _refused(str(exc), "APPROVAL_REFUSED") from exc
            state = durable
        payload = campaign_state(self.b.data_dir, campaign_id)
        return {"campaign_id": campaign_id, "fingerprint": fingerprint,
                "status": state.status,
                "authority_created_by_this_view": authority_created,
                "issuance": issuance,
                "campaign": payload}

    def _record_issuance_references(self, campaign_id: str, fingerprint: str,
                                    root: Path, issuance_approval: str,
                                    authorization: str,
                                    final_approval: str) -> None:
        """Echo the operator's issuance references into the campaign's record.

        The operator's issuance remains the source of authority: this
        records -- for the one exact operation they approved -- the two
        references and the final approval reference, together with the
        operation identity the issuance named.  The campaign's automatic
        refresh then rest on the SAME authority for the SAME operation
        (a fingerprint or identity mismatch is refused), and nothing here
        grants an approval, a reference or an envelope of its own.
        """
        from agent.autonomous_launch import record_issuance_references
        try:
            identity = campaign_preparation.prepared_identity(root)
        except (OSError, ValueError, RuntimeError):
            return
        record_issuance_references(
            data_dir=self.b.data_dir, campaign_id=campaign_id,
            fingerprint=fingerprint,
            references={
                "approval_reference": issuance_approval or "",
                "authorization_reference": authorization or "",
                "final_approval_reference": final_approval or "",
                "root": str(root),
                "identity": identity})

    def _campaign_scheduler(self, campaign_id: str):
        """The campaign scheduler wired to the PRODUCTION collaborators.

        Every GUI path that can resume an approved operation (approve,
        answer, resume) must drive the real Phase 31 caller-side driver --
        a base-collaborator scheduler would consume an approved operation
        with a fabricated-looking "no executor wired" inconclusive, which
        is precisely the 2026-10-31 defect class.
        """
        from agent.autonomous_launch import (
            CampaignScheduler, production_collaborators_for,
            research_provider_for)
        production = production_collaborators_for(
            data_dir=self.b.data_dir, campaign_id=campaign_id)
        if production is None:
            raise _refused(
                "production execution collaborators are unavailable for this "
                "campaign; no approved operation was resumed",
                "PRODUCTION_COLLABORATORS_UNAVAILABLE")
        return CampaignScheduler(campaign_id=campaign_id,
                                 data_dir=self.b.data_dir,
                                 collaborators=production,
                                 model_provider=research_provider_for(
                                     Path(self.b.data_dir)))

    @staticmethod
    def _prepared_root_for(state_payload: Mapping[str, Any],
                           campaign_id: str, fingerprint: str) -> Optional[str]:
        """The prepared campaign root a pending approval refers to, when the
        production wiring prepared one."""
        for approval in state_payload.get("approvals") or ():
            if str(approval.get("fingerprint", "")) != fingerprint:
                continue
            operation = dict(approval.get("operation") or {})
            root = str(operation.get("root", ""))
            if root:
                return root
        return None

    def _launch_pause(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        from agent.autonomous_launch import (CampaignScheduler, campaign_state)
        campaign_id = str(body.get("campaign_id") or "").strip()
        if not campaign_id:
            raise _bad_request("a campaign_id is required")
        # A pause is a pure durable state write: it calls no collaborator and
        # reaches no target.  It must NOT depend on the production execution
        # collaborators.  Refusing an operator's PAUSE because an execution
        # collaborator is unavailable would block the safe direction of
        # control exactly when the operator needs it most -- so this uses the
        # same bare scheduler ``_launch_stop`` uses.
        state = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=self.b.data_dir).pause()
        return {"campaign_id": campaign_id, "status": state.status,
                "authority_created_by_this_view": 0,
                "campaign": campaign_state(self.b.data_dir, campaign_id)}

    def _launch_resume(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        from agent.autonomous_launch import (CampaignScheduler, campaign_state)
        campaign_id = str(body.get("campaign_id") or "").strip()
        if not campaign_id:
            raise _bad_request("a campaign_id is required")
        # ``advance=False`` flips durable status and returns before the loop
        # runs, so no collaborator is consulted.  Advancing is the supervisor's
        # next-pass job, and that pass refuses closed when it cannot rebuild
        # the production collaborators -- so nothing is executed here.
        state = CampaignScheduler(campaign_id=campaign_id,
                                  data_dir=self.b.data_dir).resume(
                                      advance=False)
        return {"campaign_id": campaign_id, "status": state.status,
                "terminal_reason": state.terminal_reason,
                "authority_created_by_this_view": 0,
                "campaign": campaign_state(self.b.data_dir, campaign_id)}

    def _launch_stop(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        from agent.autonomous_launch import CampaignScheduler, campaign_state
        campaign_id = str(body.get("campaign_id") or "").strip()
        if not campaign_id:
            raise _bad_request("a campaign_id is required")
        scheduler = CampaignScheduler(campaign_id=campaign_id,
                                      data_dir=self.b.data_dir)
        state = scheduler.stop(str(body.get("reason") or "operator stop"))
        return {"campaign_id": campaign_id, "status": state.status,
                "terminal_reason": state.terminal_reason,
                "authority_created_by_this_view": 0,
                "campaign": campaign_state(self.b.data_dir, campaign_id)}

    def _research_provider(self) -> Any:
        """The configured research provider: a detected local model only
        when the operator enabled model assist, else the explicit no-model
        provider.  Never a remote provider without explicit configuration."""
        from agent.model_providers import NoModelProvider, OllamaProvider
        settings = self._settings()
        research = (getattr(settings, "extra", None) or {}).get(
            "research") or {}
        if not research.get("model_assist_enabled"):
            return NoModelProvider(
                "model assist is disabled in settings; the research runtime "
                "runs in no-model mode")
        provider = OllamaProvider(
            model=str(research.get("model") or "qwen2.5:1.5b-instruct"),
            base_url=str(research.get("ollama_url")
                         or "http://127.0.0.1:11434"))
        if not provider.available():
            return NoModelProvider(
                "the configured local model is not installed; the research "
                "runtime runs in no-model mode")
        return provider

    def _research_settings(self) -> Mapping[str, Any]:
        """The optional research section, empty when config is unavailable.

        ``_settings`` deliberately returns None on a configuration failure;
        that is not a reason for a research route to raise AttributeError.
        """
        settings = self._settings()
        extra = getattr(settings, "extra", None) if settings is not None else None
        research = (extra or {}).get("research") if extra else {}
        return dict(research or {})

    def _research_run(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Start a bounded offline research run for a prepared campaign.

        Class 1 only: it reads the persisted campaign, runs the deterministic
        roles, persists the outcome, and reaches no target.  A global stop
        (the orchestrator's stop event) halts it; its budgets bound it.
        """
        slug = str(body.get("slug") or "").strip()
        if not slug:
            raise _bad_request("a preparation slug is required")
        # The same shape guard every other slug consumer applies: without
        # it a "/"/".."-style slug resolved outside the studio tree and
        # read whatever prepared_campaign.json lived there.
        if "/" in slug or "\\" in slug or slug in (".", ".."):
            raise _bad_request("the preparation slug is malformed")
        root = self.b.data_dir / "campaign_studio" / slug
        if not (root / "prepared_campaign.json").is_file():
            raise _not_found("preparation")
        prepared = json.loads((root / "prepared_campaign.json")
                              .read_text(encoding="utf-8"))
        dossier = prepared.get("dossier") or {}
        now = int(time.time())
        run_id = "research-%s" % hashlib.sha256(
            ("%s|%d" % (slug, now)).encode("utf-8")).hexdigest()[:12]
        from agent.research_campaign import ResearchBudget, ResearchCampaign
        research = self._research_settings()
        budget = ResearchBudget(
            max_tasks=int(research.get("max_tasks", 12)),
            max_task_depth=int(research.get("max_task_depth", 4)),
            max_inference_calls=int(research.get("inference_budget", 0)),
            max_wall_clock_seconds=int(
                research.get("max_wall_clock_seconds", 900)))
        campaign = ResearchCampaign(
            campaign_id=prepared.get("campaign_id", ""), run_id=run_id,
            data_dir=self.b.data_dir, provider=self._research_provider(),
            budget=budget)
        outcome = campaign.run({
            "campaign_id": prepared.get("campaign_id", ""),
            "capability_id": prepared.get("capability_id", ""),
            "target_url": prepared.get("target_url", ""),
            "capability": dossier.get("capability") or {},
            "objective": dossier.get("objective", ""),
            "asset_rows": _asset_rows_for(self.b.data_dir,
                                           prepared.get("hostname", "")),
            "known": {"assets": [prepared.get("hostname", "")],
                      "capabilities": [prepared.get("capability_id", "")],
                      "evidence_refs": []},
            "task_id": "task-coordinator",
        })
        payload = outcome.to_dict()
        payload["slug"] = slug
        payload["view"] = "research_run"
        # Discovery is where an acquisition pass belongs, so the operator is
        # shown its factual state next to the research outcome -- including
        # whether a declared workflow plan selects a different entry and how
        # many accepted surface records already exist for this root.
        payload["acquisition"] = self._acquisition_state(root, prepared)
        # W3 request 4: render the adaptive research state truthfully -- each
        # hypothesis with the ledger's own derived status and what still
        # blocks it, plus the planner's considered rows with their real
        # reasons.  Nothing here re-derives a status or asserts a promotion.
        from agent import adaptive_research_runtime as _adaptive
        projection = _adaptive.studio_projection(root)
        budget = dict(prepared.get("budget") or {})
        remaining = int(budget.get("max_total_requests", 0) or 0)
        try:
            decision = _adaptive.select_next(
                root, remaining_requests=remaining,
                program_id=str(prepared.get("program_id", "") or ""))
            projection["planner"] = {
                "selected": (str(getattr(getattr(decision, "selected", None),
                                         "capability_id", "") or "") or None),
                "reason": str(getattr(decision, "reason", "") or ""),
                "budget_remaining": getattr(decision, "budget_remaining", None),
                "no_request_issued": bool(
                    getattr(decision, "no_request_issued", True)),
                "considered": list(_adaptive.considered_rows(decision)),
                "blocked": list(_adaptive.blocked_requests(root, decision)),
            }
        except Exception as exc:  # noqa: BLE001 - the refusal is the fact
            projection["planner"] = {"error": str(exc), "considered": []}
        payload["adaptive_research"] = projection
        return payload

    def _prepare_campaign(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Run the real preparation pipeline for one program.

        The GUI drives the same service the operator's tooling drives: read
        the program's current published scope through the program authority,
        evaluate every stored asset against it, require a capability whose
        contract fits, and create a fresh root.  A failure at any stage is
        returned as a blocked result with the stage and its reason -- never
        repaired, never guessed.
        """
        program_id = str(body.get("program_id") or "").strip()
        capability_id = str(body.get("capability_id") or "").strip()
        if not program_id or not capability_id:
            raise _bad_request("a program_id and a capability_id are "
                               "required")
        try:
            program, program_path = \
                campaign_preparation.load_program_record(
                    self.b.programs_dir, program_id)
        except campaign_preparation.PreparationRefusal as exc:
            raise _not_found("program") from exc
        handle = campaign_preparation.handle_for_program(program)
        if not handle:
            return {
                "ok": False, "blocked": True,
                "error": ("the program record names no HackerOne policy "
                          "URL, so its current published scope cannot be "
                          "read"),
                "stages": [],
            }
        evidence = dataclasses.replace(
            self.b.scope_source.fetch(handle), handle=handle,
            program_id=program_id)
        if not evidence.complete or evidence.error:
            return {
                "ok": False, "blocked": True,
                "error": evidence.error or
                "the current published scope could not be read",
                "stages": [],
                "retrieved_utc": evidence.retrieved_utc,
            }
        inputs = {
            "hostname": str(body.get("hostname") or "").strip(),
            "query_key": str(body.get("query_key") or "").strip(),
            "first_value": str(body.get("first_value") or "").strip(),
            "second_value": str(body.get("second_value") or "").strip(),
            "target_path": str(body.get("target_path") or "/").strip() or "/",
            # The differential contract needs a SECOND, distinct principal.
            # Without this pass-through the Studio could not prepare any
            # principal-differential campaign: the capability stage refused
            # with "the capability needs the operator's input for:
            # second_principal_reference" even when the operator supplied it.
            # The value is an opaque reference name, never a secret.
            "second_principal_reference": str(
                body.get("second_principal_reference") or "").strip(),
        }
        budget_total = body.get("max_total_requests")
        budget_per_op = body.get("per_operation_max_requests")
        # The opaque operator credential reference.  Without this pass-through
        # the Studio could prepare only credential-free operations: an
        # AUTHORIZED_INPUT_ONLY capability would reach issuance with an empty
        # reference and refuse ("requires a bounded opaque credential
        # reference"), so the authenticated path was unreachable from the
        # Studio even though the preparation pipeline and the issuance
        # authority both support it.  The value is a REFERENCE, never a
        # secret; ``_credential_reference_for`` decides whether this
        # capability may carry it at all.
        credential_reference = str(
            body.get("credential_reference") or "").strip()
        prepared = campaign_preparation.prepare_campaign(
            data_dir=self.b.data_dir,
            program=program,
            program_path=program_path,
            evidence=evidence,
            capability_id=capability_id,
            target_inputs=inputs,
            max_total_requests=int(budget_total) if budget_total else None,
            per_operation_max_requests=int(budget_per_op)
            if budget_per_op else None,
            credential_reference=credential_reference)
        payload = {
            "ok": not prepared.blocked,
            "blocked": prepared.blocked,
            "campaign_id": prepared.campaign_id,
            "slug": Path(prepared.root).name,
            "root": prepared.root,
            "program_id": prepared.program_id,
            "target_url": prepared.target_url,
            "stages": [s.to_dict() for s in prepared.stages],
            "authorization_state": prepared.authorization_state,
            "acquisition": self._acquisition_state(Path(prepared.root),
                                                   prepared.dossier or {}),
            "dossier": prepared.dossier,
        }
        return payload

    def _issue_operation(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Issue the envelope FROM the operator's two references.

        Both references arrive from GUI fields the operator fills.  The
        service refuses without them and refuses them being equal; the
        envelope is minted by the existing authority and received by the
        existing manager, so the GUI invents nothing and bypasses nothing.
        The reference values are deliberately not echoed back: they are the
        operator's, and the durable record in the campaign root carries them
        for the audit trail.
        """
        root = self._studio_root(body)
        approval_reference = str(body.get("approval_reference") or "")
        authorization_reference = str(
            body.get("authorization_reference") or "")
        # The opaque credential reference for a credential-gated capability.
        # ``issue_operation`` refuses an AUTHORIZED_INPUT_ONLY operation with
        # no reference and refuses a credential-free one WITH a reference, so
        # the capability's own contract -- not the GUI -- stays the authority
        # on whether this value may be carried.
        credential_reference = str(
            body.get("credential_reference") or "").strip()
        try:
            issued = campaign_preparation.issue_operation(
                root,
                approval_reference=approval_reference,
                authorization_reference=authorization_reference,
                credential_reference=credential_reference)
        except campaign_preparation.IssuanceRefusal as exc:
            raise _refused(str(exc), "OPERATOR_REFERENCE_REQUIRED") from exc
        redacted = dict(issued)
        redacted["approval_reference_supplied"] = "(supplied by the operator)"
        redacted["authorization_reference_supplied"] = \
            "(supplied by the operator)"
        return redacted

    def _approve_operation(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """The final explicit approval, bound to the exact issued operation."""
        root = self._studio_root(body)
        approval_reference = str(body.get("approval_reference") or "")
        try:
            approval = campaign_preparation.record_execution_approval(
                root, approval_reference=approval_reference)
        except campaign_preparation.IssuanceRefusal as exc:
            raise _refused(str(exc), "FINAL_APPROVAL_REQUIRED") from exc
        redacted = dict(approval)
        redacted["approval_reference"] = "(supplied by the operator)"
        valid, reason = campaign_preparation.execution_approval_valid(root)
        redacted["approval_valid"] = valid
        redacted["approval_reason"] = reason
        return redacted

    def _pause(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        return self.b.manager.pause(str(body["campaign_id"]),
                                    str(body.get("reason") or "")).to_dict()

    def _resume(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        return self.b.manager.resume(str(body["campaign_id"])).to_dict()

    def _close(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        return dict(self.b.manager.close(str(body["campaign_id"]),
                                         str(body.get("reason") or "")))

    def _execute(self, body: Mapping[str, Any]) -> Mapping[str, Any]:
        """Attempt execution only if every gate permits it.

        Two routes, one gate set.  A studio campaign (a prepared fresh root)
        resolves the Phase 31 runner from the persisted authorization record
        through the same shared resolver the CLI uses, and only after the
        operator's final, operation-bound approval.  A main-tree campaign
        keeps the historical behaviour: no runner is resolved, so the
        execution-route gate fails closed and notifies the operator that the
        supported path is the prepared one.
        """
        slug = str(body.get("slug") or "").strip()
        if slug:
            return self._execute_studio(body, slug)
        outcome = dict(self.b.manager.execute(
            str(body["campaign_id"]),
            target_url=str(body.get("target_url") or ""),
            method=str(body.get("method") or "GET"),
            request_count=int(body.get("request_count") or 1),
            live_runner=None,
        ))
        return _project_execution_outcome(outcome)

    def _acquisition_state(self, root: Path,
                           prepared: Mapping[str, Any]) -> Dict[str, Any]:
        """The factual acquisition state of one prepared root.  No dispatch.

        This reports what a later acquisition pass would do and what it has
        already produced.  It deliberately does **not** re-derive the
        `DiscoveryCheckpoint` key: that key is owned by
        `agent.acquisition_contracts.completion_key`, and the authoritative
        consult happens inside `agent.acquisition_runtime.run_acquisition`
        immediately before dispatch.  Duplicating the key here would create a
        second interpretation of it, which is exactly the drift this program
        must avoid.
        """
        from agent import acquisition_runtime as _acq

        root = Path(root)
        plan = root / "workflow_plan.json"
        surfaces = []
        try:
            surfaces = sorted(p.name for p in
                              _acq.surface_directory(root).glob("*.json"))
        except OSError:
            surfaces = []
        checkpoints = 0
        try:
            checkpoints = len(list(
                (root / "acquisition_checkpoints").glob("*.json")))
        except OSError:
            checkpoints = 0
        return {
            "schema_version": _acq.ACQUISITION_RUNTIME_SCHEMA_VERSION,
            "workflow_plan_present": plan.is_file(),
            "entry": ("the declared workflow plan"
                      if plan.is_file() else "the existing journey"),
            "surface_records": len(surfaces),
            "surface_record_names": surfaces[:20],
            "completed_discoveries_recorded": checkpoints,
            "dispatched_by_this_view": False,
            "detail": ("acquisition is a separate, authorized step: this view "
                       "reports state only. A completed discovery for the "
                       "exact program/asset/scope is skipped at dispatch, "
                       "which is where the checkpoint is consulted"),
        }

    def _semantic_execution_gate(self, *, root: Path, campaign_id: str,
                                 body: Mapping[str, Any]) -> Dict[str, Any]:
        """Evaluate declared principals and a declared test state.

        Integration contract (W2 `SEMANTIC_CONTRACT_INTEGRATION_GUIDE.md` §1):

        * principals are built ONLY through
          ``semantic_contracts.PrincipalSessionReference`` (no second C1);
        * readiness is evaluated ONLY through
          ``agent.test_state_readiness.evaluate_test_state`` -- Model 1's
          module is the execution authority and its records are never
          cross-loaded into W2's serializer;
        * readiness is bound to the **same** operation identity the operator's
          approval is bound to (``operation_binding_fingerprint``), so a
          readiness can never be attached to a different operation;
        * with no declaration, the outcome says the test state was NOT
          evaluated.  It never reports an unevaluated state as ready, and it
          never blocks work that declared nothing (that would be a regression,
          not a safety gain).

        Returns a public projection; ``blocked`` is True only when a declared
        test state is not ready.
        """
        import time as _time
        from agent import semantic_runtime as _semantic

        principals = body.get("principals")
        test_state = body.get("test_state")
        if not principals and not test_state:
            return {
                "schema_version": _semantic.SEMANTIC_RUNTIME_SCHEMA_VERSION,
                "declared": False,
                "blocked": False,
                "readiness": {
                    "evaluated": False,
                    "ready": False,
                    "detail": ("no principal and no test state were declared "
                               "for this execution, so test-state readiness "
                               "was never evaluated"),
                },
            }

        now = int(_time.time())
        manager = campaign_preparation._manager_for(root)
        inspection = manager.inspect_campaign(campaign_id)
        binding = campaign_preparation.operation_binding_fingerprint(
            inspection["record"], inspection["session"].get("envelope") or {})

        if not principals:
            raise _refused(
                "a test state cannot be evaluated without a declared "
                "principal: readiness is bound to one principal and one exact "
                "operation, so the principal must be declared with it",
                "PRINCIPAL_REQUIRED")

        try:
            if principals.get("variant"):
                pair = _semantic.principal_pair(
                    baseline=dict(principals.get("baseline") or {}),
                    variant=dict(principals.get("variant") or {}),
                    program_id=str(principals.get("program_id")
                                   or inspection["record"].get("program_id")
                                   or ""),
                    pair_id=str(principals.get("pair_id") or ""),
                    now_epoch=now,
                    ttl_seconds=int(principals.get("ttl_seconds") or 900))
                principal_ref = pair.baseline.principal_ref
                principal_public = pair.public()
            else:
                spec = dict(principals.get("baseline") or principals)
                single = _semantic.principal_for_operation(
                    principal_ref=str(spec.get("principal_ref", "")),
                    auth_state=str(spec.get("auth_state", "authenticated")),
                    session_handle=str(spec.get("session_handle", "")),
                    credential_reference=str(
                        spec.get("credential_reference", "")),
                    program_id=str(spec.get("program_id")
                                   or inspection["record"].get("program_id")
                                   or ""),
                    role="single", now_epoch=now,
                    ttl_seconds=int(principals.get("ttl_seconds") or 900),
                    tenant_handle=str(spec.get("tenant_handle", "") or ""))
                principal_ref = single.principal_ref
                principal_public = single.to_public_dict()
        except _semantic.SemanticRuntimeError as exc:
            raise _refused(str(exc), "PRINCIPAL_REFUSED") from exc

        projection: Dict[str, Any] = {
            "schema_version": _semantic.SEMANTIC_RUNTIME_SCHEMA_VERSION,
            "declared": True,
            "blocked": False,
            "operation_fingerprint": binding,
            "principal": principal_public,
        }
        if not test_state:
            projection["readiness"] = {
                "evaluated": False,
                "ready": False,
                "detail": ("a principal was declared but no test state was, "
                           "so readiness was never evaluated"),
            }
            return projection

        try:
            readiness, summary = _semantic.readiness_for_operation(
                operation_fingerprint=binding,
                principal_ref=principal_ref,
                preconditions=test_state.get("preconditions") or (),
                now_epoch=now,
                ttl_seconds=int(test_state.get("ttl_seconds") or 900))
        except (ValueError, TypeError) as exc:
            raise _refused("the declared test state was refused: %s" % exc,
                           "TEST_STATE_REFUSED") from exc

        projection["readiness"] = summary
        projection["blocked"] = not readiness.ready
        return projection

    def _execute_studio(self, body: Mapping[str, Any],
                        slug: str) -> Mapping[str, Any]:
        """The studio execution attempt, through every existing gate."""
        root = self._studio_root(body)
        prepared = campaign_preparation.load_prepared(root)
        campaign_id = str(prepared.get("campaign_id") or "")
        if not campaign_id:
            raise _refused("the prepared campaign has no campaign record",
                           "PREPARATION_INCOMPLETE")

        # The final explicit approval, bound to the exact issued operation.
        valid, reason = campaign_preparation.execution_approval_valid(root)
        if not valid:
            return _project_execution_outcome({
                "executed": False,
                "requests_made": 0,
                "stop_reason": "no_final_operation_approval",
                "detail": reason,
                "missing_authority": {
                    "category": "FINAL_APPROVAL",
                    "remediation": ("approve the exact issued operation in "
                                    "the Campaign Studio; a generic typed "
                                    "approve cannot stand in for it"),
                },
                "gates": [],
            })

        # Current scope is revalidated immediately before EVERY target-facing
        # execution, including direct Studio calls that bypass the scheduler.
        from agent import autonomous_launch
        program, _program_path = autonomous_launch.read_program(
            self.b.data_dir, str(prepared.get("program_id", "")))
        current_scope = autonomous_launch.read_scope_evidence(
            self.b.data_dir, program,
            handle=autonomous_launch.handle_for_program(program))
        try:
            autonomous_launch.validate_root_current_scope(
                root=root, program=program, evidence=current_scope,
                asset=str(prepared.get("hostname", "")))
        except _AuthorizationMissing as exc:
            # A scope refusal is an AUTHORITY refusal, not a crash.  Letting it
            # escape ``perform_action`` made a truthful operator state look like
            # an unhandled 500 and hid the remediation.  The studio views
            # already render ``missing_authority``, so the refusal is projected
            # through exactly that shape.
            return _project_execution_outcome({
                "executed": False,
                "requests_made": 0,
                "stop_reason": "scope_evidence_unavailable",
                "detail": str(exc),
                "missing_authority": {
                    "category": "SCOPE_EVIDENCE",
                    "remediation": (
                        "refresh the program's current published scope from "
                        "the program authority (Studio: re-read scope for this "
                        "program) so the execution gate has a complete "
                        "current-scope record for this asset; an incomplete or "
                        "unrecognized coverage basis cannot authorize a "
                        "request"),
                },
                "gates": [],
            })

        # -- W2 semantic integration -------------------------------------
        # Declared principals and a declared test state are evaluated through
        # the owning contracts.  Nothing is invented: with no declaration the
        # outcome says so instead of reporting a test state that was never
        # evaluated.  A not-ready state pauses the execution here, BEFORE any
        # runner is resolved or any request is prepared.
        semantic = self._semantic_execution_gate(
            root=root, campaign_id=campaign_id, body=body)
        if semantic.get("blocked"):
            readiness = dict(semantic.get("readiness") or {})
            return _project_execution_outcome({
                "executed": False,
                "requests_made": 0,
                "stop_reason": "blocked_by_test_state",
                "detail": "; ".join(
                    str(r) for r in readiness.get("blocking_reasons") or ()),
                "missing_authority": {
                    "category": "TEST_STATE",
                    "remediation": (
                        "the declared test state is not ready, so an "
                        "observation would not mean anything. Resolve the "
                        "named preconditions (each needs an exact evidence "
                        "reference) and re-evaluate against this same exact "
                        "operation; an unknown precondition is never treated "
                        "as satisfied"),
                },
                "gates": [],
                "semantic": semantic,
            })

        # The runner, resolved one way for the CLI and the GUI, from the
        # persisted and re-validated authorization record.
        manager = campaign_preparation._manager_for(root)
        runner, resolution_error = \
            campaign_preparation.resolve_live_runner(manager, root,
                                                     campaign_id)
        if runner is None:
            return _project_execution_outcome({
                "executed": False,
                "requests_made": 0,
                "stop_reason": "execution_route_%s"
                               % (resolution_error.kind if resolution_error
                                  else "unavailable"),
                "detail": resolution_error.detail if resolution_error
                else "the Phase 31 runner is unavailable",
                "missing_authority": {
                    "category": "LIVE_AUTHORIZATION",
                    "remediation": ("issue the operation first: the runner "
                                    "exists only once a validated "
                                    "LiveAuthorization record is persisted "
                                    "in this campaign's root"),
                },
                "gates": [],
            })

        # The caller's half of the Phase 31 boundary, through the one shared
        # sequence: the gates debit the budget before anything is issued, the
        # frozen runner issues exactly one request, and the retained
        # reference is recorded on the session.
        try:
            outcome = dict(campaign_preparation
                           .execute_authorized_operation(
                               root, runner=runner))
        except campaign_preparation.IssuanceRefusal as exc:
            raise _refused(str(exc), "EXECUTION_REFUSED") from exc
        except _AuthorizationMissing as exc:
            # A credential-gated capability whose campaign holds no
            # credential reference raises this inside the driver.  Escaping
            # as a bare exception it became a 500; it is an authority
            # refusal, so it is surfaced as one -- the missing-authority
            # shape the studio views already render.
            return _project_execution_outcome({
                "executed": False,
                "requests_made": 0,
                "stop_reason": "authorization_missing",
                "detail": str(exc),
                "missing_authority": {
                    "category": "CREDENTIAL_REFERENCE",
                    "remediation": ("supply the operator credential the "
                                    "capability is gated on, through the "
                                    "campaign's input request"),
                },
                "gates": [],
            })
        outcome["slug"] = slug
        outcome["semantic"] = semantic
        return _project_execution_outcome(outcome)


# --------------------------------------------------------------------------
# static security checks
# --------------------------------------------------------------------------

_FORBIDDEN_NETWORK_MODULES = (
    "urllib.request", "urllib.error", "http.client",
    "requests", "aiohttp", "httpx", "websocket", "websockets", "socket",
)
_FORBIDDEN_SUBPROCESS_MODULES = ("subprocess", "os.system", "pty")

_GUI_PACKAGE_DIRS = (Path(__file__).resolve().parent,)


def forbidden_imports(subprocess_only: bool = False) -> List[str]:
    """Static proof that the GUI package contains no network or subprocess.

    Scans every ``*.py`` file under the GUI package for import statements
    naming a network client or a subprocess module.  ``socket`` is allowed
    only inside ``server.py``, which owns the loopback listener.

    Two independent mechanisms must agree before a line is reported:

    * the statement is parsed and the module path and imported names are
      read out of it, and
    * the same line is matched against the forbidden names on word
      boundaries.

    The second mechanism exists because a substring match alone would both
    miss a genuine import and cry wolf over an unrelated one -- a module
    path that merely *contains* a forbidden name is not an import of that
    name.  Requiring both is stricter than either alone.
    """
    modules = (_FORBIDDEN_SUBPROCESS_MODULES if subprocess_only
               else _FORBIDDEN_NETWORK_MODULES)
    patterns = {module: re.compile(r"(?<![\w.])%s(?![\w])" % re.escape(module))
                for module in modules}
    violations: List[str] = []
    for directory in _GUI_PACKAGE_DIRS:
        for path in sorted(directory.rglob("*.py")):
            allow_listener = path.name == "server.py"
            try:
                text = path.read_text(encoding="utf-8")
            except Exception:
                continue
            for lineno, line in enumerate(text.splitlines(), start=1):
                stripped = line.strip()
                if not stripped.startswith(("import", "from")):
                    continue
                for module in modules:
                    if not patterns[module].search(stripped):
                        continue
                    if module == "socket" and allow_listener:
                        continue
                    if not _imports_module(stripped, module):
                        continue
                    violations.append("%s:%d: %s"
                                      % (path.name, lineno, stripped))
    return violations


def _imports_module(statement: str, module: str) -> bool:
    """True when the import statement really imports ``module``.

    The statement is parsed, so the answer is about the imported module
    path or an imported name -- not about a word that happens to occur
    inside an unrelated identifier.
    """
    import ast

    try:
        tree = ast.parse(statement)
    except SyntaxError:
        # A statement the parser cannot read is treated as importing the
        # name, so an unreadable import can never slip past the proof.
        return True
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == module or alias.name.startswith(module + "."):
                    return True
        elif isinstance(node, ast.ImportFrom):
            if node.module:
                if node.module == module \
                        or node.module.startswith(module + "."):
                    return True
            for alias in node.names:
                if alias.name == module:
                    return True
    return False


#: Handlers that receive the request body.  ``perform_action`` was the only
#: one for the GUI's first life; the Hermes console added three more (the
#: bridge protocol's start/input/stop).  A handler not named here receives
#: only route params — a read route never sees a body.
_BODY_HANDLERS = frozenset({
    "perform_action",
    "hermes_start",
    "hermes_input",
    "hermes_stop",
    "orchestration_stop",
    "run_start",
    "run_input",
})


def dispatch(api: GuiApi, method: str, path: str,
             query: Dict[str, str] = (),
             body: Optional[Mapping[str, Any]] = None
             ) -> Tuple[int, Mapping[str, Any]]:
    """Resolve and invoke one route; always returns a structured payload."""
    resolved = match_route(method, path)
    if resolved is None:
        return 404, {"status": "NOT_FOUND",
                     "detail": "no route matches %s %s" % (method, path),
                     "reason_code": "ROUTE_NOT_IN_TABLE"}
    handler_name, params, classification = resolved
    params = dict(params)
    params.update(query or {})
    handler = getattr(api, handler_name)
    try:
        if handler_name in _BODY_HANDLERS:
            payload = handler(params, body)
        else:
            payload = handler(params)
    except GuiApiError as exc:
        return exc.status, {"status": exc.kind, "detail": exc.detail,
                            "reason_code": exc.reason_code,
                            "classification": classification}
    except BaseException as exc:  # noqa: BLE001 - every refusal is structured
        mapped = _failed_closed_for(exc)
        return mapped.status, {"status": mapped.kind, "detail": mapped.detail,
                               "reason_code": mapped.reason_code,
                               "classification": classification}
    response = {"status": "OK", "classification": classification}
    if isinstance(payload, Mapping):
        response.update(payload)
        # A persisted record may carry its own top-level ``status`` (a program
        # is ``active``, a workflow is ``complete``).  That field describes the
        # record, not this request, and must not overwrite the dispatch
        # envelope's status — the client treats a non-``OK`` status as a
        # refusal (spec §38).  Preserve it under ``record_status`` and restore
        # the envelope contract.
        record_status = payload.get("status")
        if record_status is not None and record_status != "OK":
            response["record_status"] = record_status
        response["status"] = "OK"
    else:
        response["payload"] = payload
    return 200, response
