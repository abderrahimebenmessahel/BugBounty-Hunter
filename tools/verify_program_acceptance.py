"""W6 independent acceptance gate: every criterion, its evidence, its status.

This tool is the mechanical half of E1-E3: it runs the checks it can run,
reads the full-suite log when supplied, scans for raw secrets, and prints a
matrix in which a criterion without passing evidence is **not** accepted.

Status vocabulary (deliberately narrow):

``PASS``            the declared evidence ran and succeeded.
``FAIL``            the declared evidence ran and failed.
``SKIPPED``         the declared evidence did not run: every selected test was
                    skipped.  A skip is never a pass.
``BLOCKED``         the evidence cannot run yet; the exact prerequisite is
                    recorded.  A blocker is never a pass.
``NOT_IMPLEMENTED`` the capability the criterion needs does not exist.
``MANUAL``          only an operator judgement can decide it; the reason is
                    recorded and the criterion is not counted as accepted.

Nothing here contacts a target, and no criterion is softened to make the
program look ready.  ``python tools/verify_program_acceptance.py --help``.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

SCHEMA_VERSION = "bbh-w6-program-acceptance-v1"
BASELINE_PASSED = 8180
BASELINE_SKIPPED = 6
BASELINE_FAILED = 0


@dataclass(frozen=True)
class Criterion:
    id: str
    title: str
    owner: str
    method: str                 # command | pytest | full_suite_log | structure |
                                # secret_scan | aggregate | manual | blocked
    evidence: Tuple[str, ...] = ()
    expect: Tuple[str, ...] = ()
    prerequisite: str = ""
    note: str = ""


def _p(*nodes: str) -> Tuple[str, ...]:
    return tuple(nodes)


CRITERIA: Tuple[Criterion, ...] = (
    # -- A: program-level gates -------------------------------------------
    Criterion("A1", "No new test failures versus baseline", "W6",
              "full_suite_log", (),
              expect=("0 failed", "0 errors"),
              prerequisite="a full-suite log supplied with --full-suite-log"),
    Criterion("A2", "Frozen Phase 31 artifacts unmodified", "W6", "command",
              ("tools/check_phase31_frozen_fingerprints.py",),
              expect=("PASSED: 6 artifacts",)),
    Criterion("A3", "Memory integrity intact", "W6", "command",
              ("tools/memory_integrity_validator.py",),
              expect=("Total issues: 0",)),
    Criterion("A4", "Canonical chain reachable from Studio, offline", "W1",
              "pytest",
              _p("tests/test_program_acceptance.py::"
                 "test_a4_the_gui_wiring_reaches_the_driver_with_full_"
                 "coverage_evidence",
                 "tests/test_program_acceptance.py::"
                 "test_a4_url_assets_scope_reaches_the_driver",
                 "tests/test_program_acceptance.py::"
                 "test_a4_studio_execution_with_an_incomplete_scope_is_a_"
                 "structured_refusal"),
              note=("wiring is proven with full-coverage evidence, a declared "
                    "url_assets basis reaches the same driver for the URL "
                    "asset it contains, and genuinely insufficient evidence "
                    "(an unfinished authority read) is refused BEFORE the "
                    "driver as a structured missing_authority projection "
                    "rather than by raising")),
    Criterion("A5", "Restart safety (consumed operation not re-executed)", "W6",
              "pytest",
              _p("tests/test_operation_identity.py::"
                 "test_a_crash_between_scheduling_and_outcome_duplicates_nothing",
                 "tests/test_operation_identity.py::"
                 "test_budgets_are_correct_across_a_restart")),
    Criterion("A6", "Duplicate prevention (one execution attempt)", "W6",
              "pytest",
              _p("tests/test_operation_identity.py::"
                 "test_equivalent_inputs_are_scheduled_once",
                 "tests/test_supervisor_launch_integration.py::"
                 "test_two_workers_never_run_one_campaign")),
    Criterion("A7", "No private broker required", "W6", "pytest",
              _p("tests/test_no_private_broker.py")),
    Criterion("A8", "No raw secrets in new/modified artifacts", "W6",
              "secret_scan", (), prerequisite="--secret-scan paths"),
    Criterion("A9", "Ownership respected", "W6", "vcs", (),
              prerequisite="delegated to tools/verify_vcs_baseline.py --base "
                           "(default HEAD~1); a changed path no write set "
                           "attributes is a FAIL"),
    Criterion("A10", "Honest bookkeeping", "W6", "manual", (),
              note="STATUS.md and BLOCKERS.md are read by a human; the gate "
                   "cannot decide whether a sentence is honest"),
    # -- B: canonical chain (W1) -----------------------------------------
    Criterion("B1", "Launch request durable and claimed once", "W1", "pytest",
              _p("tests/test_supervisor_launch_integration.py::"
                 "test_launch_request_is_durable_and_claimed_once")),
    Criterion("B2", "Supervisor drives planner and scheduler", "W1", "pytest",
              _p("tests/test_supervisor_launch_integration.py::"
                 "test_supervisor_drives_the_existing_planner_and_scheduler")),
    Criterion("B3", "Scheduler never mints authority", "W1", "pytest",
              _p("tests/test_campaign_lifecycle.py::TestLifecycleOfflinePath::"
                 "test_execution_without_an_envelope_never_reaches_the_runner",
                 "tests/test_phase31_local_end_to_end.py::TestLocalEndToEndCycle::"
                 "test_a_request_without_an_envelope_never_reaches_the_runner")),
    Criterion("B4", "Guardian precedes execution and budget debit", "W1",
              "pytest", _p("tests/test_guardian_reaches_every_execution_path.py",
                           "tests/test_phase31_local_end_to_end.py::TestLocalEndToEndCycle::"
                           "test_a_stopped_mission_never_reaches_the_fixture")),
    Criterion("B5", "Sixteen gates still evaluate", "W1", "pytest",
              _p("tests/test_campaign_manager.py")),
    Criterion("B6", "Observation retention redacted and durable", "W1",
              "pytest",
              _p("tests/test_live_evidence_retention.py",
                 "tests/test_phase31_local_end_to_end.py::TestLocalEndToEndCycle::"
                 "test_the_canonical_chain_completes_a_full_cycle")),
    Criterion("B7", "Lifecycle states truthful from Studio", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_stages_blockers_and_journal_are_visible_through_the_api",
                 "tests/test_autonomous_launch_gui.py::"
                 "test_pause_resume_stop_controls",
                 "tests/test_autonomous_launch_gui.py::"
                 "test_an_operator_pause_survives_a_missing_program_record")),
    # -- C: authenticated-research surface (W1/W2) -----------------------
    Criterion("C1", "Principal/session handle is opaque", "W2", "pytest",
              _p("tests/test_semantic_contracts.py::"
                 "TestPrincipalContract::"
                 "test_public_projection_hides_session_and_authority")),
    Criterion("C2", "Principals distinct and isolated", "W2", "pytest",
              _p("tests/test_semantic_contracts.py::"
                 "TestPrincipalContract::"
                 "test_pair_requires_distinct_isolated_authorities")),
    Criterion("C3", "Operation fingerprint is exact", "W1", "pytest",
              _p("tests/test_operation_identity.py::"
                 "test_a_stale_approval_cannot_authorize_a_changed_operation",
                 "tests/test_operation_identity.py::"
                 "test_the_approval_binds_the_exact_operation")),
    Criterion("C4", "Scope is program-declared", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_asset_level_restrictions_block_before_selection")),
    Criterion("C5", "Network policy, rate, budget, stop conditions", "W1",
              "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_refusals_block_execution_expiry_budget_pause_and_scope")),
    Criterion("C6", "Approvals durable and fingerprint-bound", "W1", "pytest",
              _p("tests/test_autonomous_launch_gui.py::"
                 "test_approval_requires_the_exact_fingerprint")),
    Criterion("C7", "Checkpoints and evidence references durable", "W1",
              "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_a_restart_reloads_the_prepared_campaign_and_journal",
                 "tests/test_supervisor_launch_integration.py::"
                 "test_interrupted_campaign_resumes_from_its_checkpoint")),
    Criterion("C8", "Test-state readiness gate blocks execution", "W1",
              "pytest", _p("tests/test_test_state_readiness.py",
                           "tests/test_test_state_readiness_contract.py")),
    # -- D: non-regression (W5) ------------------------------------------
    Criterion("D1", "Guardian integrity unchanged", "W5", "pytest",
              _p("tests/test_guardian_participation_in_execution.py",
                 "tests/test_guardian_reaches_every_execution_path.py")),
    Criterion("D2", "No gate reordered or weakened", "W5", "vcs", (),
              prerequisite="delegated to tools/verify_vcs_baseline.py --base "
                           "(default HEAD~1); frozen manifest equality plus "
                           "every integrity-critical gate symbol; structural, "
                           "never a semantic diff against an older engine"),
    Criterion("D3", "Frozen artifacts byte-identical", "W5", "command",
              ("tools/check_phase31_frozen_fingerprints.py",),
              expect=("PASSED: 6 artifacts",)),
    Criterion("D4", "Recovery paths still pass", "W5", "pytest",
              _p("tests/test_supervisor_bounded_recovery.py",
                 "tests/test_supervisor_launch_integration.py")),
    # -- E: independent acceptance (W6) ----------------------------------
    Criterion("E1", "Independent re-run of A1-A7", "W6", "aggregate",
              _p("A1", "A2", "A3", "A4", "A5", "A6", "A7")),
    Criterion("E2", "Baseline deltas itemized", "W6", "full_suite_log", (),
              prerequisite="a full-suite log supplied with --full-suite-log"),
    Criterion("E3", "Report cites file:line for every chain hop", "W6",
              "structure", ("docs/reports",), expect=("Full chain trace",)),
    # -- F: final campaign preparation -----------------------------------
    Criterion("F1", "Prepared via Campaign Studio", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_preparation_drives_the_real_pipeline_and_persists")),
    Criterion("F2", "Program and assets are in scope", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_asset_level_restrictions_block_before_selection")),
    Criterion("F3", "Principals distinct and referenced, never inlined", "W2",
              "pytest",
              _p("tests/test_semantic_contracts.py::"
                 "TestPrincipalContract::"
                 "test_public_projection_hides_session_and_authority")),
    Criterion("F4", "Exactly one operation fingerprint per execution", "W1",
              "pytest",
              _p("tests/test_operation_identity.py::"
                 "test_the_approval_binds_the_exact_operation")),
    Criterion("F5", "Explicit budget, rate limit, stop conditions", "W1",
              "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_refusals_block_execution_expiry_budget_pause_and_scope")),
    Criterion("F6", "Approval pending and fingerprint-bound", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_a_gui_approval_cannot_bypass_the_authority_or_phase31")),
    Criterion("F7", "Test-state readiness evaluated and recorded", "W1",
              "pytest", _p("tests/test_test_state_readiness.py")),
    Criterion("F8", "No request during preparation", "W1", "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_no_live_request_can_occur_before_the_final_approval")),
    Criterion("F9", "Restart during preparation duplicates nothing", "W1",
              "pytest",
              _p("tests/test_campaign_studio_workflow.py::"
                 "test_a_restart_reloads_the_prepared_campaign_and_journal")),
)

#: The operator-approved campaign deliverable itself is not an offline
#: property; it is reported separately so a green matrix cannot imply it.
CAMPAIGN_DELIVERABLE = (
    "One bounded, operator-approved authenticated campaign prepared through "
    "Campaign Studio (PROGRAM_PLAN.md section 6). Not prepared at this tree "
    "state: it requires a program-declared in-scope asset, two distinct "
    "isolated principals, an exact operation fingerprint, a budget, rate "
    "limits, stop conditions, and a pending fingerprint-bound approval. No "
    "live target may be contacted during preparation."
)

_SECRET_PATTERNS = (
    re.compile(r"(?i)\bbearer\s+[A-Za-z0-9\-._~+/]{12,}"),
    re.compile(r"(?i)\b(?:api[_-]?key|apikey|secret[_-]?key|access[_-]?token|"
               r"refresh[_-]?token)\s*[:=]\s*[\"'][^\"']{8,}[\"']"),
    re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----"),
    re.compile(r"(?i)\bpassword\s*[:=]\s*[\"'][^\"']{6,}[\"']"),
    re.compile(r"\bAKIA[0-9A-Z]{16}\b"),
)

#: Values carrying one of these markers are fixtures, redactions or prose.
#: The scanner records them as non-findings and never echoes them.
_SYNTHETIC_MARKERS = (
    "redacted", "synthetic", "fixture", "placeholder", "example",
    "not-a-secret", "not_a_secret", "dummy", "sample", "test-only",
    "test_only", "your-", "your_", "***", "...", "<", ">", "{{", "}}",
    "${", "cookie_value", "cookie-value", "session_value", "session-value",
    "fake", "mock", "none", "null",
)

#: Prose that describes a credential rule rather than carrying a value.
_REFUSAL_MARKERS = (
    "refus", "violat", "must not", "forbidden", "disallow", "reject",
    "construction rule", "transport material", "not recorded",
    "never recorded", "strip", "redact", "mask", "header name",
    "credential", "hard stop", "not a value", "banned", "regex",
    "authentication;", "assertnotin", "import ", "</",
)

#: Context that marks a test fixture even when the value itself is unmarked.
_FIXTURE_CONTEXT_MARKERS = (
    "synthetic", "fixture", "sentinel", "canary", "example",
    "placeholder", "redacted", "not-a-secret", "not_a_secret",
    "test-token", "test_token", "test-only", "test_only", "dummy",
    "opaque-value", "actual_token", "your_", "your-",
)

_MIN_COOKIE_VALUE_LEN = 6
_MIN_SESSION_VALUE_LEN = 16

#: A prose/table credential pair: an email/username followed by a separator
#: and an unredacted value, on a line that also says it is a login attempt,
#: password, identifier or credential.  This is the shape the W7 baseline
#: missed in PROJECT_MEMORY.md: a real email/password history note, not a
#: quoted ``password=`` assignment.
_EMAIL_PASSWORD_PAIR = re.compile(
    r"(?i)[`\"']?([A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,})[`\"']?"
    r"\s*[/,:|]\s*[`\"']?([^\s`,;\"'<>]{8,})")
_EMAIL_PASSWORD_CONTEXT = re.compile(
    r"(?i)\b(password|passwd|pwd|attempted|login|credential|identifier)\b")

_COOKIE_HEADER_PATTERNS: Tuple[Tuple[str, "re.Pattern[str]"], ...] = (
    ("set-cookie", re.compile(
        r'(?im)(?:^|\\n|\\r\\n)[ \t]*"?[ \t]*set-cookie[ \t]*:'
        r'[ \t]*([^\r\n"]*)')),
    ("cookie", re.compile(
        r'(?im)(?:^|\\n|\\r\\n)[ \t]*"?[ \t]*cookie[ \t]*:'
        r'[ \t]*([^\r\n"]*)')),
    ("json-set-cookie", re.compile(
        r'(?i)"set-cookie"\s*:\s*"((?:[^"\\]|\\.)*)"')),
    ("json-cookie", re.compile(
        r'(?i)"cookie"\s*:\s*"((?:[^"\\]|\\.)*)"')),
    ("json-header-string", re.compile(
        r'(?i)"\s*(?:set-cookie|cookie)\s*:\s*([^"]*)"')),
    ("json-session", re.compile(
        r'(?i)"(?:session|session_id|sessionid|session_token|jsessionid|'
        r'phpsessid|cf_clearance|__cf_bm|_csrf|usrs|cf_appsession|'
        r'auth_token|access_token|refresh_token|id_token)"\s*:\s*'
        r'"((?:[^"\\]|\\.)*)"')),
    ("authorization", re.compile(
        r'(?im)(?:^|\\n|\\r\\n)[ \t]*"?[ \t]*(?:proxy-)?authorization[ \t]*:'
        r'[ \t]*([^\r\n"]*)')),
)


@dataclass(frozen=True)
class _SecretFinding:
    path: str
    line: int
    kind: str
    classification: str          # raw | synthetic | refusal | redacted | short
    name: str = ""
    length: int = 0
    digest: str = ""

    def label(self) -> str:
        return "%s:%d:%s" % (self.path, self.line, self.kind)


def _value_digest(value: str) -> str:
    import hashlib
    return hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()[:12]


def _is_marked(value: str) -> bool:
    low = value.lower()
    return any(marker in low for marker in _SYNTHETIC_MARKERS)


def _is_refusal_context(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _REFUSAL_MARKERS)


def _is_fixture_context(text: str) -> bool:
    low = text.lower()
    return any(marker in low for marker in _FIXTURE_CONTEXT_MARKERS)


def _cookie_pair(captured: str, *, key_value: bool = False) -> Tuple[str, str]:
    """Return (name, value) from a header capture or a JSON session value."""
    text = captured.strip().strip('"')
    text = re.sub(r"(?i)^set-cookie\s*:\s*", "", text)
    if key_value and "=" not in text:
        return ("", text)
    pair = text.split(";", 1)[0].strip()
    name, _, value = pair.partition("=")
    return (name.strip(), value.strip())


def _classify_cookie(captured: str, context: str,
                     *, key_value: bool = False,
                     min_len: int = _MIN_COOKIE_VALUE_LEN
                     ) -> Tuple[str, str, int, str]:
    """Classify a cookie/header capture; never returns the value.

    Returns (classification, cookie_name, value_len, value_digest).
    """
    name, value = _cookie_pair(captured, key_value=key_value)
    if not name and not value:
        return ("refusal" if _is_refusal_context(context) else "not-a-value",
                "", 0, "")
    if _is_marked(value) or _is_fixture_context(context):
        return ("synthetic", name, len(value), _value_digest(value))
    if _is_refusal_context(context) and len(value) < 40:
        return ("refusal", name, len(value), _value_digest(value))
    if len(value) < min_len:
        return ("short", name, len(value), _value_digest(value))
    return ("raw", name, len(value), _value_digest(value))


def _line_of(text: str, offset: int) -> int:
    return text[:offset].count("\n") + 1


def _scan_text_for_secrets(path: str, text: str) -> List[_SecretFinding]:
    """Every credential-shaped hit in one text, classified and value-free.

    Cookie/header detection is JSON-string aware: an evidence list stores a
    header as the string ``"Set-Cookie: name=value"``, which the pattern sees
    through the optional leading quote.  The capture is never echoed.
    """
    findings: List[_SecretFinding] = []
    for kind, pattern in _COOKIE_HEADER_PATTERNS:
        for match in pattern.finditer(text):
            captured = match.group(1)
            if not captured.strip():
                continue
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            if line_end == -1:
                line_end = len(text)
            context = text[line_start:line_end]
            if kind == "authorization":
                scheme = captured.strip().split(" ", 1)[0].lower()
                if scheme not in ("bearer", "basic", "digest"):
                    continue
                token = (captured.strip().split(" ", 1)[1].strip()
                         if " " in captured.strip() else "")
                if _is_marked(token) or _is_fixture_context(context):
                    classification, length, digest = (
                        "synthetic", len(token), _value_digest(token))
                elif _is_refusal_context(context) and len(token) < 40:
                    classification, length, digest = (
                        "refusal", len(token), _value_digest(token))
                elif len(token) < _MIN_COOKIE_VALUE_LEN:
                    classification, length, digest = (
                        "short", len(token), _value_digest(token))
                else:
                    classification, length, digest = (
                        "raw", len(token), _value_digest(token))
                findings.append(_SecretFinding(
                    path, _line_of(text, match.start()), kind, classification,
                    scheme + "_authorization", length, digest))
                continue
            classification, name, length, digest = _classify_cookie(
                captured, context, key_value=(kind == "json-session"),
                min_len=(_MIN_SESSION_VALUE_LEN if kind == "json-session"
                         else _MIN_COOKIE_VALUE_LEN))
            findings.append(_SecretFinding(
                path, _line_of(text, match.start()), kind, classification,
                name, length, digest))

    for index, pattern in enumerate(_SECRET_PATTERNS):
        for match in pattern.finditer(text):
            line_start = text.rfind("\n", 0, match.start()) + 1
            line_end = text.find("\n", match.end())
            if line_end == -1:
                line_end = len(text)
            context = text[line_start:line_end]
            matched = match.group(0)
            if index == 2:
                # A PRIVATE KEY header alone is not a key; a base64 body after
                # it is.  The header is recorded as a marker, never a finding.
                body = text[match.end():match.end() + 4096]
                if re.search(r"[A-Za-z0-9+/]{40,}", body):
                    classification = "raw"
                else:
                    classification = "marker"
            elif _is_marked(matched) or _is_fixture_context(context):
                classification = "synthetic"
            elif _is_refusal_context(context):
                classification = "refusal"
            else:
                classification = "raw"
            findings.append(_SecretFinding(
                path, _line_of(text, match.start()),
                "pattern-%d" % index, classification,
                length=len(matched), digest=_value_digest(matched)))

    for match in _EMAIL_PASSWORD_PAIR.finditer(text):
        line_start = text.rfind("\n", 0, match.start()) + 1
        line_end = text.find("\n", match.end())
        if line_end == -1:
            line_end = len(text)
        context = text[line_start:line_end]
        if not _EMAIL_PASSWORD_CONTEXT.search(context):
            continue
        value = match.group(2).strip()
        if _is_marked(value) or _is_fixture_context(context):
            classification = "synthetic"
        elif _is_refusal_context(context):
            classification = "refusal"
        else:
            classification = "raw"
        findings.append(_SecretFinding(
            path, _line_of(text, match.start()), "email-password",
            classification, "email-password", len(value),
            _value_digest(value)))
    return findings


def scan_paths(paths: Sequence[str]) -> Dict[str, Any]:
    """Scan files/directories and return a structured, value-free result.

    A raw credential is a FAIL.  Synthetic fixtures, explicit redactions and
    refusal prose are recorded as non-findings (with counts) so the scan is
    auditable without becoming a false-positive machine.
    """
    findings: List[_SecretFinding] = []
    scanned = 0
    for entry in paths:
        target = Path(entry)
        files = [target] if target.is_file() else (
            [p for p in target.rglob("*") if p.is_file()] if target.is_dir()
            else [])
        for path in files:
            if ".git" in path.parts:
                continue
            if path.suffix.lower() in (".pyc", ".zip", ".png", ".jpg", ".sarif",
                                       ".pdf", ".so", ".dll", ".exe"):
                continue
            try:
                text = path.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            scanned += 1
            findings.extend(_scan_text_for_secrets(str(path), text))
    raw = [f for f in findings if f.classification == "raw"]
    counts: Dict[str, int] = {}
    for finding in findings:
        counts[finding.classification] = counts.get(finding.classification, 0) + 1
    by_name: Dict[str, int] = {}
    for finding in raw:
        if finding.name:
            by_name[finding.name] = by_name.get(finding.name, 0) + 1
    return {
        "files_scanned": scanned,
        "findings": [f.__dict__ for f in findings],
        "raw": [f.__dict__ for f in raw],
        "raw_count": len(raw),
        "counts": counts,
        "raw_names": by_name,
        "raw_locations": sorted({f.label() for f in raw}),
    }



@dataclass
class Result:
    id: str
    title: str
    owner: str
    method: str
    status: str
    evidence: str = ""
    detail: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "title": self.title,
            "owner": self.owner,
            "method": self.method,
            "status": self.status,
            "evidence": self.evidence,
            "detail": self.detail,
        }


def _run(argv: Sequence[str], *, timeout: int = 1800) -> Tuple[int, str]:
    env = dict(__import__("os").environ)
    env["PYTEST_ADDOPTS"] = "-p no:hypothesispytest"
    try:
        proc = subprocess.run(
            list(argv), cwd=str(_PROJECT_ROOT), capture_output=True, text=True,
            timeout=timeout, env=env)
    except subprocess.TimeoutExpired:
        return (-1, "timed out after %ss" % timeout)
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    return (proc.returncode, output)


def _parse_counts(text: str) -> Dict[str, int]:
    """Parse pytest's ``N passed, N skipped, ...`` summary tokens.

    Every token is independent, so an all-skipped run (``1 skipped``) is read
    as passed=0/skipped=1 instead of being mistaken for "no summary".
    """
    def grab(token: str) -> int:
        match = re.search(r"(\d+)\s+" + token, text)
        return int(match.group(1)) if match else 0

    return {
        "passed": grab("passed"),
        "skipped": grab("skipped"),
        "failed": grab("failed"),
        "errors": grab(r"errors?"),
    }


def _pytest(nodes: Sequence[str], *, timeout: int = 1800) -> Result:
    missing = [node for node in nodes if "::" in node]
    for node in missing:
        path = node.split("::", 1)[0]
        if not (_PROJECT_ROOT / path).is_file():
            return Result("", "", "", "pytest", "NOT_IMPLEMENTED",
                          evidence=node, detail="the test file is absent")
    code, output = _run(
        [sys.executable, "-m", "pytest", "-q", *nodes], timeout=timeout)
    summary = [line for line in output.splitlines()
               if re.search(r"\d+ (passed|failed|errors?|skipped)", line)]
    text = summary[-1] if summary else output.splitlines()[-1] if output else ""
    counts = _parse_counts(text)
    failed = counts["failed"] + counts["errors"]
    detail = ("passed=%s skipped=%s failed=%s errors=%s"
              % (counts["passed"], counts["skipped"], counts["failed"],
                 counts["errors"]))
    if code != 0 or failed:
        return Result("", "", "", "pytest", "FAIL",
                      evidence=", ".join(nodes), detail=detail)
    if counts["skipped"]:
        # A selected evidence test that did not run is not evidence.  Even a
        # mixed run (some passed, some skipped) is SKIPPED: the declared
        # evidence set is incomplete.
        return Result("", "", "", "pytest", "SKIPPED",
                      evidence=", ".join(nodes), detail=detail)
    if counts["passed"]:
        return Result("", "", "", "pytest", "PASS",
                      evidence=", ".join(nodes), detail=detail)
    return Result("", "", "", "pytest", "BLOCKED",
                  evidence=", ".join(nodes),
                  detail="no test ran: " + (text[:300] or "no pytest summary"))


def _command(script: str, expect: Sequence[str]) -> Result:
    code, output = _run([sys.executable, script], timeout=600)
    missing = [marker for marker in expect if marker not in output]
    ok = code == 0 and not missing
    tail = [line for line in output.splitlines() if line.strip()][-1:] or [""]
    return Result("", "", "", "command", "PASS" if ok else "FAIL",
                  evidence=script,
                  detail=(tail[0][:300] if ok else
                          "missing %r; %s" % (missing, tail[0][:200])))


def _parse_full_suite(output: str) -> Dict[str, Any]:
    summary = None
    for line in reversed(output.splitlines()):
        if re.search(r"\d+ (passed|failed|errors?|skipped)", line):
            summary = line
            break
    if summary is None:
        return {"passed": None, "skipped": None, "failed": None,
                "errors": None, "summary": [""]}
    counts = _parse_counts(summary)
    return {"passed": counts["passed"], "skipped": counts["skipped"],
            "failed": counts["failed"], "errors": counts["errors"],
            "summary": [summary]}


def _full_suite(log_path: Optional[str]) -> Tuple[Result, Result]:
    if not log_path:
        blocked = Result("", "", "", "full_suite_log", "BLOCKED", evidence="",
                         detail="no full-suite log supplied (--full-suite-log)")
        return (blocked, blocked)
    path = Path(log_path)
    if not path.is_file():
        blocked = Result("", "", "", "full_suite_log", "BLOCKED",
                         evidence=str(path), detail="the log does not exist")
        return (blocked, blocked)
    parsed = _parse_full_suite(path.read_text(encoding="utf-8", errors="replace"))
    if parsed["passed"] is None:
        blocked = Result("", "", "", "full_suite_log", "BLOCKED",
                         evidence=str(path),
                         detail="no pytest summary line found in the log")
        return (blocked, blocked)
    failed = parsed["failed"] + parsed["errors"]
    detail = ("passed=%s skipped=%s failed=%s errors=%s"
              % (parsed["passed"], parsed["skipped"], parsed["failed"],
                 parsed["errors"]))
    if failed:
        a1 = Result("", "", "", "full_suite_log", "FAIL",
                    evidence=str(path), detail=detail)
    elif parsed["passed"] == 0 and parsed["skipped"] > 0:
        # Every test skipped: the acceptance evidence did not run.  This is
        # the exact skip-as-pass defect and must never be a PASS.
        a1 = Result("", "", "", "full_suite_log", "SKIPPED",
                    evidence=str(path), detail=detail)
    elif parsed["passed"] == 0:
        a1 = Result("", "", "", "full_suite_log", "BLOCKED",
                    evidence=str(path), detail="no test ran: " + detail)
    else:
        a1 = Result("", "", "", "full_suite_log", "PASS",
                    evidence=str(path), detail=detail)
    delta = []
    if parsed["passed"] != BASELINE_PASSED:
        delta.append("passed %+d" % (parsed["passed"] - BASELINE_PASSED))
    if parsed["skipped"] != BASELINE_SKIPPED:
        delta.append("skipped %+d" % (parsed["skipped"] - BASELINE_SKIPPED))
    if parsed["failed"] != BASELINE_FAILED:
        delta.append("failed %+d" % (parsed["failed"] - BASELINE_FAILED))
    e2 = Result("", "", "", "full_suite_log", "PASS",
                evidence=str(path),
                detail=("baseline 8180 passed / 6 skipped / 0 failed; "
                        + ("delta: " + ", ".join(delta) if delta
                           else "no delta")))
    return (a1, e2)


def _vcs(criterion_id: str, base: str) -> Result:
    """Delegate A9/D2 to the dedicated, falsifiable VCS evaluator.

    The delegating tool does not reinterpret the result: it copies the
    evaluator's status.  An evaluator that cannot run leaves the criterion
    BLOCKED, which is never a pass.
    """
    script = _PROJECT_ROOT / "tools" / "verify_vcs_baseline.py"
    if not script.is_file():
        return Result(criterion_id, "", "", "vcs", "BLOCKED",
                      detail="tools/verify_vcs_baseline.py is absent")
    code, output = _run([sys.executable, str(script), "--base", base,
                         "--json"], timeout=600)
    start = output.find("{")
    end = output.rfind("}")
    if start == -1 or end == -1:
        return Result(criterion_id, "", "", "vcs", "BLOCKED",
                      evidence="base=%s" % base,
                      detail=("the evaluator produced no JSON (exit %s): %s"
                              % (code, output.strip().splitlines()[-1][:200]
                                 if output.strip() else "no output")))
    try:
        report = json.loads(output[start:end + 1])
    except ValueError:
        return Result(criterion_id, "", "", "vcs", "BLOCKED",
                      evidence="base=%s" % base,
                      detail="the evaluator's JSON could not be parsed")
    row = next((item for item in report.get("criteria", ())
                if item.get("criterion") == criterion_id), None)
    if row is None:
        return Result(criterion_id, "", "", "vcs", "BLOCKED",
                      evidence="base=%s" % base,
                      detail="the evaluator did not evaluate %s" % criterion_id)
    return Result(criterion_id, "", "", "vcs", str(row.get("status", "BLOCKED")),
                  evidence="base=%s head=%s" % (report.get("base"),
                                                report.get("head")),
                  detail=str(row.get("detail", ""))[:400])


def _secret_scan(paths: Sequence[str]) -> Result:
    if not paths:
        return Result("", "", "", "secret_scan", "BLOCKED", evidence="",
                      detail="no paths supplied (--secret-scan)")
    report = scan_paths(paths)
    counts = report["counts"]
    non_findings = (counts.get("synthetic", 0) + counts.get("refusal", 0)
                    + counts.get("redacted", 0) + counts.get("short", 0)
                    + counts.get("marker", 0))
    if report["raw_count"]:
        detail = ("%d files scanned; %d RAW credential finding(s); "
                  "%d synthetic/refusal/redacted non-findings%s: %s"
                  % (report["files_scanned"], report["raw_count"],
                     non_findings,
                     ("; names " + ", ".join(sorted(report["raw_names"])))
                     if report["raw_names"] else "",
                     ", ".join(report["raw_locations"][:8])))
        return Result("", "", "", "secret_scan", "FAIL",
                      evidence=", ".join(paths), detail=detail)
    return Result("", "", "", "secret_scan", "PASS",
                  evidence=", ".join(paths),
                  detail=("%d files scanned; 0 raw credential findings; "
                          "%d synthetic/refusal/redacted non-findings"
                          % (report["files_scanned"], non_findings)))


def _structure(criterion: Criterion) -> Result:
    directory = Path(criterion.evidence[0]) if criterion.evidence else Path(".")
    candidates = sorted(directory.glob("W6_FINAL_ACCEPTANCE*.md")) if \
        directory.is_dir() else []
    if not candidates:
        return Result("", "", "", "structure", "BLOCKED",
                      evidence=str(directory),
                      detail="no W6_FINAL_ACCEPTANCE report exists yet")
    text = candidates[-1].read_text(encoding="utf-8", errors="replace")
    missing = [marker for marker in criterion.expect if marker not in text]
    return Result("", "", "", "structure", "PASS" if not missing else "FAIL",
                  evidence=str(candidates[-1]),
                  detail="missing sections: %s" % missing if missing else "ok")


def evaluate(*, run: bool = True, only: Sequence[str] = (),
             full_suite_log: Optional[str] = None, secret_paths: Sequence[str] = (),
             changed_paths: Sequence[str] = (),
             vcs_base: str = "HEAD~1") -> Dict[str, Any]:
    """Evaluate the matrix.  ``run=False`` returns the declarations only."""
    selected = {item.upper() for item in only if item}
    results: List[Result] = []
    a1 = e2 = None
    if full_suite_log:
        a1, e2 = _full_suite(full_suite_log)
    for criterion in CRITERIA:
        if selected and criterion.id not in selected:
            continue
        if not run and criterion.method not in ("blocked", "manual"):
            results.append(Result(
                criterion.id, criterion.title, criterion.owner,
                criterion.method, "DECLARED",
                evidence=", ".join(criterion.evidence),
                detail=criterion.prerequisite or criterion.note))
            continue
        if criterion.method == "blocked":
            result = Result(criterion.id, criterion.title, criterion.owner,
                            criterion.method, "BLOCKED",
                            detail=criterion.prerequisite or criterion.note)
        elif criterion.method == "manual":
            result = Result(criterion.id, criterion.title, criterion.owner,
                            criterion.method, "MANUAL",
                            detail=criterion.note)
        elif criterion.id == "A1" and a1 is not None:
            result = a1
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.id == "E2" and e2 is not None:
            result = e2
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "full_suite_log":
            result = Result(criterion.id, criterion.title, criterion.owner,
                            criterion.method, "BLOCKED",
                            detail="no full-suite log supplied")
        elif criterion.method == "command":
            result = _command(criterion.evidence[0], criterion.expect)
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "pytest":
            result = _pytest(criterion.evidence)
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "secret_scan":
            result = _secret_scan(secret_paths)
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "vcs":
            result = _vcs(criterion.id, vcs_base)
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "structure":
            result = _structure(criterion)
            result.id, result.title, result.owner = (
                criterion.id, criterion.title, criterion.owner)
        elif criterion.method == "aggregate":
            dependencies = [row for row in results
                            if row.id in criterion.evidence]
            statuses = {row.id: row.status for row in dependencies}
            if all(statuses.get(dep) == "PASS" for dep in criterion.evidence):
                status = "PASS"
            elif any(statuses.get(dep) == "FAIL" for dep in criterion.evidence):
                status = "FAIL"
            else:
                status = "BLOCKED"
            result = Result(criterion.id, criterion.title, criterion.owner,
                            criterion.method, status,
                            detail="dependencies: %s" % statuses)
        else:
            result = Result(criterion.id, criterion.title, criterion.owner,
                            criterion.method, "NOT_IMPLEMENTED")
        results.append(result)

    counts: Dict[str, int] = {}
    for result in results:
        counts[result.status] = counts.get(result.status, 0) + 1
    return {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "counts": counts,
        "criteria": [result.to_dict() for result in results],
        "campaign_deliverable": CAMPAIGN_DELIVERABLE,
        "acceptance_rule": (
            "a criterion is accepted only when its declared evidence ran and "
            "passed; SKIPPED, BLOCKED, MANUAL, NOT_IMPLEMENTED and DECLARED are "
            "not accepted"),
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the W6 independent acceptance matrix.")
    parser.add_argument("--output", default="", help="write the JSON report here")
    parser.add_argument("--only", nargs="*", default=[],
                        help="criterion ids to evaluate (default: all)")
    parser.add_argument("--full-suite-log", default="",
                        help="pytest log for A1/E2")
    parser.add_argument("--secret-scan", nargs="*", default=[],
                        help="paths for A8")
    parser.add_argument("--changed-paths", nargs="*", default=[],
                        help="changed paths for A9 (delegated; kept for "
                             "compatibility)")
    parser.add_argument("--vcs-base", default="HEAD~1",
                        help="base ref for the A9/D2 delegation "
                             "(default: HEAD~1)")
    parser.add_argument("--no-run", action="store_true",
                        help="print the declarations without running anything")
    args = parser.parse_args(argv)
    report = evaluate(run=not args.no_run, only=args.only,
                      full_suite_log=args.full_suite_log or None,
                      secret_paths=args.secret_scan,
                      changed_paths=args.changed_paths,
                      vcs_base=args.vcs_base)
    width = max(len(entry["id"]) for entry in report["criteria"]) if \
        report["criteria"] else 2
    for entry in report["criteria"]:
        print("%-*s  %-15s %-4s  %s" % (
            width, entry["id"], entry["status"], entry["owner"], entry["title"]))
        if entry["detail"]:
            print(" " * (width + 2) + "- " + entry["detail"][:160])
    print()
    print("counts: " + json.dumps(report["counts"], sort_keys=True))
    print("accepted: %d of %d" % (
        report["counts"].get("PASS", 0), len(report["criteria"])))
    print("campaign deliverable: NOT PREPARED (see report)")
    if args.output:
        path = Path(args.output)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True),
                        encoding="utf-8")
        print("report: %s" % path)
    return 0


if __name__ == "__main__":
    sys.exit(main())
