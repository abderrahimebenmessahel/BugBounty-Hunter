"""Source-assisted research: static findings become runtime evidence requirements.

WHAT THIS MODULE DOES
---------------------
It runs (or parses) a local static analysis -- Semgrep taint rules and, when a
local query pack is available, CodeQL data-flow -- over source the operator is
authorized to analyze, and translates each finding into a **runtime evidence
requirement**: what an authorized observation would have to show before the
hypothesis means anything, which existing capability can produce it, and which
part of the canonical chain would carry it.

WHAT IT REFUSES TO DO
---------------------
* It never emits a vulnerability verdict.  Every requirement carries
  ``verdict = "unverified_hypothesis"``; the dataclass refuses any other value.
  A static source-to-sink path is a *reason to look*, never a finding.
* It does not contact a target.  The only subprocesses are the local analyzers
  over local files, with metrics, version checks and (for CodeQL) remote query
  packs disabled by default.
* It does not invent a route or parameter.  Linking uses the Python AST within
  the finding's own file.  A finding it cannot link is reported ``unlinked``
  with the reason, not guessed.
* It does not read a file outside the authorized root.  A SARIF location that
  resolves outside the root is refused and recorded.

WHERE THE CHAIN RESUMES
-----------------------
A requirement names an existing capability id and the observations that
capability would have to produce.  The operation fingerprint, the envelope and
the approval are minted later by the canonical preparation path from the
resolved asset/inputs; they are deliberately *not* fabricated here, because a
static analysis cannot know the runtime URL or the operator's authority.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

_PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(_PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(_PROJECT_ROOT))

SCHEMA_VERSION = "bbh-w6-source-analysis-v1"
REQUIREMENT_SCHEMA = "bbh-runtime-evidence-requirement-v1"
#: The only verdict a static finding may carry.
HYPOTHESIS_VERDICT = "unverified_hypothesis"

DEFAULT_RULES = Path(__file__).resolve().parent / "semgrep_rules" / "w6-source-hypotheses.yml"


# ---------------------------------------------------------------------------
# Family targets: which existing capability can test the hypothesis, and what
# the observation must show.  No capability id is invented here.
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class FamilyTarget:
    capability_id: str
    required_observations: Tuple[str, ...]
    blocked_reason: str = ""

    @property
    def blocked(self) -> bool:
        return not self.capability_id


FAMILY_TARGETS: Mapping[str, FamilyTarget] = {
    "xss_reflection": FamilyTarget(
        "controlled_reflection_context_observation",
        ("response content-type is an HTML/JS document",
         "the exact marker is reflected",
         "the reflection context and encoding are recorded",
         "a baseline response with the same sink is compared"),
    ),
    "sql_injection": FamilyTarget(
        "controlled_evidence_parameter_observation",
        ("an authorized input reaches the query path",
         "the response carries a database error signature or a baseline delta",
         "the baseline response with an inert value is retained"),
    ),
    "access_control": FamilyTarget(
        "controlled_principal_differential_observation",
        ("two distinct principals are authorized for the same resource",
         "the baseline principal's outcome is recorded",
         "the variant principal's outcome is recorded",
         "the declared access basis and expected outcome are operator-declared",
         "an exposure marker is declared before confirmation is possible"),
    ),
    "information_disclosure": FamilyTarget(
        "controlled_evidence_parameter_observation",
        ("a baseline error response is retained",
         "a second error response is retained",
         "the normalized bodies differ",
         "the differing content is sensitive data, not wording"),
    ),
    "open_redirect": FamilyTarget(
        "controlled_evidence_parameter_observation",
        ("a baseline redirect target is retained",
         "a caller-influenced redirect target is retained",
         "the target delta is external or otherwise attacker-chosen"),
    ),
    "ssrf": FamilyTarget(
        "controlled_server_side_fetch_observation",
        ("an authorized URL input is bound",
         "the response carries fetched-resource markers or fetch analysis",
         "a reflection-only response is distinguished from a server-side fetch"),
    ),
    "csrf": FamilyTarget(
        "",
        (),
        "no attested CSRF capability exists: the behaviour class needs a "
        "stateful form fixture the production preparation path cannot supply",
    ),
    "cors_misconfiguration": FamilyTarget(
        "",
        (),
        "no production capability attests the exact Origin sent on a request",
    ),
    "path_traversal": FamilyTarget(
        "",
        (),
        "no production capability attests an authorized traversal payload",
    ),
    "hardcoded_secret": FamilyTarget(
        "",
        (),
        "a static secret is a code-review finding with no runtime "
        "differential; it must not be converted into a campaign",
    ),
    "unknown": FamilyTarget(
        "",
        (),
        "the rule's CWE/tag is not mapped to an existing capability",
    ),
}

#: CWE number -> family.  Tags of the form ``external/cwe/cwe-079`` and rule
#: metadata ``cwe: ["CWE-79: ..."]`` both resolve through this map.
CWE_FAMILIES: Mapping[str, str] = {
    "79": "xss_reflection",
    "80": "xss_reflection",
    "83": "xss_reflection",
    "89": "sql_injection",
    "564": "sql_injection",
    "284": "access_control",
    "639": "access_control",
    "862": "access_control",
    "863": "access_control",
    "200": "information_disclosure",
    "209": "information_disclosure",
    "601": "open_redirect",
    "918": "ssrf",
    "352": "csrf",
    "942": "cors_misconfiguration",
    "22": "path_traversal",
    "23": "path_traversal",
    "798": "hardcoded_secret",
}

_CWE_PATTERNS = (
    re.compile(r"cwe[-_/ ]?0*(\d{1,4})", re.IGNORECASE),
    re.compile(r"CWE[-_ ]0*(\d{1,4})", re.IGNORECASE),
)


def family_for_cwe(text: str) -> str:
    for pattern in _CWE_PATTERNS:
        match = pattern.search(str(text or ""))
        if match:
            return CWE_FAMILIES.get(match.group(1), "unknown")
    return "unknown"


def family_for_rule(rule_id: str, tags: Sequence[str] = ()) -> str:
    joined = " ".join([str(rule_id or "")] + [str(tag) for tag in tags or ()])
    family = family_for_cwe(joined)
    if family != "unknown":
        return family
    lowered = joined.lower()
    for needle, family in (
            ("xss", "xss_reflection"),
            ("cross-site scripting", "xss_reflection"),
            ("sql", "sql_injection"),
            ("idor", "access_control"),
            ("object-lookup", "access_control"),
            ("authorization", "access_control"),
            ("access-control", "access_control"),
            ("open-redirect", "open_redirect"),
            ("traversal", "path_traversal"),
            ("cors", "cors_misconfiguration"),
            ("csrf", "csrf"),
            ("ssrf", "ssrf"),
            ("secret", "hardcoded_secret"),
            ("information-exposure", "information_disclosure"),
    ):
        if needle in lowered:
            return family
    return "unknown"


# ---------------------------------------------------------------------------
# Static evidence and runtime requirements
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class SourceEvidence:
    """One static finding, bounded to the authorized root."""

    tool: str
    rule_id: str
    message: str
    path: str            # relative to the authorized root
    start_line: int
    end_line: int
    cwe: str
    level: str
    snippet_digest: str  # digest of the located text, never the text itself

    def to_dict(self) -> Dict[str, Any]:
        return {
            "tool": self.tool,
            "rule_id": self.rule_id,
            "message": self.message[:500],
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "cwe": self.cwe,
            "level": self.level,
            "snippet_digest": self.snippet_digest,
            "verdict": HYPOTHESIS_VERDICT,
        }


@dataclass(frozen=True)
class RuntimeEvidenceRequirement:
    """What a runtime observation would have to show.  Not a finding."""

    requirement_id: str
    hypothesis_ref: str
    source: SourceEvidence
    family: str
    capability_id: str
    route: str
    parameter: str
    link_status: str            # "ast" | "unlinked"
    link_basis: str
    required_observations: Tuple[str, ...]
    verification_path: str
    blocked_reason: str = ""
    verdict: str = HYPOTHESIS_VERDICT

    def __post_init__(self):
        if self.verdict != HYPOTHESIS_VERDICT:
            raise ValueError(
                "a static requirement may only carry %r; got %r"
                % (HYPOTHESIS_VERDICT, self.verdict))

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": REQUIREMENT_SCHEMA,
            "requirement_id": self.requirement_id,
            "hypothesis_ref": self.hypothesis_ref,
            "source": self.source.to_dict(),
            "family": self.family,
            "capability_id": self.capability_id,
            "route": self.route,
            "parameter": self.parameter,
            "link_status": self.link_status,
            "link_basis": self.link_basis,
            "required_observations": list(self.required_observations),
            "verification_path": self.verification_path,
            "blocked_reason": self.blocked_reason,
            "runtime_requirement_only": True,
            "verdict": self.verdict,
        }


# ---------------------------------------------------------------------------
# AST route/parameter linking
# ---------------------------------------------------------------------------


def _call_name(node: ast.AST) -> str:
    if isinstance(node, ast.Attribute):
        return node.attr
    if isinstance(node, ast.Name):
        return node.id
    return ""


def _string_arg(node: ast.Call) -> str:
    if node.args and isinstance(node.args[0], ast.Constant) and \
            isinstance(node.args[0].value, str):
        return node.args[0].value
    return ""


def _route_of(function: ast.AST) -> Tuple[str, int]:
    for decorator in getattr(function, "decorator_list", []) or []:
        call = decorator if isinstance(decorator, ast.Call) else None
        if call is None:
            continue
        name = _call_name(call.func).lower()
        if name in ("route", "get", "post", "put", "patch", "delete"):
            route = _string_arg(call)
            if route:
                return route, int(getattr(decorator, "lineno", 0) or 0)
    return "", 0


def _request_parameters(function: ast.AST) -> Tuple[str, ...]:
    """Parameter names read from Flask/Django request objects in one view."""
    found: List[str] = []

    def add(value: str) -> None:
        if value and value not in found:
            found.append(value)

    for node in ast.walk(function):
        if isinstance(node, ast.Call):
            func = node.func
            # request.args.get("q") / request.form.get("q") / request.json.get("q")
            if isinstance(func, ast.Attribute) and func.attr == "get" and \
                    isinstance(func.value, ast.Attribute) and \
                    func.value.attr in ("args", "form", "values", "json", "GET", "POST"):
                if node.args and isinstance(node.args[0], ast.Constant) and \
                        isinstance(node.args[0].value, str):
                    add(node.args[0].value)
            # request.get_json().get("q")
            if isinstance(func, ast.Attribute) and func.attr == "get" and \
                    isinstance(func.value, ast.Call) and \
                    _call_name(func.value.func) == "get_json":
                if node.args and isinstance(node.args[0], ast.Constant) and \
                        isinstance(node.args[0].value, str):
                    add(node.args[0].value)
        # request.args["q"]
        if isinstance(node, ast.Subscript) and isinstance(node.value, ast.Attribute) and \
                node.value.attr in ("args", "form", "values", "json", "GET", "POST"):
            sl = node.slice
            if isinstance(sl, ast.Constant) and isinstance(sl.value, str):
                add(sl.value)
    return tuple(found)


def _link_python(path: Path, start_line: int) -> Tuple[str, str, str, str]:
    """Return ``(route, parameter, link_status, link_basis)`` for a finding."""
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(source)
    except (OSError, SyntaxError) as exc:
        return ("", "", "unlinked",
                "the file could not be parsed: %s" % type(exc).__name__)
    best = None
    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        begin = int(getattr(node, "lineno", 0) or 0)
        end = int(getattr(node, "end_lineno", begin) or begin)
        if begin and begin <= start_line <= end:
            if best is None or begin > best[0]:
                best = (begin, node)
    if best is None:
        return ("", "", "unlinked",
                "no Python function encloses line %d" % start_line)
    function = best[1]
    route, decorator_line = _route_of(function)
    parameters = _request_parameters(function)
    if route:
        basis = ("function %s at line %d; route decorator at line %d"
                 % (function.name, function.lineno, decorator_line))
        if parameters:
            basis += "; request parameter(s): %s" % ", ".join(parameters)
        return (route, parameters[0] if parameters else "", "ast", basis)
    if parameters:
        return ("", parameters[0], "ast",
                "function %s reads request parameter %s but declares no route"
                % (function.name, parameters[0]))
    return ("", "", "unlinked",
            "function %s declares no route and reads no request parameter"
            % function.name)


# ---------------------------------------------------------------------------
# SARIF
# ---------------------------------------------------------------------------


def _resolve_inside(root: Path, uri: str, *, base_uri: str = "") -> Optional[Path]:
    """Resolve a SARIF artifact URI inside ``root``; None when outside.

    SARIF URIs are relative to the analyzer's scan base (Semgrep labels it
    ``%SRCROOT%`` and may not emit ``originalUriBaseIds``), which can be an
    ancestor of the authorized subtree.  Candidates are therefore tried
    against the declared base, the root itself and up to four ancestors of the
    root.  Every candidate is containment-checked against ``root`` before it is
    accepted, so an ancestor guess can never read outside the authorization.
    """
    text = str(uri or "").strip()
    if not text:
        return None
    if text.startswith("file://"):
        text = text[len("file://"):]
    root_resolved = Path(root).resolve()
    candidates: List[Path] = []
    base_text = str(base_uri or "").strip()
    if base_text.startswith("file://"):
        base_text = base_text[len("file://"):]
    if base_text:
        base = Path(base_text)
        candidates.append(base / text if not Path(text).is_absolute() else Path(text))
    path = Path(text)
    if path.is_absolute():
        candidates.append(path)
    else:
        current = root_resolved
        for _ in range(5):
            candidates.append(current / text)
            if current.parent == current:
                break
            current = current.parent
    for candidate in candidates:
        try:
            resolved = candidate.resolve()
            resolved.relative_to(root_resolved)
        except (OSError, ValueError):
            continue
        if resolved.is_file():
            return resolved
    return None


def parse_sarif(document: Mapping[str, Any], *, authorized_root: str | Path,
                default_tool: str = "semgrep") -> Tuple[List[SourceEvidence], List[Dict[str, Any]]]:
    """Parse SARIF 2.1.0 into source evidence, refusing out-of-root locations.

    Returns ``(evidence, refusals)``.  A refusal names the URI and the reason,
    never the file's contents.
    """
    root = Path(authorized_root)
    evidence: List[SourceEvidence] = []
    refusals: List[Dict[str, Any]] = []
    runs = document.get("runs") if isinstance(document, Mapping) else None
    for run in runs or ():
        if not isinstance(run, Mapping):
            continue
        tool = default_tool
        driver = ((run.get("tool") or {}).get("driver") or {})
        if isinstance(driver, Mapping) and driver.get("name"):
            tool = str(driver["name"]).lower()
        rules = {}
        for rule in (driver.get("rules") or ()) if isinstance(driver, Mapping) else ():
            if isinstance(rule, Mapping) and rule.get("id"):
                rules[str(rule["id"])] = rule
        uri_bases = dict(run.get("originalUriBaseIds") or {})
        for result in run.get("results") or ():
            if not isinstance(result, Mapping):
                continue
            rule_id = str(result.get("ruleId") or "")
            rule = rules.get(rule_id, {})
            properties = dict(rule.get("properties") or {})
            properties.update(dict(result.get("properties") or {}))
            tags = [str(tag) for tag in properties.get("tags") or ()]
            cwe = str(properties.get("cwe") or "")
            if not cwe:
                for tag in tags:
                    if "cwe" in tag.lower():
                        cwe = tag
                        break
            message = str(((result.get("message") or {}).get("text")) or "")
            level = str(result.get("level") or "warning")
            for location in result.get("locations") or ():
                physical = ((location or {}).get("physicalLocation") or {})
                artifact = (physical.get("artifactLocation") or {})
                uri = artifact.get("uri", "")
                base_id = str(artifact.get("uriBaseId", "") or "")
                base_entry = uri_bases.get(base_id) if base_id else None
                base_uri = str((base_entry or {}).get("uri", "") or "") \
                    if isinstance(base_entry, Mapping) else ""
                resolved = _resolve_inside(root, uri, base_uri=base_uri)
                if resolved is None:
                    refusals.append({
                        "uri": str(uri),
                        "reason": "the location is absent or outside the "
                                  "authorized source root",
                    })
                    continue
                region = physical.get("region") or {}
                start = int(region.get("startLine") or 0)
                end = int(region.get("endLine") or start)
                try:
                    text = resolved.read_text(encoding="utf-8", errors="replace")
                except OSError:
                    text = ""
                snippet = ""
                if text and start > 0:
                    lines = text.splitlines()
                    snippet = "\n".join(lines[max(0, start - 1):max(0, end)])
                evidence.append(SourceEvidence(
                    tool=tool,
                    rule_id=rule_id,
                    message=message,
                    path=str(resolved.relative_to(root.resolve())).replace("\\", "/"),
                    start_line=start,
                    end_line=end,
                    cwe=cwe or "",
                    level=level,
                    snippet_digest=hashlib.sha256(
                        snippet.encode("utf-8")).hexdigest()[:32] if snippet else "",
                ))
    return evidence, refusals


# ---------------------------------------------------------------------------
# Requirement construction
# ---------------------------------------------------------------------------


def _digest(value: str, length: int = 20) -> str:
    return hashlib.sha256(value.encode("utf-8")).hexdigest()[:length]


def requirements_from_evidence(
        evidence: Iterable[SourceEvidence], *,
        authorized_root: str | Path) -> List[RuntimeEvidenceRequirement]:
    """Translate findings into runtime evidence requirements, deterministically."""
    root = Path(authorized_root)
    requirements: List[RuntimeEvidenceRequirement] = []
    for item in evidence:
        family = family_for_rule(item.rule_id, (item.cwe,))
        target = FAMILY_TARGETS.get(family, FAMILY_TARGETS["unknown"])
        route, parameter, link_status, link_basis = ("", "", "unlinked", "")
        path = root / item.path
        if path.suffix.lower() == ".py":
            route, parameter, link_status, link_basis = _link_python(
                path, item.start_line)
        else:
            link_basis = ("no AST route link for %s" % (path.suffix or "this file"))
        material = "|".join((item.rule_id, item.path, str(item.start_line),
                             route, parameter, family))
        requirement_id = "req-" + _digest(material)
        hypothesis_ref = "hyp-" + _digest("hypothesis|" + material)
        verification_path = (
            "application_surface(route=%r, parameter=%r) -> "
            "campaign_preparation.prepare -> guardian.check_authorization -> "
            "controlled_execution -> runner -> "
            "multi_class_research.analyze_family_evidence(capability=%r)"
            % (route, parameter, target.capability_id or "none"))
        requirements.append(RuntimeEvidenceRequirement(
            requirement_id=requirement_id,
            hypothesis_ref=hypothesis_ref,
            source=item,
            family=family,
            capability_id=target.capability_id,
            route=route,
            parameter=parameter,
            link_status=link_status,
            link_basis=link_basis,
            required_observations=target.required_observations,
            verification_path=verification_path,
            blocked_reason=target.blocked_reason,
        ))
    requirements.sort(key=lambda row: (row.source.path, row.source.start_line,
                                       row.requirement_id))
    return requirements


# ---------------------------------------------------------------------------
# Local tool execution
# ---------------------------------------------------------------------------


def _which(binary: str) -> str:
    return shutil.which(binary) or ""


def _tool_version(binary: str) -> str:
    for args in ((binary, "--version"), (binary, "version")):
        try:
            proc = subprocess.run(
                list(args), capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.SubprocessError):
            continue
        text = (proc.stdout or proc.stderr or "").strip().splitlines()
        if text:
            return text[0][:200]
    return ""


def detect_tools() -> Dict[str, Dict[str, str]]:
    found: Dict[str, Dict[str, str]] = {}
    for name in ("semgrep", "codeql"):
        binary = _which(name)
        found[name] = {
            "path": binary,
            "version": _tool_version(binary) if binary else "",
            "available": bool(binary),
        }
    return found


def run_semgrep(source_root: str | Path, *,
                rules_path: str | Path = DEFAULT_RULES,
                semgrep_bin: str = "",
                timeout: int = 600,
                report_path: str | Path = "") -> Dict[str, Any]:
    """Run Semgrep locally with a local ruleset and metrics disabled.

    No registry config and no version check: the analysis is local and does not
    send source anywhere.  A missing binary is an explicit ``tool_unavailable``
    with the smallest unblock, never a silent empty result.
    """
    binary = semgrep_bin or _which("semgrep")
    if not binary:
        return {
            "status": "tool_unavailable",
            "tool": "semgrep",
            "unblock": ("install Semgrep into an isolated environment "
                        "(python -m venv <dir>; pip install semgrep) and put "
                        "it on PATH, or pass --semgrep-bin"),
            "findings": 0,
        }
    rules = Path(rules_path)
    if not rules.is_file():
        return {"status": "rules_unavailable", "tool": "semgrep",
                "rules": str(rules), "findings": 0,
                "unblock": "provide a local Semgrep rules file"}
    output = Path(report_path) if report_path else (
        Path(tempfile.mkdtemp(prefix="w6-semgrep-")) / "semgrep.sarif")
    output.parent.mkdir(parents=True, exist_ok=True)
    env = dict(os.environ)
    env["SEMGREP_SEND_METRICS"] = "off"
    env["SEMGREP_ENABLE_VERSION_CHECK"] = "0"
    command = [
        binary, "--config", str(rules), "--sarif", "--output", str(output),
        "--metrics", "off", "--disable-version-check", "--quiet",
        str(Path(source_root).resolve()),
    ]
    started = __import__("time").monotonic()
    try:
        proc = subprocess.run(
            command, capture_output=True, text=True, timeout=timeout, env=env,
            cwd=str(Path(source_root).resolve()))
    except subprocess.TimeoutExpired:
        return {"status": "timed_out", "tool": "semgrep",
                "command": command, "findings": 0}
    except OSError as exc:
        return {"status": "failed", "tool": "semgrep",
                "reason": type(exc).__name__, "findings": 0}
    elapsed = round(__import__("time").monotonic() - started, 3)
    status = "ok" if output.is_file() else "failed"
    return {
        "status": status,
        "tool": "semgrep",
        "command": command,
        "metrics": "off",
        "elapsed_seconds": elapsed,
        "returncode": proc.returncode,
        "sarif_path": str(output),
        "stderr_tail": (proc.stderr or "").strip().splitlines()[-5:],
    }


def run_codeql(source_root: str | Path, *,
               language: str = "python",
               query_spec: str = "",
               codeql_bin: str = "",
               database_dir: str | Path = "",
               timeout: int = 1800,
               allow_network_fetch: bool = False) -> Dict[str, Any]:
    """Run CodeQL locally only with a local query pack.

    ``query_spec`` must name a local suite/pack unless the operator has
    separately authorized a network fetch, because the default query packs are
    downloaded from a registry.  Creating the database itself is local.
    """
    binary = codeql_bin or _which("codeql")
    if not binary:
        return {
            "status": "tool_unavailable",
            "tool": "codeql",
            "findings": 0,
            "unblock": ("download the CodeQL CLI bundle from GitHub, put "
                        "codeql on PATH, and provide a local query pack; "
                        "REA never installs it"),
        }
    if not query_spec:
        return {"status": "query_pack_required", "tool": "codeql",
                "findings": 0,
                "unblock": ("pass a local query suite/pack path; the built-in "
                            "packs are fetched from a registry and this "
                            "workstream is offline unless separately authorized")}
    local_pack = Path(query_spec)
    if not local_pack.exists() and not allow_network_fetch:
        return {"status": "query_pack_required", "tool": "codeql",
                "query_spec": query_spec, "findings": 0,
                "unblock": ("the query spec is not a local path and network "
                            "fetch is not authorized")}
    database = Path(database_dir) if database_dir else (
        Path(tempfile.mkdtemp(prefix="w6-codeql-db-")))
    create = [binary, "database", "create", str(database),
              "--language=%s" % language,
              "--source-root", str(Path(source_root).resolve()),
              "--overwrite"]
    analyze = [binary, "database", "analyze", str(database), str(query_spec),
               "--format=sarif-latest", "--output",
               str(Path(tempfile.mkdtemp(prefix="w6-codeql-out-")) / "codeql.sarif")]
    try:
        created = subprocess.run(
            create, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "failed", "tool": "codeql", "stage": "database_create",
                "reason": type(exc).__name__, "findings": 0}
    if created.returncode != 0:
        return {"status": "failed", "tool": "codeql", "stage": "database_create",
                "returncode": created.returncode,
                "stderr_tail": (created.stderr or "").strip().splitlines()[-5:],
                "findings": 0}
    try:
        analyzed = subprocess.run(
            analyze, capture_output=True, text=True, timeout=timeout)
    except (OSError, subprocess.SubprocessError) as exc:
        return {"status": "failed", "tool": "codeql", "stage": "analyze",
                "reason": type(exc).__name__, "findings": 0}
    sarif_path = analyze[analyze.index("--output") + 1]
    return {
        "status": "ok" if Path(sarif_path).is_file() else "failed",
        "tool": "codeql",
        "database": str(database),
        "query_spec": str(query_spec),
        "sarif_path": sarif_path,
        "returncode": analyzed.returncode,
        "stderr_tail": (analyzed.stderr or "").strip().splitlines()[-5:],
    }


# ---------------------------------------------------------------------------
# Evaluation report
# ---------------------------------------------------------------------------


def analyze_source(
        source_root: str | Path, *,
        output_dir: Optional[str | Path] = None,
        sarif_path: str | Path = "",
        rules_path: str | Path = DEFAULT_RULES,
        run_tools: bool = True,
        semgrep_bin: str = "",
        codeql_query_spec: str = "",
        codeql_bin: str = "",
        allow_network_fetch: bool = False) -> Dict[str, Any]:
    """Produce the source-analysis report and (optionally) write it as JSON."""
    root = Path(source_root)
    if not root.is_dir():
        raise ValueError("the authorized source root is not a directory: %s" % root)
    tools = detect_tools()
    if semgrep_bin:
        tools["semgrep"]["path"] = semgrep_bin
        tools["semgrep"]["available"] = True
    if codeql_bin:
        tools["codeql"]["path"] = codeql_bin
        tools["codeql"]["available"] = True

    executions: Dict[str, Any] = {}
    documents: List[Dict[str, Any]] = []
    if sarif_path:
        documents.append(json.loads(Path(sarif_path).read_text(encoding="utf-8")))
        executions["sarif_input"] = {"status": "parsed", "path": str(sarif_path)}
    elif run_tools and tools["semgrep"]["available"]:
        out = (Path(output_dir) / "semgrep.sarif") if output_dir else ""
        execution = run_semgrep(root, rules_path=rules_path,
                                semgrep_bin=semgrep_bin, report_path=out)
        executions["semgrep"] = execution
        if execution.get("sarif_path") and Path(execution["sarif_path"]).is_file():
            documents.append(json.loads(
                Path(execution["sarif_path"]).read_text(encoding="utf-8")))
    else:
        executions["semgrep"] = {
            "status": "not_run",
            "reason": ("the binary is absent" if not tools["semgrep"]["available"]
                       else "tool execution was disabled"),
            "unblock": "install Semgrep in an isolated environment and put it on PATH",
        }

    if run_tools and tools["codeql"]["available"]:
        executions["codeql"] = run_codeql(
            root, query_spec=codeql_query_spec, codeql_bin=codeql_bin,
            allow_network_fetch=allow_network_fetch)
        if executions["codeql"].get("sarif_path") and \
                Path(executions["codeql"]["sarif_path"]).is_file():
            documents.append(json.loads(
                Path(executions["codeql"]["sarif_path"]).read_text(encoding="utf-8")))
    else:
        executions["codeql"] = {
            "status": "not_run",
            "reason": ("the binary is absent" if not tools["codeql"]["available"]
                       else "tool execution was disabled"),
            "unblock": ("download the CodeQL CLI bundle, put codeql on PATH, and "
                        "provide a local query pack; the analysis stays offline"),
        }

    evidence: List[SourceEvidence] = []
    refusals: List[Dict[str, Any]] = []
    for document in documents:
        found, refused = parse_sarif(document, authorized_root=root)
        evidence.extend(found)
        refusals.extend(refused)

    # De-duplicate identical (rule, path, line) findings across tools.
    unique: Dict[Tuple[str, str, int, str], SourceEvidence] = {}
    for item in evidence:
        key = (item.rule_id, item.path, item.start_line, item.cwe)
        unique.setdefault(key, item)
    evidence = list(unique.values())

    requirements = requirements_from_evidence(evidence, authorized_root=root)
    by_family: Dict[str, int] = {}
    for requirement in requirements:
        by_family[requirement.family] = by_family.get(requirement.family, 0) + 1
    blocked = [r.to_dict() for r in requirements if r.blocked_reason]
    unlinked = [r.requirement_id for r in requirements
                if r.link_status != "ast"]

    report = {
        "schema_version": SCHEMA_VERSION,
        "generated_utc": __import__("time").strftime(
            "%Y-%m-%dT%H:%M:%SZ", __import__("time").gmtime()),
        "authorized_root": str(root.resolve()),
        "tools": tools,
        "executions": executions,
        "findings": {
            "count": len(evidence),
            "by_family": dict(sorted(by_family.items())),
            "refused_locations": refusals,
            "source": [item.to_dict() for item in evidence],
        },
        "requirements": {
            "count": len(requirements),
            "unlinked_count": len(unlinked),
            "blocked_count": len(blocked),
            "blocked": blocked,
            "items": [requirement.to_dict() for requirement in requirements],
        },
        "verdict_policy": (
            "every requirement is an unverified hypothesis; static analysis "
            "never produces a vulnerability verdict"),
        "network_policy": (
            "Semgrep runs with --metrics off, version checks disabled and a "
            "local ruleset; CodeQL requires a local query pack unless the "
            "operator separately authorizes a fetch"),
        "limitations": [
            "CWE-to-capability mapping is a hypothesis router, not a detector",
            "route/parameter linking uses the Python AST in the finding's own "
            "file; cross-file flows are reported unlinked",
            "no target is contacted and no runtime evidence is created here",
        ],
    }
    if output_dir:
        path = Path(output_dir) / "source-analysis-report.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(report, indent=2, sort_keys=True),
                        encoding="utf-8")
        report["report_path"] = str(path)
    return report


# ---------------------------------------------------------------------------
# Contract checks and CLI
# ---------------------------------------------------------------------------


def validate_source_analysis_contract() -> Tuple[str, ...]:
    """Static invariants: every mapped family has a target and observations."""
    problems: List[str] = []
    for family in set(CWE_FAMILIES.values()) | {"unknown"}:
        if family not in FAMILY_TARGETS:
            problems.append("family %s has no target entry" % family)
    for family, target in FAMILY_TARGETS.items():
        if target.blocked:
            if not target.blocked_reason:
                problems.append("blocked family %s has no reason" % family)
        elif not target.required_observations:
            problems.append("family %s has no required observations" % family)
    if HYPOTHESIS_VERDICT in ("confirmed", "verified", "vulnerability"):
        problems.append("the hypothesis verdict must not be a finding verdict")
    try:
        from agent.multi_class_research import CAPABILITY_FAMILIES
        known = set(CAPABILITY_FAMILIES)
    except Exception:  # noqa: BLE001 - registry absent is not a mapping error
        known = set()
    for family, target in FAMILY_TARGETS.items():
        if target.capability_id and known and target.capability_id not in known:
            problems.append("family %s names unregistered capability %s"
                            % (family, target.capability_id))
    return tuple(problems)


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Translate local static findings into runtime evidence "
                    "requirements (never verdicts).")
    parser.add_argument("--root", default=".", help="authorized source root")
    parser.add_argument("--output", default="", help="report directory")
    parser.add_argument("--sarif", default="",
                        help="parse an existing SARIF file instead of running a tool")
    parser.add_argument("--rules", default=str(DEFAULT_RULES),
                        help="local Semgrep rules file")
    parser.add_argument("--no-run", action="store_true",
                        help="detect tools and parse inputs, run nothing")
    parser.add_argument("--semgrep-bin", default="")
    parser.add_argument("--codeql-bin", default="")
    parser.add_argument("--codeql-query-spec", default="")
    parser.add_argument("--allow-network-fetch", action="store_true",
                        help="authorize CodeQL to fetch a remote query pack")
    args = parser.parse_args(argv)
    report = analyze_source(
        args.root, output_dir=args.output or None, sarif_path=args.sarif,
        rules_path=args.rules, run_tools=not args.no_run,
        semgrep_bin=args.semgrep_bin, codeql_bin=args.codeql_bin,
        codeql_query_spec=args.codeql_query_spec,
        allow_network_fetch=args.allow_network_fetch)
    print("W6 SOURCE ANALYSIS %s" % report["schema_version"])
    print("authorized root: %s" % report["authorized_root"])
    for name, tool in report["tools"].items():
        print("%-8s %s" % (name, tool["version"] or "absent"))
    for name, execution in report["executions"].items():
        print("%-8s %s" % (name, execution.get("status", "")))
    print("findings: %d  requirements: %d  unlinked: %d  blocked: %d"
          % (report["findings"]["count"], report["requirements"]["count"],
             report["requirements"]["unlinked_count"],
             report["requirements"]["blocked_count"]))
    if report.get("report_path"):
        print("report: %s" % report["report_path"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
