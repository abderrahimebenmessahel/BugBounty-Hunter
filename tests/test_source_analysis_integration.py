"""Tests for the local source-assisted research integration.

The properties pinned here are the ones the charter makes non-negotiable:

* a static finding is translated into a runtime evidence requirement and
  **never** into a verdict;
* a SARIF location outside the authorized root is refused, not read;
* a route/parameter is linked from the Python AST or declared unlinked --
  never guessed;
* a family with no production capability is reported blocked with its reason;
* a missing analyzer is an explicit ``tool_unavailable`` with an unblock, not
  an empty "clean" result.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import pytest

from tools.verify_source_analysis import (
    FAMILY_TARGETS, HYPOTHESIS_VERDICT, analyze_source, detect_tools,
    family_for_cwe, parse_sarif, requirements_from_evidence, run_semgrep,
    validate_source_analysis_contract,
)


def _sarif(uri: str, *, line: int = 1, rule_id: str = "tools.semgrep_rules.w6-reflected-xss",
           cwe: str = "CWE-79: Improper Neutralization of Input During Web Page "
                      "Generation ('Cross-site Scripting')") -> dict:
    return {
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {
                "name": "Semgrep",
                "rules": [{"id": rule_id, "properties": {"tags": [cwe]}}],
            }},
            "results": [{
                "ruleId": rule_id,
                "level": "warning",
                "message": {"text": "a request value may reach a sink"},
                "locations": [{"physicalLocation": {
                    "artifactLocation": {"uri": uri},
                    "region": {"startLine": line, "endLine": line},
                }}],
            }],
        }],
    }


APP_SOURCE = '''\
from flask import Flask, request, render_template_string, redirect

app = Flask(__name__)


@app.route("/search")
def search():
    q = request.args.get("q")
    return render_template_string("<div>" + q + "</div>")


@app.route("/go")
def go():
    target = request.args.get("next")
    return redirect(target)


def helper(value):
    return value + "!"
'''


def test_contract_is_valid():
    assert validate_source_analysis_contract() == ()
    assert HYPOTHESIS_VERDICT == "unverified_hypothesis"


@pytest.mark.parametrize("cwe,family", [
    ("CWE-79: Cross-site Scripting", "xss_reflection"),
    ("CWE-89: SQL Injection", "sql_injection"),
    ("CWE-639: Authorization Bypass", "access_control"),
    ("CWE-601: Open Redirect", "open_redirect"),
    ("CWE-942: CORS", "cors_misconfiguration"),
    ("CWE-798: Hard-coded Credentials", "hardcoded_secret"),
    ("CWE-000: something else", "unknown"),
])
def test_cwe_mapping(cwe, family):
    assert family_for_cwe(cwe) == family


def test_out_of_root_locations_are_refused(tmp_path):
    root = tmp_path / "authorized"
    root.mkdir()
    (root / "inside.py").write_text("x = 1\n", encoding="utf-8")
    outside = tmp_path / "outside.py"
    outside.write_text("y = 2\n", encoding="utf-8")

    inside, refused_inside = parse_sarif(
        _sarif("inside.py"), authorized_root=root)
    assert len(inside) == 1 and not refused_inside

    outside_evidence, refused_outside = parse_sarif(
        _sarif("../outside.py"), authorized_root=root)
    assert outside_evidence == []
    assert refused_outside and "outside" in refused_outside[0]["reason"]

    absolute_evidence, absolute_refused = parse_sarif(
        _sarif(str(outside)), authorized_root=root)
    assert absolute_evidence == []
    assert absolute_refused


def test_requirements_never_carry_a_vulnerability_verdict(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    evidence, _ = parse_sarif(_sarif("app.py", line=8), authorized_root=root)
    requirements = requirements_from_evidence(evidence, authorized_root=root)
    assert requirements
    for requirement in requirements:
        assert requirement.verdict == HYPOTHESIS_VERDICT
        payload = json.dumps(requirement.to_dict())
        assert "vulnerability_confirmed" not in payload
        assert '"confirmed"' not in payload
        assert requirement.to_dict()["runtime_requirement_only"] is True


def test_route_and_parameter_are_linked_from_the_ast(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    evidence, _ = parse_sarif(_sarif("app.py", line=8), authorized_root=root)
    requirement = requirements_from_evidence(
        evidence, authorized_root=root)[0]
    assert requirement.route == "/search"
    assert requirement.parameter == "q"
    assert requirement.link_status == "ast"
    assert requirement.capability_id == "controlled_reflection_context_observation"
    assert requirement.required_observations


def test_an_unlinkable_finding_is_reported_not_guessed(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    # Line 19 is inside ``helper``: no route decorator, no request parameter.
    evidence, _ = parse_sarif(_sarif("app.py", line=19), authorized_root=root)
    requirement = requirements_from_evidence(evidence, authorized_root=root)[0]
    assert requirement.route == ""
    assert requirement.parameter == ""
    assert requirement.link_status == "unlinked"
    assert "no route" in requirement.link_basis


@pytest.mark.parametrize("cwe,family", [
    ("CWE-942: CORS", "cors_misconfiguration"),
    ("CWE-22: Path Traversal", "path_traversal"),
    ("CWE-798: Hard-coded Credentials", "hardcoded_secret"),
])
def test_families_without_a_production_capability_are_blocked(tmp_path, cwe, family):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    rule = "tools.semgrep_rules.w6-test-%s" % family
    evidence, _ = parse_sarif(
        _sarif("app.py", line=8, rule_id=rule, cwe=cwe), authorized_root=root)
    requirement = requirements_from_evidence(
        evidence, authorized_root=root)[0]
    assert requirement.family == family
    assert requirement.capability_id == ""
    assert requirement.blocked_reason
    assert FAMILY_TARGETS[family].blocked


def test_missing_semgrep_is_explicit(monkeypatch, tmp_path):
    monkeypatch.setattr("tools.verify_source_analysis._which", lambda name: "")
    result = run_semgrep(tmp_path)
    assert result["status"] == "tool_unavailable"
    assert result["findings"] == 0
    assert "unblock" in result and result["unblock"]


def test_missing_codeql_is_explicit():
    tools = detect_tools()
    assert set(tools) == {"semgrep", "codeql"}
    for tool in tools.values():
        assert "available" in tool


def test_analysis_report_is_serializable_and_honest(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    sarif = tmp_path / "input.sarif"
    sarif.write_text(json.dumps(_sarif("app.py", line=8)), encoding="utf-8")
    output = tmp_path / "out"
    report = analyze_source(
        root, output_dir=output, sarif_path=sarif, run_tools=False)
    assert report["findings"]["count"] == 1
    assert report["requirements"]["count"] == 1
    assert report["requirements"]["items"][0]["verdict"] == HYPOTHESIS_VERDICT
    written = json.loads(
        (output / "source-analysis-report.json").read_text(encoding="utf-8"))
    assert written["schema_version"] == report["schema_version"]
    assert written["verdict_policy"]


@pytest.mark.skipif(
    not os.environ.get("BBH_SEMGREP_BIN"),
    reason="set BBH_SEMGREP_BIN to run the live Semgrep evaluation")
def test_live_semgrep_on_the_minimal_corpus(tmp_path):
    root = tmp_path / "src"
    root.mkdir()
    (root / "app.py").write_text(APP_SOURCE, encoding="utf-8")
    rules = Path(__file__).resolve().parents[1] / "tools" / "semgrep_rules" / \
        "w6-source-hypotheses.yml"
    report = analyze_source(
        root, output_dir=tmp_path / "out", rules_path=rules,
        semgrep_bin=os.environ["BBH_SEMGREP_BIN"])
    assert report["executions"]["semgrep"]["status"] == "ok"
    assert report["findings"]["count"] >= 1
    for item in report["requirements"]["items"]:
        assert item["verdict"] == HYPOTHESIS_VERDICT
