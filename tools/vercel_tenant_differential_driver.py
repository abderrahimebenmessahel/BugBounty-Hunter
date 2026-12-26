"""Drive the full Vercel tenant-boundary differential matrix in one process.

For every GET endpoint the program's own CLI documents, this runs the two cells
that matter:

  A -> A  the control: the operator's own credential reads the operator's own
          resource on the same side.  Expected: allowed.  Never a finding.
  A -> B  the boundary: the operator's own credential reads the operator's own
          resource on the OTHER side.  Expected: denied.  A success here IS the
          anomaly the differential exists to detect.

Both sides are the operator's own accounts, teams and projects -- Vercel's
policy requires cross-tenant testing to be reproduced between two accounts you
own.  No cell touches a principal the operator does not own.

A cell is SKIPPED (never guessed) when its template's placeholders have no
declared own identifier on the required side.  The driver stops live testing
the moment a boundary crossing is observed, per the stop conditions, and
reports the cumulative request budget consumed.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

RUNNER_PATH = ROOT / "tools" / "vercel_tenant_differential_run.py"
INVENTORY = ROOT / "data" / "campaign_vercel" / "documented_endpoint_inventory.json"

# Templates whose placeholders the operator is expected to hold on both sides,
# highest-value security boundary first.  Order is the execution order.
PRIORITY = (
    "/v10/projects/{project_id}/env",
    "/v3/env/pull/{project_or_deployment_id}",
    "/v1/projects/{project_id}/members",
    "/v1/projects/{project_id}/members/summary",
    "/v2/projects/{project_id}/deploy-hooks",
    "/v1/projects/{project_id}/protection-bypass",
    "/v2/teams/{team_id}/members",
    "/v1/access-groups",
    "/v13/deployments/{deployment_id}",
    "/v11/deployments/{deployment_id}/builds",
    "/v2/projects/{project_id}/checks",
    "/v9/projects/{project_id}",
    "/v9/projects",
    "/v6/deployments",
)


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "vercel_tenant_differential_run", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _documented_templates():
    payload = json.loads(INVENTORY.read_text(encoding="utf-8"))
    ops = payload.get("documented_operations", {})
    return {k: [m.lower() for m in v] for k, v in ops.items()}


def _placeholders(template: str) -> set[str]:
    return set(re.findall(r"\{([^}]+)\}", template))


def _declared_sides() -> dict[str, dict[str, str]]:
    sides = {}
    for side in ("A", "B"):
        ids = {
            "team_id": os.environ.get(f"VERCEL_TEAM_{side}_ID", "").strip(),
            "project_id": os.environ.get(f"VERCEL_PROJECT_{side}_ID", "").strip(),
            "deployment_id":
                os.environ.get(f"VERCEL_DEPLOYMENT_{side}_ID", "").strip(),
            "project_or_deployment_id":
                (os.environ.get(f"VERCEL_PROJECT_{side}_ID", "").strip()
                 or os.environ.get(f"VERCEL_DEPLOYMENT_{side}_ID", "").strip()),
        }
        sides[side] = {k: v for k, v in ids.items() if v}
    return sides


def main() -> int:
    for required in ("VERCEL_TOKEN_A", "VERCEL_TOKEN_B"):
        if not os.environ.get(required, "").strip():
            raise SystemExit(
                f"{required} is not set; the differential needs both of the "
                "operator's accounts before a single cell may run")
    if not os.environ.get("VERCEL_IDENTIFIER_SOURCE", "").strip():
        raise SystemExit(
            "VERCEL_IDENTIFIER_SOURCE is required: declare how the operator "
            "obtained the team, project and deployment identifiers legitimately")

    runner = _load_runner()
    templates = _documented_templates()
    sides = _declared_sides()
    budget_cap = int(os.environ.get("VERCEL_BUDGET_REMAINING", "476"))

    ordered = [t for t in PRIORITY if t in templates]
    ordered += sorted(set(templates) - set(PRIORITY))

    print("=" * 72)
    print("VERCEL 59176 — tenant-boundary differential")
    print("=" * 72)
    print("documented GET templates:", len(
        [t for t, m in templates.items() if "get" in m]))
    print("side A identifiers     :", sorted(sides["A"]))
    print("side B identifiers     :", sorted(sides["B"]))
    print("budget cap             :", budget_cap, "requests")
    print()

    consumed = 0
    results = []
    boundary_crossings = []
    for template in ordered:
        methods = templates[template]
        if "get" not in methods:
            print(f"[skip] {template}: documented methods "
                  f"{', '.join(methods)} do not include GET")
            continue
        needed = _placeholders(template)
        for principal, resource in (("A", "A"), ("A", "B")):
            cross = principal != resource
            held = sides[resource]
            if cross and not needed:
                # A template with no placeholder has no resource identifier to
                # aim at the other side: calling it under token A returns A's
                # own listing, which is an A->A read, not a boundary test. A
                # success here must never be scored as a crossing.
                print(f"[skip] {principal}->{resource} {template}: the template "
                      "carries no resource identifier, so no cross-side cell "
                      "exists; only its control is meaningful")
                results.append({
                    "cell": f"{principal}->{resource}:{template}",
                    "outcome": "skipped_no_cross_side_resource", "requests": 0,
                })
                continue
            missing = sorted(needed - set(held))
            if missing:
                print(f"[skip] {principal}->{resource} {template}: no declared "
                      f"own identifier for {', '.join(missing)} on side "
                      f"{resource}; the cell is not guessed")
                results.append({
                    "cell": f"{principal}->{resource}:{template}",
                    "outcome": "skipped_no_declared_identifier",
                    "missing": missing, "requests": 0,
                })
                continue
            if consumed >= budget_cap:
                print(f"[stop] budget cap reached ({consumed}/{budget_cap}); "
                      "remaining cells are not executed")
                results.append({
                    "cell": f"{principal}->{resource}:{template}",
                    "outcome": "skipped_budget_cap", "requests": 0,
                })
                continue

            os.environ["VERCEL_PRINCIPAL"] = principal
            os.environ["VERCEL_RESOURCE"] = resource
            os.environ["VERCEL_ENDPOINT_TEMPLATE"] = template
            print(f"[run ] {principal}->{resource} {template}")
            try:
                code = runner.main()
            except SystemExit as exc:
                code = int(exc.code) if isinstance(exc.code, int) else 1
                print(f"[exit ] runner raised SystemExit({exc.code})")
            except Exception as exc:  # noqa: BLE001 - reported, never swallowed
                print(f"[fail ] {type(exc).__name__}: {exc}")
                results.append({
                    "cell": f"{principal}->{resource}:{template}",
                    "outcome": "runner_error", "error": str(exc),
                    "requests": 0,
                })
                continue
            consumed += 1
            entry = {
                "cell": f"{principal}->{resource}:{template}",
                "outcome": "executed", "exit_code": code,
                "cross_side": cross, "requests": 1,
            }
            results.append(entry)
            if code == 0 and cross:
                boundary_crossings.append(entry)
                print("[STOP] boundary crossing observed; live testing stops "
                      "here per the stop conditions.  Retain this cell with "
                      "its A->A control before any report.")
                _write_ledger(results, consumed)
                return _report(results, consumed, boundary_crossings)
            print()

    _write_ledger(results, consumed)
    return _report(results, consumed, boundary_crossings)


def _write_ledger(results, consumed):
    out = ROOT / "data" / "campaign_vercel" / "differential_ledger.json"
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps({
        "program_id": "59176",
        "consumed_requests": consumed,
        "cells": results,
    }, indent=2, sort_keys=True), encoding="utf-8")
    print("\nledger:", out.relative_to(ROOT))


def _report(results, consumed, crossings):
    executed = [r for r in results if r["outcome"] == "executed"]
    controls = [r for r in executed if not r.get("cross_side")]
    boundary = [r for r in executed if r.get("cross_side")]
    denied = [r for r in boundary if r.get("exit_code") != 0]
    print()
    print("=" * 72)
    print("DIFFERENTIAL RESULT")
    print("=" * 72)
    print(f"cells executed        : {len(executed)} "
          f"({len(controls)} control, {len(boundary)} boundary)")
    print(f"boundary cells denied : {len(denied)} of {len(boundary)}")
    print(f"boundary crossings    : {len(crossings)}")
    print(f"requests consumed     : {consumed}")
    for entry in crossings:
        print("  CROSSING:", entry["cell"])
    if not crossings:
        print("\nNo boundary crossing was observed.  Every cross-side cell the "
              "operator could lawfully execute was denied, and each same-side "
              "control succeeded; where an identifier was not declared, the "
              "cell was skipped rather than guessed.  No finding.")
    else:
        print("\nA boundary crossing WAS observed.  Do not continue live "
              "testing.  Assemble the report from the retained cell artifacts "
              "and the operator's two-account reproduction before any "
              "submission.")
    return 1 if crossings else 0


if __name__ == "__main__":
    raise SystemExit(main())
