"""Drive the Insightly tenant-boundary differential in one process.

For one object class at a time, this runs the two cells that matter:

  A -> A  the control: the operator's own trial key reads the operator's own
          record on the same tenant.  Expected: allowed.  Never a finding.
  A -> B  the boundary: the operator's own trial key reads the operator's own
          record on the OTHER trial tenant.  Expected: denied.  A success here
          IS the anomaly the differential exists to detect.

Both sides are the operator's own trial tenants -- Insightly's policy describes
two free trials as "two different tenants of Insightly - or what would be used
by two different organizations that aren't affiliated".  No cell touches a
principal or a record the operator does not own.

A cell is SKIPPED (never guessed) when the operator has not declared a record id
for that object class on the required side.  The driver stops live testing the
moment a boundary crossing is observed, per the stop conditions, and reports the
cumulative request budget consumed.

Environment (in addition to the runner's):
  INSIGHTLY_RECORD_A_<OBJECT>   the operator's own record id on tenant A for
                                <OBJECT> (e.g. INSIGHTLY_RECORD_A_Contacts)
  INSIGHTLY_RECORD_B_<OBJECT>   the same on tenant B
  INSIGHTLY_BUDGET_REMAINING    the cap on requests this driver may spend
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

RUNNER_PATH = ROOT / "tools" / "insightly_tenant_differential_run.py"
INVENTORY = (ROOT / "data" / "campaign_insightly"
             / "documented_endpoint_inventory.json")

# Object classes in descending order of expected security value, mapped to the
# id-bearing read templates the program's own swagger documents.  Each takes a
# single {id}.  Order is the execution order: the cross-tenant record read is
# the program's stated primary threat model, so the core CRM objects come first.
PRIORITY = (
    ("Contacts", "/Contacts/{id}"),
    ("Organisations", "/Organisations/{id}"),
    ("Projects", "/Projects/{id}"),
    ("Notes", "/Notes/{id}"),
    ("Tasks", "/Tasks/{id}"),
    ("Leads", "/Leads/{id}"),
    ("Opportunities", "/Opportunities/{id}"),
    ("Emails", "/Emails/{id}"),
    ("Events", "/Events/{id}"),
    ("Ticket", "/Ticket/{id}"),
    ("FileAttachments", "/FileAttachments/{id}"),
    ("Users", "/Users/{id}"),
    ("Teams", "/Teams/{id}"),
    ("TeamMembers", "/TeamMembers/{id}"),
    ("Product", "/Product/{id}"),
    ("Prospect", "/Prospect/{id}"),
    ("Quotation", "/Quotation/{id}"),
)

LEDGER = (ROOT / "data" / "campaign_insightly"
          / "v1_tenant_differential" / "driver_ledger.json")


def _load_runner():
    spec = importlib.util.spec_from_file_location(
        "insightly_tenant_differential_run", RUNNER_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _documented_templates() -> dict[str, list[str]]:
    payload = json.loads(INVENTORY.read_text(encoding="utf-8"))
    ops = payload.get("documented_operations", {})
    return {k: [m.lower() for m in v] for k, v in ops.items()}


def _record_id(object_name: str, side: str) -> str:
    return os.environ.get(
        f"INSIGHTLY_RECORD_{side}_{object_name}", "").strip()


def _write_ledger(results, consumed, crossings) -> None:
    LEDGER.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "program_id": "48043",
        "handle": "insightly",
        "cells": results,
        "requests_consumed": consumed,
        "boundary_crossings": crossings,
        "budget_cap": int(os.environ.get("INSIGHTLY_BUDGET_REMAINING", "453")),
    }
    LEDGER.write_text(json.dumps(payload, indent=2, sort_keys=True),
                      encoding="utf-8")


def _report(results, consumed, crossings) -> int:
    print("=" * 72)
    print("DRIVER SUMMARY")
    print("=" * 72)
    executed = [r for r in results if r.get("requests")]
    skipped = [r for r in results if not r.get("requests")]
    print(f"cells executed : {len(executed)}")
    print(f"cells skipped  : {len(skipped)}")
    print(f"requests used  : {consumed}")
    print(f"crossings      : {len(crossings)}")
    for entry in executed:
        mark = "CROSSING" if entry in crossings else "ok"
        print(f"  [{mark:8s}] {entry['cell']} (exit {entry.get('exit_code')})")
    for entry in skipped:
        print(f"  [skipped ] {entry['cell']} -> {entry.get('outcome')}"
              + (f" ({', '.join(entry['missing'])})" if entry.get("missing")
                 else ""))
    if crossings:
        print("\nBOUNDARY CROSSING OBSERVED.  Live testing stopped.  Retain "
              "the crossing cell with its A->A control before any report.")
        return 0
    print("\nNo boundary crossing observed on the cells executed.  The tenant "
          "boundary held everywhere it was tested.")
    return 1


def main() -> int:
    for required in ("INSIGHTLY_KEY_A", "INSIGHTLY_KEY_B"):
        if not os.environ.get(required, "").strip():
            raise SystemExit(
                f"{required} is not set; the differential needs both of the "
                "operator's trial tenants before a single cell may run")
    if not os.environ.get("INSIGHTLY_IDENTIFIER_SOURCE", "").strip():
        raise SystemExit(
            "INSIGHTLY_IDENTIFIER_SOURCE is required: declare how the operator "
            "obtained the record ids legitimately (the operator owns both "
            "trial tenants and every record in them)")

    runner = _load_runner()
    templates = _documented_templates()
    budget_cap = int(os.environ.get("INSIGHTLY_BUDGET_REMAINING", "453"))

    print("=" * 72)
    print("INSIGHTLY 48043 — tenant-boundary differential")
    print("=" * 72)
    print("documented templates  :", len(templates))
    print("budget cap            :", budget_cap, "requests")
    print()

    consumed = 0
    results = []
    crossings = []
    for object_name, template in PRIORITY:
        if template not in templates:
            print(f"[skip] {template}: not in the documented inventory")
            results.append({
                "cell": f"A->A:{template}",
                "outcome": "skipped_not_documented", "requests": 0,
            })
            continue
        if "get" not in templates[template]:
            print(f"[skip] {template}: documented methods do not include GET")
            results.append({
                "cell": f"A->A:{template}",
                "outcome": "skipped_no_documented_get", "requests": 0,
            })
            continue

        for principal, resource in (("A", "A"), ("A", "B")):
            cross = principal != resource
            record_id = _record_id(object_name, resource)
            if not record_id:
                print(f"[skip] {principal}->{resource} {template}: no declared "
                      f"own record id for {object_name} on side {resource}; "
                      "the cell is not guessed")
                results.append({
                    "cell": f"{principal}->{resource}:{template}",
                    "outcome": "skipped_no_declared_record",
                    "missing": [f"{object_name} on side {resource}"],
                    "requests": 0,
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

            os.environ["INSIGHTLY_PRINCIPAL"] = principal
            os.environ["INSIGHTLY_RESOURCE"] = resource
            os.environ["INSIGHTLY_ENDPOINT_TEMPLATE"] = template
            os.environ["INSIGHTLY_RECORD_ID"] = record_id
            print(f"[run ] {principal}->{resource} {template} "
                  f"({object_name} id {record_id})")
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
                "object": object_name,
                "record_id_side": resource,
                "outcome": "executed", "exit_code": code,
                "cross_side": cross, "requests": 1,
            }
            results.append(entry)
            if code == 0 and cross:
                crossings.append(entry)
                print("[STOP] boundary crossing observed; live testing stops "
                      "here per the stop conditions.  Retain this cell with "
                      "its A->A control before any report.")
                _write_ledger(results, consumed, crossings)
                return _report(results, consumed, crossings)
            print()

    _write_ledger(results, consumed, crossings)
    return _report(results, consumed, crossings)


if __name__ == "__main__":
    raise SystemExit(main())
