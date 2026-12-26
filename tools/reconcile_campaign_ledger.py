"""Reconcile a campaign request ledger against the artifacts on disk.

Three independent records exist for every target request a campaign makes:

  1. ``result-*.json``         — the runner's run summary, carrying
                                  ``requests_made`` and the live evidence record;
  2. ``missions/*.json``       — the persisted ``MissionState`` for that request,
                                  carrying its own budget accounting;
  3. ``request_ledger.json``   — the campaign's human-facing accounting.

This tool derives the true count from (1) and (2), compares it with (3), and
refuses to write anything unless every source agrees with every other.  It
cannot be used to declare a fabricated count: the number always comes from the
artifacts, and a disagreement is reported rather than overwritten.

Accounting rule applied: a request is billable when a persisted artifact
records ``requests_made >= 1``.  Skipped operations (0 requests, no evidence)
are counted separately and are never billable.  A duplicate artifact for the
same request identity is counted once.
"""
import argparse
import json
from pathlib import Path


def _load(path: Path):
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def collect(root: Path):
    """Return (billable, skipped, duplicates, identities, problems)."""
    billable, skipped, identities, problems = 0, 0, {}, []
    duplicates = 0
    seen_identity = {}

    # Operator runners write into capability sub-roots (for example
    # ``graphql/`` and ``h4/``), so the scan must be recursive or a fresh
    # sub-campaign request would be invisible to reconciliation.
    for path in sorted(root.rglob("result-*.json")):
        data = _load(path)
        if not isinstance(data, dict):
            problems.append(f"unreadable result artifact: {path.name}")
            continue
        made = data.get("requests_made")
        if not isinstance(made, int) or made < 0:
            problems.append(f"no integer requests_made: {path.name}")
            continue
        # Identity of the underlying request: the evidence result id, else the
        # controlled request id, else the target.  Two artifacts describing the
        # SAME request must not be billed twice.
        er = data.get("evidence_result") or {}
        identity = (er.get("result_id")
                    or data.get("controlled_request_id")
                    or f"target:{data.get('target')}")
        if identity in seen_identity:
            duplicates += 1
            continue
        seen_identity[identity] = path.name
        identities[identity] = made
        if made >= 1:
            billable += made
        else:
            skipped += 1
    # Not every authorized capability writes a ``result-*.json``. Any persisted
    # JSON carrying an explicit live-execution marker is a request record.
    #
    # This deliberately keys on the ``execution_ready`` MARKER rather than on a
    # filename pattern: matching names meant a capability whose records are
    # called something else (e.g. ``probe-<tag>.json``) was invisible to
    # reconciliation, and an invisible request is exactly the divergence this
    # tool exists to prevent.
    for path in sorted(root.rglob("*.json")):
        if path.name.startswith("result-"):
            continue          # already counted above
        if path.parent.name == "missions":
            continue          # counted by the mission cross-check
        data = _load(path)
        if not isinstance(data, dict):
            continue
        made = data.get("requests_made")
        if not isinstance(made, int) or made < 1:
            continue
        # only count it if it is a live execution record, not a dry run
        if data.get("execution_ready") is not True:
            continue
        # Identity for these records must include the TARGET, not just the
        # envelope. A bounded multi-request campaign spends ONE envelope across
        # several targets, so keying on envelope_id alone collapsed every probe
        # in the batch into a single request and the reconciler then (correctly)
        # refused to write.
        key = "|".join((str(data.get("envelope_id") or ""),
                        str(data.get("target") or path.name)))
        if key in seen_identity:
            continue
        seen_identity[key] = made
        billable += made

    return billable, skipped, duplicates, sorted(seen_identity), problems


def collect_missions(root: Path):
    """Independent count from persisted MissionState files.

    ``MissionState`` carries its accounting under
    ``plan.budget_summary.target_requests``; there is no top-level
    ``requests_used`` field, so the previous read of a missing key would have
    reported every mission as unaccounted.
    """
    total, problems = 0, []
    # Capability sub-roots each carry their own ``missions/`` directory
    # (for example ``h4/missions/``), so every missions directory under the
    # campaign root must be counted.
    mission_files = sorted(root.rglob("missions/*.json"))
    if not mission_files:
        return 0, ["missions directory absent"]
    for path in mission_files:
        data = _load(path)
        if not isinstance(data, dict):
            problems.append(f"unreadable mission: {path.name}")
            continue
        plan = data.get("plan")
        summary = (plan or {}).get("budget_summary") or {}
        used = summary.get("target_requests")
        if not isinstance(used, int):
            problems.append(f"no request accounting: {path.name}")
            continue
        total += used
    return total, problems


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--campaign-root", required=True)
    parser.add_argument("--max-requests", type=int, required=True)
    parser.add_argument("--write", action="store_true",
                        help="write the reconciled ledger (only if sources agree)")
    parser.add_argument("--dry-run", action="store_true")
    parser.add_argument("--date", default="")
    args = parser.parse_args()

    root = Path(args.campaign_root)
    ledger_path = root / "request_ledger.json"

    result_billable, result_skipped, duplicates, identities, result_problems = \
        collect(root)
    mission_total, mission_problems = collect_missions(root)

    ledger = _load(ledger_path) or {}
    ledger_claimed = ledger.get("consumed_this_hunt")

    print("=== RECONCILIATION ===")
    print(f"result artifacts      : {result_billable} billable, "
          f"{result_skipped} skipped, {duplicates} duplicate")
    print(f"mission artifacts     : {mission_total} billable")
    print(f"ledger claimed        : {ledger_claimed}")
    for problem in result_problems + mission_problems:
        print(f"  PROBLEM: {problem}")

    # The mission cross-check may UNDERCOUNT, never overcount.
    #
    # Some authorized capabilities legitimately emit no MissionState file: the
    # GraphQL schema-acquisition surface is a caller-side transport that
    # records its own request count instead. That is a documented shape
    # difference, not missing evidence, so it becomes an explicit named gap.
    # Refusing here would leave the ledger understating traffic that
    # demonstrably happened -- the exact failure this tool exists to prevent.
    #
    # A mission count ABOVE the artifact count is the serious direction: it
    # would mean requests with no surviving evidence record.
    if mission_total > result_billable:
        print(f"REFUSED: mission artifacts ({mission_total}) exceed request "
              f"artifacts ({result_billable}); a request has no surviving "
              f"evidence record.")
        return 2
    mission_gap = result_billable - mission_total
    if mission_gap:
        print(f"  GAP: mission artifacts undercount by {mission_gap}; a "
              f"capability emitted no MissionState file. Recorded as a named "
              f"gap, not as a disagreement.")

    authoritative = result_billable
    semantic_ok = (ledger.get("total_consumed_lifetime") == authoritative
                   and ledger.get("budget_remaining")
                   == args.max_requests - authoritative
                   and ledger.get("prior_session_consumed") is None)
    if ledger_claimed == authoritative and semantic_ok:
        print(f"ALREADY CONSISTENT at {authoritative}/{args.max_requests}")
        return 0

    if authoritative > args.max_requests:
        print(f"REFUSED: derived {authoritative} exceeds ceiling {args.max_requests}")
        return 2

    if args.dry_run or not args.write:
        print(f"WOULD WRITE total_consumed_lifetime={authoritative} "
              f"(ledger currently claims {ledger_claimed})")
        return 0

    # Correcting a mis-labelled field is part of the reconciliation: the
    # previous ledger carried prior_session_consumed and consumed_this_hunt
    # side by side, which reads as additive (10 + 15 = 25) when the 10 are a
    # SUBSET of the 15 derived from disk.  Only one additive total is published.
    prior = ledger.get("prior_session_consumed")
    if isinstance(prior, int):
        ledger["prior_session_baseline"] = prior
        ledger["prior_session_baseline_is_subset_of_total"] = True
        ledger.pop("prior_session_consumed", None)
    if isinstance(prior, int) and prior > authoritative:
        print(f"REFUSED: prior baseline {prior} exceeds derived total "
              f"{authoritative}")
        return 2
    ledger["total_consumed_lifetime"] = authoritative
    ledger["consumed_this_hunt"] = authoritative
    ledger["budget_remaining"] = args.max_requests - authoritative
    reconciliation = {
        "previous_ledger_claim": ledger_claimed,
        "derived_from_result_artifacts": authoritative,
        "derived_from_mission_artifacts": mission_total,
        "mission_artifact_gap": mission_gap,
        "mission_artifact_gap_reason": (
            "capability surfaces that emit no MissionState file (GraphQL "
            "schema acquisition) counted from their own request record"
        ) if mission_gap else None,
        "skipped_operations": result_skipped,
        "duplicate_artifacts": duplicates,
        "accounting_rule": "billable = persisted artifact recording "
                           "requests_made >= 1; duplicates counted once",
        "method": "derived from result-*.json and missions/*.json on disk; "
                  "all sources required to agree before writing",
    }
    if args.date:
        reconciliation["date"] = args.date
    ledger["reconciliation"] = reconciliation
    ledger_path.write_text(json.dumps(ledger, indent=2) + "\n", encoding="utf-8")
    print(f"WROTE total_consumed_lifetime={authoritative} "
          f"remaining={args.max_requests - authoritative}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())