"""Fetch a program's CURRENT published scope from HackerOne's own public API.

This is scope verification, not target testing: the request goes to
``hackerone.com/graphql`` (the program authority), never to a bug-bounty
target, and it reads no undisclosed material.  HackerOne's public directory
UI uses exactly this endpoint.

Usage:
    python tools/fetch_authoritative_scope.py nextcloud
    python tools/fetch_authoritative_scope.py nextcloud --out .scope_evidence/nextcloud.json

The response is written with the exact query and the retrieval timestamp, so
a dossier can cite when its scope evidence was current.
"""

from __future__ import annotations

import argparse
import datetime
import json
import subprocess
import sys
from pathlib import Path

GRAPHQL_URL = "https://hackerone.com/graphql"
QUERY = (
    '{ team(handle:"%s") { name handle offers_bounties '
    'structured_scopes(first:100) { edges { node { asset_type '
    'asset_identifier eligible_for_bounty instruction max_severity } } '
    'pageInfo { hasNextPage endCursor } } } }'
)


def fetch(handle: str, out: Path) -> dict:
    """Fetch and persist the current published scope for one program handle."""
    stamp = datetime.datetime.now(datetime.timezone.utc).isoformat()
    proc = subprocess.run(
        ["curl", "-sS", "-m", "40", "-X", "POST", GRAPHQL_URL,
         "-H", "Content-Type: application/json",
         "-d", json.dumps({"query": QUERY % handle})],
        capture_output=True, text=True, shell=False)
    try:
        payload = json.loads(proc.stdout)
    except ValueError as exc:
        raise SystemExit("scope fetch failed for %r: %s (%s)"
                         % (handle, exc, proc.stdout[:120]))
    team = (payload.get("data") or {}).get("team")
    if not team:
        raise SystemExit("no such HackerOne team %r: %s"
                         % (handle, json.dumps(payload.get("errors"))[:200]))
    record = {
        "source": "HackerOne public GraphQL (program authority, "
                  "not a bug-bounty target)",
        "endpoint": GRAPHQL_URL,
        "query": QUERY % handle,
        "retrieved_utc": stamp,
        "handle": handle,
        "team": team["name"],
        "offers_bounties": team.get("offers_bounties"),
        "response": payload,
    }
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(record, indent=2, sort_keys=True),
                   encoding="utf-8")
    return record


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("handle", help="HackerOne program handle, e.g. nextcloud")
    parser.add_argument("--out", default=None,
                        help="output path (default .scope_evidence/<handle>.json)")
    args = parser.parse_args(argv)
    out = Path(args.out) if args.out else Path(".scope_evidence/%s.json"
                                               % args.handle)
    record = fetch(args.handle, out)
    rows = [e["node"] for e in
            (record["response"]["data"]["team"]["structured_scopes"]
             .get("edges") or [])]
    urls = [n for n in rows if n.get("asset_type") == "URL"]
    print("team: %s (offers_bounties=%s)" % (record["team"],
                                             record["offers_bounties"]))
    print("retrieved: %s" % record["retrieved_utc"])
    print("entries: %d  URL assets: %d" % (len(rows), len(urls)))
    print("written: %s" % out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
