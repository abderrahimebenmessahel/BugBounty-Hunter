"""DEDUP GATE — run BEFORE building any OAuth-origin / redirect-validation finding.

Enforced because of Deriv: that finding was real, source-proven and
offline-reproduced, and was still worth ZERO because HackerOne report #3756622
had already disclosed the same pattern. Ground Rule #14: first report only.

A duplicate is worth nothing. Discovering that after a full offline reproduction
is the most expensive possible time to find out. So the check runs FIRST, against
the target's own disclosure history, before any investigation work.

Usage:
    py -B tools/dedup_gate.py <program-handle> --pattern oauth_origin_bypass
    py -B tools/dedup_gate.py <program-handle> --pattern all

Exit codes:
    0  CLEAR      - no matching disclosure found; investigation may proceed
    3  DUPLICATE  - a matching public disclosure exists; do not file
    4  UNKNOWN    - could not determine; treat as DO-NOT-FILE until confirmed

Design constraints:
  * Read-only against HackerOne's public APIs. No target requests ever.
  * Fails CLOSED. Ambiguity resolves to "do not file", because the cost of a
    duplicate is the whole investigation and the cost of a skipped novel finding
    is one more target in the queue.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path

import requests
from requests.auth import HTTPBasicAuth

STATE = Path("data/campaign_state.json")
OUT = Path("data/dedup_checks.json")

# Known-public disclosure classes. Populated from campaign outcomes; this is the
# durable record that outlives any single program.
PATTERNS: dict[str, dict] = {
    "oauth_origin_bypass": {
        "label": "OAuth origin-check bypass via unanchored match()",
        "signature": [
            r"origin\.match\(",
            r"postMessage\(.*token",
            r"redirect[_ ]?uri.*(validat|allow|check)",
            r"(open\s+redirect|unvalidated\s+redirect)",
            r"origin\s*(check|bypass|spoof)",
        ],
        "known_public": [
            {"program": "deriv", "report_id": "#3756622", "status": "PUBLIC"},
        ],
    },
    "pkce_bypass": {
        "label": "PKCE absent or downgradeable",
        "signature": [r"pkce", r"code_challenge", r"code_verifier", r"plain"],
        # Added 2026-10-08 after a Box PKCE report was filed and closed as a
        # duplicate of #3919763. The finding was technically correct and cost 17
        # requests to re-derive a known result. The gate is what should have
        # stopped it: it returned UNKNOWN, that refusal was overridden, and the
        # platform confirmed the disclosure existed.
        "known_public": [
            {"program": "box_private", "report_id": "#3919763", "status": "TRIAGE_CLOSED"},
        ],
    },
    "session_fixation": {
        "label": "Session fixation across login",
        "signature": [r"session.?fixation"],
        "known_public": [],
    },
    "jwt_alg_confusion": {
        "label": "JWT algorithm confusion / key-type confusion at a token endpoint",
        "note": (
            "Added after box_private: the RS256->HS256 confusion hypothesis was "
            "refuted there with a working baseline (T1 RS256 -> 200) plus a control "
            "(T4 HS256 random secret -> 400), proving Box pins alg to the registered "
            "key type. Lark's private_key_jwt at POST /oauth/v3/token is the same "
            "class, so it is gated here before any investigation."
        ),
        "signature": [
            r"alg(orithm)?.?confusion",
            r"HS256.{0,40}RS256|RS256.{0,40}HS256",
            r"(public.?key|pubkey).{0,40}(hmac|secret)",
            r"key.?type.?confusion",
            r"private_key_jwt",
            r"alg.{0,10}none",
        ],
        "known_public": [],
    },
    "jwt_claim_coherence": {
        "label": "JWT claim binding gap (sub/iss/aud/box_sub_type) across token tiers",
        "note": (
            "The remaining Lark candidate: an assertion valid for one token tier or "
            "subject type accepted where another is required."
        ),
        "signature": [
            r"(sub|subject).{0,30}(bind|confus|mismatch|spoof)",
            r"(iss|aud).{0,30}(bind|confus|mismatch|not.?valid)",
            r"token.?tier|app_access_token|tenant_access_token|user_access_token",
        ],
        "known_public": [],
    },
}

STOPWORDS = {"the", "a", "and", "of", "to", "in", "for", "is", "on", "with"}


def load_state_patterns() -> None:
    """Merge classes recorded in campaign state (written by earlier runs)."""
    try:
        s = json.loads(STATE.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return
    for name, rec in (s.get("disclosure_classes") or {}).items():
        entry = PATTERNS.setdefault(name, {"label": name, "signature": [],
                                           "known_public": []})
        entry["label"] = name
        entry["note"] = rec.get("status") or rec.get("shape") or ""


def _session() -> requests.Session:
    s = requests.Session()
    user = os.environ.get("HACKERONE_USERNAME")
    token = os.environ.get("HACKERONE_API_TOKEN")
    if user and token:
        s.auth = HTTPBasicAuth(user, token)
    s.headers.update({"Accept": "application/json",
                      "User-Agent": "bbh-dedup-gate"})
    return s


def fetch_reports(handle: str, s: requests.Session) -> tuple[list[dict], str | None]:
    """Public + own report history. Returns (reports, error).

    FAIL-CLOSED: a non-200 response is an ERROR, not "zero reports". Previously any
    HTTP status other than 200 was ignored, so an expired token (401), a forbidden
    program (403) or a rate limit (429) produced reports=[] with err=None, which the
    caller reads as CLEAR. That is fail-OPEN on the one gate that must fail closed:
    the program with the strongest known public duplicate in this campaign (deriv,
    #3756622) passed because the scan never actually ran.
    """
    reports: list[dict] = []
    statuses: list[str] = []
    for endpoint in (f"https://api.hackerone.com/v1/hackers/programs/{handle}/reports",
                     f"https://api.hackerone.com/v1/hackers/programs/{handle}/structured_reports"):
        try:
            r = s.get(endpoint, params={"page[size]": 100}, timeout=30)
        except requests.RequestException as exc:
            return reports, f"{type(exc).__name__}: {exc}"
        statuses.append(f"{r.status_code} {endpoint.rsplit('/', 1)[-1]}")
        if r.status_code == 200:
            try:
                reports.extend(r.json().get("data", []) or [])
            except ValueError:
                statuses[-1] += " (unparseable body)"
                continue
        elif r.status_code in (401, 403, 429):
            # Explicitly non-authoritative: cannot assert "no duplicates exist".
            return reports, ("disclosure history UNAVAILABLE: "
                             + "; ".join(statuses)
                             + " - set HACKERONE_USERNAME/HACKERONE_API_TOKEN "
                               "or treat as DO-NOT-FILE until confirmed")
    return reports, None


def report_text(rec: dict) -> str:
    a = rec.get("attributes") or {}
    parts = [a.get(k) or "" for k in ("title", "vulnerability_information",
                                      "summary", "impact", "weakness")]
    # Structured reports nest the narrative one level deeper.
    info = a.get("vulnerability_information")
    if isinstance(info, dict):
        parts += [str(v) for v in info.values() if isinstance(v, str)]
    return "\n".join(p for p in parts if p)


def match(report_text_blob: str, signature: list[str]) -> list[str]:
    hits = [p for p in signature if re.search(p, report_text_blob, re.I)]
    return hits


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("handle")
    ap.add_argument("--pattern", default="all")
    args = ap.parse_args()

    load_state_patterns()
    s = _session()

    names = list(PATTERNS) if args.pattern == "all" else [args.pattern]
    for n in names:
        if n not in PATTERNS:
            print(f"unknown pattern: {n}", file=sys.stderr)
            return 4

    reports, err = fetch_reports(args.handle, s)

    global_public: list[dict] = []
    for name in names:
        meta = PATTERNS[name]
        for kp in meta.get("known_public", []):
            if kp.get("program") == args.handle:
                global_public.append({"pattern": name, **kp})

    local_matches = []
    for rec in reports:
        blob = report_text(rec)
        if not blob.strip():
            continue
        for name in names:
            hits = match(blob, PATTERNS[name]["signature"])
            if hits:
                local_matches.append({
                    "pattern": name,
                    "report_id": rec.get("id") or (rec.get("attributes") or {}).get("id"),
                    "title": ((rec.get("attributes") or {}).get("title") or "")[:120],
                    "matched_signature": hits,
                })

    # Global duplicates are decisive even if this program's history is empty.
    duplicate = bool(global_public) or bool(local_matches)
    if duplicate:
        verdict, code = "DUPLICATE - DO NOT FILE", 3
    elif err:
        verdict, code = "UNKNOWN - do not file until confirmed", 4
    else:
        verdict, code = "CLEAR - investigation may proceed", 0

    result = {
        "program": args.handle,
        "patterns_checked": names,
        "reports_scanned": len(reports),
        "history_fetch_error": err,
        "global_public_disclosure": global_public,
        "local_matches": local_matches,
        "verdict": verdict,
        "exit_code": code,
    }
    OUT.parent.mkdir(parents=True, exist_ok=True)
    hist = json.loads(OUT.read_text(encoding="utf-8")) if OUT.exists() else []
    hist.append(result)
    OUT.write_text(json.dumps(hist, indent=2, sort_keys=True), encoding="utf-8")

    print("=" * 74)
    print(f"DEDUP GATE - {args.handle}")
    print("=" * 74)
    print(f"patterns: {', '.join(names)}")
    print(f"reports scanned: {len(reports)}" + (f"  (history error: {err})" if err else ""))
    if global_public:
        for g in global_public:
            print(f"  !! KNOWN PUBLIC DISCLOSURE: pattern={g['pattern']} "
                  f"report={g.get('report_id')} status={g.get('status')}")
    for m in local_matches:
        print(f"  !! LOCAL MATCH: {m['report_id']} [{m['pattern']}] "
              f"{m['title']}")
    if not global_public and not local_matches:
        print("  no matching disclosure found")
    print(f"\nVERDICT: {verdict}")
    print(f"logged: {OUT}")
    print("=" * 74)
    return code


if __name__ == "__main__":
    raise SystemExit(main())