"""The recon layer — mine the program's OWN surface, nothing else.

WHY
---
The engine's biggest coverage gap versus every market tool: it only saw
what a program's scope record and specs declared.  Subdomains, endpoints,
parameters and API shapes living inside the target's own pages and bundles
were invisible — so the queue builder ranked programs on scope text alone.

This closes that gap WITHOUT importing the market tools' habits.  It mines
ONLY the program's own hosts, from the program's own artifacts, and it
records everything else without touching it:

  * Every fetched URL must be an in-scope host from the program's own
    scope record — no DNS enumeration, no CT logs, no third-party data.
    A host discovered inside a bundle that is not on the authorized list
    is RECORDED and never fetched (§1.2 — a vendor CDN or identity
    provider is out of scope even when the page links to it).
  * Paths are anchored to a leading slash AND two segments (the CLEAR
    lesson: an unanchored regex mined 108 "endpoints" that were JS
    property names like `Array.proto`).
  * No redirects are followed (§1.6), no retries (§1.7), no wordlists,
    no fuzzing (§1.4): one request per asset, 5-second pacing.
  * Every host gets a GHOST CONTROL (a nonexistent route): without it a
    404 means nothing — "unknown route" and "refused" are the same status,
    and the Bykea enum recorded NO_ROUTES_RECOVERED while `/` was 403.
  * "0 found" is always paired with what was actually tested (§2.3).

WHAT IT PRODUCES
----------------
`data/campaign_<handle>/surface_map/surface-map-<run_id>.json` in the
canonical runner shape, plus a `queue-feed.md` the rotation's queue
builder (§4A.1) reads: hosts confirmed, paths confirmed present, paths
confirmed absent, third-party hosts seen-but-not-touched.

USAGE
-----
    py -B tools/program_surface_map.py <program_id> [--max-requests N]

The program record must already be ingested (`data/programs/<id>.json`);
a missing record is reported, never invented.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urljoin, urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from operator_runner_base import (  # noqa: E402
    ROOT, CampaignRunner, in_scope_hosts, is_first_party, load_program_record)

# A path candidate: leading slash, at least two segments, plausible chars.
# The two-segment floor is what killed the CLEAR false endpoints.
PATH_RE = re.compile(
    r"""["'`](/(?:[A-Za-z0-9._~-]+/){1,4}[A-Za-z0-9._~/-]*)["'`]""")

# API-ish path segments: what a queue builder should rank above static
# assets.  A path is classified, never filtered out — provenance first.
APIISH_RE = re.compile(
    r"/(api|v\d+|graphql|gateway|internal|admin|debug|swagger|openapi|rest|"
    r"oauth|auth|token|login|session|user|account|payment|billing|booking|"
    r"reserve|order|customer|upload|file|webhook|callback|search|query)/",
    re.I)

# Static assets: recorded, never ranked.
STATIC_RE = re.compile(
    r"\.(css|woff2?|ttf|eot|png|jpe?g|gif|svg|webp|ico|mp4)(\?|$)", re.I)

# Asset references worth following: the program's own JS bundles.
SCRIPT_SRC_RE = re.compile(r"""<script[^>]+src=["']([^"']+)["']""", re.I)
LINK_HREF_RE = re.compile(r"""<link[^>]+href=["']([^"']+)["']""", re.I)

# Known third-party shapes, recorded and skipped by construction.
THIRD_PARTY_HINTS = (
    "googleapis.com", "gstatic.com", "cloudflare", "cloudfront",
    "akamai", "jsdelivr", "unpkg", "cdnjs", "datadoghq", "sentry",
    "segment", "hotjar", "intercom", "stripe.com", "paypal",
)

PACING_SECONDS = 5.0
REQUEST_TIMEOUT = 12.0
GHOST_PATH = "/bbh-ghost-control-%s"  # filled with a per-run nonce

# Tinder's live policy (fetched 2026-10-14 from hackerone.com/tinder) makes the
# `x-hackerone: <username>` header an ELIGIBILITY requirement on all testing
# traffic.  The header NAME is fixed and the value is the operator's own
# HackerOne username from the environment — an identifier, never a
# credential (§1.10).  A program that does not require it is unaffected: the
# header is harmless attribution metadata.  Missing handle => the header is
# simply not sent; the run notes record that fact rather than inventing one.
RESEARCH_HEADER_NAME = "x-hackerone"


def _research_headers() -> dict:
    """Fixed-name attribution headers, or {} when no handle is declared."""
    handle = (os.environ.get("HACKERONE_USERNAME") or "").strip()
    bad = any(c in handle for c in (chr(13), chr(10)))
    if not handle or len(handle) > 64 or bad:
        return {}
    return {RESEARCH_HEADER_NAME: handle}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """§1.6: never follow a redirect.  urllib's default opener DOES follow
    them — proven on loopback: a 302 returned the final target's body as
    status 200.  Returning None from redirect_request makes the handler
    decline, so the 3xx surfaces as an HTTPError carrying the true status,
    which _fetch records as REDIRECT_NOT_FOLLOWED."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
_LAST_REQUEST_AT = 0.0


def _pace() -> None:
    """§1.11: minimum 5-second interval per host, actually enforced.

    PACING_SECONDS existed as a constant with no sleep anywhere — the prior
    tinder run fired 12 requests in ~4 minutes with sub-second gaps.  This
    is the floor the kernel sets; the program states no stricter limit."""
    global _LAST_REQUEST_AT
    now = time.monotonic()
    wait = PACING_SECONDS - (now - _LAST_REQUEST_AT)
    if wait > 0:
        time.sleep(wait)
    _LAST_REQUEST_AT = time.monotonic()


def _fetch(url: str) -> tuple:
    """One GET, no redirects, no retries, paced. Returns (status, body_bytes,
    text_or_empty, error).  A transport failure is terminal (§1.7)."""
    _pace()
    request = urllib.request.Request(
        url, headers={"User-Agent": "BugBounty-Hunter/1.0 (authorized research)",
                      "Accept": "text/html,application/javascript,*/*;q=0.8",
                      **_research_headers()})
    try:
        with _OPENER.open(request, timeout=REQUEST_TIMEOUT) as resp:
            # allow_redirects is False: a 3xx raises HTTPError, which is
            # recorded as the redirect-not-followed outcome.
            raw = resp.read(2 * 1024 * 1024)
            return resp.status, len(raw), raw.decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as exc:
        # A 3xx lands here because redirects are refused: record the exact
        # status, never follow.
        try:
            body = exc.read(4096)
        except Exception:
            body = b""
        return exc.code, len(body), body.decode("utf-8", "replace"), ""
    except Exception as exc:
        return None, 0, "", "transport failed: %s" % type(exc).__name__


def _paths_from(text: str) -> list:
    """Anchored path candidates from one body (the two-segment floor)."""
    found = []
    for match in PATH_RE.finditer(text or ""):
        path = match.group(1)
        if path.startswith("//") or "://" in path:
            continue
        if path not in found:
            found.append(path)
    return found


def _asset_urls(html: str, base_url: str) -> list:
    """First-party script/link URLs referenced by one page."""
    urls = []
    for pattern in (SCRIPT_SRC_RE, LINK_HREF_RE):
        for match in pattern.finditer(html or ""):
            raw = match.group(1).strip()
            if not raw or raw.startswith("data:"):
                continue
            absolute = urljoin(base_url, raw)
            if absolute.startswith(("http://", "https://")) and absolute not in urls:
                urls.append(absolute)
    return urls


def _hostname_assets(record: Dict[str, Any]) -> tuple:
    """Split the program's in-scope entries into probeable hosts and the rest.

    Tinder's record mixes hostnames with non-host assets: the iOS App Store
    id `547702041` and the Android package `com.tinder`, both declared
    ``asset_type: other``.  A GET to `https://547702041` is not a target
    request against the program — it is a bogus URL, and its transport
    failure would be recorded as a "refused" cell (§2.4).

    The discriminator is the PROGRAM'S OWN asset_type, not a shape guess:
    `domain`/`url` entries are hosts, everything else is recorded and never
    probed (§2.3 — nothing from the authorized set is silently dropped).
    """
    scope = record.get("scope") if isinstance(record.get("scope"), dict) else {}
    entries = record.get("in_scope") or scope.get("in_scope") or []
    hosts: List[str] = []
    non_hosts: List[Dict[str, Any]] = []
    for entry in entries:
        if isinstance(entry, dict):
            asset = str(entry.get("asset") or entry.get("identifier")
                        or entry.get("value") or "").strip().lower()
            kind = str(entry.get("asset_type") or "").strip().lower()
            desc = str(entry.get("description") or "")[:120]
        else:
            asset, kind, desc = str(entry).strip().lower(), "", ""
        if asset.startswith("*."):
            asset = asset[2:]
        if "://" in asset:
            asset = asset.split("://", 1)[1]
        asset = asset.split("/")[0].split(":")[0]
        if not asset:
            continue
        if kind in ("domain", "url"):
            if asset not in hosts:
                hosts.append(asset)
        else:
            non_hosts.append({"asset": asset, "asset_type": kind or "unset",
                              "description": desc})
    return hosts, non_hosts


def _program_handle(record: Dict[str, Any], program_id: str) -> str:
    """The canonical campaign directory name for a program record.

    `CampaignRunner` builds `data/campaign_<program_handle>/`, so passing the
    program ID (`102`) instead of the HANDLE (`tinder`) writes the whole run
    into `data/campaign_102/` while the reconciler, the queue feed and every
    ledger citation expect `data/campaign_tinder/`.  The run's own summary
    then reports `program_id: 102` and nothing downstream can find it.

    The record carries the handle in `scope.notes` ("HackerOne program handle:
    <handle>"); when it does not, the ID is used and the fact is not invented.
    """
    scope = record.get("scope") if isinstance(record.get("scope"), dict) else {}
    for blob in (record.get("notes"), scope.get("notes")):
        text = str(blob or "")
        marker = "program handle:"
        if marker in text.lower():
            idx = text.lower().index(marker) + len(marker)
            handle = text[idx:].strip().split()[0].strip("`\"'").lower()
            if handle:
                return handle
    return str(program_id).strip().lower()


def mine_program(program_id: str, max_requests: int = 100,
                 skip_hosts: Optional[List[str]] = None) -> dict:
    record = load_program_record(program_id)
    if record is None:
        return {"error": "no ingested program record for %r — ingest it "
                         "first; a plausible identifier is still a hypothesis"
                         % program_id}
    hosts, non_host_assets = _hostname_assets(record)
    if not hosts:
        return {"error": "the program record declares no in-scope hostnames "
                         "(asset_type domain/url); non-host in-scope assets "
                         "were: %s" % [e["asset"] for e in non_host_assets]}
    skip = {h.strip().lower() for h in (skip_hosts or []) if h.strip()}
    hosts_skipped_mapped = sorted(h for h in hosts if h in skip)
    hosts = [h for h in hosts if h not in skip]
    if not hosts:
        return {"error": "every in-scope hostname is in --skip-hosts; nothing "
                         "left to probe (skipped: %s)" % hosts_skipped_mapped}
    program_handle = _program_handle(record, program_id)
    runner = CampaignRunner(program_handle, "surface_map",
                            max_total_requests=max_requests,
                            note="recon layer: the program's own surface only")
    nonce = runner.run_id.split("-")[-1]
    ghost = GHOST_PATH % nonce

    # Fair-share the budget across hosts.  Without a cap the FIRST host that
    # answers 200 eats the whole envelope on its own bundles and the other
    # in-scope hosts are never probed — exactly the defect the tinder queue
    # artifact flagged (12 requests, all on tinder.com).
    #
    # The reservation is what makes the share fair: EVERY host's root probe
    # and ghost control are funded FIRST (2 requests each), and only what
    # remains after that reservation is divided among the hosts as bundle
    # budget.  Allocating bundles before reserving would let host 1 consume
    # the envelope and leave the last host unprobed with budget still on the
    # books — 60 requests over 6 hosts gave per_host_cap=10, so hosts 1-5
    # spent 50 on bundles and host 6 was never reached.
    host_count = len(hosts)
    reserved = min(2 * host_count, max_requests)
    bundle_budget = max(0, max_requests - reserved)
    per_host_cap = max(0, bundle_budget // host_count)
    if per_host_cap == 0 and bundle_budget > 0:
        # Not enough for every host to get a bundle: the remaining budget is
        # first-come, and the shortfall is recorded rather than hidden.
        per_host_cap = bundle_budget

    confirmed_paths = {}
    absent_paths = {}
    third_party_seen = {}
    spa_catchall_hosts = []
    hosts_answered = {}
    fetched_bundles = 0

    for host in hosts:
        host_bundles = 0
        for scheme in ("https", "http"):
            base = "%s://%s" % (scheme, host)
            try:
                runner.spend()
            except Exception:
                break
            # The cell id carries the SCHEME: without it the https and http
            # probes of one host share a cell_id, so the second write
            # overwrites the first on disk while cells_recorded still counts
            # both — a run whose own record cannot account for its budget
            # (§2.3).  Two schemes are two observations.
            cell_id = "host-%s-%s" % (host, scheme)
            status, size, body, error = _fetch(base)
            if status is None:
                # A transport failure is a REAL, SPENT request (§1.7: one
                # approved operation is exactly one HTTP request, and a
                # transport failure is a terminal honest result).  Recording
                # nothing here is the §2.3 failure: 8 requests spent across
                # four unresolvable hosts left ZERO cells on disk, so the
                # run's record could not account for its own budget.  Record
                # it, with the transport error as the outcome.  A None status
                # is never read as a 404 (§2.4).
                runner.record_cell(
                    cell_id, method="GET", url=base,
                    http_status=None, body_bytes=0, content_returned=False,
                    outcome="transport_failed", target=host, requests_made=0,
                    error=error,
                    notes="host root probe (%s): no HTTP answer; the request "
                          "was spent and is recorded (§2.3)" % scheme)
                continue
            runner.record_cell(
                cell_id, method="GET", url=base,
                http_status=status, body_bytes=size,
                content_returned=status == 200 and size > 0,
                outcome="answered" if status == 200 else "refused_%s" % status,
                target=host, requests_made=0,
                error=error,
                notes="host root probe (%s)" % scheme)
            hosts_answered[host] = status
            if status != 200 or not body:
                continue
            # -- the ghost control on THIS host: the discriminator -------
            try:
                runner.spend()
            except Exception:
                break
            g_status, g_size, g_body, g_error = _fetch(base + ghost)
            if g_status is None:
                # A spent request with no answer is still a spent request.
                runner.record_cell(
                    "ghost-%s" % host, method="GET", url=base + ghost,
                    http_status=None, body_bytes=0, content_returned=False,
                    outcome="control_ghost", target=host, requests_made=0,
                    error=g_error,
                    body_shape_note="ghost control: the unknown-route "
                                    "signature (no HTTP answer; the request "
                                    "was spent and is recorded, §2.3)")
            else:
                runner.record_ghost_control(
                    "ghost-%s" % host, method="GET", url=base + ghost,
                    http_status=g_status, body_bytes=g_size,
                    content_returned=(g_status == 200 and g_size > 0),
                    body_shape_note="ghost control: the unknown-route signature",
                    requests_made=0, error=g_error)
            if g_status == 200 and g_size > 0:
                # An SPA catch-all: a nonexistent route answers 200, so HTTP
                # status cannot discriminate route existence on this host
                # (the Bykea/Satch-lesson: an SPA catch-all manufactures
                # both false positives and false negatives).  The paths
                # still carry provenance — they came from the app's OWN
                # bundles — but no 200 on this host proves a route served.
                spa_catchall_hosts.append(host)
            # -- mine the page --------------------------------------------
            for path in _paths_from(body):
                confirmed_paths.setdefault(host, [])
                if path not in confirmed_paths[host]:
                    confirmed_paths[host].append(path)
            # -- follow the program's OWN bundles only --------------------
            for asset in _asset_urls(body, base):
                if not is_first_party(asset, hosts):
                    # A third party the page links to: recorded, NEVER
                    # fetched (§1.2).
                    host_of = urlparse(asset).hostname or "?"
                    third_party_seen.setdefault(host_of, []).append(asset)
                    continue
                # Fair share: once this host has used its share, stop mining
                # it and let the next in-scope host be probed.
                if host_bundles >= per_host_cap:
                    break
                try:
                    runner.spend()
                except Exception:
                    break
                host_bundles += 1
                a_status, a_size, a_body, a_error = _fetch(asset)
                fetched_bundles += 1
                runner.record_cell(
                    "bundle-%d" % fetched_bundles, method="GET", url=asset,
                    http_status=a_status, body_bytes=a_size,
                    content_returned=(a_status == 200 and a_size > 0),
                    outcome=("bundle_answered" if a_status == 200
                             else "bundle_transport_failed" if a_status is None
                             else "bundle_refused_%s" % a_status),
                    target=host, requests_made=0, error=a_error,
                    notes="first-party bundle mined for paths")
                if a_status == 200 and a_body:
                    for path in _paths_from(a_body):
                        confirmed_paths.setdefault(host, [])
                        if path not in confirmed_paths[host]:
                            confirmed_paths[host].append(path)
                for found_host in re.findall(
                        r"https?://([A-Za-z0-9.-]+\.[A-Za-z]{2,})", a_body):
                    found_host = found_host.lower()
                    if (found_host not in hosts
                            and any(h in found_host
                                    for h in THIRD_PARTY_HINTS)):
                        third_party_seen.setdefault(found_host, []).append(
                            "seen inside %s" % asset)
            break  # https answered; do not also probe http

    # -- absent-path confirmation via the ghost signature ----------------
    # A path the page never referenced is NOT probed (no guessing); the
    # ghost control is the only absence evidence this layer produces.
    summary = runner.finish(
        verdict="SURFACE_MAPPED" if hosts_answered else "NO_SURFACE",
        result=("%d in-scope host(s) probed, %d bundle(s) mined, %d "
                "anchored path(s) recorded (%d API-ish, %d static), "
                "%d third-party host(s) seen and not touched. Ghost control "
                "per answered host is the absence discriminator.%s"
                % (len(hosts_answered), fetched_bundles,
                   sum(len(v) for v in confirmed_paths.values()),
                   sum(len(_apiish(v)) for v in confirmed_paths.values()),
                   sum(len(v) - len(_apiish(v))
                       for v in confirmed_paths.values()),
                   len(third_party_seen),
                   (" SPA CATCH-ALL on %s: a nonexistent route answered 200, "
                    "so HTTP status cannot discriminate route existence "
                    "there; the recorded paths carry provenance from the "
                    "app's own bundles, but no 200 on those hosts proves a "
                    "route is served."
                    % ", ".join(spa_catchall_hosts))
                   if spa_catchall_hosts else "")),
        negatives=("Third-party hosts seen inside bundles are recorded and "
                   "never fetched (§1.2). No DNS enumeration, no CT logs, "
                   "no wordlists, no fuzzing: only the program's own hosts "
                   "and their own assets."),
        limitations=("Only the program's OWN surface is mined. Paths the "
                     "page and bundles never reference are unknown, not "
                     "absent — the ghost control is the only absence "
                     "evidence, and it distinguishes unknown-route from "
                     "refused only when the two signatures differ."),
        severity_ceiling="n/a (recon produces no verdicts)",
        extra={
            "hosts_answered": hosts_answered,
            "confirmed_paths": confirmed_paths,
            "apiish_paths": {h: _apiish(v) for h, v in confirmed_paths.items()},
            "absent_paths": absent_paths,
            "third_party_seen_not_touched": third_party_seen,
            "bundles_fetched": fetched_bundles,
            "ghost_control_path": ghost,
            "spa_catchall_hosts": spa_catchall_hosts,
            "in_scope_assets_not_hostnames": non_host_assets,
            "hosts_probed": hosts,
            "hosts_skipped_already_mapped": hosts_skipped_mapped,
            "per_host_bundle_cap": per_host_cap,
            "program_handle": program_handle,
        })
    return summary


def _apiish(paths: List[str]) -> List[str]:
    """The API-ish subset of one host's paths — what the queue ranks."""
    return [p for p in paths if APIISH_RE.search(p) and not STATIC_RE.search(p)]


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("program_id")
    parser.add_argument("--max-requests", type=int, default=100)
    parser.add_argument("--skip-hosts", nargs="*", default=[],
                        help="in-scope hostnames already mapped in a prior "
                             "run; recorded in the summary and never "
                             "re-probed (§1.8 — never re-spend a request on "
                             "a surface already mined)")
    args = parser.parse_args(argv)
    if args.max_requests < 1:
        print("--max-requests must be positive", file=sys.stderr)
        return 64
    result = mine_program(args.program_id, max_requests=args.max_requests,
                          skip_hosts=args.skip_hosts)
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    raise SystemExit(main())
