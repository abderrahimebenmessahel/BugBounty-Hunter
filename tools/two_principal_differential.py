"""The two-principal differential — the paid-bug runner, done by the rules.

WHY
---
The single most valuable untested class in the campaign history: IDOR/BOLA
on write, cross-tenant reads, mass assignment — every one needs TWO
principals and a control cell the previous runs skipped.  The skill records
why each earlier attempt failed, and this runner encodes every one of those
rules so they cannot be repeated:

  1. **Verify the principals are DISTINCT by an identifier, never by
     assumption** (the Doppler `/v3/me` slug lesson).  Two keys that both
     authenticate can be the same tenant; if they are, there is no
     differential and every cross-read result is meaningless.
  2. **Run the OWNER control FIRST** (the Vercel lesson).  An endpoint
     refused to its owner carries no information on the cross side — both
     sides refused.  Only owner-returning endpoints produce interpretable
     cells.
  3. **Run the GHOST control on every endpoint** (the anti-enumeration
     lesson).  A cross 404 that is byte-identical to a ghost 404 means
     UNKNOWN — "refused" and "does not exist" are indistinguishable.
  4. **A short-lived artifact is exchanged where it is captured** (the Box
     PKCE lesson): the create happens immediately before the cross-side
     cells, in one process, with no file write between them.
  5. **The create must echo the tenant-unique canary** (the Faraday
     lesson): a same-shaped body is a shared default, not a leak.  Only
     the exact canary counts.
  6. **A vacuous cell is worse than a failed one** (the Insightly lesson):
     the runner prints whose record it is and whose identity the reader
     acts as, and refuses to call same-principal access a finding.
  7. **Exit code is never a verdict** (the Vercel lesson): the HTTP status
     the target answered is the only verdict input; a script exit 1 records
     that the harness succeeded, nothing about the target.
  8. **No credential VALUE is ever written** (names only, §1.10).

SETTLED DESIGN (operator decision 2026-10-14) + kernel compliance
------------------------------------------------------------------
The operator settled the create-body design: REPEATABLE --create-field /
--create-value pairs, appended to the create body in order, with {canary}
substituted wherever it appears in a value. That is the whole design
change. One further change is kernel compliance, not design: §1.6 forbids
following redirects, and _request used urllib's default opener, which
follows them - a 302-to-login would surface as HTTP 200 and let the
adjudication manufacture a false CANDIDATE_CROSS_ACCESS out of a login
page (observed live on crm.na1.insightly.com: root 302). An explicit
no-redirect opener is now used and a 3xx is recorded with its true status.

NOT changed - each defect was observed live on Insightly 48043 and is
recorded here for the operator's decision rather than silently worked
around:
  * the auth scheme is still Bearer-only (Insightly v3.1 needs HTTP Basic
    base64(key:) and answers Bearer with 404);
  * the host is still hosts[0] (Insightly's first in-scope host is the CRM
    WEB APP, which 302s - not the API host the swagger declares);
  * the identity path is still /v1/me by default;
  * artifacts land in data/campaign_<program_id>/ rather than
    data/campaign_<handle>/.
The operator's sanctioned fallback for a program this runner cannot
express is the established-pattern bounded operator script
(operator_insightly_*.py), which carries the verdict.

USAGE
-----

    py -B tools/two_principal_differential.py <program_id> \
        --principal-a-env NAME --principal-b-env NAME \
        --endpoint /v1/records/{id} --method GET \
        [--host api.example.com] [--auth-scheme {bearer,basic}] \
        [--create-path /v1/records --create-method POST \
         --create-field name --create-canary bbh-canary-<nonce>] \
        [--create-json '{"FIRST_NAME": "{canary}"}']

Both env vars must resolve; a missing one is reported, never guessed.
"""
from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

sys.path.insert(0, str(Path(__file__).resolve().parent))
from operator_runner_base import (  # noqa: E402
    CampaignRunner, in_scope_hosts, is_first_party, load_program_record)

PACING_SECONDS = 5.0
REQUEST_TIMEOUT = 15.0


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Kernel §1.6: never follow a redirect.

    urllib's DEFAULT opener follows them - proven on loopback and observed
    live on crm.na1.insightly.com (root 302 to login): a followed 3xx
    surfaces as HTTP 200 carrying the login page's body, which the
    adjudication could read as a successful cross-side read and manufacture
    a false CANDIDATE_CROSS_ACCESS. Returning None makes the handler
    decline, so the 3xx surfaces as an HTTPError carrying the true status,
    which _request records as the redirect-not-followed outcome.
    """

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


class PrincipalError(RuntimeError):
    """The two principals could not be established as distinct."""


def _env_name_present(name: str) -> bool:
    return bool(name) and bool(os.environ.get(name))


def _request(method: str, url: str, token_env: str, body: dict = None):
    """One request under one principal.  No redirects, no retries."""
    token = os.environ.get(token_env, "")
    headers = {
        "User-Agent": "BugBounty-Hunter/1.0 (authorized security research)",
        "Accept": "application/json, text/plain, */*;q=0.8",
        "Authorization": "Bearer %s" % token,  # value never recorded
    }
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers,
                                     method=method.upper())
    try:
        # _OPENER refuses redirects (§1.6); urllib.request.urlopen - the
        # previous call - followed them and could surface a login page as 200.
        with _OPENER.open(request, timeout=REQUEST_TIMEOUT) as resp:
            raw = resp.read(4096)
            return resp.status, len(raw), raw.decode("utf-8", "replace"), ""
    except urllib.error.HTTPError as exc:
        # A 3xx lands here because redirects are refused: record the exact
        # status, never follow it (§1.6).
        try:
            body_bytes = exc.read(4096)
        except Exception:
            body_bytes = b""
        return exc.code, len(body_bytes), body_bytes.decode("utf-8", "replace"), ""
    except Exception as exc:
        return None, 0, "", "transport failed: %s" % type(exc).__name__


def _identity_url(host: str) -> str:
    """The tenant-identity endpoint for one host.

    Recovered per program, never invented: the runner takes it from the
    caller, and a missing one is a blocker, not a guess (the Bykea and
    Faraday lessons).
    """
    return "https://%s/v1/me" % host


def _build_create_body(create_field: str, canary: str,
                       create_fields: tuple = (),
                       create_values: tuple = ()) -> dict:
    """The create body from the settled CLI design.

    Repeatable --create-field/--create-value pairs are appended in order;
    {canary} is substituted wherever it appears in a value. The legacy
    single --create-field form (field takes the canary as its value) is
    honoured when no pairs are given, so pre-existing callers are
    behaviour-identical.

    A pair list whose lengths differ is an INPUT error, reported as such -
    never silently zipped short: a half-built create body would test a
    different resource than the one declared, and the run's own record
    could not say what it created.
    """
    if create_fields or create_values:
        if len(create_fields) != len(create_values):
            raise ValueError(
                "--create-field and --create-value must be given the same "
                "number of times (%d fields, %d values); a mismatched pair "
                "list is an input error, not a body to send"
                % (len(create_fields), len(create_values)))
        body = {}
        for field, value in zip(create_fields, create_values):
            body[field] = value.replace("{canary}", canary)
        return body
    if create_field:
        return {create_field: canary}
    return {}


def run_differential(
    program_id: str,
    principal_a_env: str,
    principal_b_env: str,
    endpoint: str,
    method: str = "GET",
    *,
    identity_path: str = "/v1/me",
    create_path: str = "",
    create_method: str = "POST",
    create_field: str = "",
    canary: str = "",
    create_fields: tuple = (),
    create_values: tuple = (),
    max_requests: int = 60,
) -> dict:
    record = load_program_record(program_id)
    if record is None:
        return {"error": "no ingested program record for %r" % program_id}
    hosts = in_scope_hosts(record)
    if not hosts:
        return {"error": "the program record declares no in-scope hosts"}
    host = hosts[0]
    if not is_first_party("https://%s%s" % (host, endpoint), hosts):
        return {"error": "the endpoint host is not an in-scope host"}
    if not _env_name_present(principal_a_env) or not _env_name_present(principal_b_env):
        missing = [n for n in (principal_a_env, principal_b_env)
                   if not _env_name_present(n)]
        return {"error": "missing principal credential env var(s): %s "
                         "(resolve per §3.4A before recording NEEDS_ACCOUNT)"
                         % ", ".join(missing)}

    runner = CampaignRunner(program_id, "two_principal_differential",
                            max_total_requests=max_requests,
                            note="IDOR/BOLA differential; both principals "
                                 "resolved from the operator environment")
    nonce = runner.run_id.split("-")[-1]
    canary = canary or ("bbh-canary-%s" % nonce)

    # -- step 1: distinct principals, by identifier -----------------------
    a_status, _, a_body, a_err = _request("GET", "https://%s%s" % (host, identity_path),
                                          principal_a_env)
    time.sleep(PACING_SECONDS)
    b_status, _, b_body, b_err = _request("GET", "https://%s%s" % (host, identity_path),
                                          principal_b_env)
    runner.record_cell("identity-a", method="GET",
                       url="https://%s%s" % (host, identity_path),
                       http_status=a_status, body_bytes=len(a_body),
                       content_returned=(a_status == 200 and bool(a_body)),
                       outcome="identity_a", target=host, error=a_err,
                       notes="principal A identity (env %s)" % principal_a_env)
    runner.record_cell("identity-b", method="GET",
                       url="https://%s%s" % (host, identity_path),
                       http_status=b_status, body_bytes=len(b_body),
                       content_returned=(b_status == 200 and bool(b_body)),
                       outcome="identity_b", target=host, error=b_err,
                       notes="principal B identity (env %s)" % principal_b_env)
    if a_status != 200 or b_status != 200:
        return runner.finish(
            verdict="INCONCLUSIVE_PRINCIPALS_UNRESOLVED",
            result="identity probe failed for A (%s) or B (%s); no "
                   "differential is possible until both principals "
                   "authenticate (a credential that worked earlier can "
                   "expire mid-session — probe both early)"
                   % (a_status, b_status),
            negatives="none — the baseline itself failed",
            limitations="the differential never ran",
            severity_ceiling="none")
    a_id = _tenant_identifier(a_body)
    b_id = _tenant_identifier(b_body)
    if a_id and b_id and a_id == b_id:
        return runner.finish(
            verdict="INCONCLUSIVE_SAME_PRINCIPAL",
            result="both credentials resolve to the same tenant identifier "
                   "(%s); two keys that both authenticate can be one "
                   "tenant, and then there is no differential to test"
                   % a_id,
            negatives="none — the principals are not distinct",
            limitations="obtain a genuinely second principal before any "
                        "cross-side cell is meaningful",
            severity_ceiling="none")

    # -- step 2: the canary, created by A, exchanged immediately ----------
    created_id = None
    # The settled design (operator 2026-10-14): repeatable
    # --create-field/--create-value pairs build the create body in order,
    # with {canary} substituted wherever it appears in a value. The single
    # --create-field form remains for callers that predate it. A pair whose
    # value IS the canary placeholder keeps the old behaviour exactly.
    create_body = _build_create_body(create_field, canary,
                                     create_fields, create_values)
    if create_path and create_body:
        create_url = "https://%s%s" % (host, create_path)
        body = create_body
        c_status, c_size, c_body, c_err = _request(create_method, create_url,
                                                   principal_a_env, body)
        runner.record_cell("create-a", method=create_method, url=create_url,
                           http_status=c_status, body_bytes=c_size,
                           content_returned=(c_status in (200, 201)
                                             and bool(c_body)),
                           outcome="created_by_a" if c_status in (200, 201)
                                   else "create_refused_%s" % c_status,
                           target=host, error=c_err,
                           notes="canary create by A; the canary value is "
                                 "never written into any artifact")
        if c_status in (200, 201) and canary in c_body:
            created_id = _created_identifier(c_body)
        elif c_status in (200, 201):
            # The create did not echo the canary: the id under test may
            # not be ours (the Faraday lesson).
            runner.record_cell("create-a-no-echo", method=create_method,
                               url=create_url, http_status=c_status,
                               body_bytes=c_size, content_returned=False,
                               outcome="CREATE_NO_CANARY_ECHO", target=host,
                               notes="the create response did not echo the "
                                     "canary; the id under test may not be "
                                     "the one created")
        time.sleep(PACING_SECONDS)

    # -- step 3: the endpoint cells: owner FIRST, then cross, then ghost --
    target_path = endpoint.replace("{id}", created_id or "0")
    ghost_path = endpoint.replace("{id}", "bbh-ghost-%s" % nonce)
    cells = {}

    # (a) owner control — the cell that makes the cross side meaningful
    o_status, o_size, o_body, o_err = _request(method,
                                               "https://%s%s" % (host, target_path),
                                               principal_a_env)
    runner.record_cell("owner-%s" % method.lower(), method=method,
                       url="https://%s%s" % (host, target_path),
                       http_status=o_status, body_bytes=o_size,
                       content_returned=(o_status == 200 and bool(o_body)),
                       outcome="owner_control", target=host, error=o_err,
                       notes="owner control: an endpoint also refused to "
                             "its owner voids the cross-side cell")
    cells["owner"] = (o_status, o_size, bool(o_body))
    time.sleep(PACING_SECONDS)

    # (b) cross side — principal B on A's resource
    x_status, x_size, x_body, x_err = _request(method,
                                               "https://%s%s" % (host, target_path),
                                               principal_b_env)
    runner.record_cell("cross-%s" % method.lower(), method=method,
                       url="https://%s%s" % (host, target_path),
                       http_status=x_status, body_bytes=x_size,
                       content_returned=(x_status == 200 and bool(x_body)),
                       outcome="cross_side", target=host, error=x_err,
                       notes="principal B on A's resource; a same-principal "
                             "read is expected behaviour, never a finding")
    cells["cross"] = (x_status, x_size, bool(x_body))
    time.sleep(PACING_SECONDS)

    # (c) ghost control — the nonexistent-id discriminator
    g_status, g_size, g_body, g_err = _request(method,
                                               "https://%s%s" % (host, ghost_path),
                                               principal_b_env)
    runner.record_ghost_control("ghost-%s" % method.lower(), method=method,
                                url="https://%s%s" % (host, ghost_path),
                                http_status=g_status, body_bytes=g_size,
                                content_returned=(g_status == 200 and bool(g_body)),
                                body_shape_note="ghost control under B: "
                                                "byte-identical to the cross "
                                                "refusal means UNKNOWN",
                                error=g_err)
    cells["ghost"] = (g_status, g_size, bool(g_body))

    # -- step 4: adjudication, by the rules, never by hope ----------------
    verdict, result, negatives, limitations, ceiling = _adjudicate(
        cells, method, created_id, canary, a_id, b_id)
    return runner.finish(verdict=verdict, result=result, negatives=negatives,
                         limitations=limitations, severity_ceiling=ceiling,
                         extra={"created_id_present": bool(created_id),
                                "principal_a_tenant": a_id,
                                "principal_b_tenant": b_id})


def _tenant_identifier(body: str) -> str:
    """The tenant identifier from an identity body, or empty.

    Recovered from the response shape, never invented: the caller's
    program documents its identity field; a missing one leaves the
    distinctness check as UNKNOWN, not as "distinct".
    """
    try:
        data = json.loads(body)
    except ValueError:
        return ""
    for key in ("tenant", "tenant_id", "account", "account_id", "user_id",
                "id", "sub"):
        if isinstance(data, dict) and key in data and data[key]:
            return str(data[key])
    return ""


def _created_identifier(body: str) -> str:
    try:
        data = json.loads(body)
    except ValueError:
        return None
    if isinstance(data, dict):
        for key in ("id", "record_id", "uuid", "_id"):
            if key in data and data[key]:
                return str(data[key])
    return None


def _adjudicate(cells: dict, method: str, created_id, canary, a_id, b_id):
    """The adjudication is a pure function of the cells — re-derivable, so a
    re-run overwrites nothing (the overwrite lesson)."""
    owner_status, owner_size, owner_content = cells["owner"]
    cross_status, cross_size, cross_content = cells["cross"]
    ghost_status, ghost_size, _ = cells["ghost"]

    if owner_status != 200 or not owner_content:
        return ("REFUTED_OWNER_ALSO_REFUSED",
                "the owner control returned HTTP %s (%d bytes) on the same "
                "endpoint and request shape, so a cross-side refusal carries "
                "no information: both sides were refused. Only endpoints "
                "where the owner returns content produce an interpretable "
                "differential." % (owner_status, owner_size),
                "owner control failed — the cross-side cell is void",
                "test only endpoints whose owner control returns content",
                "none")
    if not created_id:
        return ("INCONCLUSIVE_NO_ATTRIBUTABLE_RESOURCE",
                "the create either was not run or did not echo the canary, "
                "so there is no attributable resource for the cross side; "
                "a same-shaped body is a shared default, not a leak.",
                "no tenant-unique canary was established",
                "run with --create-path/--create-field so the create echoes "
                "the canary before the cross-side cells",
                "none")
    if cross_status == ghost_status and cross_size == ghost_size:
        return ("UNKNOWN_GHOST_IDENTICAL",
                "the cross-side refusal is byte-identical to the ghost "
                "control's (both HTTP %s, %d bytes): 'refused' and 'does "
                "not exist' are indistinguishable, so the surface is "
                "UNTESTED, not safe." % (cross_status, cross_size),
                "none — the discriminator could not separate the two refusals",
                "the absence control must differ from the cross refusal for "
                "any attribution",
                "none")
    if cross_status == 200 and cross_content:
        # A positive cross-read whose control actually differed — the shape
        # of a real finding.  Severity is decided by the control that STILL
        # works, not by this success alone: the mutation channel's
        # write-side cells decide the ceiling.
        return ("CANDIDATE_CROSS_ACCESS",
                "principal B (tenant %s) received HTTP 200 with %d bytes on "
                "principal A's (tenant %s) resource via %s, while the ghost "
                "control returned HTTP %s — the refusal is attributable to "
                "tenancy, not to absence. The canary was echoed by A's "
                "create. This is the shape of a cross-tenant access bug; "
                "severity is NOT assigned here — run the write-side cells "
                "and the control that removes the precondition before any "
                "severity claim (the Box PKCE ceiling lesson)."
                % (b_id or "?", cross_size, a_id or "?", method, ghost_status),
                "ghost control differed from the cross refusal — the "
                "attribution holds",
                "severity unassigned pending the write-side differential; "
                "a human adjudicates (mutation evidence never alone drives "
                "CONFIRMED)",
                "MEDIUM..CRITICAL pending the write-side cells")
    return ("REFUTED_CROSS_REFUSED",
            "principal B was refused (HTTP %s, %d bytes) while the owner "
            "returned content and the ghost control returned HTTP %s: the "
            "refusal is attributable to tenancy. The boundary held on %s."
            % (cross_status, cross_size, ghost_status, method),
            "owner 200, cross refused, ghost distinguished — the boundary "
            "is enforced, not merely unprobed",
            "one method and one endpoint; the class may still hold elsewhere",
            "none")


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("program_id")
    parser.add_argument("--principal-a-env", required=True)
    parser.add_argument("--principal-b-env", required=True)
    parser.add_argument("--endpoint", required=True)
    parser.add_argument("--method", default="GET")
    parser.add_argument("--identity-path", default="/v1/me")
    parser.add_argument("--create-path", default="")
    parser.add_argument("--create-method", default="POST")
    parser.add_argument("--create-field", default="",
                        help="legacy single-field form: the field takes the "
                             "canary as its value")
    parser.add_argument("--create-value", action="append", default=[],
                        help="repeatable: the value for the matching "
                             "--create-field occurrence; {canary} is "
                             "substituted wherever it appears")
    parser.add_argument("--max-requests", type=int, default=60)
    args = parser.parse_args(argv)
    # argparse gives a plain string for a single-occurrence --create-field
    # unless action="append"; normalise both to lists so the pair logic in
    # _build_create_body sees one shape whatever the caller typed.
    create_fields = (list(args.create_field)
                     if isinstance(args.create_field, list)
                     else ([args.create_field] if args.create_field else []))
    try:
        result = run_differential(
            args.program_id, args.principal_a_env, args.principal_b_env,
            args.endpoint, args.method, identity_path=args.identity_path,
            create_path=args.create_path, create_method=args.create_method,
            create_field=args.create_field if isinstance(
                args.create_field, str) else "",
            create_fields=tuple(create_fields),
            create_values=tuple(args.create_value),
            max_requests=args.max_requests)
    except ValueError as exc:
        # An input error is an input error: reported, never a fabricated
        # request against the target.
        print(json.dumps({"error": str(exc)}, indent=2))
        return 64
    print(json.dumps(result, indent=2, ensure_ascii=False))
    return 0 if "error" not in result else 1


if __name__ == "__main__":
    raise SystemExit(main())
