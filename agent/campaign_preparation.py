"""Campaign preparation: scope evidence, candidate selection, fresh roots,
the operator-driven issuance seam, and the execution-route resolution.

This is the one service the GUI and the CLI share for the normal operator
workflow: browse a program, see its **current** published scope, let the
system pick a conservative in-scope candidate and a registered capability
that fits it, prepare a fresh campaign root with every legitimate artifact,
and -- only when the operator supplies the two references -- issue the
envelope through the **existing** authority and receive it through the
**existing** manager.

What this module is not:

* it issues no target request and constructs no network client for a target
  (its only transport reads the *program authority* -- HackerOne's public
  scope API -- never a bug-bounty asset);
* it invents no approval reference, authorization reference, approval
  binding or operator identity: ``issue_operation`` refuses to run without
  the operator's two distinct references and substitutes nothing;
* it is not a second authorization engine: it calls
  ``validate_live_authorization``, ``envelope_issuance_authority``,
  ``issue_campaign_authorization_envelope``, ``CampaignManager`` and
  ``LiveValidationRunner`` -- the same objects the CLI path uses;
* it is not campaign-specific: program, capability, target and budget are
  all derived from persisted records and the operator's inputs.

Stage vocabulary
----------------
``ok``        -- the stage's fact was established and recorded.
``blocked``   -- a precondition is missing; preparation stops here and the
                 reason is returned.  A blocked stage never proceeds.
``warning``   -- the fact is established but the operator must see it (for
                 example the asset is not bounty-eligible).
"""

from __future__ import annotations

import dataclasses
import datetime
import hashlib
import ipaddress
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

from agent.authorized_operation_capabilities import (
    CAPABILITIES, CAPABILITY_INDEX, CredentialPolicy, RedirectPolicy)
from agent.campaign_authorization_envelope import (
    CampaignAuthorizationEnvelope, envelope_issuance_authority,
    issue_campaign_authorization_envelope)
from agent.campaign_manager import CampaignManager
from agent.live_authorization import validate_live_authorization

PREPARATION_SCHEMA_VERSION = "bbh-campaign-preparation-v1"
SCOPE_EVIDENCE_SCHEMA_VERSION = "bbh-scope-evidence-v1"

#: HackerOne's public GraphQL: the program authority.  A request here is
#: not a bug-bounty target request.
GRAPHQL_URL = "https://hackerone.com/graphql"
GRAPHQL_TIMEOUT_SECONDS = 20.0
GRAPHQL_MAX_PAGES = 5
SCOPE_PAGE_SIZE = 100

_SCOPE_QUERY_TEMPLATE = (
    '{ team(handle:"%s") { name handle offers_bounties '
    'structured_scopes(first:%d%s) { edges { node { asset_type '
    'asset_identifier eligible_for_bounty instruction } } '
    'pageInfo { hasNextPage endCursor } } } }')

_HOSTNAME_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)"
                          r"(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$")
_VALUE_FORBIDDEN = ("?", "&", "=", "#", "%", " ", "\t", "\n", "\r", "/", "\\")
_KEY_FORBIDDEN = ("?", "&", "=", "#", "%", " ", "\t", "\n", "\r", "/", "\\")

#: The vocabulary that classifies an asset-level instruction.  A class is a
#: statement about what the program said, never an inference from silence.
_PHRASES_PROHIBITED = (
    "out of scope", "out-of-scope", "do not test", "don't test",
    "not to test", "to not test", "not actively test",
    "actively test against", "not authorized to test",
    "please do not attempt to test", "must not be tested",
    "no testing is permitted", "we would ask you to not",
    "we'd like to ask you to not", "ask you to not",
    "asking you not to", "please avoid", "do not actively test",
)
_PHRASES_CONDITIONAL = (
    "submit to", "submitted to", "report any security issues",
    "only for reporting", "notify us before testing", "notify us",
    "be extremely careful", "used by our customers",
    "requires an enterprise", "wearehackerone.com",
)


# ---------------------------------------------------------------------------
# Errors
# ---------------------------------------------------------------------------


class PreparationRefusal(RuntimeError):
    """A refusal that names the stage and what would satisfy it."""

    def __init__(self, stage: str, reason: str) -> None:
        super().__init__("%s: %s" % (stage, reason))
        self.stage = stage
        self.reason = reason


class IssuanceRefusal(RuntimeError):
    """Issuance refused because a required operator input is absent."""


class AuthorizationResolutionError(RuntimeError):
    """The persisted-authorization route is unavailable or invalid."""

    def __init__(self, kind: str, detail: str) -> None:
        super().__init__("%s: %s" % (kind, detail))
        self.kind = kind
        self.detail = detail


# ---------------------------------------------------------------------------
# Scope evidence
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class AssetEvidence:
    """One asset in a program's current published scope."""

    asset: str
    asset_type: str
    eligible_for_bounty: bool
    instruction: str


@dataclasses.dataclass(frozen=True)
class ScopeEvidence:
    """A program's current published scope, with its provenance."""

    program_id: str
    handle: str
    team: str
    offers_bounties: bool
    retrieved_utc: str
    source: str
    assets: Tuple[AssetEvidence, ...]
    complete: bool = True
    error: str = ""
    coverage: str = "all"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": SCOPE_EVIDENCE_SCHEMA_VERSION,
            "program_id": self.program_id,
            "handle": self.handle,
            "team": self.team,
            "offers_bounties": self.offers_bounties,
            "retrieved_utc": self.retrieved_utc,
            "source": self.source,
            "complete": self.complete,
            "error": self.error,
            "coverage": self.coverage,
            "assets": [dataclasses.asdict(a) for a in self.assets],
        }

    @classmethod
    def from_dict(cls, payload: Mapping[str, Any]) -> "ScopeEvidence":
        if payload.get("schema_version") != SCOPE_EVIDENCE_SCHEMA_VERSION:
            raise ValueError("not a scope-evidence record")
        assets = tuple(AssetEvidence(
            asset=str(a.get("asset", "")),
            asset_type=str(a.get("asset_type", "")),
            eligible_for_bounty=bool(a.get("eligible_for_bounty")),
            instruction=str(a.get("instruction", "")),
        ) for a in payload.get("assets") or ())
        return cls(
            program_id=str(payload.get("program_id", "")),
            handle=str(payload.get("handle", "")),
            team=str(payload.get("team", "")),
            offers_bounties=bool(payload.get("offers_bounties")),
            retrieved_utc=str(payload.get("retrieved_utc", "")),
            source=str(payload.get("source", "")),
            assets=assets,
            complete=bool(payload.get("complete", True)),
            error=str(payload.get("error", "")),
            coverage=str(payload.get("coverage", "all")),
        )

    def asset(self, value: str) -> Optional[AssetEvidence]:
        for row in self.assets:
            if row.asset == value:
                return row
        return None

    def age_seconds(self, now: Optional[float] = None) -> Optional[float]:
        if not self.retrieved_utc:
            return None
        try:
            stamp = datetime.datetime.fromisoformat(
                self.retrieved_utc.replace("Z", "+00:00"))
        except ValueError:
            return None
        now = now if now is not None else time.time()
        return max(0.0, now - stamp.timestamp())


class HackerOnePublicScopeSource:
    """The real source: HackerOne's own public GraphQL.

    A scope decision made from a local snapshot alone is a decision from a
    stale copy.  This source reads what the program authority publishes now,
    paginating the structured scope with a bounded number of requests, and
    reports a failure instead of guessing when it cannot.
    """

    url = GRAPHQL_URL

    def __init__(self, url: Optional[str] = None,
                 timeout: float = GRAPHQL_TIMEOUT_SECONDS,
                 opener: Any = None) -> None:
        self._url = url or GRAPHQL_URL
        self._timeout = timeout
        self._opener = opener

    def _post(self, query: str) -> Dict[str, Any]:
        body = json.dumps({"query": query}).encode("utf-8")
        request = urllib.request.Request(
            self._url, data=body, method="POST",
            headers={"Content-Type": "application/json",
                     "Accept": "application/json"})
        opener = self._opener or urllib.request.urlopen
        with opener(request, timeout=self._timeout) as response:
            return json.loads(response.read().decode("utf-8"))

    def fetch(self, handle: str) -> ScopeEvidence:
        retrieved = datetime.datetime.now(
            datetime.timezone.utc).isoformat()
        assets: List[AssetEvidence] = []
        offers_bounties = False
        team = ""
        cursor = ""
        for _ in range(GRAPHQL_MAX_PAGES):
            after = ', after:"%s"' % cursor if cursor else ""
            query = _SCOPE_QUERY_TEMPLATE % (handle, SCOPE_PAGE_SIZE, after)
            try:
                payload = self._post(query)
            except (urllib.error.URLError, OSError, ValueError) as exc:
                return ScopeEvidence(
                    program_id="", handle=handle, team=team,
                    offers_bounties=offers_bounties,
                    retrieved_utc=retrieved,
                    source=self._url, assets=tuple(assets), complete=False,
                    error="the program authority could not be read: %s" % exc)
            node = (payload.get("data") or {}).get("team")
            if not node:
                message = (payload.get("errors") or [{}])[0].get(
                    "message", "no such team")
                return ScopeEvidence(
                    program_id="", handle=handle, team=team,
                    offers_bounties=offers_bounties,
                    retrieved_utc=retrieved, source=self._url,
                    assets=tuple(assets), complete=False,
                    error="the program authority reports: %s" % message)
            team = str(node.get("name") or "")
            offers_bounties = bool(node.get("offers_bounties"))
            scope = node.get("structured_scopes") or {}
            for edge in scope.get("edges") or ():
                item = edge.get("node") or {}
                assets.append(AssetEvidence(
                    asset=str(item.get("asset_identifier", "")),
                    asset_type=str(item.get("asset_type", "")),
                    eligible_for_bounty=bool(item.get("eligible_for_bounty")),
                    instruction=str(item.get("instruction", "") or "")))
            page_info = scope.get("pageInfo") or {}
            if not page_info.get("hasNextPage"):
                return ScopeEvidence(
                    program_id="", handle=handle, team=team,
                    offers_bounties=offers_bounties,
                    retrieved_utc=retrieved, source=self._url,
                    assets=tuple(assets), complete=True)
            cursor = str(page_info.get("endCursor") or "")
            if not cursor:
                break
        return ScopeEvidence(
            program_id="", handle=handle, team=team,
            offers_bounties=offers_bounties, retrieved_utc=retrieved,
            source=self._url, assets=tuple(assets), complete=False,
            error="the published scope is longer than the bounded read; "
                  "not all assets were retrieved")


class EvidenceFileScopeSource:
    """A saved evidence file: the offline review and the test source."""

    def __init__(self, path: Path) -> None:
        self._path = Path(path)

    def fetch(self, handle: str) -> ScopeEvidence:  # noqa: D102
        payload = json.loads(self._path.read_text(encoding="utf-8"))
        evidence = ScopeEvidence.from_dict(payload)
        return dataclasses.replace(evidence, handle=handle)


# ---------------------------------------------------------------------------
# The stored side of the comparison
# ---------------------------------------------------------------------------


def stored_scope_rows(program: Mapping[str, Any]) -> List[Dict[str, Any]]:
    """The locally persisted in-scope rows for one program record."""
    scope = program.get("scope") or {}
    rows: List[Dict[str, Any]] = []
    for asset in scope.get("in_scope") or ():
        if not isinstance(asset, Mapping):
            continue
        rows.append({
            "value": str(asset.get("value", "")),
            "asset_type": str(asset.get("asset_type", "")),
            "description": str(asset.get("description", "") or ""),
        })
    return rows


def restriction_class(instruction: str) -> str:
    """Classify an asset-level instruction from its own words.

    ``UNRESTRICTED`` is only ever reported for an empty instruction; nothing
    here infers permission from silence about a phrase it does not know.
    """
    text = (instruction or "").strip().lower()
    if not text:
        return "UNRESTRICTED"
    for phrase in _PHRASES_PROHIBITED:
        if phrase in text:
            return "PROHIBITED"
    for phrase in _PHRASES_CONDITIONAL:
        if phrase in text:
            return "CONDITIONAL"
    return "UNRESTRICTED"


# ---------------------------------------------------------------------------
# Candidates
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CandidateRow:
    """One in-scope asset, evaluated for this workflow."""

    asset: str
    asset_type: str
    in_stored: bool
    in_current: bool
    eligible_for_bounty: Optional[bool]
    restriction: str
    restriction_instruction: str
    selectable: bool
    reason: str


def evaluate_assets(program: Mapping[str, Any],
                    evidence: ScopeEvidence
                    ) -> List[CandidateRow]:
    """Every asset of the CURRENT published scope, against the stored
    snapshot.

    The program authority is the source of truth: the rows are the
    CURRENT published scope's assets (whatever the fetch reported as
    bounty-eligible), so an asset the authority added since the local
    snapshot was taken is selectable without a re-ingest.  Fail-closed
    order: an asset that is not in the **current** published scope is
    never selectable -- a stored-only row that the current scope no
    longer names is evaluated and excluded for exactly that reason.
    """
    stored = {row["value"]: row for row in stored_scope_rows(program)}
    out_of_scope = {str(a.get("value", "")) if isinstance(a, Mapping)
                    else str(a)
                    for a in (program.get("scope") or {}).get(
                        "out_of_scope") or ()}
    # The evaluation universe: the current published scope's assets, plus
    # any stored-only row (so its disappearance from the authority is
    # reported rather than silently dropped).
    universe: Dict[str, Dict[str, Any]] = {}
    for asset in evidence.assets:
        value = str(asset.asset)
        if not value:
            continue
        universe[value] = {"value": value,
                           "asset_type": str(asset.asset_type),
                           "eligible_for_bounty": asset.eligible_for_bounty,
                           "instruction": asset.instruction}
    for value, row in stored.items():
        universe.setdefault(value, dict(row))
    rows: List[CandidateRow] = []
    for value, row in universe.items():
        current = evidence.asset(value)
        restriction = restriction_class(
            current.instruction if current else "")
        reasons: List[str] = []
        selectable = True
        if value in out_of_scope:
            selectable = False
            reasons.append("the program declares this asset out of scope")
        if current is None:
            selectable = False
            if evidence.coverage == "url_assets" and                     str(row.get("asset_type", "")).lower() != "url":
                reasons.append("this asset's class is not covered by the "
                               "URL-asset evidence extract")
            else:
                reasons.append("not present in the current published scope")
        elif restriction == "PROHIBITED":
            selectable = False
            reasons.append("the current instruction prohibits testing")
        elif restriction == "CONDITIONAL":
            selectable = False
            reasons.append("the current instruction restricts testing; "
                           "read it before proposing this asset")
        if row.get("asset_type") not in ("url", "URL"):
            selectable = False
            reasons.append("not a URL asset: %s"
                           % (row.get("asset_type") or "unknown"))
            if current is None:
                reasons.append("and not present in the current published "
                               "scope")
        elif "*" in value:
            selectable = False
            reasons.append("a wildcard rule: name the concrete host before "
                           "any target can be proposed")
        elif not _HOSTNAME_RE.match(value.lower()):
            selectable = False
            reasons.append("not a bare hostname this workflow can pin")
        if selectable:
            reasons.append("in the current published scope with no "
                           "asset-level testing restriction")
        rows.append(CandidateRow(
            asset=value,
            asset_type=str(row.get("asset_type", "")),
            in_stored=True,
            in_current=current is not None,
            eligible_for_bounty=(current.eligible_for_bounty
                                 if current else None),
            restriction=restriction,
            restriction_instruction=(current.instruction if current else ""),
            selectable=selectable,
            reason="; ".join(reasons)))
    # Selectable first, then bounty-eligible first, then alphabetical: the
    # recommendation the GUI shows is the most defensible row, never the
    # first alphabetically.
    rows.sort(key=lambda r: (not r.selectable, not r.eligible_for_bounty,
                             r.asset))
    return rows


# ---------------------------------------------------------------------------
# Capability fit
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class CapabilityOption:
    """A registered capability this workflow can offer, with its inputs."""

    capability_id: str
    purpose: str
    methods: Tuple[str, ...]
    max_requests: int
    credential_policy: str
    redirect_policy: str
    offerable: bool
    reason: str
    required_inputs: Tuple[str, ...] = ()
    input_prompts: Tuple[Tuple[str, str, str], ...] = ()


#: The exact target inputs a capability needs before a URL can be pinned.
#: Each entry is ``(name, prompt, placeholder)``.  A capability with no entry
#: here is not offerable for a target-URL operation: the workflow never
#: invents an input the contract does not declare.
_CAPABILITY_INPUTS: Dict[str, Tuple[Tuple[str, str, str], ...]] = {
    "controlled_public_surface_observation": (
        ("target_path", "The in-scope asset root path resolved from the "
                        "program scope record (the operator approves the "
                        "exact asset and path)", ""),
    ),
    "controlled_public_endpoint_observation": (
        ("target_path", "The endpoint the application itself named in an "
                        "authorized response (the operator approves the "
                        "exact endpoint and its source evidence)", ""),
    ),
    "controlled_browser_discovery": (
        ("target_path", "The in-scope seed page for the isolated browser "
                        "journey (the operator approves the exact path)", "/"),
        ("max_network_requests", "The maximum same-origin GET/HEAD "
                                 "requests the journey may send", "20"),
    ),
    "controlled_duplicate_parameter_observation": (
        ("query_key", "The single query key to duplicate (the operator "
                      "approves the exact key)", ""),
        ("first_value", "The first occurrence's value (the operator approves "
                        "the exact values)", ""),
        ("second_value", "The second occurrence's value (the operator "
                         "approves the exact values)", ""),
        ("target_path", "The path on the asset (must be a public page; "
                        "leave '/' for the asset root)", "/"),
    ),
    # The evidence-derived sibling: an identical input shape, but the
    # derivation supplies the key and the path from the campaign's own
    # retained observed-link evidence (the scheduler records the
    # provenance; the operator still approves the exact request).
    "controlled_evidence_parameter_observation": (
        ("query_key", "The query key the campaign's retained evidence "
                      "observed the application passing (the operator "
                      "approves the exact key)", ""),
        ("first_value", "The first occurrence's value (the operator approves "
                        "the exact values)", ""),
        ("second_value", "The second occurrence's value (the operator "
                         "approves the exact values)", ""),
        ("target_path", "The path where the evidence observed the key "
                        "(the operator approves the exact path)", "/"),
    ),
    "controlled_openapi_schema_observation": (
        ("target_path", "The path that serves the application's own schema "
                        "(the operator approves the exact path)",
         ""),
    ),
    # The server-side fetch surface.  The URL parameter and its value are
    # the thing the operator approves; the campaign derives them only from
    # the target's own retained evidence (a URL-valued parameter the
    # application itself passes), never by inventing a target.
    "controlled_duplicate_binding_differential": (
        ("query_key", "The single query key to duplicate (the operator "
                      "approves the exact key)", ""),
        ("first_value", "The first occurrence's value (the operator "
                        "approves the exact values)", ""),
        ("second_value", "The second occurrence's value (the operator "
                         "approves the exact values)", ""),
        ("target_path", "The path on the asset (must be a public page; "
                        "leave '/' for the asset root)", "/"),
    ),
    "controlled_reflection_context_observation": (
        ("query_key", "The query key the value differential observed the "
                      "application reflecting (the operator approves the "
                      "exact key)", ""),
        ("marker_value", "The benign self-describing marker to observe in "
                         "the response (the operator approves the exact "
                         "value; it is never a payload that executes on "
                         "retrieval)", "bbhrefmarker"),
        ("target_path", "The path on the asset (the operator approves the "
                        "exact path)", "/"),
    ),
    "controlled_server_side_fetch_observation": (
        ("url_key", "The query parameter the evidence observed the "
                    "application passing a URL through (the operator "
                    "approves the exact key)", "url"),
        ("url_value", "The absolute URL the operation will send (the "
                      "operator approves the exact value; an in-scope "
                      "asset keeps the fetch inside the program)",
         ""),
        ("target_path", "The in-scope path that carries the parameter "
                        "(the operator approves the exact path)", "/"),
    ),
    # --- the object-principal pair: the IDOR surface -------------------
    # The object identifier and the principal are the pair that makes an
    # access-control boundary observable: the SAME object requested under
    # ONE key with two values.  Both values are the operator's to approve;
    # the contract reads them from the request, never inventing an
    # identifier.
    "controlled_principal_object_observation": (
        ("target_path", "The in-scope path that carries the object "
                        "identifier (the operator approves the exact path)",
         "/"),
        ("second_principal_reference",
         "The credential reference name of the SECOND principal, from the "
         "operator's secure configuration; a differential with one "
         "principal observes nothing about scoping",
         ""),
    ),
    # --- the authorization-context differential: the cross-user surface ---
    # The pair is TWO DISTINCT PRINCIPALS against one target.  Principal A is
    # the campaign's own operator credential reference (already on record);
    # principal B is named here, with no default, because the operator
    # supplies it -- guessing an identity would manufacture the very
    # authorization the contract requires to be explicit.
    "controlled_principal_differential_observation": (
        ("target_path", "The in-scope path the two principals both request "
                        "(the operator approves the exact path)", "/"),
        ("second_principal_reference",
         "The credential reference name of the SECOND principal, from the "
         "operator's secure configuration; the same principal twice "
         "establishes no authorization context",
         ""),
    ),
    # --- the workflow-state pair: the state-machine surface -------------
    # One position in the workflow, requested by the operator's authorized
    # principal.  The POSITION is the operator's to name: a state named in a
    # static page establishes no enforced state, so the exact entry point is
    # what the request must target.
    "controlled_workflow_state_observation": (
        ("target_path", "The in-scope entry path for this workflow position "
                        "(the operator approves the exact path)", ""),
        ("workflow_position",
         "The workflow position being observed, named by the operator (the "
         "operator approves the exact position)", ""),
    ),
    # --- the mutation surface ------------------------------------------
    # The contract's methods include a mutating verb, so this workflow's
    # read-only transport does not offer it; the input form is declared so
    # the contract CAN be proposed with an exact, approvable objective
    # rather than a bare URL.
    # --- the callback surface: the SSRF vector -------------------------
    # --- the bounded race surface ---------------------------------------
    # --- the authenticated-endpoint surface ----------------------------
    # The operator names the documented endpoint: the contract refuses an
    # endpoint the program does not document, so the path is the operator's
    # to supply and the campaign never crawls for one.
    "controlled_authenticated_endpoint_observation": (
        ("target_path", "The program-documented endpoint path to observe as "
                        "the caller's own principal (the operator approves "
                        "the exact endpoint)", ""),
    ),
    "controlled_graphql_schema_acquisition": (
        ("target_path", "The path that serves the application's GraphQL "
                        "schema (the operator approves the exact path)",
         ""),
    ),
}


def capability_options() -> List[CapabilityOption]:
    """Every registered capability, marked offerable or not, with reasons."""
    options: List[CapabilityOption] = []
    for contract in CAPABILITIES:
        inputs = _CAPABILITY_INPUTS.get(contract.capability_id, ())
        read_methods = {"GET", "HEAD"} & set(contract.methods)
        # "Offerable" answers ONE question: can this workflow pin the
        # capability to an exact, operator-approved target URL and observe it
        # on one request?  It does NOT ask whether the contract needs a
        # credential.  A credentialed capability is offerable because the
        # campaign ASKS the operator for the credential reference through the
        # GUI and the credential itself stays in the operator's secure
        # configuration -- see agent/credential_reference_store.py.  The old
        # condition here (``credential_policy is CredentialPolicy.NONE``)
        # made a supplied credential unusable and refused every
        # credential-gated preparation with "not offerable by this
        # workflow", which is what stranded the live Box BB campaign's
        # authenticated observation on 2026-11-06.
        offerable = bool(inputs) and bool(read_methods)
        if not inputs:
            reason = ("no target-URL input form is declared for this "
                      "capability; propose it through the campaign engine "
                      "directly")
        elif not read_methods:
            reason = ("the contract declares no read-only method, so this "
                      "workflow's one-request observation cannot observe it")
        elif contract.credential_policy is not CredentialPolicy.NONE:
            reason = ("a read-only contract gated on the operator's "
                      "credential: the campaign asks for the credential "
                      "reference and the credential stays in the operator's "
                      "secure configuration")
        else:
            reason = ("a read-only, credential-free contract whose objective "
                      "is observable on one approved request")
        options.append(CapabilityOption(
            capability_id=contract.capability_id,
            purpose=contract.purpose,
            methods=tuple(contract.methods),
            max_requests=contract.max_requests,
            credential_policy=contract.credential_policy.value,
            redirect_policy=contract.redirect_policy.value,
            offerable=offerable,
            reason=reason,
            required_inputs=tuple(name for name, _, _ in inputs),
            input_prompts=tuple(inputs)))
    return options


def capability_option(capability_id: str) -> Optional[CapabilityOption]:
    for option in capability_options():
        if option.capability_id == capability_id:
            return option
    return None


# ---------------------------------------------------------------------------
# The exact target
# ---------------------------------------------------------------------------


#: The schema-acquisition family: their objective is the SCHEMA itself,
#: served at the path the operator names -- so the approved request is
#: that path, and no query input is invented for them.
_SCHEMA_PATH_CAPABILITIES = frozenset({
    "controlled_openapi_schema_observation",
    "controlled_authenticated_endpoint_observation",
    "controlled_graphql_schema_acquisition",
    # A public-surface observation is likewise the path itself: its objective
    # is the asset's own root page, and it must not invent a query input.
    "controlled_public_surface_observation",
    "controlled_public_endpoint_observation",
    "controlled_browser_discovery",
})


#: The capabilities whose target URL is the duplicate-key query pair
#: (``?key=first&key=second``).  Every one of them observes the same
#: shape -- whether the endpoint distinguishes two values carried under
#: ONE key -- across a different objective (parameter binding, the
#: object-principal access boundary, the workflow state, the callback
#: input, the racing write).
_QUERY_PAIR_CAPABILITIES = frozenset({
    "controlled_duplicate_parameter_observation",
    "controlled_evidence_parameter_observation",
    "controlled_duplicate_binding_differential",
    "controlled_principal_object_observation",
    "controlled_principal_differential_observation",
    "controlled_workflow_state_observation",
    "controlled_state_transition_observation",
    "controlled_callback_input_observation",
    "controlled_bounded_race_observation",
    "controlled_mutation_field_observation",
})


#: The capabilities whose target URL is a SINGLE query occurrence carrying
#: the approved value: the reflection-context observation asks the endpoint
#: to render one value, so its request carries that one occurrence.
_SINGLE_VALUE_CAPABILITIES = frozenset({
    "controlled_reflection_context_observation",
})

#: The capabilities whose target URL is ONE url, observed more than once under
#: a DIFFERENT principal or workflow position.
#
#: A principal differential asks whether the same target decides differently
#: for two principals, and a workflow-state observation asks whether a
#: state-specific response is reachable at one position.  Neither is a
#: request-variant test, so neither may carry a query pair: giving them the
#: ``?id=1&id=2`` shape would (a) make the two "principals" differ by a
#: value rather than by an authority, which the contracts explicitly reject
#: ("an anonymous observation establishes no principal scope"), and (b)
#: fabricate the parameter the application's own evidence never named.
_SINGLE_URL_CAPABILITIES = frozenset({
    "controlled_principal_object_observation",
    "controlled_principal_differential_observation",
    "controlled_workflow_state_observation",
})


def _validate_fetch_destination(value: str,
                                allowed_hosts: Sequence[str] = ()) -> None:
    """Refuse forbidden nested fetch destinations before approval/fingerprinting.

    This is deliberately not DNS resolution: a name can be rebound later.  The
    exact decoded public destination must still receive explicit operator
    approval, and the frozen transport never follows redirects.
    """
    if len(value) > 2048 or any(ord(char) < 32 for char in value) or "\\" in value:
        raise PreparationRefusal(
            "target_pinned", "the fetch destination is malformed")
    try:
        parts = urllib.parse.urlsplit(value)
    except ValueError:
        raise PreparationRefusal(
            "target_pinned", "the fetch destination is malformed") from None
    if parts.scheme not in ("http", "https") or not parts.hostname or \
            parts.username is not None or parts.password is not None or \
            "%" in parts.netloc:
        raise PreparationRefusal(
            "target_pinned",
            "the fetch destination must be an absolute public http(s) URL without userinfo")
    host = (parts.hostname or "").rstrip(".").lower()
    if host in {"localhost", "metadata", "metadata.google.internal",
                "169.254.169.254", "instance-data", "instance-data.ec2.internal"} or \
            host.endswith((".localhost", ".internal", ".local", ".home.arpa")):
        raise PreparationRefusal(
            "target_pinned", "the fetch destination names a local or metadata service")
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        # Reject decimal, octal, hexadecimal and shortened numeric IP spellings
        # rather than allowing a parser differential to reinterpret them.
        labels = host.split(".")
        mixed_numeric = len(labels) > 1 and all(re.fullmatch(
            r"(?:0x[0-9a-f]+|[0-9]+)", label) for label in labels)
        if mixed_numeric or re.fullmatch(r"[0-9.]+", host) or re.fullmatch(
                r"0x[0-9a-f]+", host) or re.fullmatch(r"[0-9a-f]+:[0-9a-f:]+", host):
            raise PreparationRefusal(
                "target_pinned", "the fetch destination uses a noncanonical IP form") from None
    else:
        if not address.is_global:
            raise PreparationRefusal(
                "target_pinned",
                "the fetch destination must be a public non-internal address")
        return
    if isinstance(allowed_hosts, str):
        allowed_hosts = [part.strip() for part in allowed_hosts.split(",")]
    trusted = {str(item).strip().rstrip(".").lower()
               for item in allowed_hosts if str(item).strip()}
    if host not in trusted:
        raise PreparationRefusal(
            "target_pinned",
            "hostname fetch destinations require an explicit trusted callback "
            "allowlist; string validation cannot establish a public destination")


def build_target_url(*, hostname: str, capability_id: str,
                     inputs: Mapping[str, str],
                     require_https: bool = True) -> str:
    """Pin the exact target URL, or refuse.

    The URL is the thing the operator approves, so its shape is validated
    here rather than downstream: the hostname must be the selected asset (no
    drift), the scheme is pinned, and a value that would introduce another
    key is refused.
    """
    option = capability_option(capability_id)
    if option is None:
        raise PreparationRefusal("target_pinned",
                                 "capability %r is not registered"
                                 % capability_id)
    # EVERY declared input gates the pin, ``target_path`` included.  It used
    # to be excluded and then defaulted to "/", which silently pinned the
    # asset root for a capability that requires a documented endpoint -- the
    # exact "bare hostname with no input" this planner refuses, and the reason
    # a contract demanding a documented endpoint could observe the wrong one.
    missing = [name for name in option.required_inputs
               if not str(inputs.get(name, "")).strip()]
    if missing:
        raise PreparationRefusal(
            "target_pinned",
            "the capability needs the operator's input for: %s"
            % ", ".join(missing))
    path = str(inputs.get("target_path") or "").strip() or "/"
    if not path.startswith("/"):
        raise PreparationRefusal("target_pinned",
                                 "the path must start with '/'")
    scheme = "https" if require_https else "http"
    if capability_id in _SINGLE_URL_CAPABILITIES:
        # One url, observed more than once under a different principal or
        # position.  No key and no value are invented here.
        return "%s://%s%s" % (scheme, hostname, path)
    if capability_id in _QUERY_PAIR_CAPABILITIES:
        key = str(inputs.get("query_key", "")).strip()
        first = str(inputs.get("first_value", "")).strip()
        second = str(inputs.get("second_value", "")).strip()
        for label, value, forbidden in (("key", key, _KEY_FORBIDDEN),
                                        ("first value", first,
                                         _VALUE_FORBIDDEN),
                                        ("second value", second,
                                         _VALUE_FORBIDDEN)):
            if not value:
                raise PreparationRefusal("target_pinned",
                                         "the %s is empty" % label)
            for char in forbidden:
                if char in value:
                    raise PreparationRefusal(
                        "target_pinned",
                        "the %s contains %r, which would add another key or "
                        "escape the approved URL shape" % (label, char))
        return "%s://%s%s?%s=%s&%s=%s" % (scheme, hostname, path,
                                          key, first, key, second)
    if capability_id == "controlled_server_side_fetch_observation":
        # The URL the operation sends is percent-encoded into the query so
        # a value carrying its own separators cannot add another key or
        # escape the approved URL shape: the operator approves the exact
        # decoded value, and the transport carries exactly one parameter.
        key = str(inputs.get("url_key", "")).strip()
        value = str(inputs.get("url_value", "")).strip()
        if not key or not value:
            raise PreparationRefusal("target_pinned",
                                     "the url key and url value are required")
        for char in _KEY_FORBIDDEN:
            if char in key:
                raise PreparationRefusal(
                    "target_pinned",
                    "the url key contains %r, which would add another key"
                    % char)
        try:
            parsed = urllib.parse.urlsplit(value)
        except ValueError:
            parsed = None
        if parsed is None or parsed.scheme not in ("http", "https") \
                or not parsed.hostname:
            raise PreparationRefusal(
                "target_pinned",
                "the url value must be an absolute http(s) URL")
        if parsed.username is not None or parsed.password is not None:
            raise PreparationRefusal(
                "target_pinned",
                "the url value must not contain userinfo or credentials")
        _validate_fetch_destination(
            value, allowed_hosts=inputs.get("allowed_fetch_hosts", ()))
        encoded = urllib.parse.quote(value, safe="")
        return "%s://%s%s?%s=%s" % (scheme, hostname, path, key, encoded)
    if capability_id in _SINGLE_VALUE_CAPABILITIES:
        key = str(inputs.get("query_key", "")).strip()
        value = str(inputs.get("marker_value", "")).strip()
        for label, candidate, forbidden in (
                ("key", key, _KEY_FORBIDDEN),
                ("marker value", value, _VALUE_FORBIDDEN)):
            if not candidate:
                raise PreparationRefusal(
                    "target_pinned", "the %s is empty" % label)
            for char in forbidden:
                if char in candidate:
                    raise PreparationRefusal(
                        "target_pinned",
                        "the %s contains %r, which would add another key or "
                        "escape the approved URL shape" % (label, char))
        return "%s://%s%s?%s=%s" % (scheme, hostname, path, key, value)
    if capability_id in _SCHEMA_PATH_CAPABILITIES:
        # The schema-acquisition family: its objective is the schema itself,
        # served at the path the operator names -- so the approved request
        # is that path and no query input is invented for it.
        return "%s://%s%s" % (scheme, hostname, path)
    raise PreparationRefusal(
        "target_pinned",
        "capability %r declares no target-URL input form, so its objective "
        "cannot be observed on one approved request; propose its input "
        "form through the capability contract first" % capability_id)


# ---------------------------------------------------------------------------
# The prepared campaign
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class PreparationStage:
    name: str
    status: str            # ok | blocked | warning
    reason: str
    evidence: Mapping[str, Any] = dataclasses.field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {"name": self.name, "status": self.status,
                "reason": self.reason, "evidence": dict(self.evidence)}


@dataclasses.dataclass(frozen=True)
class PreparedCampaign:
    campaign_id: str
    root: str
    program_id: str
    program_name: str
    hostname: str
    capability_id: str
    target_url: str
    max_total_requests: int
    per_operation_max_requests: int
    scope_fingerprint: str
    stages: Tuple[PreparationStage, ...]
    blocked: bool
    dossier: Mapping[str, Any]
    scope_evidence: Mapping[str, Any]
    authorization_state: str
    operation_identity: str = ""
    envelope_id: str = ""
    approved: bool = False

    def to_dict(self) -> Dict[str, Any]:
        return {
            "schema_version": PREPARATION_SCHEMA_VERSION,
            "campaign_id": self.campaign_id,
            "root": self.root,
            "program_id": self.program_id,
            "program_name": self.program_name,
            "hostname": self.hostname,
            "capability_id": self.capability_id,
            "target_url": self.target_url,
            "max_total_requests": self.max_total_requests,
            "per_operation_max_requests": self.per_operation_max_requests,
            "scope_fingerprint": self.scope_fingerprint,
            "stages": [s.to_dict() for s in self.stages],
            "blocked": self.blocked,
            "dossier": dict(self.dossier),
            "scope_evidence": dict(self.scope_evidence),
            "authorization_state": self.authorization_state,
            "operation_identity": self.operation_identity,
            "envelope_id": self.envelope_id,
            "approved": self.approved,
        }


def _fresh_root(data_dir: Path, program_id: str, capability_id: str,
                hostname: str) -> Path:
    """A fresh, isolated root that never overwrites an issued campaign."""
    slug = "%s-%s-%s" % (program_id, capability_id.replace("controlled_", "")
                         .replace("_observation", ""), hostname)
    base = Path(data_dir) / "campaign_studio" / slug
    if not base.exists():
        return base
    index = 2
    while True:
        candidate = Path("%s-r%d" % (base, index))
        if not candidate.exists():
            return candidate
        index += 1


def _manager_for(root: Path, epoch: Optional[int] = None) -> CampaignManager:
    return CampaignManager(
        programs_dir=str(root / "programs"),
        observed_links_dir=str(root / "observed_links"),
        campaigns_dir=str(root / "campaigns"),
        registry_dir=str(root / "campaign_manager"),
        scope_validator=_scope_validator(),
        current_epoch=(lambda: epoch) if epoch is not None else None)


def read_authoritative_campaign_state(root: Path, campaign_id: str
                                      ) -> Dict[str, Any]:
    """A campaign's authoritative state, read from its append-only ledger.

    ``<root>/campaigns/<campaign_id>.json`` is a HUMAN-READABLE DUPLICATE that
    the manager stopped updating as it changed.  On the live 2026-11-09
    Booking.com tree it reported ``requests_consumed: 0`` for operations whose
    own ledger recorded an ``executing`` event, so tooling that read it
    presented approved operations as never-run, and this module's root
    resolution used it to decide whether a live root was usable -- a wrong
    answer there discards a valid root, re-prepares it WITHOUT an envelope, and
    parks the campaign for an issuance that already happened.

    The ledger is the record.  Every decision point reads it, not the copy.

    Returns a fixed-shape dict; an absent or unreadable ledger yields zeros
    rather than a guess, so a caller treats it as "unknown" and fails closed
    exactly as it does for the copy it replaced.
    """
    events_path = Path(root) / "campaign_manager" / str(campaign_id) / \
        "events.jsonl"
    state: Dict[str, Any] = {"target_count": 0, "selected_target": "",
                             "executed": False, "executed_targets": [],
                             "event_count": 0, "last_event_kind": "",
                             "ledger_path": str(events_path),
                             "ledger_present": events_path.is_file()}
    if not events_path.is_file():
        return state
    try:
        lines = events_path.read_text(encoding="utf-8").splitlines()
    except (OSError, ValueError):
        return state
    for line in lines:
        if not line.strip():
            continue
        try:
            event = json.loads(line)
        except ValueError:
            continue
        if not isinstance(event, dict):
            continue
        state["event_count"] += 1
        state["last_event_kind"] = str(event.get("kind", ""))
        detail = event.get("detail") or {}
        if not isinstance(detail, dict):
            continue
        if state["last_event_kind"] == "discovered":
            try:
                state["target_count"] = max(state["target_count"],
                                            int(detail.get("target_count", 0)
                                                or 0))
            except (TypeError, ValueError):
                pass
        if state["last_event_kind"] == "selected":
            # A selection is stronger evidence than a candidate count: the
            # coordinator chose an exact target, so the campaign is not merely
            # prepared, it has a target the envelope covers.
            state["selected_target"] = str(detail.get("target_url", "") or "")
        if state["last_event_kind"] == "executing":
            state["executed"] = True
            target = str(detail.get("target_url", "") or "")
            if target:
                state["executed_targets"].append(target)
    return state


def _scope_validator() -> Any:
    from scope_validator import ScopeValidator
    return ScopeValidator()


def prepare_campaign(*, data_dir: Path, program: Mapping[str, Any],
                     program_path: Path,
                     evidence: ScopeEvidence,
                     capability_id: str,
                     target_inputs: Mapping[str, str],
                     max_total_requests: Optional[int] = None,
                     per_operation_max_requests: Optional[int] = None,
                     current_epoch: Optional[int] = None,
                     credential_reference: str = "",
                     operation_identity: str = "",
                     evidence_dependencies: Sequence[str] = (),
                     research_stage: str = "",
                     behavior_class: str = "",
                     application_provenance: Optional[Mapping[str, Any]] = None
                     ) -> PreparedCampaign:
    """Run the preparation stages; stop at the first blocked one.

    Every stage records its fact.  Nothing here records an approval, issues
    an envelope or issues a request.
    """
    program_id = str(program.get("program_id", ""))
    program_name = str(program.get("name", ""))
    capability = CAPABILITY_INDEX.get(capability_id)
    option = capability_option(capability_id)
    stages: List[PreparationStage] = []
    dossier: Dict[str, Any] = {}

    def stage(name: str, ok: bool, reason: str,
              evidence_map: Optional[Mapping[str, Any]] = None,
              warning: bool = False) -> bool:
        status = "ok" if ok else ("warning" if warning else "blocked")
        stages.append(PreparationStage(name, status, reason,
                                       evidence_map or {}))
        return ok

    program_ok = bool(program_id) and program_path.is_file()
    if not stage("program_loaded", program_ok,
                 "the program record is persisted" if program_ok
                 else "no persisted program record for %r" % program_id,
                 {"program_id": program_id, "name": program_name,
                  "last_reviewed": program.get("last_reviewed", "")}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)

    scope_ok = bool(evidence.complete) and not evidence.error
    scope_age = evidence.age_seconds()
    if not stage("scope_validated_current", scope_ok,
                 "the current published scope was read from %s at %s"
                 % (evidence.source, evidence.retrieved_utc) if scope_ok
                 else evidence.error or "the current published scope could "
                 "not be read",
                 {"retrieved_utc": evidence.retrieved_utc,
                  "source": evidence.source,
                  "age_seconds": scope_age,
                  "offers_bounties": evidence.offers_bounties,
                  "assets": len(evidence.assets)}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)

    rows = evaluate_assets(program, evidence)
    stored_host = None
    # The candidate comes from the operator's selected inputs; the service
    # re-derives which stored asset the hostname must match.
    try:
        target_url = build_target_url(
            hostname="pending", capability_id=capability_id,
            inputs=target_inputs)
    except PreparationRefusal as refusal:
        stage("capability_inputs_complete", False, refusal.reason)
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)
    hostname = _hostname_of(target_inputs)
    # The credential reference is an OPAQUE IDENTIFIER, not a value, so it is
    # recorded here beside the other non-secret facts (target path, allowed
    # methods, program identity).  The execution path reads it back from this
    # prepared record and resolves the credential in the operator's secure
    # configuration; nothing in this dossier carries a secret.
    dossier_credential_reference = str(credential_reference or "").strip()

    if not stage("capability_inputs_complete", True,
                 "the operator supplied the exact target inputs the "
                 "capability contract requires",
                 {"inputs": {k: v for k, v in target_inputs.items()
                             if k != "target_path"},
                  "path": str(target_inputs.get("target_path", "/"))}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)

    if capability is None or option is None or not option.offerable:
        stage("capability_registered", False,
              "capability %r is not offerable by this workflow" %
              capability_id)
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)
    if not stage("capability_registered", True,
                 "the capability is registered and its contract fits a "
                 "read-only public observation",
                 {"purpose": capability.purpose,
                  "methods": list(capability.methods),
                  "max_requests": capability.max_requests,
                  "forbidden": list(capability.forbidden)}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)

    # The exact hostname must be a stored asset, in current scope.
    match = _match_asset(rows, hostname)
    if match is None:
        for row in rows:
            if row.asset == hostname:
                stage("asset_in_current_scope", False, row.reason,
                      {"asset": row.asset,
                       "restriction": row.restriction,
                       "instruction": row.restriction_instruction})
                return _blocked_prepared(stages, program_id, program_name,
                                         capability_id, "", dossier, evidence)
        stage("asset_in_current_scope", False,
              "no stored in-scope asset named %r" % hostname,
              {"hostname": hostname})
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)
    stored_host = match.asset
    in_scope_ok = match.in_current and match.restriction == "UNRESTRICTED"
    if not stage("asset_in_current_scope", in_scope_ok, match.reason,
                 {"asset": match.asset,
                  "in_stored": match.in_stored,
                  "in_current": match.in_current,
                  "restriction": match.restriction,
                  "instruction": match.restriction_instruction,
                  "eligible_for_bounty": match.eligible_for_bounty}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)
    stage("bounty_eligibility",
          bool(match.eligible_for_bounty),
          "the current published scope marks this asset eligible for a "
          "bounty" if match.eligible_for_bounty else
          "the current published scope does NOT mark this asset eligible "
          "for a bounty: this run proves the pipeline, it is not a bounty "
          "claim",
          {"eligible_for_bounty": match.eligible_for_bounty,
           "program_offers_bounties": evidence.offers_bounties},
          warning=not match.eligible_for_bounty)

    try:
        target_url = build_target_url(hostname=hostname,
                                      capability_id=capability_id,
                                      inputs=target_inputs)
    except PreparationRefusal as refusal:
        stage("target_pinned", False, refusal.reason)
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)
    if not stage("target_pinned", True,
                 "the exact target URL is pinned and validated",
                 {"target_url": target_url,
                  "hostname": hostname,
                  "methods": list(capability.methods)}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, "", dossier, evidence)

    total = max_total_requests if max_total_requests is not None \
        else capability.max_requests
    per_op = per_operation_max_requests \
        if per_operation_max_requests is not None else capability.max_requests
    budget_ok = 1 <= total <= capability.max_requests and \
        1 <= per_op <= capability.max_requests
    if not stage("budget_within_capability", budget_ok,
                 "budget %d total / %d per operation, inside the capability "
                 "maximum of %d" % (total, per_op, capability.max_requests)
                 if budget_ok else
                 "a budget of %d/%d exceeds the capability maximum of %d"
                 % (total, per_op, capability.max_requests),
                 {"max_total_requests": total,
                  "per_operation_max_requests": per_op,
                  "capability_max_requests": capability.max_requests}):
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, target_url, dossier, evidence)

    root = _fresh_root(data_dir, program_id, capability_id, hostname)
    root.mkdir(parents=True, exist_ok=True)
    programs = root / "programs"
    programs.mkdir(parents=True, exist_ok=True)
    if program_path.is_file():
        import shutil
        shutil.copyfile(program_path, programs / program_path.name)
    (root / "authoritative_scope_evidence.json").write_text(
        json.dumps(evidence.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")

    manager = _manager_for(root, current_epoch)
    try:
        record = manager.create_campaign(
            program_id=program_id, capability_id=capability_id,
            objective=capability.establishes[0]
            if capability.establishes else "duplicate_parameter_semantics",
            snapshot_id="", operation_identity=operation_identity)
    except Exception as exc:  # a refusal is a stage, never a crash
        stage("campaign_registered", False,
              "the campaign engine refused registration: %s" % exc)
        return _blocked_prepared(stages, program_id, program_name,
                                 capability_id, target_url, dossier, evidence)
    scope_fingerprint = manager.inspect_campaign(
        record.campaign_id)["record"]["scope_fingerprint"]

    dossier = {
        "program": {
            "name": program_name, "id": program_id,
            "platform": program.get("platform", "hackerone"),
            "policy_url": program.get("url", ""),
            "offers_bounties_current": evidence.offers_bounties,
            "asset_eligible_for_bounty_current":
                match.eligible_for_bounty,
            "asset_instruction_current": match.restriction_instruction,
            "stored_record_last_reviewed": program.get("last_reviewed", ""),
        },
        "target": {
            "url": target_url, "hostname": hostname,
            "path": str(target_inputs.get("target_path", "/")),
            "in_stored_snapshot": match.in_stored,
            "in_current_published_scope": match.in_current,
            "restriction_class": match.restriction,
            "eligible_for_bounty_current": match.eligible_for_bounty,
            "inputs": {k: v for k, v in target_inputs.items()
                       if k != "target_path"},
        },
        "capability": {
            "capability_id": capability_id,
            "source": "agent/authorized_operation_capabilities.py",
            "methods": list(capability.methods),
            "max_requests": capability.max_requests,
            "credential_policy": capability.credential_policy.value,
            "credential_reference": dossier_credential_reference,
            "redirect_policy": capability.redirect_policy.value,
            "establishes": list(capability.establishes),
            "evidence_contract": list(capability.evidence_contract),
            "fail_closed_conditions": list(capability.fail_closed_conditions),
            "forbidden": list(capability.forbidden),
        },
        "budget": {"max_total_requests": total,
                   "per_operation_max_requests": per_op},
        "objective": capability.purpose,
        "scope_evidence": {
            "source": evidence.source,
            "retrieved_utc": evidence.retrieved_utc,
            "age_seconds": scope_age,
            "complete": evidence.complete,
        },
        "inconclusive_when": (
            "the response cannot distinguish the bound occurrence, is a "
            "refused redirect, or is an error page naming neither value; "
            "the campaign then records an honest inconclusive outcome and "
            "spends no further request"),
        "prohibited": list(capability.forbidden),
        "expiry": "issued + 3600 seconds (operator decision at issuance)",
    }
    stage("campaign_registered", True,
          "the fresh campaign root was created and the campaign registered",
          {"campaign_id": record.campaign_id, "root": str(root),
           "scope_fingerprint": scope_fingerprint,
           "historical_campaign_untouched": True})

    readiness = [c.to_dict() for c in manager.readiness(record.campaign_id)]
    inspection = manager.inspect_campaign(record.campaign_id)
    stage("readiness_evaluated", True,
          "the engine's own readiness checks were run; the missing "
          "authorization inputs are reported, not filled",
          {"blocker": inspection["derived_state"]["blocker"],
           "readiness": readiness,
           "missing_inputs": ["approval_reference",
                              "authorization_reference"]})

    payload = {
        "schema_version": PREPARATION_SCHEMA_VERSION,
        "prepared_epoch": current_epoch if current_epoch is not None
        else int(time.time()),
        "campaign_id": record.campaign_id,
        "program_id": program_id,
        "capability_id": capability_id,
        "hostname": hostname,
        "target_url": target_url,
        "target_inputs": {k: v for k, v in target_inputs.items()},
        "operation_identity": str(operation_identity or ""),
        "evidence_dependencies": [str(v) for v in evidence_dependencies],
        "research_stage": str(research_stage or ""),
        "behavior_class": str(behavior_class or ""),
        "application_provenance": dict(application_provenance or {}),
        "budget": {"max_total_requests": total,
                   "per_operation_max_requests": per_op},
        "scope_fingerprint": scope_fingerprint,
        "fresh_root": str(root),
        "authorization_state": "none: no approval reference and no envelope "
                               "exist; the two operator-supplied references "
                               "are the missing inputs",
        "scope_evidence": evidence.to_dict(),
        "dossier": dossier,
        "stages": [s.to_dict() for s in stages],
    }
    (root / "prepared_campaign.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    stage("dossier_persisted", True,
          "the dossier, the scope evidence and the stage record were written "
          "into the fresh root",
          {"dossier_path": str(root / "prepared_campaign.json")})

    return PreparedCampaign(
        campaign_id=record.campaign_id, root=str(root),
        program_id=program_id, program_name=program_name, hostname=hostname,
        capability_id=capability_id, target_url=target_url,
        max_total_requests=total, per_operation_max_requests=per_op,
        scope_fingerprint=scope_fingerprint, stages=tuple(stages),
        blocked=False, dossier=dossier,
        scope_evidence=evidence.to_dict(),
        authorization_state=payload["authorization_state"])


def _blocked_prepared(stages: List[PreparationStage], program_id: str,
                      program_name: str, capability_id: str, target_url: str,
                      dossier: Dict[str, Any], evidence: ScopeEvidence
                      ) -> PreparedCampaign:
    return PreparedCampaign(
        campaign_id="", root="", program_id=program_id,
        program_name=program_name, hostname="", capability_id=capability_id,
        target_url=target_url, max_total_requests=0,
        per_operation_max_requests=0, scope_fingerprint="",
        stages=tuple(stages), blocked=True, dossier=dossier,
        scope_evidence=evidence.to_dict(),
        authorization_state="preparation incomplete")


def _hostname_of(inputs: Mapping[str, str]) -> str:
    for key in ("hostname", "asset", "host"):
        value = str(inputs.get(key, "")).strip()
        if value:
            return value.lower().rstrip(".")
    return ""


def _match_asset(rows: Sequence[CandidateRow],
                 hostname: str) -> Optional[CandidateRow]:
    for row in rows:
        if row.asset.lower() == hostname.lower():
            return row
    return None


# ---------------------------------------------------------------------------
# Reading a prepared campaign back
# ---------------------------------------------------------------------------


def load_prepared(root: Path) -> Mapping[str, Any]:
    path = Path(root) / "prepared_campaign.json"
    return json.loads(path.read_text(encoding="utf-8"))


def prepared_under(data_dir: Path) -> List[Dict[str, Any]]:
    """Every prepared campaign in this tree, newest root first."""
    out: List[Dict[str, Any]] = []
    base = Path(data_dir) / "campaign_studio"
    if not base.is_dir():
        return out
    for path in sorted(base.iterdir(), key=lambda p: p.stat().st_mtime,
                       reverse=True):
        payload_path = path / "prepared_campaign.json"
        if not payload_path.is_file():
            continue
        try:
            payload = json.loads(payload_path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        approval_path = path / "operator_execution_approval.json"
        issued_path = path / "issued_context.json"
        payload["approved"] = approval_path.is_file()
        payload["issued"] = issued_path.is_file()
        out.append(payload)
    return out


# ---------------------------------------------------------------------------
# The issuance seam (the operator's two references)
# ---------------------------------------------------------------------------


def _safety_policy(capability_id: str) -> Tuple[str, ...]:
    """The capability's prohibitions plus rules this workflow adds.

    The campaign gate refuses an envelope whose safety policy is exactly the
    capability's own set (a self-conflicting operation), so the entries below
    must add at least one prohibition the contract does not already declare.
    Both are general operator rules, not relaxations.
    """
    forbidden = set(CAPABILITY_INDEX[capability_id].forbidden)
    return tuple(sorted(forbidden | {
        "must not treat any response to this operation as evidence about a "
        "target this envelope does not name",
        "must not infer a vulnerability from an inconclusive response",
    }))


def _credential_reference_for(capability: Any, supplied: Any) -> Optional[str]:
    """The credential reference THIS operation may carry, or None.

    The issuance authority refuses BOTH directions -- an
    AUTHORIZED_INPUT_ONLY operation with no reference ("requires a bounded
    opaque credential reference") and a credential-free one WITH a reference
    ("CredentialPolicy.NONE cannot carry a credential reference").  So the
    condition is the capability contract's own credential policy, never the
    campaign's state: a campaign that supplied one reference for its gated
    observation must not carry that reference onto its credential-free
    follow-ups in the same campaign.  That is exactly what the live
    2026-11-06 Box BB campaign hit on its evidence-parameter operations.
    """
    if capability is None:
        return None
    if capability.credential_policy is not             CredentialPolicy.AUTHORIZED_INPUT_ONLY:
        return None
    reference = str(supplied or "").strip()
    return reference or None


def _operator_reference(value: Any, label: str) -> str:
    """Return a bounded opaque reference, never recognized secret material."""
    text = str(value or "").strip()
    from agent.secret_redaction import looks_like_secret, redact_secrets
    if not text or len(text) > 256 or any(char.isspace() for char in text) or \
            any(ord(char) < 32 for char in text):
        raise ValueError("%s must be a bounded opaque non-secret reference" % label)
    if looks_like_secret(text) or redact_secrets(text) != text:
        raise ValueError("%s must not contain credential material" % label)
    return text


def issue_operation(root: Path, *, approval_reference: str,
                    authorization_reference: str,
                    issued_epoch: Optional[int] = None,
                    expiration_seconds: int = 3600,
                    credential_reference: str = "") -> Dict[str, Any]:
    """Issue the live authorization and envelope from the operator's inputs.

    Both references must be supplied by the operator out of band.  Nothing
    is defaulted, substituted or fabricated, and the two must be distinct
    (the issuance authority refuses them being equal).

    ``credential_reference`` is the opaque name of the operator's credential
    for a credential-gated capability.  It is a non-secret identifier, so it
    is recorded on the envelope's authorization record where the execution
    path later reads it; an empty value leaves a credential-free operation's
    record exactly as it was.
    """
    approval = (approval_reference or "").strip()
    authorization = (authorization_reference or "").strip()
    if not approval:
        raise IssuanceRefusal(
            "the approval reference is required: the operator's recorded "
            "approval binding, supplied out of band. This service never "
            "invents one.")
    if not authorization:
        raise IssuanceRefusal(
            "the authorization reference is required: the operator's "
            "recorded authorization, distinct from the approval binding. "
            "This service never invents one.")
    if approval == authorization:
        raise IssuanceRefusal(
            "the approval binding and the authorization reference must be "
            "distinct; the issuance authority refuses them being equal")
    try:
        approval = _operator_reference(approval, "the approval reference")
        authorization = _operator_reference(
            authorization, "the authorization reference")
    except ValueError as exc:
        raise IssuanceRefusal(str(exc)) from exc

    root = Path(root)
    prepared = load_prepared(root)
    campaign_id = prepared["campaign_id"]
    capability = CAPABILITY_INDEX.get(prepared["capability_id"])
    hostname = prepared["hostname"]
    target_url = prepared["target_url"]
    budget = prepared["budget"]

    issued = issued_epoch if issued_epoch is not None else int(time.time())
    expires = issued + expiration_seconds
    manager = _manager_for(root, issued)

    # (a) The human live authorization, built AND validated by the existing
    # Phase 31 path; it fails closed on any absent or ambiguous field.
    auth = validate_live_authorization(
        prepared["program_id"],
        "%s-%s" % (prepared["capability_id"], hostname),
        prepared["capability_id"],
        hostname,
        authorization,
        allowed_paths=(prepared.get("dossier", {}).get("target", {})
                       .get("path", "/"),),
        ports=frozenset({443}),
        # The live validation authorization is read-only (GET/HEAD in
        # this model): a contract whose method set also lists a mutating
        # verb authorizes its read-only member, never a mutation.
        permitted_methods=frozenset(
            m for m in capability.methods if m in ("GET", "HEAD")) or
        frozenset({"GET"}),
        max_requests=budget["max_total_requests"],
        redirect_policy=capability.redirect_policy,
        credential_policy=capability.credential_policy,
        credential_reference=_credential_reference_for(capability,
                                                      credential_reference),
        human_approval_recorded=True,
        expiration_epoch=expires,
        current_epoch=issued,
    )

    # (b) The approval reference the operator recorded out of band.
    manager.record_approval_reference(campaign_id, approval)

    # (c) The envelope, minted FROM an issuance authority whose operation
    # identity derives from the two references.
    authority = envelope_issuance_authority(
        authorization_reference=authorization, approval_binding=approval,
        issued_by="human-operator")
    envelope = issue_campaign_authorization_envelope(
        authority=authority,
        program_id=prepared["program_id"],
        scope_fingerprint=prepared["scope_fingerprint"],
        snapshot_id="",
        authorized_targets=(target_url,),
        allowed_capabilities=(prepared["capability_id"],),
        max_total_requests=budget["max_total_requests"],
        per_operation_max_requests=budget["per_operation_max_requests"],
        expiration_epoch=expires,
        issued_epoch=issued,
        target_selection_rule="explicit_target_set",
        # The campaign's transport is read-only (GET/HEAD): a contract
        # whose method set also lists a mutating verb is issued as its
        # read-only member, so the fetch observation runs as exactly the
        # one authorized GET the operator approves -- never a mutating
        # request this authorization model refuses.
        allowed_methods=tuple(
            m for m in capability.methods if m in ("GET", "HEAD"))
        or ("GET",),
        credential_policy=capability.credential_policy.value,
        redirect_policy=capability.redirect_policy.value,
        safety_policy=_safety_policy(prepared["capability_id"]),
    )

    # (d) Receive it through the supported path: receive_envelope validates
    # the envelope against the campaign's program and scope and appends the
    # envelope_received event.  It does not create, widen or re-budget.
    manager.receive_envelope(campaign_id, envelope,
                             approval_reference=approval)

    # (e) Deterministic selection inside the received envelope.
    manager.select_target(campaign_id)

    (root / "live_authorization.json").write_text(
        json.dumps(auth.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")
    (root / "envelope.json").write_text(
        json.dumps(envelope.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")
    # The persisted record the shared execution-route resolver reads.
    live_dir = root / "campaign"
    live_dir.mkdir(parents=True, exist_ok=True)
    (live_dir / "live_authorization.json").write_text(
        json.dumps(auth.to_dict(), indent=2, sort_keys=True),
        encoding="utf-8")

    issued_payload = {
        "campaign_id": campaign_id,
        "envelope_id": envelope.envelope_id,
        "envelope_fingerprint": envelope.fingerprint,
        "auth_id": auth.auth_id,
        "operation_identity": authority.operation_identity_reference(),
        "scope_fingerprint": prepared["scope_fingerprint"],
        "target_url": target_url,
        "capability_id": prepared["capability_id"],
        "max_total_requests": envelope.max_total_requests,
        "per_operation_max_requests": envelope.per_operation_max_requests,
        "authorized_targets": list(envelope.authorized_targets),
        "allowed_methods": list(envelope.allowed_methods),
        "credential_policy": envelope.credential_policy,
        "redirect_policy": envelope.redirect_policy,
        "issued_epoch": issued,
        "expiration_epoch": expires,
        "safety_policy": list(envelope.safety_policy),
        # The two references are recorded as supplied for the audit trail;
        # they are the operator's, not this service's.
        "approval_reference_supplied": approval,
        "authorization_reference_supplied": authorization,
        "note": ("issued from the operator-supplied references through the "
                 "existing authority; the engine received and validated the "
                 "envelope and created no authority of its own"),
    }
    (root / "issued_context.json").write_text(
        json.dumps(issued_payload, indent=2, sort_keys=True), encoding="utf-8")
    return issued_payload


# ---------------------------------------------------------------------------
# Automatic issuance-on-derivation: the recorded-issuance refresh
# ---------------------------------------------------------------------------


def recorded_issuance(root: Path) -> Dict[str, Any]:
    """The durable issuance a prepared root already carries, or ``{}``.

    The operator's two references are written on issuance for the audit
    trail, so a later refresh can rest on the SAME authority the operator
    already granted instead of asking for it twice.  This reads them back
    and invents, defaults or infers nothing: an absent or unreadable
    record yields ``{}`` and the caller asks the operator for a genuine
    issuance rather than fabricating one.
    """
    path = Path(root) / "issued_context.json"
    try:
        issued = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(issued, dict):
        return {}
    final = ""
    try:
        final = str(json.loads((Path(root) /
                                "operator_execution_approval.json")
                               .read_text(encoding="utf-8"))
                    .get("approval_reference") or "")
    except (OSError, ValueError):
        final = ""
    return {
        "issued": True,
        "approval_reference": str(
            issued.get("approval_reference_supplied") or ""),
        "authorization_reference": str(
            issued.get("authorization_reference_supplied") or ""),
        "final_approval_reference": final,
        "capability_id": str(issued.get("capability_id", "")),
        "target_url": str(issued.get("target_url", "")),
        "scope_fingerprint": str(issued.get("scope_fingerprint", "")),
        "max_total_requests": int(issued.get("max_total_requests", 0) or 0),
        "per_operation_max_requests": int(
            issued.get("per_operation_max_requests", 0) or 0),
        "allowed_methods": [str(m) for m in
                            issued.get("allowed_methods", []) or []],
        "credential_policy": str(issued.get("credential_policy", "")),
        "redirect_policy": str(issued.get("redirect_policy", "")),
        "issued_epoch": int(issued.get("issued_epoch", 0) or 0),
        "expiration_epoch": int(issued.get("expiration_epoch", 0) or 0),
        "envelope_fingerprint": str(issued.get("envelope_fingerprint", "")),
        "binding_fingerprint": str(issued.get("binding_fingerprint", "")),
    }


def issuance_state(root: Path, *, current_epoch: Optional[int] = None
                   ) -> Dict[str, Any]:
    """The durable issuance state of one prepared root.

    An absent or unreadable envelope reports both ``expired`` and
    ``exhausted``: the caller then asks for an issuance rather than
    assuming one.  A live envelope reports its exact remaining window and
    budget, so a refresh never replaces an envelope that still stands.
    """
    path = Path(root) / "envelope.json"
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {"present": False, "expired": True, "exhausted": True}
    now = int(current_epoch if current_epoch is not None
              else int(time.time()))
    expiration = int(envelope.get("expiration_epoch", 0) or 0)
    consumed = int(envelope.get("requests_consumed", 0) or 0)
    maximum = int(envelope.get("max_total_requests", 1) or 1)
    return {"present": True,
            "expired": expiration <= now,
            "exhausted": consumed >= maximum,
            "expiration_epoch": expiration,
            "requests_consumed": consumed,
            "max_total_requests": maximum}


def _prepared_identity(prepared: Mapping[str, Any]) -> Dict[str, Any]:
    """The operation-defining facts of a prepared campaign.

    These are exactly the facts the issuance names: the capability, the
    single authorized target, the scope, the request ceilings, the
    permitted read-only methods and the two policies.  A refresh is
    legitimate only when every one of them is unchanged.
    """
    capability = CAPABILITY_INDEX[prepared["capability_id"]]
    return {
        "capability_id": str(prepared["capability_id"]),
        "target_url": str(prepared["target_url"]),
        "scope_fingerprint": str(prepared["scope_fingerprint"]),
        "max_total_requests": int(prepared["budget"]["max_total_requests"]),
        "per_operation_max_requests": int(
            prepared["budget"]["per_operation_max_requests"]),
        "allowed_methods": [str(m) for m in capability.methods
                            if m in ("GET", "HEAD")] or ["GET"],
        "credential_policy": capability.credential_policy.value,
        "redirect_policy": capability.redirect_policy.value,
    }


def _identity_matches(recorded: Mapping[str, Any],
                      prepared_identity: Mapping[str, Any]) -> Tuple[bool, str]:
    """Does a recorded issuance name the operation this root now holds?

    A change to ANY operation-defining fact makes this a different
    operation, and an older reference never covers a different
    operation: that is the boundary that keeps a refresh from quietly
    widening what the operator approved.
    """
    for field in ("capability_id", "target_url", "scope_fingerprint",
                  "credential_policy", "redirect_policy"):
        if str(recorded.get(field, "")) != \
                str(prepared_identity.get(field, "")):
            return False, field
    for field in ("max_total_requests", "per_operation_max_requests"):
        if int(recorded.get(field, 0) or 0) != \
                int(prepared_identity.get(field, 0) or 0):
            return False, field
    if sorted(str(m) for m in recorded.get("allowed_methods", [])) != \
            sorted(str(m) for m in prepared_identity.get("allowed_methods",
                                                          [])):
        return False, "allowed_methods"
    return True, ""


def prepared_identity(root: Path) -> Dict[str, Any]:
    """The operation-defining facts of a prepared root.

    The caller (the issuance path recording the operator's approval, the
    refresh seam checking a recorded issuance against a re-prepared root)
    uses this to bind a recorded reference to the operation it was granted
    for.  It reads the durable prepared record; it derives nothing and
    widens nothing.
    """
    return _prepared_identity(load_prepared(root))


def refresh_recorded_issuance(
        root: Path, *,
        references: Optional[Mapping[str, str]] = None,
        current_epoch: Optional[int] = None) -> Dict[str, Any]:
    """Re-issue a prepared root's envelope from the RECORDED references.

    This is the automatic issuance seam the campaign's derived operations
    need.  It exists because of one campaign-time failure the live
    Coinbase cycle exposed repeatedly: an approved operation's envelope
    has a one-hour window, the campaign's own loop (rate windows,
    model-assisted chain analyses, other assets) can outlast it, and the
    operation then stalls asking for an issuance it already had.  A
    re-preparation compounds it by drifting onto a fresh root with no
    envelope at all.

    The refresh restores the authority the operator ALREADY granted --
    it grants none.  It refuses, with an honest reason, unless all of
    these hold:

    * the operator's two references are on record for this operation
      (either in this root's own issuance, or handed in with a matching
      operation identity);
    * a current envelope is either absent or EXPIRED -- a live envelope
      stands untouched, and a live-but-consumed envelope is a budget
      question the operator answers explicitly, never silently;
    * the recorded issuance names the SAME operation this root now holds
      (see :func:`_identity_matches`);
    * the issuance authority itself then re-validates everything through
      the existing Phase 31 path, and the manager's binding guard
      refuses any envelope that does not rest on the recorded approval.

    The operator's final execution approval is re-bound to the refreshed
    envelope with the reference they recorded: the operation is
    unchanged, its time window is fresh, and a change to any bound field
    would still invalidate it.
    """
    root = Path(root)
    prepared = load_prepared(root)
    identity = _prepared_identity(prepared)
    if references:
        source = "operator-recorded-references"
        approval = str(references.get("approval_reference") or "")
        authorization = str(references.get("authorization_reference")
                            or "")
        final = str(references.get("final_approval_reference") or "")
        granted = dict(references.get("identity") or {})
    else:
        source = "root-recorded-issuance"
        recorded = recorded_issuance(root)
        approval = recorded.get("approval_reference", "")
        authorization = recorded.get("authorization_reference", "")
        final = recorded.get("final_approval_reference", "")
        granted = recorded
    if not approval or not authorization:
        return {"refreshed": False, "source": source,
                "reason": ("no operator references are on record for this "
                           "operation; a genuine issuance is required")}
    state = issuance_state(root, current_epoch=current_epoch)
    if state["present"] and not state["expired"]:
        return {"refreshed": False, "source": source,
                "reason": ("the recorded envelope is still live; it stands "
                           "and is not replaced"),
                "exhausted": bool(state["exhausted"])}
    match, field = _identity_matches(granted, identity)
    if not match:
        return {"refreshed": False, "source": source,
                "reason": ("the recorded issuance names a different "
                           "operation (%s changed); an older reference "
                           "never covers a different operation" % field)}
    try:
        issued = issue_operation(
            root, approval_reference=approval,
            authorization_reference=authorization,
            issued_epoch=current_epoch,
            credential_reference=str(
                (prepared.get("dossier", {}).get("capability", {}) or {})
                .get("credential_reference", "") or ""))
    except (ValueError, RuntimeError) as exc:
        return {"refreshed": False, "source": source,
                "reason": "the issuance authority refused the refresh: %s"
                          % exc}
    try:
        record_execution_approval(
            root, approval_reference=(final or approval))
    except (ValueError, RuntimeError) as exc:
        return {"refreshed": False, "source": source,
                "reason": "the fresh envelope could not be re-approved: %s"
                          % exc,
                "issuance": issued}
    return {"refreshed": True, "source": source, "issuance": issued,
            "previous_expiration_epoch": int(granted.get(
                "expiration_epoch", 0) or 0),
            "new_expiration_epoch": int(issued.get("expiration_epoch",
                                                   0) or 0)}


# ---------------------------------------------------------------------------
# The final explicit approval, bound to the exact operation
# ---------------------------------------------------------------------------


def operation_binding_fingerprint(record: Mapping[str, Any],
                                  envelope: Mapping[str, Any]) -> str:
    """A digest over everything the operator approves, and nothing else."""
    import hashlib
    material = "|".join(str(part) for part in (
        "bbh-execution-approval-v1",
        record.get("program_id", ""),
        record.get("capability_id", ""),
        record.get("selected_target", ""),
        envelope.get("envelope_id", ""),
        envelope.get("max_total_requests", ""),
        envelope.get("per_operation_max_requests", ""),
        ",".join(envelope.get("allowed_methods", []) or []),
        envelope.get("credential_policy", ""),
        envelope.get("redirect_policy", ""),
        envelope.get("expiration_epoch", ""),
        envelope.get("operation_identity", ""),
        envelope.get("fingerprint", ""),
    ))
    return "approval-" + hashlib.sha256(
        material.encode("utf-8")).hexdigest()[:16]


def record_execution_approval(root: Path, *, approval_reference: str
                              ) -> Dict[str, Any]:
    """Record the operator's final approval of the exact issued operation.

    The approval is bound by fingerprint: a later change to the target, the
    budget, the policies or the envelope changes the fingerprint, and the
    gate then refuses.  This records an approval; it grants none by itself.
    """
    reference = (approval_reference or "").strip()
    if not reference:
        raise IssuanceRefusal(
            "the final approval needs the operator's own approval reference "
            "again; a generic typed 'approve' cannot stand in for it")
    try:
        reference = _operator_reference(reference, "the final approval reference")
    except ValueError as exc:
        raise IssuanceRefusal(str(exc)) from exc
    root = Path(root)
    issued = json.loads((root / "issued_context.json")
                        .read_text(encoding="utf-8"))
    manager = _manager_for(root)
    inspection = manager.inspect_campaign(issued["campaign_id"])
    record = inspection["record"]
    envelope = inspection["session"].get("envelope") or {}
    binding = operation_binding_fingerprint(record, envelope)
    if issued.get("binding_fingerprint") != binding:
        issued_with_binding = dict(issued)
        issued_with_binding["binding_fingerprint"] = binding
        (root / "issued_context.json").write_text(
            json.dumps(issued_with_binding, indent=2, sort_keys=True),
            encoding="utf-8")
    payload = {
        "schema_version": "bbh-execution-approval-v1",
        "campaign_id": issued["campaign_id"],
        "approval_reference": reference,
        "binding_fingerprint": binding,
        "operation": {
            "program_id": record.get("program_id"),
            "capability_id": record.get("capability_id"),
            "target_url": record.get("selected_target") or issued["target_url"],
            "envelope_id": envelope.get("envelope_id"),
            "operation_identity": envelope.get("operation_identity"),
            "max_total_requests": envelope.get("max_total_requests"),
            "per_operation_max_requests":
                envelope.get("per_operation_max_requests"),
            "allowed_methods": list(envelope.get("allowed_methods", [])),
            "credential_policy": envelope.get("credential_policy"),
            "redirect_policy": envelope.get("redirect_policy"),
            "expiration_epoch": envelope.get("expiration_epoch"),
        },
        "approved_epoch": int(time.time()),
        "note": ("the operator's final approval of this exact operation; "
                 "it does not itself authorize a request, and a change to "
                 "any bound field invalidates it"),
    }
    (root / "operator_execution_approval.json").write_text(
        json.dumps(payload, indent=2, sort_keys=True), encoding="utf-8")
    return payload


def execution_approval_valid(root: Path) -> Tuple[bool, str]:
    """Is a recorded execution approval still bound to the current operation?"""
    root = Path(root)
    approval_path = root / "operator_execution_approval.json"
    issued_path = root / "issued_context.json"
    if not approval_path.is_file():
        return False, "no final operation approval is recorded"
    if not issued_path.is_file():
        return False, "the campaign has no issued operation to approve"
    approval = json.loads(approval_path.read_text(encoding="utf-8"))
    issued = json.loads(issued_path.read_text(encoding="utf-8"))
    manager = _manager_for(root)
    inspection = manager.inspect_campaign(issued["campaign_id"])
    record = inspection["record"]
    envelope = inspection["session"].get("envelope") or {}
    binding = operation_binding_fingerprint(record, envelope)
    if approval.get("binding_fingerprint") != binding:
        return False, ("the approved operation no longer matches the "
                       "campaign: the target, budget, policies or envelope "
                       "changed after approval")
    return True, "the recorded approval is bound to the current operation"


# ---------------------------------------------------------------------------
# The execution route, resolved one way for the CLI and the GUI
# ---------------------------------------------------------------------------


def resolve_live_runner(manager: CampaignManager, data_dir: Path,
                        campaign_id: str
                        ) -> Tuple[Optional[Any],
                                   Optional[AuthorizationResolutionError]]:
    """The one implementation of the Phase-31 runner resolution.

    A runner exists only when a persisted, validated LiveAuthorization
    record is already on disk for this campaign's program and capability.
    The record is re-validated on load through the same fail-closed builder
    a fresh authorization must pass.  The caller presents the outcome; the
    gates then run in full regardless.
    """
    path = Path(data_dir) / "campaign" / "live_authorization.json"
    if not path.is_file():
        return None, AuthorizationResolutionError(
            "absent", "no persisted authorization record for this data tree")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        return None, AuthorizationResolutionError(
            "unreadable", str(exc))

    from agent.live_authorization import (
        LIVE_AUTH_SCHEMA_VERSION, LiveAuthError, RedirectPolicy,
        validate_live_authorization)

    record = manager.inspect_campaign(campaign_id)["record"]
    if str(payload.get("program_id", "")) != record.get("program_id", ""):
        return None, AuthorizationResolutionError(
            "mismatch", "the record's program is not this campaign's program")
    if str(payload.get("capability", "")) != record.get("capability_id", ""):
        return None, AuthorizationResolutionError(
            "mismatch", "the record's capability is not this campaign's "
            "capability")
    if payload.get("schema_version") != LIVE_AUTH_SCHEMA_VERSION:
        return None, AuthorizationResolutionError(
            "refused", "the record was serialized under another model of "
                       "authorization")
    required = ("auth_id", "program_id", "test_case_id", "capability",
                "hostname", "authorization_reference", "ports",
                "allowed_paths", "permitted_methods", "redirect_policy",
                "credential_policy", "expiration_epoch", "max_requests",
                "human_approval_recorded")
    missing = tuple(name for name in required if name not in payload)
    if missing:
        return None, AuthorizationResolutionError(
            "refused", "the record is missing required fields: %s"
            % ", ".join(missing))
    try:
        ports_field = payload["ports"]
        paths_field = payload["allowed_paths"]
        methods_field = payload["permitted_methods"]
        if not isinstance(ports_field, (list, tuple)) or \
                not all(isinstance(p, int) and not isinstance(p, bool)
                        for p in ports_field):
            raise LiveAuthError("ports must be a list of integers")
        if not isinstance(paths_field, (list, tuple)) or \
                not all(isinstance(p, str) for p in paths_field):
            raise LiveAuthError("allowed_paths must be a list of strings")
        if not isinstance(methods_field, (list, tuple)) or \
                not all(isinstance(m, str) for m in methods_field):
            raise LiveAuthError("permitted_methods must be a list of strings")
        auth = validate_live_authorization(
            program_id=str(payload["program_id"]),
            test_case_id=str(payload["test_case_id"]),
            capability=str(payload["capability"]),
            hostname=str(payload["hostname"]),
            authorization_reference=str(payload["authorization_reference"]),
            allowed_paths=tuple(paths_field),
            ports=frozenset(ports_field),
            permitted_methods=frozenset(methods_field),
            max_requests=int(payload["max_requests"]),
            redirect_policy=RedirectPolicy(payload["redirect_policy"]),
            credential_policy=CredentialPolicy(payload["credential_policy"]),
            credential_reference=payload.get("credential_reference"),
            human_approval_recorded=bool(payload["human_approval_recorded"]),
            expiration_epoch=int(payload["expiration_epoch"]),
        )
        if auth.auth_id != str(payload.get("auth_id", "")):
            raise LiveAuthError("the stored auth_id does not match the "
                                "re-derived one")
    except LiveAuthError as exc:
        return None, AuthorizationResolutionError("refused", str(exc))

    from agent.live_validation import LiveValidationRunner
    return LiveValidationRunner(auth), None


# ---------------------------------------------------------------------------
# The program repository the browser needs
# ---------------------------------------------------------------------------


def load_program_record(programs_dir: Path,
                        program_id: str) -> Tuple[Mapping[str, Any], Path]:
    """One persisted program record; the caller proves it before use."""
    path = Path(programs_dir) / ("%s.json" % program_id)
    if not path.is_file():
        raise PreparationRefusal("program_loaded",
                                 "no persisted program record for %r"
                                 % program_id)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, Mapping):
        raise PreparationRefusal("program_loaded",
                                 "the program record is not an object")
    return payload, path


def list_program_summaries(programs_dir: Path
                           ) -> List[Dict[str, Any]]:
    """Every persisted program, summarized for the browser."""
    out: List[Dict[str, Any]] = []
    for path in sorted(Path(programs_dir).glob("*.json")):
        try:
            payload = json.loads(path.read_text(encoding="utf-8"))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, Mapping) or "program_id" not in payload:
            continue
        scope = payload.get("scope")
        if not isinstance(scope, Mapping):
            scope = {}
        in_scope = [a for a in scope.get("in_scope") or ()
                    if isinstance(a, Mapping)]
        url_assets = [a for a in in_scope
                      if a.get("asset_type") == "url"]
        out.append({
            "program_id": str(payload.get("program_id", "")),
            "name": str(payload.get("name", "")),
            "platform": str(payload.get("platform", "")),
            "status": str(payload.get("status", "")),
            "url": str(payload.get("url", "")),
            # A persisted record's reward field is not always an object:
            # some ingestions stored the flag itself.  Either shape is read;
            # a value of another kind is reported as "not marked" rather
            # than crashing the browser over one bad record.
            "stored_has_bounty": _stored_has_bounty(payload.get("reward")),
            "last_reviewed": str(payload.get("last_reviewed", "")),
            "in_scope_count": len(in_scope),
            "url_asset_count": len(url_assets),
            "wildcard_url_assets": sum(1 for a in url_assets
                                       if "*" in str(a.get("value", ""))),
            "out_of_scope_count": len(scope.get("out_of_scope") or ()),
            "restrictions": list(payload.get("restrictions") or []),
        })
    out.sort(key=lambda row: row["name"].lower())
    return out


def _stored_has_bounty(reward: Any) -> bool:
    """The stored bounty flag, from either shape a record may carry."""
    if isinstance(reward, Mapping):
        return bool(reward.get("has_bounty"))
    if isinstance(reward, bool):
        return reward
    return False


def handle_for_program(program: Mapping[str, Any]) -> str:
    """The HackerOne handle from the program's policy URL, when it has one."""
    url = str(program.get("url", ""))
    if url.startswith("https://hackerone.com/"):
        handle = url[len("https://hackerone.com/"):].strip("/")
        if handle and "/" not in handle:
            return handle
    parts = [p for p in url.split("/") if p]
    return parts[-1] if parts else ""


# ---------------------------------------------------------------------------
# The caller side of the Phase 31 boundary
# ---------------------------------------------------------------------------


def _discover_body_parameters(root: Path, evidence: Any, *,
                              target_url: str, program_id: str,
                              request_id: str,
                              prepared_for_capability: str = ""
                              ) -> Optional[Dict[str, Any]]:
    """Run the deterministic parameter extractors over the retained body.

    The runner's EvidenceResult carries the bounded body preview; the
    prior phases' source extractors (HTML forms and links, JavaScript
    constants, HTTP body keys) name the parameters the application
    itself uses.  The result is persisted beside the observed-link set
    with full provenance, for the evidence-driven input correlation to
    derive justified follow-up inputs from.  No request is made here.
    """
    try:
        from agent.evidence_body_extractor import EvidenceBodyExtractor
        from agent.discovery.source_extractors import (
            HTMLExtractor, JavaScriptExtractor, HTTPBodyExtractor,
            SourceEvidence)
        from agent.discovery.config import SourceExtractorConfig
    except ImportError:
        return None
    try:
        bodies = EvidenceBodyExtractor().extract(evidence) \
            if evidence is not None else []
    except Exception:  # noqa: BLE001 - the analysis never fails the run
        bodies = []
    if not bodies:
        return None
    try:
        config = SourceExtractorConfig()
        extractors = (HTMLExtractor(config), JavaScriptExtractor(config),
                      HTTPBodyExtractor(config))
    except Exception:
        return None
    parameters: List[Dict[str, Any]] = []
    for extracted in bodies:
        body = str(extracted.body_content or "")
        if not body.strip():
            continue
        source_type = "html" if body.lstrip()[:1] in ("<",) else "http_body"
        candidates = [("html", HTMLExtractor), ("javascript", JavaScriptExtractor),
                      ("http_body", HTTPBodyExtractor)]
        for kind, cls in candidates:
            try:
                found = cls(config).extract(
                    SourceEvidence(
                        evidence_id=extracted.source_result_id or request_id,
                        content=body, source_type=kind,
                        source_url=target_url), target_url)
            except Exception:
                continue
            for p in found:
                parameters.append({
                    "name": str(p.name)[:128],
                    "location": str(getattr(p.location, "value",
                                            p.location)),
                    "source_url": str(p.source_url)[:512],
                    "discovery_source": str(getattr(
                        p.discovery_source, "value", p.discovery_source)),
                    "source_evidence_id": str(p.source_evidence_id)[:128],
                    "extractor": kind,
                    "confidence_hint": float(p.confidence_hint or 0.0),
                })
    if not parameters:
        return None
    # Deduplicate on (name, location, extractor) preserving order.
    seen = set()
    unique = []
    for p in parameters:
        key = (p["name"], p["location"], p["extractor"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(p)
    # The fetch analysis: when the operation is the server-side-fetch
    # observation, the response body is the security evidence.  A body
    # that carries the fetched host's content (or an error/redirect whose
    # text names the fetched URL) is the signal that the server reached
    # the client-supplied URL; an unrelated body is the honest negative.
    fetch_analysis = None
    if prepared_for_capability ==             "controlled_server_side_fetch_observation":
        fetch_analysis = _analyze_fetch_response(evidence, target_url)
    record = {
        "schema_version": "bbh-discovered-parameters-v1",
        "program_id": program_id,
        "request_id": request_id,
        "target_url": target_url,
        "capability_id": prepared_for_capability,
        "parameters": unique[:256],
        # The bounded body is analyzer input, not a durable artifact.  Preserve
        # its digest and the normalized discoveries instead of a raw preview.
        "response_body_digest": hashlib.sha256(
            str(bodies[0].body_content).encode(
                "utf-8", "replace")).hexdigest() if bodies else "",
        "response_body_preview_retained": False,
        "fetch_analysis": fetch_analysis,
    }
    digest = hashlib.sha256(json.dumps(
        {"t": target_url, "p": sorted(json.dumps(p, sort_keys=True)
                                      for p in unique)},
        sort_keys=True).encode("utf-8")).hexdigest()
    out_dir = Path(root) / "discovered_parameters"
    out_dir.mkdir(parents=True, exist_ok=True)
    record_path = out_dir / ("%s.json" % digest[:32])
    (record_path).write_text(
        json.dumps(record, indent=2, sort_keys=True), encoding="utf-8")
    # The parameters are returned, not only their count.  Returning only
    # ``{record, digest, count}`` is what produced the durable observation
    # ``discovered_parameter_count: 13`` beside ``discovered_parameters: []``
    # on the live Booking.com campaign: the campaign state, the report and
    # the Operator Console all showed an empty list while the artifact it
    # pointed at held all 13, so no consumer of the observation detail could
    # use what discovery had found.  The full record now travels with the
    # summary, so the count and the list can never disagree.
    return {"record": str(record_path),
            "digest": digest,
            "count": len(unique),
            "parameters": list(unique),
            "schema_version": str(record.get("schema_version", "")),
            "target_url": str(record.get("target_url", "")),
            "capability_id": str(record.get("capability_id", "")),
            # Returned to the in-process analyzer caller only.  This key is NOT
            # in the persisted record and must not be copied into scheduler
            # state, reports, or GUI projections.
            "response_body_preview": (str(bodies[0].body_content)[:2048]
                                      if bodies else ""),
            "response_body_digest": str(record.get("response_body_digest", "")),
            "fetch_analysis": record.get("fetch_analysis")}


def _analyze_fetch_response(evidence: Any, target_url: str
                           ) -> Optional[Dict[str, Any]]:
    """Read the fetch observation's response for the server-fetch signal.

    The signal is deterministic and fail-closed: the response body (or
    its bounded preview) either carries content that only the fetched
    resource would produce, or it does not.  The function never asserts
    a fetch it cannot show, and the caller records the negative as an
    honest negative.
    """
    body = _bounded_body_preview(evidence)
    if not body:
        return None
    # The runner's durable record is header-bounded by design (the body
    # preview is not retained on disk), so the fetch signal is read from
    # the recorded response lines: a server that fetched the supplied
    # URL answers with the FETCHED resource's headers (a robots.txt is
    # text/plain) rather than the endpoint's own.
    content_type = ""
    classification = ""
    for line in body.splitlines():
        if line.lower().startswith("content-type:"):
            content_type = line.split(":", 1)[1].strip().lower()
        if "Response classification" in line:
            classification = line.split(":", 1)[-1].strip()
    if not body.strip():
        return None
    try:
        supplied_value = urllib.parse.unquote(
            target_url.split("?", 1)[1].split("=", 1)[1]
            if "?" in target_url and "=" in target_url.split("?", 1)[1]
            else "")
        fetched = urllib.parse.urlsplit(supplied_value)
    except (ValueError, IndexError):
        supplied_value = ""
        fetched = None
    fetched_host = (fetched.hostname or "") if fetched else ""
    reflection_only = bool(supplied_value) and \
        supplied_value.lower() in body.lower()
    host_in_body = bool(fetched_host) and \
        fetched_host.lower() in body.lower() and not reflection_only
    markers = ("User-agent", "Disallow", "Sitemap:", "robots.txt")
    robot_like = sum(1 for m in markers if m in body)
    text_plain = content_type.startswith("text/plain")
    fetched_indicated = not reflection_only and bool(
        host_in_body or robot_like >= 2 or (text_plain and content_type))
    return {
        "response_length": len(body),
        "fetched_host": fetched_host,
        "fetched_host_in_response": host_in_body,
        "fetched_resource_markers": robot_like,
        "response_content_type": content_type,
        "response_classification": classification,
        "reflection_only": reflection_only,
        "server_fetch_indicated": fetched_indicated,
        "note": ("the response is text/plain or carries the fetched "
                 "resource's markers -- consistent with a server-side "
                 "fetch of the supplied URL"
                 if fetched_indicated else
                 "the response carries no fetched-resource marker; "
                 "recorded as an honest negative"),
    }


def _bounded_body_preview(evidence: Any) -> str:
    """The runner's bounded body preview, read tolerantly.

    The live runner and the GET-evidence adapter both record the
    response body as a ``Body preview (N chars): ...`` entry in the
    result's ``evidence_collected`` list; their operation-category
    labels differ, so the reader scans the list instead of filtering on
    the category.  Any failure returns an empty string: the analysis is
    fail-closed.
    """
    collected = []
    for attribute in ("evidence_collected", "evidence_lines"):
        try:
            collected.extend(str(x) for x in
                             (getattr(evidence, attribute, None) or ()))
        except Exception:  # noqa: BLE001 - fail closed per attribute
            continue
    for entry in collected:
        text = str(entry)
        marker = "Body preview ("
        if not text.startswith(marker):
            continue
        colon = text.find(":", len(marker))
        if colon == -1:
            continue
        body = text[colon + 2:]
        if body:
            return body[:8192]
    return ""


def _authenticated_lease_for(
        *, capability: Any, credential_reference: str,
        prepared: Mapping[str, Any], auth: Any, plan: Any, request: Any,
        target_url: str, current_epoch: int,
        credential_store_dir: Optional[Path] = None) -> Optional[Any]:
    """The one-take lease for a credential-gated operation, or None.

    Returns None for a credential-free capability -- the historical path is
    byte-for-byte unchanged, including the absence of an Authorization
    header.  For a gated capability the lease is built or the caller stops:
    a missing reference, an unresolvable store record, a store record bound
    to another program, or a lease the frozen runner would refuse are all
    refusals that happen BEFORE the runner is touched, so no request is
    issued and nothing is recorded.
    """
    if capability.credential_policy is CredentialPolicy.NONE:
        return None
    # Imported here, not at module scope: campaign_scheduler imports THIS
    # module, so a module-level import of the scheduler's exception type
    # would be a cycle.  A function-level import keeps the layering.
    from agent.campaign_scheduler import AuthorizationMissing
    if capability.credential_policy is not CredentialPolicy.AUTHORIZED_INPUT_ONLY:
        raise AuthorizationMissing(
            "the credential policy %s has no execution path in this workflow"
            % capability.credential_policy.value)
    reference = str(credential_reference or "").strip()
    if not reference:
        raise AuthorizationMissing(
            "the %s capability is gated on the operator's credential and the "
            "campaign holds no credential reference; the campaign asks for it "
            "through the operator's input-request field"
            % capability.capability_id)
    from agent.credential_reference_store import (
        CredentialReferenceStore, CredentialReferenceStoreError)
    store = CredentialReferenceStore(credential_store_dir)
    try:
        bindings = store.one_take_bindings(
            reference, program_id=str(prepared.get("program_id", "")))
        scheme = store.load(
            reference, program_id=str(prepared.get("program_id", ""))).scheme
    except CredentialReferenceStoreError as exc:
        raise AuthorizationMissing(
            "the operator's credential reference %s could not be resolved: %s"
            % (reference, exc))
    from agent.authenticated_execution_context import (
        AuthenticatedExecutionContext)
    from agent.credential_source_production import HumanSuppliedCredentialSource
    try:
        return AuthenticatedExecutionContext(
            program_id=str(prepared.get("program_id", "")),
            mission_id=plan.mission_id,
            authorization_id=auth.auth_id,
            request_id=str(getattr(request, "request_id", "")),
            method="GET",
            canonical_url_digest=AuthenticatedExecutionContext.url_digest(
                target_url),
            credential_reference=reference,
            # The lease lives for the duration of this one execution: the
            # frozen runner claims material immediately after the last gate,
            # so a short window is the tightest one that still permits the
            # claim.  It is a lease, not a persistence: the secret itself is
            # never written anywhere, and the context is non-serializable.
            expires_epoch=int(current_epoch) + 300,
            source=HumanSuppliedCredentialSource(bindings=bindings),
            basic_payload=(scheme == "basic"),
            cookie_session=(scheme == "cookie"))
    except Exception as exc:
        raise AuthorizationMissing(
            "the authenticated execution lease could not be built for %s: %s"
            % (reference, exc))


def execute_authorized_operation(root: Path, *, runner: Any = None,
                                 current_epoch: Optional[int] = None,
                                 policy_research_handle: str = "",
                                 credential_reference: str = "",
                                 credential_store_dir: Optional[Path] = None,
                                 guardian: Any = None,
                                 guardian_verdict_observer: Any = None
                                 ) -> Dict[str, Any]:
    """Drive one authorized operation to its outcome, and record it.

    This is the caller's half of the Phase 31 boundary, extracted once so
    the GUI and the operator tooling share it instead of each carrying their
    own copy: build the mission state and the controlled request through the
    existing approval gate, run the sixteen gates through the existing
    manager (which debits the budget BEFORE anything is issued), issue
    exactly one request through the frozen ``LiveValidationRunner``, and
    hand the retention result to ``record_retained_evidence``.

    A refusal at any point stops here: no request is made, and the returned
    payload says which gate or step stopped the operation and what would
    satisfy it.  ``runner`` is injectable so the sequence is provable
    offline; the GUI resolves the real runner from the persisted
    authorization record.

    ``guardian`` is an optional, caller-supplied Guardian.  A run-scoped one --
    the Orchestrator already holds one -- carries the operator's stop and its
    registered budget into every operation of that run, so one decision point
    governs the whole run instead of a fresh one per operation.  When absent, a
    Guardian is built here for this one operation, so the check is never
    skipped: a caller that cannot present the operation to one is refused, not
    waved on.  ``guardian_verdict_observer`` receives the one actual verdict
    after that check, for the Operator Console's existing bot journal.  It is
    observational only: observer failure does not change the verdict or gates.

    ``credential_reference`` is the OPAQUE name of the operator's credential
    for this operation, supplied by the campaign (the planner records it in
    ``plan.operator_credential_reference`` and the prepared root records it
    as a non-secret fact).  It is never a value: for a credential-gated
    capability the reference is bound to the ``LiveAuthorization`` and the
    one-take ``AuthenticatedExecutionContext`` lease is built from it, with
    the credential itself resolved from the operator's secure configuration
    for exactly one request.  Without a reference, a gated capability
    executes no request -- the honest answer is that an issuance is required.
    """
    from agent.approval_gate import AuthorizationDecision, DecisionType
    from agent.controlled_execution import ControlledOperationCategory
    from agent.controlled_evidence import ControlledEvidenceExecutor
    from agent.http_get_evidence_adapter import HttpGetEvidenceAdapter
    from agent.live_authorization import validate_live_authorization
    from agent.research_planning import EvidenceReference, EvidenceType
    from ingestion.transport import PROVENANCE_TOKEN_FACTORY

    root = Path(root)
    prepared = load_prepared(root)
    issued = json.loads((root / "issued_context.json")
                        .read_text(encoding="utf-8"))
    campaign_id = issued["campaign_id"]
    target_url = issued["target_url"]
    budget = prepared["budget"]
    epoch = current_epoch if current_epoch is not None \
        else issued["issued_epoch"]
    # The prepared root's own recorded reference is the authority for WHAT the
    # operator approved; a caller-supplied reference may only confirm it, never
    # substitute a different one.  Both are opaque names, so this comparison
    # leaks nothing.
    recorded_reference = str(
        (prepared.get("dossier", {}).get("capability", {}) or {})
        .get("credential_reference", "") or "")
    supplied_reference = str(credential_reference or "").strip()
    if recorded_reference and supplied_reference and \
            recorded_reference != supplied_reference:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "credential_reference_mismatch",
                "detail": ("the campaign supplied credential reference %r "
                           "but this operation was prepared and approved "
                           "against %r; the operation's own record wins"
                           % (supplied_reference, recorded_reference))}
    credential_reference = recorded_reference or supplied_reference

    manager = _manager_for(root, epoch)
    if runner is None:
        resolved, error = resolve_live_runner(manager, root, campaign_id)
        if error is not None:
            return {"executed": False, "requests_made": 0,
                    "stop_reason": "execution_route_%s" % error.kind,
                    "detail": error.detail}
        runner = resolved

    # The authorization record, rebuilt through the same fail-closed
    # validation a fresh authorization must pass.
    auth_record = json.loads((root / "live_authorization.json")
                             .read_text(encoding="utf-8"))
    capability = CAPABILITY_INDEX[prepared["capability_id"]]
    auth = validate_live_authorization(
        prepared["program_id"],
        auth_record.get("test_case_id", ""),
        prepared["capability_id"],
        prepared["hostname"],
        auth_record.get("authorization_reference", ""),
        allowed_paths=tuple(auth_record.get("allowed_paths", ("/",))),
        ports=frozenset(auth_record.get("ports", (443,))),
        permitted_methods=frozenset(auth_record.get("permitted_methods",
                                                    ("GET",))),
        max_requests=int(auth_record.get("max_requests",
                                         budget["max_total_requests"])),
        redirect_policy=capability.redirect_policy,
        credential_policy=capability.credential_policy,
        credential_reference=_credential_reference_for(capability,
                                                      credential_reference),
        human_approval_recorded=True,
        expiration_epoch=int(issued["expiration_epoch"]),
        current_epoch=epoch)

    # The authority this operation runs under, carried to the selection and
    # the ledger: a differential issues the SAME target under a DIFFERENT
    # principal, so the credential is part of what identifies the request.
    principal_reference = _credential_reference_for(capability,
                                                    credential_reference)

    # The number of requests this OPERATION is authorized to issue, derived
    # from the capability contract's own ceiling and bounded by the envelope's
    # total and per-operation limits -- never a fixed 1 and never a hardcoded 2.
    # A capability that declares max_requests=1 (a single observation) is
    # authorized for exactly one, and a capability that declares 3 cannot exceed
    # the envelope's remaining budget.
    #
    # This is the operation's BUDGET, not the number this call debits.  The
    # Phase 31 boundary issues ONE request per operation: the frozen
    # ``LiveValidationRunner`` takes one URL and returns one response, and the
    # coordinator's own contract says "the live request is issued by the caller's
    # Phase 31 LiveValidationRunner" -- singular.  A capability whose contract
    # authorizes more than one request (a differential pair, a state sequence)
    # therefore reaches that count as SEVERAL operations -- the scheduler prepares
    # one per principal or per step -- never as several requests from one call.
    #
    # So the debit is the number issued: one.  Passing the contract ceiling here
    # instead charged a 2-request capability for two requests while issuing one
    # (measured: ``requests_made=1, requests_consumed=2``), and a 3-request one
    # for three while issuing one.  The campaign then ran out of budget it had
    # not spent, which is what starved the differential's second half on a
    # single-asset program.
    operation_ceiling = max(1, int(getattr(capability, "max_requests", 1) or 1))
    per_operation_limit = int(issued.get("per_operation_max_requests", 1) or 1)
    remaining_budget = max(0, int(budget.get("max_total_requests", 0) or 0)
                           - int(budget.get("requests_consumed", 0) or 0))
    operation_budget = min(operation_ceiling,
                           per_operation_limit if per_operation_limit > 0 else 1,
                           remaining_budget if remaining_budget > 0 else 1)
    operation_budget = max(1, operation_budget)
    if remaining_budget < 1:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "budget_exhausted",
                "detail": ("the campaign envelope has %d request(s) left "
                           "and this operation's budget is %d"
                           % (remaining_budget, operation_budget))}
    request_count = 1

    # ---- Guardian participation --------------------------------------------
    # The assessment found Guardian running its stage in the ORCHESTRATOR's
    # cycle and nowhere else, so the paths the live campaigns actually use --
    # the scheduler, the supervisor, the GUI's execution route -- never
    # consulted it.  The operator's stop was therefore dead code outside one
    # caller, and the campaign's request-issuing half had no single place where
    # "this request should not happen at all" was decided.
    #
    # This is the shared caller-side Phase 31 driver, so this is the seam.  The
    # check runs BEFORE the gates debit the budget, so a refused operation
    # spends nothing.  Guardian's own envelope checks wrap the same validation
    # the sixteen gates perform -- its contract says so: "it does NOT create a
    # parallel authorization check" -- so an operation the gates would allow is
    # allowed here too, and the stop, which only Guardian can see, now reaches
    # every path.  A failure to build the Guardian is a refusal, never a bypass:
    # a missing second opinion is not permission.
    from agent.guardian import Guardian, GuardianDecision

    try:
        # The envelope this operation was issued with, from the persisted
        # record the issuer wrote -- the campaign's own record carries only its
        # id, and the object Guardian must review is the one that was issued.
        envelope_payload = json.loads((root / "envelope.json")
                                      .read_text(encoding="utf-8"))
        envelope_object = CampaignAuthorizationEnvelope.from_dict(
            envelope_payload)
        if guardian is None:
            guardian = Guardian(manager)
        guardian.register_envelope(campaign_id, envelope_object)
        guardian_verdict = guardian.check_authorization(
            campaign_id=campaign_id, target_url=target_url, method="GET",
            capability_id=prepared["capability_id"],
            request_count=request_count, envelope=envelope_object,
            program_id=prepared["program_id"])
    except Exception as exc:  # noqa: BLE001 - a refusal, never a bypass
        return {"executed": False, "requests_made": 0,
                "stop_reason": "guardian_unavailable",
                "detail": ("the execution route could not present the "
                           "operation to Guardian: %s" % type(exc).__name__),
                "missing_authority": {
                    "category": "GUARDIAN",
                    "remediation": "the Guardian must be able to review this "
                                   "operation before it runs"}}
    if guardian_verdict_observer is not None:
        try:
            guardian_verdict_observer(guardian_verdict)
        except Exception:  # noqa: BLE001 - recording never changes authority
            pass
    if guardian_verdict.verdict != GuardianDecision.ALLOW:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "guardian_refused",
                "detail": ("Guardian refused this operation: %s (%s)"
                           % (guardian_verdict.reason.value,
                              guardian_verdict.detail)),
                "guardian_verdict": guardian_verdict.to_dict(),
                "requests_consumed": 0, "gates": []}

    selection = manager.select_target(campaign_id,
                                      credential_reference=principal_reference)
    if selection.selected is None:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "selection_refused",
                "detail": str(selection.stopping_conditions)}
    if selection.selected.target_url != target_url:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "selection_mismatch",
                "detail": "the deterministic selection %r is not the "
                          "authorized target %r"
                          % (selection.selected.target_url, target_url)}

    outcome = manager.execute(campaign_id, target_url=target_url,
                              method="GET", request_count=request_count,
                              live_runner=runner,
                              credential_reference=principal_reference)
    failed = [g for g in outcome.get("gates", []) if g.get("result") == "FAIL"]
    if failed:
        return {
            "executed": False,
            "requests_made": 0,
            "stop_reason": "gate_%d_failed: %s"
                           % (failed[0]["index"], failed[0]["name"]),
            "detail": failed[0]["reason"],
            "gates": outcome.get("gates"),
            "missing_authority": outcome.get("missing_authority"),
        }

    # The mission state, the controlled request and the executor are the
    # same objects the established operator tool builds, generalized over
    # this campaign's program and target -- there is one caller-side
    # implementation, and it is this one.
    from agent.controlled_execution import ControlledResearchRequest
    from agent.mission_control import (
        MissionPlan, MissionProvenance, MissionStateEnum,
        create_live_mission_state, derive_mission_id, load_mission_state,
        save_mission_state, transition_mission_state)

    request_id = "req-studio-%s" % hashlib.sha256(
        target_url.encode("utf-8")).hexdigest()[:12]
    # A query-less target is legitimate -- the schema-acquisition family's
    # whole objective is the published schema at the path the operator names,
    # so it carries no query at all.  The summary says "no query" rather than
    # assuming one; before 2026-11-06 this line raised IndexError for every
    # credential-gated schema operation, which nothing could reach because
    # preparation refused them.
    query_representation = target_url.split("?", 1)[1] \
        if "?" in target_url else "none (the target carries no query)"
    plan = MissionPlan(
        mission_id=derive_mission_id(prepared["program_id"], target_url,
                                     MissionProvenance.LIVE_REAL),
        program_id=prepared["program_id"],
        target_reference=target_url,
        scope_summary=("operator-pinned program %s scope asset %s (url); "
                       "exact path %s; exact query representation %s"
                       % (prepared["program_id"], prepared["hostname"],
                          (prepared.get("dossier", {}).get("target", {})
                           .get("path", "/")),
                          query_representation)),
        provenance=MissionProvenance.LIVE_REAL,
        budget_summary={"max_requests": budget["max_total_requests"],
                        "target_requests": 1},
        stop_conditions=("operator stop", "budget exhausted", "scope loss"),
        human_selected_by=issued.get("approval_reference_supplied",
                                     "human-operator"))
    mission = create_live_mission_state(plan)
    for nxt in (MissionStateEnum.APPROVAL_REQUIRED, MissionStateEnum.APPROVED,
                MissionStateEnum.AUTHORIZATION_REQUIRED,
                MissionStateEnum.AUTHORIZED, MissionStateEnum.EXECUTABLE):
        mission = transition_mission_state(
            mission, nxt, "operator-authorized campaign boundary")
    missions_dir = root / "campaign" / "missions"
    missions_dir.mkdir(parents=True, exist_ok=True)
    save_mission_state(mission, str(missions_dir))
    reloaded = load_mission_state(str(missions_dir), plan.mission_id)
    if reloaded is None or reloaded.state is not MissionStateEnum.EXECUTABLE:
        return {"executed": False, "requests_made": 0,
                "stop_reason": "mission_state_not_executable",
                "detail": "the persisted mission state is not executable; "
                          "no request was issued"}

    request = ControlledResearchRequest(
        request_id=request_id,
        bounded_plan_id="plan-%s" % request_id,
        program_id=prepared["program_id"],
        decision=DecisionType.APPROVED,
        reviewer=issued.get("approval_reference_supplied", "operator"),
        decision_rationale=("the operator approved this exact operation and "
                            "its %d-request budget"
                            % budget["max_total_requests"]),
        authorization_decision=AuthorizationDecision.AUTHORIZED,
        authorization_rationale=("envelope %s binds the exact target, "
                                 "capability and budget"
                                 % issued["envelope_id"]),
        title="controlled observation",
        description=("one authorized GET of the exact authorized URL %s"
                     % target_url),
        category="security_test_execution",
        priority="low",
        rationale=capability.purpose,
        operation_category=ControlledOperationCategory.HTTP_GET_EVIDENCE_CHECK,
        test_parameters={
            # Bind to the authorization's own test case id: issue_operation
            # names it capability-hostname, and the runner refuses a request
            # whose test_case_id differs from the authorization's (the
            # 2026-10-31 live-run finding).
            "test_case_id": auth_record.get("test_case_id", ""),
            # Program-policy research identification (e.g. 23andMe's
            # "X-HackerOne-Research"): the adapter fails closed on a
            # malformed value and omits nothing silently.  Empty when the
            # program's policy does not require an identifying header.
            **({"policy_research_handle": policy_research_handle}
               if policy_research_handle.strip() else {})},
        evidence_references=[EvidenceReference(
            evidence_type=EvidenceType.SOURCE_FACT, source_field="url",
            source_value=target_url, program_id=prepared["program_id"])],
        authorized_scope_summary=prepared["hostname"],
        applicable_restrictions=["read only", "no scope expansion",
                                 "one request per operation"],
        provenance_token=PROVENANCE_TOKEN_FACTORY.create(
            "HttpHackerOneProgramTransport", request_id=request_id))

    # The canonical executor with the production retention wired in.
    from agent.live_evidence_retention import LiveEvidenceRetention
    from agent.observed_links import ObservedLinkStore
    from models.scope import Scope

    program_payload = json.loads((root / "programs" /
                                  ("%s.json" % prepared["program_id"]))
                                 .read_text(encoding="utf-8"))
    program_scope = Scope(**program_payload["scope"])
    validator = _scope_validator()
    validator.load_scope(program_scope)
    retention = LiveEvidenceRetention(
        observed_link_store=ObservedLinkStore(str(root / "observed_links")),
        program_id=prepared["program_id"],
        scope_fingerprint=prepared["scope_fingerprint"],
        mission_id=plan.mission_id,
        authorization_id=auth.auth_id)
    executor = ControlledEvidenceExecutor(
        adapters=[HttpGetEvidenceAdapter(scope_validator=validator)],
        retention=retention)

    # The credential-gated observation's lease, built HERE and nowhere else:
    # the reference is resolved through the operator's credential reference
    # store into the one-take source, the lease binds to THIS mission, THIS
    # authorization, THIS request, THIS method and THIS exact URL digest, and
    # it never leaves this process.  A refusal from any of it stops the call
    # before the runner is touched, so an authenticatable-but-unresolvable
    # credential costs no request and records no evidence.
    authenticated_execution = _authenticated_lease_for(
        capability=capability, credential_reference=credential_reference,
        prepared=prepared, auth=auth, plan=plan, request=request,
        target_url=target_url, current_epoch=epoch,
        credential_store_dir=credential_store_dir)

    # The lease is passed ONLY when one exists.  A credential-free operation
    # therefore calls the runner with exactly the arguments it always did, so
    # the historical path -- and every caller whose runner takes the original
    # signature -- is unchanged.  The frozen runner accepts the keyword either
    # way; this is about not changing what a credential-free call looks like.
    if authenticated_execution is None:
        status, evidence, audit = runner.run(
            target_url, "GET", mission_state=mission,
            controlled_request=request, evidence_executor=executor)
    else:
        status, evidence, audit = runner.run(
            target_url, "GET", mission_state=mission,
            controlled_request=request, evidence_executor=executor,
            authenticated_execution=authenticated_execution)
    executor_result = getattr(executor, "last_evidence_result", None)
    executable_lines = list(getattr(
        executor_result, "evidence_collected", None) or
        getattr(evidence, "evidence_collected", None) or [])
    attested_response = any(re.match(
        r"^GET \S+ -> \d{3}(?:\s|$)", str(line))
        for line in executable_lines)
    actual_requests = int(getattr(runner, "requests_made", 0) or 0)
    # A real response may have no body/evidence object.  A BLOCKED result is
    # different: it was produced before transport and must not be promoted.
    pretransport_refusal = not attested_response and str(status or "") in {
        "blocked_scope", "blocked_budget", "blocked_approval"}
    if actual_requests != 1 or pretransport_refusal:
        return {"executed": False, "requests_made": max(0, actual_requests),
                "stop_reason": "runner_no_transport",
                "detail": ("the runner returned without exactly one actual "
                           "request; no response or family evidence is promoted"),
                "requests_consumed": 0}
    manager.record_phase31_runner_returned(
        campaign_id, target_url=target_url, method="GET",
        requests_made=int(getattr(runner, "requests_made", 0) or 0),
        runner_status=str(status or ""))
    retention = executor.last_retention_result
    recorded = None
    if retention is not None and retention.status.value == "retained":
        session = manager.record_retained_evidence(campaign_id, retention)
        recorded = {
            "evidence_count": len(session.evidence),
            "reference": dict(session.evidence[-1]) if session.evidence
            else {},
        }
    # Response-body analysis beyond link extraction: the deterministic
    # parameter-discovery extractors (prior phases) run over the retained
    # body preview -- forms, link query parameters, JavaScript constants
    # and JSON keys the application itself names.  Offline, in-memory,
    # deterministic; a failure yields no discovery and never fails the
    # observation.
    # Durable derived response observation: the executor holds the full
    # evidence-collected lines (including the bounded body preview) after
    # the retention pass, so the capture reads from there rather than the
    # runner's header-bounded record.  Only derived facts are persisted --
    # never the raw body and never credential material.
    from agent.response_observation import capture_response_observation
    executor_result = getattr(executor, "last_evidence_result", None)
    executable_lines = getattr(executor_result, "evidence_collected",
                                None) or getattr(evidence,
                                                  "evidence_collected",
                                                  None) or []
    response_observation = capture_response_observation(
        root, asset=prepared["hostname"],
        capability_id=prepared["capability_id"],
        target_url=target_url, request_id=request_id,
        mission_id=plan.mission_id,
        authorization_id=auth.auth_id,
        program_id=prepared["program_id"],
        evidence_lines=list(executable_lines))
    discovered = _discover_body_parameters(
        root, executor_result if executor_result is not None else evidence,
        target_url=target_url, program_id=prepared["program_id"],
        request_id=request_id,
        prepared_for_capability=prepared["capability_id"])
    if response_observation is not None and discovered is not None:
        discovered = dict(discovered)
        discovered["response_observation"] = response_observation
    # The evidence-grounded application surface: the same response's
    # same-origin links, GET forms, XHR references and body-named query
    # parameters, recorded with the evidence identity, extractor, confidence
    # and eligibility reason for each item.  The structured decomposition is
    # the post-retention safe artifact (raw body already discarded); only
    # sanitized endpoint identities and parameter NAMES are persisted.
    application_surface = None
    try:
        from agent.application_surface import capture_application_surface
        application_surface = capture_application_surface(
            root, asset=prepared["hostname"],
            program_id=prepared["program_id"], request_id=request_id,
            authorization_id=auth.auth_id,
            capability_id=prepared["capability_id"], target_url=target_url,
            structured=getattr(executor, "last_structured_observations", None),
            discovered=discovered,
            status_code=int((response_observation or {}).get(
                "status_code", 0) or 0))
    except Exception:  # noqa: BLE001 - discovery never fails the observation
        application_surface = None
    family_evidence = None
    family_analysis_error = ""
    fetch_analysis = None
    if prepared["capability_id"] == \
            "controlled_server_side_fetch_observation":
        # Fetch evidence is independent of whether any parameters were found.
        fetch_analysis = _analyze_fetch_response(
            executor_result if executor_result is not None else evidence,
            target_url)
        if discovered is not None and fetch_analysis is not None:
            discovered = dict(discovered)
            discovered["fetch_analysis"] = fetch_analysis
    if str(prepared.get("research_stage", "")) == "stage_a":
        try:
            from agent.multi_class_research import (
                analyze_family_evidence, capture_family_evidence,
                families_for_action, safe_response_headers)
            # Parameter discovery is optional; an empty parameter set must not
            # starve the family analyzers of the bounded body they can assess.
            body = _bounded_body_preview(
                executor_result if executor_result is not None else evidence)
            analysis_action = {
                "capability_id": prepared["capability_id"],
                "behavior_class": str(prepared.get("behavior_class", "")),
                "resolved_inputs": dict(prepared.get("target_inputs") or {}),
                "application_provenance": dict(
                    prepared.get("application_provenance") or {}),
            }
            if families_for_action(analysis_action) and \
                    not analysis_action["application_provenance"]:
                # A family label is security coverage only when the request's
                # inputs came from application evidence.  A generic or
                # placeholder operation remains a non-security observation.
                family_analysis_error = "missing_application_provenance"
                results = []
            else:
                results = analyze_family_evidence(
                    action=analysis_action, body=body,
                    response_headers=safe_response_headers(executable_lines),
                    response_observation=response_observation,
                    fetch_analysis=fetch_analysis or
                    (discovered or {}).get("fetch_analysis"))
            family_evidence = capture_family_evidence(
                root, asset=prepared["hostname"],
                capability_id=prepared["capability_id"], target_url=target_url,
                request_id=request_id, mission_id=plan.mission_id,
                authorization_id=auth.auth_id, program_id=prepared["program_id"],
                operation_fingerprint=str(prepared.get("operation_identity", "")),
                results=results,
                depends_on=tuple(prepared.get("evidence_dependencies") or ()),
                behavior_class=str(prepared.get("behavior_class", "")))
        except Exception as exc:
            # The request already ran.  Preserve its ledger/response facts and
            # return an explicit analysis failure; never replay it as no-wire.
            family_analysis_error = type(exc).__name__
    return {
        "executed": True,
        "campaign_id": campaign_id,
        "requests_made": getattr(runner, "requests_made", 0),
        # The operation's authorized budget, as the fact derived above -- the
        # bound this capability's contract and this envelope allow.  It is
        # reported rather than hidden: a caller that needs the operation's whole
        # budget (a differential's second principal, a state sequence's next
        # step) issues it as its own operation and is debited its own one
        # request, and the two together spend the budget exactly.
        "operation_request_budget": operation_budget,
        "runner_status": status,
        "requests_consumed": outcome.get("requests_consumed", 0),
        "recorded": recorded,
        "retention": retention.to_dict() if retention else None,
        "discovered_parameters": discovered,
        "application_surface": application_surface,
        "response_observation": response_observation,
        "family_evidence": family_evidence,
        "family_analysis_error": family_analysis_error,
        "audit": audit.to_dict() if hasattr(audit, "to_dict") else str(audit),
        "gates": outcome.get("gates"),
        "note": outcome.get("note", ""),
    }
